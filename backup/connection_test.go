//go:build unix

package backup

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/RCooLeR/kit/backup/backuptest"
	"github.com/RCooLeR/kit/sqlengine"
)

// clearPostgres takes the settings of this computer away for a test.
func clearPostgres(t *testing.T) {
	t.Helper()
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "PG") {
			t.Setenv(name, "")
		}
	}
	t.Setenv("HOME", t.TempDir())
}

const odd = `p:a\ss 'w"ö#rd;`

func TestPostgresConnection(t *testing.T) {
	clearPostgres(t)
	trusted := filepath.Join(t.TempDir(), "trusted.pem")
	if err := os.WriteFile(trusted, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", trusted)
	quoted := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(odd)
	encoded := "p%3Aa%5Css%20%27w%22%C3%B6%23rd%3B"
	for _, c := range []struct {
		name, dsn string
		want      []string
	}{
		{"URL", "postgres://max:" + encoded + "@db.example.com:5433/exampledb?sslmode=disable", []string{"PGHOST=db.example.com", "PGPORT=5433", "PGUSER=max", "PGDATABASE=exampledb", "PGSSLMODE=disable"}},
		{"no port and no TLS", "postgres://max:" + encoded + "@db.example.com/exampledb", []string{"PGPORT=5432", "PGSSLMODE=prefer"}},
		{"IPv6", "postgres://max:" + encoded + "@[::1]:5433/exampledb?sslmode=require", []string{"PGHOST=::1", "PGPORT=5433", "PGSSLMODE=require"}},
		{"words", `host = db.example.com user=max password='` + quoted + `' dbname=exampledb sslmode=require`, []string{"PGHOST=db.example.com", "PGDATABASE=exampledb", "PGSSLMODE=require"}},
		{"a socket", `host=/var/run/postgresql user=max password='` + quoted + `' database='my exampledb' connect_timeout=5`, []string{"PGHOST=/var/run/postgresql", "PGDATABASE=my exampledb", "PGCONNECT_TIMEOUT=5"}},
		{"certificate checked", "postgres://max:" + encoded + "@db.example.com/exampledb?sslmode=verify-full&sslnegotiation=direct", []string{"PGSSLMODE=verify-full", "PGSSLROOTCERT=" + trusted, "PGSSLNEGOTIATION=direct"}},
	} {
		got, err := postgresConnection(c.dsn, os.Getenv)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		for _, want := range c.want {
			if !slices.Contains(got.environment, want) {
				t.Errorf("%s: %q has no %q", c.name, got.environment, want)
			}
		}
		if text := strings.Join(got.environment, "\n"); strings.Contains(text, "rd;") || strings.Contains(text, "PGPASSWORD") {
			t.Errorf("%s: the password is in the environment", c.name)
		}
		// Whoever reads the variables and the file as libpq does comes to the same place.
		passwords := filepath.Join(t.TempDir(), "passwords")
		if err := os.WriteFile(passwords, []byte(got.secret), 0o600); err != nil {
			t.Fatal(err)
		}
		want, err := pgx.ParseConfig(c.dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(c.name, func(t *testing.T) {
			for _, one := range got.environment {
				name, value, _ := strings.Cut(one, "=")
				if name == "PGPASSFILE" {
					value = passwords
				}
				if value != trusted { // an empty file is no certificate
					t.Setenv(name, value)
				}
			}
			read, err := pgx.ParseConfig("")
			if err != nil {
				t.Fatal(err)
			}
			if read.Host != want.Host || read.Port != want.Port || read.User != want.User || read.Database != want.Database || read.Password != odd || want.Password != odd {
				t.Errorf("the tool goes to %s:%d %s as %s, and the program to %s:%d %s as %s", read.Host, read.Port, read.Database, read.User, want.Host, want.Port, want.Database, want.User)
			}
			if (read.TLSConfig == nil) != (want.TLSConfig == nil) || len(read.Fallbacks) != len(want.Fallbacks) {
				t.Error("the tool uses TLS in another way")
			}
		})
	}

	for setting, dsn := range map[string]string{
		"host":                 "postgres://max:hunter2@one.example.com,two.example.com/exampledb",
		"sslpassword":          "postgres://max:hunter2@db/exampledb?sslpassword=hunter2",
		"krbsrvname":           "host=db user=max password=hunter2 dbname=exampledb krbsrvname=x",
		"min_protocol_version": "postgres://max:hunter2@db/exampledb?min_protocol_version=3.2",
		"password":             "host=db user=max dbname=exampledb password='hunter2\n'",
	} {
		_, err := postgresConnection(dsn, os.Getenv)
		var problem *Problem
		if !errors.As(err, &problem) || problem.Code != SettingUnsupported || problem.Setting != setting || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", setting, err)
		}
	}
	for _, dsn := range []string{"postgres://max:hunter2@host:port/name", "host='hunter2", "hunter2"} {
		if _, err := postgresConnection(dsn, os.Getenv); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("a string that is none: %v", err)
		}
	}
	t.Setenv("SSL_CERT_FILE", filepath.Join(t.TempDir(), "none"))
	var problem *Problem
	if _, err := postgresConnection("postgres://max@db/exampledb?sslmode=verify-full", os.Getenv); !errors.As(err, &problem) || problem.Code != NoTrustStore {
		t.Errorf("without authorities: %v", err)
	}

	// What pgx takes from the environment and the home directory, the tool gets as well.
	t.Setenv("PGHOST", "db.example.com")
	t.Setenv("PGSSLMODE", "require")
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".postgresql"), 0o700); err != nil {
		t.Fatal(err)
	}
	// An authority in it makes libpq and pgx check the certificate.
	settings := map[string]string{}
	if err := os.WriteFile(filepath.Join(home, ".postgresql", "root.crt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	homeCertificates(settings, home)
	if settings["sslrootcert"] != filepath.Join(home, ".postgresql", "root.crt") {
		t.Errorf("the authority at home is lost: %v", settings)
	}
	if err := os.RemoveAll(filepath.Join(home, ".postgresql")); err != nil {
		t.Fatal(err)
	}
	got, err := postgresConnection("user=max dbname=exampledb", os.Getenv)
	if err != nil || !slices.Contains(got.environment, "PGHOST=db.example.com") || !slices.Contains(got.environment, "PGSSLMODE=require") {
		t.Errorf("from the environment comes %q, %v", got.environment, err)
	}
}

func TestMySQLConnection(t *testing.T) {
	trusted := filepath.Join(t.TempDir(), "trusted.pem")
	if err := os.WriteFile(trusted, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", trusted)
	for _, c := range []struct {
		dsn  string
		want map[sqlengine.Engine][]string
	}{
		{"max:" + odd + "@tcp(db.example.com:3307)/exampledb?timeout=1500ms", map[sqlengine.Engine][]string{
			sqlengine.MySQL:   {`user="max"`, `password="p:a\\ss 'w\"ö#rd;"`, `protocol="tcp"`, `host="db.example.com"`, `port="3307"`, `connect-timeout="2"`, `ssl-mode="DISABLED"`, `get-server-public-key="1"`},
			sqlengine.MariaDB: {`password="p:a\\ss 'w\"ö#rd;"`, `ssl="0"`}}},
		{"max:x@unix(/run/db.sock)/exampledb?tls=false", map[sqlengine.Engine][]string{sqlengine.MySQL: {`protocol="socket"`, `socket="/run/db.sock"`, `ssl-mode="DISABLED"`}, sqlengine.MariaDB: {`ssl="0"`}}},
		{"max:x@tcp(db)/exampledb?tls=true", map[sqlengine.Engine][]string{sqlengine.MySQL: {`port="3306"`, `ssl-mode="VERIFY_IDENTITY"`, `ssl-ca="` + trusted + `"`},
			sqlengine.MariaDB: {`ssl="1"`, `ssl-verify-server-cert="1"`, `ssl-ca="` + trusted + `"`}}},
		{"max:x@tcp(db)/exampledb?tls=skip-verify", map[sqlengine.Engine][]string{sqlengine.MySQL: {`ssl-mode="REQUIRED"`}, sqlengine.MariaDB: {`ssl="1"`, `ssl-verify-server-cert="0"`}}},
		{"max:x@tcp(db)/exampledb?tls=preferred", map[sqlengine.Engine][]string{sqlengine.MySQL: {`ssl-mode="PREFERRED"`}, sqlengine.MariaDB: {`ssl="1"`}}},
	} {
		for engine, want := range c.want {
			got, err := mysqlConnection(engine, c.dsn)
			if err != nil || got.database != "exampledb" || len(got.environment) != 0 {
				t.Errorf("%s %s: %+v, %v", engine, c.dsn, got.environment, err)
			}
			lines := strings.Split(got.secret, "\n")
			for _, line := range want {
				if !slices.Contains(lines, line) {
					t.Errorf("%s %s: there is no %s", engine, c.dsn, line)
				}
			}
		}
	}
	for setting, dsn := range map[string]string{
		"allowOldPasswords":        "max:hunter2@tcp(db)/exampledb?allowOldPasswords=true",
		"allowFallbackToPlaintext": "max:hunter2@tcp(db)/exampledb?tls=skip-verify&allowFallbackToPlaintext=true",
	} {
		_, err := mysqlConnection(sqlengine.MySQL, dsn)
		var problem *Problem
		if !errors.As(err, &problem) || problem.Setting != setting || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", setting, err)
		}
	}
	if _, err := mysqlConnection(sqlengine.MySQL, "max:hunter2@tcp(db)/"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("without a database: %v", err)
	}
}

// TestOptionFile lets the vendor's own program read an option file with a password that has everything in it that means
// something there.
func TestOptionFile(t *testing.T) {
	const program = "my_print_defaults"
	if _, err := exec.LookPath(program); err != nil {
		if backuptest.Required() && os.Getenv("KIT_TEST_ENGINE") != string(sqlengine.PostgreSQL) {
			t.Fatalf("%s is required", program)
		}
		t.Skipf("left out: there is no %s", program)
	}
	for _, password := range []string{odd, ` with spaces `, `"quoted"`, `'quoted'`, `#`, `\`, `\n`, "tab\there", `a=b`, `[client]`, `$HOME`, `пароль`} {
		c, err := mysqlConnection(sqlengine.MySQL, "max:"+password+"@tcp(db)/exampledb")
		if err != nil {
			t.Fatal(err)
		}
		file, err := namelessFile(c.secret)
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command(program, "--defaults-file="+inheritedSecret, "--show", "client")
		if text, _ := exec.Command(program, "--version").Output(); strings.Contains(string(text), "MariaDB") || !strings.Contains(string(text), "for Linux") {
			command = exec.Command(program, "--defaults-file="+inheritedSecret, "client")
		}
		command.ExtraFiles = []*os.File{file}
		output, err := command.CombinedOutput()
		_ = file.Close()
		if err != nil || !slices.Contains(strings.Split(string(output), "\n"), "--password="+password) {
			t.Errorf("the password %q is read as %q, %v", password, output, err)
		}
	}
}
