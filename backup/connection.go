package backup

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"

	"github.com/RCooLeR/kit/sqlengine"
)

// The program connects with the Go drivers, and the tools with the libraries of their vendors. What a connection string
// says is translated here. A setting that a tool would understand in another way is refused: above all, nothing about TLS
// gets lost on the way.

// connection is how a tool finds and enters the database.
type connection struct {
	// database is its name.
	database string
	// secret is what the tool reads from the file without a name: a password file for PostgreSQL, an option file for the
	// others.
	secret string
	// environment is for PostgreSQL, whose tools get everything else there. Nothing in it is secret.
	environment []string
}

func (d Database) connection() (connection, error) {
	if inheritedSecret == "" {
		return connection{}, &Problem{Code: ToolUnusable, Tool: dumpTool(d.Engine)}
	}

	if d.Engine == sqlengine.PostgreSQL {
		return postgresConnection(d.DSN, os.Getenv)
	}
	return mysqlConnection(d.Engine, d.DSN)
}

func unsupported(engine sqlengine.Engine, setting string) error {
	return &Problem{Code: SettingUnsupported, Tool: dumpTool(engine), Setting: setting}
}

// toolEnvironment is what every tool gets. Nothing else is passed on: variables such as PGOPTIONS or MYSQL_HOST would
// change what a tool does. Messages in English are understood by failureOf.
func toolEnvironment(more ...string) []string {
	environment := []string{"LC_ALL=C", "TZ=UTC", "HOME=/nonexistent"}
	for _, name := range []string{"PATH", "LD_LIBRARY_PATH", "SystemRoot"} {
		if value := os.Getenv(name); value != "" {
			environment = append(environment, name+"="+value)
		}
	}
	return append(environment, more...)
}

// postgresNames has the variables of the settings that pgx and libpq understand in the same way.
var postgresNames = map[string]string{
	"host": "PGHOST", "port": "PGPORT", "user": "PGUSER", "dbname": "PGDATABASE", "connect_timeout": "PGCONNECT_TIMEOUT",
	"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY", "sslsni": "PGSSLSNI",
	"sslnegotiation": "PGSSLNEGOTIATION", "target_session_attrs": "PGTARGETSESSIONATTRS", "channel_binding": "PGCHANNELBINDING",
	"require_auth": "PGREQUIREAUTH",
}

// postgresOther are settings of a connection that need more than a name in the environment, or that nobody has tried.
var postgresOther = []string{"sslpassword", "sslcrl", "sslcrldir", "sslcertmode", "ssl_min_protocol_version", "ssl_max_protocol_version",
	"min_protocol_version", "max_protocol_version", "krbsrvname", "krbspn", "gssencmode",
	"gsslib", "gssdelegation", "service", "servicefile", "hostaddr",
	"requiressl", "sslcompression"}

func postgresConnection(dsn string, environment func(string) string) (connection, error) {
	engine := sqlengine.PostgreSQL
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		return connection{}, errors.New("malformed PostgreSQL connection string") // err can quote parts of it
	}
	settings, err := postgresSettings(dsn)
	if err != nil {
		return connection{}, err
	}
	for name := range settings {
		if slices.Contains(postgresOther, name) {
			return connection{}, unsupported(engine, name)
		}
	}
	for name, variable := range map[string]string{"service": "PGSERVICE",
		"sslpassword": "PGSSLPASSWORD", "sslcertmode": "PGSSLCERTMODE",
		"min_protocol_version": "PGMINPROTOCOLVERSION", "max_protocol_version": "PGMAXPROTOCOLVERSION"} {
		if environment(variable) != "" {
			return connection{}, unsupported(engine, name)
		}
	}
	// pgx reads the same variables as libpq for what the string leaves out.
	for name, variable := range postgresNames {
		if _, said := settings[name]; !said && environment(variable) != "" {
			settings[name] = environment(variable)
		}
	}
	homeCertificates(settings, environment("HOME"))
	// What pgx has made of all that is what counts. Several servers to choose from could be another one for the tool.
	if strings.Contains(settings["host"], ",") || strings.Contains(settings["port"], ",") || config.Host == "" {
		return connection{}, unsupported(engine, "host")
	}
	settings["host"], settings["port"] = config.Host, strconv.Itoa(int(config.Port))
	settings["user"], settings["dbname"] = config.User, config.Database
	if settings["dbname"] == "" {
		settings["dbname"] = config.User
	}
	if settings["sslmode"] == "" {
		settings["sslmode"] = "prefer"
	}
	if settings["sslrootcert"] == "system" && settings["sslmode"] != "verify-full" {
		return connection{}, unsupported(engine, "sslrootcert")
	}
	checksCertificate := settings["sslmode"] == "verify-full" || settings["sslmode"] == "verify-ca"
	if checksCertificate && settings["sslrootcert"] == "" {
		// pgx trusts the authorities of the system then, and libpq would look for a file in the home directory.
		path, err := trustStore(engine)
		if err != nil {
			return connection{}, err
		}
		settings["sslrootcert"] = path
	}
	if strings.ContainsAny(config.Password, "\r\n\x00") {
		return connection{}, unsupported(engine, "password")
	}
	c := connection{database: settings["dbname"],
		environment: []string{"PGPASSFILE=" + inheritedSecret, "PGAPPNAME=backup", "PGCLIENTENCODING=UTF8", "PGGSSENCMODE=disable"}}
	for _, name := range slices.Sorted(maps.Keys(settings)) {
		if variable := postgresNames[name]; variable != "" {
			c.environment = append(c.environment, variable+"="+settings[name])
		}
	}
	c.secret = "*:*:*:*:" + strings.NewReplacer(`\`, `\\`, ":", `\:`).Replace(config.Password) + "\n"
	return c, nil
}

// homeCertificates adds the files that pgx, like libpq, takes from the home directory when nobody names others. The tools do
// not see that directory.
func homeCertificates(settings map[string]string, home string) {
	if home == "" {
		return
	}
	there := func(name string) string {
		path := filepath.Join(home, ".postgresql", name)
		if _, err := os.Stat(path); err != nil {
			return ""
		}
		return path
	}
	certificate, key := there("postgresql.crt"), there("postgresql.key")
	if certificate != "" && key != "" && settings["sslcert"] == "" && settings["sslkey"] == "" {
		settings["sslcert"], settings["sslkey"] = certificate, key
	}
	if root := there("root.crt"); root != "" && settings["sslrootcert"] == "" {
		settings["sslrootcert"] = root
	}
}

// postgresSettings reads the settings of a connection string that pgx has accepted: a URL, or words such as host=db.
// pgx does not tell what a string has said about TLS, only what became of it.
func postgresSettings(dsn string) (map[string]string, error) {
	malformed := errors.New("malformed PostgreSQL connection string")
	settings := make(map[string]string)
	put := func(name, value string) {
		if name == "database" {
			name = "dbname"
		}
		settings[name] = value
	}
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		address, err := url.Parse(dsn)
		if err != nil {
			return nil, malformed
		}
		put("host", address.Host)
		for name, values := range address.Query() {
			put(name, values[0])
		}
		return settings, nil
	}
	const space = " \t\n\r\v\f"
	for rest := strings.TrimLeft(dsn, space); rest != ""; rest = strings.TrimLeft(rest, space) {
		name, value, found := strings.Cut(rest, "=")
		if !found {
			return nil, malformed
		}
		value = strings.TrimLeft(value, space)
		quoted := strings.HasPrefix(value, "'")
		if quoted {
			value = value[1:]
		}
		var text strings.Builder
		at, closed := 0, !quoted
		for ; at < len(value); at++ {
			letter := value[at]
			if quoted && letter == '\'' {
				at, closed = at+1, true
				break
			}
			if !quoted && strings.IndexByte(space, letter) >= 0 {
				break
			}
			if letter == '\\' && at+1 < len(value) {
				at++
				letter = value[at]
			}
			text.WriteByte(letter)
		}
		if !closed {
			return nil, malformed
		}
		put(strings.TrimRight(name, space), text.String())
		rest = value[at:]
	}
	return settings, nil
}

func mysqlConnection(engine sqlengine.Engine, dsn string) (connection, error) {
	config, err := mysql.ParseDSN(dsn)
	if err != nil || config.DBName == "" {
		return connection{}, errors.New("malformed MySQL or MariaDB connection string, or no database name in it")
	}
	options := [][2]string{{"user", config.User}, {"password", config.Passwd}}
	switch config.Net {
	case "tcp":
		host, port, err := net.SplitHostPort(config.Addr)
		if err != nil {
			return connection{}, unsupported(engine, "address")
		}
		options = append(options, [2]string{"protocol", "tcp"}, [2]string{"host", host}, [2]string{"port", port})
	case "unix":
		options = append(options, [2]string{"protocol", "socket"}, [2]string{"socket", config.Addr})
	default:
		return connection{}, unsupported(engine, "address")
	}
	if config.Timeout > 0 {
		options = append(options, [2]string{"connect-timeout", strconv.Itoa(int((config.Timeout + time.Second - 1) / time.Second))})
	}
	switch {
	case config.ServerPubKey != "":
		return connection{}, unsupported(engine, "serverPubKey")
	case config.AllowOldPasswords:
		return connection{}, unsupported(engine, "allowOldPasswords")
	case config.AllowCleartextPasswords && engine == sqlengine.MySQL:
		options = append(options, [2]string{"enable-cleartext-plugin", "1"})
	case config.AllowCleartextPasswords:
		return connection{}, unsupported(engine, "allowCleartextPasswords")
	}
	tls, err := mysqlTLS(engine, config)
	if err != nil {
		return connection{}, err
	}
	var file strings.Builder
	file.WriteString("[client]\n")
	for _, option := range append(options, tls...) {
		if strings.ContainsRune(option[1], 0) {
			return connection{}, unsupported(engine, option[0])
		}
		// What # and spaces mean in such a file, they do not mean in quotes.
		quoted := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(option[1])
		fmt.Fprintf(&file, "%s=\"%s\"\n", option[0], quoted)
	}
	return connection{database: config.DBName, secret: file.String()}, nil
}

// mysqlTLS translates the parameter tls of a connection string: false, preferred, skip-verify or true.
func mysqlTLS(engine sqlengine.Engine, config *mysql.Config) ([][2]string, error) {
	mode := config.TLSConfig
	if config.AllowFallbackToPlaintext && mode != "preferred" && mode != "" && mode != "false" {
		return nil, unsupported(engine, "allowFallbackToPlaintext")
	}
	switch mode {
	case "", "false":
		if engine == sqlengine.MariaDB {
			return [][2]string{{"ssl", "0"}}, nil
		}
		// The driver asks the server for its public key as well, to send the password under it.
		return [][2]string{{"ssl-mode", "DISABLED"}, {"get-server-public-key", "1"}}, nil
	case "preferred":
		// The driver does not look at the certificate here either.
		if engine == sqlengine.MariaDB {
			return [][2]string{{"ssl", "1"}, {"ssl-verify-server-cert", "0"}}, nil
		}
		return [][2]string{{"ssl-mode", "PREFERRED"}, {"get-server-public-key", "1"}}, nil
	case "skip-verify":
		if engine == sqlengine.MariaDB {
			// Its tools go on without TLS when a server says that it has none. The program has found out before that this
			// one has it, and whoever could make it look otherwise could as well show any certificate.
			return [][2]string{{"ssl", "1"}, {"ssl-verify-server-cert", "0"}}, nil
		}
		return [][2]string{{"ssl-mode", "REQUIRED"}}, nil
	case "true":
		authorities, err := trustStore(engine)
		if err != nil {
			return nil, err
		}
		if engine == sqlengine.MariaDB {
			return [][2]string{{"ssl", "1"}, {"ssl-verify-server-cert", "1"}, {"ssl-ca", authorities}}, nil
		}
		return [][2]string{{"ssl-mode", "VERIFY_IDENTITY"}, {"ssl-ca", authorities}}, nil
	}
	return nil, unsupported(engine, "tls") // the name of a configuration that a program has registered
}

// trustStores are the files in which systems keep the certificates that they trust. Go looks at the same ones.
var trustStores = []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem"}

func trustStore(engine sqlengine.Engine) (string, error) {
	files := trustStores
	if named := os.Getenv("SSL_CERT_FILE"); named != "" {
		files = []string{named}
	}
	for _, path := range files {
		//nolint:gosec // G703: SSL_CERT_FILE is a trusted deployment setting.
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, nil
		}
	}
	if runtime.GOOS == "windows" {
		return "", unsupported(engine, "tls")
	}
	return "", &Problem{Code: NoTrustStore, Tool: dumpTool(engine)}
}
