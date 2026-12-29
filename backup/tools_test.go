//go:build unix

package backup

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RCooLeR/kit/backup/backuptest"
	"github.com/RCooLeR/kit/sqlengine"
)

func TestToolVersion(t *testing.T) {
	for text, want := range map[string]struct {
		vendor       sqlengine.Engine
		major, minor int
	}{
		"pg_dump (PostgreSQL) 18.6 (Debian 18.6-1.pgdg12+2)":                                {sqlengine.PostgreSQL, 18, 6},
		"pg_restore (PostgreSQL) 19beta1":                                                   {sqlengine.PostgreSQL, 19, 0},
		"mysqldump  Ver 8.4.13 for Linux on x86_64 (MySQL Community Server - GPL)":          {sqlengine.MySQL, 8, 4},
		"mysql  Ver 8.4.13-4 for Linux on x86_64 (Percona Server (GPL), Release 4)":         {sqlengine.MySQL, 8, 4},
		"mariadb-dump from 12.3.4-MariaDB, client 10.20 for debian-linux-gnu (x86_64)":      {sqlengine.MariaDB, 12, 3},
		"/usr/bin/mysql  Ver 8.4.13 for Linux on x86_64 (MySQL Community Server - GPL)":     {sqlengine.MySQL, 8, 4},
		"mysqldump  Ver 10.19 Distrib 10.11.19-MariaDB, for debian-linux-gnu (x86_64)":      {sqlengine.MariaDB, 10, 11},
		"mariadb  Ver 15.1 Distrib 11.4.2-MariaDB, for Linux (x86_64) using readline 5.1":   {sqlengine.MariaDB, 11, 4},
		"mariadb from 12.3.4-MariaDB, client 15.2 for debian-linux-gnu using  EditLine wra": {sqlengine.MariaDB, 12, 3},
	} {
		vendor, major, minor, known := toolVersion(text)
		if !known || vendor != want.vendor || major != want.major || minor != want.minor {
			t.Errorf("%s: %s %d.%d", text, vendor, major, minor)
		}
	}
	for _, text := range []string{"", "bash: 1", "mysqldump", "pg_dump 18"} {
		if _, _, _, known := toolVersion(text); known {
			t.Errorf("%q is taken for a tool", text)
		}
	}
}

func TestCheckTools(t *testing.T) {
	clearPostgres(t)
	says := func(first, second string) string {
		dir := t.TempDir()
		for name, version := range map[string]string{"pg_dump": first, "pg_restore": second} {
			if version != "" {
				backuptest.Script(t, dir, name, "echo '"+version+"'")
			}
		}
		return dir
	}
	server := sqlengine.Server{Engine: sqlengine.PostgreSQL, Major: 18, Minor: 6}
	for _, c := range []struct {
		dir  string
		want []Problem
	}{
		{says("pg_dump (PostgreSQL) 18.1", "pg_restore (PostgreSQL) 19.0"), nil},
		{says("pg_dump (PostgreSQL) 17.9", ""), []Problem{{Code: ToolTooOld, Tool: "pg_dump", Found: "17.9", Needed: "18.6"}, {Code: ToolMissing, Tool: "pg_restore"}}},
		{says("mysqldump  Ver 8.4.13 for Linux", "something"), []Problem{{Code: ToolOfOther, Tool: "pg_dump", Found: "mysql"}, {Code: ToolUnusable, Tool: "pg_restore"}}},
	} {
		problems, err := Database{Engine: sqlengine.PostgreSQL, DSN: "host=db user=max dbname=exampledb", ToolsDir: c.dir}.CheckTools(t.Context(), server)
		if err != nil || !slices.EqualFunc(problems, c.want, func(a *Problem, b Problem) bool { return *a == b }) {
			t.Errorf("%v: %v, %v", c.want, problems, err)
		}
	}
	// MySQL 8.4 and 9.0 are different releases, and so are 8.4 and 8.0.
	dir := backuptest.Fake(t, sqlengine.MySQL, "", "")
	backuptest.Script(t, dir, "mysql", "echo 'mysql  Ver 8.0.40 for Linux on x86_64'")
	problems, err := Database{Engine: sqlengine.MySQL, DSN: "max:hunter2@tcp(db)/exampledb?allowOldPasswords=true", ToolsDir: dir}.CheckTools(t.Context(), sqlengine.Server{Engine: sqlengine.MySQL, Major: 8, Minor: 4})
	if err != nil || len(problems) != 2 || problems[0].Code != ToolTooOld || problems[0].Tool != "mysql" || problems[1].Code != SettingUnsupported {
		t.Errorf("the problems are %v, %v", problems, err)
	}
	for _, code := range ProblemCodes() {
		if text := (&Problem{Code: code, Tool: "pg_dump"}).Error(); text == string(code) {
			t.Errorf("%s has no words", code)
		}
	}
}

// ran runs a script in place of a tool.
func ran(t *testing.T, script string, from io.Reader, to io.Writer, change func(*invocation)) error {
	t.Helper()
	dir := t.TempDir()
	backuptest.Script(t, dir, "tool", script)
	run := invocation{path: filepath.Join(dir, "tool"), name: "tool", connection: connection{secret: "hunter2", environment: []string{"PGHOST=db"}}}
	if change != nil {
		change(&run)
	}
	return run.run(t.Context(), from, to)
}

// TestToolSeesNoMoreThanItNeeds looks at what a tool gets, and where the password is.
func TestToolSeesNoMoreThanItNeeds(t *testing.T) {
	t.Setenv("PGPASSWORD", "of the program")
	t.Setenv("MYSQL_PWD", "of the program")
	temporary := t.TempDir()
	t.Setenv("TMPDIR", temporary)
	var output strings.Builder
	// The file is opened by its path, as the tools do it, and twice.
	if err := ran(t, `env; cat /dev/fd/3; echo; cat /dev/fd/3; echo; stat -L -c '%a %F' /dev/fd/3; ls "`+temporary+`"; tr '\0' ' ' </proc/$$/cmdline`, nil, &output, func(run *invocation) { run.arguments = []string{"--first"} }); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if strings.Contains(text, "of the program") || strings.Count(text, "hunter2") != 2 || !strings.Contains(text, "hunter2\nhunter2\n600 regular file\n/bin/sh") || !strings.Contains(text, "PGHOST=db") || !strings.Contains(text, "LC_ALL=C") {
		t.Errorf("a tool sees\n%s", text)
	}
	if left, err := os.ReadDir(temporary); err != nil || len(left) != 0 {
		t.Errorf("%d files are left, %v", len(left), err)
	}
}

func TestToolFailures(t *testing.T) {
	is := func(err error, code FailureCode, exit int) {
		t.Helper()
		var failure *ToolError
		if !errors.As(err, &failure) || failure.Code != code || failure.Exit != exit {
			t.Errorf("want %s with %d, got %v", code, exit, err)
		}
	}
	says := func(text string) error {
		return ran(t, "echo '"+strings.ReplaceAll(text, "'", `'\''`)+"' >&2; exit 2", nil, io.Discard, nil)
	}
	for text, code := range map[string]FailureCode{
		"mysqldump: Error 1412: Table definition has changed, please retry transaction when dumping table `obj_1000` at row: 0":                                                          SchemaChanged,
		"mysqldump: Got error: 1045: Access denied for user 'max'@'%' (using password: YES) when trying to connect":                                                                      NotAllowed,
		"mariadb-dump: Got error: 2003: \"Can't connect to MySQL server on 'db' (111)\" when trying to connect":                                                                          NoConnection,
		"mysqldump: Error 2013: Lost connection to MySQL server during query when dumping table `notes` at row: 1200":                                                                    NoConnection,
		"pg_dump: error: query failed: ERROR:  relation \"public.obj_1000\" does not exist":                                                                                              SchemaChanged,
		"pg_dump: error: connection to server at \"db\" (10.0.0.1), port 5432 failed: FATAL:  password authentication failed for user":                                                   NotAllowed,
		"pg_dump: error: connection to server at \"db\" (10.0.0.1), port 5432 failed: Connection refused":                                                                                NoConnection,
		"pg_dump: error: Dumping the contents of table \"notes\" failed: PQgetCopyData() failed.\npg_dump: detail: Error message from server: server closed the connection unexpectedly": NoConnection,
		"pg_dump: error: query failed: ERROR:  permission denied for table users":                                                                                                        NotAllowed,
		"something else": OtherReason,
	} {
		is(says(text), code, 2)
	}
	is(ran(t, "kill -9 $$", nil, io.Discard, nil), Killed, -1)
	is(ran(t, "echo; exec sleep 30", nil, io.Discard, func(run *invocation) { run.stall = 100 * time.Millisecond }), Stalled, -1)
	is(ran(t, "", nil, io.Discard, func(run *invocation) { run.path = "/nowhere" }), OtherReason, -1)

	// What the tool that loads says can have the data in it.
	err := ran(t, `echo "pg_restore: error: COPY failed for table \"users\": ERROR:  duplicate key value violates unique constraint \"users_key\"
DETAIL:  Key (email)=(olena@example.com) already exists.
CONTEXT:  COPY users, line 2: olena@example.com" >&2; exit 1`, strings.NewReader("x"), io.Discard, func(run *invocation) { run.hidesData = true })
	if err == nil || strings.Contains(err.Error(), "olena") || !strings.Contains(err.Error(), "duplicate key") {
		t.Errorf("a failure to load says %v", err)
	}
	err = ran(t, `echo "ERROR 1062 (23000) at line 40: Duplicate entry 'olena@example.com' for key 'users.email'" >&2; exit 1`, nil, io.Discard, func(run *invocation) { run.hidesData = true })
	if err == nil || strings.Contains(err.Error(), "olena") || !strings.Contains(err.Error(), "1062") {
		t.Errorf("a failure to load says %v", err)
	}

	// The error of this side is the reason, not what the tool makes of it.
	full := errors.New("the disk is full")
	if err := ran(t, "exec yes", nil, writerFunc(func([]byte) (int, error) { return 0, full }), nil); !errors.Is(err, full) {
		t.Errorf("when nothing can be written: %v", err)
	}
	if err := ran(t, "cat >/dev/null; exit 1", io.MultiReader(strings.NewReader("x"), readerFunc(func([]byte) (int, error) { return 0, full })), io.Discard, nil); !errors.Is(err, full) {
		t.Errorf("when nothing can be read: %v", err)
	}
	ctx, end := context.WithCancelCause(t.Context())
	time.AfterFunc(50*time.Millisecond, func() { end(full) })
	dir := t.TempDir()
	backuptest.Script(t, dir, "tool", "exec sleep 30")
	if err := (invocation{path: filepath.Join(dir, "tool"), name: "tool"}).run(ctx, nil, io.Discard); !errors.Is(err, full) {
		t.Errorf("when nobody waits any more: %v", err)
	}
}
