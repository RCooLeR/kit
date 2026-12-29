// Package backuptest helps tests that make copies: with the real tools of a database where they are, and with others that
// only look like them everywhere else. It does not know package backup, whose own tests use it.
package backuptest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RCooLeR/kit/sqlengine"
)

// toolsVariable is "required" where the tools of the tested databases have to be there.
const toolsVariable = "KIT_TEST_DB_TOOLS"

// Required reports whether a missing tool is a failure.
func Required() bool { return os.Getenv(toolsVariable) == "required" }

// Need leaves a test out that needs the tools of a database, because of this problem with them. Where they are required it
// fails.
func Need(t *testing.T, problem error) {
	t.Helper()
	if Required() {
		t.Fatalf("the tools of the database are required: %v", problem)
	}
	t.Skipf("database tools unavailable: %v", problem)
}

// Fake makes tools for one engine that only look like the real ones, and returns their directory. Each is a script of the
// shell. dump runs in the one that writes, and load in the one that reads; without them the first writes a few lines and the
// second drops everything.
func Fake(t *testing.T, engine sqlengine.Engine, dump, load string) string {
	t.Helper()
	dir := t.TempDir()
	version := map[sqlengine.Engine]string{sqlengine.PostgreSQL: "%s (PostgreSQL) 99.1",
		sqlengine.MySQL:   "%s  Ver 99.1.0 for Linux on x86_64 (MySQL Community Server - GPL)",
		sqlengine.MariaDB: "%s from 99.1.0-MariaDB, client 10.20 for debian-linux-gnu (x86_64)"}[engine]
	if dump == "" {
		dump = Dumped(engine, "echo the database")
	}
	if load == "" {
		load = "cat >/dev/null"
	}
	names := map[sqlengine.Engine][2]string{sqlengine.PostgreSQL: {"pg_dump", "pg_restore"},
		sqlengine.MySQL:   {"mysqldump", "mysql"},
		sqlengine.MariaDB: {"mariadb-dump", "mariadb"}}[engine]
	for i, script := range []string{dump, load} {
		Script(t, dir, names[i], "if [ \"$1\" = --version ]; then echo '"+fmt.Sprintf(version, names[i])+"'; exit; fi\n"+script)
	}
	return dir
}

// Dumped is a script that writes what the script in it writes, as a whole dump of an engine.
func Dumped(engine sqlengine.Engine, script string) string {
	if engine == sqlengine.PostgreSQL {
		return "printf PGDMP\n" + script
	}
	return script + "\necho '-- Dump completed on 2027-03-01  3:00:00'"
}

// Script writes a program for the shell.
func Script(t *testing.T, dir, name, text string) {
	t.Helper()
	//nolint:gosec // G306: only the test owner may read and execute the stub.
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+strings.TrimSpace(text)+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}
