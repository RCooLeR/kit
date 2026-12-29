package sqlengine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestParse(t *testing.T) {
	for _, engine := range All() {
		if got, err := Parse(string(engine)); err != nil || got != engine {
			t.Errorf("Parse(%q) = %q, %v", engine, got, err)
		}
	}
	for _, name := range []string{"", "Postgres", "sqlite"} {
		if _, err := Parse(name); err == nil {
			t.Errorf("Parse(%q) accepted an unknown engine", name)
		}
	}
}

func TestParseVersion(t *testing.T) {
	cases := []struct {
		version string
		want    Server
	}{
		{"PostgreSQL 18.6 (Debian 18.6-1.pgdg12+2) on x86_64-pc-linux-gnu", Server{Engine: PostgreSQL, Major: 18, Minor: 6}},
		{"PostgreSQL 19beta1 on x86_64-pc-linux-gnu", Server{Engine: PostgreSQL, Major: 19}},
		{"8.4.11", Server{Engine: MySQL, Major: 8, Minor: 4}},
		{"9.7.0-commercial", Server{Engine: MySQL, Major: 9, Minor: 7}},
		{"12.3.3-MariaDB-ubu2404", Server{Engine: MariaDB, Major: 12, Minor: 3}},
		{"5.5.5-11.4.2-MariaDB-log", Server{Engine: MariaDB, Major: 11, Minor: 4}},
	}
	for _, tc := range cases {
		tc.want.Version = tc.version
		if got, err := parseVersion(tc.version); err != nil || got != tc.want {
			t.Errorf("parseVersion(%q) = %+v, %v; want %+v", tc.version, got, err, tc.want)
		}
	}
	if _, err := parseVersion("CockroachDB CCL v25.1"); err == nil {
		t.Error("an unknown server was accepted")
	}
}

func TestAtLeast(t *testing.T) {
	server := Server{Major: 8, Minor: 4}
	for _, older := range [][2]int{{8, 4}, {8, 0}, {5, 7}} {
		if !server.AtLeast(older[0], older[1]) {
			t.Errorf("8.4 is not at least %v", older)
		}
	}
	for _, newer := range [][2]int{{8, 5}, {9, 0}} {
		if server.AtLeast(newer[0], newer[1]) {
			t.Errorf("8.4 is at least %v", newer)
		}
	}
}

func TestBind(t *testing.T) {
	cases := []struct{ name, query, want string }{
		{"values", "SELECT * FROM t WHERE a = ? AND b IN (?, ?)", "SELECT * FROM t WHERE a = $1 AND b IN ($2, $3)"},
		{"string", "SELECT 'a?''?' WHERE a = ?", "SELECT 'a?''?' WHERE a = $1"},
		{"escape string", `SELECT E'\'?' WHERE a = ?`, `SELECT E'\'?' WHERE a = $1`},
		{"backslash in a plain string", `SELECT '\' WHERE a = ?`, `SELECT '\' WHERE a = $1`},
		{"identifier", `SELECT "a?" WHERE a = ?`, `SELECT "a?" WHERE a = $1`},
		{"line comment", "SELECT 1 -- why?\nWHERE a = ?", "SELECT 1 -- why?\nWHERE a = $1"},
		{"nested comment", "SELECT /* ? /* ? */ ? */ ?", "SELECT /* ? /* ? */ ? */ $1"},
		{"dollar string", "SELECT $x$ ? $$ ? $x$, ?", "SELECT $x$ ? $$ ? $x$, $1"},
		{"jsonb operator", "SELECT data ?? 'a' WHERE b = ?", "SELECT data ? 'a' WHERE b = $1"},
		{"non-ASCII text", "SELECT 'Їжак?' WHERE a = ?", "SELECT 'Їжак?' WHERE a = $1"},
		{"nothing to bind", "SELECT 1", "SELECT 1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := PostgreSQL.Bind(tc.query); got != tc.want {
				t.Errorf("PostgreSQL: got %s, want %s", got, tc.want)
			}
			for _, engine := range []Engine{MySQL, MariaDB} {
				if got := engine.Bind(tc.query); got != tc.query {
					t.Errorf("%s changed the query to %s", engine, got)
				}
			}
		})
	}
}

func TestSplitStatements(t *testing.T) {
	cases := []struct {
		name    string
		engines []Engine
		script  string
		want    []string
	}{
		{"plain", All(), "CREATE TABLE a (b INT);\n\n INSERT INTO a VALUES (1) ;", []string{"CREATE TABLE a (b INT)", "INSERT INTO a VALUES (1)"}},
		{"last semicolon missing", All(), "SELECT 1; SELECT 2", []string{"SELECT 1", "SELECT 2"}},
		{"comments only", All(), "-- a; b\n/* c; d */\n;;", nil},
		{"comments around", All(), "-- head;\nSELECT 1 -- mid;\n, 2; -- tail;", []string{"SELECT 1 -- mid;\n, 2"}},
		{"quotes", All(), `SELECT 'a;''b;', 1; SELECT "c;d"`, []string{`SELECT 'a;''b;', 1`, `SELECT "c;d"`}},
		{"backslash", []Engine{MySQL, MariaDB}, `SELECT 'a\';b'; SELECT 2`, []string{`SELECT 'a\';b'`, "SELECT 2"}},
		{"backslash", []Engine{PostgreSQL}, `SELECT 'a\'; SELECT 2`, []string{`SELECT 'a\'`, "SELECT 2"}},
		{"backtick", []Engine{MySQL, MariaDB}, "SELECT `a;b`; SELECT 2", []string{"SELECT `a;b`", "SELECT 2"}},
		{"hash comment", []Engine{MySQL, MariaDB}, "# one; two\nSELECT 1", []string{"SELECT 1"}},
		{"minus minus", []Engine{MySQL, MariaDB}, "SELECT 5--2; SELECT 2", []string{"SELECT 5--2", "SELECT 2"}},
		{"executable comment", []Engine{MySQL, MariaDB}, "/*! SET a = 1 */; SELECT 1", []string{"/*! SET a = 1 */", "SELECT 1"}},
		{"function body", []Engine{PostgreSQL}, "CREATE FUNCTION f() AS $$ a; b; $$; SELECT $1", []string{"CREATE FUNCTION f() AS $$ a; b; $$", "SELECT $1"}},
	}
	for _, tc := range cases {
		for _, engine := range tc.engines {
			t.Run(tc.name+"/"+string(engine), func(t *testing.T) {
				got, err := engine.SplitStatements(tc.script)
				if err != nil || !slices.Equal(got, tc.want) {
					t.Errorf("got %q, %v; want %q", got, err, tc.want)
				}
			})
		}
	}
	for _, script := range []string{"SELECT 1;\nSELECT 'open", "SELECT 1;\n/* open"} {
		_, err := PostgreSQL.SplitStatements(script)
		if err == nil || err.Error()[:7] != "line 2:" {
			t.Errorf("SplitStatements(%q) error = %v, want one on line 2", script, err)
		}
	}
}

// The driver error types, reduced to what ErrorCodes looks at.
type postgresError struct{ code string }

func (e *postgresError) Error() string    { return "ERROR " + e.code }
func (e *postgresError) SQLState() string { return e.code }

type mysqlError struct {
	Number   uint16
	SQLState [5]byte
}

func (e *mysqlError) Error() string { return fmt.Sprint("Error ", e.Number) }

func TestErrorClasses(t *testing.T) {
	const (
		conflict = 1 << iota
		unique
		lockTimeout
	)
	cases := []struct {
		name    string
		err     error
		classes int
	}{
		{"none", nil, 0},
		{"other", errors.New("broken"), 0},
		{"serialization failure", &postgresError{"40001"}, conflict},
		{"PostgreSQL deadlock", &postgresError{"40P01"}, conflict},
		{"PostgreSQL unique", &postgresError{"23505"}, unique},
		{"PostgreSQL lock wait", &postgresError{"55P03"}, lockTimeout},
		{"PostgreSQL syntax", &postgresError{"42601"}, 0},
		{"MySQL deadlock", &mysqlError{Number: 1213}, conflict},
		{"MariaDB changed row", &mysqlError{Number: 1020}, conflict},
		{"MySQL unique", &mysqlError{Number: 1062}, unique},
		{"MySQL lock wait", &mysqlError{Number: 1205}, lockTimeout},
		{"wrapped", fmt.Errorf("save: %w", &mysqlError{Number: 1213}), conflict},
		{"joined", errors.Join(errors.New("rollback"), &postgresError{"40001"}), conflict},
	}
	for _, tc := range cases {
		classes := 0
		for class, is := range map[int]func(error) bool{conflict: IsConflict, unique: IsUniqueViolation, lockTimeout: IsLockTimeout} {
			if is(tc.err) {
				classes |= class
			}
		}
		if classes != tc.classes {
			t.Errorf("%s: classes %b, want %b", tc.name, classes, tc.classes)
		}
	}
}

func TestRetryConflicts(t *testing.T) {
	conflict := &mysqlError{Number: 1213}
	t.Run("until success", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			attempts := 0
			err := RetryConflicts(t.Context(), func(context.Context) error {
				if attempts++; attempts < 4 {
					return conflict
				}
				return nil
			})
			if err != nil || attempts != 4 {
				t.Errorf("%d attempts, error %v", attempts, err)
			}
		})
	})
	t.Run("gives up", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			attempts, start := 0, time.Now()
			err := RetryConflicts(t.Context(), func(context.Context) error { attempts++; return conflict })
			if !errors.Is(err, conflict) || attempts != MaxConflictRetries+1 {
				t.Errorf("%d attempts, error %v", attempts, err)
			}
			if waited := time.Since(start); waited > MaxConflictRetries*(maxRetryDelay+time.Millisecond) {
				t.Errorf("waited %s", waited)
			}
		})
	})
	t.Run("other errors are final", func(t *testing.T) {
		attempts, broken := 0, errors.New("broken")
		err := RetryConflicts(t.Context(), func(context.Context) error { attempts++; return broken })
		if !errors.Is(err, broken) || attempts != 1 {
			t.Errorf("%d attempts, error %v", attempts, err)
		}
	})
	t.Run("stops with the context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		attempts := 0
		err := RetryConflicts(ctx, func(context.Context) error { attempts++; cancel(); return conflict })
		if !errors.Is(err, context.Canceled) || !errors.Is(err, conflict) || attempts != 1 {
			t.Errorf("%d attempts, error %v", attempts, err)
		}
	})
}
