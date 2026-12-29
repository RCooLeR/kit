package sqlmigrate

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/RCooLeR/kit/sqlengine"
)

// files builds a migration directory from alternating names and contents.
func files(namesAndContents ...string) fs.FS {
	dir := fstest.MapFS{}
	for i := 0; i < len(namesAndContents); i += 2 {
		dir[namesAndContents[i]] = &fstest.MapFile{Data: []byte(namesAndContents[i+1])}
	}
	return dir
}

func TestLoadMigrations(t *testing.T) {
	dir := files(
		"000010_second.up.sql", "INSERT INTO a VALUES (1);\r\nINSERT INTO a VALUES (2);\r\n",
		"000002_first.up.sql", "CREATE TABLE a (b INT)",
		"000002_first.down.sql", "DROP TABLE a",
		"README.md", "not a migration",
	)
	for _, engine := range sqlengine.All() {
		migrations, err := loadMigrations(engine, dir)
		if err != nil {
			t.Fatalf("%s: %v", engine, err)
		}
		if len(migrations) != 2 || migrations[0].String() != "000002_first" || migrations[1].String() != "000010_second" {
			t.Fatalf("%s: loaded %v", engine, migrations)
		}
		if !migrations[0].hasDown || migrations[1].hasDown || len(migrations[1].up) != 2 {
			t.Errorf("%s: loaded %+v", engine, migrations)
		}
	}
}

func TestLoadMigrationsRefuses(t *testing.T) {
	cases := []struct {
		name string
		dir  fs.FS
		want string
	}{
		{"nothing", files(), "no migration files"},
		{"no directory", nil, "no migration files"},
		{"bad name", files("1-create.up.sql", "SELECT 1"), "the name must look like"},
		{"version zero", files("0_a.up.sql", "DELETE FROM a"), "versions start at 1"},
		{"down only", files("1_a.down.sql", "DELETE FROM a"), "no up statements"},
		{"comments only", files("1_a.up.sql", "-- later"), "no up statements"},
		{"two names", files("1_a.up.sql", "DELETE FROM a", "1_b.down.sql", "DELETE FROM a"), "used twice"},
		{"two spellings", files("1_a.up.sql", "DELETE FROM a", "01_a.up.sql", "DELETE FROM a"), "used twice"},
		{"open quote", files("1_a.up.sql", "DELETE FROM a WHERE b = 'x"), "unterminated"},
	}
	for _, tc := range cases {
		for _, engine := range sqlengine.All() {
			if _, err := loadMigrations(engine, tc.dir); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s on %s: error %v, want %q", tc.name, engine, err, tc.want)
			}
		}
	}
	if _, err := loadMigrations(sqlengine.PostgreSQL, files("1_a.up.sql", "BEGIN; DELETE FROM a; COMMIT")); err == nil {
		t.Error("a PostgreSQL file could end the transaction of its migration")
	}
}

func TestChangedTable(t *testing.T) {
	cases := []struct{ statement, want string }{
		{"INSERT INTO a VALUES (1)", ""},
		{"with x as (select 1) delete from a", ""},
		{"CREATE TABLE a (b INT)", "a"},
		{"create table if not exists `odd name` (b INT)", "odd name"},
		{"CREATE UNIQUE INDEX i ON a (b)", "a"},
		{"CREATE INDEX i USING BTREE ON a (b)", "a"},
		{"ALTER TABLE a\n\tADD COLUMN c INT, ADD COLUMN d INT", "a"},
		{"ALTER TABLE IF EXISTS a ADD COLUMN c INT", "a"},
		{"alter table if exists `odd name` add column c int", "odd name"},
		{"ALTER TABLE `if` ADD COLUMN c INT", "if"},
		{"DROP TABLE IF EXISTS a", "a"},
		{"DROP INDEX i ON `a`", "a"},
		{"RENAME TABLE a TO b", "a"},
		{"TRUNCATE a", "a"},
		{"TRUNCATE TABLE a", "a"},
	}
	for _, tc := range cases {
		if got, err := changedTable(tc.statement); err != nil || got != tc.want {
			t.Errorf("changedTable(%q) = %q, %v; want %q", tc.statement, got, err, tc.want)
		}
	}
	for _, statement := range []string{
		"DROP TABLE a, b", "RENAME TABLE a TO b, c TO d", "CREATE TABLE other.a (b INT)", "ALTER TABLE `other`.`a` ADD c INT",
		"ALTER TABLE IF EXISTS other.a ADD c INT", "ALTER TABLE IF EXISTS",
		"SET SESSION sql_mode = ''", "CREATE TEMPORARY TABLE a (b INT)", "CREATE VIEW v AS SELECT 1", "SELECT 1",
		"CREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW SET NEW.b = 1", "COMMIT", "/*! CREATE TABLE a (b INT) */", "CREATE TABLE",
	} {
		if table, err := changedTable(statement); err == nil {
			t.Errorf("changedTable(%q) = %q, want an error", statement, table)
		}
	}
}

func TestNewRefusesInvalidConfig(t *testing.T) {
	valid := Config{Engine: sqlengine.MySQL, Migrations: files("1_a.up.sql", "DELETE FROM a")}
	if _, err := New(nil, valid); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Config){
		"engine":            func(c *Config) { c.Engine = "sqlite" },
		"journal table":     func(c *Config) { c.Table = "a b" },
		"statement timeout": func(c *Config) { c.StatementTimeout = -time.Second },
		"lock timeout":      func(c *Config) { c.LockTimeout = -time.Second },
	}
	for name, spoil := range cases {
		config := valid
		spoil(&config)
		if _, err := New(nil, config); err == nil {
			t.Errorf("an invalid %s was accepted", name)
		}
	}
}
