// Package sqlengine holds what differs between PostgreSQL, MySQL and MariaDB when one code base
// writes SQL for all three: which server is on the other end, table options, bind placeholders,
// statement boundaries and which errors mean "run the transaction again".
//
// It uses the standard library only. Drivers, connection settings and the schema belong to the
// packages that use it.
package sqlengine

import "fmt"

// Engine names one supported database engine. The values are the names used in configuration.
type Engine string

// Supported database engines.
const (
	PostgreSQL Engine = "postgres"
	MySQL      Engine = "mysql"
	MariaDB    Engine = "mariadb"
)

// All lists the supported engines in a fixed order.
func All() []Engine { return []Engine{PostgreSQL, MySQL, MariaDB} }

// Parse returns the engine with the given configuration name.
func Parse(name string) (Engine, error) {
	engine := Engine(name)
	switch engine {
	case PostgreSQL, MySQL, MariaDB:
		return engine, nil
	}
	return "", fmt.Errorf("unknown database engine %q: use postgres, mysql or mariadb", name)
}

// MySQLFamily reports whether the engine is MySQL or MariaDB. They share a wire protocol and most
// of their SQL, and neither can roll back a schema change.
func (e Engine) MySQLFamily() bool { return e == MySQL || e == MariaDB }

// TableOptions returns the text that follows the closing parenthesis of a CREATE TABLE. It is
// empty on PostgreSQL. Binary collation makes the MySQL family compare text byte by byte, as
// PostgreSQL does with COLLATE "C"; the dynamic row format keeps wide rows out of the page.
func (e Engine) TableOptions() string {
	if !e.MySQLFamily() {
		return ""
	}
	return " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin ROW_FORMAT=DYNAMIC"
}
