package backup

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/RCooLeR/kit/sqlengine"
)

var (
	// ErrNotEmpty means that a database has tables already. Nothing is ever loaded over something else.
	ErrNotEmpty = errors.New("the database is not empty")
	// ErrOtherEngine means that a copy comes from another kind of database. A dump fits only its own.
	ErrOtherEngine = errors.New("the copy comes from another kind of database")
	// ErrOtherSchema means that the tables of a copy were in a schema with another name.
	ErrOtherSchema = errors.New("the tables of the copy belong into a schema with another name")
	// ErrCutOff means that a tool said that all was well, and has not written all of it.
	ErrCutOff = errors.New("the end of the dump is missing")
)

// partName is what the dump is called in an archive. The one of PostgreSQL is for pg_restore, the others are SQL.
func partName(engine sqlengine.Engine) string {
	if engine == sqlengine.PostgreSQL {
		return "database.dump.gz"
	}
	return "database.sql.gz"
}

// currentSchema returns the schema in which a connection of the program finds its tables.
func currentSchema(ctx context.Context, db sqlengine.RowQueryer) (string, error) {
	var name sql.NullString
	if err := db.QueryRowContext(ctx, "SELECT CURRENT_SCHEMA()").Scan(&name); err != nil {
		return "", fmt.Errorf("read the current schema: %w", err)
	}
	if !name.Valid {
		return "", errors.New("the connection has no current schema")
	}
	return name.String, nil
}

// dump writes the tables as they are at one moment, and what the tool calls itself. The error can be a *Problem or a
// *ToolError.
func (d Database) dump(ctx context.Context, db querier, server sqlengine.Server, schema string, to io.Writer) (version string, err error) {
	name := dumpTool(d.Engine)
	path, version, err := d.tool(ctx, name, server)
	if err != nil {
		return "", err
	}
	connection, err := d.connection()
	if err != nil {
		return "", err
	}
	apart, err := d.apart(ctx, db)
	if err != nil {
		return "", err
	}
	run := invocation{path: path, name: name, connection: connection}
	switch d.Engine {
	case sqlengine.PostgreSQL:
		run.arguments = []string{"--format=custom", "--compress=0", "--no-password", "--no-owner", "--no-privileges", "--no-tablespaces",
			// Somebody who holds a table for longer than that is not going to let go soon.
			"--lock-wait-timeout=60000", "--schema=" + schemaPattern(schema)}
		for _, table := range apart {
			run.arguments = append(run.arguments, "--exclude-table="+schemaPattern(schema)+"."+schemaPattern(table))
		}
	case sqlengine.MySQL:
		run.arguments = append([]string{"--defaults-file=" + inheritedSecret, "--no-login-paths"}, mysqlDump...)
		// Statistics belong to a server, and the login may not read those of all.
		run.arguments = append(run.arguments, "--set-gtid-purged=OFF", "--skip-column-statistics")
	case sqlengine.MariaDB:
		run.arguments = append([]string{"--defaults-file=" + inheritedSecret}, mysqlDump...)
	}
	if d.Engine.MySQLFamily() {
		for _, table := range apart {
			run.arguments = append(run.arguments, "--ignore-table="+connection.database+"."+table)
		}
		run.arguments = append(run.arguments, "--", connection.database)
	}
	ends := &endsOf{to: to}
	if err := run.run(ctx, nil, ends); err != nil {
		return "", err
	}
	if whole := bytes.HasPrefix(ends.first, []byte("PGDMP")); d.Engine == sqlengine.PostgreSQL && !whole {
		return "", ErrCutOff
	}
	if d.Engine.MySQLFamily() && !bytes.Contains(ends.last, []byte("-- Dump completed")) {
		return "", ErrCutOff
	}
	return version, nil
}

// mysqlDump are the options that the tools of MySQL and MariaDB have in common. In one transaction all tables are read as
// they were at its beginning, and nobody has to wait. Bytes that are no text are written as digits.
var mysqlDump = []string{"--single-transaction", "--quick", "--skip-lock-tables", "--hex-blob",
	"--no-tablespaces", "--no-autocommit", "--skip-add-drop-table", "--skip-add-locks",
	"--default-character-set=utf8mb4", "--max-allowed-packet=1G", "--tz-utc", "--comments"}

// schemaPattern quotes the name of a schema for pg_dump, which takes it for a pattern otherwise.
func schemaPattern(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

// endsOf keeps the first and the last bytes of what passes through.
type endsOf struct {
	to          io.Writer
	first, last []byte
}

func (e *endsOf) Write(data []byte) (int, error) {
	const kept = 256
	if room := kept - len(e.first); room > 0 {
		e.first = append(e.first, data[:min(room, len(data))]...)
	}
	e.last = append(e.last, data[max(0, len(data)-kept):]...)
	if more := len(e.last) - kept; more > 0 {
		e.last = append(e.last[:0], e.last[more:]...)
	}
	return e.to.Write(data)
}

// querier is a pool or a connection.
type querier interface {
	QueryContext(ctx context.Context, query string, arguments ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, arguments ...any) *sql.Row
}

// relation is a table, or something else that has the name of one.
type relation struct{ kind, name string }

// The kinds of relations, by the words that take one away.
const (
	aTable        = "TABLE"
	aView         = "VIEW"
	aMaterialized = "MATERIALIZED VIEW"
	aForeign      = "FOREIGN TABLE"
	aSequence     = "SEQUENCE"
)

// relations returns everything that stands where the program finds its tables, those apart too. Sequences that belong to a
// column go with its table and are left out.
func (d Database) relations(ctx context.Context, db querier) ([]relation, error) {
	query := `SELECT CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW'
			WHEN 'f' THEN 'FOREIGN TABLE' WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END, c.relname
		FROM pg_class c WHERE c.relnamespace = CURRENT_SCHEMA()::regnamespace
			AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') AND NOT c.relispartition
		AND NOT EXISTS (SELECT 1 FROM pg_depend o WHERE o.classid = 'pg_class'::regclass
			AND o.objid = c.oid AND c.relkind = 'S' AND o.deptype IN ('a', 'i')) ORDER BY 2`
	if d.Engine.MySQLFamily() {
		query = "SELECT CASE WHEN table_type LIKE '%VIEW' THEN 'VIEW' WHEN table_type = 'SEQUENCE' THEN 'SEQUENCE' " +
			"ELSE 'TABLE' END, table_name " +
			"FROM information_schema.tables WHERE table_schema = DATABASE() ORDER BY 2"
	}
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list the tables: %w", err)
	}
	defer rows.Close()
	var list []relation
	for rows.Next() {
		var one relation
		if err := rows.Scan(&one.kind, &one.name); err != nil {
			return nil, err
		}
		list = append(list, one)
	}
	return list, rows.Err()
}

func (d Database) isApart(name string) bool { return d.Apart != "" && strings.HasPrefix(name, d.Apart) }

// apart returns the names of the tables that belong to no copy.
func (d Database) apart(ctx context.Context, db querier) ([]string, error) {
	if d.Apart == "" {
		return nil, nil
	}
	all, err := d.relations(ctx, db)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, one := range all {
		if d.isApart(one.name) {
			names = append(names, one.name)
		}
	}
	return names, nil
}

// IsEmpty reports whether there is no table, view or sequence where the program would find its own, besides those apart.
func (d Database) IsEmpty(ctx context.Context, db querier) (bool, error) {
	all, err := d.relations(ctx, db)
	if err != nil {
		return false, err
	}
	return !slices.ContainsFunc(all, func(one relation) bool { return !d.isApart(one.name) }), nil
}

// Strange returns what stands beside the tables and would be in the way of a copy, because Clear does not take it away:
// functions and types on PostgreSQL that somebody has made, and that no extension brings. A copy has them too, and the tool
// that loads one refuses to make them again.
func (d Database) Strange(ctx context.Context, db querier) ([]string, error) {
	if d.Engine.MySQLFamily() {
		return nil, nil // the tools leave them out of a copy, and they do not stand in the way
	}
	rows, err := db.QueryContext(ctx, `SELECT p.proname FROM pg_proc p WHERE p.pronamespace = CURRENT_SCHEMA()::regnamespace
			AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = 'pg_proc'::regclass
			AND e.objid = p.oid AND e.deptype = 'e')
		UNION SELECT t.typname FROM pg_type t WHERE t.typnamespace = CURRENT_SCHEMA()::regnamespace
			AND t.typrelid = 0 AND t.typelem = 0 AND t.typtype IN ('d', 'e', 'r')
			AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = 'pg_type'::regclass
			AND e.objid = t.oid AND e.deptype = 'e')
		UNION SELECT c.relname FROM pg_class c WHERE c.relnamespace = CURRENT_SCHEMA()::regnamespace
			AND c.relkind = 'c'
			AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = 'pg_class'::regclass
			AND e.objid = c.oid AND e.deptype = 'e')
		ORDER BY 1`)
	if err != nil {
		return nil, fmt.Errorf("look for what is beside the tables: %w", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// ErrInUse means that somebody else holds a table, so that it cannot go. Everything is as it was.
var ErrInUse = errors.New("another program holds a table of the database")

// clearPatience is how long Clear waits for somebody who holds a table.
const clearPatience = 30 * time.Second

// PostgreSQL locks the indexes, constraints and defaults of every dropped table until commit. All databases on the
// server share the space for these locks, so each group gets its own transaction.
const dropBatch = 20

// Clear drops all tables, views and sequences but those apart. conn is changed by it, so close it afterwards. After ErrInUse
// nothing is gone. Any other error can leave part of the tables. Clear can be called again.
func (d Database) Clear(ctx context.Context, conn *sql.Conn) error {
	seconds := strconv.Itoa(int(clearPatience.Seconds()))
	//nolint:gosec // G202: the timeout is a decimal integer from a constant duration.
	setting := "SET lock_timeout = '" + seconds + "s'"
	if d.Engine.MySQLFamily() {
		setting = "SET SESSION lock_wait_timeout = " + seconds + ", foreign_key_checks = 0"
	}
	if _, err := conn.ExecContext(ctx, setting); err != nil {
		return fmt.Errorf("prepare to drop the tables: %w", err)
	}
	all, err := d.relations(ctx, conn)
	if err != nil {
		return err
	}
	groups := make(map[string][]string)
	quote := map[bool]string{true: "`", false: `"`}[d.Engine.MySQLFamily()]
	for _, one := range all {
		if !d.isApart(one.name) {
			groups[one.kind] = append(groups[one.kind], quote+strings.ReplaceAll(one.name, quote, quote+quote)+quote)
		}
	}
	if d.Engine == sqlengine.PostgreSQL && len(groups[aTable]) > 0 {
		if err := checkTableLocks(ctx, conn, groups[aTable]); err != nil {
			return err
		}
	}
	// Views come first, because they need the tables. Only a refusal before the first drop can let everybody in again.
	dropped := false
	for _, kind := range []string{aMaterialized, aView, aForeign, aTable, aSequence} {
		names := groups[kind]
		if len(names) == 0 {
			continue
		}
		size, prefix, suffix := len(names), "DROP "+kind+" ", ""
		if d.Engine == sqlengine.PostgreSQL {
			size, suffix = dropBatch, " CASCADE"
			// A view of a view can have gone with an earlier group.
			prefix += "IF EXISTS "
		}
		for batch := range slices.Chunk(names, size) {
			//nolint:gosec // G202: the kind is fixed and database identifiers are quoted above.
			statement := prefix + strings.Join(batch, ", ") + suffix
			if _, err := conn.ExecContext(ctx, statement); !dropped && sqlengine.IsLockTimeout(err) {
				return fmt.Errorf("%w: %w", ErrInUse, err)
			} else if err != nil {
				return fmt.Errorf("drop the tables: %w", err)
			}
			dropped = true
		}
	}
	return nil
}

// checkTableLocks tries all tables before anything goes, without locking their indexes too. An outside program can
// still take a lock afterwards. In that case a later batch can fail and the caller has to recover.
func checkTableLocks(ctx context.Context, conn *sql.Conn, tables []string) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("check table locks: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // after a commit there is nothing to roll back
	if _, err := tx.ExecContext(ctx, "LOCK TABLE "+strings.Join(tables, ", ")+" IN ACCESS EXCLUSIVE MODE"); sqlengine.IsLockTimeout(err) {
		return fmt.Errorf("%w: %w", ErrInUse, err)
	} else if err != nil {
		return fmt.Errorf("check table locks: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("check table locks: %w", err)
	}
	return nil
}

// loading is what the session of a tool that loads a copy can be recognised by.
const loading = "backup load"

// loadingLock is the name of the lock that the tool of MySQL or MariaDB takes first.
const loadingLock = "CONCAT('" + loading + " ', LEFT(SHA2(DATABASE(), 256), 24))"

// endEarlier ends a tool that still loads a copy because the program that had started it was killed. It reads what is left in
// its pipe, and would go on writing to tables that somebody else is about to make.
func (d Database) endEarlier(ctx context.Context, db *sql.DB) error {
	find := "SELECT COALESCE(MIN(pid), 0) FROM pg_stat_activity WHERE datname = CURRENT_DATABASE() " +
		"AND application_name = '" + loading + "' AND pid <> pg_backend_pid()"
	if d.Engine.MySQLFamily() {
		find = "SELECT COALESCE(IS_USED_LOCK(" + loadingLock + "), 0)"
	}
	for deadline := time.Now().Add(clearPatience); ; {
		var id int64
		if err := db.QueryRowContext(ctx, find).Scan(&id); err != nil {
			return fmt.Errorf("look for a tool that is still at work: %w", err)
		}
		if id == 0 {
			return nil
		}
		//nolint:gosec // G202: the backend ID is a decimal int64 read from the server.
		statement := "SELECT pg_terminate_backend(" + strconv.FormatInt(id, 10) + ")"
		if d.Engine.MySQLFamily() {
			statement = "KILL " + strconv.FormatInt(id, 10)
		}
		// It can have ended by itself just now, which the next look shows.
		if _, err := db.ExecContext(ctx, statement); err != nil && time.Now().After(deadline) {
			return fmt.Errorf("end a tool that is still at work: %w", err)
		}
		pause := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			pause.Stop()
			return context.Cause(ctx)
		case <-pause.C:
		}
	}
}

// Load loads the database of a copy into an empty one, which db is connected to. Check the copy before: when it turns out
// to be damaged on the way, or the tool fails, some tables may already be there. Clear before trying again.
// done, which can be nil, is told how many bytes of the dump
// the tool has taken, of a.Database.Unpacked.
//
// The error can be ErrNotEmpty, ErrOtherEngine, ErrOtherSchema, a *Problem or a *ToolError.
func (d Database) Load(ctx context.Context, db *sql.DB, a *Archive, done func(bytes int64)) error {
	if a.Engine != d.Engine {
		return ErrOtherEngine
	}
	server, err := sqlengine.Detect(ctx, db)
	if err != nil {
		return err
	}
	if d.Engine == sqlengine.PostgreSQL {
		schema, err := currentSchema(ctx, db)
		if err != nil {
			return err
		}
		if schema != a.Schema {
			return fmt.Errorf("%w: %q", ErrOtherSchema, a.Schema)
		}
	}
	name := loadTool(d.Engine)
	path, _, err := d.tool(ctx, name, server)
	if err != nil {
		return err
	}
	connection, err := d.connection()
	if err != nil {
		return err
	}
	if err := d.endEarlier(ctx, db); err != nil {
		return err
	}
	if empty, err := d.IsEmpty(ctx, db); err != nil {
		return err
	} else if !empty {
		return ErrNotEmpty
	}
	content, err := a.Dump()
	if err != nil {
		return err
	}
	defer content.Close()
	run := invocation{path: path, name: name, connection: connection, hidesData: true, stall: loadStallLimit}
	switch d.Engine {
	case sqlengine.PostgreSQL:
		// Where to go is in the environment. The option only says that it is a database and not a file.
		// Since PostgreSQL 17 the tool can commit every few objects, releasing their locks along the way.
		run.arguments = []string{"--format=custom", "--dbname=application_name='" + loading + "'", "--no-password",
			"--transaction-size=20", "--exit-on-error", "--no-owner", "--no-privileges",
			"--no-tablespaces", "--schema=" + a.Schema}
	case sqlengine.MySQL:
		run.arguments = append([]string{"--defaults-file=" + inheritedSecret, "--no-login-paths"}, mysqlLoad(connection.database)...)
	case sqlengine.MariaDB:
		run.arguments = append([]string{"--defaults-file=" + inheritedSecret}, mysqlLoad(connection.database)...)
	}
	if done == nil {
		done = func(int64) {}
	}
	var from io.Reader = &countingReader{ctx: ctx, from: content, done: done}
	if d.Engine.MySQLFamily() {
		from = io.MultiReader(strings.NewReader("SELECT GET_LOCK("+loadingLock+", 0);\n"), from)
	}
	if err := run.run(ctx, from, io.Discard); err != nil {
		return err
	}
	return analyze(ctx, db, d.Engine)
}

// mysqlLoad are the options for reading SQL. In binary mode the client takes nothing in it for a command of its own, such as
// one that runs a program.
func mysqlLoad(database string) []string {
	return []string{"--batch", "--binary-mode", "--local-infile=0", "--default-character-set=utf8mb4",
		"--max-allowed-packet=1G", "--database=" + database}
}

// analyze lets the server count what has come in. Until then it can choose a very slow way to answer a question.
func analyze(ctx context.Context, db *sql.DB, engine sqlengine.Engine) error {
	if !engine.MySQLFamily() {
		if _, err := db.ExecContext(ctx, "ANALYZE"); err != nil {
			return fmt.Errorf("count what was loaded: %w", err)
		}
		return nil
	}
	rows, err := db.QueryContext(ctx,
		"SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'")
	if err != nil {
		return fmt.Errorf("list the loaded tables: %w", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		names = append(names, name)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("list the loaded tables: %w", err)
	}
	for _, name := range names {
		result, err := db.QueryContext(ctx, "ANALYZE TABLE `"+strings.ReplaceAll(name, "`", "``")+"`")
		if err != nil {
			return fmt.Errorf("count what was loaded: %w", err)
		}
		for result.Next() {
		}
		if err := errors.Join(result.Err(), result.Close()); err != nil {
			return fmt.Errorf("count what was loaded: %w", err)
		}
	}
	return nil
}
