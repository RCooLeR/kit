package sqlmigrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// States of a journal row. PostgreSQL only ever shows stateApplied: the others are never
// committed there.
const (
	stateApplying  = "applying"
	stateApplied   = "applied"
	stateReverting = "reverting"
)

// entry is one journal row.
type entry struct {
	Migration
	state string
	// done counts the finished statements of the file that state points to, and checksum
	// identifies them.
	done     int
	checksum string
	// The schema change that was announced last: the table, the checksum of the statement and of
	// the table's definition before it. All empty when there is none.
	table, statement, before string
}

// queryer is the part of *sql.Conn and *sql.Tx the journal needs.
type queryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (r *Runner) createJournal(ctx context.Context, conn *sql.Conn) error {
	instant := "TIMESTAMP(0)"
	if r.engine.MySQLFamily() {
		instant = "DATETIME"
	}
	_, err := conn.ExecContext(ctx, `CREATE TABLE `+r.table+` (
		version BIGINT NOT NULL PRIMARY KEY,
		name VARCHAR(255) NOT NULL,
		state VARCHAR(16) NOT NULL,
		statements_done INT NOT NULL,
		checksum VARCHAR(64) NOT NULL,
		changing_table VARCHAR(255) NOT NULL,
		changing_statement VARCHAR(64) NOT NULL,
		table_before VARCHAR(64) NOT NULL,
		changed_at `+instant+` NOT NULL
	)`+r.engine.TableOptions())
	if err != nil {
		return fmt.Errorf("create migration journal: %w", err)
	}
	return nil
}

// history returns the journal ordered by version after checking it against the migration files.
// It is nil when the journal table does not exist. Entry i always belongs to migration i, and
// only the last one can be unfinished.
func (r *Runner) history(ctx context.Context, conn *sql.Conn) ([]entry, error) {
	exists, err := r.tableExists(ctx, conn, r.table)
	if err != nil || !exists {
		return nil, err
	}
	//nolint:gosec // G202: New restricts the journal identifier to tableName.
	rows, err := conn.QueryContext(ctx, `SELECT version, name, state, statements_done, checksum,
		changing_table, changing_statement, table_before FROM `+r.table+` ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("read migration journal: %w", err)
	}
	defer rows.Close()
	history := []entry{}
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.Version, &e.Name, &e.state, &e.done, &e.checksum,
			&e.table, &e.statement, &e.before); err != nil {
			return nil, fmt.Errorf("read migration journal: %w", err)
		}
		history = append(history, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read migration journal: %w", err)
	}
	return history, r.verify(history)
}

func (r *Runner) verify(history []entry) error {
	if len(history) == 0 {
		return nil
	}
	latest := r.migrations[len(r.migrations)-1]
	if newest := history[len(history)-1]; newest.Version > latest.Version {
		return fmt.Errorf("%w: it has migration %s and this build ends at %s", ErrNewerSchema, newest, latest)
	}
	for i, e := range history {
		// The newest applied version exists here, so there are at least as many files as rows
		// unless a file is missing.
		if i >= len(r.migrations) || r.migrations[i].Version > e.Version {
			return fmt.Errorf("%w: migration %s is applied but has no file", ErrHistoryMismatch, e)
		}
		m := r.migrations[i]
		if m.Version < e.Version {
			return fmt.Errorf("%w: migration %s was added below %s, which is applied", ErrHistoryMismatch, m, e)
		}
		if e.state != stateApplied && i < len(history)-1 {
			return fmt.Errorf("%w: migration %s is unfinished but %s is applied", ErrHistoryMismatch, e, history[i+1])
		}
		statements := m.up
		if e.state == stateReverting {
			if !m.hasDown {
				return fmt.Errorf("%w: migration %s is partly reverted but has no down file", ErrHistoryMismatch, e)
			}
			statements = m.down
		}
		complete := e.state != stateApplied || e.done == len(statements)
		if !complete || e.done > len(statements) || e.checksum != checksum(statements[:e.done]) {
			return fmt.Errorf("%w: the file of migration %s changed after it ran", ErrHistoryMismatch, e)
		}
	}
	return nil
}

func (r *Runner) tableExists(ctx context.Context, conn queryer, table string) (bool, error) {
	schema := "CURRENT_SCHEMA()"
	if r.engine.MySQLFamily() {
		schema = "DATABASE()"
	}
	var count int
	err := conn.QueryRowContext(ctx, r.engine.Bind(`SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = `+schema+` AND table_name = ?`), table).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("look up table %s: %w", table, err)
	}
	return count > 0, nil
}

// save writes the journal row of e, replacing the one of the same version.
func (r *Runner) save(ctx context.Context, db queryer, e entry) error {
	insert := "INSERT"
	if r.engine.MySQLFamily() {
		insert = "REPLACE"
	}
	_, err := db.ExecContext(ctx, r.engine.Bind(insert+` INTO `+r.table+` (version, name, state,
		statements_done, checksum, changing_table, changing_statement, table_before, changed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		e.Version, e.Name, e.state, e.done, e.checksum, e.table, e.statement, e.before, r.now().UTC())
	if err != nil {
		return fmt.Errorf("write migration journal: %w", err)
	}
	return nil
}

func (r *Runner) remove(ctx context.Context, db queryer, m Migration) error {
	if _, err := db.ExecContext(ctx, r.engine.Bind(`DELETE FROM `+r.table+` WHERE version = ?`), m.Version); err != nil {
		return fmt.Errorf("write migration journal: %w", err)
	}
	return nil
}

// autoIncrement is the only part of a table definition that changes when rows are written.
var autoIncrement = regexp.MustCompile(` AUTO_INCREMENT=[0-9]+`)

// definition returns a checksum of a MySQL-family table with its columns, indexes and
// constraints. A missing table has one too.
func (r *Runner) definition(ctx context.Context, conn *sql.Conn, table string) (string, error) {
	var name, text string
	exists, err := r.tableExists(ctx, conn, table)
	if err != nil {
		return "", err
	}
	if exists {
		quoted := "`" + strings.ReplaceAll(table, "`", "``") + "`"
		if err := conn.QueryRowContext(ctx, "SHOW CREATE TABLE "+quoted).Scan(&name, &text); err != nil {
			return "", fmt.Errorf("read definition of table %s: %w", table, err)
		}
	}
	sum := sha256.Sum256([]byte(autoIncrement.ReplaceAllString(text, "")))
	return hex.EncodeToString(sum[:]), nil
}
