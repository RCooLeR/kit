// Package sqlmigrate applies a program's numbered SQL files to PostgreSQL, MySQL and MariaDB, and
// survives being killed at any point of it.
//
// Migrations are files named 000001_create_accounts.up.sql and 000001_create_accounts.down.sql at
// the root of a file system, usually an embedded directory per engine. The down file is optional.
// A journal table in the same database holds one row per migration, with a checksum of what was
// run. An applied file must not change afterwards.
//
// # Interruption
//
// On PostgreSQL a migration and its journal row are one transaction, so an interrupted migration
// leaves nothing behind and the next run starts it again.
//
// MySQL and MariaDB commit every schema change on its own. There the journal keeps the position
// inside the migration, and the next run continues with the first statement that has no effect
// yet. No statement takes effect twice:
//   - A data statement and its journal update are one transaction.
//   - Before a schema change the journal records what is about to run and the definition of the
//     table it changes. A single schema change is atomic on both servers, so the next run compares
//     the definition. If it differs, the statement happened. If it is still the same, the statement
//     did not happen, or left the definition alone (TRUNCATE), and runs again.
//
// This is why every schema change there must name one table and why statements that only affect
// the session are refused.
//
// # Several processes
//
// A lock held by the migrating connection makes others wait. The server frees it when that
// connection ends, and not before a statement left running by a killed process has ended too.
package sqlmigrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"time"

	"github.com/RCooLeR/kit/sqlengine"
)

// Defaults for the fields of Config that are left zero.
const (
	DefaultTable            = "schema_migrations"
	DefaultStatementTimeout = 5 * time.Minute
	DefaultLockTimeout      = 10 * time.Minute
)

var (
	// ErrNewerSchema means the database was migrated by a newer build than this one.
	ErrNewerSchema = errors.New("the database schema is newer than this build")
	// ErrHistoryMismatch means the journal and the migration files disagree: a file changed after
	// it ran, disappeared, or was added below a version that is already applied.
	ErrHistoryMismatch = errors.New("applied migrations do not match this build")
	// ErrNotCurrent means there are migrations to apply or to finish.
	ErrNotCurrent = errors.New("the database schema is not up to date")
	// ErrLocked means another process was still migrating when the lock timeout ran out.
	ErrLocked = errors.New("another process is migrating this database")
	// ErrStatementTimeout means one statement ran longer than allowed and was cancelled.
	ErrStatementTimeout = errors.New("migration statement timed out")
)

// Config describes one set of migrations and how to run it.
type Config struct {
	Engine     sqlengine.Engine
	Migrations fs.FS
	// Table is the journal table: lower case letters, digits and underscores.
	Table string
	// StatementTimeout limits each statement, LockTimeout the wait for another process.
	StatementTimeout time.Duration
	LockTimeout      time.Duration
	// Now dates the journal rows. It defaults to time.Now.
	Now func() time.Time
	// OnCheckpoint runs synchronously between database effects. It can observe progress
	// or inject interruptions in tests. The connection may still be in a transaction.
	OnCheckpoint func()
}

// Migration identifies one migration.
type Migration struct {
	Version int64
	Name    string
}

func (m Migration) String() string { return fmt.Sprintf("%06d_%s", m.Version, m.Name) }

// Status compares a database with the migrations of this build.
type Status struct {
	// Current is the newest version applied in full, 0 when there is none.
	Current int64
	// Latest is the newest version this build has.
	Latest int64
	// Pending lists what Up would apply or finish.
	Pending []Migration
	// Interrupted is set when a migration is partly applied: its process was stopped, a statement
	// failed, or it is still running.
	Interrupted bool
}

// Runner applies one set of migrations to one database. Its methods can be called from several
// goroutines and processes; they take turns.
type Runner struct {
	db               *sql.DB
	engine           sqlengine.Engine
	migrations       []migration
	table            string
	statementTimeout time.Duration
	lockTimeout      time.Duration
	now              func() time.Time

	// checkpoint is called at every point between two effects on the database. Tests stop the
	// process there.
	checkpoint func()
}

var tableName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// New reads and checks all migrations. It does not touch the database. The pool must allow two
// connections at a time: a timed-out statement is cancelled from a second one.
func New(db *sql.DB, config Config) (*Runner, error) {
	engine, err := sqlengine.Parse(string(config.Engine))
	if err != nil {
		return nil, err
	}
	r := &Runner{
		db: db, engine: engine, table: config.Table, now: config.Now, checkpoint: config.OnCheckpoint,
		statementTimeout: config.StatementTimeout, lockTimeout: config.LockTimeout,
	}
	if r.table == "" {
		r.table = DefaultTable
	}
	if r.statementTimeout == 0 {
		r.statementTimeout = DefaultStatementTimeout
	}
	if r.lockTimeout == 0 {
		r.lockTimeout = DefaultLockTimeout
	}
	if r.checkpoint == nil {
		r.checkpoint = func() {}
	}
	if r.now == nil {
		r.now = time.Now
	}
	if !tableName.MatchString(r.table) {
		return nil, fmt.Errorf("invalid journal table name %q", r.table)
	}
	if r.statementTimeout < time.Millisecond || r.lockTimeout < 0 {
		return nil, errors.New("migration timeouts must be positive")
	}
	if r.migrations, err = loadMigrations(engine, config.Migrations); err != nil {
		return nil, err
	}
	return r, nil
}

// Up finishes an interrupted migration, applies every pending one, and returns those it
// completed. After an error, the migrations before the failed one stay applied and calling Up
// again continues. A database that is already current is not an error.
func (r *Runner) Up(ctx context.Context) ([]Migration, error) {
	var completed []Migration
	err := r.locked(ctx, func(conn *sql.Conn) error {
		applied, finished, err := r.prepare(ctx, conn)
		if err != nil {
			return err
		}
		if finished != nil {
			completed = append(completed, *finished)
		}
		for _, m := range r.migrations[applied:] {
			if err := r.run(ctx, conn, m, up, nil); err != nil {
				return err
			}
			completed = append(completed, m.Migration)
		}
		return nil
	})
	return completed, err
}

// DownTo reverts every migration above version, newest first, and returns those it reverted.
// Version 0 reverts all of them. It destroys what they created. An interrupted migration is
// finished before anything is reverted.
func (r *Runner) DownTo(ctx context.Context, version int64) ([]Migration, error) {
	var reverted []Migration
	err := r.locked(ctx, func(conn *sql.Conn) error {
		applied, _, err := r.prepare(ctx, conn)
		if err != nil {
			return err
		}
		for i := applied - 1; i >= 0 && r.migrations[i].Version > version; i-- {
			m := r.migrations[i]
			if !m.hasDown {
				return fmt.Errorf("migration %s cannot be reverted: it has no down file", m)
			}
			if err := r.run(ctx, conn, m, down, nil); err != nil {
				return err
			}
			reverted = append(reverted, m.Migration)
		}
		return nil
	})
	return reverted, err
}

// Latest returns the newest version that this build has.
func (r *Runner) Latest() int64 { return r.migrations[len(r.migrations)-1].Version }

// Status reads the journal without changing anything or waiting for a running migration.
func (r *Runner) Status(ctx context.Context) (Status, error) {
	status := Status{Latest: r.Latest()}
	conn, err := r.db.Conn(ctx)
	if err != nil {
		return status, fmt.Errorf("open migration connection: %w", err)
	}
	defer conn.Close()
	history, err := r.history(ctx, conn)
	if err != nil {
		return status, err
	}
	applied := len(history)
	if applied > 0 && history[applied-1].state != stateApplied {
		status.Interrupted = true
		applied--
	}
	if applied > 0 {
		status.Current = r.migrations[applied-1].Version
	}
	for _, m := range r.migrations[applied:] {
		status.Pending = append(status.Pending, m.Migration)
	}
	return status, nil
}

// Check returns nil when the database is exactly at the newest migration of this build, and
// ErrNotCurrent, ErrNewerSchema or ErrHistoryMismatch when it is not. It changes nothing.
func (r *Runner) Check(ctx context.Context) error {
	status, err := r.Status(ctx)
	switch {
	case err != nil:
		return err
	case status.Interrupted:
		return fmt.Errorf("%w: migration %s is unfinished", ErrNotCurrent, status.Pending[0])
	case len(status.Pending) > 0:
		return fmt.Errorf("%w: it is at version %d and this build needs %d", ErrNotCurrent, status.Current, status.Latest)
	}
	return nil
}

// prepare makes sure there is a journal and brings an interrupted migration to its end, in the
// direction it was going. It returns how many migrations are applied then, and the one that was
// finished upwards, if any.
func (r *Runner) prepare(ctx context.Context, conn *sql.Conn) (int, *Migration, error) {
	history, err := r.history(ctx, conn)
	if err != nil {
		return 0, nil, err
	}
	if history == nil {
		if err := r.createJournal(ctx, conn); err != nil {
			return 0, nil, err
		}
	}
	applied := len(history)
	if applied == 0 || history[applied-1].state == stateApplied {
		return applied, nil, nil
	}
	last, m := history[applied-1], r.migrations[applied-1]
	if last.state == stateReverting {
		return applied - 1, nil, r.run(ctx, conn, m, down, &last)
	}
	if err := r.run(ctx, conn, m, up, &last); err != nil {
		return 0, nil, err
	}
	return applied, &m.Migration, nil
}

// run takes one migration to its end in one direction. from is its journal row when an earlier
// process began it.
func (r *Runner) run(ctx context.Context, conn *sql.Conn, m migration, d direction, from *entry) error {
	var err error
	if r.engine == sqlengine.PostgreSQL {
		err = r.runInTransaction(ctx, conn, m, d)
	} else {
		err = r.runResumable(ctx, conn, m, d, from)
	}
	if err != nil {
		return fmt.Errorf("migration %s (%s): %w", m, d, err)
	}
	return nil
}
