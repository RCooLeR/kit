package dbmigrate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	migrationsTable = "schema_migrations"
	cleanupTimeout  = 5 * time.Second
)

// postgresDriver keeps the pgx5 migration table and advisory lock identity.
// withMigrator owns the PostgreSQL lock through setup, execution and cleanup.
type postgresDriver struct {
	ctx    context.Context
	conn   *pgxpool.Conn
	table  string
	lockID string
}

func prepareDriver(ctx context.Context, conn *pgxpool.Conn) (*postgresDriver, error) {
	var name, schema string
	if err := conn.QueryRow(ctx, "SELECT current_database(), current_schema()").Scan(&name, &schema); err != nil {
		return nil, fmt.Errorf("read migration schema: %w", err)
	}
	lockID, err := database.GenerateAdvisoryLockId(name, schema, migrationsTable)
	if err != nil {
		return nil, fmt.Errorf("identify migration lock: %w", err)
	}
	lockCtx, cancel := context.WithTimeout(ctx, migrate.DefaultLockTimeout)
	defer cancel()
	if _, err := conn.Exec(lockCtx, "SELECT pg_advisory_lock($1::text::bigint)", lockID); err != nil {
		if ctx.Err() != nil {
			err = errors.Join(err, ctx.Err())
		} else if errors.Is(lockCtx.Err(), context.DeadlineExceeded) {
			err = errors.Join(err, migrate.ErrLockTimeout)
		}
		// A cancelled query can leave the lock outcome uncertain. Discard that session.
		return nil, errors.Join(fmt.Errorf("acquire migration lock: %w", err), discardConnection(ctx, conn))
	}
	return &postgresDriver{ctx: ctx, conn: conn, table: pgx.Identifier{schema, migrationsTable}.Sanitize(), lockID: lockID}, nil
}

func (d *postgresDriver) releaseLock() error {
	if d.conn.Conn().IsClosed() {
		return nil // PostgreSQL releases session locks on disconnect.
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(d.ctx), cleanupTimeout)
	defer cancel()
	var unlocked bool
	err := d.conn.QueryRow(ctx, "SELECT pg_advisory_unlock($1::text::bigint)", d.lockID).Scan(&unlocked)
	if err != nil {
		return errors.Join(fmt.Errorf("release migration lock: %w", err), discardConnection(d.ctx, d.conn))
	}
	if !unlocked {
		return errors.New("migration advisory lock is missing")
	}
	return nil
}

func discardConnection(ctx context.Context, conn *pgxpool.Conn) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := conn.Hijack().Close(ctx); err != nil {
		return fmt.Errorf("close migration connection: %w", err)
	}
	return nil
}

func (d *postgresDriver) ensureVersionTable() error {
	var exists bool
	if err := d.conn.QueryRow(d.ctx, "SELECT to_regclass($1) IS NOT NULL", d.table).Scan(&exists); err != nil {
		return fmt.Errorf("find migration version table: %w", err)
	}
	if exists {
		return nil // An existing table can be checked with a read-only role.
	}
	if _, err := d.conn.Exec(d.ctx,
		"CREATE TABLE IF NOT EXISTS "+d.table+" (version bigint NOT NULL PRIMARY KEY, dirty boolean NOT NULL)"); err != nil {
		return fmt.Errorf("create migration version table: %w", err)
	}
	return nil
}

func (d *postgresDriver) Version() (version int, dirty bool, err error) {
	err = d.conn.QueryRow(d.ctx, "SELECT version, dirty FROM "+d.table+" LIMIT 1").Scan(&version, &dirty)
	if errors.Is(err, pgx.ErrNoRows) {
		return database.NilVersion, false, nil
	}
	return version, dirty, err
}

func (d *postgresDriver) SetVersion(version int, dirty bool) error {
	err := pgx.BeginFunc(d.ctx, d.conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(d.ctx, "TRUNCATE "+d.table); err != nil {
			return err
		}
		// A failed rollback of the first migration keeps a dirty nil-version row.
		if version >= 0 || (version == database.NilVersion && dirty) {
			_, err := tx.Exec(d.ctx, "INSERT INTO "+d.table+" (version, dirty) VALUES ($1, $2)", version, dirty)
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("save migration version: %w", err)
	}
	return nil
}

func (d *postgresDriver) Run(migration io.Reader) error {
	statement, err := io.ReadAll(migration)
	if err != nil {
		return fmt.Errorf("read migration: %w", err)
	}
	if strings.TrimSpace(string(statement)) == "" {
		return nil
	}
	if _, err := d.conn.Exec(d.ctx, string(statement)); err != nil {
		return fmt.Errorf("run migration: %w", err)
	}
	return nil
}

// golang-migrate invokes these hooks within the lifetime managed by withMigrator.
func (*postgresDriver) Lock() error   { return nil }
func (*postgresDriver) Unlock() error { return nil }
func (*postgresDriver) Close() error  { return nil }

func (*postgresDriver) Open(string) (database.Driver, error) {
	return nil, errors.New("migration driver requires a PostgreSQL pool")
}

func (*postgresDriver) Drop() error {
	return errors.New("migration driver supports individual rollbacks")
}
