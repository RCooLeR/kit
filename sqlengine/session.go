package sqlengine

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// cleanupTimeout limits what still has to happen after the caller's context ended.
const cleanupTimeout = 10 * time.Second

// ErrLockTaken means another session held the lock for as long as LockSession waited.
var ErrLockTaken = errors.New("another session holds the lock")

// Session is what a connection and a transaction on it have in common.
type Session interface {
	ExecContext(ctx context.Context, query string, arguments ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, arguments ...any) *sql.Row
}

// LockSession takes a named lock for the session of conn. It waits up to patience for another
// session to give it up; without patience it only tries. Names are shared by all sessions in the
// same database schema.
//
// The server frees the lock when the session ends, and not before a statement has ended that a
// killed process left running. So whoever gets the lock knows that nobody else is at work, which
// an entry in a table with a time limit cannot tell.
func LockSession(ctx context.Context, conn *sql.Conn, engine Engine, name string, patience time.Duration) (release func(), err error) {
	patience = max(patience, 0)
	key, err := lockKey(ctx, conn, engine, name)
	if err != nil {
		return nil, err
	}
	free := "SELECT pg_advisory_unlock($1)"
	var taken bool
	if engine.MySQLFamily() {
		free = "SELECT RELEASE_LOCK(?)"
		seconds := int64((patience + time.Second - 1) / time.Second)
		err = conn.QueryRowContext(ctx, "SELECT COALESCE(GET_LOCK(?, ?), 0)", key, seconds).Scan(&taken)
	} else {
		taken, err = pollLock(ctx, conn, key, patience)
	}
	if err != nil {
		return nil, fmt.Errorf("take the lock %s: %w", name, err)
	}
	if !taken {
		return nil, ErrLockTaken
	}
	return func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer stop()
		if _, err := conn.ExecContext(cleanup, free, key); err != nil {
			// The lock ends with its session, so do not give this one back to the pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}, nil
}

// LockTaken reports whether a session holds a lock of LockSession now. It never waits, and those who only ask do not
// get in each other's way.
func LockTaken(ctx context.Context, conn *sql.Conn, engine Engine, name string) (bool, error) {
	key, err := lockKey(ctx, conn, engine, name)
	if err != nil {
		return false, err
	}
	var taken bool
	if engine.MySQLFamily() {
		var free bool
		err = conn.QueryRowContext(ctx, "SELECT COALESCE(IS_FREE_LOCK(?), 1)", key).Scan(&free)
		taken = !free
	} else {
		raw := uint64(key.(int64))
		err = conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks
			WHERE locktype = 'advisory'
				AND database = (SELECT oid FROM pg_database WHERE datname = CURRENT_DATABASE())
				AND classid::bigint = $1 AND objid::bigint = $2 AND objsubid = 1 AND granted)`,
			int64(raw>>32), int64(uint32(raw))).Scan(&taken)
	}
	if err != nil {
		return false, fmt.Errorf("look at the lock %s: %w", name, err)
	}
	return taken, nil
}

const lockPollInterval = 100 * time.Millisecond

// pollLock tries to get a lock on PostgreSQL until patience runs out. A statement that waits for
// the lock would be simpler, but it is a transaction too, and CREATE INDEX CONCURRENTLY waits for
// all of those: the holder of the lock would wait for those who wait for it.
func pollLock(ctx context.Context, conn *sql.Conn, key any, patience time.Duration) (bool, error) {
	deadline := time.Now().Add(patience)
	for {
		var taken bool
		if err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&taken); err != nil {
			return false, err
		}
		left := time.Until(deadline)
		if taken || left <= 0 {
			return taken, nil
		}
		pause := time.NewTimer(min(left, lockPollInterval))
		select {
		case <-ctx.Done():
			pause.Stop()
			return false, ctx.Err()
		case <-pause.C:
		}
	}
}

// lockKey names the lock for the server. MySQL and MariaDB share lock names between all databases
// of a server, and PostgreSQL between all schemas of a database, so the key covers both.
func lockKey(ctx context.Context, conn *sql.Conn, engine Engine, name string) (any, error) {
	current := "SELECT CURRENT_SCHEMA()"
	if engine.MySQLFamily() {
		current = "SELECT DATABASE()"
	}
	var schema sql.NullString
	if err := conn.QueryRowContext(ctx, current).Scan(&schema); err != nil {
		return nil, fmt.Errorf("read current schema: %w", err)
	}
	if !schema.Valid {
		return nil, errors.New("the connection has no current database schema")
	}
	sum := sha256.Sum256([]byte(schema.String + "\x00" + name))
	if engine.MySQLFamily() {
		return "session:" + hex.EncodeToString(sum[:20]), nil // names are limited to 64 characters
	}
	return int64(binary.BigEndian.Uint64(sum[:8])), nil
}

// ExecAttended runs one statement of a session on MySQL or MariaDB and returns the cause when ctx
// ends before it does. There the server goes on with a schema change after its client gave up, so
// the session is ended as well, from another connection of the pool.
func ExecAttended(ctx context.Context, pool *sql.DB, session Session, statement string) error {
	var id int64
	if err := session.QueryRowContext(ctx, "SELECT CONNECTION_ID()").Scan(&id); err != nil {
		return fmt.Errorf("read session: %w", err)
	}
	_, err := session.ExecContext(ctx, statement)
	if err == nil || ctx.Err() == nil {
		return err
	}
	EndSession(ctx, pool, id)
	return context.Cause(ctx)
}

// EndSession ends a session of MySQL or MariaDB by its CONNECTION_ID(), from another connection of the
// pool. These servers do not notice that a client has left before they have something to send, so what it
// asked for would go on. ctx may have ended.
func EndSession(ctx context.Context, pool *sql.DB, id int64) {
	cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer stop()
	// The session may be gone already. If it is not and this fails, the statement goes on, and
	// whoever waits for a lock of the session waits for its end.
	_, _ = pool.ExecContext(cleanup, "KILL "+strconv.FormatInt(id, 10))
}
