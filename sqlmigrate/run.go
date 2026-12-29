package sqlmigrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"github.com/RCooLeR/kit/sqlengine"
)

// queryCanceled is the SQLSTATE of a PostgreSQL statement that hit statement_timeout.
const queryCanceled = "57014"

// runInTransaction runs a migration on PostgreSQL, where schema changes are transactional.
func (r *Runner) runInTransaction(ctx context.Context, conn *sql.Conn, m migration, d direction) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // after a commit there is nothing to roll back
	limit := strconv.FormatInt(r.statementTimeout.Milliseconds(), 10)
	if _, err := tx.ExecContext(ctx, "SET LOCAL statement_timeout = "+limit); err != nil {
		return fmt.Errorf("set statement timeout: %w", err)
	}
	statements := m.statements(d)
	for i, s := range statements {
		r.checkpoint()
		if err := r.exec(ctx, tx, s); err != nil {
			return failed(i, statements, err)
		}
	}
	r.checkpoint()
	if d == up {
		err = r.save(ctx, tx, entry{
			Migration: m.Migration, state: stateApplied, done: len(statements), checksum: checksum(statements),
		})
	} else {
		err = r.remove(ctx, tx, m.Migration)
	}
	if err != nil {
		return err
	}
	r.checkpoint()
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	r.checkpoint()
	return nil
}

// runResumable runs a migration on the MySQL family, where every schema change commits. from is
// the journal row an earlier process left, or nil at the start.
func (r *Runner) runResumable(ctx context.Context, conn *sql.Conn, m migration, d direction, from *entry) error {
	statements := m.statements(d)
	var current entry
	if from == nil {
		current = entry{Migration: m.Migration, state: stateApplying, checksum: checksum(nil)}
		if d == down {
			current.state = stateReverting
		}
		if err := r.save(ctx, conn, current); err != nil {
			return err
		}
		r.checkpoint()
	} else {
		current = *from
		happened, err := r.announcedChangeHappened(ctx, conn, current, statements)
		if err != nil {
			return err
		}
		if happened {
			current.done++
		}
	}
	for current.done < len(statements) {
		run := r.changeData
		if statements[current.done].table != "" {
			run = r.changeSchema
		}
		if err := run(ctx, conn, &current, statements); err != nil {
			return failed(current.done, statements, err)
		}
		current.done++
	}
	if d == down {
		if err := r.remove(ctx, conn, m.Migration); err != nil {
			return err
		}
	} else {
		finished := entry{Migration: m.Migration, state: stateApplied, done: len(statements), checksum: checksum(statements)}
		if err := r.save(ctx, conn, finished); err != nil {
			return err
		}
	}
	r.checkpoint()
	return nil
}

// announcedChangeHappened tells whether the schema change announced in the journal took effect
// before its process ended.
func (r *Runner) announcedChangeHappened(ctx context.Context, conn *sql.Conn, e entry, statements []statement) (bool, error) {
	if e.table == "" {
		return false, nil
	}
	now, err := r.definition(ctx, conn, e.table)
	if err != nil || now == e.before {
		return false, err
	}
	// The files may have been corrected since, but not a statement that took effect.
	if e.done >= len(statements) || statements[e.done].checksum() != e.statement {
		return false, fmt.Errorf("%w: statement %d of migration %s changed after it ran", ErrHistoryMismatch, e.done+1, e)
	}
	return true, nil
}

// changeSchema announces the next statement in the journal and runs it. The finished state is
// written with the next statement; until then the announcement is enough to recognise it.
func (r *Runner) changeSchema(ctx context.Context, conn *sql.Conn, current *entry, statements []statement) error {
	next := statements[current.done]
	before, err := r.definition(ctx, conn, next.table)
	if err != nil {
		return err
	}
	current.checksum = checksum(statements[:current.done])
	current.table, current.statement, current.before = next.table, next.checksum(), before
	if err := r.save(ctx, conn, *current); err != nil {
		return err
	}
	r.checkpoint()
	if err := r.exec(ctx, conn, next); err != nil {
		return err
	}
	r.checkpoint()
	return nil
}

// changeData runs the next statement and records it as finished in one transaction.
func (r *Runner) changeData(ctx context.Context, conn *sql.Conn, current *entry, statements []statement) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // after a commit there is nothing to roll back
	if err := r.exec(ctx, tx, statements[current.done]); err != nil {
		return err
	}
	r.checkpoint()
	finished := entry{
		Migration: current.Migration, state: current.state,
		done: current.done + 1, checksum: checksum(statements[:current.done+1]),
	}
	if err := r.save(ctx, tx, finished); err != nil {
		return err
	}
	r.checkpoint()
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	r.checkpoint()
	return nil
}

// exec runs one statement within the statement timeout. PostgreSQL cancels a late statement
// itself; the MySQL family has no such limit for schema changes.
func (r *Runner) exec(ctx context.Context, db queryer, s statement) error {
	if !r.engine.MySQLFamily() {
		_, err := db.ExecContext(ctx, s.text)
		if state, _ := sqlengine.ErrorCodes(err); state == queryCanceled && ctx.Err() == nil {
			return ErrStatementTimeout
		}
		return err
	}
	limited, cancel := context.WithTimeoutCause(ctx, r.statementTimeout, ErrStatementTimeout)
	defer cancel()
	return sqlengine.ExecAttended(limited, r.db, db, s.text)
}

func failed(index int, statements []statement, err error) error {
	return fmt.Errorf("statement %d of %d: %w", index+1, len(statements), err)
}

// locked runs do on one connection while no other process migrates the same database schema
// with the same journal.
func (r *Runner) locked(ctx context.Context, do func(conn *sql.Conn) error) error {
	conn, err := r.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("open migration connection: %w", err)
	}
	defer conn.Close()
	release, err := r.lock(ctx, conn)
	if err != nil {
		return err
	}
	defer release()
	return do(conn)
}

func (r *Runner) lock(ctx context.Context, conn *sql.Conn) (release func(), err error) {
	release, err = sqlengine.LockSession(ctx, conn, r.engine, "dbmigrate:"+r.table, r.lockTimeout)
	if errors.Is(err, sqlengine.ErrLockTaken) {
		return nil, ErrLocked
	}
	return release, err
}
