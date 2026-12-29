package sqlengine

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"time"
)

// MaxConflictRetries is how many times RetryConflicts repeats an attempt after the first one.
const MaxConflictRetries = 10

const (
	firstRetryDelay = 5 * time.Millisecond
	maxRetryDelay   = 250 * time.Millisecond
)

// Server error codes of the MySQL family.
const (
	mysqlRecordChanged = 1020 // MariaDB, innodb_snapshot_isolation: the row changed since the snapshot
	mysqlDuplicateKey  = 1062
	mysqlLockTimeout   = 1205
	mysqlDeadlock      = 1213
	mysqlTableChanged  = 1412
)

// IsConflict reports whether err says that the server cancelled a transaction because of another
// one. Nothing of the transaction was kept, and running it again from its start can succeed.
//
// A program that finds out by itself that another transaction has been faster can return an error
// with a method Conflict that returns true.
func IsConflict(err error) bool {
	if found, is := errors.AsType[interface {
		error
		Conflict() bool
	}](err); is && found.Conflict() {
		return true
	}
	state, number := ErrorCodes(err)
	return state == "40001" || state == "40P01" || number == mysqlDeadlock || number == mysqlRecordChanged
}

// IsUniqueViolation reports whether err says that a row with the same unique key exists.
func IsUniqueViolation(err error) bool {
	state, number := ErrorCodes(err)
	return state == "23505" || number == mysqlDuplicateKey
}

// IsLockTimeout reports whether err says that a statement gave up waiting for a lock on a table or
// row. Unlike a conflict, trying again at once meets the same lock.
func IsLockTimeout(err error) bool {
	state, number := ErrorCodes(err)
	return state == "55P03" || number == mysqlLockTimeout
}

// IsTableChanged reports whether err says that a table has got another column since a transaction that reads everything as it was
// at one moment has begun. Only MySQL says so. Reading again from the start can succeed.
func IsTableChanged(err error) bool {
	_, number := ErrorCodes(err)
	return number == mysqlTableChanged
}

// RetryConflicts runs attempt until it returns anything but a conflict, at most
// MaxConflictRetries+1 times, with a growing random pause in between. attempt must run one whole
// transaction, roll it back before returning an error, and have no effect outside of it. When
// every attempt conflicts, the last conflict is returned.
func RetryConflicts(ctx context.Context, attempt func(ctx context.Context) error) error {
	ceiling := firstRetryDelay
	for retry := 0; ; retry++ {
		err := attempt(ctx)
		if !IsConflict(err) {
			return err
		}
		if retry == MaxConflictRetries {
			return fmt.Errorf("transaction still conflicts after %d retries: %w", MaxConflictRetries, err)
		}
		pause := time.NewTimer(rand.N(ceiling) + time.Millisecond) //nolint:gosec // G404: retry jitter is public.
		select {
		case <-ctx.Done():
			pause.Stop()
			return errors.Join(ctx.Err(), err)
		case <-pause.C:
		}
		ceiling = min(2*ceiling, maxRetryDelay)
	}
}

// ErrorCodes finds the first database server error in err's tree: its SQLSTATE for PostgreSQL or
// its number for the MySQL family. Both are empty for an error that no server sent. Importing the
// drivers for their error types would tie this package to them, so it relies on what they export:
// pgx errors have a SQLState method, and go-sql-driver errors have the fields Number and SQLState.
func ErrorCodes(err error) (state string, number uint16) {
	if err == nil {
		return "", 0
	}
	if postgres, ok := err.(interface{ SQLState() string }); ok {
		return postgres.SQLState(), 0
	}
	if number := mysqlErrorNumber(err); number != 0 {
		return "", number
	}
	switch wrapper := err.(type) { //nolint:errorlint // Visit wrappers in order, including joined errors.
	case interface{ Unwrap() error }:
		return ErrorCodes(wrapper.Unwrap())
	case interface{ Unwrap() []error }:
		for _, wrapped := range wrapper.Unwrap() {
			if state, number := ErrorCodes(wrapped); state != "" || number != 0 {
				return state, number
			}
		}
	}
	return "", 0
}

func mysqlErrorNumber(err error) uint16 {
	value := reflect.ValueOf(err)
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return 0
	}
	number, state := value.Elem().FieldByName("Number"), value.Elem().FieldByName("SQLState")
	if !number.IsValid() || number.Kind() != reflect.Uint16 || !state.IsValid() {
		return 0
	}
	return uint16(number.Uint())
}
