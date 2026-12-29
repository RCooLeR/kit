package offsite

import (
	"errors"
	"syscall"
)

// isReadOnly reports whether a disk takes nothing, whatever the rights of the user are.
func isReadOnly(err error) bool { return errors.Is(err, syscall.EROFS) }
