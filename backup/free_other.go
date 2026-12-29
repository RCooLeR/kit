//go:build !linux

package backup

import "errors"

// freeSpace is not known here. A disk that is full is noticed when writing fails.
func freeSpace(string) (int64, error) { return 0, errors.ErrUnsupported }
