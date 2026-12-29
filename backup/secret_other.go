//go:build !unix

package backup

import (
	"errors"
	"os"
)

// No fallback to a named file, arguments or environment variables.
const inheritedSecret = ""

func namelessFile(string) (*os.File, error) {
	return nil, errors.ErrUnsupported
}
