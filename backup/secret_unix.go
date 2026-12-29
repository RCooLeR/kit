//go:build unix

package backup

import (
	"errors"
	"fmt"
	"os"
)

// inheritedSecret is the path under which a tool opens the first file that it inherits.
const inheritedSecret = "/dev/fd/3" //nolint:gosec // G101: this names a file descriptor.

// namelessFile returns an open file with a text, which nobody but this user could open for a moment and nobody finds
// afterwards: its name is gone before anything is written to it.
func namelessFile(text string) (*os.File, error) {
	file, err := os.CreateTemp("", "backup-") // 0600
	if err != nil {
		return nil, fmt.Errorf("make a file for a tool: %w", err)
	}
	if err := os.Remove(file.Name()); err != nil {
		return nil, errors.Join(fmt.Errorf("make a file for a tool: %w", err), file.Close())
	}
	if _, err := file.WriteAt([]byte(text), 0); err != nil {
		return nil, errors.Join(fmt.Errorf("make a file for a tool: %w", err), file.Close())
	}
	return file, nil
}
