//go:build !windows

package herald

import "os"

func syncDirectory(dir *os.File) error { return dir.Sync() }
