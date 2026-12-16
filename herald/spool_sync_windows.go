package herald

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func syncDirectory(dir *os.File) (err error) {
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	name, err := filepath.Abs(dir.Name())
	if err != nil {
		return err
	}
	if len(name) >= syscall.MAX_PATH && !strings.HasPrefix(name, `\\?\`) {
		if hostPath, ok := strings.CutPrefix(name, `\\`); ok {
			name = `\\?\UNC\` + hostPath
		} else {
			name = `\\?\` + name
		}
	}
	path, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	// FlushFileBuffers needs a writable handle. Verify its identity before flushing it.
	handle, err := syscall.CreateFile(path, syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	writable := os.NewFile(uintptr(handle), name)
	defer func() { err = errors.Join(err, writable.Close()) }()
	opened, err := writable.Stat()
	if err != nil {
		return err
	}
	if !opened.IsDir() || !os.SameFile(info, opened) {
		return errors.New("spool directory changed before sync")
	}
	return writable.Sync()
}
