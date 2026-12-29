package backup

import "syscall"

// freeSpace returns how many bytes a program without special rights can still write to the disk of a directory.
func freeSpace(path string) (int64, error) {
	var disk syscall.Statfs_t
	if err := syscall.Statfs(path, &disk); err != nil {
		return 0, err
	}
	return int64(disk.Bavail) * int64(disk.Bsize), nil //nolint:unconvert // Bsize is 32 bits on some Linux targets.
}
