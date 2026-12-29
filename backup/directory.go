package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Directory is where copies lie. It is safe for concurrent use, also by several processes: a copy appears in it all at once.
// Every copy in it has a name that FileName has made. Everything else in it belongs to somebody else and stays.
type Directory struct {
	path string
	// owner is a part of the names of files that are not complete yet, so that two programs which share a directory do not
	// clear away each other's.
	owner string
	// free tells how many bytes there are for new files. Tests replace it.
	free func(path string) (int64, error)
}

var (
	fileName  = regexp.MustCompile(`^[a-z][a-z0-9-]*-\d{8}-\d{6}-[a-z0-9_]+\.tar$`)
	ownerName = regexp.MustCompile(`^[a-z0-9]{1,32}$`)
)

// FileName returns the name of a copy: what the program is called, when the copy was taken, and its id. So a list of names is
// in the order of time.
func FileName(program string, takenAt time.Time, id string) string {
	return program + "-" + takenAt.UTC().Format("20060102-150405") + "-" + id + ".tar"
}

// IsFileName reports whether a name can be that of a copy. Only such a name becomes a part of a path.
func IsFileName(name string) bool { return fileName.MatchString(name) }

// OpenDirectory returns the directory at a path, which it makes when it is not there. owner is a short word that only this
// installation has. The error says that nothing can be written there.
func OpenDirectory(path, owner string) (*Directory, error) {
	if !ownerName.MatchString(owner) {
		return nil, fmt.Errorf("%q cannot be the owner of a directory for copies", owner)
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, fmt.Errorf("make the directory for copies: %w", err)
	}
	probe, err := os.CreateTemp(path, ".probe-")
	if err != nil {
		return nil, fmt.Errorf("write to the directory for copies: %w", err)
	}
	return &Directory{path: path, owner: owner, free: freeSpace}, errors.Join(probe.Close(), os.Remove(probe.Name()))
}

// Path returns where it is.
func (d *Directory) Path() string { return d.path }

// Free returns how many bytes there are for new copies, or an error where nobody can tell.
func (d *Directory) Free() (int64, error) { return d.free(d.path) }

// Found is a file with the name of a copy.
type Found struct {
	Name string
	Size int64
}

// List returns the copies by their names, which is by their time. It does not look into them.
func (d *Directory) List() ([]Found, error) {
	entries, err := os.ReadDir(d.path)
	if err != nil {
		return nil, fmt.Errorf("read the directory for copies: %w", err)
	}
	var list []Found
	for _, entry := range entries {
		if !IsFileName(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // somebody was faster
		}
		if err != nil {
			return nil, fmt.Errorf("read the directory for copies: %w", err)
		}
		if info.Mode().IsRegular() {
			list = append(list, Found{entry.Name(), info.Size()})
		}
	}
	return list, nil
}

// Open returns a copy, whose file the caller closes. The error can be fs.ErrNotExist or one of Open for archives.
func (d *Directory) Open(name string) (*Archive, *os.File, error) {
	if !IsFileName(name) {
		return nil, nil, fmt.Errorf("no copy is called %q: %w", name, fs.ErrNotExist)
	}
	file, err := os.Open(filepath.Join(d.path, name))
	if err != nil {
		return nil, nil, fmt.Errorf("open a copy: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("open a copy: %w", err), file.Close())
	}
	archive, err := Open(file, info.Size())
	if err != nil {
		return nil, nil, errors.Join(err, file.Close())
	}
	return archive, file, nil
}

// Remove deletes a copy. It is no error when it is gone already.
func (d *Directory) Remove(name string) error {
	if !IsFileName(name) {
		return fmt.Errorf("no copy is called %q", name)
	}
	if err := os.Remove(filepath.Join(d.path, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("delete a copy: %w", err)
	}
	return nil
}

// Work is why a file is written that is not complete yet. Two of different kinds can be written at the same time, and two of
// one kind cannot: the caller sees to that.
type Work string

// Temporary files distinguish new copies from incoming transfers.
const (
	// Making is for a new copy, and Bringing for one that comes from somewhere else.
	Making   Work = "new"
	Bringing Work = "coming"
)

func (d *Directory) ending(work Work) string { return "." + d.owner + "." + string(work) + ".part" }

// ClearUnfinished deletes what is left of work that was broken off, of this installation only.
func (d *Directory) ClearUnfinished(work Work) error {
	entries, err := os.ReadDir(d.path)
	if err != nil {
		return fmt.Errorf("read the directory for copies: %w", err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), d.ending(work)) && entry.Type().IsRegular() {
			if err := os.Remove(filepath.Join(d.path, entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("clear what is left of a copy: %w", err)
			}
		}
	}
	return nil
}

// NoSpaceError means that the disk is full, or would be.
type NoSpaceError struct {
	// Needed is how many bytes a copy is likely to have, and Free how many there are. Both can be 0 when nobody knows.
	Needed, Free int64
}

func (e *NoSpaceError) Error() string {
	return fmt.Sprintf("no space for the copy: it needs about %d bytes and %d are free", e.Needed, e.Free)
}

// IsNoSpaceError reports whether an error is or has a *NoSpaceError.
func IsNoSpaceError(err error) bool {
	_, ok := errors.AsType[*NoSpaceError](err)
	return ok
}

// IsNoSpace reports whether an error of writing says that there is no room.
func IsNoSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// room returns a *NoSpaceError when surely less than needed bytes are free.
func (d *Directory) room(needed int64) error {
	if free, err := d.free(d.path); err == nil && free < needed {
		return &NoSpaceError{needed, free}
	}
	return nil
}

// put writes a copy under another name, checks it, and gives it its own one. write returns that. Nothing is left after an
// error or a panic.
func (d *Directory) put(ctx context.Context, work Work, needed int64,
	write func(file *os.File) (name string, err error), verify func(*Manifest) error,
	checked func(bytes int64)) (path string, a *Manifest, err error) {
	if err := d.ClearUnfinished(work); err != nil {
		return "", nil, err
	}
	if err := d.room(needed); err != nil {
		return "", nil, err
	}
	file, err := os.CreateTemp(d.path, "*"+d.ending(work)) // 0600
	if err != nil {
		return "", nil, fmt.Errorf("begin a copy: %w", err)
	}
	finished := false
	defer func() {
		if finished {
			return
		}
		if IsNoSpace(err) {
			free, _ := d.free(d.path) // 0 says that nobody knows
			err = &NoSpaceError{needed, free}
		}
		// Also after a panic.
		_ = file.Close() // it can be closed already
		if removing := os.Remove(file.Name()); removing != nil && !errors.Is(removing, fs.ErrNotExist) {
			err = errors.Join(err, removing)
		}
	}()
	name, err := write(file)
	if err != nil {
		return "", nil, err
	}
	if !IsFileName(name) {
		return "", nil, fmt.Errorf("%q cannot be the name of a copy", name)
	}
	if err := file.Sync(); err != nil {
		return "", nil, fmt.Errorf("finish a copy: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return "", nil, fmt.Errorf("finish a copy: %w", err)
	}
	archive, err := Open(file, info.Size())
	if err != nil {
		return "", nil, err
	}
	if verify != nil {
		if err := verify(&archive.Manifest); err != nil {
			return "", nil, err
		}
	}
	if err := archive.Check(ctx, checked); err != nil {
		return "", nil, err
	}
	if err := file.Close(); err != nil {
		return "", nil, fmt.Errorf("finish a copy: %w", err)
	}
	path = filepath.Join(d.path, name)
	if err := os.Rename(file.Name(), path); err != nil {
		return "", nil, fmt.Errorf("give a copy its name: %w", err)
	}
	finished = true
	return path, &archive.Manifest, syncDirectory(d.path)
}

// Receive takes a copy that comes from somewhere else. write writes it to the file, size is how many bytes it has, and done
// is told how many were checked. The error can be one of Open and Check for archives, or a *NoSpaceError.
func (d *Directory) Receive(ctx context.Context, name string, size int64,
	write func(file *os.File) error, done func(bytes int64)) (*Manifest, error) {
	return d.ReceiveChecked(ctx, name, size, write, nil, done)
}

// ReceiveChecked is Receive with verify called on the manifest before checking the archive and moving it into place.
func (d *Directory) ReceiveChecked(ctx context.Context, name string, size int64,
	write func(file *os.File) error, verify func(*Manifest) error, done func(bytes int64)) (*Manifest, error) {
	_, m, err := d.put(ctx, Bringing, size, func(file *os.File) (string, error) { return name, write(file) }, verify, done)
	return m, err
}

// syncDirectory makes sure that a new name in a directory outlives a power cut.
func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("finish a directory: %w", err)
	}
	defer directory.Close()
	// Some systems cannot do it, and there is nothing else to do then.
	ignored := []error{errors.ErrUnsupported, syscall.EINVAL, fs.ErrPermission}
	if err := directory.Sync(); err != nil && !slices.ContainsFunc(ignored, func(known error) bool { return errors.Is(err, known) }) {
		return fmt.Errorf("finish a directory: %w", err)
	}
	return nil
}
