package offsite

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/RCooLeR/kit/backup"
)

// Folder is another directory of the server.
type Folder struct {
	path, owner string
}

// NewFolder returns the folder at a path. owner is a short word that only this installation has. Nothing is looked at yet: a
// network drive can come and go.
func NewFolder(path, owner string) *Folder { return &Folder{filepath.Clean(path), owner} }

// Close does nothing.
func (*Folder) Close() {}

// problem turns an error of the disk into one of this package.
func (f *Folder) problem(step Step, err error) error {
	if err == nil {
		return nil
	}
	if known, ok := errors.AsType[*Problem](err); ok {
		return known
	}
	p := &Problem{Code: FolderFailed, Step: step, Path: f.path, cause: err}
	full, noSpace := errors.AsType[*backup.NoSpaceError](err)
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, backup.ErrDamaged), errors.Is(err, backup.ErrNotACopy):
		p.Code = ContentChanged
	case noSpace:
		p.Code, p.Free, p.Needed, p.Copies = TooLittleSpace, full.Free, full.Needed, 1
	case backup.IsNoSpace(err):
		p.Code = TooLittleSpace
	case errors.Is(err, fs.ErrPermission) || isReadOnly(err):
		p.Code, p.User = FolderNotReadable, ServerUser()
		if step == Writing || step == Deleting {
			p.Code = FolderNotWritable
		}
	}
	return p
}

// look finds out whether the folder is there. It never makes one: where a drive is not connected, copies would land on the
// disk of the server, and nobody would know.
func (f *Folder) look() error {
	info, err := os.Stat(f.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return &Problem{Code: FolderMissing, Path: f.path, cause: err}
	case err != nil:
		return f.problem(Reading, err)
	case !info.IsDir():
		return &Problem{Code: NotAFolder, Path: f.path}
	}
	return nil
}

func (f *Folder) open() (*backup.Directory, error) {
	if err := f.look(); err != nil {
		return nil, err
	}
	d, err := backup.OpenDirectory(f.path, f.owner)
	return d, f.problem(Writing, err)
}

// Try implements Place.
func (f *Folder) Try(ctx context.Context) (int64, error) {
	if err := f.look(); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, context.Cause(ctx)
	}
	if _, err := os.ReadDir(f.path); err != nil {
		return 0, f.problem(Listing, err)
	}
	name, sample := filepath.Join(f.path, "."+f.owner+"-test-"+rand.Text()), []byte(rand.Text())
	if err := os.WriteFile(name, sample, 0o600); err != nil {
		_ = os.Remove(name) // it can be there without its content, on a full disk
		return 0, f.problem(Writing, err)
	}
	read, err := os.ReadFile(name)
	removeErr := os.Remove(name)
	switch {
	case err != nil:
		return 0, f.problem(Reading, err)
	case !bytes.Equal(read, sample):
		return 0, errChanged(Reading)
	case removeErr != nil:
		return 0, f.problem(Deleting, removeErr)
	}
	d, err := f.open()
	if err != nil {
		return 0, err
	}
	free, err := d.Free()
	if err != nil {
		return -1, nil
	}
	return free, nil
}

// List implements Place.
func (f *Folder) List(context.Context) ([]backup.Found, error) {
	d, err := f.open()
	if err != nil {
		return nil, err
	}
	list, err := d.List()
	return list, f.problem(Listing, err)
}

// Manifest implements Place.
func (f *Folder) Manifest(_ context.Context, name string) (*backup.Manifest, error) {
	d, err := f.open()
	if err != nil {
		return nil, err
	}
	a, file, err := d.Open(name)
	if errors.Is(err, backup.ErrDamaged) || errors.Is(err, backup.ErrNotACopy) || errors.Is(err, backup.ErrNewerFormat) {
		return nil, err
	}
	if err != nil {
		return nil, f.problem(Reading, err)
	}
	return &a.Manifest, file.Close()
}

// Send implements Place.
func (f *Folder) Send(ctx context.Context, s Sending) error {
	d, err := f.open()
	if err != nil {
		return err
	}
	wanted, err := backup.Open(s.Content, s.Size)
	if err != nil {
		return wrapped("read the copy that is to be sent", err)
	}
	if there, file, err := d.Open(s.Name); err == nil {
		same := there.Files.SHA256 == wanted.Files.SHA256 && there.Database == wanted.Database
		if same && there.Check(ctx, nil) == nil {
			return file.Close()
		}
		_ = file.Close() // it was only read
	}
	var reading error
	_, err = d.Receive(ctx, s.Name, s.Size, func(file *os.File) error {
		var copied error
		copied, reading = copyTo(ctx, file, io.NewSectionReader(s.Content, 0, s.Size), s.Done)
		return errors.Join(copied, reading)
	}, nil)
	if reading != nil {
		return wrapped("read the copy that is to be sent", reading)
	}
	return f.problem(Writing, err)
}

// Fetch implements Place.
func (f *Folder) Fetch(ctx context.Context, name string, size int64, to *os.File, done func(int64)) error {
	d, err := f.open()
	if err != nil {
		return err
	}
	_, file, err := d.Open(name)
	if err != nil {
		return f.problem(Reading, err)
	}
	defer file.Close()
	writing, reading := copyTo(ctx, to, io.NewSectionReader(file, 0, size), done)
	if reading != nil {
		return f.problem(Reading, reading)
	}
	return writing
}

// Remove implements Place.
func (f *Folder) Remove(_ context.Context, name string) error {
	d, err := f.open()
	if err != nil {
		return err
	}
	return f.problem(Deleting, d.Remove(name))
}

// copyTo copies until ctx ends, and tells the two sides apart when one of them fails.
func copyTo(ctx context.Context, to io.Writer, from io.Reader, done func(bytes int64)) (writing, reading error) {
	portion := make([]byte, 1<<20)
	for count := int64(0); ; {
		if ctx.Err() != nil {
			return context.Cause(ctx), nil
		}
		n, err := from.Read(portion)
		if _, writeErr := to.Write(portion[:n]); writeErr != nil {
			return writeErr, nil
		}
		if count += int64(n); done != nil && n > 0 {
			done(count)
		}
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// Overlaps reports whether one of two directories is the other one, or lies in it, whatever they are called.
func Overlaps(one, other string) bool {
	one, other = resolved(one), resolved(other)
	inside := func(inner, outer string) bool {
		way, err := filepath.Rel(outer, inner)
		return err == nil && way != ".." && !strings.HasPrefix(way, ".."+string(filepath.Separator))
	}
	return inside(one, other) || inside(other, one)
}

// resolved follows the links in a path, of which the last part need not be there.
func resolved(path string) string {
	if absolute, err := filepath.Abs(path); err == nil {
		path = absolute
	}
	for there, rest := path, ""; ; {
		if real, err := filepath.EvalSymlinks(there); err == nil {
			return filepath.Join(real, rest)
		}
		up := filepath.Dir(there)
		if up == there {
			return path
		}
		there, rest = up, filepath.Join(filepath.Base(there), rest)
	}
}
