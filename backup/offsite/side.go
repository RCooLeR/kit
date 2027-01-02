package offsite

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"runtime"

	"github.com/RCooLeR/kit/s3"
)

// SideFiles keeps small checkpoint files alongside archives. A name is one
// lower-case ASCII word of up to 160 letters, digits, hyphens or underscores,
// starting with a letter. The caller namespaces it for the installation.
// These files are never listed as backups or removed by archive rotation.
//
// One producer may replace a checkpoint. An absent file gives fs.ErrNotExist.
// Validate the content at the application boundary before relying on it.
type SideFiles interface {
	ReadSideFile(context.Context, string) ([]byte, error)
	WriteSideFile(context.Context, string, []byte) error
}

// MaxSideFile limits both a write and what a storage server can send back.
const MaxSideFile = 8 << 20

var sideName = regexp.MustCompile("^[a-z][a-z0-9_-]{0,159}$")

func sideFile(name string) (string, error) {
	if !sideName.MatchString(name) {
		return "", fs.ErrInvalid
	}
	return "." + name + ".side", nil
}

func readSideFile(r io.ReadCloser) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxSideFile+1))
	if err = errors.Join(err, r.Close()); err != nil {
		return nil, err
	}
	if len(data) > MaxSideFile || len(data) == 0 {
		return nil, errChanged(Reading)
	}
	return data, nil
}

// ReadSideFile implements SideFiles.
func (f *Folder) ReadSideFile(ctx context.Context, name string) ([]byte, error) {
	path, err := sideFile(name)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(f.path)
	if err != nil {
		return nil, f.problem(Reading, err)
	}
	defer func() { _ = root.Close() }()
	st, err := root.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, f.problem(Reading, err)
	}
	if !st.Mode().IsRegular() || st.Size() > MaxSideFile {
		return nil, errChanged(Reading)
	}
	file, err := root.Open(path)
	if err != nil {
		return nil, f.problem(Reading, err)
	}
	data, err := readSideFile(file)
	return data, f.problem(Reading, err)
}

// WriteSideFile implements SideFiles. Readers see a complete old or new file.
func (f *Folder) WriteSideFile(ctx context.Context, name string, data []byte) error {
	path, err := sideFile(name)
	if err != nil || len(data) == 0 || len(data) > MaxSideFile {
		return fs.ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	root, err := os.OpenRoot(f.path)
	if err != nil {
		return f.problem(Writing, err)
	}
	defer func() { _ = root.Close() }()
	temp := path + "-" + rand.Text()
	file, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return f.problem(Writing, err)
	}
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close(), ctx.Err())
	if err == nil {
		err = root.Rename(temp, path)
	}
	if err != nil {
		_ = root.Remove(temp)
		return f.problem(Writing, err)
	}
	if runtime.GOOS != "windows" {
		dir, err := root.Open(".")
		if err != nil {
			return f.problem(Writing, err)
		}
		return f.problem(Writing, errors.Join(dir.Sync(), dir.Close()))
	}
	return nil
}

// ReadSideFile implements SideFiles.
func (b *Bucket) ReadSideFile(ctx context.Context, name string) ([]byte, error) {
	path, err := sideFile(name)
	if err != nil {
		return nil, err
	}
	body, err := b.client.Get(ctx, b.prefix+path, 0, 0)
	if errors.Is(err, s3.ErrNotFound) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, b.problem(Reading, err)
	}
	data, err := readSideFile(body)
	return data, b.problem(Reading, err)
}

// WriteSideFile implements SideFiles. The upload fits in a single checked PUT.
func (b *Bucket) WriteSideFile(ctx context.Context, name string, data []byte) error {
	path, err := sideFile(name)
	if err != nil || len(data) == 0 || len(data) > MaxSideFile {
		return fs.ErrInvalid
	}
	err = b.client.Put(ctx, s3.Upload{Key: b.prefix + path, Content: bytes.NewReader(data), Size: int64(len(data))})
	return b.problem(Writing, err)
}
