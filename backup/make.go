package backup

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/RCooLeR/kit/sqlengine"
)

// Request is a copy that is to be made.
type Request struct {
	Directory *Directory
	// Program is the first part of the name of the file.
	Program  string
	Database Database
	// DB is a pool for the same database.
	DB *sql.DB
	// Manifest has what the program says: ID, Product, ProductVersion, KeyFingerprint, SchemaVersion, Labels and Numbers.
	// The rest is filled in.
	Manifest *Manifest
	// Sign returns the signature for what Manifest.Signed gives, or is nil.
	Sign func(manifest []byte) string
	// Files are those of the program, or nil.
	Files Source
	// Dump copies the database by calling copyIt, and can do more around that: hold off changes of the tables, write
	// numbers into the manifest, or call copyIt again when something came in between, which drops what it has done before.
	// It is nil for nothing more.
	Dump func(ctx context.Context, copyIt func(ctx context.Context) error) error
	// Needed is how many bytes the copy is likely to have. Without them it does not even begin.
	Needed int64
	// Unpacked is how many bytes the dump is likely to have, for Progress, or 0.
	Unpacked int64
	Progress func(Progress)
	// Now is the clock, and time.Now when it is nil.
	Now func() time.Time
}

// Make makes a copy, reads all of it again, and returns its path. The caller sees to it that only one is made at a time.
//
// Files that are missing, or have other bytes than they should, do not keep a copy from being made: it is worth more than
// none. Its manifest names them, and Whole tells. After an error nothing is left. The error can be a *Problem, a *ToolError,
// a *NoSpaceError, or the one of ctx.
func Make(ctx context.Context, r Request) (path string, m *Manifest, err error) {
	if r.Now == nil {
		r.Now = time.Now
	}
	if r.Progress == nil {
		r.Progress = func(Progress) {}
	}
	if r.Dump == nil {
		r.Dump = func(ctx context.Context, copyIt func(context.Context) error) error { return copyIt(ctx) }
	}
	var total int64
	return r.Directory.put(ctx, Making, r.Needed, func(file *os.File) (string, error) {
		if err := r.write(ctx, file); err != nil {
			return "", err
		}
		total = r.Manifest.Size
		return FileName(r.Program, r.Manifest.TakenAt, r.Manifest.ID), nil
	}, nil, func(bytes int64) { r.Progress(Progress{Checking, bytes, total}) })
}

func (r *Request) write(ctx context.Context, file *os.File) error {
	m := r.Manifest
	server, err := sqlengine.Detect(ctx, r.DB)
	if err != nil {
		return err
	}
	m.Format, m.Engine, m.ServerVersion = Format, server.Engine, server.Version
	if m.Engine == sqlengine.PostgreSQL {
		if m.Schema, err = currentSchema(ctx, r.DB); err != nil {
			return err
		}
	}
	// A file can go while the database is copied, and its row would be in the copy. So those that are there now are asked for
	// again later. The list is on the disk, because there can be very many.
	before, err := r.remember(ctx)
	if err != nil {
		return err
	}
	defer before.Close()
	w, copied := newWriter(file), false
	if err := r.Dump(ctx, func(ctx context.Context) error {
		m.TakenAt = r.Now().UTC().Truncate(time.Second)
		m.Database, err = w.database(partName(m.Engine), func(to io.Writer) error {
			var dumped int64
			m.Tool, err = r.Database.dump(ctx, r.DB, server, m.Schema, writerFunc(func(data []byte) (int, error) {
				n, err := to.Write(data)
				dumped += int64(n)
				r.Progress(Progress{CopyingDatabase, dumped, r.Unpacked})
				return n, err
			}))
			return err
		})
		copied = err == nil
		return err
	}); err != nil {
		return err
	}
	if !copied {
		return errors.New("the database was not copied")
	}
	if err := r.addFiles(ctx, w, before); err != nil {
		return err
	}
	m.FinishedAt = r.Now().UTC().Truncate(time.Second)
	return w.finish(m, r.Sign)
}

type writerFunc func(data []byte) (int, error)

func (f writerFunc) Write(data []byte) (int, error) { return f(data) }

// remembered is a list of files on the disk.
type remembered struct {
	file  *os.File
	lines *bufio.Scanner
	bytes int64
}

// remember writes down which files there are.
func (r *Request) remember(ctx context.Context) (*remembered, error) {
	list, err := namelessFile("")
	if err != nil {
		return nil, err
	}
	before := &remembered{file: list}
	if r.Files == nil {
		return before, nil
	}
	to := bufio.NewWriter(list)
	err = r.Files.List(ctx, func(file File) error {
		if err := checkFileName(file.Name); err != nil {
			return err
		}
		before.bytes += max(file.Size, 0)
		_, err := fmt.Fprintf(to, "%s %d %s\n", file.Name, file.Size, file.SHA256)
		return err
	})
	if err == nil {
		err = to.Flush()
	}
	if err == nil {
		_, err = list.Seek(0, io.SeekStart)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("list the files: %w", err), list.Close())
	}
	return before, nil
}

func (r *remembered) Close() { _ = r.file.Close() } // nothing was written that anybody needs

// next returns the next file, or false at the end.
func (r *remembered) next() (File, bool, error) {
	if r.lines == nil {
		r.lines = bufio.NewScanner(r.file)
	}
	if !r.lines.Scan() {
		return File{}, false, r.lines.Err()
	}
	parts := strings.Split(r.lines.Text(), " ")
	size, err := strconv.ParseInt(parts[1], 10, 64)
	return File{parts[0], size, parts[2]}, true, err
}

// addFiles adds all files that were there before the database was copied, or are there now. Both lists have the same order.
func (r *Request) addFiles(ctx context.Context, w *writer, before *remembered) error {
	r.Manifest.Files = Files{}
	if r.Files == nil {
		return nil
	}
	old, more, err := before.next()
	if err != nil {
		return err
	}
	add := func(file File) error { return r.addFile(ctx, w, file, before.bytes) }
	// olderThan adds the files of the first list that come before a name, or all that are left.
	olderThan := func(name string, all bool) error {
		for more && (all || old.Name < name) {
			if err := add(old); err != nil {
				return err
			}
			if old, more, err = before.next(); err != nil {
				return err
			}
		}
		return nil
	}
	last := ""
	if err := r.Files.List(ctx, func(file File) error {
		if err := checkFileName(file.Name); err != nil {
			return err
		}
		if file.Name <= last {
			return fmt.Errorf("the list of files is not in order: %q comes after %q", file.Name, last)
		}
		last = file.Name
		if err := olderThan(file.Name, false); err != nil {
			return err
		}
		if more && old.Name == file.Name {
			if old, more, err = before.next(); err != nil {
				return err
			}
		}
		return add(file)
	}); err != nil {
		return err
	}
	return olderThan("", true)
}

func (r *Request) addFile(ctx context.Context, w *writer, file File, total int64) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	files := &r.Manifest.Files
	wrong := func(changed bool) {
		if len(files.Listed) < maxListed {
			files.Listed = append(files.Listed, WrongFile{file.Name, changed})
		}
	}
	content, size, err := r.Files.Open(ctx, file.Name)
	if errors.Is(err, ErrRemoved) {
		files.Removed++
		return nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		files.Missing++
		wrong(false)
		return nil
	}
	defer content.Close()
	digest, err := w.add(file.Name, size, r.Manifest.TakenAt, io.TeeReader(content, writerFunc(func(data []byte) (int, error) {
		return len(data), ctx.Err()
	})))
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if errors.Is(err, errUnreadable) && w.failed == nil {
		files.Missing++
		wrong(false)
		return nil
	}
	if err != nil {
		return err
	}
	files.Count++
	files.Bytes += size
	if file.Size >= 0 && file.Size != size || file.SHA256 != "" && file.SHA256 != digest {
		files.Changed++
		wrong(true)
	}
	r.Progress(Progress{CopyingFiles, files.Bytes, max(total, files.Bytes)})
	return nil
}
