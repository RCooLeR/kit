package backup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"time"
)

const (
	bufferSize = 1 << 20
	// trailerSize is how many zeros end an archive.
	trailerSize = 2 * blockSize
	// maxDatabaseExpansion bounds how much a compressed database dump may expand during Check.
	maxDatabaseExpansion = 100
	// smallDatabaseUnpacked lets tiny or synthetic dumps pass without hitting the ratio cap.
	smallDatabaseUnpacked = 16 << 20
	// maxDatabaseUnpacked is a hard upper bound avoiding int64 overflow and absurd manifests.
	maxDatabaseUnpacked = 1 << 40
)

// Archive is a copy that somebody reads.
type Archive struct {
	Manifest
	content io.ReaderAt
}

// Open reads the manifest of an archive that has size bytes. The error can be ErrNotACopy, ErrDamaged or ErrNewerFormat.
// Call Check before you rely on the rest.
func Open(content io.ReaderAt, size int64) (*Archive, error) {
	head := make([]byte, HeadSize)
	if n, err := content.ReadAt(head, 0); n < HeadSize {
		if err == nil || errors.Is(err, io.EOF) {
			err = ErrNotACopy
		}
		return nil, err
	}
	m, err := ReadHead(head)
	if err != nil {
		return nil, err
	}
	if size != m.Size {
		return nil, fmt.Errorf("%w: it has %d bytes in place of %d", ErrDamaged, size, m.Size)
	}
	return &Archive{*m, content}, nil
}

// databaseAt and filesAt are where the parts begin.
func (m *Manifest) databaseAt() int64 { return HeadSize }

func (m *Manifest) filesAt() int64 {
	return HeadSize + blockSize + m.Database.Size + padding(m.Database.Size)
}

func damaged(format string, arguments ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrDamaged}, arguments...)...)
}

// Check reads all of the archive and compares it with the manifest. done, which can be nil, is told how many bytes it has
// read so far. The error is ErrDamaged, that of reading, or that of ctx.
func (a *Archive) Check(ctx context.Context, done func(bytes int64)) error {
	if done == nil {
		done = func(int64) {}
	}
	if a.Database.Size < 0 || a.Database.Size > a.Size || a.Database.Unpacked < 0 || a.filesAt()+trailerSize > a.Size {
		return damaged("its parts do not fit into it")
	}
	maxUnpacked := int64(smallDatabaseUnpacked)
	if a.Database.Size > maxDatabaseUnpacked/maxDatabaseExpansion {
		maxUnpacked = maxDatabaseUnpacked
	} else if limit := a.Database.Size * maxDatabaseExpansion; limit > maxUnpacked {
		maxUnpacked = limit
	}
	if a.Database.Unpacked > maxUnpacked {
		return damaged("the database size is not possible")
	}
	want, err := header(a.Database.Name, a.Database.Size, a.TakenAt)
	if err != nil {
		return damaged("the database has no possible name")
	}
	block := make([]byte, blockSize)
	if _, err := a.content.ReadAt(block, a.databaseAt()); err != nil {
		return reading(err)
	}
	if string(block) != string(want) {
		return damaged("something else stands in place of the database")
	}
	counted := &countingReader{ctx: ctx, done: done, count: a.databaseAt() + blockSize}
	digest := sha256.New()
	counted.from = io.NewSectionReader(a.content, a.databaseAt()+blockSize, a.Database.Size)
	packed := io.TeeReader(counted, digest)
	unpacked, err := gzip.NewReader(bufio.NewReaderSize(packed, bufferSize))
	if err != nil {
		return a.unreadable(ctx, err, "the database cannot be unpacked")
	}
	// A few bytes can unpack to very many, so nothing beyond the size that it should have is read.
	size, err := io.Copy(io.Discard, io.LimitReader(unpacked, a.Database.Unpacked+1))
	if err != nil {
		return a.unreadable(ctx, err, "the database cannot be unpacked")
	}
	if _, err := io.Copy(io.Discard, packed); err != nil {
		return a.unreadable(ctx, err, "the database cannot be read")
	}
	if size != a.Database.Unpacked || hex.EncodeToString(digest.Sum(nil)) != a.Database.SHA256 {
		return damaged("the database is not as it was written")
	}
	counted.from = io.NewSectionReader(a.content, a.filesAt()-padding(a.Database.Size), padding(a.Database.Size))
	zeros, err := io.ReadAll(counted)
	if err != nil {
		return reading(err)
	}
	if strings.Trim(string(zeros), "\x00") != "" {
		return damaged("there is something behind the database")
	}
	return a.eachFile(ctx, done, func(_ string, _ int64, content io.Reader) error {
		_, err := io.Copy(io.Discard, content)
		return err
	})
}

// unreadable tells an error of the disk or of ctx from one of the content.
func (a *Archive) unreadable(ctx context.Context, err error, what string) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if failed, ok := errors.AsType[*readError](err); ok {
		return failed
	}
	return damaged("%s", what)
}

// readError is an error of the disk.
type readError struct{ error }

func (e *readError) Unwrap() error { return e.error }

func reading(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return damaged("its end is missing")
	}
	return fmt.Errorf("read a copy: %w", err)
}

// countingReader tells how much was read, and ends with ctx.
type countingReader struct {
	ctx   context.Context
	from  io.Reader
	done  func(int64)
	count int64
}

func (r *countingReader) Read(into []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, context.Cause(r.ctx)
	}
	n, err := r.from.Read(into)
	r.count += int64(n)
	r.done(r.count)
	if err != nil && !errors.Is(err, io.EOF) {
		err = &readError{fmt.Errorf("read a copy: %w", err)}
	}
	return n, err
}

// Dump returns what the tool has written, unpacked. Close it.
func (a *Archive) Dump() (io.ReadCloser, error) {
	unpacked, err := gzip.NewReader(bufio.NewReaderSize(
		io.NewSectionReader(a.content, a.databaseAt()+blockSize, a.Database.Size), bufferSize))
	if err != nil {
		return nil, damaged("the database cannot be unpacked")
	}
	return unpacked, nil
}

// EachFile calls do with every file in the order of their names. After the last one it returns ErrDamaged when any of them
// was not as it was written, so whoever puts files somewhere keeps them apart until then.
func (a *Archive) EachFile(ctx context.Context, do func(name string, size int64, content io.Reader) error) error {
	return a.eachFile(ctx, func(int64) {}, do)
}

// EachName calls do with the name and the size of every file, without reading what is in them. Check the copy before.
func (a *Archive) EachName(ctx context.Context, do func(name string, size int64) error) error {
	// A section can be moved in, so the reader of the tar archive jumps over the contents.
	entries := tar.NewReader(io.NewSectionReader(a.content, a.filesAt(), a.Size-a.filesAt()))
	for {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		entry, err := entries.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return a.unreadable(ctx, err, "the files cannot be read")
		}
		name, found := strings.CutPrefix(entry.Name, filesPrefix)
		if !found || entry.Typeflag != tar.TypeReg {
			return damaged("there is something among the files that is none of them")
		}
		if err := checkFileName(name); err != nil {
			return err
		}
		if err := do(name, entry.Size); err != nil {
			return err
		}
	}
}

func (a *Archive) eachFile(ctx context.Context, done func(int64), do func(name string, size int64, content io.Reader) error) error {
	digest := sha256.New()
	counted := &countingReader{ctx: ctx, done: done, count: a.filesAt(),
		from: io.NewSectionReader(a.content, a.filesAt(), a.Size-a.filesAt())}
	all := io.TeeReader(bufio.NewReaderSize(counted, bufferSize), digest)
	entries := tar.NewReader(all)
	var count, bytes int64
	last := ""
	for {
		entry, err := entries.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return a.unreadable(ctx, err, "the files cannot be read")
		}
		name, found := strings.CutPrefix(entry.Name, filesPrefix)
		if !found || entry.Typeflag != tar.TypeReg {
			return damaged("there is something among the files that is none of them")
		}
		if err := checkFileName(name); err != nil {
			return err
		}
		if name <= last {
			return damaged("the files are in another order")
		}
		content := &fileReader{from: entries}
		if err := do(name, entry.Size, content); err != nil {
			if content.err != nil {
				return a.unreadable(ctx, content.err, "a file cannot be read")
			}
			return err
		}
		last, count, bytes = name, count+1, bytes+entry.Size
	}
	if _, err := io.Copy(io.Discard, all); err != nil {
		return a.unreadable(ctx, err, "its end cannot be read")
	}
	if count != a.Files.Count || bytes != a.Files.Bytes || hex.EncodeToString(digest.Sum(nil)) != a.Files.SHA256 {
		return damaged("the files are not as they were written")
	}
	return nil
}

// fileReader keeps the error of the archive apart from those of whoever reads the file.
type fileReader struct {
	from io.Reader
	err  error
}

func (r *fileReader) Read(into []byte) (int, error) {
	n, err := r.from.Read(into)
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = err
	}
	return n, err
}

// output is a file on the disk that an archive is written to.
type output interface {
	io.Writer
	io.WriterAt
	io.Seeker
	Truncate(size int64) error
}

// writer writes an archive. The parts come in the order database, add, finish.
type writer struct {
	file output
	out  *bufio.Writer
	// at is where the next byte goes.
	at int64
	// files is the digest of everything behind the database.
	files hash.Hash
	// failed is the first error of the disk. Nothing more is written after it.
	failed error
}

func newWriter(file output) *writer {
	return &writer{file: file, out: bufio.NewWriterSize(file, bufferSize), files: sha256.New()}
}

func (w *writer) Write(data []byte) (int, error) {
	if w.failed != nil {
		return 0, w.failed
	}
	n, err := w.out.Write(data)
	w.at += int64(n)
	if err != nil {
		w.failed = fmt.Errorf("write a copy: %w", err)
	}
	return n, w.failed
}

// goTo drops everything from a place on, and goes on there.
func (w *writer) goTo(at int64) error {
	if w.failed != nil {
		return w.failed
	}
	err := w.out.Flush()
	if err == nil {
		err = w.file.Truncate(at)
	}
	if err == nil {
		_, err = w.file.Seek(at, io.SeekStart)
	}
	if err != nil {
		w.failed = fmt.Errorf("write a copy: %w", err)
		return w.failed
	}
	w.at = at
	return nil
}

// database writes the part of the database, after dropping what was there of it before. dump writes the dump to what it gets.
func (w *writer) database(name string, dump func(to io.Writer) error) (Part, error) {
	if err := w.goTo(HeadSize + blockSize); err != nil { // the room before it is filled at the end
		return Part{}, err
	}
	digest := sha256.New()
	packed, err := gzip.NewWriterLevel(io.MultiWriter(w, digest), gzip.BestSpeed)
	if err != nil {
		return Part{}, err
	}
	counted := &countingWriter{to: packed}
	if err := dump(counted); err != nil {
		if w.failed != nil {
			return Part{}, w.failed
		}
		return Part{}, err
	}
	if err := packed.Close(); err != nil {
		return Part{}, err
	}
	part := Part{Name: name, Size: w.at - HeadSize - blockSize, SHA256: hex.EncodeToString(digest.Sum(nil)), Unpacked: counted.count}
	_, err = w.Write(make([]byte, padding(part.Size)))
	return part, err
}

type countingWriter struct {
	to    io.Writer
	count int64
}

func (w *countingWriter) Write(data []byte) (int, error) {
	n, err := w.to.Write(data)
	w.count += int64(n)
	return n, err
}

// errUnreadable means that a file could not be read to its end. Nothing of it is in the archive.
var errUnreadable = errors.New("the file cannot be read")

// add writes one file and returns its digest.
func (w *writer) add(name string, size int64, at time.Time, content io.Reader) (string, error) {
	if err := checkFileName(name); err != nil {
		return "", err
	}
	block, err := header(filesPrefix+name, size, at)
	if err != nil {
		return "", err
	}
	begin := w.at
	before, err := w.files.(hash.Cloner).Clone()
	if err != nil {
		return "", err
	}
	digest, to := sha256.New(), io.MultiWriter(w, w.files)
	if _, err := to.Write(block); err != nil {
		return "", err
	}
	// One byte more would show that the file is longer than somebody said.
	written, err := io.Copy(io.MultiWriter(to, digest), io.LimitReader(content, size))
	if w.failed != nil {
		return "", w.failed
	}
	if err == nil && written == size {
		var extra [1]byte
		if n, extraErr := io.ReadFull(content, extra[:]); n > 0 || extraErr != nil && !errors.Is(extraErr, io.EOF) {
			err = errUnreadable
		}
	}
	if err != nil || written != size {
		w.files = before
		return "", errors.Join(errUnreadable, w.goTo(begin))
	}
	_, err = to.Write(make([]byte, padding(size)))
	return hex.EncodeToString(digest.Sum(nil)), err
}

// finish writes the end, and then the beginning, which makes an archive of it. sign can be nil.
func (w *writer) finish(m *Manifest, sign func(manifest []byte) string) error {
	if _, err := io.MultiWriter(w, w.files).Write(make([]byte, trailerSize)); err != nil {
		return err
	}
	if err := w.out.Flush(); err != nil {
		return fmt.Errorf("write a copy: %w", err)
	}
	m.Files.SHA256, m.Size = hex.EncodeToString(w.files.Sum(nil)), w.at
	block, err := header(m.Database.Name, m.Database.Size, m.TakenAt)
	if err != nil {
		return err
	}
	if _, err := w.file.WriteAt(block, HeadSize); err != nil {
		return fmt.Errorf("write a copy: %w", err)
	}
	if sign != nil {
		text, err := m.Signed()
		if err != nil {
			return fmt.Errorf("sign a manifest: %w", err)
		}
		m.Signature = sign(text)
	}
	head, err := m.head()
	if err != nil {
		return err
	}
	if _, err := w.file.WriteAt(head, 0); err != nil {
		return fmt.Errorf("write a copy: %w", err)
	}
	return nil
}
