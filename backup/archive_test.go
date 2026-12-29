package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/RCooLeR/kit/sqlengine"
)

var taken = time.Date(2027, 3, 1, 1, 0, 0, 0, time.UTC)

// memory is an archive that is not on the disk. room is how many bytes there are for it, or 0 for any.
type memory struct {
	data []byte
	at   int64
	room int
}

func (m *memory) WriteAt(data []byte, at int64) (int, error) {
	if m.room > 0 && int(at)+len(data) > m.room {
		return 0, fmt.Errorf("write: %w", syscall.ENOSPC)
	}
	if more := int(at) + len(data) - len(m.data); more > 0 {
		m.data = append(m.data, make([]byte, more)...)
	}
	return copy(m.data[at:], data), nil
}

func (m *memory) Write(data []byte) (int, error) {
	n, err := m.WriteAt(data, m.at)
	m.at += int64(n)
	return n, err
}

func (m *memory) Seek(at int64, _ int) (int64, error) { m.at = at; return at, nil }

func (m *memory) Truncate(size int64) error {
	if more := int(size) - len(m.data); more > 0 {
		m.data = append(m.data, make([]byte, more)...)
	}
	m.data = m.data[:size]
	return nil
}

// archived returns an archive with a dump and files, in the order in which they are given.
func archived(t *testing.T, dump string, files ...[2]string) []byte {
	t.Helper()
	to := new(memory)
	w := newWriter(to)
	m := &Manifest{Format: Format, ID: "bkr_1", Product: "Example", TakenAt: taken, Engine: sqlengine.PostgreSQL, Labels: map[string]string{"note": "Перед імпортом <&>"}, Numbers: map[string]int64{"people": 24}}
	var err error
	if m.Database, err = w.database("database.dump.gz", func(to io.Writer) error { _, err := io.WriteString(to, dump); return err }); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if _, err := w.add(file[0], int64(len(file[1])), taken, strings.NewReader(file[1])); err != nil {
			t.Fatal(err)
		}
		m.Files.Count++
		m.Files.Bytes += int64(len(file[1]))
	}
	if err := w.finish(m, nil); err != nil {
		t.Fatal(err)
	}
	return to.data
}

func checkAll(data []byte) error {
	a, err := Open(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	return a.Check(context.Background(), nil)
}

func TestArchive(t *testing.T) {
	long := strings.Repeat("a long text ", 100_000)
	data := archived(t, long, [2]string{"0a/0a11", "one"}, [2]string{"0a/0a12", ""}, [2]string{"ff/ff00", strings.Repeat("x", 512)})
	if err := checkAll(data); err != nil {
		t.Fatal(err)
	}
	a, err := Open(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if a.Labels["note"] != "Перед імпортом <&>" || a.Numbers["people"] != 24 || !a.TakenAt.Equal(taken) || a.Database.Unpacked != int64(len(long)) || a.Files.Count != 3 || a.Files.Bytes != 515 || !a.Whole() {
		t.Errorf("the manifest is %+v", a.Manifest)
	}
	dump, err := a.Dump()
	if err != nil {
		t.Fatal(err)
	}
	if text, err := io.ReadAll(dump); err != nil || string(text) != long {
		t.Errorf("the dump has %d bytes, %v", len(text), err)
	}
	var names []string
	if err := a.EachFile(t.Context(), func(name string, size int64, content io.Reader) error {
		text, err := io.ReadAll(content)
		names = append(names, fmt.Sprintf("%s %d %d", name, size, len(text)))
		return err
	}); err != nil || !slices.Equal(names, []string{"0a/0a11 3 3", "0a/0a12 0 0", "ff/ff00 512 512"}) {
		t.Errorf("the files are %q, %v", names, err)
	}

	names = nil
	if err := a.EachName(t.Context(), func(name string, size int64) error {
		names = append(names, fmt.Sprintf("%s %d", name, size))
		return nil
	}); err != nil || !slices.Equal(names, []string{"0a/0a11 3", "0a/0a12 0", "ff/ff00 512"}) {
		t.Errorf("the names are %q, %v", names, err)
	}

	// Any program for such archives can open it, without this package.
	entries, seen := tar.NewReader(bytes.NewReader(data)), map[string]string{}
	for {
		entry, err := entries.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(entries)
		if err != nil {
			t.Fatal(err)
		}
		seen[entry.Name] = string(content)
	}
	var around struct{ Manifest Manifest }
	if err := json.Unmarshal([]byte(seen["manifest.json"]), &around); err != nil || around.Manifest.ID != "bkr_1" {
		t.Errorf("the manifest is %.200s, %v", seen["manifest.json"], err)
	}
	unpacked, err := gzip.NewReader(strings.NewReader(seen["database.dump.gz"]))
	if err != nil {
		t.Fatal(err)
	}
	if text, err := io.ReadAll(unpacked); err != nil || string(text) != long || seen["files/0a/0a11"] != "one" || len(seen) != 5 {
		t.Errorf("the archive has %d entries, and a dump of %d bytes, %v", len(seen), len(text), err)
	}
}

// TestDamage changes one byte after the other, and cuts the archive off at one place after the other.
func TestDamage(t *testing.T) {
	data := archived(t, "a short dump", [2]string{"0a/0a11", "one"}, [2]string{"ff/ff00", "another one"})
	for at := range data {
		// All that follows the manifest, and of the spaces that fill its place only some.
		if at > 2000 && at < HeadSize-10 && at%101 != 0 {
			continue
		}
		changed := bytes.Clone(data)
		changed[at] ^= 0x20
		if err := checkAll(changed); !errors.Is(err, ErrDamaged) && !errors.Is(err, ErrNotACopy) && !errors.Is(err, ErrNewerFormat) {
			t.Fatalf("a change of byte %d gives %v", at, err)
		}
	}
	for _, size := range []int{0, 1, 511, 512, 2000, HeadSize - 1, HeadSize, HeadSize + 512, len(data) - 1024, len(data) - 512, len(data) - 1} {
		if err := checkAll(data[:size]); !errors.Is(err, ErrDamaged) && !errors.Is(err, ErrNotACopy) {
			t.Errorf("cut off after %d bytes: %v", size, err)
		}
	}
	if err := checkAll(append(bytes.Clone(data), 0)); !errors.Is(err, ErrDamaged) {
		t.Errorf("with a byte more: %v", err)
	}
	if err := checkAll([]byte(strings.Repeat("something else", 10_000))); !errors.Is(err, ErrNotACopy) {
		t.Errorf("another file: %v", err)
	}
	newer := &Manifest{Format: Format + 1, TakenAt: taken}
	head, err := newer.head()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHead(head); !errors.Is(err, ErrNewerFormat) {
		t.Errorf("a newer one: %v", err)
	}
}

// TestForgery opens archives that somebody has made by hand, with every digest right.
func TestForgery(t *testing.T) {
	block := func(change func(*tar.Header)) []byte {
		var to bytes.Buffer
		entry := tar.Header{Typeflag: tar.TypeReg, Name: "files/0a/0a11", Size: 3, Mode: 0o600, ModTime: taken, Format: tar.FormatGNU}
		change(&entry)
		if err := tar.NewWriter(&to).WriteHeader(&entry); err != nil {
			t.Fatal(err)
		}
		return to.Bytes()
	}
	good := archived(t, "a dump", [2]string{"0a/0a11", "one"})
	named := func(name string) func(*tar.Header) { return func(entry *tar.Header) { entry.Name = name } }
	for what, change := range map[string]func(*tar.Header){
		"nothing":           func(*tar.Header) {},
		"up":                named("files/../../etc/passwd"),
		"up inside":         named("files/0a/../../../x"),
		"absolute":          named("/etc/passwd"),
		"absolute behind":   named("files//etc/passwd"),
		"another directory": named("database.dump.gz"),
		"a drive":           named(`files/C:\x`),
		"a link": func(entry *tar.Header) {
			entry.Typeflag, entry.Linkname, entry.Size = tar.TypeSymlink, "/etc/passwd", 0
		},
		"a hard link": func(entry *tar.Header) { entry.Typeflag, entry.Linkname, entry.Size = tar.TypeLink, "/etc/passwd", 0 },
		"a directory": func(entry *tar.Header) { entry.Typeflag, entry.Name, entry.Size = tar.TypeDir, "files/0a/", 0 },
	} {
		m, err := ReadHead(good)
		if err != nil {
			t.Fatal(err)
		}
		at := m.filesAt()
		forged := bytes.Clone(good)
		copy(forged[at:], block(change))
		sum := sha256.Sum256(forged[at:])
		m.Files.SHA256 = hex.EncodeToString(sum[:])
		head, err := m.head()
		if err != nil {
			t.Fatal(err)
		}
		copy(forged, head)
		if err := checkAll(forged); what == "nothing" && err != nil || what != "nothing" && !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", what, err)
		}
		a, err := Open(bytes.NewReader(forged), int64(len(forged)))
		if err != nil {
			t.Fatal(err)
		}
		if err := a.EachFile(t.Context(), func(name string, _ int64, _ io.Reader) error {
			if name != "0a/0a11" {
				t.Errorf("%s: somebody gets the name %q", what, name)
			}
			return nil
		}); what != "nothing" && err == nil {
			t.Errorf("%s: the files can be read", what)
		}
	}
	// A dump that unpacks to more than it says is not read to its end.
	m, err := ReadHead(good)
	if err != nil {
		t.Fatal(err)
	}
	m.Database.Unpacked = 3
	head, err := m.head()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAll(append(head, good[HeadSize:]...)); !errors.Is(err, ErrDamaged) {
		t.Errorf("a dump that is longer: %v", err)
	}
	for _, sizes := range [][2]int64{{-1, 0}, {1 << 62, 0}, {0, 1 << 40}} {
		m, err := ReadHead(good)
		if err != nil {
			t.Fatal(err)
		}
		m.Database.Size += sizes[0]
		m.Files.Bytes += sizes[1]
		if head, err = m.head(); err != nil {
			t.Fatal(err)
		}
		if err := checkAll(append(head, good[HeadSize:]...)); !errors.Is(err, ErrDamaged) {
			t.Errorf("sizes that are wrong by %v: %v", sizes, err)
		}
	}
}

// TestFullDiskWhileWriting lets the disk end at every place at which something is written.
func TestFullDiskWhileWriting(t *testing.T) {
	whole := len(archived(t, strings.Repeat("dump", 1000), [2]string{"0a/0a11", "one"}))
	for room := 1; room < whole; room += 1000 {
		w := newWriter(&memory{room: room})
		m := &Manifest{Format: Format, TakenAt: taken}
		_, err := w.database("database.dump.gz", func(to io.Writer) error { _, err := io.WriteString(to, strings.Repeat("dump", 1000)); return err })
		if err == nil {
			_, err = w.add("0a/0a11", 3, taken, strings.NewReader("one"))
		}
		if err == nil {
			err = w.finish(m, nil)
		}
		if !IsNoSpace(err) {
			t.Fatalf("with room for %d of %d bytes: %v", room, whole, err)
		}
	}
}

func TestDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "somewhere", "copies")
	d, err := OpenDirectory(path, "ab12")
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the directory is %v, %v", info.Mode(), err)
	}
	data := archived(t, "a dump", [2]string{"0a/0a11", "one"})
	name := FileName("example-app", taken, "bkr_1")
	if name != "example-app-20270301-010000-bkr_1.tar" || !IsFileName(name) {
		t.Errorf("a copy is called %s", name)
	}
	receive := func(data []byte) error {
		_, err := d.Receive(t.Context(), name, int64(len(data)), func(file *os.File) error { _, err := file.Write(data); return err }, nil)
		return err
	}
	files := func() (names []string) {
		entries, err := os.ReadDir(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return names
	}
	if err := receive(data[:len(data)-1]); !errors.Is(err, ErrDamaged) || len(files()) != 0 {
		t.Errorf("one that is cut off: %v, and left are %q", err, files())
	}
	// What somebody else has there stays, as does what another program is writing.
	others := []string{"notes.txt", "example.ab12.coming", "x.cd34.coming.part", "y.ab12.new.part"}
	for _, other := range append(slices.Clone(others), "z.ab12.coming.part") {
		if err := os.WriteFile(filepath.Join(path, other), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := receive(data); err != nil {
		t.Fatal(err)
	}
	if want := append(slices.Clone(others), name); !slices.Equal(files(), slices.Sorted(slices.Values(want))) {
		t.Errorf("there are %q, want %q", files(), want)
	}
	if info, err := os.Stat(filepath.Join(path, name)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the copy is %v, %v", info.Mode(), err)
	}
	if list, err := d.List(); err != nil || len(list) != 1 || list[0] != (Found{name, int64(len(data))}) {
		t.Errorf("the list is %v, %v", list, err)
	}
	a, file, err := d.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Check(t.Context(), nil); err != nil {
		t.Error(err)
	}
	_ = file.Close()
	for _, bad := range []string{"../x-20270301-010000-a.tar", "notes.txt", "/etc/passwd", ""} {
		if _, _, err := d.Open(bad); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q can be opened: %v", bad, err)
		}
		if err := d.Remove(bad); err == nil {
			t.Errorf("%q can be deleted", bad)
		}
	}

	// A panic, a disk that is too small, and a context that ends leave nothing.
	before := files()
	func() {
		defer func() { _ = recover() }()
		_, _ = d.Receive(t.Context(), name, 1, func(*os.File) error { panic("in the middle") }, nil)
	}()
	d.free = func(string) (int64, error) { return 100, nil }
	var full *NoSpaceError
	if err := receive(data); !errors.As(err, &full) || full.Free != 100 || full.Needed != int64(len(data)) {
		t.Errorf("a disk that is too small: %v", err)
	}
	d.free = freeSpace
	if _, err := d.Receive(t.Context(), name, 1, func(*os.File) error { return syscall.ENOSPC }, nil); !errors.As(err, &full) {
		t.Errorf("a disk that is full: %v", err)
	}
	ended, end := context.WithCancel(t.Context())
	if _, err := d.Receive(ended, name, 1, func(file *os.File) error { end(); _, err := file.Write(data); return err }, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("when nobody waits any more: %v", err)
	}
	if err := os.Remove(filepath.Join(path, "x.cd34.coming.part")); err != nil {
		t.Fatal(err)
	}
	if after := files(); len(after) != len(before)-1 {
		t.Errorf("left are %q", after)
	}
	if err := d.Remove(name); err != nil {
		t.Error(err)
	}
	if err := d.Remove(name); err != nil {
		t.Errorf("deleting it twice: %v", err)
	}
}

func TestArchiveRejectsNegativeAndBombUnpacked(t *testing.T) {
	good := archived(t, "a small dump")
	for name, unpacked := range map[string]int64{
		"negative":          -1,
		"huge claim 10 TB":  10 << 40,
		"exceeds expansion": smallDatabaseUnpacked + 1,
	} {
		m, err := ReadHead(good)
		if err != nil {
			t.Fatal(err)
		}
		m.Database.Unpacked = unpacked
		head, err := m.head()
		if err != nil {
			t.Fatal(err)
		}
		if err := checkAll(append(head, good[HeadSize:]...)); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s (%d): got %v, want ErrDamaged", name, unpacked, err)
		}
	}
}

func TestWriterAddRejectsLongerContent(t *testing.T) {
	to := new(memory)
	w := newWriter(to)
	m := &Manifest{Format: Format, ID: "bkr_1", Product: "Example", TakenAt: taken, Engine: sqlengine.PostgreSQL}
	var err error
	if m.Database, err = w.database("database.dump.gz", func(to io.Writer) error { _, err := io.WriteString(to, "dump"); return err }); err != nil {
		t.Fatal(err)
	}
	if _, err := w.add("0a/0a11", 3, taken, strings.NewReader("one-extra")); !errors.Is(err, errUnreadable) {
		t.Fatalf("longer file gave %v, want errUnreadable", err)
	}
	// After rollback, adding a valid file and finishing must still yield a valid archive.
	if _, err := w.add("0a/0a12", 3, taken, strings.NewReader("two")); err != nil {
		t.Fatal(err)
	}
	m.Files.Count, m.Files.Bytes = 1, 3
	if err := w.finish(m, nil); err != nil {
		t.Fatal(err)
	}
	if err := checkAll(to.data); err != nil {
		t.Fatalf("archive after rolled-back file failed check: %v", err)
	}
}

// TestUnreadableFile takes back what a file has left in the archive that could be read only in part.
func TestUnreadableFile(t *testing.T) {
	to := new(memory)
	w := newWriter(to)
	m := &Manifest{Format: Format, TakenAt: taken}
	var err error
	if m.Database, err = w.database("database.dump.gz", func(to io.Writer) error { return nil }); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("x", 3*bufferSize)
	for i, content := range []io.Reader{strings.NewReader(big), strings.NewReader(big[1:]), io.MultiReader(strings.NewReader(big[2:]), readerFunc(func([]byte) (int, error) { return 0, fs.ErrInvalid })), strings.NewReader(big)} {
		_, err := w.add(fmt.Sprint("aa/", i), int64(len(big)), taken, content)
		if whole := i == 0 || i == 3; whole && err != nil || !whole && !errors.Is(err, errUnreadable) {
			t.Fatalf("file %d: %v", i, err)
		}
	}
	m.Files.Count, m.Files.Bytes = 2, int64(2*len(big))
	if err := w.finish(m, nil); err != nil {
		t.Fatal(err)
	}
	if err := checkAll(to.data); err != nil {
		t.Error(err)
	}
}

type readerFunc func(into []byte) (int, error)

func (f readerFunc) Read(into []byte) (int, error) { return f(into) }
