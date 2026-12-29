package backup

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"time"

	"github.com/RCooLeR/kit/sqlengine"
)

// Format is the form of the archives that this package writes. It goes up with every new member of a manifest as well: a program
// takes one that it would write in another way for damaged.
const Format = 1

const (
	blockSize    = 512
	manifestName = "manifest.json"
	manifestSize = 64 << 10
	filesPrefix  = "files/"
	// maxListed is how many names of files a manifest has that are not as they should be.
	maxListed = 100
)

// HeadSize is how many bytes at the beginning of an archive are enough for ReadHead.
const HeadSize = blockSize + manifestSize

// Manifest says what an archive has. It stands at its beginning, so nobody has to fetch all of an archive to know what
// is in it.
type Manifest struct {
	Format int `json:"format"`
	// ID is the name of the copy, which the program gives, and which stays the same wherever a file with it lies.
	ID string `json:"id"`
	// Product and ProductVersion are the program that has made it.
	Product        string `json:"product"`
	ProductVersion string `json:"product_version"`
	// KeyFingerprint says to which key the secrets in the database belong, and so whose copy it is. The key itself is
	// never in a copy.
	KeyFingerprint string `json:"key_fingerprint"`
	// TakenAt is right before the moment of the database that is in the copy, and FinishedAt when all of it was there.
	TakenAt    time.Time `json:"taken_at"`
	FinishedAt time.Time `json:"finished_at"`

	Engine sqlengine.Engine `json:"engine"`
	// ServerVersion and Tool are as the server and the tool call themselves.
	ServerVersion string `json:"server_version"`
	Tool          string `json:"tool"`
	// Schema is where the tables are on PostgreSQL. They come back to a schema of the same name.
	Schema string `json:"schema,omitempty"`
	// SchemaVersion is the newest migration that the database has.
	SchemaVersion int64 `json:"schema_version"`

	// Labels and Numbers are what the program wants to know about a copy without opening it.
	Labels  map[string]string `json:"labels,omitempty"`
	Numbers map[string]int64  `json:"numbers,omitempty"`

	Database Part  `json:"database"`
	Files    Files `json:"files"`
	// Size is how many bytes the whole archive has.
	Size int64 `json:"size"`

	// Signature is what the program makes of the rest: see Signed. It is empty when nobody signs.
	Signature string `json:"signature,omitempty"`
}

// Signed returns what a signature is about: the manifest without it. The digests of everything else are in there, so whoever
// can check it knows that nobody has changed or made up the copy. A digest alone shows only damage.
func (m *Manifest) Signed() ([]byte, error) {
	plain := *m
	plain.Signature = ""
	return json.Marshal(plain)
}

// Part is the dump of the database.
type Part struct {
	Name string `json:"name"`
	// Size and SHA256 are those of the bytes in the archive, and Unpacked is how many the dump has.
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	Unpacked int64  `json:"unpacked"`
}

// Files is everything behind the database.
type Files struct {
	Count int64 `json:"count"`
	Bytes int64 `json:"bytes"`
	// SHA256 is that of all bytes from the end of the database to the end of the archive: names, contents and order.
	SHA256 string `json:"sha256"`

	// Missing files should be there, and are not. Changed ones have other bytes than they should, and are in the archive
	// as they are. Listed has the names of the first of both.
	Missing int64       `json:"missing"`
	Changed int64       `json:"changed"`
	Listed  []WrongFile `json:"listed,omitempty"`
	// Removed files went on purpose while the copy was made. Nothing is wrong with that.
	Removed int64 `json:"removed"`
}

// WrongFile is a file that is not in the archive as it should be.
type WrongFile struct {
	Name string `json:"name"`
	// Changed is false for one that is missing.
	Changed bool `json:"changed"`
}

// Whole reports whether every file is there with the bytes that it should have.
func (m *Manifest) Whole() bool { return m.Files.Missing == 0 && m.Files.Changed == 0 }

// Why an archive cannot be used.
var (
	// ErrNotACopy means that a file is something else, or was never finished.
	ErrNotACopy = errors.New("this is no complete copy")
	// ErrDamaged means that an archive is not as it was written.
	ErrDamaged = errors.New("the copy is damaged")
	// ErrNewerFormat means that a newer program has written it.
	ErrNewerFormat = errors.New("a newer program has made this copy")
)

// envelope is what stands in the archive. The digest covers the exact bytes of the manifest.
type envelope struct {
	Manifest json.RawMessage `json:"manifest"`
	SHA256   string          `json:"sha256"`
}

// head writes the beginning of an archive. It always has HeadSize bytes, so it can be written once everything else is
// there and known.
func (m *Manifest) head() ([]byte, error) {
	text, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("write a manifest: %w", err)
	}
	if text, err = json.Marshal(envelope{text, digestOf(text)}); err != nil {
		return nil, fmt.Errorf("write a manifest: %w", err)
	}
	if len(text) >= manifestSize {
		return nil, fmt.Errorf("a manifest has %d bytes, and there is room for %d", len(text), manifestSize-1)
	}
	block, err := header(manifestName, manifestSize, m.TakenAt)
	if err != nil {
		return nil, err
	}
	block = append(block, text...)
	block = append(block, bytes.Repeat([]byte{' '}, HeadSize-1-len(block))...)
	return append(block, '\n'), nil
}

// ReadHead reads the manifest from the first HeadSize bytes of an archive. It says nothing about the rest: see
// Archive.Check.
func ReadHead(head []byte) (*Manifest, error) {
	if len(head) < HeadSize || !bytes.HasPrefix(head, []byte(manifestName+"\x00")) {
		return nil, ErrNotACopy
	}
	head = head[:HeadSize]
	var around envelope
	decoder := json.NewDecoder(bytes.NewReader(head[blockSize:]))
	if err := decoder.Decode(&around); err != nil || len(around.Manifest) == 0 {
		return nil, ErrNotACopy
	}
	// A manifest of another format can look different altogether, so this is read first.
	var version struct{ Format int }
	if err := json.Unmarshal(around.Manifest, &version); err != nil {
		return nil, ErrDamaged
	}
	if digestOf(around.Manifest) != around.SHA256 {
		return nil, ErrDamaged
	}
	if version.Format > Format {
		return nil, ErrNewerFormat
	}
	m := new(Manifest)
	if err := json.Unmarshal(around.Manifest, m); err != nil || m.Format != Format {
		return nil, ErrDamaged
	}
	// Everything around the manifest is as this package writes it, to the last byte.
	if again, err := m.head(); err != nil || !bytes.Equal(again, head) {
		return nil, ErrDamaged
	}
	return m, nil
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// header returns the block that stands before a file in the archive.
func header(name string, size int64, at time.Time) ([]byte, error) {
	var block bytes.Buffer
	err := tar.NewWriter(&block).WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name,
		Size: size, Mode: 0o600, ModTime: at, Format: tar.FormatGNU})
	if err == nil && block.Len() != blockSize {
		err = errors.New("the name is too long")
	}
	if err != nil {
		return nil, fmt.Errorf("write the header of %s: %w", name, err)
	}
	return block.Bytes(), nil
}

// padding returns how many zeros follow a file of some size.
func padding(size int64) int64 { return (blockSize - size%blockSize) % blockSize }

var plainName = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,90}$`)

// checkFileName refuses names that would lead out of a directory, or that mean different things on different systems. The
// files of a program have names that it gives them itself, so nobody misses the others.
func checkFileName(name string) error {
	if !plainName.MatchString(name) || !fs.ValidPath(name) || name == "." || strings.HasPrefix(name, "-") {
		return fmt.Errorf("%w: %q cannot be the name of a file in it", ErrDamaged, name)
	}
	return nil
}
