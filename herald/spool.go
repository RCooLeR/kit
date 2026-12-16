package herald

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// spool keeps undelivered events as one file each in a directory of its own. File names start
// with the time of the first attempt, so a sorted listing is the order to replay in. The
// directory is opened as a root: no file name can lead outside it.
type spool struct {
	root *os.Root
}

const (
	spoolSuffix = ".json"
	// spoolFileMode: an event may carry private text, so only the owner reads it.
	spoolFileMode = 0o600
	spoolDirMode  = 0o700
)

func openSpool(dir string) (*spool, error) {
	if err := makeSpoolDir(dir); err != nil {
		return nil, fmt.Errorf("herald: create spool directory: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("herald: open spool directory: %w", err)
	}
	return &spool{root: root}, nil
}

func makeSpoolDir(dir string) error {
	var parents []string
	for path := filepath.Clean(dir); ; {
		_, err := os.Stat(path)
		if !errors.Is(err, os.ErrNotExist) {
			break
		}
		parent := filepath.Dir(path)
		if parent == path {
			return err
		}
		parents = append(parents, parent)
		path = parent
	}
	if err := os.MkdirAll(dir, spoolDirMode); err != nil {
		return err
	}
	// Publish new directory entries from the deepest parent back to the existing ancestor.
	for _, parent := range parents {
		file, err := os.Open(parent)
		if err != nil {
			return err
		}
		if err := syncAndCloseDirectory(file); err != nil {
			return err
		}
	}
	return nil
}

func syncAndCloseDirectory(dir *os.File) error {
	return errors.Join(syncDirectory(dir), dir.Close())
}

// put syncs both the event bytes and the directory entry before acknowledging the write.
func (s *spool) put(firstAttempt time.Time, eventID string, body []byte) error {
	if strings.ContainsAny(eventID, "/\\:\x00") {
		return errors.New("event ID cannot be used in the spool")
	}
	name := fmt.Sprintf("%020d-%s%s", firstAttempt.UnixNano(), eventID, spoolSuffix)
	temporary := rand.Text() + ".tmp"
	file, err := s.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, spoolFileMode)
	if err != nil {
		return err
	}
	defer func() { _ = s.root.Remove(temporary) }() // Remove a partial write if it still has its temporary name.
	if _, err := file.Write(body); err != nil {
		_ = file.Close() // the write error is the one worth reporting
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close() // as above
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := s.root.Rename(temporary, name); err != nil {
		return err
	}
	dir, err := s.root.Open(".")
	if err != nil {
		return fmt.Errorf("open spool directory for sync: %w", err)
	}
	if err := syncAndCloseDirectory(dir); err != nil {
		return fmt.Errorf("sync spool directory: %w", err)
	}
	return nil
}

// list returns the spooled files, oldest first. Half-written temporary files are not events.
func (s *spool) list() ([]string, error) {
	dir, err := s.root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("herald: read spool: %w", err)
	}
	defer func() { _ = dir.Close() }() // read-only: a close error loses nothing
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("herald: read spool: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), spoolSuffix) {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

func (s *spool) read(name string) ([]byte, error) {
	return s.root.ReadFile(name)
}

func (s *spool) remove(name string) error {
	if err := s.root.Remove(name); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("herald: remove spooled event: %w", err)
	}
	return nil
}

// eventIDOf returns the event ID inside a spool file name.
func eventIDOf(name string) string {
	_, id, _ := strings.Cut(strings.TrimSuffix(name, spoolSuffix), "-")
	return id
}
