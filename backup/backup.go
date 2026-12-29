// Package backup makes copies of a program's database and files, reads them, and loads the database of one into an empty
// database. It knows nothing of the program: the caller says what it is called, which files there are, and what else is to
// stand in a copy.
//
// # What a copy is
//
// One file, a tar archive that every system can open:
//
//	manifest.json      what is in it, with digests: see Manifest
//	database.….gz      what the database's own tool has written, packed
//	files/…            the files
//
// The manifest stands first and always has the same size, so the first HeadSize bytes of an archive say what it is. Every
// byte of an archive is covered: Check finds one that has changed, as well as an end that is missing. The program can sign
// the manifest, and so everything. A copy is not encrypted.
//
// # How one is made
//
// Make lets pg_dump, mysqldump or mariadb-dump write the database as it was at one moment, while everybody goes on working.
// The files come after it. They never change once they are there, and one that was added after that moment does no harm, so
// the files fit the database. Everything is streamed, and memory does not grow with a copy.
//
// A copy has another name until all of it was written and read again. So a file with the name of a copy is complete, whatever
// happened to the process that made it.
//
// # Passwords
//
// The tools get the password in a file that has no name any more when they start, over a descriptor that they inherit. So it
// is not among their arguments or in their environment, and nothing is left of it when a process is killed.
package backup

import (
	"context"
	"errors"
	"io"
)

// File is one of the files of the program, by the name that it has in the directory for them.
type File struct {
	Name string
	// Size and SHA256, in hexadecimal digits, are what it should have. A negative size and an empty digest say nothing.
	Size   int64
	SHA256 string
}

// Source has the files of the program.
type Source interface {
	// List calls yield with every file there should be, in the order of the bytes of their names, and returns its error.
	// It is called twice: files that are there only before the database was copied or only after it are both wanted.
	List(ctx context.Context, yield func(File) error) error
	// Open returns the content of a file, and how many bytes that has. The error is ErrRemoved for one that has gone
	// since on purpose, and any other error means that it is missing.
	Open(ctx context.Context, name string) (content io.ReadCloser, size int64, err error)
}

// ErrRemoved means that a file is not there any more because nobody needs it.
var ErrRemoved = errors.New("the file was removed")

// Phase is what is being done to a copy.
type Phase string

// Phases run in the order listed below.
const (
	CopyingDatabase Phase = "database"
	CopyingFiles    Phase = "files"
	// Checking reads the finished copy again.
	Checking Phase = "checking"
)

// Phases lists all of them.
func Phases() []Phase { return []Phase{CopyingDatabase, CopyingFiles, Checking} }

// Progress is how far a copy has come.
type Progress struct {
	Phase Phase
	// Done is how many bytes of this phase are done, of the dump before it was packed. Total can be 0 for the database: nobody
	// knows then.
	Done, Total int64
}
