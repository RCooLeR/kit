// Package offsite keeps copies of package backup at a second place: another folder of the server, such as a network drive,
// or a storage that works like Amazon S3. A copy there is the same file with the same name as here.
//
// Whoever sets a place up learns in time what is wrong with it: Try writes, reads and deletes something small, and every
// error of this package is a Problem with a code and what a text about it needs. None has a key in it, nor what the storage
// says in its own words.
package offsite

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"

	"github.com/RCooLeR/kit/backup"
)

// Place is where copies lie. It is safe for concurrent use, but a copy must not be sent there twice at the same time.
type Place interface {
	// Try writes something small, reads it and deletes it. It returns how many bytes are free, or -1 when nobody knows.
	Try(ctx context.Context) (free int64, err error)
	// List returns the files that have names of copies, also those of others.
	List(ctx context.Context) ([]backup.Found, error)
	// Manifest reads only the beginning of a copy. Besides a *Problem the error can be one of backup.ReadHead.
	Manifest(ctx context.Context, name string) (*backup.Manifest, error)
	// Send brings a copy there, and looks afterwards whether it has arrived as a whole. A copy that is there already is not
	// sent again.
	Send(ctx context.Context, s Sending) error
	// Fetch writes a copy to a file from its beginning. Whoever gets it checks it.
	Fetch(ctx context.Context, name string, size int64, to *os.File, done func(bytes int64)) error
	// Remove deletes a copy. It is no error when it is gone already.
	Remove(ctx context.Context, name string) error
	// Close ends the connections.
	Close()
}

// Sending is a copy on its way.
type Sending struct {
	Name    string
	Content *os.File
	Size    int64
	// Token is what Begun was told when the same copy was sent before and did not arrive, or empty.
	Token string
	Begun func(token string) error
	Done  func(bytes int64)
}

// ProblemCode is what is wrong with a place.
type ProblemCode string

// Problems identify folder and bucket failures.
const (
	// FolderMissing reports the folder path and the server user.
	FolderMissing     ProblemCode = "folder_missing"
	NotAFolder        ProblemCode = "not_a_folder"
	FolderNotReadable ProblemCode = "folder_not_readable"
	FolderNotWritable ProblemCode = "folder_not_writable"
	// SameFolder means that the copies of this server, or its files, are in the folder or around it.
	SameFolder ProblemCode = "same_folder"
	// TooLittleSpace has Free, Needed and Copies.
	TooLittleSpace ProblemCode = "too_little_space"
	// FolderFailed has the Step that failed.
	FolderFailed ProblemCode = "folder_failed"

	// NoAnswer reports the host and the elapsed wait.
	NoAnswer       ProblemCode = "no_answer" // Seconds is how long somebody has waited
	HostUnknown    ProblemCode = "host_unknown"
	AddressRefused ProblemCode = "address_refused"
	BadCertificate ProblemCode = "bad_certificate"
	NotAStorage    ProblemCode = "not_a_storage"
	KeysRefused    ProblemCode = "keys_refused"
	// KeysUnreadable means that the program has the secret key, and cannot read it any more.
	KeysUnreadable ProblemCode = "keys_unreadable"
	// StepNotAllowed means that the keys work, but do not allow the Step.
	StepNotAllowed ProblemCode = "step_not_allowed"
	BucketMissing  ProblemCode = "bucket_missing" // with Bucket and Region
	WrongRegion    ProblemCode = "wrong_region"   // Expected is the right one, or empty
	// ClockWrong means that the time of this server is not that of the storage.
	ClockWrong    ProblemCode = "clock_wrong"
	StorageFull   ProblemCode = "storage_full"
	StorageFailed ProblemCode = "storage_failed"

	// ContentChanged means that a place gives back something else than it got.
	ContentChanged ProblemCode = "content_changed"
	// CopiesGone means that none of the copies is there any more that were. Copies is how many that were.
	CopiesGone ProblemCode = "copies_gone"
	// OtherProblem is none of these.
	OtherProblem ProblemCode = "other"
)

// ProblemCodes lists all of them.
func ProblemCodes() []ProblemCode {
	return []ProblemCode{FolderMissing, NotAFolder, FolderNotReadable, FolderNotWritable, SameFolder,
		TooLittleSpace, FolderFailed, NoAnswer, HostUnknown, AddressRefused, BadCertificate, NotAStorage,
		KeysRefused, KeysUnreadable, StepNotAllowed, BucketMissing, WrongRegion,
		ClockWrong, StorageFull, StorageFailed, ContentChanged, CopiesGone, OtherProblem}
}

// Step is what was being done at a place.
type Step string

// Steps identify the operation that failed.
const (
	Writing  Step = "write"
	Reading  Step = "read"
	Listing  Step = "list"
	Deleting Step = "delete"
)

// Steps lists all of them.
func Steps() []Step { return []Step{Writing, Reading, Listing, Deleting} }

// Problem is an error at a place, with what a text about it needs. Members that a code does not have are empty.
type Problem struct {
	Code     ProblemCode `json:"code"`
	Step     Step        `json:"step,omitempty"`
	Path     string      `json:"path,omitempty"`
	User     string      `json:"user,omitempty"`
	Host     string      `json:"host,omitempty"`
	Bucket   string      `json:"bucket,omitempty"`
	Region   string      `json:"region,omitempty"`
	Expected string      `json:"expected,omitempty"`
	Answer   string      `json:"answer,omitempty"`
	Seconds  int         `json:"seconds,omitempty"`
	Free     int64       `json:"free,omitempty"`
	Needed   int64       `json:"needed,omitempty"`
	Copies   int         `json:"copies,omitempty"`

	cause error
}

// Error is for the log of the server.
func (p *Problem) Error() string {
	text := "the second place for copies: " + string(p.Code)
	for _, one := range [][2]string{{"step", string(p.Step)}, {"path", p.Path}, {"host", p.Host},
		{"bucket", p.Bucket}, {"region", p.Region}, {"expected", p.Expected}, {"answer", p.Answer}} {
		if one[1] != "" {
			text += ", " + one[0] + " " + one[1]
		}
	}
	return text
}

func (p *Problem) Unwrap() error { return p.cause }

// ProblemOf returns the problem in an error, or OtherProblem.
func ProblemOf(err error) *Problem {
	if problem, ok := errors.AsType[*Problem](err); ok {
		return problem
	}
	return &Problem{Code: OtherProblem, cause: err}
}

// ServerUser returns whom this program runs as, for whoever has to give that user a right.
func ServerUser() string {
	if current, err := user.Current(); err == nil && current.Username != "" {
		return current.Username
	}
	return strconv.Itoa(os.Getuid())
}

// errChanged is what a place gives back in place of what it got.
func errChanged(step Step) error {
	return &Problem{Code: ContentChanged, Step: step, cause: errors.New("the content is not what was written")}
}

func wrapped(what string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", what, err)
}
