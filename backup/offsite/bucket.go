package offsite

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/RCooLeR/kit/backup"
	"github.com/RCooLeR/kit/s3"
)

// BucketSettings say where a storage is. The secret key is not among them.
type BucketSettings struct {
	Address string `json:"address"`
	Bucket  string `json:"bucket"`
	// Folder is where in the bucket the copies are, or empty.
	Folder    string `json:"folder"`
	Region    string `json:"region"`
	AccessKey string `json:"access_key"`
	// HostStyle is how the storage wants to be asked: see s3.Place. TryBucket finds it out.
	HostStyle bool `json:"host_style"`
}

var folderName = regexp.MustCompile(`^[^\x00-\x1f\\]{1,200}$`)

// CleanFolder returns the name of a folder in a bucket without the slashes around it, or false when it cannot be one.
func CleanFolder(name string) (string, bool) {
	name = strings.Trim(strings.TrimSpace(name), "/")
	if name == "" {
		return "", true
	}
	return name, folderName.MatchString(name) && path.Clean(name) == name && name != "." && name != ".." && !strings.HasPrefix(name, "../")
}

func (b BucketSettings) place(secretKey string) s3.Place {
	return s3.Place{Address: b.Address, Bucket: b.Bucket, Region: b.Region,
		HostStyle: b.HostStyle, AccessKey: b.AccessKey, SecretKey: secretKey}
}

// Bucket is a part of a storage that works like Amazon S3.
type Bucket struct {
	settings BucketSettings
	client   *s3.Client
	prefix   string
	pause    time.Duration
}

// NewBucket returns the storage with these settings. Nothing is asked yet.
func NewBucket(settings BucketSettings, secretKey string) (*Bucket, error) {
	client, err := s3.New(settings.place(secretKey))
	if err != nil {
		return nil, err
	}
	b := &Bucket{settings: settings, client: client, pause: 2 * time.Second}
	if settings.Folder != "" {
		b.prefix = settings.Folder + "/"
	}
	return b, nil
}

// TryBucket finds out how a storage wants to be asked, and tries it. It returns the settings with that.
func TryBucket(ctx context.Context, settings BucketSettings, secretKey string) (BucketSettings, error) {
	return findBucket(settings, secretKey, func(b *Bucket) error {
		_, err := b.Try(ctx)
		return err
	})
}

// FindBucket is TryBucket for whoever only wants to read what is there: it writes nothing, and the keys need no right to.
func FindBucket(ctx context.Context, settings BucketSettings, secretKey string) (BucketSettings, error) {
	return findBucket(settings, secretKey, func(b *Bucket) error {
		_, err := b.List(ctx)
		return err
	})
}

func findBucket(settings BucketSettings, secretKey string, ask func(b *Bucket) error) (BucketSettings, error) {
	natural := settings.place(secretKey).Natural()
	settings.HostStyle, settings.Region = natural.HostStyle, natural.Region
	try := func(settings BucketSettings) error {
		b, err := NewBucket(settings, secretKey)
		if err != nil {
			return err
		}
		defer b.Close()
		b.client.Once()
		return ask(b)
	}
	err := try(settings)
	problem := ProblemOf(err)
	if err != nil && problem.Code == WrongRegion && settings.Region == "" && problem.Expected != "" {
		// Nobody has said a region, and the storage names it.
		settings.Region = problem.Expected
		err = try(settings)
		problem = ProblemOf(err)
	}
	if err != nil && (problem.Code == NotAStorage ||
		strings.HasSuffix(problem.Answer, " SecondLevelDomainForbidden") || strings.HasSuffix(problem.Answer, " InvalidRequest")) {
		other := settings
		if other.HostStyle = !settings.HostStyle; try(other) == nil {
			return other, nil
		}
	}
	return settings, err
}

// Close implements Place.
func (b *Bucket) Close() { b.client.Close() }

var (
	keyCodes = []string{"SignatureDoesNotMatch", "InvalidAccessKeyId", "InvalidAccessKey",
		"InvalidClientTokenId", "InvalidToken", "ExpiredToken", "AuthFailure", "Unauthorized", "NotSignedUp"}
	regionCodes = []string{"AuthorizationHeaderMalformed", "PermanentRedirect",
		"TemporaryRedirect", "InvalidRegion", "IllegalLocationConstraintException"}
	fullCodes = []string{"InsufficientStorage", "QuotaExceeded", "XMinioStorageFull", "StorageLimitExceeded", "QuotaExceededException"}
)

// problem turns an error of the storage into one of this package.
func (b *Bucket) problem(step Step, err error) error {
	if err == nil {
		return nil
	}
	if known, ok := errors.AsType[*Problem](err); ok {
		return known
	}
	p := &Problem{Step: step, Host: b.client.Host(), cause: err}
	refused, answered := errors.AsType[*s3.Error](err)
	if !answered {
		switch {
		case errors.Is(err, s3.ErrNoAnswer):
			p.Code, p.Seconds = NoAnswer, int(s3.Patience/time.Second)
		case errors.Is(err, s3.ErrUnknownHost):
			p.Code = HostUnknown
		case errors.Is(err, s3.ErrAddressRefused):
			p.Code = AddressRefused
		case errors.Is(err, s3.ErrCertificate):
			p.Code = BadCertificate
		case errors.Is(err, s3.ErrNotFound):
			p.Code = ContentChanged
		default:
			return err // that of ctx, or of the disk of this server
		}
		return p
	}
	p.Answer = refused.Answer()
	is := func(codes []string) bool {
		for _, code := range codes {
			if refused.Code == code {
				return true
			}
		}
		return false
	}
	switch {
	case refused.Code == "NoSuchBucket" || refused.Code == "InvalidBucketName":
		p.Code, p.Bucket, p.Region = BucketMissing, b.settings.Bucket, b.settings.Region
	case is(keyCodes) || refused.Status == http.StatusUnauthorized:
		p.Code = KeysRefused
	case is(regionCodes):
		p.Code, p.Region, p.Expected = WrongRegion, b.settings.Region, refused.Region
	case refused.Code == "RequestTimeTooSkewed":
		p.Code = ClockWrong
	case is(fullCodes) || refused.Status == http.StatusInsufficientStorage:
		p.Code = StorageFull
	case refused.Status >= 500:
		p.Code = StorageFailed
	case refused.Code == "":
		p.Code = NotAStorage
	case refused.Status == http.StatusForbidden:
		p.Code = StepNotAllowed
	default:
		p.Code = StorageFailed
	}
	return p
}

// Try implements Place.
func (b *Bucket) Try(ctx context.Context) (int64, error) {
	key, sample := b.prefix+"backup-test-"+strings.ToLower(rand.Text())+".txt", []byte(rand.Text())
	if err := b.client.Put(ctx, s3.Upload{Key: key, Content: bytes.NewReader(sample), Size: int64(len(sample))}); err != nil {
		return 0, b.problem(Writing, err)
	}
	read := func() error {
		body, err := b.client.Get(ctx, key, 0, 0)
		if err != nil {
			return b.problem(Reading, err)
		}
		defer body.Close()
		content, err := io.ReadAll(io.LimitReader(body, int64(len(sample))+1))
		if err != nil {
			return b.problem(Reading, err)
		}
		if !bytes.Equal(content, sample) {
			return errChanged(Reading)
		}
		_, err = b.client.List(ctx, key)
		return b.problem(Listing, err)
	}()
	// Whatever went wrong, the sample does not stay.
	if err := b.client.Delete(ctx, key); err != nil && read == nil {
		return 0, b.problem(Deleting, err)
	}
	return -1, read
}

// List implements Place.
func (b *Bucket) List(ctx context.Context) ([]backup.Found, error) {
	objects, err := b.client.List(ctx, b.prefix)
	if err != nil {
		return nil, b.problem(Listing, err)
	}
	var list []backup.Found
	for _, one := range objects {
		if name := strings.TrimPrefix(one.Key, b.prefix); backup.IsFileName(name) {
			list = append(list, backup.Found{Name: name, Size: one.Size})
		}
	}
	return list, nil
}

// head reads the beginning of a copy.
func (b *Bucket) head(ctx context.Context, name string) ([]byte, error) {
	body, err := b.client.Get(ctx, b.prefix+name, 0, backup.HeadSize)
	if err != nil {
		return nil, b.problem(Reading, err)
	}
	defer body.Close()
	head, err := io.ReadAll(io.LimitReader(body, backup.HeadSize))
	return head, b.problem(Reading, err)
}

// Manifest implements Place.
func (b *Bucket) Manifest(ctx context.Context, name string) (*backup.Manifest, error) {
	head, err := b.head(ctx, name)
	if err != nil {
		return nil, err
	}
	return backup.ReadHead(head)
}

// Send implements Place. The storage compares every part with a digest when it comes. So at the end it is enough to look
// whether the copy has its size and its beginning, in which all digests are.
func (b *Bucket) Send(ctx context.Context, s Sending) error {
	want := make([]byte, backup.HeadSize)
	if _, err := s.Content.ReadAt(want, 0); err != nil {
		return wrapped("read the copy that is to be sent", err)
	}
	arrived := func() (bool, error) {
		size, err := b.client.Size(ctx, b.prefix+s.Name)
		if errors.Is(err, s3.ErrNotFound) || err == nil && size != s.Size {
			return false, nil
		}
		if err != nil {
			return false, b.problem(Reading, err)
		}
		head, err := b.head(ctx, s.Name)
		return bytes.Equal(head, want), err
	}
	if there, err := arrived(); err != nil || there {
		return err
	}
	if err := b.client.Put(ctx, s3.Upload{Key: b.prefix + s.Name, Content: s.Content,
		Size: s.Size, Token: s.Token, Begun: s.Begun, Sent: s.Done}); err != nil {
		return b.problem(Writing, err)
	}
	there, err := arrived()
	if err == nil && !there {
		err = errChanged(Reading)
	}
	return err
}

// Forget drops what has arrived of a copy that is not sent any more.
func (b *Bucket) Forget(ctx context.Context, name, token string) error {
	return b.problem(Deleting, b.client.Forget(ctx, b.prefix+name, token))
}

// fetchAttempts is how often a download goes on that breaks off without anything having come.
const fetchAttempts = 5

// Fetch implements Place. When the connection breaks, it goes on where it was.
func (b *Bucket) Fetch(ctx context.Context, name string, size int64, to *os.File, done func(int64)) error {
	failed := 0
	for at := int64(0); at < size; {
		body, err := b.client.Get(ctx, b.prefix+name, at, 0)
		var writing error
		before := at
		if err == nil {
			writing, err = copyTo(ctx, io.NewOffsetWriter(to, at), io.LimitReader(body, size-at), func(bytes int64) {
				if at = before + bytes; done != nil {
					done(at)
				}
			})
			_ = body.Close() // what matters is what came
		}
		if writing != nil {
			return writing
		}
		if at > before {
			failed = 0
		}
		if err == nil && at < size && at == before {
			return errChanged(Reading) // it is shorter than it was
		}
		if err == nil {
			continue
		}
		if failed++; !errors.Is(err, s3.ErrNoAnswer) || failed == fetchAttempts {
			return b.problem(Reading, err)
		}
		pause := time.NewTimer(b.pause)
		select {
		case <-ctx.Done():
			pause.Stop()
			return context.Cause(ctx)
		case <-pause.C:
		}
	}
	return nil
}

// Remove implements Place.
func (b *Bucket) Remove(ctx context.Context, name string) error {
	if !backup.IsFileName(name) {
		return nil
	}
	return b.problem(Deleting, b.client.Delete(ctx, b.prefix+name))
}
