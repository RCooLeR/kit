package offsite

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/RCooLeR/kit/s3/s3test"
)

const bucket = "test-copies"

func problem(t *testing.T, err error, code ProblemCode) *Problem {
	t.Helper()
	var p *Problem
	if !errors.As(err, &p) || p.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
	return p
}

func TestBucketProblems(t *testing.T) {
	storage := s3test.New(t, bucket)
	storage.Region = "eu-central"
	right := BucketSettings{Address: storage.URL, Bucket: bucket, Folder: "training", Region: "eu-central", AccessKey: storage.AccessKey}
	try := func(change func(*BucketSettings), secret string) (BucketSettings, error) {
		settings := right
		if change != nil {
			change(&settings)
		}
		return TryBucket(t.Context(), settings, secret)
	}
	if found, err := try(nil, storage.SecretKey); err != nil || found != right {
		t.Fatalf("%+v, %v", found, err)
	}
	if keys := storage.Keys(bucket); len(keys) != 0 {
		t.Errorf("left are %v", keys)
	}
	_, err := try(nil, "another-secret")
	if p := problem(t, err, KeysRefused); p.Answer != "403 SignatureDoesNotMatch" || p.Host != "127.0.0.1" {
		t.Errorf("the problem is %+v", p)
	}
	text, err := json.Marshal(ProblemOf(err))
	if err != nil || strings.Contains(string(text)+ProblemOf(err).Error(), "secret") {
		t.Errorf("the problem is %s, %v", text, err)
	}
	_, err = try(func(s *BucketSettings) { s.Bucket = "another" }, storage.SecretKey)
	if p := problem(t, err, BucketMissing); p.Answer != "404 NoSuchBucket" || p.Bucket != "another" || p.Region != "eu-central" {
		t.Errorf("the problem is %+v", p)
	}
	_, err = try(func(s *BucketSettings) { s.Region = "us-west" }, storage.SecretKey)
	if p := problem(t, err, WrongRegion); p.Region != "us-west" || p.Expected != "eu-central" {
		t.Errorf("the problem is %+v", p)
	}
	// Without a region the storage says which one it is.
	if found, err := try(func(s *BucketSettings) { s.Region = "" }, storage.SecretKey); err != nil || found.Region != "eu-central" {
		t.Errorf("the region is %q, %v", found.Region, err)
	}
	_, err = try(func(s *BucketSettings) { s.Address = "http://169.254.169.254" }, storage.SecretKey)
	_ = problem(t, err, AddressRefused)
	_, err = try(func(s *BucketSettings) { s.Address = "http://203.0.113.9" }, storage.SecretKey)
	_ = problem(t, err, AddressRefused)
	_, err = try(func(s *BucketSettings) { s.Address = strings.Replace(storage.URL, "http:", "https:", 1) }, storage.SecretKey)
	_ = problem(t, err, BadCertificate)

	refuse := func(operation string, status int, code string) {
		storage.Do(func() {
			storage.Refuse = func(asked string, _ *http.Request) (int, string) {
				if asked == operation || operation == "" {
					return status, code
				}
				return 0, ""
			}
		})
	}
	for _, c := range []struct {
		operation string
		status    int
		code      string
		want      ProblemCode
		step      Step
	}{
		{"PutObject", 403, "AccessDenied", StepNotAllowed, Writing}, {"GetObject", 403, "AccessDenied", StepNotAllowed, Reading}, {"ListObjectsV2", 403, "AccessDenied", StepNotAllowed, Listing}, {"DeleteObject", 403, "AccessDenied", StepNotAllowed, Deleting},
		{"PutObject", 403, "RequestTimeTooSkewed", ClockWrong, Writing}, {"PutObject", 507, "InsufficientStorage", StorageFull, Writing}, {"PutObject", 403, "QuotaExceeded", StorageFull, Writing},
		{"PutObject", 503, "SlowDown", StorageFailed, Writing}, {"", 404, "", NotAStorage, Writing}, {"", 307, "", NotAStorage, Writing}, {"PutObject", 301, "PermanentRedirect", WrongRegion, Writing}, {"PutObject", 400, "InvalidRequest", StorageFailed, Writing},
	} {
		refuse(c.operation, c.status, c.code)
		_, err := try(nil, storage.SecretKey)
		if p := problem(t, err, c.want); p.Step != c.step {
			t.Errorf("%+v: %+v", c, p)
		}
	}
	storage.Do(func() { storage.Refuse, storage.Buckets[bucket] = nil, map[string][]byte{} })

	// A storage that takes the bucket only in front of the host.
	storage.Do(func() {
		storage.Refuse = func(_ string, r *http.Request) (int, string) {
			if !strings.HasPrefix(r.Host, bucket+".") {
				return 403, "SecondLevelDomainForbidden"
			}
			return 0, ""
		}
	})
	if found, err := try(func(s *BucketSettings) { s.Address = strings.Replace(storage.URL, "127.0.0.1", "localhost", 1) }, storage.SecretKey); err != nil || !found.HostStyle {
		t.Logf("names under localhost may not be known here: %+v, %v", found, err)
	}

	for name, want := range map[string]string{"": "", "/": "", " training/ ": "training", "/a/b/": "a/b", "копії": "копії"} {
		if got, ok := CleanFolder(name); !ok || got != want {
			t.Errorf("%q becomes %q, %v", name, got, ok)
		}
	}
	for _, name := range []string{"..", "../a", "a/../b", "a//b", "a\\b", "a\nb", ".", strings.Repeat("a", 201)} {
		if got, ok := CleanFolder(name); ok {
			t.Errorf("%q becomes %q", name, got)
		}
	}
}
