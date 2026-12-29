package s3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RCooLeR/kit/s3/s3test"
)

// TestSignature holds the signatures against the examples that Amazon publishes in "Authenticating Requests: Using the
// Authorization Header (AWS Signature Version 4)".
func TestSignature(t *testing.T) {
	keys := credentials{"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1"}
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, method, address, digest string
		header                        map[string]string
		signed, signature             string
	}{
		{"GET Object", "GET", "https://examplebucket.s3.amazonaws.com/test.txt", emptyDigest, map[string]string{"Range": "bytes=0-9"},
			"host;range;x-amz-content-sha256;x-amz-date", "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"},
		{"PUT Object", "PUT", "https://examplebucket.s3.amazonaws.com/test$file.text", "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
			map[string]string{"Date": "Fri, 24 May 2013 00:00:00 GMT", "x-amz-storage-class": "REDUCED_REDUNDANCY"},
			"date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class", "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"},
		{"GET Bucket Lifecycle", "GET", "https://examplebucket.s3.amazonaws.com/?lifecycle", emptyDigest, nil,
			"host;x-amz-content-sha256;x-amz-date", "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"},
		{"Get Bucket (List Objects)", "GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", emptyDigest, nil,
			"host;x-amz-content-sha256;x-amz-date", "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"},
	} {
		request, err := http.NewRequest(c.method, c.address, nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range c.header {
			request.Header.Set(name, value)
		}
		keys.sign(request, c.digest, at)
		want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=" + c.signed + ",Signature=" + c.signature
		if got := request.Header.Get("Authorization"); got != want {
			t.Errorf("%s:\ngot  %s\nwant %s", c.name, got, want)
		}
	}
	if got := escapePath("/a b/ґ+$&=~/x"); got != "/a%20b/%D2%91%2B%24%26%3D~/x" {
		t.Errorf("the path is %s", got)
	}
}

const bucket = "test-copies"

func placeAt(s *s3test.Server) Place {
	return Place{Address: s.URL, Bucket: bucket, AccessKey: s.AccessKey, SecretKey: s.SecretKey}
}

func connect(t *testing.T, place Place) *Client {
	t.Helper()
	c, err := New(place)
	if err != nil {
		t.Fatal(err)
	}
	c.pause = time.Millisecond
	t.Cleanup(c.Close)
	return c
}

func noise(size int) []byte {
	data, from := make([]byte, size), rand.New(rand.NewPCG(1, 2))
	for i := range data {
		data[i] = byte(from.Uint32())
	}
	return data
}

func put(t *testing.T, c *Client, key string, content []byte) {
	t.Helper()
	if err := c.Put(t.Context(), Upload{Key: key, Content: bytes.NewReader(content), Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, c *Client, key string, from, length int64) []byte {
	t.Helper()
	body, err := c.Get(t.Context(), key, from, length)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	content, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func TestFilesInBothStyles(t *testing.T) {
	s := s3test.New(t, bucket)
	s.PageSize = 2
	inFront := placeAt(s)
	inFront.Address, inFront.HostStyle = s.Address(bucket), true
	for name, place := range map[string]Place{"in the path": placeAt(s), "in front of the host": inFront} {
		c := connect(t, place)
		content := noise(1000)
		keys := []string{"training/a copy+1.tar", "training/b$&=ґ.tar", "training/c.tar", "training/d.tar", "training/e.tar"}
		for _, key := range keys {
			put(t, c, key, content)
		}
		put(t, c, "other/x.tar", nil)
		list, err := c.List(t.Context(), "training/")
		if err != nil || len(list) != len(keys) {
			t.Fatalf("%s: the list is %v, %v", name, list, err)
		}
		for i, one := range list {
			if one != (Object{keys[i], 1000}) {
				t.Errorf("%s: file %d is %v", name, i, one)
			}
		}
		if got := get(t, c, keys[1], 0, 0); !bytes.Equal(got, content) {
			t.Errorf("%s: a file comes back with %d bytes", name, len(got))
		}
		if got := get(t, c, keys[1], 10, 0); !bytes.Equal(got, content[10:]) {
			t.Errorf("%s: the end of a file has %d bytes", name, len(got))
		}
		if got := get(t, c, keys[1], 0, 100); !bytes.Equal(got, content[:100]) {
			t.Errorf("%s: the beginning of a file has %d bytes", name, len(got))
		}
		if size, err := c.Size(t.Context(), keys[0]); err != nil || size != 1000 {
			t.Errorf("%s: a file has %d bytes, %v", name, size, err)
		}
		for range 2 {
			if err := c.Delete(t.Context(), keys[0]); err != nil {
				t.Error(err)
			}
		}
		if _, err := c.Get(t.Context(), keys[0], 0, 0); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: a file that is gone: %v", name, err)
		}
		if _, err := c.Size(t.Context(), keys[0]); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: the size of a file that is gone: %v", name, err)
		}
		for _, key := range keys {
			_ = c.Delete(t.Context(), key)
		}
		if c.Host() != "127.0.0.1" && c.Host() != "localhost" {
			t.Errorf("%s: the host is %s", name, c.Host())
		}
	}
}

// Count the requests as the client makes them. The server can still be handling
// the cancelled request when the client begins to resume the upload.
type partRecorder struct {
	http.RoundTripper
	numbers []string
}

func (p *partRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	if number := r.URL.Query().Get("partNumber"); number != "" {
		p.numbers = append(p.numbers, number)
	}
	return p.RoundTripper.RoundTrip(r)
}

// TestParts stores a file in parts, breaks that off in the middle, and goes on.
func TestParts(t *testing.T) {
	s := s3test.New(t, bucket)
	s.SmallestPart, s.PageSize = 1000, 2
	c := connect(t, placeAt(s))
	content := noise(10_500)
	stop := errors.New("the server is switched off")
	var token string
	var sent int64
	upload := Upload{Key: "a.tar", Content: bytes.NewReader(content), Size: int64(len(content)), partSize: 1000, Begun: func(begun string) error { token = begun; return nil }, Sent: func(bytes int64) { sent = bytes }}

	// breakOff stores the file until more than half of it is on its way.
	breakOff := func(key string) error {
		ctx, end := context.WithCancelCause(t.Context())
		defer end(nil)
		broken := upload
		broken.Key = key
		broken.Sent = func(bytes int64) {
			if bytes > 5500 {
				end(stop)
			}
		}
		return c.Put(ctx, broken)
	}
	if err := breakOff("a.tar"); !errors.Is(err, stop) {
		t.Fatalf("an upload that is broken off: %v", err)
	}
	if len(s.Keys(bucket)) != 0 || s.Uploads() != 1 || token == "" {
		t.Fatalf("there are %v, and %d uploads", s.Keys(bucket), s.Uploads())
	}
	resumed := &partRecorder{RoundTripper: c.client.Transport}
	c.client.Transport = resumed
	defer func() { c.client.Transport = resumed.RoundTripper }()
	upload.Token = token
	if err := c.Put(t.Context(), upload); err != nil {
		t.Fatal(err)
	}
	// The first five parts were acknowledged. The sixth might have arrived before cancellation.
	if again := strings.Join(resumed.numbers, ","); (again != "6,7,8,9,10,11" && again != "7,8,9,10,11") || sent != int64(len(content)) {
		t.Errorf("sent parts %s on resume and reported %d bytes in all", again, sent)
	}
	if got := get(t, c, "a.tar", 0, 0); !bytes.Equal(got, content) || s.Uploads() != 0 {
		t.Errorf("the file has %d bytes, and there are %d uploads", len(got), s.Uploads())
	}

	// A token that the storage does not know any more begins a new upload.
	upload.Key, upload.Token = "b.tar", "long gone"
	if err := c.Put(t.Context(), upload); err != nil {
		t.Error(err)
	}
	// Forgetting takes away what has arrived.
	upload.Token = ""
	if err := breakOff("c.tar"); !errors.Is(err, stop) || s.Uploads() != 1 {
		t.Fatalf("an upload that is broken off: %v", err)
	}
	for range 2 {
		if err := c.Forget(t.Context(), "c.tar", token); err != nil || s.Uploads() != 0 {
			t.Errorf("forgetting it: %v, and there are %d", err, s.Uploads())
		}
	}
	// The answer to the last request is lost, and the second time the storage does not know the upload.
	var lost atomic.Bool
	s.Do(func() {
		s.Refuse = func(operation string, _ *http.Request) (int, string) {
			if operation == "CompleteMultipartUpload" && lost.CompareAndSwap(false, true) {
				s.Buckets[bucket]["d.tar"] = content
				return 404, "NoSuchUpload"
			}
			return 0, ""
		}
	})
	upload.Key, upload.Token = "d.tar", ""
	if err := c.Put(t.Context(), upload); err != nil {
		t.Errorf("when the answer was lost: %v", err)
	}
	// A very large file still has no more parts than a storage takes.
	size := int64(1) << 40
	if least := (size + maxParts - 1) / maxParts; (least+roundParts-1)/roundParts*roundParts*maxParts < size {
		t.Error("a file of 1 TB does not fit")
	}
}

func TestAnswers(t *testing.T) {
	s := s3test.New(t, bucket)
	s.Region = "eu-central-1"
	right := placeAt(s)
	right.Region = s.Region
	tried := func(change func(*Place)) error {
		place := right
		change(&place)
		_, err := connect(t, place).List(t.Context(), "")
		return err
	}
	if err := tried(func(*Place) {}); err != nil {
		t.Fatal(err)
	}
	is := func(err error, answer, region string) {
		t.Helper()
		var refused *Error
		if !errors.As(err, &refused) || refused.Answer() != answer || refused.Region != region {
			t.Errorf("want %s, got %v", answer, err)
		}
		if strings.Contains(fmt.Sprintf("%+v %v", err, err), "secret") || strings.Contains(err.Error(), "message") {
			t.Errorf("the error says too much: %v", err)
		}
	}
	is(tried(func(p *Place) { p.SecretKey = "another secret" }), "403 SignatureDoesNotMatch", "")
	is(tried(func(p *Place) { p.AccessKey = "ANOTHER" }), "403 InvalidAccessKeyId", "")
	is(tried(func(p *Place) { p.Bucket = "another" }), "404 NoSuchBucket", "")
	is(tried(func(p *Place) { p.Region = "us-west-2" }), "400 AuthorizationHeaderMalformed", "eu-central-1")
	is(tried(func(p *Place) { p.Region = "" }), "400 AuthorizationHeaderMalformed", "eu-central-1")
	late := connect(t, right)
	late.now = func() time.Time { return time.Now().Add(-time.Hour) }
	_, err := late.List(t.Context(), "")
	is(err, "403 RequestTimeTooSkewed", "")

	// Whatever fails for a moment is tried again, and what is refused is not.
	failing := func(times int32, status int, code string) error {
		var left atomic.Int32
		left.Store(times)
		s.Do(func() {
			s.Requests = nil
			s.Refuse = func(string, *http.Request) (int, string) {
				if left.Add(-1) >= 0 {
					return status, code
				}
				return 0, ""
			}
		})
		return tried(func(*Place) {})
	}
	if err := failing(2, 503, "SlowDown"); err != nil || s.Sent("ListObjectsV2") != 3 {
		t.Errorf("a storage that is busy twice: %v after %d requests", err, s.Sent("ListObjectsV2"))
	}
	is(failing(3, 500, "InternalError"), "500 InternalError", "")
	is(failing(1, 403, "AccessDenied"), "403 AccessDenied", "")
	is(failing(1, 507, "InsufficientStorage"), "507 InsufficientStorage", "")
	is(failing(1, 301, "PermanentRedirect"), "301 PermanentRedirect", "eu-central-1")
	is(failing(1, 400, "<script>"), "400", "")
}

// TestNotAStorage goes to servers that are something else, or do nothing.
func TestNotAStorage(t *testing.T) {
	within := func(patience time.Duration, address string) *Client {
		c := connect(t, Place{Address: address, Bucket: bucket, AccessKey: "a", SecretKey: "b"})
		c.patience, c.attempts = patience, 1
		c.connect()
		return c
	}
	at := func(address string) *Client { return within(10*time.Second, address) }
	soon := func(address string) *Client { return within(200*time.Millisecond, address) }
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("prefix") {
			_, _ = io.WriteString(w, "<html><body>Welcome")
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<html><body>Not here")
	}))
	defer page.Close()
	var refused *Error
	if _, err := at(page.URL).List(t.Context(), ""); !errors.As(err, &refused) || refused.Answer() != "200" {
		t.Errorf("a page: %v", err)
	}

	reached := false
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer elsewhere.Close()
	sends := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	defer sends.Close()
	if _, err := at(sends.URL).List(t.Context(), ""); !errors.As(err, &refused) || refused.Status != 307 || reached {
		t.Errorf("one that sends elsewhere: %v, and reached is %v", err, reached)
	}

	release := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("prefix") {
			<-release
			return
		}
		w.Header().Set("Content-Length", "1000000")
		_, _ = w.Write(make([]byte, 100_000))
		w.(http.Flusher).Flush()
		<-release
	}))
	defer silent.Close()
	defer close(release)
	begun := time.Now()
	if _, err := soon(silent.URL).List(t.Context(), ""); !errors.Is(err, ErrNoAnswer) || time.Since(begun) > 5*time.Second {
		t.Errorf("one that says nothing: %v after %v", err, time.Since(begun))
	}
	body, err := soon(silent.URL).Get(t.Context(), "a", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, body); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("one that stops in the middle: %v", err)
	}
	_ = body.Close()

	// A server that takes the connection and never reads: a large body does not arrive.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := soon("http://"+listener.Addr().String()).Put(t.Context(), Upload{Key: "a", Content: bytes.NewReader(noise(16 << 20)), Size: 16 << 20}); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("one that never reads: %v", err)
	}
	_ = listener.Close()
	if _, err := at("http://"+listener.Addr().String()).List(t.Context(), ""); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("nobody there: %v", err)
	}

	encrypted := httptest.NewTLSServer(http.NotFoundHandler())
	defer encrypted.Close()
	if _, err := at(encrypted.URL).List(t.Context(), ""); !errors.Is(err, ErrCertificate) {
		t.Errorf("a certificate that nobody has signed: %v", err)
	}
	if _, err := at(strings.Replace(page.URL, "http:", "https:", 1)).List(t.Context(), ""); !errors.Is(err, ErrCertificate) {
		t.Errorf("no TLS at all: %v", err)
	}
	if _, err := at("http://nowhere.invalid").List(t.Context(), ""); !errors.Is(err, ErrUnknownHost) && !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a name that nobody knows: %v", err)
	}
	for _, address := range []string{"http://169.254.169.254", "http://[fe80::1%25eth0]", "http://0.0.0.0:9000", "http://203.0.113.5"} {
		if _, err := at(address).List(t.Context(), ""); !errors.Is(err, ErrAddressRefused) {
			t.Errorf("%s: %v", address, err)
		}
	}
}

func TestAddresses(t *testing.T) {
	for text, want := range map[string][2]bool{ // with TLS and without
		"93.184.215.14": {true, false}, "2606:2800:21f:cb07:6820:80da:af6b:8b2c": {true, false},
		"127.0.0.1": {true, true}, "::1": {true, true}, "10.1.2.3": {true, true}, "192.168.1.5": {true, true}, "172.20.0.4": {true, true}, "fd12:3456::1": {true, true}, "100.101.102.103": {true, true}, "::ffff:10.0.0.1": {true, true},
		"169.254.169.254": {}, "::ffff:169.254.169.254": {}, "fe80::1": {}, "fd00:ec2::254": {}, "100.100.100.200": {}, "168.63.129.16": {}, "0.0.0.0": {}, "0.0.0.1": {}, "0.1.2.3": {}, "::ffff:0.1.2.3": {}, "::": {}, "224.0.0.1": {}, "ff02::1": {}, "255.255.255.255": {},
	} {
		for i, encrypted := range []bool{true, false} {
			if err := checkAddress(netip.MustParseAddr(text), encrypted); (err == nil) != want[i] {
				t.Errorf("%s with TLS %v: %v", text, encrypted, err)
			}
		}
	}
	for _, bad := range []string{"", "s3.example.com", "ftp://s3.example.com", "https://user:pass@s3.example.com", "https://s3.example.com/bucket", "https://s3.example.com?x=1", "https://", "javascript:alert(1)"} {
		if _, err := ParseAddress(bad); err == nil {
			t.Errorf("%q is taken for an address", bad)
		}
	}
	for _, c := range []struct {
		address, bucket, region string
		host                    bool
		wantRegion, wantURL     string
	}{
		{"https://s3.eu-central-1.amazonaws.com", "test-copies", "", true, "eu-central-1", "https://test-copies.s3.eu-central-1.amazonaws.com/"},
		{"https://test-copies.s3.eu-west-3.amazonaws.com/", "test-copies", "", true, "eu-west-3", "https://test-copies.s3.eu-west-3.amazonaws.com/"},
		{"https://s3.dualstack.eu-west-3.amazonaws.com", "test-copies", "", true, "eu-west-3", "https://test-copies.s3.dualstack.eu-west-3.amazonaws.com/"},
		{"https://s3.amazonaws.com", "with.dots", "", false, "", "https://s3.amazonaws.com/with.dots/"},
		{"https://S3.Storage.Example:9000", "test-copies", "eu-central", false, "eu-central", "https://s3.storage.example:9000/test-copies/"},
		{"https://test-copies.storage.example", "test-copies", "", true, "", "https://test-copies.storage.example/"},
	} {
		place := Place{Address: c.address, Bucket: c.bucket, Region: c.region, AccessKey: "a", SecretKey: "b"}.Natural()
		client, err := New(place)
		if err != nil || place.HostStyle != c.host || place.Region != c.wantRegion || client.base.String() != c.wantURL {
			t.Errorf("%s: %+v, %v", c.address, place, err)
		}
	}
	for _, bad := range []Place{{Bucket: "UPPER"}, {Bucket: "a/b"}, {Bucket: "a..b"}, {Bucket: "x"}, {Region: "a b"}, {AccessKey: "a\nb"}, {SecretKey: ""}} {
		place := Place{Address: "https://s3.example.com", Bucket: "test-copies", AccessKey: "a", SecretKey: "secret"}
		if bad.Bucket != "" {
			place.Bucket = bad.Bucket
		}
		if bad.Region != "" {
			place.Region = bad.Region
		}
		if bad.AccessKey != "" {
			place.AccessKey = bad.AccessKey
		}
		if bad == (Place{}) {
			place.SecretKey = ""
		}
		if _, err := New(place); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if got := canonicalQuery(url.Values{"b": {"2"}, "a": {"x y", "1"}, "c": {""}}); got != "a=1&a=x%20y&b=2&c=" {
		t.Errorf("the query is %s", got)
	}
}

func TestListPaginationLoopAndCap(t *testing.T) {
	var calls atomic.Int32
	looping := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		tok := "tok-a"
		if n == 2 {
			tok = "tok-b"
		}

		fmt.Fprintf(w, `<ListBucketResult><Contents><Key>k%d</Key><Size>1</Size></Contents><IsTruncated>true</IsTruncated><NextContinuationToken>%s</NextContinuationToken></ListBucketResult>`, n, tok)
	}))
	defer looping.Close()
	c := connect(t, Place{Address: looping.URL, Bucket: bucket, AccessKey: "a", SecretKey: "b"})
	var s3Err *Error
	if _, err := c.List(t.Context(), ""); !errors.As(err, &s3Err) || s3Err.Code != "InvalidContinuationToken" || calls.Load() != 3 {
		t.Errorf("repeated token: err=%v calls=%d", err, calls.Load())
	}

	var pageCalls atomic.Int32
	endless := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := pageCalls.Add(1)
		fmt.Fprintf(w, `<ListBucketResult><Contents><Key>k%d</Key><Size>1</Size></Contents><IsTruncated>true</IsTruncated><NextContinuationToken>tok-%d</NextContinuationToken></ListBucketResult>`, n, n)
	}))
	defer endless.Close()
	capped := connect(t, Place{Address: endless.URL, Bucket: bucket, AccessKey: "a", SecretKey: "b"})
	capped.maxPages = 3
	if _, err := capped.List(t.Context(), ""); !errors.As(err, &s3Err) || s3Err.Code != "TooManyPages" || pageCalls.Load() != 3 {
		t.Errorf("exceeded page cap: err=%v calls=%d", err, pageCalls.Load())
	}
}
