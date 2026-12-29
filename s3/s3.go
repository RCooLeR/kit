// Package s3 stores files in a storage that works like Amazon S3, with the few requests that this takes. It signs them
// itself: that is a page of code, and the library of Amazon would bring more than a hundred packages for it. It knows
// nothing of what the files are.
//
// Errors never have the keys in them, nor what a file contains.
package s3

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Place says where files are stored, and with which keys.
type Place struct {
	// Address is that of the storage, such as https://s3.eu-central-1.amazonaws.com. It can also begin with the name of the
	// bucket, as storages show it.
	Address string
	Bucket  string
	// Region can be empty for storages that have none.
	Region string
	// HostStyle puts the name of the bucket in front of the host in place of the path. Natural says which way is the usual
	// one for an address.
	HostStyle bool

	AccessKey, SecretKey string
}

const (
	// DefaultRegion is what storages without regions expect in a signature.
	DefaultRegion = "us-east-1"
	// Patience is how long the storage may take to answer.
	Patience = 30 * time.Second
	// smallAnswer is how much is read of an answer that is no file.
	smallAnswer = 4 << 20
	// defaultAttempts is how often a request is sent that the storage did not answer, or could not carry out.
	defaultAttempts = 3
	// maxListPages bounds List pagination so a broken or hostile storage cannot loop forever.
	maxListPages = 10_000
)

// Error is an answer that says no.
type Error struct {
	// Status is that of HTTP, and Code the word of the storage. Code is empty when the answer is none of a storage.
	Status int
	Code   string
	// Region is where the storage says that the bucket is, or empty.
	Region string
}

func (e *Error) Error() string { return "the storage answers " + e.Answer() }

// Answer returns the status and the code, such as 404 NoSuchBucket.
func (e *Error) Answer() string {
	if e.Code == "" {
		return strconv.Itoa(e.Status)
	}
	return strconv.Itoa(e.Status) + " " + e.Code
}

var (
	// ErrNoAnswer means that nothing came back in time.
	ErrNoAnswer = errors.New("the storage does not answer")
	// ErrUnknownHost means that nobody knows the name in the address.
	ErrUnknownHost = errors.New("the address of the storage is not known")
	// ErrCertificate means that the storage cannot prove that it is the one of the address.
	ErrCertificate = errors.New("the certificate of the storage is not valid")
	// ErrNotFound means that there is no such file.
	ErrNotFound = errors.New("there is no such file in the storage")
)

// Client sends the requests. It is safe for concurrent use.
type Client struct {
	place  Place
	base   *url.URL
	client *http.Client
	now    func() time.Time
	// patience is Patience, and pause how long to wait before another attempt. Tests change both.
	patience, pause time.Duration
	attempts        int
	maxPages        int
}

var (
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$`)
	regionName = regexp.MustCompile(`^[A-Za-z0-9-]{0,64}$`)
)

// ValidBucket reports whether name is a supported bucket name.
func ValidBucket(name string) bool {
	return bucketName.MatchString(name) && !strings.Contains(name, "..")
}

// ValidRegion accepts an optional region identifier.
func ValidRegion(name string) bool { return regionName.MatchString(name) }

// ParseAddress reads the address of a storage. It has nothing behind the host and the port.
func ParseAddress(text string) (*url.URL, error) {
	address, err := url.Parse(strings.TrimSpace(text))
	if err != nil || address.Scheme != "https" && address.Scheme != "http" || address.Hostname() == "" || address.User != nil ||
		strings.Trim(address.Path, "/") != "" || address.RawQuery != "" || address.Fragment != "" || address.Opaque != "" {
		return nil, errors.New("the address of a storage is https:// and a host, with nothing behind it")
	}
	return &url.URL{Scheme: address.Scheme, Host: strings.ToLower(address.Host)}, nil
}

// Natural returns a place with the style that fits its address, and with the region that is in an address of Amazon when
// nobody has said another one. Most storages take the bucket as a part of the path. Amazon wants it in front of the host, which
// does not work for names with dots: no certificate fits them.
func (p Place) Natural() Place {
	address, err := ParseAddress(p.Address)
	if err != nil {
		return p
	}
	host := address.Hostname()
	amazon := strings.HasSuffix(host, ".amazonaws.com") || strings.HasSuffix(host, ".amazonaws.com.cn")
	p.HostStyle = strings.HasPrefix(host, p.Bucket+".") || amazon && !strings.Contains(p.Bucket, ".")
	parts := strings.Split(strings.Replace(strings.TrimPrefix(host, p.Bucket+"."), ".dualstack.", ".", 1), ".")
	if amazon && p.Region == "" && len(parts) > 3 && parts[0] == "s3" {
		p.Region = parts[1]
	}
	return p
}

// New returns a client. The error says what is wrong with the place, and has none of the keys.
func New(place Place) (*Client, error) {
	address, err := ParseAddress(place.Address)
	if err != nil {
		return nil, err
	}
	if !ValidBucket(place.Bucket) || !ValidRegion(place.Region) || place.AccessKey == "" ||
		place.SecretKey == "" || strings.ContainsAny(place.AccessKey, " /,\r\n") {
		return nil, errors.New("the bucket, the region or the keys of a storage are not possible")
	}
	if place.Region == "" {
		place.Region = DefaultRegion
	}
	address.Path = "/"
	switch {
	case !place.HostStyle:
		address.Path = "/" + place.Bucket + "/"
	case !strings.HasPrefix(address.Host, place.Bucket+"."):
		address.Host = place.Bucket + "." + address.Host
	}
	c := &Client{place: place, base: address, now: time.Now, patience: Patience,
		pause: time.Second, attempts: defaultAttempts, maxPages: maxListPages}
	c.connect()
	return c, nil
}

func (c *Client) connect() {
	c.client = &http.Client{Transport: newTransport(c.base.Scheme == "https", c.patience),
		// A storage that sends somebody elsewhere would get what is meant for this one.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Once makes the client send every request only one time, for somebody who waits for the answer.
func (c *Client) Once() *Client {
	c.attempts = 1
	return c
}

// Close ends the connections that nobody uses.
func (c *Client) Close() { c.client.CloseIdleConnections() }

// Host returns the host of the storage, without the bucket.
func (c *Client) Host() string {
	host := c.base.Hostname()
	if c.place.HostStyle {
		host = strings.TrimPrefix(host, c.place.Bucket+".")
	}
	return host
}

// call is one request.
type call struct {
	method string
	// key is the name of the file, or empty for the bucket.
	key    string
	query  url.Values
	header http.Header
	// body is nil, or a part of a file whose digest is known. It can be read again.
	body   *io.SectionReader
	digest string
	// sent is told how many bytes of the body are on their way.
	sent func(bytes int64)
}

// do sends a request until the storage has carried it out, or it is clear that it does not want to. The caller closes the body
// of the answer. The error is an *Error, one of the errors of this package, or that of ctx.
func (c *Client) do(ctx context.Context, call call) (*http.Response, error) {
	for attempt := 1; ; attempt++ {
		answer, err := c.try(ctx, call)
		if err == nil {
			return answer, nil
		}
		refused, answered := errors.AsType[*Error](err)
		again := !answered && errors.Is(err, ErrNoAnswer) ||
			answered && (refused.Status >= 500 && refused.Status != http.StatusNotImplemented &&
				refused.Status != http.StatusInsufficientStorage || refused.Status == http.StatusTooManyRequests ||
				refused.Code == "RequestTimeout")
		if !again || attempt >= c.attempts || ctx.Err() != nil {
			return nil, err
		}
		wait := time.NewTimer(c.pause * time.Duration(attempt*attempt))
		select {
		case <-ctx.Done():
			wait.Stop()
			return nil, context.Cause(ctx)
		case <-wait.C:
		}
	}
}

func (c *Client) try(ctx context.Context, call call) (*http.Response, error) {
	address := *c.base
	address.Path += call.key
	address.RawPath = escapePath(address.Path)
	address.RawQuery = canonicalQuery(call.query)
	// The time of the transport begins when all is sent. Until then something has to move.
	running, stop := context.WithCancelCause(ctx)
	watch := time.AfterFunc(2*c.patience, func() { stop(ErrNoAnswer) })
	finish := func() { watch.Stop() }
	var body io.Reader
	if call.body != nil {
		body = &sending{from: call.body, moved: func(sent int64) {
			watch.Reset(2 * c.patience)
			if call.sent != nil {
				call.sent(sent)
			}
		}}
		if _, err := call.body.Seek(0, io.SeekStart); err != nil {
			stop(nil)
			return nil, err
		}
	}
	request, err := http.NewRequestWithContext(running, call.method, address.String(), body)
	if err != nil {
		stop(nil)
		return nil, errors.New("the request to the storage is not possible") // err has the address
	}
	digest := emptyDigest
	if call.body != nil {
		digest, request.ContentLength = call.digest, call.body.Size()
	}
	for name, values := range call.header {
		request.Header[name] = values
	}
	credentials{c.place.AccessKey, c.place.SecretKey, c.place.Region}.sign(request, digest, c.now())
	answer, err := c.client.Do(request)
	if err != nil {
		cause := context.Cause(running)
		finish()
		stop(nil)
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		if errors.Is(cause, ErrNoAnswer) {
			return nil, ErrNoAnswer
		}
		return nil, reasonOf(err)
	}
	// Whoever reads the answer keeps the watch going, and ends it by closing.
	answer.Body = &receiving{ReadCloser: answer.Body, moved: func() { watch.Reset(2 * c.patience) },
		end: func() { finish(); stop(nil) }, ctx: ctx, running: running}
	if answer.StatusCode/100 == 2 {
		return answer, nil
	}
	defer answer.Body.Close()
	return nil, readError(answer)
}

// sending tells that a body is moving.
type sending struct {
	from  io.Reader
	count int64
	moved func(sent int64)
}

func (s *sending) Read(into []byte) (int, error) {
	n, err := s.from.Read(into)
	s.count += int64(n)
	s.moved(s.count)
	return n, err
}

type receiving struct {
	io.ReadCloser
	moved, end   func()
	ctx, running context.Context
}

func (r *receiving) Read(into []byte) (int, error) {
	n, err := r.ReadCloser.Read(into)
	r.moved()
	if err != nil && !errors.Is(err, io.EOF) {
		switch {
		case r.ctx.Err() != nil:
			err = context.Cause(r.ctx)
		case r.running.Err() != nil:
			err = ErrNoAnswer
		default:
			err = reasonOf(err)
		}
	}
	return n, err
}

func (r *receiving) Close() error {
	r.end()
	return r.ReadCloser.Close()
}

// reasonOf turns an error of the network into one of this package. What the network says has addresses in it.
func reasonOf(err error) error {
	if errors.Is(err, ErrAddressRefused) {
		return ErrAddressRefused
	}
	if missing, ok := errors.AsType[*net.DNSError](err); ok && missing.IsNotFound {
		return ErrUnknownHost
	}
	_, unverified := errors.AsType[*tls.CertificateVerificationError](err)
	_, unknown := errors.AsType[x509.UnknownAuthorityError](err)
	_, wrongHost := errors.AsType[x509.HostnameError](err)
	_, noTLS := errors.AsType[tls.RecordHeaderError](err)
	if unverified || unknown || wrongHost || noTLS || strings.Contains(err.Error(), "server gave HTTP response to HTTPS client") {
		return ErrCertificate
	}
	return ErrNoAnswer
}

// word is what a storage may call an error. Anything else is not repeated to anybody.
var word = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func readError(answer *http.Response) error {
	refused := &Error{Status: answer.StatusCode, Region: answer.Header.Get("X-Amz-Bucket-Region")}
	var body struct {
		XMLName xml.Name `xml:"Error"`
		Code    string
		Region  string
	}
	text, err := io.ReadAll(io.LimitReader(answer.Body, smallAnswer))
	if err == nil && xml.Unmarshal(text, &body) == nil && word.MatchString(body.Code) {
		refused.Code = body.Code
		if refused.Region == "" {
			refused.Region = body.Region
		}
	} else if named := answer.Header.Get("X-Amz-Error-Code"); word.MatchString(named) { // an answer to HEAD has no body
		refused.Code = named
	}
	if !ValidRegion(refused.Region) {
		refused.Region = ""
	}
	return refused
}

// small sends a request and reads an answer that is no file.
func (c *Client) small(ctx context.Context, call call, into any) (http.Header, error) {
	answer, err := c.do(ctx, call)
	if err != nil {
		return nil, err
	}
	defer answer.Body.Close()
	text, err := io.ReadAll(io.LimitReader(answer.Body, smallAnswer))
	if err != nil {
		return nil, err
	}
	if into == nil {
		return answer.Header, nil
	}
	// Some requests get an error with status 200, because the storage has begun to answer before it was done.
	var failed struct {
		XMLName xml.Name `xml:"Error"`
		Code    string
	}
	if xml.Unmarshal(text, &failed) == nil {
		if !word.MatchString(failed.Code) {
			failed.Code = ""
		}
		return nil, &Error{Status: http.StatusInternalServerError, Code: failed.Code}
	}
	if err := xml.Unmarshal(text, into); err != nil {
		return nil, &Error{Status: answer.StatusCode} // whatever answers is no storage
	}
	return answer.Header, nil
}

func notFound(err error) error {
	if refused, ok := errors.AsType[*Error](err); ok && refused.Status == http.StatusNotFound && refused.Code != "NoSuchBucket" {
		return ErrNotFound
	}
	return err
}

// Object is a file in the storage.
type Object struct {
	Key  string
	Size int64
}

// List returns the files whose names begin with a prefix, by their names.
func (c *Client) List(ctx context.Context, prefix string) ([]Object, error) {
	var list []Object
	limit := c.maxPages
	if limit <= 0 {
		limit = maxListPages
	}
	seen := make(map[string]bool)
	query := url.Values{"list-type": {"2"}, "prefix": {prefix}}
	for range limit {
		var page struct {
			XMLName  xml.Name `xml:"ListBucketResult"`
			Contents []Object
			// IsTruncated says that there are more.
			IsTruncated           bool
			NextContinuationToken string
		}
		if _, err := c.small(ctx, call{method: http.MethodGet, query: query}, &page); err != nil {
			return nil, err
		}
		list = append(list, page.Contents...)
		if !page.IsTruncated || page.NextContinuationToken == "" {
			return list, nil
		}
		if seen[page.NextContinuationToken] {
			return nil, &Error{Status: http.StatusBadGateway, Code: "InvalidContinuationToken"}
		}
		seen[page.NextContinuationToken] = true
		query.Set("continuation-token", page.NextContinuationToken)
	}
	return nil, &Error{Status: http.StatusBadGateway, Code: "TooManyPages"}
}

// Get returns a file from a place in it on, or only length bytes of it when length is not 0. Close it. The error can be
// ErrNotFound.
func (c *Client) Get(ctx context.Context, key string, from, length int64) (io.ReadCloser, error) {
	header := http.Header{}
	if from > 0 || length > 0 {
		until := ""
		if length > 0 {
			until = strconv.FormatInt(from+length-1, 10)
		}
		header.Set("Range", "bytes="+strconv.FormatInt(from, 10)+"-"+until)
	}
	answer, err := c.do(ctx, call{method: http.MethodGet, key: key, header: header})
	if err != nil {
		return nil, notFound(err)
	}
	if len(header) > 0 && answer.StatusCode != http.StatusPartialContent && from > 0 {
		return nil, errors.Join(&Error{Status: answer.StatusCode, Code: "NoRanges"}, answer.Body.Close())
	}
	return answer.Body, nil
}

// Size returns how many bytes a file has. The error can be ErrNotFound.
func (c *Client) Size(ctx context.Context, key string) (int64, error) {
	answer, err := c.do(ctx, call{method: http.MethodHead, key: key})
	if err != nil {
		return 0, notFound(err)
	}
	return answer.ContentLength, answer.Body.Close()
}

// Delete deletes a file. It is no error when it is gone already.
func (c *Client) Delete(ctx context.Context, key string) error {
	_, err := c.small(ctx, call{method: http.MethodDelete, key: key}, nil)
	if err = notFound(err); errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// digestOf reads a part of a file for the signature.
func digestOf(part *io.SectionReader) (string, error) {
	digest := sha256.New()
	if _, err := part.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	if _, err := io.Copy(digest, part); err != nil {
		return "", fmt.Errorf("read what is to be stored: %w", err)
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
