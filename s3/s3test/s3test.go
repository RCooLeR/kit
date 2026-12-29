// Package s3test is a storage for tests that answers as Amazon S3 and others like it do. It keeps everything in memory. It
// looks at every signature, with code of its own: a mistake in the one that signs is not made here again.
package s3test

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // G501: emulate S3 test ETags.
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Server is the storage. Change its fields only before it is used, or with Do.
type Server struct {
	*httptest.Server
	mu sync.Mutex

	// Buckets has the files of each bucket.
	Buckets map[string]map[string][]byte
	// AccessKey and SecretKey are the only ones that it knows, and Region is where it is, or empty when it does not care.
	AccessKey, SecretKey, Region string
	// Now is its clock.
	Now func() time.Time
	// PageSize is how many entries a list has, and SmallestPart how large all parts but the last one have to be.
	PageSize, SmallestPart int
	// Refuse can answer a request in its own way: it returns a status and a code, or 0. It gets the name of the operation.
	Refuse func(operation string, r *http.Request) (status int, code string)
	// Requests are the names of the operations that it has carried out or refused.
	Requests []string

	uploads map[string]*upload
	next    int
}

type upload struct {
	bucket, key string
	parts       map[int][]byte
}

// New starts a storage with one bucket.
func New(t testing.TB, bucket string) *Server {
	t.Helper()
	s := &Server{Buckets: map[string]map[string][]byte{bucket: {}},
		AccessKey: "EXAMPLE-ACCESS-KEY", SecretKey: "example-secret/with+signs",
		Now: time.Now, PageSize: 1000, SmallestPart: 5 << 20, uploads: map[string]*upload{}}
	s.Server = httptest.NewServer(s)
	t.Cleanup(s.Close)
	return s
}

// Do changes the storage while it is used.
func (s *Server) Do(change func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change()
}

// Keys returns the names of the files of a bucket.
func (s *Server) Keys(bucket string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.Buckets[bucket]))
}

// Uploads returns how many uploads were begun and neither finished nor dropped.
func (s *Server) Uploads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.uploads)
}

// Sent returns how often it was asked for something.
func (s *Server) Sent(operation string) (count int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, one := range s.Requests {
		if one == operation {
			count++
		}
	}
	return count
}

type failure struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string
	Message   string
	Region    string `xml:",omitempty"`
	RequestID string `xml:"RequestId"`
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	body := failure{Code: code, Message: "The message of the storage about " + r.URL.Path, RequestID: "4442587FB7D0A2F9"}
	if status == http.StatusMovedPermanently || code == "AuthorizationHeaderMalformed" {
		body.Region = s.Region
		w.Header().Set("X-Amz-Bucket-Region", s.Region)
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, xml.Header)
		_ = xml.NewEncoder(w).Encode(body)
	}
}

func (s *Server) operation(r *http.Request, key string) string {
	query := r.URL.Query()
	switch {
	case key == "" && r.Method == http.MethodGet && query.Get("list-type") == "2":
		return "ListObjectsV2"
	case key == "":
		return "Unknown"
	case r.Method == http.MethodPost && query.Has("uploads"):
		return "CreateMultipartUpload"
	case r.Method == http.MethodPost && query.Has("uploadId"):
		return "CompleteMultipartUpload"
	case r.Method == http.MethodPut && query.Has("uploadId"):
		return "UploadPart"
	case r.Method == http.MethodGet && query.Has("uploadId"):
		return "ListParts"
	case r.Method == http.MethodDelete && query.Has("uploadId"):
		return "AbortMultipartUpload"
	case r.Method == http.MethodPut:
		return "PutObject"
	case r.Method == http.MethodGet:
		return "GetObject"
	case r.Method == http.MethodHead:
		return "HeadObject"
	case r.Method == http.MethodDelete:
		return "DeleteObject"
	}
	return "Unknown"
}

// ServeHTTP answers requests with the bucket in the path or in front of the host.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return // the client has gone
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(path, "/")
	for name := range s.Buckets {
		if strings.HasPrefix(r.Host, name+".") {
			bucket, key = name, path
		}
	}
	operation := s.operation(r, key)
	s.Requests = append(s.Requests, operation)
	if s.Refuse != nil {
		if status, code := s.Refuse(operation, r); status != 0 {
			s.fail(w, r, status, code)
			return
		}
	}
	if status, code := s.checkSignature(r, body); status != 0 {
		s.fail(w, r, status, code)
		return
	}
	files, there := s.Buckets[bucket]
	if !there {
		s.fail(w, r, http.StatusNotFound, "NoSuchBucket")
		return
	}
	switch operation {
	case "PutObject":
		files[key] = body
		w.Header().Set("ETag", tag(body))
	case "HeadObject", "GetObject":
		content, there := files[key]
		if !there {
			s.fail(w, r, http.StatusNotFound, "NoSuchKey")
			return
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(content))
	case "DeleteObject":
		delete(files, key)
		w.WriteHeader(http.StatusNoContent)
	case "ListObjectsV2":
		s.list(w, r, files)
	case "Unknown":
		s.fail(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed")
	default:
		s.multipart(w, r, operation, bucket, key, body)
	}
}

func tag(content []byte) string {
	sum := md5.Sum(content) //nolint:gosec // G401: compare synthetic ETags in the local test server.
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func answer(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, xml.Header)
	_ = xml.NewEncoder(w).Encode(body)
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, files map[string][]byte) {
	type object struct {
		Key, LastModified, ETag string
		Size                    int
	}
	page := struct {
		XMLName               xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
		IsTruncated           bool
		NextContinuationToken string `xml:",omitempty"`
		Contents              []object
	}{}
	after := r.URL.Query().Get("continuation-token")
	for _, key := range slices.Sorted(maps.Keys(files)) {
		if !strings.HasPrefix(key, r.URL.Query().Get("prefix")) || after != "" && key <= after {
			continue
		}
		if len(page.Contents) == s.PageSize {
			page.IsTruncated, page.NextContinuationToken = true, page.Contents[len(page.Contents)-1].Key
			break
		}
		page.Contents = append(page.Contents, object{key, "2027-03-01T01:00:00.000Z", tag(files[key]), len(files[key])})
	}
	answer(w, page)
}

func (s *Server) multipart(w http.ResponseWriter, r *http.Request, operation, bucket, key string, body []byte) {
	query := r.URL.Query()
	if operation == "CreateMultipartUpload" {
		s.next++
		id := fmt.Sprintf("upload/%d+=", s.next)
		s.uploads[id] = &upload{bucket, key, map[int][]byte{}}
		answer(w, struct {
			XMLName     xml.Name `xml:"InitiateMultipartUploadResult"`
			Bucket, Key string
			UploadID    string `xml:"UploadId"`
		}{Bucket: bucket, Key: key, UploadID: id})
		return
	}
	id := query.Get("uploadId")
	one := s.uploads[id]
	if one == nil || one.bucket != bucket || one.key != key {
		s.fail(w, r, http.StatusNotFound, "NoSuchUpload")
		return
	}
	type part struct {
		PartNumber int
		ETag       string
		Size       int
	}
	switch operation {
	case "UploadPart":
		number, err := strconv.Atoi(query.Get("partNumber"))
		if err != nil || number < 1 || number > 10_000 {
			s.fail(w, r, http.StatusBadRequest, "InvalidArgument")
			return
		}
		one.parts[number] = body
		w.Header().Set("ETag", tag(body))
	case "AbortMultipartUpload":
		delete(s.uploads, id)
		w.WriteHeader(http.StatusNoContent)
	case "ListParts":
		page := struct {
			XMLName              xml.Name `xml:"ListPartsResult"`
			IsTruncated          bool
			NextPartNumberMarker int
			Part                 []part
		}{}
		after, _ := strconv.Atoi(query.Get("part-number-marker"))
		for _, number := range slices.Sorted(maps.Keys(one.parts)) {
			if number <= after {
				continue
			}
			if len(page.Part) == s.PageSize {
				page.IsTruncated = true
				break
			}
			page.Part, page.NextPartNumberMarker = append(page.Part, part{number, tag(one.parts[number]), len(one.parts[number])}), number
		}
		answer(w, page)
	case "CompleteMultipartUpload":
		var asked struct {
			Part []part
		}
		if xml.Unmarshal(body, &asked) != nil || len(asked.Part) == 0 {
			s.fail(w, r, http.StatusBadRequest, "MalformedXML")
			return
		}
		var content []byte
		for i, wanted := range asked.Part {
			stored, there := one.parts[wanted.PartNumber]
			switch {
			case !there || tag(stored) != wanted.ETag:
				s.fail(w, r, http.StatusBadRequest, "InvalidPart")
				return
			case i > 0 && wanted.PartNumber <= asked.Part[i-1].PartNumber:
				s.fail(w, r, http.StatusBadRequest, "InvalidPartOrder")
				return
			case i < len(asked.Part)-1 && len(stored) < s.SmallestPart:
				s.fail(w, r, http.StatusBadRequest, "EntityTooSmall")
				return
			}
			content = append(content, stored...)
		}
		s.Buckets[bucket][key] = content
		delete(s.uploads, id)
		answer(w, struct {
			XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
			ETag    string
		}{ETag: `"many-` + strconv.Itoa(len(asked.Part)) + `"`})
	}
}

// checkSignature returns a status and a code when a request is not signed as it should be, or 0.
func (s *Server) checkSignature(r *http.Request, body []byte) (int, string) {
	parts := map[string]string{}
	scheme, rest, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	for _, one := range strings.Split(rest, ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(one), "=")
		parts[name] = value
	}
	credential := strings.Split(parts["Credential"], "/")
	if scheme != "AWS4-HMAC-SHA256" || len(credential) != 5 {
		return http.StatusForbidden, "AccessDenied"
	}
	if credential[0] != s.AccessKey {
		return http.StatusForbidden, "InvalidAccessKeyId"
	}
	if s.Region != "" && credential[2] != s.Region {
		return http.StatusBadRequest, "AuthorizationHeaderMalformed"
	}
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil || at.Format("20060102") != credential[1] || credential[3] != "s3" || credential[4] != "aws4_request" {
		return http.StatusForbidden, "AccessDenied"
	}
	if off := s.Now().Sub(at); off > 15*time.Minute || off < -15*time.Minute {
		return http.StatusForbidden, "RequestTimeTooSkewed"
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	if r.Header.Get("X-Amz-Content-Sha256") != digest {
		return http.StatusBadRequest, "XAmzContentSHA256Mismatch"
	}
	signed := strings.Split(parts["SignedHeaders"], ";")
	headers := ""
	for _, name := range signed {
		value := strings.Join(r.Header.Values(name), ",")
		if name == "host" {
			value = r.Host
		}
		headers += name + ":" + strings.TrimSpace(value) + "\n"
	}
	for _, needed := range []string{"host", "x-amz-date", "x-amz-content-sha256"} {
		if !slices.Contains(signed, needed) {
			return http.StatusForbidden, "AccessDenied"
		}
	}
	// The path is taken as it came, which has to be how it was signed.
	query := strings.Split(r.URL.RawQuery, "&")
	slices.Sort(query)
	canonical := r.Method + "\n" + r.URL.EscapedPath() + "\n" +
		strings.Join(query, "&") + "\n" + headers + "\n" + parts["SignedHeaders"] + "\n" + digest
	hashed := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + r.Header.Get("X-Amz-Date") + "\n" +
		strings.Join(credential[1:], "/") + "\n" + hex.EncodeToString(hashed[:])
	key := []byte("AWS4" + s.SecretKey)
	for _, part := range append(slices.Clone(credential[1:]), toSign) {
		h := hmac.New(sha256.New, key)
		_, _ = io.WriteString(h, part)
		key = h.Sum(nil)
	}
	if hex.EncodeToString(key) != parts["Signature"] {
		return http.StatusForbidden, "SignatureDoesNotMatch"
	}
	return 0, ""
}

// Address returns where it is, for one bucket in front of the host, or for all of them.
func (s *Server) Address(bucket string) string {
	if bucket == "" {
		return s.URL
	}
	address, _ := url.Parse(s.URL)
	return "http://" + bucket + ".localhost:" + address.Port()
}
