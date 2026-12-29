package s3

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

const (
	// partSize is how large the parts of a file are at least. A file that is not larger is sent as a whole.
	partSize = 16 << 20
	// maxParts is how many a storage takes, and roundParts makes the size of larger ones a round number.
	maxParts   = 10_000
	roundParts = 1 << 20
)

// Upload is a file that is to be stored.
type Upload struct {
	Key     string
	Content io.ReaderAt
	Size    int64
	// Token is that of an upload of the same file that was broken off, or empty. What has arrived of it is not sent again.
	Token string
	// Begun is told the token of an upload that comes in parts, before any of them is sent. It can be nil.
	Begun func(token string) error
	// Sent is told how many bytes are there or on their way. It can be nil.
	Sent func(bytes int64)

	// partSize is that of the package, but for tests.
	partSize int64
}

// Put stores a file. It appears in the storage as a whole or not at all, and the storage has compared every byte with a
// digest. When it was broken off, what has arrived stays there unseen: go on with the token, or call Forget.
func (c *Client) Put(ctx context.Context, u Upload) error {
	if u.Sent == nil {
		u.Sent = func(int64) {}
	}
	if u.partSize == 0 {
		u.partSize = partSize
	}
	if u.Size <= u.partSize {
		part := io.NewSectionReader(u.Content, 0, u.Size)
		digest, err := digestOf(part)
		if err != nil {
			return err
		}
		_, err = c.small(ctx, call{method: http.MethodPut, key: u.Key, body: part, digest: digest, sent: u.Sent}, nil)
		return err
	}
	if least := (u.Size + maxParts - 1) / maxParts; least > u.partSize {
		u.partSize = (least + roundParts - 1) / roundParts * roundParts
	}
	there := map[int]uploadedPart{}
	if u.Token != "" {
		var err error
		if there, err = c.parts(ctx, u.Key, u.Token); err != nil {
			if refused, ok := errors.AsType[*Error](err); !ok || refused.Status >= 500 {
				return err
			}
			// The storage has forgotten it, or cannot say what is there.
			_ = c.Forget(ctx, u.Key, u.Token) // whatever becomes of that, a new one begins
			u.Token, there = "", nil
		}
	}
	if u.Token == "" {
		var begun struct {
			XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
			UploadID string   `xml:"UploadId"`
		}
		if _, err := c.small(ctx, call{method: http.MethodPost, key: u.Key, query: url.Values{"uploads": {""}}}, &begun); err != nil {
			return err
		}
		if u.Token = begun.UploadID; u.Token == "" {
			return &Error{Status: http.StatusOK}
		}
		if u.Begun != nil {
			if err := u.Begun(u.Token); err != nil {
				return err
			}
		}
	}
	return c.putParts(ctx, u, there)
}

// uploadedPart is a part that has arrived.
type uploadedPart struct {
	PartNumber int
	ETag       string
	Size       int64 `xml:",omitempty"`
}

func (c *Client) putParts(ctx context.Context, u Upload, there map[int]uploadedPart) error {
	var complete struct {
		XMLName xml.Name       `xml:"CompleteMultipartUpload"`
		Part    []uploadedPart `xml:"Part"`
	}
	for number, at := 1, int64(0); at < u.Size; number, at = number+1, at+u.partSize {
		size := min(u.partSize, u.Size-at)
		if part, arrived := there[number]; arrived && part.Size == size {
			complete.Part = append(complete.Part, uploadedPart{PartNumber: number, ETag: part.ETag})
			u.Sent(at + size)
			continue
		}
		content := io.NewSectionReader(u.Content, at, size)
		digest, err := digestOf(content)
		if err != nil {
			return err
		}
		header, err := c.small(ctx, call{method: http.MethodPut, key: u.Key,
			query: url.Values{"partNumber": {strconv.Itoa(number)}, "uploadId": {u.Token}},
			body:  content, digest: digest,
			sent: func(bytes int64) { u.Sent(at + bytes) }}, nil)
		if err != nil {
			return err
		}
		complete.Part = append(complete.Part, uploadedPart{PartNumber: number, ETag: header.Get("ETag")})
	}
	body, err := xml.Marshal(complete)
	if err != nil {
		return fmt.Errorf("finish an upload: %w", err)
	}
	content := io.NewSectionReader(bytes.NewReader(body), 0, int64(len(body)))
	digest, err := digestOf(content)
	if err != nil {
		return err
	}
	var done struct {
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
	}
	_, err = c.small(ctx, call{method: http.MethodPost, key: u.Key,
		query: url.Values{"uploadId": {u.Token}}, body: content, digest: digest}, &done)
	if refused, ok := errors.AsType[*Error](err); ok && refused.Code == "NoSuchUpload" {
		// It was finished by the attempt before this one, whose answer was lost.
		if size, sizeErr := c.Size(ctx, u.Key); sizeErr == nil && size == u.Size {
			return nil
		}
	}
	return err
}

// parts lists what has arrived of an upload.
func (c *Client) parts(ctx context.Context, key, token string) (map[int]uploadedPart, error) {
	found := make(map[int]uploadedPart)
	for query := (url.Values{"uploadId": {token}}); ; {
		var page struct {
			XMLName              xml.Name `xml:"ListPartsResult"`
			Part                 []uploadedPart
			IsTruncated          bool
			NextPartNumberMarker string
		}
		if _, err := c.small(ctx, call{method: http.MethodGet, key: key, query: query}, &page); err != nil {
			return nil, err
		}
		for _, part := range page.Part {
			found[part.PartNumber] = part
		}
		if !page.IsTruncated || page.NextPartNumberMarker == "" || page.NextPartNumberMarker == query.Get("part-number-marker") {
			return found, nil
		}
		query.Set("part-number-marker", page.NextPartNumberMarker)
	}
}

// Forget drops what has arrived of an upload that nobody goes on with. The storage would keep it, and charge for it.
func (c *Client) Forget(ctx context.Context, key, token string) error {
	_, err := c.small(ctx, call{method: http.MethodDelete, key: key, query: url.Values{"uploadId": {token}}}, nil)
	if err = notFound(err); errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}
