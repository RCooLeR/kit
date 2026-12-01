// Package mailgun submits bounded messages to fixed Mailgun regional endpoints.
package mailgun

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"mime/multipart"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RCooLeR/kit/httpclient"
)

const maxRequest = 2 << 20
const maxResponse = 16 << 10

// State describes the evidence available for one submission.
type State string

// Submission states distinguish acceptance, refusal, and uncertain outcomes.
const (
	Accepted     State = "accepted"
	Rejected     State = "rejected"
	Throttled    State = "throttled"
	NotSubmitted State = "not_submitted"
	Unknown      State = "unknown"
)

// Result contains a private provider ID only for a confirmed acceptance.
type Result struct {
	State     State
	MessageID string
}

// Options supplies deployment-owned credentials and a fixed service region.
// Transport is trusted and must not implement automatic request retries.
type Options struct {
	Region    string
	Domain    string
	APIKey    string
	Timeout   time.Duration
	Transport http.RoundTripper
}

// Attachment is a caller-owned file, included as an ordinary attachment.
type Attachment struct {
	Name string
	Data []byte
}

// Message describes a single-recipient message. The caller must bound input
// before constructing it; the adapter additionally caps serialized requests.
type Message struct {
	From, To, Subject, Text, HTML string
	Attachments                   []Attachment
}

// Client holds the immutable Mailgun connection settings.
type Client struct {
	options Options
	host    string
}

// New validates a connection without performing network I/O.
func New(o Options) (*Client, error) {
	host := map[string]string{"us": "api.mailgun.net", "eu": "api.eu.mailgun.net", "au": "api.au.mailgun.net"}[o.Region]
	if host == "" || !domain(o.Domain) || o.Timeout <= 0 || len(o.APIKey) == 0 || len(o.APIKey) > 1024 {
		return nil, errors.New("mailgun: invalid configuration")
	}
	for _, c := range o.APIKey {
		if c < 0x21 || c > 0x7e || c == ':' {
			return nil, errors.New("mailgun: invalid configuration")
		}
	}
	return &Client{options: o, host: host}, nil
}

func domain(value string) bool {
	if len(value) == 0 || len(value) > 253 || value != strings.ToLower(value) {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func encode(m Message) ([]byte, string, bool) {
	if len(m.From) == 0 || len(m.From) > 320 || len(m.To) == 0 || len(m.To) > 320 || len(m.Subject) > 998 ||
		len(m.Text)+len(m.HTML) > maxRequest || len(m.Attachments) > 16 ||
		!utf8.ValidString(m.From+m.To+m.Subject+m.Text+m.HTML) {
		return nil, "", false
	}
	for _, field := range []string{m.From, m.To, m.Subject} {
		for _, c := range field {
			if c < 0x20 || c == 0x7f {
				return nil, "", false
			}
		}
	}
	if _, err := mail.ParseAddress(m.From); err != nil {
		return nil, "", false
	}
	if _, err := mail.ParseAddress(m.To); err != nil {
		return nil, "", false
	}
	if m.Text == "" && m.HTML == "" {
		return nil, "", false
	}
	size := len(m.From) + len(m.To) + len(m.Subject) + len(m.Text) + len(m.HTML)
	for _, a := range m.Attachments {
		if len(a.Name) == 0 || len(a.Name) > 128 || !utf8.ValidString(a.Name) || strings.ContainsAny(a.Name, "/\\\r\n\x00") ||
			len(a.Data) > maxRequest-size {
			return nil, "", false
		}
		for _, c := range a.Name {
			if c < 0x20 || c == 0x7f {
				return nil, "", false
			}
		}
		size += len(a.Data)
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range []struct{ name, value string }{
		{"from", m.From}, {"to", m.To}, {"subject", m.Subject}, {"text", m.Text}, {"html", m.HTML},
		{"o:tracking", "no"},
	} {
		if err := writer.WriteField(field.name, field.value); err != nil {
			return nil, "", false
		}
	}
	for _, a := range m.Attachments {
		part, err := writer.CreateFormFile("attachment", a.Name)
		if err != nil {
			return nil, "", false
		}
		if _, err = part.Write(a.Data); err != nil {
			return nil, "", false
		}
	}
	if err := writer.Close(); err != nil || body.Len() > maxRequest {
		return nil, "", false
	}
	return body.Bytes(), writer.FormDataContentType(), true
}

func validID(id string) bool {
	if len(id) == 0 || len(id) > 256 {
		return false
	}
	for _, c := range id {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// Send makes one submission attempt. before persists the host's submission
// boundary; its error is returned unchanged. Provider details are never returned
// as errors. After the boundary an ambiguous failure requires reconciliation.
func (c *Client) Send(ctx context.Context, m Message, before func(context.Context) error) (Result, error) {
	if ctx == nil || before == nil {
		return Result{State: NotSubmitted}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.options.Timeout)
	defer cancel()
	raw, contentType, ok := encode(m)
	if !ok || ctx.Err() != nil {
		return Result{State: NotSubmitted}, nil
	}
	client, err := httpclient.New(httpclient.Options{Transport: c.options.Transport, Timeout: c.options.Timeout,
		MaxRequestBytes: maxRequest, MaxResponseBytes: maxResponse,
		Destination: func(u *url.URL) bool { return u.Scheme == "https" && u.Host == c.host },
	})
	if err != nil {
		return Result{State: NotSubmitted}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.host+"/v3/"+c.options.Domain+"/messages", nil)
	if err != nil {
		return Result{State: NotSubmitted}, nil
	}
	req.SetBasicAuth("api", c.options.APIKey)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	if err = before(ctx); err != nil {
		return Result{State: NotSubmitted}, err
	}
	reply, err := client.Do(ctx, httpclient.Request{Method: http.MethodPost, URL: req.URL.String(), Header: req.Header, Body: raw})
	if reply.StatusCode == 420 || reply.StatusCode == http.StatusTooManyRequests {
		return Result{State: Throttled}, nil
	}
	if reply.StatusCode == http.StatusOK && err == nil {
		var data struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(reply.Body, &data) == nil && validID(data.ID) {
			return Result{State: Accepted, MessageID: data.ID}, nil
		}
	}
	switch reply.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound,
		http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType,
		http.StatusUnprocessableEntity:
		return Result{State: Rejected}, nil
	default:
		return Result{State: Unknown}, nil
	}
}
