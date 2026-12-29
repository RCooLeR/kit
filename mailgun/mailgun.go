// Package mailgun submits bounded messages to fixed Mailgun regional endpoints.
package mailgun

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"time"

	"github.com/RCooLeR/kit/httpclient"
	"github.com/RCooLeR/kit/internal/mailmessage"
)

const maxRequest = mailmessage.MaxBytes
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

// Header carries a list-unsubscribe or threading header.
type Header = mailmessage.Header

// InlineAsset is an embedded image referenced as cid:CID in the HTML body.
type InlineAsset = mailmessage.InlineAsset

// Attachment is a file sent separately from the body.
type Attachment = mailmessage.Attachment

// Message contains a single sender and recipient, text and/or HTML, and optional files.
type Message mailmessage.Message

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

func encode(input Message) ([]byte, string, bool) {
	m, ok := mailmessage.Message(input).Prepare(false)
	if !ok {
		return nil, "", false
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
	if m.ReplyTo != "" {
		if err := writer.WriteField("h:Reply-To", m.ReplyTo); err != nil {
			return nil, "", false
		}
	}
	for _, h := range m.Headers {
		if err := writer.WriteField("h:"+h.Name, h.Value); err != nil {
			return nil, "", false
		}
	}
	writeFile := func(field, name, media string, data []byte) bool {
		header := textproto.MIMEHeader{}
		header.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{"name": field, "filename": name}))
		header.Set("Content-Type", media)
		p, err := writer.CreatePart(header)
		if err != nil {
			return false
		}
		_, err = p.Write(data)
		return err == nil
	}
	for _, a := range m.InlineImages {
		// Mailgun resolves cid: references by the inline part's file name.
		if !writeFile("inline", a.CID, a.ContentType, a.Data) {
			return nil, "", false
		}
	}
	for _, a := range m.Attachments {
		if !writeFile("attachment", a.Name, a.ContentType, a.Data) {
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
