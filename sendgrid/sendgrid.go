// Package sendgrid submits bounded mail to fixed SendGrid regional endpoints.
package sendgrid

import (
	"context"
	"encoding/json/v2"
	"errors"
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

// Submission states distinguish accepted, rejected and uncertain outcomes.
const (
	Accepted     State = "accepted"
	Rejected     State = "rejected"
	Throttled    State = "throttled"
	NotSubmitted State = "not_submitted"
	Unknown      State = "unknown"
)

// Result holds a private correlation ID when a single valid response header exists.
type Result struct {
	State     State
	MessageID string
}

// Options supplies the fixed region and deployment-owned API key.
// Transport is trusted and must not implement its own retries.
type Options struct {
	Region    string
	APIKey    string
	Timeout   time.Duration
	Transport http.RoundTripper
}

// Message contains one sender, one recipient and plain text and/or HTML.
// Callers must bound allocations before passing data to the adapter.
type Message struct{ From, To, Subject, Text, HTML string }

// Client holds immutable connection settings.
type Client struct {
	options Options
	host    string
}

// New validates the configuration without network I/O.
func New(o Options) (*Client, error) {
	host := map[string]string{"us": "api.sendgrid.com", "eu": "api.eu.sendgrid.com"}[o.Region]
	if host == "" || o.Timeout <= 0 || len(o.APIKey) == 0 || len(o.APIKey) > 1024 {
		return nil, errors.New("sendgrid: invalid configuration")
	}
	for _, c := range o.APIKey {
		if c < 0x21 || c > 0x7e {
			return nil, errors.New("sendgrid: invalid configuration")
		}
	}
	return &Client{options: o, host: host}, nil
}

type address struct {
	Email string `json:"email"`
}
type content struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}
type personalization struct {
	To []address `json:"to"`
}
type enabled struct {
	Enable bool `json:"enable"`
}
type clickTracking struct {
	Enable     bool `json:"enable"`
	EnableText bool `json:"enable_text"`
}
type tracking struct {
	Click        clickTracking `json:"click_tracking"`
	Open         enabled       `json:"open_tracking"`
	Subscription enabled       `json:"subscription_tracking"`
	Analytics    enabled       `json:"ganalytics"`
}
type payload struct {
	From             address           `json:"from"`
	Personalizations []personalization `json:"personalizations"`
	Subject          string            `json:"subject"`
	Content          []content         `json:"content"`
	Tracking         tracking          `json:"tracking_settings"`
}

func encode(m Message) ([]byte, bool) {
	if len(m.From) == 0 || len(m.From) > 320 || len(m.To) == 0 || len(m.To) > 320 ||
		len(m.Subject) == 0 || len(m.Subject) > 998 || len(m.Text)+len(m.HTML) > maxRequest ||
		!utf8.ValidString(m.From+m.To+m.Subject+m.Text+m.HTML) || (m.Text == "" && m.HTML == "") {
		return nil, false
	}
	for _, field := range []string{m.From, m.To, m.Subject} {
		for _, c := range field {
			if c < 0x20 || c == 0x7f {
				return nil, false
			}
		}
	}
	for _, v := range []string{m.From, m.To} {
		a, err := mail.ParseAddress(v)
		if err != nil || a.Address != v || a.Name != "" {
			return nil, false
		}
	}
	for _, c := range m.From {
		if c > 0x7e {
			return nil, false
		}
	}
	p := payload{From: address{Email: m.From}, Personalizations: []personalization{{To: []address{{Email: m.To}}}}, Subject: m.Subject}
	if m.Text != "" {
		p.Content = append(p.Content, content{Type: "text/plain", Value: m.Text})
	}
	if m.HTML != "" {
		p.Content = append(p.Content, content{Type: "text/html", Value: m.HTML})
	}
	raw, err := json.Marshal(p)
	return raw, err == nil && len(raw) <= maxRequest
}

func validID(value string) bool {
	if len(value) == 0 || len(value) > 256 {
		return false
	}
	for _, c := range value {
		if c < 0x21 || c > 0x7e || c == ',' {
			return false
		}
	}
	return true
}

func messageID(h http.Header) string {
	var found []string
	for k, values := range h {
		if strings.EqualFold(k, "X-Message-Id") {
			found = append(found, values...)
		}
	}
	if len(found) == 1 && validID(found[0]) {
		return found[0]
	}
	return ""
}

// Send records the host's durable submission boundary immediately before the
// HTTP attempt. A 202 confirms acceptance even without a usable correlation
// header. Provider and transport details never appear in returned errors;
// before's own error is returned unchanged.
func (c *Client) Send(ctx context.Context, m Message, before func(context.Context) error) (Result, error) {
	if ctx == nil || before == nil {
		return Result{State: NotSubmitted}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.options.Timeout)
	defer cancel()
	raw, ok := encode(m)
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
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.options.APIKey)
	headers.Set("Content-Type", "application/json")
	headers.Set("Accept", "application/json")
	if err = before(ctx); err != nil {
		return Result{State: NotSubmitted}, err
	}
	request := httpclient.Request{Method: http.MethodPost, URL: "https://" + c.host + "/v3/mail/send", Header: headers, Body: raw}
	reply, _ := client.Do(ctx, request)
	if reply.StatusCode == http.StatusAccepted {
		return Result{State: Accepted, MessageID: messageID(reply.Header)}, nil
	}
	if reply.StatusCode == http.StatusTooManyRequests {
		return Result{State: Throttled}, nil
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
