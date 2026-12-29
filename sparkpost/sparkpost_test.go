package sparkpost

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSend(t *testing.T) {
	const accepted = `{"results":{"id":"123","total_accepted_recipients":1,"total_rejected_recipients":0}}`
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   State
	}{
		{"accepted", 200, accepted, Accepted},
		{"recipient refused", 200, `{"results":{"id":"123","total_accepted_recipients":0,"total_rejected_recipients":1}}`, Rejected},
		{"missing count", 200, `{"results":{"id":"123","total_accepted_recipients":1}}`, Unknown},
		{"mixed", 200, `{"results":{"id":"123","total_accepted_recipients":1,"total_rejected_recipients":1}}`, Unknown},
		{"duplicate", 200, strings.Replace(accepted, `"123"`, `"123","id":"456"`, 1), Unknown},
		{"invalid", 200, strings.Replace(accepted, "123", "bad id", 1), Unknown},
		{"missing", 200, `{}`, Unknown},
		{"oversized", 200, accepted + strings.Repeat(" ", 16<<10), Unknown},
		{"redirect", 307, "", Unknown},
		{"bad key", 401, "", Rejected},
		{"limit", 420, "", Throttled},
		{"rate", 429, "", Throttled},
		{"unavailable", 503, "", Unknown},
		{"network", 0, "", Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := Message{
				From: "sender@example.test", To: "reader@example.test", Subject: "News",
				Text: "Hello", HTML: `<img src="cid:logo">`, ReplyTo: "help@example.test",
				Headers: []Header{
					{Name: "List-Unsubscribe", Value: "<https://example.test/leave>"},
					{Name: "List-Unsubscribe-Post", Value: "List-Unsubscribe=One-Click"},
					{Name: "Message-ID", Value: "<new@example.test>"},
					{Name: "In-Reply-To", Value: "<old@example.test>"},
					{Name: "References", Value: "<old@example.test>"},
				},
				InlineImages: []InlineAsset{{CID: "logo", Name: "photo.png", ContentType: "image/png", Data: []byte("png")}},
				Attachments:  []Attachment{{Name: "note.txt", ContentType: "text/plain", Data: []byte("note")}},
			}
			calls, marker := 0, 0
			c, err := New(Options{Region: "eu", APIKey: "fixture", Timeout: time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				if marker != 1 || r.URL.String() != "https://api.eu.sparkpost.com/api/v1/transmissions" || r.Method != http.MethodPost || r.GetBody != nil ||
					r.Header.Get("Authorization") != "fixture" || r.Header.Get("Content-Type") != "application/json" {
					t.Fatal("invalid request or boundary")
				}
				var payload struct {
					Content    content             `json:"content"`
					Options    map[string]bool     `json:"options"`
					Recipients []map[string]string `json:"recipients"`
				}
				if err := json.UnmarshalRead(r.Body, &payload); err != nil {
					t.Fatal(err)
				}
				p := payload.Content
				if len(payload.Recipients) != 1 || payload.Recipients[0]["address"] != m.To || p.From != m.From || p.Subject != m.Subject ||
					p.HTML != m.HTML || p.Text != m.Text || p.ReplyTo != m.ReplyTo {
					t.Fatal("envelope mismatch")
				}
				for _, k := range []string{"open_tracking", "click_tracking"} {
					if on, ok := payload.Options[k]; !ok || on {
						t.Fatal("tracking not disabled")
					}
				}
				for _, h := range m.Headers {
					if p.Headers[h.Name] != h.Value {
						t.Errorf("missing %s", h.Name)
					}
				}
				if len(p.InlineImages) != 1 || p.InlineImages[0].Name != "logo" || p.InlineImages[0].Type != "image/png" || string(p.InlineImages[0].Data) != "png" ||
					len(p.Attachments) != 1 || p.Attachments[0].Name != "note.txt" || string(p.Attachments[0].Data) != "note" {
					t.Fatal("file mismatch")
				}
				if tc.status == 0 {
					return nil, errors.New("sensitive details")
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": {"https://example.test"}}, Body: io.NopCloser(strings.NewReader(tc.body)), Request: r}, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.Send(t.Context(), m, func(context.Context) error { marker++; return nil })
			if err != nil || got.State != tc.want || calls != 1 || marker != 1 || (got.MessageID == "123") != (tc.want == Accepted) {
				t.Fatalf("result=%+v calls=%d marker=%d err=%v", got, calls, marker, err)
			}
		})
	}
}

func TestNoSubmission(t *testing.T) {
	for _, o := range []Options{
		{Region: "ca", APIKey: "key", Timeout: time.Second},
		{Region: "us", APIKey: "key\n", Timeout: time.Second},
		{Region: "us", APIKey: "", Timeout: time.Second},
		{Region: "us", APIKey: "key"},
	} {
		if _, err := New(o); err == nil {
			t.Fatal("configuration accepted")
		}
	}
	c, err := New(Options{Region: "us", APIKey: "key", Timeout: time.Second, Transport: roundTrip(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected request"); return nil, nil })})
	if err != nil || c.endpoint.Host != "api.sparkpost.com" {
		t.Fatal("US endpoint")
	}
	m := Message{From: "sender@example.test", To: "reader@example.test", Subject: "news", Text: "body"}
	stop := errors.New("store unavailable")
	got, err := c.Send(t.Context(), m, func(context.Context) error { return stop })
	if got.State != NotSubmitted || !errors.Is(err, stop) {
		t.Fatal("boundary failure lost")
	}
	m.Attachments = []Attachment{{Name: "big.bin", Data: make([]byte, 1600000)}}
	got, err = c.Send(t.Context(), m, func(context.Context) error { t.Fatal("unexpected boundary"); return nil })
	if err != nil || got.State != NotSubmitted {
		t.Fatal("oversized request")
	}
}
