package postmark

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

func TestSubmission(t *testing.T) {
	const id = "11223344-5566-7788-99aa-bbccddeeff00"
	const accepted = `{"MessageID":"` + id + `","ErrorCode":0}`
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   State
	}{
		{"accepted", 200, accepted, Accepted},
		{"missing code", 200, `{"MessageID":"` + id + `"}`, Unknown},
		{"missing id", 200, `{"ErrorCode":0}`, Unknown},
		{"duplicate code", 200, strings.Replace(accepted, `"ErrorCode":0`, `"ErrorCode":0,"ErrorCode":1`, 1), Unknown},
		{"invalid id", 200, strings.Replace(accepted, id, "bad", 1), Unknown},
		{"zero id", 200, strings.Replace(accepted, id, "00000000-0000-0000-0000-000000000000", 1), Unknown},
		{"oversized", 200, accepted + strings.Repeat(" ", 16<<10), Unknown},
		{"redirect", 307, "", Unknown},
		{"invalid", 422, `{"ErrorCode":300}`, Rejected},
		{"token", 401, "", Rejected},
		{"rate", 429, "", Throttled},
		{"maintenance", 503, `{"ErrorCode":100}`, Throttled},
		{"unknown", 503, "", Unknown},
		{"lost", 0, "", Unknown},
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
			c, err := New(Options{ServerToken: "fixture", MessageStream: "outbound", Timeout: time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				if marker != 1 || r.URL.String() != "https://api.postmarkapp.com/email" || r.Method != http.MethodPost || r.GetBody != nil ||
					r.Header.Get("X-Postmark-Server-Token") != "fixture" || r.Header.Get("Content-Type") != "application/json" {
					t.Fatal("invalid request or boundary")
				}
				var p struct {
					From, To, Subject, ReplyTo, TextBody, MessageStream, TrackLinks string
					HTMLBody                                                        string `json:"HtmlBody"`
					TrackOpens                                                      *bool
					Headers                                                         []Header
					Attachments                                                     []file
				}
				if err := json.UnmarshalRead(r.Body, &p); err != nil {
					t.Fatal(err)
				}
				if p.From != m.From || p.To != m.To || p.Subject != m.Subject || p.ReplyTo != m.ReplyTo || p.TextBody != m.Text || p.HTMLBody != m.HTML ||
					p.MessageStream != "outbound" || p.TrackLinks != "None" || p.TrackOpens == nil || *p.TrackOpens || len(p.Headers) != len(m.Headers) {
					t.Fatal("envelope mismatch")
				}
				for i, h := range m.Headers {
					if p.Headers[i] != h {
						t.Errorf("missing %s", h.Name)
					}
				}
				if len(p.Attachments) != 2 || p.Attachments[0].ContentID != "cid:logo" || p.Attachments[0].Name != "photo.png" ||
					p.Attachments[0].ContentType != "image/png" || string(p.Attachments[0].Content) != "png" || p.Attachments[1].Name != "note.txt" ||
					p.Attachments[1].ContentID != "" || string(p.Attachments[1].Content) != "note" {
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
			if err != nil || got.State != tc.want || calls != 1 || marker != 1 || (got.MessageID == id) != (tc.want == Accepted) {
				t.Fatalf("result=%+v calls=%d marker=%d err=%v", got, calls, marker, err)
			}
		})
	}
}

func TestPreflight(t *testing.T) {
	for _, o := range []Options{
		{ServerToken: "token", MessageStream: "bad stream", Timeout: time.Second},
		{ServerToken: "token\r", MessageStream: "outbound", Timeout: time.Second},
		{ServerToken: "", MessageStream: "outbound", Timeout: time.Second},
	} {
		if _, err := New(o); err == nil {
			t.Fatal("configuration accepted")
		}
	}
	c, err := New(Options{ServerToken: "key", MessageStream: "outbound", Timeout: time.Second, Transport: roundTrip(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected request"); return nil, nil })})
	if err != nil {
		t.Fatal(err)
	}
	m := Message{From: "sender@example.test", To: "reader@example.test", Subject: "news", Text: "body"}
	stop := errors.New("store unavailable")
	got, err := c.Send(t.Context(), m, func(context.Context) error { return stop })
	if got.State != NotSubmitted || !errors.Is(err, stop) {
		t.Fatal("boundary failure lost")
	}
	m.ReplyTo = "reply@example.test\nBcc: x@example.test"
	got, err = c.Send(t.Context(), m, func(context.Context) error { t.Fatal("unexpected boundary"); return nil })
	if err != nil || got.State != NotSubmitted {
		t.Fatal("header injection")
	}
}
