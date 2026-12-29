package sendgrid

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHeadersAndFiles(t *testing.T) {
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
	c, err := New(Options{APIKey: "fixture", Region: "us", Timeout: time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if marker != 1 || r.GetBody != nil {
			t.Fatal("wrong submission boundary")
		}
		var p struct {
			ReplyTo     address           `json:"reply_to"`
			Headers     map[string]string `json:"headers"`
			Attachments []file            `json:"attachments"`
		}
		if err := json.UnmarshalRead(r.Body, &p); err != nil {
			t.Fatal(err)
		}
		if p.ReplyTo.Email != m.ReplyTo {
			t.Fatal("missing reply address")
		}
		for _, h := range m.Headers {
			if p.Headers[h.Name] != h.Value {
				t.Errorf("missing %s", h.Name)
			}
		}
		if len(p.Attachments) != 2 {
			t.Fatal("missing attachments")
		}
		inline, a := p.Attachments[0], p.Attachments[1]
		if inline.Type != "image/png" || inline.Disposition != "inline" || inline.ContentID != "logo" || inline.Filename != "photo.png" || string(inline.Content) != "png" ||
			a.Type != "text/plain" || a.Disposition != "attachment" || a.ContentID != "" || a.Filename != "note.txt" || string(a.Content) != "note" {
			t.Fatal("file mismatch")
		}
		return &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{"X-Message-Id": {"ok"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Send(t.Context(), m, func(context.Context) error { marker++; return nil })
	if err != nil || got.State != Accepted || got.MessageID != "ok" || marker != 1 || calls != 1 {
		t.Fatal("receipt missing")
	}
	m.Headers = append(m.Headers, Header{Name: "Bcc", Value: "other@example.test"})
	got, err = c.Send(t.Context(), m, func(context.Context) error { t.Fatal("unexpected boundary"); return nil })
	if err != nil || got.State != NotSubmitted || calls != 1 {
		t.Fatal("unsafe header submitted")
	}
}
