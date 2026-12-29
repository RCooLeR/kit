package mailgun

import (
	"context"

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
	c, err := New(Options{APIKey: "fixture", Region: "us", Domain: "example.test", Timeout: time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if marker != 1 || r.GetBody != nil {
			t.Fatal("wrong submission boundary")
		}
		if err := r.ParseMultipartForm(maxRequest); err != nil {
			t.Fatal(err)
		}
		if r.FormValue("h:Reply-To") != m.ReplyTo || r.FormValue("o:tracking") != "no" {
			t.Fatal("missing reply address or tracking policy")
		}
		for _, h := range m.Headers {
			if r.FormValue("h:"+h.Name) != h.Value {
				t.Errorf("missing %s", h.Name)
			}
		}
		for _, f := range []struct{ key, name, media, body string }{{"inline", "logo", "image/png", "png"}, {"attachment", "note.txt", "text/plain", "note"}} {
			file, h, err := r.FormFile(f.key)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(file)
			_ = file.Close()
			if err != nil || h.Filename != f.name || h.Header.Get("Content-Type") != f.media || string(data) != f.body {
				t.Fatalf("%s mismatch", f.key)
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"id":"ok"}`)), Request: r}, nil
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
