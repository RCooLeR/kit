package awsses

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

func TestSendMessage(t *testing.T) {
	for _, raw := range []bool{true, false} {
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
		if !raw {
			m.Headers, m.InlineImages, m.Attachments = nil, nil, nil
		}
		before, calls := 0, 0
		creds := credentialsFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "fixture", SecretAccessKey: "fixture"}, nil
		})
		c, err := New(Options{Config: aws.Config{Region: "us-east-1", Credentials: creds}, Timeout: time.Second, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if before != 1 || r.GetBody != nil || r.Header.Get("Authorization") == "" {
				t.Fatal("missing boundary or signature")
			}
			var p struct {
				ReplyToAddresses []string
				Content          struct {
					Raw    *struct{ Data []byte }
					Simple *struct {
						Body struct{ HTML, Text struct{ Data string } }
					}
				}
			}
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Fatal(err)
			}
			if raw {
				if p.Content.Raw == nil || p.Content.Simple != nil {
					t.Fatal("expected raw MIME")
				}
				body := string(p.Content.Raw.Data)
				for _, h := range m.Headers {
					if !strings.Contains(body, h.Name+": "+h.Value+"\r\n") {
						t.Fatalf("missing %s", h.Name)
					}
				}
				for _, want := range []string{"Reply-To: " + m.ReplyTo, "Content-Id: <logo>", "Content-Disposition: attachment; filename=note.txt", "cG5n", "bm90ZQ=="} {
					if !strings.Contains(body, want) {
						t.Fatalf("expected %q", want)
					}
				}
			} else if p.Content.Simple == nil || p.Content.Raw != nil || p.Content.Simple.Body.HTML.Data != m.HTML || p.Content.Simple.Body.Text.Data != m.Text ||
				len(p.ReplyToAddresses) != 1 || p.ReplyToAddresses[0] != m.ReplyTo {
				t.Fatal("simple message mismatch")
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"MessageId":"ok"}`)), Request: r}, nil
		})})
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.SendMessage(t.Context(), m, func(context.Context) error { before++; return nil })
		if err != nil || got.State != Accepted || got.MessageID != "ok" || calls != 1 || before != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
		stop := errors.New("store unavailable")
		got, err = c.SendMessage(t.Context(), m, func(context.Context) error { return stop })
		if !errors.Is(err, stop) || got.State != NotSubmitted || calls != 1 {
			t.Fatal("callback failure submitted")
		}
		m.Headers = []Header{{Name: "References", Value: "bad\r\nBcc: a@example.test"}}
		got, err = c.SendMessage(t.Context(), m, func(context.Context) error { t.Fatal("unexpected boundary"); return nil })
		if err != nil || got.State != NotSubmitted || calls != 1 {
			t.Fatal("invalid message submitted")
		}
	}
}
