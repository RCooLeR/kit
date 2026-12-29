package mailmessage

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
)

func sample() Message {
	return Message{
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
}

func TestUnsafeMessage(t *testing.T) {
	for name, change := range map[string]func(*Message){
		"cc":                  func(m *Message) { m.Headers[0].Name = "Cc" },
		"recipient injection": func(m *Message) { m.To += "\r\nBcc: hidden@example.test" },
		"reply injection":     func(m *Message) { m.ReplyTo += "\ncopy@example.test" },
		"two replies":         func(m *Message) { m.Headers[0] = Header{Name: "Reply-To", Value: "other@example.test"} },
		"reply group":         func(m *Message) { m.ReplyTo += "; other@example.test" },
		"duplicate header":    func(m *Message) { m.Headers[0].Name = "mEsSaGe-iD" },
		"header injection":    func(m *Message) { m.Headers[0].Value += "\r\nBcc: hidden@example.test" },
		"header limit":        func(m *Message) { m.Headers[0].Value = strings.Repeat("x", 998) },
		"bad CID":             func(m *Message) { m.InlineImages[0].CID = "cid:logo" },
		"CID injection":       func(m *Message) { m.InlineImages[0].CID = "logo>\r\nX: bad" },
		"duplicate CID":       func(m *Message) { m.InlineImages = append(m.InlineImages, m.InlineImages[0]) },
		"not image":           func(m *Message) { m.InlineImages[0].ContentType = "text/html" },
		"file header":         func(m *Message) { m.Attachments[0].ContentType = "text/plain\r\nBcc: all" },
		"path":                func(m *Message) { m.Attachments[0].Name = "../other" },
		"file name":           func(m *Message) { m.Attachments[0].Name = "a\x00b" },
		"size":                func(m *Message) { m.Attachments[0].Data = make([]byte, MaxBytes) },
		"count":               func(m *Message) { m.Attachments = make([]Attachment, 16) },
	} {
		t.Run(name, func(t *testing.T) {
			m := sample()
			change(&m)
			if _, ok := m.Prepare(false); ok {
				t.Fatal("accepted unsafe message")
			}
		})
	}
}

func TestPrepareDoesNotRewriteCaller(t *testing.T) {
	m := sample()
	m.ReplyTo = ""
	m.Headers = append(m.Headers, Header{Name: "reply-TO", Value: "reply@example.test"})
	m.InlineImages[0].Name = ""
	m.Attachments[0].ContentType = ""
	n, ok := m.Prepare(false)
	if !ok || n.ReplyTo != "reply@example.test" || len(n.Headers) != 5 || n.InlineImages[0].Name != "logo" || n.Attachments[0].ContentType != "application/octet-stream" {
		t.Fatal("failed to normalize message")
	}
	if len(m.Headers) != 6 || m.InlineImages[0].Name != "" || m.Attachments[0].ContentType != "" {
		t.Fatal("changed caller's message")
	}
}

func TestNestedMIME(t *testing.T) {
	m := sample()
	m.Subject = "Привіт"
	m.Text = "Hello\n.\nend"
	m.Attachments[0].Data = bytes.Repeat([]byte("long line"), 80)
	m, ok := m.Prepare(true)
	if !ok {
		t.Fatal("message rejected")
	}
	raw, ok := m.MIME()
	if !ok {
		t.Fatal("encoding failed")
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject")); err != nil || subject != m.Subject {
		t.Fatal("bad subject")
	}
	if msg.Header.Get("Reply-To") != m.ReplyTo {
		t.Fatal("missing reply address")
	}
	for _, h := range m.Headers {
		if msg.Header.Get(h.Name) != h.Value {
			t.Errorf("missing %s", h.Name)
		}
	}
	reader := func(r io.Reader, header, kind string) *multipart.Reader {
		t.Helper()
		media, params, err := mime.ParseMediaType(header)
		if err != nil || media != "multipart/"+kind {
			t.Fatalf("expected %s, got %s", kind, media)
		}
		return multipart.NewReader(r, params["boundary"])
	}
	next := func(r *multipart.Reader) *multipart.Part {
		p, err := r.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	mixed := reader(msg.Body, msg.Header.Get("Content-Type"), "mixed")
	p := next(mixed)
	related := reader(p, p.Header.Get("Content-Type"), "related")
	p = next(related)
	alternative := reader(p, p.Header.Get("Content-Type"), "alternative")
	for _, want := range []string{"Hello\r\n.\r\nend", m.HTML} {
		body, err := io.ReadAll(next(alternative))
		if err != nil || string(body) != want {
			t.Fatal("alternative lost content")
		}
	}
	for _, tc := range []struct {
		r               *multipart.Reader
		kind, name, cid string
		data            []byte
	}{
		{related, "inline", "photo.png", "<logo>", m.InlineImages[0].Data}, {mixed, "attachment", "note.txt", "", m.Attachments[0].Data},
	} {
		p := next(tc.r)
		disposition, _, err := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		if err != nil || disposition != tc.kind || p.FileName() != tc.name || p.Header.Get("Content-ID") != tc.cid {
			t.Fatal("file metadata mismatch")
		}
		data, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, p))
		if err != nil || !bytes.Equal(data, tc.data) {
			t.Fatal("file data mismatch")
		}
	}
}
