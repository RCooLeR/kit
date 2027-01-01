// Package mailmessage validates the shared input of single-recipient mail transports.
package mailmessage

import (
	"mime"
	"net/mail"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxBytes limits both the aggregate input and the final encoded request.
const MaxBytes = 2 << 20

// Header is a single unencoded message header.
type Header struct{ Name, Value string }

// InlineAsset carries a bare CID, without angle brackets or the cid: prefix.
// Name defaults to the CID. ContentType must be an image media type.
type InlineAsset struct {
	CID, Name, ContentType string
	Data                   []byte
}

// Attachment holds a file. An empty ContentType means application/octet-stream.
type Attachment struct {
	Name        string
	Data        []byte
	ContentType string
}

// Message has one primary recipient. Only SMTP supports Cc and FromName.
type Message struct {
	From, To, Subject, Text, HTML string
	FromName                      string
	Cc                            []string
	Attachments                   []Attachment
	ReplyTo                       string
	Headers                       []Header
	InlineImages                  []InlineAsset
}

// Printable checks an opaque ASCII token without whitespace.
func Printable(s string, limit int) bool {
	return len(s) > 0 && len(s) <= limit && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

// OneLine rejects control characters even when the receiving API would encode them.
func OneLine(s string, limit int) bool {
	return len(s) > 0 && len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// Address accepts a single mailbox. Some APIs require the literal addr-spec.
func Address(s string, bare bool) bool {
	if !OneLine(s, 320) {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && (!bare || a.Name == "" && a.Address == s)
}

var names = map[string]string{
	"auto-submitted": "Auto-Submitted", "message-id": "Message-ID", "in-reply-to": "In-Reply-To", "references": "References",
	"list-unsubscribe": "List-Unsubscribe", "list-unsubscribe-post": "List-Unsubscribe-Post", "reply-to": "Reply-To",
}

// Prepare validates the message and normalizes optional fields without modifying caller-owned data.
// Reply-To may be supplied in Headers or ReplyTo, never both.
func (m Message) Prepare(bare bool) (Message, bool) {
	if m.FromName != "" || len(m.Cc) != 0 {
		return Message{}, false
	}
	return m.prepare(bare, MaxBytes)
}

// PrepareSMTP validates the visible sender and the complete recipient list.
func (m Message) PrepareSMTP(limit int) (Message, bool) {
	if len(m.Cc) > 20 || (m.FromName != "" && !OneLine(m.FromName, 128)) {
		return Message{}, false
	}
	seen := map[string]bool{strings.ToLower(m.To): true}
	for _, v := range m.Cc {
		key := strings.ToLower(v)
		if !Address(v, true) || seen[key] {
			return Message{}, false
		}
		seen[key] = true
	}
	m.Cc = append([]string(nil), m.Cc...)
	return m.prepare(true, limit)
}

func (m Message) prepare(bare bool, limit int) (Message, bool) {
	if !Address(m.From, bare) || !Address(m.To, bare) || (m.Subject != "" && !OneLine(m.Subject, 998)) ||
		len(m.Text)+len(m.HTML) > limit || (m.Text == "" && m.HTML == "") || !utf8.ValidString(m.Text) || !utf8.ValidString(m.HTML) ||
		len(m.Headers) > len(names) || len(m.Attachments)+len(m.InlineImages) > 16 {
		return Message{}, false
	}
	headers := m.Headers
	m.Headers = nil
	seen := make(map[string]bool)
	for _, h := range headers {
		if !Printable(h.Name, 32) {
			return Message{}, false
		}
		name := names[strings.ToLower(h.Name)]
		if name == "" || seen[name] || !OneLine(h.Value, 996-len(name)) || strings.TrimSpace(h.Value) == "" {
			return Message{}, false
		}
		if name == "Auto-Submitted" && h.Value != "no" && h.Value != "auto-generated" && h.Value != "auto-replied" {
			return Message{}, false
		}
		seen[name] = true
		if name == "Reply-To" {
			if m.ReplyTo != "" {
				return Message{}, false
			}
			m.ReplyTo = h.Value
			continue
		}
		m.Headers = append(m.Headers, Header{Name: name, Value: h.Value})
	}
	if m.ReplyTo != "" && !Address(m.ReplyTo, bare) {
		return Message{}, false
	}
	return m.files(limit)
}

var contentID = regexp.MustCompile("^[A-Za-z0-9_+-][A-Za-z0-9_+.@-]{0,127}$")

func validFile(name, media string) bool {
	if !OneLine(name, 128) || strings.ContainsAny(name, "/\\") || name == "." || name == ".." ||
		!Printable(media, 128) || !strings.Contains(media, "/") {
		return false
	}
	kind, _, err := mime.ParseMediaType(media)
	return err == nil && kind == strings.ToLower(media) && !strings.ContainsAny(media, ";*")
}

func (m Message) files(limit int) (Message, bool) {
	left := limit - len(m.FromName) - len(m.From) - len(m.To) - len(m.ReplyTo) - len(m.Subject) - len(m.Text) - len(m.HTML)
	for _, addr := range m.Cc {
		left -= len(addr)
	}
	for _, h := range m.Headers {
		left -= len(h.Name) + len(h.Value)
	}
	attachments, images := m.Attachments, m.InlineImages
	m.Attachments, m.InlineImages = nil, nil
	for _, a := range attachments {
		if a.ContentType == "" {
			a.ContentType = "application/octet-stream"
		}
		left -= len(a.Data)
		if left < 0 || !validFile(a.Name, a.ContentType) {
			return Message{}, false
		}
		m.Attachments = append(m.Attachments, a)
	}
	seen := make(map[string]bool)
	for _, a := range images {
		left -= len(a.Data)
		if a.Name == "" {
			a.Name = a.CID
		}
		if left < 0 || len(a.Data) == 0 || m.HTML == "" || !contentID.MatchString(a.CID) || seen[a.CID] ||
			!validFile(a.Name, a.ContentType) || !strings.HasPrefix(strings.ToLower(a.ContentType), "image/") {
			return Message{}, false
		}
		seen[a.CID] = true
		m.InlineImages = append(m.InlineImages, a)
	}
	return m, left >= 0
}

// HeaderMap returns the normalized headers for APIs that require an object.
func (m Message) HeaderMap() map[string]string {
	headers := make(map[string]string, len(m.Headers))
	for _, h := range m.Headers {
		headers[h.Name] = h.Value
	}
	return headers
}
