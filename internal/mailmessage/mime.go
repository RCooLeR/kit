package mailmessage

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
)

type part struct {
	header textproto.MIMEHeader
	body   []byte
}

// MIME assembles a validated message for SMTP or raw submission. The outer
// mixed container holds ordinary attachments, related holds the inline images,
// and alternative lets the reader choose between plain text and HTML.
func (m Message) MIME() ([]byte, bool) {
	return m.MIMEWithLimit(MaxBytes)
}

// MIMEWithLimit checks the encoded size, including transfer encoding and headers.
func (m Message) MIMEWithLimit(limit int) ([]byte, bool) {
	var bodies []part
	for _, item := range []struct{ kind, text string }{{"text/plain", m.Text}, {"text/html", m.HTML}} {
		if item.text == "" {
			continue
		}
		var buf bytes.Buffer
		q := quotedprintable.NewWriter(&buf)
		if _, err := io.WriteString(q, item.text); err != nil || q.Close() != nil {
			return nil, false
		}
		h := textproto.MIMEHeader{}
		h.Set("Content-Type", item.kind+"; charset=utf-8")
		h.Set("Content-Transfer-Encoding", "quoted-printable")
		bodies = append(bodies, part{h, buf.Bytes()})
	}
	body, ok := join(limit, "alternative", bodies)
	if !ok {
		return nil, false
	}
	related := []part{body}
	for _, a := range m.InlineImages {
		related = append(related, filePart(a.Name, a.ContentType, a.CID, a.Data))
	}
	body, ok = join(limit, "related", related)
	if !ok {
		return nil, false
	}
	mixed := []part{body}
	for _, a := range m.Attachments {
		mixed = append(mixed, filePart(a.Name, a.ContentType, "", a.Data))
	}
	body, ok = join(limit, "mixed", mixed)
	if !ok {
		return nil, false
	}
	var buf bytes.Buffer
	from := m.From
	if m.FromName != "" {
		from = (&mail.Address{Name: m.FromName, Address: m.From}).String()
	}
	fmt.Fprintf(&buf, "From: %s\r\nTo: %s\r\n", from, m.To)
	if len(m.Cc) > 0 {
		fmt.Fprintf(&buf, "Cc: %s\r\n", strings.Join(m.Cc, ",\r\n "))
	}
	fmt.Fprintf(&buf, "Date: %s\r\nSubject: %s\r\n", time.Now().UTC().Format(time.RFC1123Z),
		mime.QEncoding.Encode("UTF-8", m.Subject))
	if m.ReplyTo != "" {
		fmt.Fprintf(&buf, "Reply-To: %s\r\n", m.ReplyTo)
	}
	for _, h := range m.Headers {
		fmt.Fprintf(&buf, "%s: %s\r\n", h.Name, h.Value)
	}
	buf.WriteString("MIME-Version: 1.0\r\n")
	for _, key := range []string{"Content-Type", "Content-Transfer-Encoding"} {
		if value := body.header.Get(key); value != "" {
			fmt.Fprintf(&buf, "%s: %s\r\n", key, value)
		}
	}
	buf.WriteString("\r\n")
	buf.Write(body.body)
	if !bytes.HasSuffix(buf.Bytes(), []byte("\r\n")) {
		buf.WriteString("\r\n")
	}
	if buf.Len() > limit {
		return nil, false
	}
	for line := range bytes.SplitSeq(buf.Bytes(), []byte("\r\n")) {
		if len(line) > 998 {
			return nil, false
		}
	}
	return buf.Bytes(), true
}

func filePart(name, media, cid string, data []byte) part {
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", media)
	h.Set("Content-Transfer-Encoding", "base64")
	disposition := "attachment"
	if cid != "" {
		disposition = "inline"
		h.Set("Content-ID", "<"+cid+">")
	}
	h.Set("Content-Disposition", mime.FormatMediaType(disposition, map[string]string{"filename": name}))
	var encoded []byte
	// 57 input bytes make one full 76-character Base64 line.
	for len(data) > 0 {
		n := min(57, len(data))
		encoded = base64.StdEncoding.AppendEncode(encoded, data[:n])
		data = data[n:]
		if len(data) > 0 {
			encoded = append(encoded, '\r', '\n')
		}
	}
	return part{h, encoded}
}

func join(limit int, kind string, parts []part) (part, bool) {
	if len(parts) == 0 {
		return part{}, false
	}
	if len(parts) == 1 {
		return parts[0], true
	}
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	for _, p := range parts {
		to, err := writer.CreatePart(p.header)
		if err != nil {
			return part{}, false
		}
		if _, err = to.Write(p.body); err != nil || buf.Len() > limit {
			return part{}, false
		}
	}
	if err := writer.Close(); err != nil || buf.Len() > limit {
		return part{}, false
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", mime.FormatMediaType("multipart/"+kind, map[string]string{"boundary": writer.Boundary()}))
	return part{h, buf.Bytes()}, true
}
