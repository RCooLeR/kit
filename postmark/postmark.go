// Package postmark submits single messages to Postmark's email endpoint.
package postmark

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/RCooLeR/kit/internal/mailapi"
	"github.com/RCooLeR/kit/internal/mailmessage"
)

// Header carries a list-unsubscribe or threading header.
type Header = mailmessage.Header

// InlineAsset is an embedded image referenced as cid:CID in the HTML body.
type InlineAsset = mailmessage.InlineAsset

// Attachment is a file sent separately from the body.
type Attachment = mailmessage.Attachment

// Message contains a single sender and recipient, text and/or HTML, and optional files.
type Message = mailmessage.Message

// State describes the evidence for one submission.
type State = mailapi.State

// Unknown requires reconciliation before another attempt.
const (
	Accepted     = mailapi.Accepted
	Rejected     = mailapi.Rejected
	Throttled    = mailapi.Throttled
	NotSubmitted = mailapi.NotSubmitted
	Unknown      = mailapi.Unknown
)

// Result includes a private MessageID only for confirmed acceptance.
type Result = mailapi.Result

// Options selects a server and message stream. An injected transport is trusted and must not retry.
type Options struct {
	ServerToken, MessageStream string
	Timeout                    time.Duration
	Transport                  http.RoundTripper
}

// Client holds immutable connection settings.
type Client struct {
	endpoint mailapi.Endpoint
	stream   string
}

var streamID = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$")
var receiptID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

// New validates the settings without connecting.
func New(o Options) (*Client, error) {
	if !mailmessage.Printable(o.ServerToken, 1024) || !streamID.MatchString(o.MessageStream) || o.Timeout <= 0 {
		return nil, errors.New("postmark: invalid configuration")
	}
	return &Client{stream: o.MessageStream, endpoint: mailapi.Endpoint{
		Host: "api.postmarkapp.com", Path: "/email", AuthHeader: "X-Postmark-Server-Token",
		Credential: o.ServerToken, Timeout: o.Timeout, Transport: o.Transport,
	}}, nil
}

type file struct {
	Name, ContentType string
	Content           []byte
	ContentID         string `json:",omitempty"`
}

type payload struct {
	From, To, Subject, TextBody string
	HTMLBody                    string `json:"HtmlBody"`
	MessageStream, TrackLinks   string
	TrackOpens                  bool
	ReplyTo                     string   `json:",omitempty"`
	Headers                     []Header `json:",omitempty"`
	Attachments                 []file   `json:",omitempty"`
}

func (c *Client) payload(m Message) any {
	p := payload{
		From: m.From, To: m.To, Subject: m.Subject, TextBody: m.Text, HTMLBody: m.HTML,
		ReplyTo: m.ReplyTo, Headers: m.Headers, MessageStream: c.stream, TrackLinks: "None", TrackOpens: false,
	}
	for _, a := range m.InlineImages {
		p.Attachments = append(p.Attachments, file{Name: a.Name, ContentType: a.ContentType, Content: a.Data, ContentID: "cid:" + a.CID})
	}
	for _, a := range m.Attachments {
		p.Attachments = append(p.Attachments, file{Name: a.Name, ContentType: a.ContentType, Content: a.Data})
	}
	return p
}

// Send invokes beforeSubmit immediately before the HTTP attempt. Its error is returned unchanged.
func (c *Client) Send(ctx context.Context, m Message, beforeSubmit func(context.Context) error) (Result, error) {
	return c.endpoint.Send(ctx, m, beforeSubmit, c.payload, classify)
}

func classify(status int, body []byte) Result {
	var reply struct {
		MessageID string
		ErrorCode *int
	}
	if json.Unmarshal(body, &reply) == nil && reply.ErrorCode != nil {
		if status == http.StatusServiceUnavailable && *reply.ErrorCode == 100 {
			return Result{State: Throttled} // Postmark explicitly reports maintenance.
		}
		id := strings.ToLower(reply.MessageID)
		if status == http.StatusOK && *reply.ErrorCode == 0 && receiptID.MatchString(id) && id != "00000000-0000-0000-0000-000000000000" {
			return Result{State: Accepted, MessageID: id}
		}
	}
	return Result{State: Unknown}
}
