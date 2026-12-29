// Package sparkpost sends single-recipient transmissions to SparkPost's US and EU endpoints.
package sparkpost

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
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

// Options selects a fixed service region. An injected transport is trusted and must not retry.
type Options struct {
	Region, APIKey string
	Timeout        time.Duration
	Transport      http.RoundTripper
}

// Client holds immutable connection settings.
type Client struct{ endpoint mailapi.Endpoint }

// New validates the settings without connecting.
func New(o Options) (*Client, error) {
	host := map[string]string{"us": "api.sparkpost.com", "eu": "api.eu.sparkpost.com"}[o.Region]
	if host == "" || !mailmessage.Printable(o.APIKey, 1024) || o.Timeout <= 0 {
		return nil, errors.New("sparkpost: invalid configuration")
	}
	return &Client{endpoint: mailapi.Endpoint{Host: host, Path: "/api/v1/transmissions", AuthHeader: "Authorization",
		Credential: o.APIKey, Timeout: o.Timeout, Transport: o.Transport}}, nil
}

type file struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Data []byte `json:"data"`
}

type content struct {
	From         string            `json:"from"`
	Subject      string            `json:"subject"`
	Text         string            `json:"text,omitempty"`
	HTML         string            `json:"html,omitempty"`
	ReplyTo      string            `json:"reply_to,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	InlineImages []file            `json:"inline_images,omitempty"`
	Attachments  []file            `json:"attachments,omitempty"`
}

func payload(m Message) any {
	body := content{From: m.From, Subject: m.Subject, Text: m.Text, HTML: m.HTML, ReplyTo: m.ReplyTo, Headers: m.HeaderMap()}
	for _, a := range m.InlineImages {
		// SparkPost uses the inline image name as its Content-ID.
		body.InlineImages = append(body.InlineImages, file{Name: a.CID, Type: a.ContentType, Data: a.Data})
	}
	for _, a := range m.Attachments {
		body.Attachments = append(body.Attachments, file{Name: a.Name, Type: a.ContentType, Data: a.Data})
	}
	return map[string]any{
		"options":    map[string]bool{"click_tracking": false, "open_tracking": false},
		"recipients": []map[string]string{{"address": m.To}},
		"content":    body,
	}
}

// Send invokes beforeSubmit immediately before the HTTP attempt. Its error is returned unchanged.
func (c *Client) Send(ctx context.Context, m Message, beforeSubmit func(context.Context) error) (Result, error) {
	return c.endpoint.Send(ctx, m, beforeSubmit, payload, classify)
}

func classify(status int, body []byte) Result {
	if status == 420 {
		return Result{State: Throttled}
	}
	var reply struct {
		Results struct {
			ID       string `json:"id"`
			Accepted *int   `json:"total_accepted_recipients"`
			Rejected *int   `json:"total_rejected_recipients"`
		} `json:"results"`
	}
	if status == http.StatusOK && json.Unmarshal(body, &reply) == nil {
		r := reply.Results
		if r.Accepted != nil && r.Rejected != nil {
			if *r.Accepted == 0 && *r.Rejected == 1 {
				return Result{State: Rejected}
			}
			if *r.Accepted == 1 && *r.Rejected == 0 && mailmessage.Printable(r.ID, 256) {
				return Result{State: Accepted, MessageID: r.ID}
			}
		}
	}
	return Result{State: Unknown}
}
