package awsses

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	"github.com/aws/aws-sdk-go-v2/service/sesv2/types"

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

// SendMessage builds one bounded submission. Send remains available for callers
// with an SDK input. SES can replace the MIME Message-ID with a service ID.
func (c *Client) SendMessage(ctx context.Context, m Message, beforeSubmit func(context.Context) error) (Result, error) {
	if ctx == nil || ctx.Err() != nil || beforeSubmit == nil {
		return Result{State: NotSubmitted}, nil
	}
	m, ok := m.Prepare(true)
	if !ok || m.Subject == "" {
		return Result{State: NotSubmitted}, nil
	}
	input := &sesv2.SendEmailInput{
		FromEmailAddress: aws.String(m.From),
		Destination:      &types.Destination{ToAddresses: []string{m.To}},
	}
	if len(m.Headers)+len(m.InlineImages)+len(m.Attachments) > 0 {
		raw, ok := m.MIME()
		if !ok {
			return Result{State: NotSubmitted}, nil
		}
		input.Content = &types.EmailContent{Raw: &types.RawMessage{Data: raw}}
	} else {
		content := func(s string) *types.Content {
			if s == "" {
				return nil
			}
			return &types.Content{Data: aws.String(s), Charset: aws.String("UTF-8")}
		}
		input.Content = &types.EmailContent{Simple: &types.Message{
			Subject: content(m.Subject), Body: &types.Body{Text: content(m.Text), Html: content(m.HTML)},
		}}
		if m.ReplyTo != "" {
			input.ReplyToAddresses = []string{m.ReplyTo}
		}
	}
	return c.Send(ctx, input, beforeSubmit)
}
