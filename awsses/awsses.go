// Package awsses sends one SES v2 message with a caller-owned AWS credential provider.
package awsses

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	"github.com/aws/aws-sdk-go-v2/service/sesv2/types"
)

const maxRequest = 2 << 20
const maxResponse = 16 << 10

// State describes only what can be established about a single submission.
type State string

// Submission states describe what the service confirmed.
const (
	Accepted     State = "accepted"
	Rejected     State = "rejected"
	Throttled    State = "throttled"
	NotSubmitted State = "not_submitted"
	Unknown      State = "unknown"
)

// Result contains an SES acceptance ID only when a valid receipt was received.
// The ID is provider data and should be protected by the caller.
type Result struct {
	State     State
	MessageID string
}

// Options configures an SES client. Config and Transport are trusted deployment
// configuration. Config.Credentials may resolve credentials over the network.
// Transport must be safe for concurrent use; nil uses http.DefaultTransport.
type Options struct {
	Config    aws.Config
	Transport http.RoundTripper
	Timeout   time.Duration
}

// Client sends individual messages through Amazon SES.
type Client struct{ options Options }

// New creates a client without resolving credentials or performing network I/O.
func New(options Options) (*Client, error) {
	if options.Config.Region == "" || options.Config.Credentials == nil || options.Timeout <= 0 {
		return nil, errors.New("awsses: region, credentials and timeout are required")
	}
	for _, c := range options.Config.Region {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return nil, errors.New("awsses: invalid region")
		}
	}
	return &Client{options: options}, nil
}

type boundary struct {
	client      *http.Client
	region      string
	before      func(context.Context) error
	callbackErr error
	submitted   bool
	status      int
	bodyOK      bool
	receipt     string
}

func (b *boundary) Do(req *http.Request) (*http.Response, error) {
	// Only standard regional endpoints are permitted. Custom SDK endpoints,
	// redirects and cross-origin credential forwarding are not supported.
	host := "email." + b.region + ".amazonaws.com"
	if req.Method != http.MethodPost || req.URL.Scheme != "https" || req.URL.User != nil ||
		req.URL.Path != "/v2/email/outbound-emails" || req.URL.RawQuery != "" ||
		(req.URL.Host != host && req.URL.Host != host+".cn") {
		return nil, errors.New("awsses: unsupported endpoint")
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxRequest+1))
	_ = req.Body.Close()
	if err != nil || len(body) > maxRequest {
		return nil, errors.New("awsses: invalid request body")
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.GetBody = nil // prevents net/http replay on a reused connection
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	if err := b.before(req.Context()); err != nil {
		b.callbackErr = err
		return nil, errors.New("awsses: submission blocked")
	}
	b.submitted = true
	res, err := b.client.Do(req) // #nosec G704 -- HTTPS and exact regional SES host checked above.
	if err != nil {
		return nil, errors.New("awsses: transport failure")
	}
	b.status = res.StatusCode
	data, readErr := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	_ = res.Body.Close()
	b.bodyOK = readErr == nil && len(data) <= maxResponse
	if !b.bodyOK {
		data = nil
	} else if b.status == http.StatusOK {
		var receipt struct {
			MessageID string `json:"MessageId"`
		}
		if json.Unmarshal(data, &receipt) == nil {
			b.receipt = receipt.MessageID
		}
	}
	res.Body = io.NopCloser(bytes.NewReader(data))
	return res, nil
}

// Send prepares and signs one request. before runs immediately before the SES
// HTTP request, after credential resolution. Its error is returned unchanged;
// provider and transport errors are deliberately not exposed. After before
// succeeds, uncertain failures are Unknown and must not be blindly retried.
func (c *Client) Send(ctx context.Context, input *sesv2.SendEmailInput, before func(context.Context) error) (Result, error) {
	if ctx == nil || input == nil || before == nil {
		return Result{State: NotSubmitted}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.options.Timeout)
	defer cancel()
	transport := c.options.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	b := &boundary{region: c.options.Config.Region, before: before, client: &http.Client{
		Transport: transport, Timeout: c.options.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	config := c.options.Config
	config.ClientLogMode = 0 // Never log signed requests, message bodies, or provider replies.
	client := sesv2.NewFromConfig(config, func(o *sesv2.Options) {
		o.Retryer = aws.NopRetryer{}
		o.HTTPClient = b
	})
	reply, err := client.SendEmail(ctx, input)
	if b.callbackErr != nil {
		return Result{State: NotSubmitted}, b.callbackErr
	}
	if !b.submitted {
		return Result{State: NotSubmitted}, nil
	}
	if b.status == http.StatusTooManyRequests {
		return Result{State: Throttled}, nil
	}
	if err == nil && b.bodyOK && reply != nil && reply.MessageId != nil && b.receipt == *reply.MessageId && validReceipt(b.receipt) {
		return Result{State: Accepted, MessageID: *reply.MessageId}, nil
	}
	if b.bodyOK && b.status >= 400 && b.status < 500 {
		var rejected *types.MessageRejected
		var unverified *types.MailFromDomainNotVerifiedException
		var paused *types.SendingPausedException
		var suspended *types.AccountSuspendedException
		var bad *types.BadRequestException
		if errors.As(err, &rejected) || errors.As(err, &unverified) || errors.As(err, &paused) ||
			errors.As(err, &suspended) || errors.As(err, &bad) {
			return Result{State: Rejected}, nil
		}
	}
	return Result{State: Unknown}, nil
}

// SES receipt IDs are opaque printable ASCII with no whitespace, capped to
// keep untrusted provider responses out of logs and storage as arbitrary text.
func validReceipt(id string) bool {
	if len(id) == 0 || len(id) > 256 {
		return false
	}
	for _, c := range id {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
