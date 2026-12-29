// Package mailapi handles a single bounded JSON submission to a fixed provider endpoint.
package mailapi

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"time"

	"github.com/RCooLeR/kit/httpclient"
	"github.com/RCooLeR/kit/internal/mailmessage"
)

// State describes the evidence for one submission.
type State string

// Only Accepted carries a receipt. Unknown requires reconciliation.
const (
	Accepted     State = "accepted"
	Rejected     State = "rejected"
	Throttled    State = "throttled"
	NotSubmitted State = "not_submitted"
	Unknown      State = "unknown"
)

// Result contains a private provider receipt on confirmed acceptance.
type Result struct {
	State     State
	MessageID string
}

// Endpoint is configured once by the provider adapter.
type Endpoint struct {
	Host, Path             string
	AuthHeader, Credential string
	Timeout                time.Duration
	Transport              http.RoundTripper
}

// Send validates and serializes before the durable boundary. The callback's own
// error is the only error returned. Transport failures after it are ambiguous.
func (e Endpoint) Send(ctx context.Context, m mailmessage.Message, beforeSubmit func(context.Context) error,
	payload func(mailmessage.Message) any, classify func(int, []byte) Result) (Result, error) {
	if ctx == nil || ctx.Err() != nil || beforeSubmit == nil {
		return Result{State: NotSubmitted}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	m, ok := m.Prepare(false)
	if !ok || m.Subject == "" {
		return Result{State: NotSubmitted}, nil
	}
	raw, err := json.Marshal(payload(m))
	if err != nil || len(raw) > mailmessage.MaxBytes {
		return Result{State: NotSubmitted}, nil
	}
	client, err := httpclient.New(httpclient.Options{
		Transport: e.Transport, Timeout: e.Timeout, MaxRequestBytes: mailmessage.MaxBytes, MaxResponseBytes: 16 << 10,
		Destination: func(u *url.URL) bool { return u.Scheme == "https" && u.Host == e.Host && u.Path == e.Path },
	})
	if err != nil || ctx.Err() != nil {
		return Result{State: NotSubmitted}, nil
	}
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	headers.Set("Accept", "application/json")
	headers.Set(e.AuthHeader, e.Credential)
	request := httpclient.Request{Method: http.MethodPost, URL: "https://" + e.Host + e.Path, Header: headers, Body: raw}
	if err := beforeSubmit(ctx); err != nil {
		return Result{State: NotSubmitted}, err
	}
	reply, _ := client.Do(ctx, request)
	switch reply.StatusCode {
	case http.StatusTooManyRequests:
		return Result{State: Throttled}, nil
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound,
		http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return Result{State: Rejected}, nil
	default:
		return classify(reply.StatusCode, reply.Body), nil
	}
}
