// Package httpclient performs bounded outbound HTTP exchanges without exposing
// request URLs, credentials or response content in its errors.
package httpclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Error categories never include request, response or transport details.
var (
	// ErrConfiguration indicates invalid client bounds or policy.
	ErrConfiguration    = errors.New("invalid HTTP client configuration")
	ErrRequest          = errors.New("invalid HTTP request")
	ErrDestination      = errors.New("HTTP destination rejected")
	ErrRequestTooLarge  = errors.New("HTTP request body exceeds limit")
	ErrResponseTooLarge = errors.New("HTTP response body exceeds limit")
	ErrTransport        = errors.New("HTTP transport failed")
	ErrCertificate      = errors.New("HTTP certificate verification failed")
	ErrTimeout          = errors.New("HTTP request timed out")
	ErrRead             = errors.New("HTTP response read failed")
)

// Options provides bounds and policy. Destination is called for the initial
// URL and each redirect. Redirect permits a hop only when it returns true.
// These URL checks do not constrain DNS resolution or the transport's dialer.
type Options struct {
	Transport        http.RoundTripper
	Timeout          time.Duration
	MaxRequestBytes  int64
	MaxResponseBytes int64
	Destination      func(*url.URL) bool
	Redirect         func(method string, next *url.URL, previous []*url.URL) bool
	MaxRedirects     int
}

// Client makes one application attempt per call. Its callbacks must be safe for concurrent use.
type Client struct{ options Options }

// New rejects missing bounds. Redirects are refused by default; an enabled
// redirect callback also requires a positive hop limit.
func New(options Options) (*Client, error) {
	if options.Timeout <= 0 || options.MaxRequestBytes <= 0 || options.MaxResponseBytes <= 0 ||
		options.MaxResponseBytes == int64(^uint64(0)>>1) || options.Destination == nil || options.MaxRedirects < 0 ||
		(options.Redirect != nil && options.MaxRedirects == 0) {
		return nil, ErrConfiguration
	}
	return &Client{options: options}, nil
}

// Request supplies a buffered body. Headers and body are never included in errors.
type Request struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
}

// Result retains the status and cloned headers even when reading the body fails. The caller owns
// the provider-specific interpretation of a response or uncertain submission.
type Result struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// Do calls http.Client.Do once; it does not implement retries. An underlying
// RoundTripper may have its own retry behavior. Redirects are off by default.
// Context values, including httptrace hooks, are preserved.
func (c *Client) Do(ctx context.Context, input Request) (Result, error) {
	if ctx == nil || input.Method == "" {
		return Result{}, ErrRequest
	}
	if int64(len(input.Body)) > c.options.MaxRequestBytes {
		return Result{}, ErrRequestTooLarge
	}
	req, err := http.NewRequestWithContext(ctx, input.Method, input.URL, bytes.NewReader(input.Body))
	if err != nil || !validURL(req.URL) {
		return Result{}, ErrRequest
	}
	if !c.options.Destination(cloneURL(req.URL)) {
		return Result{}, ErrDestination
	}
	req.Header = input.Header.Clone()
	// Prevent replayable request bodies, including on redirects.
	req.GetBody = nil
	client := &http.Client{Transport: c.options.Transport, Timeout: c.options.Timeout,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if !validURL(next.URL) || !sameOrigin(via[0].URL, next.URL) || !c.options.Destination(cloneURL(next.URL)) {
				return http.ErrUseLastResponse
			}
			if c.options.Redirect == nil || len(via) > c.options.MaxRedirects {
				return http.ErrUseLastResponse
			}
			previous := make([]*url.URL, len(via))
			for i, request := range via {
				previous[i] = cloneURL(request.URL)
			}
			if !c.options.Redirect(next.Method, cloneURL(next.URL), previous) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	response, err := client.Do(req)
	if err != nil {
		return Result{}, classify(ctx, err, ErrTransport)
	}
	defer response.Body.Close()
	result := Result{StatusCode: response.StatusCode, Header: response.Header.Clone()}
	body, err := io.ReadAll(io.LimitReader(response.Body, c.options.MaxResponseBytes+1))
	if err != nil {
		return result, classify(ctx, err, ErrRead)
	}
	if int64(len(body)) > c.options.MaxResponseBytes {
		return result, ErrResponseTooLarge
	}
	result.Body = body
	return result, nil
}

func validURL(u *url.URL) bool {
	return u != nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func cloneURL(u *url.URL) *url.URL { result := *u; return &result }

func classify(ctx context.Context, err, fallback error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var certificate *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &certificate) || errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) {
		return ErrCertificate
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return ErrTimeout
	}
	return fallback
}
