package httpclient_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/RCooLeR/kit/httpclient"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}
func options(transport http.RoundTripper) httpclient.Options {
	return httpclient.Options{Transport: transport, Timeout: time.Second, MaxRequestBytes: 8, MaxResponseBytes: 8,
		Destination: func(u *url.URL) bool { return u.Hostname() == "example.test" }}
}
func client(t *testing.T, opts httpclient.Options) *httpclient.Client {
	t.Helper()
	c, err := httpclient.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBoundedExchange(t *testing.T) {
	calls := 0
	c := client(t, options(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.GetBody != nil {
			t.Error("body is replayable")
		}
		if httptrace.ContextClientTrace(r.Context()) == nil {
			t.Error("trace was lost")
		}
		return response(http.StatusAccepted, "accepted"), nil
	})))
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{})
	result, err := c.Do(ctx, httpclient.Request{Method: "POST", URL: "https://example.test/send", Body: []byte("message")})
	if err != nil || result.StatusCode != http.StatusAccepted || string(result.Body) != "accepted" || calls != 1 {
		t.Fatalf("result %#v, calls %d, error %v", result, calls, err)
	}
	_, err = c.Do(ctx, httpclient.Request{Method: "POST", URL: "https://example.test/send", Body: []byte("too-large")})
	if !errors.Is(err, httpclient.ErrRequestTooLarge) || calls != 1 {
		t.Fatalf("request limit: %v, calls %d", err, calls)
	}
}

func TestResponseLimitAndRedactedFailure(t *testing.T) {
	opts := options(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return response(http.StatusServiceUnavailable, "123456789"), nil
	}))
	got, err := client(t, opts).Do(t.Context(), httpclient.Request{Method: "GET", URL: "https://example.test/secret"})
	if got.StatusCode != http.StatusServiceUnavailable || got.Body != nil || !errors.Is(err, httpclient.ErrResponseTooLarge) {
		t.Fatalf("limit %#v %v", got, err)
	}
	opts.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("private transport detail") })
	_, err = client(t, opts).Do(t.Context(), httpclient.Request{Method: "POST", URL: "https://example.test/secret?token=private", Header: http.Header{"Authorization": {"private"}}, Body: []byte("private")})
	if !errors.Is(err, httpclient.ErrTransport) || strings.Contains(err.Error(), "private") {
		t.Fatalf("unredacted error: %v", err)
	}
	opts.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}
	})
	_, err = client(t, opts).Do(t.Context(), httpclient.Request{Method: "GET", URL: "https://example.test/"})
	if !errors.Is(err, httpclient.ErrCertificate) {
		t.Fatalf("certificate: %v", err)
	}
}

func TestRedirectPolicy(t *testing.T) {
	calls := 0
	opts := options(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path == "/start" {
			resp := response(http.StatusFound, "redirect")
			resp.Header.Set("Location", "/end")
			return resp, nil
		}
		return response(http.StatusOK, "done"), nil
	}))
	input := httpclient.Request{Method: "GET", URL: "https://example.test/start"}
	got, err := client(t, opts).Do(t.Context(), input)
	if err != nil || got.StatusCode != http.StatusFound || calls != 1 {
		t.Fatalf("default redirect %#v %v calls %d", got, err, calls)
	}
	opts.MaxRedirects = 1
	opts.Redirect = func(method string, next *url.URL, previous []*url.URL) bool {
		next.Host = "ignored.invalid"
		return len(previous) == 1
	}
	got, err = client(t, opts).Do(t.Context(), input)
	if err != nil || got.StatusCode != http.StatusOK || calls != 3 {
		t.Fatalf("allowed redirect %#v %v calls %d", got, err, calls)
	}
	opts.Destination = func(u *url.URL) bool { return u.Path != "/end" }
	got, err = client(t, opts).Do(t.Context(), input)
	if err != nil || got.StatusCode != http.StatusFound || calls != 4 {
		t.Fatalf("blocked redirect %#v %v calls %d", got, err, calls)
	}
}

func TestCancellationAndPolicy(t *testing.T) {
	opts := options(roundTripFunc(func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() }))
	opts.Timeout = 10 * time.Millisecond
	c := client(t, opts)
	_, err := c.Do(t.Context(), httpclient.Request{Method: "GET", URL: "https://example.test/"})
	if !errors.Is(err, httpclient.ErrTimeout) {
		t.Fatalf("timeout %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = c.Do(ctx, httpclient.Request{Method: "GET", URL: "https://example.test/"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation %v", err)
	}
	_, err = c.Do(t.Context(), httpclient.Request{Method: "GET", URL: "https://outside.test/"})
	if !errors.Is(err, httpclient.ErrDestination) {
		t.Fatalf("destination %v", err)
	}
	_, err = c.Do(t.Context(), httpclient.Request{Method: "GET", URL: "https://user:secret@example.test/"})
	if !errors.Is(err, httpclient.ErrRequest) {
		t.Fatalf("credentials in URL %v", err)
	}
	opts.Destination = nil
	if _, err := httpclient.New(opts); !errors.Is(err, httpclient.ErrConfiguration) {
		t.Fatalf("config %v", err)
	}
}

func TestCrossOriginRedirectDoesNotSendCredentials(t *testing.T) {
	calls := 0
	opts := options(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls > 1 {
			t.Error("credentials could reach another origin")
		}
		resp := response(http.StatusFound, "redirect")
		resp.Header.Set("Location", "https://sub.example.test/end")
		return resp, nil
	}))
	opts.Destination = func(*url.URL) bool { return true }
	opts.MaxRedirects = 2
	opts.Redirect = func(string, *url.URL, []*url.URL) bool { return true }
	got, err := client(t, opts).Do(t.Context(), httpclient.Request{Method: "GET", URL: "https://example.test/start", Header: http.Header{"Authorization": {"Bearer secret"}}})
	if err != nil || got.StatusCode != http.StatusFound || calls != 1 {
		t.Fatalf("cross-origin redirect: %#v, %v, calls %d", got, err, calls)
	}
}

type errorBody struct{}

func (errorBody) Read([]byte) (int, error) { return 0, errors.New("private response detail") }
func (errorBody) Close() error             { return nil }

func TestReadFailureKeepsStatusAndRedactsDetail(t *testing.T) {
	opts := options(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusAccepted, Header: make(http.Header), Body: errorBody{}}, nil
	}))
	got, err := client(t, opts).Do(t.Context(), httpclient.Request{Method: "POST", URL: "https://example.test/send", Body: []byte("data")})
	if got.StatusCode != http.StatusAccepted || !errors.Is(err, httpclient.ErrRead) || strings.Contains(err.Error(), "private") {
		t.Fatalf("read failure: %#v, %v", got, err)
	}
}

func TestResponseHeadersAreCloned(t *testing.T) {
	original := http.Header{"Retry-After": {"60"}, "X-Request-Id": {"request-1"}}
	opts := options(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: original, Body: io.NopCloser(strings.NewReader("later"))}, nil
	}))
	got, err := client(t, opts).Do(t.Context(), httpclient.Request{Method: "POST", URL: "https://example.test/send"})
	if err != nil || got.StatusCode != http.StatusTooManyRequests || got.Header.Get("Retry-After") != "60" || got.Header.Get("X-Request-Id") != "request-1" {
		t.Fatalf("response: %#v, %v", got, err)
	}
	got.Header["Retry-After"][0] = "10"
	if original.Get("Retry-After") != "60" {
		t.Fatal("response headers alias transport headers")
	}
	original.Set("X-Request-Id", "changed")
	if got.Header.Get("X-Request-Id") != "request-1" {
		t.Fatal("transport headers alias result headers")
	}
}

func TestResponseHeadersSurviveBodyFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		body io.ReadCloser
		want error
	}{
		{"read", errorBody{}, httpclient.ErrRead},
		{"size", io.NopCloser(strings.NewReader("123456789")), httpclient.ErrResponseTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := options(roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"60"}}, Body: tc.body}, nil
			}))
			got, err := client(t, opts).Do(t.Context(), httpclient.Request{Method: "GET", URL: "https://example.test/"})
			if got.StatusCode != http.StatusTooManyRequests || got.Header.Get("Retry-After") != "60" || !errors.Is(err, tc.want) {
				t.Fatalf("response: %#v, %v", got, err)
			}
		})
	}
}

func TestDirectInvalidCertificateIsClassified(t *testing.T) {
	opts := options(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, x509.CertificateInvalidError{Cert: &x509.Certificate{}, Reason: x509.Expired}
	}))
	_, err := client(t, opts).Do(t.Context(), httpclient.Request{Method: "GET", URL: "https://example.test/"})
	if !errors.Is(err, httpclient.ErrCertificate) {
		t.Fatalf("certificate error: %v", err)
	}
}
