package sendgrid

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type failedBody struct{}

func (failedBody) Read([]byte) (int, error) { return 0, errors.New("private body") }
func (failedBody) Close() error             { return nil }

func TestResponseOutcomesAndBoundary(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		status                      int
		headers                     http.Header
		body                        string
		failedRead, failedTransport bool
		want                        State
		id                          string
	}{
		{"accepted", 202, http.Header{"X-Message-Id": {"receipt-123"}}, "", false, false, Accepted, "receipt-123"},
		{"missing", 202, nil, "", false, false, Accepted, ""},
		{"duplicate", 202, http.Header{"X-Message-Id": {"one", "two"}}, "", false, false, Accepted, ""},
		{"mixed-case duplicate", 202, http.Header{"X-Message-Id": {"one"}, "x-message-id": {"two"}}, "", false, false, Accepted, ""},
		{"comma", 202, http.Header{"X-Message-Id": {"one,two"}}, "", false, false, Accepted, ""},
		{"oversize", 202, http.Header{"X-Message-Id": {strings.Repeat("x", 257)}}, "", false, false, Accepted, ""},
		{"control", 202, http.Header{"X-Message-Id": {"bad\nid"}}, "", false, false, Accepted, ""},
		{"unreadable", 202, http.Header{"X-Message-Id": {"valid"}}, "", true, false, Accepted, "valid"},
		{"large response", 202, http.Header{"X-Message-Id": {"valid"}}, strings.Repeat("x", maxResponse+1), false, false, Accepted, "valid"},
		{"rejected", 400, nil, "private rejection", false, false, Rejected, ""},
		{"rate", 429, nil, "private rejection", false, false, Throttled, ""},
		{"server", 500, nil, "private failure", false, false, Unknown, ""},
		{"lost", 0, nil, "", false, true, Unknown, ""},
		{"redirect", 307, http.Header{"Location": {"https://elsewhere.test/"}}, "", false, false, Unknown, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, calls := 0, 0
			c, err := New(Options{Region: "eu", APIKey: "private-key", Timeout: time.Second,
				Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					calls++
					if before != 1 || r.URL.String() != "https://api.eu.sendgrid.com/v3/mail/send" || r.GetBody != nil ||
						r.Header.Get("Authorization") != "Bearer private-key" {
						t.Fatal("wrong outbound request")
					}
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Fatal(err)
					}
					tracking := body["tracking_settings"].(map[string]any)
					for _, key := range []string{"click_tracking", "open_tracking", "subscription_tracking", "ganalytics"} {
						if tracking[key].(map[string]any)["enable"] != false {
							t.Fatal("tracking not disabled")
						}
					}
					if tc.failedTransport {
						return nil, errors.New("private transport")
					}
					b := io.NopCloser(strings.NewReader(tc.body))
					if tc.failedRead {
						b = failedBody{}
					}
					return &http.Response{StatusCode: tc.status, Header: tc.headers, Body: b, Request: r}, nil
				})})
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.Send(context.Background(), Message{From: "from@example.test", To: "to@example.test", Subject: "subject", Text: "body", HTML: "<p>body</p>"},
				func(context.Context) error { before++; return nil })
			if err != nil || got.State != tc.want || got.MessageID != tc.id || calls != 1 || before != 1 {
				t.Fatal("unexpected result")
			}
		})
	}
}

func TestInvalidOrBlockedSubmission(t *testing.T) {
	calls := 0
	c, err := New(Options{Region: "us", APIKey: "key", Timeout: time.Second,
		Transport: roundTrip(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("unexpected") })})
	if err != nil {
		t.Fatal(err)
	}
	callback := errors.New("boundary refused")
	valid := Message{From: "a@example.test", To: "b@example.test", Subject: "subject", Text: "body"}
	got, err := c.Send(context.Background(), valid, func(context.Context) error { return callback })
	if !errors.Is(err, callback) || got.State != NotSubmitted || calls != 0 {
		t.Fatal("boundary failure submitted")
	}
	for _, m := range []Message{
		{From: "a@example.test", To: "b@example.test", Subject: "bad\nsubject", Text: "body"},
		{From: "a@example.test", To: "b@example.test,c@example.test", Subject: "subject", Text: "body"},
		{From: "a@example.test", To: "b@example.test", Subject: "subject", Text: strings.Repeat("x", maxRequest+1)},
		{From: "a@example.test", To: "b@example.test", Subject: "subject", Text: strings.Repeat("\x22", maxRequest/2+1)},
		{From: "a@example.test", To: "b@example.test", Subject: "subject"},
	} {
		got, err = c.Send(context.Background(), m, func(context.Context) error { t.Fatal("unexpected boundary"); return nil })
		if err != nil || got.State != NotSubmitted || calls != 0 {
			t.Fatal("invalid request submitted")
		}
	}
}

func TestRejectInvalidConfiguration(t *testing.T) {
	for _, o := range []Options{
		{Region: "invalid", APIKey: "key", Timeout: time.Second},
		{Region: "us", APIKey: "bad key", Timeout: time.Second},
		{Region: "eu", APIKey: "key"},
	} {
		if _, err := New(o); err == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
}

func TestDeadlineAndCanceledContext(t *testing.T) {
	calls, before := 0, 0
	c, err := New(Options{Region: "us", APIKey: "private", Timeout: 20 * time.Millisecond,
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			<-r.Context().Done()
			return nil, errors.New("private network detail")
		})})
	if err != nil {
		t.Fatal(err)
	}
	msg := Message{From: "a@example.test", To: "b@example.test", Subject: "subject", Text: "body"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := c.Send(ctx, msg, func(context.Context) error { before++; return nil })
	if err != nil || result.State != NotSubmitted || before != 0 || calls != 0 {
		t.Fatal("canceled request crossed boundary")
	}
	result, err = c.Send(context.Background(), msg, func(context.Context) error { before++; return nil })
	if err != nil || result.State != Unknown || before != 1 || calls != 1 {
		t.Fatal("timeout was not held as unknown")
	}
}
