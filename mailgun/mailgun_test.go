package mailgun

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSendBoundaryAndResults(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		body         string
		transportErr bool
		want         State
	}{
		{"accepted", 200, `{"id":"<opaque@example.test>","message":"queued"}`, false, Accepted},
		{"missing id", 200, `{"message":"queued"}`, false, Unknown},
		{"duplicate id", 200, `{"id":"one","id":"two"}`, false, Unknown},
		{"oversized id", 200, `{"id":"` + strings.Repeat("a", 257) + `"}`, false, Unknown},
		{"oversized body", 200, strings.Repeat("x", maxResponse+1), false, Unknown},
		{"bad key", 401, "private body", false, Rejected},
		{"recipient rate", 420, "private body", false, Throttled},
		{"rate", 429, "private body", false, Throttled},
		{"server", 500, "private body", false, Unknown},
		{"lost response", 0, "", true, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, before := 0, 0
			c, err := New(Options{Region: "eu", Domain: "example.test", APIKey: "private-key", Timeout: time.Second,
				Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					calls++
					if before != 1 || r.URL.Host != "api.eu.mailgun.net" || r.URL.Path != "/v3/example.test/messages" ||
						r.GetBody != nil || r.Header.Get("Authorization") == "" {
						t.Fatal("invalid outbound request")
					}
					media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
					if media != "multipart/form-data" {
						t.Fatal("wrong encoding")
					}
					if err := r.ParseMultipartForm(maxRequest); err != nil {
						t.Fatal(err)
					}
					if r.FormValue("to") != "to@example.test" || r.FormValue("o:tracking") != "no" {
						t.Fatal("invalid form")
					}
					if tc.transportErr {
						return nil, errors.New("private transport error")
					}
					return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body)), Request: r}, nil
				})})
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.Send(context.Background(), Message{From: "from@example.test", To: "to@example.test", Subject: "hi", Text: "body"},
				func(context.Context) error { before++; return nil })
			if err != nil || got.State != tc.want || calls != 1 || before != 1 {
				t.Fatalf("result=%v error=%v calls=%d", got.State, err, calls)
			}
			if tc.want == Accepted && got.MessageID != "<opaque@example.test>" {
				t.Fatal("missing receipt")
			}
			if tc.want != Accepted && got.MessageID != "" {
				t.Fatal("unexpected receipt")
			}
		})
	}
}

func TestNoSubmissionOnInvalidInputOrBoundaryFailure(t *testing.T) {
	calls := 0
	c, err := New(Options{Region: "us", Domain: "example.test", APIKey: "key", Timeout: time.Second,
		Transport: roundTrip(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("unexpected") })})
	if err != nil {
		t.Fatal(err)
	}
	callback := errors.New("store unavailable")
	got, err := c.Send(context.Background(), Message{From: "a@example.test", To: "b@example.test", Text: "x"}, func(context.Context) error { return callback })
	if !errors.Is(err, callback) || got.State != NotSubmitted || calls != 0 {
		t.Fatal("boundary failure submitted")
	}
	got, err = c.Send(context.Background(), Message{From: "a@example.test", To: "b@example.test", Text: strings.Repeat("x", maxRequest+1)},
		func(context.Context) error { t.Fatal("unexpected boundary"); return nil })
	if err != nil || got.State != NotSubmitted || calls != 0 {
		t.Fatal("oversized input submitted")
	}
}

func TestRejectInvalidConfig(t *testing.T) {
	for _, o := range []Options{
		{Region: "other", Domain: "example.test", APIKey: "key", Timeout: time.Second},
		{Region: "us", Domain: "evil.test/path", APIKey: "key", Timeout: time.Second},
		{Region: "us", Domain: "example.test", APIKey: "bad:key", Timeout: time.Second},
	} {
		if _, err := New(o); err == nil {
			t.Fatal("accepted invalid config")
		}
	}
}

func TestAttachmentAndRedirect(t *testing.T) {
	calls := 0
	c, err := New(Options{Region: "au", Domain: "example.test", APIKey: "key", Timeout: time.Second,
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Host != "api.au.mailgun.net" {
				t.Fatal("unexpected destination")
			}
			if err := r.ParseMultipartForm(maxRequest); err != nil {
				t.Fatal(err)
			}
			file, header, err := r.FormFile("attachment")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			body, err := io.ReadAll(file)
			if err != nil || header.Filename != "note.txt" || string(body) != "example" {
				t.Fatal("attachment mismatch")
			}
			return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": {"https://elsewhere.test/"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	result, err := c.Send(context.Background(), Message{From: "a@example.test", To: "b@example.test", Text: "x",
		Attachments: []Attachment{{Name: "note.txt", Data: []byte("example")}}}, func(context.Context) error { return nil })
	if err != nil || result.State != Unknown || calls != 1 {
		t.Fatal("redirect was followed or classified as safe")
	}
}

type failedBody struct{}

func (failedBody) Read([]byte) (int, error) { return 0, errors.New("private response detail") }
func (failedBody) Close() error             { return nil }

func TestUnreadableAcknowledgementIsUnknown(t *testing.T) {
	c, err := New(Options{Region: "us", Domain: "example.test", APIKey: "secret", Timeout: time.Second,
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: failedBody{}, Request: r}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	result, err := c.Send(context.Background(), Message{From: "a@example.test", To: "b@example.test", Text: "body"},
		func(context.Context) error { return nil })
	if err != nil || result.State != Unknown || result.MessageID != "" {
		t.Fatal("unreadable acknowledgement was accepted")
	}
}

func TestControlCharactersAndMultipleRecipientsAreNotSubmitted(t *testing.T) {
	c, err := New(Options{Region: "us", Domain: "example.test", APIKey: "key", Timeout: time.Second,
		Transport: roundTrip(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected request"); return nil, nil })})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []Message{
		{From: "a@example.test", To: "b@example.test", Subject: "bad\nsubject", Text: "body"},
		{From: "a@example.test", To: "b@example.test,c@example.test", Text: "body"},
	} {
		result, err := c.Send(context.Background(), m, func(context.Context) error { t.Fatal("unexpected boundary"); return nil })
		if err != nil || result.State != NotSubmitted {
			t.Fatal("invalid message submitted")
		}
	}
}
