package awsses

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	"github.com/aws/aws-sdk-go-v2/service/sesv2/types"
)

type credentialsFunc func(context.Context) (aws.Credentials, error)

func (f credentialsFunc) Retrieve(ctx context.Context) (aws.Credentials, error) { return f(ctx) }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("private response text") }
func (brokenReader) Close() error             { return nil }

func input() *sesv2.SendEmailInput {
	return &sesv2.SendEmailInput{FromEmailAddress: aws.String("from@example.com"), Destination: &types.Destination{ToAddresses: []string{"to@example.com"}}, Content: &types.EmailContent{Simple: &types.Message{Subject: &types.Content{Data: aws.String("Subject")}, Body: &types.Body{Text: &types.Content{Data: aws.String("Body")}}}}}
}
func TestSend(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		body         string
		readError    bool
		networkError bool
		want         State
	}{
		{name: "accepted", status: 200, body: `{"MessageId":"receipt"}`, want: Accepted},
		{name: "missing receipt", status: 200, body: `{}`, want: Unknown},
		{name: "duplicate receipt", status: 200, body: `{"MessageId":"one","MessageId":"two"}`, want: Unknown},
		{name: "receipt with whitespace", status: 200, body: `{"MessageId":" leading"}`, want: Unknown},
		{name: "receipt with control", status: 200, body: `{"MessageId":"abc\u0001def"}`, want: Unknown},
		{name: "oversized receipt ID", status: 200, body: `{"MessageId":"` + strings.Repeat("x", 257) + `"}`, want: Unknown},
		{name: "malformed receipt", status: 200, body: `{`, want: Unknown},
		{name: "oversized receipt", status: 200, body: strings.Repeat("x", maxResponse+1), want: Unknown},
		{name: "response read error", status: 200, readError: true, want: Unknown},
		{name: "throttled", status: 429, readError: true, want: Throttled},
		{name: "rejected", status: 400, body: `{"__type":"MessageRejected","message":"private"}`, want: Rejected},
		{name: "unrecognised rejection", status: 400, body: `{}`, want: Unknown},
		{name: "server error", status: 503, body: `{}`, want: Unknown},
		{name: "redirect", status: 307, body: `{}`, want: Unknown},
		{name: "connection loss", networkError: true, want: Unknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stage := 0
			calls := 0
			creds := credentialsFunc(func(context.Context) (aws.Credentials, error) {
				if stage != 0 {
					t.Fatal("credentials resolved after boundary")
				}
				stage = 1
				return aws.Credentials{AccessKeyID: "secret-access-id", SecretAccessKey: "secret-key"}, nil
			})
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if stage != 2 {
					t.Fatal("network before durable boundary")
				}
				if r.GetBody != nil {
					t.Fatal("request permits replay")
				}
				if r.Header.Get("Authorization") == "" {
					t.Fatal("request not signed")
				}
				if tc.networkError {
					return nil, errors.New("private transport data")
				}
				body := io.NopCloser(strings.NewReader(tc.body))
				if tc.readError {
					body = brokenReader{}
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": []string{"https://attacker.example/"}}, Body: body, Request: r}, nil
			})
			client, err := New(Options{Config: aws.Config{Region: "us-east-1", Credentials: creds}, Transport: tr, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.Send(context.Background(), input(), func(context.Context) error {
				if stage != 1 {
					t.Fatal("boundary before credentials")
				}
				stage = 2
				return nil
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.State != tc.want {
				t.Fatalf("got %s, want %s", got.State, tc.want)
			}
			if calls != 1 {
				t.Fatalf("calls=%d", calls)
			}
			if tc.want == Accepted && got.MessageID != "receipt" {
				t.Fatalf("receipt=%q", got.MessageID)
			}
		})
	}
}
func TestCredentialAndBoundaryFailuresDoNotSend(t *testing.T) {
	for _, failCredential := range []bool{true, false} {
		t.Run(map[bool]string{true: "credentials", false: "boundary"}[failCredential], func(t *testing.T) {
			calls := 0
			sentinel := errors.New("caller-owned durable error")
			creds := credentialsFunc(func(context.Context) (aws.Credentials, error) {
				if failCredential {
					return aws.Credentials{}, errors.New("private credential data")
				}
				return aws.Credentials{AccessKeyID: "id", SecretAccessKey: "key"}, nil
			})
			client, _ := New(Options{Config: aws.Config{Region: "us-east-1", Credentials: creds}, Timeout: time.Second, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("must not run") })})
			got, err := client.Send(context.Background(), input(), func(context.Context) error { return sentinel })
			if got.State != NotSubmitted || calls != 0 {
				t.Fatalf("state=%s calls=%d", got.State, calls)
			}
			if failCredential && err != nil {
				t.Fatal("credential error exposed")
			}
			if !failCredential && !errors.Is(err, sentinel) {
				t.Fatal("durable error lost")
			}
		})
	}
}

func TestPreparationFailsClosed(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*aws.Config)
		alter     func(*sesv2.SendEmailInput)
		cancel    bool
	}{
		{name: "custom endpoint", configure: func(c *aws.Config) { c.BaseEndpoint = aws.String("https://example.invalid") }},
		{name: "custom endpoint path", configure: func(c *aws.Config) { c.BaseEndpoint = aws.String("https://email.us-east-1.amazonaws.com/prefix") }},
		{name: "oversized request", alter: func(in *sesv2.SendEmailInput) {
			in.Content.Simple.Body.Text.Data = aws.String(strings.Repeat("x", maxRequest+1))
		}},
		{name: "cancelled", cancel: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls, boundaries := 0, 0
			cfg := aws.Config{Region: "us-east-1", Credentials: credentialsFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "id", SecretAccessKey: "key"}, nil
			})}
			if tc.configure != nil {
				tc.configure(&cfg)
			}
			client, err := New(Options{Config: cfg, Timeout: time.Second, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("unexpected") })})
			if err != nil {
				t.Fatal(err)
			}
			in := input()
			if tc.alter != nil {
				tc.alter(in)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			result, err := client.Send(ctx, in, func(context.Context) error { boundaries++; return nil })
			if err != nil || result.State != NotSubmitted || calls != 0 || boundaries != 0 {
				t.Fatalf("result=%+v error=%v calls=%d boundaries=%d", result, err, calls, boundaries)
			}
		})
	}
}

func TestTimeoutIncludesCredentialResolution(t *testing.T) {
	entered := make(chan struct{})
	credentials := credentialsFunc(func(ctx context.Context) (aws.Credentials, error) {
		close(entered)
		<-ctx.Done()
		return aws.Credentials{}, ctx.Err()
	})
	client, err := New(Options{Config: aws.Config{Region: "us-east-1", Credentials: credentials}, Timeout: 25 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	result, err := client.Send(t.Context(), input(), func(context.Context) error { called = true; return nil })
	<-entered
	if err != nil || result.State != NotSubmitted || called {
		t.Fatalf("result=%+v err=%v callback=%v", result, err, called)
	}
}
