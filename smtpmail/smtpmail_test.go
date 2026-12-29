package smtpmail

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSMTPEffectBoundary(t *testing.T) {
	for _, test := range []struct {
		name, recipientReply, dataReply, state, code string
	}{
		{"accepted", "250 OK", "250 Queued", "accepted", "smtp_250"},
		{"final rejection", "250 OK", "554 Rejected", "rejected", "smtp_554"},
		{"malformed acknowledgement", "250 OK", "invalid", "unknown", "smtp_ack_lost"},
		{"lost acknowledgment", "250 OK", "", "unknown", "smtp_ack_lost"},
		{"temporarily refused after DATA", "250 OK", "451 Retry later", "transient", "smtp_451"},
		{"permanently refused before DATA", "550 Rejected", "", "rejected", "smtp_550"},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var boundary atomic.Bool
			server := make(chan error, 1)
			go func() { server <- acceptSMTPFixture(listener, test.recipientReply, test.dataReply, &boundary) }()
			transport, err := New(Options{Address: listener.Addr().String(), Mode: "plain", AllowLocalPlaintext: true})
			if err != nil {
				t.Fatal(err)
			}
			message := Message{From: "sender@example.test", To: "recipient@example.test", Subject: "A welcome", Text: "Plain text.\n.\nTail"}
			got, err := transport.Send(ctx, message, func(context.Context) error {
				boundary.Store(true)
				return nil
			})
			if err != nil || string(got.State) != test.state || got.Code != test.code {
				t.Fatalf("SMTP result %+v, %v", got, err)
			}
			if test.recipientReply[:3] != "250" && boundary.Load() {
				t.Fatal("submission marker was written before SMTP accepted DATA")
			}
			if err = <-server; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func acceptSMTPFixture(listener net.Listener, recipientReply, dataReply string, marker *atomic.Bool) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	smtp := textproto.NewConn(conn)
	if err = smtp.PrintfLine("220 fixture"); err != nil {
		return err
	}
	for _, step := range []struct{ command, response string }{
		{"EHLO localhost", "250 fixture"}, {"MAIL FROM:<sender@example.test>", "250 OK"},
		{"RCPT TO:<recipient@example.test>", recipientReply},
	} {
		line, err := smtp.ReadLine()
		if err != nil || line != step.command {
			return fmt.Errorf("SMTP command %q, want %q: %w", line, step.command, err)
		}
		if err = smtp.PrintfLine("%s", step.response); err != nil {
			return err
		}
	}
	if !strings.HasPrefix(recipientReply, "250") {
		return nil
	}
	line, err := smtp.ReadLine()
	if err != nil || line != "DATA" {
		return fmt.Errorf("SMTP DATA command %q: %w", line, err)
	}
	if err = smtp.PrintfLine("354 Send data"); err != nil {
		return err
	}
	data, err := smtp.ReadDotBytes()
	if err != nil {
		return err
	}
	if !marker.Load() {
		return errors.New("SMTP terminator arrived before durable marker")
	}
	for _, wanted := range []string{"To: recipient@example.test\n", "Subject: A welcome\n", "Plain text.\n.\nTail"} {
		if !strings.Contains(string(data), wanted) {
			return fmt.Errorf("fixture DATA missing %q", wanted)
		}
	}
	if dataReply == "" {
		return nil // Lose the connection after submission and before acknowledgment.
	}
	return smtp.PrintfLine("%s", dataReply)
}

func TestSMTPPlaintextPolicy(t *testing.T) {
	for _, config := range []Options{
		{Address: "127.0.0.1:2525", Mode: "plain"},
		{Address: "192.0.2.1:2525", Mode: "plain", AllowLocalPlaintext: true},
		{Address: "localhost:2525", Mode: "plain", AllowLocalPlaintext: true},
		{Address: "127.0.0.1:2525", Mode: "plain", AllowLocalPlaintext: true, Username: "account", Password: "fixture"},
	} {
		if _, err := New(config); err == nil {
			t.Fatal("insecure SMTP configuration was accepted")
		}
	}
}

func TestBoundaryFailureSuppressesTerminator(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() { done <- acceptSMTPFixture(listener, "250 OK", "250 OK", new(atomic.Bool)) }()
	client, err := New(Options{Address: listener.Addr().String(), Mode: "plain", AllowLocalPlaintext: true, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	stop := errors.New("store unavailable")
	calls := 0
	got, err := client.Send(t.Context(), Message{From: "sender@example.test", To: "recipient@example.test", Subject: "A welcome", Text: "body"},
		func(context.Context) error { calls++; return stop })
	if !errors.Is(err, stop) || got.State != NotSubmitted || calls != 1 {
		t.Fatal("callback failure was lost")
	}
	if err = <-done; !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		t.Fatalf("expected unfinished DATA, got %v", err)
	}
}
