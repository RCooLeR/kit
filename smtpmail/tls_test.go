package smtpmail

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func TestSMTPAuthenticatedTLS(t *testing.T) {
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	caKey := tlsFixtureKey(t)
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(root)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	issue := func(ip string) tls.Certificate {
		t.Helper()
		key := tlsFixtureKey(t)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			IPAddresses: []net.IP{net.ParseIP(ip)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	valid := issue("127.0.0.1")
	mismatch := issue("192.0.2.1")
	for _, tc := range []struct {
		name, mode, state, code string
		cert                    *tls.Certificate
	}{
		{"STARTTLS", "starttls", "accepted", "smtp_250", &valid},
		{"XOAUTH2", "implicit", "accepted", "smtp_250", &valid},
		{"implicit", "implicit", "accepted", "smtp_250", &valid},
		{"STARTTLS hostname mismatch", "starttls", "rejected", "smtp_certificate", &mismatch},
		{"implicit hostname mismatch", "implicit", "rejected", "smtp_certificate", &mismatch},
		{"STARTTLS unavailable", "starttls", "rejected", "smtp_tls_required", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			_ = listener.SetDeadline(time.Now().Add(5 * time.Second))
			options := Options{Address: listener.Addr().String(), Mode: tc.mode, RootCAs: roots,
				Username: "fixture", Password: "synthetic-password", Timeout: 5 * time.Second}
			oauth := tc.name == "XOAUTH2"
			if oauth {
				options.AuthMode = "xoauth2"
				options.Password = ""
				options.BearerToken = "fixture"
			}
			client, err := New(options)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- serveTLSFixture(listener, tc.mode, tc.cert, tc.state == "accepted", oauth) }()
			calls := 0
			message := Message{From: "sender@example.test", To: "recipient@example.test", Subject: "Test", Text: "message"}
			if oauth {
				message.FromName = "Сервіс"
				message.Cc = []string{"copy@example.test"}
				message.Headers = []Header{{Name: "auto-submitted", Value: "auto-replied"}}
			}
			got, err := client.Send(t.Context(), message,
				func(context.Context) error { calls++; return nil })
			if err != nil || string(got.State) != tc.state || got.Code != tc.code || (calls == 1) != (got.State == Accepted) {
				t.Fatalf("result %+v, calls %d, err %v", got, calls, err)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func tlsFixtureKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func serveTLSFixture(listener *net.TCPListener, mode string, cert *tls.Certificate, accept, oauth bool) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	type step struct{ command, response string }
	reply := func(smtp *textproto.Conn, steps ...step) error {
		for _, step := range steps {
			line, err := smtp.ReadLine()
			if err != nil || line != step.command {
				return errors.New("unexpected SMTP command at this stage")
			}
			if err := smtp.PrintfLine("%s", step.response); err != nil {
				return err
			}
		}
		return nil
	}
	if mode == "starttls" {
		smtp := textproto.NewConn(conn)
		if err := smtp.PrintfLine("220 fixture"); err != nil {
			return err
		}
		extensions := "250-fixture\r\n250 AUTH PLAIN"
		if cert != nil {
			extensions = "250-fixture\r\n250-AUTH PLAIN\r\n250 STARTTLS"
		}
		if err := reply(smtp, step{"EHLO localhost", extensions}); err != nil {
			return err
		}
		if cert == nil {
			// AUTH is advertised in cleartext to check the client refuses it.
			if _, err := smtp.ReadLine(); !errors.Is(err, io.EOF) {
				return errors.New("SMTP client did not close the cleartext session")
			}
			return nil
		}
		if err := reply(smtp, step{"STARTTLS", "220 Begin TLS"}); err != nil {
			return err
		}
	}
	secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12})
	if err := secure.Handshake(); err != nil {
		if !accept {
			return nil
		}
		return err
	}
	if !accept {
		return errors.New("SMTP client accepted a certificate for another host")
	}
	smtp := textproto.NewConn(secure)
	if mode == "implicit" {
		if err := smtp.PrintfLine("220 fixture"); err != nil {
			return err
		}
	}
	auth := "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00fixture\x00synthetic-password"))
	if oauth {
		auth = "AUTH XOAUTH2 " + base64.StdEncoding.EncodeToString([]byte("user=fixture\x01auth=Bearer fixture\x01\x01"))
	}
	if err := reply(smtp, step{"EHLO localhost", "250-fixture\r\n250 AUTH PLAIN XOAUTH2"}, step{auth, "235 Authenticated"},
		step{"MAIL FROM:<sender@example.test>", "250 OK"}, step{"RCPT TO:<recipient@example.test>", "250 OK"}); err != nil {
		return err
	}
	if oauth {
		if err := reply(smtp, step{"RCPT TO:<copy@example.test>", "250 OK"}); err != nil {
			return err
		}
	}
	if err := reply(smtp, step{"DATA", "354 Send data"}); err != nil {
		return err
	}
	raw, err := smtp.ReadDotBytes()
	if err != nil {
		return err
	}
	if oauth {
		for _, v := range []string{"Cc: copy@example.test", "From: =?utf-8?q?", "Auto-Submitted: auto-replied"} {
			if !strings.Contains(string(raw), v) {
				return errors.New("missing SMTP header")
			}
		}
	}
	return smtp.PrintfLine("250 Queued")
}
