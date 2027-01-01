// Package smtpmail delivers bounded MIME messages through a configured SMTP relay.
package smtpmail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"strconv"
	"time"

	"github.com/RCooLeR/kit/internal/mailmessage"
)

// Header carries a list-unsubscribe or threading header.
type Header = mailmessage.Header

// InlineAsset is an embedded image referenced as cid:CID in the HTML body.
type InlineAsset = mailmessage.InlineAsset

// Attachment is a file sent separately from the body.
type Attachment = mailmessage.Attachment

// Message contains a sender, one primary recipient and optional copies, text and/or HTML, and optional files.
type Message = mailmessage.Message

// State distinguishes confirmed acceptance and refusal from uncertain submission.
type State string

// Unknown requires reconciliation before another attempt.
const (
	Accepted     State = "accepted"
	Rejected     State = "rejected"
	Transient    State = "transient"
	NotSubmitted State = "not_submitted"
	Unknown      State = "unknown"
)

// Result contains a stable diagnostic category and any SMTP status, without server text.
type Result struct {
	State    State
	Code     string
	SMTPCode int
}

// Options selects one configured transport. Plaintext is only allowed for
// a literal local test sink, without authentication.
type Options struct {
	Address, Mode, Username, Password string
	AuthMode, BearerToken             string
	MaxBytes                          int
	AllowLocalPlaintext               bool
	FromAddress                       string
	MatchReturnPath                   bool
	Timeout                           time.Duration
	RootCAs                           *x509.CertPool
}

// Client sends one message per bounded connection.
type Client struct {
	config Options
	host   string
}

// New validates the transport without dialing or exposing its credentials.
func New(config Options) (*Client, error) {
	host, port, err := net.SplitHostPort(config.Address)
	number, intErr := strconv.ParseUint(port, 10, 16)
	if err != nil || intErr != nil || number == 0 || !mailmessage.OneLine(host, 253) {
		return nil, errors.New("configure an SMTP host and port")
	}
	if (config.FromAddress != "" && !mailmessage.Address(config.FromAddress, true)) ||
		(config.MatchReturnPath && config.FromAddress == "") {
		return nil, errors.New("configure a valid SMTP sender override for the connection")
	}
	if config.MaxBytes == 0 {
		config.MaxBytes = mailmessage.MaxBytes
	}
	if config.MaxBytes < 1 || config.MaxBytes > 16<<20 {
		return nil, errors.New("invalid SMTP message limit")
	}
	switch config.AuthMode {
	case "xoauth2":
		if !mailmessage.OneLine(config.Username, 254) || !mailmessage.Printable(config.BearerToken, 8192) || config.Password != "" {
			return nil, errors.New("SMTP XOAUTH2 requires a username and bearer token")
		}
	case "", "plain":
		if config.BearerToken != "" || (config.Username == "") != (config.Password == "") ||
			(config.Username != "" && !mailmessage.OneLine(config.Username, 254)) ||
			(config.Password != "" && !mailmessage.OneLine(config.Password, 1024)) {
			return nil, errors.New("SMTP authentication requires a username and password")
		}
	default:
		return nil, errors.New("unknown SMTP authentication mode")
	}
	switch config.Mode {
	case "starttls", "implicit":
	case "plain":
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Unmap().IsLoopback() || !config.AllowLocalPlaintext || config.Username != "" {
			return nil, errors.New("plaintext SMTP requires an opted-in loopback sink without authentication")
		}
	default:
		return nil, errors.New("SMTP mode must be starttls, implicit or plain")
	}
	if config.Timeout < 0 {
		return nil, errors.New("invalid SMTP timeout")
	}
	if config.Timeout == 0 {
		config.Timeout = 20 * time.Second
	}
	return &Client{config: config, host: host}, nil
}

// boundedConn limits all incoming bytes, including TLS handshake traffic.
type boundedConn struct {
	net.Conn
	input io.LimitedReader
}

func (b *boundedConn) Read(p []byte) (int, error) { return b.input.Read(p) }

// Send records the durable boundary after writing the body and immediately before
// the SMTP terminating dot. A callback error is returned unchanged.
func (s *Client) Send(ctx context.Context, m Message, beforeSubmit func(context.Context) error) (Result, error) {
	if ctx == nil || beforeSubmit == nil || ctx.Err() != nil {
		return Result{State: NotSubmitted}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	m, ok := m.PrepareSMTP(s.config.MaxBytes)
	if !ok || m.Subject == "" {
		return Result{State: NotSubmitted, Code: "invalid_message"}, nil
	}
	envelopeFrom := m.From
	if s.config.FromAddress != "" {
		m.From = s.config.FromAddress
		if s.config.MatchReturnPath {
			envelopeFrom = m.From
		}
	}
	raw, ok := m.MIMEWithLimit(s.config.MaxBytes)
	if !ok {
		return Result{State: NotSubmitted, Code: "invalid_message"}, nil
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.config.Address)
	if err != nil {
		return smtpFailure(err, "smtp_connect", false), nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return smtpFailure(err, "smtp_connect", false), nil
	}
	limited := &boundedConn{Conn: conn, input: io.LimitedReader{R: conn, N: 512 << 10}}
	client, result := s.connect(ctx, limited)
	if client == nil {
		return result, nil
	}
	if err = client.Mail(envelopeFrom); err != nil {
		return smtpFailure(err, "smtp_sender", false), nil
	}
	if err = client.Rcpt(m.To); err != nil {
		return smtpFailure(err, "smtp_recipient", false), nil
	}
	for _, cc := range m.Cc {
		if err = client.Rcpt(cc); err != nil {
			return smtpFailure(err, "smtp_recipient", false), nil
		}
	}
	data, err := client.Data()
	if err != nil {
		return smtpFailure(err, "smtp_data", false), nil
	}
	if _, err = data.Write(raw); err != nil || ctx.Err() != nil {
		return Result{State: Transient, Code: "smtp_write"}, nil
	}
	if err = beforeSubmit(ctx); err != nil {
		return Result{State: NotSubmitted, Code: "submission_aborted"}, err
	}
	// Closing DATA emits the terminating dot. Never defer it across a failed callback.
	if err = data.Close(); err != nil {
		return smtpFailure(err, "smtp_ack_lost", true), nil
	}
	return Result{State: Accepted, Code: "smtp_250", SMTPCode: 250}, nil
}

func (s *Client) connect(ctx context.Context, conn net.Conn) (*smtp.Client, Result) {
	config := &tls.Config{ServerName: s.host, RootCAs: s.config.RootCAs, MinVersion: tls.VersionTLS12}
	if s.config.Mode == "implicit" {
		secure := tls.Client(conn, config)
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, smtpFailure(err, "smtp_tls", false)
		}
		conn = secure
	}
	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		return nil, smtpFailure(err, "smtp_greeting", false)
	}
	if s.config.Mode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return nil, Result{State: Rejected, Code: "smtp_tls_required"}
		}
		if err = client.StartTLS(config); err != nil {
			return nil, smtpFailure(err, "smtp_tls", false)
		}
	}
	if s.config.Username != "" {
		if _, active := client.TLSConnectionState(); !active {
			return nil, Result{State: Rejected, Code: "smtp_tls_required"}
		}
		auth := smtp.PlainAuth("", s.config.Username, s.config.Password, s.host)
		if s.config.AuthMode == "xoauth2" {
			auth = &xoauth2Auth{s.host, s.config.Username, s.config.BearerToken}
		}
		if err = client.Auth(auth); err != nil {
			return nil, smtpFailure(err, "smtp_auth", false)
		}
	}
	return client, Result{}
}

func smtpFailure(err error, code string, submitted bool) Result {
	var response *textproto.Error
	if errors.As(err, &response) {
		switch response.Code / 100 {
		case 4:
			return Result{State: Transient, Code: fmt.Sprintf("smtp_%d", response.Code), SMTPCode: response.Code}
		case 5:
			return Result{State: Rejected, Code: fmt.Sprintf("smtp_%d", response.Code), SMTPCode: response.Code}
		}
	}
	if submitted {
		return Result{State: Unknown, Code: code}
	}
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return Result{State: Rejected, Code: "smtp_certificate"}
	}
	return Result{State: Transient, Code: code}
}
