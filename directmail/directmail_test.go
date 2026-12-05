package directmail

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type dnsFixture struct {
	mx            []*net.MX
	err           error
	ips           map[string][]netip.Addr
	addressErr    error
	addressErrors map[string]error
	lookups       []string
}

func (d *dnsFixture) LookupMX(_ context.Context, host string) ([]*net.MX, error) {
	d.lookups = append(d.lookups, "mx:"+host)
	return d.mx, d.err
}
func (d *dnsFixture) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	d.lookups = append(d.lookups, network+":"+host)
	if err := d.addressErrors[host]; err != nil {
		return nil, err
	}
	return d.ips[host], d.addressErr
}

func validMessage() Message {
	return Message{From: "sender@example.org", To: "recipient@example.net", Data: []byte("From: sender@example.org\r\nTo: recipient@example.net\r\nSubject: Fixture\r\n\r\nPrivate reset fixture\r\n.\r\nTail\r\n")}
}

func TestConfigurationAndMessageBounds(t *testing.T) {
	for _, options := range []Options{{}, {HelloName: "localhost"}, {HelloName: "sender.example.org", Timeout: 10*time.Minute + 1}, {HelloName: "sender.example.org", Timeout: -1}, {HelloName: "sender.example.org", EndpointTimeout: -1}, {HelloName: "127.0.0.1"}, {HelloName: "bad\r\n.example.org"}} {
		if _, err := New(options); err == nil {
			t.Fatalf("accepted invalid configuration: %+v", options)
		}
	}
	client, err := New(Options{HelloName: "SENDER.EXAMPLE.ORG"})
	if err != nil || client.options.Timeout != 20*time.Second || client.options.EndpointTimeout != 12*time.Second ||
		client.options.HelloName != "sender.example.org" {
		t.Fatalf("defaults: %+v %v", client, err)
	}
	if _, err := New(Options{HelloName: "sender.example.org", Timeout: 10 * time.Minute}); err != nil {
		t.Fatalf("a host may wait ten minutes: %v", err)
	}
	for _, change := range []func(*Message){
		func(m *Message) { m.To = "recipient@[127.0.0.1]" }, func(m *Message) { m.From = "sender@example.org\r\nMAIL FROM:<bad@example.org>" },
		func(m *Message) { m.Data = nil }, func(m *Message) { m.Data = make([]byte, MaxMessageBytes+1) }, func(m *Message) { m.To = "Recipient <recipient@example.net>" },
		func(m *Message) { m.Data = []byte("Subject: x\r\n\r\nbody\r.\r\nMAIL FROM:<bad@example.org>\r\n") },
		func(m *Message) { m.Data = []byte("Subject: x\r\n\r\nbody\r") },
	} {
		m := validMessage()
		change(&m)
		got, err := client.Send(t.Context(), m, func(context.Context) error { t.Fatal("invalid message reached boundary"); return nil })
		if err != nil || got != (Result{State: NotSubmitted, Code: "invalid_message"}) {
			t.Fatalf("invalid message: %+v %v", got, err)
		}
	}
}

func TestStandardResolverIsAskedForFullyQualifiedNames(t *testing.T) {
	client, err := New(Options{HelloName: "sender.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := client.options.Resolver.(rooted); !ok || got.resolver != net.DefaultResolver {
		t.Fatalf("default resolver: %#v", client.options.Resolver)
	}
	dns := &dnsFixture{}
	_, _ = rooted{dns}.LookupMX(t.Context(), "example.net")
	_, _ = rooted{dns}.LookupNetIP(t.Context(), "ip", "mx.example.net")
	if got := strings.Join(dns.lookups, ","); got != "mx:example.net.,ip:mx.example.net." {
		t.Fatalf("lookups: %s", got)
	}
}

func TestPublicIPPolicy(t *testing.T) {
	for _, address := range []string{"0.1.2.3", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "192.0.0.9", "192.0.2.1", "192.88.99.1", "192.168.1.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "::ffff:8.8.8.8", "64:ff9b::808:808", "64:ff9b:1::a00:1", "100::1", "2001::1", "2001:db8::1", "2002:808:808::1", "3fff::1", "fc00::1", "fe80::1", "ff02::1", "fe80::1%eth0"} {
		if publicIP(netip.MustParseAddr(address)) {
			t.Errorf("allowed special-use address %s", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "2001:4860:4860::8888"} {
		if !publicIP(netip.MustParseAddr(address)) {
			t.Errorf("refused public address %s", address)
		}
	}
}

func TestDNSRoutingAndNoUnsafeDial(t *testing.T) {
	public := netip.MustParseAddr("93.184.216.34")
	for _, tc := range []struct {
		name    string
		dns     dnsFixture
		code    string
		state   State
		lookups int
	}{
		{name: "null MX", dns: dnsFixture{mx: []*net.MX{{Host: "."}}}, code: "null_mx", state: Rejected, lookups: 1},
		{name: "mixed null MX", dns: dnsFixture{mx: []*net.MX{{Host: "."}, {Host: "mx.example.net."}}}, code: "null_mx", state: Rejected, lookups: 1},
		{name: "invalid MX", dns: dnsFixture{mx: []*net.MX{{Host: "127.0.0.1"}}}, code: "invalid_mx", state: Rejected, lookups: 1},
		{name: "nil MX", dns: dnsFixture{mx: []*net.MX{nil}}, code: "invalid_mx", state: Rejected, lookups: 1},
		{name: "temporary MX failure", dns: dnsFixture{err: &net.DNSError{Err: "private DNS response", IsTemporary: true}}, code: "dns_mx", state: Transient, lookups: 1},
		{name: "implicit MX absent addresses", dns: dnsFixture{}, code: "dns_address", state: Rejected, lookups: 2},
		{name: "NODATA follows A", dns: dnsFixture{err: &net.DNSError{IsNotFound: true}}, code: "dns_address", state: Rejected, lookups: 2},
		{name: "private only", dns: dnsFixture{ips: map[string][]netip.Addr{"example.net": {netip.MustParseAddr("127.0.0.1")}}}, code: "unsafe_address", state: Rejected, lookups: 2},
		{name: "mixed public private", dns: dnsFixture{ips: map[string][]netip.Addr{"example.net": {public, netip.MustParseAddr("10.1.2.3")}}}, code: "unsafe_address", state: Rejected, lookups: 2},
		{name: "too many MX", dns: dnsFixture{mx: make([]*net.MX, maxMX+1)}, code: "dns_limit", state: Rejected, lookups: 1},
		{name: "too many addresses", dns: dnsFixture{ips: map[string][]netip.Addr{"example.net": make([]netip.Addr, maxIPs+1)}}, code: "dns_limit", state: Rejected, lookups: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := New(Options{HelloName: "sender.example.org", Resolver: &tc.dns, DialContext: func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("DNS failure attempted a connection")
				return nil, errors.New("fixture")
			}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.Send(t.Context(), validMessage(), func(context.Context) error { t.Fatal("DNS failure reached boundary"); return nil })
			if err != nil || got.Code != tc.code || got.State != tc.state || len(tc.dns.lookups) != tc.lookups {
				t.Fatalf("DNS result %+v %v lookups %v", got, err, tc.dns.lookups)
			}
		})
	}
}

func fixtureCertificate(t *testing.T, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

type smtpFixture struct {
	certificate    tls.Certificate
	noTLS          bool
	badCertificate bool
	recipientReply string
	finalReply     string
	waitAfterData  bool
	finalDelay     time.Duration
	boundary       *atomic.Int32
	data           []byte
}

func (f *smtpFixture) serve(conn net.Conn) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	p := textproto.NewConn(conn)
	if err := p.PrintfLine("220 fixture"); err != nil {
		return err
	}
	read := func(want string) error {
		got, err := p.ReadLine()
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("fixture command mismatch: %q", got)
		}
		return nil
	}
	if err := read("EHLO sender.example.org"); err != nil {
		return err
	}
	if f.noTLS {
		if err := p.PrintfLine("250 fixture"); err != nil {
			return err
		}
		line, err := p.ReadLine()
		if err == nil {
			return fmt.Errorf("command sent without TLS: %s", line)
		}
		return nil
	}
	if err := p.PrintfLine("250-fixture\r\n250 STARTTLS"); err != nil {
		return err
	}
	if err := read("STARTTLS"); err != nil {
		return err
	}
	if err := p.PrintfLine("220 Begin TLS"); err != nil {
		return err
	}
	secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{f.certificate}, MinVersion: tls.VersionTLS12})
	if err := secure.Handshake(); err != nil {
		if f.badCertificate {
			return nil
		}
		return err
	}
	p = textproto.NewConn(secure)
	if err := read("EHLO sender.example.org"); err != nil {
		return err
	}
	if err := p.PrintfLine("250 fixture"); err != nil {
		return err
	}
	if err := read("MAIL FROM:<sender@example.org>"); err != nil {
		return err
	}
	if err := p.PrintfLine("250 OK"); err != nil {
		return err
	}
	if err := read("RCPT TO:<recipient@example.net>"); err != nil {
		return err
	}
	recipient := f.recipientReply
	if recipient == "" {
		recipient = "250 OK"
	}
	if err := p.PrintfLine("%s", recipient); err != nil {
		return err
	}
	if strings.HasPrefix(recipient, "550") {
		return nil
	}
	if err := read("DATA"); err != nil {
		return err
	}
	if err := p.PrintfLine("354 Send data"); err != nil {
		return err
	}
	data, err := p.ReadDotBytes()
	if err != nil {
		if f.boundary.Load() == 0 {
			return nil
		}
		return err
	}
	if f.boundary.Load() != 1 {
		return errors.New("terminating dot arrived before durable boundary")
	}
	f.data = data
	if f.waitAfterData {
		_, err := p.ReadLine()
		if err == nil {
			return errors.New("unexpected post-submission command")
		}
		return nil
	}
	if f.finalReply == "" {
		return nil
	}
	time.Sleep(f.finalDelay)
	return p.PrintfLine("%s", f.finalReply)
}

func TestSlowFinalReplyOutlastsTheEndpointBudget(t *testing.T) {
	cert, roots := fixtureCertificate(t, "mx.example.net")
	var boundary atomic.Int32
	fixture := &smtpFixture{certificate: cert, finalReply: "250 Queued", finalDelay: 1500 * time.Millisecond, boundary: &boundary}
	done := make(chan error, 1)
	dns := &dnsFixture{mx: []*net.MX{{Host: "mx.example.net."}}, ips: map[string][]netip.Addr{"mx.example.net": {netip.MustParseAddr("8.8.8.8")}}}
	client, err := New(Options{HelloName: "sender.example.org", Timeout: 10 * time.Second, EndpointTimeout: time.Second, Resolver: dns, RootCAs: roots, DialContext: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { done <- fixture.serve(b) }()
		return a, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Send(t.Context(), validMessage(), func(ctx context.Context) error {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) < 5*time.Second {
			t.Error("the host's callback was held to the endpoint budget")
		}
		boundary.Add(1)
		return nil
	})
	if err != nil || got.State != Accepted {
		t.Fatalf("slow final reply: %+v %v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSilentExchangerIsLeftAfterTheEndpointBudget(t *testing.T) {
	cert, roots := fixtureCertificate(t, "backup.example.net")
	var boundary atomic.Int32
	fixture := &smtpFixture{certificate: cert, finalReply: "250 Queued", boundary: &boundary}
	done := make(chan error, 1)
	dns := &dnsFixture{
		mx:  []*net.MX{{Pref: 10, Host: "mx.example.net."}, {Pref: 20, Host: "backup.example.net."}},
		ips: map[string][]netip.Addr{"mx.example.net": {netip.MustParseAddr("93.184.216.34")}, "backup.example.net": {netip.MustParseAddr("8.8.8.8")}},
	}
	client, err := New(Options{HelloName: "sender.example.org", Timeout: 10 * time.Second, EndpointTimeout: time.Second, Resolver: dns, RootCAs: roots, DialContext: func(_ context.Context, _ string, address string) (net.Conn, error) {
		a, b := net.Pipe()
		if address == "8.8.8.8:25" {
			go func() { done <- fixture.serve(b) }()
		} else {
			t.Cleanup(func() { _ = b.Close() })
		}
		return a, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Send(t.Context(), validMessage(), func(context.Context) error { boundary.Add(1); return nil })
	if err != nil || got.State != Accepted {
		t.Fatalf("silent first exchanger: %+v %v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestVerifiedTLSSubmissionAndAmbiguity(t *testing.T) {
	cert, roots := fixtureCertificate(t, "mx.example.net")
	for _, tc := range []struct {
		name, reply string
		state       State
		code        string
		smtpCode    int
	}{
		{"accepted", "250 Queued", Accepted, "smtp_250", 250},
		{"unknown", "", Unknown, "smtp_ack_lost", 0},
		{"known temporary refusal", "451 Retry later", Transient, "smtp_ack_lost", 451},
		{"known permanent refusal", "550 Refused", Rejected, "smtp_ack_lost", 550},
		{"malformed acknowledgement", "unparseable reply", Unknown, "smtp_ack_lost", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := &dnsFixture{mx: []*net.MX{{Pref: 10, Host: "mx.example.net."}, {Pref: 20, Host: "backup.example.net."}}, ips: map[string][]netip.Addr{"mx.example.net": {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("8.8.8.8")}}}
			var boundary atomic.Int32
			fixture := &smtpFixture{certificate: cert, finalReply: tc.reply, boundary: &boundary}
			done := make(chan error, 1)
			calls := 0
			client, err := New(Options{HelloName: "sender.example.org", Resolver: dns, RootCAs: roots, DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
				calls++
				if network != "tcp" || address != "93.184.216.34:25" {
					t.Errorf("dial was not pinned: %s %s", network, address)
				}
				a, b := net.Pipe()
				go func() { done <- fixture.serve(b) }()
				return a, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.Send(t.Context(), validMessage(), func(context.Context) error { boundary.Add(1); return nil })
			if err != nil || got != (Result{State: tc.state, Code: tc.code, SMTPCode: tc.smtpCode}) {
				t.Fatalf("SMTP result: %+v %v", got, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if calls != 1 || boundary.Load() != 1 || len(dns.lookups) != 2 {
				t.Fatalf("submitted message reached another endpoint: %d calls, %d boundaries, %v", calls, boundary.Load(), dns.lookups)
			}
			if !strings.Contains(string(fixture.data), "Private reset fixture\n.\nTail") {
				t.Fatal("MIME body or dot escaping changed")
			}
		})
	}
}

func TestTLSRequiredAndCertificateNameVerified(t *testing.T) {
	cert, roots := fixtureCertificate(t, "wrong.example.net")
	for _, noTLS := range []bool{true, false} {
		var boundary atomic.Int32
		fixture := &smtpFixture{certificate: cert, noTLS: noTLS, badCertificate: !noTLS, boundary: &boundary}
		done := make(chan error, 1)
		dns := &dnsFixture{mx: []*net.MX{{Host: "mx.example.net."}}, ips: map[string][]netip.Addr{"mx.example.net": {netip.MustParseAddr("93.184.216.34")}}}
		client, err := New(Options{HelloName: "sender.example.org", Resolver: dns, RootCAs: roots, DialContext: func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			go func() { done <- fixture.serve(b) }()
			return a, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.Send(t.Context(), validMessage(), func(context.Context) error { boundary.Add(1); return nil })
		want := "tls_certificate"
		if noTLS {
			want = "tls_required"
		}
		if err != nil || got.State != Transient || got.Code != want || boundary.Load() != 0 {
			t.Fatalf("TLS policy: %+v %v", got, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestMXPreferenceAndSafePreSubmissionFailover(t *testing.T) {
	cert, roots := fixtureCertificate(t, "second.example.net")
	dns := &dnsFixture{mx: []*net.MX{{Pref: 20, Host: "second.example.net."}, {Pref: 10, Host: "first.example.net."}}, ips: map[string][]netip.Addr{"first.example.net": {netip.MustParseAddr("8.8.8.8")}, "second.example.net": {netip.MustParseAddr("93.184.216.34")}}}
	var boundary atomic.Int32
	fixture := &smtpFixture{certificate: cert, finalReply: "250 Queued", boundary: &boundary}
	done := make(chan error, 1)
	var addresses []string
	client, err := New(Options{HelloName: "sender.example.org", Resolver: dns, RootCAs: roots, DialContext: func(_ context.Context, _ string, address string) (net.Conn, error) {
		addresses = append(addresses, address)
		if len(addresses) == 1 {
			return nil, errors.New("private dial detail")
		}
		a, b := net.Pipe()
		go func() { done <- fixture.serve(b) }()
		return a, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Send(t.Context(), validMessage(), func(context.Context) error { boundary.Add(1); return nil })
	if err != nil || got.State != Accepted || strings.Join(addresses, ",") != "8.8.8.8:25,93.184.216.34:25" {
		t.Fatalf("MX failover: %+v %v %v", got, err, addresses)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestBeforeErrorAndCancellation(t *testing.T) {
	cert, roots := fixtureCertificate(t, "mx.example.net")
	for _, cancelAfterBoundary := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		var boundary atomic.Int32
		fixture := &smtpFixture{certificate: cert, waitAfterData: cancelAfterBoundary, boundary: &boundary}
		done := make(chan error, 1)
		calls := 0
		dns := &dnsFixture{mx: []*net.MX{{Host: "mx.example.net."}}, ips: map[string][]netip.Addr{"mx.example.net": {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("8.8.8.8")}}}
		client, err := New(Options{HelloName: "sender.example.org", Resolver: dns, RootCAs: roots, DialContext: func(context.Context, string, string) (net.Conn, error) {
			calls++
			a, b := net.Pipe()
			go func() { done <- fixture.serve(b) }()
			return a, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		beforeErr := errors.New("host durable boundary failure")
		got, err := client.Send(ctx, validMessage(), func(context.Context) error {
			if cancelAfterBoundary {
				boundary.Add(1)
				time.AfterFunc(10*time.Millisecond, cancel)
				return nil
			}
			return beforeErr
		})
		cancel()
		if cancelAfterBoundary {
			if err != nil || got.State != Unknown {
				t.Fatalf("cancelled submitted message: %+v %v", got, err)
			}
		} else if err != beforeErr || got.State != NotSubmitted { //nolint:errorlint // the contract is "returned unchanged"
			t.Fatalf("before error: %+v %v", got, err)
		}
		if calls != 1 {
			t.Fatal("boundary result retried another address")
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestCancellationAndRedactionBeforeDial(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client, err := New(Options{HelloName: "sender.example.org", DialContext: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("cancelled send dialed")
		return nil, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Send(ctx, validMessage(), func(context.Context) error { t.Fatal("cancelled send reached boundary"); return nil })
	if err != nil || got != (Result{State: Transient, Code: "cancelled"}) {
		t.Fatalf("cancelled send: %+v %v", got, err)
	}
	private := errors.New("private recipient, SMTP response and reset token")
	dns := &dnsFixture{ips: map[string][]netip.Addr{"example.net": {netip.MustParseAddr("93.184.216.34")}}}
	client, err = New(Options{HelloName: "sender.example.org", Resolver: dns, DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, private }})
	if err != nil {
		t.Fatal(err)
	}
	got, err = client.Send(t.Context(), validMessage(), func(context.Context) error { return nil })
	if err != nil || got != (Result{State: Transient, Code: "smtp_connect"}) {
		t.Fatalf("unredacted result: %+v %v", got, err)
	}
}

func TestTemporaryMXFailureSurvivesUnusableLowerPriorityHost(t *testing.T) {
	for _, second := range []string{"missing", "private", "oversized"} {
		t.Run(second, func(t *testing.T) {
			dns := &dnsFixture{mx: []*net.MX{{Pref: 10, Host: "first.example.net."}, {Pref: 20, Host: "second.example.net."}},
				ips: map[string][]netip.Addr{"first.example.net": {netip.MustParseAddr("93.184.216.34")}}, addressErrors: map[string]error{}}
			switch second {
			case "missing":
				dns.addressErrors["second.example.net"] = &net.DNSError{IsNotFound: true}
			case "private":
				dns.ips["second.example.net"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
			case "oversized":
				dns.ips["second.example.net"] = make([]netip.Addr, maxIPs+1)
			}
			calls := 0
			client, err := New(Options{HelloName: "sender.example.org", Resolver: dns, DialContext: func(context.Context, string, string) (net.Conn, error) {
				calls++
				return nil, &net.OpError{Op: "dial", Err: context.DeadlineExceeded}
			}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.Send(t.Context(), validMessage(), func(context.Context) error { t.Fatal("unreachable host reached boundary"); return nil })
			if err != nil || got.State != Transient || got.Code != "smtp_connect" || calls != 1 {
				t.Fatalf("temporary MX failure became permanent: %+v %v (%d calls)", got, err, calls)
			}
		})
	}
}

func TestPermanentRecipientRefusalStopsBeforeAnotherMX(t *testing.T) {
	cert, roots := fixtureCertificate(t, "first.example.net")
	var boundary atomic.Int32
	fixture := &smtpFixture{certificate: cert, recipientReply: "550 Refused private recipient", boundary: &boundary}
	done := make(chan error, 1)
	dns := &dnsFixture{mx: []*net.MX{{Pref: 10, Host: "first.example.net."}, {Pref: 20, Host: "second.example.net."}},
		ips: map[string][]netip.Addr{"first.example.net": {netip.MustParseAddr("93.184.216.34")}}}
	calls := 0
	client, err := New(Options{HelloName: "sender.example.org", Resolver: dns, RootCAs: roots, DialContext: func(context.Context, string, string) (net.Conn, error) {
		calls++
		a, b := net.Pipe()
		go func() { done <- fixture.serve(b) }()
		return a, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Send(t.Context(), validMessage(), func(context.Context) error { boundary.Add(1); return nil })
	if err != nil || got != (Result{State: Rejected, Code: "smtp_recipient", SMTPCode: 550}) || boundary.Load() != 0 || calls != 1 || len(dns.lookups) != 2 {
		t.Fatalf("recipient refusal retried or leaked details: %+v %v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type waitingResolver struct{}

func (waitingResolver) LookupMX(ctx context.Context, _ string) ([]*net.MX, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (waitingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("unexpected address lookup")
}

func TestTotalDeadlineIncludesDNS(t *testing.T) {
	client, err := New(Options{HelloName: "sender.example.org", Timeout: 30 * time.Millisecond, Resolver: waitingResolver{},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("DNS timeout dialed")
			return nil, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	got, err := client.Send(t.Context(), validMessage(), func(context.Context) error { t.Fatal("DNS timeout submitted"); return nil })
	if err != nil || got.State != Transient || time.Since(began) > time.Second {
		t.Fatalf("unbounded DNS attempt: %+v %v", got, err)
	}
}

func TestImplicitMXAndExpandedMIME(t *testing.T) {
	cert, roots := fixtureCertificate(t, "example.net")
	var boundary atomic.Int32
	fixture := &smtpFixture{certificate: cert, finalReply: "250 Queued", boundary: &boundary}
	done := make(chan error, 1)
	dns := &dnsFixture{ips: map[string][]netip.Addr{"example.net": {netip.MustParseAddr("93.184.216.34")}}}
	client, err := New(Options{HelloName: "sender.example.org", Resolver: dns, RootCAs: roots, DialContext: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { done <- fixture.serve(b) }()
		return a, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	m := validMessage()
	m.Data = []byte("Subject: Expanded MIME\r\n\r\n" + strings.Repeat(strings.Repeat("x", 100)+"\r\n", 12_000))
	got, err := client.Send(t.Context(), m, func(context.Context) error { boundary.Add(1); return nil })
	if err != nil || got.State != Accepted {
		t.Fatalf("implicit MX with expanded MIME: %+v %v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(fixture.data) < 1<<20 || strings.Join(dns.lookups, ",") != "mx:example.net,ip:example.net" {
		t.Fatal("implicit MX or expanded MIME was lost")
	}
}

func TestServerInputBudget(t *testing.T) {
	dns := &dnsFixture{ips: map[string][]netip.Addr{"example.net": {netip.MustParseAddr("93.184.216.34")}}}
	done := make(chan struct{})
	client, err := New(Options{HelloName: "sender.example.org", Resolver: dns, DialContext: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer close(done)
			defer b.Close()
			_, _ = b.Write([]byte("220 " + strings.Repeat("x", 600<<10)))
		}()
		return a, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Send(t.Context(), validMessage(), func(context.Context) error { t.Fatal("oversized greeting submitted"); return nil })
	if err != nil || got.State != Transient || got.Code != "smtp_greeting" {
		t.Fatalf("oversized greeting: %+v %v", got, err)
	}
	<-done
}
