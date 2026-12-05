// Package directmail submits a bounded, single-recipient MIME message directly
// to public recipient MX servers over verified STARTTLS. The host owns message
// composition, durable queues, sender identity, retry policy and reconciliation.
package directmail

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"sort"
	"strings"
	"time"
)

// MaxMessageBytes bounds the caller's complete MIME message before dot escaping.
const MaxMessageBytes = 2 << 20

const (
	defaultTimeout = 20 * time.Second
	// maxTimeout is the longest reply wait RFC 5321 section 4.5.3.2 asks of a sender.
	maxTimeout = 10 * time.Minute
	// defaultEndpointTimeout leaves room for servers that hold back their greeting.
	defaultEndpointTimeout = 12 * time.Second
	// connectTimeout keeps an address that never answers from using up the endpoint budget.
	connectTimeout = 4 * time.Second
	maxMX          = 16
	maxIPs         = 16
	maxDials       = 32
)

// State distinguishes confirmed acceptance, refusal and uncertain submission.
type State string

// Submission states: what the recipient's server confirmed, or what is not known.
const (
	Accepted     State = "accepted"
	Rejected     State = "rejected"
	Transient    State = "transient"
	NotSubmitted State = "not_submitted"
	Unknown      State = "unknown"
)

// Result contains redacted evidence. Code is a stable category, never a server
// reply, hostname, address or DNS error. SMTPCode is zero without an SMTP reply.
type Result struct {
	State    State
	Code     string
	SMTPCode int
}

// Resolver supplies bounded-by-context DNS operations. Implementations and
// DialContext are trusted and must honor cancellation and avoid automatic retry
// or name re-resolution in the dialer. The client validates every returned IP.
type Resolver interface {
	LookupMX(context.Context, string) ([]*net.MX, error)
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

// rooted asks its resolver for fully qualified names, so the host's DNS search
// list never applies: a name that does not exist could otherwise resolve under a
// local suffix and take the message to another server.
type rooted struct{ resolver Resolver }

func (r rooted) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return r.resolver.LookupMX(ctx, name+".")
}

func (r rooted) LookupNetIP(ctx context.Context, network, name string) ([]netip.Addr, error) {
	return r.resolver.LookupNetIP(ctx, network, name+".")
}

// Options configures immutable client policy. HelloName is an ASCII DNS name sent
// in EHLO. RootCAs may supply deployment trust roots; TLS hostname verification
// cannot be disabled. Nil Resolver and DialContext use the standard resolver,
// asked for fully qualified names, and the TCP dialer. An injected Resolver
// receives names without a trailing dot.
//
// Timeout bounds a whole Send. It defaults to twenty seconds and cannot exceed ten
// minutes. EndpointTimeout bounds one destination up to the submission boundary:
// connecting (at most four seconds of it), greeting, TLS, envelope and message
// bytes. It defaults to twelve seconds and never extends Timeout. The wait for the
// final reply has all that is left of Timeout. A host that raises Timeout keeps its
// own context and queue lease longer than that.
type Options struct {
	HelloName       string
	Timeout         time.Duration
	EndpointTimeout time.Duration
	Resolver        Resolver
	DialContext     func(context.Context, string, string) (net.Conn, error)
	RootCAs         *x509.CertPool
}

// Message is one ASCII envelope sender and recipient with caller-composed MIME.
// Callers must bound allocations before constructing Data and must not mutate it
// during Send. The host is responsible for valid MIME and sender authentication.
// A carriage return outside CRLF is refused.
type Message struct {
	From, To string
	Data     []byte
}

// Client is safe for concurrent use when its injected resolver and dialer are.
type Client struct{ options Options }

// New validates configuration without network I/O.
func New(o Options) (*Client, error) {
	o.HelloName = strings.ToLower(o.HelloName)
	if o.Timeout == 0 {
		o.Timeout = defaultTimeout
	}
	if o.EndpointTimeout == 0 {
		o.EndpointTimeout = defaultEndpointTimeout
	}
	if !domain(o.HelloName) || o.Timeout <= 0 || o.Timeout > maxTimeout || o.EndpointTimeout <= 0 {
		return nil, errors.New("directmail: invalid configuration")
	}
	if o.Resolver == nil {
		o.Resolver = rooted{net.DefaultResolver}
	}
	if o.DialContext == nil {
		o.DialContext = (&net.Dialer{}).DialContext
	}
	if o.RootCAs != nil {
		o.RootCAs = o.RootCAs.Clone()
	}
	return &Client{options: o}, nil
}

func domain(s string) bool {
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c < 'a' || c > 'z' {
				if (c < '0' || c > '9') && c != '-' {
					return false
				}
			}
		}
	}
	return true
}

func mailbox(s string) (string, bool) {
	if len(s) == 0 || len(s) > 254 {
		return "", false
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return "", false
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return "", false
	}
	i := strings.LastIndexByte(s, '@')
	if i < 1 {
		return "", false
	}
	d := strings.ToLower(s[i+1:])
	return d, domain(d)
}

// bareCR reports a carriage return that is not part of CRLF. Some servers read
// one as a line end, which would let message content end DATA early. A bare line
// feed needs no check: net/textproto sends it as CRLF.
func bareCR(data []byte) bool {
	for {
		i := bytes.IndexByte(data, '\r')
		if i < 0 {
			return false
		}
		if i+1 == len(data) || data[i+1] != '\n' {
			return true
		}
		data = data[i+2:]
	}
}

// Send performs one bounded recipient delivery attempt. It may try another
// pinned address or MX only before invoking before. The callback runs after MIME
// bytes are written and immediately before DATA's terminating dot. Its error is
// returned unchanged and aborts submission. All other failures are redacted
// Results with nil error. Missing or malformed acknowledgement after that
// boundary is Unknown and never causes another endpoint attempt in this call.
func (c *Client) Send(ctx context.Context, m Message, before func(context.Context) error) (Result, error) {
	d, validTo := mailbox(m.To)
	_, validFrom := mailbox(m.From)
	if ctx == nil || before == nil || !validTo || !validFrom || len(m.Data) == 0 || len(m.Data) > MaxMessageBytes ||
		bareCR(m.Data) {
		return Result{State: NotSubmitted, Code: "invalid_message"}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.options.Timeout)
	defer cancel()
	if ctx.Err() != nil {
		return Result{State: Transient, Code: "cancelled"}, nil
	}
	hosts, result := c.hosts(ctx, d)
	if result.Code != "" {
		return result, nil
	}
	last := Result{State: Transient, Code: "dns_address"}
	var lastTransient Result
	remember := func(result Result) {
		last = result
		if result.State == Transient {
			lastTransient = result
		}
	}
	dials := 0
	for _, host := range hosts {
		ips, err := c.options.Resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			remember(dnsFailure(err, "dns_address"))
			if ctx.Err() != nil {
				return Result{State: Transient, Code: "cancelled"}, nil
			}
			continue
		}
		if len(ips) > maxIPs {
			remember(Result{State: Rejected, Code: "dns_limit"})
			continue
		}
		if len(ips) == 0 {
			remember(Result{State: Rejected, Code: "dns_address"})
			continue
		}
		// A mixed public/private answer is rejected as a whole. Never hand a
		// hostname to the dialer and never re-resolve after this validation.
		unsafe := false
		for _, ip := range ips {
			if !publicIP(ip) {
				unsafe = true
				break
			}
		}
		if unsafe {
			remember(Result{State: Rejected, Code: "unsafe_address"})
			continue
		}
		seen := make(map[netip.Addr]bool, len(ips))
		for _, ip := range ips {
			if seen[ip] {
				continue
			}
			seen[ip] = true
			if dials == maxDials {
				return Result{State: Transient, Code: "dial_limit"}, nil
			}
			dials++
			got, submitted, err := c.send(ctx, host, ip, m, before)
			if err != nil || submitted || got.State == Accepted || got.State == Rejected {
				return got, err
			}
			remember(got)
			if ctx.Err() != nil {
				return Result{State: Transient, Code: "cancelled"}, nil
			}
		}
	}
	// A lower-priority host's unusable DNS answer cannot make an earlier
	// reachable-but-temporarily-unavailable destination permanently fail.
	if lastTransient.State != "" {
		return lastTransient, nil
	}
	return last, nil
}

func (c *Client) hosts(ctx context.Context, d string) ([]string, Result) {
	mxs, err := c.options.Resolver.LookupMX(ctx, d)
	if err != nil {
		var dns *net.DNSError
		if !errors.As(err, &dns) || !dns.IsNotFound {
			return nil, dnsFailure(err, "dns_mx")
		}
	}
	if len(mxs) == 0 {
		return []string{d}, Result{}
	}
	if err != nil {
		return nil, Result{State: Transient, Code: "dns_mx"}
	}
	if len(mxs) > maxMX {
		return nil, Result{State: Rejected, Code: "dns_limit"}
	}
	// Copy the slice before sorting so an injected resolver may share its cache.
	mxs = append([]*net.MX(nil), mxs...)
	for _, mx := range mxs {
		if mx == nil {
			return nil, Result{State: Rejected, Code: "invalid_mx"}
		}
		if mx.Host == "." {
			return nil, Result{State: Rejected, Code: "null_mx"}
		}
		if !domain(strings.ToLower(strings.TrimSuffix(mx.Host, "."))) {
			return nil, Result{State: Rejected, Code: "invalid_mx"}
		}
	}
	// Randomize equal-preference exchangers even for custom resolvers. The
	// stable preference sort then preserves that randomized order within ties.
	rand.Shuffle(len(mxs), func(i, j int) { mxs[i], mxs[j] = mxs[j], mxs[i] }) //nolint:gosec // G404: no secret
	sort.SliceStable(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
	hosts := make([]string, 0, len(mxs))
	seen := make(map[string]bool, len(mxs))
	for _, mx := range mxs {
		h := strings.ToLower(strings.TrimSuffix(mx.Host, "."))
		if !seen[h] {
			hosts = append(hosts, h)
			seen[h] = true
		}
	}
	return hosts, Result{}
}

func dnsFailure(err error, code string) Result {
	var dns *net.DNSError
	if errors.As(err, &dns) && dns.IsNotFound {
		return Result{State: Rejected, Code: code}
	}
	return Result{State: Transient, Code: code}
}

// publicIP deliberately excludes special-use IPv4 ranges and IPv6 transition
// mechanisms, including mapped IPv4, NAT64 and 6to4. Merely being global unicast
// is insufficient: documentation and benchmark ranges are global unicast too.
func publicIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is4() {
		for _, p := range blockedIPv4 {
			if p.Contains(ip) {
				return false
			}
		}
		return true
	}
	if !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, p := range blockedIPv6 {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var blockedIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
}

var blockedIPv6 = []netip.Prefix{
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

// budgetConn caps aggregate server input, including TLS records. It prevents
// net/textproto's response reader from allocating unbounded greeting/reply data.
type budgetConn struct {
	net.Conn
	remaining int64
}

func (c *budgetConn) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.Conn.Read(p)
	c.remaining -= int64(n)
	return n, err
}

// send makes one attempt at one address. ctx ends with the whole call; everything
// before the submission boundary also has the endpoint budget.
func (c *Client) send(
	ctx context.Context, host string, ip netip.Addr, m Message, before func(context.Context) error,
) (Result, bool, error) {
	attempt, cancel := context.WithTimeout(ctx, c.options.EndpointTimeout)
	defer cancel()
	dialing, dialed := context.WithTimeout(attempt, connectTimeout)
	conn, err := c.options.DialContext(dialing, "tcp", net.JoinHostPort(ip.String(), "25"))
	dialed()
	if err != nil {
		return Result{State: Transient, Code: "smtp_connect"}, false, nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	release := context.AfterFunc(attempt, func() { _ = conn.Close() })
	defer release()
	if err := bound(attempt, conn); err != nil {
		return Result{State: Transient, Code: "smtp_connect"}, false, nil
	}
	data, failure := c.prepare(conn, host, m)
	if data == nil {
		return failure, false, nil
	}
	// Only the terminating dot is missing. The endpoint budget ends here: giving up on
	// the final reply early would leave an accepted message in doubt.
	if !release() || bound(ctx, conn) != nil {
		return Result{State: Transient, Code: "smtp_write"}, false, nil
	}
	if err := before(ctx); err != nil {
		return Result{State: NotSubmitted, Code: "submission_aborted"}, true, err
	}
	// data.Close emits the terminating dot. Never try another endpoint after
	// this persisted boundary, even if the response is a definite rejection.
	if err := data.Close(); err != nil {
		return smtpFailure(err, "smtp_ack_lost", true), true, nil
	}
	return Result{State: Accepted, Code: "smtp_250", SMTPCode: 250}, true, nil
}

// bound makes the connection's reads and writes end when ctx's time is up.
func bound(ctx context.Context, conn net.Conn) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil
	}
	return conn.SetDeadline(deadline)
}

// prepare takes a connection through TLS and the envelope and writes the message.
// Closing the returned writer submits it. On failure the writer is nil.
func (c *Client) prepare(conn net.Conn, host string, m Message) (io.WriteCloser, Result) {
	client, err := smtp.NewClient(&budgetConn{Conn: conn, remaining: 512 << 10}, host)
	if err != nil {
		return nil, smtpFailure(err, "smtp_greeting", false)
	}
	if err := client.Hello(c.options.HelloName); err != nil {
		return nil, smtpFailure(err, "smtp_hello", false)
	}
	if ok, _ := client.Extension("STARTTLS"); !ok {
		return nil, Result{State: Transient, Code: "tls_required"}
	}
	if err := client.StartTLS(&tls.Config{ServerName: host, RootCAs: c.options.RootCAs, MinVersion: tls.VersionTLS12}); err != nil {
		return nil, smtpFailure(err, "smtp_tls", false)
	}
	if _, ok := client.TLSConnectionState(); !ok {
		return nil, Result{State: Transient, Code: "tls_required"}
	}
	if err := client.Mail(m.From); err != nil {
		return nil, smtpFailure(err, "smtp_sender", false)
	}
	if err := client.Rcpt(m.To); err != nil {
		return nil, smtpFailure(err, "smtp_recipient", false)
	}
	data, err := client.Data()
	if err != nil {
		return nil, smtpFailure(err, "smtp_data", false)
	}
	if _, err := data.Write(m.Data); err != nil {
		return nil, Result{State: Transient, Code: "smtp_write"}
	}
	return data, Result{}
}

func smtpFailure(err error, code string, submitted bool) Result {
	var response *textproto.Error
	if errors.As(err, &response) {
		if response.Code/100 == 4 {
			return Result{State: Transient, Code: code, SMTPCode: response.Code}
		}
		if response.Code/100 == 5 {
			return Result{State: Rejected, Code: code, SMTPCode: response.Code}
		}
	}
	if submitted {
		return Result{State: Unknown, Code: code}
	}
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return Result{State: Transient, Code: "tls_certificate"}
	}
	return Result{State: Transient, Code: code}
}
