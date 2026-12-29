// Package outboundhttp restricts outbound HTTP connections to public addresses.
package outboundhttp

import (
	"context"
	"crypto/tls"
	"errors"

	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// ErrBlockedDestination reports an attempt to connect to a non-public address.
var ErrBlockedDestination = errors.New("destination is not a public address")

// ErrRedirectBlocked reports a refused HTTP redirect on an outbound request.
var ErrRedirectBlocked = errors.New("outbound redirects are disabled")

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("::/96"),
}

// PublicIP reports whether ip is a globally routable public unicast address.
// IPv4-mapped IPv6 addresses are unmapped before classification.
func PublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// ValidatePublicURL validates an outbound target URL before storing or dialing.
// When requireHTTPS is true, only https URLs are accepted. Userinfo, empty
// hosts, local hostnames, and non-public IP literals are rejected.
func ValidatePublicURL(raw string, requireHTTPS bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if requireHTTPS {
		if u.Scheme != "https" {
			return nil, errors.New("target URL must use https")
		}
	} else if u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("target URL must use http or https")
	}
	if u.User != nil {
		return nil, errors.New("target URL must not contain credentials")
	}
	if err := ValidatePublicHost(u.Hostname()); err != nil {
		return nil, err
	}
	return u, nil
}

// ValidatePublicHost screens literal hosts. Use NewPublicDialer for DNS results.
func ValidatePublicHost(host string) error {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return errors.New("target URL must specify a host")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return ErrBlockedDestination
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !PublicIP(ip) {
			return ErrBlockedDestination
		}
	}
	return nil
}

// NewPublicDialer checks the actual destination of each socket before connecting.
func NewPublicDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || !PublicIP(ip) {
				return ErrBlockedDestination
			}
			return nil
		},
	}
}

// NewPublicClient returns an http.Client that connects only to globally
// routable public IP addresses verified at dial time, with no proxy and no
// automatic redirect following.
func NewPublicClient(timeout time.Duration) *http.Client {
	dialer := NewPublicDialer(5 * time.Second)
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true,
		MaxIdleConns:           100,
		IdleConnTimeout:        90 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewPublicClientWithDialer constructs a public-only HTTP client using an
// injectable resolver and dialer (intended for deterministic SSRF testing).
// Every resolved IP is validated with PublicIP; if any resolved address is
// non-public, the connection is refused before dialing.
func NewPublicClientWithDialer(
	timeout time.Duration,
	lookup func(ctx context.Context, host string) ([]netip.Addr, error),
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
	tlsConfig *tls.Config,
) *http.Client {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var addrs []netip.Addr
			if ip, err := netip.ParseAddr(host); err == nil {
				addrs = []netip.Addr{ip}
			} else {
				addrs, err = lookup(ctx, host)
				if err != nil {
					return nil, err
				}
			}
			if len(addrs) == 0 {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			for _, ip := range addrs {
				if !PublicIP(ip) {
					return nil, ErrBlockedDestination
				}
			}
			return dial(ctx, network, net.JoinHostPort(addrs[0].Unmap().String(), port))
		},
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true,
		MaxIdleConns:           100,
		IdleConnTimeout:        90 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// SanitizeError maps an outbound HTTP error to a bounded, non-sensitive error
// class without exposing target URLs, query parameters, paths, or credentials.
func SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrBlockedDestination) {
		return "blocked_destination"
	}
	if errors.Is(err, ErrRedirectBlocked) {
		return "redirect_blocked"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns_error"
	}
	var certErr tls.RecordHeaderError
	if errors.As(err, &certErr) {
		return "tls_error"
	}
	// Strip *url.Error wrapper before inspecting generic TLS or dial classes.
	var urlErr *url.Error
	inner := err
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		inner = urlErr.Err
	}
	msg := strings.ToLower(inner.Error())
	switch {
	case strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "certificate"):
		return "tls_error"
	case strings.Contains(msg, "connection refused"):
		return "connection_refused"
	case strings.Contains(msg, "no route") || strings.Contains(msg, "network is unreachable"):
		return "network_unreachable"
	case strings.Contains(msg, "eof"):
		return "connection_closed"
	default:
		return "network_error"
	}
}
