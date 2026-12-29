package outboundhttp

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPublicDialerChecksResolvedAddresses(t *testing.T) {
	dialer := NewPublicDialer(6 * time.Second)
	if dialer.Timeout != 6*time.Second || dialer.Control == nil {
		t.Fatal("missing timeout or socket policy")
	}
	for _, address := range []string{"127.0.0.1:587", "[::1]:443", "[::ffff:192.168.1.1]:465", "169.254.169.254:25", "unresolved.example:443"} {
		if err := dialer.Control("tcp", address, nil); !errors.Is(err, ErrBlockedDestination) {
			t.Errorf("expected to block %s", address)
		}
	}
	if err := dialer.Control("tcp", "93.184.216.34:443", nil); err != nil {
		t.Fatal(err)
	}
}

func TestPublicIPClassification(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.5",
		"::ffff:169.254.169.254",
		"10.1.2.3",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0", "0.1.2.3", "::ffff:0.1.2.3",
		"fc00::1",
		"fe80::1",
		"2001:db8::1",
		"64:ff9b::10.0.0.1",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if PublicIP(ip) {
			t.Errorf("PublicIP(%s) = true, want false", raw)
		}
	}
	allowed := []string{
		"93.184.216.34",
		"1.1.1.1",
		"2606:2800:220:1:248:1893:25c8:1946",
		"::ffff:93.184.216.34",
	}
	for _, raw := range allowed {
		ip := netip.MustParseAddr(raw)
		if !PublicIP(ip) {
			t.Errorf("PublicIP(%s) = false, want true", raw)
		}
	}
}

func TestValidatePublicURL(t *testing.T) {
	invalid := []string{
		"http://example.com/hook",
		"https://user:pass@example.com/hook",
		"https://localhost/hook",
		"https://sub.localhost/hook",
		"https://metadata.internal/hook",
		"https://127.0.0.1/hook",
		"https://[::1]/hook",
		"https://[::ffff:127.0.0.1]/hook",
		"https://169.254.169.254/latest/meta-data/",
		"https://10.0.0.1/hook",
		"ftp://example.com/hook",
	}
	for _, raw := range invalid {
		if _, err := ValidatePublicURL(raw, true); err == nil {
			t.Errorf("ValidatePublicURL(%q, true) succeeded, want error", raw)
		}
	}
	if _, err := ValidatePublicURL("https://hooks.example.com/v1/notify", true); err != nil {
		t.Fatalf("valid https URL rejected: %v", err)
	}
}

func TestPublicClientBlocksMixedDNSAndMappedIPv6AndRedirects(t *testing.T) {
	t.Run("mixed DNS containing private IP is blocked before dial", func(t *testing.T) {
		dialed := false
		client := NewPublicClientWithDialer(
			2*time.Second,
			func(_ context.Context, _ string) ([]netip.Addr, error) {
				return []netip.Addr{
					netip.MustParseAddr("93.184.216.34"),
					netip.MustParseAddr("10.0.0.8"),
				}, nil
			},
			func(_ context.Context, _, _ string) (net.Conn, error) {
				dialed = true
				return nil, errors.New("should not dial")
			},
			nil,
		)
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://mixed.example.com/secret-path?token=leaked", nil)
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrBlockedDestination) {
			t.Fatalf("got err=%v, want ErrBlockedDestination", err)
		}
		if dialed {
			t.Fatal("dialer was invoked for mixed DNS containing private IP")
		}
		if got := SanitizeError(err); got != "blocked_destination" || strings.Contains(got, "secret-path") || strings.Contains(got, "leaked") {
			t.Fatalf("SanitizeError leaked or misclassified: %q", got)
		}
	})

	t.Run("mapped IPv6 loopback is blocked", func(t *testing.T) {
		client := NewPublicClientWithDialer(
			2*time.Second,
			func(_ context.Context, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}, nil
			},
			func(_ context.Context, _, _ string) (net.Conn, error) {
				return nil, errors.New("should not dial")
			},
			nil,
		)
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://mapped.example.com/hook", nil)
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrBlockedDestination) {
			t.Fatalf("got err=%v, want ErrBlockedDestination", err)
		}
	})

	t.Run("redirects are not followed", func(t *testing.T) {
		hitTarget := false
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirect" {
				http.Redirect(w, r, "http://127.0.0.1:9999/internal", http.StatusFound)
				return
			}
			hitTarget = true
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		srvAddr := srv.Listener.Addr().String()
		client := NewPublicClientWithDialer(
			2*time.Second,
			func(_ context.Context, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			},
			func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, srvAddr)
			},
			&tls.Config{InsecureSkipVerify: true},
		)
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://hooks.example.com/redirect", nil)
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusFound {
			t.Fatalf("status = %d, want 302 (not followed)", res.StatusCode)
		}
		if hitTarget {
			t.Fatal("redirect target should not have been followed")
		}
	})
}

func TestSanitizeErrorNeverLeaksURLSecrets(t *testing.T) {
	sentinel := "super-secret-webhook-token-42"
	err := &url.Error{
		Op:  "Post",
		URL: "https://hooks.example.com/services/" + sentinel + "?api_key=" + sentinel,
		Err: errors.New("dial tcp 93.184.216.34:443: connect: connection refused"),
	}
	got := SanitizeError(err)
	if got != "connection_refused" || strings.Contains(got, sentinel) {
		t.Fatalf("SanitizeError = %q, want connection_refused without sentinel", got)
	}
}
