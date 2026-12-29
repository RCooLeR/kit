package s3

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// Somebody with the right to it types the address of a storage, and the server goes there. That must not become a way to
// look around in places which only the server reaches. So the addresses are looked at when a connection is made, after the
// name was resolved: a name that points elsewhere the second time does not get around it.

// ErrAddressRefused means that a storage is at an address to which the server does not go.
var ErrAddressRefused = errors.New("the server does not connect to this address")

var (
	// Machines in a cloud find passwords and keys of theirs under such an address.
	metadataAddresses = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"),
		netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("168.63.129.16")}
	// sharedNetwork is what providers, and networks such as Tailscale, use between their own machines.
	sharedNetwork = netip.MustParsePrefix("100.64.0.0/10")
	// thisNetwork is 0.0.0.0/8 ("this host on this network"), which some stacks route to loopback.
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
)

// checkAddress refuses addresses where no storage is. Machines in a private network are fine, because a storage of one's own
// often is on one. Without TLS they are the only ones: whatever is sent can be read on the way.
func checkAddress(address netip.Addr, encrypted bool) error {
	address = address.Unmap()
	switch {
	case !address.IsValid(), address.IsUnspecified(), thisNetwork.Contains(address),
		address.IsMulticast(), address.IsLinkLocalUnicast(), address == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return ErrAddressRefused
	}
	for _, metadata := range metadataAddresses {
		if address == metadata {
			return ErrAddressRefused
		}
	}
	if near := address.IsLoopback() || address.IsPrivate() || sharedNetwork.Contains(address); !encrypted && !near {
		return ErrAddressRefused
	}
	return nil
}

// newTransport returns a transport that goes nowhere else than checkAddress allows. It uses no proxy: that would choose the
// address in its place.
func newTransport(encrypted bool, patience time.Duration) *http.Transport {
	dialer := &net.Dialer{Timeout: patience, KeepAlive: 30 * time.Second,
		ControlContext: func(_ context.Context, _, target string, _ syscall.RawConn) error {
			address, err := netip.ParseAddrPort(target)
			if err != nil {
				return fmt.Errorf("%w: %q", ErrAddressRefused, target)
			}
			return checkAddress(address.Addr(), encrypted)
		}}
	return &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: patience, ResponseHeaderTimeout: patience,
		IdleConnTimeout: time.Minute, MaxIdleConnsPerHost: 2,
		// Files come as they are stored.
		DisableCompression: true}
}
