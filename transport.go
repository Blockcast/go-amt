package amt

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	m "github.com/blockcast/go-amt/messages"
)

// Transport abstracts the underlying network transport for AMT relay communication.
// UDPTransport is the primary implementation for all platforms.
type Transport interface {
	// Open initializes the transport connection. It must return once ctx is done:
	// RelayManager calls it under a lock that Subscribe, Stats and Close wait for,
	// and Close cancels ctx first.
	Open(ctx context.Context) error

	// Close shuts down the transport
	Close() error

	// Send sends data to the relay
	Send(data []byte) error

	// Receive reads data from the relay with optional deadline
	// Returns the data, source address (a *net.UDPAddr, or nil if not known), and
	// any error. RelayManager ignores data from an address that is not the
	// relay's. It cannot compare an address of another type; see fromRelay.
	Receive(buf []byte) (n int, addr net.Addr, err error)

	// SetReadDeadline sets the deadline for receive operations
	SetReadDeadline(t time.Time) error

	// LocalAddr returns the local address if applicable
	LocalAddr() net.Addr

	// RelayAddr returns the relay address currently being sent to. Before an
	// advertisement is adopted this is the configured (discovery) address.
	RelayAddr() net.Addr

	// AdoptAdvertisedRelay points subsequent sends at the relay named in a
	// Relay Advertisement, when it names one this transport can plausibly
	// reach. Takes the raw advertisement, already validated by the protocol.
	// A no-op when the advertisement is unusable; see advertisedRelayDest.
	AdoptAdvertisedRelay(data []byte)

	// SupportsTimestamp returns true if the transport supports packet timestamps
	SupportsTimestamp() bool

	// Type returns the transport type for logging/debugging
	Type() TransportType
}

// TransportType identifies the transport implementation
type TransportType string

const (
	TransportTypeUDP TransportType = "udp"
)

// TransportConfig contains configuration for UDP transport
type TransportConfig struct {
	// RelayAddr is the AMT relay address
	RelayAddr net.UDPAddr

	// Timeout bounds the AMT relay handshake, retransmissions included. Zero
	// selects the default, 10 s. ManagedConn sets it from
	// RelayHandshakeTimeout.
	Timeout time.Duration

	// EnableTimestamp enables packet timestamping (if supported)
	EnableTimestamp bool

	// MTU is the maximum transmission unit
	MTU int

	// RcvBufBytes and SndBufBytes, if > 0, are applied to the relay UDP socket
	// via applyForcedBuffers (SO_RCVBUFFORCE/SO_SNDBUFFORCE on Linux,
	// SO_RCVBUF/SO_SNDBUF on Darwin); see MulticastConn / Gateway for semantics.
	RcvBufBytes int
	SndBufBytes int
}

// outerIPv6 reports whether the tunnel's outer transport is IPv6: the relay is
// an IPv6 address. A relay serves its IPv6 groups only through its IPv6 tunnel
// device, so a gateway that joins one reaches the relay over IPv6. An unset
// relay keeps the IPv4 socket every transport opened before.
func (cfg TransportConfig) outerIPv6() bool {
	return len(cfg.RelayAddr.IP) == net.IPv6len && cfg.RelayAddr.IP.To4() == nil
}

// DefaultTransportConfig returns a config with sensible defaults
func DefaultTransportConfig(relayAddr net.UDPAddr) TransportConfig {
	return TransportConfig{
		RelayAddr:       relayAddr,
		Timeout:         10 * time.Second,
		EnableTimestamp: true,
		MTU:             1500,
	}
}

// transportRegistry holds registered transport factories
var transportRegistry = make(map[TransportType]func(TransportConfig) (Transport, error))

// RegisterTransport registers a transport factory
func RegisterTransport(typ TransportType, factory func(TransportConfig) (Transport, error)) {
	transportRegistry[typ] = factory
}

// NewTransport creates a transport of the specified type
func NewTransport(typ TransportType, cfg TransportConfig) (Transport, error) {
	factory, ok := transportRegistry[typ]
	if !ok {
		return nil, &TransportError{
			Type:    typ,
			Message: "transport type not registered",
		}
	}
	return factory(cfg)
}

// TransportError represents a transport-level error
type TransportError struct {
	Type    TransportType
	Message string
	Cause   error
}

func (e *TransportError) Error() string {
	if e.Cause != nil {
		return string(e.Type) + ": " + e.Message + ": " + e.Cause.Error()
	}
	return string(e.Type) + ": " + e.Message
}

func (e *TransportError) Unwrap() error {
	return e.Cause
}

// advertisedRelayDest returns the unicast relay address carried by a Relay
// Advertisement, or nil when the advertisement does not name one we could
// plausibly send to. RFC 7450 section 5.1.2.4: the advertisement names the
// relay that actually answered, and the Request and everything after it go
// there. discovered is the address the Discovery was sent to, which in an
// anycast deployment is not that relay.
//
// The address arrives off the wire, so it is adopted only when it survives
// three plausibility tests. Each of the rejected shapes would black-hole every
// message after the Discovery, and the discovery address is at least known to
// work:
//
//   - absent or unspecified;
//   - a different address family from the one we reached the relay on. Our
//     socket is opened in the discovery address's family, so an advertisement
//     in the other one is unsendable however routable it looks;
//   - private or link-local from a relay we reached at a global address -- a
//     relay behind NAT advertising its inside address.
//
// nil is also returned when the advertisement merely repeats the discovery
// address. nil always means that this advertisement names no other destination.
//
// Shared by Gateway and UDPTransport: both learn their relay the same way, and
// an advertisement one of them would refuse is not one the other should take.
func advertisedRelayDest(data []byte, discovered *net.UDPAddr) *net.UDPAddr {
	var adv m.RelayAdvertisementMessage
	if err := adv.UnmarshalBinary(data); err != nil {
		return nil
	}
	if discovered == nil || len(adv.RelayAddr) == 0 || adv.RelayAddr.IsUnspecified() {
		return nil
	}
	if (adv.RelayAddr.To4() != nil) != (discovered.IP.To4() != nil) {
		slog.Warn("amt: ignoring advertised relay address from another family",
			"advertised", adv.RelayAddr.String(), "discovery", discovered.String())
		return nil
	}
	if !routableBeyondSite(adv.RelayAddr) && routableBeyondSite(discovered.IP) {
		slog.Warn("amt: ignoring unroutable advertised relay address",
			"advertised", adv.RelayAddr.String(), "discovery", discovered.String())
		return nil
	}
	if adv.RelayAddr.Equal(discovered.IP) {
		return nil
	}
	slog.Debug("amt: using advertised relay address",
		"advertised", adv.RelayAddr.String(), "discovery", discovered.String())
	return &net.UDPAddr{IP: adv.RelayAddr, Port: discovered.Port, Zone: discovered.Zone}
}

// fromRelay reports whether msg may have come from the relay, which answers from
// one of relays. RFC 7450 has a gateway ignore a Membership Query (section
// 5.2.3.5.4) and a Multicast Data message (section 5.2.3.3) from any other
// address or port than the one it sends Requests and Updates to. A real relay
// can be seen at two more:
//
//   - the address its Advertisement named, when advertisedRelayDest refused to
//     send there: the Linux relay sends everything from it;
//   - the address the Discovery went to, after another was adopted: a load
//     balancer on the way, or in the gateway's own kernel, can rewrite the source
//     to it.
//
// A Relay Advertisement always passes, and its nonce decides. Section 5.2.3.4.4
// also wants it from the address the Discovery went to, but over IPv4 the Linux
// relay sends it from the address it names, which under anycast is another one.
//
// A sender that is nil, has no address or is not a *net.UDPAddr is not known, and
// matches, as every sender does when no relay address is known. The senders
// 0.0.0.0 and :: never match: a kernel does deliver datagrams from them, from
// 0.0.0.0 when they are sent to 255.255.255.255. Zones are not compared: one side
// may name the interface where the other numbers it, or have none.
func fromRelay(msg []byte, from net.Addr, relays ...net.Addr) bool {
	if len(msg) > 0 && msg[0] == byte(m.RelayAdvertisementType) {
		return true
	}
	if u, ok := from.(*net.UDPAddr); ok && u != nil && u.IP.IsUnspecified() {
		return false
	}
	f, known := knownUDPAddr(from), false
	if f == nil {
		return true
	}
	for _, relay := range relays {
		if r := knownUDPAddr(relay); r != nil {
			if f.Port == r.Port && f.IP.Equal(r.IP) {
				return true
			}
			known = true
		}
	}
	return !known
}

// senderDrops counts the messages a connection dropped for their sender, see
// fromRelay, and keeps the last such sender. They are counted and not logged one
// by one: anyone can send them.
type senderDrops struct {
	count atomic.Uint64
	last  atomic.Pointer[net.UDPAddr]
}

// fromRelay is fromRelay, counting what it refuses.
func (d *senderDrops) fromRelay(msg []byte, from net.Addr, relays ...net.Addr) bool {
	if fromRelay(msg, from, relays...) {
		return true
	}
	// Nothing but a *net.UDPAddr is refused. Copied: a Transport may reuse it.
	d.last.Store(net.UDPAddrFromAddrPort(from.(*net.UDPAddr).AddrPort()))
	d.count.Add(1)
	return false
}

// since returns how many were dropped since the count was before, and the last
// sender, nil when there is none.
func (d *senderDrops) since(before uint64) (uint64, *net.UDPAddr) {
	n := d.count.Load() - before
	if n == 0 {
		return 0, nil
	}
	return n, d.last.Load()
}

// explain adds to a handshake's err what was dropped since the count was before:
// a path that rewrites the relay's address or port otherwise ends in a bare
// timeout.
func (d *senderDrops) explain(err error, before uint64) error {
	n, from := d.since(before)
	if n == 0 {
		return err
	}
	return fmt.Errorf("%w (dropped %d messages not from the relay's address and port, one from %v)", err, n, from)
}

// namedRelay returns the address in a Relay Advertisement as it is, with the
// port of discovered, the address the Discovery went to.
func namedRelay(data []byte, discovered net.Addr) *net.UDPAddr {
	var adv m.RelayAdvertisementMessage
	d := knownUDPAddr(discovered)
	if d == nil || adv.UnmarshalBinary(data) != nil {
		return nil
	}
	return &net.UDPAddr{IP: adv.RelayAddr, Port: d.Port}
}

func knownUDPAddr(a net.Addr) *net.UDPAddr {
	if u, ok := a.(*net.UDPAddr); ok && u != nil && len(u.IP) > 0 && !u.IP.IsUnspecified() {
		return u
	}
	return nil
}

func routableBeyondSite(ip net.IP) bool {
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified()
}
