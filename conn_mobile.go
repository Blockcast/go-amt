//go:build android || ios

package amt

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/ipv4"
)

var _ net.PacketConn = (*MulticastConn)(nil)

// MulticastConn is the mobile implementation used by gomobile builds. It
// delegates to ManagedConn so native multicast and AMT relay fallback share the
// same code path on Android and iOS.
type MulticastConn struct {
	RelayAddr net.UDPAddr
	SrcAddr   netip.Addr
	GroupAddr netip.Addr
	GroupPort uint16
	TTL       int
	IFace     *net.Interface
	// Timeout is deprecated. It seeds ProbeWindow and RelayHandshakeTimeout when
	// either explicit field is unset.
	Timeout               time.Duration
	ProbeWindow           time.Duration
	RelayHandshakeTimeout time.Duration
	Timestamp             bool
	RcvBufBytes           int
	SndBufBytes           int
	// SilenceLimit and SilenceAnswer mirror the cgo build (see Gateway).
	SilenceLimit  time.Duration
	SilenceAnswer time.Duration
	// Mode mirrors the cgo build's field so callers can set it under any build
	// configuration without tag-specific code. It is forwarded to ManagedConn
	// below, which is where this build makes the native-vs-tunnel decision.
	Mode AMTMode
	// EnableDRIAD enables RFC 8777 relay discovery when no usable same-family
	// RelayAddr is configured.
	EnableDRIAD bool
	// DNSServers, when set, sends DRIAD over plain DNS to these servers instead
	// of the default validating DoH resolvers (see DRIADConfig.DNSServers).
	// Leave it empty on devices. A platform resolver that does not validate
	// DNSSEC makes DRIAD fail closed; one that passes the AD bit through, or
	// anyone on the path to it, can make DRIAD accept a forged relay. Do not
	// fill it with resolvers meant only for reachability. Forwarded to
	// ManagedConn.
	DNSServers []string
	// DoHServers overrides the validating DNS-over-HTTPS resolvers DRIAD
	// queries; empty means the built-in list (see DRIADConfig.DoHServers).
	// The platform resolves their host names, so an Android build needs cgo,
	// as gomobile builds have: Go's own resolver cannot resolve names on
	// Android (golang/go#10714). Forwarded to ManagedConn.
	DoHServers []string
	// Filter mirrors the cgo build's field. ManagedConn cannot apply it, so
	// Open rejects a non-empty Filter rather than deliver the whole flow.
	Filter []bpf.RawInstruction

	managed *ManagedConn
}

func (mc *MulticastConn) Open() error {
	if len(mc.Filter) > 0 {
		return fmt.Errorf("Filter is not supported on android/ios: ManagedConn cannot apply it")
	}
	managed := mc.newManagedConn()
	if err := managed.Open(); err != nil {
		return err
	}
	mc.managed = managed
	return nil
}

func (mc *MulticastConn) IsUsingTunnel() bool {
	if mc.managed == nil {
		return false
	}
	return mc.managed.IsUsingTunnel()
}

// MoveToTunnel moves an open native connection to an AMT tunnel without closing
// it. See ManagedConn.MoveToTunnel; timeout is the caller's first-data window.
func (mc *MulticastConn) MoveToTunnel(timeout time.Duration) error {
	managed, err := mc.managedConn()
	if err != nil {
		return err
	}
	return managed.MoveToTunnel(timeout)
}

func (mc *MulticastConn) managedConn() (*ManagedConn, error) {
	if mc.managed == nil {
		return nil, fmt.Errorf("multicast connection is not open")
	}
	return mc.managed, nil
}

func (mc *MulticastConn) ReadFrom(p []byte) (int, net.Addr, error) {
	managed, err := mc.managedConn()
	if err != nil {
		return 0, nil, err
	}
	return managed.ReadFrom(p)
}

func (mc *MulticastConn) ReadFromWithControlMessage(buf []byte) (int, *ipv4.ControlMessage, net.Addr, error) {
	managed, err := mc.managedConn()
	if err != nil {
		return 0, nil, nil, err
	}
	return managed.ReadFromWithControlMessage(buf)
}

func (mc *MulticastConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	managed, err := mc.managedConn()
	if err != nil {
		return 0, err
	}
	return managed.ReadBatch(ms, flags)
}

func (mc *MulticastConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	managed, err := mc.managedConn()
	if err != nil {
		return 0, err
	}
	return managed.WriteTo(p, addr)
}

func (mc *MulticastConn) WriteToWithControlMessage(b []byte, cm *ipv4.ControlMessage, dst net.Addr) (int, error) {
	managed, err := mc.managedConn()
	if err != nil {
		return 0, err
	}
	return managed.WriteToWithControlMessage(b, cm, dst)
}

func (mc *MulticastConn) WriteBatch(msg []ipv4.Message, flags int) (int, error) {
	managed, err := mc.managedConn()
	if err != nil {
		return 0, err
	}
	return managed.WriteBatch(msg, flags)
}

// WriteSegments is not offered on mobile: ManagedConn exposes no socket to set
// UDP_SEGMENT on, and iOS is not Linux in any case. Callers fall back on
// ErrSegmentsUnsupported.
func (mc *MulticastConn) WriteSegments(b []byte, segmentSize int, cm *ipv4.ControlMessage, dst net.Addr) (int, error) {
	return 0, fmt.Errorf("%w: managed mobile connection", ErrSegmentsUnsupported)
}

// EnableGRO is not offered on mobile, for the same reason WriteSegments is
// not: ManagedConn exposes no socket to set the option on, and iOS is not Linux
// in any case. Callers read datagram-per-slot on ErrGROUnsupported.
func (mc *MulticastConn) EnableGRO() error {
	return fmt.Errorf("%w: managed mobile connection", ErrGROUnsupported)
}

// SetMulticastLoopback is not offered on mobile: ManagedConn exposes no socket
// to set the option on, as for EnableGRO.
func (mc *MulticastConn) SetMulticastLoopback(on bool) error {
	return fmt.Errorf("amt: multicast loopback is not settable on a managed mobile connection")
}

func (mc *MulticastConn) Close() error {
	if mc.managed == nil {
		return nil
	}
	return mc.managed.Close()
}

func (mc *MulticastConn) LocalAddr() net.Addr {
	if mc.managed == nil {
		return nil
	}
	return mc.managed.LocalAddr()
}

func (mc *MulticastConn) SetDeadline(t time.Time) error {
	managed, err := mc.managedConn()
	if err != nil {
		return err
	}
	return managed.SetDeadline(t)
}

func (mc *MulticastConn) SetReadDeadline(t time.Time) error {
	managed, err := mc.managedConn()
	if err != nil {
		return err
	}
	return managed.SetReadDeadline(t)
}

func (mc *MulticastConn) SetWriteDeadline(t time.Time) error {
	managed, err := mc.managedConn()
	if err != nil {
		return err
	}
	return managed.SetWriteDeadline(t)
}
