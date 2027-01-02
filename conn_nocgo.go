//go:build ((!cgo || purego) && !android && !ios) || js || wasm

package amt

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/ipv4"
)

// MulticastConn is a stub for non-CGO builds.
// The real implementation requires CGO for raw multicast socket operations.
// This stub allows packages that reference the type to compile without CGO,
// but all methods return errors indicating CGO is required.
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
	// configuration without tag-specific code.
	Mode AMTMode
	// EnableDRIAD enables RFC 8777 relay discovery when RelayAddr is empty.
	EnableDRIAD bool
	// DNSServers and DoHServers mirror the native/mobile connection fields for
	// build parity.
	DNSServers []string
	DoHServers []string
	// Filter mirrors the cgo build's field; this build's Open always fails.
	Filter []bpf.RawInstruction
}

var errNoCGO = fmt.Errorf("multicast connections require CGO; rebuild with CGO_ENABLED=1")

func (mc *MulticastConn) Open() error                        { return errNoCGO }
func (mc *MulticastConn) IsUsingTunnel() bool                { return false }
func (mc *MulticastConn) Close() error                       { return nil }
func (mc *MulticastConn) LocalAddr() net.Addr                { return nil }
func (mc *MulticastConn) SetDeadline(t time.Time) error      { return errNoCGO }
func (mc *MulticastConn) SetReadDeadline(t time.Time) error  { return errNoCGO }
func (mc *MulticastConn) SetWriteDeadline(t time.Time) error { return errNoCGO }

func (mc *MulticastConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return 0, nil, errNoCGO
}

func (mc *MulticastConn) ReadFromWithControlMessage(buf []byte) (int, *ipv4.ControlMessage, net.Addr, error) {
	return 0, nil, nil, errNoCGO
}

func (mc *MulticastConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	return 0, errNoCGO
}

func (mc *MulticastConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return 0, errNoCGO
}

func (mc *MulticastConn) WriteToWithControlMessage(b []byte, cm *ipv4.ControlMessage, dst net.Addr) (int, error) {
	return 0, errNoCGO
}

func (mc *MulticastConn) WriteBatch(msg []ipv4.Message, i int) (int, error) {
	return 0, errNoCGO
}

func (mc *MulticastConn) EnableGRO() error {
	// Wrapped for the same reason WriteSegments below is: ErrGROUnsupported is
	// how a caller detects "no segment coalescing here" and keeps reading one
	// datagram per slot. A bare errNoCGO would make errors.Is report false and
	// the caller surface a hard error instead.
	return fmt.Errorf("%w: %v", ErrGROUnsupported, errNoCGO)
}

func (mc *MulticastConn) SetMulticastLoopback(on bool) error { return errNoCGO }

func (mc *MulticastConn) WriteSegments(b []byte, segmentSize int, cm *ipv4.ControlMessage, dst net.Addr) (int, error) {
	// Wrapped, unlike the other stubs in this file: WriteSegments publishes
	// ErrSegmentsUnsupported as the way a caller detects "no segmented write
	// here" and selects WriteBatch or per-datagram WriteTo. A bare errNoCGO
	// would make errors.Is report false and the caller surface a hard error
	// instead of falling back. conn_mobile.go and gso_other.go wrap it for the
	// same reason.
	return 0, fmt.Errorf("%w: %v", ErrSegmentsUnsupported, errNoCGO)
}
