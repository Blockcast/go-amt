//go:build (linux || darwin) && !ios && !android && cgo && !purego

package amt

import (
	"errors"
	"fmt"
	m "github.com/blockcast/go-amt/messages"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/net/bpf"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"net"
	"net/netip"
	"sync"
	"time"
)

var _ net.PacketConn = (*MulticastConn)(nil)

// openManagedConn is a narrow seam for the IPv6 fallback opener. The real
// implementation is the method call below; keeping the call replaceable lets
// tests drive a relay-open failure without depending on DNS or a live relay.
var openManagedConn = func(mc *ManagedConn) error { return mc.Open() }

// nativeConn and probeNativeTraffic live in probe.go, which carries no build
// tags so ManagedConn can share them; see the note there.

// listenMulticastUDP4, the seam the v4 group join below goes through, lives in
// listen_seam.go. It is tagged `linux || darwin` rather than declared here so
// ManagedConn's native path — a different tag set, no cgo — reaches the same
// seam instead of calling ListenMulticastUDP4 directly; see the note there.

type MulticastConn struct {
	RelayAddr net.UDPAddr
	SrcAddr   netip.Addr
	GroupAddr netip.Addr
	GroupPort uint16
	TTL       int
	IFace     *net.Interface
	// Timeout is deprecated. It seeds ProbeWindow and RelayHandshakeTimeout when
	// either explicit field is unset.
	Timeout time.Duration
	// ProbeWindow controls how long native multicast is probed before fallback.
	ProbeWindow time.Duration
	// RelayHandshakeTimeout bounds the AMT relay handshake.
	RelayHandshakeTimeout time.Duration
	Timestamp             bool

	// RcvBufBytes, if > 0, requests this size on the underlying UDP socket via
	// SetForcedReceiveBuffer (SO_RCVBUFFORCE on Linux, SO_RCVBUF on Darwin).
	// SO_RCVBUFFORCE requires CAP_NET_ADMIN; on EPERM it falls back to
	// SO_RCVBUF, which is capped at 2*net.core.rmem_max.
	RcvBufBytes int
	// SndBufBytes is the send-side counterpart of RcvBufBytes.
	SndBufBytes int

	// SilenceLimit and SilenceAnswer time the probe of a live flow that goes quiet;
	// see Gateway. Zero uses the 2s/3s defaults, a negative SilenceLimit turns it off
	// (a source that pauses for longer than 2s would otherwise get a Request).
	// The values are per relay: the first connection to a relay sets them.
	SilenceLimit  time.Duration
	SilenceAnswer time.Duration

	// Mode selects native-vs-tunnel. The zero value (AMTModeAuto) keeps the
	// historical inference, where a configured RelayAddr makes the native join
	// provisional. Set it explicitly to stop a relay address that was inherited
	// by configuration clone from deciding the delivery path (BLO-28640).
	Mode AMTMode

	// EnableDRIAD enables RFC 8777 relay discovery on the managed/mobile path
	// when no usable same-family RelayAddr is configured.
	EnableDRIAD bool
	// DNSServers, when set, sends DRIAD on the managed/mobile path over plain
	// DNS to these servers instead of the default validating DoH resolvers
	// (see DRIADConfig.DNSServers: a plain DNS answer, AD bit included, can be
	// forged on the path). Do not fill it with resolvers meant only for
	// reachability. Accepted on all builds for config parity.
	DNSServers []string
	// DoHServers overrides the validating DNS-over-HTTPS resolvers DRIAD
	// queries on the managed/mobile path; empty means the built-in list (see
	// DRIADConfig.DoHServers). Accepted on all builds for config parity.
	DoHServers []string

	// Filter, if non-empty, is attached to the native socket with
	// SO_ATTACH_FILTER before the group join, so it governs every datagram the
	// socket sees, including the one the native probe waits for. A filter that
	// drops all traffic for the probe window therefore reads as "native not
	// deliverable"; callers sharding one group across several sockets should
	// set Mode to AMTModeNative on the shards that may see nothing. The AMT
	// tunnel reads one unicast socket and cannot apply it, so Open rejects a
	// Filter whenever the plan could fall back to the tunnel (BLO-40191).
	Filter []bpf.RawInstruction

	conn4 *ipv4.PacketConn
	conn6 *ipv6.PacketConn
	amtGw *Gateway
	// managed is used only for the IPv6 AMT fallback. The cgo Gateway above is
	// intentionally IPv4-only; ManagedConn already carries the dual-stack
	// RelayManager path, including MLDv2 membership updates and IPv6 inner
	// decapsulation. It is published under pathMu because openTunnel installs it
	// after Open has returned.
	managed *ManagedConn

	pathMu         sync.RWMutex
	conn6CloseOnce sync.Once
	activeTunnel   bool
	wantTunnel     bool
	tunnelErr      error
	v6Fallback     bool
	closed         bool
	tunnelReady    chan struct{}
	tunnelStart    chan struct{}
	tunnelDecision chan struct{}
	tunnelDecided  bool

	// pending holds the datagram a successful probe consumed, so the first read
	// after Open returns it instead of the caller waiting a whole signalling
	// interval for the next one. Drained by ReadFromWithControlMessage and
	// ReadBatch; see pendingPacket in probe.go.
	pending pendingStore
}

// activeConn returns the version-agnostic view of whichever native PacketConn
// is currently open (v4 or v6), or nil when neither is set (e.g. AMT tunnel).
func (mc *MulticastConn) activeConn() nativeConn {
	if mc.conn4 != nil {
		return mc.conn4
	}
	if mc.conn6 != nil {
		return mc.conn6
	}
	return nil
}

func (mc *MulticastConn) Open() error {
	if mc.EnableDRIAD && len(mc.RelayAddr.IP) == 0 {
		return fmt.Errorf("EnableDRIAD is only supported by the managed mobile path")
	}
	prog := mc.Filter
	addr := netip.AddrPortFrom(mc.GroupAddr, mc.GroupPort)
	dstAddr := net.UDPAddrFromAddrPort(addr)
	probeWindow, _ := resolveTimeouts(mc.Timeout, mc.ProbeWindow, mc.RelayHandshakeTimeout)
	relayConfigured := relayMatchesGroup(mc.RelayAddr, mc.GroupAddr)
	if len(prog) > 0 && planProbe(mc.Mode, relayConfigured, probeWindow).TunnelOnFailure {
		return errFilterNeedsNative
	}

	if mc.GroupAddr.Is6() {
		// The plan is consulted BEFORE the socket is bound. Binding first made
		// AMTModeTunnel fail closed in its own use case: a bind error returned
		// here, so mc.amtGw was never constructed on precisely the hosts where
		// an operator selects the mode. See probePlan.attemptNative.
		plan := planProbe(mc.Mode, relayConfigured, probeWindow)

		if plan.attemptNative() {
			conn, err := listenMulticastUDP6("udp6", mc.IFace, mc.SrcAddr, dstAddr, prog, mc.Timestamp, mc.TTL, ControlFlags6, mc.RcvBufBytes, mc.SndBufBytes)
			if err != nil {
				return fmt.Errorf("failed to create conn %s on %s: %w", addr.String(), mc.IFace.Name, err)
			}
			// Publish under pathMu, and only onto a conn that is still open.
			//
			// Close reads conn4/conn6/amtGw under this lock and closes whatever
			// it snapshots; IsUsingTunnel reads them under RLock; openTunnel
			// reads them under RLock in its `wantTunnel && conn4 == nil &&
			// conn6 == nil` predicate and again under Lock when it publishes
			// the gateway. Those four are the complete set of locked readers,
			// stated exhaustively because the unlocked list below is — a reader
			// who sees one enumeration will assume the other. openTunnel's
			// predicate is the reason publication ORDER matters and not just
			// mutual exclusion: it decides native-vs-tunnel by observing
			// whether these fields are still nil. amtGw was already written
			// under this lock in openTunnel; these two native assignments were
			// the only one-sided writes left, so a consumer calling Close while
			// Open was binding raced on the field itself.
			//
			// The mc.closed check closes the wider hole the lock alone leaves. A
			// Close that completes entirely between the bind above and this
			// publish snapshots conn6 as nil and so closes nothing; without the
			// check, this assignment would then hand a live bound socket to a
			// conn nobody will ever close again, leaking the fd and its group
			// membership for the process lifetime while Open still returned nil.
			// openTunnel guards the gateway publication exactly this way, so the
			// native path is no longer the odd one out.
			//
			// These fields are written ONCE, here, under the lock, and are then
			// read WITHOUT it by activeConn, ReadBatch,
			// ReadFromWithControlMessage, WriteToWithControlMessage, WriteBatch,
			// probeNativeV4, probeNativeV6 and watchNativeV4. That is safe only
			// because of write-once plus the happens-before edges from Open's
			// return and from the probe goroutine's start. All three probe/watch
			// readers sit behind that second edge: the publish above happens
			// before the `go mc.probeNative*` below, and watchNativeV4 is reached
			// only through probeNativeV4's synchronous call, so it inherits that
			// edge rather than needing one of its own. A second write — a re-bind,
			// a reconnect, a nil-out on close — would be racy against every one of
			// those readers while looking correct next to this comment.
			//
			// Bind-then-guard is deliberate, and the tests depend on the order. An
			// Open that races a Close therefore performs a real join and
			// immediately leaves: exactly the IGMP join/leave pair for a group
			// nothing here will read that the decide-then-bind ordering otherwise
			// exists to avoid. Testing mc.closed *before* binding would not close
			// the window — Close can still land during the bind — so that pair is
			// the price of closing it completely rather than narrowing it. Do not
			// "optimise" it into an early return: the deterministic guard test
			// asserts the bind seam ran exactly once and fails with "the guard was
			// reached without binding, so this test is vacuous".
			//
			// Scoped, not deferred: prepareTunnel below takes the same
			// non-reentrant lock.
			mc.pathMu.Lock()
			if mc.closed {
				mc.pathMu.Unlock()
				_ = conn.Close()
				return net.ErrClosed
			}
			mc.conn6 = conn
			mc.pathMu.Unlock()

			if plan.TunnelOnFailure {
				mc.prepareTunnel()
				go mc.openTunnel()
			}
			if plan.Probe && plan.TunnelOnFailure {
				go mc.probeNativeV6(plan.Window)
			}
			if !plan.TunnelOnFailure {
				return nil
			}
			return nil
		}

		// Native v6 was deliberately skipped because the operator asked for the
		// tunnel outright. The cgo Gateway is IPv4-only, so startTunnel selects
		// the managed dual-stack path instead.
		return mc.startTunnel()
	}

	// Same ordering as the v6 branch above: decide, then bind. An operator who
	// selected AMTModeTunnel never pays for a socket on this path, so the bind
	// can neither fail the tunnel out from under them nor emit an IGMP
	// join/leave pair for a group nothing here will read.
	plan := planProbe(mc.Mode, relayConfigured, probeWindow)

	if plan.attemptNative() {
		conn, err := listenMulticastUDP4("udp4", mc.IFace, mc.SrcAddr, dstAddr, prog, mc.Timestamp, mc.TTL, ControlFlags4, mc.RcvBufBytes, mc.SndBufBytes)
		if err != nil {
			return fmt.Errorf("failed to create conn %s on %s: %w", addr.String(), mc.IFace.Name, err)
		}
		// See the v6 branch above for the full rationale. In short: publish under
		// pathMu so the locked readers there — Close, IsUsingTunnel and
		// openTunnel's two — cannot read this field while Open writes it;
		// refuse to publish onto an already-closed conn so a Close
		// that landed during the bind cannot leak this socket; written once here
		// and read unlocked afterwards, so do not add a second write; bind before
		// testing mc.closed, deliberately, which conn_close_during_open_test.go
		// asserts. Scoped rather than deferred because prepareTunnel takes the
		// same non-reentrant lock.
		mc.pathMu.Lock()
		if mc.closed {
			mc.pathMu.Unlock()
			_ = conn.Close()
			return net.ErrClosed
		}
		mc.conn4 = conn
		mc.pathMu.Unlock()

		if plan.TunnelOnFailure {
			mc.prepareTunnel()
			go mc.openTunnel()
		}
		if plan.Probe && plan.TunnelOnFailure {
			go mc.probeNativeV4(plan.Window)
		}
		if !plan.TunnelOnFailure {
			return nil
		}
		return nil
	}
	return mc.startTunnel()
}

func (mc *MulticastConn) prepareTunnel() {
	mc.pathMu.Lock()
	mc.wantTunnel = true
	mc.tunnelErr = nil
	mc.v6Fallback = false
	// Native delivery remains the preferred path until the probe proves it
	// silent. The AMT opener may run in parallel, but it is only active after
	// arbitration selects it.
	mc.activeTunnel = false
	mc.tunnelReady = make(chan struct{})
	mc.tunnelStart = make(chan struct{})
	mc.tunnelDecision = make(chan struct{})
	mc.tunnelDecided = false
	mc.pathMu.Unlock()
}

func (mc *MulticastConn) startTunnel() error {
	mc.prepareTunnel()
	mc.releaseTunnelStart()
	return mc.openTunnel()
}

func (mc *MulticastConn) probeNativeV4(window time.Duration) {
	var cm *ipv4.ControlMessage
	var src net.Addr
	pkt, native, err := probeNativeTraffic(mc.conn4, window, mc.IFace.MTU, func(b []byte) (int, error) {
		n, c, s, err := mc.conn4.ReadFrom(b)
		cm, src = c, s
		return n, err
	})
	if err != nil {
		mc.setActiveTunnel(true)
		mc.releaseTunnelStart()
		return
	}
	if mc.isClosed() {
		return
	}
	if native {
		mc.pending.put(&pendingPacket{buf: pkt, cm: cm, src: src})
		mc.setActiveTunnel(false)
		mc.releaseTunnelStart()
		return
	}
	mc.pathMu.Lock()
	mc.wantTunnel = true
	mc.activeTunnel = true
	mc.pathMu.Unlock()
	mc.releaseTunnelStart()
	mc.watchNativeV4()
}

func (mc *MulticastConn) probeNativeV6(window time.Duration) {
	var src net.Addr
	pkt, native, err := probeNativeTraffic(mc.conn6, window, mc.IFace.MTU, func(b []byte) (int, error) {
		n, _, s, err := mc.conn6.ReadFrom(b)
		src = s
		return n, err
	})
	if err != nil {
		mc.setActiveTunnel(true)
		mc.releaseTunnelStart()
		return
	}
	if mc.isClosed() {
		return
	}
	if native {
		mc.pending.put(&pendingPacket{buf: pkt, src: src})
		mc.setActiveTunnel(false)
		mc.releaseTunnelStart()
		return
	}
	mc.pathMu.Lock()
	mc.wantTunnel = true
	mc.activeTunnel = true
	mc.pathMu.Unlock()
	mc.releaseTunnelStart()
}

func (mc *MulticastConn) releaseTunnelStart() {
	mc.pathMu.Lock()
	if !mc.tunnelDecided {
		mc.tunnelDecided = true
		if mc.tunnelDecision != nil {
			close(mc.tunnelDecision)
		}
	}
	if mc.tunnelStart != nil {
		close(mc.tunnelStart)
		mc.tunnelStart = nil
	}
	mc.pathMu.Unlock()
}

func (mc *MulticastConn) watchNativeV4() {
	buf := make([]byte, mc.IFace.MTU)
	for !mc.isClosed() && mc.IsUsingTunnel() {
		n, cm, src, err := mc.conn4.ReadFrom(buf)
		if err != nil {
			return
		}
		mc.pending.put(&pendingPacket{buf: append([]byte(nil), buf[:n]...), cm: cm, src: src})
		mc.setActiveTunnel(false)
		return
	}
}

func (mc *MulticastConn) openTunnel() (err error) {
	_, relayHandshakeTimeout := resolveTimeouts(mc.Timeout, mc.ProbeWindow, mc.RelayHandshakeTimeout)
	mc.pathMu.RLock()
	decision := mc.tunnelDecision
	mc.pathMu.RUnlock()
	if decision != nil {
		<-decision
		mc.pathMu.RLock()
		open := !mc.closed && (mc.activeTunnel || (mc.wantTunnel && mc.conn4 == nil && mc.conn6 == nil))
		mc.pathMu.RUnlock()
		if !open {
			mc.pathMu.Lock()
			if mc.tunnelReady != nil {
				close(mc.tunnelReady)
				mc.tunnelReady = nil
			}
			mc.pathMu.Unlock()
			return nil
		}
	}
	defer func() {
		mc.pathMu.Lock()
		if mc.tunnelReady != nil {
			close(mc.tunnelReady)
			mc.tunnelReady = nil
		}
		mc.pathMu.Unlock()
	}()
	if mc.GroupAddr.Is6() {
		managed := mc.newManagedConn()
		// This call is reached only after native arbitration has selected the
		// relay, or when AMTModeTunnel skipped native entirely. Re-probing here
		// would recreate the failed IPv6 join and could leave two subscriptions;
		// select the managed relay path directly.
		managed.Mode = AMTModeTunnel
		mc.pathMu.RLock()
		native := mc.conn6
		mc.pathMu.RUnlock()
		if native != nil {
			// The native probe has already released the tunnel decision before
			// this opener runs. Close that membership before sending the MLD
			// update so a fallback never leaves both paths joined.
			mc.pathMu.Lock()
			mc.v6Fallback = true
			mc.pathMu.Unlock()
			_ = mc.closeNative6(native)
		}
		if err := openManagedConn(managed); err != nil {
			mc.pathMu.Lock()
			mc.tunnelErr = err
			mc.activeTunnel = false
			mc.pathMu.Unlock()
			return err
		}
		mc.pathMu.Lock()
		if mc.closed {
			mc.pathMu.Unlock()
			_ = managed.Close()
			return net.ErrClosed
		}
		mc.managed = managed
		mc.activeTunnel = true
		mc.pathMu.Unlock()
		return nil
	}
	dstAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(mc.GroupAddr, mc.GroupPort))

	gw := &Gateway{
		RelayAddr:   &mc.RelayAddr,
		GroupAddr:   dstAddr.IP,
		MTU:         mc.IFace.MTU,
		RcvBufBytes: mc.RcvBufBytes,
		SndBufBytes: mc.SndBufBytes,
		Timeout:     gatewayOpenTimeout(relayHandshakeTimeout),

		SilenceLimit:  mc.SilenceLimit,
		SilenceAnswer: mc.SilenceAnswer,
	}
	if mc.SrcAddr.IsValid() && !mc.SrcAddr.IsUnspecified() {
		gw.SourceAddr = mc.SrcAddr.AsSlice()
	}
	if err := gw.Open(); err != nil {
		gw.abortOpen()
		return err
	}
	mc.pathMu.Lock()
	if mc.closed {
		mc.pathMu.Unlock()
		// Not abortOpen: the handshake is done, so the relay has the join.
		_ = gw.Close()
		return net.ErrClosed
	}
	mc.amtGw = gw
	// Keep a native-preferred arbitration decision intact when AMT finishes
	// opening first. AMT-only construction has no native socket, so it still
	// becomes active immediately.
	mc.activeTunnel = mc.activeTunnel || (mc.wantTunnel && mc.conn4 == nil && mc.conn6 == nil)
	mc.pathMu.Unlock()
	return nil
}

func (mc *MulticastConn) closeNative6(conn *ipv6.PacketConn) error {
	var err error
	mc.conn6CloseOnce.Do(func() {
		if conn != nil {
			err = conn.Close()
		}
	})
	return err
}

func (mc *MulticastConn) waitTunnel() *Gateway {
	for {
		mc.pathMu.RLock()
		gw, ready := mc.amtGw, mc.tunnelReady
		mc.pathMu.RUnlock()
		if gw != nil || ready == nil {
			return gw
		}
		<-ready
	}
}

func (mc *MulticastConn) waitManaged() *ManagedConn {
	for {
		mc.pathMu.RLock()
		managed, ready := mc.managed, mc.tunnelReady
		mc.pathMu.RUnlock()
		if managed != nil || ready == nil {
			return managed
		}
		<-ready
	}
}

func (mc *MulticastConn) tunnelError() error {
	mc.pathMu.RLock()
	defer mc.pathMu.RUnlock()
	return mc.tunnelErr
}

func (mc *MulticastConn) v6FallbackActive() bool {
	mc.pathMu.RLock()
	defer mc.pathMu.RUnlock()
	return mc.v6Fallback
}

func (mc *MulticastConn) isClosed() bool {
	mc.pathMu.RLock()
	defer mc.pathMu.RUnlock()
	return mc.closed
}

func (mc *MulticastConn) setActiveTunnel(active bool) {
	mc.pathMu.Lock()
	mc.activeTunnel = active
	// A native packet is authoritative for path selection. Clear the tunnel
	// intent as well so an opener racing this decision cannot reactivate AMT
	// when it publishes its gateway.
	mc.wantTunnel = active
	mc.pathMu.Unlock()
}

func (mc *MulticastConn) IsUsingTunnel() bool {
	mc.pathMu.RLock()
	defer mc.pathMu.RUnlock()
	// A gateway-backed connection with no native socket is tunnel-active even
	// when it was constructed by an older call site that did not set the path
	// flag explicitly.
	return mc.activeTunnel || (mc.managed != nil && mc.conn4 == nil && mc.conn6 == nil) ||
		(mc.amtGw != nil && mc.conn4 == nil && mc.conn6 == nil)
}
func (mc *MulticastConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	// A packet the probe consumed is owed to the caller before anything read
	// from the socket, or the stream would be delivered out of order.
	//
	// Room is checked first, and a no-room batch only ever peeks: taking the
	// packet just to put it back leaves the store empty in between, which lets a
	// concurrent reader fall through to the socket and deliver a later packet
	// ahead of this one — the reordering this check exists to prevent.
	//
	// "Room" must include a non-empty *first buffer*, not merely a non-empty
	// Buffers slice: copy into a zero-length buffer moves no bytes, so taking
	// the packet there would return (1, nil) with N=0 and an emptied store — a
	// loss reported as success, and indistinguishable from a legitimately
	// received zero-length datagram. That coupling of "did the path deliver?"
	// to "how big was the payload?" is exactly what the ([]byte, bool, error)
	// probe signature exists to make unrepresentable.
	if len(ms) == 0 || len(ms[0].Buffers) == 0 || len(ms[0].Buffers[0]) == 0 {
		if mc.pending.peek() != nil {
			// Nowhere to put it. Leave it for the next call rather than drop it.
			return 0, nil
		}
	} else if pkt := mc.pending.take(); pkt != nil {
		n := copy(ms[0].Buffers[0], pkt.buf)
		ms[0].N = n
		ms[0].Addr = pkt.src
		return 1, nil
	}
	if !mc.IsUsingTunnel() {
		if mc.conn6 != nil {
			// ipv6.Message and ipv4.Message are both aliases for socket.Message.
			n, err := mc.conn6.ReadBatch(ms, flags)
			if err == nil || mc.isClosed() {
				return n, err
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return n, err
			}
			if !mc.v6FallbackActive() {
				return n, err
			}
			if managed := mc.waitManaged(); managed != nil {
				return managed.ReadBatch(ms, flags)
			}
			if tunnelErr := mc.tunnelError(); tunnelErr != nil {
				return 0, tunnelErr
			}
			return n, err
		}
		if tunnelErr := mc.tunnelError(); tunnelErr != nil {
			return 0, tunnelErr
		}
		return mc.conn4.ReadBatch(ms, flags)
	}
	if managed := mc.waitManaged(); managed != nil {
		return managed.ReadBatch(ms, flags)
	}
	if tunnelErr := mc.tunnelError(); tunnelErr != nil {
		return 0, tunnelErr
	}
	gw := mc.waitTunnel()
	if gw == nil {
		return 0, net.ErrClosed
	}
	if err := gw.loopErr.Swap(nil); err != nil {
		return 0, err
	}
	gw.reading.Add(1)
	defer func() { gw.readExit.Store(time.Now()); gw.reading.Add(-1) }()
	N, err := gw.conn.ReadBatch(ms, flags)
	if err != nil {
		return 0, fmt.Errorf("error reading from connection: %w", err)
	}
	return mc.processAMTBatch(gw, ms, N)
}

// processAMTBatch dispatches the messages returned by an AMT socket read, and
// moves those for the caller to the front of ms in the order they arrived.
// Keeping this separate from the socket read makes the compaction invariant
// directly testable without depending on platform-specific ReadBatch batching
// behavior.
func (mc *MulticastConn) processAMTBatch(gw *Gateway, ms []ipv4.Message, N int) (int, error) {
	var kept int
	var err error
	for i := range ms[:N] {
		cur := &ms[kept]
		// After a dropped message the later ones move down. They are copied, not
		// assigned: each slot keeps its own buffers. A caller may still hold those
		// of one message when it reads into the other slots again.
		if src := &ms[i]; kept < i {
			cur.N = 0
			if src.N > 0 && len(cur.Buffers) > 0 {
				cur.N = copy(cur.Buffers[0], src.Buffers[0][:src.N])
			}
			cur.NN = copy(cur.OOB, src.OOB[:src.NN])
			cur.Flags, cur.Addr = src.Flags, src.Addr
		}
		n := cur.N
		// Drop a zero-length datagram before dispatch, and read the type from
		// the bytes actually received rather than from the buffer's stale tail.
		// This is the same guard Gateway.Open carries, for the same reason; it
		// was not mirrored here when the [:n] slicing below was introduced.
		//
		// A zero-length UDP datagram is legal and carries no type byte. Two
		// things then go wrong, and neither is visible in the tests:
		//
		//  1. determineAMTmessageType was handed cur.Buffers[0] UNSLICED, so it
		//     read whatever byte was left at offset 0 of this reused buffer by
		//     an earlier ReadBatch. After any batch that carried an
		//     advertisement (0x02) or a query (0x04), that stale byte routes the
		//     empty datagram into one of the control arms below.
		//  2. Those arms pass cur.Buffers[0][:n] — a len-0 slice — to
		//     handleRelayAdvertisement / handleMembershipQuery, which both take
		//     &data[0] unconditionally to reach the FFI. That panics with
		//     "index out of range [0] with length 0".
		//
		// Before the [:n] change the handlers got the whole caller-allocated
		// buffer, so &data[0] was always valid. A freshly zeroed buffer reads
		// type 0 and falls to default:, which is why a test never sees this.
		//
		// The MulticastDataType arm is covered too: [m.DataMsgHdrLen:n] at n == 0
		// is an invalid slice (low > high) and panics as well. That one predates
		// this change; the same guard closes it.
		if n == 0 || !gw.fromRelay(cur.Buffers[0][:n], cur.Addr) {
			continue
		}
		amtMessageType := determineAMTmessageType(cur.Buffers[0][:n])
		switch amtMessageType {
		case m.MulticastDataType:
			// A data message must carry its 2-byte header. The n == 0 guard
			// above does not cover n == 1: [m.DataMsgHdrLen:n] is then [2:1],
			// low > high, which panics exactly like the zero-length case it
			// was written for. One 1-byte 0x06 datagram on the tunnel socket
			// is enough. RelayManager.routeDataToSubscription already drops
			// these (relay_manager.go:848); this path never did.
			if n < m.DataMsgHdrLen {
				continue
			}
			gw.lastData.Store(time.Now())
			gw.dataMsgs.Add(1)
			p := gopacket.NewPacket(cur.Buffers[0][m.DataMsgHdrLen:n], layers.LayerTypeIPv4, gopacket.NoCopy)
			ipHdr := p.NetworkLayer().(*layers.IPv4)
			udpHdr, ok := p.TransportLayer().(*layers.UDP)
			// Payload is empty for a datagram without data, nil without a whole header.
			if !ok || udpHdr.Payload == nil || !ipHdr.DstIP.Equal(mc.GroupAddr.AsSlice()) {
				continue
			}
			var srcAddr []byte
			if n+4 < cap(cur.Buffers[0]) {
				copy(cur.Buffers[0][n:n+4], ipHdr.SrcIP)
				srcAddr = cur.Buffers[0][n : n+4]
			} else {
				srcAddr = make([]byte, 4)
				copy(srcAddr, ipHdr.SrcIP)
			}
			cur.Addr = &net.UDPAddr{IP: srcAddr, Port: int(udpHdr.DstPort)}
			cur.N = len(udpHdr.Payload)
			cur.Buffers[0] = udpHdr.Payload
			kept++
		case m.MembershipQueryType:
			// [:n], not the whole buffer — see the slicing note in Gateway.Open.
			// The Rust Relay Advertisement decoder matches on EXACT length (12
			// or 24), so handing it a full-MTU buffer makes re-discovery in
			// steady state fail the same way the initial handshake did under
			// BLO-29437. The Query decoder is length-tolerant, but is sliced
			// here too so the "decode what you received" invariant holds
			// uniformly and nobody has to re-derive which decoders forgive
			// padding.
			if qerr := gw.handleMembershipQuery(cur.Buffers[0][:n]); !rejected(qerr) {
				err = qerr
			}
		case m.RelayAdvertisementType:
			if aerr := gw.handleRelayAdvertisement(cur.Buffers[0][:n]); !rejected(aerr) {
				err = aerr
			}
		}
		// Any other message is ignored, not a failure (RFC 7450 section 5.2.3.2).
	}
	return kept, err
}

func (mc *MulticastConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, _, src, err := mc.ReadFromWithControlMessage(p)
	return n, src, err
}
func (mc *MulticastConn) ReadFromWithControlMessage(buf []byte) (n int, cm *ipv4.ControlMessage, src net.Addr, err error) {
	// See ReadBatch: the probe's packet is owed to the caller first.
	if pkt := mc.pending.take(); pkt != nil {
		return copy(buf, pkt.buf), pkt.cm, pkt.src, nil
	}
	if !mc.IsUsingTunnel() {
		if mc.conn6 != nil {
			// Native v6 receive: the v6 control message has a different type, so
			// it is dropped here. Callers only consume cm on the v4 path.
			n, _, src, err = mc.conn6.ReadFrom(buf)
			if err != nil && !mc.isClosed() {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					return n, nil, src, err
				}
				if !mc.v6FallbackActive() {
					return n, nil, src, err
				}
				if managed := mc.waitManaged(); managed != nil {
					return managed.ReadFromWithControlMessage(buf)
				}
				if tunnelErr := mc.tunnelError(); tunnelErr != nil {
					return 0, nil, nil, tunnelErr
				}
			}
			return n, nil, src, err
		}
		if tunnelErr := mc.tunnelError(); tunnelErr != nil {
			return 0, nil, nil, tunnelErr
		}
		return mc.conn4.ReadFrom(buf)
	}
	if managed := mc.waitManaged(); managed != nil {
		return managed.ReadFromWithControlMessage(buf)
	}
	if tunnelErr := mc.tunnelError(); tunnelErr != nil {
		return 0, nil, nil, tunnelErr
	}
	gw := mc.waitTunnel()
	if gw == nil {
		return 0, nil, nil, net.ErrClosed
	}
	if err := gw.loopErr.Swap(nil); err != nil {
		return 0, nil, nil, err
	}
	// Counted like ReadBatch: the silence watch must know a reader is inside.
	gw.reading.Add(1)
	defer func() { gw.readExit.Store(time.Now()); gw.reading.Add(-1) }()
	for {
		n, cm, src, err = gw.conn.ReadFrom(buf)
		if err != nil || len(buf) == 0 {
			return
		}
		// An empty datagram is not an AMT message, and returning n == 0 would
		// report an empty multicast datagram. The batch path drops it too.
		if n == 0 || !gw.fromRelay(buf[:n], src) {
			continue
		}
		// n >= 1 is guaranteed by the check above, and determineAMTmessageType
		// reads only index 0, so this slice does NOT change today's
		// classification — buf[:] and buf[:n] are identical here for every
		// n >= 1. It is passed anyway so the call site stops depending on that
		// property of the callee: if the type read ever widens past byte 0,
		// this path would otherwise start reading the reused buffer's stale
		// tail while the batch path above stayed correct.
		amtMessageType := determineAMTmessageType(buf[:n])
		data := buf[:n]
		switch amtMessageType {
		case m.RelayAdvertisementType:
			err = gw.handleRelayAdvertisement(data)
			n = 0
		case m.MembershipQueryType:
			err = gw.handleMembershipQuery(data)
			n = 0
		case m.MulticastDataType:
			// Same received-length invariant as the batch path above. The
			// n == 0 check at the top of this loop does not cover n == 1:
			// data[m.DataMsgHdrLen:] is then a low > high slice and panics.
			// Drop the runt and read the next datagram, as the mismatched-group
			// case below does.
			if n < m.DataMsgHdrLen {
				break
			}
			mc.amtGw.lastData.Store(time.Now())
			mc.amtGw.dataMsgs.Add(1)
			p := gopacket.NewPacket(data[m.DataMsgHdrLen:], layers.LayerTypeIPv4, gopacket.NoCopy)
			ipHdr := p.NetworkLayer().(*layers.IPv4)
			udpHdr, ok := p.TransportLayer().(*layers.UDP)
			// As in the batch path above.
			if !ok || udpHdr.Payload == nil || !ipHdr.DstIP.Equal(mc.GroupAddr.AsSlice()) {
				break
			}
			var srcAddr []byte
			if n+4 < cap(data) {
				copy(data[n:n+4], ipHdr.SrcIP)
				srcAddr = data[n : n+4]
			} else {
				srcAddr = make([]byte, 4)
				copy(srcAddr, ipHdr.SrcIP)
			}
			src = &net.UDPAddr{IP: srcAddr, Port: int(udpHdr.DstPort)}
			n = copy(buf, udpHdr.Payload)
			return
		}
		// Any other message is ignored, not a failure (RFC 7450 section 5.2.3.2).
	}
}

func (mc *MulticastConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	cm := new(ipv4.ControlMessage)
	return mc.WriteToWithControlMessage(p, cm, addr)
}

func (mc *MulticastConn) WriteToWithControlMessage(b []byte, cm *ipv4.ControlMessage, dst net.Addr) (n int, err error) {
	if !mc.IsUsingTunnel() {
		if mc.conn6 != nil {
			// The v4 control message does not apply to the v6 socket.
			return mc.conn6.WriteTo(b, nil, dst)
		}
		return mc.conn4.WriteTo(b, cm, dst)
	}
	if mc.waitManaged() != nil {
		return 0, fmt.Errorf("write not implemented for managed AMT tunnel")
	}
	return 0, fmt.Errorf("write not implemented for amt gatway")
}

func (mc *MulticastConn) Close() error {
	mc.pathMu.Lock()
	mc.closed = true
	gw := mc.amtGw
	if mc.tunnelStart != nil {
		if !mc.tunnelDecided {
			mc.tunnelDecided = true
			if mc.tunnelDecision != nil {
				close(mc.tunnelDecision)
			}
		}
		close(mc.tunnelStart)
		mc.tunnelStart = nil
	}
	if mc.tunnelReady != nil {
		close(mc.tunnelReady)
		mc.tunnelReady = nil
	}
	conn4, conn6 := mc.conn4, mc.conn6
	managed := mc.managed
	mc.pathMu.Unlock()
	var closeErr error
	if conn4 != nil {
		closeErr = conn4.Close()
	}
	if conn6 != nil {
		if err := mc.closeNative6(conn6); closeErr == nil {
			closeErr = err
		}
	}
	if gw != nil {
		if err := gw.Close(); closeErr == nil {
			closeErr = err
		}
	}
	if managed != nil {
		if err := managed.Close(); closeErr == nil {
			closeErr = err
		}
	}
	return closeErr
}

func (mc *MulticastConn) LocalAddr() net.Addr {
	if !mc.IsUsingTunnel() {
		if c := mc.activeConn(); c != nil {
			return c.LocalAddr()
		}
		return nil
	}
	if gw := mc.waitTunnel(); gw != nil {
		return gw.conn.LocalAddr()
	}
	if managed := mc.waitManaged(); managed != nil {
		return managed.LocalAddr()
	}
	return nil
}

func (mc *MulticastConn) SetDeadline(t time.Time) error {
	if !mc.IsUsingTunnel() {
		if c := mc.activeConn(); c != nil {
			return c.SetDeadline(t)
		}
		return net.ErrClosed
	}
	if gw := mc.waitTunnel(); gw != nil {
		return gw.conn.SetDeadline(t)
	}
	if managed := mc.waitManaged(); managed != nil {
		return managed.SetDeadline(t)
	}
	return net.ErrClosed
}

func (mc *MulticastConn) SetReadDeadline(t time.Time) error {
	if !mc.IsUsingTunnel() {
		if c := mc.activeConn(); c != nil {
			return c.SetReadDeadline(t)
		}
		return net.ErrClosed
	}
	if gw := mc.waitTunnel(); gw != nil {
		return gw.conn.SetReadDeadline(t)
	}
	if managed := mc.waitManaged(); managed != nil {
		return managed.SetReadDeadline(t)
	}
	return net.ErrClosed
}

func (mc *MulticastConn) SetWriteDeadline(t time.Time) error {
	if !mc.IsUsingTunnel() {
		if c := mc.activeConn(); c != nil {
			return c.SetWriteDeadline(t)
		}
		return net.ErrClosed
	}
	if gw := mc.waitTunnel(); gw != nil {
		return gw.conn.SetWriteDeadline(t)
	}
	if managed := mc.waitManaged(); managed != nil {
		return managed.SetWriteDeadline(t)
	}
	return net.ErrClosed
}

// EnableGRO turns on UDP GRO for the native receive socket, so the kernel
// coalesces consecutive same-size datagrams from one source into a single
// ReadBatch slot and the receiver pays one syscall per run instead of one per
// datagram. It is the receive-side counterpart of WriteSegments.
//
// Opt-in, and called after Open rather than configured on it, because it
// changes how a read must be framed: once a slot can hold several datagrams,
// a caller that reads the buffer whole silently mis-frames every coalesced
// run. Enabling it is therefore a statement that the caller consults
// SegmentSize per slot, which no configuration flag could promise on its
// behalf. The buffer sizing needs no coordination -- ControlMessageOOBLen
// already counts GROControlMessageLen unconditionally.
//
// An error wrapping ErrGROUnsupported means the socket is unchanged and still
// delivers one datagram per slot, which is what the caller was already doing;
// it is a capability report, not a failure. Any other error is real.
//
// Call it once Open has returned, not concurrently with it. The socket fields
// read below are published under pathMu by Open's tunnel-fallback path and are
// read here unlocked, as WriteBatch and WriteSegments read them. (The "already
// running receiver" in GROControlMessageLen's note is about buffer sizing --
// no flag day needed -- not a licence to race Open.) An RLock here would not
// be the cheap fix it looks: IsUsingTunnel RLocks pathMu already, so wrapping
// this body makes it a recursive read lock, which sync.RWMutex documents as
// deadlock-prone whenever a writer is waiting between the two.
func (mc *MulticastConn) EnableGRO() error {
	if mc.IsUsingTunnel() {
		// Consistent with WriteSegments: the tunnel decapsulates in userspace,
		// so there is no kernel UDP socket carrying the group's datagrams to
		// set the option on.
		return fmt.Errorf("%w: amt tunnel has no native receive socket", ErrGROUnsupported)
	}
	// UDP_GRO is an IPPROTO_UDP option with no address-family component, so
	// the v6 socket takes it exactly as the v4 one does.
	if mc.conn6 != nil {
		return enableGRO(mc.conn6.PacketConn)
	}
	if mc.conn4 == nil {
		return fmt.Errorf("%w: connection is not open", ErrGROUnsupported)
	}
	return enableGRO(mc.conn4.PacketConn)
}

// SetMulticastLoopback sets IP_MULTICAST_LOOP (IPV6_MULTICAST_LOOP on a v6
// group) on the native socket. Open turns it on, which a receiver needs and a
// sender pays for: every datagram the socket sends is also copied back into
// this host's stack and delivered to every local socket joined to the group,
// the sender's own socket included, which nothing reads, so each copy is
// queued and then dropped as RcvbufErrors inside the sender's own sendmsg
// (BLO-47236). A send-only caller turns it off after Open.
//
// Off affects only sends from this socket, and only the copy into this host:
// datagrams still leave on the interface, and a socket on the loopback device
// still receives them, because there the device itself delivers them. A
// receiver on the same host but a real interface stops hearing this socket.
//
// Call it once Open has returned, as EnableGRO. An AMT tunnel has no native
// socket to set it on and reports an error.
func (mc *MulticastConn) SetMulticastLoopback(on bool) error {
	if mc.IsUsingTunnel() {
		return errors.New("amt: amt tunnel has no native socket to set multicast loopback on")
	}
	if mc.conn6 != nil {
		return mc.conn6.SetMulticastLoopback(on)
	}
	if mc.conn4 == nil {
		return errors.New("amt: connection is not open")
	}
	return mc.conn4.SetMulticastLoopback(on)
}

func (mc *MulticastConn) WriteBatch(msg []ipv4.Message, i int) (int, error) {
	if !mc.IsUsingTunnel() {
		if mc.conn6 != nil {
			// ipv6.Message and ipv4.Message are both aliases for socket.Message.
			return mc.conn6.WriteBatch(msg, i)
		}
		return mc.conn4.WriteBatch(msg, i)
	}
	if mc.waitManaged() != nil {
		return 0, fmt.Errorf("writebatch not implemented for managed AMT tunnel")
	}
	return 0, fmt.Errorf("writebatch not implemented for amt gatway")
}

// WriteSegments writes b to dst as a single sendmsg(2) carrying UDP_SEGMENT
// (UDP GSO), so the kernel emits ceil(len(b)/segmentSize) separate datagrams
// instead of costing one syscall each. b must be the segments laid out
// back-to-back, every one exactly segmentSize except the last, which may be
// shorter.
//
// It exists because UDP_SEGMENT is an IPPROTO_UDP control message and
// x/net's ipv4.ControlMessage marshals IP-level options only, so the option
// cannot be expressed through WriteTo or WriteBatch. cm still supplies the
// IP-level half (source address and egress interface) and is marshalled here.
// On a native v6 socket cm is ignored, as WriteToWithControlMessage ignores it:
// the interface, hop limit and loopback there are the socket options Open set.
//
// An error wrapping ErrSegmentsUnsupported means nothing was written and the
// caller should fall back to WriteBatch or per-datagram WriteTo -- a refused
// segmented send emits zero frames, so the fallback cannot duplicate traffic.
// ErrSegmentsPartial is the one error that must NOT be retried.
func (mc *MulticastConn) WriteSegments(b []byte, segmentSize int, cm *ipv4.ControlMessage, dst net.Addr) (int, error) {
	if mc.IsUsingTunnel() {
		// Consistent with WriteTo/WriteBatch above: the tunnel refuses every
		// write, so a sender only ever writes natively.
		return 0, fmt.Errorf("%w: amt tunnel has no write path", ErrSegmentsUnsupported)
	}
	if mc.conn4 == nil && mc.conn6 == nil {
		return 0, fmt.Errorf("%w: connection is not open", ErrSegmentsUnsupported)
	}
	udpDst, ok := dst.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("%w: destination %T is not *net.UDPAddr", ErrSegmentsUnsupported, dst)
	}
	mtu := 0
	if mc.IFace != nil {
		mtu = mc.IFace.MTU
	}
	v6 := mc.conn6 != nil
	if err := checkSegmentBatch(len(b), segmentSize, mtu, v6); err != nil {
		return 0, err
	}
	if v6 {
		// The v4 control message does not apply to the v6 socket, matching the
		// carve-out in WriteToWithControlMessage.
		return writeSegments6(mc.conn6, b, segmentSize, udpDst)
	}
	// cm is marshalled through writeSegmentsCM's cache rather than here: a
	// fresh Marshal per call was an allocation per send (BLO-47267). The UDP
	// cmsg is appended into the pooled send's own buffer, so a caller-held cm
	// is never written.
	return writeSegmentsCM(mc.conn4, b, segmentSize, cm, udpDst)
}
