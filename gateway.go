//go:build (linux || darwin) && !ios && !android && cgo && !purego

package amt

/*
#cgo CFLAGS: -I${SRCDIR}
#cgo LDFLAGS: -lamt_protocol -ldl -lm -lpthread

#include <stdlib.h>
#include <string.h>
#include "amt_protocol.h"
*/
import "C"
import (
	"bytes"
	"errors"
	"fmt"
	m "github.com/blockcast/go-amt/messages"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"go.uber.org/atomic"
	"golang.org/x/net/ipv4"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Gateway implements AMT (RFC 7450) using Rust-backed protocol logic.
// Public fields maintain compatibility with conn.go.
type Gateway struct {
	// Public fields for conn.go compatibility
	conn       *ipv4.PacketConn
	RelayAddr  net.Addr
	SourceAddr net.IP
	GroupAddr  net.IP
	MTU        int
	// RcvBufBytes and SndBufBytes are forwarded to the AMT relay UDP socket;
	// see MulticastConn for semantics.
	RcvBufBytes int
	SndBufBytes int
	// Timeout bounds the relay handshake in Open: discovery is sent, then the
	// relay advertisement and membership query must arrive within it. Zero
	// selects DefaultOpenTimeout. Without a bound, a relay that never answers
	// blocks Open forever — the caller has no way to recover, because the
	// blocking read is internal to it.
	Timeout time.Duration
	// SilenceLimit and SilenceAnswer time the check on a live flow that goes quiet;
	// see RelayManagerConfig. Zero takes the defaults (2s and 3s), a negative
	// SilenceLimit turns the check off.
	SilenceLimit  time.Duration
	SilenceAnswer time.Duration
	lastData      atomic.Time
	dataMsgs      atomic.Uint64 // data messages, for the silence watch
	// reading counts callers inside ReadBatch or ReadFrom; readExit is when one last left. A Query
	// is answered only there, so silence while nobody reads says nothing of the relay.
	reading  atomic.Int32
	readExit atomic.Time
	loopErr  atomic.Error

	// Internal fields
	handle C.amt_gateway_handle_t
	cm     *ipv4.ControlMessage
	// leave signals the keepalive goroutine to exit and switches
	// handleMembershipQuery from renewing the membership to tearing it down.
	//
	// Atomic because it is genuinely cross-goroutine in both directions: the
	// keepalive goroutine started once the handshake succeeds reads it every
	// interval while abortOpen writes it from conn.go's Open failure paths, and
	// handleMembershipQuery reads it from the read loop while Close writes it.
	// As a plain bool that was a data race — and worse than the detector
	// complaining, because the read sits in a bare for loop with no
	// synchronisation, so nothing obliges the goroutine to ever observe the
	// write. stopKeepalive exists to prevent a leaked goroutine reconnecting to
	// a relay nobody is listening to, and unsynchronised it could fail to do
	// exactly that.
	leave atomic.Bool
	// intervalTime is atomic for the same reason leave is, and between the same
	// two goroutines: handleMembershipQuery writes it from the read loop and from
	// Close's goroutine, while the keepalive goroutine reads it every iteration to
	// decide staleness and to size its sleep. As a plain time.Duration that was the
	// identical race, two lines below the one this change set out to fix.
	intervalTime atomic.Duration
	// outstanding is the last Relay Discovery or Request sent. Open's
	// retransmission resends its exact bytes, so the relay sees the same nonce
	// (RFC 7450 sections 5.2.3.4.5 and 5.2.3.5.6). Atomic because the keepalive
	// goroutine sends both kinds too.
	outstanding atomic.Pointer[[]byte]
	// resent is set once the outstanding Request has gone out twice, so both
	// copies can be answered.
	resent atomic.Bool
	// nonces and requestOut, which is set from each Request to its Query, are guarded
	// by handleMu once Open has returned.
	nonces     nonceWatch
	requestOut bool
	queryAt    time.Time // when the last Query came, for the silence watch
	// rediscoverAt and rediscoverTries (guarded by handleMu) date the Discovery a silence
	// reconnect sent and count its resends, so a lost one is not left to the keepalive.
	rediscoverAt    time.Time
	rediscoverTries int
	// relayDest is the unicast relay address taken from the Relay
	// Advertisement, nil until one names another address than RelayAddr. See dest.
	//
	// Atomic for the same reason leave and intervalTime are: the read loop
	// writes it from handleRelayAdvertisement, while the keepalive goroutine
	// (sendRequest) and Close (sendRequest and sendTeardown) read it.
	relayDest atomic.Pointer[net.UDPAddr]
	// relayNamed is the address in the last accepted Relay Advertisement, whether
	// or not relayDest took it; see fromRelay. Atomic as relayDest is.
	relayNamed atomic.Pointer[net.UDPAddr]
	drops      senderDrops
	// keepaliveStop wakes the keepalive goroutine out of its sleep;
	// keepaliveDone is closed when it has returned. Both are nil until
	// startKeepalive runs. stopKeepalive joins on keepaliveDone so the Rust
	// handle is never freed while the goroutine can still be inside
	// amt_gateway_reset, sendDiscovery or sendRequest (BLO-44822).
	keepaliveStop chan struct{}
	keepaliveDone chan struct{}
	// handleMu serializes the read loop's and the keepalive goroutine's calls
	// into the Rust handle. handleMembershipQuery holds it from handle_query
	// (Active to Querying) through send_update (back to Active), so a
	// keepalive Request can no longer land in between and fail with
	// InvalidState ("failed to request membership: 2", BLO-47396).
	handleMu sync.Mutex
	// owed ends the tunnel the last rediscovery reset, nil once sent, or once a
	// Query shows that the same relay sees it at the same endpoint. Guarded by
	// handleMu.
	owed         *goodbye
	responseMac  [6]byte
	requestNonce uint32
}

// goodbye is a built Teardown or leave, and the relay that holds the tunnel it ends.
type goodbye struct {
	msg []byte
	to  net.Addr
}

// dest returns the destination for every message sent after the Relay
// Advertisement. RFC 7450 section 5.1.2.4: the advertisement carries a unicast
// address of the relay that answered, and the gateway sends the Request and
// everything after it there. RelayAddr is the *discovery* address, which in an
// anycast deployment is not that relay — sending the Request back to it can
// land on a different relay, which then rejects the request because it never
// issued that nonce. Falls back to RelayAddr before an advertisement arrives,
// which is also the whole story for a gateway configured with a relay's own
// unicast address: there the relay advertises what we already had.
func (g *Gateway) dest() net.Addr {
	if advertised := g.relayDest.Load(); advertised != nil {
		return advertised
	}
	return g.RelayAddr
}

// adoptAdvertisedRelay points subsequent messages at the relay named in the
// advertisement, when advertisedRelayDest judges it reachable. Everything the
// address has to survive to be taken is documented there; the same test runs
// on the RelayManager path.
func (g *Gateway) adoptAdvertisedRelay(data []byte) {
	g.relayNamed.Store(namedRelay(data, g.RelayAddr))
	discovered, _ := g.RelayAddr.(*net.UDPAddr)
	// Stored even when nil: the relay an earlier advertisement named may be gone.
	g.relayDest.Store(advertisedRelayDest(data, discovered))
}

// fromRelay reports whether msg may have come from this gateway's relay.
func (g *Gateway) fromRelay(msg []byte, from net.Addr) bool {
	return g.drops.fromRelay(msg, from, g.RelayAddr, g.dest(), g.relayNamed.Load())
}

// Version returns the Rust library version.
func Version() string {
	return C.GoString(C.amt_version())
}

func (g *Gateway) setupSocket() (*ipv4.PacketConn, error) {
	if len(g.SourceAddr) == 0 {
		g.SourceAddr = net.IPv4zero
	}
	// Create socket
	sock, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		return nil, fmt.Errorf("could not get socket: %w", err)
	}

	if err := syscall.SetsockoptInt(sock, syscall.SOL_SOCKET, syscall.SO_TIMESTAMP, 1); err != nil {
		return nil, fmt.Errorf("could not set socket timestamp: %w", err)
	}

	if err := applyForcedBuffers(sock, g.RcvBufBytes, g.SndBufBytes); err != nil {
		_ = syscall.Close(sock)
		return nil, err
	}

	// Turn the socket file descriptor into an *os.File
	file := os.NewFile(uintptr(sock), "")

	// Turn it into a net.PacketConn
	conn, err := net.FilePacketConn(file)
	if err != nil {
		return nil, err
	}

	// We no longer need the file
	if err = file.Close(); err != nil {
		return nil, err
	}

	return ipv4.NewPacketConn(conn), nil
}

// createRustGateway initializes the Rust AMT gateway handle.
func (g *Gateway) createRustGateway() error {
	relayUDP, ok := g.RelayAddr.(*net.UDPAddr)
	if !ok {
		return fmt.Errorf("RelayAddr must be *net.UDPAddr")
	}

	cAddr := C.CString(relayUDP.IP.String())
	defer C.free(unsafe.Pointer(cAddr))

	var handle C.amt_gateway_handle_t
	result := C.amt_gateway_new(cAddr, C.uint16_t(relayUDP.Port), &handle)
	if result != C.AMT_RESULT_OK {
		return fmt.Errorf("failed to create AMT gateway: %d", result)
	}

	g.handle = handle
	return nil
}

// sendDiscovery sends AMT Relay Discovery message using Rust library.
func (g *Gateway) sendDiscovery() error {
	var outMsg C.amt_buffer_t
	result := C.amt_gateway_start_discovery(g.handle, &outMsg)
	if result != C.AMT_RESULT_OK {
		return fmt.Errorf("failed to start discovery: %d", result)
	}
	defer C.amt_buffer_free(outMsg)

	data := C.GoBytes(unsafe.Pointer(outMsg.data), C.int(outMsg.len))
	g.requestOut = false
	g.outstanding.Store(&data)
	_, err := g.conn.WriteTo(data, g.cm, g.RelayAddr)
	return err
}

// sendRequest sends AMT Request message using Rust library.
func (g *Gateway) sendRequest() error {
	var outMsg C.amt_buffer_t
	result := C.amt_gateway_request_membership(g.handle, false, &outMsg)
	if result != C.AMT_RESULT_OK {
		return fmt.Errorf("failed to request membership: %d", result)
	}
	defer C.amt_buffer_free(outMsg)

	data := C.GoBytes(unsafe.Pointer(outMsg.data), C.int(outMsg.len))
	g.nonces.observe(data)
	g.requestOut = true
	g.resent.Store(false)
	g.outstanding.Store(&data)
	_, err := g.conn.WriteTo(data, g.cm, g.dest())
	return err
}

// createIGMPReport creates an IGMPv3 SSM join report using Rust library.
func (g *Gateway) createIGMPReport() ([]byte, error) {
	source := g.SourceAddr.To4()
	group := g.GroupAddr.To4()

	if source == nil || group == nil {
		return nil, fmt.Errorf("IPv4 addresses required")
	}

	cSource := C.CString(source.String())
	defer C.free(unsafe.Pointer(cSource))

	cGroup := C.CString(group.String())
	defer C.free(unsafe.Pointer(cGroup))

	var outReport C.amt_buffer_t
	result := C.amt_igmp_ssm_join(cSource, cGroup, &outReport)
	if result != C.AMT_RESULT_OK {
		return nil, fmt.Errorf("failed to create IGMP report: %d", result)
	}
	defer C.amt_buffer_free(outReport)

	return C.GoBytes(unsafe.Pointer(outReport.data), C.int(outReport.len)), nil
}

// sendMembershipUpdate sends AMT Membership Update message.
func (g *Gateway) sendMembershipUpdate(membershipQuery m.MembershipQueryMessage) error {
	// Create IGMP report using Rust library
	igmpReport, err := g.createIGMPReport()
	if err != nil {
		return fmt.Errorf("failed to create IGMP report: %w", err)
	}
	return g.sendReport(igmpReport)
}

// sendReport sends igmpReport in an AMT Membership Update message.
func (g *Gateway) sendReport(igmpReport []byte) error {
	data, err := g.updateMessage(igmpReport)
	if err != nil {
		return err
	}
	_, err = g.conn.WriteTo(data, g.cm, g.dest())
	return err
}

// updateMessage builds an AMT Membership Update carrying igmpReport.
func (g *Gateway) updateMessage(igmpReport []byte) ([]byte, error) {
	// Build the update using Rust library
	var outMsg C.amt_buffer_t
	result := C.amt_gateway_send_update(
		g.handle,
		(*C.uint8_t)(unsafe.Pointer(&igmpReport[0])),
		C.size_t(len(igmpReport)),
		&outMsg,
	)
	if result != C.AMT_RESULT_OK {
		return nil, fmt.Errorf("failed to send update: %d", result)
	}
	defer C.amt_buffer_free(outMsg)

	return C.GoBytes(unsafe.Pointer(outMsg.data), C.int(outMsg.len)), nil
}

// sendMembershipLeave leaves the group at a relay that does not support
// Teardown (RFC 7450 section 5.2.3.8).
func (g *Gateway) sendMembershipLeave() error {
	igmpReport, err := g.createLeaveReport()
	if err != nil {
		return err
	}
	return g.sendReport(igmpReport)
}

// createLeaveReport creates an IGMPv3 report that leaves the group.
func (g *Gateway) createLeaveReport() ([]byte, error) {
	source, _ := netip.AddrFromSlice(g.SourceAddr.To4())
	group, _ := netip.AddrFromSlice(g.GroupAddr.To4())
	igmpReport, err := buildIGMPSourceLeaveReport(source, group, AMTStateQuerying)
	if err != nil {
		return nil, fmt.Errorf("failed to create IGMP report: %w", err)
	}
	return igmpReport, nil
}

// sendTeardown sends AMT Teardown message.
func (g *Gateway) sendTeardown(membershipQuery m.MembershipQueryMessage) error {
	data, err := g.teardownMessage()
	if data == nil {
		return err
	}
	_, err = g.conn.WriteTo(data, g.cm, g.dest())
	return err
}

// teardownMessage builds an AMT Teardown, or nil when the relay does not support it.
func (g *Gateway) teardownMessage() ([]byte, error) {
	var outMsg C.amt_buffer_t
	result := C.amt_gateway_send_teardown(g.handle, &outMsg)
	// The relay's Query lacked the G flag: it does not support Teardown, so there is nothing to send.
	if result == C.AMT_RESULT_NO_GATEWAY_ADDRESS {
		return nil, nil
	}
	if result != C.AMT_RESULT_OK {
		return nil, fmt.Errorf("failed to send teardown: %d", result)
	}
	defer C.amt_buffer_free(outMsg)

	return C.GoBytes(unsafe.Pointer(outMsg.data), C.int(outMsg.len)), nil
}

// saveGoodbye keeps the message that ends the current tunnel: only Active can
// build it, and a reset discards what it is built from. It is not sent here,
// because a rediscovery that reaches the same relay reuses the tunnel, and
// ending it would lose packets on a stream slower than the keepalive interval.
// The caller holds handleMu.
func (g *Gateway) saveGoodbye() {
	if C.amt_gateway_state(g.handle) != C.AMT_STATE_ACTIVE {
		return // no newer tunnel: whatever is owed still is
	}
	msg, err := g.teardownMessage()
	if msg == nil && err == nil {
		var report []byte
		if report, err = g.createLeaveReport(); err == nil {
			msg, err = g.updateMessage(report)
		}
	}
	if err != nil {
		slog.Warn("amt: cannot build the message that ends the tunnel", "relay", g.dest(), "error", err)
		return
	}
	g.owed = &goodbye{msg: msg, to: g.dest()}
}

// awaitQuery resends a keepalive's Request that is still unanswered and waits for the
// Query, for up to handshakeRetransmit or until stop is closed. Without it the goodbye
// that saveGoodbye builds has the nonce of an older Request, which a relay that takes
// only the last one refuses. A caller's read has to take the Query.
func (g *Gateway) awaitQuery(stop <-chan struct{}) {
	g.handleMu.Lock()
	// Only Active has a tunnel to save a goodbye for.
	waiting := g.requestOut && C.amt_gateway_state(g.handle) == C.AMT_STATE_ACTIVE
	if waiting {
		// Not writeRequestAgain, or one more Request would follow the Query, with a nonce
		// newer than the goodbye's. What comes next, a reset or Close's own Request,
		// refuses a late second answer as well.
		_, _ = g.conn.WriteTo(*g.outstanding.Load(), g.cm, g.dest())
	}
	g.handleMu.Unlock()
	for timeout := time.After(handshakeRetransmit); waiting; {
		select {
		case <-stop:
			return
		case <-timeout:
			return
		case <-time.After(10 * time.Millisecond):
		}
		g.handleMu.Lock()
		waiting = g.requestOut
		g.handleMu.Unlock()
	}
}

// sendOwed sends the saved goodbye, if there is one. The caller holds handleMu.
func (g *Gateway) sendOwed() error {
	if g.owed == nil {
		return nil
	}
	_, err := g.conn.WriteTo(g.owed.msg, g.cm, g.owed.to)
	g.owed = nil
	return err
}

// Open initializes the AMT gateway and performs the handshake.
func (g *Gateway) Open() (err error) {
	relay := relayAddrString(g.RelayAddr)
	started := time.Now()

	// Report every failure path from one place. Open's error used to be
	// invisible in two different ways: against a silent relay it never returned
	// at all, and when it did return, the caller was the only thing that logged
	// it. An operator had no way to tell "AMT was never attempted" from "AMT is
	// wedged mid-handshake" — both looked like a healthy process. See BLO-28641.
	defer func() {
		if err != nil {
			slog.Warn("amt: relay handshake failed",
				"relay", relay, "elapsed", time.Since(started), "error", err)
		}
	}()

	g.cm = &ipv4.ControlMessage{}
	g.conn, err = g.setupSocket()
	if err != nil {
		return fmt.Errorf("error setting up socket: %w", err)
	}

	// Create Rust gateway handle
	if err = g.createRustGateway(); err != nil {
		return fmt.Errorf("error creating Rust gateway: %w", err)
	}

	g.intervalTime.Store(time.Second * 10)

	openTimeout := g.Timeout
	if openTimeout <= 0 {
		openTimeout = DefaultOpenTimeout
	}

	// Announce the attempt before blocking on it. Until this line existed,
	// tcpdump was the only way to observe that AMT was being tried at all: the
	// discovery datagram left the socket with nothing written to the log.
	slog.Info("amt: starting relay handshake",
		"relay", relay,
		"group", g.GroupAddr.String(),
		"source", g.SourceAddr.String(),
		"timeout", openTimeout)

	// Send discovery
	if err = g.sendDiscovery(); err != nil {
		return err
	}

	// NO KEEPALIVE YET. startKeepalive is called from the success path below,
	// once the handshake has completed; see its comment for why running it
	// alongside the handshake tore the handshake down (BLO-43640).

	// Bound the handshake. Without this the read below blocks forever against a
	// relay that never answers. Within the bound, an unanswered Discovery or
	// Request is resent on the same schedule as RelayManager.performHandshake
	// (handshakeRetransmit). Without that, one lost datagram among the four
	// failed Open (BLO-43016).
	deadline := time.Now().Add(openTimeout)
	resendAt := time.Now().Add(handshakeRetransmit)
	// retries drives the back-off and restarts with the Request leg;
	// retransmitted counts every resend, for the error.
	retries, retransmitted := 0, 0

	// Wait for advertisement and query
	buffer := make([]byte, g.MTU)
	var lastAdvErr error
	// advertised: an Advertisement was accepted. A rejection after that is the
	// duplicate answer to a retransmitted Discovery, not why Open failed.
	advertised := false
	for {
		if err = g.conn.SetReadDeadline(earliest(resendAt, deadline)); err != nil {
			return fmt.Errorf("error setting handshake deadline: %w", err)
		}
		// SLICE TO WHAT WAS ACTUALLY RECEIVED. This used to discard n and hand
		// the decoders `buffer[:]` — the whole MTU-sized array, of which only
		// the first n bytes were the message and the rest was zero padding.
		//
		// For every message type but one that is merely wasteful, because the
		// Rust decoders bound-check with `<` (a minimum length) and the Go ones
		// read relative offsets. Relay Advertisement is the exception, and it is
		// decoded by EXACT length: amt-protocol/src/messages.rs:213-224 selects
		// IPv4 on `buf.len() == 12` and IPv6 on `== 24`, and errors on anything
		// else. A 1500-byte buffer is neither, so the advertisement failed to
		// decode on every single handshake — the Rust gateway stayed in
		// Discovering, no Request was ever sent, and Open sat until its deadline
		// and surfaced an i/o timeout that named nothing. That is BLO-29437, and
		// it made the whole cgo AMT path unable to complete a handshake against
		// any relay, real or fake.
		//
		// Close() already sliced its read correctly (`buffer[:n]` below), so the
		// two halves of this file disagreed with each other; this makes Open
		// match the half that was right.
		var n int
		var from net.Addr
		n, _, from, err = g.conn.ReadFrom(buffer)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && time.Now().Before(deadline) {
				// The outstanding message is a Discovery until an advertisement is
				// adopted and a Request after it; resend each where its first copy went.
				to := g.RelayAddr
				if advertised {
					to = g.dest()
				}
				if _, err = g.conn.WriteTo(*g.outstanding.Load(), g.cm, to); err != nil {
					return fmt.Errorf("error retransmitting: %w", err)
				}
				if advertised {
					g.resent.Store(true)
				}
				retries++
				retransmitted++
				resendAt = time.Now().Add(handshakeRetransmit + rand.N(handshakeRetransmit<<retries-handshakeRetransmit+1))
				continue
			}
			err = g.drops.explain(err, 0)
			if lastAdvErr != nil && !advertised {
				return fmt.Errorf(
					"error reading from connection after %d retransmissions: %w (last advertisement rejected: %v)",
					retransmitted, err, lastAdvErr,
				)
			}
			return fmt.Errorf("error reading from connection after %d retransmissions: %w", retransmitted, err)
		}
		msg := buffer[:n]
		// A zero-length UDP datagram is legal and carries no type byte;
		// determineAMTmessageType would index past the end of it.
		if n == 0 || !g.fromRelay(msg, from) {
			continue
		}
		amtMessageType := determineAMTmessageType(msg)
		switch amtMessageType {
		case m.RelayAdvertisementType:
			slog.Debug("amt: relay advertisement received", "relay", relay, "bytes", n)
			// Report rather than discard. The result of this call used to be
			// assigned to `err` and then overwritten by the next iteration's
			// ReadFrom, so a rejected advertisement was indistinguishable from
			// never having received one: both ended as the same bare i/o
			// timeout, which is precisely what made the length bug above take a
			// full CI run to localise.
			//
			// Logged and retried rather than fatal, deliberately. A relay is
			// free to retransmit an advertisement, and a duplicate arriving
			// after the gateway has left Discovering is rejected by
			// gateway.rs:167 as InvalidState — benign protocol noise that must
			// not fail an otherwise healthy Open. A genuinely undecodable
			// advertisement still ends at the deadline, but now says why.
			if advErr := g.handleRelayAdvertisement(msg); advErr != nil {
				lastAdvErr = advErr
				slog.Warn("amt: relay advertisement rejected",
					"relay", relay, "bytes", n, "error", advErr)
			} else {
				// The Request is outstanding now, on a fresh back-off.
				advertised = true
				retries = 0
				resendAt = time.Now().Add(handshakeRetransmit)
			}
		case m.MembershipQueryType:
			// Handshake done: clear the deadline so steady-state reads are not
			// bounded by the Open timeout.
			if deadlineErr := g.conn.SetReadDeadline(time.Time{}); deadlineErr != nil {
				return fmt.Errorf("error clearing handshake deadline: %w", deadlineErr)
			}
			if queryErr := g.handleMembershipQuery(msg); rejected(queryErr) {
				slog.Warn("amt: membership query rejected",
					"relay", relay, "bytes", n, "error", queryErr)
				continue
			} else if queryErr != nil {
				return queryErr
			}
			// Only now. handleMembershipQuery has also had its chance to adopt
			// the relay's own QQIC into intervalTime, so the first sleep is the
			// interval the relay asked for rather than the 10s seed.
			g.startKeepalive(relay)
			slog.Info("amt: relay handshake complete",
				"relay", relay, "elapsed", time.Since(started))
			return nil
		}
		// Any other message is ignored, not a failure (RFC 7450 section 5.2.3.2).
	}
}

// relayAddrString renders the relay endpoint for log output. RelayAddr is an
// interface and may be unset on a misconfigured gateway, so this tolerates nil
// rather than letting a log line panic a path that is already failing.
func relayAddrString(a net.Addr) string {
	if a == nil {
		return "<unset>"
	}
	return a.String()
}

// DefaultOpenTimeout bounds the relay handshake when Gateway.Timeout is unset.
const DefaultOpenTimeout = 10 * time.Second

// startKeepalive runs the steady-state keepalive: once per interval it re-sends
// a Request, or resets and rediscovers when the relay has been silent for longer
// than one interval.
//
// CALLED ONLY FROM OPEN'S SUCCESS PATH, after the handshake has completed. Open
// used to start it immediately after the first Discovery, where it had no
// legitimate work to do and one actively destructive branch:
//
//   - lastData is written here and by the two steady-state read loops
//     (conn.go), and neither loop can run while Open is still in its handshake
//     read, so lastData could not be refreshed during a handshake. The first
//     iteration therefore woke with idle > intervalTime every single time and
//     took the stalled branch, calling amt_gateway_reset on a gateway in the
//     middle of its own handshake and replacing `outstanding` with a Discovery
//     carrying a NEW nonce — which Open's retransmission then resent as though
//     it were its own, breaking the same-nonce requirement of RFC 7450 sections
//     5.2.3.4.5 and 5.2.3.5.6 that the retransmission exists to honour.
//   - The other branch sends a Request, which request_membership rejects as
//     InvalidState from Discovering (gateway.rs:195) — see the sleep note below.
//
// Both were reachable only above the 10s seed interval, so DefaultOpenTimeout
// (exactly 10s) hid it and the configurable RelayHandshakeTimeout that BLO-43016
// made reachable exposed it. Open bounds and retransmits its own handshake, so
// nothing is lost by waiting: there was never work here the handshake needed.
// BLO-43640.
func (g *Gateway) startKeepalive(relay string) {
	// Date the silence from the completed handshake rather than from Open's
	// start, so a slow handshake does not spend the first interval's staleness
	// budget before the tunnel has carried anything.
	g.lastData.Store(time.Now())
	stop, done := make(chan struct{}), make(chan struct{})
	g.keepaliveStop, g.keepaliveDone = stop, done
	// droppedBefore is the drop count at the last wake-up that found new data,
	// and dataBefore when that data came.
	droppedBefore, dataBefore := g.drops.count.Load(), g.lastData.Load()
	watch := newSilenceWatch(g.SilenceLimit, g.SilenceAnswer, g.dataMsgs.Load())

	// `loopErr` is deliberately local: Open's named return is written by the
	// read loop that called this, so assigning to it from here is a data race.
	go func() {
		defer close(done)
		// stalled tracks whether the previous iteration already saw the relay as
		// silent, so entering and leaving that state logs once each rather than
		// every interval. A permanently unreachable relay would otherwise emit a
		// line every intervalTime forever, which is the kind of noise that gets
		// logging filtered out precisely when it is needed.
		// named is whether the warning of this stall has named a dropped sender.
		var stalled, named, silenceErrLogged bool // silenceErrLogged: this send outage has logged
		tick := time.NewTicker(silenceTick)
		defer tick.Stop()
		for {
			// SLEEP FIRST. This loop used to run its body immediately on
			// start. At that instant the Rust gateway was in Discovering (set
			// by start_discovery, gateway.rs:155) and request_membership
			// requires Idle (gateway.rs:195), so the very first keepalive
			// reliably returned InvalidState and stored it in loopErr — where
			// the next ReadBatch picks it up via `loopErr.Swap(nil)` (conn.go)
			// and returns it to the caller. A successful Open was therefore
			// followed by a spurious error on the first read of the tunnel.
			//
			// Starting after the handshake now rules that out on its own, but
			// the sleep stays: an immediate Request on top of the Update that
			// handleMembershipQuery has just sent is pure duplication, and
			// shutdown latency is unaffected either way — leave is still
			// observed within one interval, just after the sleep rather than
			// before it.
			//
			// The sleep is interruptible: stopKeepalive waits for this goroutine
			// to return, and a relay-advertised interval can be minutes long.
			timer := time.NewTimer(g.intervalTime.Load())
		wait:
			for {
				select {
				case <-timer.C:
					break wait
				case <-tick.C:
					if g.leave.Load() {
						continue
					}
					if err := g.silenceStep(watch); err != nil {
						if !silenceErrLogged { // a persistent error would otherwise log every tick
							slog.Warn("amt: keepalive send failed", "relay", relay, "error", err)
							silenceErrLogged = true
						}
						g.loopErr.Store(err)
					} else {
						silenceErrLogged = false
					}
				case <-stop:
					timer.Stop()
					return
				}
			}
			if g.leave.Load() {
				return
			}
			var loopErr error
			lastData := g.lastData.Load()
			if idle := time.Since(lastData); idle > g.intervalTime.Load() {
				// Once more when the first drop comes after that warning: a path can
				// start to rewrite the relay's address in the middle of a stall.
				dropped, from := g.drops.since(droppedBefore)
				if !stalled || dropped > 0 && !named {
					slog.Warn("amt: no data from relay, re-sending discovery",
						"relay", relay, "idle", idle,
						"dropped_for_sender", dropped, "sender", from)
				}
				stalled, named = true, dropped > 0
				g.awaitQuery(stop)
				if g.leave.Load() {
					return // Close asks for a Query itself, which a reset would prevent
				}
				// Reset and rediscover
				g.handleMu.Lock()
				g.saveGoodbye()
				C.amt_gateway_reset(g.handle)
				loopErr = g.sendDiscovery()
				g.handleMu.Unlock()
			} else {
				if stalled {
					stalled = false
					slog.Info("amt: relay data resumed", "relay", relay)
				}
				if !lastData.Equal(dataBefore) {
					droppedBefore, dataBefore = g.drops.count.Load(), lastData
				}
				loopErr = g.refreshMembership()
			}
			if loopErr != nil {
				slog.Warn("amt: keepalive send failed", "relay", relay, "error", loopErr)
				g.loopErr.Store(loopErr)
			}
		}
	}()
}

// silenceStep acts on the silence watch: a Request, the same Request again, or, when
// the relay has not answered, a reset and a new Discovery.
func (g *Gateway) silenceStep(w *silenceWatch) error {
	g.handleMu.Lock()
	defer g.handleMu.Unlock()
	// Answered means a Query came after the probe; requestOut says nothing of a probe
	// that was never sent (Discovering, or a Request the library refused).
	answered := func(probeAt time.Time) bool { return g.queryAt.After(probeAt) }
	if !g.rediscoverAt.IsZero() {
		switch {
		case C.amt_gateway_state(g.handle) != C.AMT_STATE_DISCOVERING || g.outstanding.Load() == nil || g.rediscoverTries >= maxRediscoverResends:
			g.rediscoverAt = time.Time{}
		case time.Since(g.rediscoverAt) >= handshakeRetransmit:
			g.rediscoverAt, g.rediscoverTries = time.Now(), g.rediscoverTries+1
			// The Discovery went to RelayAddr, not to the unicast relay that last answered.
			_, err := g.conn.WriteTo(*g.outstanding.Load(), g.cm, g.RelayAddr)
			return err
		}
	}
	// The app is not reading (GC pause, backpressure): a Query would sit unread, so do
	// not count this silence against the relay; start the probe afresh once it reads.
	if at := g.readExit.Load(); g.reading.Load() == 0 && !at.IsZero() && time.Since(at) > w.limit {
		w.unsent()
		return nil
	}
	switch w.step(time.Now(), g.lastData.Load(), g.dataMsgs.Load(), answered) {
	case silenceRequest:
		// From Querying the library refuses the Request; that is not a send error, and
		// the watch goes on to the give-up, so it must not reach loopErr.
		if C.amt_gateway_state(g.handle) == C.AMT_STATE_QUERYING {
			w.unsent() // no probe went out, so the give-up clock must not run
			return nil
		}
		err := g.refreshMembershipLocked()
		if err != nil {
			w.unsent() // the Request never left, so the give-up clock must not run
		}
		return err
	case silenceResend:
		if C.amt_gateway_state(g.handle) == C.AMT_STATE_REQUESTING && g.outstanding.Load() != nil {
			return g.writeRequestAgain()
		}
	case silenceReconnect:
		slog.Warn("amt: live flow silent and relay not answering, re-sending discovery", "relay", relayAddrString(g.RelayAddr))
		g.saveGoodbye()
		C.amt_gateway_reset(g.handle)
		g.rediscoverAt, g.rediscoverTries = time.Now(), 0
		return g.sendDiscovery()
	}
	return nil
}

// maxRediscoverResends bounds the resends of a silence reconnect's Discovery; after
// that the keepalive's idle path takes over.
const maxRediscoverResends = 5

// refreshMembership re-sends the tunnel's Request from Active: RFC 7450
// section 4.2.1.2's periodic Request/Query cycle (step 12), which is also how
// the gateway picks up a fresh response MAC. It takes handleMu, so it waits for
// a Query the read loop is still answering instead of finding the Rust gateway
// in Querying.
func (g *Gateway) refreshMembership() error {
	g.handleMu.Lock()
	defer g.handleMu.Unlock()
	return g.refreshMembershipLocked()
}

// refreshMembershipLocked is refreshMembership for a caller that holds handleMu.
func (g *Gateway) refreshMembershipLocked() error {
	// A rediscovery lost a datagram while old data still arrives: the library
	// refuses a new Request here, so resend what is outstanding, with its nonce.
	switch C.amt_gateway_state(g.handle) {
	case C.AMT_STATE_DISCOVERING:
		_, err := g.conn.WriteTo(*g.outstanding.Load(), g.cm, g.RelayAddr)
		return err
	case C.AMT_STATE_REQUESTING:
		return g.writeRequestAgain()
	}
	return g.sendRequest()
}

// resendRequest writes the outstanding Request again.
func (g *Gateway) resendRequest() error {
	g.handleMu.Lock()
	defer g.handleMu.Unlock()
	return g.writeRequestAgain()
}

// writeRequestAgain is resendRequest for a caller that holds handleMu.
func (g *Gateway) writeRequestAgain() error {
	g.resent.Store(true)
	_, err := g.conn.WriteTo(*g.outstanding.Load(), g.cm, g.dest())
	return err
}

// stopKeepalive signals the keepalive goroutine to exit, so a gateway being torn
// down does not leave one behind reconnecting to a relay nobody is listening to.
//
// Open no longer calls it on its own failure paths: since BLO-43640 the
// goroutine starts only once the handshake has succeeded, so a failed Open has
// none to stop. It is still reached through abortOpen, which conn.go runs on
// exactly those paths, and through Close.
//
// It returns only once the goroutine has exited, because both callers free the
// Rust handle next and the goroutine calls into it (BLO-44822).
func (g *Gateway) stopKeepalive() {
	g.leave.Store(true)
	if g.keepaliveStop == nil {
		return
	}
	close(g.keepaliveStop)
	<-g.keepaliveDone
	g.keepaliveStop = nil
}

// beforeHandleFree is a test hook run immediately before the Rust handle is
// freed; nil outside tests.
var beforeHandleFree func(*Gateway)

func (g *Gateway) freeHandle() {
	// A caller's read can still be about to use the handle: Close waits only for
	// its own goroutines. After this the library refuses the nil handle.
	g.handleMu.Lock()
	defer g.handleMu.Unlock()
	if g.handle == nil {
		return
	}
	if beforeHandleFree != nil {
		beforeHandleFree(g)
	}
	C.amt_gateway_free(g.handle)
	g.handle = nil
}

// abortOpen releases only resources that Open managed to initialize. It is
// intentionally separate from Close: a failed setup may not have a socket or
// Rust handle yet, so graceful teardown would try to exchange protocol
// messages through a partially initialized gateway.
func (g *Gateway) abortOpen() {
	g.stopKeepalive()
	g.freeHandle()
	if g.conn != nil {
		_ = g.conn.Close()
		g.conn = nil
	}
}

// handleRelayAdvertisement processes AMT Relay Advertisement.
func (g *Gateway) handleRelayAdvertisement(data []byte) error {
	g.handleMu.Lock()
	defer g.handleMu.Unlock()
	// Pass to Rust library
	result := C.amt_gateway_handle_advertisement(
		g.handle,
		(*C.uint8_t)(unsafe.Pointer(&data[0])),
		C.size_t(len(data)),
	)
	if result != C.AMT_RESULT_OK {
		return rejectedError(fmt.Sprintf("failed to handle advertisement: %d", result))
	}

	// Only after the Rust side has validated the nonce, so an off-path packet
	// cannot steer us at an attacker's relay.
	g.adoptAdvertisedRelay(data)

	// Another relay answered a rediscovery: the one it replaces is still sending.
	if g.owed != nil && g.owed.to.String() != g.dest().String() {
		if err := g.sendOwed(); err != nil {
			slog.Warn("amt: could not end the tunnel at the previous relay", "error", err)
		}
	}

	// Send request after advertisement
	return g.sendRequest()
}

// betweenQueryAndUpdate is a test hook run after handle_query has moved the
// Rust gateway to Querying and before send_update moves it back; nil outside
// tests.
var betweenQueryAndUpdate func(*Gateway)

// handleMembershipQuery processes AMT Membership Query.
func (g *Gateway) handleMembershipQuery(data []byte) error {
	g.handleMu.Lock()
	defer g.handleMu.Unlock()
	// Pass to Rust library to extract query data
	var outQueryData C.amt_buffer_t
	result := C.amt_gateway_handle_query(
		g.handle,
		(*C.uint8_t)(unsafe.Pointer(&data[0])),
		C.size_t(len(data)),
		&outQueryData,
	)
	if result != C.AMT_RESULT_OK {
		return rejectedError(fmt.Sprintf("failed to handle query: %d", result))
	}
	defer C.amt_buffer_free(outQueryData)
	g.requestOut = false
	g.queryAt = time.Now()
	if betweenQueryAndUpdate != nil {
		betweenQueryAndUpdate(g)
	}

	queryData := C.GoBytes(unsafe.Pointer(outQueryData.data), C.int(outQueryData.len))

	// Parse IGMP query to get interval time
	if len(queryData) > 0 && queryData[0]>>4 == 4 {
		p := gopacket.NewPacket(queryData, layers.LayerTypeIPv4, gopacket.NoCopy)
		igmp, ok := p.Layer(layers.LayerTypeIGMP).(*layers.IGMP)
		if ok && igmp.Type == layers.IGMPMembershipQuery {
			if igmp.IntervalTime > 0 {
				g.intervalTime.Store(igmp.IntervalTime)
			}
		}
	}

	// Decode the membership query for response MAC (needed for leave/teardown)
	membershipQuery, err := m.DecodeMembershipQueryMessage(data)
	if err != nil {
		return fmt.Errorf("error decoding membership query: %w", err)
	}

	// The first Query after a rediscovery. If it reports another gateway endpoint
	// than the saved Teardown names, the old tunnel is not the one this Query is
	// for and would be left to time out (RFC 7450 section 5.2.3.7.1). Both
	// messages end in the 18 bytes of port and address.
	if g.owed != nil {
		old := g.owed.msg
		if m.MessageType(old[0]) == m.TeardownType && membershipQuery.HasGatewayAddress &&
			!bytes.Equal(old[len(old)-18:], data[len(data)-18:]) {
			if err := g.sendOwed(); err != nil {
				slog.Warn("amt: could not end the tunnel at the previous endpoint", "error", err)
			}
		}
		g.owed = nil
	}

	// The relay still sends to an endpoint this Query no longer reports, so that
	// tunnel's Teardown goes ahead of the Update (RFC 7450 section 5.2.3.7.1).
	teardown, err := g.nonces.rebindTeardown(g.handle)
	if err != nil {
		return err
	}
	if teardown != nil {
		_, _ = g.conn.WriteTo(teardown, g.cm, g.dest())
	}

	if g.leave.Load() {
		// No G flag: the relay does not support Teardown, so it gets a leave.
		if !membershipQuery.HasGatewayAddress {
			if err = g.sendMembershipLeave(); err != nil {
				return fmt.Errorf("error in sendMembershipLeave: %w", err)
			}
			return g.conn.Close()
		}
		// The crate only builds a Teardown from Active, which takes a send_update after this Query.
		if err = g.sendMembershipUpdate(*membershipQuery); err != nil {
			return fmt.Errorf("error in sendMembershipUpdate: %w", err)
		}
		if err = g.sendTeardown(*membershipQuery); err != nil {
			return fmt.Errorf("error in sendTeardown: %w", err)
		}
		return g.conn.Close()
	}

	// Send membership update
	if err = g.sendMembershipUpdate(*membershipQuery); err != nil {
		return fmt.Errorf("error in sendMembershipUpdate: %w", err)
	}

	// Both copies of a resent Request can be answered. The late one would pass
	// for a new endpoint and end the live tunnel; one more Request, with its own
	// nonce, gets it refused. A Query without the G flag names no endpoint.
	if g.resent.Load() && membershipQuery.HasGatewayAddress {
		if err := g.sendRequest(); err != nil {
			slog.Warn("amt: request after a retransmission failed", "relay", relayAddrString(g.RelayAddr), "error", err)
		}
	}

	return nil
}

// Close gracefully closes the AMT gateway.
func (g *Gateway) Close() error {
	// Join the keepalive before this goroutine and the one below start calling
	// into the handle alongside it.
	g.stopKeepalive()
	if closed, err := g.closeIfNotActive(); closed {
		return err
	}
	buffer := make([]byte, g.MTU)
	errc := make(chan error, 1)

	go func() {
		defer close(errc)
		for {
			n, _, from, err := g.conn.ReadFrom(buffer)
			// A deadline the caller set, before or during this Close.
			if errors.Is(err, os.ErrDeadlineExceeded) && g.conn.SetReadDeadline(time.Time{}) == nil {
				continue
			}
			if err != nil {
				errc <- fmt.Errorf("error reading from connection: %w", err)
				return
			}
			msg := buffer[:n]
			if n == 0 || !g.fromRelay(msg, from) || determineAMTmessageType(msg) != m.MembershipQueryType {
				continue
			}
			if err := g.handleMembershipQuery(msg); !rejected(err) {
				errc <- err
				return
			}
		}
	}()

	// One Request, resent with back-off until a Query answers it: the same bytes,
	// as a new Request's nonce would refuse the answer to this one. The timer is
	// not a read deadline, which would also end a read the caller has in progress.
	timeout := time.After(5 * time.Second)
	err := g.refreshMembership()
	for wait := handshakeRetransmit; err == nil; wait *= 2 {
		select {
		case <-time.After(wait):
			err = g.resendRequest()
			continue
		case err = <-errc:
		case <-timeout:
		}
		break
	}

	// The goroutine above may still be blocked in ReadFrom and will call into the
	// handle when it returns. Close the socket to unblock it, and wait for it to
	// finish before freeing.
	// No Query answered, or the Request could not be written: end the tunnel with
	// what the last Query gave. After an answered one the conn is closed already.
	g.handleMu.Lock()
	g.saveGoodbye()
	_ = g.conn.SetWriteDeadline(time.Time{}) // the caller's may have passed
	if errOwed := g.sendOwed(); err == nil && !errors.Is(errOwed, net.ErrClosed) {
		err = errOwed
	}
	g.handleMu.Unlock()
	errClose := g.conn.Close()
	<-errc
	g.freeHandle()

	// Answering the Query closed the conn already, here or in a caller's read
	// that took it. A read or Request that failed because of that is no failure.
	if errors.Is(errClose, net.ErrClosed) {
		return nil
	}
	if err == nil {
		err = errClose
	}
	return err
}

// closeIfNotActive closes a gateway that a rediscovery reset. It cannot ask for
// the Query a new goodbye is built from, so the saved one is all there is to send.
// Once the same relay has the rediscovery's Request, Close waits for that Query: the
// saved goodbye has an older nonce, which a relay that takes only the last one refuses.
func (g *Gateway) closeIfNotActive() (closed bool, err error) {
	g.handleMu.Lock()
	state := C.amt_gateway_state(g.handle)
	active := state == C.AMT_STATE_ACTIVE || state == C.AMT_STATE_REQUESTING && g.owed != nil
	if !active {
		_ = g.conn.SetWriteDeadline(time.Time{}) // the caller's may have passed
		err = g.sendOwed()
	}
	g.handleMu.Unlock() // freeHandle takes it
	if active {
		return false, nil
	}
	errClose := g.conn.Close()
	g.freeHandle()
	// A second Close, or a caller's read took the Query and closed the conn.
	if errors.Is(errClose, net.ErrClosed) {
		return true, nil
	}
	if err == nil {
		err = errClose
	}
	return true, err
}

// determineAMTmessageType extracts AMT message type from data.
func determineAMTmessageType(data []byte) m.MessageType {
	return m.MessageType(data[0])
}
