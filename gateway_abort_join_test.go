//go:build (linux || darwin) && !ios && !android && cgo && !purego

package amt

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	m "github.com/blockcast/go-amt/messages"
)

// BLO-44822: the Rust handle must not be freed while the keepalive goroutine
// can still call into it. conn.go runs abortOpen on a gateway whose Open has
// already succeeded when the MulticastConn was closed during Open, and by then
// the keepalive goroutine is running. Signalling it is not enough; the free has
// to wait for it to return.
//
// The race detector cannot see this window: the goroutine's last handle access
// and the free are ordered through the UDP socket (internal/poll's ioSync), so
// -race stays silent. The hook below asserts the ordering directly, at the
// instant of the free. Reverting stopKeepalive to a bare flag store fails it,
// because the goroutine is then still asleep in its 100ms interval.
func TestTeardownJoinsTheKeepaliveBeforeFreeingTheHandle(t *testing.T) {
	for _, tc := range []struct {
		name     string
		teardown func(*Gateway)
	}{
		{"abortOpen", func(g *Gateway) { g.abortOpen() }},
		{"Close", func(g *Gateway) { _ = g.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// QQIC 0x01: a 100ms keepalive, so the goroutine is mid-loop at
			// teardown rather than in a 10s first sleep.
			fr := newFakeRelay(t, withQueryIntervalCode(0x01))
			addr := fr.Addr()
			gw := &Gateway{
				RelayAddr:  &addr,
				GroupAddr:  net.ParseIP("232.0.0.1"),
				SourceAddr: net.ParseIP("192.0.2.1"),
				MTU:        1500,
				Timeout:    5 * time.Second,
			}
			if err := gw.Open(); err != nil {
				t.Fatalf("Open: %v", err)
			}
			// Wait for one keepalive pass so the goroutine is provably live.
			at := fr.discoveries.Load()
			deadline := time.Now().Add(2 * time.Second)
			for fr.discoveries.Load() == at && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if fr.discoveries.Load() == at {
				t.Fatal("keepalive never ran; the test would prove nothing")
			}

			done := gw.keepaliveDone
			freed := false
			beforeHandleFree = func(g *Gateway) {
				if g != gw {
					return
				}
				freed = true
				select {
				case <-done:
				default:
					t.Error("Rust handle freed while the keepalive goroutine is still running")
				}
			}
			t.Cleanup(func() { beforeHandleFree = nil })

			tc.teardown(gw)
			if !freed {
				t.Fatal("teardown never freed the handle")
			}
		})
	}
}

// Close does not wait for a caller's read, which may still have a Query to answer
// when the handle is freed. Its call must wait for the free, and then be refused.
// The race detector cannot see this either: it takes any two cgo calls as ordered.
func TestAReadThatOutlivesCloseCannotUseTheHandleBeingFreed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		teardown func(*Gateway)
	}{
		{"abortOpen", func(g *Gateway) { g.abortOpen() }},
		{"Close", func(g *Gateway) { _ = g.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fr := newFakeRelay(t, withGatewayAddress())
			addr := fr.Addr()
			gw := &Gateway{
				RelayAddr:  &addr,
				GroupAddr:  net.ParseIP("232.0.0.1"),
				SourceAddr: net.ParseIP("192.0.2.1"),
				MTU:        1500,
				Timeout:    5 * time.Second,
			}
			if err := gw.Open(); err != nil {
				t.Fatalf("Open: %v", err)
			}
			query := make([]byte, 32)
			query[0] = byte(m.MembershipQueryType)
			late := make(chan error, 1)
			beforeHandleFree = func(g *Gateway) {
				if g != gw {
					return
				}
				g.awaitingQuery = true // so the read reaches the library; handleMu is held
				go func() { late <- g.handleMembershipQuery(query) }()
				select {
				case err := <-late:
					t.Errorf("a read used the handle while it was being freed: %v", err)
					late <- err
				case <-time.After(200 * time.Millisecond):
				}
			}
			t.Cleanup(func() { beforeHandleFree = nil })

			tc.teardown(gw)
			const nullPointer = "failed to handle query: 7"
			if err := <-late; err == nil || err.Error() != nullPointer {
				t.Errorf("a read after the free = %v, want %q", err, nullPointer)
			}
		})
	}
}

// The fake relay's Query has no G flag, so the crate answers Teardown with
// AMT_RESULT_NO_GATEWAY_ADDRESS; a graceful Close must not report that as failure.
func TestCloseSucceedsWhenRelayQueryLacksGatewayFlag(t *testing.T) {
	fr := newFakeRelay(t)
	addr := fr.Addr()
	gw := &Gateway{
		RelayAddr:  &addr,
		GroupAddr:  net.ParseIP("232.0.0.1"),
		SourceAddr: net.ParseIP("192.0.2.1"),
		MTU:        1500,
		Timeout:    5 * time.Second,
	}
	if err := gw.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	// Open's join Update may still be in flight; wait for it so it isn't mistaken for one sent by Close.
	if _, err := fr.WaitForUpdate(2 * time.Second); err != nil {
		t.Fatalf("Open's join Update never reached the relay: %v", err)
	}
	fr.DrainUpdates()
	if err := gw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// The relay takes no Teardown, so Close must leave, and not refresh the membership timer with a join first.
	u, err := fr.WaitForUpdate(2 * time.Second)
	if err != nil {
		t.Fatalf("Close sent no leave to a relay without Teardown support: %v", err)
	}
	if rt, _, _ := firstRecord(u); rt != m.IGMPv3BlockOldSources {
		t.Errorf("Close sent record type %d, want BLOCK_OLD_SOURCES", rt)
	}
}

// Close's Teardown needs a fresh Query. Its one Request is resent when lost, is
// not repeated for every data message still unread, and does not inherit a read
// deadline the caller left expired.
func TestCloseResendsALostRequest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		unread  int
		lost    int64
		expired bool
	}{
		{name: "quiet stream", lost: 1},
		{name: "busy stream", unread: 20, lost: 1},
		{name: "expired deadline", expired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fr := newFakeRelay(t, withGatewayAddress())
			addr := fr.Addr()
			gw := &Gateway{
				RelayAddr:  &addr,
				GroupAddr:  testHarnessGroup.AsSlice(),
				SourceAddr: testHarnessSource.AsSlice(),
				MTU:        1500,
				Timeout:    5 * time.Second,
			}
			if err := gw.Open(); err != nil {
				t.Fatalf("Open: %v", err)
			}
			for range tc.unread {
				fr.SendData(testHarnessSource, testHarnessGroup, 4321, testHarnessPort, []byte("data"))
			}
			if tc.expired {
				if err := gw.conn.SetReadDeadline(time.Now()); err != nil {
					t.Fatalf("SetReadDeadline: %v", err)
				}
			}
			before := fr.requests.Load()
			fr.dropRequests.Store(tc.lost)

			if err := gw.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
			fr.waitTeardowns(1)
			if n := fr.requests.Load() - before; n != tc.lost+1 {
				t.Errorf("Close sent %d Requests, want %d", n, tc.lost+1)
			}
		})
	}
}

// A caller blocked in a read takes the Query that Close asked for, and tears the
// tunnel down with it. Close must not report the socket that closed as a
// failure, nor a resend the library then refuses, nor end the read with a
// timeout when its first Request is lost.
func TestCloseSucceedsWhenAReaderTakesTheQuery(t *testing.T) {
	for _, tc := range []struct {
		name   string
		lost   int64
		answer time.Duration // how long the reader takes to answer the Query
	}{
		{name: "prompt Query"},
		{name: "lost Request", lost: 1},
		{name: "refused resend", answer: handshakeRetransmit + 200*time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			betweenQueryAndUpdate = func(g *Gateway) {
				if g.leave.Load() {
					time.Sleep(tc.answer)
				}
			}
			t.Cleanup(func() { betweenQueryAndUpdate = nil })
			fr := newFakeRelay(t, withGatewayAddress())
			mc := &MulticastConn{
				SrcAddr:   netip.MustParseAddr("192.0.2.1"),
				GroupAddr: netip.MustParseAddr("232.0.0.1"),
				GroupPort: 5005,
				IFace:     &net.Interface{Name: "gonotexist0", MTU: 1500},
				RelayAddr: fr.Addr(),
				Mode:      AMTModeTunnel,
			}
			if err := mc.Open(); err != nil {
				t.Fatalf("Open: %v", err)
			}
			read := make(chan error, 1)
			go func() {
				_, _, err := mc.ReadFrom(make([]byte, 1500))
				read <- err
			}()
			time.Sleep(100 * time.Millisecond) // let the read block
			fr.dropRequests.Store(tc.lost)

			if err := mc.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
			if err := <-read; !errors.Is(err, net.ErrClosed) {
				t.Errorf("ReadFrom = %v, want net.ErrClosed", err)
			}
			fr.waitTeardowns(1)
			if err := mc.Close(); err != nil {
				t.Errorf("second Close: %v", err)
			}
		})
	}
}

// Close must read the G flag linux-amt sets (0x01) and leave with a Teardown;
// reading it as absent, it closed the socket and the relay streamed on to it.
func TestCloseTearsTheTunnelDownAtARelayWithTheGatewayFlag(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress())
	addr := fr.Addr()
	gw := &Gateway{
		RelayAddr:  &addr,
		GroupAddr:  net.ParseIP("232.0.0.1"),
		SourceAddr: net.ParseIP("192.0.2.1"),
		MTU:        1500,
		Timeout:    5 * time.Second,
	}
	if err := gw.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got, spec := fr.waitTeardowns(1)
	if len(got) != 1 || len(spec) != 30 || !bytes.Equal(got[0], spec) {
		t.Errorf("Teardowns = %x\nwant one of %x", got, spec)
	}
}

// A keepalive Query reporting a new gateway endpoint owes a Teardown for the old
// one, ahead of the Update (RFC 7450 section 5.2.3.7.1).
func TestGatewayTearsTheOldTunnelDownWhenTheEndpointMoves(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withRebinding(), withQueryIntervalCode(0x7f))
	addr := fr.Addr()
	gw := &Gateway{
		RelayAddr:  &addr,
		GroupAddr:  net.ParseIP("232.0.0.1"),
		SourceAddr: net.ParseIP("192.0.2.1"),
		MTU:        1500,
		Timeout:    5 * time.Second,
	}
	if err := gw.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	if _, err := fr.WaitForUpdate(2 * time.Second); err != nil {
		t.Fatalf("Open's Update: %v", err)
	}
	_, first := fr.waitTeardowns(0)

	if err := gw.refreshMembership(); err != nil {
		t.Fatalf("refreshMembership: %v", err)
	}
	if err := gw.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	query := make([]byte, gw.MTU)
	n, _, _, err := gw.conn.ReadFrom(query)
	if err != nil {
		t.Fatalf("the Query: %v", err)
	}
	if err := gw.handleMembershipQuery(query[:n]); err != nil {
		t.Fatalf("handleMembershipQuery: %v", err)
	}
	if _, err := fr.WaitForUpdate(2 * time.Second); err != nil {
		t.Fatalf("the keepalive's Update: %v", err)
	}
	if got, _ := fr.waitTeardowns(0); len(got) != 1 || !bytes.Equal(got[0], first) {
		t.Errorf("Teardowns = %x\nwant one of %x", got, first)
	}

	// A late copy of the first Query answers no Request.
	if err := gw.handleMembershipQuery(fr.lateQuery(first)); !rejected(err) {
		t.Errorf("late Query: %v, want it rejected", err)
	}
}

// A connection closed while its handshake is in flight has joined by the time
// Open sees it, so it must still leave.
func TestCloseDuringTheHandshakeTearsTheTunnelDown(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withQueryDelay(200*time.Millisecond))
	mc := &MulticastConn{
		SrcAddr:   netip.MustParseAddr("192.0.2.1"),
		GroupAddr: netip.MustParseAddr("232.0.0.1"),
		GroupPort: 5005,
		IFace:     &net.Interface{Name: "gonotexist0", MTU: 1500},
		RelayAddr: fr.Addr(),
		Mode:      AMTModeTunnel,
	}
	opened := make(chan error, 1)
	go func() { opened <- mc.Open() }()
	waitFor(t, 5*time.Second, func() bool { return fr.requests.Load() > 0 }, "the Request")
	if err := mc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-opened; !errors.Is(err, net.ErrClosed) {
		t.Errorf("Open = %v, want net.ErrClosed", err)
	}
	if got, spec := fr.waitTeardowns(1); len(got) != 1 || !bytes.Equal(got[0], spec) {
		t.Errorf("Teardowns = %x\nwant one of %x", got, spec)
	}
}

func openTestGateway(t *testing.T, fr *fakeRelay) *Gateway {
	t.Helper()
	addr := fr.Addr()
	gw := &Gateway{
		RelayAddr:  &addr,
		GroupAddr:  net.ParseIP("232.0.0.1"),
		SourceAddr: net.ParseIP("192.0.2.1"),
		MTU:        1500,
		Timeout:    5 * time.Second,
	}
	if err := gw.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	return gw
}

// A silent tunnel is rediscovered, which resets the state a Teardown is built
// from. Closing before the rediscovery finishes must still end the tunnel.
func TestCloseDuringAnUnansweredRediscoveryEndsTheTunnel(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []fakeRelayOption
	}{
		{"Teardown", []fakeRelayOption{withGatewayAddress()}},
		{"leave without Teardown support", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// QQIC 0x01: a 100ms keepalive. Nothing reads the socket, so the
			// rediscovery is never answered.
			fr := newFakeRelay(t, append(tc.opts, withQueryIntervalCode(0x01))...)
			gw := openTestGateway(t, fr)
			if _, err := fr.WaitForUpdate(2 * time.Second); err != nil {
				t.Fatalf("Open's join Update never reached the relay: %v", err)
			}
			// Two rediscoveries: the second must not lose what the first saved.
			waitFor(t, 2*time.Second, func() bool { return fr.discoveries.Load() >= 3 }, "two rediscoveries")
			// Nothing that ends the tunnel may be sent before Close: the relay
			// has had Open's join Update and nothing since.
			fr.mu.Lock()
			updates := len(fr.updates)
			fr.mu.Unlock()
			if got, _ := fr.waitTeardowns(0); len(got) != 0 || updates != 1 {
				t.Fatalf("before Close: Teardowns = %x, %d Updates; want none and the join", got, updates)
			}

			if err := gw.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if tc.opts != nil {
				if got, spec := fr.waitTeardowns(1); len(got) != 1 || !bytes.Equal(got[0], spec) {
					t.Errorf("Teardowns = %x\nwant one of %x", got, spec)
				}
			} else {
				u, err := fr.WaitForUpdate(2 * time.Second)
				if err != nil {
					t.Fatalf("Close sent no leave: %v", err)
				}
				if rt, _, _ := firstRecord(u); rt != m.IGMPv3BlockOldSources {
					t.Errorf("Close sent record type %d, want BLOCK_OLD_SOURCES", rt)
				}
			}
			if err := gw.Close(); err != nil {
				t.Errorf("second Close: %v", err)
			}
		})
	}
}

// The relay that answers a rediscovery may be another one, as an anycast
// address allows: the first is then told at once. The same relay keeps its
// tunnel until Close.
func TestRediscoveryEndsTheTunnelAtAReplacedRelay(t *testing.T) {
	for _, tc := range []struct {
		name  string
		moved bool
	}{
		{"another relay", true},
		{"same relay", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// QQIC 0x05: a 500ms keepalive.
			first := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x05))
			next := first
			if tc.moved {
				// The advertisement carries no port, so the second relay
				// shares the first one's on another loopback address.
				next = newFakeRelay(t, withGatewayAddress(), func(fr *fakeRelay) {
					fr.listenAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: first.Addr().Port}
				})
			}
			gw := openTestGateway(t, first)
			if tc.moved {
				first.advertise(net.IPv4(127, 0, 0, 2))
			}
			requests := next.requests.Load()
			// Taken now: a Request after the rediscovery changes what it is.
			_, spec := first.waitTeardowns(0)

			// The next datagram is the answer to the rediscovery.
			if err := gw.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			buf := make([]byte, gw.MTU)
			n, _, _, err := gw.conn.ReadFrom(buf)
			if err != nil || determineAMTmessageType(buf[:n]) != m.RelayAdvertisementType {
				t.Fatalf("read %x, %v; want a Relay Advertisement", buf[:n], err)
			}
			if err := gw.handleRelayAdvertisement(buf[:n]); err != nil {
				t.Fatalf("handleRelayAdvertisement: %v", err)
			}
			// A Teardown would have been sent before this Request.
			waitFor(t, 2*time.Second, func() bool { return next.requests.Load() > requests }, "the Request")
			want := 0
			if tc.moved {
				want = 1
				first.waitTeardowns(want)
			}
			if got, _ := first.waitTeardowns(0); len(got) != want {
				t.Fatalf("%d Teardowns before Close, want %d", len(got), want)
			}

			if err := gw.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if got, _ := first.waitTeardowns(1); len(got) != 1 || !bytes.Equal(got[0], spec) {
				t.Errorf("Teardowns = %x\nwant one of %x", got, spec)
			}
			if tc.moved {
				if got, _ := next.waitTeardowns(0); len(got) != 0 {
					t.Errorf("the second relay, which holds no tunnel yet, got Teardowns %x", got)
				}
			}
		})
	}
}
