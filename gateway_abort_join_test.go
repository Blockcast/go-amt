//go:build (linux || darwin) && !ios && !android && cgo && !purego

package amt

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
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

// A keepalive's Query is lost and the data stops. The goodbye must have the nonce of
// the last Request all the same, or a relay that takes only that refuses it: the one
// that the rediscovery saves, and that of a Close which comes ahead of it.
func TestGoodbyeAfterALostKeepaliveQuery(t *testing.T) {
	for _, gFlag := range []bool{true, false} {
		for _, rediscovered := range []bool{true, false} {
			t.Run(fmt.Sprintf("G flag %v, rediscovered %v", gFlag, rediscovered), func(t *testing.T) {
				// QQIC 0x05: a 500ms keepalive.
				fr := newFakeRelay(t, func(fr *fakeRelay) { fr.gFlag = gFlag }, withLastNonceOnly(), withQueryIntervalCode(0x05))
				gw := openTestGateway(t, fr)
				reading := readQueries(gw)
				fr.dropDiscoveries.Store(1 << 30)
				requests, discoveries := fr.requests.Load(), fr.discoveries.Load()
				if rediscovered {
					fr.dropQueries.Store(1)
				} else {
					fr.dropQueries.Store(2) // the rediscovery's resend stays unanswered too
				}
				if err := gw.refreshMembership(); err != nil {
					t.Fatalf("keepalive Request: %v", err)
				}
				if rediscovered {
					waitFor(t, 5*time.Second, func() bool { return fr.discoveries.Load() > discoveries }, "the rediscovery")
					// One more would need a second round trip within the same wait.
					if n := fr.requests.Load() - requests; n != 2 {
						t.Errorf("%d Requests ahead of the rediscovery, want the keepalive's and its retransmission", n)
					}
				} else {
					waitFor(t, 5*time.Second, func() bool { return fr.requests.Load() == requests+2 }, "the resend ahead of the rediscovery")
				}

				if err := gw.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
				within(t, 2*time.Second, "the reader", reading)
				waitGoodbye(t, fr)
				if n := fr.discoveries.Load(); !rediscovered && n != discoveries {
					t.Error("a rediscovery started during the Close")
				}
			})
		}
	}
}

// readQueries answers Queries as a caller's read does, until the socket is closed.
func readQueries(gw *Gateway) (done <-chan struct{}) {
	return inBackground(func() {
		buf := make([]byte, gw.MTU)
		for {
			n, _, _, err := gw.conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if determineAMTmessageType(buf[:n]) == m.MembershipQueryType {
				_ = gw.handleMembershipQuery(buf[:n])
			}
		}
	})
}

// A relay that is gone is asked for the Query once, ahead of the first rediscovery.
// Each later one sends its own Discovery at once.
func TestRediscoveryOfADeadRelayResendsNothing(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x02)) // 200ms
	gw := openTestGateway(t, fr)
	t.Cleanup(gw.abortOpen)
	fr.dropDiscoveries.Store(1 << 30)
	fr.dropRequests.Store(1 << 30)
	before := fr.requests.Load()
	if err := gw.refreshMembership(); err != nil {
		t.Fatalf("keepalive Request: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool { return fr.discoveries.Load() >= 5 }, "four rediscoveries")
	if n := fr.requests.Load() - before; n != 2 {
		t.Errorf("%d Requests, want the keepalive's and one retransmission", n)
	}
	nonces := fr.seenDiscoveryNonces()
	slices.Sort(nonces)
	if n := len(nonces); len(slices.Compact(nonces)) != n {
		t.Error("a Discovery was sent twice")
	}
}

// The relay that answers a rediscovery may be another one, as an anycast
// address allows: the first is then told at once. The same relay keeps its
// tunnel until Close, whose goodbye has the nonce of the rediscovery's Request.
func TestRediscoveryEndsTheTunnelAtAReplacedRelay(t *testing.T) {
	for _, tc := range []struct {
		name  string
		moved bool
	}{
		{"another relay", true},
		{"same relay", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := newFakeRelay(t, withGatewayAddress(), withLastNonceOnly()) // a 1s keepalive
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

			// The next datagram is the answer to the rediscovery.
			if err := gw.conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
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
			if got, spec := first.waitTeardowns(1); len(got) != 1 || !bytes.Equal(got[0], spec) {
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

// Close must end the tunnel when its own Request gets no Query, and when a
// deadline the caller set keeps the Request from being written.
func TestCloseWithoutAQueryEndsTheTunnel(t *testing.T) {
	unanswered := func(_ *testing.T, fr *fakeRelay, _ *Gateway) { fr.dropRequests.Store(1 << 30) }
	for _, tc := range []struct {
		name     string
		opts     []fakeRelayOption
		sabotage func(*testing.T, *fakeRelay, *Gateway)
	}{
		{"unanswered Request", []fakeRelayOption{withGatewayAddress()}, unanswered},
		{"unanswered Request, no Teardown support", nil, unanswered},
		{"deadline passed", []fakeRelayOption{withGatewayAddress()}, func(_ *testing.T, _ *fakeRelay, gw *Gateway) {
			_ = gw.conn.SetDeadline(time.Now().Add(-time.Second))
		}},
		// QQIC 0x05: the gateway rediscovers after 500ms without data.
		{"deadline passed during a rediscovery", []fakeRelayOption{withGatewayAddress(), withQueryIntervalCode(0x05)},
			func(t *testing.T, fr *fakeRelay, gw *Gateway) {
				before := fr.discoveries.Load()
				fr.dropDiscoveries.Store(1 << 30)
				waitFor(t, 2*time.Second, func() bool { return fr.discoveries.Load() > before }, "the rediscovery")
				_ = gw.conn.SetDeadline(time.Now().Add(-time.Second))
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fr := newFakeRelay(t, tc.opts...)
			gw := openTestGateway(t, fr)
			fr.waitUpdates(1)
			_, spec := fr.waitTeardowns(0)
			<-fr.updateCh // Open's join
			tc.sabotage(t, fr, gw)

			// A passed write deadline is still reported; the goodbye must go out anyway.
			if err := gw.Close(); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("Close: %v", err)
			}
			if tc.opts != nil {
				if got, _ := fr.waitTeardowns(1); len(got) != 1 || !bytes.Equal(got[0], spec) {
					t.Errorf("Teardowns = %x\nwant one of %x", got, spec)
				}
				return
			}
			u, err := fr.WaitForUpdate(2 * time.Second)
			if err != nil {
				t.Fatalf("Close sent no leave: %v", err)
			}
			if rt, _, _ := firstRecord(u); rt != m.IGMPv3BlockOldSources {
				t.Errorf("Close sent record type %d, want BLOCK_OLD_SOURCES", rt)
			}
		})
	}
}

// A rediscovery reaches the same relay. From a new endpoint the old tunnel is
// ended; from an unchanged one it is reused.
func TestRediscoveryFromANewEndpointEndsTheOldTunnel(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []fakeRelayOption
		want int
	}{
		{"new endpoint", []fakeRelayOption{withRebinding()}, 1},
		{"unchanged endpoint", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// QQIC 0x05: a 500ms keepalive.
			fr := newFakeRelay(t, append(tc.opts, withGatewayAddress(), withQueryIntervalCode(0x05))...)
			gw := openTestGateway(t, fr)
			fr.waitUpdates(1)
			_, spec := fr.waitTeardowns(0)

			readAnswer(t, gw, m.RelayAdvertisementType, gw.handleRelayAdvertisement)
			readAnswer(t, gw, m.MembershipQueryType, gw.handleMembershipQuery)
			// A Teardown would have been sent before this Update.
			fr.waitUpdates(2)
			if tc.want > 0 {
				fr.waitTeardowns(tc.want)
			}
			got, _ := fr.waitTeardowns(0)
			if len(got) != tc.want || tc.want == 1 && !bytes.Equal(got[0], spec) {
				t.Errorf("Teardowns = %x\nwant %d of %x", got, tc.want, spec)
			}
			if err := gw.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
}

// readAnswer takes the next datagram, which must be of type want, and handles it
// as a caller's read would.
func readAnswer(t *testing.T, gw *Gateway, want m.MessageType, handle func([]byte) error) {
	t.Helper()
	if err := gw.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, gw.MTU)
	n, _, _, err := gw.conn.ReadFrom(buf)
	if err != nil || determineAMTmessageType(buf[:n]) != want {
		t.Fatalf("read %x, %v; want message type %d", buf[:n], err, want)
	}
	if err := handle(buf[:n]); err != nil {
		t.Fatalf("handle type %d: %v", want, err)
	}
}

// A lost handshake datagram after a rediscovery is resent on the next tick while
// data from the old tunnel keeps the relay looking alive.
func TestLostRediscoveryDatagramIsResent(t *testing.T) {
	for _, lost := range []string{"Discovery", "Request"} {
		t.Run(lost, func(t *testing.T) {
			// QQIC 0x05: a 500ms keepalive.
			fr := newFakeRelay(t, withQueryIntervalCode(0x05))
			gw := openTestGateway(t, fr)
			fr.waitUpdates(1)
			count, drop := &fr.discoveries, &fr.dropDiscoveries
			if lost == "Request" {
				count, drop = &fr.requests, &fr.dropRequests
			}
			before := count.Load()
			drop.Store(1)
			if lost == "Request" {
				// The Advertisement's handler sends the Request that is lost.
				readAnswer(t, gw, m.RelayAdvertisementType, gw.handleRelayAdvertisement)
			}
			waitFor(t, 2*time.Second, func() bool { return count.Load() > before }, "the lost "+lost)
			// What conn.go's read loop does for each data message.
			waitFor(t, 2*time.Second, func() bool {
				gw.lastData.Store(time.Now())
				return count.Load() > before+1
			}, "the "+lost+" again")
			if err := gw.loopErr.Load(); err != nil {
				t.Errorf("keepalive error: %v", err)
			}
			if lost == "Discovery" {
				fr.mu.Lock()
				defer fr.mu.Unlock()
				if n := fr.discoveryNonces; n[len(n)-1] != n[len(n)-2] {
					t.Errorf("the resent Discovery has nonce %x, want %x", n[len(n)-1], n[len(n)-2])
				}
			}
		})
	}
}
