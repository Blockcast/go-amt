package amt

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/blockcast/go-amt/messages"
)

var (
	testHarnessSource = netip.MustParseAddr("10.1.2.3")
	testHarnessGroup  = netip.MustParseAddr("232.1.2.3")
)

const testHarnessPort = 5004

// packetSourceIP unwraps the concrete address a delivered packet carries.
func packetSourceIP(t *testing.T, p *DataPacket) net.IP {
	t.Helper()
	ua, ok := p.Source.(*net.UDPAddr)
	if !ok {
		t.Fatalf("packet source is %T, want *net.UDPAddr", p.Source)
	}
	return ua.IP
}

// TestFakeRelayCompletesHandshake exercises the Relay Discovery -> Relay
// Advertisement -> Request -> Membership Query legs with no external relay.
func TestFakeRelayCompletesHandshake(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	if got := rm.State(); got != RelayStateActive {
		t.Fatalf("state after handshake = %v, want %v", got, RelayStateActive)
	}
	if n := fr.advertised.Load(); n != 1 {
		t.Errorf("relay advertisements sent = %d, want 1", n)
	}
	if n := fr.queried.Load(); n != 1 {
		t.Errorf("membership queries sent = %d, want 1", n)
	}
}

// openWithin opens rm against its fake relay and fails the test on error.
func openWithin(t *testing.T, rm *RelayManager, d time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}
	if got := rm.State(); got != RelayStateActive {
		t.Fatalf("state after handshake = %v, want %v", got, RelayStateActive)
	}
}

// TestHandshakeRetransmitsLostDiscovery pins Relay Discovery retransmission
// (RFC 7450 section 5.2.3.4.3). One lost Discovery used to fail Open after 10s,
// which stopped blockcast-shreds at startup (BLO-41383). The resent Discovery
// keeps the first one's nonce (section 5.2.3.4.5), but this test cannot tell:
// the relay drops the first copy, so a fresh nonce would be echoed and accepted
// too. TestHandshakeIgnoresLateDuplicateAdvertisement is what pins it.
func TestHandshakeRetransmitsLostDiscovery(t *testing.T) {
	fr := newFakeRelay(t, withLostDiscoveries(1))
	openWithin(t, newTestManager(t, fr), handshakeTimeout)

	if n := fr.discoveries.Load(); n != 2 {
		t.Errorf("Relay Discoveries the relay saw = %d, want 2: the lost one and its retransmission", n)
	}
	if n := fr.advertised.Load(); n != 1 {
		t.Errorf("relay advertisements sent = %d, want 1", n)
	}
}

// TestHandshakeRetransmitsLostRequest is the Request half (RFC 7450 section
// 5.2.3.5.3). The resent Request keeps its nonce, so the Membership Query that
// answers it passes HandleQuery's nonce check.
func TestHandshakeRetransmitsLostRequest(t *testing.T) {
	fr := newFakeRelay(t, withLostRequests(1))
	openWithin(t, newTestManager(t, fr), handshakeTimeout)

	if n := fr.requests.Load(); n != 2 {
		t.Errorf("Requests the relay saw = %d, want 2: the lost one and its retransmission", n)
	}
	if n := fr.queried.Load(); n != 1 {
		t.Errorf("membership queries sent = %d, want 1", n)
	}
}

// TestKeepaliveWaitsForTheAnswerToAQuery holds the lock of answerQuery past a tick.
func TestKeepaliveWaitsForTheAnswerToAQuery(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(5)) // 500 ms
	rm := newTestManager(t, fr)
	mustOpen(t, rm)

	rm.queryMu.Lock()
	before := fr.requests.Load()
	time.Sleep(750 * time.Millisecond)
	during := fr.requests.Load() - before
	rm.queryMu.Unlock()
	if during != 0 {
		t.Errorf("Requests sent while a Query is answered = %d, want 0", during)
	}
	waitFor(t, 2*time.Second, func() bool { return fr.requests.Load() > before }, "the keepalive after it")
}

// sendKeepalive sends a Request as keepaliveLoop does, and returns its nonce.
func sendKeepalive(t *testing.T, rm *RelayManager) (nonce []byte) {
	t.Helper()
	request, err := rm.sendKeepalive()
	if err != nil {
		t.Fatalf("keepalive Request: %v", err)
	}
	return request[4:8]
}

// keepaliveUpdate sends a keepalive Request and returns the first Update for its Query.
// With cgo every Update has the nonce that tells, so it waits for the Request too.
func keepaliveUpdate(t *testing.T, fr *fakeRelay, rm *RelayManager) []byte {
	t.Helper()
	fr.DrainUpdates()
	before := fr.requests.Load()
	nonce := sendKeepalive(t, rm)
	waitFor(t, 2*time.Second, func() bool { return fr.requests.Load() > before }, "the keepalive's Request")
	for {
		u, err := fr.WaitForUpdate(2 * time.Second)
		if err != nil {
			t.Fatalf("the keepalive's Update: %v", err)
		}
		if bytes.Equal(u[8:12], nonce) {
			return u
		}
	}
}

// TestLateAnswerToAResentRequestIsRefused: the endpoint moves between the two
// copies of a handshake's Request, so their answers name two endpoints. Whichever
// comes second, the tunnel at the newer one stays up, and no keepalive is needed to
// get there.
func TestLateAnswerToAResentRequestIsRefused(t *testing.T) {
	for family, opts := range map[string][]fakeRelayOption{"ipv4": nil, "ipv6": {withIPv6()}} {
		for _, olderFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, older answer first %v", family, olderFirst), func(t *testing.T) {
				t.Parallel()
				opts := append(slices.Clone(opts), withGatewayAddress(), withLostRequests(1), withQueryIntervalCode(0x7f))
				if olderFirst {
					opts = append(opts, withRebinding()) // the relay sees the new endpoint from its second answer on
				}
				fr := newFakeRelay(t, opts...)
				rm := newTestManager(t, fr)
				rm.reportRetransmitDelay = func() time.Duration { return time.Hour }

				// check completes a handshake that resends its Request, delivers the other
				// answer late, and wants teardowns more Teardowns once that is dealt with,
				// after a join. It returns the Update that answered the first one.
				check := func(handshake func(), teardowns int) []byte {
					t.Helper()
					before, _ := fr.waitTeardowns(0)
					handshake()
					u, err := fr.WaitForUpdate(2 * time.Second)
					if err != nil {
						t.Fatalf("the handshake's Update: %v", err)
					}
					data := rm.lastDataMessage.Load()
					fr.sendRaw(slices.Concat([]byte{0x04, 0x01, u[2] ^ 0xff}, u[3:12], fr.encapsulatedIGMPQuery(), []byte{0xc3, 0x50}, v6Source.AsSlice()))
					fr.SendData(testHarnessSource, testHarnessGroup, testHarnessPort, testHarnessPort, []byte("data"))
					waitFor(t, 2*time.Second, func() bool { return rm.lastDataMessage.Load().After(data) }, "the data behind the late answer")
					subscribeActive(t, rm, SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort})
					fr.waitTeardowns(len(before) + teardowns)
					keepaliveUpdate(t, fr, rm)
					if got, _ := fr.waitTeardowns(0); len(got) != len(before)+teardowns {
						t.Errorf("Teardowns = %x\nwant %d after %x", got, teardowns, before)
					}
					return u
				}

				open := func() { mustOpen(t, rm) }
				if !olderFirst {
					check(open, 0)
				} else {
					u := check(open, 1)
					if got, _ := fr.waitTeardowns(1); !bytes.Equal(got[0][2:12], u[2:12]) {
						t.Errorf("Teardown = %x, want the MAC and nonce %x", got[0], u[2:12])
					}
				}
				// The reconnect tears its old tunnel down, and again at its Query. Its first answer is the newer one.
				fr.dropRequests.Store(1)
				check(rm.reconnectWithBackoff, 2)
			})
		}
	}
}

// tunnelFamilies has an (S,G) per address family, and the options for a relay reached
// over the same.
var tunnelFamilies = map[string]struct {
	key  SubscriptionKey
	opts []fakeRelayOption
}{
	"ipv4": {key: SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort}},
	"ipv6": {key: SubscriptionKey{Source: v6Source, Group: v6Groups[0], Port: v6Port}, opts: []fakeRelayOption{withIPv6()}},
}

// TestJoinsGoAheadOfTheRequestAfterAResentOne: a relay that takes only the last
// Request's nonce would refuse joins sent between that Request and its Query, on
// Open and on a reconnect.
func TestJoinsGoAheadOfTheRequestAfterAResentOne(t *testing.T) {
	for name, tc := range tunnelFamilies {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fr := newFakeRelay(t, append(slices.Clone(tc.opts), withGatewayAddress(), withLostRequests(1),
				withLastNonceOnly(), withQueryDelay(200*time.Millisecond), withQueryIntervalCode(0x7f))...)
			rm := newTestManager(t, fr)
			rm.reportRetransmitDelay = func() time.Duration { return time.Hour }
			update := func(what string) []byte {
				t.Helper()
				u, err := fr.WaitForUpdate(2 * time.Second)
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				return u
			}
			check := func(when string) {
				t.Helper()
				answer := update(when + ": the handshake's Update")
				if join := update(when + ": the join"); !bytes.Equal(join[8:12], answer[8:12]) {
					t.Errorf("%s: the relay took no join before the one with nonce %x, want one with %x", when, join[8:12], answer[8:12])
				}
				if u := update(when + ": the Update after the further Request"); bytes.Equal(u[8:12], answer[8:12]) {
					t.Errorf("%s: another Update with nonce %x, want a new one", when, u[8:12])
				}
			}

			mustOpen(t, rm)
			subscribeActive(t, rm, tc.key)
			check("Open")
			fr.dropRequests.Store(1)
			rm.reconnectWithBackoff()
			check("reconnect")
			want := int64(6) // per handshake the lost one, its retransmission and one more
			if n := fr.requests.Load(); n != want {
				t.Errorf("%d Requests, want %d", n, want)
			}
		})
	}
}

// TestNoFurtherRequestWithoutNeed: no late answer can end the tunnel without the G
// flag, or if the Request went out once. A further Request would be here ahead of the
// keepalive's.
func TestNoFurtherRequestWithoutNeed(t *testing.T) {
	for name, opt := range map[string]fakeRelayOption{"no G flag": withLostRequests(1), "one Request": withGatewayAddress()} {
		t.Run(name, func(t *testing.T) {
			fr := newFakeRelay(t, opt, withQueryIntervalCode(0x7f))
			rm := newTestManager(t, fr)
			mustOpen(t, rm)
			before := fr.requests.Load()
			subscribeActive(t, rm, tunnelFamilies["ipv4"].key)
			keepaliveUpdate(t, fr, rm)
			if n := fr.requests.Load() - before; n != 1 {
				t.Errorf("%d Requests after the handshake, want only the keepalive's", n)
			}
		})
	}
}

// TestKeepaliveReplacesTheRequestAfterAResentOne: with nothing subscribed until the
// first keepalive, the Request held for the joins is no longer the last one.
func TestKeepaliveReplacesTheRequestAfterAResentOne(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withLostRequests(1), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	mustOpen(t, rm)
	keepaliveUpdate(t, fr, rm)
	subscribeActive(t, rm, tunnelFamilies["ipv4"].key)
	keepaliveUpdate(t, fr, rm)
	if n := fr.requests.Load(); n != 4 {
		t.Errorf("%d Requests, want 4: the lost one, its retransmission and two keepalives", n)
	}
}

// TestUnansweredKeepaliveRequestIsResent: until its Query, a relay that takes only
// the last Request's nonce refuses joins, so the same Request goes out again. Both
// copies can be answered, so one more follows the answer.
func TestUnansweredKeepaliveRequestIsResent(t *testing.T) {
	answered := make(chan []byte, 16)
	fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f),
		withBeforeAnswer(func(_ *fakeRelay, _ *net.UDPAddr, msg []byte) {
			if m.MessageType(msg[0]&0x0F) == m.RequestType {
				answered <- slices.Clone(msg[4:8])
			}
		}))
	rm := newTestManager(t, fr)
	mustOpen(t, rm)
	subscribeActive(t, rm, tunnelFamilies["ipv4"].key)
	<-answered // the handshake's

	next := func(what string) []byte {
		t.Helper()
		select {
		case nonce := <-answered:
			return nonce
		case <-time.After(4 * time.Second):
			t.Fatalf("no %s", what)
			return nil
		}
	}
	fr.dropRequests.Store(1)
	nonce := sendKeepalive(t, rm)
	if got := next("resent Request"); !bytes.Equal(got, nonce) {
		t.Errorf("resent nonce = %x, want %x", got, nonce)
	}
	if got := next("further Request"); bytes.Equal(got, nonce) {
		t.Errorf("further Request has nonce %x again", got)
	}
}

// TestResendBackOffIsRandom: each further copy waits between the first back-off and
// a limit that doubles (RFC 7450 section 5.2.3.5.3).
func TestResendBackOffIsRandom(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	mustOpen(t, rm)
	fr.dropRequests.Store(1 << 30)
	sendKeepalive(t, rm)

	const limit = 4 * handshakeRetransmit
	below := 0
	for range 20 {
		rm.joinMu.Lock()
		rm.resendWait, rm.resendAt = limit/2, time.Time{}
		rm.joinMu.Unlock()
		before := time.Now()
		rm.resendRequest()
		after := time.Now()
		rm.joinMu.Lock()
		due := rm.resendAt
		rm.joinMu.Unlock()
		if due.Sub(before) < handshakeRetransmit || due.Sub(after) > limit {
			t.Fatalf("the next copy is due in %v, want between %v and %v", due.Sub(after), handshakeRetransmit, limit)
		}
		if due.Sub(before) < limit*3/4 {
			below++
		}
	}
	if below == 0 {
		t.Errorf("20 back-offs were all near the limit of %v", limit)
	}

	// A new Request is due sooner than a copy far into its back-off.
	rm.joinMu.Lock()
	rm.resendAt = time.Now().Add(time.Hour)
	rm.joinMu.Unlock()
	if wait := rm.resendRequest(); wait > handshakeRetransmit {
		t.Errorf("the loop looks again in %v, want within %v", wait, handshakeRetransmit)
	}
}

// TestResendGoesOutWhenDue: rounded up to the loop's next whole second, the random
// back-off after the second copy would always be 2s.
func TestResendGoesOutWhenDue(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	mustOpen(t, rm)
	fr.dropRequests.Store(1 << 30)
	before := fr.requests.Load()
	sendKeepalive(t, rm)
	arrived := func(copies int64) {
		t.Helper()
		waitFor(t, 4*time.Second, func() bool { return fr.requests.Load() >= before+copies }, "the next copy")
	}
	arrived(2)
	rm.joinMu.Lock()
	due := time.Now().Add(handshakeRetransmit + 100*time.Millisecond)
	rm.resendAt = due
	rm.joinMu.Unlock()
	arrived(3)
	if late := time.Since(due); late < 0 || late > 500*time.Millisecond {
		t.Errorf("the third copy came %v after it was due", late)
	}
}

// TestFurtherRequestsEndOnASlowPath: every Request here is resent before its
// Query arrives, and that must not earn another one for ever.
func TestFurtherRequestsEndOnASlowPath(t *testing.T) {
	t.Parallel()
	fr := newFakeRelay(t, withGatewayAddress(), withQueryDelay(2200*time.Millisecond), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	mustOpen(t, rm)
	subscribeActive(t, rm, tunnelFamilies["ipv4"].key)
	// The chain is over within 4.5s; the first keepalive is due at 12.7s.
	time.Sleep(6 * time.Second)
	n := fr.requests.Load()
	time.Sleep(4 * time.Second)
	if got := fr.requests.Load(); got != n {
		t.Errorf("Requests went from %d to %d with no keepalive due", n, got)
	}
}

// TestWaitLeavesWaitsForLeavesTheRelayTakes: a relay that takes only the last
// Request's nonce refuses both copies of a leave that come before its Query. Two
// more go out after the Query, and WaitLeaves returns only then. With no Request
// outstanding it does not wait for a keepalive.
func TestWaitLeavesWaitsForLeavesTheRelayTakes(t *testing.T) {
	for name, tc := range tunnelFamilies {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fr := newFakeRelay(t, append(slices.Clone(tc.opts), withLastNonceOnly(),
				withQueryDelay(300*time.Millisecond), withQueryIntervalCode(0x7f))...)
			rm := newTestManager(t, fr)
			rm.reportRetransmitDelay = func() time.Duration { return 50 * time.Millisecond }
			mustOpen(t, rm)
			leave := func(when string, want int) {
				t.Helper()
				if err := rm.Unsubscribe(tc.key); err != nil {
					t.Fatalf("%s: Unsubscribe: %v", when, err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if err := rm.WaitLeaves(ctx); err != nil {
					t.Fatalf("%s: WaitLeaves: %v", when, err)
				}
				waitFor(t, 100*time.Millisecond, func() bool {
					fr.mu.Lock()
					defer fr.mu.Unlock()
					got := 0
					for _, u := range fr.updates {
						if isLeave(u) {
							got++
						}
					}
					return got == want
				}, fmt.Sprintf("%s: %d leaves the relay took", when, want))
			}

			subscribeActive(t, rm, tc.key)
			leave("after the handshake", 2)
			subscribeActive(t, rm, tc.key)
			sendKeepalive(t, rm)
			leave("before the Query", 4)
			subscribeActive(t, rm, tc.key)
			leave("after the Query", 6)
		})
	}
}

// TestWaitLeavesEndsWithTheTunnel: the Query that a leave waits for does not come
// any more once the tunnel is given up or Open's context is done.
func TestWaitLeavesEndsWithTheTunnel(t *testing.T) {
	for _, byContext := range []bool{false, true} {
		t.Run(fmt.Sprintf("context %v", byContext), func(t *testing.T) {
			fr := newFakeRelay(t, withQueryIntervalCode(0x7f))
			rm := newTestManager(t, fr)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := rm.Open(ctx); err != nil {
				t.Fatalf("Open: %v", err)
			}
			key := tunnelFamilies["ipv4"].key
			subscribeActive(t, rm, key)
			fr.dropRequests.Store(1)
			sendKeepalive(t, rm)
			if err := rm.Unsubscribe(key); err != nil {
				t.Fatalf("Unsubscribe: %v", err)
			}
			if byContext {
				cancel()
			} else {
				rm.sendTeardown()
			}
			wait, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			if err := rm.WaitLeaves(wait); err != nil {
				t.Errorf("WaitLeaves: %v", err)
			}
		})
	}
}

// TestWaitLeavesWithoutNeed: it waits neither for a Query that has no leave to repeat,
// nor for a keepalive to repeat a leave that failed to go out.
func TestWaitLeavesWithoutNeed(t *testing.T) {
	fr, rm := newHookedManager(t, &hookTransport{onSend: func(b []byte) error {
		if isLeave(b) {
			return errors.New("send failed")
		}
		return nil
	}})
	mustOpen(t, rm)
	key := tunnelFamilies["ipv4"].key
	subscribeActive(t, rm, key)
	wait := func(when string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := rm.WaitLeaves(ctx); err != nil {
			t.Errorf("%s: WaitLeaves: %v", when, err)
		}
	}

	fr.dropRequests.Store(1)
	sendKeepalive(t, rm)
	wait("no leave, and a Request outstanding")
	keepaliveUpdate(t, fr, rm)
	if err := rm.Unsubscribe(key); err == nil {
		t.Error("Unsubscribe hid that its leave failed")
	}
	wait("a leave that failed, and no Request outstanding")
}

// TestNextQueryRepeatsALeave: Linux before 7.4 takes an Update only with the nonce
// of the last Request it got, so it refuses a leave sent ahead of the answer. The
// leave goes out again with that answer's nonce, once, and only while nobody has
// subscribed to its (S,G) again. The Teardown for a new endpoint still comes first.
func TestNextQueryRepeatsALeave(t *testing.T) {
	for name, tc := range tunnelFamilies {
		t.Run(name, func(t *testing.T) {
			var failing atomic.Int32 // how many of the next leaves fail to go out
			fr, rm := newHookedManager(t, &hookTransport{onSend: func(b []byte) error {
				if isLeave(b) && failing.Add(-1) >= 0 {
					return errors.New("send failed")
				}
				return nil
			}}, append(slices.Clone(tc.opts), withRebinding())...)
			mustOpen(t, rm)
			// leaveBeforeQuery leaves while a Request is outstanding.
			leaveBeforeQuery := func() {
				t.Helper()
				subscribeActive(t, rm, tc.key)
				fr.dropRequests.Store(1)
				sendKeepalive(t, rm)
				if err := rm.Unsubscribe(tc.key); err != nil {
					t.Fatalf("Unsubscribe: %v", err)
				}
				waitForLeave(t, fr)
			}

			leaveBeforeQuery()
			if u := keepaliveUpdate(t, fr, rm); !isLeave(u) {
				t.Errorf("the next Query was answered with %x, want the leave again", u)
			}
			if got, _ := fr.waitTeardowns(0); len(got) != 1 {
				t.Errorf("Teardowns = %x, want 1", got)
			}
			if u := keepaliveUpdate(t, fr, rm); isLeave(u) {
				t.Errorf("the Query after that repeated the leave: %x", u)
			}

			subscribeActive(t, rm, tc.key)
			failing.Store(2)
			if err := rm.Unsubscribe(tc.key); err == nil {
				t.Error("Unsubscribe hid that its leave failed")
			}
			sendKeepalive(t, rm)
			waitFor(t, 2*time.Second, func() bool { return failing.Load() == 0 }, "the leave to fail again")
			if u := keepaliveUpdate(t, fr, rm); !isLeave(u) {
				t.Errorf("after two failures the Query was answered with %x, want the leave", u)
			}

			leaveBeforeQuery()
			other := tc.key
			other.Port++
			subscribeActive(t, rm, other)
			if u := keepaliveUpdate(t, fr, rm); isLeave(u) {
				t.Errorf("a leave undid the join that came after it: %x", u)
			}
			rm.joinMu.Lock()
			defer rm.joinMu.Unlock()
			if len(rm.left) != 0 {
				t.Errorf("the next Query would still repeat %v", rm.left)
			}
		})
	}
}

// isLeave reports whether an Update's first record is a source-specific leave,
// which IGMPv3 and MLDv2 number alike.
func isLeave(u []byte) bool {
	if rs := mldRecords(u); len(rs) > 0 {
		return byte(rs[0].RecordType) == m.IGMPv3BlockOldSources
	}
	rt, _, ok := firstRecord(u)
	return ok && rt == m.IGMPv3BlockOldSources
}

// waitForLeave waits for the next Update that is a leave.
func waitForLeave(t *testing.T, fr *fakeRelay) {
	t.Helper()
	for {
		if u, err := fr.WaitForUpdate(2 * time.Second); err != nil {
			t.Fatalf("no leave: %v", err)
		} else if isLeave(u) {
			return
		}
	}
}

// TestHandshakeIgnoresLateDuplicateAdvertisement covers an Advertisement that
// was slow rather than lost. The relay answers the first Discovery after 1.1s,
// so the gateway resends it at 1s, and answers the resent copy after 0.4s. The
// first answer lands at 1.1s and starts the Request leg. The second lands at
// 1.4s, while the gateway waits for a Query held back 2s, and must be ignored.
//
// The second Request's arrival time is what pins the advertised guard. A
// gateway that ignores the duplicate sends it as the 1s retransmission, at
// about 2.1s. One that handles it sends a fresh Request at 1.4s. The Rust
// state machine behind CGOProtocol also rejects the duplicate outright, but
// PureGoProtocol accepts it, so without this check the CGO_ENABLED=0 and
// purego lanes would not notice the guard going.
//
// Answering the original Discovery first also pins nonce reuse (RFC 7450
// section 5.2.3.4.5). A retransmission with a fresh nonce would leave the 1.1s
// answer carrying the stale one, and HandleAdvertisement rejects it.
func TestHandshakeIgnoresLateDuplicateAdvertisement(t *testing.T) {
	fr := newFakeRelay(t, withAdvertisementDelays(1100*time.Millisecond, 400*time.Millisecond), withQueryDelay(2*time.Second))
	openWithin(t, newTestManager(t, fr), handshakeTimeout)

	if n := fr.advertised.Load(); n != 2 {
		t.Errorf("relay advertisements sent = %d, want 2: the late answer and the one to the retransmission", n)
	}
	// 650ms sits between the ~0.3s a restarted Request leg gives and the 1s
	// retransmission.
	at := fr.requestArrivals()
	if len(at) < 2 {
		t.Fatalf("the relay saw %d Request(s), want 2: the gap below is what pins the guard", len(at))
	}
	if gap := at[1].Sub(at[0]); gap < 650*time.Millisecond {
		t.Errorf("second Request arrived %v after the first, want the %v retransmission: the duplicate Advertisement restarted the Request leg",
			gap.Round(time.Millisecond), handshakeRetransmit)
	}
}

// An empty datagram is legal and has no type byte. RelayManager skips one, in
// the handshake and on a live tunnel, whatever message the read buffer last
// held.
func TestEmptyDatagramsAreSkipped(t *testing.T) {
	fr := newFakeRelay(t, withBeforeAnswer(func(fr *fakeRelay, gateway *net.UDPAddr, _ []byte) {
		_, _ = fr.conn.WriteToUDP(nil, gateway)
	}))
	rm := newTestManager(t, fr)
	if err := rm.Open(t.Context()); err != nil {
		t.Fatalf("Open: %v", err)
	}

	key := SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort}
	sub := subscribeActive(t, rm, key)
	fr.sendRaw(fr.buildQuery([]byte{1, 2, 3, 4}))
	fr.sendRaw(nil)
	fr.SendData(key.Source, key.Group, key.Port, key.Port, []byte("data"))
	select {
	case p := <-sub.DataChan():
		if string(p.Data) != "data" {
			t.Errorf("payload = %q, want %q", p.Data, "data")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no data after an empty datagram")
	}
}

// TestHandshakeHonoursTransportTimeout: TransportConfig.Timeout bounds the
// handshake, retransmissions included. MulticastConn.RelayHandshakeTimeout
// reaches the RelayManager only through it, and before BLO-43016 the hard-coded
// handshakeTimeout ignored it.
func TestHandshakeHonoursTransportTimeout(t *testing.T) {
	fr := newFakeRelay(t, withLostDiscoveries(1<<30))
	cfg := DefaultRelayManagerConfig(fr.Addr())
	cfg.TransportConfig.Timeout = 1500 * time.Millisecond
	rm := NewRelayManager(cfg)
	t.Cleanup(func() { _ = rm.Close() })

	start := time.Now()
	if err := rm.Open(context.Background()); err == nil {
		t.Fatal("Open succeeded against a relay that drops every Discovery")
	}
	// The lower bound catches a budget lost on the way: a zero one fails at once.
	if d := time.Since(start); d < cfg.TransportConfig.Timeout || d > 4*time.Second {
		t.Errorf("Open failed after %v, want about the 1.5s TransportConfig.Timeout", d.Round(time.Millisecond))
	}
}

// TestHandshakeErrorCountsEveryRetransmission: a handshake that dies in the
// Request leg reports every retransmission, not just that leg's. The relay
// answers the first Discovery after 1.5s, after the 1s retransmission, and
// drops every Request. Open resends the Discovery once and the Request once (at
// 2.5s) before its 3s budget; the next resend is due at 3.5s at the earliest.
// Both timer races keep 500ms of slack: the Discovery resend at 1s against the
// first answer at 1.5s, and the Request resend at 2.5s against the 3s budget.
func TestHandshakeErrorCountsEveryRetransmission(t *testing.T) {
	fr := newFakeRelay(t, withAdvertisementDelays(1500*time.Millisecond, 800*time.Millisecond), withLostRequests(1<<30))
	cfg := DefaultRelayManagerConfig(fr.Addr())
	cfg.TransportConfig.Timeout = 3 * time.Second
	rm := NewRelayManager(cfg)
	t.Cleanup(func() { _ = rm.Close() })

	err := rm.Open(context.Background())
	if err == nil {
		t.Fatal("Open succeeded against a relay that drops every Request")
	}
	if !strings.Contains(err.Error(), "after 2 retransmissions") {
		t.Errorf("Open: %v; want 2 retransmissions, one per leg", err)
	}
}

// TestRelayManagerCloseTearsTheTunnelDown: Close sends the 30-byte Teardown, every
// field copied from the relay's Query. One naming port 0 and address 0 is
// ignored by linux-amt, which then sends the stream to the closed socket for
// minutes. A relay without the G flag supports no Teardown and gets none.
func TestRelayManagerCloseTearsTheTunnelDown(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []fakeRelayOption
		want int
	}{
		{"ipv4", []fakeRelayOption{withGatewayAddress()}, 1},
		{"ipv6", []fakeRelayOption{withGatewayAddress(), withIPv6()}, 1},
		{"no G flag", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fr := newFakeRelay(t, tc.opts...)
			rm := NewRelayManager(DefaultRelayManagerConfig(fr.Addr()))
			if err := rm.Open(context.Background()); err != nil {
				t.Fatalf("Open: %v", err)
			}
			if err := rm.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if tc.want == 0 {
				time.Sleep(200 * time.Millisecond)
			}
			got, spec := fr.waitTeardowns(tc.want)
			if len(got) != tc.want {
				t.Fatalf("%d Teardowns, want %d: %x", len(got), tc.want, got)
			}
			if tc.want == 1 && (len(spec) != 30 || !bytes.Equal(got[0], spec)) {
				t.Errorf("Teardown = %x\nwant       %x", got[0], spec)
			}
		})
	}
}

// TestCloseLeavesAtARelayWithoutTeardownSupport: with no G flag there is no
// Teardown to send, so Close leaves each subscription instead (RFC 7450 section
// 5.2.3.8). Without it the relay streams on to the closed socket.
func TestCloseLeavesAtARelayWithoutTeardownSupport(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		fr := newFakeRelay(t)
		rm := newTestManager(t, fr)
		if err := rm.Open(context.Background()); err != nil {
			t.Fatalf("Open: %v", err)
		}
		subscribeActive(t, rm, SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort})
		if err := rm.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if rt, err := fr.WaitForLeaveRecord(2 * time.Second); err != nil || rt != m.IGMPv3BlockOldSources {
			t.Errorf("leave record = %d, %v, want BLOCK_OLD_SOURCES", rt, err)
		}
	})
	t.Run("ipv6", func(t *testing.T) {
		fr := newFakeRelay(t, withIPv6())
		rm := newTestManager(t, fr)
		if err := rm.Open(context.Background()); err != nil {
			t.Fatalf("Open: %v", err)
		}
		subscribeActive(t, rm, SubscriptionKey{Source: v6Source, Group: v6Groups[0], Port: v6Port})
		if err := rm.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		waitForMLD(t, fr, m.IGMPv3BlockOldSources)
	})
}

// TestReconnectLeavesAtARelayWithoutTeardownSupport: a reconnect gives up the old
// port's tunnel, so it leaves there too.
func TestReconnectLeavesAtARelayWithoutTeardownSupport(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)
	if err := rm.Open(context.Background()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	subscribeActive(t, rm, SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort})

	rm.reconnectWithBackoff()

	if rt, err := fr.WaitForLeaveRecord(2 * time.Second); err != nil || rt != m.IGMPv3BlockOldSources {
		t.Errorf("leave record = %d, %v, want BLOCK_OLD_SOURCES", rt, err)
	}
}

// waitGoodbye waits for the message that ends the tunnel: a Teardown with the fields
// of the last Query, or a leave at a relay that does not support Teardown.
func waitGoodbye(t *testing.T, fr *fakeRelay) {
	t.Helper()
	if !fr.gFlag {
		waitForLeave(t, fr)
		return
	}
	if got, spec := fr.waitTeardowns(1); !bytes.Equal(got[0], spec) {
		t.Errorf("Teardown = %x\nwant       %x", got[0], spec)
	}
}

// TestGoodbyeWaitsForTheOutstandingQuery: until a Request's Query is here, what ends
// the tunnel has the nonce of an older Request. A relay that takes only the last one
// refuses it and sends on to the closed port.
func TestGoodbyeWaitsForTheOutstandingQuery(t *testing.T) {
	for how, end := range map[string]func(t *testing.T, rm *RelayManager, cancelOpen func()){
		"Close": func(_ *testing.T, rm *RelayManager, _ func()) { _ = rm.Close() },
		"two Closes": func(_ *testing.T, rm *RelayManager, _ func()) {
			second := inBackground(func() { _ = rm.Close() })
			_ = rm.Close()
			<-second
		},
		"Close from a callback": func(t *testing.T, rm *RelayManager, _ func()) {
			closed := make(chan struct{})
			if _, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{OnStateChange: func(_, s SubscriptionState) {
				if s == SubscriptionStateJoining {
					_ = rm.Close()
					close(closed)
				}
			}}); err != nil {
				t.Fatalf("Subscribe: %v", err)
			}
			within(t, 5*time.Second, "the Close", closed)
		},
		"the end of Open's context":    func(_ *testing.T, _ *RelayManager, cancelOpen func()) { cancelOpen() },
		"a reconnect for want of data": func(_ *testing.T, rm *RelayManager, _ func()) { go rm.reconnectWithBackoff() },
		"Close during that reconnect": func(t *testing.T, rm *RelayManager, _ func()) {
			go rm.reconnectWithBackoff()
			waitFor(t, 2*time.Second, func() bool { return rm.State() != RelayStateActive }, "the reconnect")
			_ = rm.Close()
		},
	} {
		for family, tc := range tunnelFamilies {
			for _, gFlag := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s, %s, G flag %v", how, family, gFlag), func(t *testing.T) {
					t.Parallel()
					fr := newFakeRelay(t, append(slices.Clone(tc.opts), func(fr *fakeRelay) { fr.gFlag = gFlag },
						withLastNonceOnly(), withQueryDelay(300*time.Millisecond), withQueryIntervalCode(0x7f))...)
					rm := newTestManager(t, fr)
					rm.reportRetransmitDelay = func() time.Duration { return time.Hour }
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					if err := rm.Open(ctx); err != nil {
						t.Fatalf("Open: %v", err)
					}
					subscribeActive(t, rm, tc.key)
					fr.dropDiscoveries.Store(1 << 30) // or a new tunnel's Query would be the last
					before := fr.queried.Load()
					sendKeepalive(t, rm)
					waitFor(t, 2*time.Second, func() bool { return fr.queried.Load() > before }, "the keepalive's Request")

					end(t, rm, func() {
						cancel()
						// The read loop has to go on after this.
						fr.SendData(tc.key.Source, tc.key.Group, 4321, tc.key.Port, []byte("data"))
					})
					waitGoodbye(t, fr)
				})
			}
		}
	}
}

// TestGoodbyeResendsTheRequestItWaitsFor: the Query is lost, so the same Request goes
// out again at once, as the next resend may be far away. Its answer is followed by no
// further Request, whose nonce the goodbye would miss.
func TestGoodbyeResendsTheRequestItWaitsFor(t *testing.T) {
	closeIt := func(rm *RelayManager, _ func()) { _ = rm.Close() }
	cancelIt := func(_ *RelayManager, cancelOpen func()) { cancelOpen() }
	for _, tc := range []struct {
		name   string
		end    func(rm *RelayManager, cancelOpen func())
		slow   bool
		lost   int64
		within time.Duration
	}{
		{name: "Close", end: closeIt, lost: 1, within: goodbyeWait / 2},
		{name: "Close, and the next Query is lost too", end: closeIt, lost: 2, within: goodbyeWait},
		{name: "the end of Open's context", end: cancelIt, lost: 1, within: goodbyeWait / 2},
		{name: "the end of Open's context, and the next Query is lost too", end: cancelIt, lost: 2, within: goodbyeWait},
		{name: "the end of Open's context, and a slow answer to the Query", end: cancelIt, slow: true, lost: 1, within: goodbyeWait / 2},
		{name: "a reconnect for want of data", lost: 1, within: goodbyeWait / 2,
			end: func(rm *RelayManager, _ func()) { go rm.reconnectWithBackoff() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rm *RelayManager
			fr, rm := newHookedManager(t, &hookTransport{onSend: func(b []byte) error {
				// Until the wait for that Query is over. A further Request would come after
				// this, ahead of the goodbye.
				for tc.slow && m.MessageType(b[0]&0x0F) == m.MembershipUpdateType && rm.State() == RelayStateReconnecting {
					time.Sleep(time.Millisecond)
				}
				return nil
			}}, withLastNonceOnly(), withQueryDelay(100*time.Millisecond))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := rm.Open(ctx); err != nil {
				t.Fatalf("Open: %v", err)
			}
			fr.dropQueries.Store(tc.lost)
			fr.dropDiscoveries.Store(1 << 30) // or a new tunnel's Query would be the last
			before := fr.requests.Load()
			sendKeepalive(t, rm)
			rm.joinMu.Lock()
			rm.resendAt = time.Now().Add(time.Hour)
			rm.joinMu.Unlock()
			start := time.Now()
			tc.end(rm, cancel)
			waitGoodbye(t, fr)
			if d := time.Since(start); d >= tc.within {
				t.Errorf("the goodbye came after %v, want less than %v", d, tc.within)
			}
			if n := fr.requests.Load() - before; n != tc.lost+1 {
				t.Errorf("%d Requests, want %d: the keepalive's and one copy per lost Query", n, tc.lost+1)
			}
		})
	}
}

// TestNoHeldRequestGoesOutDuringAClose: a batch may be past its state check when the
// Close starts, and the Close waits for no Request that is only held.
func TestNoHeldRequestGoesOutDuringAClose(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withLostRequests(1), withLastNonceOnly(), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	mustOpen(t, rm)
	if _, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{OnStateChange: func(_, s SubscriptionState) {
		if s == SubscriptionStateJoining {
			rm.state.Store(RelayStateClosed)
		}
	}}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	for {
		if u, err := fr.WaitForUpdate(2 * time.Second); err != nil {
			t.Fatalf("the join: %v", err)
		} else if isJoinRecord(u) {
			break
		}
	}
	rm.sendTeardown() // waits for the batch to be sent
	waitGoodbye(t, fr)
}

// TestCloseRightAfterAReconnectsJoins: nothing reads yet then, so no Query could come
// for a Request that goes out with those joins, and the relay would refuse the goodbye.
func TestCloseRightAfterAReconnectsJoins(t *testing.T) {
	fr, rm := newHookedManager(t, &hookTransport{}, withLastNonceOnly())
	mustOpen(t, rm)
	rm.joinPending.Store(true) // keeps the join for the reconnect
	if _, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{OnStateChange: func(_, s SubscriptionState) {
		if s == SubscriptionStateActive {
			_ = rm.Close()
		}
	}}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	fr.dropRequests.Store(1) // so that one more follows the resent one
	rm.reconnectWithBackoff()
	if got, spec := fr.waitTeardowns(2); !bytes.Equal(got[1], spec) {
		t.Errorf("Teardown = %x\nwant       %x", got[1], spec)
	}
}

// TestCloseGivesUpOnAQueryThatNeverComes: the goodbye goes out after goodbyeWait all
// the same, and no keepalive meanwhile.
func TestCloseGivesUpOnAQueryThatNeverComes(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	mustOpen(t, rm)
	fr.dropRequests.Store(1 << 30)
	sendKeepalive(t, rm)
	start := time.Now()
	closed := inBackground(func() { _ = rm.Close() })
	waitFor(t, time.Second, func() bool { return rm.State() == RelayStateClosed }, "the Close to start")
	if _, err := rm.sendKeepalive(); !errors.Is(err, errTunnelClosed) {
		t.Errorf("a keepalive during the Close: %v, want %v", err, errTunnelClosed)
	}
	within(t, goodbyeWait+time.Second, "Close", closed)
	if d := time.Since(start); d < goodbyeWait {
		t.Errorf("Close gave up after %v, want %v", d, goodbyeWait)
	}
	waitGoodbye(t, fr)
}

// TestReconnectGivesUpOnAQueryThatNeverComes: at a dead relay a reconnect starts one
// handshakeRetransmit later, and a Close during that wait ends with it.
func TestReconnectGivesUpOnAQueryThatNeverComes(t *testing.T) {
	for name, end := range map[string]func(t *testing.T, fr *fakeRelay, rm *RelayManager){
		"the reconnect": func(t *testing.T, fr *fakeRelay, _ *RelayManager) {
			waitFor(t, goodbyeWait, func() bool { return fr.discoveries.Load() == 2 }, "the new Discovery")
		},
		"Close": func(t *testing.T, _ *fakeRelay, rm *RelayManager) {
			waitFor(t, goodbyeWait, func() bool { return rm.State() != RelayStateActive }, "the reconnect")
			within(t, goodbyeWait, "Close", inBackground(func() { _ = rm.Close() }))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
			rm := newTestManager(t, fr)
			mustOpen(t, rm)
			fr.dropRequests.Store(1 << 30)
			sendKeepalive(t, rm)
			start := time.Now()
			go rm.reconnectWithBackoff()
			end(t, fr, rm)
			if d := time.Since(start); d < handshakeRetransmit || d >= goodbyeWait {
				t.Errorf("%s took %v, want between %v and %v", name, d, handshakeRetransmit, goodbyeWait)
			}
			waitGoodbye(t, fr)
		})
	}
}

// noRequests is a protocol that cannot build a Request.
type noRequests struct {
	AMTProtocol
	RebindTeardownReporter
}

func (noRequests) CreateRequestMessage(bool) ([]byte, error) { return nil, errors.New("no Request") }

// TestCloseWaitsForNoQueryWithoutNeed: Close returns at once when no Query can come, or
// none is wanted for the goodbye.
func TestCloseWaitsForNoQueryWithoutNeed(t *testing.T) {
	// unanswered sends a keepalive's Request that gets no answer, nor does any later one.
	unanswered := func(t *testing.T, fr *fakeRelay, rm *RelayManager) {
		fr.dropRequests.Store(1 << 30)
		sendKeepalive(t, rm)
	}
	for name, tc := range map[string]struct {
		opts    []fakeRelayOption
		before  func(t *testing.T, fr *fakeRelay, rm *RelayManager)
		goodbye bool
	}{
		"no Request outstanding": {goodbye: true, before: func(t *testing.T, fr *fakeRelay, rm *RelayManager) {
			subscribeActive(t, rm, lifecycleKey(0))
			keepaliveUpdate(t, fr, rm)
		}},
		// The one after a resent Request waits for the first join.
		"a Request not sent yet": {goodbye: true, opts: []fakeRelayOption{withLostRequests(1)},
			before: func(t *testing.T, fr *fakeRelay, rm *RelayManager) {
				fr.dropRequests.Store(1 << 30) // or an answer would hide that it was sent
				rm.joinMu.Lock()
				defer rm.joinMu.Unlock()
				if rm.heldRequest == nil {
					t.Fatal("no Request is held")
				}
			}},
		"a Request that could not be built": {goodbye: true, before: func(t *testing.T, _ *fakeRelay, rm *RelayManager) {
			rm.protocol = noRequests{rm.protocol, rm.protocol.(RebindTeardownReporter)}
			if _, err := rm.sendKeepalive(); err == nil {
				t.Fatal("the build did not fail")
			}
		}},
		"during a reconnect's handshake": {before: func(t *testing.T, fr *fakeRelay, rm *RelayManager) {
			unanswered(t, fr, rm)
			go rm.reconnectWithBackoff()
			waitFor(t, 5*time.Second, func() bool { return rm.State() == RelayStateRequesting }, "the handshake")
		}},
		"the socket fails first": {before: func(t *testing.T, fr *fakeRelay, rm *RelayManager) {
			unanswered(t, fr, rm)
			_ = rm.transport.Close()
		}},
		"the socket fails meanwhile": {before: func(t *testing.T, fr *fakeRelay, rm *RelayManager) {
			unanswered(t, fr, rm)
			go func() {
				for rm.State() != RelayStateClosed {
					time.Sleep(time.Millisecond)
				}
				_ = rm.transport.Close()
			}()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			fr := newFakeRelay(t, append(tc.opts, withGatewayAddress(), withLastNonceOnly(), withQueryIntervalCode(0x7f))...)
			rm := newTestManager(t, fr)
			mustOpen(t, rm)
			tc.before(t, fr, rm)
			within(t, goodbyeWait/2, "Close", inBackground(func() { _ = rm.Close() }))
			if tc.goodbye {
				waitGoodbye(t, fr)
			}
		})
	}
}

// TestKeepaliveQueryWithNothingSubscribedIsAnswered: an unanswered Query parks
// the Rust gateway in Querying, where it refuses the next Request and the
// Teardown.
func TestKeepaliveQueryWithNothingSubscribedIsAnswered(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	if err := rm.Open(context.Background()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := fr.WaitForUpdate(2 * time.Second); err != nil {
		t.Fatalf("the handshake's Update: %v", err)
	}

	request, err := rm.createRequest()
	if err != nil {
		t.Fatalf("createRequest: %v", err)
	}
	if err := rm.transport.Send(request); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if _, err := fr.WaitForUpdate(2 * time.Second); err != nil {
		t.Errorf("the Query a keepalive solicited got no Update: %v", err)
	}
	if err := rm.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fr.waitTeardowns(1)
}

// TestCloseWaitsForTheQueryBeingAnswered: the Rust library refuses a Teardown
// between a Query and its Update, so a Close that lands there must wait for the
// Update, or it sends neither a Teardown nor a leave.
func TestCloseWaitsForTheQueryBeingAnswered(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	if err := rm.Open(context.Background()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	// Keep the join for the Query's answer, whose callback then stops in between.
	rm.joinPending.Store(true)
	answering, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	key := SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort}
	if _, err := rm.Subscribe(key, SubscriptionCallbacks{OnStateChange: func(_, state SubscriptionState) {
		if state == SubscriptionStateJoining {
			close(answering)
			<-resume
		}
	}}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	request, err := rm.createRequest()
	if err != nil {
		t.Fatalf("createRequest: %v", err)
	}
	if err := rm.transport.Send(request); err != nil {
		t.Fatalf("Send: %v", err)
	}
	select {
	case <-answering:
	case <-time.After(2 * time.Second):
		t.Fatal("no Query was being answered")
	}

	closed := make(chan error, 1)
	go func() { closed <- rm.Close() }()
	time.Sleep(100 * time.Millisecond) // let Close reach the Teardown
	if got, _ := fr.waitTeardowns(0); len(got) != 0 {
		t.Errorf("a Teardown was sent before the Query's Update: %x", got)
	}
	release()
	if err := <-closed; err != nil {
		t.Errorf("Close: %v", err)
	}
	fr.waitTeardowns(1)
}

// TestQueryAfterTheTeardownIsNotAnswered: an Update there would ask the relay for
// the tunnel again.
func TestQueryAfterTheTeardownIsNotAnswered(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	if err := rm.Open(context.Background()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := fr.WaitForUpdate(2 * time.Second); err != nil {
		t.Fatalf("the handshake's Update: %v", err)
	}
	rm.stopLoops()
	rm.sendTeardown()
	teardowns, _ := fr.waitTeardowns(1)

	rm.answerQuery(rm.loopGeneration, fr.buildQuery(teardowns[0][8:12]))

	if u, err := fr.WaitForUpdate(200 * time.Millisecond); err == nil {
		t.Errorf("a Query after the Teardown was answered: %x", u)
	}
}

// joinHookTransport runs onJoin before each join it sends.
type joinHookTransport struct {
	Transport
	onJoin func()
}

func (t *joinHookTransport) Send(b []byte) error {
	if isJoinRecord(b) {
		t.onJoin()
	}
	return t.Transport.Send(b)
}

// TestNoJoinFollowsTheTeardown: a join there would ask the relay for the tunnel
// again. A timer sends the batched join, so a Close can land anywhere in it.
func TestNoJoinFollowsTheTeardown(t *testing.T) {
	key := SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort}

	// Close's two steps without the transport.Close that follows them, which can
	// come too late. A reconnect whose join failed retries from Querying.
	for _, state := range []RelayState{RelayStateClosed, RelayStateQuerying} {
		t.Run("Teardown before the send in "+state.String(), func(t *testing.T) {
			fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
			rm := newTestManager(t, fr)
			if err := rm.Open(context.Background()); err != nil {
				t.Fatalf("Open: %v", err)
			}
			if _, err := fr.WaitForUpdate(2 * time.Second); err != nil {
				t.Fatalf("the handshake's Update: %v", err)
			}
			// Joining comes after the batch's state check.
			if _, err := rm.Subscribe(key, SubscriptionCallbacks{OnStateChange: func(_, s SubscriptionState) {
				if s == SubscriptionStateJoining {
					rm.state.Store(state)
					rm.sendTeardown()
				}
			}}); err != nil {
				t.Fatalf("Subscribe: %v", err)
			}
			fr.waitTeardowns(1)
			if u, err := fr.WaitForUpdate(200 * time.Millisecond); err == nil {
				t.Errorf("a join was sent after the Teardown: %x", u)
			}
		})
	}

	// The dropped join must not be lost: the reconnect sends it.
	t.Run("reconnect before the send", func(t *testing.T) {
		fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f),
			withAdvertisementDelays(0, 200*time.Millisecond))
		rm := newTestManager(t, fr)
		rm.reportRetransmitDelay = func() time.Duration { return time.Hour }
		if err := rm.Open(context.Background()); err != nil {
			t.Fatalf("Open: %v", err)
		}
		reconnected := make(chan struct{})
		if _, err := rm.Subscribe(key, SubscriptionCallbacks{OnStateChange: func(_, s SubscriptionState) {
			if s == SubscriptionStateJoining {
				go func() {
					rm.reconnectWithBackoff()
					close(reconnected)
				}()
				for rm.State() != RelayStateDiscovering {
					time.Sleep(time.Millisecond)
				}
			}
		}}); err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		for {
			u, err := fr.WaitForUpdate(2 * time.Second)
			if err != nil {
				t.Fatalf("no join on the new tunnel: %v", err)
			}
			if isJoinRecord(u) {
				break
			}
		}
		<-reconnected
	})

	t.Run("Close during the send", func(t *testing.T) {
		fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
		rm := newTestManager(t, fr)
		joining, resume := make(chan struct{}), make(chan struct{})
		sending := sync.OnceFunc(func() { close(joining) })
		release := sync.OnceFunc(func() { close(resume) })
		defer release()
		rm.config.TransportFactory = func(tc TransportConfig) (Transport, error) {
			inner, err := CreatePlatformTransport(tc)
			return &joinHookTransport{inner, func() { sending(); <-resume }}, err
		}
		if err := rm.Open(context.Background()); err != nil {
			t.Fatalf("Open: %v", err)
		}
		if _, err := rm.Subscribe(key, SubscriptionCallbacks{}); err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		select {
		case <-joining:
		case <-time.After(2 * time.Second):
			t.Fatal("no join was sent")
		}

		closed := make(chan error, 1)
		go func() { closed <- rm.Close() }()
		time.Sleep(100 * time.Millisecond) // let Close reach the Teardown
		if got, _ := fr.waitTeardowns(0); len(got) != 0 {
			t.Errorf("a Teardown was sent before the join: %x", got)
		}
		release()
		if err := <-closed; err != nil {
			t.Errorf("Close: %v", err)
		}
		fr.waitTeardowns(1)
	})
}

// closeHookTransport runs onClose once, before the next Close.
type closeHookTransport struct {
	Transport
	onClose func()
}

func (t *closeHookTransport) Close() error {
	if hook := t.onClose; hook != nil {
		t.onClose = nil
		hook()
	}
	return t.Transport.Close()
}

// TestCloseDuringAReconnectOpensNoTunnel: a reconnect that opened its new socket
// after the Close would join there, and nothing would tear that tunnel down.
func TestCloseDuringAReconnectOpensNoTunnel(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	rm.config.InitialBackoff = time.Millisecond
	transport := &closeHookTransport{}
	rm.config.TransportFactory = func(tc TransportConfig) (Transport, error) {
		var err error
		transport.Transport, err = CreatePlatformTransport(tc)
		return transport, err
	}
	if err := rm.Open(context.Background()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	// The reconnect closes the old socket just before it opens the new one.
	transport.onClose = func() {
		if err := rm.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}

	rm.reconnectWithBackoff()

	if n := fr.discoveries.Load(); n != 1 {
		t.Errorf("%d Relay Discoveries, want only the first tunnel's", n)
	}
	if err := transport.SetReadDeadline(time.Time{}); err == nil {
		t.Error("the reconnect left its new socket open")
	}
}

// TestReconnectTearsTheOldTunnelDown: a reconnect joins from a new port, so the
// tunnel it gives up must be torn down, or a source that was only paused is sent
// to both.
func TestReconnectTearsTheOldTunnelDown(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress())
	rm := newTestManager(t, fr)
	rm.reportRetransmitDelay = func() time.Duration { return time.Hour } // no third copy
	if err := rm.Open(context.Background()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	_, old := fr.waitTeardowns(0)

	rm.reconnectWithBackoff()

	got, current := fr.waitTeardowns(2) // the second goes out at the new handshake's Query
	if len(got) != 2 || !bytes.Equal(got[0], old) || !bytes.Equal(got[1], old) {
		t.Errorf("Teardowns = %x\nwant two of %x", got, old)
	}
	if bytes.Equal(old, current) {
		t.Error("the reconnect kept the old tunnel's endpoint and nonce")
	}
}

// TestKeepaliveQueryReportingANewEndpointTearsTheOldTunnelDown: the relay still
// sends to the old endpoint, so one Teardown naming it goes out ahead of the
// Update (RFC 7450 section 5.2.3.7.1). None follows while the endpoint stays put,
// nor for a Query from before the move that arrives late: it would name the live
// tunnel.
func TestKeepaliveQueryReportingANewEndpointTearsTheOldTunnelDown(t *testing.T) {
	for name, opts := range map[string][]fakeRelayOption{"ipv4": nil, "ipv6": {withIPv6()}} {
		t.Run(name, func(t *testing.T) {
			var beforeNext atomic.Pointer[[]byte] // sent once, ahead of the next answer
			fr := newFakeRelay(t, append(opts, withGatewayAddress(), withRebinding(), withQueryIntervalCode(0x7f),
				withBeforeAnswer(func(fr *fakeRelay, gateway *net.UDPAddr, _ []byte) {
					if q := beforeNext.Swap(nil); q != nil {
						_, _ = fr.conn.WriteToUDP(*q, gateway)
					}
				}))...)
			rm := newTestManager(t, fr)
			if err := rm.Open(context.Background()); err != nil {
				t.Fatalf("Open: %v", err)
			}
			if _, err := fr.WaitForUpdate(2 * time.Second); err != nil {
				t.Fatalf("the handshake's Update: %v", err)
			}
			_, first := fr.waitTeardowns(0)
			want := [][]byte{first}

			keepalive := func(when string) {
				t.Helper()
				nonce := sendKeepalive(t, rm)
				u, err := fr.WaitForUpdate(2 * time.Second)
				if err != nil {
					t.Fatalf("%s: the keepalive's Update: %v", when, err)
				}
				if !bytes.Equal(u[8:12], nonce) {
					t.Errorf("%s: an Update with nonce %x, want only the one for %x", when, u[8:12], nonce)
				}
				// No waiting: a Teardown sent ahead of the Update is already here.
				if got, _ := fr.waitTeardowns(0); !slices.EqualFunc(got, want, bytes.Equal) {
					t.Fatalf("%s: Teardowns = %x\nwant %x", when, got, want)
				}
			}
			// oldQuery is the Query from before the move that answers nonce.
			oldQuery := func(nonce []byte) []byte {
				return slices.Concat([]byte{0x04, 0x01}, first[2:8], nonce, fr.encapsulatedIGMPQuery(), first[12:])
			}
			// settle returns once the read loop is done with a late Query: at the data
			// behind it.
			settle := func() {
				t.Helper()
				before := rm.lastDataMessage.Load()
				fr.SendData(testHarnessSource, testHarnessGroup, testHarnessPort, testHarnessPort, []byte("data"))
				waitFor(t, 2*time.Second, func() bool { return rm.lastDataMessage.Load().After(before) }, "the data behind the late Query")
			}
			answerLate := func(nonce []byte) {
				t.Helper()
				fr.mu.Lock()
				gateway := fr.gateway
				fr.mu.Unlock()
				if _, err := fr.conn.WriteToUDP(oldQuery(nonce), gateway); err != nil {
					t.Fatal(err)
				}
				settle()
			}

			keepalive("endpoint moved")
			keepalive("endpoint stayed")
			answerLate(first[8:12])
			keepalive("after a late copy of the first Query")
			copied := oldQuery(first[8:12])
			beforeNext.Store(&copied)
			keepalive("a late copy of the first Query ahead of the answer")
			settle()

			fr.dropRequests.Store(1)
			unanswered := sendKeepalive(t, rm)
			keepalive("after an unanswered Request")
			answerLate(unanswered)
			keepalive("after the late answer to that Request")
		})
	}
}

// queryHookProtocol runs after once HandleQuery has returned.
type queryHookProtocol struct {
	AMTProtocol
	RebindTeardownReporter
	after func()
}

func (p queryHookProtocol) HandleQuery(data []byte) ([]byte, time.Duration, error) {
	igmp, interval, err := p.AMTProtocol.HandleQuery(data)
	p.after()
	return igmp, interval, err
}

// TestLeaveDuringAQueryKeepsTheRebindTeardown: the Teardown names the tunnel of
// the last Update built, so a leave built before the Teardown is asked for would
// answer the new Query and lose it.
func TestLeaveDuringAQueryKeepsTheRebindTeardown(t *testing.T) {
	typ := ProtocolTypePureGo
	if IsCGOAvailable() {
		typ = ProtocolTypeCGO
	}
	factory := protocolRegistry[typ]
	t.Cleanup(func() { protocolRegistry[typ] = factory })
	var after atomic.Pointer[func()]
	RegisterProtocol(typ, func() (AMTProtocol, error) {
		p, err := factory()
		if err != nil {
			return nil, err
		}
		return queryHookProtocol{p, p.(RebindTeardownReporter), func() {
			if f := after.Swap(nil); f != nil {
				(*f)()
			}
		}}, nil
	})

	fr := newFakeRelay(t, withGatewayAddress(), withRebinding(), withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	if err := rm.Open(context.Background()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	key := SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort}
	subscribeActive(t, rm, key)

	left := make(chan error, 1)
	leave := func() {
		go func() { left <- rm.Unsubscribe(key) }()
		time.Sleep(100 * time.Millisecond) // let it build its Update, were it not held off
	}
	after.Store(&leave)
	sendKeepalive(t, rm)
	fr.waitTeardowns(1)
	if err := <-left; err != nil {
		t.Errorf("Unsubscribe: %v", err)
	}
}

// TestHandshakeAnswersQueryWithCurrentStateUpdate pins the invariant that a
// handshake completes the Query -> Update exchange even with no subscriptions,
// leaving the protocol in Active rather than parked in Querying.
//
// This is the regression guard for BLO-28805, and it is worth stating why it
// asserts on the protocol state rather than on RelayManager.State(): the manager
// reported Active throughout that bug. Only the protocol state distinguished a
// keepalive-capable tunnel from one that would fail every keepalive with
// InvalidState and reconnect every intervalTime*2 forever. On the cgo path this
// mirrors amt-protocol's GatewayState (protocol_cgo.go), which is the state
// request_membership actually gates on, so this assertion is what makes the
// cgo/pure divergence visible instead of silent.
//
// It also pins the wire shape, because "the gateway reached Active" is
// satisfiable by sending a malformed Update the relay would drop.
func TestHandshakeAnswersQueryWithCurrentStateUpdate(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	// Deliberately no Subscribe: the empty current-state report is exactly the
	// case that regressed, and the case amt-protocol's reference driver
	// documents as well-formed (src/subscription/report.rs:48).
	if got := rm.protocol.State(); got != AMTStateActive {
		t.Errorf("protocol state after handshake with no subscription = %v, want %v: "+
			"a gateway left in Querying cannot send keepalives", got, AMTStateActive)
	}

	update, err := fr.WaitForUpdate(5 * time.Second)
	if err != nil {
		t.Fatalf("handshake current-state membership update: %v", err)
	}

	// 12-byte AMT Update header (type/rsvd, response MAC, nonce), then the IPv4
	// envelope, then the 8-byte IGMPv3 report header. Same layout, and same
	// derivation of the offset, as WaitForLeaveRecord.
	const igmpv3ReportHeaderLen = 8
	const reportOffset = 12 + igmpIPHeaderLen
	if len(update) != reportOffset+igmpv3ReportHeaderLen {
		t.Fatalf("current-state update = %d bytes, want %d (zero group records)",
			len(update), reportOffset+igmpv3ReportHeaderLen)
	}
	if update[0]&0x0F != 0x05 {
		t.Errorf("update message type = %#x, want 0x05", update[0]&0x0F)
	}
	if got := update[reportOffset]; got != m.IGMPv3TypeMembershipReport {
		t.Errorf("IGMP type = %#x, want %#x (v3 membership report)", got, m.IGMPv3TypeMembershipReport)
	}
	if got := binary.BigEndian.Uint16(update[reportOffset+6:]); got != 0 {
		t.Errorf("group records = %d, want 0: the handshake holds no subscriptions", got)
	}
}

// TestFakeRelaySubscribeEmitsMembershipUpdate covers the Membership Update leg.
func TestFakeRelaySubscribeEmitsMembershipUpdate(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	key := SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort}
	if _, err := rm.Subscribe(key, SubscriptionCallbacks{}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	// The handshake itself now emits a Membership Update -- the zero-record
	// current-state report that answers the Query and moves the gateway out of
	// Querying (relay_manager.go, BLO-28805). So the subscribe's join is not
	// necessarily the first Update the relay sees, and this test is about the
	// join. Skip Updates that do not carry the group rather than draining after
	// Open: the handshake Update is sent inside Open but recorded by the relay
	// goroutine asynchronously, so a drain there races and can leave it queued.
	var update []byte
	deadline := time.Now().Add(5 * time.Second)
	for {
		u, err := fr.WaitForUpdate(time.Until(deadline))
		if err != nil {
			t.Fatalf("membership update carrying %s: %v", testHarnessGroup, err)
		}
		if len(u) >= 13 && bytes.Contains(u[12:], testHarnessGroup.AsSlice()) {
			update = u
			break
		}
	}

	// [0]=V/Type [1]=rsvd [2..7]=response MAC [8..11]=nonce [12..]=IGMP report.
	if len(update) < 13 {
		t.Fatalf("membership update too short: %d bytes", len(update))
	}
	if update[0]&0x0F != 0x05 {
		t.Errorf("update message type = %#x, want 0x05", update[0]&0x0F)
	}
	if !bytes.Contains(update[12:], testHarnessGroup.AsSlice()) {
		t.Errorf("membership update does not carry group %s", testHarnessGroup)
	}
}

// TestFakeRelayDeliversMulticastData covers the Multicast Data leg end to end.
func TestFakeRelayDeliversMulticastData(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	key := SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort}
	sub := subscribeActive(t, rm, key)

	want := []byte("shred-payload-0")
	fr.SendData(testHarnessSource, testHarnessGroup, 4321, testHarnessPort, want)

	select {
	case pkt := <-sub.dataChan:
		if !bytes.Equal(pkt.Data, want) {
			t.Errorf("payload = %q, want %q", pkt.Data, want)
		}
		if !packetSourceIP(t, pkt).Equal(net.IP(testHarnessSource.AsSlice())) {
			t.Errorf("source = %v, want %v", packetSourceIP(t, pkt), testHarnessSource)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for multicast data")
	}
}

// TestQueuedPacketsOwnPayloadAndSourceAddress is the payload-aliasing
// regression. The read loop reuses one buffer and parses with gopacket.NoCopy,
// so both the payload and the parsed IP header alias it. A packet sitting on
// dataChan must not change when the next packet is read -- including its source
// address, which is a slice into that same buffer.
func TestQueuedPacketsOwnPayloadAndSourceAddress(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	// Two sources feeding the same group, each with its own subscription. The
	// read loop services both through one shared buffer, which is what makes the
	// aliasing observable.
	srcA := netip.MustParseAddr("10.9.9.1")
	srcB := netip.MustParseAddr("10.9.9.2")

	subA := subscribeActive(t, rm, SubscriptionKey{Source: srcA, Group: testHarnessGroup, Port: testHarnessPort})
	subB := subscribeActive(t, rm, SubscriptionKey{Source: srcB, Group: testHarnessGroup, Port: testHarnessPort + 1})

	payloadA := bytes.Repeat([]byte("A"), 512)
	payloadB := bytes.Repeat([]byte("B"), 512)

	fr.SendData(srcA, testHarnessGroup, 1111, testHarnessPort, payloadA)

	// Take delivery of A, then let B overwrite the shared read buffer before
	// inspecting the bytes A handed us.
	var first *DataPacket
	select {
	case first = <-subA.dataChan:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first packet")
	}

	fr.SendData(srcB, testHarnessGroup, 2222, testHarnessPort+1, payloadB)
	select {
	case <-subB.dataChan:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for second packet")
	}

	if !bytes.Equal(first.Data, payloadA) {
		t.Errorf("first payload was overwritten by the second read: got %q...", first.Data[:16])
	}
	if !packetSourceIP(t, first).Equal(net.IP(srcA.AsSlice())) {
		t.Errorf("first source address was overwritten by the second read: got %v, want %v",
			packetSourceIP(t, first), srcA)
	}
}

// TestControlTrafficDoesNotRefreshDataLiveness pins defect 3 against the
// harness: a Membership Query must refresh control liveness but never the
// data-delivery timestamp, or a relay that has stopped forwarding data still
// reads as healthy.
func TestControlTrafficDoesNotRefreshDataLiveness(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	// Baseline taken after the handshake, which seeds both stamps.
	beforeData := rm.lastDataMessage.Load()
	time.Sleep(50 * time.Millisecond)

	// A bare Membership Query, i.e. pure control-plane traffic.
	gw := fr.conn.LocalAddr()
	_ = gw
	fr.mu.Lock()
	gwAddr := fr.gateway
	fr.mu.Unlock()
	if gwAddr == nil {
		t.Fatal("no gateway address recorded")
	}
	if _, err := fr.conn.WriteToUDP(fr.buildQuery([]byte{1, 2, 3, 4}), gwAddr); err != nil {
		t.Fatalf("send query: %v", err)
	}

	deadline := time.After(3 * time.Second)
	for {
		if rm.lastAnyMessage.Load().After(beforeData) {
			break
		}
		select {
		case <-deadline:
			t.Fatal("control message never refreshed lastAnyMessage")
		case <-time.After(20 * time.Millisecond):
		}
	}

	if got := rm.lastDataMessage.Load(); !got.Equal(beforeData) {
		t.Errorf("membership query refreshed the data-liveness stamp: %v -> %v", beforeData, got)
	}
}

// TestReconnectRunsOneLoopPairPerGeneration pins defect 2: a reconnect must
// leave exactly one reader and one keepalive running, never zero and never a
// duplicate pair per attempt.
func TestReconnectRunsOneLoopPairPerGeneration(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	rm.loopsMu.Lock()
	genBefore := rm.loopGeneration
	rm.loopsMu.Unlock()

	rm.reconnectWithBackoff()

	rm.loopsMu.Lock()
	genAfter := rm.loopGeneration
	cancelFn := rm.loopsCancel
	rm.loopsMu.Unlock()

	if genAfter == genBefore {
		t.Errorf("loop generation did not advance across reconnect: %d", genAfter)
	}
	if cancelFn == nil {
		t.Fatal("reconnect left no live loop generation")
	}
	if got := rm.State(); got != RelayStateActive {
		t.Errorf("state after reconnect = %v, want %v", got, RelayStateActive)
	}

	// The reader must still be delivering after a reconnect -- the failure mode
	// in defect 2 was a dead reader with the manager still reporting Active.
	key := SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort}
	sub := subscribeActive(t, rm, key)

	want := []byte("post-reconnect")
	fr.SendData(testHarnessSource, testHarnessGroup, 4321, testHarnessPort, want)

	select {
	case pkt := <-sub.dataChan:
		if !bytes.Equal(pkt.Data, want) {
			t.Errorf("payload = %q, want %q", pkt.Data, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no data after reconnect: reader did not restart")
	}
}

// TestSubscribeRejectsMixedFamilySynchronously pins defect 7. The IGMPv3 report
// builder calls netip.Addr.As4, which panics on a v6 address, and it runs from
// a time.AfterFunc goroutine where no recover() can catch it -- so the
// rejection has to happen synchronously, in the caller's own goroutine. An
// IPv6 (S,G) is joined with MLDv2 instead; a pair that mixes the families
// reaches neither builder and is what is refused here.
func TestSubscribeRejectsMixedFamilySynchronously(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	cases := []struct {
		name string
		key  SubscriptionKey
	}{
		{
			name: "ipv6 group",
			key: SubscriptionKey{
				Source: testHarnessSource,
				Group:  netip.MustParseAddr("ff3e::4321:1234"),
				Port:   testHarnessPort,
			},
		},
		{
			name: "ipv6 source",
			key: SubscriptionKey{
				Source: netip.MustParseAddr("2001:db8::1"),
				Group:  testHarnessGroup,
				Port:   testHarnessPort,
			},
		},
		{
			name: "zero group",
			key: SubscriptionKey{
				Source: testHarnessSource,
				Group:  netip.Addr{},
				Port:   testHarnessPort,
			},
		},
		{
			// Both zero is one family to the family check, so only the
			// validity check refuses it before the join fails off-goroutine.
			name: "zero source and group",
			key:  SubscriptionKey{Port: testHarnessPort},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := rm.Subscribe(tc.key, SubscriptionCallbacks{}); err == nil {
				t.Fatal("Subscribe accepted an (S,G) no report can join; the report builder will panic off-goroutine")
			}
		})
	}

	// A panic raised in the batched-membership timer would surface here rather
	// than in the assertions above, so give that timer a chance to fire.
	time.Sleep(200 * time.Millisecond)
}

// TestConcurrentSubscribeIsRaceFree gives the race detector something to chew
// on across the read loop, the keepalive loop and the subscription map.
func TestConcurrentSubscribeIsRaceFree(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := SubscriptionKey{
				Source: netip.MustParseAddr("10.20.30.40"),
				Group:  netip.AddrFrom4([4]byte{232, 4, 0, byte(i)}),
				Port:   uint16(6000 + i),
			}
			if _, err := rm.Subscribe(key, SubscriptionCallbacks{}); err != nil {
				t.Errorf("Subscribe(%d): %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	fr.SendData(testHarnessSource, testHarnessGroup, 1234, testHarnessPort, []byte("x"))
	time.Sleep(200 * time.Millisecond)
}

// TestUnsubscribeDuringPendingJoinPreservesOtherSource covers the review finding
// on relay_manager.go:479 (Ally, PR #33, head 36ce988).
//
// Unsubscribe used to choose between a group-wide CHANGE_TO_INCLUDE_MODE leave
// and a source-specific BLOCK_OLD_SOURCES leave by scanning for other
// subscribers of the same group, and it scanned only rm.subscriptions. Subscribe
// parks a new subscription in rm.pendingJoins, where it stays until the 50ms
// debounced batch promotes it. Unsubscribing (S1,G) inside that window could not
// see (S2,G), emitted the group-wide leave, and withdrew S2's membership for G.
// Every leave is now source-specific
// (TestUnsubscribeLastSourceSendsSourceSpecificLeave); this test keeps it so
// while a sibling is pending.
//
// The window is real but narrow, so this test deliberately does NOT let the
// debounce drain after subscribing S2.
func TestUnsubscribeDuringPendingJoinPreservesOtherSource(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	group := testHarnessGroup
	s1 := netip.MustParseAddr("10.7.7.1")
	s2 := netip.MustParseAddr("10.7.7.2")

	key1 := SubscriptionKey{Source: s1, Group: group, Port: testHarnessPort}
	key2 := SubscriptionKey{Source: s2, Group: group, Port: testHarnessPort + 1}

	// S1 fully joined; its batch has drained.
	subscribeActive(t, rm, key1)
	fr.DrainUpdates()

	// S2 queued but deliberately still in pendingJoins.
	if _, err := rm.Subscribe(key2, SubscriptionCallbacks{}); err != nil {
		t.Fatalf("Subscribe(s2): %v", err)
	}
	if err := rm.Unsubscribe(key1); err != nil {
		t.Fatalf("Unsubscribe(s1): %v", err)
	}

	rt, err := fr.WaitForLeaveRecord(3 * time.Second)
	if err != nil {
		t.Fatalf("leave record: %v", err)
	}

	if rt == m.IGMPv3ChangeToIncludeMode {
		t.Fatalf("Unsubscribe emitted a group-wide CHANGE_TO_INCLUDE_MODE leave while (%s,%s) "+
			"was still pending: this withdraws the other source's membership for the group",
			s2, group)
	}
	if rt != m.IGMPv3BlockOldSources {
		t.Fatalf("leave record type = %d, want BLOCK_OLD_SOURCES (%d)", rt, m.IGMPv3BlockOldSources)
	}
}

// TestUnsubscribeLastSourceSendsSourceSpecificLeave pins the leave form the
// production relay acts on (BLO-45606). Unsubscribing a group's only source used
// to send the group-wide CHANGE_TO_INCLUDE_MODE form, a record with no source.
// The relay's forwarding table keys on (S,G) and discards such a record, so it
// kept streaming to the exited gateway until its 3-minute liveness sweep.
// BLOCK_OLD_SOURCES({S}) names the (S,G) being left.
func TestUnsubscribeLastSourceSendsSourceSpecificLeave(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	key := SubscriptionKey{Source: netip.MustParseAddr("10.7.7.1"), Group: testHarnessGroup, Port: testHarnessPort}
	subscribeActive(t, rm, key)
	fr.DrainUpdates()

	if err := rm.Unsubscribe(key); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}

	rt, err := fr.WaitForLeaveRecord(3 * time.Second)
	if err != nil {
		t.Fatalf("leave record: %v", err)
	}
	if rt != m.IGMPv3BlockOldSources {
		t.Fatalf("leave record type = %d, want BLOCK_OLD_SOURCES (%d): a leave with no source "+
			"leaves the production relay streaming to this gateway (BLO-45606)",
			rt, m.IGMPv3BlockOldSources)
	}
}

// TestUnsubscribeRetransmitsLeave pins RFC 3376 §5.1 for the leave: it goes out
// again within the Unsolicited Report Interval, and WaitLeaves returns only once
// it has. A leave sent once was lost in transit 1 time in 6 from an off-site
// gateway, and the production relay then kept streaming to the exited gateway
// for minutes (BLO-45585).
func TestUnsubscribeRetransmitsLeave(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)
	// Fixed, and longer than the 100 ms the assertions wait, so a WaitLeaves
	// that returned early would fail here rather than pass on a short draw.
	rm.reportRetransmitDelay = func() time.Duration { return 300 * time.Millisecond }

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	key := SubscriptionKey{Source: netip.MustParseAddr("10.7.7.1"), Group: testHarnessGroup, Port: testHarnessPort}
	subscribeActive(t, rm, key)
	fr.DrainUpdates()

	if err := rm.Unsubscribe(key); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}
	if err := rm.WaitLeaves(ctx); err != nil {
		t.Fatalf("WaitLeaves: %v", err)
	}
	for i := 1; i <= 2; i++ {
		rt, err := fr.WaitForLeaveRecord(100 * time.Millisecond)
		if err != nil {
			t.Fatalf("leave %d of 2 once WaitLeaves returned: %v", i, err)
		}
		if rt != m.IGMPv3BlockOldSources {
			t.Fatalf("leave %d record type = %d, want BLOCK_OLD_SOURCES (%d)", i, rt, m.IGMPv3BlockOldSources)
		}
	}
}

// TestResubscribeCancelsLeaveRetransmission: a retransmission that comes due
// after the same (S,G) was joined again would undo that join, so it is dropped.
func TestResubscribeCancelsLeaveRetransmission(t *testing.T) {
	const delay = 400 * time.Millisecond
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)
	rm.reportRetransmitDelay = func() time.Duration { return delay }

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	key := SubscriptionKey{Source: netip.MustParseAddr("10.7.7.1"), Group: testHarnessGroup, Port: testHarnessPort}
	subscribeActive(t, rm, key)
	fr.DrainUpdates()

	if err := rm.Unsubscribe(key); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}
	if _, err := fr.WaitForLeaveRecord(3 * time.Second); err != nil {
		t.Fatalf("first leave: %v", err)
	}
	start := time.Now()
	subscribeActive(t, rm, key)
	if took := time.Since(start); took >= delay {
		t.Fatalf("the join took %s, past the %s retransmission delay this test needs it to beat", took, delay)
	}
	if err := rm.WaitLeaves(ctx); err != nil {
		t.Fatalf("WaitLeaves: %v", err)
	}
	if rt, err := fr.WaitForLeaveRecord(100 * time.Millisecond); err == nil {
		t.Fatalf("a leave (record type %d) went out after the (S,G) was joined again", rt)
	}
}

// TestSubscribeRetransmitsJoin: a join is a state-change report too, so it goes
// out again within the Unsolicited Report Interval (RFC 3376 §5.1). A lost join
// left an off-site gateway without data until the keepalive refresh 12.5 s
// later (BLO-45585).
func TestSubscribeRetransmitsJoin(t *testing.T) {
	// A 12.7 s query interval keeps the keepalive refresh, itself a join,
	// out of the window: only the retransmission can be the second join.
	fr := newFakeRelay(t, withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	rm.reportRetransmitDelay = func() time.Duration { return 200 * time.Millisecond }

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	key := SubscriptionKey{Source: netip.MustParseAddr("10.7.7.1"), Group: testHarnessGroup, Port: testHarnessPort}
	subscribeActive(t, rm, key)

	joins := 0
	deadline := time.After(2 * time.Second)
	for joins < 2 {
		select {
		case u := <-fr.updateCh:
			if isJoinRecord(u) {
				joins++
			}
		case <-deadline:
			t.Fatalf("saw %d joins, want 2: the join was not retransmitted", joins)
		}
	}
}

// TestJoinRetransmissionDoesNotUndoALeave: the join retransmission is rebuilt
// from the subscriptions current when it fires, so one that comes due after the
// group was left sends no join.
func TestJoinRetransmissionDoesNotUndoALeave(t *testing.T) {
	const delay = 300 * time.Millisecond
	fr := newFakeRelay(t, withQueryIntervalCode(0x7f)) // no keepalive refresh in the window
	rm := newTestManager(t, fr)
	rm.reportRetransmitDelay = func() time.Duration { return delay }

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	key := SubscriptionKey{Source: netip.MustParseAddr("10.7.7.1"), Group: testHarnessGroup, Port: testHarnessPort}
	start := time.Now()
	subscribeActive(t, rm, key)
	if err := rm.Unsubscribe(key); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}
	if took := time.Since(start); took >= delay {
		t.Fatalf("subscribe and leave took %s, past the %s retransmission delay this test needs them to beat", took, delay)
	}

	left := false
	quiet := time.After(3 * delay)
	for {
		select {
		case u := <-fr.updateCh:
			if rt, _, ok := firstRecord(u); ok && rt == m.IGMPv3BlockOldSources {
				left = true
			} else if left && isJoinRecord(u) {
				t.Fatal("a join went out after the leave: the retransmission rejoined a group the gateway left")
			}
		case <-quiet:
			if !left {
				t.Fatal("no leave was sent")
			}
			return
		}
	}
}

// TestV4MappedSubscriptionCompletesFullLifecycle covers the boundary the
// Subscribe guard actually draws (Ally, PR #33, head 937c12a, Important #2).
//
// The guard admits v4-mapped IPv6 (`::ffff:a.b.c.d`, Is4()==false but
// Is4In6()==true) while both leave builders require strictly Is4(). So such a
// subscription used to join and receive, and then on Unsubscribe the builder
// errored, the error was discarded, no leave was ever sent, and Unsubscribe
// still returned nil -- the caller believed it had detached while the relay kept
// forwarding for the life of the session.
//
// Subscribe now normalises with Unmap(), so the mapped form is accepted and
// works end to end, and a failed leave is surfaced rather than swallowed.
func TestV4MappedSubscriptionCompletesFullLifecycle(t *testing.T) {
	fr := newFakeRelay(t)
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	mappedSrc := netip.MustParseAddr("::ffff:10.6.6.1")
	mappedGrp := netip.MustParseAddr("::ffff:232.6.6.6")
	if mappedSrc.Is4() || !mappedSrc.Is4In6() {
		t.Fatalf("test premise broken: %s Is4=%v Is4In6=%v", mappedSrc, mappedSrc.Is4(), mappedSrc.Is4In6())
	}

	key := SubscriptionKey{Source: mappedSrc, Group: mappedGrp, Port: testHarnessPort}
	subscribeActive(t, rm, key)
	fr.DrainUpdates()

	// The leave must actually be emitted, and Unsubscribe must not report
	// success if it was not.
	if err := rm.Unsubscribe(key); err != nil {
		t.Fatalf("Unsubscribe(v4-mapped) reported an error: %v", err)
	}

	if _, err := fr.WaitForLeaveRecord(3 * time.Second); err != nil {
		t.Fatalf("no leave emitted for a v4-mapped subscription: %v — "+
			"the relay would keep forwarding this (S,G) for the session lifetime", err)
	}
}

// TestDataStarvationReconnectsDespiteControlTraffic pins the *read* side of
// defect 3. TestControlTrafficDoesNotRefreshDataLiveness proves a Membership
// Query cannot write the data-delivery stamp; this proves the keepalive health
// decision reads that stamp rather than the control-plane one.
//
// Both halves are needed. Splitting lastData into lastAnyMessage /
// lastDataMessage only fixes defect 3 if the starvation check at
// relay_manager.go:950 consults the data stamp. Point it at lastAnyMessage and
// every other test in this package still passes, while the original failure
// mode returns in full: reader and keepalive alive, state Active, liveness
// perpetually fresh, zero shreds, forever.
//
// The scenario makes that substitution fatal. The fake relay answers every
// keepalive Request with a Membership Query, so control traffic keeps arriving
// for the whole test while no Multicast Data ever does. lastAnyMessage is
// therefore refreshed on every tick and a health check reading it would never
// fire. Reading lastDataMessage, starvation is detected after intervalTime*2
// and reconnectWithBackoff runs, observable as a loop-generation bump.
func TestDataStarvationReconnectsDespiteControlTraffic(t *testing.T) {
	// QQIC is decoded in units of 100ms (gopacket igmpTimeDecode), so code 1 is
	// a 100ms keepalive interval and starvation is declared at >200ms.
	fr := newFakeRelay(t, withQueryIntervalCode(1))
	rm := newTestManager(t, fr)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open against fake relay: %v", err)
	}

	// Safe to read for the same reason receive_serialization_test.go documents:
	// performHandshake wrote it on this goroutine inside Open.
	interval := rm.intervalTime
	if interval != 100*time.Millisecond {
		t.Fatalf("relay-advertised keepalive interval = %v, want 100ms: the test's "+
			"timing budget is derived from it", interval)
	}

	rm.loopsMu.Lock()
	genBefore := rm.loopGeneration
	rm.loopsMu.Unlock()
	queriesBefore := fr.queried.Load()

	// Sampled inside the poll below, while the generation is still unchanged.
	// Reading it after the bump instead would count the reconnect's *own*
	// handshake Request -- reconnectWithBackoff runs performHandshake
	// (relay_manager.go:1011), which sends a Request that fakeRelay.handleRequest
	// counts (fakerelay_test.go:188), and only then calls startLoops
	// (relay_manager.go:1039) to bump the generation. A post-bump count is
	// therefore unconditionally greater and the guard below could never fail.
	var queriesDuringStarvation int64

	// Never send data. Starvation is expected at ~3*interval (the tick at
	// 1*interval is within intervalTime*2); allow generous headroom for a
	// loaded runner.
	start := time.Now()
	waitFor(t, 100*interval, func() bool {
		rm.loopsMu.Lock()
		defer rm.loopsMu.Unlock()
		if rm.loopGeneration > genBefore {
			return true
		}
		queriesDuringStarvation = fr.queried.Load()
		return false
	}, "keepaliveLoop to detect data starvation and reconnect while control traffic flows")
	elapsed := time.Since(start)

	// Guards the premise rather than the conclusion: if no Membership Query
	// arrived between the handshake and the reconnect, lastAnyMessage was never
	// refreshed either, so the reconnect above would have happened even from a
	// control-plane liveness read and this run would prove nothing.
	//
	// Counting only keepalive-driven queries is what lets this fail. The
	// starvation branch (relay_manager.go:950) returns *without* sending a
	// keepalive Request, so if the ticker's first tick lands after intervalTime*2
	// has already elapsed on a loaded runner, no control traffic ever flows --
	// exactly the degenerate run this guards.
	if queriesDuringStarvation <= queriesBefore {
		t.Errorf("relay sent no Membership Query between the handshake and the "+
			"reconnect (%d -> %d): control traffic never flowed, so this run does "+
			"not distinguish a data-liveness read from a control-plane one",
			queriesBefore, queriesDuringStarvation)
	}

	// readLoop also reconnects on any transport.Receive error
	// (relay_manager.go:813), producing an identical generation bump, so a
	// spurious one would otherwise read as a pass. Starvation cannot be declared
	// until intervalTime*2 after the stamp Open seeded just before startLoops
	// (relay_manager.go:380 -- lastDataMessage; :379 is lastAnyMessage, and it is
	// the data stamp that governs here), so requiring a single interval is a
	// conservative floor that an early transport-error reconnect misses.
	//
	// The bound is not unconditional: elapsed runs from start (:518), taken
	// *after* Open seeded, so with skew d = start - seed the real guarantee is
	// elapsed > 2*interval - d. A loaded runner delaying the reconnect only makes
	// elapsed larger; the one direction that shrinks it is descheduling inside d.
	// Requiring interval therefore tolerates d < interval, i.e. 100ms of headroom
	// against the two field reads and one mutex pair that separate Open from
	// :518 -- microseconds of real work. Ample, but a margin, not a certainty.
	if elapsed < interval {
		t.Errorf("reconnect came %v after the generation was sampled, sooner than "+
			"data starvation can be declared (>%v after Open seeds "+
			"lastDataMessage): this bump is more likely a spurious transport-error "+
			"reconnect than the path under test", elapsed, 2*interval)
	}
}
