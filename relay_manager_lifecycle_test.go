package amt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/blockcast/go-amt/messages"
)

// hookTransport runs a hook before each Open and Send, whose error it returns,
// and after each Receive.
type hookTransport struct {
	Transport
	onOpen    func(ctx context.Context) error
	onSend    func(b []byte) error
	onReceive func(b []byte)
}

func (t *hookTransport) Open(ctx context.Context) error {
	if t.onOpen != nil {
		if err := t.onOpen(ctx); err != nil {
			return err
		}
	}
	return t.Transport.Open(ctx)
}

func (t *hookTransport) Send(b []byte) error {
	if t.onSend != nil {
		if err := t.onSend(b); err != nil {
			return err
		}
	}
	return t.Transport.Send(b)
}

func (t *hookTransport) Receive(b []byte) (int, net.Addr, error) {
	n, addr, err := t.Transport.Receive(b)
	if err == nil && t.onReceive != nil {
		t.onReceive(b[:n])
	}
	return n, addr, err
}

// newHookedManager is newTestManager over h, with no timed keepalive, join or
// leave to add to what a test does itself.
func newHookedManager(t *testing.T, h *hookTransport, opts ...fakeRelayOption) (*fakeRelay, *RelayManager) {
	t.Helper()
	fr := newFakeRelay(t, append(opts, withGatewayAddress(), withQueryIntervalCode(0x7f))...)
	rm := newTestManager(t, fr)
	rm.reportRetransmitDelay = func() time.Duration { return time.Hour }
	rm.config.InitialBackoff = time.Millisecond
	rm.config.TransportFactory = func(tc TransportConfig) (Transport, error) {
		var err error
		h.Transport, err = CreatePlatformTransport(tc)
		return h, err
	}
	return fr, rm
}

func mustOpen(t *testing.T, rm *RelayManager) {
	t.Helper()
	if err := rm.Open(context.Background()); err != nil {
		t.Fatalf("Open: %v", err)
	}
}

func lifecycleKey(i int) SubscriptionKey {
	return SubscriptionKey{Source: testHarnessSource, Group: netip.AddrFrom4([4]byte{232, 1, 3, byte(i)}), Port: testHarnessPort}
}

func within(t *testing.T, d time.Duration, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not finish in %v", what, d)
	}
}

func inBackground(f func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	return done
}

// TestReconnectJoinsWhatItInterrupted: a reconnect that starts inside a batched
// join drops it. The subscriptions must not be reported Active before the new
// tunnel is up, and each must be joined there.
func TestReconnectJoinsWhatItInterrupted(t *testing.T) {
	for _, subs := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d subscriptions", subs), func(t *testing.T) {
			fr, rm := newHookedManager(t, &hookTransport{}, withAdvertisementDelays(0, 200*time.Millisecond))
			mustOpen(t, rm)

			reconnected := make(chan struct{})
			var joining atomic.Int32
			for i := range subs {
				if _, err := rm.Subscribe(lifecycleKey(i), SubscriptionCallbacks{OnStateChange: func(_, s SubscriptionState) {
					switch s {
					case SubscriptionStateJoining:
						if joining.Add(1) > 1 {
							return
						}
						go func() {
							rm.reconnectWithBackoff()
							close(reconnected)
						}()
						for rm.State() != RelayStateDiscovering {
							time.Sleep(time.Millisecond)
						}
					case SubscriptionStateActive:
						if state := rm.State(); state != RelayStateQuerying && state != RelayStateActive {
							t.Errorf("reported Active while the tunnel was %v", state)
							<-reconnected // a slow callback keeps the others Joining
						}
					}
				}}); err != nil {
					t.Fatalf("Subscribe: %v", err)
				}
			}
			within(t, 5*time.Second, "the reconnect", reconnected)

			missing := map[netip.Addr]bool{}
			for i := range subs {
				missing[lifecycleKey(i).Group] = true
			}
			for len(missing) > 0 {
				u, err := fr.WaitForUpdate(time.Second)
				if err != nil {
					t.Fatalf("not joined on the new tunnel: %v", missing)
				}
				for group := range missing {
					if isJoinRecord(u) && bytes.Contains(u, group.AsSlice()) {
						delete(missing, group)
					}
				}
			}
			for i := range subs {
				waitFor(t, 2*time.Second, func() bool {
					sub, ok := rm.subscriptions.Load(lifecycleKey(i))
					return ok && sub.State() == SubscriptionStateActive
				}, "the subscription to be Active")
			}
		})
	}
}

// TestReconnectReportsNoSubscriptionActive: a subscription may read Active only
// once its join is on the current tunnel, whatever else moves its state.
func TestReconnectReportsNoSubscriptionActive(t *testing.T) {
	assertNoneActive := func(t *testing.T, fr *fakeRelay, rm *RelayManager, discoveries int64) {
		t.Helper()
		waitFor(t, 2*time.Second, func() bool { return fr.discoveries.Load() == discoveries }, "the Discovery")
		rm.subscriptions.Range(func(key SubscriptionKey, sub *Subscription) bool {
			active := sub.State() == SubscriptionStateActive
			// Read second: a slow run may have the new tunnel by now.
			if state := rm.State(); active && state != RelayStateQuerying && state != RelayStateActive {
				t.Errorf("%v is Active while the manager is %v", key, state)
			}
			return true
		})
	}

	t.Run("the last reconnect was still restoring", func(t *testing.T) {
		fr, rm := newHookedManager(t, &hookTransport{}, withAdvertisementDelays(0, 0, 500*time.Millisecond))
		mustOpen(t, rm)
		restoring, slow := make(chan struct{}), make(chan struct{})
		first := sync.OnceFunc(func() { close(restoring); <-slow })
		release := sync.OnceFunc(func() { close(slow) })
		defer release()
		for i := range 2 {
			sub, err := rm.Subscribe(lifecycleKey(i), SubscriptionCallbacks{OnStateChange: func(old, s SubscriptionState) {
				if old == SubscriptionStateSuspended && s == SubscriptionStateActive {
					first()
				}
			}})
			if err != nil {
				t.Fatalf("Subscribe: %v", err)
			}
			waitFor(t, 2*time.Second, func() bool { return sub.State() == SubscriptionStateActive }, "the subscription to be Active")
		}

		one := inBackground(rm.reconnectWithBackoff)
		within(t, 2*time.Second, "the first restore", restoring)
		two := inBackground(rm.reconnectWithBackoff)
		time.Sleep(100 * time.Millisecond) // let it suspend, if it does not wait
		release()
		within(t, 2*time.Second, "the first reconnect", one)
		assertNoneActive(t, fr, rm, 3)
		within(t, 5*time.Second, "the second reconnect", two)
	})

	t.Run("a batch was about to move it on", func(t *testing.T) {
		fr, rm := newHookedManager(t, &hookTransport{}, withAdvertisementDelays(0, 500*time.Millisecond))
		mustOpen(t, rm)
		rm.joinPending.Store(true) // the join is sent below
		if _, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{}); err != nil {
			t.Fatalf("Subscribe: %v", err)
		}

		rm.subMu.Lock() // stops the batch behind its state check
		batch := inBackground(func() { _ = rm.sendBatchedMembershipUpdate() })
		time.Sleep(50 * time.Millisecond)
		done := inBackground(rm.reconnectWithBackoff)
		waitFor(t, 2*time.Second, func() bool { return fr.discoveries.Load() == 2 }, "the Discovery")
		rm.subMu.Unlock()
		within(t, 2*time.Second, "the batch", batch)
		assertNoneActive(t, fr, rm, 2)
		within(t, 5*time.Second, "the reconnect", done)
	})

	t.Run("its batch has not sent the join yet", func(t *testing.T) {
		var rm *RelayManager
		late := &Subscription{key: lifecycleKey(1), dataChan: make(chan *DataPacket, 1)}
		late.state.Store(SubscriptionStateJoining)
		var joins atomic.Int32
		// The reconnect has collected its own batch by the time it sends the join.
		_, rm = newHookedManager(t, &hookTransport{onSend: func(b []byte) error {
			if isJoinRecord(b) && joins.Add(1) == 2 {
				rm.subscriptions.Store(late.key, late)
			}
			return nil
		}})
		mustOpen(t, rm)
		subscribeActive(t, rm, lifecycleKey(0))

		rm.reconnectWithBackoff()
		if state := late.State(); state != SubscriptionStateJoining {
			t.Errorf("state = %v before its join was sent, want Joining", state)
		}
		if err := rm.sendBatchedMembershipUpdate(); err != nil || late.State() != SubscriptionStateActive {
			t.Errorf("state = %v after its join was sent (%v), want Active", late.State(), err)
		}
	})

	t.Run("a join was due between two attempts", func(t *testing.T) {
		failed := make(chan struct{})
		fail := sync.OnceFunc(func() { close(failed) })
		var sent atomic.Int32
		var early *Subscription
		h := &hookTransport{onSend: func(b []byte) error {
			if isJoinRecord(b) && sent.Add(1) == 1 {
				early.setState(SubscriptionStateActive) // as a batch beside the attempt would
				fail()
				return errors.New("send failed")
			}
			return nil
		}}
		fr, rm := newHookedManager(t, h, withAdvertisementDelays(0, 0, 500*time.Millisecond))
		rm.config.InitialBackoff = 500 * time.Millisecond
		mustOpen(t, rm)
		rm.joinPending.Store(true) // keep the join for the reconnect
		var err error
		early, _, err = rm.SubscribeHolder(lifecycleKey(0), SubscriptionCallbacks{})
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}

		done := inBackground(rm.reconnectWithBackoff)
		within(t, 2*time.Second, "the failed join", failed)
		waitFor(t, 2*time.Second, func() bool { return rm.reconnectCount.Load() == 1 }, "the backoff")
		if state := early.State(); state == SubscriptionStateActive {
			t.Errorf("subscription is still Active after the attempt failed, manager %v", rm.State())
		}
		late, err := rm.Subscribe(lifecycleKey(1), SubscriptionCallbacks{})
		if err != nil {
			t.Fatalf("Subscribe between the attempts: %v", err)
		}
		if err := rm.sendBatchedMembershipUpdate(); err != nil {
			t.Fatalf("the join between the attempts: %v", err)
		}
		if state := late.State(); state == SubscriptionStateActive {
			t.Errorf("subscription is Active with no read loop, manager %v", rm.State())
		}
		assertNoneActive(t, fr, rm, 3)
		within(t, 5*time.Second, "the reconnect", done)
	})

	t.Run("a batch was about to move it on when the attempt failed", func(t *testing.T) {
		var fr *fakeRelay
		var rm *RelayManager
		var late *Subscription
		var batch <-chan struct{}
		var sent atomic.Int32
		fr, rm = newHookedManager(t, &hookTransport{onSend: func(b []byte) error {
			if !isJoinRecord(b) || sent.Add(1) > 1 {
				return nil
			}
			late, _ = rm.Subscribe(lifecycleKey(1), SubscriptionCallbacks{})
			rm.subMu.Lock() // stops the batch behind its state check
			batch = inBackground(func() { _ = rm.sendBatchedMembershipUpdate() })
			time.Sleep(50 * time.Millisecond)
			return errors.New("send failed")
		}})
		rm.config.InitialBackoff = time.Hour
		mustOpen(t, rm)
		rm.joinPending.Store(true) // keep the joins for the batches here
		if _, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{}); err != nil {
			t.Fatalf("Subscribe: %v", err)
		}

		done := inBackground(rm.reconnectWithBackoff)
		waitFor(t, 2*time.Second, func() bool { return rm.reconnectCount.Load() == 1 }, "the backoff")
		rm.subMu.Unlock()
		within(t, 2*time.Second, "the batch", batch)
		if state := late.State(); state == SubscriptionStateActive {
			t.Errorf("subscription is Active with no read loop, manager %v", rm.State())
		}
		fr.waitTeardowns(2) // the old tunnel's and the failed attempt's
		_ = rm.Close()
		within(t, 2*time.Second, "the reconnect", done)
	})
}

// TestReconnectRunsOnce: both loops can ask for a reconnect. A second one must
// not close the socket the first is shaking hands on.
func TestReconnectRunsOnce(t *testing.T) {
	fr, rm := newHookedManager(t, &hookTransport{}, withAdvertisementDelays(0, 500*time.Millisecond))
	mustOpen(t, rm)

	done := inBackground(rm.reconnectWithBackoff)
	waitFor(t, 2*time.Second, func() bool { return fr.discoveries.Load() == 2 }, "the reconnect's Discovery")
	rm.reconnectWithBackoff()
	within(t, 5*time.Second, "the reconnect", done)

	if n := fr.discoveries.Load(); n != 2 {
		t.Errorf("%d Relay Discoveries, want the first tunnel's and one reconnect's", n)
	}
}

type resetHookProtocol struct {
	AMTProtocol
	onReset func()
}

func (p *resetHookProtocol) Reset() {
	p.onReset()
	p.AMTProtocol.Reset()
}

// TestReconnectResetsAfterTheOldLoops: a keepalive after the Reset would start
// the new exchange with a Request, and the Rust library then refuses the
// Discovery.
func TestReconnectResetsAfterTheOldLoops(t *testing.T) {
	_, rm := newHookedManager(t, &hookTransport{})
	mustOpen(t, rm)
	waitFor(t, 2*time.Second, func() bool {
		if rm.receiveMu.TryLock() {
			rm.receiveMu.Unlock()
			return false
		}
		return true
	}, "the read loop to be in Receive")
	rm.protocol = &resetHookProtocol{rm.protocol, func() {
		select {
		case <-inBackground(rm.waitLoops):
		case <-time.After(500 * time.Millisecond):
			t.Error("the protocol was reset while the old loops ran")
		}
	}}
	rm.reconnectWithBackoff()
}

// TestCloseReleasesABlockedOpen: a transport may dial in Open until its context
// is done. The manager's lock is taken meanwhile, so Close must cancel first.
func TestCloseReleasesABlockedOpen(t *testing.T) {
	for _, reconnect := range []bool{false, true} {
		name := "the first Open"
		if reconnect {
			name = "a reconnect"
		}
		t.Run(name, func(t *testing.T) {
			var block atomic.Bool
			dialing := make(chan struct{})
			_, rm := newHookedManager(t, &hookTransport{onOpen: func(ctx context.Context) error {
				if !block.Load() {
					return nil
				}
				close(dialing)
				<-ctx.Done()
				return ctx.Err()
			}})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var opened, subscribed <-chan struct{}
			var openErr, subErr error
			if reconnect {
				if err := rm.Open(ctx); err != nil {
					t.Fatalf("Open: %v", err)
				}
				block.Store(true)
				opened = inBackground(rm.reconnectWithBackoff)
			} else {
				block.Store(true)
				opened = inBackground(func() { openErr = rm.Open(ctx) })
			}
			within(t, 2*time.Second, "reaching the dial", dialing)
			subscribed = inBackground(func() { _, subErr = rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{}) })
			time.Sleep(20 * time.Millisecond) // let Subscribe reach the lock

			within(t, 2*time.Second, "Close", inBackground(func() { _ = rm.Close() }))
			within(t, 2*time.Second, name, opened)
			within(t, 2*time.Second, "Subscribe", subscribed)
			if !reconnect && openErr == nil {
				t.Error("Open succeeded on a closed manager")
			}
			if subErr == nil {
				t.Error("Subscribe succeeded on a closed manager")
			}
			if state := rm.State(); state != RelayStateClosed {
				t.Errorf("state = %v, want Closed", state)
			}
		})
	}
}

// TestCloseEndsTheFirstHandshake: Open has the manager's lock during it, so Close
// would wait until a silent relay times out.
func TestCloseEndsTheFirstHandshake(t *testing.T) {
	fr := newFakeRelay(t, withLostDiscoveries(100))
	rm := newTestManager(t, fr)
	opened := inBackground(func() {
		if err := rm.Open(context.Background()); err == nil {
			t.Error("Open succeeded on a closed manager")
		}
	})
	waitFor(t, 2*time.Second, func() bool { return fr.discoveries.Load() > 0 }, "the Discovery")
	// Sooner than the next retransmission, which ends the wait anyway.
	within(t, handshakeRetransmit*3/4, "Close", inBackground(func() { _ = rm.Close() }))
	within(t, 2*time.Second, "Open", opened)
}

// TestClosedIsFinal: whatever a reconnect was doing when Close ran, it leaves the
// manager Closed.
func TestClosedIsFinal(t *testing.T) {
	assertClosed := func(t *testing.T, rm *RelayManager) {
		t.Helper()
		if state := rm.State(); state != RelayStateClosed {
			t.Errorf("state = %v, want Closed", state)
		}
		if rm.loopsCancel != nil {
			t.Error("the reconnect started its loops after the Close")
		}
	}

	for name, msg := range map[string]m.MessageType{
		"at the Advertisement": m.RelayAdvertisementType,
		"at the Query":         m.MembershipQueryType,
	} {
		t.Run(name, func(t *testing.T) {
			var rm *RelayManager
			var seen atomic.Int32
			_, rm = newHookedManager(t, &hookTransport{onReceive: func(b []byte) {
				if m.MessageType(b[0]&0x0F) == msg && seen.Add(1) == 2 {
					_ = rm.Close()
				}
			}})
			mustOpen(t, rm)
			rm.reconnectWithBackoff()
			assertClosed(t, rm)
		})
	}

	t.Run("after the join", func(t *testing.T) {
		_, rm := newHookedManager(t, &hookTransport{})
		mustOpen(t, rm)
		rm.joinPending.Store(true) // keep the join for the reconnect
		sub, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{OnStateChange: func(_, s SubscriptionState) {
			if s == SubscriptionStateActive {
				_ = rm.Close()
			}
		}})
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		rm.reconnectWithBackoff()
		assertClosed(t, rm)
		if state := sub.State(); state != SubscriptionStateClosed {
			t.Errorf("subscription state = %v, want Closed", state)
		}
	})

	t.Run("as Open answers the Query", func(t *testing.T) {
		var fr *fakeRelay
		var rm *RelayManager
		var closed <-chan struct{}
		fr, rm = newHookedManager(t, &hookTransport{onSend: func(b []byte) error {
			if m.MessageType(b[0]&0x0F) == m.MembershipUpdateType {
				closed = inBackground(func() { _ = rm.Close() })
				waitFor(t, 2*time.Second, func() bool { return rm.State() == RelayStateClosed }, "Close to start")
			}
			return nil
		}})
		if err := rm.Open(context.Background()); err == nil {
			t.Error("Open succeeded on a closed manager")
		}
		within(t, 2*time.Second, "Close", closed)
		assertClosed(t, rm)
		fr.waitTeardowns(1)
	})

	t.Run("before the handshake", func(t *testing.T) {
		_, rm := newHookedManager(t, &hookTransport{})
		mustOpen(t, rm)
		_ = rm.Close()
		if err := rm.performHandshake(); err == nil {
			t.Error("a handshake succeeded on a closed manager")
		}
		assertClosed(t, rm)
	})
}

// TestCloseWaitsForAnUpdateBeingSent: an Update after the Teardown asks the relay
// for the tunnel again. TestNoJoinFollowsTheTeardown covers the joins.
func TestCloseWaitsForAnUpdateBeingSent(t *testing.T) {
	isLeave := func(b []byte) bool {
		rt, _, ok := firstRecord(b)
		return ok && rt == m.IGMPv3BlockOldSources
	}
	for _, tc := range []struct {
		name string
		stop func(b []byte) bool
		nth  int32
		send func(rm *RelayManager)
		old  int // Teardowns before the Close
	}{
		{"leave", isLeave, 1, func(rm *RelayManager) { _ = rm.Unsubscribe(lifecycleKey(0)) }, 0},
		{"leave retransmission", isLeave, 2, func(rm *RelayManager) { _ = rm.Unsubscribe(lifecycleKey(0)) }, 0},
		{"a reconnect's answer to the Query", func(b []byte) bool {
			return m.MessageType(b[0]&0x0F) == m.MembershipUpdateType && !isJoinRecord(b)
		}, 2, func(rm *RelayManager) { rm.reconnectWithBackoff() }, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sending, resume := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			var seen atomic.Int32
			fr, rm := newHookedManager(t, &hookTransport{onSend: func(b []byte) error {
				if tc.stop(b) && seen.Add(1) == tc.nth {
					close(sending)
					<-resume
				}
				return nil
			}})
			var joined atomic.Bool
			rm.reportRetransmitDelay = func() time.Duration {
				if joined.Load() {
					return time.Millisecond
				}
				return time.Hour
			}
			mustOpen(t, rm)
			subscribeActive(t, rm, lifecycleKey(0))
			joined.Store(true)

			sent := inBackground(func() { tc.send(rm) })
			within(t, 2*time.Second, "reaching the Update", sending)
			closed := inBackground(func() { _ = rm.Close() })
			time.Sleep(100 * time.Millisecond) // let Close reach the Teardown
			if got, _ := fr.waitTeardowns(tc.old); len(got) != tc.old {
				t.Errorf("%d Teardowns before the Update, want %d", len(got), tc.old)
			}
			release()
			within(t, 2*time.Second, "Close", closed)
			fr.waitTeardowns(tc.old + 1)
			within(t, 2*time.Second, "the sender", sent)
		})
	}
}

// TestUnsubscribeDuringTheTeardownLeaves: a relay without the G flag gets a leave
// for each subscription instead of the Teardown. One that is removed meanwhile
// still needs its leave, or the relay streams on to the old port.
func TestUnsubscribeDuringTheTeardownLeaves(t *testing.T) {
	for name, giveUp := range map[string]func(rm *RelayManager){
		"Close":     func(rm *RelayManager) { _ = rm.Close() },
		"reconnect": (*RelayManager).reconnectWithBackoff,
	} {
		for step, lock := range map[string]func(rm *RelayManager) *sync.Mutex{
			"before it": func(rm *RelayManager) *sync.Mutex { return &rm.queryMu },
			"inside it": func(rm *RelayManager) *sync.Mutex { return &rm.joinMu },
		} {
			t.Run(name+", "+step, func(t *testing.T) {
				fr := newFakeRelay(t, withQueryIntervalCode(0x7f))
				rm := newTestManager(t, fr)
				rm.reportRetransmitDelay = func() time.Duration { return time.Hour }
				mustOpen(t, rm)
				subscribeActive(t, rm, lifecycleKey(0))

				lock(rm).Lock() // stops the Teardown
				gaveUp := inBackground(func() { giveUp(rm) })
				waitFor(t, 2*time.Second, func() bool { return rm.State() != RelayStateActive }, "the tunnel to be given up")
				left := inBackground(func() { _ = rm.Unsubscribe(lifecycleKey(0)) })
				time.Sleep(50 * time.Millisecond) // let it remove the subscription
				lock(rm).Unlock()
				within(t, 2*time.Second, "Unsubscribe", left)
				within(t, 5*time.Second, name, gaveUp)

				if _, err := fr.WaitForLeaveRecord(time.Second); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

// TestTeardownLeavesWhatWaitsForItsBatch: Unsubscribe sends no leave while a
// waiting subscription wants the same (S,G). If the tunnel goes before the batch,
// the relay is still sending that (S,G) to it.
func TestTeardownLeavesWhatWaitsForItsBatch(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(0x7f))
	rm := newTestManager(t, fr)
	rm.reportRetransmitDelay = func() time.Duration { return time.Hour }
	mustOpen(t, rm)
	key := lifecycleKey(0)
	subscribeActive(t, rm, key)
	rm.joinPending.Store(true) // keep the next one waiting
	other := key
	other.Port++
	if _, err := rm.Subscribe(other, SubscriptionCallbacks{}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if err := rm.Unsubscribe(key); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}

	_ = rm.Close()
	if _, err := fr.WaitForLeaveRecord(time.Second); err != nil {
		t.Error(err)
	}
}

// TestNoLeaveFollowsTheTeardown: neither a leave nor the retransmission of an
// earlier one, which would fail or ask the relay for the tunnel again.
func TestNoLeaveFollowsTheTeardown(t *testing.T) {
	fr, rm := newHookedManager(t, &hookTransport{})
	rm.reportRetransmitDelay = func() time.Duration { return 100 * time.Millisecond }
	mustOpen(t, rm)
	subscribeActive(t, rm, lifecycleKey(0))
	subscribeActive(t, rm, lifecycleKey(1))
	if err := rm.Unsubscribe(lifecycleKey(0)); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}

	rm.sendTeardown()
	fr.waitTeardowns(1)
	fr.DrainUpdates()
	if err := rm.Unsubscribe(lifecycleKey(1)); err != nil {
		t.Errorf("Unsubscribe after the Teardown: %v", err)
	}
	if u, err := fr.WaitForUpdate(300 * time.Millisecond); err == nil {
		t.Errorf("an Update was sent after the Teardown: %x", u)
	}
}

// TestCallbackMaySubscribeDuringClose: Close waits for the read loop and runs
// callbacks itself, so it must not keep a lock that Subscribe needs.
func TestCallbackMaySubscribeDuringClose(t *testing.T) {
	for _, onPacket := range []bool{false, true} {
		t.Run(fmt.Sprintf("onPacket=%v", onPacket), func(t *testing.T) {
			fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
			rm := NewRelayManager(DefaultRelayManagerConfig(fr.Addr()))
			mustOpen(t, rm)
			result := make(chan error, 1)
			subscribe := func() {
				_, err := rm.Subscribe(lifecycleKey(1), SubscriptionCallbacks{})
				result <- err
			}
			inPacket, closing := make(chan struct{}), make(chan struct{})
			sub, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{
				OnPacket: func([]byte, net.Addr) error {
					close(inPacket)
					<-closing
					subscribe()
					return nil
				},
				OnStateChange: func(_, s SubscriptionState) {
					if s == SubscriptionStateClosed && !onPacket {
						subscribe()
					}
				},
			})
			if err != nil {
				t.Fatalf("Subscribe: %v", err)
			}
			waitFor(t, 2*time.Second, func() bool { return sub.State() == SubscriptionStateActive }, "the subscription to be Active")
			if onPacket {
				fr.SendData(testHarnessSource, lifecycleKey(0).Group, 4321, testHarnessPort, []byte("data"))
				within(t, 2*time.Second, "the packet", inPacket)
			}

			closed := inBackground(func() { _ = rm.Close() })
			waitFor(t, 2*time.Second, func() bool { return sub.State() == SubscriptionStateClosed }, "Close to start")
			close(closing)
			within(t, 2*time.Second, "Close", closed)
			if err := <-result; err == nil {
				t.Error("Subscribe succeeded on a closed manager")
			}
		})
	}
}

// TestCloseWaitsForTheTransportToOpen: a socket that a reconnect opens while Close
// runs must not stay open.
func TestCloseWaitsForTheTransportToOpen(t *testing.T) {
	var rm *RelayManager
	var closed <-chan struct{}
	var opens atomic.Int32
	h := &hookTransport{onOpen: func(context.Context) error {
		if opens.Add(1) == 2 {
			closed = inBackground(func() { _ = rm.Close() })
			time.Sleep(100 * time.Millisecond) // let it finish, if it does not wait
		}
		return nil
	}}
	_, rm = newHookedManager(t, h)
	mustOpen(t, rm)

	rm.reconnectWithBackoff()
	within(t, 2*time.Second, "Close", closed)
	if err := h.SetReadDeadline(time.Time{}); err == nil {
		t.Error("the reconnect left its new socket open")
	}
}

// TestCloseClosesWhatIsNotJoinedYet: a subscription waits for its batch, for the
// whole of a reconnect if one is running. Close must end it too, or a reader of
// its DataChan waits for ever.
func TestCloseClosesWhatIsNotJoinedYet(t *testing.T) {
	_, rm := newHookedManager(t, &hookTransport{})
	mustOpen(t, rm)
	rm.joinPending.Store(true) // keep it pending
	sub, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	_ = rm.Close()
	if state := sub.State(); state != SubscriptionStateClosed {
		t.Errorf("state = %v, want Closed", state)
	}
	within(t, time.Second, "reading DataChan", inBackground(func() { <-sub.DataChan() }))
	sub.setState(SubscriptionStateSuspended) // a reconnect that was running still does this
	if state := sub.State(); state != SubscriptionStateClosed {
		t.Errorf("state = %v after the Close, want Closed", state)
	}
}

// TestSubscribeDuringCloseIsNotStranded: a Subscribe that Close overtakes either
// fails or is closed with the rest.
func TestSubscribeDuringCloseIsNotStranded(t *testing.T) {
	_, rm := newHookedManager(t, &hookTransport{})
	mustOpen(t, rm)

	rm.subMu.Lock() // stops Subscribe behind its state check
	var sub *Subscription
	var err error
	subscribed := inBackground(func() { sub, err = rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{}) })
	time.Sleep(50 * time.Millisecond)
	closed := inBackground(func() { _ = rm.Close() })
	time.Sleep(50 * time.Millisecond)
	rm.subMu.Unlock()
	within(t, 2*time.Second, "Subscribe", subscribed)
	within(t, 2*time.Second, "Close", closed)

	if err == nil && sub.State() != SubscriptionStateClosed {
		t.Errorf("subscribed to a closed manager, state %v", sub.State())
	}
}

// TestFailedJoinIsSentAgain: the retransmission carries a join that could not be
// sent, rather than leave it Joining until the next Query.
func TestFailedJoinIsSentAgain(t *testing.T) {
	var joins atomic.Int32
	_, rm := newHookedManager(t, &hookTransport{onSend: func(b []byte) error {
		if isJoinRecord(b) && joins.Add(1) == 1 {
			return errors.New("send failed")
		}
		return nil
	}})
	rm.reportRetransmitDelay = func() time.Duration { return time.Millisecond }
	mustOpen(t, rm)
	subscribeActive(t, rm, lifecycleKey(0))
}

// TestSubscriptionChangesInsideABatch: the batch moves pending subscriptions on
// while others subscribe and unsubscribe. Its OnStateChange callback stands in
// for them here.
func TestSubscriptionChangesInsideABatch(t *testing.T) {
	t.Run("Unsubscribe", func(t *testing.T) {
		fr, rm := newHookedManager(t, &hookTransport{})
		mustOpen(t, rm)
		left := make(chan struct{})
		if _, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{OnStateChange: func(_, s SubscriptionState) {
			if s == SubscriptionStateJoining {
				_ = rm.Unsubscribe(lifecycleKey(0))
				close(left)
			}
		}}); err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		within(t, 2*time.Second, "Unsubscribe", left)
		for {
			u, err := fr.WaitForUpdate(200 * time.Millisecond)
			if err != nil {
				break
			}
			if isJoinRecord(u) {
				t.Errorf("joined after the leave: %x", u)
			}
		}
		if n := rm.subscriptions.Size(); n != 0 {
			t.Errorf("%d subscriptions left, want none", n)
		}
	})

	t.Run("Subscribe", func(t *testing.T) {
		_, rm := newHookedManager(t, &hookTransport{})
		mustOpen(t, rm)
		const n = 50
		if _, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{OnStateChange: func(_, s SubscriptionState) {
			for i := 1; s == SubscriptionStateJoining && i < n; i++ {
				if _, err := rm.Subscribe(lifecycleKey(i), SubscriptionCallbacks{}); err != nil {
					t.Errorf("Subscribe: %v", err)
				}
			}
		}}); err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		waitFor(t, 2*time.Second, func() bool { return rm.subscriptions.Size() == n }, "every subscription to be joined")
	})
}

// failReconnect runs a reconnect that gives up, which only an ended Open context
// makes it do.
func failReconnect(rm *RelayManager) {
	rm.state.Store(RelayStateActive)
	rm.reconnectWithBackoff()
}

// cancelledManager is a manager whose Open context has ended, with no tunnel.
func cancelledManager() *RelayManager {
	rm := NewRelayManager(DefaultRelayManagerConfig(net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: m.DefaultPort}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rm.ctx = ctx
	rm.state.Store(RelayStateActive)
	return rm
}

// TestFailedReconnectSurvivesTheLastUnsubscribe: the last holder may go while the
// failure is being reported.
func TestFailedReconnectSurvivesTheLastUnsubscribe(t *testing.T) {
	rm := cancelledManager()
	rm.joinPending.Store(true) // no batch timer: it is moved by hand
	sub, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	rm.pendingJoins.Delete(sub.Key()) // joined, as far as the reconnect can tell
	rm.subscriptions.Store(sub.Key(), sub)
	callbacks := SubscriptionCallbacks{OnError: func(error) {}}
	var stop atomic.Bool
	churned := inBackground(func() {
		for !stop.Load() {
			sub.addHolder(callbacks)
			for sub.dropHolder(0) {
			}
		}
	})
	for range 20_000 {
		failReconnect(rm)
	}
	stop.Store(true)
	<-churned
}

// TestFailedReconnectEndsEverySubscription: one that waits for its batch is told
// too, and a reader of either DataChan is released.
func TestFailedReconnectEndsEverySubscription(t *testing.T) {
	fr, rm := newHookedManager(t, &hookTransport{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open: %v", err)
	}

	var told [2]atomic.Int32
	calls := make(chan struct{}, 8)
	subscribe := func(i int) *Subscription {
		sub, err := rm.Subscribe(lifecycleKey(i), SubscriptionCallbacks{OnError: func(err error) {
			if errors.Is(err, context.Canceled) {
				told[i].Add(1)
			}
			calls <- struct{}{}
		}})
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		return sub
	}
	joined := subscribe(0)
	for deadline := time.Now().Add(2 * time.Second); joined.State() != SubscriptionStateActive; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("state = %v, want Active", joined.State())
		}
	}
	rm.joinPending.Store(true) // keep the second one pending
	waiting := subscribe(1)

	cancel() // nothing else: the manager has to notice by itself
	for range 2 {
		within(t, 2*time.Second, "OnError", calls)
	}

	// The tunnel and its socket are given up too, and Close does not mind.
	fr.waitTeardowns(1)
	if err := rm.transport.Send([]byte{0}); !errors.Is(err, net.ErrClosed) {
		t.Errorf("send after the failure: %v, want a closed socket", err)
	}

	for i, sub := range []*Subscription{joined, waiting} {
		if n := told[i].Load(); n != 1 {
			t.Errorf("subscription %d: OnError ran %d times, want 1", i, n)
		}
		if state := sub.State(); state != SubscriptionStateError {
			t.Errorf("subscription %d: state = %v, want Error", i, state)
		}
		within(t, time.Second, "reading DataChan", inBackground(func() { <-sub.DataChan() }))
	}
	if err := rm.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// activeSubscriptions opens rm under ctx and joins n subscriptions.
func activeSubscriptions(t *testing.T, ctx context.Context, rm *RelayManager, n int, cb func(i int) SubscriptionCallbacks) []*Subscription {
	t.Helper()
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open: %v", err)
	}
	subs := make([]*Subscription, n)
	for i := range subs {
		sub, err := rm.Subscribe(lifecycleKey(i), cb(i))
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		subs[i] = sub
	}
	for _, sub := range subs {
		for deadline := time.Now().Add(2 * time.Second); sub.State() != SubscriptionStateActive; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("state = %v, want Active", sub.State())
			}
		}
	}
	return subs
}

// TestOnErrorMayWaitForTheDataChanReader: the channel is closed before the call.
func TestOnErrorMayWaitForTheDataChanReader(t *testing.T) {
	_, rm := newHookedManager(t, &hookTransport{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sub *Subscription
	returned := make(chan struct{})
	sub = activeSubscriptions(t, ctx, rm, 1, func(int) SubscriptionCallbacks {
		return SubscriptionCallbacks{OnError: func(error) {
			for range sub.DataChan() {
			}
			close(returned)
		}}
	})[0]
	cancel()
	within(t, 2*time.Second, "OnError", returned)
}

// TestOnErrorStaysWithItsHolder: a DataChan reader that unsubscribes as the
// channel closes does not take the report with it.
func TestOnErrorStaysWithItsHolder(t *testing.T) {
	_, rm := newHookedManager(t, &hookTransport{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	told := make(chan int, 2)
	onError := func(i int) SubscriptionCallbacks {
		return SubscriptionCallbacks{OnError: func(error) { told <- i }}
	}
	sub := activeSubscriptions(t, ctx, rm, 1, func(int) SubscriptionCallbacks { return onError(0) })[0]
	if _, err := rm.Subscribe(lifecycleKey(0), onError(1)); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	sub.dataMu.RLock() // holds the report at the close
	cancel()
	waitFor(t, 2*time.Second, func() bool {
		if !sub.dataMu.TryRLock() {
			return true // closeData waits for the lock
		}
		sub.dataMu.RUnlock()
		return false
	}, "the close")
	err := rm.Unsubscribe(lifecycleKey(0))
	sub.dataMu.RUnlock()
	if err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}
	select {
	case i := <-told:
		if i != 0 {
			t.Errorf("OnError went to holder %d, want 0", i)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no OnError")
	}
}

// TestOnErrorStaysWithAHolderThatLeavesOnStateError: nor does one that
// unsubscribes from OnStateChange. The holder that takes over is told after it.
func TestOnErrorStaysWithAHolderThatLeavesOnStateError(t *testing.T) {
	_, rm := newHookedManager(t, &hookTransport{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	told := make(chan int, 2)
	onError := func(i int) SubscriptionCallbacks {
		return SubscriptionCallbacks{OnError: func(error) { told <- i }}
	}
	activeSubscriptions(t, ctx, rm, 1, func(int) SubscriptionCallbacks {
		cb := onError(0)
		cb.OnStateChange = func(_, new SubscriptionState) {
			if new != SubscriptionStateError {
				return
			}
			if err := rm.Unsubscribe(lifecycleKey(0)); err != nil {
				t.Errorf("Unsubscribe: %v", err)
			}
		}
		return cb
	})
	if _, err := rm.Subscribe(lifecycleKey(0), onError(1)); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	cancel()
	for want := range 2 {
		select {
		case i := <-told:
			if i != want {
				t.Errorf("OnError went to holder %d, want %d", i, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("no OnError for holder %d", want)
		}
	}
}

// TestNoOnErrorStartsAfterClose: a Close during the report ends it, for other
// subscriptions and for the holder that took over.
func TestNoOnErrorStartsAfterClose(t *testing.T) {
	_, rm := newHookedManager(t, &hookTransport{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	closed := make(chan error, 2)
	onError := func(error) {
		calls.Add(1)
		closed <- rm.Close()
	}
	activeSubscriptions(t, ctx, rm, 2, func(i int) SubscriptionCallbacks {
		return SubscriptionCallbacks{OnError: onError, OnStateChange: func(_, new SubscriptionState) {
			if new == SubscriptionStateError {
				_ = rm.Unsubscribe(lifecycleKey(i))
			}
		}}
	})
	for i := range 2 {
		if _, err := rm.Subscribe(lifecycleKey(i), SubscriptionCallbacks{OnError: onError}); err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
	}
	cancel()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnError did not run")
	}
	select {
	case <-closed:
		t.Errorf("OnError ran %d times, want 1", calls.Load())
	case <-time.After(100 * time.Millisecond):
	}
}

// TestContextEndingDuringAReconnectIsNoticed: it ends after the last step that
// looks at it, while the reconnect still runs.
func TestContextEndingDuringAReconnectIsNoticed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var armed atomic.Bool
	h := &hookTransport{onSend: func(b []byte) error {
		if m.MessageType(b[0]&0x0F) == m.MembershipUpdateType && armed.CompareAndSwap(true, false) {
			cancel()
			time.Sleep(50 * time.Millisecond) // lets the context's own report find the reconnect
		}
		return nil
	}}
	_, rm := newHookedManager(t, h)
	sub := activeSubscriptions(t, ctx, rm, 1, func(int) SubscriptionCallbacks { return SubscriptionCallbacks{} })[0]

	armed.Store(true)
	rm.reconnectWithBackoff()

	within(t, 2*time.Second, "reading DataChan", inBackground(func() { <-sub.DataChan() }))
	if state := rm.State(); state != RelayStateError {
		t.Errorf("state = %v, want Error", state)
	}
}

// TestFailedOpenLeavesNothingToSubscribeTo: a subscription it took would never be
// joined. The manager is as before, so Open can be tried again.
func TestFailedOpenLeavesNothingToSubscribeTo(t *testing.T) {
	refuse := errors.New("refused")
	var down atomic.Bool
	down.Store(true)
	h := &hookTransport{onSend: func([]byte) error { // fails the handshake, not the open
		if down.Load() {
			return refuse
		}
		return nil
	}}
	_, rm := newHookedManager(t, h)
	if err := rm.Open(context.Background()); !errors.Is(err, refuse) {
		t.Fatalf("Open: %v, want %v", err, refuse)
	}
	if state := rm.State(); state != RelayStateIdle {
		t.Errorf("state = %v, want Idle", state)
	}
	if _, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{}); err == nil {
		t.Fatal("Subscribe after a failed Open succeeded")
	}
	down.Store(false)
	mustOpen(t, rm)
}

// TestSubscribeDuringAFailedReconnectIsNotStranded: a Subscribe the failure
// overtakes either fails or is told with the rest.
func TestSubscribeDuringAFailedReconnectIsNotStranded(t *testing.T) {
	rm := cancelledManager()
	// Waits on mu rather than sleeping, which a loaded host would outlast.
	waitFor := func(what string, done func() bool) {
		for deadline := time.Now().Add(2 * time.Second); !done(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s never got there", what)
			}
		}
	}

	rm.subMu.Lock() // stops Subscribe behind its state check
	var sub *Subscription
	var err error
	subscribed := inBackground(func() { sub, err = rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{}) })
	waitFor("Subscribe", func() bool {
		if !rm.mu.TryLock() {
			return true
		}
		rm.mu.Unlock()
		return false
	})
	failed := inBackground(rm.reconnectWithBackoff)
	waitFor("the reconnect", func() bool {
		// A pending Lock refuses readers.
		if rm.State() == RelayStateError || !rm.mu.TryRLock() {
			return true
		}
		rm.mu.RUnlock()
		return false
	})
	// Listing before that Subscribe stores would leave it behind for good.
	if state := rm.State(); state == RelayStateError {
		t.Errorf("failed while a Subscribe was past its state check")
	}
	rm.subMu.Unlock()
	within(t, 2*time.Second, "Subscribe", subscribed)
	within(t, 2*time.Second, "reconnect", failed)

	if err == nil && sub.State() != SubscriptionStateError {
		t.Errorf("subscribed to a failed manager, state %v", sub.State())
	}
}

// TestSubscribeBeforeOpenFails: there is no context to subscribe under yet.
func TestSubscribeBeforeOpenFails(t *testing.T) {
	rm := NewRelayManager(DefaultRelayManagerConfig(net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: m.DefaultPort}))
	if _, err := rm.Subscribe(lifecycleKey(0), SubscriptionCallbacks{}); err == nil {
		t.Fatal("Subscribe on a manager that was never opened succeeded")
	}
}

// registeredManager is the registry's manager for fr, with the config that made
// it. Its transport does not open while down is set.
func registeredManager(t *testing.T, fr *fakeRelay, down *atomic.Bool, pause time.Duration) (*RelayManager, *RelayManagerConfig) {
	t.Helper()
	cfg := DefaultRelayManagerConfig(fr.Addr())
	cfg.InitialBackoff, cfg.MaxBackoff = pause, pause
	cfg.TransportConfig.Timeout = 2 * time.Second
	cfg.TransportFactory = func(tc TransportConfig) (Transport, error) {
		transport, err := CreatePlatformTransport(tc)
		return &hookTransport{Transport: transport, onOpen: func(context.Context) error {
			if down.Load() {
				return errors.New("relay down")
			}
			return nil
		}}, err
	}
	rm, err := GetOrCreateRelayManager(fr.Addr(), &cfg)
	if err != nil {
		t.Fatalf("GetOrCreateRelayManager: %v", err)
	}
	t.Cleanup(func() { _ = CloseRelayManager(fr.Addr()); _ = rm.Close() })
	return rm, &cfg
}

func waitFailedAttempts(t *testing.T, rm *RelayManager, n uint64) {
	t.Helper()
	waitFor(t, 5*time.Second, func() bool { return rm.reconnectCount.Load() >= n }, fmt.Sprintf("failed attempt %d", n))
}

// TestCallerDuringAReconnectGetsNoSecondManager: a caller that arrives while the
// registered manager reconnects waits for it, or gets an error. A second manager
// would leave the first running where CloseRelayManager cannot reach it.
func TestCallerDuringAReconnectGetsNoSecondManager(t *testing.T) {
	// The second Advertisement is late, so the first reconnect is seen mid-handshake.
	fr := newFakeRelay(t, withQueryIntervalCode(0x7f), withAdvertisementDelays(0, 300*time.Millisecond, 0))
	var down atomic.Bool
	rm, cfg := registeredManager(t, fr, &down, 10*time.Millisecond)
	getSame := func(when string) {
		t.Helper()
		got, err := GetOrCreateRelayManager(fr.Addr(), cfg)
		if err != nil || got != rm || got.State() != RelayStateActive {
			t.Fatalf("%s: got %p (%v), want the Active %p", when, got, err, rm)
		}
	}

	done := inBackground(rm.reconnectWithBackoff)
	waitFor(t, 2*time.Second, func() bool { return rm.State() == RelayStateDiscovering }, "the handshake")
	getSame("mid-handshake")
	within(t, 5*time.Second, "the reconnect", done)

	down.Store(true)
	done = inBackground(rm.reconnectWithBackoff)
	waitFailedAttempts(t, rm, 1)
	mc := &ManagedConn{RelayAddr: fr.Addr(), SrcAddr: testHarnessSource, GroupAddr: testHarnessGroup,
		GroupPort: testHarnessPort, Mode: AMTModeTunnel, RelayHandshakeTimeout: MinRelayHandshakeTimeout}
	t.Cleanup(func() { _ = mc.Close() })
	if err := mc.Open(); err == nil {
		t.Error("ManagedConn.Open succeeded while the relay was down")
	}
	addr := fr.Addr()
	if got, ok := relayManagerRegistry.Load(addr.String()); !ok || got != rm {
		t.Fatalf("registry holds %p, want %p", got, rm)
	}

	down.Store(false)
	within(t, 5*time.Second, "the recovery", done)
	getSame("after the relay is back")
}

// TestCallerCutsTheBackoffShort: a backoff sleep can outlast what a caller waits.
// A caller gets one attempt out of it, not one after the other.
func TestCallerCutsTheBackoffShort(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(0x7f))
	var down atomic.Bool
	rm, cfg := registeredManager(t, fr, &down, time.Hour)
	down.Store(true)
	done := inBackground(rm.reconnectWithBackoff)
	waitFailedAttempts(t, rm, 1)

	impatient := *cfg
	impatient.TransportConfig.Timeout = 200 * time.Millisecond
	if _, err := GetOrCreateRelayManager(fr.Addr(), &impatient); err == nil {
		t.Error("got a manager while the relay was down")
	}
	waitFailedAttempts(t, rm, 2)
	if n := rm.reconnectCount.Load(); n != 2 {
		t.Errorf("%d failed attempts, want the first and one for the caller", n)
	}

	down.Store(false)
	if got, err := GetOrCreateRelayManager(fr.Addr(), cfg); err != nil || got != rm {
		t.Fatalf("got %p (%v) with the relay back, want %p", got, err, rm)
	}
	within(t, 2*time.Second, "the reconnect", done)
}

// TestWakeEndsNoLaterBackoff: a caller whose wait ends with the attempt it found
// running must not cost the next outage its first pause.
func TestWakeEndsNoLaterBackoff(t *testing.T) {
	// The second Advertisement is late, so the caller finds the reconnect mid-handshake.
	fr := newFakeRelay(t, withQueryIntervalCode(0x7f), withAdvertisementDelays(0, 300*time.Millisecond, 0))
	var down atomic.Bool
	rm, cfg := registeredManager(t, fr, &down, time.Hour)
	done := inBackground(rm.reconnectWithBackoff)
	waitFor(t, 2*time.Second, func() bool { return rm.State() == RelayStateDiscovering }, "the handshake")
	if got, err := GetOrCreateRelayManager(fr.Addr(), cfg); err != nil || got != rm {
		t.Fatalf("got %p (%v), want %p", got, err, rm)
	}
	within(t, 2*time.Second, "the reconnect", done)

	down.Store(true)
	done = inBackground(rm.reconnectWithBackoff)
	waitFailedAttempts(t, rm, 1)
	time.Sleep(200 * time.Millisecond)
	if n := rm.reconnectCount.Load(); n != 1 {
		t.Errorf("%d failed attempts with nobody waiting, want 1 and the backoff", n)
	}
	_ = rm.Close()
	within(t, 2*time.Second, "the reconnect", done)
}

// TestCallerBehindTheRegistryLockGetsNoReconnectingManager: a manager registered
// while the caller waited for registryMu may have lost its relay by then.
func TestCallerBehindTheRegistryLockGetsNoReconnectingManager(t *testing.T) {
	addr := net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} // nothing answers there
	cfg := DefaultRelayManagerConfig(addr)
	cfg.TransportConfig.Timeout = 200 * time.Millisecond
	rm := NewRelayManager(cfg)
	rm.state.Store(RelayStateReconnecting)
	t.Cleanup(func() { relayManagerRegistry.Delete(addr.String()) })

	registryMu.Lock()
	unlock := sync.OnceFunc(registryMu.Unlock)
	defer unlock()
	var got *RelayManager
	var err error
	calling := inBackground(func() { got, err = GetOrCreateRelayManager(addr, &cfg) })
	time.Sleep(50 * time.Millisecond) // let the caller find no manager and reach registryMu
	relayManagerRegistry.Store(addr.String(), rm)
	unlock()
	within(t, 2*time.Second, "the caller", calling)
	if err == nil {
		t.Errorf("got a manager that is %v", got.State())
	}
	if now, _ := relayManagerRegistry.Load(addr.String()); now != rm {
		t.Errorf("registry holds %p, want %p", now, rm)
	}
}

// TestCloseRelayManagerEndsTheWait: who waits for a manager that is closed gets an
// error, and does not open the relay again.
func TestCloseRelayManagerEndsTheWait(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("late=%v", late), func(t *testing.T) {
			fr := newFakeRelay(t, withQueryIntervalCode(0x7f))
			var down atomic.Bool
			rm, cfg := registeredManager(t, fr, &down, time.Hour)
			down.Store(true)
			done := inBackground(rm.reconnectWithBackoff)
			waitFailedAttempts(t, rm, 1)

			registryMu.Lock() // stops the caller before it opens a new one
			unlock := sync.OnceFunc(registryMu.Unlock)
			defer unlock()
			var err error
			waiting := inBackground(func() { _, err = GetOrCreateRelayManager(fr.Addr(), cfg) })
			waitFailedAttempts(t, rm, 2) // the caller's
			down.Store(false)
			if late {
				_ = rm.Close()                    // ends the wait to replace it
				time.Sleep(50 * time.Millisecond) // let the caller reach registryMu
			}
			_ = CloseRelayManager(fr.Addr())
			unlock()
			within(t, 2*time.Second, "the caller", waiting)
			if err == nil {
				t.Error("the caller opened the relay again")
			}
			within(t, 2*time.Second, "the reconnect", done)
		})
	}
}

// driadManager is the manager ManagedConn uses for driadTestSource, whose DNS
// lists relays in this order. A relay does not open while its down is set.
func driadManager(t *testing.T, down []atomic.Bool, relays ...*fakeRelay) *RelayManager {
	t.Helper()
	records := make([]string, len(relays))
	for i, fr := range relays {
		family := 1
		if fr.ipv6 {
			family = 2
		}
		records[i] = fmt.Sprintf("1.95.25.69.in-addr.arpa. 300 IN AMTRELAY %d 0 %d %s", i, family, fr.loopback())
	}
	resolver, _ := startFakeDRIADResolver(t, records...)

	cfg := DefaultRelayManagerConfigWithDRIAD(driadTestSource)
	cfg.DNSServers = []string{resolver}
	cfg.InitialBackoff, cfg.MaxBackoff = time.Millisecond, time.Millisecond
	cfg.TransportFactory = func(tc TransportConfig) (Transport, error) {
		for i, fr := range relays {
			if tc.RelayAddr.IP.Equal(fr.loopback()) {
				tc.RelayAddr = fr.Addr() // DRIAD only knows the default port
				transport, err := CreatePlatformTransport(tc)
				return &hookTransport{Transport: transport, onOpen: func(context.Context) error {
					if down[i].Load() {
						return errors.New("relay down")
					}
					return nil
				}}, err
			}
		}
		return nil, fmt.Errorf("unexpected relay %v", tc.RelayAddr)
	}
	key := net.UDPAddr{IP: driadTestSource.AsSlice(), Port: m.DefaultPort}
	rm, err := GetOrCreateRelayManager(key, &cfg)
	if err != nil {
		t.Fatalf("GetOrCreateRelayManager: %v", err)
	}
	t.Cleanup(func() { _ = CloseRelayManager(key); _ = rm.Close() })
	return rm
}

// TestReconnectMovesToAnotherDRIADRelay: when the relay is gone for good, the same
// manager goes on at another one that DRIAD lists, with its subscriptions.
func TestReconnectMovesToAnotherDRIADRelay(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) { testReconnectMoves(t, withListenAddress(net.IPv4(127, 0, 0, 2))) })
	t.Run("IPv6", func(t *testing.T) { testReconnectMoves(t, withIPv6()) })
}

func testReconnectMoves(t *testing.T, elsewhere fakeRelayOption) {
	gone := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f))
	next := newFakeRelay(t, elsewhere, withGatewayAddress(), withQueryIntervalCode(0x7f))
	down := make([]atomic.Bool, 2)
	rm := driadManager(t, down, gone, next)
	open := func() *ManagedConn {
		t.Helper()
		mc := &ManagedConn{SrcAddr: driadTestSource, GroupAddr: testHarnessGroup, GroupPort: testHarnessPort, EnableDRIAD: true}
		t.Cleanup(func() { _ = mc.Close() })
		if err := mc.Open(); err != nil || mc.RelayManager() != rm {
			t.Fatalf("Open: %v, manager %p, want %p", err, mc.RelayManager(), rm)
		}
		return mc
	}
	before := open()
	active := func() bool { return before.Subscription().State() == SubscriptionStateActive }
	waitFor(t, 2*time.Second, active, "the subscription to be Active")

	rm.drops.count.Store(5) // at the first relay
	drops := uint64(5)
	down[0].Store(true)
	done := inBackground(rm.reconnectWithBackoff)
	for stop := false; !stop; before.Stats() { // the race detector watches it
		select {
		case <-done:
			stop = true
		case <-time.After(time.Millisecond):
		}
		if rm.reconnectCount.Load() > rediscoverAfter {
			t.Fatal("still not at the other relay")
		}
	}
	if n := rm.reconnectCount.Load(); n != rediscoverAfter {
		t.Errorf("%d failed attempts, want %d", n, rediscoverAfter)
	}
	if got, _ := gone.waitTeardowns(1); len(got) != 1 {
		t.Errorf("%d Teardowns at the relay left behind, want 1", len(got))
	}
	open()
	if !active() {
		t.Fatalf("subscription is %v after the move", before.Subscription().State())
	}

	if !next.ipv6 { // the old relay cannot reach that socket
		next.mu.Lock()
		gateway := next.gateway
		next.mu.Unlock()
		gone.mu.Lock()
		gone.gateway = gateway
		gone.mu.Unlock()
		gone.SendData(driadTestSource, testHarnessGroup, 4321, testHarnessPort, []byte("gone"))
		drops++ // it is not the relay any more
	}
	next.SendData(driadTestSource, testHarnessGroup, 4321, testHarnessPort, []byte("next"))
	buf := make([]byte, 16)
	var n int
	within(t, 2*time.Second, "the data", inBackground(func() { n, _, _ = before.ReadFrom(buf) }))
	if got := string(buf[:n]); got != "next" {
		t.Errorf("read %q, want what the new relay sent", got)
	}
	if n := before.Stats().PacketsReceived; n != 1 {
		t.Errorf("%d packets delivered, want none from the relay left behind", n)
	}
	waitFor(t, 2*time.Second, func() bool { return before.Stats().SenderDrops == drops },
		fmt.Sprintf("SenderDrops to go on from the first relay's 5 to %d", drops))
}

// TestReconnectReturnsToItsRelayFirst: after an outage of every relay, the one the
// manager had, which DRIAD prefers here, is asked before the one tried last.
func TestReconnectReturnsToItsRelayFirst(t *testing.T) {
	had := newFakeRelay(t, withQueryIntervalCode(0x7f))
	other := newFakeRelay(t, withListenAddress(net.IPv4(127, 0, 0, 2)), withQueryIntervalCode(0x7f))
	down := make([]atomic.Bool, 2)
	rm := driadManager(t, down, had, other)
	rm.config.InitialBackoff, rm.config.MaxBackoff = time.Hour, time.Hour
	down[0].Store(true)
	down[1].Store(true)
	done := inBackground(rm.reconnectWithBackoff)
	for n := uint64(1); n < rediscoverAfter; n++ {
		waitFailedAttempts(t, rm, n)
		rm.wake <- struct{}{}
	}
	waitFailedAttempts(t, rm, rediscoverAfter+1)
	down[0].Store(false)
	down[1].Store(false)
	rm.wake <- struct{}{}
	within(t, 5*time.Second, "the reconnect", done)
	if got := rm.config.TransportConfig.RelayAddr.IP; !got.Equal(had.loopback()) {
		t.Errorf("reconnected to %v, want %v", got, had.loopback())
	}
}

// TestReconnectOutlastsAnOutage: with no other relay to move to, a DRIAD manager
// goes on trying what it has.
func TestReconnectOutlastsAnOutage(t *testing.T) {
	for name, tc := range map[string]struct {
		relays int
		dns    bool
	}{
		"every relay is down":      {2, true},
		"no other relay is listed": {1, true},
		"DNS is down":              {2, false},
	} {
		t.Run(name, func(t *testing.T) {
			relays := []*fakeRelay{
				newFakeRelay(t, withQueryIntervalCode(0x7f)),
				newFakeRelay(t, withListenAddress(net.IPv4(127, 0, 0, 2)), withQueryIntervalCode(0x7f)),
			}[:tc.relays]
			down := make([]atomic.Bool, 2)
			rm := driadManager(t, down, relays...)
			if !tc.dns {
				rm.config.DNSServers = []string{"127.0.0.1:1"}
			}
			down[0].Store(true)
			down[1].Store(true)
			done := inBackground(rm.reconnectWithBackoff)
			waitFailedAttempts(t, rm, 2*rediscoverAfter)
			if state := rm.State(); state == RelayStateActive || state == RelayStateError {
				t.Errorf("state = %v during the outage", state)
			}
			down[0].Store(false)
			within(t, 5*time.Second, "the reconnect", done)
			if state := rm.State(); state != RelayStateActive {
				t.Errorf("state = %v with the relay back, want Active", state)
			}
		})
	}
}

// TestReconnectLeavesASilentRelay: a relay that completes every handshake and
// sends no data passes each reconnect, so it has to be left for another one.
func TestReconnectLeavesASilentRelay(t *testing.T) {
	silent := newFakeRelay(t, withQueryIntervalCode(1))
	other := newFakeRelay(t, withListenAddress(net.IPv4(127, 0, 0, 2)), withQueryIntervalCode(1))
	rm := driadManager(t, make([]atomic.Bool, 2), silent, other)
	// With nothing subscribed there is no data to want, so the relay is kept.
	waitFor(t, 10*time.Second, func() bool { return silent.discoveries.Load() > rediscoverAfter+1 }, "reconnects with nothing subscribed")
	if n := other.discoveries.Load(); n != 0 {
		t.Fatalf("left the relay with nothing subscribed: %d Discoveries at the other", n)
	}

	before := silent.discoveries.Load()
	sub := subscribeActive(t, rm, SubscriptionKey{Source: driadTestSource, Group: testHarnessGroup, Port: testHarnessPort})

	deadline := time.After(30 * time.Second)
	for got := false; !got; {
		other.mu.Lock()
		joined := other.gateway != nil
		other.mu.Unlock()
		if joined {
			other.SendData(driadTestSource, testHarnessGroup, 4321, testHarnessPort, []byte("data"))
		}
		select {
		case <-sub.DataChan():
			got = true
		case <-deadline:
			t.Fatal("no data: the silent relay was never left")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if n := silent.discoveries.Load() - before; n < rediscoverAfter-1 {
		t.Errorf("left the silent relay after %d reconnects at it, want %d", n, rediscoverAfter-1)
	}

	// Data restarts the count, so a source that pauses is not left early.
	rm.starved.Store(rediscoverAfter - 1)
	rm.quietMoves.Store(1)
	waitFor(t, 2*time.Second, func() bool {
		other.SendData(driadTestSource, testHarnessGroup, 4321, testHarnessPort, []byte("data"))
		return rm.starved.Load() == 0 && rm.quietMoves.Load() == 0
	}, "data to restart the count")

	// So does the end of the last subscription: the next group starts afresh.
	// The other relay sends no more, so nothing else clears it.
	time.Sleep(100 * time.Millisecond) // the last data is read
	rm.starved.Store(rediscoverAfter - 1)
	rm.quietMoves.Store(1)
	next := SubscriptionKey{Source: driadTestSource, Group: testHarnessGroup, Port: testHarnessPort + 1}
	if _, err := rm.Subscribe(next, SubscriptionCallbacks{}); err != nil {
		t.Fatal(err)
	}
	if err := rm.Unsubscribe(sub.Key()); err != nil {
		t.Fatal(err)
	}
	// A join not yet sent is still a subscription.
	if s := rm.starved.Load(); s == 0 {
		t.Error("forgot the count with a group still wanted")
	}
	if err := rm.Unsubscribe(next); err != nil {
		t.Fatal(err)
	}
	if s, m := rm.starved.Load(), rm.quietMoves.Load(); s != 0 || m != 0 {
		t.Errorf("after the last Unsubscribe: starved %d, quietMoves %d, want 0", s, m)
	}
}

// TestSilentRelaysAreTriedInTurn: a starved move goes to the relay listed after
// the current one, so two silent relays cannot hide a third. Each move doubles
// the starved reconnects the next one needs, so a quiet source settles down.
func TestSilentRelaysAreTriedInTurn(t *testing.T) {
	relays := []*fakeRelay{
		newFakeRelay(t, withQueryIntervalCode(0x7f)),
		newFakeRelay(t, withListenAddress(net.IPv4(127, 0, 0, 2)), withQueryIntervalCode(0x7f)),
		newFakeRelay(t, withListenAddress(net.IPv4(127, 0, 0, 3)), withQueryIntervalCode(0x7f)),
	}
	rm := driadManager(t, make([]atomic.Bool, 3), relays...)
	reconnect := func(starved uint64, want int) {
		t.Helper()
		rm.starved.Store(starved)
		within(t, 5*time.Second, "the reconnect", inBackground(rm.reconnectWithBackoff))
		if got := rm.config.TransportConfig.RelayAddr.IP; !got.Equal(relays[want].loopback()) {
			t.Fatalf("after %d starved reconnects at %v, want %v", starved, got, relays[want].loopback())
		}
	}
	reconnect(rediscoverAfter, 1)
	if s := rm.starved.Load(); s != 0 {
		t.Errorf("the new relay starts with %d starved reconnects against it", s)
	}
	reconnect(rediscoverAfter, 1) // once asked, the same count no longer moves
	reconnect(2*rediscoverAfter, 2)
	reconnect(4*rediscoverAfter-1, 2)
	reconnect(4*rediscoverAfter, 0)
	rm.quietMoves.Store(5) // the wait stops growing at 16 times
	reconnect(16*rediscoverAfter-1, 0)
	reconnect(16*rediscoverAfter, 1)
}

// TestSilenceReconnectsMoveToAnotherRelay: a relay that bursts after each silence
// reconnect resets starved by its data, so the silence reconnects have a count of
// their own, which data does not reset.
func TestSilenceReconnectsMoveToAnotherRelay(t *testing.T) {
	relays := []*fakeRelay{
		newFakeRelay(t, withQueryIntervalCode(0x7f)),
		newFakeRelay(t, withListenAddress(net.IPv4(127, 0, 0, 2)), withQueryIntervalCode(0x7f)),
	}
	rm := driadManager(t, make([]atomic.Bool, 2), relays...)
	for range rediscoverAfter {
		rm.silentDead.Add(1)
		rm.silentDeadAt.Store(time.Now())
		rm.forgetStarved() // the burst that re-arms the watch
	}
	rm.starved.Store(1)
	if n := rm.silentDead.Load(); n != rediscoverAfter {
		t.Fatalf("data reset the silence reconnects: %d", n)
	}
	within(t, 5*time.Second, "the reconnect", inBackground(rm.reconnectWithBackoff))
	if got := rm.config.TransportConfig.RelayAddr.IP; !got.Equal(relays[1].loopback()) {
		t.Fatalf("after %d silence reconnects at %v, want %v", rediscoverAfter, got, relays[1].loopback())
	}
	if n := rm.silentDead.Load(); n != 0 {
		t.Errorf("the new relay starts with %d silence reconnects against it", n)
	}
	if n := rm.starved.Load(); n != 0 {
		t.Errorf("the new relay starts with %d starved reconnects against it", n)
	}
}

// TestSilenceReconnectWithNoOtherRelayKeepsItsCount: a silence trigger that finds no
// other relay ends nothing and backs nothing off.
func TestSilenceReconnectWithNoOtherRelayKeepsItsCount(t *testing.T) {
	down := make([]atomic.Bool, 1)
	rm := driadManager(t, down, newFakeRelay(t, withQueryIntervalCode(0x7f)))
	rm.silentDead.Store(rediscoverAfter)
	rm.silentDeadAt.Store(time.Now())
	rm.starved.Store(1)
	within(t, 5*time.Second, "the reconnect", inBackground(rm.reconnectWithBackoff))
	if n := rm.silentDead.Load(); n != rediscoverAfter {
		t.Errorf("silentDead = %d after no move, want %d", n, rediscoverAfter)
	}
	if n := rm.starved.Load(); n == 0 {
		t.Error("the silence trigger ended the count of starved reconnects, which is not its own")
	}
	if m := rm.quietMoves.Load(); m != 0 {
		t.Errorf("quietMoves = %d, want 0 for a silence trigger", m)
	}

	// A starved trigger that finds no other relay ends its own count: the next one needs as many again.
	rm.silentDead.Store(0)
	rm.starved.Store(rediscoverAfter)
	within(t, 5*time.Second, "the starved reconnect", inBackground(rm.reconnectWithBackoff))
	if n := rm.starved.Load(); n != 0 {
		t.Errorf("starved = %d after its own trigger, want 0", n)
	}

	// So does a relay that does not answer at all.
	rm.starved.Store(1)
	down[0].Store(true)
	done := inBackground(rm.reconnectWithBackoff)
	waitFor(t, 5*time.Second, func() bool { return rm.starved.Load() == 0 }, "the end of the count, as the others were asked")
	down[0].Store(false)
	within(t, 5*time.Second, "the reconnect once the relay answers", done)
}

// TestStaleSilenceCountDoesNotTriggerASweep: a silence count older than
// silentDeadWindow is forgiven by an ordinary reconnect, which stays on its relay.
func TestStaleSilenceCountDoesNotTriggerASweep(t *testing.T) {
	relays := []*fakeRelay{
		newFakeRelay(t, withQueryIntervalCode(0x7f)),
		newFakeRelay(t, withListenAddress(net.IPv4(127, 0, 0, 2)), withQueryIntervalCode(0x7f)),
	}
	rm := driadManager(t, make([]atomic.Bool, 2), relays...)
	rm.silentDead.Store(rediscoverAfter)
	rm.silentDeadAt.Store(time.Now().Add(-2 * silentDeadWindow))
	within(t, 5*time.Second, "the reconnect", inBackground(rm.reconnectWithBackoff))
	if got := rm.config.TransportConfig.RelayAddr.IP; !got.Equal(relays[0].loopback()) {
		t.Fatalf("a stale silence count moved the gateway to %v, want to stay at %v", got, relays[0].loopback())
	}
}
