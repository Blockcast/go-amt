package amt

import (
	"context"
	"testing"
	"time"
)

func TestSilenceWatchSteps(t *testing.T) {
	t0 := time.Unix(1000, 0)
	never := func(time.Time) bool { return false }
	w := newSilenceWatch(0, 0, 0)

	// A flow that never had data is left alone, however long it is quiet.
	if a := w.step(t0.Add(time.Hour), t0, 0, never); a != silenceNone {
		t.Fatalf("no data yet: %v", a)
	}
	// Data arrives, then 2s of quiet: one Request, the same again after 1s, give up by 3s.
	w.step(t0, t0, 1, never)
	if a := w.step(t0.Add(time.Second), t0, 1, never); a != silenceNone {
		t.Fatalf("1s quiet: %v", a)
	}
	now := t0.Add(2 * time.Second)
	if a := w.step(now, t0, 1, never); a != silenceRequest {
		t.Fatalf("2s quiet: %v", a)
	}
	if a := w.step(now.Add(500*time.Millisecond), t0, 1, never); a != silenceNone {
		t.Fatalf("0.5s after Request: %v", a)
	}
	if a := w.step(now.Add(time.Second), t0, 1, never); a != silenceResend {
		t.Fatalf("1s after Request: %v", a)
	}
	if a := w.step(now.Add(time.Second+silenceTick), t0, 1, never); a != silenceNone {
		t.Fatalf("resent twice: %v", a)
	}
	if a := w.step(now.Add(w.giveUp), t0, 1, never); a != silenceReconnect {
		t.Fatalf("no answer: %v", a)
	}
	if w.giveUp < 2*time.Second || w.giveUp > 3*time.Second {
		t.Fatalf("giveUp %v outside [2s, 3s]", w.giveUp)
	}
	// After the reconnect nothing happens until data comes back.
	if a := w.step(now.Add(time.Minute), t0, 1, never); a != silenceNone {
		t.Fatalf("after reconnect: %v", a)
	}
}

func TestSilenceWatchAnsweredStaysQuiet(t *testing.T) {
	t0 := time.Unix(1000, 0)
	w := newSilenceWatch(0, 0, 0)
	w.step(t0, t0, 1, nil)
	now := t0.Add(2 * time.Second)
	if a := w.step(now, t0, 1, nil); a != silenceRequest {
		t.Fatalf("2s quiet: %v", a)
	}
	yes := func(time.Time) bool { return true }
	for _, d := range []time.Duration{time.Second, 3 * time.Second, time.Hour} {
		if a := w.step(now.Add(d), t0, 1, yes); a != silenceNone {
			t.Fatalf("answered, %v later: %v", d, a)
		}
	}
	// Data again re-arms the watch.
	w.step(now.Add(time.Hour), now, 2, yes)
	if a := w.step(now.Add(time.Hour+2*time.Second), now, 2, yes); a != silenceRequest {
		t.Fatalf("second pause: %v", a)
	}
}

func TestSilenceWatchSpreadsGiveUp(t *testing.T) {
	t0 := time.Unix(1000, 0)
	lo, hi := time.Hour, time.Duration(0)
	for range 200 {
		w := newSilenceWatch(0, 0, 0)
		w.step(t0, t0, 1, nil)
		w.step(t0.Add(2*time.Second), t0, 1, nil)
		lo, hi = min(lo, w.giveUp), max(hi, w.giveUp)
	}
	if hi-lo < 900*time.Millisecond {
		t.Fatalf("give-up spread %v, want about 1s", hi-lo)
	}
}

// longQQIC is a Query interval of 15.2s as decoded, far above the silence times.
const longQQIC = 0xB0

func openSilentTestManager(t *testing.T, fr *fakeRelay) *RelayManager {
	t.Helper()
	rm := newTestManager(t, fr)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := rm.Open(ctx); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if rm.intervalTime < 15*time.Second {
		t.Fatalf("interval %v, want a long Query interval", rm.intervalTime)
	}
	return rm
}

func liveFlow(t *testing.T, fr *fakeRelay, rm *RelayManager) {
	t.Helper()
	key := SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort}
	subscribeActive(t, rm, key)
	fr.SendData(key.Source, key.Group, key.Port, key.Port, []byte("data"))
	waitFor(t, 2*time.Second, func() bool { return rm.dataMsgs.Load() > 0 }, "data to arrive")
}

func TestSilentLiveFlowRediscoversWithinSeconds(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(longQQIC))
	rm := openSilentTestManager(t, fr)
	liveFlow(t, fr, rm)

	before := fr.discoveries.Load()
	fr.mute.Store(true)
	start := time.Now()
	waitFor(t, 8*time.Second, func() bool { return fr.discoveries.Load() > before }, "a new Discovery")
	if d := time.Since(start); d > 6*time.Second {
		t.Fatalf("Discovery after %v, want within 6s", d)
	}
}

func TestPausedSourceWithAnsweringRelayCausesNoReconnect(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(longQQIC))
	rm := openSilentTestManager(t, fr)
	liveFlow(t, fr, rm)

	disc, reqs := fr.discoveries.Load(), fr.requests.Load()
	time.Sleep(6 * time.Second)
	if n := fr.discoveries.Load() - disc; n != 0 {
		t.Errorf("%d Discoveries during a pause the relay answered", n)
	}
	if n := fr.requests.Load() - reqs; n != 1 {
		t.Errorf("%d Requests during one pause, want 1", n)
	}
}

func TestQuietFlowThatNeverHadDataIsNotProbed(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(longQQIC))
	rm := openSilentTestManager(t, fr)
	subscribeActive(t, rm, SubscriptionKey{Source: testHarnessSource, Group: testHarnessGroup, Port: testHarnessPort})

	disc := fr.discoveries.Load()
	fr.mute.Store(true)
	time.Sleep(6 * time.Second)
	if n := fr.discoveries.Load() - disc; n != 0 {
		t.Errorf("%d Discoveries for a flow that never had data", n)
	}
}

func TestUnsentProbeIsRetriedWithoutStartingGiveUpClock(t *testing.T) {
	w := newSilenceWatch(time.Second, 3*time.Second, 0)
	t0 := time.Now()
	none := func(time.Time) bool { return false }
	w.step(t0, t0, 1, none) // data seen: armed
	if a := w.step(t0.Add(2*time.Second), t0, 1, none); a != silenceRequest {
		t.Fatalf("got %v, want a Request", a)
	}
	w.unsent()
	if a := w.step(t0.Add(10*time.Second), t0, 1, none); a != silenceRequest {
		t.Errorf("got %v after an unsent probe, want a Request again, not a reconnect", a)
	}
}

// A probe taken back (the app stalled mid-probe) must get its same-nonce resend again.
func TestSilenceWatchUnsentRearmsResend(t *testing.T) {
	t0 := time.Unix(1000, 0)
	never := func(time.Time) bool { return false }
	w := newSilenceWatch(0, 0, 0)
	w.step(t0, t0, 1, never)
	now := t0.Add(2 * time.Second)
	w.step(now, t0, 1, never) // Request
	if a := w.step(now.Add(time.Second), t0, 1, never); a != silenceResend {
		t.Fatalf("first resend: %v", a)
	}
	w.unsent()
	later := now.Add(10 * time.Second)
	if a := w.step(later, t0, 1, never); a != silenceRequest {
		t.Fatalf("after unsent: %v", a)
	}
	if a := w.step(later.Add(time.Second), t0, 1, never); a != silenceResend {
		t.Fatalf("resend after unsent: %v", a)
	}
}
