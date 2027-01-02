//go:build (linux || darwin) && !ios && !android && cgo && !purego

package amt

import (
	"net"
	"testing"
	"time"
)

// A Gateway whose live flow falls silent asks its relay, and sends a new Discovery
// within 6s when the relay does not answer, whatever the Query interval is.
func TestGatewaySilentLiveFlowRediscovers(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(longQQIC))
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
	defer gw.abortOpen()
	if gw.intervalTime.Load() < 15*time.Second {
		t.Fatalf("interval %v, want a long Query interval", gw.intervalTime.Load())
	}

	// What conn.go's read loop records for a data message.
	gw.lastData.Store(time.Now())
	gw.dataMsgs.Add(1)

	disc, reqs := fr.discoveries.Load(), fr.requests.Load()
	fr.mute.Store(true)
	start := time.Now()
	waitFor(t, 8*time.Second, func() bool { return fr.discoveries.Load() > disc }, "a new Discovery")
	if d := time.Since(start); d > 6*time.Second {
		t.Errorf("Discovery after %v, want within 6s", d)
	}
	if fr.requests.Load() == reqs {
		t.Errorf("no Request before the Discovery")
	}
}

// A Query whose Update could not be made leaves the library in Querying, where it refuses
// a Request. The silence watch then sends no probe, reports no send error, and does not
// start the clock after which it gives the relay up.
func TestGatewaySilentWhileQuerying(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(longQQIC))
	addr := fr.Addr()
	gw := &Gateway{
		RelayAddr:  &addr,
		GroupAddr:  net.ParseIP("232.0.0.1"),
		SourceAddr: net.ParseIP("192.0.2.1"),
		MTU:        1500,
		Timeout:    5 * time.Second,
	}
	w := newSilenceWatch(0, 0, 0)
	w.armed = true // as after data
	stepped, err := false, error(nil)
	betweenQueryAndUpdate = func(g *Gateway) { // the caller holds handleMu, which the step takes
		g.handleMu.Unlock()
		defer g.handleMu.Lock()
		stepped, err = true, g.silenceStep(w)
	}
	t.Cleanup(func() { betweenQueryAndUpdate = nil })
	if openErr := gw.Open(); openErr != nil {
		t.Fatalf("Open: %v", openErr)
	}
	defer gw.abortOpen()
	if !stepped {
		t.Fatal("no Query was handled")
	}
	if err != nil {
		t.Errorf("silenceStep from Querying: %v, want no error", err)
	}
	if !w.probeAt.IsZero() {
		t.Error("the give-up clock runs, but no Request went out")
	}
}
