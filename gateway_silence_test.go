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
