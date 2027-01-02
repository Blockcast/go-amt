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

// A Discovery lost after a silence reconnect is sent again within seconds, not left
// to the keepalive interval.
func TestGatewaySilenceRediscoveryIsRetried(t *testing.T) {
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
	gw.lastData.Store(time.Now())
	gw.dataMsgs.Add(1)

	disc := fr.discoveries.Load()
	fr.mute.Store(true)
	waitFor(t, 8*time.Second, func() bool { return fr.discoveries.Load() > disc }, "the reconnect's Discovery")
	fr.mute.Store(false) // that Discovery is lost; the relay is back
	reqs := fr.requests.Load()
	waitFor(t, 4*time.Second, func() bool { return fr.requests.Load() > reqs }, "a Request after the resent Discovery")
}

// The resent Discovery goes to RelayAddr, not to the unicast relay an anycast
// Advertisement named, which may be the dead one.
func TestGatewaySilenceRediscoveryResendGoesToDiscoveryAddress(t *testing.T) {
	first := newFakeRelay(t, withListenAddress(net.IPv4(127, 0, 0, 2)), withQueryIntervalCode(longQQIC))
	anycast := newFakeRelay(t, withDiscoveryFor(first, false), withQueryIntervalCode(longQQIC))
	addr := anycast.Addr()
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
	gw.lastData.Store(time.Now())
	gw.dataMsgs.Add(1)

	disc, firstDisc := anycast.discoveries.Load(), first.discoveries.Load()
	anycast.mute.Store(true)
	first.mute.Store(true)
	waitFor(t, 8*time.Second, func() bool { return anycast.discoveries.Load() > disc }, "the reconnect's Discovery")
	waitFor(t, 4*time.Second, func() bool { return anycast.discoveries.Load() > disc+1 }, "a Discovery resent to the discovery address")
	if n := first.discoveries.Load(); n != firstDisc {
		t.Errorf("the advertised unicast relay got %d Discovery(ies), want none", n-firstDisc)
	}
}
