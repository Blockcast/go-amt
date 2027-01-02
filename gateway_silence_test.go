//go:build (linux || darwin) && !ios && !android && cgo && !purego

package amt

import (
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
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

	// What conn.go's read loop records: a read that waits, and a data message before it.
	gw.reads.enter()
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

// The probe on a live tunnel is sent a second time when it gets no answer, so one lost
// datagram does not make the gateway leave a relay that is well.
func TestGatewaySilenceProbeIsSentAgain(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(longQQIC), withGatewayAddress())
	mc := tunnelMulticastConn(t, fr)
	t.Cleanup(func() { _ = mc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := mc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	disc, reqs := fr.discoveries.Load(), fr.requests.Load()
	fr.dropRequests.Store(1)
	mc.amtGw.lastData.Store(time.Now())
	mc.amtGw.dataMsgs.Add(1)

	waitFor(t, 8*time.Second, func() bool { return fr.requests.Load() >= reqs+2 || fr.discoveries.Load() > disc }, "a second Request")
	time.Sleep(DefaultSilenceAnswer) // the relay would be given up by now
	if n := fr.discoveries.Load(); n != disc {
		t.Errorf("%d Discovery(ies) after one lost Request, want none: the relay answers", n-disc)
	}
}

// A Discovery lost after a silence reconnect is sent again within seconds, not left
// to the keepalive interval.
func TestGatewaySilenceRediscoveryIsRetried(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(longQQIC))
	mc := tunnelMulticastConn(t, fr)
	t.Cleanup(func() { _ = mc.Close() })
	// The Advertisement is handled by whoever reads the connection.
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := mc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	mc.amtGw.lastData.Store(time.Now())
	mc.amtGw.dataMsgs.Add(1)

	disc := fr.discoveries.Load()
	fr.mute.Store(true)
	waitFor(t, 8*time.Second, func() bool { return fr.discoveries.Load() > disc }, "the reconnect's Discovery")
	fr.mute.Store(false) // that Discovery is lost; the relay is back
	reqs := fr.requests.Load()
	waitFor(t, 4*time.Second, func() bool { return fr.requests.Load() > reqs }, "a Request after the resent Discovery")
	// Out of Discovering, the resend stops.
	after := fr.discoveries.Load()
	time.Sleep(3 * time.Second)
	if n := fr.discoveries.Load(); n != after {
		t.Errorf("%d Discovery(ies) resent after leaving Discovering, want none", n-after)
	}
}

// A silence reconnect's Discovery is resent at most maxRediscoverResends times.
func TestGatewaySilenceRediscoveryResendIsCapped(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(longQQIC))
	mc := tunnelMulticastConn(t, fr)
	t.Cleanup(func() { _ = mc.Close() })
	mc.amtGw.reads.enter() // a read waits
	mc.amtGw.lastData.Store(time.Now())
	mc.amtGw.dataMsgs.Add(1)

	disc := fr.discoveries.Load()
	fr.mute.Store(true) // never answered
	want := disc + 1 + maxRediscoverResends
	waitFor(t, 20*time.Second, func() bool { return fr.discoveries.Load() >= want }, "the reconnect's Discovery and its resends")
	time.Sleep(3 * time.Second)
	if n := fr.discoveries.Load(); n != want {
		t.Errorf("%d Discoveries, want %d: the resend is capped", n-disc, want-disc)
	}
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
	gw.reads.enter() // a read waits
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
		g.reads.enter()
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

// A caller that stops reading leaves the relay's data and its Query in the socket. That is
// not the relay's silence: the gateway keeps its relay. Once the caller reads again, a relay
// that really is dead is left.
func TestGatewayKeepsItsRelayWhileNobodyReads(t *testing.T) {
	for name, read := range map[string]func(*MulticastConn, []byte) (int, error){
		"ReadFrom": func(mc *MulticastConn, buf []byte) (int, error) {
			n, _, err := mc.ReadFrom(buf)
			return n, err
		},
		"ReadBatch": func(mc *MulticastConn, buf []byte) (int, error) {
			ms := []ipv4.Message{{Buffers: [][]byte{buf}}}
			n, err := mc.ReadBatch(ms, 0)
			if n == 0 {
				return 0, err
			}
			return copy(buf, ms[0].Buffers[0][:ms[0].N]), err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fr := newFakeRelay(t, withQueryIntervalCode(longQQIC))
			mc := tunnelMulticastConn(t, fr, func(mc *MulticastConn) {
				mc.SilenceLimit, mc.SilenceAnswer = 300*time.Millisecond, 300*time.Millisecond // gives up after about 1.6s
			})
			t.Cleanup(func() { _ = mc.Close() })
			fr.SendData(fragSource, fragGroup, fragPort, fragPort, []byte("data"))
			buf := make([]byte, 1500)
			n, err := read(mc, buf)
			for n == 0 && err == nil { // a control message
				n, err = read(mc, buf)
			}
			if err != nil || string(buf[:n]) != "data" {
				t.Fatalf("read %q, %v", buf[:n], err)
			}

			disc := fr.discoveries.Load()
			time.Sleep(4 * time.Second)
			if n := fr.discoveries.Load() - disc; n != 0 {
				t.Fatalf("%d Discoveries while nobody read, want none: the relay answers", n)
			}

			fr.mute.Store(true)
			go func() {
				for {
					if _, err := read(mc, buf); err != nil {
						return
					}
				}
			}()
			waitFor(t, 4*time.Second, func() bool { return fr.discoveries.Load() > disc }, "a Discovery, now that somebody reads and the relay is dead")
		})
	}
}

// A probe that cannot be sent is not the reader's error: the next one follows within seconds.
func TestGatewayFailedProbeDoesNotReachTheReader(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(longQQIC))
	mc := tunnelMulticastConn(t, fr, func(mc *MulticastConn) {
		mc.SilenceLimit, mc.SilenceAnswer = 300*time.Millisecond, 300*time.Millisecond
	})
	t.Cleanup(func() { _ = mc.Close() })
	read := func() {
		t.Helper()
		buf := make([]byte, 1500)
		if n, _, err := mc.ReadFrom(buf); err != nil || string(buf[:n]) != "data" {
			t.Fatalf("read %q, %v", buf[:n], err)
		}
	}
	send := func() { fr.SendData(fragSource, fragGroup, fragPort, fragPort, []byte("data")) }
	send()
	read()
	logs := captureLogs(t)
	if err := mc.amtGw.conn.SetWriteDeadline(time.Unix(1, 0)); err != nil { // no send works, every read does
		t.Fatal(err)
	}
	time.AfterFunc(1500*time.Millisecond, send)
	read() // after a silence with Requests that failed
	if n := strings.Count(logs.String(), "keepalive send failed"); n != 1 {
		t.Errorf("%d log lines about the failed Requests, want one", n)
	}
	send()
	read()
}

// A Request that cannot be sent starts no give-up clock.
func TestGatewaySilenceRequestThatFails(t *testing.T) {
	fr := newFakeRelay(t, withQueryIntervalCode(longQQIC))
	addr := fr.Addr()
	gw := &Gateway{
		RelayAddr:    &addr,
		GroupAddr:    net.ParseIP("232.0.0.1"),
		SourceAddr:   net.ParseIP("192.0.2.1"),
		MTU:          1500,
		Timeout:      5 * time.Second,
		SilenceLimit: -1, // the gateway's own watch stays out of it
	}
	if err := gw.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer gw.abortOpen()
	gw.reads.enter()
	w := newSilenceWatch(0, 0, 0)
	w.armed = true // as after data, which came long ago
	gw.lastData.Store(time.Now().Add(-time.Minute))
	_ = gw.conn.Close()
	if err := gw.silenceStep(w); err == nil {
		t.Fatal("silenceStep on a closed socket: no error")
	}
	if !w.probeAt.IsZero() {
		t.Error("the give-up clock runs, but no Request went out")
	}
	if err := gw.silenceStep(w); err != nil {
		t.Errorf("tried again at once: %v", err)
	}
}
