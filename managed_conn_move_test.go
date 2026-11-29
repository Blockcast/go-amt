//go:build linux || darwin

package amt

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newNativeModeConn opens a native-mode ManagedConn that still carries a relay
// address, so MoveToTunnel has somewhere to go. Native mode skips the 10s probe.
func newNativeModeConn(t *testing.T, fr *fakeRelay) *ManagedConn {
	t.Helper()
	mc := newManagedConnUnderTest(t, fr)
	mc.Mode = AMTModeNative
	if err := mc.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if mc.IsUsingTunnel() {
		t.Fatal("native-mode connection opened on the tunnel")
	}
	return mc
}

// feedRelay sends tunnelled datagrams until stop. Sends are repeated because the
// relay drops them until the subscription is Active (see waitTunnelReady).
func feedRelay(fr *fakeRelay, stop <-chan struct{}) {
	for seq := 0; ; seq++ {
		select {
		case <-stop:
			return
		case <-time.After(10 * time.Millisecond):
		}
		fr.mu.Lock()
		ready := fr.gateway != nil
		fr.mu.Unlock()
		if ready {
			fr.SendData(testHarnessSource, testHarnessGroup, testHarnessPort, testHarnessPort, tunnelPayload(seq))
		}
	}
}

type rx struct {
	at   time.Time
	prov string
}

func collect(mc *ManagedConn, mu *sync.Mutex, out *[]rx, stop *atomic.Bool) {
	buf := make([]byte, 2048)
	for !stop.Load() {
		n, _, err := mc.ReadFrom(buf)
		if err != nil {
			return
		}
		mu.Lock()
		*out = append(*out, rx{time.Now(), provenanceOf(buf[:n])})
		mu.Unlock()
	}
}

func TestMoveToTunnelInPlaceNoGap(t *testing.T) {
	nat := installFakeNativeSource(t)
	fr := newFakeRelay(t)
	mc := newNativeModeConn(t, fr)
	nat.Enable(testHarnessGroup)

	var mu sync.Mutex
	var got []rx
	var stopRead atomic.Bool
	go collect(mc, &mu, &got, &stopRead)
	defer stopRead.Store(true)

	stop := make(chan struct{})
	defer close(stop)
	go feedRelay(fr, stop)
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	if err := mc.MoveToTunnel(5 * time.Second); err != nil {
		t.Fatalf("MoveToTunnel: %v", err)
	}
	firstData := time.Since(start)
	if !mc.IsUsingTunnel() {
		t.Fatal("IsUsingTunnel false after a successful move")
	}
	nat.Disable(testHarnessGroup)
	time.Sleep(300 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	var sawNative, sawTunnel bool
	var maxGap time.Duration
	for i, r := range got {
		sawNative = sawNative || r.prov == nativeProvenanceTag
		sawTunnel = sawTunnel || r.prov == tunnelProvenanceTag
		if i > 0 && r.at.Sub(got[i-1].at) > maxGap {
			maxGap = r.at.Sub(got[i-1].at)
		}
	}
	if !sawNative || !sawTunnel {
		t.Fatalf("native=%v tunnel=%v over %d datagrams; the channel did not carry both paths", sawNative, sawTunnel, len(got))
	}
	// Cadence is 10ms; allow the tunnel's first-data time plus scheduling slack.
	if limit := firstData + 100*time.Millisecond; maxGap > limit {
		t.Fatalf("gap %s exceeds first-data time %s + slack", maxGap, firstData)
	}
}

func TestMoveToTunnelSilentRelayStaysNative(t *testing.T) {
	nat := installFakeNativeSource(t)
	fr := newFakeRelay(t)
	mc := newNativeModeConn(t, fr)
	nat.Enable(testHarnessGroup)

	if err := mc.MoveToTunnel(500 * time.Millisecond); err == nil {
		t.Fatal("MoveToTunnel succeeded though the relay sent nothing")
	}
	if mc.IsUsingTunnel() {
		t.Fatal("connection left native though no relay answered")
	}
	p, err := readOne(mc, 2*time.Second)
	if err != nil || provenanceOf(p) != nativeProvenanceTag {
		t.Fatalf("native delivery after a failed move: %q, %v", p, err)
	}
	if err := mc.MoveToTunnel(0); err == nil {
		t.Fatal("a zero first-data timeout must be rejected: go-amt keeps no default")
	}
}
