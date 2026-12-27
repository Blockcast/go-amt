//go:build linux || darwin

package amt

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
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

// feedRelay sends tunnelled datagrams until stop. It waits for a Membership
// Update, since data arriving before the Query fails the handshake. Sends are
// repeated because the gateway drops them until the subscription is Active (see
// waitTunnelReady).
func feedRelay(fr *fakeRelay, stop <-chan struct{}) {
	for seq := 0; ; seq++ {
		select {
		case <-stop:
			return
		case <-time.After(10 * time.Millisecond):
		}
		fr.mu.Lock()
		ready := len(fr.updates) > 0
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

	time.Sleep(100 * time.Millisecond) // let native deliver first

	// The relay stays silent for hold, so a move that drops native before the
	// tunnel delivers leaves a gap of about hold, well over maxAllowed.
	const hold, maxAllowed = 2 * time.Second, time.Second
	stop, fed := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(fed)
		select {
		case <-stop:
			return
		case <-time.After(hold):
		}
		feedRelay(fr, stop)
	}()
	// SendData reports through t, so the feeder must be gone before the test ends.
	defer func() {
		close(stop)
		<-fed
	}()

	if err := mc.MoveToTunnel(5 * time.Second); err != nil {
		t.Fatalf("MoveToTunnel: %v", err)
	}
	if !mc.IsUsingTunnel() {
		t.Fatal("IsUsingTunnel false after a successful move")
	}
	nat.Disable(testHarnessGroup)

	// The switch delivers one tunnel datagram by itself, so ask for several to
	// see the tunnel keep delivering. Polled because a busy host delivers late.
	const wantTunnel = 5
	tunnelCount := func() (n int) {
		mu.Lock()
		defer mu.Unlock()
		for _, r := range got {
			if r.prov == tunnelProvenanceTag {
				n++
			}
		}
		return n
	}
	for deadline := time.Now().Add(5 * time.Second); tunnelCount() < wantTunnel && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	tunnelled := tunnelCount()

	mu.Lock()
	defer mu.Unlock()
	var sawNative bool
	var maxGap time.Duration
	for i, r := range got {
		sawNative = sawNative || r.prov == nativeProvenanceTag
		if i > 0 && r.at.Sub(got[i-1].at) > maxGap {
			maxGap = r.at.Sub(got[i-1].at)
		}
	}
	if !sawNative || tunnelled < wantTunnel {
		t.Fatalf("native=%v, %d of %d tunnel datagrams over %d total; the channel did not carry both paths", sawNative, tunnelled, wantTunnel, len(got))
	}
	// Cadence is 10ms; a starved host stalls readers for several hundred ms.
	if maxGap > maxAllowed {
		t.Fatalf("gap %s exceeds %s", maxGap, maxAllowed)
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

func TestMoveToTunnelRelayPlan(t *testing.T) {
	group4 := netip.MustParseAddr("232.0.0.1")
	group6 := netip.MustParseAddr("ff3e::1")
	for _, tc := range []struct {
		name      string
		relay     net.UDPAddr
		group     netip.Addr
		driad     bool
		wantDRIAD bool
		wantError bool
	}{
		{
			name:      "mismatched relay rejects without DRIAD",
			relay:     net.UDPAddr{IP: net.ParseIP("2001:db8::1")},
			group:     group4,
			wantError: true,
		},
		{
			name:      "mismatched relay uses DRIAD",
			relay:     net.UDPAddr{IP: net.ParseIP("2001:db8::1")},
			group:     group4,
			driad:     true,
			wantDRIAD: true,
		},
		{
			name:  "matching relay wins over DRIAD",
			relay: net.UDPAddr{IP: net.ParseIP("192.0.2.1")},
			group: group4,
			driad: true,
		},
		{
			name:      "empty relay uses DRIAD",
			group:     group6,
			driad:     true,
			wantDRIAD: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotDRIAD, err := moveToTunnelRelayPlan(tc.relay, tc.group, tc.driad)
			if (err != nil) != tc.wantError {
				t.Fatalf("error = %v, want error = %v", err, tc.wantError)
			}
			if gotDRIAD != tc.wantDRIAD {
				t.Fatalf("useDRIAD = %v, want %v", gotDRIAD, tc.wantDRIAD)
			}
		})
	}
}

func TestMoveToTunnelRejectsMismatchedRelay(t *testing.T) {
	tests := []struct {
		name  string
		v6    bool
		src   netip.Addr
		group netip.Addr
		relay net.IP
	}{
		{
			name:  "ipv4 group with ipv6 relay",
			src:   netip.MustParseAddr("192.0.2.1"),
			group: netip.MustParseAddr("232.0.0.1"),
			relay: net.ParseIP("2001:db8::1"),
		},
		{
			name:  "ipv6 group with ipv4 relay",
			v6:    true,
			src:   netip.MustParseAddr("2001:db8::1"),
			group: netip.MustParseAddr("ff3e::1"),
			relay: net.ParseIP("192.0.2.1"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mc ManagedConn
			var nativeOpenCheck func() error
			if tt.v6 {
				udp, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
				if err != nil {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				mc.nativeConn6 = ipv6.NewPacketConn(udp)
				nativeOpenCheck = func() error { return udp.SetReadDeadline(time.Now()) }
			} else {
				udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				mc.nativeConn = ipv4.NewPacketConn(udp)
				nativeOpenCheck = func() error { return udp.SetReadDeadline(time.Now()) }
			}
			t.Cleanup(func() { _ = mc.Close() })
			mc.SrcAddr = tt.src
			mc.GroupAddr = tt.group
			mc.RelayAddr = net.UDPAddr{IP: tt.relay, Port: 2268}

			if err := mc.MoveToTunnel(time.Second); err == nil || !strings.Contains(err.Error(), "no AMT relay configured") {
				t.Fatalf("MoveToTunnel error = %v, want the mismatched-family relay guard", err)
			}
			if mc.IsUsingTunnel() {
				t.Fatal("MoveToTunnel marked the connection as tunnelling after rejecting the relay")
			}
			if err := nativeOpenCheck(); err != nil {
				t.Fatalf("native socket was closed after rejecting the relay: %v", err)
			}
		})
	}
}
