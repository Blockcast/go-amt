//go:build (linux || darwin) && !ios && !android && cgo && !purego

package amt

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestMulticastConnIPv6TunnelErrorReachesReaders(t *testing.T) {
	want := errors.New("ipv6 relay unavailable")
	mc := &MulticastConn{tunnelErr: want}

	ms := []ipv4.Message{{Buffers: [][]byte{make([]byte, 64)}}}
	if _, err := mc.ReadBatch(ms, 0); !errors.Is(err, want) {
		t.Fatalf("ReadBatch error = %v, want %v", err, want)
	}
	if _, _, _, err := mc.ReadFromWithControlMessage(make([]byte, 64)); !errors.Is(err, want) {
		t.Fatalf("ReadFromWithControlMessage error = %v, want %v", err, want)
	}
}

func TestMulticastConnIPv6ManagedOpenFailureReachesReaders(t *testing.T) {
	want := errors.New("ipv6 relay unavailable")
	origOpen := openManagedConn
	openManagedConn = func(*ManagedConn) error { return want }
	t.Cleanup(func() { openManagedConn = origOpen })

	udp, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	native := ipv6.NewPacketConn(udp)
	t.Cleanup(func() { _ = native.Close() })

	mc := &MulticastConn{
		SrcAddr:   v6Source,
		GroupAddr: v6Groups[0],
		GroupPort: v6Port,
		conn6:     native,
	}
	mc.prepareTunnel()
	mc.pathMu.Lock()
	mc.activeTunnel = true
	mc.pathMu.Unlock()
	mc.releaseTunnelStart()
	if err := mc.openTunnel(); !errors.Is(err, want) {
		t.Fatalf("openTunnel error = %v, want %v", err, want)
	}

	if _, err := mc.ReadBatch([]ipv4.Message{{Buffers: [][]byte{make([]byte, 64)}}}, 0); !errors.Is(err, want) {
		t.Fatalf("ReadBatch error = %v, want managed.Open error %v", err, want)
	}
	if _, _, _, err := mc.ReadFromWithControlMessage(make([]byte, 64)); !errors.Is(err, want) {
		t.Fatalf("ReadFromWithControlMessage error = %v, want managed.Open error %v", err, want)
	}
	if err := mc.Close(); err != nil {
		t.Fatalf("Close after fallback open failure = %v, want nil", err)
	}
}

func TestMulticastConnMismatchedRelayUsesNativeFamily(t *testing.T) {
	tests := []struct {
		name  string
		v6    bool
		relay net.IP
	}{
		{name: "ipv4 group with ipv6 relay", relay: net.ParseIP("2001:db8::1")},
		{name: "ipv6 group with ipv4 relay", v6: true, relay: net.ParseIP("192.0.2.1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mc     *MulticastConn
				handed *[]*net.UDPConn
				mu     *sync.Mutex
			)
			if tt.v6 {
				handed, mu = handOutLoopbackNativeConnsV6(t)
				mc = newNativeOnlyConnV6()
			} else {
				handed, mu = handOutLoopbackNativeConns(t)
				mc = newNativeOnlyConn()
			}
			mc.RelayAddr = net.UDPAddr{IP: tt.relay, Port: 2268}
			mc.Mode = AMTModeTunnel
			if err := mc.Open(); err != nil {
				t.Fatalf("Open() = %v, want native fallback", err)
			}
			t.Cleanup(func() { _ = mc.Close() })
			if mc.IsUsingTunnel() {
				t.Fatal("mismatched relay selected an AMT tunnel")
			}
			mu.Lock()
			n := len(*handed)
			mu.Unlock()
			if n != 1 {
				t.Fatalf("native bind seam called %d times, want 1", n)
			}
			if tt.v6 {
				if mc.conn6 == nil {
					t.Fatal("native IPv6 socket was not published")
				}
			} else if mc.conn4 == nil {
				t.Fatal("native IPv4 socket was not published")
			}
		})
	}
}

func TestMulticastConnIPv6BlockedNativeReaderFollowsFallbackError(t *testing.T) {
	want := errors.New("ipv6 relay unavailable")
	origOpen := openManagedConn
	openStarted := make(chan struct{})
	releaseOpen := make(chan struct{})
	openManagedConn = func(*ManagedConn) error {
		close(openStarted)
		<-releaseOpen
		return want
	}
	t.Cleanup(func() {
		select {
		case <-releaseOpen:
		default:
			close(releaseOpen)
		}
		openManagedConn = origOpen
	})

	udp, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	native := ipv6.NewPacketConn(udp)
	t.Cleanup(func() { _ = native.Close() })
	mc := &MulticastConn{
		SrcAddr:   v6Source,
		GroupAddr: v6Groups[0],
		GroupPort: v6Port,
		conn6:     native,
	}
	mc.prepareTunnel()
	mc.pathMu.Lock()
	mc.activeTunnel = true
	mc.pathMu.Unlock()
	mc.releaseTunnelStart()

	readResult := make(chan error, 1)
	go func() {
		_, _, _, err := mc.ReadFromWithControlMessage(make([]byte, 64))
		readResult <- err
	}()
	select {
	case err := <-readResult:
		t.Fatalf("native reader returned before fallback close: %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	openDone := make(chan error, 1)
	go func() { openDone <- mc.openTunnel() }()
	select {
	case <-openStarted:
	case <-time.After(time.Second):
		t.Fatal("fallback did not reach managed.Open seam")
	}
	select {
	case err := <-readResult:
		t.Fatalf("native reader returned before managed.Open completed: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	close(releaseOpen)
	if err := <-openDone; !errors.Is(err, want) {
		t.Fatalf("openTunnel error = %v, want %v", err, want)
	}
	if err := <-readResult; !errors.Is(err, want) {
		t.Fatalf("blocked native reader error = %v, want managed.Open error %v", err, want)
	}
}

func TestMulticastConnIPv6NativeReadDeadlineDoesNotWaitForTunnel(t *testing.T) {
	tests := []struct {
		name string
		read func(*MulticastConn) error
	}{
		{
			name: "ReadFromWithControlMessage",
			read: func(mc *MulticastConn) error {
				_, _, _, err := mc.ReadFromWithControlMessage(make([]byte, 64))
				return err
			},
		},
		{
			name: "ReadBatch",
			read: func(mc *MulticastConn) error {
				_, err := mc.ReadBatch([]ipv4.Message{{Buffers: [][]byte{make([]byte, 64)}}}, 0)
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			udp, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
			if err != nil {
				t.Skipf("IPv6 loopback unavailable: %v", err)
			}
			native := ipv6.NewPacketConn(udp)
			t.Cleanup(func() { _ = native.Close() })
			mc := &MulticastConn{conn6: native}
			if err := native.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			err = tt.read(mc)
			elapsed := time.Since(start)
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				t.Fatalf("read error = %v, want a native timeout", err)
			}
			if elapsed > time.Second {
				t.Fatalf("read took %s after the native deadline; it waited for an absent tunnel", elapsed)
			}
		})
	}
}

func TestMulticastConnIPv6NativeTransientErrorDoesNotWaitForTunnel(t *testing.T) {
	udp, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	native := ipv6.NewPacketConn(udp)
	if err := native.Close(); err != nil {
		t.Fatal(err)
	}
	mc := &MulticastConn{conn6: native}

	start := time.Now()
	_, _, _, err = mc.ReadFromWithControlMessage(make([]byte, 64))
	if err == nil {
		t.Fatal("read after a native socket close returned nil")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("read took %s after a transient native error; it waited for an absent tunnel", elapsed)
	}
}

// TestMulticastConnIPv6Tunnel uses the public MulticastConn surface that the
// cgo receiver uses. IPv4 keeps its Gateway path; an IPv6 tunnel must use the
// managed RelayManager path so both the outer relay socket and the inner (S,G)
// are IPv6.
func TestMulticastConnIPv6Tunnel(t *testing.T) {
	fr := newFakeRelay(t, withIPv6())
	t.Cleanup(func() { _ = CloseRelayManager(fr.Addr()) })

	mc := &MulticastConn{
		RelayAddr: fr.Addr(),
		SrcAddr:   v6Source,
		GroupAddr: v6Groups[0],
		GroupPort: v6Port,
		Mode:      AMTModeTunnel,
	}
	t.Cleanup(func() { _ = mc.Close() })
	if err := mc.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !mc.IsUsingTunnel() {
		t.Fatal("MulticastConn did not select the IPv6 AMT tunnel")
	}
	if _, err := fr.WaitForUpdate(5 * time.Second); err != nil {
		t.Fatalf("waiting for IPv6 membership update: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if managed := mc.waitManaged(); managed != nil && managed.Subscription() != nil && managed.Subscription().State() == SubscriptionStateActive {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if managed := mc.waitManaged(); managed == nil || managed.Subscription() == nil || managed.Subscription().State() != SubscriptionStateActive {
		t.Fatalf("IPv6 subscription did not become active")
	}

	fr.SendData(v6Source, v6Groups[0], 40000, v6Port, []byte("ipv6 multicast conn"))
	result := make(chan struct {
		data []byte
		addr net.Addr
		err  error
	}, 1)
	go func() {
		buf := make([]byte, 64)
		n, addr, err := mc.ReadFrom(buf)
		result <- struct {
			data []byte
			addr net.Addr
			err  error
		}{buf[:n], addr, err}
	}()
	select {
	case got := <-result:
		if got.err != nil {
			t.Fatalf("ReadFrom: %v", got.err)
		}
		if string(got.data) != "ipv6 multicast conn" {
			t.Fatalf("payload %q, want %q", got.data, "ipv6 multicast conn")
		}
		if got.addr == nil {
			t.Fatal("ReadFrom returned a nil source address")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrom did not receive IPv6 AMT data")
	}
}
