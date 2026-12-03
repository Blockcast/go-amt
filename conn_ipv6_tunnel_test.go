//go:build (linux || darwin) && !ios && !android && cgo && !purego

package amt

import (
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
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
