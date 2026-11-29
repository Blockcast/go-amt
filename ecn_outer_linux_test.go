//go:build linux

package amt

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// UDPTransport.Receive reports the outer ECN of each datagram on IPv4 and IPv6.
func TestUDPTransportReceiveOuterECN(t *testing.T) {
	for _, tc := range []struct {
		name, ip string
		v6       bool
	}{{"v4", "127.0.0.1", false}, {"v6", "::1", true}} {
		t.Run(tc.name, func(t *testing.T) {
			relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(tc.ip)})
			if err != nil {
				t.Skipf("no %s loopback: %v", tc.name, err)
			}
			defer relay.Close()
			tr, _ := NewUDPTransport(TransportConfig{RelayAddr: *relay.LocalAddr().(*net.UDPAddr), Timeout: time.Second})
			if err := tr.Open(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer tr.Close()
			rc, _ := relay.SyscallConn()
			for _, e := range []ECN{NotECT, ECT1, ECT0, CE} {
				_ = rc.Control(func(fd uintptr) {
					if tc.v6 {
						_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, int(e))
					} else {
						_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, int(e))
					}
				})
				if err := tr.Send([]byte{1}); err != nil { // opens the client's source port
					t.Fatal(err)
				}
				buf := make([]byte, 16)
				_ = relay.SetReadDeadline(time.Now().Add(time.Second))
				_, from, err := relay.ReadFromUDP(buf)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := relay.WriteToUDP([]byte{2}, from); err != nil {
					t.Fatal(err)
				}
				_ = tr.SetReadDeadline(time.Now().Add(time.Second))
				if _, _, err := tr.Receive(buf); err != nil {
					t.Fatal(err)
				}
				if got, ok := tr.OuterECN(); !ok || got != e {
					t.Errorf("sent %d: got %d ok=%v", e, got, ok)
				}
			}
		})
	}
}
