//go:build linux

package amt

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// enableOuterECN ignores a failed setsockopt (bad fd), and a channel whose
// socket does not deliver the TOS cmsg still carries data and reports the outer
// ECN as unavailable rather than Not-ECT.
func TestChannelOpensWhenKernelRefusesECN(t *testing.T) {
	enableOuterECN(-1, false) // EBADF: must be swallowed
	enableOuterECN(-1, true)

	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skip(err)
	}
	defer relay.Close()
	tr, _ := NewUDPTransport(TransportConfig{RelayAddr: *relay.LocalAddr().(*net.UDPAddr), Timeout: time.Second})
	if err := tr.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	// Simulate the refusal: turn the option back off so no cmsg arrives.
	rc, _ := tr.raw.(*net.UDPConn).SyscallConn()
	_ = rc.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 0) })

	if err := tr.Send([]byte{1}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	_ = relay.SetReadDeadline(time.Now().Add(time.Second))
	_, from, err := relay.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = relay.WriteToUDP([]byte{2}, from)
	_ = tr.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := tr.Receive(buf); err != nil || n != 1 {
		t.Fatalf("Receive n=%d err=%v", n, err)
	}
	if e, ok := tr.OuterECN(); ok {
		t.Fatalf("OuterECN = (%d,true), want unavailable", e)
	}
}
