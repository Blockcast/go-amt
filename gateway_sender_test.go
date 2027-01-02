//go:build (linux || darwin) && !ios && !android && cgo && !purego

package amt

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// tunnelMulticastConn is a MulticastConn to fragGroup through the relay fr.
func tunnelMulticastConn(t *testing.T, fr *fakeRelay, opts ...func(*MulticastConn)) *MulticastConn {
	t.Helper()
	mc := &MulticastConn{
		SrcAddr:               fragSource,
		GroupAddr:             fragGroup,
		GroupPort:             fragPort,
		RelayAddr:             fr.Addr(),
		IFace:                 &net.Interface{Name: "gonotexist0", MTU: 1500},
		Mode:                  AMTModeTunnel,
		RelayHandshakeTimeout: 5 * time.Second,
	}
	for _, opt := range opts {
		opt(mc)
	}
	if err := mc.Open(); err != nil {
		t.Fatalf("Open: %v", err)
	}
	return mc
}

// TestRelayManagerIgnoresOtherSenders for the cgo Gateway: in Open, in both of
// MulticastConn's read paths, and in Close, which must still leave with the
// Teardown its relay asked for.
func TestMulticastConnIgnoresOtherSenders(t *testing.T) {
	data := amtData(ipv4UDP(t, 1, []byte("other")))
	for name, read := range map[string]func(*MulticastConn) (string, error){
		"ReadFrom": func(mc *MulticastConn) (string, error) {
			buf := make([]byte, 1500)
			n, _, err := mc.ReadFrom(buf)
			return string(buf[:n]), err
		},
		"ReadBatch": func(mc *MulticastConn) (string, error) {
			for {
				ms := make([]ipv4.Message, 8)
				for i := range ms {
					ms[i].Buffers = [][]byte{make([]byte, 1500)}
				}
				if n, err := mc.ReadBatch(ms, 0); n > 0 || err != nil {
					return string(ms[0].Buffers[0][:ms[0].N]), err
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			other := newFakeRelay(t)
			fr := newFakeRelay(t, withUnrelatedTraffic(other, data), withGatewayAddress(), withQueryIntervalCode(0x7f))
			mc := tunnelMulticastConn(t, fr)
			if n := fr.discoveries.Load() + fr.requests.Load(); n != 2 {
				t.Errorf("%d Discoveries and Requests, want one of each", n)
			}
			fr.waitUpdates(1)

			asOther(other, fr).sendRaw(otherQuery(fr, checkUpdates(t, fr)))
			for _, b := range [][]byte{data, mustAdvertisement(t, other.Addr().IP), {0x09}, nil} {
				other.sendRaw(b)
			}
			// Even the relay's are ignored if they are empty, answer no Request or have
			// an unknown type.
			for _, b := range [][]byte{nil, fr.buildQuery([]byte{1, 2, 3, 4}), {0x09}} {
				fr.sendRaw(b)
			}
			fr.sendRaw(amtData(ipv4UDP(t, 2, []byte("relay"))))
			if err := mc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if got, err := read(mc); got != "relay" || err != nil {
				t.Errorf("read %q, %v; want only the relay's datagram", got, err)
			}

			if err := mc.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
			got, spec := fr.waitTeardowns(1)
			if !bytes.Equal(got[0], spec) {
				t.Errorf("Teardown = %x\nwant       %x", got[0], spec)
			}
			checkUpdates(t, fr)
		})
	}
}

// TestHandshakeErrorNamesTheDroppedSender for the cgo Gateway.
func TestGatewayOpenErrorNamesTheDroppedSender(t *testing.T) {
	fr, other := otherQuerySender(t)
	addr := fr.Addr()
	gw := &Gateway{
		RelayAddr:  &addr,
		GroupAddr:  net.ParseIP("232.0.0.1"),
		SourceAddr: net.ParseIP("192.0.2.1"),
		MTU:        1500,
		Timeout:    300 * time.Millisecond,
	}
	t.Cleanup(gw.abortOpen)
	wantSenderDrops(t, gw.Open(), other)
}

// TestNoDataWarningCountsTheDrops for the cgo Gateway, which warns also with
// nothing dropped, and then names no sender.
func TestGatewayStallWarningCountsTheDrops(t *testing.T) {
	for _, data := range []bool{false, true} {
		t.Run(fmt.Sprintf("data after the drops=%v", data), func(t *testing.T) {
			out := captureLogs(t)
			fr := newFakeRelay(t) // its keepalive interval is 1s
			addr := fr.Addr()
			gw := &Gateway{
				RelayAddr:  &addr,
				GroupAddr:  net.ParseIP("232.0.0.1"),
				SourceAddr: net.ParseIP("192.0.2.1"),
				MTU:        1500,
			}
			t.Cleanup(gw.abortOpen)
			if err := gw.Open(); err != nil {
				t.Fatalf("Open: %v", err)
			}
			for range 3 {
				gw.fromRelay(strayData, strayFrom)
			}
			// A later Query can set a longer interval. The wake-up after 1s then finds
			// no stall, and no new data either.
			time.Sleep(50 * time.Millisecond) // let the keepalive go to sleep for 1s
			gw.intervalTime.Store(1200 * time.Millisecond)
			want := fmt.Sprintf("dropped_for_sender=3 sender=%s", strayFrom)
			if data {
				gw.lastData.Store(time.Now())
				want = "dropped_for_sender=0 sender=<nil>"
			}
			waitFor(t, 10*time.Second, func() bool { return strings.Contains(out.String(), "no data from relay") }, "the stall warning")
			if got := out.String(); !strings.Contains(got, want) {
				t.Errorf("log does not say %q\n%s", want, got)
			}
			// The first drop after a warning that named nobody is worth one more.
			warnings := 1
			gw.fromRelay(strayData, strayFrom)
			if data {
				warnings = 2
				want = fmt.Sprintf("dropped_for_sender=1 sender=%s", strayFrom)
				waitFor(t, 10*time.Second, func() bool { return strings.Contains(out.String(), want) }, "the warning that names the sender")
			}
			gw.fromRelay(strayData, strayFrom)
			time.Sleep(2500 * time.Millisecond) // two more wake-ups
			if n := strings.Count(out.String(), "no data from relay"); n != warnings {
				t.Errorf("%d stall warnings, want %d\n%s", n, warnings, out.String())
			}
		})
	}
}

// TestRelayManagerFollowsAnAnycastRelay for the cgo Gateway, which discovers
// again on the same socket: the relay it had can still send to it.
func TestMulticastConnFollowsAnAnycastRelay(t *testing.T) {
	for name, fromUnicast := range map[string]bool{"RFC 7450 relay": false, "Linux relay": true} {
		t.Run(name, func(t *testing.T) {
			first := newFakeRelay(t, withListenAddress(net.IPv4(127, 0, 0, 2)))
			anycast := newFakeRelay(t, withDiscoveryFor(first, fromUnicast))
			port := anycast.Addr().Port
			second := newFakeRelay(t, func(fr *fakeRelay) {
				fr.listenAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: port}
			})
			mc := tunnelMulticastConn(t, anycast)
			t.Cleanup(func() { _ = mc.Close() })

			reads := make(chan string, 16)
			go func() {
				buf := make([]byte, 1500)
				for {
					n, _, err := mc.ReadFrom(buf)
					if err != nil {
						close(reads)
						return
					}
					reads <- string(buf[:n])
				}
			}()
			want := func(from, not *fakeRelay) {
				t.Helper()
				name := from.conn.LocalAddr().String()
				asOther(not, from).sendRaw(amtData(ipv4UDP(t, 1, []byte("not the relay in use"))))
				from.sendRaw(amtData(ipv4UDP(t, 2, []byte(name))))
				select {
				case got := <-reads:
					if got != name {
						t.Errorf("payload = %q, want %q", got, name)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("no data from the relay in use, %s", name)
				}
			}
			first.waitUpdates(1)
			want(first, second)

			// The relays' Query interval is 1 s: after that without data the gateway
			// discovers again.
			anycast.mu.Lock()
			anycast.advertisedAddr = net.IPv4(127, 0, 0, 3).To4()
			anycast.mu.Unlock()
			second.waitUpdates(1)
			want(second, first)
		})
	}
}

// TestRelayManagerAcceptsTheRelaysOtherAddress for the cgo Gateway.
func TestGatewayAcceptsTheRelaysOtherAddress(t *testing.T) {
	at := func(a, b, c, d byte) *net.UDPAddr { return &net.UDPAddr{IP: net.IPv4(a, b, c, d), Port: 2268} }
	query := []byte{0x04, 0}
	for _, tc := range []struct {
		name                    string
		discovered, named, dest *net.UDPAddr
	}{
		{"named but not adopted", at(192, 0, 2, 1), at(10, 0, 0, 5), at(192, 0, 2, 1)},
		{"adopted", at(10, 0, 0, 1), at(10, 0, 0, 5), at(10, 0, 0, 5)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &Gateway{RelayAddr: tc.discovered}
			if g.fromRelay(query, tc.named) {
				t.Errorf("%v passed before the relay named it", tc.named)
			}
			g.adoptAdvertisedRelay(mustAdvertisement(t, tc.named.IP))
			if got := g.dest().String(); got != tc.dest.String() {
				t.Fatalf("dest() = %s, want %s", got, tc.dest)
			}
			for _, from := range []*net.UDPAddr{tc.discovered, tc.named} {
				if !g.fromRelay(query, from) {
					t.Errorf("a Query from %v was refused", from)
				}
			}
			if g.fromRelay(query, at(10, 0, 0, 6)) {
				t.Error("a Query from another address passed")
			}
		})
	}
}
