package amt

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/blockcast/go-amt/messages"
)

func TestFromRelay(t *testing.T) {
	udp := func(ip string, port int, zone string) *net.UDPAddr {
		return &net.UDPAddr{IP: net.ParseIP(ip), Port: port, Zone: zone}
	}
	v4 := udp("192.0.2.1", 2268, "")
	v6 := udp("2001:db8::1", 2268, "")
	ll := udp("fe80::1", 2268, "2")
	for _, tc := range []struct {
		name        string
		from, relay net.Addr
		other       net.Addr // a second address of the relay
		want        bool
	}{
		{"IPv4", v4, v4, nil, true},
		{"IPv4, 4-byte form", &net.UDPAddr{IP: v4.IP.To4(), Port: 2268}, v4, nil, true},
		{"IPv4, relay configured as IPv4-mapped", v4, udp("::ffff:192.0.2.1", 2268, ""), nil, true},
		{"IPv4, another address", udp("192.0.2.2", 2268, ""), v4, nil, false},
		{"IPv4, another port", udp("192.0.2.1", 2269, ""), v4, nil, false},
		{"IPv6", v6, v6, nil, true},
		{"IPv6, another address", udp("2001:db8::2", 2268, ""), v6, nil, false},
		{"IPv6, another port", udp("2001:db8::1", 2269, ""), v6, nil, false},
		{"another family", v4, v6, nil, false},
		{"zone by name against number", udp("fe80::1", 2268, "eth0"), ll, nil, true},
		{"zone on one side only", v6, udp("2001:db8::1", 2268, "eth0"), nil, true},
		{"the relay's second address", udp("10.0.0.5", 2268, ""), v4, udp("10.0.0.5", 2268, ""), true},
		{"the first with a second", v4, v4, udp("10.0.0.5", 2268, ""), true},
		{"neither address", udp("10.0.0.6", 2268, ""), v4, udp("10.0.0.5", 2268, ""), false},
		{"unknown sender", nil, v4, nil, true},
		{"unknown sender, nil pointer", (*net.UDPAddr)(nil), v4, nil, true},
		{"unknown sender, no address", &net.UDPAddr{}, v4, nil, true},
		{"IPv4 unspecified address", udp("0.0.0.0", 2268, ""), v4, nil, false},
		{"IPv4 unspecified address, 4-byte form", &net.UDPAddr{IP: net.IPv4zero.To4()}, v4, nil, false},
		{"IPv4 unspecified address, IPv6 relay", udp("::ffff:0.0.0.0", 2268, ""), v6, nil, false},
		{"IPv6 unspecified address", udp("::", 2268, ""), v6, nil, false},
		{"unknown relay", v4, nil, (*net.UDPAddr)(nil), true},
		{"unknown second address", v6, v4, (*net.UDPAddr)(nil), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, typ := range []m.MessageType{m.MembershipQueryType, m.MulticastDataType} {
				if got := fromRelay([]byte{byte(typ)}, tc.from, tc.relay, tc.other); got != tc.want {
					t.Errorf("type %d from %v at relay %v = %v, want %v", typ, tc.from, tc.relay, got, tc.want)
				}
			}
			if !fromRelay([]byte{byte(m.RelayAdvertisementType)}, tc.from, tc.relay, tc.other) {
				t.Error("a Relay Advertisement was refused for its sender")
			}
		})
	}
}

// withUnrelatedTraffic sends the gateway, ahead of each answer of the relay,
// messages a handshake has to ignore: from other, those the relay could have
// sent, with the right nonce, and from the relay itself, those that answer
// nothing. data is a Multicast Data message.
func withUnrelatedTraffic(other *fakeRelay, data []byte) fakeRelayOption {
	return withBeforeAnswer(func(fr *fakeRelay, gateway *net.UDPAddr, msg []byte) {
		for _, b := range [][]byte{otherQuery(fr, msg[4:8]), data, {0x09}, nil} {
			_, _ = other.conn.WriteToUDP(b, gateway)
		}
		nonce := []byte{^msg[4], msg[5], msg[6], msg[7]}
		advertisement := append([]byte{0x02, 0, 0, 0}, nonce...)
		advertisement = append(advertisement, other.Addr().IP...)
		for _, b := range [][]byte{advertisement, fr.buildQuery(nonce), data, {0x09}} {
			_, _ = fr.conn.WriteToUDP(b, gateway)
		}
		_, _ = other.conn.WriteToUDP(advertisement, gateway)
	})
}

// otherMAC is the Response MAC of the Queries fr did not send.
var otherMAC = []byte("other!")

func otherQuery(fr *fakeRelay, nonce []byte) []byte {
	q := fr.buildQuery(nonce)
	copy(q[2:8], otherMAC)
	return q
}

// asOther makes other send to the gateway of fr.
func asOther(other, fr *fakeRelay) *fakeRelay {
	fr.mu.Lock()
	gw := fr.gateway
	fr.mu.Unlock()
	other.mu.Lock()
	other.gateway = gw
	other.mu.Unlock()
	return other
}

// checkUpdates fails if an Update or Teardown that reached fr copies a Query fr
// did not send, and returns the nonce they carry.
func checkUpdates(t *testing.T, fr *fakeRelay) []byte {
	t.Helper()
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if len(fr.updates) == 0 {
		t.Fatal("no Membership Update reached the relay")
	}
	for _, u := range append(append([][]byte(nil), fr.updates...), fr.teardowns...) {
		if bytes.Equal(u[2:8], otherMAC) {
			t.Errorf("message %x answers a Query that was not the relay's", u)
		}
	}
	return fr.updates[0][8:12]
}

// RelayManager takes a Membership Query and Multicast Data only from its relay
// (RFC 7450 sections 5.2.3.3 and 5.2.3.5.4), and its handshake ignores whatever
// is not the message it waits for (section 5.2.3.2).
func TestRelayManagerIgnoresOtherSenders(t *testing.T) {
	for _, tc := range []struct {
		name  string
		opts  []fakeRelayOption
		key   SubscriptionKey
		other []byte
		named net.IP
	}{
		{"ipv4", nil, SubscriptionKey{Source: fragSource, Group: fragGroup, Port: fragPort},
			amtData(ipv4UDP(t, 1, []byte("other"))), net.IPv4(127, 0, 0, 2).To4()},
		{"ipv6", []fakeRelayOption{withIPv6()}, SubscriptionKey{Source: v6Source, Group: v6Groups[0], Port: v6Port},
			amtData(ipv6UDP(t, v6Groups[0], []byte("other"))), net.ParseIP("::2")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := newFakeRelay(t, tc.opts...)
			fr := newFakeRelay(t, append(tc.opts, withUnrelatedTraffic(other, tc.other), withQueryIntervalCode(0x7f))...)
			rm := newTestManager(t, fr)
			if err := rm.Open(t.Context()); err != nil {
				t.Fatalf("Open: %v", err)
			}
			if n := fr.discoveries.Load() + fr.requests.Load(); n != 2 {
				t.Errorf("%d Discoveries and Requests, want one of each", n)
			}
			sub := subscribeActive(t, rm, tc.key)

			// With no Discovery outstanding, an Advertisement moves nothing even with
			// the nonce of the last one.
			late := binary.BigEndian.AppendUint32([]byte{0x02, 0, 0, 0}, fr.seenDiscoveryNonces()[0])
			fr.sendRaw(append(late, tc.named...))
			asOther(other, fr).sendRaw(otherQuery(fr, checkUpdates(t, fr)))
			other.sendRaw(tc.other)
			fr.SendData(tc.key.Source, tc.key.Group, 40000, tc.key.Port, []byte("relay"))
			select {
			case p := <-sub.DataChan():
				if string(p.Data) != "relay" {
					t.Errorf("payload = %q, want only the relay's", p.Data)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no data from the relay")
			}
			if got, want := rm.transport.RelayAddr().String(), fr.conn.LocalAddr().String(); got != want {
				t.Errorf("the relay in use is %s after a late Advertisement, want %s", got, want)
			}
			fr.DrainUpdates()
			if err := rm.Unsubscribe(tc.key); err != nil {
				t.Fatalf("Unsubscribe: %v", err)
			}
			if _, err := fr.WaitForUpdate(5 * time.Second); err != nil {
				t.Fatal(err)
			}
			checkUpdates(t, fr)
		})
	}
}

// Under anycast discovery the Advertisement names another address than the one
// the Discovery went to, and the relay answers from there. It sends the
// Advertisement itself from the discovery address (RFC 7450 section 5.3.3.2) or,
// as the Linux relay does, from the address it names. Both must work, and a
// reconnect that finds another relay must follow it.
func TestRelayManagerFollowsAnAnycastRelay(t *testing.T) {
	for name, fromUnicast := range map[string]bool{"RFC 7450 relay": false, "Linux relay": true} {
		t.Run(name, func(t *testing.T) {
			first := newFakeRelay(t, withListenAddress(net.IPv4(127, 0, 0, 2)), withQueryIntervalCode(0x7f))
			anycast := newFakeRelay(t, withDiscoveryFor(first, fromUnicast))
			port := anycast.Addr().Port
			second := newFakeRelay(t, func(fr *fakeRelay) {
				fr.listenAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: port}
			}, withQueryIntervalCode(0x7f))

			rm := newTestManager(t, anycast)
			if err := rm.Open(t.Context()); err != nil {
				t.Fatalf("Open: %v", err)
			}
			key := SubscriptionKey{Source: fragSource, Group: fragGroup, Port: fragPort}
			sub := subscribeActive(t, rm, key)
			want := func(from, not *fakeRelay) {
				t.Helper()
				name := from.conn.LocalAddr().String()
				asOther(not, from).sendRaw(amtData(ipv4UDP(t, 1, []byte("not the relay in use"))))
				from.sendRaw(amtData(ipv4UDP(t, 2, []byte(name))))
				select {
				case p := <-sub.DataChan():
					if string(p.Data) != name {
						t.Errorf("payload = %q, want %q", p.Data, name)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("no data from the relay in use, %s", name)
				}
			}
			want(first, second)

			anycast.mu.Lock()
			anycast.advertisedAddr = net.IPv4(127, 0, 0, 3).To4()
			anycast.mu.Unlock()
			rm.reconnectWithBackoff()
			want(second, first)

			if n := anycast.requests.Load(); n != 0 {
				t.Errorf("%d Requests went to the discovery address, want none", n)
			}
		})
	}
}

// The Advertisement may come from another port than the Discovery went to, over
// IPv6 too: its nonce is what counts.
func TestRelayManagerAcceptsAnAdvertisementFromAnotherPort(t *testing.T) {
	other := newFakeRelay(t, withIPv6())
	fr := newFakeRelay(t, withIPv6(), func(fr *fakeRelay) { fr.advertiser = other.conn })
	openWithin(t, newTestManager(t, fr), handshakeTimeout)
	if n := fr.advertised.Load(); n != 1 {
		t.Errorf("relay advertisements sent = %d, want 1", n)
	}
}

// A handshake that gets only answers it must ignore ends at its deadline, and
// its error says why the last one was not accepted.
func TestHandshakeErrorNamesTheRejectedAnswer(t *testing.T) {
	fr := newFakeRelay(t, func(fr *fakeRelay) { fr.advertisedAddr = nil }) // too short to decode
	cfg := DefaultRelayManagerConfig(fr.Addr())
	cfg.TransportConfig.Timeout = 300 * time.Millisecond
	rm := NewRelayManager(cfg)
	t.Cleanup(func() { _ = rm.Close() })
	err := rm.Open(t.Context())
	if !errors.Is(err, os.ErrDeadlineExceeded) || !strings.Contains(err.Error(), "last answer rejected") {
		t.Errorf("Open = %v, want a timeout that names the rejected Advertisement", err)
	}
}

// otherQuerySender makes a relay whose own Queries never arrive: each Request is
// answered twice from another address instead.
func otherQuerySender(t *testing.T) (fr, other *fakeRelay) {
	t.Helper()
	other = newFakeRelay(t)
	fr = newFakeRelay(t, withQueryDelay(time.Hour), withBeforeAnswer(func(fr *fakeRelay, gateway *net.UDPAddr, msg []byte) {
		if m.MessageType(msg[0]) == m.RequestType {
			for range 2 {
				_, _ = other.conn.WriteToUDP(fr.buildQuery(msg[4:8]), gateway)
			}
		}
	}))
	return fr, other
}

// wantSenderDrops fails unless err is the timeout of a handshake that dropped
// the two Queries from other.
func wantSenderDrops(t *testing.T, err error, other *fakeRelay) {
	t.Helper()
	want := "dropped 2 messages not from the relay's address and port, one from " + other.conn.LocalAddr().String()
	if !errors.Is(err, os.ErrDeadlineExceeded) || !strings.Contains(err.Error(), want) {
		t.Errorf("Open = %v\nwant a timeout that says %q", err, want)
	}
}

func TestHandshakeErrorNamesTheDroppedSender(t *testing.T) {
	fr, other := otherQuerySender(t)
	cfg := DefaultRelayManagerConfig(fr.Addr())
	cfg.TransportConfig.Timeout = 300 * time.Millisecond
	rm := NewRelayManager(cfg)
	t.Cleanup(func() { _ = rm.Close() })
	rm.drops.count.Store(5) // from earlier: the error counts its own handshake only
	wantSenderDrops(t, rm.Open(t.Context()), other)
	if got := rm.Stats().SenderDrops; got != 7 {
		t.Errorf("SenderDrops = %d, want 7", got)
	}
}

// TestFailedReconnectIsLogged: a path can begin to rewrite the relay's address while
// the tunnel is down, and only the attempt's error says so. Each failed attempt is
// logged once; one that Close ends has not failed.
func TestFailedReconnectIsLogged(t *testing.T) {
	out := captureLogs(t)
	other := newFakeRelay(t)
	var rewritten atomic.Bool
	fr := newFakeRelay(t, withQueryIntervalCode(0x7f), withQueryDelay(time.Hour),
		withBeforeAnswer(func(fr *fakeRelay, gateway *net.UDPAddr, msg []byte) {
			if m.MessageType(msg[0]) == m.RequestType {
				from := fr
				if rewritten.Load() {
					from = other
				}
				_, _ = from.conn.WriteToUDP(fr.buildQuery(msg[4:8]), gateway)
			}
		}))
	cfg := DefaultRelayManagerConfig(fr.Addr())
	cfg.InitialBackoff, cfg.MaxBackoff = time.Hour, time.Hour
	rm := NewRelayManager(cfg)
	t.Cleanup(func() { _ = rm.Close() })
	mustOpen(t, rm)
	rewritten.Store(true)
	rm.config.TransportConfig.Timeout = 300 * time.Millisecond
	done := inBackground(rm.reconnectWithBackoff)
	waitFailedAttempts(t, rm, 1)
	rm.wake <- struct{}{}
	waitFailedAttempts(t, rm, 2)
	rm.config.TransportConfig.Timeout = time.Minute
	rm.wake <- struct{}{}
	waitFor(t, 5*time.Second, func() bool { return rm.State() == RelayStateRequesting }, "the third attempt")
	_ = rm.Close()
	within(t, 5*time.Second, "the reconnect", done)

	addr := fr.Addr()
	got := out.String()
	for _, want := range []string{
		fmt.Sprintf(`msg="amt: reconnect attempt failed" relay=%s error=`, &addr),
		fmt.Sprintf("(dropped 1 messages not from the relay's address and port, one from %s)", other.conn.LocalAddr()),
	} {
		if n := strings.Count(got, want); n != 2 {
			t.Errorf("log says %q %d times, want 2\n%s", want, n, got)
		}
	}
}

// TestReconnectClosedBeforeItsCancelIsNotLogged: Close sets Closed before it cancels
// ctx, and an attempt can end in between.
func TestReconnectClosedBeforeItsCancelIsNotLogged(t *testing.T) {
	out := captureLogs(t)
	var rm *RelayManager
	_, rm = newHookedManager(t, &hookTransport{onSend: func(b []byte) error {
		if m.MessageType(b[0]&0x0F) == m.TeardownType { // the reconnect's
			rm.state.Store(RelayStateClosed)
		}
		return nil
	}})
	mustOpen(t, rm)
	done := inBackground(rm.reconnectWithBackoff)
	waitFailedAttempts(t, rm, 1)
	_ = rm.Close()
	within(t, 5*time.Second, "the reconnect", done)
	if got := out.String(); strings.Contains(got, "reconnect attempt failed") {
		t.Errorf("an attempt that Close ended is logged\n%s", got)
	}
}

// strayData is a Multicast Data message, and strayFrom a sender that is no relay.
var (
	strayData = []byte{byte(m.MulticastDataType), 0}
	strayFrom = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 9}
)

// The no-data warning counts what was dropped since the relay last sent data, from
// the first silent keepalive interval on.
func TestNoDataWarningCountsTheDrops(t *testing.T) {
	for _, data := range []bool{false, true} {
		t.Run(fmt.Sprintf("data after the drops=%v", data), func(t *testing.T) {
			out := captureLogs(t)
			fr := newFakeRelay(t) // its keepalive interval is 1s
			rm := newTestManager(t, fr)
			mustOpen(t, rm)
			addr := fr.Addr()
			for range 3 {
				rm.drops.fromRelay(strayData, strayFrom, &addr)
			}
			if data {
				rm.lastDataMessage.Store(time.Now())
			}
			waitFor(t, 10*time.Second, func() bool { return fr.discoveries.Load() > 1 }, "the reconnect")

			got := out.String()
			want := fmt.Sprintf("relay=%s dropped_for_sender=3 sender=%s", &addr, strayFrom)
			if data && strings.Contains(got, "no data from relay") {
				t.Errorf("a warning with nothing dropped since the last data\n%s", got)
			}
			if !data && !strings.Contains(got, want) {
				t.Errorf("log does not say %q\n%s", want, got)
			}
		})
	}
}

// readdressedTransport makes the relay behind it one that is discovered at
// discovered and whose messages arrive from seenAt.
type readdressedTransport struct {
	Transport
	discovered, seenAt *net.UDPAddr
	relay              *net.UDPAddr
}

func (rt *readdressedTransport) RelayAddr() net.Addr { return rt.relay }

func (rt *readdressedTransport) AdoptAdvertisedRelay(data []byte) {
	if dest := advertisedRelayDest(data, rt.discovered); dest != nil {
		rt.relay = dest
	}
}

func (rt *readdressedTransport) Receive(buf []byte) (int, net.Addr, error) {
	n, _, err := rt.Transport.Receive(buf)
	return n, rt.seenAt, err
}

// The relay can answer from an address that is not the one the gateway sends to.
// A Linux relay discovered at a global address may name and answer from a
// private one, which the gateway does not send to. And a load balancer can make
// the answers of a relay the gateway did adopt arrive from the discovery address.
func TestRelayManagerAcceptsTheRelaysOtherAddress(t *testing.T) {
	v4 := SubscriptionKey{Source: fragSource, Group: fragGroup, Port: fragPort}
	v6 := SubscriptionKey{Source: v6Source, Group: v6Groups[0], Port: v6Port}
	for _, tc := range []struct {
		name                            string
		discovered, named, seenAt, dest string
		key                             SubscriptionKey
	}{
		{"named but not adopted, ipv4", "192.0.2.1", "10.0.0.5", "10.0.0.5", "192.0.2.1", v4},
		{"named but not adopted, ipv6", "2001:db8::1", "fd00::5", "fd00::5", "2001:db8::1", v6},
		{"adopted but rewritten, ipv4", "10.0.0.1", "10.0.0.5", "10.0.0.1", "10.0.0.5", v4},
		{"adopted but rewritten, ipv6", "fd00::1", "fd00::5", "fd00::1", "fd00::5", v6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []fakeRelayOption{withQueryIntervalCode(0x7f)}
			if tc.key.Group.Is6() {
				opts = append(opts, withIPv6())
			}
			fr := newFakeRelay(t, append(opts, withAdvertisedAddress(net.ParseIP(tc.named)))...)
			at := func(ip string) *net.UDPAddr { return &net.UDPAddr{IP: net.ParseIP(ip), Port: m.DefaultPort} }
			cfg := DefaultRelayManagerConfig(fr.Addr())
			cfg.TransportConfig.Timeout = 5 * time.Second
			cfg.TransportFactory = func(tcfg TransportConfig) (Transport, error) {
				inner, err := CreatePlatformTransport(tcfg)
				return &readdressedTransport{Transport: inner, discovered: at(tc.discovered), seenAt: at(tc.seenAt), relay: at(tc.discovered)}, err
			}
			rm := NewRelayManager(cfg)
			t.Cleanup(func() { _ = rm.Close() })
			if err := rm.Open(t.Context()); err != nil {
				t.Fatalf("Open: %v", err)
			}
			if got, want := rm.transport.RelayAddr().String(), at(tc.dest).String(); got != want {
				t.Fatalf("the gateway sends to %s, want %s: this test is about another address", got, want)
			}
			sub := subscribeActive(t, rm, tc.key)
			fr.SendData(tc.key.Source, tc.key.Group, 40000, tc.key.Port, []byte("relay"))
			select {
			case p := <-sub.DataChan():
				if string(p.Data) != "relay" {
					t.Errorf("payload = %q", p.Data)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("no data from the relay seen at %s", tc.seenAt)
			}
		})
	}
}
