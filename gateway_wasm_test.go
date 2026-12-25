//go:build js && wasm

package amt

import (
	"bytes"
	"errors"
	"net"
	"slices"
	"syscall/js"
	"testing"

	m "github.com/blockcast/go-amt/messages"
)

func TestGatewayWASMCreation(t *testing.T) {
	conn := NewChromeUDPConn()
	gw := &GatewayWASM{
		conn:      conn,
		RelayAddr: &net.UDPAddr{IP: net.ParseIP("162.250.137.254"), Port: 2268},
		GroupAddr: net.ParseIP("232.1.2.3"),
		MTU:       1500,
	}

	if gw.conn == nil {
		t.Error("Gateway connection should not be nil")
	}

	if gw.MTU != 1500 {
		t.Errorf("Expected MTU 1500, got %d", gw.MTU)
	}
}

func TestGenerateNonce(t *testing.T) {
	nonce := generateNonce()

	if len(nonce) != 4 {
		t.Errorf("Nonce should be 4 bytes, got %d", len(nonce))
	}

	// Check it's not all zeros
	allZero := true
	for _, b := range nonce {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Error("Nonce should not be all zeros")
	}

	// Generate multiple nonces and check they're different
	nonce2 := generateNonce()
	if string(nonce) == string(nonce2) {
		t.Error("Sequential nonces should be different (very unlikely to match)")
	}
}

func TestCreateDiscoveryMessage(t *testing.T) {
	nonce := []byte{0x12, 0x34, 0x56, 0x78}
	msg := createDiscoveryMessage(nonce)

	if msg.Version != m.Version {
		t.Errorf("Expected version %d, got %d", m.Version, msg.Version)
	}

	if msg.Type != m.RelayDiscoveryType {
		t.Errorf("Expected type %d, got %d", m.RelayDiscoveryType, msg.Type)
	}

	discoveryBody, ok := msg.Body.(*m.DiscoveryMessage)
	if !ok {
		t.Fatalf("Message body should be *DiscoveryMessage, got %T", msg.Body)
	}

	if discoveryBody.Nonce != [4]byte{0x12, 0x34, 0x56, 0x78} {
		t.Errorf("Nonce mismatch: expected %v, got %v", nonce, discoveryBody.Nonce)
	}
}

func TestCreateRequestMessage(t *testing.T) {
	nonce := []byte{0xAB, 0xCD, 0xEF, 0x12}
	msg := createRequestMessage(nonce)

	if msg.Version != m.Version {
		t.Errorf("Expected version %d, got %d", m.Version, msg.Version)
	}

	if msg.Type != m.RequestType {
		t.Errorf("Expected type %d, got %d", m.RequestType, msg.Type)
	}

	requestBody, ok := msg.Body.(*m.RequestMessage)
	if !ok {
		t.Fatalf("Message body should be *RequestMessage, got %T", msg.Body)
	}

	if requestBody.Nonce != [4]byte{0xAB, 0xCD, 0xEF, 0x12} {
		t.Errorf("Nonce mismatch")
	}

	if requestBody.Reserved != 0 {
		t.Errorf("Reserved field should be 0, got %d", requestBody.Reserved)
	}
}

func TestCreateMembershipUpdateJoin(t *testing.T) {
	groupIP := net.ParseIP("232.1.2.3")
	sourceIP := net.ParseIP("83.97.94.146")

	msg := createMembershipUpdate(
		groupIP,
		sourceIP,
		true,                           // join
		[]byte{0x11, 0x22, 0x33, 0x44}, // nonce
		[]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, // MAC
	)

	if msg.Type != m.MembershipUpdateType {
		t.Errorf("Expected type %d, got %d", m.MembershipUpdateType, msg.Type)
	}

	updateBody, ok := msg.Body.(*m.MembershipUpdateMessage)
	if !ok {
		t.Fatalf("Message body should be *MembershipUpdateMessage, got %T", msg.Body)
	}

	if len(updateBody.Encapsulated) == 0 {
		t.Error("Encapsulated IGMP message should not be empty")
	}
}

func TestCreateMembershipUpdateLeave(t *testing.T) {
	groupIP := net.ParseIP("232.1.2.3")
	sourceIP := net.ParseIP("83.97.94.146")

	msg := createMembershipUpdate(
		groupIP,
		sourceIP,
		false, // leave
		[]byte{0x11, 0x22, 0x33, 0x44},
		[]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
	)

	if msg.Type != m.MembershipUpdateType {
		t.Errorf("Expected type %d, got %d", m.MembershipUpdateType, msg.Type)
	}

	// Verify it's a leave message (BLOCK_OLD_SOURCES with the source)
	updateBody, ok := msg.Body.(*m.MembershipUpdateMessage)
	if !ok {
		t.Fatal("Message body should be *MembershipUpdateMessage")
	}

	if len(updateBody.Encapsulated) == 0 {
		t.Error("Encapsulated IGMPv3 leave should not be empty")
	}
}

func TestCreateTeardownMessage(t *testing.T) {
	nonce := []byte{0x11, 0x22, 0x33, 0x44}
	mac := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	gatewayIP := net.ParseIP("203.0.113.10")
	gatewayPort := uint16(54321)

	msg := createTeardownMessage(nonce, mac, gatewayIP, gatewayPort)

	if msg.Type != m.TeardownType {
		t.Errorf("Expected type %d, got %d", m.TeardownType, msg.Type)
	}

	teardownBody, ok := msg.Body.(*m.MembershipTeardownMessage)
	if !ok {
		t.Fatalf("Message body should be *MembershipTeardownMessage, got %T", msg.Body)
	}

	if teardownBody.Nonce != [4]byte{0x11, 0x22, 0x33, 0x44} {
		t.Error("Nonce mismatch")
	}

	if teardownBody.GWPortNum != gatewayPort {
		t.Errorf("Gateway port mismatch: expected %d, got %d", gatewayPort, teardownBody.GWPortNum)
	}
}

// A Query reporting a new gateway endpoint owes a Teardown for the old one,
// ahead of the Update (RFC 7450 section 5.2.3.7.1).
func TestWASMQueryReportingANewEndpointTearsTheOldTunnelDown(t *testing.T) {
	g := newWASMGateway(t)
	query := func(mac, port byte) []byte {
		g.request()
		return g.query(mac, port)
	}

	old := query(1, 1)
	g.handle("first Query", old, update(old))
	moved := query(2, 2)
	g.sent = nil
	if err := g.SendMembershipUpdate(true); err != nil || !bytes.HasPrefix(g.sent[0], update(old)) {
		t.Errorf("Update before the Query = %x, %v; want %x", g.sent, err, update(old))
	}
	g.handle("moved", moved, teardown(old), update(moved))
	g.handle("late copy of the first Query", old)
	stayed := query(3, 2)
	g.handle("late copy after the next Request", old)
	g.handle("stayed", stayed, update(stayed))
}

// A Request sent again before its Query keeps the nonce (RFC 7450 section
// 5.2.3.5.6), so retries faster than the round trip still join. The endpoint moves
// between the two copies: whichever answer comes second is refused, and the one more
// Request sent for that ends at the newer endpoint.
func TestWASMResentRequestIsAnsweredTwice(t *testing.T) {
	for _, olderFirst := range []bool{false, true} {
		g := newWASMGateway(t)
		g.request()
		live := g.query(1, 1)
		g.handle("first Query", live, update(live))

		g.request()
		older := g.query(1, 1)
		g.request()
		newer := g.query(2, 2)
		if !bytes.Equal(older[8:12], newer[8:12]) {
			t.Fatalf("the Request was resent with nonce %x, want %x", newer[8:12], older[8:12])
		}

		request := []byte{0x03}
		if olderFirst {
			g.handle("older answer", older, update(older), request)
			g.handle("newer answer second", newer)
			current := g.query(2, 2)
			g.handle("answer to the new Request", current, teardown(older), update(current))
		} else {
			g.handle("newer answer", newer, teardown(live), update(newer), request)
			g.handle("older answer second", older)
			current := g.query(2, 2)
			g.handle("answer to the new Request", current, update(current))
		}
	}

	// Without the G flag no answer names an endpoint, so no further Request is needed.
	g := newWASMGateway(t)
	g.request()
	g.request()
	q := g.query(1, 1)[:12]
	q[1] = 0
	g.handle("answer without the G flag", q, update(q))
}

// The next Query joins, except after a leave sent while it was awaited: a relay may
// have refused that one, so it goes out again, also with the answer to the one more
// Request that follows a resent one. A join, or the next Request, joins again.
func TestWASMQueryRepeatsALeave(t *testing.T) {
	g := newWASMGateway(t)
	// 12 bytes of AMT header, 24 of IPv4 and 8 of IGMPv3 precede the record type.
	accept := func(when string, want byte, further ...[]byte) {
		t.Helper()
		q := g.query(1, 1)
		g.handle(when, q, append([][]byte{update(q)}, further...)...)
		if got := g.sent[0][44]; got != want {
			t.Errorf("%s: record type %d, want %d", when, got, want)
		}
	}
	send := func(join bool) {
		t.Helper()
		if err := g.SendMembershipUpdate(join); err != nil {
			t.Fatal(err)
		}
	}

	g.request()
	accept("first Query", m.IGMPv3ModeIsInclude)
	g.request()
	g.request()
	send(false)
	accept("after a leave", m.IGMPv3BlockOldSources, []byte{0x03})
	accept("answer to the further Request", m.IGMPv3BlockOldSources)
	send(true)
	accept("after a join", m.IGMPv3ModeIsInclude)
	send(false)
	g.request()
	accept("after the next Request", m.IGMPv3ModeIsInclude)
}

// wasmGateway is a GatewayWASM whose datagrams end up in sent.
type wasmGateway struct {
	*GatewayWASM
	t    *testing.T
	sent [][]byte
}

func newWASMGateway(t *testing.T) *wasmGateway {
	g := &wasmGateway{t: t, GatewayWASM: NewGatewayWASM(NewChromeUDPConn(), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: m.DefaultPort},
		net.ParseIP("192.0.2.2"), net.ParseIP("232.1.2.3"))}
	send := js.FuncOf(func(_ js.Value, args []js.Value) any {
		b := make([]byte, args[1].Get("length").Int())
		js.CopyBytesToGo(b, args[1])
		g.sent = append(g.sent, b)
		return len(b)
	})
	js.Global().Set("_goUDPSend", send)
	t.Cleanup(func() {
		js.Global().Delete("_goUDPSend")
		send.Release()
	})
	return g
}

func (g *wasmGateway) request() {
	g.t.Helper()
	if err := g.SendRequest(); err != nil {
		g.t.Fatal(err)
	}
}

// query returns an answer to the last Request.
func (g *wasmGateway) query(mac, port byte) []byte {
	return slices.Concat([]byte{0x04, 0x01, mac, 2, 3, 4, 5, 6}, g.requestNonce, []byte{0xc3, port}, net.ParseIP("2001:db8::7"))
}

// handle checks that q is answered with want, compared up to the Update's report, or
// refused if want is empty.
func (g *wasmGateway) handle(when string, q []byte, want ...[]byte) {
	g.t.Helper()
	g.sent = nil
	if err := g.handleMembershipQuery(q); (err != nil) != (want == nil) {
		g.t.Errorf("%s: %v", when, err)
	}
	if !slices.EqualFunc(g.sent, want, bytes.HasPrefix) {
		g.t.Fatalf("%s: sent %x\nwant %x", when, g.sent, want)
	}
}

// update and teardown are the start of the Update, and the Teardown, that copy q.
func update(q []byte) []byte   { return append([]byte{0x05, 0x00}, q[2:12]...) }
func teardown(q []byte) []byte { return append([]byte{0x07, 0x00}, q[2:]...) }

// The Teardown echoes the 18 bytes of the latest Query's gateway endpoint. When
// that Query has no G flag there is no Teardown, whatever an earlier one
// carried, and Close leaves the group instead.
func TestTeardownFollowsTheLatestQuery(t *testing.T) {
	var sent [][]byte
	send := js.FuncOf(func(_ js.Value, args []js.Value) any {
		b := make([]byte, args[1].Get("length").Int())
		js.CopyBytesToGo(b, args[1])
		sent = append(sent, b)
		return len(b)
	})
	defer send.Release()
	js.Global().Set("_goUDPSend", send)
	defer js.Global().Delete("_goUDPSend")

	gw := NewGatewayWASM(NewChromeUDPConn(), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: m.DefaultPort},
		net.ParseIP("192.0.2.2"), net.ParseIP("232.1.2.3"))
	macAndNonce := []byte{1, 2, 3, 4, 5, 6, 10, 11, 12, 13}
	endpoint := append([]byte{0xc3, 0x50}, net.ParseIP("2001:db8::7")...)

	if err := gw.handleMembershipQuery(append([]byte{0x04, 0x00}, macAndNonce...)); err == nil {
		t.Fatal("a Query was accepted before any Request was sent")
	}
	gw.requestNonce = macAndNonce[6:]

	if err := gw.handleMembershipQuery(append(append([]byte{0x04, 0x01}, macAndNonce...), endpoint...)); err != nil {
		t.Fatalf("Query with the G flag: %v", err)
	}
	if err := gw.SendTeardown(); err != nil {
		t.Fatalf("SendTeardown: %v", err)
	}
	if want := append(append([]byte{0x07, 0x00}, macAndNonce...), endpoint...); !bytes.Equal(sent[len(sent)-1], want) {
		t.Errorf("Teardown = %x\nwant       %x", sent[len(sent)-1], want)
	}

	if err := gw.handleMembershipQuery(append([]byte{0x04, 0x00}, macAndNonce...)); err != nil {
		t.Fatalf("Query without the G flag: %v", err)
	}
	if err := gw.SendTeardown(); !errors.Is(err, ErrTeardownUnsupported) {
		t.Errorf("SendTeardown = %v, want ErrTeardownUnsupported", err)
	}

	sent = nil
	if err := gw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// 12 bytes of AMT header, 24 of IPv4 and 8 of IGMPv3 precede the record type.
	if len(sent) != 1 || sent[0][0] != byte(m.MembershipUpdateType) || sent[0][44] != m.IGMPv3BlockOldSources {
		t.Errorf("Close sent %x, want one BLOCK_OLD_SOURCES leave", sent)
	}
}

func TestDecapsulateMulticastDataRejectsMalformedIP(t *testing.T) {
	gw := &GatewayWASM{GroupAddr: net.ParseIP("232.1.2.3")}

	// A malformed packet is input from the relay. It must be rejected as an
	// error, not panic the WASM module through a failed type assertion.
	if _, _, err := gw.decapsulateMulticastData([]byte{byte(m.MulticastDataType), 0, 0x60}); err == nil {
		t.Fatal("expected malformed AMT data to be rejected")
	}

	truncatedIPv4 := append([]byte{byte(m.MulticastDataType), 0, 0x45}, make([]byte, 19)...)
	if _, _, err := gw.decapsulateMulticastData(truncatedIPv4); err == nil {
		t.Fatal("expected truncated IPv4 data to be rejected")
	}
}

// A UDP datagram without payload is an empty datagram, not an error.
func TestDecapsulateMulticastDataWithoutPayload(t *testing.T) {
	gw := &GatewayWASM{SourceAddr: net.IPv4zero, GroupAddr: fragGroup.AsSlice()}
	payload, from, err := gw.decapsulateMulticastData(amtData(ipv4UDP(t, 1, nil)))
	if err != nil || payload == nil || len(payload) != 0 || !from.Equal(fragSource.AsSlice()) {
		t.Errorf("decapsulateMulticastData = %q from %s, %v; want an empty payload from %s", payload, from, err, fragSource)
	}
	if payload, _, err := gw.decapsulateMulticastData(amtData(ipv4UDP(t, 1, nil)[:24])); err == nil {
		t.Errorf("half a UDP header was delivered as %q", payload)
	}
}

// ReadPacket ignores what is not for this gateway, without an error, and takes
// Multicast Data only from the relay that answered its Request. That is not
// RelayAddr when discovery is anycast and the relay is the Linux one. A
// transport that does not know the sender reports none and still works.
func TestReadPacketChecksTheSender(t *testing.T) {
	send := js.FuncOf(func(js.Value, []js.Value) any { return 0 })
	defer send.Release()
	js.Global().Set("_goUDPSend", send)
	defer js.Global().Delete("_goUDPSend")

	data := func(payload string) []byte { return amtData(ipv4UDP(t, 1, []byte(payload))) }
	relayAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: m.DefaultPort}
	other := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: m.DefaultPort}

	for name, relay := range map[string]*net.UDPAddr{
		"RelayAddr":                   relayAddr,
		"Linux relay under anycast":   {IP: net.IPv4(198, 51, 100, 7), Port: m.DefaultPort},
		"sender without an address":   {},
		"IPv6 relay under anycast":    {IP: net.ParseIP("2001:db8::7"), Port: m.DefaultPort},
		"relay in its IPv4 long form": {IP: net.ParseIP("::ffff:192.0.2.1"), Port: m.DefaultPort},
	} {
		t.Run(name, func(t *testing.T) {
			conn := NewChromeUDPConn()
			gw := NewGatewayWASM(conn, relayAddr, fragSource.AsSlice(), fragGroup.AsSlice())
			read := func(from *net.UDPAddr, msg []byte) string {
				t.Helper()
				conn.readChan <- &udpPacket{data: msg, addr: from}
				payload, _, err := gw.ReadPacket(make([]byte, 1500))
				if err != nil {
					t.Errorf("ReadPacket(%x from %v): %v", msg, from, err)
				}
				return string(payload)
			}
			if err := gw.SendDiscovery(); err != nil {
				t.Fatal(err)
			}
			unrelated := [][]byte{{0x09}, {0x04}, mustAdvertisement(t, other.IP), (&fakeRelay{t: t}).buildQuery([]byte{1, 2, 3, 4})}
			for _, msg := range append(unrelated, data("other")) {
				if got := read(other, msg); got != "" {
					t.Errorf("payload %q from another sender before the join", got)
				}
			}

			read(relay, append([]byte{0x02, 0, 0, 0}, append(bytes.Clone(gw.nonce), 198, 51, 100, 7)...))
			if err := gw.SendRequest(); err != nil {
				t.Fatal(err)
			}
			read(relay, (&fakeRelay{t: t}).buildQuery(gw.requestNonce))
			for _, msg := range unrelated {
				read(other, msg)
			}
			if knownUDPAddr(relay) != nil {
				if got := read(other, data("other")); got != "" {
					t.Errorf("payload %q from another sender", got)
				}
			}
			if got := read(&net.UDPAddr{IP: net.IPv4zero, Port: m.DefaultPort}, data("other")); got != "" {
				t.Errorf("payload %q from the sender 0.0.0.0", got)
			}
			// Data from the other sender, before the join and after it where the
			// relay's address is known, then from 0.0.0.0.
			want := uint64(2)
			if knownUDPAddr(relay) != nil {
				want = 3
			}
			if n, from := gw.SenderDrops(); n != want || from == nil || !from.IP.IsUnspecified() {
				t.Errorf("SenderDrops() = %d, %v; want %d, the last from 0.0.0.0", n, from, want)
			}
			if got := read(relay, data("relay")); got != "relay" {
				t.Errorf("payload = %q, want the relay's", got)
			}
		})
	}
}
