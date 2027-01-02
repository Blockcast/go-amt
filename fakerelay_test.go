package amt

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	m "github.com/blockcast/go-amt/messages"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// fakeRelay is an in-process AMT relay standing in for real relay infrastructure.
// It speaks enough of RFC 7450 for a RelayManager to complete a handshake and
// receive traffic: it answers Relay Discovery with a Relay Advertisement, answers
// a Request with a Membership Query, records Membership Updates, and pushes
// Multicast Data on demand.
//
// It exists so the defects this package has repeatedly regressed on
// (payload/address aliasing, reconnect loop duplication, data-liveness
// accounting) can be exercised deterministically, with no external relay and no
// network beyond loopback.
//
// Wire layouts below follow what this repository's decoders actually accept,
// which is not always what the matching MarshalBinary emits — see
// DecodeMembershipQueryMessage, whose flags field overlaps the message header.
type fakeRelay struct {
	t    *testing.T
	conn *net.UDPConn

	mu         sync.Mutex
	gateway    *net.UDPAddr
	updates    [][]byte
	closed     bool
	queryResp  time.Duration
	advertised atomic.Int64
	queried    atomic.Int64

	// discoveries and requests count what arrived, before any loss below.
	discoveries atomic.Int64
	requests    atomic.Int64
	// requestTimes is when each Request arrived, lost ones included. Guarded
	// by mu.
	requestTimes []time.Time
	// discoveryNonces is the nonce of every Relay Discovery that arrived, lost
	// ones included. A retransmission repeats its nonce (RFC 7450 section
	// 5.2.3.4.5), so it is the DISTINCT count that separates "the gateway
	// resent its own Discovery" from "something started a second discovery
	// behind it" — which the plain discoveries counter cannot tell apart.
	// Guarded by mu.
	discoveryNonces []uint32
	// dropDiscoveries and dropRequests are how many more of each the relay
	// ignores, standing in for a datagram lost on the way. dropQueries is how many
	// more Queries are lost: the relay has taken their Requests' nonces.
	dropDiscoveries atomic.Int64
	dropRequests    atomic.Int64
	dropQueries     atomic.Int64
	dropTeardowns   atomic.Int64
	// mute makes the relay ignore every Discovery and Request, as a dead one does.
	mute atomic.Bool
	// advertDelays and queryDelay hold Relay Advertisements and Membership
	// Queries back, standing in for a slow answer rather than a lost one: the
	// n-th Advertisement waits advertDelays[n-1], or the last entry once they
	// run out. Immutable once serve starts.
	advertDelays []time.Duration
	queryDelay   time.Duration

	// beforeAnswer, when set, runs before each answer to msg, a Discovery or a
	// Request, so what it sends arrives ahead of that answer. Immutable once
	// serve starts; set it through withBeforeAnswer.
	beforeAnswer func(fr *fakeRelay, gateway *net.UDPAddr, msg []byte)

	// queryIntervalCode is the QQIC byte of the Membership Query. The gateway
	// decodes it into RelayManager.intervalTime, which drives the keepalive
	// ticker and its data-liveness threshold -- so a test that must not race the
	// keepalive pins this rather than RelayManagerConfig.KeepaliveInterval, which
	// performHandshake overwrites. Immutable once serve starts; set it through
	// withQueryIntervalCode at construction, never afterwards.
	queryIntervalCode byte

	// advertisedAddr is the relay address put in the Relay Advertisement. Set
	// it through withAdvertisedAddress, and advertise once serving. Guarded by mu.
	advertisedAddr net.IP

	// listenAddr, when set, is where the relay listens instead of an ephemeral
	// loopback port, and advertiser the socket its Relay Advertisements leave
	// from instead of conn; see withDiscoveryFor. Immutable once serve starts.
	listenAddr *net.UDPAddr
	advertiser *net.UDPConn

	// ipv6 serves the relay on [::1] rather than 127.0.0.1; see withIPv6.
	ipv6 bool

	// gFlag sets the G flag of the Membership Query and appends the gateway's
	// endpoint, as a relay that supports Teardown does; see withGatewayAddress.
	gFlag bool
	// rebinds changes the port and MAC from the second Query on; see withRebinding.
	rebinds bool
	// lastNonceOnly ignores an Update or a Teardown without lastNonce, the nonce of
	// the last Request that was not lost; see withLastNonceOnly. Only serve uses
	// lastNonce.
	lastNonceOnly bool
	lastNonce     []byte
	// teardowns is every Teardown that arrived and was not ignored, and gatewayFields
	// the 18 bytes of the last Query's gateway endpoint. Guarded by mu.
	teardowns     [][]byte
	gatewayFields []byte

	updateCh chan []byte
	done     chan struct{}
	wg       sync.WaitGroup
}

// fakeRelayOption customises a fakeRelay before its serve loop starts.
type fakeRelayOption func(*fakeRelay)

// withQueryIntervalCode overrides the QQIC byte the relay advertises in its
// Membership Query. gopacket decodes byte 9 with igmpTimeDecode, so a code
// below 0x80 means code*100ms: 0x0a is 1s (the default), 0x7f is 12.7s.
func withQueryIntervalCode(code byte) fakeRelayOption {
	return func(fr *fakeRelay) { fr.queryIntervalCode = code }
}

// withAdvertisedAddress overrides the relay address the Relay Advertisement
// carries. It defaults to 127.0.0.1, the address the relay itself listens on,
// which is the case where sending the Request to the discovery address and to
// the advertised one are indistinguishable.
//
// An IPv6 argument is kept as 16 bytes, so the relay emits the 24-byte
// advertisement RFC 7450 section 5.1.2.4 defines. Taking To4() unconditionally
// turned an IPv6 address into nil and the relay then emitted an 8-byte
// advertisement the decoder rejects for the wrong reason -- which would have
// made a family-mismatch test pass without the gateway doing anything.
func withAdvertisedAddress(ip net.IP) fakeRelayOption {
	return func(fr *fakeRelay) {
		if ip4 := ip.To4(); ip4 != nil {
			fr.advertisedAddr = ip4
			return
		}
		fr.advertisedAddr = ip.To16()
	}
}

// withIPv6 serves the relay on [::1], so the gateway reaches it over an IPv6
// outer transport, and advertises ::1 in the 24-byte advertisement. A test
// using it is skipped on a host with no IPv6 loopback.
func withIPv6() fakeRelayOption {
	return func(fr *fakeRelay) {
		fr.ipv6 = true
		fr.advertisedAddr = net.IPv6loopback
	}
}

// withListenAddress makes the relay listen on ip rather than 127.0.0.1. A test
// using it is skipped on a host without that address.
func withListenAddress(ip net.IP) fakeRelayOption {
	return func(fr *fakeRelay) { fr.listenAddr = &net.UDPAddr{IP: ip}; withAdvertisedAddress(ip)(fr) }
}

// withDiscoveryFor makes this the anycast discovery address of relay, on the
// same port: it advertises relay's address. The Advertisement leaves from the
// address the Discovery came to (RFC 7450 section 5.3.3.2) or, with
// fromUnicast, from relay's own, as the Linux relay sends it over IPv4.
func withDiscoveryFor(relay *fakeRelay, fromUnicast bool) fakeRelayOption {
	return func(fr *fakeRelay) {
		addr := relay.Addr()
		fr.listenAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: addr.Port}
		withAdvertisedAddress(addr.IP)(fr)
		if fromUnicast {
			fr.advertiser = relay.conn
		}
	}
}

// advertise changes the relay address later Relay Advertisements carry.
func (fr *fakeRelay) advertise(ip net.IP) {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	fr.advertisedAddr = ip.To4()
}

// withGatewayAddress makes the relay support Teardown (RFC 7450 section 5.1.4.5).
func withGatewayAddress() fakeRelayOption {
	return func(fr *fakeRelay) { fr.gFlag = true }
}

// withRebinding makes every Query after the first report another gateway port,
// under another MAC, as after a NAT rebinding.
func withRebinding() fakeRelayOption {
	return func(fr *fakeRelay) { fr.rebinds = true }
}

// withLastNonceOnly makes the relay ignore any Update without the nonce of the last
// Request, as Linux before 7.4 does, and any such Teardown.
func withLastNonceOnly() fakeRelayOption {
	return func(fr *fakeRelay) { fr.lastNonceOnly = true }
}

// withLostDiscoveries makes the relay ignore the first n Relay Discoveries.
func withLostDiscoveries(n int64) fakeRelayOption {
	return func(fr *fakeRelay) { fr.dropDiscoveries.Store(n) }
}

// withLostRequests makes the relay ignore the first n Requests.
func withLostRequests(n int64) fakeRelayOption {
	return func(fr *fakeRelay) { fr.dropRequests.Store(n) }
}

// withAdvertisementDelays holds the n-th Relay Advertisement back by ds[n-1],
// and every one after the last entry by that entry.
func withAdvertisementDelays(ds ...time.Duration) fakeRelayOption {
	return func(fr *fakeRelay) { fr.advertDelays = ds }
}

// withQueryDelay holds every Membership Query back by d.
func withQueryDelay(d time.Duration) fakeRelayOption {
	return func(fr *fakeRelay) { fr.queryDelay = d }
}

// withBeforeAnswer runs f before each answer to msg, a Discovery or a Request.
func withBeforeAnswer(f func(fr *fakeRelay, gateway *net.UDPAddr, msg []byte)) fakeRelayOption {
	return func(fr *fakeRelay) { fr.beforeAnswer = f }
}

// sendAfter writes b to addr from conn after d, or at once when d is zero. A
// delayed send is dropped if the relay closes first.
func (fr *fakeRelay) sendAfter(d time.Duration, conn *net.UDPConn, b []byte, addr *net.UDPAddr) {
	if d == 0 {
		_, _ = conn.WriteToUDP(b, addr)
		return
	}
	fr.wg.Add(1)
	go func() {
		defer fr.wg.Done()
		select {
		case <-fr.done:
		case <-time.After(d):
			_, _ = conn.WriteToUDP(b, addr)
		}
	}()
}

// newFakeRelay starts a relay bound to an ephemeral loopback port.
func newFakeRelay(t *testing.T, opts ...fakeRelayOption) *fakeRelay {
	t.Helper()

	fr := &fakeRelay{
		t:                 t,
		queryResp:         100 * time.Millisecond,
		queryIntervalCode: 0x0a,
		advertisedAddr:    net.IPv4(127, 0, 0, 1).To4(),
		updateCh:          make(chan []byte, 16),
		done:              make(chan struct{}),
	}
	// Apply options before the serve goroutine exists: starting a goroutine is a
	// happens-before edge, so the fields it reads need no further synchronisation.
	// Mutating them after serve starts would be a genuine race.
	for _, opt := range opts {
		opt(fr)
	}

	network := "udp4"
	if fr.ipv6 {
		network = "udp6"
	}
	listen := &net.UDPAddr{IP: fr.loopback()}
	if fr.listenAddr != nil {
		listen = fr.listenAddr
	}
	conn, err := net.ListenUDP(network, listen)
	if err != nil && fr.ipv6 {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	if err != nil && fr.listenAddr != nil {
		// 127.0.0.2 is configured on Linux and not on a stock macOS; CI is Linux.
		t.Skipf("cannot listen on %s: %v", listen, err)
	}
	if err != nil {
		t.Fatalf("fake relay listen: %v", err)
	}
	fr.conn = conn

	fr.wg.Add(1)
	go fr.serve()

	t.Cleanup(fr.Close)
	return fr
}

// Addr is the address a RelayManager should be pointed at.
func (fr *fakeRelay) Addr() net.UDPAddr {
	a := fr.conn.LocalAddr().(*net.UDPAddr)
	return net.UDPAddr{IP: fr.loopback(), Port: a.Port}
}

// loopback is the address the relay listens on.
func (fr *fakeRelay) loopback() net.IP {
	if fr.listenAddr != nil {
		return fr.listenAddr.IP
	}
	if fr.ipv6 {
		return net.IPv6loopback
	}
	return net.IPv4(127, 0, 0, 1)
}

func (fr *fakeRelay) Close() {
	fr.mu.Lock()
	if fr.closed {
		fr.mu.Unlock()
		return
	}
	fr.closed = true
	fr.mu.Unlock()

	close(fr.done)
	_ = fr.conn.Close()
	fr.wg.Wait()
}

func (fr *fakeRelay) serve() {
	defer fr.wg.Done()

	buf := make([]byte, 2048)
	for {
		select {
		case <-fr.done:
			return
		default:
		}

		_ = fr.conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, addr, err := fr.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return // socket closed
		}
		if n < 1 {
			continue
		}

		fr.mu.Lock()
		fr.gateway = addr
		fr.mu.Unlock()

		msg := append([]byte(nil), buf[:n]...)
		switch m.MessageType(msg[0] & 0x0F) {
		case m.RelayDiscoveryType:
			fr.discoveries.Add(1)
			// Recorded before the loss check below, like the counter above it:
			// a Discovery the relay chose to ignore still reached it, and a
			// test asserting on nonce identity needs the lost ones too.
			// [0]=V/Type [1..3]=reserved [4..7]=nonce.
			if len(msg) >= 8 {
				fr.mu.Lock()
				fr.discoveryNonces = append(fr.discoveryNonces, binary.BigEndian.Uint32(msg[4:8]))
				fr.mu.Unlock()
			}
			if fr.dropDiscoveries.Add(-1) >= 0 || fr.mute.Load() {
				continue
			}
			if fr.beforeAnswer != nil {
				fr.beforeAnswer(fr, addr, msg)
			}
			fr.handleDiscovery(msg, addr)
		case m.RequestType:
			fr.requests.Add(1)
			fr.mu.Lock()
			fr.requestTimes = append(fr.requestTimes, time.Now())
			fr.mu.Unlock()
			if fr.dropRequests.Add(-1) >= 0 || fr.mute.Load() {
				continue
			}
			fr.lastNonce = msg[4:8]
			if fr.beforeAnswer != nil {
				fr.beforeAnswer(fr, addr, msg)
			}
			fr.handleRequest(msg, addr)
		case m.MembershipUpdateType:
			if !fr.lastNonceOnly || bytes.Equal(msg[8:12], fr.lastNonce) {
				fr.handleUpdate(msg)
			}
		case m.TeardownType:
			if fr.dropTeardowns.Add(-1) >= 0 || fr.lastNonceOnly && !bytes.Equal(msg[8:12], fr.lastNonce) {
				continue
			}
			fr.mu.Lock()
			fr.teardowns = append(fr.teardowns, msg)
			fr.mu.Unlock()
		}
	}
}

// waitTeardowns returns the Teardowns that have arrived, once there are want of
// them, and the one RFC 7450 section 5.1.7 specifies for the last Query: type 7,
// Reserved, then its MAC and nonce, port and address.
func (fr *fakeRelay) waitTeardowns(want int) (got [][]byte, spec []byte) {
	fr.t.Helper()
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		fr.mu.Lock()
		got = append([][]byte(nil), fr.teardowns...)
		spec = append([]byte{0x07, 0x00}, fr.gatewayFields...)
		fr.mu.Unlock()
		if len(got) >= want {
			return got, spec
		}
		if time.Now().After(deadline) {
			fr.t.Fatalf("%d Teardowns arrived, want %d", len(got), want)
		}
	}
}

// waitUpdates waits until want Membership Updates have arrived.
func (fr *fakeRelay) waitUpdates(want int) {
	fr.t.Helper()
	waitFor(fr.t, 10*time.Second, func() bool {
		fr.mu.Lock()
		defer fr.mu.Unlock()
		return len(fr.updates) >= want
	}, "a Membership Update")
}

// handleDiscovery answers a Relay Discovery with a Relay Advertisement echoing
// the gateway's nonce. A mismatched nonce is rejected by HandleAdvertisement.
func (fr *fakeRelay) handleDiscovery(msg []byte, addr *net.UDPAddr) {
	if len(msg) < 8 {
		return
	}
	// [0]=V/Type [1..3]=reserved [4..7]=nonce
	adv := []byte{0x02, 0, 0, 0}
	adv = append(adv, msg[4:8]...)
	fr.mu.Lock()
	adv = append(adv, fr.advertisedAddr...) // relay address
	fr.mu.Unlock()
	from := fr.conn
	if fr.advertiser != nil {
		from = fr.advertiser
	}

	// Counted before the reply is sent, not after. The client observes the
	// packet, so a counter bumped afterwards can still read stale to a test that
	// asserts on it once the handshake has completed -- the relay goroutine may
	// not have run yet. Race instrumentation widens that window enough to fail.
	n := fr.advertised.Add(1)
	var delay time.Duration
	if len(fr.advertDelays) > 0 {
		delay = fr.advertDelays[min(int(n), len(fr.advertDelays))-1]
	}
	fr.sendAfter(delay, from, adv, addr)
}

// requestArrivals returns when each Request arrived, lost ones included.
func (fr *fakeRelay) requestArrivals() []time.Time {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	return append([]time.Time(nil), fr.requestTimes...)
}

// seenDiscoveryNonces returns the nonce of each Relay Discovery that arrived,
// in arrival order, lost ones included.
func (fr *fakeRelay) seenDiscoveryNonces() []uint32 {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	return append([]uint32(nil), fr.discoveryNonces...)
}

// handleRequest answers a Request with a Membership Query.
func (fr *fakeRelay) handleRequest(msg []byte, addr *net.UDPAddr) {
	if len(msg) < 8 {
		return
	}
	nonce := msg[4:8]
	// Counted before the reply is sent; see handleDiscovery. The counter
	// therefore attests "the relay received a Request and is about to reply",
	// not "the client received the Query". A consumer reasoning about the
	// client-side effect of the Query -- e.g. that it refreshed lastAnyMessage
	// -- is relying on the send that follows, which over loopback UDP is
	// effectively immediate but is not what the count itself proves.
	nth := fr.queried.Add(1)
	query := fr.buildQuery(nonce)
	if fr.gFlag {
		query[1] |= 0x01
		port := uint16(addr.Port)
		if fr.rebinds && nth > 1 {
			port++
			query[2] ^= 0xff // the MAC covers the endpoint
		}
		query = binary.BigEndian.AppendUint16(query, port)
		// An IPv4 address goes in the IPv4-compatible form, ::a.b.c.d (section 5.1.4.9.2).
		if ip4 := addr.IP.To4(); ip4 != nil {
			query = append(append(query, make([]byte, 12)...), ip4...)
		} else {
			query = append(query, addr.IP.To16()...)
		}
		fr.mu.Lock()
		fr.gatewayFields = append(append([]byte(nil), query[2:12]...), query[len(query)-18:]...)
		fr.mu.Unlock()
	}
	if fr.dropQueries.Add(-1) >= 0 {
		return
	}
	fr.sendAfter(fr.queryDelay, fr.conn, query, addr)
}

func (fr *fakeRelay) handleUpdate(msg []byte) {
	fr.mu.Lock()
	fr.updates = append(fr.updates, msg)
	fr.mu.Unlock()

	select {
	case fr.updateCh <- msg:
	default:
	}
}

// buildQuery lays out a Membership Query without the G flag: the 2-byte header,
// a 6-byte response MAC, a 4-byte nonce, then the encapsulated IGMPv3 query.
func (fr *fakeRelay) buildQuery(nonce []byte) []byte {
	out := []byte{0x04, 0x00}                             // header, no flags
	out = append(out, 0x02, 0x00, 0x5e, 0x01, 0x02, 0x03) // response MAC
	out = append(out, nonce...)
	out = append(out, fr.encapsulatedIGMPQuery()...)
	return out
}

// encapsulatedIGMPQuery builds an IPv4-encapsulated IGMPv3 General Query.
func (fr *fakeRelay) encapsulatedIGMPQuery() []byte {
	// IGMPv3 Membership Query, RFC 3376 section 4.1.
	maxResp := byte(fr.queryResp / (100 * time.Millisecond))
	if maxResp == 0 {
		maxResp = 1
	}
	igmp := make([]byte, 12)
	igmp[0] = 0x11 // Membership Query
	igmp[1] = maxResp
	// igmp[2:4] checksum, filled below
	// igmp[4:8] group address: zero for a General Query
	igmp[8] = 0x02                             // QRV
	igmp[9] = fr.queryIntervalCode             // QQIC
	binary.BigEndian.PutUint16(igmp[10:12], 0) // no sources
	binary.BigEndian.PutUint16(igmp[2:4], onesComplementChecksum(igmp))

	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      1,
		Protocol: layers.IPProtocolIGMP,
		SrcIP:    net.IPv4(127, 0, 0, 1),
		DstIP:    net.IPv4(224, 0, 0, 1),
	}

	sbuf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(sbuf, opts, ip, gopacket.Payload(igmp)); err != nil {
		fr.t.Fatalf("serialize IGMP query: %v", err)
	}
	return sbuf.Bytes()
}

// SendData pushes one Multicast Data message carrying a UDP datagram from
// (src:sport) to (group:dport).
//
// THE CHECK BELOW IS NOT A HANDSHAKE CHECK, whatever its message says. fr.gateway
// is set the moment the relay sees any datagram from a gateway — leg 1 of 5 — so
// this passes while Gateway.Open is still parked waiting for the Membership
// Query, and Open ignores Multicast Data: what is sent too early is lost.
// Callers must gate themselves: waitTunnelReady for ManagedConn, mc.waitTunnel
// for MulticastConn.
//
// Tightening the check here was considered and not done. A relay-side
// "handshake complete" flag would key on handleUpdate — leg 5 — and the gateway
// sends its Membership Update through a 50ms debounced batch
// (relay_manager.go:714). TestConcurrentSubscribeIsRaceFree
// (fakerelay_flows_test.go:433) can therefore reach SendData before any update
// arrives: its wg.Wait() returns when Subscribe returns, not when the batch is
// promoted. The flag would fail a test that is passing correctly.
func (fr *fakeRelay) SendData(src, group netip.Addr, sport, dport uint16, payload []byte) {
	fr.t.Helper()

	fr.mu.Lock()
	gw := fr.gateway
	fr.mu.Unlock()
	if gw == nil {
		fr.t.Fatal("fake relay: no gateway has been seen at all yet; this does not " +
			"mean the handshake is complete when it passes — see the note above")
	}

	var ip interface {
		gopacket.NetworkLayer
		gopacket.SerializableLayer
	} = &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    net.IP(src.AsSlice()),
		DstIP:    net.IP(group.AsSlice()),
	}
	if src.Is6() {
		ip = &layers.IPv6{
			Version:    6,
			HopLimit:   64,
			NextHeader: layers.IPProtocolUDP,
			SrcIP:      net.IP(src.AsSlice()),
			DstIP:      net.IP(group.AsSlice()),
		}
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(sport),
		DstPort: layers.UDPPort(dport),
	}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		fr.t.Fatalf("udp checksum setup: %v", err)
	}

	sbuf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(sbuf, opts, ip, udp, gopacket.Payload(payload)); err != nil {
		fr.t.Fatalf("serialize multicast data: %v", err)
	}

	// Multicast Data: 2-byte header (m.DataMsgHdrLen) then the IP packet.
	out := make([]byte, 0, m.DataMsgHdrLen+len(sbuf.Bytes()))
	out = append(out, 0x06, 0x00)
	out = append(out, sbuf.Bytes()...)

	if _, err := fr.conn.WriteToUDP(out, gw); err != nil {
		fr.t.Fatalf("fake relay send data: %v", err)
	}
}

// WaitForUpdate blocks until the relay observes a Membership Update.
func (fr *fakeRelay) WaitForUpdate(timeout time.Duration) ([]byte, error) {
	select {
	case u := <-fr.updateCh:
		return u, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("timed out after %s waiting for a membership update", timeout)
	}
}

// DrainUpdates discards any Membership Updates recorded so far, so a test can
// assert on the next one without matching earlier joins.
func (fr *fakeRelay) DrainUpdates() {
	for {
		select {
		case <-fr.updateCh:
		default:
			return
		}
	}
}

// WaitForLeaveRecord returns the IGMPv3 record type of the next Membership
// Update carrying a leave, i.e. CHANGE_TO_INCLUDE_MODE (group-wide) or
// BLOCK_OLD_SOURCES (source-specific).
//
// Update layout is 12 bytes (header, response MAC, nonce), then the IPv4 header
// encapsulating the report, then the 8-byte IGMPv3 report header, and the first
// group record's type byte sits immediately after. The IPv4 length is taken from
// igmpIPHeaderLen rather than written out, so adding an IPv4 option shifts this
// offset with it.
func (fr *fakeRelay) WaitForLeaveRecord(timeout time.Duration) (byte, error) {
	const igmpv3ReportHeaderLen = 8
	const recordTypeOffset = 12 + igmpIPHeaderLen + igmpv3ReportHeaderLen

	deadline := time.After(timeout)
	for {
		select {
		case u := <-fr.updateCh:
			if len(u) <= recordTypeOffset {
				continue
			}
			switch rt := u[recordTypeOffset]; rt {
			case m.IGMPv3ChangeToIncludeMode, m.IGMPv3BlockOldSources:
				return rt, nil
			default:
				continue // a join, keep looking
			}
		case <-deadline:
			return 0, fmt.Errorf("timed out after %s waiting for a leave record", timeout)
		}
	}
}

// firstRecord returns the record type and source count of an Update's first
// IGMPv3 group record, or false for a report that carries none, such as the
// empty current-state report of the handshake. The layout is
// WaitForLeaveRecord's; the source count follows the type and aux length.
func firstRecord(u []byte) (recordType byte, sources int, ok bool) {
	const recordTypeOffset = 12 + igmpIPHeaderLen + 8
	if len(u) < recordTypeOffset+4 {
		return 0, 0, false
	}
	return u[recordTypeOffset], int(binary.BigEndian.Uint16(u[recordTypeOffset+2:])), true
}

// isJoinRecord reports whether an Update's first record joins a source. The
// implementations spell an SSM join differently (pure Go as ALLOW_NEW_SOURCES),
// so any record naming a source counts, except BLOCK_OLD_SOURCES.
func isJoinRecord(u []byte) bool {
	rt, n, ok := firstRecord(u)
	return ok && n > 0 && rt != m.IGMPv3BlockOldSources
}

func onesComplementChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// subscribeActive subscribes and waits for the manager's own join path to
// promote the subscription to Active. Subscribe() only queues into pendingJoins;
// the debounced batch timer sends the Membership Update and promotes it. Forcing
// the state instead races that timer, which then resets it to Joining.
func subscribeActive(t *testing.T, rm *RelayManager, key SubscriptionKey) *Subscription {
	t.Helper()

	sub, err := rm.Subscribe(key, SubscriptionCallbacks{})
	if err != nil {
		t.Fatalf("Subscribe(%s): %v", key.String(), err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sub.State() == SubscriptionStateActive {
			return sub
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("subscription %s never became active (state %v)", key.String(), sub.State())
	return nil
}

// newTestManager wires a RelayManager to a fake relay with test-scale timings.
func newTestManager(t *testing.T, fr *fakeRelay) *RelayManager {
	t.Helper()

	cfg := DefaultRelayManagerConfig(fr.Addr())
	cfg.EnableDRIAD = false
	cfg.TransportConfig.RelayAddr = fr.Addr()

	rm := NewRelayManager(cfg)
	t.Cleanup(func() { _ = rm.Close() })
	return rm
}
