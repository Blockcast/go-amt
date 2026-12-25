package amt

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
)

// TestIGMPReportsIncludeRouterAlert pins the IPv4 envelope on every IGMPv3
// report this package emits. RFC 3376 requires the Router Alert option on all of
// them, and relays that enforce it silently drop reports that omit it -- a
// failure that looks like "the join worked but no data arrived", so it is worth
// catching here rather than on a live relay.
//
// Every builder is covered, not just the join. The join path and the leave path
// were once separate copies of the header code and only the join copy carried
// the option; enumerating the builders is what keeps a new one from repeating
// that.
func TestIGMPReportsIncludeRouterAlert(t *testing.T) {
	protocol, err := NewPureGoProtocol()
	if err != nil {
		t.Fatal(err)
	}

	source := netip.MustParseAddr("192.0.2.1")
	group := netip.MustParseAddr("232.0.0.1")

	for _, tc := range []struct {
		name  string
		build func() ([]byte, error)
	}{
		{"join", func() ([]byte, error) { return protocol.CreateIGMPJoinReport(source, group) }},
		{"join-multi", func() ([]byte, error) {
			return protocol.CreateIGMPJoinReportMulti(source, []netip.Addr{group})
		}},
		{"leave", func() ([]byte, error) { return protocol.CreateIGMPLeaveReport(source, group) }},
		{"source-leave", func() ([]byte, error) { return protocol.CreateIGMPSourceLeaveReport(source, group) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := tc.build()
			if err != nil {
				t.Fatal(err)
			}
			if len(report) < igmpIPHeaderLen {
				t.Fatalf("report length = %d, want at least %d for the IPv4 header", len(report), igmpIPHeaderLen)
			}

			if got, want := report[0]&0x0f, byte(igmpIPHeaderLen/4); got != want {
				t.Errorf("IPv4 IHL = %d, want %d for Router Alert option", got, want)
			}
			if got := report[20:igmpIPHeaderLen]; string(got) != string(igmpRouterAlert[:]) {
				t.Errorf("IPv4 options = %x, want Router Alert %x", got, igmpRouterAlert)
			}
			if got := binary.BigEndian.Uint16(report[2:4]); got != uint16(len(report)) {
				t.Errorf("IPv4 total length = %d, want %d", got, len(report))
			}
			// A correct checksum re-checksums to zero over the whole header,
			// options included -- which also proves the option was written
			// before the checksum was computed.
			if got := protocol.calculateIPChecksum(report[:igmpIPHeaderLen]); got != 0 {
				t.Errorf("IPv4 checksum validation = %#04x, want 0", got)
			}
		})
	}
}

// A Membership Query is accepted only when it carries the nonce of the Request
// the gateway sent last (RFC 7450 section 5.2.3.5.4). Neither a refused one nor
// the next Request changes what an Update is built from.
func TestHandleQueryAcceptsOnlyTheRequestNonce(t *testing.T) {
	query := (&fakeRelay{t: t}).buildQuery
	for typ := range protocolRegistry {
		t.Run(string(typ), func(t *testing.T) {
			p, err := NewProtocol(typ)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if err := p.Initialize("192.0.2.1", 2268); err != nil {
				t.Fatal(err)
			}
			if _, _, err := p.HandleQuery(query(make([]byte, 4))); err == nil {
				t.Error("a Query was accepted before anything was sent")
			}

			discovery, err := p.CreateDiscoveryMessage()
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := p.HandleQuery(query(discovery[4:8])); err == nil {
				t.Error("a Query was accepted before any Request was sent")
			}
			if err := p.HandleAdvertisement(append([]byte{0x02, 0, 0, 0}, append(discovery[4:8:8], 192, 0, 2, 1)...)); err != nil {
				t.Fatal(err)
			}
			request, err := p.CreateRequestMessage(false)
			if err != nil {
				t.Fatal(err)
			}
			nonce := request[4:8]
			other := []byte{nonce[0] ^ 1, nonce[1], nonce[2], nonce[3]}

			if _, _, err := p.HandleQuery(query(other)); err == nil {
				t.Error("a Query with another nonce was accepted")
			}
			if u, err := p.CreateMembershipUpdate([]byte{0}); err == nil {
				t.Errorf("Update %x was built from a refused Query", u)
			}
			if _, _, err := p.HandleQuery(query(nonce)); err != nil {
				t.Fatalf("the Query answering the Request: %v", err)
			}
			if u, err := p.CreateMembershipUpdate([]byte{0}); err != nil || !bytes.Equal(u[8:12], nonce) {
				t.Errorf("Update = %x, %v; want nonce %x", u, err, nonce)
			}

			if _, _, err := p.HandleQuery(query(other)); err == nil {
				t.Error("a Query with another nonce was accepted on a live tunnel")
			}
			// The Rust library reuses the nonce for a tunnel's later Requests.
			if r, err := p.CreateRequestMessage(false); err != nil || bytes.Equal(r[4:8], nonce) != (typ == ProtocolTypeCGO) {
				t.Errorf("next Request = %x, %v; the first one's nonce was %x", r, err, nonce)
			}
			if u, err := p.CreateMembershipUpdate([]byte{0}); err != nil || !bytes.Equal(u[8:12], nonce) {
				t.Errorf("Update before the next Query = %x, %v; want nonce %x", u, err, nonce)
			}
		})
	}
}

// The Teardown for the old endpoint copies the Query behind the last Update (RFC
// 7450 section 5.2.3.7.2), so handling the new Query twice does not lose it.
func TestRebindTeardownCopiesTheQueryBehindTheLastUpdate(t *testing.T) {
	p, err := NewPureGoProtocol()
	if err != nil {
		t.Fatal(err)
	}
	initialize := func() {
		if err := p.Initialize("192.0.2.1", 2268); err != nil {
			t.Fatal(err)
		}
	}
	// query sends a Request and returns its answer, which names a new port each time.
	n := byte(0)
	query := func() []byte {
		t.Helper()
		request, err := p.CreateRequestMessage(false)
		if err != nil {
			t.Fatal(err)
		}
		n++
		return slices.Concat([]byte{0x04, 0x01, n, 2, 3, 4, 5, 6}, request[4:8], []byte{0xc3, n}, net.ParseIP("2001:db8::7"))
	}
	handle := func(q []byte) {
		t.Helper()
		if _, _, err := p.HandleQuery(q); err != nil {
			t.Fatalf("HandleQuery(%x): %v", q, err)
		}
	}
	// update checks that an Update carries the MAC and nonce of q.
	update := func(q []byte) {
		t.Helper()
		if u, err := p.CreateMembershipUpdate([]byte{0}); err != nil || !bytes.Equal(u[2:12], q[2:12]) {
			t.Errorf("Update = %x, %v; want MAC and nonce %x", u, err, q[2:12])
		}
	}
	// owes checks that the Teardown owed is the 30-byte one copying q, or that none is.
	owes := func(when string, q []byte) {
		t.Helper()
		var want []byte
		if q != nil {
			want = append([]byte{0x07, 0x00}, q[2:]...)
		}
		if got, err := p.CreateRebindTeardownMessage(); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: Teardown = %x, %v\nwant %x", when, got, err, want)
		}
	}

	initialize()
	old := query()
	handle(old)
	owes("first Query", nil)
	update(old)
	owes("first Update", nil)

	moved := query()
	update(old) // a join while the Request is unanswered
	handle(moved)
	owes("moved", old)
	handle(moved)
	owes("the same Query again", old)
	if _, _, err := p.HandleQuery(old); err == nil {
		t.Error("a late copy of the old Query was accepted")
	}
	owes("a late copy of the old Query", old)
	update(moved)
	owes("moved and answered", nil)

	noGFlag := query()[:12]
	noGFlag[1] = 0
	handle(noGFlag)
	owes("G flag gone", nil)
	update(noGFlag)
	handle(query())
	owes("G flag back", nil)

	for name, forget := range map[string]func(){"Reset": p.Reset, "Initialize": initialize} {
		q := query()
		handle(q)
		update(q)
		forget()
		handle(query())
		owes("first Query after "+name, nil)
	}
}
