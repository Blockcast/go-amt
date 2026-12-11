package amt

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	m "github.com/blockcast/go-amt/messages"
	"github.com/miekg/dns"
	"go.uber.org/atomic"
)

func TestBuildDRIADQuery_IPv4(t *testing.T) {
	tests := []struct {
		name     string
		source   string
		expected string
	}{
		{
			name:     "simple IPv4",
			source:   "192.0.2.1",
			expected: "1.2.0.192.in-addr.arpa.",
		},
		{
			name:     "all zeros",
			source:   "0.0.0.0",
			expected: "0.0.0.0.in-addr.arpa.",
		},
		{
			name:     "all 255s",
			source:   "255.255.255.255",
			expected: "255.255.255.255.in-addr.arpa.",
		},
		{
			name:     "typical multicast source",
			source:   "162.250.138.201",
			expected: "201.138.250.162.in-addr.arpa.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tt.source)
			got, err := BuildDRIADQuery(addr)
			if err != nil {
				t.Fatalf("BuildDRIADQuery() error = %v", err)
			}
			if got != tt.expected {
				t.Errorf("BuildDRIADQuery() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestBuildDRIADQuery_IPv6(t *testing.T) {
	tests := []struct {
		name     string
		source   string
		expected string
	}{
		{
			name:   "simple IPv6",
			source: "2001:db8::1",
			// 2001:0db8:0000:0000:0000:0000:0000:0001 reversed nibbles
			expected: "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tt.source)
			got, err := BuildDRIADQuery(addr)
			if err != nil {
				t.Fatalf("BuildDRIADQuery() error = %v", err)
			}
			if got != tt.expected {
				t.Errorf("BuildDRIADQuery() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestBuildDRIADQuery_Invalid(t *testing.T) {
	var invalid netip.Addr
	_, err := BuildDRIADQuery(invalid)
	if err == nil {
		t.Error("BuildDRIADQuery() expected error for invalid address")
	}
}

func TestParseAMTRelayRdata_IPv4(t *testing.T) {
	// AMTRELAY RDATA: precedence=10, D=0, type=1 (IPv4), relay=192.0.2.1
	rdata := []byte{
		0x0A,         // precedence = 10
		0x01,         // D=0, type=1 (IPv4)
		192, 0, 2, 1, // relay IP
	}

	record, err := ParseAMTRelayRdata(rdata)
	if err != nil {
		t.Fatalf("ParseAMTRelayRdata() error = %v", err)
	}

	if record.Precedence != 10 {
		t.Errorf("Precedence = %d, want 10", record.Precedence)
	}
	if record.DFlag {
		t.Error("DFlag = true, want false")
	}
	if record.RelayType != 1 {
		t.Errorf("RelayType = %d, want 1", record.RelayType)
	}
	if record.RelayAddr != "192.0.2.1" {
		t.Errorf("RelayAddr = %q, want %q", record.RelayAddr, "192.0.2.1")
	}
	if !record.ResolvedAddr.IsValid() || record.ResolvedAddr.String() != "192.0.2.1" {
		t.Errorf("ResolvedAddr = %v, want 192.0.2.1", record.ResolvedAddr)
	}
}

func TestParseAMTRelayRdata_IPv4_WithDFlag(t *testing.T) {
	// AMTRELAY RDATA: precedence=5, D=1, type=1 (IPv4), relay=10.0.0.1
	rdata := []byte{
		0x05,        // precedence = 5
		0x81,        // D=1, type=1 (IPv4)
		10, 0, 0, 1, // relay IP
	}

	record, err := ParseAMTRelayRdata(rdata)
	if err != nil {
		t.Fatalf("ParseAMTRelayRdata() error = %v", err)
	}

	if record.Precedence != 5 {
		t.Errorf("Precedence = %d, want 5", record.Precedence)
	}
	if !record.DFlag {
		t.Error("DFlag = false, want true")
	}
	if record.RelayType != 1 {
		t.Errorf("RelayType = %d, want 1", record.RelayType)
	}
	if record.RelayAddr != "10.0.0.1" {
		t.Errorf("RelayAddr = %q, want %q", record.RelayAddr, "10.0.0.1")
	}
}

func TestParseAMTRelayRdata_IPv6(t *testing.T) {
	// AMTRELAY RDATA: precedence=20, D=0, type=2 (IPv6), relay=2001:db8::1
	rdata := []byte{
		0x14, // precedence = 20
		0x02, // D=0, type=2 (IPv6)
		0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // 2001:db8::1
	}

	record, err := ParseAMTRelayRdata(rdata)
	if err != nil {
		t.Fatalf("ParseAMTRelayRdata() error = %v", err)
	}

	if record.Precedence != 20 {
		t.Errorf("Precedence = %d, want 20", record.Precedence)
	}
	if record.RelayType != 2 {
		t.Errorf("RelayType = %d, want 2", record.RelayType)
	}
	if record.RelayAddr != "2001:db8::1" {
		t.Errorf("RelayAddr = %q, want %q", record.RelayAddr, "2001:db8::1")
	}
}

func TestParseAMTRelayRdata_Empty(t *testing.T) {
	// AMTRELAY RDATA: precedence=0, D=0, type=0 (empty/no relay)
	rdata := []byte{
		0x00, // precedence = 0
		0x00, // D=0, type=0 (empty)
	}

	record, err := ParseAMTRelayRdata(rdata)
	if err != nil {
		t.Fatalf("ParseAMTRelayRdata() error = %v", err)
	}

	if record.RelayType != 0 {
		t.Errorf("RelayType = %d, want 0", record.RelayType)
	}
}

func TestParseAMTRelayRdata_TooShort(t *testing.T) {
	rdata := []byte{0x00} // Only 1 byte, need at least 2
	_, err := ParseAMTRelayRdata(rdata)
	if err == nil {
		t.Error("ParseAMTRelayRdata() expected error for too short RDATA")
	}
}

func TestBuildAMTRelayRdata_IPv4(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	rdata := BuildAMTRelayRdata(10, false, addr)

	expected := []byte{
		0x0A,         // precedence = 10
		0x01,         // D=0, type=1 (IPv4)
		192, 0, 2, 1, // relay IP
	}

	if len(rdata) != len(expected) {
		t.Fatalf("len(rdata) = %d, want %d", len(rdata), len(expected))
	}

	for i := range expected {
		if rdata[i] != expected[i] {
			t.Errorf("rdata[%d] = %02x, want %02x", i, rdata[i], expected[i])
		}
	}
}

func TestBuildAMTRelayRdata_IPv4_WithDFlag(t *testing.T) {
	addr := netip.MustParseAddr("10.0.0.1")
	rdata := BuildAMTRelayRdata(5, true, addr)

	if rdata[0] != 5 {
		t.Errorf("precedence = %d, want 5", rdata[0])
	}
	if rdata[1] != 0x81 {
		t.Errorf("flags = %02x, want 0x81 (D=1, type=1)", rdata[1])
	}
}

func TestBuildAMTRelayRdata_IPv6(t *testing.T) {
	addr := netip.MustParseAddr("2001:db8::1")
	rdata := BuildAMTRelayRdata(20, false, addr)

	if rdata[0] != 20 {
		t.Errorf("precedence = %d, want 20", rdata[0])
	}
	if rdata[1] != 0x02 {
		t.Errorf("flags = %02x, want 0x02 (D=0, type=2)", rdata[1])
	}
	if len(rdata) != 18 { // 1 + 1 + 16
		t.Errorf("len(rdata) = %d, want 18", len(rdata))
	}
}

func TestDefaultDRIADConfig(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	config := DefaultDRIADConfig(addr)

	if config.SourceAddr != addr {
		t.Errorf("SourceAddr = %v, want %v", config.SourceAddr, addr)
	}
	if config.Timeout != DefaultDNSDTimeout {
		t.Errorf("Timeout = %v, want %v", config.Timeout, DefaultDNSDTimeout)
	}
	if len(config.DNSServers) != 0 {
		t.Errorf("DNSServers = %v, want empty", config.DNSServers)
	}
}

func TestOrderRelays_PrecedenceFirstAndEqualPrecedenceSpread(t *testing.T) {
	// RFC 8777 §3.1.2: lowest precedence first, and a non-deterministic choice
	// among equal precedence so several listed relays share the load.
	records := []AMTRelayRecord{
		{Precedence: 20, RelayAddr: "backup.example.com"},
		{Precedence: 10, RelayAddr: "relay1.example.com"},
		{Precedence: 10, RelayAddr: "relay2.example.com"},
	}
	rng := rand.New(rand.NewPCG(8777, 7450))
	leaders := map[string]bool{}
	for range 64 {
		ordered := OrderRelays(records, rng.Shuffle)
		if len(ordered) != 3 || ordered[0].Precedence != 10 || ordered[1].Precedence != 10 || ordered[2].RelayAddr != "backup.example.com" {
			t.Fatalf("order %+v: want both precedence-10 relays before the precedence-20 backup", ordered)
		}
		leaders[ordered[0].RelayAddr] = true
	}
	if !leaders["relay1.example.com"] || !leaders["relay2.example.com"] {
		t.Fatalf("leaders %v: both equal-precedence relays must lead some orderings", leaders)
	}
	if records[0].RelayAddr != "backup.example.com" {
		t.Fatalf("OrderRelays modified its input: %+v", records)
	}
}

func TestParseAMTRelayRR_NativeMiekgType(t *testing.T) {
	// miekg/dns decodes TYPE260 as *dns.AMTRELAY, which is what a real
	// resolver answer yields; the parser must accept it, not only RFC 3597.
	cases := []struct {
		rr   string
		want AMTRelayRecord
	}{
		{"1.95.25.69.in-addr.arpa. 300 IN AMTRELAY 10 0 3 relay.example.com.",
			AMTRelayRecord{Precedence: 10, RelayType: 3, RelayAddr: "relay.example.com."}},
		{"1.95.25.69.in-addr.arpa. 300 IN AMTRELAY 20 1 1 192.0.2.7",
			AMTRelayRecord{Precedence: 20, DFlag: true, RelayType: 1, RelayAddr: "192.0.2.7", ResolvedAddr: netip.MustParseAddr("192.0.2.7")}},
		{"1.95.25.69.in-addr.arpa. 300 IN AMTRELAY 30 0 2 2001:db8::7",
			AMTRelayRecord{Precedence: 30, RelayType: 2, RelayAddr: "2001:db8::7", ResolvedAddr: netip.MustParseAddr("2001:db8::7")}},
	}
	for _, tc := range cases {
		rr, err := dns.NewRR(tc.rr)
		if err != nil {
			t.Fatalf("NewRR(%q): %v", tc.rr, err)
		}
		if _, native := rr.(*dns.AMTRELAY); !native {
			t.Fatalf("miekg/dns returned %T, want *dns.AMTRELAY", rr)
		}
		got, ok := parseAMTRelayRR(rr)
		if !ok || got != tc.want {
			t.Fatalf("parseAMTRelayRR(%q) = %+v, %v; want %+v, true", tc.rr, got, ok, tc.want)
		}
	}
}

// driadTestSource is the source whose reverse name the fixtures below answer:
// BuildDRIADQuery(69.25.95.1) == "1.95.25.69.in-addr.arpa.".
var driadTestSource = netip.MustParseAddr("69.25.95.1")

// startFakeDRIADResolver answers AMTRELAY queries for driadTestSource with rrs,
// over UDP on 127.0.0.1, and reports whether the query carried an EDNS0 OPT
// record. The answer leaves through dns.Msg.Pack and arrives through the normal
// miekg/dns decode, so a caller exercises the same wire path a real resolver
// gives it rather than a hand-built RR.
func startFakeDRIADResolver(t *testing.T, rrs ...string) (addr string, sawEDNS0 *atomic.Bool) {
	t.Helper()
	return startFakeDRIADResolverAD(t, true, rrs...)
}

// startFakeDRIADResolverAD answers with the AD bit set to ad. sawEDNS0 is
// only set when the query carried EDNS0 with the DO bit.
func startFakeDRIADResolverAD(t *testing.T, ad bool, rrs ...string) (addr string, sawEDNS0 *atomic.Bool) {
	t.Helper()

	answer := make([]dns.RR, 0, len(rrs))
	for _, text := range rrs {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("NewRR(%q): %v", text, err)
		}
		answer = append(answer, rr)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen resolver socket: %v", err)
	}

	sawEDNS0 = atomic.NewBool(false)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		if o := req.IsEdns0(); o != nil && o.Do() {
			sawEDNS0.Store(true)
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.AuthenticatedData = ad
		resp.Answer = answer
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	return pc.LocalAddr().String(), sawEDNS0
}

func TestResolveRelayAddrUsesConfiguredDNSForHostname(t *testing.T) {
	answer, err := dns.NewRR("relay.example. 60 IN A 192.0.2.44")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.AuthenticatedData = true
		resp.Answer = []dns.RR{answer}
		if err := w.WriteMsg(resp); err != nil {
			t.Errorf("WriteMsg: %v", err)
		}
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	got, err := resolveRecord(context.Background(), &AMTRelayRecord{
		RelayType: 3,
		RelayAddr: "relay.example.",
	}, DRIADConfig{
		DNSServers: []string{pc.LocalAddr().String()},
		Timeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddr("192.0.2.44"); got != want {
		t.Fatalf("resolveRelayAddr = %s, want %s", got, want)
	}
}

func TestParseAMTRelayRR_PackedWireAnswer(t *testing.T) {
	// The acceptance case: an AMTRELAY RR that has been through dns.Msg.Pack
	// and back, which is what every real answer is. Before parseAMTRelayRR
	// learned *dns.AMTRELAY this yielded no records at all, and DiscoverRelay
	// reported "no AMTRELAY records found" for a source that had published one.
	rr, err := dns.NewRR("1.95.25.69.in-addr.arpa. 300 IN AMTRELAY 10 0 1 192.0.2.7")
	if err != nil {
		t.Fatalf("NewRR: %v", err)
	}
	msg := new(dns.Msg)
	msg.SetQuestion("1.95.25.69.in-addr.arpa.", DNSTypeAMTRELAY)
	msg.Answer = []dns.RR{rr}

	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	unpacked := new(dns.Msg)
	if err := unpacked.Unpack(wire); err != nil {
		t.Fatalf("Unpack: %v", err)
	}

	var records []AMTRelayRecord
	for _, answer := range unpacked.Answer {
		if record, ok := parseAMTRelayRR(answer); ok {
			records = append(records, record)
		}
	}
	if len(records) != 1 {
		t.Fatalf("parsed %d records from a packed AMTRELAY answer, want 1", len(records))
	}
	want := AMTRelayRecord{Precedence: 10, RelayType: 1, RelayAddr: "192.0.2.7", ResolvedAddr: netip.MustParseAddr("192.0.2.7")}
	if records[0] != want {
		t.Fatalf("record = %+v, want %+v", records[0], want)
	}
}

func TestDiscoverRelays_OrdersWireAnswerAndSendsEDNS0(t *testing.T) {
	resolver, sawEDNS0 := startFakeDRIADResolver(t,
		"1.95.25.69.in-addr.arpa. 300 IN AMTRELAY 30 0 1 192.0.2.30",
		"1.95.25.69.in-addr.arpa. 300 IN AMTRELAY 10 0 1 192.0.2.10",
		"1.95.25.69.in-addr.arpa. 300 IN AMTRELAY 20 0 2 2001:db8::20",
	)

	relays, err := DiscoverRelays(context.Background(), DRIADConfig{
		SourceAddr: driadTestSource,
		DNSServers: []string{resolver},
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("DiscoverRelays: %v", err)
	}

	// Every advertised relay comes back, not just the winner, so a caller can
	// fail over; distinct precedences make the order total.
	got := make([]string, 0, len(relays))
	for _, relay := range relays {
		got = append(got, relay.IP.String())
	}
	want := []string{"192.0.2.10", "2001:db8::20", "192.0.2.30"}
	if !slices.Equal(got, want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}
	for _, relay := range relays {
		if relay.Port != m.DefaultPort {
			t.Fatalf("relay %s port = %d, want %d", relay.IP, relay.Port, m.DefaultPort)
		}
	}

	// An RRset listing several relays, or a relay named rather than numbered,
	// outgrows the 512-byte floor; without EDNS0 the answer is truncated and the
	// extra relays are exactly what gets dropped.
	if !sawEDNS0.Load() {
		t.Fatal("DRIAD query carried no EDNS0 OPT record")
	}
}

func TestNormalizeDNSServers(t *testing.T) {
	got := normalizeDNSServers([]string{
		" 192.0.2.53 ",
		"[2001:db8::53]",
		"2001:db8::54",
		"192.0.2.53:5353",
		"",
	})
	want := []string{"192.0.2.53:53", "[2001:db8::53]:53", "[2001:db8::54]:53", "192.0.2.53:5353"}
	if !slices.Equal(got, want) {
		t.Fatalf("normalizeDNSServers() = %v, want %v", got, want)
	}
}

// With nothing configured DRIAD must use validating DoH, never the platform
// resolver; DNSServers is an explicit plain-DNS override and is not augmented.
// queryRecords and resolveRecord run one half of DRIAD with the resolver that
// DiscoverRelays would build from cfg, and release it.
func queryRecords(ctx context.Context, name string, cfg DRIADConfig) ([]AMTRelayRecord, error) {
	r, err := newDRIADResolver(cfg)
	if err != nil {
		return nil, err
	}
	defer r.close()
	return queryAMTRelayRecords(ctx, name, cfg, r)
}

func resolveRecord(ctx context.Context, record *AMTRelayRecord, cfg DRIADConfig) (netip.Addr, error) {
	r, err := newDRIADResolver(cfg)
	if err != nil {
		return netip.Addr{}, err
	}
	defer r.close()
	return resolveRelayAddr(ctx, record, cfg, r)
}

func TestNewDRIADResolverChoosesTransport(t *testing.T) {
	cases := []struct {
		name    string
		cfg     DRIADConfig
		want    driadResolver
		wantErr string
	}{
		{name: "default", want: driadResolver{doh: true, servers: []string{
			"https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query", "https://dns.quad9.net/dns-query"}}},
		{name: "blank DNSServers is not an override", cfg: DRIADConfig{DNSServers: []string{"", "  "}},
			want: driadResolver{doh: true, servers: defaultDoHServers}},
		{name: "plain override", cfg: DRIADConfig{DNSServers: []string{"192.0.2.53"}},
			want: driadResolver{servers: []string{"192.0.2.53:53"}}},
		{name: "DoH override", cfg: DRIADConfig{DoHServers: []string{" https://doh.example/dns-query ", ""}},
			want: driadResolver{doh: true, servers: []string{"https://doh.example/dns-query"}}},
		{name: "both", cfg: DRIADConfig{DNSServers: []string{"192.0.2.53"}, DoHServers: []string{"https://doh.example/dns-query"}},
			wantErr: "not both"},
		{name: "cleartext DoH", cfg: DRIADConfig{DoHServers: []string{"http://doh.example/dns-query"}}, wantErr: "not an https URL"},
		{name: "no host", cfg: DRIADConfig{DoHServers: []string{"https:///dns-query"}}, wantErr: "not an https URL"},
		{name: "RFC 8484 URI template", cfg: DRIADConfig{DoHServers: []string{"https://dns.google/dns-query{?dns}"}},
			want: driadResolver{doh: true, servers: []string{"https://dns.google/dns-query"}}},
		{name: "other URI template variable", cfg: DRIADConfig{DoHServers: []string{"https://doh.example/dns-query{?ct}"}}, wantErr: "URI template"},
		{name: "stray brace", cfg: DRIADConfig{DoHServers: []string{"https://doh.example/dns-query}"}}, wantErr: "URI template"},
		{name: "repeated URI template", cfg: DRIADConfig{DoHServers: []string{"https://doh.example/dns-query{?dns}{?dns}"}}, wantErr: "URI template"},
		{name: "DoH URL in DNSServers", cfg: DRIADConfig{DNSServers: []string{"192.0.2.53", "https://doh.example/dns-query"}}, wantErr: "DNSServers[1] is not a host[:port]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := newDRIADResolver(tc.cfg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got.doh != tc.want.doh || !slices.Equal(got.servers, tc.want.servers) {
				t.Fatalf("newDRIADResolver = %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
}

func TestQueryAMTRelayRecordsFailsOverDNSCandidates(t *testing.T) {
	resolver, _ := startFakeDRIADResolver(t,
		"1.95.25.69.in-addr.arpa. 300 IN AMTRELAY 10 0 1 192.0.2.10",
	)
	// Port 1 is intentionally not a resolver. The second candidate must still
	// receive the query and produce the advertised record.
	records, err := queryRecords(context.Background(), "1.95.25.69.in-addr.arpa.", DRIADConfig{
		DNSServers: []string{"127.0.0.1:1", resolver},
		Timeout:    time.Second,
	})
	if err != nil {
		t.Fatalf("queryAMTRelayRecords() error = %v", err)
	}
	if len(records) != 1 || records[0].ResolvedAddr != netip.MustParseAddr("192.0.2.10") {
		t.Fatalf("records = %+v, want one IPv4 AMTRELAY record", records)
	}
}

func TestDNSAttemptBudgetSplitsOverallTimeout(t *testing.T) {
	if got := dnsAttemptBudget(5*time.Second, 0, 5); got != 2500*time.Millisecond {
		t.Fatalf("dnsAttemptBudget(5s, 0, 5) = %s, want 2.5s", got)
	}
	if got := dnsAttemptBudget(2500*time.Millisecond, 1, 5); got != 625*time.Millisecond {
		t.Fatalf("dnsAttemptBudget(2.5s, 1, 5) = %s, want 625ms", got)
	}
	if got := dnsAttemptBudget(5*time.Second, 4, 5); got != 5*time.Second {
		t.Fatalf("dnsAttemptBudget(5s, 4, 5) = %s, want 5s", got)
	}
}

func startRcodeResolver(t *testing.T, rcode int) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetRcode(req, rcode)
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestQueryAMTRelayRecordsNXDOMAINNotMaskedByTimeout(t *testing.T) {
	nx := startRcodeResolver(t, dns.RcodeNameError)
	_, err := queryRecords(context.Background(), "1.95.25.69.in-addr.arpa.", DRIADConfig{
		DNSServers: []string{nx, "127.0.0.1:1"},
		Timeout:    time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "NXDOMAIN") {
		t.Fatalf("err = %v, want NXDOMAIN", err)
	}
}

func TestQueryAMTRelayRecordsServfailBeatsLaterTimeout(t *testing.T) {
	sf := startRcodeResolver(t, dns.RcodeServerFailure)
	// A silent UDP socket makes the second candidate time out.
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	_, err = queryRecords(context.Background(), "1.95.25.69.in-addr.arpa.", DRIADConfig{
		DNSServers: []string{sf, silent.LocalAddr().String()},
		Timeout:    500 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Fatalf("err = %v, want SERVFAIL", err)
	}
}

func TestQueryAMTRelayRecordsHonoursParentCancel(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err = queryRecords(ctx, "1.95.25.69.in-addr.arpa.", DRIADConfig{
		DNSServers: []string{silent.LocalAddr().String()},
		Timeout:    5 * time.Second,
	})
	if !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("err = %v after %s, want context.Canceled promptly", err, time.Since(start))
	}
}

func TestQueryAMTRelayRecordsRejectsUnauthenticated(t *testing.T) {
	const rr = "1.95.25.69.in-addr.arpa. 300 IN AMTRELAY 10 0 1 192.0.2.10"
	resolver, sawDO := startFakeDRIADResolverAD(t, false, rr)
	cfg := DRIADConfig{DNSServers: []string{resolver}, Timeout: time.Second}
	if recs, err := queryRecords(context.Background(), "1.95.25.69.in-addr.arpa.", cfg); err == nil || !strings.Contains(err.Error(), "DNSSEC") {
		t.Fatalf("unsigned answer accepted: recs=%v err=%v", recs, err)
	}
	if !sawDO.Load() {
		t.Fatal("query did not set the DO bit")
	}
	cfg.AllowUnauthenticated = true
	if recs, err := queryRecords(context.Background(), "1.95.25.69.in-addr.arpa.", cfg); err != nil || len(recs) != 1 {
		t.Fatalf("opt-in unsigned: recs=%v err=%v", recs, err)
	}
}

func TestResolveRelayAddrRejectsUnauthenticatedHostname(t *testing.T) {
	resolver, _ := startFakeDRIADResolverAD(t, false, "relay.example. 60 IN A 192.0.2.44")
	rec := &AMTRelayRecord{RelayType: 3, RelayAddr: "relay.example."}
	cfg := DRIADConfig{DNSServers: []string{resolver}, Timeout: time.Second}
	if got, err := resolveRecord(context.Background(), rec, cfg); err == nil {
		t.Fatalf("unsigned address accepted: %s", got)
	}
}

// A resolver's definite answer must survive a later resolver running out this
// name's deadline: the AD-clear hint is what tells the operator what to fix.
func TestResolveRelayAddrKeepsAnEarlierAnswerOverALaterTimeout(t *testing.T) {
	unsigned, _ := startFakeDRIADResolverAD(t, false, "relay.example. 60 IN A 192.0.2.44")
	silent, err := net.ListenPacket("udp", "127.0.0.1:0") // reads nothing, answers nothing
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	rec := &AMTRelayRecord{RelayType: 3, RelayAddr: "relay.example."}
	cfg := DRIADConfig{DNSServers: []string{unsigned, silent.LocalAddr().String()}, Timeout: 300 * time.Millisecond}
	_, err = resolveRecord(context.Background(), rec, cfg)
	if err == nil || !strings.Contains(err.Error(), "not DNSSEC-authenticated") {
		t.Fatalf("err = %v, want the first resolver's AD-clear answer", err)
	}
}

// Both families go out together: the A answer here waits for the AAAA query,
// which a lookup that asks for one family at a time never sends.
func TestLookupAddrsADAsksBothFamiliesAtOnce(t *testing.T) {
	a, _ := dns.NewRR("relay.example. 60 IN A 192.0.2.44")
	aaaa, _ := dns.NewRR("relay.example. 60 IN AAAA 2001:db8::44")
	sawAAAA := make(chan struct{})
	var once sync.Once
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.AuthenticatedData = true
		switch req.Question[0].Qtype {
		case dns.TypeAAAA:
			once.Do(func() { close(sawAAAA) })
			resp.Answer = []dns.RR{aaaa}
		case dns.TypeA:
			select {
			case <-sawAAAA:
				resp.Answer = []dns.RR{a}
			case <-time.After(time.Second):
				resp.Rcode = dns.RcodeServerFailure
			}
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := lookupAddrsAD(ctx, driadResolver{}, pc.LocalAddr().String(), "relay.example.", true)
	if err != nil || len(ips) != 2 || !ips[0].Equal(net.ParseIP("192.0.2.44")) || !ips[1].Equal(net.ParseIP("2001:db8::44")) {
		t.Fatalf("lookupAddrsAD = %v, %v; want [192.0.2.44 2001:db8::44]", ips, err)
	}
}

func TestLookupAddrsADUnauthenticatedAAAA(t *testing.T) {
	a, _ := dns.NewRR("relay.example. 60 IN A 192.0.2.44")
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.AuthenticatedData = req.Question[0].Qtype == dns.TypeA // AAAA unsigned
		if req.Question[0].Qtype == dns.TypeA {
			resp.Answer = []dns.RR{a}
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	addr := pc.LocalAddr().String()
	if ips, err := lookupAddrsAD(context.Background(), driadResolver{}, addr, "relay.example.", true); err == nil {
		t.Fatalf("unauthenticated AAAA accepted: %v", ips)
	}
	if ips, err := lookupAddrsAD(context.Background(), driadResolver{}, addr, "relay.example.", false); err != nil || len(ips) != 1 {
		t.Fatalf("opt-in: ips=%v err=%v", ips, err)
	}
}

// A truncated UDP answer (DO makes them larger) must be retried over TCP on the
// same server, and the AD bit read from the TCP response.
func TestQueryAMTRelayRecordsRetriesTruncatedOverTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Skipf("same-port UDP unavailable: %v", err)
	}
	rr, err := dns.NewRR("1.95.25.69.in-addr.arpa. 300 IN AMTRELAY 10 0 1 192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	var tcpHits atomic.Int32
	handler := func(truncate bool) dns.Handler {
		return dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(req)
			if truncate {
				resp.Truncated = true
			} else {
				tcpHits.Inc()
				resp.AuthenticatedData = true
				resp.Answer = []dns.RR{rr}
			}
			_ = w.WriteMsg(resp)
		})
	}
	udp := &dns.Server{PacketConn: pc, Handler: handler(true)}
	tcp := &dns.Server{Listener: ln, Handler: handler(false)}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	t.Cleanup(func() { _ = udp.Shutdown(); _ = tcp.Shutdown() })

	records, err := queryRecords(context.Background(), "1.95.25.69.in-addr.arpa.", DRIADConfig{
		DNSServers: []string{ln.Addr().String()},
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("queryAMTRelayRecords() error = %v", err)
	}
	if len(records) != 1 || tcpHits.Load() != 1 {
		t.Fatalf("records=%+v tcpHits=%d, want one record via one TCP query", records, tcpHits.Load())
	}
}
