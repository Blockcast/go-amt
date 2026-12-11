package amt

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const dohTestQuery = "1.95.25.69.in-addr.arpa." // BuildDRIADQuery(driadTestSource)

type dohRequest struct {
	protoMajor  int
	method      string
	contentType string
	accept      string
	query       *dns.Msg
}

// fakeDoH is an RFC 8484 resolver on an httptest TLS server that offers HTTP/2.
type fakeDoH struct {
	conns atomic.Int32 // connections accepted
	url   string
	mu    sync.Mutex
	reqs  []dohRequest
}

func (f *fakeDoH) requests() []dohRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

// startFakeDoH records each query and hands it to respond. It also makes DoH
// transports built for the rest of the test trust the server: only the root
// pool is swapped, so redirects, HTTP/2 and verification stay production's.
func startFakeDoH(t *testing.T, respond func(http.ResponseWriter, *dns.Msg)) *fakeDoH {
	t.Helper()
	f := &fakeDoH{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		query := new(dns.Msg)
		if query.Unpack(body) != nil || len(query.Question) != 1 {
			query = nil
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, dohRequest{r.ProtoMajor, r.Method, r.Header.Get("Content-Type"), r.Header.Get("Accept"), query})
		f.mu.Unlock()
		if query == nil {
			http.Error(w, "not a DNS query", http.StatusBadRequest)
			return
		}
		respond(w, query)
	}))
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			f.conns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	old := dohRoots
	dohRoots = pool
	t.Cleanup(func() { dohRoots = old })

	f.url = srv.URL + "/dns-query"
	return f
}

// dohAnswer answers with the rrs whose type was asked for, AD set, after edit.
func dohAnswer(t *testing.T, edit func(*dns.Msg), rrs ...string) func(http.ResponseWriter, *dns.Msg) {
	t.Helper()
	var records []dns.RR
	for _, text := range rrs {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("NewRR(%q): %v", text, err)
		}
		records = append(records, rr)
	}
	return func(w http.ResponseWriter, query *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(query)
		resp.AuthenticatedData = true
		for _, rr := range records {
			if rr.Header().Rrtype == query.Question[0].Qtype {
				resp.Answer = append(resp.Answer, rr)
			}
		}
		if edit != nil {
			edit(resp)
		}
		wire, err := resp.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", dohMediaType)
		_, _ = w.Write(wire)
	}
}

func dohBody(contentType string, body []byte) func(http.ResponseWriter, *dns.Msg) {
	return func(w http.ResponseWriter, _ *dns.Msg) {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(body)
	}
}

func dohStatus(code int) func(http.ResponseWriter, *dns.Msg) {
	return func(w http.ResponseWriter, _ *dns.Msg) { http.Error(w, "unavailable", code) }
}

// ManagedConn hands its DoHServers to the relay manager's discovery; dropped,
// DRIAD would go to the built-in public resolvers instead.
func TestManagedConnSendsDRIADToItsDoHServers(t *testing.T) {
	doh := startFakeDoH(t, dohAnswer(t, func(m *dns.Msg) { m.Rcode = dns.RcodeNameError }))
	src := netip.MustParseAddr("192.0.2.201") // its own registry key, opened by no other test
	want, err := BuildDRIADQuery(src)
	if err != nil {
		t.Fatal(err)
	}
	mc := &ManagedConn{
		SrcAddr:     src,
		GroupAddr:   netip.MustParseAddr("232.1.2.201"),
		GroupPort:   8000,
		EnableDRIAD: true,
		DoHServers:  []string{doh.url},
	}
	t.Cleanup(func() { _ = mc.Close() })
	if err := mc.Open(); err == nil {
		t.Fatal("Open succeeded although the only resolver answered NXDOMAIN")
	}
	reqs := doh.requests()
	if len(reqs) == 0 || reqs[0].query == nil || reqs[0].query.Question[0].Name != want {
		t.Fatalf("DRIAD did not query ManagedConn.DoHServers for %s: %d requests", want, len(reqs))
	}
}

func TestDiscoverRelaysOverDoH(t *testing.T) {
	doh := startFakeDoH(t, dohAnswer(t, nil, dohTestQuery+" 300 IN AMTRELAY 10 0 1 192.0.2.10"))

	relays, err := DiscoverRelays(context.Background(), DRIADConfig{
		SourceAddr: driadTestSource,
		DoHServers: []string{doh.url},
		Timeout:    2 * time.Second,
	})
	if err != nil || len(relays) != 1 || relays[0].IP.String() != "192.0.2.10" {
		t.Fatalf("DiscoverRelays = %v, %v; want [192.0.2.10]", relays, err)
	}

	reqs := doh.requests()
	if len(reqs) != 1 {
		t.Fatalf("resolver saw %d requests, want 1", len(reqs))
	}
	r := reqs[0]
	if r.method != http.MethodPost || r.contentType != dohMediaType || r.accept != dohMediaType {
		t.Fatalf("request %s Content-Type=%q Accept=%q, want RFC 8484 POST of %s", r.method, r.contentType, r.accept, dohMediaType)
	}
	if r.protoMajor != 2 {
		t.Fatalf("request used HTTP/%d although the server offers HTTP/2", r.protoMajor)
	}
	q := r.query
	if q.Id != 0 || !q.RecursionDesired || q.Question[0].Qtype != DNSTypeAMTRELAY || q.Question[0].Name != dohTestQuery {
		t.Fatalf("query id=%d rd=%v question=%v, want id 0, RD, AMTRELAY %s", q.Id, q.RecursionDesired, q.Question[0], dohTestQuery)
	}
	if opt := q.IsEdns0(); opt == nil || !opt.Do() {
		t.Fatal("query did not carry EDNS0 with the DO bit")
	}
}

// Each answer DRIAD cannot vouch for is rejected on its own, and when it comes
// first the next resolver in the list still answers.
func TestDoHRejectsUntrustedAnswersAndFailsOver(t *testing.T) {
	const rr = dohTestQuery + " 300 IN AMTRELAY 10 0 1 192.0.2.10"
	cases := []struct {
		name    string
		respond func(http.ResponseWriter, *dns.Msg)
		reason  string
	}{
		{"AD clear", dohAnswer(t, func(m *dns.Msg) { m.AuthenticatedData = false }, rr), "DNSSEC"},
		{"HTTP error", dohStatus(http.StatusServiceUnavailable), "503"},
		{"wrong content type", dohBody("application/dns-json", []byte(`{"Status":0}`)), "content type"},
		{"malformed body", dohBody(dohMediaType, []byte{0xde, 0xad}), "malformed"},
		{"oversized body", dohBody(dohMediaType, make([]byte, dns.MaxMsgSize+1)), "larger than a DNS message"},
		{"ID mismatch", dohAnswer(t, func(m *dns.Msg) { m.Id = 4242 }, rr), "does not match"},
		{"question mismatch", dohAnswer(t, func(m *dns.Msg) { m.Question[0].Name = "2.95.25.69.in-addr.arpa." }, rr), "does not match"},
		{"not a response", dohAnswer(t, func(m *dns.Msg) { m.Response = false }, rr), "does not match"},
		{"qtype mismatch", dohAnswer(t, func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeA }, rr), "does not match"},
		{"qclass mismatch", dohAnswer(t, func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS }, rr), "does not match"},
		{"two questions", dohAnswer(t, func(m *dns.Msg) { m.Question = append(m.Question, m.Question[0]) }, rr), "does not match"},
		{"no question", dohAnswer(t, func(m *dns.Msg) { m.Question = nil }, rr), "does not match"},
		{"truncated", dohAnswer(t, func(m *dns.Msg) { m.Truncated = true }, rr), "truncated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := startFakeDoH(t, tc.respond)
			good := startFakeDoH(t, dohAnswer(t, nil, dohTestQuery+" 300 IN AMTRELAY 10 0 1 192.0.2.20"))

			_, err := queryRecords(context.Background(), dohTestQuery, DRIADConfig{DoHServers: []string{bad.url}, Timeout: 2 * time.Second})
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("err = %v, want rejection naming %q", err, tc.reason)
			}

			recs, err := queryRecords(context.Background(), dohTestQuery, DRIADConfig{DoHServers: []string{bad.url, good.url}, Timeout: 2 * time.Second})
			if err != nil || len(recs) != 1 || recs[0].ResolvedAddr != netip.MustParseAddr("192.0.2.20") {
				t.Fatalf("records = %+v, %v; want the next resolver's 192.0.2.20", recs, err)
			}
			if n := len(bad.requests()); n != 2 {
				t.Fatalf("rejected resolver asked %d times, want once per lookup", n)
			}
		})
	}
}

// RFC 8484 §4.2.1: any 2xx status carries a DNS response, not only 200.
func TestDoHAcceptsAny2xx(t *testing.T) {
	answer := dohAnswer(t, nil, dohTestQuery+" 300 IN AMTRELAY 10 0 1 192.0.2.10")
	doh := startFakeDoH(t, func(w http.ResponseWriter, q *dns.Msg) {
		w.Header().Set("Content-Type", dohMediaType)
		w.WriteHeader(http.StatusNonAuthoritativeInfo)
		answer(w, q)
	})

	recs, err := queryRecords(context.Background(), dohTestQuery, DRIADConfig{DoHServers: []string{doh.url}, Timeout: 2 * time.Second})
	if err != nil || len(recs) != 1 || recs[0].ResolvedAddr != netip.MustParseAddr("192.0.2.10") {
		t.Fatalf("records = %+v, %v; want 192.0.2.10 from a 203 answer", recs, err)
	}
}

func TestDoHAllResolversFailingNamesEach(t *testing.T) {
	unsigned := startFakeDoH(t, dohAnswer(t, func(m *dns.Msg) { m.AuthenticatedData = false }, dohTestQuery+" 300 IN AMTRELAY 10 0 1 192.0.2.10"))
	busy := startFakeDoH(t, dohStatus(http.StatusServiceUnavailable))
	json := startFakeDoH(t, dohBody("application/dns-json", []byte(`{"Status":0}`)))

	_, err := DiscoverRelays(context.Background(), DRIADConfig{
		SourceAddr: driadTestSource,
		DoHServers: []string{unsigned.url, busy.url, json.url},
		Timeout:    2 * time.Second,
	})
	if err == nil {
		t.Fatal("DiscoverRelays succeeded with every resolver failing")
	}
	for _, want := range []string{dohHostOf(t, unsigned.url), "DNSSEC", dohHostOf(t, busy.url), "503", dohHostOf(t, json.url), "content type"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not name %q", err, want)
		}
	}
}

// A DoH URL may carry credentials or a token: errors name the resolver by scheme and host only.
func TestDoHErrorsDoNotPrintPassword(t *testing.T) {
	const password = "hunter2"
	withUser := func(u, pw string) string { return strings.Replace(u, "https://", "https://driad:"+pw+"@", 1) }
	busy := startFakeDoH(t, dohStatus(http.StatusServiceUnavailable))
	relayByName := dohAnswer(t, nil, dohTestQuery+" 300 IN AMTRELAY 10 0 3 relay.example.")
	nameDown := startFakeDoH(t, func(w http.ResponseWriter, q *dns.Msg) {
		if q.Question[0].Qtype == DNSTypeAMTRELAY {
			relayByName(w, q)
			return
		}
		http.Error(w, "unavailable", http.StatusServiceUnavailable) // the relay-name lookup fails
	})
	const dead = "https://127.0.0.1:1/dns-query"
	const rr = dohTestQuery + " 300 IN AMTRELAY 10 0 1 192.0.2.10"
	unsigned := startFakeDoH(t, dohAnswer(t, func(m *dns.Msg) { m.AuthenticatedData = false }, rr))
	servfail := startFakeDoH(t, dohAnswer(t, func(m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }, rr))
	noAddrs := startFakeDoH(t, relayByName) // A/AAAA for relay.example. get an authenticated answer with no address

	cases := []struct {
		name    string
		servers []string
		named   string // the error still names the resolver
	}{
		{"AMTRELAY query", []string{withUser(dead, password), withUser(busy.url, password)}, dohHostOf(t, busy.url)},
		{"relay name lookup", []string{withUser(nameDown.url, password)}, dohHostOf(t, nameDown.url)},
		{"AD clear", []string{withUser(unsigned.url, password)}, dohHostOf(t, unsigned.url)},
		{"SERVFAIL", []string{withUser(servfail.url, password)}, dohHostOf(t, servfail.url)},
		{"relay name without addresses", []string{withUser(noAddrs.url, password)}, dohHostOf(t, noAddrs.url)},
		{"token as username", []string{"https://" + password + "@127.0.0.1:1/dns-query"}, "https://127.0.0.1:1"},
		{"token in path", []string{"https://127.0.0.1:1/" + password}, "https://127.0.0.1:1"},
		{"token in query", []string{"https://127.0.0.1:1/dns-query?token=" + password}, "https://127.0.0.1:1"},
		{"cleartext URL", []string{"http://driad:" + password + "@doh.example/dns-query"}, "DoHServers[0] (http://doh.example)"},
		{"URI template", []string{"https://driad:" + password + "@doh.example/dns-query{?ct}"}, "DoHServers[0] (https://doh.example)"},
		{"unparseable URL", []string{"https://driad:" + password + "@doh example/dns-query"}, "DoHServers[0]"},
		// An unescaped '/' in a token makes url.Parse take its first part as the host.
		{"slash in userinfo", []string{"https://AbCdEfGh/" + password + "@doh.example/dns-query"}, "DoHServers[0]"},
		{"@ inside the password", []string{"https://driad:hun@" + password + "/x@doh.example/dns-query"}, "DoHServers[0]"},
		// No authority parsed: the credentials land in Opaque or Path, which Redacted leaves alone.
		{"no authority, opaque", []string{"https:driad:" + password + "@doh.example/dns-query"}, "DoHServers[0]"},
		{"no authority, one slash", []string{"https:/driad:" + password + "@doh.example/dns-query"}, "DoHServers[0]"},
		{"no authority, three slashes", []string{"https:///driad:" + password + "@doh.example/dns-query"}, "DoHServers[0]"},
		{"no authority, missing colon", []string{"https//driad:" + password + "@doh.example/dns-query"}, "DoHServers[0]"},
		{"no authority, no scheme", []string{"driad:" + password + "@doh.example/dns-query"}, "DoHServers[0]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DiscoverRelays(context.Background(), DRIADConfig{SourceAddr: driadTestSource, DoHServers: tc.servers, Timeout: 2 * time.Second})
			if err == nil || strings.Contains(err.Error(), password) || !strings.Contains(err.Error(), tc.named) {
				t.Fatalf("err = %v; want a failure that names %q and not the password", err, tc.named)
			}
		})
	}

	// A DoH URL put in DNSServers by mistake is refused by index, never dialed or printed as a host name.
	_, err := DiscoverRelays(context.Background(), DRIADConfig{SourceAddr: driadTestSource, DNSServers: []string{withUser(dead, password)}, Timeout: 2 * time.Second})
	if err == nil || strings.Contains(err.Error(), password) || !strings.Contains(err.Error(), "DNSServers[0]") {
		t.Fatalf("DNSServers: err = %v; want a failure that names DNSServers[0] and not the password", err)
	}
}

func TestDoHDoesNotFollowRedirects(t *testing.T) {
	target := startFakeDoH(t, dohAnswer(t, nil, dohTestQuery+" 300 IN AMTRELAY 10 0 1 192.0.2.10"))
	redirector := startFakeDoH(t, func(w http.ResponseWriter, _ *dns.Msg) {
		w.Header().Set("Location", target.url)
		w.WriteHeader(http.StatusTemporaryRedirect) // 307 would replay the POST
	})

	_, err := queryRecords(context.Background(), dohTestQuery, DRIADConfig{DoHServers: []string{redirector.url}, Timeout: 2 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("err = %v, want the redirect reported as a failure", err)
	}
	if n := len(target.requests()); n != 0 {
		t.Fatalf("redirect target asked %d times, want 0", n)
	}
}

func TestDiscoverRelaysResolvesRelayNameOverDoH(t *testing.T) {
	doh := startFakeDoH(t, dohAnswer(t, nil,
		dohTestQuery+" 300 IN AMTRELAY 10 0 3 relay.example.",
		"relay.example. 60 IN A 192.0.2.44",
		"relay.example. 60 IN AAAA 2001:db8::44",
	))

	relays, err := DiscoverRelays(context.Background(), DRIADConfig{
		SourceAddr: driadTestSource,
		DoHServers: []string{doh.url},
		Timeout:    2 * time.Second,
	})
	if err != nil || len(relays) != 1 || relays[0].IP.String() != "192.0.2.44" {
		t.Fatalf("DiscoverRelays = %v, %v; want [192.0.2.44]", relays, err)
	}
	var asked []uint16
	for _, r := range doh.requests() {
		asked = append(asked, r.query.Question[0].Qtype)
	}
	if len(asked) > 1 {
		slices.Sort(asked[1:]) // A and AAAA go out together, in either order
	}
	if want := []uint16{DNSTypeAMTRELAY, dns.TypeA, dns.TypeAAAA}; !slices.Equal(asked, want) {
		t.Fatalf("DoH resolver asked %v, want %v: the relay name must resolve over DoH too", asked, want)
	}
}

// A relay name's A and AAAA share one HTTP/2 connection and are in flight
// together: the A answer waits for the AAAA request.
func TestDoHAsksBothFamiliesOnOneConnection(t *testing.T) {
	answer := dohAnswer(t, nil, "relay.example. 60 IN A 192.0.2.44", "relay.example. 60 IN AAAA 2001:db8::44")
	sawAAAA := make(chan struct{})
	var once sync.Once
	doh := startFakeDoH(t, func(w http.ResponseWriter, q *dns.Msg) {
		if q.Question[0].Qtype == dns.TypeAAAA {
			once.Do(func() { close(sawAAAA) })
		} else {
			select {
			case <-sawAAAA:
			case <-time.After(time.Second):
				http.Error(w, "the AAAA query never came", http.StatusServiceUnavailable)
				return
			}
		}
		answer(w, q)
	})
	r, err := newDRIADResolver(DRIADConfig{DoHServers: []string{doh.url}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ips, err := lookupAddrsAD(ctx, r, doh.url, "relay.example.", true); err != nil || len(ips) != 2 {
		t.Fatalf("lookupAddrsAD = %v, %v; want both addresses", ips, err)
	}
	if n := doh.conns.Load(); n != 1 {
		t.Fatalf("resolver saw %d connections, want 1: each family dialed its own", n)
	}
}

func TestDiscoverRelaysResolvesIPv6OnlyRelayNameOverDoH(t *testing.T) {
	doh := startFakeDoH(t, dohAnswer(t, nil,
		dohTestQuery+" 300 IN AMTRELAY 10 0 3 relay6.example.",
		"relay6.example. 60 IN AAAA 2001:db8::46",
	))

	relays, err := DiscoverRelays(context.Background(), DRIADConfig{
		SourceAddr: driadTestSource,
		DoHServers: []string{doh.url},
		Timeout:    2 * time.Second,
	})
	if err != nil || len(relays) != 1 || relays[0].IP.String() != "2001:db8::46" {
		t.Fatalf("DiscoverRelays = %v, %v; want [2001:db8::46]", relays, err)
	}
}

func TestDoHFailoverStaysInsideTimeout(t *testing.T) {
	release := make(chan struct{})
	hang := func(http.ResponseWriter, *dns.Msg) { <-release }
	var servers []*fakeDoH
	var urls []string
	for range 3 {
		s := startFakeDoH(t, hang)
		servers = append(servers, s)
		urls = append(urls, s.url)
	}
	t.Cleanup(func() { close(release) }) // runs before the servers' Close

	const timeout = 1500 * time.Millisecond
	start := time.Now()
	_, err := queryRecords(context.Background(), dohTestQuery, DRIADConfig{DoHServers: urls, Timeout: timeout})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("query succeeded against resolvers that never answer")
	}
	if elapsed > timeout+500*time.Millisecond {
		t.Fatalf("query took %s, want about its %s budget", elapsed, timeout)
	}
	for i, s := range servers {
		if n := len(s.requests()); n != 1 {
			t.Fatalf("resolver %d asked %d times, want 1: every resolver gets a turn inside the budget", i, n)
		}
	}
}

func TestDoHVerifiesCertificates(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request reached a server whose certificate is not trusted")
	}))
	t.Cleanup(srv.Close)

	// dohRoots is production's here: the system roots do not include httptest's.
	_, err := queryRecords(context.Background(), dohTestQuery, DRIADConfig{DoHServers: []string{srv.URL + "/dns-query"}, Timeout: 2 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err = %v, want a certificate verification failure", err)
	}
}

// A RelayManagerConfig field that does not reach DiscoverRelays is accepted
// and ignored; this fails if DoHServers is not forwarded.
func TestRelayManagerOpenDiscoversOverDoH(t *testing.T) {
	doh := startFakeDoH(t, dohAnswer(t, nil, dohTestQuery+" 300 IN AMTRELAY 10 0 1 192.0.2.10"))
	// Were the field dropped, discovery would fall back to the built-in list;
	// keep that failure local instead of querying the public resolvers.
	oldDefaults := defaultDoHServers
	defaultDoHServers = []string{"https://127.0.0.1:1/dns-query"}
	t.Cleanup(func() { defaultDoHServers = oldDefaults })

	cfg := DefaultRelayManagerConfigWithDRIAD(driadTestSource)
	cfg.DoHServers = []string{doh.url}
	var tried []string
	cfg.TransportFactory = func(tc TransportConfig) (Transport, error) {
		tried = append(tried, tc.RelayAddr.IP.String())
		return nil, fmt.Errorf("simulated unreachable relay %s", tc.RelayAddr.IP)
	}
	rm := NewRelayManager(cfg)
	t.Cleanup(func() { _ = rm.Close() })

	_ = rm.Open(context.Background()) // the relay is unreachable; where it came from is the point
	if want := []string{"192.0.2.10"}; !slices.Equal(tried, want) {
		t.Fatalf("relays tried = %v, want %v from the DoH answer", tried, want)
	}
}

// dohHostOf is how a DRIAD error names the resolver at rawURL.
func dohHostOf(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Scheme + "://" + u.Host
}

// A resolver that accepts TCP and never answers the ClientHello must not keep a
// socket once DRIAD's budget is spent: net/http lets the dial outlive the
// request, so only the transport's own handshake bound closes it.
func TestDoHTarpitConnectionIsClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c) // swallow the ClientHello; returns once the client hangs up
		close(closed)
	}()
	oldTimeout := dohDialTimeout
	dohDialTimeout = 200 * time.Millisecond
	t.Cleanup(func() { dohDialTimeout = oldTimeout })
	transport := newDoHTransport(nil)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	msg := new(dns.Msg)
	msg.SetQuestion(dohTestQuery, DNSTypeAMTRELAY)
	if _, err := exchangeDoH(ctx, transport, msg, "https://"+ln.Addr().String()+"/dns-query"); err == nil {
		t.Fatal("the tarpit answered")
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the client still holds the tarpit connection 5s after a 200ms handshake bound")
	}
}

// A status error prints the code only: the reason phrase is the resolver's own
// text and could carry terminal escapes into a log.
func TestDoHStatusErrorPrintsCodeOnly(t *testing.T) {
	busy := startFakeDoH(t, dohStatus(http.StatusServiceUnavailable))
	_, err := queryRecords(context.Background(), dohTestQuery, DRIADConfig{DoHServers: []string{busy.url}, Timeout: 2 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "DoH HTTP status 503") || strings.Contains(err.Error(), "Service Unavailable") {
		t.Fatalf("err = %v; want the status code without the reason phrase", err)
	}
}
