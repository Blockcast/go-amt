package amt

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	m "github.com/blockcast/go-amt/messages"
	"github.com/miekg/dns"
)

// DRIAD constants per RFC 8777
const (
	// AMTRELAY DNS record type (RFC 8777)
	DNSTypeAMTRELAY uint16 = 260

	// Default DNS timeout
	DefaultDNSDTimeout = 5 * time.Second

	// DRIAD domain suffix
	DRIADSuffix = "in-addr.arpa."
)

// DRIADConfig contains configuration for DRIAD discovery
type DRIADConfig struct {
	// SourceAddr is the multicast source address to discover relay for
	SourceAddr netip.Addr

	// DoHServers lists the DNS-over-HTTPS (RFC 8484) resolver URLs that DRIAD
	// queries, in order, moving to the next when one fails or answers without
	// the AD bit. An NXDOMAIN for the AMTRELAY query ends the search, with or
	// without the AD bit. Each must be an https URL of a resolver that validates
	// DNSSEC, because its AD bit is the only DNSSEC check DRIAD makes. An
	// RFC 8484 URI template is accepted when its only variable is a trailing
	// {?dns}. An unescaped '@' after the host is refused, because it is almost
	// always a password split by url.Parse; write a literal one as %40.
	// Empty means the built-in list: Cloudflare, Google, then Quad9.
	// The platform resolves their host names, so an Android build needs cgo,
	// as gomobile builds have: Go's own resolver cannot resolve names on
	// Android (golang/go#10714).
	// A cold DoH exchange costs about four round trips (resolver name, TCP,
	// TLS, request) and the first resolver gets half of Timeout, so on links
	// slower than about 600 ms RTT raise Timeout.
	// TLS is verified against the system roots, which on a device include any
	// user- or MDM-installed CA: such a CA, or an intercepting proxy it signs
	// for, can forge DRIAD answers. Errors name a resolver by scheme and host
	// only, so a token in its userinfo, path or query is never printed.
	DoHServers []string

	// DNSServers, when set, replaces DoH with plain DNS (UDP, then TCP when
	// truncated) to these host[:port] servers. Anyone on the path can forge a
	// plain DNS answer, AD bit included, so use it only for labs and tests or a
	// validating resolver on a protected path. Set DNSServers or DoHServers,
	// not both. DRIAD never sends its queries to the platform's resolvers
	// (resolv.conf, Android net.dns*) unless they are listed here: they often
	// do not validate DNSSEC. The platform still resolves the DoH servers' own
	// host names; TLS authenticates the server whatever address it returns.
	DNSServers []string

	// Timeout for DNS queries
	Timeout time.Duration

	// AllowUnauthenticated accepts AMTRELAY and relay-address answers that the
	// resolver did not DNSSEC-validate (AD bit clear). The zero value fails
	// closed: only answers with AD set are used.
	// shortcut: no local RRSIG validation; add one if non-validating resolvers must be supported.
	AllowUnauthenticated bool
}

// defaultDoHServers are public DoH resolvers that validate DNSSEC, tried in order.
var defaultDoHServers = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/dns-query",
	"https://dns.quad9.net/dns-query",
}

// DefaultDRIADConfig returns a config with sensible defaults
func DefaultDRIADConfig(sourceAddr netip.Addr) DRIADConfig {
	return DRIADConfig{
		SourceAddr: sourceAddr,
		DNSServers: nil, // DoH to the built-in validating resolvers
		Timeout:    DefaultDNSDTimeout,
	}
}

// AMTRelayRecord represents a parsed AMTRELAY DNS record (RFC 8777)
type AMTRelayRecord struct {
	// Precedence indicates priority (lower = higher priority)
	Precedence uint8

	// DFlag indicates if the relay supports DRIAD discovery itself
	DFlag bool

	// RelayType indicates the type of relay address
	// 0 = reserved, 1 = IPv4, 2 = IPv6, 3 = domain name
	RelayType uint8

	// RelayAddr is the relay address (IP or domain name)
	RelayAddr string

	// ResolvedAddr is the resolved IP address (if RelayType is domain name)
	ResolvedAddr netip.Addr
}

// DiscoverRelay performs DRIAD discovery for the given source address
// Returns the discovered relay address and port
func DiscoverRelay(ctx context.Context, config DRIADConfig) (*net.UDPAddr, error) {
	relays, err := DiscoverRelays(ctx, config)
	if err != nil {
		return nil, err
	}
	return relays[0], nil
}

// DiscoverRelays performs DRIAD discovery and returns every relay the source
// advertises, in the order a gateway should try them (see OrderRelays).
// DiscoverRelay returns only the first, which leaves a gateway with no answer
// when that relay is down even though the source listed others; a caller that
// walks the whole slice gets precedence-respecting failover.
//
// That failover is connect-time only. RelayManager.Open walks these candidates
// until one completes a handshake; once a tunnel is up, a relay that dies
// mid-session is retried by reconnectWithBackoff against the same address
// rather than falling through to the next candidate. A caller that needs the
// steady state to move relays has to re-run discovery itself.
func DiscoverRelays(ctx context.Context, config DRIADConfig) ([]*net.UDPAddr, error) {
	if !config.SourceAddr.IsValid() {
		return nil, fmt.Errorf("invalid source address")
	}
	// Build DRIAD query name
	queryName, err := BuildDRIADQuery(config.SourceAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to build DRIAD query: %w", err)
	}

	// One resolver for both halves of DRIAD, so the relay-name lookups reuse
	// the AMTRELAY query's DoH connection.
	resolver, err := newDRIADResolver(config)
	if err != nil {
		return nil, fmt.Errorf("DRIAD DNS query failed: %w", err)
	}
	defer resolver.close()

	// Perform DNS query
	records, err := queryAMTRelayRecords(ctx, queryName, config, resolver)
	if err != nil {
		return nil, fmt.Errorf("DRIAD DNS query failed: %w", err)
	}

	if len(records) == 0 {
		return nil, fmt.Errorf("no AMTRELAY records found for %s", config.SourceAddr)
	}

	// Lowest precedence first, chosen at random among equal precedence.
	ordered := OrderRelays(records, rand.Shuffle)

	relays := make([]*net.UDPAddr, 0, len(ordered))
	var resolveErr error
	for i := range ordered {
		// A name that does not resolve disqualifies that relay, not the rest of
		// the RRset.
		relayAddr, err := resolveRelayAddr(ctx, &ordered[i], config, resolver)
		if err != nil {
			if resolveErr == nil {
				resolveErr = err
			}
			continue
		}
		relays = append(relays, &net.UDPAddr{
			IP:   relayAddr.AsSlice(),
			Port: m.DefaultPort,
		})
	}
	if len(relays) == 0 {
		return nil, fmt.Errorf("failed to resolve relay address: %w", resolveErr)
	}

	return relays, nil
}

// OrderRelays returns the records in the order a gateway should try them:
// lowest precedence first, with the order randomized within each precedence.
// RFC 8777 §3.1.2 has a gateway choose non-deterministically among
// equal-precedence relays so that DNS configurations listing several relays
// can spread load. Taking the first relay in wire order instead sends every
// gateway behind one resolver cache to the same relay. Walking the result in
// order also gives precedence-respecting failover. shuffle has the signature
// of rand.Shuffle. records is not modified.
func OrderRelays(records []AMTRelayRecord, shuffle func(n int, swap func(i, j int))) []AMTRelayRecord {
	ordered := slices.Clone(records)
	shuffle(len(ordered), func(i, j int) { ordered[i], ordered[j] = ordered[j], ordered[i] })
	slices.SortStableFunc(ordered, func(a, b AMTRelayRecord) int { return cmp.Compare(a.Precedence, b.Precedence) })
	return ordered
}

// BuildDRIADQuery builds the DNS query name for DRIAD discovery (RFC 8777)
// For IPv4 source 192.0.2.1, returns: 1.2.0.192.in-addr.arpa.
// For IPv6 source, returns: nibble-reversed format in ip6.arpa.
func BuildDRIADQuery(sourceAddr netip.Addr) (string, error) {
	if !sourceAddr.IsValid() {
		return "", fmt.Errorf("invalid source address")
	}

	if sourceAddr.Is4() {
		// IPv4: reverse octets
		ip4 := sourceAddr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.",
			ip4[3], ip4[2], ip4[1], ip4[0]), nil
	}

	// IPv6: reverse nibbles
	ip6 := sourceAddr.As16()
	var parts []string
	for i := 15; i >= 0; i-- {
		parts = append(parts, fmt.Sprintf("%x", ip6[i]&0x0f))
		parts = append(parts, fmt.Sprintf("%x", ip6[i]>>4))
	}
	return strings.Join(parts, ".") + ".ip6.arpa.", nil
}

// queryAMTRelayRecords queries DNS for AMTRELAY records
func queryAMTRelayRecords(ctx context.Context, queryName string, config DRIADConfig, resolver driadResolver) ([]AMTRelayRecord, error) {
	queryTimeout := config.Timeout
	if queryTimeout <= 0 {
		queryTimeout = DefaultDNSDTimeout
	}
	c := new(dns.Client)
	c.Timeout = queryTimeout

	msg := new(dns.Msg)
	msg.SetQuestion(queryName, DNSTypeAMTRELAY)
	msg.RecursionDesired = true
	// An AMTRELAY RRset listing several relays, or one relay by name, outgrows
	// the 512-byte DNS floor quickly. Without EDNS0 the answer comes back
	// truncated and the records we would have load balanced across are the ones
	// that get dropped.
	msg.SetEdns0(dns.DefaultMsgSize, true) // DO: ask the resolver to validate

	// Try every resolver in order so one dead or non-validating candidate does
	// not turn a valid AMTRELAY RRset into an HTTP-only playback session.
	// Keep the complete candidate loop bounded. RelayManager.Open calls
	// discovery while holding its manager lock, so retrying each dead resolver
	// for the full timeout would multiply startup stalls by the candidate count.
	queryCtx, queryCancel := context.WithTimeout(ctx, queryTimeout)
	defer queryCancel()
	deadline, _ := queryCtx.Deadline()
	var errs []error
	for i, dnsServer := range resolver.servers {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		attemptBudget := dnsAttemptBudget(remaining, i, len(resolver.servers))
		attemptCtx, attemptCancel := context.WithTimeout(queryCtx, attemptBudget)
		resp, err := resolver.exchange(attemptCtx, c, msg, dnsServer)
		attemptCancel()
		name := resolver.name(dnsServer)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		if resp == nil {
			errs = append(errs, fmt.Errorf("%s: DNS query returned nil response", name))
			continue
		}
		if resp.Rcode != dns.RcodeSuccess {
			rcodeErr := fmt.Errorf("%s: DNS query failed with rcode: %s", name, dns.RcodeToString[resp.Rcode])
			if resp.Rcode == dns.RcodeNameError {
				// NXDOMAIN is the same answer from every resolver; trying
				// more candidates can only replace it with a timeout.
				return nil, rcodeErr
			}
			errs = append(errs, rcodeErr)
			continue
		}

		if !config.AllowUnauthenticated && !resp.AuthenticatedData {
			errs = append(errs, fmt.Errorf("%s: AMTRELAY answer is not DNSSEC-authenticated (AD bit clear; set DRIADConfig.AllowUnauthenticated / RelayManagerConfig.DRIADAllowUnauthenticated to accept unsigned zones)", name))
			continue
		}

		// Parse AMTRELAY records from answer section.
		var records []AMTRelayRecord
		for _, rr := range resp.Answer {
			record, ok := parseAMTRelayRR(rr)
			if ok {
				records = append(records, record)
			}
		}
		return records, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Report every resolver's failure, so a definite answer (SERVFAIL, AD
	// clear) is not masked by a later timeout.
	if len(errs) == 0 {
		return nil, fmt.Errorf("DNS query failed")
	}
	return nil, errors.Join(errs...)
}

// exchangeAbortable returns as soon as ctx is done. ExchangeContext only
// applies the context deadline, so a cancelled parent would otherwise wait out
// the read timeout while RelayManager.Open holds its lock.
func exchangeAbortable(ctx context.Context, c *dns.Client, msg *dns.Msg, server string) (*dns.Msg, error) {
	type result struct {
		resp *dns.Msg
		err  error
	}
	ch := make(chan result, 1) // buffered: the abandoned goroutine must not leak on send
	go func() {
		resp, _, err := c.ExchangeContext(ctx, msg.Copy(), server)
		if err == nil && resp != nil && resp.Truncated {
			// DO makes answers larger; retry over TCP like net.Resolver does.
			tc := *c
			tc.Net = "tcp"
			resp, _, err = tc.ExchangeContext(ctx, msg.Copy(), server)
		}
		ch <- result{resp, err}
	}()
	select {
	case r := <-ch:
		return r.resp, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// driadResolver is where every DRIAD query goes: DoH URLs, or plain DNS
// host:port servers when DRIADConfig.DNSServers overrides DoH.
type driadResolver struct {
	servers []string
	doh     bool
	// transport carries this resolver's DoH requests and nobody else's, so a
	// request that gives up and closes its connection cannot kill another
	// discovery's request on it. close releases it.
	transport *http.Transport
}

func newDRIADResolver(config DRIADConfig) (driadResolver, error) {
	for i, server := range config.DNSServers {
		if strings.ContainsAny(server, "/@") {
			// A URL here would be dialed, and printed, as a host name.
			return driadResolver{}, fmt.Errorf("DRIAD DNSServers[%d] is not a host[:port]; put a DoH URL in DoHServers", i)
		}
	}
	plain := normalizeDNSServers(config.DNSServers)
	var doh []string
	for i, server := range config.DoHServers {
		if server = strings.TrimSpace(server); server == "" {
			continue
		}
		// RFC 8484 §4.1: a POST expands the URI template with no variables.
		server = strings.TrimSuffix(server, "{?dns}")
		u, err := url.Parse(server)
		switch {
		case err != nil || u.Host == "":
			// Named by index: without a parsed authority any credentials sit in
			// Opaque or Path (https:user:pw@host), where Redacted cannot see them.
			return driadResolver{}, fmt.Errorf("DRIAD DoHServers[%d] is not an https URL", i)
		case strings.Contains(u.EscapedPath()+u.RawQuery+u.EscapedFragment(), "@"):
			// An '@' after the authority is almost always a credential that
			// url.Parse split at an unescaped '/', '?' or '#', making part of it
			// the host. Named by index, never printed or dialed.
			return driadResolver{}, fmt.Errorf("DRIAD DoHServers[%d] has an '@' outside its userinfo; percent-encode a literal '@' as %%40", i)
		case u.Scheme != "https":
			// Plain http would let the path forge the AD bit DRIAD trusts.
			return driadResolver{}, fmt.Errorf("DRIAD DoHServers[%d] (%s) is not an https URL", i, dohHost(u))
		case strings.ContainsAny(server, "{}"):
			return driadResolver{}, fmt.Errorf("DRIAD DoHServers[%d] (%s) has a URI template variable other than a trailing {?dns}", i, dohHost(u))
		}
		doh = append(doh, server)
	}
	switch {
	case len(plain) > 0 && len(doh) > 0:
		return driadResolver{}, fmt.Errorf("DRIAD: set DNSServers (plain DNS) or DoHServers, not both")
	case len(plain) > 0:
		return driadResolver{servers: plain}, nil
	case len(doh) == 0:
		doh = defaultDoHServers
	}
	return driadResolver{servers: doh, doh: true, transport: newDoHTransport(dohRoots)}, nil
}

// close releases the resolver's DoH transport. net/http finishes a DoH dial in
// the background after its request gives up, and a dial through a proxy (SOCKS
// greeting, HTTP CONNECT) has steps no timeout of ours covers. This cancels
// every dial the resolver abandoned and drops its idle connections, so nothing
// outlives the discovery.
func (r driadResolver) close() {
	if r.transport != nil {
		r.transport.CloseIdleConnections()
	}
}

// exchange sends msg to one resolver. c carries plain DNS; DoH ignores it.
func (r driadResolver) exchange(ctx context.Context, c *dns.Client, msg *dns.Msg, server string) (*dns.Msg, error) {
	if r.doh {
		return exchangeDoH(ctx, r.transport, msg, server)
	}
	return exchangeAbortable(ctx, c, msg, server)
}

// name is how errors print server: a DoH URL is cut to scheme://host, so a
// credential or token in its userinfo, path or query never reaches a log.
func (r driadResolver) name(server string) string {
	if u, err := url.Parse(server); r.doh && err == nil {
		return dohHost(u)
	}
	return server
}

func dohHost(u *url.URL) string { return u.Scheme + "://" + u.Host }

const dohMediaType = "application/dns-message"

// quotedError prints err quoted and cut to maxErrorText, so bytes the far end
// chose cannot reach a log raw or unbounded, while errors.Is and errors.As
// still see err.
type quotedError struct{ err error }

// maxErrorText bounds the far end's text in one error: a proxy's reason
// phrase can run to the 64 KiB header limit.
const maxErrorText = 512

func (e quotedError) Error() string {
	var hostErr x509.HostnameError
	if errors.As(e.err, &hostErr) {
		// Not its Error(): that lists every name in the certificate, which the
		// far end chooses, and before Go 1.25.5 builds the list in quadratic
		// time (CVE-2025-61729).
		text := "x509: certificate is not valid for " + hostErr.Host
		var opErr *net.OpError
		if errors.As(e.err, &opErr) && opErr.Op == "proxyconnect" {
			text = "proxyconnect: " + text // the proxy's certificate, not the resolver's
		}
		return strconv.QuoteToASCII(text)
	}
	return strconv.QuoteToASCII(cutText(e.err.Error()))
}

// cutText cuts text the far end chose to maxErrorText bytes.
func cutText(text string) string {
	if len(text) > maxErrorText {
		return text[:maxErrorText] + "..."
	}
	return text
}

func (e quotedError) Unwrap() error { return e.err }

// dohDialTimeout bounds each DoH TCP connect and TLS handshake on its own,
// because net/http lets a dial outlive the request that started it. A dial
// through a proxy has further steps this does not cover; DiscoverRelays
// releases those when it returns. A variable only so a test can shorten it.
var dohDialTimeout = 10 * time.Second

// dohProxy picks the proxy for a DoH request. A variable only so a test can
// set one: http.ProxyFromEnvironment reads the environment once per process.
var dohProxy = http.ProxyFromEnvironment

// dohRoots are the roots a DoH transport trusts; nil means the system roots.
// A variable only so a test can trust its own server.
var dohRoots *x509.CertPool

// newDoHTransport verifies certificates against roots (nil: the system roots)
// and speaks HTTP/2 when the server offers it.
func newDoHTransport(roots *x509.CertPool) *http.Transport {
	return &http.Transport{
		Proxy:                  dohProxy,
		DialContext:            (&net.Dialer{Timeout: dohDialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:    dohDialTimeout,
		TLSClientConfig:        &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2:      true,
		IdleConnTimeout:        90 * time.Second,
		MaxResponseHeaderBytes: 64 << 10, // a DoH answer needs a few headers, not net/http's 1 MiB default
		// One connection per resolver: HTTP/2 carries a relay name's A and AAAA
		// on it together. Without the cap each family dialed its own, and the
		// spare could land in the pool after close and live until the idle timeout.
		MaxConnsPerHost: 1,
	}
}

// exchangeDoH POSTs msg to a DNS-over-HTTPS URL (RFC 8484 §4.1). Any answer it
// cannot vouch for is an error, which sends the caller to the next resolver.
func exchangeDoH(ctx context.Context, transport *http.Transport, msg *dns.Msg, server string) (*dns.Msg, error) {
	query := msg.Copy()
	query.Id = 0 // RFC 8484 §4.1: HTTP pairs the answer with the query
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dohMediaType)
	req.Header.Set("Accept", dohMediaType)
	// A request that gives up closes its connection, which only this
	// discovery's requests use. A cancelled HTTP/2 stream is removed in another
	// goroutine, so the connection could otherwise stay pooled, stalled or
	// dead, for this discovery's next request to that resolver.
	var connMu sync.Mutex
	var conn net.Conn
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		connMu.Lock()
		conn = i.Conn
		connMu.Unlock()
	}}))
	fail := func(err error) error {
		isCtx := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		if isCtx || ctx.Err() != nil {
			connMu.Lock()
			if conn != nil {
				conn.Close()
			}
			connMu.Unlock()
		}
		if isCtx {
			return err // callers test context errors with errors.Is
		}
		// The far end chooses some of this text (a certificate's names, a
		// proxy's reason phrase, a header line): quote it.
		return quotedError{err}
	}
	client := &http.Client{
		Transport: transport,
		// The answer must come from the resolver the caller trusts, not from
		// wherever it points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		// *url.Error repeats the whole URL; the caller already names the resolver.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 { // RFC 8484 §4.2.1: any 2xx carries a DNS response
		return nil, fmt.Errorf("DoH HTTP status %d", resp.StatusCode) // not resp.Status: the resolver's own text
	}
	contentType := resp.Header.Get("Content-Type")
	if mediaType, _, err := mime.ParseMediaType(contentType); err != nil || mediaType != dohMediaType {
		return nil, fmt.Errorf("DoH content type %s, want %s", strconv.QuoteToASCII(cutText(contentType)), dohMediaType)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, fail(err)
	}
	if len(body) > dns.MaxMsgSize {
		return nil, fmt.Errorf("DoH answer is larger than a DNS message (%d bytes)", dns.MaxMsgSize)
	}
	answer := new(dns.Msg)
	if err := answer.Unpack(body); err != nil {
		return nil, fmt.Errorf("malformed DoH answer: %w", err)
	}
	q := query.Question[0]
	if answer.Id != query.Id || !answer.Response || len(answer.Question) != 1 ||
		!strings.EqualFold(answer.Question[0].Name, q.Name) ||
		answer.Question[0].Qtype != q.Qtype || answer.Question[0].Qclass != q.Qclass {
		return nil, fmt.Errorf("DoH answer does not match the query (ID or question)")
	}
	if answer.Truncated {
		// Plain DNS retries a truncated answer over TCP; DoH has no bigger
		// transport, so try the next resolver rather than use a partial RRset.
		return nil, fmt.Errorf("DoH answer is truncated")
	}
	return answer, nil
}

func dnsAttemptBudget(remaining time.Duration, index, total int) time.Duration {
	if total <= 1 || index >= total-1 {
		return remaining
	}
	if index == 0 {
		// Give the preferred candidate half of the remaining deadline. This
		// avoids abandoning a valid but slow cellular resolver while retaining
		// bounded failover for the candidates behind it.
		return remaining / 2
	}
	return remaining / time.Duration(total-index)
}

// parseAMTRelayRR parses an AMTRELAY resource record
// RDATA format (RFC 8777):
//   - Precedence: 1 byte
//   - D flag + Type: 1 byte (D flag in high bit, type in low 7 bits)
//   - Relay: variable (depends on type)
func parseAMTRelayRR(rr dns.RR) (AMTRelayRecord, bool) {
	// Check if it's an unknown RR type (since miekg/dns may not have AMTRELAY built-in)
	if rr.Header().Rrtype != DNSTypeAMTRELAY {
		return AMTRelayRecord{}, false
	}

	var record AMTRelayRecord

	// Try to get the raw RDATA
	// The miekg/dns library represents unknown types as RFC3597 format
	switch v := rr.(type) {
	case *dns.RFC3597:
		if len(v.Rdata) < 2 {
			return AMTRelayRecord{}, false
		}
		// Parse the hex-encoded RDATA
		rdata, err := parseRFC3597Rdata(v.Rdata)
		if err != nil || len(rdata) < 2 {
			return AMTRelayRecord{}, false
		}

		record.Precedence = rdata[0]
		record.DFlag = (rdata[1] & 0x80) != 0
		record.RelayType = rdata[1] & 0x7F

		switch record.RelayType {
		case 1: // IPv4
			if len(rdata) < 6 {
				return AMTRelayRecord{}, false
			}
			ip := netip.AddrFrom4([4]byte{rdata[2], rdata[3], rdata[4], rdata[5]})
			record.RelayAddr = ip.String()
			record.ResolvedAddr = ip

		case 2: // IPv6
			if len(rdata) < 18 {
				return AMTRelayRecord{}, false
			}
			var ip6 [16]byte
			copy(ip6[:], rdata[2:18])
			ip := netip.AddrFrom16(ip6)
			record.RelayAddr = ip.String()
			record.ResolvedAddr = ip

		case 3: // Domain name
			if len(rdata) < 3 {
				return AMTRelayRecord{}, false
			}
			// Parse DNS name from RDATA
			name, _, ok := parseDNSName(rdata[2:])
			if !ok {
				return AMTRelayRecord{}, false
			}
			record.RelayAddr = name

		default:
			return AMTRelayRecord{}, false
		}

		return record, true

	case *dns.AMTRELAY:
		// miekg/dns decodes TYPE260 natively (go.mod pins v1.1.70), so a live
		// answer arrives here rather than as *dns.RFC3597. Without this case
		// DiscoverRelay found no record in any real response.
		record.Precedence = v.Precedence
		record.DFlag = v.GatewayType&0x80 != 0
		record.RelayType = v.GatewayType & 0x7F
		switch record.RelayType {
		case dns.AMTRELAYIPv4, dns.AMTRELAYIPv6:
			ip, ok := netip.AddrFromSlice(v.GatewayAddr)
			if !ok {
				return AMTRelayRecord{}, false
			}
			if record.RelayType == dns.AMTRELAYIPv4 {
				ip = ip.Unmap()
			}
			record.RelayAddr = ip.String()
			record.ResolvedAddr = ip
		case dns.AMTRELAYHost:
			if v.GatewayHost == "" {
				return AMTRelayRecord{}, false
			}
			record.RelayAddr = dns.Fqdn(v.GatewayHost)
		default:
			return AMTRelayRecord{}, false
		}
		return record, true
	}

	return AMTRelayRecord{}, false
}

// parseRFC3597Rdata parses RFC 3597 hex-encoded RDATA
func parseRFC3597Rdata(s string) ([]byte, error) {
	// RFC 3597 format: \# <length> <hex>
	// miekg/dns stores just the hex part in Rdata
	s = strings.TrimSpace(s)
	if len(s) == 0 {
		return nil, nil
	}

	// Remove any whitespace
	s = strings.ReplaceAll(s, " ", "")

	// Convert hex to bytes
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("invalid hex length")
	}

	data := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		var b byte
		_, err := fmt.Sscanf(s[i:i+2], "%02x", &b)
		if err != nil {
			return nil, err
		}
		data[i/2] = b
	}

	return data, nil
}

// parseDNSName parses a DNS name from wire format
func parseDNSName(data []byte) (string, int, bool) {
	var parts []string
	offset := 0

	for offset < len(data) {
		length := int(data[offset])
		if length == 0 {
			offset++
			break
		}
		if length > 63 || offset+1+length > len(data) {
			return "", 0, false
		}
		parts = append(parts, string(data[offset+1:offset+1+length]))
		offset += 1 + length
	}

	return strings.Join(parts, ".") + ".", offset, true
}

// resolveRelayAddr resolves the relay address to an IP
func resolveRelayAddr(ctx context.Context, record *AMTRelayRecord, config DRIADConfig, resolver driadResolver) (netip.Addr, error) {
	if record.ResolvedAddr.IsValid() {
		return record.ResolvedAddr, nil
	}

	// Need to resolve domain name
	if record.RelayType != 3 {
		return netip.Addr{}, fmt.Errorf("unexpected relay type %d without resolved address", record.RelayType)
	}

	// Bound each lookup separately. DiscoverRelays resolves host-type records
	// serially, and RelayManager.Open passes the caller's ctx straight through
	// while holding rm.mu, so without this a source publishing several
	// host-type relays behind a black-holing resolver multiplies one stall by
	// the number of records. config.Timeout bounds the AMTRELAY query; this
	// gives each name the same budget.
	lookupTimeout := config.Timeout
	if lookupTimeout <= 0 {
		lookupTimeout = DefaultDNSDTimeout
	}
	if lookupTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, lookupTimeout)
		defer cancel()
	}

	// The same resolvers as the AMTRELAY query: the relay name must not be
	// resolved by anything less trusted than the answer that named it.
	ips, err := lookupRelayIP(ctx, record.RelayAddr, resolver, !config.AllowUnauthenticated)
	if err != nil {
		return netip.Addr{}, err
	}

	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("no IP addresses found for %s", record.RelayAddr)
	}

	// Prefer IPv4
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			return netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]}), nil
		}
	}

	// Fall back to IPv6
	if len(ips[0]) == 16 {
		var ip6 [16]byte
		copy(ip6[:], ips[0])
		return netip.AddrFrom16(ip6), nil
	}

	return netip.Addr{}, fmt.Errorf("failed to parse resolved IP")
}

// lookupRelayIP resolves a domain-valued AMTRELAY target through the same
// resolvers used for the AMTRELAY query. Each candidate gets a share of the
// caller's remaining deadline so one dead resolver cannot consume the whole
// discovery budget.
func lookupRelayIP(ctx context.Context, host string, resolver driadResolver, requireAD bool) ([]net.IP, error) {
	deadline, hasDeadline := ctx.Deadline()
	var errs []error
	for i, server := range resolver.servers {
		name := resolver.name(server)
		attemptCtx := ctx
		var cancel context.CancelFunc
		if hasDeadline {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				break
			}
			attemptCtx, cancel = context.WithTimeout(ctx, dnsAttemptBudget(remaining, i, len(resolver.servers)))
		}
		ips, err := lookupAddrsAD(attemptCtx, resolver, server, host, requireAD)
		if cancel != nil {
			cancel()
		}
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		} else {
			errs = append(errs, fmt.Errorf("%s: no IP addresses found for %s", name, host))
		}
	}
	// The resolvers' own errors come first: ctx is this name's lookup
	// deadline, which the last resolver usually runs out, so ctx.Err() would
	// hide an earlier definite answer (AD clear, SERVFAIL) behind a timeout.
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("no DNS nameservers available")
}

// lookupAddrsAD asks one resolver for A and AAAA with DO set, both at once over
// plain DNS or HTTP/2, so a slow answer for one family does not use up the
// other's budget; a DoH resolver that speaks only HTTP/1.1 gets them one after
// the other on its one connection. With requireAD an answer whose AD bit is
// clear is an error, never a partial result.
func lookupAddrsAD(ctx context.Context, resolver driadResolver, server, host string, requireAD bool) ([]net.IP, error) {
	qtypes := [...]uint16{dns.TypeA, dns.TypeAAAA}
	var found [len(qtypes)][]net.IP
	var errs [len(qtypes)]error
	var wg sync.WaitGroup
	for i, qt := range qtypes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			found[i], errs[i] = lookupFamilyAD(ctx, resolver, server, host, qt, requireAD)
		}()
	}
	wg.Wait()

	var ips []net.IP
	var firstErr error
	for i := range qtypes {
		if firstErr == nil {
			firstErr = errs[i]
		}
		ips = append(ips, found[i]...)
	}
	// Any failed family poisons the lookup: a stripped AAAA must not
	// silently steer us to an attacker-chosen A.
	if firstErr != nil && (requireAD || len(ips) == 0) {
		return nil, firstErr
	}
	return ips, nil
}

// lookupFamilyAD asks one resolver for one address type with DO set.
func lookupFamilyAD(ctx context.Context, resolver driadResolver, server, host string, qt uint16, requireAD bool) ([]net.IP, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(host), qt)
	msg.RecursionDesired = true
	msg.SetEdns0(dns.DefaultMsgSize, true)
	resp, err := resolver.exchange(ctx, new(dns.Client), msg, server)
	if err == nil && resp == nil {
		err = fmt.Errorf("nil DNS response")
	}
	if err == nil && resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		err = fmt.Errorf("DNS query failed with rcode: %s", dns.RcodeToString[resp.Rcode])
	}
	if err == nil && requireAD && !resp.AuthenticatedData {
		err = fmt.Errorf("%s answer for %s is not DNSSEC-authenticated (AD bit clear; see AllowUnauthenticated)", dns.TypeToString[qt], host)
	}
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	for _, rr := range resp.Answer {
		switch r := rr.(type) {
		case *dns.A:
			ips = append(ips, r.A)
		case *dns.AAAA:
			ips = append(ips, r.AAAA)
		}
	}
	return ips, nil
}

// normalizeDNSServers turns configured plain DNS servers into host:port
// endpoints, defaulting the port to 53 and dropping blanks and duplicates.
func normalizeDNSServers(servers []string) []string {
	result := make([]string, 0, len(servers))
	seen := make(map[string]struct{}, len(servers))
	for _, server := range servers {
		server = strings.TrimSpace(server)
		if server == "" {
			continue
		}
		if host, port, err := net.SplitHostPort(server); err == nil && host != "" && port != "" {
			server = net.JoinHostPort(host, port)
		} else {
			server = strings.TrimPrefix(strings.TrimSuffix(server, "]"), "[")
			server = net.JoinHostPort(server, "53")
		}
		if _, ok := seen[server]; ok {
			continue
		}
		seen[server] = struct{}{}
		result = append(result, server)
	}
	return result
}

// ParseAMTRelayRdata parses raw AMTRELAY RDATA bytes
func ParseAMTRelayRdata(rdata []byte) (*AMTRelayRecord, error) {
	if len(rdata) < 2 {
		return nil, fmt.Errorf("AMTRELAY RDATA too short")
	}

	record := &AMTRelayRecord{
		Precedence: rdata[0],
		DFlag:      (rdata[1] & 0x80) != 0,
		RelayType:  rdata[1] & 0x7F,
	}

	switch record.RelayType {
	case 0:
		// Empty relay - indicates no relay available
		return record, nil

	case 1: // IPv4
		if len(rdata) < 6 {
			return nil, fmt.Errorf("AMTRELAY IPv4 RDATA too short")
		}
		ip := netip.AddrFrom4([4]byte{rdata[2], rdata[3], rdata[4], rdata[5]})
		record.RelayAddr = ip.String()
		record.ResolvedAddr = ip

	case 2: // IPv6
		if len(rdata) < 18 {
			return nil, fmt.Errorf("AMTRELAY IPv6 RDATA too short")
		}
		var ip6 [16]byte
		copy(ip6[:], rdata[2:18])
		ip := netip.AddrFrom16(ip6)
		record.RelayAddr = ip.String()
		record.ResolvedAddr = ip

	case 3: // Domain name
		if len(rdata) < 3 {
			return nil, fmt.Errorf("AMTRELAY domain RDATA too short")
		}
		name, _, ok := parseDNSName(rdata[2:])
		if !ok {
			return nil, fmt.Errorf("failed to parse domain name from AMTRELAY RDATA")
		}
		record.RelayAddr = name

	default:
		return nil, fmt.Errorf("unknown AMTRELAY relay type: %d", record.RelayType)
	}

	return record, nil
}

// BuildAMTRelayRdata builds AMTRELAY RDATA for a relay address
func BuildAMTRelayRdata(precedence uint8, dFlag bool, relayAddr netip.Addr) []byte {
	var rdata []byte

	// Precedence byte
	rdata = append(rdata, precedence)

	// D flag + Type byte
	var typeFlag uint8
	if dFlag {
		typeFlag = 0x80
	}

	if relayAddr.Is4() {
		typeFlag |= 1 // IPv4
		rdata = append(rdata, typeFlag)
		ip4 := relayAddr.As4()
		rdata = append(rdata, ip4[:]...)
	} else {
		typeFlag |= 2 // IPv6
		rdata = append(rdata, typeFlag)
		ip6 := relayAddr.As16()
		rdata = append(rdata, ip6[:]...)
	}

	return rdata
}

// Placeholder for binary import usage
var _ = binary.BigEndian
