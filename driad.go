package amt

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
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

	// DNSServers is a list of DNS servers to query (optional, uses system default if empty)
	DNSServers []string

	// Timeout for DNS queries
	Timeout time.Duration

	// AllowUnauthenticated accepts AMTRELAY and relay-address answers that the
	// resolver did not DNSSEC-validate (AD bit clear). The zero value fails
	// closed: only answers with AD set are used, so DNSServers must name a
	// trusted validating resolver (ideally over a protected channel).
	// shortcut: no local RRSIG validation; add one if non-validating resolvers must be supported.
	AllowUnauthenticated bool
}

// DefaultDRIADConfig returns a config with sensible defaults
func DefaultDRIADConfig(sourceAddr netip.Addr) DRIADConfig {
	return DRIADConfig{
		SourceAddr: sourceAddr,
		DNSServers: nil, // Use system default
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

	// Perform DNS query
	records, err := queryAMTRelayRecords(ctx, queryName, config)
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
		relayAddr, err := resolveRelayAddr(ctx, &ordered[i], config)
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
func queryAMTRelayRecords(ctx context.Context, queryName string, config DRIADConfig) ([]AMTRelayRecord, error) {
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

	// A mobile process can inherit a stale or loopback resolver (for example
	// 127.0.0.53) while the platform has usable DNS servers in its network
	// properties. Try every discovered server so one dead candidate does not
	// turn a valid AMTRELAY RRset into an HTTP-only playback session.
	servers := dnsServers(ctx, config.DNSServers)
	if len(servers) == 0 {
		return nil, fmt.Errorf("no DNS nameservers available for DRIAD discovery")
	}
	// Keep the complete candidate loop bounded. RelayManager.Open calls
	// discovery while holding its manager lock, so retrying each dead resolver
	// for the full timeout would multiply startup stalls by the candidate count.
	queryCtx, queryCancel := context.WithTimeout(ctx, queryTimeout)
	defer queryCancel()
	deadline, _ := queryCtx.Deadline()
	var lastErr, rcodeErr error
	for i, dnsServer := range servers {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		attemptBudget := dnsAttemptBudget(remaining, i, len(servers))
		attemptCtx, attemptCancel := context.WithTimeout(queryCtx, attemptBudget)
		resp, err := exchangeAbortable(attemptCtx, c, msg, dnsServer)
		attemptCancel()
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", dnsServer, err)
			continue
		}
		if resp == nil {
			lastErr = fmt.Errorf("%s: DNS query returned nil response", dnsServer)
			continue
		}
		if resp.Rcode != dns.RcodeSuccess {
			rcodeErr = fmt.Errorf("%s: DNS query failed with rcode: %s", dnsServer, dns.RcodeToString[resp.Rcode])
			if resp.Rcode == dns.RcodeNameError {
				// NXDOMAIN is the same answer from every resolver; trying
				// more candidates can only replace it with a timeout.
				return nil, rcodeErr
			}
			continue
		}

		if !config.AllowUnauthenticated && !resp.AuthenticatedData {
			rcodeErr = fmt.Errorf("%s: AMTRELAY answer is not DNSSEC-authenticated (AD bit clear; set DRIADConfig.AllowUnauthenticated / RelayManagerConfig.DRIADAllowUnauthenticated to accept unsigned zones)", dnsServer)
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
	// A resolver's definite answer (SERVFAIL, REFUSED) beats a later timeout.
	if rcodeErr != nil {
		return nil, rcodeErr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("DNS query failed")
	}
	return nil, lastErr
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
func resolveRelayAddr(ctx context.Context, record *AMTRelayRecord, config DRIADConfig) (netip.Addr, error) {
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

	// Use the same resolver candidates for both halves of DRIAD. A configured
	// or platform resolver must not be bypassed by the hostname-valued relay
	// lookup.
	ips, err := lookupRelayIP(ctx, record.RelayAddr, config.DNSServers, !config.AllowUnauthenticated)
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

// getDefaultDNSServer returns a DNS server to use
func getDefaultDNSServer(configured []string) string {
	servers := dnsServers(context.Background(), configured)
	if len(servers) > 0 {
		return servers[0]
	}
	return ""
}

// lookupRelayIP resolves a domain-valued AMTRELAY target through the same
// configured/platform DNS candidates used for the AMTRELAY query. Each
// candidate gets a share of the caller's remaining deadline so one dead
// resolver cannot consume the whole discovery budget.
func lookupRelayIP(ctx context.Context, host string, configured []string, requireAD bool) ([]net.IP, error) {
	servers := dnsServers(ctx, configured)
	if len(servers) == 0 {
		return nil, fmt.Errorf("no DNS nameservers available for DRIAD discovery")
	}

	deadline, hasDeadline := ctx.Deadline()
	var lastErr error
	for i, server := range servers {
		dnsServer := server
		attemptCtx := ctx
		var cancel context.CancelFunc
		if hasDeadline {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				break
			}
			attemptCtx, cancel = context.WithTimeout(ctx, dnsAttemptBudget(remaining, i, len(servers)))
		}
		ips, err := lookupAddrsAD(attemptCtx, dnsServer, host, requireAD)
		if cancel != nil {
			cancel()
		}
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", dnsServer, err)
		} else {
			lastErr = fmt.Errorf("%s: no IP addresses found for %s", dnsServer, host)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no DNS nameservers available")
	}
	return nil, lastErr
}

// lookupAddrsAD asks one resolver for A and AAAA with DO set. With requireAD
// an answer whose AD bit is clear is an error, never a partial result.
func lookupAddrsAD(ctx context.Context, server, host string, requireAD bool) ([]net.IP, error) {
	c := new(dns.Client)
	var ips []net.IP
	var firstErr error
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(host), qt)
		msg.RecursionDesired = true
		msg.SetEdns0(dns.DefaultMsgSize, true)
		resp, err := exchangeAbortable(ctx, c, msg, server)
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
			// Any failed family poisons the lookup: a stripped AAAA must not
			// silently steer us to an attacker-chosen A.
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, rr := range resp.Answer {
			switch r := rr.(type) {
			case *dns.A:
				ips = append(ips, r.A)
			case *dns.AAAA:
				ips = append(ips, r.AAAA)
			}
		}
	}
	if firstErr != nil && requireAD {
		return nil, firstErr
	}
	if len(ips) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return ips, nil
}

// dnsServers returns the configured DNS endpoints, or the platform's current
// endpoints when configuration is omitted. A configured list is deliberately
// not augmented: callers that provide DNS servers are requesting an explicit
// override, while mobile callers normally leave it empty to use system DNS.
func dnsServers(ctx context.Context, configured []string) []string {
	if len(configured) > 0 {
		if servers := normalizeDNSServers(configured); len(servers) > 0 {
			return servers
		}
	}
	return systemDNSServers(ctx)
}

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

// resolvConfPath is a variable only so a test can point it at a fixture.
var resolvConfPath = "/etc/resolv.conf"

// systemDNSServers returns all nameservers currently exposed by the platform.
// This deliberately has no guessed loopback fallback: a guessed 127.0.0.53
// can be an unavailable systemd-resolved stub on containers and mobile
// processes, and would hide the real resolver failure from candidate failover.
func systemDNSServers(ctx context.Context) []string {
	// Android's resolver is network-scoped and may not expose a useful
	// resolv.conf to an application. platformDNSServers reads the same
	// net.dns1..4 properties used by Android's resolver; on other platforms it
	// returns nil.
	platform := platformDNSServers(ctx)
	var resolv []string
	if cfg, err := dns.ClientConfigFromFile(resolvConfPath); err == nil {
		resolv = cfg.Servers
	}
	return discoverDNSServers(platform, resolv)
}

// discoverDNSServers merges platform-provided and resolv.conf candidates,
// preferring the platform list because it reflects the currently active
// network on mobile. Duplicate endpoints are removed while preserving order.
func discoverDNSServers(platform, resolv []string) []string {
	servers := append(append([]string(nil), platform...), resolv...)
	return normalizeDNSServers(servers)
}

// systemDNSServer is retained for source compatibility with callers that only
// need one endpoint. New DRIAD queries use systemDNSServers and fail over.
func systemDNSServer() string {
	servers := systemDNSServers(context.Background())
	if len(servers) == 0 {
		return ""
	}
	return servers[0]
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
