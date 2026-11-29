package amt

// ECN is the two-bit ECN field of an IP header (RFC 3168).
type ECN uint8

const (
	NotECT ECN = 0b00
	ECT1   ECN = 0b01
	ECT0   ECN = 0b10
	CE     ECN = 0b11
)

// ECNControlMessageLen is the OOB space the IPv4 IP_TOS control message
// occupies (CmsgSpace(1) on a 64-bit ABI). x/net/ipv4 has no TOS flag, so the
// option is set raw and is a term of its own in ControlMessageOOBLen; leaving it
// out truncates silently and darkens the group filter (BLO-34983).
// TestECNControlMessageLenMatchesTheABI checks the literal.
const ECNControlMessageLen = 24

// DecapECN combines the outer and inner ECN fields of a tunnelled datagram as
// RFC 6040 section 4.2 (normal mode) does. drop is true for the one pair the RFC
// says to discard: a CE mark on the outer header of an inner Not-ECT packet,
// because delivering it would hide congestion from a transport that cannot see it.
func DecapECN(outer, inner ECN) (out ECN, drop bool) {
	switch {
	case inner == NotECT:
		return NotECT, outer == CE
	case outer == CE:
		return CE, false
	}
	return inner, false
}

// requestECN returns a copy of an AMT Request message with the E flag set
// (RFC 9601 section 6.1.4): bit 0x02 of the second octet, as linux-amt's
// struct amt_header_request lays it out.
func requestECN(req []byte) []byte {
	out := append([]byte(nil), req...)
	if len(out) > 1 {
		out[1] |= 0x02
	}
	return out
}

// innerECN reads the ECN field of an inner IPv4 or IPv6 header.
func innerECN(ip []byte) ECN {
	if len(ip) < 2 {
		return NotECT
	}
	if ip[0]>>4 == 6 {
		return ECN((ip[1] >> 4) & 0b11)
	}
	return ECN(ip[1] & 0b11)
}
