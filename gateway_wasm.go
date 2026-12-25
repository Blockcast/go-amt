//go:build js && wasm

package amt

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	m "github.com/blockcast/go-amt/messages"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// GatewayWASM is a WASM-compatible AMT gateway using ChromeUDPConn
type GatewayWASM struct {
	conn         *ChromeUDPConn
	nonce        []byte
	RelayAddr    *net.UDPAddr
	SourceAddr   net.IP
	GroupAddr    net.IP
	MTU          int
	intervalTime time.Duration
	lastData     time.Time
	leave        bool // the last Update left the group: the next Query repeats that

	// State for membership query handling
	requestNonce []byte // of the last Request
	unanswered   int    // Requests sent with requestNonce, until a Query is accepted
	queryNonce   []byte // of the last accepted Query, as are the fields below
	responseMac  []byte
	gatewayIP    net.IP
	gatewayPort  uint16

	// relay sent the last accepted Query, and only it may send Multicast Data.
	// Under anycast discovery it is not RelayAddr. This gateway keeps sending
	// there all the same: the browser app opens one socket per destination.
	relay net.Addr
	drops senderDrops
}

// SenderDrops returns how many Multicast Data messages ReadPacket ignored
// because of their sender, and the last such sender, nil when there is none.
func (g *GatewayWASM) SenderDrops() (uint64, *net.UDPAddr) {
	return g.drops.since(0)
}

// NewGatewayWASM creates a new WASM AMT gateway
func NewGatewayWASM(conn *ChromeUDPConn, relayAddr *net.UDPAddr, sourceAddr, groupAddr net.IP) *GatewayWASM {
	if len(sourceAddr) == 0 {
		sourceAddr = net.IPv4zero
	}

	return &GatewayWASM{
		conn:         conn,
		RelayAddr:    relayAddr,
		SourceAddr:   sourceAddr,
		GroupAddr:    groupAddr,
		MTU:          1500,
		intervalTime: 10 * time.Second,
		lastData:     time.Now(),
	}
}

// generateNonce creates a random 4-byte nonce
func generateNonce() []byte {
	nonce := make([]byte, 4)
	rand.Read(nonce)
	// Ensure non-zero
	for i, b := range nonce {
		if b == 0 {
			nonce[i] = 1
		}
	}
	return nonce
}

// SendDiscovery sends an AMT Discovery message to locate a relay
func (g *GatewayWASM) SendDiscovery() error {
	if g.nonce == nil {
		g.nonce = generateNonce()
	}

	msg := createDiscoveryMessage(g.nonce)
	data, err := msg.Body.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal discovery: %w", err)
	}

	_, err = g.conn.WriteTo(data, g.RelayAddr)
	return err
}

// SendRequest sends an AMT Request message to solicit a Membership Query, whose
// answer joins the group. Called again before that Query, it retransmits the Request.
func (g *GatewayWASM) SendRequest() error {
	g.leave = false
	return g.sendRequest()
}

func (g *GatewayWASM) sendRequest() error {
	// A retransmission keeps the nonce, and any other Request gets a new one (RFC 7450
	// section 5.2.3.5.6), or a late answer to an old one would pass for its answer.
	if g.unanswered == 0 {
		g.requestNonce = generateNonce()
	}
	g.unanswered++

	msg := createRequestMessage(g.requestNonce)
	data, err := msg.Body.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}

	_, err = g.conn.WriteTo(data, g.RelayAddr)
	return err
}

// SendMembershipUpdate sends an IGMP membership update (join/leave)
func (g *GatewayWASM) SendMembershipUpdate(join bool) error {
	if g.responseMac == nil {
		return fmt.Errorf("must receive Membership Query before sending Update")
	}

	g.leave = !join
	msg := createMembershipUpdate(g.GroupAddr, g.SourceAddr, join, g.queryNonce, g.responseMac)
	data, err := msg.Body.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal membership update: %w", err)
	}

	_, err = g.conn.WriteTo(data, g.RelayAddr)
	return err
}

// SendTeardown sends an AMT Teardown message
func (g *GatewayWASM) SendTeardown() error {
	if g.responseMac == nil {
		return fmt.Errorf("cannot send teardown without prior Query")
	}
	if g.gatewayIP == nil {
		return ErrTeardownUnsupported
	}

	msg := createTeardownMessage(g.queryNonce, g.responseMac, g.gatewayIP, g.gatewayPort)
	data, err := msg.Body.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal teardown: %w", err)
	}

	_, err = g.conn.WriteTo(data, g.RelayAddr)
	return err
}

// ReadPacket reads and processes one AMT message
// Returns the multicast payload if it's a Data message, nil otherwise
func (g *GatewayWASM) ReadPacket(buf []byte) (payload []byte, sourceIP net.IP, err error) {
	n, from, err := g.conn.ReadFrom(buf)
	if err != nil {
		return nil, nil, err
	}

	if n == 0 {
		return nil, nil, nil
	}

	amtMessageType := determineAMTmessageType(buf[:n])

	// A message that is not for this gateway is ignored, not an error (RFC 7450
	// section 5.2.3.2): anyone can send one.
	switch amtMessageType {
	case m.RelayAdvertisementType:
		_ = g.handleRelayAdvertisement(buf[:n])

	case m.MembershipQueryType:
		if err := g.handleMembershipQuery(buf[:n]); rejected(err) {
			break
		} else if err != nil {
			return nil, nil, err
		}
		g.relay = from

	case m.MulticastDataType:
		relay := g.relay
		if relay == nil {
			relay = g.RelayAddr
		}
		if !g.drops.fromRelay(buf[:n], from, relay) {
			break
		}
		g.lastData = time.Now()
		payload, sourceIP, err = g.decapsulateMulticastData(buf[:n])
		return payload, sourceIP, err
	}
	return nil, nil, nil
}

// handleRelayAdvertisement processes an AMT Relay Advertisement message
func (g *GatewayWASM) handleRelayAdvertisement(data []byte) error {
	relayAdvertisement := &m.RelayAdvertisementMessage{}
	err := relayAdvertisement.UnmarshalBinary(data)
	if err != nil {
		return fmt.Errorf("failed to read advertisement: %w", err)
	}

	// Verify nonce matches
	if g.nonce != nil {
		nonce := [4]byte(g.nonce)
		if relayAdvertisement.Nonce != nonce {
			return fmt.Errorf("advertisement nonce mismatch")
		}
	}

	// Advertisement received, can now send Request
	return nil
}

// handleMembershipQuery processes an AMT Membership Query message
func (g *GatewayWASM) handleMembershipQuery(data []byte) error {
	membershipQuery, err := m.DecodeMembershipQueryMessage(data)
	if err != nil {
		return rejectedError("decode membership query: " + err.Error())
	}

	// Verify request nonce matches; before the first Request there is none to match
	if !bytes.Equal(membershipQuery.Nonce[:], g.requestNonce) {
		return rejectedError("query nonce mismatch")
	}

	// RFC 7450 section 5.2.3.7.1: a new endpoint owes a Teardown for the old one,
	// sent while its fields are still here. Best effort.
	if endpointMoved(g.gatewayIP, g.gatewayPort, membershipQuery.GatewayIPAddress, membershipQuery.GatewayPortNumber) {
		_ = g.SendTeardown()
	}

	resent := g.unanswered > 1
	g.unanswered = 0

	// Save nonce and response MAC for future updates
	g.queryNonce = membershipQuery.Nonce[:]
	g.responseMac = membershipQuery.ResponseMAC[:]

	// Save this Query's gateway address for a Teardown: the 16 bytes as sent, which the
	// relay's MAC covers, or nil when it has no G flag.
	g.gatewayPort = membershipQuery.GatewayPortNumber
	g.gatewayIP = membershipQuery.GatewayIPAddress

	// Extract IGMP query interval if present
	if len(membershipQuery.EncapsulatedQuery) > 0 && membershipQuery.EncapsulatedQuery[0]>>4 == 4 {
		p := gopacket.NewPacket(membershipQuery.EncapsulatedQuery, layers.LayerTypeIPv4, gopacket.NoCopy)
		igmp, ok := p.Layer(layers.LayerTypeIGMP).(*layers.IGMP)
		if ok && igmp.Type == layers.IGMPMembershipQuery {
			if igmp.IntervalTime > 0 {
				g.intervalTime = igmp.IntervalTime
			}
		}
	}

	// Automatically send IGMP Join after receiving Query
	// This is necessary because the ReadFrom loop filters out control messages
	if err := g.SendMembershipUpdate(!g.leave); err != nil {
		return fmt.Errorf("auto-send join: %w", err)
	}

	// The other copy of a resent Request can still be answered, and must not pass
	// for a new endpoint: see performHandshake. Best effort.
	if resent && g.gatewayIP != nil {
		_ = g.sendRequest()
	}
	return nil
}

// decapsulateMulticastData extracts the multicast payload from AMT Data message
func (g *GatewayWASM) decapsulateMulticastData(data []byte) (payload []byte, sourceIP net.IP, err error) {
	if len(data) < m.DataMsgHdrLen {
		return nil, nil, fmt.Errorf("data message too short: %d bytes", len(data))
	}

	// Skip AMT header (2 bytes: type + reserved)
	ipPacket := data[m.DataMsgHdrLen:]

	// Parse encapsulated IP packet
	p := gopacket.NewPacket(ipPacket, layers.LayerTypeIPv4, gopacket.NoCopy)

	ipHdr, ok := p.NetworkLayer().(*layers.IPv4)
	if !ok || ipHdr == nil {
		return nil, nil, fmt.Errorf("no IPv4 header in multicast data")
	}

	// Verify destination matches our group
	if !ipHdr.DstIP.Equal(g.GroupAddr) {
		return nil, nil, fmt.Errorf("destination %s doesn't match group %s", ipHdr.DstIP, g.GroupAddr)
	}

	// Verify source matches if we're doing SSM
	if !g.SourceAddr.IsUnspecified() && !ipHdr.SrcIP.Equal(g.SourceAddr) {
		return nil, nil, fmt.Errorf("source %s doesn't match filter %s", ipHdr.SrcIP, g.SourceAddr)
	}

	// Extract UDP layer
	udpHdr, ok := p.TransportLayer().(*layers.UDP)
	// Payload is empty for a datagram without data, nil without a whole header.
	if !ok || udpHdr.Payload == nil {
		return nil, nil, fmt.Errorf("no UDP layer in multicast data")
	}

	return udpHdr.Payload, ipHdr.SrcIP, nil
}

// Close sends teardown and closes the connection
func (g *GatewayWASM) Close() error {
	g.leave = true

	// Send teardown if we have the necessary state, or a leave to a relay that does not
	// support Teardown (RFC 7450 section 5.2.3.8). Best effort.
	if g.responseMac != nil {
		if errors.Is(g.SendTeardown(), ErrTeardownUnsupported) {
			_ = g.SendMembershipUpdate(false)
		}
	}

	return g.conn.Close()
}

// Helper functions to create AMT messages

func createDiscoveryMessage(nonce []byte) m.Message {
	return m.Message{
		Version: m.Version,
		Type:    m.RelayDiscoveryType,
		Body:    &m.DiscoveryMessage{Nonce: [4]byte(nonce)},
	}
}

func createRequestMessage(nonce []byte) m.Message {
	return m.Message{
		Version: m.Version,
		Type:    m.RequestType,
		Body:    &m.RequestMessage{Nonce: [4]byte(nonce), Reserved: uint16(0)},
	}
}

func createMembershipUpdate(groupIP, sourceIP net.IP, join bool, nonce, mac []byte) m.Message {
	multicast := groupIP.To4()

	// Create IGMPv3 group record
	var recordType uint8
	var sources [][4]byte

	if join {
		if sourceIP.IsUnspecified() {
			// ASM (*,G): MODE_IS_EXCLUDE with no sources
			recordType = m.IGMPv3ModeIsExclude
			sources = [][4]byte{}
		} else {
			// SSM (S,G): MODE_IS_INCLUDE with source
			recordType = m.IGMPv3ModeIsInclude
			src := sourceIP.To4()
			sources = [][4]byte{{src[0], src[1], src[2], src[3]}}
		}
	} else if sourceIP.IsUnspecified() {
		// ASM leave: CHANGE_TO_INCLUDE_MODE with empty sources
		recordType = m.IGMPv3ChangeToIncludeMode
		sources = [][4]byte{}
	} else {
		// SSM leave: BLOCK_OLD_SOURCES with source; a relay that keys on (S,G) discards a record with none
		recordType = m.IGMPv3BlockOldSources
		sources = [][4]byte{[4]byte(sourceIP.To4())}
	}

	groupRecord := m.IGMPv3GroupRecord{
		RecordType: recordType,
		AuxDataLen: 0,
		NumSources: uint16(len(sources)),
		Multicast:  [4]byte{multicast[0], multicast[1], multicast[2], multicast[3]},
		Sources:    sources,
	}

	membershipReport := m.IGMPv3MembershipReport{
		Type:            m.IGMPv3TypeMembershipReport,
		NumGroupRecords: 1,
		GroupRecords:    []m.IGMPv3GroupRecord{groupRecord},
	}

	// Encapsulate in IPv4 packet
	length := uint16(40)
	if len(sources) > 0 {
		length += uint16(len(sources) * 4)
	}

	encapsulated, err := createIPv4MembershipReport(groupIP, sourceIP, length)
	if err != nil {
		// Return empty message on error (will be caught by caller)
		return m.Message{}
	}

	membershipReportBinary, err := membershipReport.MarshalBinary()
	if err != nil {
		return m.Message{}
	}

	encapsulated = append(encapsulated, membershipReportBinary...)

	// ResponseMAC is net.HardwareAddr ([]byte)
	return m.Message{
		Version: m.Version,
		Type:    m.MembershipUpdateType,
		Body: &m.MembershipUpdateMessage{
			ResponseMAC:  net.HardwareAddr(mac[:6]),
			Nonce:        [4]byte(nonce),
			Encapsulated: encapsulated,
		},
	}
}

func createTeardownMessage(nonce, mac []byte, gatewayIP net.IP, gatewayPort uint16) m.Message {
	// ResponseMAC in teardown is []byte
	return m.Message{
		Version: m.Version,
		Type:    m.TeardownType,
		Body: &m.MembershipTeardownMessage{
			ResponseMAC: mac[:6],
			Nonce:       [4]byte(nonce),
			GWPortNum:   gatewayPort,
			GWIPAddr:    gatewayIP,
		},
	}
}

func createIPv4MembershipReport(dstIP, srcIP net.IP, length uint16) ([]byte, error) {
	packet := gopacket.NewSerializeBuffer()
	ipv4Layer := &layers.IPv4{
		Version:    4,
		IHL:        6,
		TOS:        0xc0,
		Length:     length,
		Id:         1,
		Flags:      0,
		FragOffset: 0,
		TTL:        1,
		Protocol:   2, // IGMP
		Checksum:   0,
		SrcIP:      srcIP,
		DstIP:      dstIP,
		Options:    []layers.IPv4Option{},
	}

	err := gopacket.SerializeLayers(packet, gopacket.SerializeOptions{}, ipv4Layer)
	if err != nil {
		return nil, fmt.Errorf("serialize IPv4: %w", err)
	}

	packetBytes := packet.Bytes()

	// Add router alert option (4 bytes)
	var optionsarray byte
	packetBytes = append(packetBytes, optionsarray, optionsarray, optionsarray, optionsarray)

	// Calculate and set checksum
	checksum := calculateChecksum(packetBytes)
	binary.BigEndian.PutUint16(packetBytes[10:], checksum)

	return packetBytes, nil
}

func calculateChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	sum = (sum >> 16) + (sum & 0xFFFF)
	sum += (sum >> 16)
	return ^uint16(sum)
}
