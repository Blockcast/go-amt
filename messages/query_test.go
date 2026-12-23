package messages

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// The Query linux-amt sends: flags 0x01 (G), then MAC, nonce, a 36-byte
// IPv4+IGMPv3 General Query, and the gateway's port and ::198.51.100.7.
func TestDecodeMembershipQueryFlags(t *testing.T) {
	query, _ := hex.DecodeString("0401" + "010203040506" + "0a0b0c0d" +
		"46c00024000000000102000000000000e000000194040000" + "1164000000000000027d0000" +
		"c350" + "000000000000000000000000c6336407")
	got, err := DecodeMembershipQueryMessage(query)
	if err != nil {
		t.Fatal(err)
	}
	if !got.HasGatewayAddress || got.LimitedMembership {
		t.Errorf("flags 0x01: G=%v L=%v, want only G", got.HasGatewayAddress, got.LimitedMembership)
	}
	if got.GatewayPortNumber != 50000 || !bytes.Equal(got.GatewayIPAddress, query[len(query)-16:]) {
		t.Errorf("gateway endpoint = %d %x", got.GatewayPortNumber, got.GatewayIPAddress)
	}
	if !bytes.Equal(got.EncapsulatedQuery, query[12:48]) {
		t.Errorf("encapsulated query = %x", got.EncapsulatedQuery)
	}
	if b, err := got.MarshalBinary(); err != nil || !bytes.Equal(b, query) {
		t.Errorf("MarshalBinary = %x, %v\nwant            %x", b, err, query)
	}
	if b, err := got.UnmarshalBinary(); err != nil || b[0] != 0x01 {
		t.Errorf("UnmarshalBinary = %x, %v, want the G flag as 0x01", b, err)
	}

	limited := append([]byte{0x04, 0x02}, query[2:48]...)
	got, err = DecodeMembershipQueryMessage(limited)
	if err != nil {
		t.Fatal(err)
	}
	if got.HasGatewayAddress || !got.LimitedMembership || !bytes.Equal(got.EncapsulatedQuery, query[12:48]) {
		t.Errorf("flags 0x02: %+v, want only L and the whole query", got)
	}
	if b, err := got.MarshalBinary(); err != nil || !bytes.Equal(b, limited) {
		t.Errorf("MarshalBinary = %x, %v\nwant            %x", b, err, limited)
	}

	if _, err := DecodeMembershipQueryMessage(query[:29]); err == nil {
		t.Error("a Query with the G flag and no room for the gateway endpoint was accepted")
	}
}
