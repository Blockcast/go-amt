//go:build linux

package amt

import (
	"testing"

	"golang.org/x/net/ipv4"
)

func TestPutPacketECNRoundTripsThroughParseECN(t *testing.T) {
	for e := ECN(0); e < 4; e++ {
		msg := ipv4.Message{OOB: make([]byte, ECNControlMessageLen)}
		putPacketECN(&msg, &DataPacket{ECN: e, ECNOK: true})
		got, ok := ParseECN(msg.OOB[:msg.NN])
		if !ok || got != e {
			t.Errorf("ecn %d: got %d ok=%v", e, got, ok)
		}
	}
	msg := ipv4.Message{OOB: make([]byte, ECNControlMessageLen)}
	putPacketECN(&msg, &DataPacket{})
	if msg.NN != 0 {
		t.Error("unknown ECN must report unavailable, not Not-ECT")
	}
	small := ipv4.Message{OOB: make([]byte, 4)}
	putPacketECN(&small, &DataPacket{ECNOK: true, ECN: CE})
	if small.NN != 0 {
		t.Error("no room must report unavailable")
	}
}
