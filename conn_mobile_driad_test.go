//go:build android || ios

package amt

import (
	"net/netip"
	"testing"
)

func TestMulticastConnPropagatesDRIADConfig(t *testing.T) {
	servers := []string{"127.0.0.1:5353", "[::1]:5353"}
	mc := &MulticastConn{
		EnableDRIAD: true,
		SrcAddr:     netip.MustParseAddr("192.0.2.1"),
	}

	managed := mc.newManagedConn()
	if !managed.EnableDRIAD {
		t.Fatal("ManagedConn.EnableDRIAD = false, want true")
	}
}
