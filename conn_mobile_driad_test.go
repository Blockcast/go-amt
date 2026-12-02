//go:build android || ios

package amt

import (
	"net/netip"
	"testing"
)

func TestMulticastConnPropagatesDRIADConfig(t *testing.T) {
	mc := &MulticastConn{
		EnableDRIAD: true,
		SrcAddr:     netip.MustParseAddr("192.0.2.1"),
	}

	managed := mc.newManagedConn()
	if !managed.EnableDRIAD {
		t.Fatal("ManagedConn.EnableDRIAD = false, want true")
	}
}
