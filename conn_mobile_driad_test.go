//go:build android || ios

package amt

import (
	"net/netip"
	"slices"
	"testing"
)

func TestMulticastConnPropagatesDRIADConfig(t *testing.T) {
	servers := []string{"127.0.0.1:5353", "[::1]:5353"}
	mc := &MulticastConn{
		EnableDRIAD: true,
		DNSServers:  servers,
		SrcAddr:     netip.MustParseAddr("192.0.2.1"),
	}

	managed := mc.newManagedConn()
	if !managed.EnableDRIAD {
		t.Fatal("ManagedConn.EnableDRIAD = false, want true")
	}
	if !slices.Equal(managed.DNSServers, servers) {
		t.Fatalf("ManagedConn.DNSServers = %v, want %v", managed.DNSServers, servers)
	}

	// The managed connection owns its configuration snapshot. A caller changing
	// the mobile slice after construction must not silently change an in-flight
	// DRIAD attempt.
	servers[0] = "192.0.2.53:53"
	if managed.DNSServers[0] == servers[0] {
		t.Fatal("ManagedConn.DNSServers aliases MulticastConn.DNSServers")
	}
}
