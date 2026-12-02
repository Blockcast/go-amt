//go:build android || ios

package amt

import (
	"net"
	"net/netip"
	"reflect"
	"testing"
)

func TestMulticastConnForwardsDRIADDNSServers(t *testing.T) {
	conn := &MulticastConn{
		RelayAddr:   net.UDPAddr{},
		GroupAddr:   netip.MustParseAddr("232.1.2.3"),
		GroupPort:   8000,
		EnableDRIAD: true,
		DNSServers:  []string{"192.0.2.53:53", "[2001:db8::53]:53"},
	}
	managed := conn.newManagedConn()
	if !reflect.DeepEqual(managed.DNSServers, conn.DNSServers) {
		t.Fatalf("ManagedConn.DNSServers = %v, want %v", managed.DNSServers, conn.DNSServers)
	}
	conn.DNSServers[0] = "192.0.2.54:53"
	if managed.DNSServers[0] != "192.0.2.53:53" {
		t.Fatalf("ManagedConn.DNSServers aliases caller slice: %v", managed.DNSServers)
	}
}
