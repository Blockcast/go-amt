//go:build ((linux || darwin) && !ios && !android && cgo && !purego) || android || ios

package amt

import (
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

// The cgo lane runs this; the mobile lane only type-checks it, and runs the
// same newManagedConn (conn_managed.go).
func TestMulticastConnForwardsDRIADResolvers(t *testing.T) {
	conn := &MulticastConn{
		RelayAddr:   net.UDPAddr{},
		GroupAddr:   netip.MustParseAddr("232.1.2.3"),
		GroupPort:   8000,
		EnableDRIAD: true,
		DNSServers:  []string{"192.0.2.53:53", "[2001:db8::53]:53"},
		DoHServers:  []string{"https://doh.example/dns-query"},
	}
	managed := conn.newManagedConn()
	if !reflect.DeepEqual(managed.DNSServers, conn.DNSServers) {
		t.Fatalf("ManagedConn.DNSServers = %v, want %v", managed.DNSServers, conn.DNSServers)
	}
	if !reflect.DeepEqual(managed.DoHServers, conn.DoHServers) {
		t.Fatalf("ManagedConn.DoHServers = %v, want %v", managed.DoHServers, conn.DoHServers)
	}
	conn.DNSServers[0] = "192.0.2.54:53"
	conn.DoHServers[0] = "https://other.example/dns-query"
	if managed.DNSServers[0] != "192.0.2.53:53" {
		t.Fatalf("ManagedConn.DNSServers aliases caller slice: %v", managed.DNSServers)
	}
	if managed.DoHServers[0] != "https://doh.example/dns-query" {
		t.Fatalf("ManagedConn.DoHServers aliases caller slice: %v", managed.DoHServers)
	}
}

func TestMulticastConnForwardsSilenceTimes(t *testing.T) {
	conn := &MulticastConn{GroupAddr: netip.MustParseAddr("232.1.2.3"), GroupPort: 8000,
		SilenceLimit: -1, SilenceAnswer: 5 * time.Second}
	managed := conn.newManagedConn()
	if managed.SilenceLimit != -1 || managed.SilenceAnswer != 5*time.Second {
		t.Fatalf("ManagedConn silence = %v/%v", managed.SilenceLimit, managed.SilenceAnswer)
	}
}
