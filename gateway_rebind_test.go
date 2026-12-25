//go:build (linux || darwin) && !ios && !android && cgo && !purego

package amt

import (
	"bytes"
	"testing"
	"time"
)

// A keepalive's Query reporting a new gateway port owes one Teardown for the old
// endpoint, with the first Query's fields (RFC 7450 section 5.2.3.7.1).
func TestGatewayKeepaliveQueryReportingANewEndpointTearsTheOldTunnelDown(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withRebinding(), withQueryIntervalCode(0x7f))
	gw := openTestGateway(t, fr)
	t.Cleanup(gw.abortOpen)
	_, first := fr.waitTeardowns(0)

	if err := gw.refreshMembership(); err != nil {
		t.Fatalf("keepalive Request: %v", err)
	}
	buffer := make([]byte, 1500)
	n, _, _, err := gw.conn.ReadFrom(buffer)
	if err != nil {
		t.Fatalf("the keepalive's Query: %v", err)
	}
	fr.DrainUpdates()
	if err := gw.handleMembershipQuery(buffer[:n]); err != nil {
		t.Fatalf("handleMembershipQuery: %v", err)
	}
	if _, err := fr.WaitForUpdate(2 * time.Second); err != nil {
		t.Fatalf("the keepalive's Update: %v", err)
	}
	// No waiting: a Teardown sent ahead of the Update is already here.
	if got, _ := fr.waitTeardowns(0); len(got) != 1 || !bytes.Equal(got[0], first) {
		t.Errorf("Teardowns = %x\nwant one of %x", got, first)
	}
}

// Both copies of a resent Request can be answered, so Open sends one more
// Request: its nonce gets the late answer refused.
func TestGatewayOpenSendsOneMoreRequestAfterAResentOne(t *testing.T) {
	fr := newFakeRelay(t, withGatewayAddress(), withLostRequests(1), withQueryIntervalCode(0x7f))
	gw := openTestGateway(t, fr)
	t.Cleanup(gw.abortOpen)
	waitFor(t, 2*time.Second, func() bool { return fr.requests.Load() == 3 }, "the further Request")
}

// Close resends its Request's own bytes: with a new nonce, the answer to the
// copy before it would be refused, and a slow relay would get no Teardown.
func TestGatewayCloseTakesALateAnswerToItsRequest(t *testing.T) {
	// Each answer arrives after the next two copies' send times.
	fr := newFakeRelay(t, withGatewayAddress(), withQueryIntervalCode(0x7f),
		withQueryDelay(2*handshakeRetransmit+500*time.Millisecond))
	gw := openTestGateway(t, fr)
	if err := gw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got, spec := fr.waitTeardowns(1); len(got) != 1 || !bytes.Equal(got[0], spec) {
		t.Errorf("Teardowns = %x\nwant one of %x", got, spec)
	}
}
