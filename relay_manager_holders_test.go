package amt

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

// BLO-58854 (E11): two holders of one (S,G,port) survive one close.
func TestTwoHoldersSurviveOneClose(t *testing.T) {
	rm := NewRelayManager(DefaultRelayManagerConfig(net.UDPAddr{}))
	rm.ctx = context.Background()
	key := SubscriptionKey{Source: netip.MustParseAddr("192.0.2.1"), Group: netip.MustParseAddr("239.0.0.1"), Port: 5000}
	var got []string
	cb := func(n string) SubscriptionCallbacks {
		return SubscriptionCallbacks{OnPacket: func([]byte, net.Addr) error { got = append(got, n); return nil }}
	}
	a, err := rm.Subscribe(key, cb("a"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := rm.Subscribe(key, cb("b"))
	if a != b {
		t.Fatal("repeated key must return the same subscription")
	}
	if err := rm.Unsubscribe(key); err != nil {
		t.Fatal(err)
	}
	if a.State() == SubscriptionStateClosed {
		t.Fatal("first close ended reception for the other holder")
	}
	a.target().cb.OnPacket(nil, nil)
	if len(got) != 1 || got[0] != "b" {
		t.Fatalf("delivery target after first close = %v, want [b]", got)
	}
	rm.Unsubscribe(key)
	if a.State() != SubscriptionStateClosed {
		t.Fatal("last close must tear the subscription down")
	}
}

// A standby holder closing by id must not disturb the current delivery target.
func TestUnsubscribeHolderByID(t *testing.T) {
	rm := NewRelayManager(DefaultRelayManagerConfig(net.UDPAddr{}))
	rm.ctx = context.Background()
	key := SubscriptionKey{Source: netip.MustParseAddr("192.0.2.1"), Group: netip.MustParseAddr("239.0.0.1"), Port: 5000}
	var got []string
	cb := func(n string) SubscriptionCallbacks {
		return SubscriptionCallbacks{OnPacket: func([]byte, net.Addr) error { got = append(got, n); return nil }}
	}
	s, _, _ := rm.SubscribeHolder(key, cb("a"))
	_, idB, _ := rm.SubscribeHolder(key, cb("b"))
	if err := rm.UnsubscribeHolder(key, idB); err != nil {
		t.Fatal(err)
	}
	s.target().cb.OnPacket(nil, nil)
	if len(got) != 1 || got[0] != "a" || s.State() == SubscriptionStateClosed {
		t.Fatalf("standby close disturbed the target: got %v", got)
	}
}
