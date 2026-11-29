package amt

import (
	"net"
	"net/netip"
	"testing"

	m "github.com/blockcast/go-amt/messages"
)

// The outer mark reaches the caller only through RFC 6040, and only when the
// caller asked for ECN; with the option off the inner field is delivered as today.
func TestOuterECNDecapOnRoute(t *testing.T) {
	type row struct {
		req          bool
		outer, inner ECN
		want         ECN
		delivered    bool
	}
	for _, r := range []row{
		{true, CE, ECT0, CE, true},
		{true, CE, NotECT, 0, false}, // the dropped pair
		{true, ECT1, ECT0, ECT0, true},
		{true, NotECT, ECT1, ECT1, true},
		{false, CE, ECT0, ECT0, true}, // option off: inner as today
		{false, CE, NotECT, NotECT, true},
	} {
		cfg := DefaultRelayManagerConfig(net.UDPAddr{})
		cfg.RequestECN = r.req
		rm := NewRelayManager(cfg)
		key := SubscriptionKey{Source: netip.MustParseAddr("192.0.2.1"), Group: netip.MustParseAddr("239.0.0.1"), Port: 5000}
		sub := &Subscription{key: key, dataChan: make(chan *DataPacket, 1)}
		sub.state.Store(SubscriptionStateActive)
		rm.subscriptions.Store(key, sub)
		pkt := multicastDataPacket(t, []byte("x"))
		pkt[m.DataMsgHdrLen+1] = byte(r.inner)
		rm.outerECN, rm.outerECNOK = r.outer, true
		rm.routeDataToSubscription(pkt)
		select {
		case got := <-sub.dataChan:
			if !r.delivered || got.ECN != r.want || !got.ECNOK {
				t.Errorf("%+v: got ecn=%d ok=%v", r, got.ECN, got.ECNOK)
			}
		default:
			if r.delivered {
				t.Errorf("%+v: dropped", r)
			}
		}
	}
}
