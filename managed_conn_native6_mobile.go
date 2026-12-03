//go:build android || ios

package amt

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv6"
)

// dialNativeMulticast6 is the mobile counterpart of the desktop IPv6 dial. The
// listener issues the platform MLDv2 join; probeJoin keeps the first packet so
// opening a native path cannot consume it from the caller.
func (mc *ManagedConn) dialNativeMulticast6(plan probePlan) (*ipv6.PacketConn, *pendingPacket, error) {
	dstAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(mc.GroupAddr, mc.GroupPort))
	conn, err := listenMulticastUDP6("udp6", mc.IFace, mc.SrcAddr, dstAddr, nil, mc.Timestamp, mc.TTL, ControlFlags6, mc.RcvBufBytes, mc.SndBufBytes)
	if err != nil {
		return nil, nil, err
	}
	if !plan.Probe {
		return conn, nil, nil
	}

	var src net.Addr
	pkt, err := mc.probeJoin(conn, plan, func(b []byte) (int, error) {
		n, _, s, err := conn.ReadFrom(b)
		src = s
		return n, err
	})
	if err != nil {
		return nil, nil, err
	}
	return conn, &pendingPacket{buf: pkt, src: src}, nil
}
