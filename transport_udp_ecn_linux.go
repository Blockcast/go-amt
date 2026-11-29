//go:build linux

package amt

import (
	"net"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// enableOuterECN asks for the relay socket's outer IP TOS / traffic class so
// RFC 6040 decapsulation can see a CE mark set on the tunnel path. A refusal is
// not an error: OuterECN then reports unavailable.
func enableOuterECN(sock int, v6 bool) {
	if v6 {
		_ = unix.SetsockoptInt(sock, unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS, 1)
		return
	}
	_ = enableRecvTOS(sock)
}

// outerECNState holds the ECN of the datagram Receive last returned. 0 is
// unavailable; otherwise 0x80|ECN.
type outerECNState struct {
	v   atomic.Uint32
	oob [128]byte // scratch for the single reader; avoids a per-datagram alloc
}

func (s *outerECNState) set(e ECN, ok bool) {
	if ok {
		s.v.Store(0x80 | uint32(e))
	} else {
		s.v.Store(0)
	}
}

func (s *outerECNState) get() (ECN, bool) {
	v := s.v.Load()
	return ECN(v & 0b11), v != 0
}

// receiveWithECN reads one datagram and its outer ECN from conn.
func receiveWithECN(conn net.PacketConn, buf []byte, st *outerECNState) (int, net.Addr, bool, error) {
	uc, ok := conn.(*net.UDPConn)
	if !ok {
		return 0, nil, false, nil
	}
	oob := st.oob[:]
	n, oobn, _, addr, err := uc.ReadMsgUDP(buf, oob)
	if err != nil {
		return n, nil, true, err
	}
	e, eok := ParseECN(oob[:oobn])
	st.set(e, eok)
	return n, addr, true, nil
}
