//go:build !linux

package amt

import "net"

func enableOuterECN(sock int, v6 bool) {}

type outerECNState struct{}

func (s *outerECNState) get() (ECN, bool) { return 0, false }

func receiveWithECN(conn net.PacketConn, buf []byte, st *outerECNState) (int, net.Addr, bool, error) {
	return 0, nil, false, nil
}
