//go:build android || ios

package amt

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/bpf"
	"golang.org/x/net/ipv6"
)

// ListenMulticastUDP6 listens for IPv6 multicast on Android and iOS. The
// mobile listener uses Go's portable UDP socket path, then asks x/net/ipv6 for
// an MLDv2 source-specific join (or an ASM join when no source is supplied).
// It mirrors ListenMulticastUDP4; the two paths differ only in the socket
// family and multicast control methods.
func ListenMulticastUDP6(network string, ifi *net.Interface, saddr netip.Addr, gaddr *net.UDPAddr, f []bpf.RawInstruction, timestamp bool, hoplimit int, flags6 ipv6.ControlFlags, rcvBufBytes int, sndBufBytes int) (*ipv6.PacketConn, error) {
	if gaddr == nil || gaddr.IP.To4() != nil || gaddr.IP.To16() == nil {
		return nil, errors.New("invalid ipv6 address")
	}
	if len(f) > 0 {
		return nil, fmt.Errorf("mobile native multicast does not support BPF filters")
	}

	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var controlErr error
			if err := c.Control(func(fd uintptr) {
				controlErr = applyForcedBuffers(int(fd), rcvBufBytes, sndBufBytes)
				if controlErr == nil {
					controlErr = clearMulticastAll6(int(fd), gaddr)
				}
				if controlErr != nil || !timestamp {
					return
				}
				// Timestamps are diagnostic only on mobile; do not make a
				// receiver fail when the platform omits SO_TIMESTAMP.
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TIMESTAMP, 1)
			}); err != nil {
				return err
			}
			return controlErr
		},
	}

	pc, err := lc.ListenPacket(context.Background(), network, gaddr.String())
	if err != nil {
		return nil, fmt.Errorf("could not listen multicast udp6: %w", err)
	}
	conn := ipv6.NewPacketConn(pc)
	closeOnErr := func(err error) (*ipv6.PacketConn, error) {
		_ = conn.Close()
		return nil, err
	}

	if ifi != nil {
		if err := conn.SetMulticastInterface(ifi); err != nil {
			return closeOnErr(fmt.Errorf("set multicast interface: %w", err))
		}
	}
	if err := conn.SetMulticastLoopback(true); err != nil {
		return closeOnErr(fmt.Errorf("could not enable multicast loopback: %w", err))
	}
	if err := conn.SetMulticastHopLimit(hoplimit); err != nil {
		return closeOnErr(fmt.Errorf("could not set multicast hop limit: %w", err))
	}
	if flags6 != 0 {
		if err := conn.SetControlMessage(flags6, true); err != nil {
			return closeOnErr(err)
		}
	}

	if saddr.IsValid() && !saddr.IsUnspecified() {
		srcAddr := &net.IPAddr{IP: saddr.AsSlice(), Zone: saddr.Zone()}
		if err := conn.JoinSourceSpecificGroup(ifi, gaddr, srcAddr); err == nil {
			return conn, nil
		} else if !canFallbackToASM(err) {
			return closeOnErr(fmt.Errorf("join ssg (%s): %w", saddr.String(), err))
		}
	}

	if err := conn.JoinGroup(ifi, gaddr); err != nil {
		return closeOnErr(fmt.Errorf("join group: %w", err))
	}
	return conn, nil
}
