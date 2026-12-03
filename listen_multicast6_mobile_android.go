//go:build android

package amt

import (
	"errors"
	"fmt"
	"log/slog"
	"net"

	"golang.org/x/sys/unix"
)

// clearMulticastAll6 keeps an Android IPv6 listener limited to the groups it
// joins. Android defaults IPV6_MULTICAST_ALL to host-wide delivery, just as it
// defaults IP_MULTICAST_ALL for IPv4.
func clearMulticastAll6(fd int, gaddr *net.UDPAddr) error {
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_ALL, 0); err != nil {
		if !errors.Is(err, unix.ENOPROTOOPT) {
			return fmt.Errorf("could not clear IPV6_MULTICAST_ALL: %w", err)
		}
		slog.Warn("amt: IPV6_MULTICAST_ALL unsupported, host-wide delivery stays on: this socket also receives groups other sockets joined on its port",
			"group", gaddr.IP, "port", gaddr.Port)
	}
	return nil
}
