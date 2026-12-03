//go:build ios

package amt

import "net"

// iOS does not expose IPV6_MULTICAST_ALL; the kernel already scopes delivery
// to memberships on the socket.
func clearMulticastAll6(int, *net.UDPAddr) error { return nil }
