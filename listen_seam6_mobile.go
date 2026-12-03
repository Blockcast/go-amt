//go:build android || ios

package amt

// Keep the mobile IPv6 join replaceable in tests, matching the desktop seam.
var listenMulticastUDP6 = ListenMulticastUDP6
