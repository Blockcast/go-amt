//go:build ((linux || darwin) && !ios && !android && cgo && !purego) || android || ios

package amt

// newManagedConn is shared by the two MulticastConn builds that delegate to
// ManagedConn, conn.go and conn_mobile.go, so the cgo lane's test of it also
// covers the mobile build, which CI only type-checks.
func (mc *MulticastConn) newManagedConn() *ManagedConn {
	return &ManagedConn{
		RelayAddr:             mc.RelayAddr,
		SrcAddr:               mc.SrcAddr,
		GroupAddr:             mc.GroupAddr,
		GroupPort:             mc.GroupPort,
		TTL:                   mc.TTL,
		IFace:                 mc.IFace,
		Timeout:               mc.Timeout,
		ProbeWindow:           mc.ProbeWindow,
		RelayHandshakeTimeout: mc.RelayHandshakeTimeout,
		Timestamp:             mc.Timestamp,
		RcvBufBytes:           mc.RcvBufBytes,
		SndBufBytes:           mc.SndBufBytes,
		SilenceLimit:          mc.SilenceLimit,
		SilenceAnswer:         mc.SilenceAnswer,
		Mode:                  mc.Mode,
		EnableDRIAD:           mc.EnableDRIAD,
		DNSServers:            append([]string(nil), mc.DNSServers...),
		DoHServers:            append([]string(nil), mc.DoHServers...),
	}
}
