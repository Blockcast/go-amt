//go:build !android

package amt

func platformDNSServers() []string { return nil }
