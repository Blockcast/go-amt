//go:build !android

package amt

import "context"

func platformDNSServers(context.Context) []string { return nil }
