//go:build android

package amt

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"
)

var (
	platformDNSMu       sync.Mutex
	platformDNSCache    []string
	platformDNSCacheAt  time.Time
	platformDNSCacheTTL = 5 * time.Second
)

// platformDNSServers returns Android's currently selected network DNS
// servers. Android does not guarantee that an app-visible /etc/resolv.conf is
// populated; net.dns1..4 are best-effort platform resolver properties. They
// are global properties rather than a per-Network API, so resolv.conf entries
// are also retained as candidates by systemDNSServers. Querying only the four
// documented properties avoids dumping the full Android property set on every
// DRIAD lookup. The short cache avoids spawning four processes for each query
// while still following network changes promptly.
func platformDNSServers(ctx context.Context) []string {
	now := time.Now()
	platformDNSMu.Lock()
	defer platformDNSMu.Unlock()
	if now.Sub(platformDNSCacheAt) < platformDNSCacheTTL {
		return append([]string(nil), platformDNSCache...)
	}

	queryCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	var servers []string
	for _, property := range []string{"net.dns1", "net.dns2", "net.dns3", "net.dns4"} {
		output, err := exec.CommandContext(queryCtx, "/system/bin/getprop", property).Output()
		if err == nil {
			if server := strings.TrimSpace(string(output)); server != "" {
				servers = append(servers, server)
			}
		}
		if queryCtx.Err() != nil {
			break
		}
	}
	if queryCtx.Err() == nil {
		platformDNSCache = append([]string(nil), servers...)
		platformDNSCacheAt = time.Now()
	}
	return servers
}
