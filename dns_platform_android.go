//go:build android

package amt

import (
	"context"
	"os/exec"
	"time"
)

// platformDNSServers returns Android's currently selected network DNS
// servers. Android does not guarantee that an app-visible /etc/resolv.conf is
// populated; net.dns1..4 are best-effort platform resolver properties. They
// are global properties rather than a per-Network API, so resolv.conf entries
// are also retained as candidates by systemDNSServers. getprop is an Android
// platform command with fixed arguments, so this does not execute
// application-controlled input.
func platformDNSServers() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/system/bin/getprop").Output()
	if err != nil {
		return nil
	}
	return parseAndroidDNSProperties(string(output))
}
