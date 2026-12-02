package amt

import "strings"

// parseAndroidDNSProperties parses the stable getprop output format without
// depending on Android APIs in the core DRIAD implementation. Keeping this
// parser platform-neutral also makes the property-to-candidate contract
// testable on the host.
func parseAndroidDNSProperties(output string) []string {
	var servers []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "[net.dns") {
			continue
		}
		keyEnd := strings.Index(line, "]: [")
		if keyEnd < len("[net.dns") || !strings.HasSuffix(line, "]") {
			continue
		}
		key := line[len("["):keyEnd]
		const prefix = "net.dns"
		if len(key) != len(prefix)+1 || key[:len(prefix)] != prefix || key[len(prefix)] < '1' || key[len(prefix)] > '4' {
			continue
		}
		value := strings.TrimSpace(line[keyEnd+4 : len(line)-1])
		if value != "" {
			servers = append(servers, value)
		}
	}
	return servers
}
