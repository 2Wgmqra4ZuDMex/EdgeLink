package protocol

import (
	"net"
	"strings"

	"golang.org/x/mod/semver"
)

// SupportsTunnelSalamander checks the version reported in auth.hello.
func SupportsTunnelSalamander(agentVersion string) bool {
	version := strings.TrimPrefix(strings.TrimSpace(agentVersion), "edgelink-agent/")
	version = "v" + strings.TrimPrefix(strings.TrimPrefix(version, "v"), "V")
	core, _, _ := strings.Cut(version, "+")
	return strings.Count(core, ".") == 2 && semver.IsValid(version) &&
		semver.Prerelease(version) == "" && semver.Compare(version, "v0.6.3") >= 0
}

// NormalizeQUICListenHost gives the center port checks and edge UDP listener
// lookup a common key. It also fixes localhost to IPv4 loopback on both ends.
func NormalizeQUICListenHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "localhost" {
		return "127.0.0.1"
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}
