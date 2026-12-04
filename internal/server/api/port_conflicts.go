package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/porthop"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/compiler"
)

func extractInboundHysteria2UDPRanges(in domain.Inbound) ([]porthop.Range, error) {
	if in.Protocol != domain.ProtocolHysteria2 {
		return nil, nil
	}

	ranges := make([]porthop.Range, 0, 4)
	if in.ListenPort >= 1 && in.ListenPort <= 65535 {
		ranges = append(ranges, porthop.Range{Start: in.ListenPort, End: in.ListenPort})
	}

	trimmed := strings.TrimSpace(in.SettingsJSON)
	if trimmed == "" || trimmed == "null" {
		return ranges, nil
	}

	var settings map[string]any
	if err := json.Unmarshal([]byte(trimmed), &settings); err != nil {
		return nil, fmt.Errorf("%w: inbound %q invalid settings_json: %v", domain.ErrInvalidInput, in.Tag, err)
	}
	if settings == nil {
		return nil, fmt.Errorf("%w: inbound %q settings_json must be a JSON object", domain.ErrInvalidInput, in.Tag)
	}

	for _, key := range []string{"port_hopping", "ports", "mport"} {
		rawVal, exists := settings[key]
		if !exists || rawVal == nil {
			continue
		}
		raw, ok := rawVal.(string)
		if !ok {
			return nil, fmt.Errorf("%w: inbound %q %s must be a string", domain.ErrInvalidInput, in.Tag, key)
		}
		if strings.TrimSpace(raw) == "" {
			continue
		}
		parsed, err := porthop.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: inbound %q %s: %v", domain.ErrInvalidInput, in.Tag, key, err)
		}
		ranges = append(ranges, parsed...)
	}

	return ranges, nil
}

func extractReverseTunnelEntryPublicUDPPort(tun domain.ReverseTunnel) (int, bool) {
	switch tun.Transport {
	case domain.TunnelTransportQUICMux:
		if p, ok := extractBindAddrPort(tun.EntryBindAddr); ok {
			return p, true
		}
		return parseTunnelEndpointPort(tun.EntryListenEndpoint, "quic")
	case domain.TunnelTransportWireGuard:
		return parseTunnelEndpointPort(tun.EntryListenEndpoint, "wg", "udp")
	default:
		return 0, false
	}
}

func parseTunnelEndpointPort(endpoint string, allowedSchemes ...string) (int, bool) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return 0, false
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		scheme := strings.ToLower(raw[:idx])
		allowed := false
		for _, s := range allowedSchemes {
			if scheme == s {
				allowed = true
				break
			}
		}
		if !allowed {
			return 0, false
		}
		raw = raw[idx+3:]
	}
	if strings.ContainsAny(raw, "/?#") {
		return 0, false
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || strings.TrimSpace(host) == "" {
		return 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func inboundCoversLoopback(listen string) bool {
	l := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(listen), "["), "]"))
	if l == "" || l == "localhost" {
		return true
	}
	ip := net.ParseIP(l)
	if ip == nil {
		return false
	}
	return ip.IsUnspecified() || (ip.To4() != nil && ip.To4().IsLoopback())
}

func normalizeListenerHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "localhost" {
		return "127.0.0.1"
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
		return ip.String()
	}
	return h
}

func isLoopbackListenerHost(normHost string) bool {
	if normHost == "localhost" {
		return true
	}
	ip := net.ParseIP(normHost)
	return ip != nil && ip.IsLoopback()
}

func extractWSSBindAddrHostPort(bindAddr string) (host string, port int, ok bool) {
	raw := strings.TrimSpace(bindAddr)
	if raw == "" {
		return "", 0, false
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		scheme := strings.ToLower(raw[:idx])
		if scheme != "http" && scheme != "ws" {
			return "", 0, false
		}
		raw = raw[idx+3:]
	}
	if strings.ContainsAny(raw, "/?#") {
		return "", 0, false
	}
	h, portStr, err := net.SplitHostPort(raw)
	if err != nil || strings.TrimSpace(h) == "" {
		return "", 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, false
	}
	return normalizeListenerHost(h), p, true
}

func wssTLSModeLabel(useTLS bool) string {
	if useTLS {
		return "wss"
	}
	return "ws"
}

func normalizeWSSTunnelListener(tun domain.ReverseTunnel) (listenerAddr string, useTLS bool, wsPath string, ok bool) {
	if tun.Transport != domain.TunnelTransportWSSYamux {
		return "", false, "", false
	}
	u, err := url.Parse(strings.TrimSpace(tun.EntryListenEndpoint))
	if err != nil {
		return "", false, "", false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "https":
		scheme = "wss"
	case "http":
		scheme = "ws"
	case "wss", "ws":
	default:
		return "", false, "", false
	}
	host := normalizeListenerHost(u.Hostname())
	if host == "" {
		return "", false, "", false
	}
	wsPath = u.Path
	if wsPath == "" {
		wsPath = "/"
	}
	useTLS = scheme == "wss"

	if strings.TrimSpace(tun.EntryBindAddr) != "" {
		bindHost, bindPort, bindOK := extractWSSBindAddrHostPort(tun.EntryBindAddr)
		if !bindOK {
			return "", false, "", false
		}
		if isLoopbackListenerHost(bindHost) {
			useTLS = false
		}
		return net.JoinHostPort(bindHost, strconv.Itoa(bindPort)), useTLS, wsPath, true
	}

	portStr := strings.TrimSpace(u.Port())
	if portStr == "" {
		if useTLS {
			portStr = "443"
		} else {
			portStr = "80"
		}
	} else {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", false, "", false
		}
		portStr = strconv.Itoa(port)
	}
	return net.JoinHostPort(host, portStr), useTLS, wsPath, true
}

func extractWSSLoopbackListenerPort(tun domain.ReverseTunnel) (int, bool) {
	if tun.Transport != domain.TunnelTransportWSSYamux {
		return 0, false
	}
	if strings.TrimSpace(tun.EntryBindAddr) != "" {
		bindHost, bindPort, ok := extractWSSBindAddrHostPort(tun.EntryBindAddr)
		if !ok || !inboundCoversLoopback(bindHost) {
			return 0, false
		}
		return bindPort, true
	}
	listenerAddr, _, _, ok := normalizeWSSTunnelListener(tun)
	if !ok {
		return 0, false
	}
	host, portStr, err := net.SplitHostPort(listenerAddr)
	if err != nil || !inboundCoversLoopback(host) {
		return 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func normalizeWSSTunnelListenerAndPath(tun domain.ReverseTunnel) (listenerKey, wsPath string, ok bool) {
	listenerAddr, _, wsPath, ok := normalizeWSSTunnelListener(tun)
	return listenerAddr, wsPath, ok
}

func portInRanges(port int, ranges []porthop.Range) (porthop.Range, bool) {
	for _, r := range ranges {
		if port >= r.Start && port <= r.End {
			return r, true
		}
	}
	return porthop.Range{}, false
}

func formatPortRange(r porthop.Range) string {
	if r.Start == r.End {
		return strconv.Itoa(r.Start)
	}
	return fmt.Sprintf("%d-%d", r.Start, r.End)
}

func tunnelObfsDisplayLabel(o domain.TunnelObfsType) string {
	if o == "" {
		return "none"
	}
	return string(o)
}

func checkTunnelPortConflicts(entryInbounds []domain.Inbound, entryTunnels []domain.ReverseTunnel, candidate *domain.ReverseTunnel, excludeTunnelID string) error {
	return checkTunnelPortConflictsWithObfs(entryInbounds, entryTunnels, candidate, excludeTunnelID, nil, "")
}

func (s *Server) checkReverseTunnelPorts(ctx context.Context, inbounds []domain.Inbound, tunnels []domain.ReverseTunnel, candidate *domain.ReverseTunnel, target domain.Inbound, excludeID, obfsPassword string) error {
	resolved := *candidate
	resolved.Protocols = resolvedTunnelProtocolMode(resolved.Protocols, target.Protocol)
	existing := append([]domain.ReverseTunnel(nil), tunnels...)
	publicPort, _ := extractReverseTunnelEntryPublicUDPPort(resolved)
	for i := range existing {
		tun := &existing[i]
		if !tun.Enabled || tun.ID == excludeID || tun.EntryMachineID != resolved.EntryMachineID || tun.EntryLocalPort != publicPort || (tun.Protocols != "" && tun.Protocols != domain.TunnelProtocolAuto) {
			continue
		}
		inbound, err := s.store.GetInbound(ctx, tun.TargetInboundID)
		if err != nil {
			return err
		}
		tun.Protocols = resolvedTunnelProtocolMode(tun.Protocols, inbound.Protocol)
	}
	return checkTunnelPortConflictsWithObfs(inbounds, existing, &resolved, excludeID, s.cfg.MasterKey, obfsPassword)
}

func resolvedTunnelProtocolMode(mode domain.TunnelProtocolMode, target domain.InboundProtocol) domain.TunnelProtocolMode {
	protocols := compiler.ResolveTunnelProtocols(mode, target)
	if len(protocols) == 2 {
		return domain.TunnelProtocolTCPUDP
	}
	return domain.TunnelProtocolMode(protocols[0])
}

func tunnelHasUDPForward(tun domain.ReverseTunnel) bool {
	return (tun.Transport == domain.TunnelTransportQUICMux || tun.Transport == domain.TunnelTransportWSSYamux) && tun.Protocols != domain.TunnelProtocolTCP
}

func tunnelUDPListenerHost(tun domain.ReverseTunnel) string {
	if tun.Transport == domain.TunnelTransportWireGuard {
		return "0.0.0.0"
	}
	address := strings.TrimSpace(tun.EntryBindAddr)
	if address == "" {
		address = strings.TrimSpace(tun.EntryListenEndpoint)
		if _, hostPort, found := strings.Cut(address, "://"); found {
			address = hostPort
		}
	}
	host, _, _ := net.SplitHostPort(address)
	return protocol.NormalizeQUICListenHost(host)
}

func udpListenerHostsOverlap(a, b string) bool {
	ipA, ipB := net.ParseIP(a), net.ParseIP(b)
	// A hostname can resolve to the other address or fall back to the wildcard.
	if ipA == nil || ipB == nil || ipA.IsUnspecified() || ipB.IsUnspecified() {
		return true
	}
	if (ipA.To4() == nil) != (ipB.To4() == nil) {
		return false
	}
	return ipA.Equal(ipB)
}

func checkTunnelLoopbackUDPConflicts(tunnels []domain.ReverseTunnel, candidate domain.ReverseTunnel, excludeID string) error {
	if !tunnelHasUDPForward(candidate) {
		return nil
	}
	if port, ok := extractReverseTunnelEntryPublicUDPPort(candidate); ok && port == candidate.EntryLocalPort && udpListenerHostsOverlap(tunnelUDPListenerHost(candidate), "127.0.0.1") {
		return fmt.Errorf("%w: public UDP listener port %d overlaps this tunnel's loopback UDP forwarding port", domain.ErrConflict, port)
	}
	for _, other := range tunnels {
		if !other.Enabled || other.ID == excludeID || other.EntryMachineID != candidate.EntryMachineID {
			continue
		}
		if port, ok := extractReverseTunnelEntryPublicUDPPort(other); ok && port == candidate.EntryLocalPort && udpListenerHostsOverlap(tunnelUDPListenerHost(other), "127.0.0.1") {
			return fmt.Errorf("%w: loopback UDP forwarding port %d overlaps tunnel %q public UDP listener", domain.ErrConflict, port, other.Name)
		}
	}
	return nil
}

func checkTunnelPortConflictsWithObfs(entryInbounds []domain.Inbound, entryTunnels []domain.ReverseTunnel, candidate *domain.ReverseTunnel, excludeTunnelID string, decryptKey []byte, candidateObfsPassword string) error {
	if candidate == nil {
		return nil
	}

	for _, existing := range entryTunnels {
		if excludeTunnelID != "" && existing.ID == excludeTunnelID {
			continue
		}
		if existing.EntryMachineID != candidate.EntryMachineID {
			continue
		}
		if existing.EntryLocalPort == candidate.EntryLocalPort {
			return fmt.Errorf("%w: entry_local_port %d is already used by tunnel %q on machine %s",
				domain.ErrConflict, candidate.EntryLocalPort, existing.Name, candidate.EntryMachineID)
		}
		if existing.Enabled {
			if listenerPort, ok := extractWSSLoopbackListenerPort(existing); ok && candidate.EntryLocalPort == listenerPort {
				return fmt.Errorf("%w: entry_local_port %d collides with enabled wss_yamux tunnel %q listener port %d on machine %s",
					domain.ErrConflict, candidate.EntryLocalPort, existing.Name, listenerPort, candidate.EntryMachineID)
			}
		}
	}

	for _, in := range entryInbounds {
		if !in.Enabled || !inboundCoversLoopback(in.Listen) {
			continue
		}
		if in.ListenPort == candidate.EntryLocalPort {
			return fmt.Errorf("%w: entry_local_port %d collides with enabled inbound %q (%s:%d) on machine %s",
				domain.ErrConflict, candidate.EntryLocalPort, in.Tag, in.Listen, in.ListenPort, candidate.EntryMachineID)
		}
	}

	if !candidate.Enabled {
		return nil
	}
	candPort, hasPublicUDP := extractReverseTunnelEntryPublicUDPPort(*candidate)
	candHost := tunnelUDPListenerHost(*candidate)
	if err := checkTunnelLoopbackUDPConflicts(entryTunnels, *candidate, excludeTunnelID); err != nil {
		return err
	}
	for _, existing := range entryTunnels {
		if !existing.Enabled || existing.ID == excludeTunnelID || existing.EntryMachineID != candidate.EntryMachineID {
			continue
		}
		if hasPublicUDP && candPort == existing.EntryLocalPort && tunnelHasUDPForward(existing) && udpListenerHostsOverlap(candHost, "127.0.0.1") {
			return fmt.Errorf("%w: public UDP listener port %d overlaps tunnel %q loopback UDP forwarding", domain.ErrConflict, candPort, existing.Name)
		}
	}

	switch candidate.Transport {
	case domain.TunnelTransportQUICMux, domain.TunnelTransportWireGuard:
		if !hasPublicUDP {
			return nil
		}
		for _, in := range entryInbounds {
			if !in.Enabled || in.Protocol != domain.ProtocolHysteria2 {
				continue
			}
			ranges, err := extractInboundHysteria2UDPRanges(in)
			if err != nil {
				// Skip malformed stored inbounds safely so unrelated tunnel creation is not blocked.
				continue
			}
			if r, hit := portInRanges(candPort, ranges); hit {
				return fmt.Errorf("%w: %s public UDP port %d overlaps enabled Hysteria2 inbound %q port/hopping range %s on machine %s",
					domain.ErrConflict, candidate.Transport, candPort, in.Tag, formatPortRange(r), candidate.EntryMachineID)
			}
		}

		for _, existing := range entryTunnels {
			if excludeTunnelID != "" && existing.ID == excludeTunnelID {
				continue
			}
			if !existing.Enabled || existing.EntryMachineID != candidate.EntryMachineID {
				continue
			}
			existPort, existOK := extractReverseTunnelEntryPublicUDPPort(existing)
			if !existOK || existPort != candPort {
				continue
			}
			if candidate.Transport == domain.TunnelTransportWireGuard {
				if existing.Transport == domain.TunnelTransportWireGuard || existing.Transport == domain.TunnelTransportQUICMux {
					return fmt.Errorf("%w: wireguard public UDP port %d collides with enabled %s tunnel %q on machine %s",
						domain.ErrConflict, candPort, existing.Transport, existing.Name, candidate.EntryMachineID)
				}
			} else if existing.Transport == domain.TunnelTransportWireGuard {
				return fmt.Errorf("%w: quic_mux public UDP port %d collides with enabled wireguard tunnel %q on machine %s",
					domain.ErrConflict, candPort, existing.Name, candidate.EntryMachineID)
			} else if candidate.Transport == domain.TunnelTransportQUICMux && existing.Transport == domain.TunnelTransportQUICMux {
				existingHost := tunnelUDPListenerHost(existing)
				if !udpListenerHostsOverlap(candHost, existingHost) {
					continue
				}
				if candHost != existingHost && net.ParseIP(candHost) != nil && net.ParseIP(existingHost) != nil {
					return fmt.Errorf("%w: quic_mux UDP port %d has overlapping listener addresses with tunnel %q", domain.ErrConflict, candPort, existing.Name)
				}
				candObfs := domain.TunnelObfsType(strings.ToLower(strings.TrimSpace(string(candidate.ObfsType))))
				existObfs := domain.TunnelObfsType(strings.ToLower(strings.TrimSpace(string(existing.ObfsType))))
				if candObfs != existObfs {
					return fmt.Errorf("%w: quic_mux public UDP port %d obfs_type (%s) collides with enabled tunnel %q (%s) on machine %s",
						domain.ErrConflict, candPort, tunnelObfsDisplayLabel(candObfs), existing.Name, tunnelObfsDisplayLabel(existObfs), candidate.EntryMachineID)
				}
				if candObfs == domain.TunnelObfsSalamander {
					candPass := candidateObfsPassword
					if candPass == "" && strings.TrimSpace(candidate.SecretEnc) != "" {
						if len(decryptKey) != 32 {
							return fmt.Errorf("verify candidate quic_mux UDP port %d salamander parity: missing 32-byte decrypt key", candPort)
						}
						candBundle, dErr := compiler.DecryptTunnelSecrets(decryptKey, candidate.SecretEnc)
						if dErr != nil {
							return fmt.Errorf("verify candidate quic_mux UDP port %d salamander parity: %v", candPort, dErr)
						}
						candPass = candBundle.ObfsPassword
					}
					if strings.TrimSpace(candPass) == "" {
						return fmt.Errorf("%w: salamander obfuscation requires obfs_password", domain.ErrInvalidInput)
					}
					if len(decryptKey) != 32 || strings.TrimSpace(existing.SecretEnc) == "" {
						return fmt.Errorf("verify shared quic_mux UDP port %d salamander parity with tunnel %q: missing encrypted secret or key", candPort, existing.Name)
					}
					existBundle, dErr := compiler.DecryptTunnelSecrets(decryptKey, existing.SecretEnc)
					if dErr != nil {
						return fmt.Errorf("verify shared quic_mux UDP port %d salamander parity with tunnel %q: %v", candPort, existing.Name, dErr)
					}
					if strings.TrimSpace(existBundle.ObfsPassword) == "" {
						return fmt.Errorf("verify shared quic_mux UDP port %d salamander parity with tunnel %q: empty stored obfs_password", candPort, existing.Name)
					}
					if subtle.ConstantTimeCompare([]byte(candPass), []byte(existBundle.ObfsPassword)) != 1 {
						return fmt.Errorf("%w: quic_mux public UDP port %d salamander obfs_password collides with enabled tunnel %q on machine %s",
							domain.ErrConflict, candPort, existing.Name, candidate.EntryMachineID)
					}
				}
			}
		}

	case domain.TunnelTransportWSSYamux:
		if listenerPort, ok := extractWSSLoopbackListenerPort(*candidate); ok {
			if candidate.EntryLocalPort == listenerPort {
				return fmt.Errorf("%w: wss_yamux listener port %d collides with entry_local_port on machine %s",
					domain.ErrConflict, listenerPort, candidate.EntryMachineID)
			}
			for _, existing := range entryTunnels {
				if excludeTunnelID != "" && existing.ID == excludeTunnelID {
					continue
				}
				if existing.EntryMachineID != candidate.EntryMachineID {
					continue
				}
				if existing.EntryLocalPort == listenerPort {
					return fmt.Errorf("%w: wss_yamux listener port %d collides with tunnel %q entry_local_port on machine %s",
						domain.ErrConflict, listenerPort, existing.Name, candidate.EntryMachineID)
				}
			}
			for _, in := range entryInbounds {
				if !in.Enabled || !inboundCoversLoopback(in.Listen) {
					continue
				}
				if in.ListenPort == listenerPort {
					return fmt.Errorf("%w: wss_yamux listener port %d collides with enabled inbound %q (%s:%d) on machine %s",
						domain.ErrConflict, listenerPort, in.Tag, in.Listen, in.ListenPort, candidate.EntryMachineID)
				}
			}
		}

		candListener, candUseTLS, candPath, ok := normalizeWSSTunnelListener(*candidate)
		if !ok {
			return nil
		}
		for _, existing := range entryTunnels {
			if excludeTunnelID != "" && existing.ID == excludeTunnelID {
				continue
			}
			if !existing.Enabled || existing.EntryMachineID != candidate.EntryMachineID || existing.Transport != domain.TunnelTransportWSSYamux {
				continue
			}
			existListener, existUseTLS, existPath, existOK := normalizeWSSTunnelListener(existing)
			if !existOK || existListener != candListener {
				continue
			}
			if existUseTLS != candUseTLS {
				return fmt.Errorf("%w: wss_yamux listener %s TLS mode (%s) collides with enabled tunnel %q (%s) on machine %s",
					domain.ErrConflict, candListener, wssTLSModeLabel(candUseTLS), existing.Name, wssTLSModeLabel(existUseTLS), candidate.EntryMachineID)
			}
			if existPath == candPath {
				return fmt.Errorf("%w: wss_yamux listener %s path %q collides with enabled tunnel %q on machine %s",
					domain.ErrConflict, candListener, candPath, existing.Name, candidate.EntryMachineID)
			}
		}
	}

	return nil
}

func checkInboundPortConflictsWithTunnels(machineTunnels []domain.ReverseTunnel, candidate domain.Inbound) error {
	var hy2Ranges []porthop.Range
	if candidate.Protocol == domain.ProtocolHysteria2 {
		var err error
		hy2Ranges, err = extractInboundHysteria2UDPRanges(candidate)
		if err != nil {
			return err
		}
	}

	if !candidate.Enabled {
		return nil
	}

	for _, t := range machineTunnels {
		if !t.Enabled || t.EntryMachineID != candidate.MachineID {
			continue
		}
		if inboundCoversLoopback(candidate.Listen) && t.EntryLocalPort == candidate.ListenPort {
			return fmt.Errorf("%w: inbound %q listen_port %d collides with enabled reverse tunnel %q entry_local_port on machine %s",
				domain.ErrConflict, candidate.Tag, candidate.ListenPort, t.Name, candidate.MachineID)
		}
		if inboundCoversLoopback(candidate.Listen) {
			if listenerPort, ok := extractWSSLoopbackListenerPort(t); ok && listenerPort == candidate.ListenPort {
				return fmt.Errorf("%w: inbound %q listen_port %d collides with enabled wss_yamux tunnel %q listener port %d on machine %s",
					domain.ErrConflict, candidate.Tag, candidate.ListenPort, t.Name, listenerPort, candidate.MachineID)
			}
		}
		if candidate.Protocol == domain.ProtocolHysteria2 {
			if t.Transport == domain.TunnelTransportQUICMux || t.Transport == domain.TunnelTransportWireGuard {
				if tunPort, ok := extractReverseTunnelEntryPublicUDPPort(t); ok {
					if r, hit := portInRanges(tunPort, hy2Ranges); hit {
						return fmt.Errorf("%w: Hysteria2 inbound %q UDP port/range %s collides with enabled %s tunnel %q on port %d (machine %s)",
							domain.ErrConflict, candidate.Tag, formatPortRange(r), t.Transport, t.Name, tunPort, candidate.MachineID)
					}
				}
			}
		}
	}

	return nil
}
