package compiler

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
)

const (
	totalTunnelSlash30Blocks = 16384 // 10.201.0.0/16 divided into /30 blocks
	maxQUICBandwidthMbps     = 10000
)

// TunnelSecretBundle holds the encrypted peer-to-peer cryptographic material
// and tunnel overlay IP allocation stored in reverse_tunnels.secret_enc.
type TunnelSecretBundle struct {
	EntryPrivateKey  string `json:"entry_private_key"`
	EntryPublicKey   string `json:"entry_public_key"`
	TargetPrivateKey string `json:"target_private_key"`
	TargetPublicKey  string `json:"target_public_key"`
	EntryTunnelIP    string `json:"entry_tunnel_ip"`
	TargetTunnelIP   string `json:"target_tunnel_ip"`
	SharedToken      string `json:"shared_token"`
	ObfsPassword     string `json:"obfs_password,omitempty"`
}

// TunnelCompileInput supplies a machine's reverse tunnels and lookup data for compilation.
type TunnelCompileInput struct {
	Machine      domain.Machine
	Tunnels      []domain.ReverseTunnel
	InboundsByID map[string]domain.Inbound
	CertPaths    map[string]CertPaths
	DecryptKey   []byte
}

// CompiledMachineTunnels contains desired-state tunnels for wss_yamux and synthetic
// sing-box configuration blocks for native WireGuard tunnels.
type CompiledMachineTunnels struct {
	DesiredTunnels      []protocol.DesiredTunnel
	SyntheticInbounds   []map[string]any
	SyntheticOutbounds  []map[string]any
	SyntheticEndpoints  []map[string]any
	SyntheticRouteRules []map[string]any
}

// EncryptTunnelSecrets encrypts a TunnelSecretBundle as base64 AES-256-GCM ciphertext.
func EncryptTunnelSecrets(key []byte, b TunnelSecretBundle) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("%w: tunnel secret encryption key must be 32 bytes", domain.ErrInvalidInput)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return "", fmt.Errorf("compiler: marshal tunnel secret bundle: %w", err)
	}
	enc, err := crypto.EncryptAESGCM(key, raw)
	if err != nil {
		return "", fmt.Errorf("%w: encrypt tunnel secret bundle: %v", domain.ErrInvalidInput, err)
	}
	return enc, nil
}

// DecryptTunnelSecrets decrypts a base64 AES-256-GCM ciphertext into a TunnelSecretBundle.
func DecryptTunnelSecrets(key []byte, enc string) (TunnelSecretBundle, error) {
	var b TunnelSecretBundle
	if len(key) != 32 {
		return b, fmt.Errorf("%w: tunnel secret decryption key must be 32 bytes", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(enc) == "" {
		return b, fmt.Errorf("%w: tunnel secret_enc must not be empty", domain.ErrInvalidInput)
	}
	raw, err := crypto.DecryptAESGCM(key, enc)
	if err != nil {
		return b, fmt.Errorf("%w: decrypt tunnel secret bundle: %v", domain.ErrInvalidInput, err)
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, fmt.Errorf("%w: decode tunnel secret bundle: %v", domain.ErrInvalidInput, err)
	}
	return b, nil
}

// AllocateTunnelSubnet deterministically allocates a non-overlapping /30 subnet inside
// 10.201.0.0/16 (returning the .1 Entry IP and .2 Target IP, avoiding .0 network and .3 broadcast).
// When usedSubnets is non-nil, the allocated /30 CIDR is recorded into it.
func AllocateTunnelSubnet(tunnelID string, usedSubnets map[string]struct{}) (entryIP, targetIP string) {
	sum := sha256.Sum256([]byte(tunnelID))
	start := int(binary.BigEndian.Uint16(sum[:2]) % totalTunnelSlash30Blocks)

	for step := 0; step < totalTunnelSlash30Blocks; step++ {
		idx := (start + step) % totalTunnelSlash30Blocks
		third := (idx * 4) >> 8
		fourthBase := (idx * 4) & 0xff
		cidr := fmt.Sprintf("10.201.%d.%d/30", third, fourthBase)
		eIP := fmt.Sprintf("10.201.%d.%d", third, fourthBase+1)
		tIP := fmt.Sprintf("10.201.%d.%d", third, fourthBase+2)

		if usedSubnets != nil {
			if isSubnetOrIPUsed(usedSubnets, cidr, eIP, tIP) {
				continue
			}
			usedSubnets[cidr] = struct{}{}
		}
		return eIP, tIP
	}

	// Exhausted all 16,384 /30 blocks (unreachable in normal operation).
	return "10.201.255.253", "10.201.255.254"
}

func isSubnetOrIPUsed(used map[string]struct{}, cidr, entryIP, targetIP string) bool {
	for _, k := range []string{
		cidr,
		entryIP,
		targetIP,
		entryIP + "/30",
		targetIP + "/30",
		entryIP + "/32",
		targetIP + "/32",
	} {
		if _, exists := used[k]; exists {
			return true
		}
	}
	return false
}

// CompileMachineTunnels compiles all enabled reverse tunnels involving input.Machine
// into DesiredTunnels (for wss_yamux) and synthetic sing-box components (for wireguard).
func CompileMachineTunnels(ctx context.Context, input TunnelCompileInput) (*CompiledMachineTunnels, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	machineID := strings.TrimSpace(input.Machine.ID)
	if machineID == "" {
		return nil, fmt.Errorf("%w: machine ID must not be empty", domain.ErrInvalidInput)
	}

	tunnels := make([]domain.ReverseTunnel, 0, len(input.Tunnels))
	for _, tun := range input.Tunnels {
		if !tun.Enabled {
			continue
		}
		if tun.EntryMachineID != machineID && tun.TargetMachineID != machineID {
			continue
		}
		tunnels = append(tunnels, tun)
	}

	sort.Slice(tunnels, func(i, j int) bool {
		if !tunnels[i].CreatedAt.Equal(tunnels[j].CreatedAt) {
			return tunnels[i].CreatedAt.Before(tunnels[j].CreatedAt)
		}
		return tunnels[i].ID < tunnels[j].ID
	})

	out := &CompiledMachineTunnels{}
	for _, tun := range tunnels {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(tun.ID) == "" {
			return nil, fmt.Errorf("%w: reverse tunnel id must not be empty", domain.ErrInvalidInput)
		}
		if strings.TrimSpace(tun.EntryMachineID) == "" || strings.TrimSpace(tun.TargetMachineID) == "" {
			return nil, fmt.Errorf("%w: reverse tunnel %q requires entry and target machine IDs", domain.ErrInvalidInput, tun.ID)
		}
		if tun.EntryMachineID == tun.TargetMachineID {
			return nil, fmt.Errorf("%w: reverse tunnel %q entry_machine_id and target_machine_id must differ", domain.ErrInvalidInput, tun.ID)
		}
		if tun.EntryLocalPort < 1 || tun.EntryLocalPort > 65535 {
			return nil, fmt.Errorf("%w: reverse tunnel %q entry_local_port %d out of range [1, 65535]", domain.ErrInvalidInput, tun.ID, tun.EntryLocalPort)
		}
		if !tun.Transport.Valid() {
			return nil, fmt.Errorf("%w: reverse tunnel %q unsupported transport %q", domain.ErrInvalidInput, tun.ID, tun.Transport)
		}

		targetInb, ok := input.InboundsByID[tun.TargetInboundID]
		if !ok {
			return nil, fmt.Errorf("%w: reverse tunnel %q target inbound %q not found", domain.ErrInvalidInput, tun.ID, tun.TargetInboundID)
		}
		if targetInb.MachineID != tun.TargetMachineID {
			return nil, fmt.Errorf("%w: reverse tunnel %q target inbound %q belongs to machine %q, not %q",
				domain.ErrInvalidInput, tun.ID, tun.TargetInboundID, targetInb.MachineID, tun.TargetMachineID)
		}
		if targetInb.ListenPort < 1 || targetInb.ListenPort > 65535 {
			return nil, fmt.Errorf("%w: reverse tunnel %q target inbound %q has invalid listen_port %d",
				domain.ErrInvalidInput, tun.ID, targetInb.ID, targetInb.ListenPort)
		}

		bundle, err := DecryptTunnelSecrets(input.DecryptKey, tun.SecretEnc)
		if err != nil {
			return nil, fmt.Errorf("%w: reverse tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
		}

		switch tun.Transport {
		case domain.TunnelTransportWSSYamux:
			endpoint := strings.TrimSpace(tun.EntryListenEndpoint)
			if endpoint == "" {
				return nil, fmt.Errorf("%w: wss_yamux tunnel %q requires entry_listen_endpoint", domain.ErrInvalidInput, tun.ID)
			}
			u, uErr := url.Parse(endpoint)
			if uErr != nil {
				return nil, fmt.Errorf("%w: wss_yamux tunnel %q invalid endpoint: %v", domain.ErrInvalidInput, tun.ID, uErr)
			}
			scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
			if scheme != "ws" && scheme != "wss" {
				return nil, fmt.Errorf("%w: wss_yamux tunnel %q endpoint must use ws:// or wss://", domain.ErrInvalidInput, tun.ID)
			}
			tlsServerName := strings.TrimSpace(u.Hostname())
			if tlsServerName == "" {
				return nil, fmt.Errorf("%w: wss_yamux tunnel %q endpoint missing host", domain.ErrInvalidInput, tun.ID)
			}
			if strings.TrimSpace(bundle.SharedToken) == "" {
				return nil, fmt.Errorf("%w: wss_yamux tunnel %q requires shared_token", domain.ErrInvalidInput, tun.ID)
			}
			bindAddr, bErr := normalizeTunnelBindAddr(domain.TunnelTransportWSSYamux, tun.EntryBindAddr)
			if bErr != nil {
				return nil, fmt.Errorf("%w: wss_yamux tunnel %q: %v", domain.ErrInvalidInput, tun.ID, bErr)
			}
			protocols := ResolveTunnelProtocols(tun.Protocols, targetInb.Protocol)
			tlsFP := strings.ToLower(strings.TrimSpace(tun.TLSFingerprint))

			var certPath, keyPath string
			var tlsInsecure *bool
			loopbackBind := isLoopbackHostPort(bindAddr)
			if loopbackBind {
				if pErr := ValidateWSSLoopbackEndpointPath(endpoint); pErr != nil {
					return nil, fmt.Errorf("%w: wss_yamux tunnel %q: %v", domain.ErrInvalidInput, tun.ID, pErr)
				}
			}
			if scheme == "wss" {
				if loopbackBind {
					// Terminated by Entry Nginx 443 site with real ACME cert; Entry tunnel listens plain WS on loopback.
					tlsInsecure = boolPtr(false)
				} else if tun.CertificateID != nil && strings.TrimSpace(*tun.CertificateID) != "" {
					cp, cpErr := resolveNginxCertPaths(tun.CertificateID, input.CertPaths)
					if cpErr != nil {
						return nil, fmt.Errorf("%w: wss_yamux tunnel %q cert: %v", domain.ErrInvalidInput, tun.ID, cpErr)
					}
					certPath = cp.CertPath
					keyPath = cp.KeyPath
					tlsInsecure = boolPtr(false)
				} else {
					tlsInsecure = boolPtr(true)
				}
			} else {
				tlsServerName = ""
			}

			if tun.EntryMachineID == machineID {
				out.DesiredTunnels = append(out.DesiredTunnels, protocol.DesiredTunnel{
					ID:            tun.ID,
					Role:          "server",
					Transport:     string(domain.TunnelTransportWSSYamux),
					Endpoint:      endpoint,
					BindAddr:      bindAddr,
					LocalPort:     tun.EntryLocalPort,
					Secret:        bundle.SharedToken,
					Protocols:     protocols,
					TLSServerName: tlsServerName,
					CertPath:      certPath,
					KeyPath:       keyPath,
					TLSInsecure:   tlsInsecure,
				})
			}
			if tun.TargetMachineID == machineID {
				out.DesiredTunnels = append(out.DesiredTunnels, protocol.DesiredTunnel{
					ID:             tun.ID,
					Role:           "client",
					Transport:      string(domain.TunnelTransportWSSYamux),
					Endpoint:       endpoint,
					TargetAddr:     fmt.Sprintf("127.0.0.1:%d", targetInb.ListenPort),
					Secret:         bundle.SharedToken,
					Protocols:      protocols,
					TLSServerName:  tlsServerName,
					TLSFingerprint: tlsFP,
					TLSInsecure:    tlsInsecure,
				})
			}

		case domain.TunnelTransportQUICMux:
			endpoint := strings.TrimSpace(tun.EntryListenEndpoint)
			host, _, qErr := parseQUICEndpointHostPort(endpoint)
			if qErr != nil {
				return nil, fmt.Errorf("%w: quic_mux tunnel %q: %v", domain.ErrInvalidInput, tun.ID, qErr)
			}
			if strings.TrimSpace(bundle.SharedToken) == "" {
				return nil, fmt.Errorf("%w: quic_mux tunnel %q requires shared_token", domain.ErrInvalidInput, tun.ID)
			}
			bindAddr, bErr := normalizeTunnelBindAddr(domain.TunnelTransportQUICMux, tun.EntryBindAddr)
			if bErr != nil {
				return nil, fmt.Errorf("%w: quic_mux tunnel %q: %v", domain.ErrInvalidInput, tun.ID, bErr)
			}
			protocols := ResolveTunnelProtocols(tun.Protocols, targetInb.Protocol)
			tlsFP := strings.ToLower(strings.TrimSpace(tun.TLSFingerprint))

			cc := domain.TunnelCongestionControl(strings.ToLower(strings.TrimSpace(string(tun.CongestionControl))))
			if cc == "" {
				cc = domain.TunnelCCBBR
			}
			if !cc.Valid() {
				return nil, fmt.Errorf("%w: quic_mux tunnel %q unsupported congestion_control %q", domain.ErrInvalidInput, tun.ID, tun.CongestionControl)
			}
			if tun.UpMbps < 0 || tun.UpMbps > maxQUICBandwidthMbps || tun.DownMbps < 0 || tun.DownMbps > maxQUICBandwidthMbps {
				return nil, fmt.Errorf("%w: quic_mux tunnel %q bandwidth mbps out of range [0, %d]", domain.ErrInvalidInput, tun.ID, maxQUICBandwidthMbps)
			}
			if cc == domain.TunnelCCBrutal && tun.UpMbps == 0 && tun.DownMbps == 0 {
				return nil, fmt.Errorf("%w: quic_mux tunnel %q brutal congestion_control requires up_mbps > 0 or down_mbps > 0", domain.ErrInvalidInput, tun.ID)
			}
			obfsType := domain.TunnelObfsType(strings.ToLower(strings.TrimSpace(string(tun.ObfsType))))
			if !obfsType.Valid() {
				return nil, fmt.Errorf("%w: quic_mux tunnel %q unsupported obfs_type %q", domain.ErrInvalidInput, tun.ID, tun.ObfsType)
			}
			var obfsPassword string
			if obfsType == domain.TunnelObfsSalamander {
				if strings.TrimSpace(bundle.ObfsPassword) == "" {
					return nil, fmt.Errorf("%w: quic_mux tunnel %q salamander obfuscation requires obfs_password", domain.ErrInvalidInput, tun.ID)
				}
				obfsPassword = bundle.ObfsPassword
			}

			var certPath, keyPath string
			tlsInsecure := boolPtr(true)
			if tun.CertificateID != nil && strings.TrimSpace(*tun.CertificateID) != "" {
				cp, cpErr := resolveNginxCertPaths(tun.CertificateID, input.CertPaths)
				if cpErr != nil {
					return nil, fmt.Errorf("%w: quic_mux tunnel %q cert: %v", domain.ErrInvalidInput, tun.ID, cpErr)
				}
				certPath = cp.CertPath
				keyPath = cp.KeyPath
				tlsInsecure = boolPtr(false)
			}

			if tun.EntryMachineID == machineID {
				out.DesiredTunnels = append(out.DesiredTunnels, protocol.DesiredTunnel{
					ID:                tun.ID,
					Role:              "server",
					Transport:         string(domain.TunnelTransportQUICMux),
					Endpoint:          endpoint,
					BindAddr:          bindAddr,
					LocalPort:         tun.EntryLocalPort,
					Secret:            bundle.SharedToken,
					Protocols:         protocols,
					TLSServerName:     host,
					CertPath:          certPath,
					KeyPath:           keyPath,
					TLSInsecure:       tlsInsecure,
					CongestionControl: string(cc),
					UpMbps:            tun.UpMbps,
					DownMbps:          tun.DownMbps,
					ObfsType:          string(obfsType),
					ObfsPassword:      obfsPassword,
				})
			}
			if tun.TargetMachineID == machineID {
				out.DesiredTunnels = append(out.DesiredTunnels, protocol.DesiredTunnel{
					ID:                tun.ID,
					Role:              "client",
					Transport:         string(domain.TunnelTransportQUICMux),
					Endpoint:          endpoint,
					TargetAddr:        fmt.Sprintf("127.0.0.1:%d", targetInb.ListenPort),
					Secret:            bundle.SharedToken,
					Protocols:         protocols,
					TLSServerName:     host,
					TLSFingerprint:    tlsFP,
					TLSInsecure:       tlsInsecure,
					CongestionControl: string(cc),
					UpMbps:            tun.UpMbps,
					DownMbps:          tun.DownMbps,
					ObfsType:          string(obfsType),
					ObfsPassword:      obfsPassword,
				})
			}

		case domain.TunnelTransportWireGuard:
			entryHost, entryPort, err := parseTunnelEndpointHostPort(tun.EntryListenEndpoint)
			if err != nil {
				return nil, fmt.Errorf("%w: wireguard tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
			}
			if strings.TrimSpace(bundle.EntryPrivateKey) == "" ||
				strings.TrimSpace(bundle.EntryPublicKey) == "" ||
				strings.TrimSpace(bundle.TargetPrivateKey) == "" ||
				strings.TrimSpace(bundle.TargetPublicKey) == "" {
				return nil, fmt.Errorf("%w: wireguard tunnel %q missing keypair fields", domain.ErrInvalidInput, tun.ID)
			}
			subnetCIDR, err := tunnelSlash30CIDR(bundle.EntryTunnelIP, bundle.TargetTunnelIP)
			if err != nil {
				return nil, fmt.Errorf("%w: wireguard tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
			}

			sid := shortTunnelID(tun.ID)
			inTag := "wg-in-" + sid
			epTag := "wg-tun-" + sid
			outTag := "wg-out-" + sid

			if tun.EntryMachineID == machineID {
				out.SyntheticInbounds = append(out.SyntheticInbounds, map[string]any{
					"type":             "direct",
					"tag":              inTag,
					"listen":           "127.0.0.1",
					"listen_port":      tun.EntryLocalPort,
					"override_address": strings.TrimSpace(bundle.TargetTunnelIP),
					"override_port":    targetInb.ListenPort,
				})
				out.SyntheticEndpoints = append(out.SyntheticEndpoints, map[string]any{
					"type":        "wireguard",
					"tag":         epTag,
					"listen_port": entryPort,
					"address":     []string{strings.TrimSpace(bundle.EntryTunnelIP) + "/30"},
					"private_key": bundle.EntryPrivateKey,
					"peers": []map[string]any{
						{
							"public_key":  bundle.TargetPublicKey,
							"allowed_ips": []string{strings.TrimSpace(bundle.TargetTunnelIP) + "/32"},
						},
					},
				})
				out.SyntheticRouteRules = append(out.SyntheticRouteRules, map[string]any{
					"inbound":  []string{inTag},
					"action":   "route",
					"outbound": epTag,
				})
			}

			if tun.TargetMachineID == machineID {
				out.SyntheticEndpoints = append(out.SyntheticEndpoints, map[string]any{
					"type":        "wireguard",
					"tag":         epTag,
					"address":     []string{strings.TrimSpace(bundle.TargetTunnelIP) + "/30"},
					"private_key": bundle.TargetPrivateKey,
					"peers": []map[string]any{
						{
							"address":                       entryHost,
							"port":                          entryPort,
							"public_key":                    bundle.EntryPublicKey,
							"allowed_ips":                   []string{strings.TrimSpace(bundle.EntryTunnelIP) + "/32", subnetCIDR},
							"persistent_keepalive_interval": 25,
						},
					},
				})
				out.SyntheticOutbounds = append(out.SyntheticOutbounds, map[string]any{
					"type":             "direct",
					"tag":              outTag,
					"override_address": "127.0.0.1",
					"override_port":    targetInb.ListenPort,
				})
				out.SyntheticRouteRules = append(out.SyntheticRouteRules, map[string]any{
					"inbound":  []string{epTag},
					"action":   "route",
					"outbound": outTag,
				})
			}
		}
	}

	return out, nil
}

func shortTunnelID(tunnelID string) string {
	sum := sha256.Sum256([]byte(tunnelID))
	return hex.EncodeToString(sum[:4])
}

func parseTunnelEndpointHostPort(endpoint string) (string, int, error) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return "", 0, fmt.Errorf("entry_listen_endpoint must not be empty")
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		scheme := strings.ToLower(raw[:idx])
		if scheme != "wg" && scheme != "udp" {
			return "", 0, fmt.Errorf("unsupported wireguard endpoint scheme %q", scheme)
		}
		raw = raw[idx+3:]
	}
	if strings.ContainsAny(raw, "/?#") {
		return "", 0, fmt.Errorf("invalid wireguard endpoint %q", endpoint)
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, fmt.Errorf("invalid wireguard endpoint %q: %v", endpoint, err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, fmt.Errorf("wireguard endpoint %q has empty host", endpoint)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("wireguard endpoint %q has invalid port %q", endpoint, portStr)
	}
	return host, port, nil
}

func tunnelSlash30CIDR(entryIPStr, targetIPStr string) (string, error) {
	eIP := net.ParseIP(strings.TrimSpace(entryIPStr)).To4()
	tIP := net.ParseIP(strings.TrimSpace(targetIPStr)).To4()
	if eIP == nil || tIP == nil {
		return "", fmt.Errorf("invalid IPv4 tunnel IPs (%q, %q)", entryIPStr, targetIPStr)
	}
	if eIP.Equal(tIP) {
		return "", fmt.Errorf("entry and target tunnel IPs must differ (%s)", eIP.String())
	}
	mask := net.CIDRMask(30, 32)
	eNet := eIP.Mask(mask)
	tNet := tIP.Mask(mask)
	if !eNet.Equal(tNet) {
		return "", fmt.Errorf("entry IP %s and target IP %s are not in the same /30 subnet", eIP.String(), tIP.String())
	}
	return (&net.IPNet{IP: eNet, Mask: mask}).String(), nil
}

// ResolveTunnelProtocols maps the tunnel's protocol mode and target inbound protocol
// into explicit L4 transport protocols ("tcp", "udp").
func ResolveTunnelProtocols(mode domain.TunnelProtocolMode, targetProto domain.InboundProtocol) []string {
	switch mode {
	case domain.TunnelProtocolTCP:
		return []string{"tcp"}
	case domain.TunnelProtocolUDP:
		return []string{"udp"}
	case domain.TunnelProtocolTCPUDP:
		return []string{"tcp", "udp"}
	default: // TunnelProtocolAuto or empty
		switch targetProto {
		case domain.ProtocolHysteria2:
			return []string{"udp"}
		case domain.ProtocolShadowsocks:
			return []string{"tcp", "udp"}
		default:
			return []string{"tcp"}
		}
	}
}

// CompileNetTune builds the deterministic DesiredNetTune directive for an edge machine.
func CompileNetTune(machine domain.Machine) *protocol.DesiredNetTune {
	profile := machine.NetTuneProfile
	if !profile.Valid() {
		profile = domain.NetTuneProfileOff
	}
	sum := sha256.Sum256([]byte("nettune:" + string(profile)))
	return &protocol.DesiredNetTune{
		Profile: string(profile),
		SHA256:  hex.EncodeToString(sum[:]),
	}
}

func parseQUICEndpointHostPort(endpoint string) (string, int, error) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return "", 0, fmt.Errorf("entry_listen_endpoint must not be empty")
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		scheme := strings.ToLower(raw[:idx])
		if scheme != "quic" {
			return "", 0, fmt.Errorf("unsupported quic_mux endpoint scheme %q", scheme)
		}
		raw = raw[idx+3:]
	}
	if strings.ContainsAny(raw, "/?#") {
		return "", 0, fmt.Errorf("invalid quic_mux endpoint %q", endpoint)
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, fmt.Errorf("invalid quic_mux endpoint %q: %v", endpoint, err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, fmt.Errorf("quic_mux endpoint %q has empty host", endpoint)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("quic_mux endpoint %q has invalid port %q", endpoint, portStr)
	}
	return host, port, nil
}

func normalizeTunnelBindAddr(transport domain.TunnelTransport, bindAddr string) (string, error) {
	raw := strings.TrimSpace(bindAddr)
	if raw == "" {
		return "", nil
	}
	if hasUnsafeNginxToken(raw) {
		return "", fmt.Errorf("entry_bind_addr %q contains unsafe characters", bindAddr)
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		if transport != domain.TunnelTransportWSSYamux {
			return "", fmt.Errorf("entry_bind_addr %q scheme not supported for %s", bindAddr, transport)
		}
		scheme := strings.ToLower(raw[:idx])
		if scheme != "http" && scheme != "ws" {
			return "", fmt.Errorf("entry_bind_addr %q unsupported scheme %q", bindAddr, scheme)
		}
		raw = raw[idx+3:]
	}
	if strings.ContainsAny(raw, "/?#") {
		return "", fmt.Errorf("invalid entry_bind_addr %q", bindAddr)
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("entry_bind_addr %q must be host:port", bindAddr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("entry_bind_addr %q has invalid port %q", bindAddr, portStr)
	}
	return net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(port)), nil
}

func isLoopbackHostPort(addr string) bool {
	if strings.TrimSpace(addr) == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return isLoopbackAddr(host)
}

// IsLoopbackTunnelBindAddr reports whether bindAddr is a valid loopback host:port
// (optionally prefixed with http:// or ws:// for wss_yamux).
func IsLoopbackTunnelBindAddr(bindAddr string) bool {
	norm, err := normalizeTunnelBindAddr(domain.TunnelTransportWSSYamux, bindAddr)
	if err != nil {
		return false
	}
	return isLoopbackHostPort(norm)
}

// ValidateWSSLoopbackEndpointPath verifies that a loopback-bound wss_yamux endpoint
// carries a clean, non-root WebSocket path safe for Nginx location injection.
func ValidateWSSLoopbackEndpointPath(endpoint string) error {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return fmt.Errorf("invalid endpoint: %v", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "ws" && scheme != "wss" {
		return fmt.Errorf("endpoint must use ws:// or wss://")
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return errors.New("endpoint missing host")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("loopback wss_yamux endpoint must not contain query or fragment")
	}
	wsPath := u.Path
	if wsPath == "" || wsPath == "/" {
		return errors.New("loopback wss_yamux endpoint path must not be empty or '/'")
	}
	return validateNginxPath(wsPath)
}
