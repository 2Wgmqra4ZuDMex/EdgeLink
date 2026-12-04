package compiler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/porthop"
)

// BuildContext provides machine-level context and secret/certificate lookup
// needed by ProtocolAdapter implementations while compiling an inbound.
type BuildContext struct {
	hy2LineUsers []relayUserEntry
	Machine      domain.Machine
	CertPaths    map[string]CertPaths
	DecryptKey   []byte
}

// ProtocolAdapter compiles a single domain.Inbound and its authorized users
// into a sing-box inbound configuration object.
type ProtocolAdapter interface {
	Protocol() domain.InboundProtocol
	BuildInbound(ctx context.Context, in domain.Inbound, users []domain.User, bctx BuildContext) (map[string]any, error)
}

type vlessAdapter struct{}

func (vlessAdapter) Protocol() domain.InboundProtocol {
	return domain.ProtocolVLESS
}

func (vlessAdapter) BuildInbound(ctx context.Context, in domain.Inbound, users []domain.User, bctx BuildContext) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validatePort(in.ListenPort, in.Tag); err != nil {
		return nil, err
	}

	settings, err := parseJSONObject(in.SettingsJSON, "settings_json")
	if err != nil {
		return nil, fmt.Errorf("%w: inbound %q: %v", domain.ErrInvalidInput, in.Tag, err)
	}
	transport, transportType, err := parseTransport(in.TransportJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: inbound %q: %v", domain.ErrInvalidInput, in.Tag, err)
	}

	tlsMode := normalizeTLSMode(in.TLSMode)
	if !tlsMode.Valid() {
		return nil, fmt.Errorf("%w: inbound %q has unsupported tls_mode %q", domain.ErrInvalidInput, in.Tag, in.TLSMode)
	}

	tlsBlock, err := buildTLSBlock(in, tlsMode, settings, bctx, nil)
	if err != nil {
		return nil, err
	}

	isTCP := transportType == "" || transportType == "tcp"
	flow := ""
	if tlsMode != domain.TLSModeNone && isTCP {
		if rawFlow, ok := stringVal(settings, "flow"); ok {
			flow = rawFlow
		} else if tlsMode == domain.TLSModeReality {
			flow = "xtls-rprx-vision"
		}
	}

	compiledUsers := make([]map[string]any, 0, len(users))
	for _, u := range users {
		userObj := map[string]any{
			"name": ScopedStatsUserName(in.Tag, u.UUID),
			"uuid": u.UUID,
		}
		if flow != "" {
			userObj["flow"] = flow
		}
		compiledUsers = append(compiledUsers, userObj)
	}

	relayUsers, err := parseRelayUsers(settings, in.Tag, domain.ProtocolVLESS, users, tlsMode != domain.TLSModeNone && isTCP)
	if err != nil {
		return nil, err
	}
	for _, ru := range relayUsers {
		userObj := map[string]any{
			"name": ru.Name,
			"uuid": ru.Credential,
		}
		effectiveFlow := ru.Flow
		if effectiveFlow == "" {
			effectiveFlow = flow
		}
		if tlsMode != domain.TLSModeNone && isTCP && effectiveFlow != "" {
			userObj["flow"] = effectiveFlow
		}
		compiledUsers = append(compiledUsers, userObj)
	}

	inboundObj := map[string]any{
		"type":        "vless",
		"tag":         in.Tag,
		"listen":      defaultListen(in.Listen),
		"listen_port": in.ListenPort,
		"users":       compiledUsers,
	}
	if tlsBlock != nil {
		inboundObj["tls"] = tlsBlock
	}
	if transport != nil {
		inboundObj["transport"] = transport
	}
	return inboundObj, nil
}

type hysteria2Adapter struct{}

func (hysteria2Adapter) Protocol() domain.InboundProtocol {
	return domain.ProtocolHysteria2
}

func (hysteria2Adapter) BuildInbound(ctx context.Context, in domain.Inbound, users []domain.User, bctx BuildContext) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validatePort(in.ListenPort, in.Tag); err != nil {
		return nil, err
	}

	settings, err := parseJSONObject(in.SettingsJSON, "settings_json")
	if err != nil {
		return nil, fmt.Errorf("%w: inbound %q: %v", domain.ErrInvalidInput, in.Tag, err)
	}

	tlsMode := normalizeTLSMode(in.TLSMode)
	if tlsMode == domain.TLSModeNone {
		return nil, fmt.Errorf("%w: hysteria2 inbound %q requires TLS", domain.ErrInvalidInput, in.Tag)
	}
	if tlsMode != domain.TLSModeACMECert {
		return nil, fmt.Errorf("%w: hysteria2 inbound %q does not support tls_mode %q", domain.ErrInvalidInput, in.Tag, tlsMode)
	}

	tlsBlock, err := buildTLSBlock(in, tlsMode, settings, bctx, []string{"h3"})
	if err != nil {
		return nil, err
	}

	upMbps, hasUp, err := intVal(settings, "up_mbps")
	if err != nil {
		return nil, fmt.Errorf("%w: inbound %q up_mbps: %v", domain.ErrInvalidInput, in.Tag, err)
	}
	downMbps, hasDown, err := intVal(settings, "down_mbps")
	if err != nil {
		return nil, fmt.Errorf("%w: inbound %q down_mbps: %v", domain.ErrInvalidInput, in.Tag, err)
	}
	if (hasUp && upMbps < 0) || (hasDown && downMbps < 0) {
		return nil, fmt.Errorf("%w: inbound %q bandwidth limits cannot be negative", domain.ErrInvalidInput, in.Tag)
	}
	ignoreClientBW, hasIgnoreBW, err := boolVal(settings, "ignore_client_bandwidth")
	if err != nil {
		return nil, fmt.Errorf("%w: inbound %q ignore_client_bandwidth: %v", domain.ErrInvalidInput, in.Tag, err)
	}
	if ignoreClientBW && (upMbps > 0 || downMbps > 0) {
		return nil, fmt.Errorf("%w: hysteria2 inbound %q cannot set up_mbps/down_mbps when ignore_client_bandwidth is true", domain.ErrInvalidInput, in.Tag)
	}

	obfsBlock, err := parseHysteria2Obfs(settings, in.Tag)
	if err != nil {
		return nil, err
	}

	for _, key := range []string{"port_hopping", "ports", "mport"} {
		if rawHop, ok := stringVal(settings, key); ok && strings.TrimSpace(rawHop) != "" {
			if _, err := porthop.Parse(rawHop); err != nil {
				return nil, fmt.Errorf("%w: inbound %q %s: %v", domain.ErrInvalidInput, in.Tag, key, err)
			}
		}
	}
	for _, key := range []string{"hop_interval", "hop-interval"} {
		if rawInt, exists := settings[key]; exists && rawInt != nil {
			if _, err := porthop.ParseHopIntervalSec(rawInt); err != nil {
				return nil, fmt.Errorf("%w: inbound %q %s: %v", domain.ErrInvalidInput, in.Tag, key, err)
			}
		}
	}

	compiledUsers := make([]map[string]any, 0, len(users))
	if bctx.hy2LineUsers == nil {
		for _, u := range users {
			compiledUsers = append(compiledUsers, map[string]any{
				"name":     ScopedStatsUserName(in.Tag, u.UUID),
				"password": u.UUID,
			})
		}
	} else {
		for _, user := range bctx.hy2LineUsers {
			compiledUsers = append(compiledUsers, map[string]any{"name": user.Name, "password": user.Credential})
		}
	}

	relayUsers, err := parseRelayUsers(settings, in.Tag, domain.ProtocolHysteria2, users, false, bctx.hy2LineUsers...)
	if err != nil {
		return nil, err
	}
	for _, ru := range relayUsers {
		compiledUsers = append(compiledUsers, map[string]any{
			"name":     ru.Name,
			"password": ru.Credential,
		})
	}

	inboundObj := map[string]any{
		"type":        "hysteria2",
		"tag":         in.Tag,
		"listen":      defaultListen(in.Listen),
		"listen_port": in.ListenPort,
		"users":       compiledUsers,
		"tls":         tlsBlock,
	}
	if obfsBlock != nil {
		inboundObj["obfs"] = obfsBlock
	}
	if hasUp && upMbps > 0 {
		inboundObj["up_mbps"] = upMbps
	}
	if hasDown && downMbps > 0 {
		inboundObj["down_mbps"] = downMbps
	}
	if hasIgnoreBW && ignoreClientBW {
		inboundObj["ignore_client_bandwidth"] = true
	}
	if masq, ok := settings["masquerade"]; ok && masq != nil {
		inboundObj["masquerade"] = masq
	}
	return inboundObj, nil
}

type trojanAdapter struct{}

func (trojanAdapter) Protocol() domain.InboundProtocol {
	return domain.ProtocolTrojan
}

func (trojanAdapter) BuildInbound(ctx context.Context, in domain.Inbound, users []domain.User, bctx BuildContext) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validatePort(in.ListenPort, in.Tag); err != nil {
		return nil, err
	}

	settings, err := parseJSONObject(in.SettingsJSON, "settings_json")
	if err != nil {
		return nil, fmt.Errorf("%w: inbound %q: %v", domain.ErrInvalidInput, in.Tag, err)
	}
	transport, _, err := parseTransport(in.TransportJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: inbound %q: %v", domain.ErrInvalidInput, in.Tag, err)
	}

	tlsMode := normalizeTLSMode(in.TLSMode)
	if !tlsMode.Valid() {
		return nil, fmt.Errorf("%w: inbound %q has unsupported tls_mode %q", domain.ErrInvalidInput, in.Tag, in.TLSMode)
	}

	tlsBlock, err := buildTLSBlock(in, tlsMode, settings, bctx, nil)
	if err != nil {
		return nil, err
	}

	compiledUsers := make([]map[string]any, 0, len(users))
	for _, u := range users {
		compiledUsers = append(compiledUsers, map[string]any{
			"name":     ScopedStatsUserName(in.Tag, u.UUID),
			"password": u.UUID,
		})
	}

	relayUsers, err := parseRelayUsers(settings, in.Tag, domain.ProtocolTrojan, users, false)
	if err != nil {
		return nil, err
	}
	for _, ru := range relayUsers {
		compiledUsers = append(compiledUsers, map[string]any{
			"name":     ru.Name,
			"password": ru.Credential,
		})
	}

	inboundObj := map[string]any{
		"type":        "trojan",
		"tag":         in.Tag,
		"listen":      defaultListen(in.Listen),
		"listen_port": in.ListenPort,
		"users":       compiledUsers,
	}
	if tlsBlock != nil {
		inboundObj["tls"] = tlsBlock
	}
	if transport != nil {
		inboundObj["transport"] = transport
	}
	if fb, ok := settings["fallback"]; ok && fb != nil {
		inboundObj["fallback"] = fb
	}
	if fbALPN, ok := settings["fallback_for_alpn"]; ok && fbALPN != nil {
		if tlsBlock == nil {
			return nil, fmt.Errorf("%w: trojan inbound %q fallback_for_alpn requires TLS", domain.ErrInvalidInput, in.Tag)
		}
		inboundObj["fallback_for_alpn"] = fbALPN
	}
	return inboundObj, nil
}

func validatePort(port int, tag string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%w: inbound %q has invalid listen_port %d", domain.ErrInvalidInput, tag, port)
	}
	return nil
}

func defaultListen(listen string) string {
	trimmed := strings.TrimSpace(listen)
	if trimmed == "" {
		return "::"
	}
	return trimmed
}

func normalizeTLSMode(mode domain.TLSMode) domain.TLSMode {
	if mode == "" {
		return domain.TLSModeNone
	}
	return mode
}

func buildTLSBlock(in domain.Inbound, tlsMode domain.TLSMode, settings map[string]any, bctx BuildContext, forceALPN []string) (map[string]any, error) {
	switch tlsMode {
	case domain.TLSModeNone:
		return nil, nil
	case domain.TLSModeACMECert:
		certPath, keyPath, err := resolveCertPaths(in, settings, bctx)
		if err != nil {
			return nil, err
		}
		tlsBlock := map[string]any{
			"enabled":          true,
			"certificate_path": certPath,
			"key_path":         keyPath,
		}
		if sni, ok := stringVal(settings, "server_name"); ok && sni != "" {
			tlsBlock["server_name"] = sni
		}
		if len(forceALPN) > 0 {
			alpn := make([]string, len(forceALPN))
			copy(alpn, forceALPN)
			tlsBlock["alpn"] = alpn
		} else if alpn, ok := stringSliceVal(settings, "alpn"); ok && len(alpn) > 0 {
			tlsBlock["alpn"] = alpn
		}
		return tlsBlock, nil

	case domain.TLSModeReality:
		realitySettings := map[string]any{}
		if nested, ok := settings["reality"].(map[string]any); ok {
			realitySettings = nested
		}

		serverName, _ := stringVal(realitySettings, "server_name")
		if serverName == "" {
			serverName, _ = stringVal(settings, "server_name")
		}

		handshakeServer, handshakePort, err := resolveRealityHandshake(realitySettings, settings, serverName)
		if err != nil {
			return nil, fmt.Errorf("%w: inbound %q: %v", domain.ErrInvalidInput, in.Tag, err)
		}
		if serverName == "" {
			serverName = handshakeServer
		}

		plainKey, _ := stringVal(realitySettings, "private_key")
		if plainKey == "" {
			plainKey, _ = stringVal(settings, "private_key")
		}
		encKey, _ := stringVal(realitySettings, "private_key_enc")
		if encKey == "" {
			encKey, _ = stringVal(settings, "private_key_enc")
		}

		privateKey, err := resolveSecret(plainKey, encKey, bctx.DecryptKey)
		if err != nil {
			return nil, fmt.Errorf("%w: inbound %q reality private key: %v", domain.ErrInvalidInput, in.Tag, err)
		}
		if privateKey == "" {
			return nil, fmt.Errorf("%w: inbound %q reality requires private_key or private_key_enc", domain.ErrInvalidInput, in.Tag)
		}

		shortIDs := extractShortIDs(realitySettings, settings)

		realityBlock := map[string]any{
			"enabled": true,
			"handshake": map[string]any{
				"server":      handshakeServer,
				"server_port": handshakePort,
			},
			"private_key": privateKey,
			"short_id":    shortIDs,
		}
		if maxTD, ok := stringVal(realitySettings, "max_time_difference"); ok && maxTD != "" {
			realityBlock["max_time_difference"] = maxTD
		} else if maxTD, ok := stringVal(settings, "max_time_difference"); ok && maxTD != "" {
			realityBlock["max_time_difference"] = maxTD
		}

		tlsBlock := map[string]any{
			"enabled": true,
			"reality": realityBlock,
		}
		if serverName != "" {
			tlsBlock["server_name"] = serverName
		}
		if len(forceALPN) > 0 {
			alpn := make([]string, len(forceALPN))
			copy(alpn, forceALPN)
			tlsBlock["alpn"] = alpn
		} else if alpn, ok := stringSliceVal(settings, "alpn"); ok && len(alpn) > 0 {
			tlsBlock["alpn"] = alpn
		}
		return tlsBlock, nil

	default:
		return nil, fmt.Errorf("%w: inbound %q has unsupported tls_mode %q", domain.ErrInvalidInput, in.Tag, tlsMode)
	}
}

func resolveRealityHandshake(realitySettings, settings map[string]any, fallbackServer string) (string, int, error) {
	var hsServer string
	hsPort := 443

	if hsMap, ok := realitySettings["handshake"].(map[string]any); ok {
		hsServer, _ = stringVal(hsMap, "server")
		if p, ok, err := intVal(hsMap, "server_port"); err != nil {
			return "", 0, err
		} else if ok && p > 0 {
			hsPort = p
		}
	}
	if hsServer == "" {
		if s, ok := stringVal(realitySettings, "handshake_server"); ok && s != "" {
			hsServer = s
		} else if s, ok := stringVal(settings, "handshake_server"); ok && s != "" {
			hsServer = s
		}
	}
	if p, ok, err := intVal(realitySettings, "handshake_port"); err != nil {
		return "", 0, err
	} else if ok && p > 0 {
		hsPort = p
	} else if p, ok, err := intVal(settings, "handshake_port"); err != nil {
		return "", 0, err
	} else if ok && p > 0 {
		hsPort = p
	}

	if hsServer == "" {
		hsServer = fallbackServer
	}
	if hsServer == "" {
		return "", 0, fmt.Errorf("reality handshake server or server_name is required")
	}
	if hsPort < 1 || hsPort > 65535 {
		return "", 0, fmt.Errorf("invalid reality handshake_port %d", hsPort)
	}
	return hsServer, hsPort, nil
}

func extractShortIDs(realitySettings, settings map[string]any) []string {
	for _, src := range []map[string]any{realitySettings, settings} {
		for _, key := range []string{"short_id", "short_ids"} {
			if raw, exists := src[key]; exists && raw != nil {
				switch v := raw.(type) {
				case string:
					return []string{v}
				case []string:
					out := make([]string, len(v))
					copy(out, v)
					sort.Strings(out)
					return out
				case []any:
					out := make([]string, 0, len(v))
					for _, item := range v {
						if s, ok := item.(string); ok {
							out = append(out, s)
						}
					}
					sort.Strings(out)
					return out
				}
			}
		}
	}
	return []string{}
}

func resolveCertPaths(in domain.Inbound, settings map[string]any, bctx BuildContext) (string, string, error) {
	var certPath, keyPath string
	if in.CertificateID != nil && *in.CertificateID != "" {
		if paths, ok := bctx.CertPaths[*in.CertificateID]; ok {
			certPath = strings.TrimSpace(paths.CertPath)
			keyPath = strings.TrimSpace(paths.KeyPath)
		}
	}
	if certPath == "" {
		if s, ok := stringVal(settings, "certificate_path"); ok {
			certPath = strings.TrimSpace(s)
		}
	}
	if keyPath == "" {
		if s, ok := stringVal(settings, "key_path"); ok {
			keyPath = strings.TrimSpace(s)
		}
	}
	if certPath == "" || keyPath == "" {
		return "", "", fmt.Errorf("%w: inbound %q requires certificate_path and key_path for acme_cert TLS", domain.ErrInvalidInput, in.Tag)
	}
	return certPath, keyPath, nil
}

func resolveSecret(plain, enc string, decryptKey []byte) (string, error) {
	if enc != "" {
		if len(decryptKey) != 32 {
			return "", fmt.Errorf("decrypt key (32 bytes) required to decrypt encrypted secret")
		}
		pt, err := crypto.DecryptAESGCM(decryptKey, enc)
		if err != nil {
			return "", err
		}
		return string(pt), nil
	}
	if strings.HasPrefix(plain, "aesgcm:") {
		if len(decryptKey) != 32 {
			return "", fmt.Errorf("decrypt key (32 bytes) required to decrypt aesgcm-prefixed secret")
		}
		ct := strings.TrimPrefix(plain, "aesgcm:")
		pt, err := crypto.DecryptAESGCM(decryptKey, ct)
		if err != nil {
			return "", err
		}
		return string(pt), nil
	}
	return plain, nil
}

func parseHysteria2Obfs(settings map[string]any, tag string) (map[string]any, error) {
	if rawObfs, exists := settings["obfs"]; exists && rawObfs != nil {
		if obfsStr, ok := rawObfs.(string); ok {
			obfsType := strings.TrimSpace(obfsStr)
			obfsPass, _ := stringVal(settings, "obfs_password")
			if obfsType == "" && obfsPass == "" {
				return nil, nil
			}
			if obfsType == "" {
				obfsType = "salamander"
			}
			if obfsType != "salamander" {
				return nil, fmt.Errorf("%w: hysteria2 inbound %q unsupported obfs type %q", domain.ErrInvalidInput, tag, obfsType)
			}
			if obfsPass == "" {
				return nil, fmt.Errorf("%w: hysteria2 inbound %q obfs requires non-empty password", domain.ErrInvalidInput, tag)
			}
			return map[string]any{
				"type":     obfsType,
				"password": obfsPass,
			}, nil
		}
		obfsMap, ok := rawObfs.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: hysteria2 inbound %q obfs must be an object", domain.ErrInvalidInput, tag)
		}
		obfsType, _ := stringVal(obfsMap, "type")
		obfsPass, _ := stringVal(obfsMap, "password")
		obfsType = strings.TrimSpace(obfsType)
		if obfsType == "" && obfsPass == "" {
			return nil, nil
		}
		if obfsType == "" {
			obfsType = "salamander"
		}
		if obfsType != "salamander" {
			return nil, fmt.Errorf("%w: hysteria2 inbound %q unsupported obfs type %q", domain.ErrInvalidInput, tag, obfsType)
		}
		if obfsPass == "" {
			return nil, fmt.Errorf("%w: hysteria2 inbound %q obfs requires non-empty password", domain.ErrInvalidInput, tag)
		}
		return map[string]any{
			"type":     obfsType,
			"password": obfsPass,
		}, nil
	}

	obfsType, hasType := stringVal(settings, "obfs_type")
	obfsPass, hasPass := stringVal(settings, "obfs_password")
	if !hasType && !hasPass {
		return nil, nil
	}
	obfsType = strings.TrimSpace(obfsType)
	if obfsType == "" && obfsPass == "" {
		return nil, nil
	}
	if obfsType == "" {
		obfsType = "salamander"
	}
	if obfsType != "salamander" {
		return nil, fmt.Errorf("%w: hysteria2 inbound %q unsupported obfs type %q", domain.ErrInvalidInput, tag, obfsType)
	}
	if obfsPass == "" {
		return nil, fmt.Errorf("%w: hysteria2 inbound %q obfs requires non-empty password", domain.ErrInvalidInput, tag)
	}
	return map[string]any{
		"type":     obfsType,
		"password": obfsPass,
	}, nil
}

func parseTransport(raw string) (map[string]any, string, error) {
	obj, err := parseJSONObject(raw, "transport_json")
	if err != nil {
		return nil, "", err
	}
	if len(obj) == 0 {
		return nil, "", nil
	}
	tt, _ := stringVal(obj, "type")
	tt = strings.ToLower(strings.TrimSpace(tt))
	if tt == "" || tt == "tcp" {
		return nil, "tcp", nil
	}
	obj["type"] = tt
	return obj, tt, nil
}

func parseJSONObject(raw string, fieldName string) (map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()

	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", fieldName, err)
	}
	// Ensure no trailing garbage after the first JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("trailing data in %s", fieldName)
	}
	if val == nil {
		return map[string]any{}, nil
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a JSON object", fieldName)
	}
	return obj, nil
}

func stringVal(m map[string]any, key string) (string, bool) {
	if m == nil {
		return "", false
	}
	v, exists := m[key]
	if !exists || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func stringSliceVal(m map[string]any, key string) ([]string, bool) {
	if m == nil {
		return nil, false
	}
	v, exists := m[key]
	if !exists || v == nil {
		return nil, false
	}
	switch s := v.(type) {
	case []string:
		out := make([]string, len(s))
		copy(out, s)
		return out, true
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out, true
	case string:
		if s == "" {
			return nil, false
		}
		return []string{s}, true
	default:
		return nil, false
	}
}

func intVal(m map[string]any, key string) (int, bool, error) {
	if m == nil {
		return 0, false, nil
	}
	v, exists := m[key]
	if !exists || v == nil {
		return 0, false, nil
	}
	switch n := v.(type) {
	case json.Number:
		i, err := strconv.Atoi(n.String())
		if err != nil {
			return 0, true, fmt.Errorf("expected integer, got %q", n.String())
		}
		return i, true, nil
	case int:
		return n, true, nil
	case int64:
		return int(n), true, nil
	case float64:
		if float64(int(n)) != n {
			return 0, true, fmt.Errorf("expected integer, got %v", n)
		}
		return int(n), true, nil
	default:
		return 0, true, fmt.Errorf("expected integer, got %T", v)
	}
}

func boolVal(m map[string]any, key string) (bool, bool, error) {
	if m == nil {
		return false, false, nil
	}
	v, exists := m[key]
	if !exists || v == nil {
		return false, false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, true, fmt.Errorf("expected boolean, got %T", v)
	}
	return b, true, nil
}

type relayUserEntry struct {
	Name       string
	Credential string
	Flow       string
}

// ValidateInboundRelayUsers validates any relay_users entries in settingsJSON
// against the given inbound protocol without requiring certificates or active users.
func ValidateInboundRelayUsers(protocol domain.InboundProtocol, settingsJSON, tag string) error {
	settings, err := parseJSONObject(settingsJSON, "settings_json")
	if err != nil {
		return fmt.Errorf("%w: inbound %q: %v", domain.ErrInvalidInput, tag, err)
	}
	_, err = parseRelayUsers(settings, tag, protocol, nil, true)
	return err
}

func parseRelayUsers(settings map[string]any, inboundTag string, protocol domain.InboundProtocol, activeUsers []domain.User, allowFlow bool, lineUsers ...relayUserEntry) ([]relayUserEntry, error) {
	if settings == nil {
		return nil, nil
	}
	raw, exists := settings["relay_users"]
	if !exists || raw == nil {
		return nil, nil
	}

	var rawItems []map[string]any
	switch v := raw.(type) {
	case []map[string]any:
		rawItems = v
	case []any:
		rawItems = make([]map[string]any, 0, len(v))
		for i, item := range v {
			m, ok := item.(map[string]any)
			if !ok || m == nil {
				return nil, fmt.Errorf("%w: inbound %q relay_users[%d] must be a JSON object", domain.ErrInvalidInput, inboundTag, i)
			}
			rawItems = append(rawItems, m)
		}
	default:
		return nil, fmt.Errorf("%w: inbound %q relay_users must be a JSON array", domain.ErrInvalidInput, inboundTag)
	}

	activeCreds := make(map[string]struct{}, len(activeUsers))
	usedNames := make(map[string]struct{}, len(activeUsers))
	for _, u := range activeUsers {
		if u.UUID == "" {
			continue
		}
		activeCreds[u.UUID] = struct{}{}
		usedNames[ScopedStatsUserName(inboundTag, u.UUID)] = struct{}{}
	}
	for _, u := range lineUsers {
		activeCreds[u.Credential] = struct{}{}
		usedNames[u.Name] = struct{}{}
	}

	type parsedRelayCandidate struct {
		OrigName   string
		Credential string
		Flow       string
	}
	candidates := make([]parsedRelayCandidate, 0, len(rawItems))

	for i, item := range rawItems {
		var name string
		if rawName, hasName := item["name"]; hasName && rawName != nil {
			s, ok := rawName.(string)
			if !ok {
				return nil, fmt.Errorf("%w: inbound %q relay_users[%d].name must be a string", domain.ErrInvalidInput, inboundTag, i)
			}
			name = strings.TrimSpace(s)
		}

		var cred string
		var flow string
		switch protocol {
		case domain.ProtocolVLESS:
			rawUUID, hasUUID := item["uuid"]
			if !hasUUID || rawUUID == nil {
				return nil, fmt.Errorf("%w: inbound %q relay_users[%d] requires uuid", domain.ErrInvalidInput, inboundTag, i)
			}
			uuidStr, ok := rawUUID.(string)
			if !ok || strings.TrimSpace(uuidStr) == "" {
				return nil, fmt.Errorf("%w: inbound %q relay_users[%d].uuid must be a non-empty string", domain.ErrInvalidInput, inboundTag, i)
			}
			cred = strings.TrimSpace(uuidStr)

			if rawFlow, hasFlow := item["flow"]; hasFlow && rawFlow != nil {
				flowStr, ok := rawFlow.(string)
				if !ok {
					return nil, fmt.Errorf("%w: inbound %q relay_users[%d].flow must be a string", domain.ErrInvalidInput, inboundTag, i)
				}
				if allowFlow {
					flow = strings.TrimSpace(flowStr)
				}
			}

		case domain.ProtocolTrojan, domain.ProtocolHysteria2:
			rawPass, hasPass := item["password"]
			if !hasPass || rawPass == nil {
				return nil, fmt.Errorf("%w: inbound %q relay_users[%d] requires password", domain.ErrInvalidInput, inboundTag, i)
			}
			passStr, ok := rawPass.(string)
			if !ok || strings.TrimSpace(passStr) == "" {
				return nil, fmt.Errorf("%w: inbound %q relay_users[%d].password must be a non-empty string", domain.ErrInvalidInput, inboundTag, i)
			}
			cred = strings.TrimSpace(passStr)

		default:
			return nil, fmt.Errorf("%w: inbound %q protocol %q does not support relay_users", domain.ErrInvalidInput, inboundTag, protocol)
		}

		if _, isActive := activeCreds[cred]; isActive {
			continue
		}
		candidates = append(candidates, parsedRelayCandidate{
			OrigName:   name,
			Credential: cred,
			Flow:       flow,
		})
	}

	// Sort deterministically by (Credential, OrigName, Flow) BEFORE deduplication and
	// colliding-name disambiguation so input order never alters compiled JSON/SHA-256.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Credential != candidates[j].Credential {
			return candidates[i].Credential < candidates[j].Credential
		}
		if candidates[i].OrigName != candidates[j].OrigName {
			return candidates[i].OrigName < candidates[j].OrigName
		}
		return candidates[i].Flow < candidates[j].Flow
	})

	seenRelayCreds := make(map[string]struct{}, len(candidates))
	entries := make([]relayUserEntry, 0, len(candidates))
	for _, cand := range candidates {
		if _, dup := seenRelayCreds[cand.Credential]; dup {
			continue
		}
		seenRelayCreds[cand.Credential] = struct{}{}

		name := cand.OrigName
		if name == "" {
			name = "relay::" + cand.Credential
		}
		if _, collision := usedNames[name]; collision {
			base := "relay::" + name + "::" + cand.Credential
			name = base
			for suffix := 2; ; suffix++ {
				if _, again := usedNames[name]; !again {
					break
				}
				name = fmt.Sprintf("%s#%d", base, suffix)
			}
		}
		usedNames[name] = struct{}{}

		entries = append(entries, relayUserEntry{
			Name:       name,
			Credential: cand.Credential,
			Flow:       cand.Flow,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		if entries[i].Credential != entries[j].Credential {
			return entries[i].Credential < entries[j].Credential
		}
		return entries[i].Flow < entries[j].Flow
	})
	return entries, nil
}
