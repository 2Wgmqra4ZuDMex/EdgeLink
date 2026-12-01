package compiler

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"edgelink/internal/domain"
)

const defaultCloudflareWARPPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

// RuleSetPreset describes a canonical sing-box 1.14 remote binary rule-set (.srs).
type RuleSetPreset struct {
	Tag         string `json:"tag"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Type        string `json:"type"`
	Format      string `json:"format"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

// OutboundTemplateInfo describes a built-in outbound template for graphical UI pickers.
type OutboundTemplateInfo struct {
	Kind           string              `json:"kind"`
	Name           string              `json:"name"`
	Type           domain.OutboundType `json:"type"`
	Description    string              `json:"description"`
	RequiredParams []string            `json:"required_params"`
	OptionalParams []string            `json:"optional_params,omitempty"`
}

// RoutePresetInfo describes a built-in route rule preset for graphical UI pickers.
type RoutePresetInfo struct {
	Preset          string   `json:"preset"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	DefaultRuleSets []string `json:"default_rule_sets,omitempty"`
}

var builtinRuleSets = []RuleSetPreset{
	{
		Tag:         "geoip-cn",
		Name:        "China IP",
		Category:    "geo",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
		Description: "China IPv4/IPv6 CIDR blocks",
	},
	{
		Tag:         "geoip-telegram",
		Name:        "Telegram IP",
		Category:    "messaging",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-telegram.srs",
		Description: "Telegram server IP ranges",
	},
	{
		Tag:         "geosite-anthropic",
		Name:        "Anthropic / Claude",
		Category:    "ai",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-anthropic.srs",
		Description: "Anthropic and Claude domains",
	},
	{
		Tag:         "geosite-category-ads-all",
		Name:        "Ads Blocklist",
		Category:    "ads",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
		Description: "Common advertising and tracking domains",
	},
	{
		Tag:         "geosite-cn",
		Name:        "China Domains",
		Category:    "geo",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
		Description: "Mainland China domains",
	},
	{
		Tag:         "geosite-geolocation-!cn",
		Name:        "Non-China Domains",
		Category:    "geo",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
		Description: "International domains outside Mainland China",
	},
	{
		Tag:         "geosite-google",
		Name:        "Google / Gemini",
		Category:    "ai",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-google.srs",
		Description: "Google and Gemini domains",
	},
	{
		Tag:         "geosite-netflix",
		Name:        "Netflix",
		Category:    "streaming",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-netflix.srs",
		Description: "Netflix streaming domains",
	},
	{
		Tag:         "geosite-openai",
		Name:        "OpenAI / ChatGPT",
		Category:    "ai",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs",
		Description: "OpenAI and ChatGPT domains",
	},
	{
		Tag:         "geosite-telegram",
		Name:        "Telegram Domains",
		Category:    "messaging",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-telegram.srs",
		Description: "Telegram web and media domains",
	},
	{
		Tag:         "geosite-youtube",
		Name:        "YouTube",
		Category:    "streaming",
		Type:        "remote",
		Format:      "binary",
		URL:         "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-youtube.srs",
		Description: "YouTube streaming domains",
	},
}

var builtinRuleSetIndex = func() map[string]RuleSetPreset {
	m := make(map[string]RuleSetPreset, len(builtinRuleSets))
	for _, rs := range builtinRuleSets {
		m[rs.Tag] = rs
	}
	return m
}()

// BuiltinRuleSetCatalog returns the sorted catalog of built-in remote SRS rule-sets.
func BuiltinRuleSetCatalog() []RuleSetPreset {
	out := make([]RuleSetPreset, len(builtinRuleSets))
	copy(out, builtinRuleSets)
	return out
}

// LookupBuiltinRuleSet resolves a built-in rule-set preset by canonical tag.
func LookupBuiltinRuleSet(tag string) (RuleSetPreset, bool) {
	rs, ok := builtinRuleSetIndex[strings.TrimSpace(tag)]
	return rs, ok
}

// BuiltinOutboundTemplates returns metadata for supported outbound templates.
func BuiltinOutboundTemplates() []OutboundTemplateInfo {
	return []OutboundTemplateInfo{
		{
			Kind:           "warp",
			Name:           "Cloudflare WARP (WireGuard)",
			Type:           domain.OutboundTypeWireGuard,
			Description:    "Egress via Cloudflare WARP WireGuard endpoint",
			RequiredParams: []string{"private_key"},
			OptionalParams: []string{"public_key", "endpoint", "addresses", "reserved", "mtu"},
		},
		{
			Kind:           "residential_socks",
			Name:           "Residential Socks5",
			Type:           domain.OutboundTypeSocks,
			Description:    "Egress via external Socks5 residential proxy",
			RequiredParams: []string{"server", "server_port"},
			OptionalParams: []string{"username", "password", "version"},
		},
		{
			Kind:           "residential_http",
			Name:           "Residential HTTP",
			Type:           domain.OutboundTypeHTTP,
			Description:    "Egress via external HTTP/HTTPS proxy",
			RequiredParams: []string{"server", "server_port"},
			OptionalParams: []string{"username", "password", "tls"},
		},
		{
			Kind:           "relay_vless",
			Name:           "Relay VLESS",
			Type:           domain.OutboundTypeVLESS,
			Description:    "Relay traffic to an upstream VLESS inbound",
			RequiredParams: []string{"server", "server_port", "uuid"},
			OptionalParams: []string{"flow", "tls", "transport"},
		},
		{
			Kind:           "relay_trojan",
			Name:           "Relay Trojan",
			Type:           domain.OutboundTypeTrojan,
			Description:    "Relay traffic to an upstream Trojan inbound",
			RequiredParams: []string{"server", "server_port", "password"},
			OptionalParams: []string{"tls", "transport"},
		},
		{
			Kind:           "relay_hysteria2",
			Name:           "Relay Hysteria2",
			Type:           domain.OutboundTypeHysteria2,
			Description:    "Relay traffic to an upstream Hysteria2 inbound",
			RequiredParams: []string{"server", "server_port", "password"},
			OptionalParams: []string{"up_mbps", "down_mbps", "obfs", "tls"},
		},
		{
			Kind:           "relay_shadowsocks",
			Name:           "Relay Shadowsocks",
			Type:           domain.OutboundTypeShadowsocks,
			Description:    "Relay traffic to an upstream Shadowsocks inbound",
			RequiredParams: []string{"server", "server_port", "method", "password"},
		},
		{
			Kind:           "selector",
			Name:           "Manual Selector Group",
			Type:           domain.OutboundTypeSelector,
			Description:    "Manual outbound group selecting among candidate outbounds",
			RequiredParams: []string{"outbounds"},
			OptionalParams: []string{"default", "interrupt_exist_connections"},
		},
		{
			Kind:           "urltest",
			Name:           "Auto URLTest Group",
			Type:           domain.OutboundTypeURLTest,
			Description:    "Latency-tested outbound group across candidate outbounds",
			RequiredParams: []string{"outbounds"},
			OptionalParams: []string{"url", "interval", "tolerance"},
		},
	}
}

// BuiltinRouteRulePresets returns metadata for supported route rule presets.
func BuiltinRouteRulePresets() []RoutePresetInfo {
	return []RoutePresetInfo{
		{
			Preset:          "ai_to_landing",
			Name:            "AI Services to Landing",
			Description:     "Steer OpenAI / Anthropic AI traffic through landing outbound",
			DefaultRuleSets: []string{"geosite-openai", "geosite-anthropic"},
		},
		{
			Preset:          "china_direct",
			Name:            "China Direct",
			Description:     "Route Mainland China domains and IPs directly",
			DefaultRuleSets: []string{"geosite-cn", "geoip-cn"},
		},
		{
			Preset:          "ad_block",
			Name:            "Block Ads",
			Description:     "Reject common advertising and tracking domains",
			DefaultRuleSets: []string{"geosite-category-ads-all"},
		},
		{
			Preset:      "inbound_to_outbound",
			Name:        "Forward Inbound Traffic",
			Description: "Forward all traffic from selected inbound(s) to target outbound",
		},
	}
}

// BuildOutboundTemplate validates template parameters and builds canonical sing-box outbound settings.
func BuildOutboundTemplate(kind string, params map[string]any) (domain.OutboundType, map[string]any, error) {
	if params == nil {
		params = map[string]any{}
	}
	normalizedKind := strings.ToLower(strings.TrimSpace(kind))
	switch normalizedKind {
	case "direct":
		out := map[string]any{}
		if addr := trimmedStringParam(params, "override_address"); addr != "" {
			out["override_address"] = addr
		}
		if port, hasPort, err := intVal(params, "override_port"); err != nil {
			return "", nil, fmt.Errorf("%w: direct override_port: %v", domain.ErrInvalidInput, err)
		} else if hasPort {
			if port < 1 || port > 65535 {
				return "", nil, fmt.Errorf("%w: direct override_port %d out of range", domain.ErrInvalidInput, port)
			}
			out["override_port"] = port
		}
		return domain.OutboundTypeDirect, out, nil

	case "block":
		return domain.OutboundTypeBlock, map[string]any{}, nil

	case "warp":
		privKey := trimmedStringParam(params, "private_key")
		if privKey == "" {
			return "", nil, fmt.Errorf("%w: warp requires non-empty private_key", domain.ErrInvalidInput)
		}
		pubKey := trimmedStringParam(params, "public_key", "peer_public_key")
		if pubKey == "" {
			pubKey = defaultCloudflareWARPPublicKey
		}

		peerAddr, peerPort, err := resolveWARPEndpoint(params)
		if err != nil {
			return "", nil, err
		}

		addresses, ok := trimmedStringSliceParam(params, "addresses", "address", "local_address")
		if !ok || len(addresses) == 0 {
			addresses = []string{"172.16.0.2/32"}
		}

		mtu, hasMTU, err := intVal(params, "mtu")
		if err != nil {
			return "", nil, fmt.Errorf("%w: warp mtu: %v", domain.ErrInvalidInput, err)
		}
		if !hasMTU || mtu <= 0 {
			mtu = 1280
		}

		peer := map[string]any{
			"address":     peerAddr,
			"port":        peerPort,
			"public_key":  pubKey,
			"allowed_ips": []string{"0.0.0.0/0", "::/0"},
		}
		if reserved, hasRes, err := parseByteSliceParam(params, "reserved"); err != nil {
			return "", nil, fmt.Errorf("%w: warp reserved: %v", domain.ErrInvalidInput, err)
		} else if hasRes {
			peer["reserved"] = reserved
		}

		settings := map[string]any{
			"address":     addresses,
			"private_key": privKey,
			"mtu":         mtu,
			"peers":       []map[string]any{peer},
		}
		return domain.OutboundTypeWireGuard, settings, nil

	case "residential_socks", "socks":
		server, port, err := requireServerAndPort(params, "socks")
		if err != nil {
			return "", nil, err
		}
		settings := map[string]any{
			"server":      server,
			"server_port": port,
		}
		if user := trimmedStringParam(params, "username"); user != "" {
			settings["username"] = user
		}
		if pass := trimmedStringParam(params, "password"); pass != "" {
			settings["password"] = pass
		}
		if ver := trimmedStringParam(params, "version"); ver != "" {
			switch ver {
			case "4", "4a", "5":
				settings["version"] = ver
			default:
				return "", nil, fmt.Errorf("%w: socks version %q must be 4, 4a, or 5", domain.ErrInvalidInput, ver)
			}
		}
		return domain.OutboundTypeSocks, settings, nil

	case "residential_http", "http":
		server, port, err := requireServerAndPort(params, "http")
		if err != nil {
			return "", nil, err
		}
		settings := map[string]any{
			"server":      server,
			"server_port": port,
		}
		if user := trimmedStringParam(params, "username"); user != "" {
			settings["username"] = user
		}
		if pass := trimmedStringParam(params, "password"); pass != "" {
			settings["password"] = pass
		}
		if path := trimmedStringParam(params, "path"); path != "" {
			settings["path"] = path
		}
		if tlsBlock, err := buildOutboundTLSFromParams(params, nil); err != nil {
			return "", nil, err
		} else if tlsBlock != nil {
			settings["tls"] = tlsBlock
		}
		return domain.OutboundTypeHTTP, settings, nil

	case "relay_vless", "vless":
		server, port, err := requireServerAndPort(params, "vless")
		if err != nil {
			return "", nil, err
		}
		userUUID := trimmedStringParam(params, "uuid")
		if userUUID == "" {
			return "", nil, fmt.Errorf("%w: vless outbound requires uuid", domain.ErrInvalidInput)
		}
		settings := map[string]any{
			"server":      server,
			"server_port": port,
			"uuid":        userUUID,
		}
		if flow := trimmedStringParam(params, "flow"); flow != "" {
			settings["flow"] = flow
		}
		if pe := trimmedStringParam(params, "packet_encoding"); pe != "" {
			settings["packet_encoding"] = pe
		}
		if tlsBlock, err := buildOutboundTLSFromParams(params, nil); err != nil {
			return "", nil, err
		} else if tlsBlock != nil {
			settings["tls"] = tlsBlock
		}
		if transport, err := buildOutboundTransportFromParams(params); err != nil {
			return "", nil, err
		} else if transport != nil {
			settings["transport"] = transport
		}
		return domain.OutboundTypeVLESS, settings, nil

	case "relay_trojan", "trojan":
		server, port, err := requireServerAndPort(params, "trojan")
		if err != nil {
			return "", nil, err
		}
		password := trimmedStringParam(params, "password")
		if password == "" {
			return "", nil, fmt.Errorf("%w: trojan outbound requires password", domain.ErrInvalidInput)
		}
		settings := map[string]any{
			"server":      server,
			"server_port": port,
			"password":    password,
		}
		if tlsBlock, err := buildOutboundTLSFromParams(params, nil); err != nil {
			return "", nil, err
		} else if tlsBlock != nil {
			settings["tls"] = tlsBlock
		}
		if transport, err := buildOutboundTransportFromParams(params); err != nil {
			return "", nil, err
		} else if transport != nil {
			settings["transport"] = transport
		}
		return domain.OutboundTypeTrojan, settings, nil

	case "relay_hysteria2", "hysteria2":
		server, port, err := requireServerAndPort(params, "hysteria2")
		if err != nil {
			return "", nil, err
		}
		password := trimmedStringParam(params, "password")
		if password == "" {
			return "", nil, fmt.Errorf("%w: hysteria2 outbound requires password", domain.ErrInvalidInput)
		}
		settings := map[string]any{
			"server":      server,
			"server_port": port,
			"password":    password,
		}
		if up, hasUp, err := intVal(params, "up_mbps"); err != nil {
			return "", nil, fmt.Errorf("%w: hysteria2 up_mbps: %v", domain.ErrInvalidInput, err)
		} else if hasUp && up > 0 {
			settings["up_mbps"] = up
		}
		if down, hasDown, err := intVal(params, "down_mbps"); err != nil {
			return "", nil, fmt.Errorf("%w: hysteria2 down_mbps: %v", domain.ErrInvalidInput, err)
		} else if hasDown && down > 0 {
			settings["down_mbps"] = down
		}
		if obfs, err := parseHysteria2Obfs(params, "hysteria2-template"); err != nil {
			return "", nil, err
		} else if obfs != nil {
			settings["obfs"] = obfs
		}
		if hopInt, hasHopInt, err := intVal(params, "hop_interval"); err != nil {
			return "", nil, fmt.Errorf("%w: hysteria2 hop_interval: %v", domain.ErrInvalidInput, err)
		} else if hasHopInt && hopInt > 0 {
			settings["hop_interval"] = fmt.Sprintf("%ds", hopInt)
		}
		if tlsBlock, err := buildOutboundTLSFromParams(params, []string{"h3"}); err != nil {
			return "", nil, err
		} else if tlsBlock != nil {
			settings["tls"] = tlsBlock
		} else {
			settings["tls"] = map[string]any{
				"enabled": true,
				"alpn":    []string{"h3"},
			}
		}
		return domain.OutboundTypeHysteria2, settings, nil

	case "relay_shadowsocks", "shadowsocks":
		server, port, err := requireServerAndPort(params, "shadowsocks")
		if err != nil {
			return "", nil, err
		}
		method := trimmedStringParam(params, "method")
		password := trimmedStringParam(params, "password")
		if method == "" || password == "" {
			return "", nil, fmt.Errorf("%w: shadowsocks outbound requires method and password", domain.ErrInvalidInput)
		}
		return domain.OutboundTypeShadowsocks, map[string]any{
			"server":      server,
			"server_port": port,
			"method":      method,
			"password":    password,
		}, nil

	case "selector":
		outbounds, ok := trimmedStringSliceParam(params, "outbounds")
		if !ok || len(outbounds) == 0 {
			return "", nil, fmt.Errorf("%w: selector requires non-empty outbounds list", domain.ErrInvalidInput)
		}
		settings := map[string]any{
			"outbounds": outbounds,
		}
		if def := trimmedStringParam(params, "default"); def != "" {
			settings["default"] = def
		}
		if interrupt, hasInt, err := boolVal(params, "interrupt_exist_connections"); err != nil {
			return "", nil, fmt.Errorf("%w: selector interrupt_exist_connections: %v", domain.ErrInvalidInput, err)
		} else if hasInt {
			settings["interrupt_exist_connections"] = interrupt
		}
		return domain.OutboundTypeSelector, settings, nil

	case "urltest":
		outbounds, ok := trimmedStringSliceParam(params, "outbounds")
		if !ok || len(outbounds) == 0 {
			return "", nil, fmt.Errorf("%w: urltest requires non-empty outbounds list", domain.ErrInvalidInput)
		}
		urlStr := trimmedStringParam(params, "url")
		if urlStr == "" {
			urlStr = "https://www.gstatic.com/generate_204"
		}
		interval := trimmedStringParam(params, "interval")
		if interval == "" {
			interval = "3m"
		}
		tol, hasTol, err := intVal(params, "tolerance")
		if err != nil {
			return "", nil, fmt.Errorf("%w: urltest tolerance: %v", domain.ErrInvalidInput, err)
		}
		if !hasTol || tol <= 0 {
			tol = 50
		}
		return domain.OutboundTypeURLTest, map[string]any{
			"outbounds": outbounds,
			"url":       urlStr,
			"interval":  interval,
			"tolerance": tol,
		}, nil

	default:
		return "", nil, fmt.Errorf("%w: unknown outbound template kind %q", domain.ErrInvalidInput, kind)
	}
}

// BuildRouteRulePreset generates a sing-box route rule match object for a built-in preset.
// It never emits action:"resolve" or domain_strategy so cross-machine DNS stays intact.
func BuildRouteRulePreset(preset string, params map[string]any) (map[string]any, error) {
	if params == nil {
		params = map[string]any{}
	}
	normalized := strings.ToLower(strings.TrimSpace(preset))
	out := map[string]any{}

	switch normalized {
	case "ai_to_landing":
		rs, ok := trimmedStringSliceParam(params, "rule_set")
		if !ok || len(rs) == 0 {
			rs = []string{"geosite-openai", "geosite-anthropic"}
		}
		out["rule_set"] = rs
		if ds, ok := trimmedStringSliceParam(params, "domain_suffix"); ok && len(ds) > 0 {
			out["domain_suffix"] = ds
		}
		if inbs, ok := trimmedStringSliceParam(params, "inbound"); ok && len(inbs) > 0 {
			out["inbound"] = inbs
		}
		return out, nil

	case "china_direct":
		rs, ok := trimmedStringSliceParam(params, "rule_set")
		if !ok || len(rs) == 0 {
			rs = []string{"geosite-cn", "geoip-cn"}
		}
		out["rule_set"] = rs
		if inbs, ok := trimmedStringSliceParam(params, "inbound"); ok && len(inbs) > 0 {
			out["inbound"] = inbs
		}
		return out, nil

	case "ad_block":
		rs, ok := trimmedStringSliceParam(params, "rule_set")
		if !ok || len(rs) == 0 {
			rs = []string{"geosite-category-ads-all"}
		}
		out["rule_set"] = rs
		if inbs, ok := trimmedStringSliceParam(params, "inbound"); ok && len(inbs) > 0 {
			out["inbound"] = inbs
		}
		return out, nil

	case "inbound_to_outbound":
		inbs, ok := trimmedStringSliceParam(params, "inbound")
		if !ok || len(inbs) == 0 {
			return nil, fmt.Errorf("%w: inbound_to_outbound preset requires non-empty inbound list", domain.ErrInvalidInput)
		}
		out["inbound"] = inbs
		return out, nil

	default:
		return nil, fmt.Errorf("%w: unknown route rule preset %q", domain.ErrInvalidInput, preset)
	}
}

func resolveWARPEndpoint(params map[string]any) (string, int, error) {
	if ep := trimmedStringParam(params, "endpoint"); ep != "" {
		host, portStr, err := net.SplitHostPort(ep)
		if err != nil {
			return "", 0, fmt.Errorf("%w: invalid warp endpoint %q: %v", domain.ErrInvalidInput, ep, err)
		}
		host = strings.TrimSpace(host)
		port, err := strconv.Atoi(portStr)
		if host == "" || err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("%w: invalid warp endpoint %q", domain.ErrInvalidInput, ep)
		}
		return host, port, nil
	}
	server := trimmedStringParam(params, "server")
	port, hasPort, err := intParam(params, "server_port", "port")
	if err != nil {
		return "", 0, fmt.Errorf("%w: warp server_port: %v", domain.ErrInvalidInput, err)
	}
	if server == "" && !hasPort {
		return "engage.cloudflareclient.com", 2408, nil
	}
	if server == "" {
		return "", 0, fmt.Errorf("%w: warp server/endpoint must not be empty", domain.ErrInvalidInput)
	}
	if !hasPort {
		port = 2408
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("%w: warp port %d out of range", domain.ErrInvalidInput, port)
	}
	return server, port, nil
}

func requireServerAndPort(params map[string]any, kind string) (string, int, error) {
	server := trimmedStringParam(params, "server")
	if server == "" {
		return "", 0, fmt.Errorf("%w: %s outbound requires server", domain.ErrInvalidInput, kind)
	}
	port, hasPort, err := intParam(params, "server_port", "port")
	if err != nil {
		return "", 0, fmt.Errorf("%w: %s server_port: %v", domain.ErrInvalidInput, kind, err)
	}
	if !hasPort || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("%w: %s server_port %d out of range [1, 65535]", domain.ErrInvalidInput, kind, port)
	}
	return server, port, nil
}

func buildOutboundTLSFromParams(params map[string]any, defaultALPN []string) (map[string]any, error) {
	tlsBoolTrue := false
	tlsBoolFalse := false
	if rawTLS, exists := params["tls"]; exists && rawTLS != nil {
		switch v := rawTLS.(type) {
		case map[string]any:
			cloned := cloneJSONMap(v)
			if len(defaultALPN) > 0 {
				if _, hasALPN := cloned["alpn"]; !hasALPN {
					alpn := make([]string, len(defaultALPN))
					copy(alpn, defaultALPN)
					cloned["alpn"] = alpn
				}
			}
			return cloned, nil
		case bool:
			if v {
				tlsBoolTrue = true
			} else {
				tlsBoolFalse = true
			}
		default:
			return nil, fmt.Errorf("%w: tls must be an object or boolean", domain.ErrInvalidInput)
		}
	}

	tlsEnabled, hasTLSEnabled, err := boolVal(params, "tls_enabled")
	if err != nil {
		return nil, fmt.Errorf("%w: tls_enabled: %v", domain.ErrInvalidInput, err)
	}
	if tlsBoolTrue && hasTLSEnabled && !tlsEnabled {
		return nil, fmt.Errorf("%w: conflicting tls=true and tls_enabled=false", domain.ErrInvalidInput)
	}
	if tlsBoolFalse {
		if hasTLSEnabled && tlsEnabled {
			return nil, fmt.Errorf("%w: conflicting tls=false and tls_enabled=true", domain.ErrInvalidInput)
		}
		return nil, nil
	}
	if tlsBoolTrue {
		tlsEnabled = true
		hasTLSEnabled = true
	}
	sni := trimmedStringParam(params, "server_name")
	insecure, hasInsecure, err := boolVal(params, "insecure")
	if err != nil {
		return nil, fmt.Errorf("%w: insecure: %v", domain.ErrInvalidInput, err)
	}
	fp := trimmedStringParam(params, "utls_fingerprint", "fingerprint")
	realityPub := trimmedStringParam(params, "reality_public_key", "public_key")
	realitySID := trimmedStringParam(params, "reality_short_id", "short_id")
	alpn, hasALPN := trimmedStringSliceParam(params, "alpn")

	if !tlsEnabled && !hasTLSEnabled && sni == "" && !hasInsecure && fp == "" && realityPub == "" && !hasALPN {
		return nil, nil
	}
	if hasTLSEnabled && !tlsEnabled {
		return nil, nil
	}

	tlsBlock := map[string]any{
		"enabled": true,
	}
	if sni != "" {
		tlsBlock["server_name"] = sni
	}
	if hasInsecure && insecure {
		tlsBlock["insecure"] = true
	}
	if hasALPN && len(alpn) > 0 {
		tlsBlock["alpn"] = alpn
	} else if len(defaultALPN) > 0 {
		cp := make([]string, len(defaultALPN))
		copy(cp, defaultALPN)
		tlsBlock["alpn"] = cp
	}
	if fp != "" {
		tlsBlock["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	if realityPub != "" {
		realityBlock := map[string]any{
			"enabled":    true,
			"public_key": realityPub,
		}
		if realitySID != "" {
			realityBlock["short_id"] = realitySID
		}
		tlsBlock["reality"] = realityBlock
	}
	return tlsBlock, nil
}

func buildOutboundTransportFromParams(params map[string]any) (map[string]any, error) {
	if rawTr, exists := params["transport"]; exists && rawTr != nil {
		m, ok := rawTr.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: transport must be a JSON object", domain.ErrInvalidInput)
		}
		if len(m) == 0 {
			return nil, nil
		}
		tt := strings.ToLower(trimmedStringParam(m, "type"))
		if tt == "" || tt == "tcp" {
			return nil, nil
		}
		cloned := cloneJSONMap(m)
		cloned["type"] = tt
		return cloned, nil
	}

	tt := strings.ToLower(trimmedStringParam(params, "transport_type"))
	if tt == "" || tt == "tcp" {
		return nil, nil
	}
	tr := map[string]any{"type": tt}
	switch tt {
	case "ws":
		if p := trimmedStringParam(params, "ws_path", "path"); p != "" {
			tr["path"] = p
		}
		if h := trimmedStringParam(params, "ws_host", "host"); h != "" {
			tr["headers"] = map[string]any{"Host": h}
		}
	case "grpc":
		if sn := trimmedStringParam(params, "grpc_service_name", "service_name"); sn != "" {
			tr["service_name"] = sn
		}
	case "http", "httpupgrade":
		if p := trimmedStringParam(params, "path"); p != "" {
			tr["path"] = p
		}
		if h := trimmedStringParam(params, "host"); h != "" {
			tr["host"] = h
		}
	}
	return tr, nil
}

func intParam(m map[string]any, keys ...string) (int, bool, error) {
	for _, k := range keys {
		if m != nil {
			if v, ok := m[k]; ok && v != nil {
				return intVal(m, k)
			}
		}
	}
	return 0, false, nil
}

func trimmedStringParam(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := stringVal(m, k); ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func trimmedStringSliceParam(m map[string]any, keys ...string) ([]string, bool) {
	for _, k := range keys {
		if raw, exists := m[k]; exists && raw != nil {
			switch s := raw.(type) {
			case []string:
				out := make([]string, 0, len(s))
				for _, item := range s {
					if t := strings.TrimSpace(item); t != "" {
						out = append(out, t)
					}
				}
				return out, true
			case []any:
				out := make([]string, 0, len(s))
				for _, item := range s {
					if str, ok := item.(string); ok {
						if t := strings.TrimSpace(str); t != "" {
							out = append(out, t)
						}
					}
				}
				return out, true
			case string:
				if t := strings.TrimSpace(s); t != "" {
					return []string{t}, true
				}
				return nil, true
			}
		}
	}
	return nil, false
}

func parseByteSliceParam(m map[string]any, key string) ([]int, bool, error) {
	if m == nil {
		return nil, false, nil
	}
	raw, exists := m[key]
	if !exists || raw == nil {
		return nil, false, nil
	}
	var out []int
	switch v := raw.(type) {
	case []int:
		out = append(out, v...)
	case []any:
		out = make([]int, 0, len(v))
		for _, item := range v {
			var n int
			switch num := item.(type) {
			case int:
				n = num
			case int64:
				n = int(num)
			case float64:
				if float64(int(num)) != num {
					return nil, true, fmt.Errorf("expected integer, got %v", num)
				}
				n = int(num)
			case json.Number:
				parsed, err := strconv.Atoi(num.String())
				if err != nil {
					return nil, true, err
				}
				n = parsed
			default:
				return nil, true, fmt.Errorf("expected integer element, got %T", item)
			}
			out = append(out, n)
		}
	default:
		return nil, true, fmt.Errorf("expected integer array, got %T", raw)
	}
	for _, b := range out {
		if b < 0 || b > 255 {
			return nil, true, fmt.Errorf("byte value %d out of range [0, 255]", b)
		}
	}
	return out, true, nil
}
