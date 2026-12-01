package compiler_test

import (
	"errors"
	"testing"

	"edgelink/internal/domain"
	"edgelink/internal/server/compiler"
)

func TestBuiltinRuleSetCatalogAndLookup(t *testing.T) {
	catalog := compiler.BuiltinRuleSetCatalog()
	if len(catalog) < 7 {
		t.Fatalf("expected at least 7 built-in rule sets, got %d", len(catalog))
	}

	required := []string{
		"geosite-openai",
		"geosite-anthropic",
		"geosite-google",
		"geosite-netflix",
		"geosite-cn",
		"geoip-cn",
		"geosite-category-ads-all",
	}
	for _, tag := range required {
		rs, ok := compiler.LookupBuiltinRuleSet(tag)
		if !ok {
			t.Fatalf("missing built-in rule set %q", tag)
		}
		if rs.Type != "remote" || rs.Format != "binary" || rs.URL == "" {
			t.Fatalf("unexpected rule set metadata for %q: %+v", tag, rs)
		}
	}

	if _, ok := compiler.LookupBuiltinRuleSet("nonexistent-rule-set"); ok {
		t.Fatal("expected LookupBuiltinRuleSet to return false for unknown tag")
	}

	if templates := compiler.BuiltinOutboundTemplates(); len(templates) < 7 {
		t.Fatalf("expected at least 7 outbound templates, got %d", len(templates))
	}
	if presets := compiler.BuiltinRouteRulePresets(); len(presets) < 4 {
		t.Fatalf("expected at least 4 route rule presets, got %d", len(presets))
	}
}

func TestBuildOutboundTemplate_AllKindsAndValidation(t *testing.T) {
	t.Run("warp", func(t *testing.T) {
		typ, settings, err := compiler.BuildOutboundTemplate("warp", map[string]any{
			"private_key": "warp-priv-key",
			"public_key":  "warp-pub-key",
			"endpoint":    "engage.cloudflareclient.com:2408",
			"addresses":   []string{"172.16.0.2/32", "2606:4700:110::2/128"},
			"reserved":    []int{1, 2, 3},
		})
		if err != nil {
			t.Fatalf("BuildOutboundTemplate(warp): %v", err)
		}
		if typ != domain.OutboundTypeWireGuard {
			t.Fatalf("type = %q, want wireguard", typ)
		}
		peers := settings["peers"].([]map[string]any)
		if len(peers) != 1 || peers[0]["address"] != "engage.cloudflareclient.com" || peers[0]["port"] != 2408 {
			t.Fatalf("unexpected warp peers: %#v", peers)
		}
	})

	t.Run("residential_socks", func(t *testing.T) {
		typ, settings, err := compiler.BuildOutboundTemplate("residential_socks", map[string]any{
			"server":      "198.51.100.2",
			"server_port": 1080,
			"username":    "u",
			"password":    "p",
		})
		if err != nil {
			t.Fatalf("BuildOutboundTemplate(residential_socks): %v", err)
		}
		if typ != domain.OutboundTypeSocks || settings["username"] != "u" {
			t.Fatalf("unexpected socks template: %q %#v", typ, settings)
		}
	})

	t.Run("residential_http", func(t *testing.T) {
		typ, settings, err := compiler.BuildOutboundTemplate("residential_http", map[string]any{
			"server":      "198.51.100.3",
			"server_port": 8080,
			"tls_enabled": true,
			"server_name": "proxy.example.com",
		})
		if err != nil {
			t.Fatalf("BuildOutboundTemplate(residential_http): %v", err)
		}
		if typ != domain.OutboundTypeHTTP || settings["tls"] == nil {
			t.Fatalf("unexpected http template: %q %#v", typ, settings)
		}
	})

	t.Run("relay_vless", func(t *testing.T) {
		typ, settings, err := compiler.BuildOutboundTemplate("relay_vless", map[string]any{
			"server":      "land.example.com",
			"server_port": 443,
			"uuid":        "uuid-1",
			"flow":        "xtls-rprx-vision",
			"tls": map[string]any{
				"enabled":     true,
				"server_name": "www.microsoft.com",
			},
		})
		if err != nil {
			t.Fatalf("BuildOutboundTemplate(relay_vless): %v", err)
		}
		if typ != domain.OutboundTypeVLESS || settings["flow"] != "xtls-rprx-vision" {
			t.Fatalf("unexpected vless template: %q %#v", typ, settings)
		}
	})

	t.Run("relay_trojan", func(t *testing.T) {
		typ, settings, err := compiler.BuildOutboundTemplate("relay_trojan", map[string]any{
			"server":      "tr.example.com",
			"server_port": 443,
			"password":    "pw-1",
			"server_name": "tr.example.com",
		})
		if err != nil {
			t.Fatalf("BuildOutboundTemplate(relay_trojan): %v", err)
		}
		if typ != domain.OutboundTypeTrojan || settings["password"] != "pw-1" {
			t.Fatalf("unexpected trojan template: %q %#v", typ, settings)
		}
	})

	t.Run("relay_hysteria2", func(t *testing.T) {
		typ, settings, err := compiler.BuildOutboundTemplate("relay_hysteria2", map[string]any{
			"server":      "hy2.example.com",
			"server_port": 443,
			"password":    "hy2-pw",
			"up_mbps":     100,
			"down_mbps":   200,
		})
		if err != nil {
			t.Fatalf("BuildOutboundTemplate(relay_hysteria2): %v", err)
		}
		if typ != domain.OutboundTypeHysteria2 || settings["tls"] == nil {
			t.Fatalf("unexpected hy2 template: %q %#v", typ, settings)
		}
	})

	t.Run("relay_shadowsocks", func(t *testing.T) {
		typ, settings, err := compiler.BuildOutboundTemplate("relay_shadowsocks", map[string]any{
			"server":      "ss.example.com",
			"server_port": 8388,
			"method":      "2022-blake3-aes-128-gcm",
			"password":    "ss-key",
		})
		if err != nil {
			t.Fatalf("BuildOutboundTemplate(relay_shadowsocks): %v", err)
		}
		if typ != domain.OutboundTypeShadowsocks || settings["method"] != "2022-blake3-aes-128-gcm" {
			t.Fatalf("unexpected ss template: %q %#v", typ, settings)
		}
	})

	t.Run("selector_and_urltest", func(t *testing.T) {
		typSel, selSettings, err := compiler.BuildOutboundTemplate("selector", map[string]any{
			"outbounds": []string{"out-1", "out-2"},
			"default":   "out-1",
		})
		if err != nil || typSel != domain.OutboundTypeSelector || selSettings["default"] != "out-1" {
			t.Fatalf("unexpected selector: typ=%q settings=%#v err=%v", typSel, selSettings, err)
		}

		typURL, urlSettings, err := compiler.BuildOutboundTemplate("urltest", map[string]any{
			"outbounds": []string{"out-1", "out-2"},
		})
		if err != nil || typURL != domain.OutboundTypeURLTest || urlSettings["interval"] != "3m" {
			t.Fatalf("unexpected urltest: typ=%q settings=%#v err=%v", typURL, urlSettings, err)
		}
	})

	t.Run("tls_boolean_handling", func(t *testing.T) {
		for _, tc := range []struct {
			kind   string
			params map[string]any
		}{
			{
				kind: "vless",
				params: map[string]any{
					"server":      "198.51.100.90",
					"server_port": 443,
					"uuid":        "11111111-1111-1111-1111-111111111111",
					"tls":         true,
				},
			},
			{
				kind: "trojan",
				params: map[string]any{
					"server":      "198.51.100.91",
					"server_port": 443,
					"password":    "pw",
					"tls":         true,
				},
			},
			{
				kind: "http",
				params: map[string]any{
					"server":      "198.51.100.92",
					"server_port": 443,
					"tls":         true,
				},
			},
		} {
			_, settings, err := compiler.BuildOutboundTemplate(tc.kind, tc.params)
			if err != nil {
				t.Fatalf("BuildOutboundTemplate(%s, tls=true): %v", tc.kind, err)
			}
			tlsObj, ok := settings["tls"].(map[string]any)
			if !ok || tlsObj["enabled"] != true {
				t.Fatalf("BuildOutboundTemplate(%s, tls=true) expected tls.enabled=true, got %#v", tc.kind, settings)
			}

			withSNI := make(map[string]any, len(tc.params)+1)
			for k, v := range tc.params {
				withSNI[k] = v
			}
			withSNI["server_name"] = "sni.example.com"
			_, settingsSNI, err := compiler.BuildOutboundTemplate(tc.kind, withSNI)
			if err != nil {
				t.Fatalf("BuildOutboundTemplate(%s, tls=true+server_name): %v", tc.kind, err)
			}
			tlsSNI, ok := settingsSNI["tls"].(map[string]any)
			if !ok || tlsSNI["enabled"] != true || tlsSNI["server_name"] != "sni.example.com" {
				t.Fatalf("BuildOutboundTemplate(%s, tls=true+server_name) expected enabled+server_name, got %#v", tc.kind, settingsSNI)
			}

			withFalse := make(map[string]any, len(tc.params))
			for k, v := range tc.params {
				withFalse[k] = v
			}
			withFalse["tls"] = false
			_, settingsFalse, err := compiler.BuildOutboundTemplate(tc.kind, withFalse)
			if err != nil {
				t.Fatalf("BuildOutboundTemplate(%s, tls=false): %v", tc.kind, err)
			}
			if _, hasTLS := settingsFalse["tls"]; hasTLS {
				t.Fatalf("BuildOutboundTemplate(%s, tls=false) must omit tls, got %#v", tc.kind, settingsFalse)
			}
		}
	})

	t.Run("invalid_cases", func(t *testing.T) {
		invalidCases := []struct {
			kind   string
			params map[string]any
		}{
			{"warp", map[string]any{"private_key": ""}},
			{"warp", map[string]any{"private_key": "k", "endpoint": "bad-endpoint"}},
			{"warp", map[string]any{"private_key": "k", "reserved": []int{300}}},
			{"residential_socks", map[string]any{"server": "1.2.3.4", "server_port": 70000}},
			{"relay_vless", map[string]any{"server": "1.2.3.4", "server_port": 443}},
			{"relay_vless", map[string]any{"server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": true, "tls_enabled": false}},
			{"relay_vless", map[string]any{"server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": false, "tls_enabled": true}},
			{"relay_trojan", map[string]any{"server": "1.2.3.4", "server_port": 443}},
			{"relay_trojan", map[string]any{"server": "1.2.3.4", "server_port": 443, "password": "pw", "tls": true, "tls_enabled": false}},
			{"residential_http", map[string]any{"server": "1.2.3.4", "server_port": 443, "tls": true, "tls_enabled": false}},
			{"http", map[string]any{"server": "1.2.3.4", "server_port": 443, "tls": false, "tls_enabled": true}},
			{"relay_hysteria2", map[string]any{"server": "1.2.3.4", "server_port": 443}},
			{"selector", map[string]any{"outbounds": []string{}}},
			{"urltest", map[string]any{}},
			{"unknown_kind", map[string]any{}},
		}
		for _, tc := range invalidCases {
			if _, _, err := compiler.BuildOutboundTemplate(tc.kind, tc.params); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s %#v, got %v", tc.kind, tc.params, err)
			}
		}
	})
}

func TestBuildRouteRulePreset(t *testing.T) {
	ai, err := compiler.BuildRouteRulePreset("ai_to_landing", map[string]any{"inbound": []string{"vless-in"}})
	if err != nil {
		t.Fatalf("ai_to_landing: %v", err)
	}
	if _, hasResolve := ai["action"]; hasResolve {
		t.Fatalf("preset must never emit action: %#v", ai)
	}
	if _, hasStrat := ai["domain_strategy"]; hasStrat {
		t.Fatalf("preset must never emit domain_strategy: %#v", ai)
	}

	cn, err := compiler.BuildRouteRulePreset("china_direct", nil)
	if err != nil {
		t.Fatalf("china_direct: %v", err)
	}
	if len(cn["rule_set"].([]string)) != 2 {
		t.Fatalf("unexpected china_direct: %#v", cn)
	}

	ads, err := compiler.BuildRouteRulePreset("ad_block", nil)
	if err != nil || len(ads["rule_set"].([]string)) != 1 {
		t.Fatalf("unexpected ad_block: %#v err=%v", ads, err)
	}

	inbRule, err := compiler.BuildRouteRulePreset("inbound_to_outbound", map[string]any{"inbound": "vless-in"})
	if err != nil || len(inbRule["inbound"].([]string)) != 1 {
		t.Fatalf("unexpected inbound_to_outbound: %#v err=%v", inbRule, err)
	}

	if _, err := compiler.BuildRouteRulePreset("inbound_to_outbound", nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when inbound missing")
	}
	if _, err := compiler.BuildRouteRulePreset("bad_preset", nil); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad preset")
	}
}
