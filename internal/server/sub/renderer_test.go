package sub_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"edgelink/internal/domain"
	"edgelink/internal/server/sub"
)

func activeUser(now time.Time) domain.User {
	exp := now.Add(48 * time.Hour)
	return domain.User{
		ID:                "u-1",
		Username:          "alice",
		UUID:              "11111111-2222-3333-4444-555555555555",
		TrafficUsedUp:     1024,
		TrafficUsedDown:   2048,
		TrafficLimitBytes: 1024 * 1024,
		ExpiredAt:         &exp,
	}
}

func sampleEntries() []sub.NodeEntry {
	return []sub.NodeEntry{
		{
			Region: "us",
			Node: domain.Node{
				ID:         "n-vless",
				Name:       "Silicon-Valley",
				ServerAddr: "198.51.100.10",
				ServerPort: 443,
				SNI:        "www.microsoft.com",
				TLSEnabled: true,
				SortOrder:  1,
				Visible:    true,
			},
			Inbound: domain.Inbound{
				ID:           "in-vless",
				Tag:          "vless-reality",
				Protocol:     domain.ProtocolVLESS,
				ListenPort:   443,
				TLSMode:      domain.TLSModeReality,
				SettingsJSON: `{"reality":{"server_name":"www.microsoft.com","public_key":"pubKeyXYZ","short_id":["abcd1234"]}}`,
				Enabled:      true,
			},
		},
		{
			Region: "jp",
			Node: domain.Node{
				ID:         "n-hy2",
				Name:       "Tokyo-HY2",
				ServerAddr: "203.0.113.20",
				ServerPort: 8443,
				SNI:        "jp.example.com",
				TLSEnabled: true,
				SortOrder:  2,
				Visible:    true,
			},
			Inbound: domain.Inbound{
				ID:           "in-hy2",
				Tag:          "hy2-in",
				Protocol:     domain.ProtocolHysteria2,
				ListenPort:   8443,
				TLSMode:      domain.TLSModeACMECert,
				SettingsJSON: `{"obfs":{"type":"salamander","password":"salamander-pass"},"up_mbps":100,"down_mbps":300}`,
				Enabled:      true,
			},
		},
		{
			Region: "sg",
			Node: domain.Node{
				ID:         "n-trojan",
				Name:       "Singapore-WS",
				ServerAddr: "192.0.2.30",
				ServerPort: 443,
				SNI:        "sg-cdn.example.com",
				TLSEnabled: true,
				SortOrder:  3,
				Visible:    true,
			},
			Inbound: domain.Inbound{
				ID:            "in-trojan",
				Tag:           "trojan-ws",
				Protocol:      domain.ProtocolTrojan,
				ListenPort:    443,
				TLSMode:       domain.TLSModeACMECert,
				TransportJSON: `{"type":"ws","path":"/ws-tr"}`,
				Enabled:       true,
			},
		},
	}
}

func TestRenderEligibilityForbidden(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	revokedAt := now.Add(-time.Minute)
	past := now.Add(-time.Second)

	cases := []struct {
		name  string
		user  domain.User
		token *domain.SubscriptionToken
	}{
		{
			name: "banned user",
			user: func() domain.User {
				u := activeUser(now)
				u.Banned = true
				return u
			}(),
		},
		{
			name: "pending plan user",
			user: func() domain.User {
				u := activeUser(now)
				u.GroupID = domain.PendingPlanGroupID
				return u
			}(),
		},
		{
			name: "expired user",
			user: func() domain.User {
				u := activeUser(now)
				u.ExpiredAt = &past
				return u
			}(),
		},
		{
			name: "exact expiry boundary",
			user: func() domain.User {
				u := activeUser(now)
				u.ExpiredAt = &now
				return u
			}(),
		},
		{
			name: "traffic quota exhausted",
			user: func() domain.User {
				u := activeUser(now)
				u.TrafficLimitBytes = 3072
				u.TrafficUsedUp = 1024
				u.TrafficUsedDown = 2048
				return u
			}(),
		},
		{
			name: "traffic quota int64 overflow",
			user: func() domain.User {
				u := activeUser(now)
				u.TrafficLimitBytes = 1000
				u.TrafficUsedUp = math.MaxInt64
				u.TrafficUsedDown = 1
				return u
			}(),
		},
		{
			name:  "revoked token",
			user:  activeUser(now),
			token: &domain.SubscriptionToken{ID: "t1", RevokedAt: &revokedAt},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sub.Render(sub.RenderRequest{
				User:    tc.user,
				Token:   tc.token,
				Entries: sampleEntries(),
				Format:  sub.FormatURI,
				Now:     now,
			})
			if !errors.Is(err, domain.ErrForbidden) {
				t.Fatalf("expected ErrForbidden for %s, got %v", tc.name, err)
			}
		})
	}

	// Unlimited quota (0) must succeed
	u := activeUser(now)
	u.TrafficLimitBytes = 0
	u.TrafficUsedUp = 999999999
	res, err := sub.Render(sub.RenderRequest{User: u, Entries: sampleEntries(), Format: sub.FormatURI, Now: now})
	if err != nil {
		t.Fatalf("unlimited user failed: %v", err)
	}
	if len(res.Body) == 0 {
		t.Fatalf("expected non-empty body")
	}
}

func TestDetectFormatExplicitAndUserAgentMatrix(t *testing.T) {
	cases := []struct {
		name     string
		explicit string
		ua       string
		wantFmt  sub.Format
		wantUA   bool
		wantErr  bool
	}{
		{name: "explicit clash", explicit: "clash", ua: "sing-box 1.12", wantFmt: sub.FormatClash, wantUA: false},
		{name: "explicit mihomo", explicit: "mihomo", ua: "v2rayNG/1.8", wantFmt: sub.FormatClash, wantUA: false},
		{name: "explicit yaml", explicit: "yaml", ua: "", wantFmt: sub.FormatClash, wantUA: false},
		{name: "explicit sing-box", explicit: "sing-box", ua: "ClashMeta/1.0", wantFmt: sub.FormatSingBox, wantUA: false},
		{name: "explicit singbox", explicit: "singbox", ua: "", wantFmt: sub.FormatSingBox, wantUA: false},
		{name: "explicit json", explicit: "json", ua: "clash-verge/v2.2.3", wantFmt: sub.FormatSingBox, wantUA: false},
		{name: "explicit uri", explicit: "uri", ua: "mihomo/1.18", wantFmt: sub.FormatURI, wantUA: false},
		{name: "explicit base64", explicit: "base64", ua: "sing-box", wantFmt: sub.FormatURI, wantUA: false},
		{name: "invalid explicit", explicit: "surge", ua: "", wantErr: true},
		{name: "ua ClashMeta", explicit: "auto", ua: "ClashMeta/1.18.0", wantFmt: sub.FormatClash, wantUA: true},
		{name: "ua mihomo", explicit: "", ua: "mihomo/1.18.9", wantFmt: sub.FormatClash, wantUA: true},
		{name: "ua clash-verge", explicit: "", ua: "clash-verge/v2.2.3", wantFmt: sub.FormatClash, wantUA: true},
		{name: "ua stash", explicit: "", ua: "Stash/2.6.0", wantFmt: sub.FormatClash, wantUA: true},
		{name: "ua sing-box", explicit: "", ua: "sing-box 1.14.0", wantFmt: sub.FormatSingBox, wantUA: true},
		{name: "ua SFA", explicit: "", ua: "SFA/1.11.0 (300; android 15; sing-box 1.11.0)", wantFmt: sub.FormatSingBox, wantUA: true},
		{name: "ua SFI", explicit: "", ua: "SFI/1.11.0", wantFmt: sub.FormatSingBox, wantUA: true},
		{name: "ua SFM", explicit: "", ua: "SFM/1.11.0", wantFmt: sub.FormatSingBox, wantUA: true},
		{name: "ua SFT", explicit: "", ua: "SFT/1.11.0", wantFmt: sub.FormatSingBox, wantUA: true},
		{name: "ua HiddifyNext must not match clash/sing-box", explicit: "", ua: "HiddifyNext/2.5.7 (android) like ClashMeta v2ray sing-box", wantFmt: sub.FormatURI, wantUA: true},
		{name: "ua v2rayNG", explicit: "", ua: "v2rayNG/1.9.10", wantFmt: sub.FormatURI, wantUA: true},
		{name: "ua Shadowrocket", explicit: "", ua: "Shadowrocket/2100 CFNetwork/1400", wantFmt: sub.FormatURI, wantUA: true},
		{name: "ua browser", explicit: "", ua: "Mozilla/5.0", wantFmt: sub.FormatURI, wantUA: true},
		{name: "ua empty", explicit: "", ua: "", wantFmt: sub.FormatURI, wantUA: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotFmt, gotUA, err := sub.DetectFormat(tc.explicit, tc.ua)
			if tc.wantErr {
				if !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("expected ErrInvalidInput, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotFmt != tc.wantFmt || gotUA != tc.wantUA {
				t.Fatalf("got (%q, %v), want (%q, %v)", gotFmt, gotUA, tc.wantFmt, tc.wantUA)
			}
		})
	}
}

func TestRenderPureNodeComplianceAllFormats(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	u := activeUser(now)
	entries := sampleEntries()

	// Clash YAML: only proxies:
	clashRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatClash, Now: now})
	if err != nil {
		t.Fatalf("render clash failed: %v", err)
	}
	var clashDoc map[string]any
	if err := yaml.Unmarshal(clashRes.Body, &clashDoc); err != nil {
		t.Fatalf("unmarshal clash yaml: %v", err)
	}
	if len(clashDoc) != 1 || clashDoc["proxies"] == nil {
		t.Fatalf("clash output must only have proxies key, got: %#v", clashDoc)
	}
	for _, forbidden := range []string{"rules:", "proxy-groups:", "tun:", "dns:", "route:"} {
		if strings.Contains(string(clashRes.Body), forbidden) {
			t.Fatalf("clash pure-node output contains forbidden key %q", forbidden)
		}
	}

	// sing-box JSON: only outbounds:
	sbRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatSingBox, Now: now})
	if err != nil {
		t.Fatalf("render sing-box failed: %v", err)
	}
	var sbDoc map[string]any
	if err := json.Unmarshal(sbRes.Body, &sbDoc); err != nil {
		t.Fatalf("unmarshal sing-box json: %v", err)
	}
	if len(sbDoc) != 1 || sbDoc["outbounds"] == nil {
		t.Fatalf("sing-box output must only have outbounds key, got: %#v", sbDoc)
	}

	// Empty entries still produce valid empty containers
	emptyClash, err := sub.Render(sub.RenderRequest{User: u, Entries: nil, Format: sub.FormatClash, Now: now})
	if err != nil || !strings.Contains(string(emptyClash.Body), "proxies: []") {
		t.Fatalf("expected empty clash proxies: [], got %q err=%v", string(emptyClash.Body), err)
	}
	emptySB, err := sub.Render(sub.RenderRequest{User: u, Entries: nil, Format: sub.FormatSingBox, Now: now})
	if err != nil || strings.ReplaceAll(strings.ReplaceAll(string(emptySB.Body), " ", ""), "\n", "") != `{"outbounds":[]}` {
		t.Fatalf("expected empty sing-box outbounds, got %q err=%v", string(emptySB.Body), err)
	}
	emptyURI, err := sub.Render(sub.RenderRequest{User: u, Entries: nil, Format: sub.FormatURI, Now: now})
	if err != nil || len(emptyURI.Body) != 0 {
		t.Fatalf("expected empty base64 uri body, got %q err=%v", string(emptyURI.Body), err)
	}
}

func TestRenderAllThreeProtocolsAllFormats(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	u := activeUser(now)
	entries := sampleEntries()
	// Also add VLESS-WS to verify xtls-rprx-vision is stripped on WS
	entries = append(entries, sub.NodeEntry{
		Region: "DE",
		Node: domain.Node{
			ID:         "n-vless-ws",
			Name:       "Frankfurt-WS",
			ServerAddr: "198.51.100.99",
			ServerPort: 443,
			SNI:        "de-cdn.example.com",
			TLSEnabled: true,
			SortOrder:  4,
			Visible:    true,
		},
		Inbound: domain.Inbound{
			ID:            "in-vless-ws",
			Tag:           "vless-ws",
			Protocol:      domain.ProtocolVLESS,
			ListenPort:    443,
			TLSMode:       domain.TLSModeACMECert,
			TransportJSON: `{"type":"ws","path":"/vless-ws"}`,
			SettingsJSON:  `{"flow":"xtls-rprx-vision"}`,
			Enabled:       true,
		},
	})

	// 1. Clash YAML checks
	clashRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatClash, Now: now})
	if err != nil {
		t.Fatalf("clash render failed: %v", err)
	}
	var clashDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(clashRes.Body, &clashDoc); err != nil {
		t.Fatalf("unmarshal clash yaml: %v", err)
	}
	if len(clashDoc.Proxies) != 4 {
		t.Fatalf("expected 4 proxies, got %d", len(clashDoc.Proxies))
	}

	pVLESS := clashDoc.Proxies[0]
	if pVLESS["name"] != "[US] Silicon-Valley" || pVLESS["udp"] != true || pVLESS["packet-encoding"] != "xudp" || pVLESS["flow"] != "xtls-rprx-vision" || pVLESS["servername"] != "www.microsoft.com" {
		t.Fatalf("unexpected clash vless proxy: %#v", pVLESS)
	}
	if _, hasSkip := pVLESS["skip-cert-verify"]; hasSkip {
		t.Fatalf("skip-cert-verify should be omitted when false")
	}
	ro := pVLESS["reality-opts"].(map[string]any)
	if ro["public-key"] != "pubKeyXYZ" || ro["short-id"] != "abcd1234" {
		t.Fatalf("unexpected clash reality-opts: %#v", ro)
	}

	pHY2 := clashDoc.Proxies[1]
	if pHY2["name"] != "[JP] Tokyo-HY2" || pHY2["type"] != "hysteria2" || pHY2["sni"] != "jp.example.com" || pHY2["obfs"] != "salamander" || pHY2["obfs-password"] != "salamander-pass" {
		t.Fatalf("unexpected clash hy2 proxy: %#v", pHY2)
	}

	pTrojan := clashDoc.Proxies[2]
	if pTrojan["name"] != "[SG] Singapore-WS" || pTrojan["udp"] != true || pTrojan["sni"] != "sg-cdn.example.com" || pTrojan["network"] != "ws" {
		t.Fatalf("unexpected clash trojan proxy: %#v", pTrojan)
	}
	wsHeaders := pTrojan["ws-opts"].(map[string]any)["headers"].(map[string]any)
	if wsHeaders["Host"] != "sg-cdn.example.com" {
		t.Fatalf("expected ws Host fallback to SNI, got %#v", wsHeaders)
	}

	pVLESSWS := clashDoc.Proxies[3]
	if _, hasFlow := pVLESSWS["flow"]; hasFlow {
		t.Fatalf("expected flow stripped on vless ws in clash, got %#v", pVLESSWS)
	}

	// 2. sing-box JSON checks
	sbRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatSingBox, Now: now})
	if err != nil {
		t.Fatalf("sing-box render failed: %v", err)
	}
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(sbRes.Body, &sbDoc); err != nil {
		t.Fatalf("unmarshal sing-box json: %v", err)
	}
	if len(sbDoc.Outbounds) != 4 {
		t.Fatalf("expected 4 outbounds, got %d", len(sbDoc.Outbounds))
	}
	sbVLESS := sbDoc.Outbounds[0]
	if sbVLESS["packet_encoding"] != "xudp" || sbVLESS["flow"] != "xtls-rprx-vision" {
		t.Fatalf("unexpected sing-box vless outbound: %#v", sbVLESS)
	}
	sbReality := sbVLESS["tls"].(map[string]any)["reality"].(map[string]any)
	if sid, ok := sbReality["short_id"].(string); !ok || sid != "abcd1234" {
		t.Fatalf("expected single string short_id on sing-box client, got %#v", sbReality["short_id"])
	}
	sbWS := sbDoc.Outbounds[3]
	if _, hasFlow := sbWS["flow"]; hasFlow {
		t.Fatalf("expected flow stripped on sing-box vless ws")
	}
	if sbWS["transport"].(map[string]any)["headers"].(map[string]any)["Host"] != "de-cdn.example.com" {
		t.Fatalf("expected sing-box ws Host fallback to SNI")
	}

	// 3. Base64 URI checks
	uriRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatURI, Now: now})
	if err != nil {
		t.Fatalf("uri render failed: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(uriRes.Body))
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	lines := strings.Split(string(decoded), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 URI lines, got %d: %q", len(lines), string(decoded))
	}
	if !strings.HasPrefix(lines[0], "vless://") || !strings.HasPrefix(lines[1], "hysteria2://") || !strings.HasPrefix(lines[2], "trojan://") {
		t.Fatalf("unexpected URI schemes: %#v", lines)
	}
	u0, err := url.Parse(lines[0])
	if err != nil {
		t.Fatalf("parse vless URI: %v", err)
	}
	if u0.Fragment != "[US] Silicon-Valley" || u0.Query().Get("pbk") != "pubKeyXYZ" || u0.Query().Get("sid") != "abcd1234" || u0.Query().Get("flow") != "xtls-rprx-vision" {
		t.Fatalf("unexpected parsed vless URI: %s", lines[0])
	}
	u3, err := url.Parse(lines[3])
	if err != nil {
		t.Fatalf("parse vless ws URI: %v", err)
	}
	if u3.Query().Get("flow") != "" {
		t.Fatalf("expected flow omitted on vless ws URI: %s", lines[3])
	}
}

func TestRenderFilteringSortingRegionPrefixAndDedup(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	u := activeUser(now)

	entries := []sub.NodeEntry{
		{
			Region:  "us",
			Node:    domain.Node{ID: "n3", Name: "Edge", ServerAddr: "1.1.1.3", ServerPort: 443, SortOrder: 10, Visible: true},
			Inbound: domain.Inbound{ID: "i3", Protocol: domain.ProtocolTrojan, TLSMode: domain.TLSModeACMECert, Enabled: true},
		},
		{
			Region:  "us",
			Node:    domain.Node{ID: "n1", Name: "Edge", ServerAddr: "1.1.1.1", ServerPort: 443, SortOrder: 1, Visible: true},
			Inbound: domain.Inbound{ID: "i1", Protocol: domain.ProtocolTrojan, TLSMode: domain.TLSModeACMECert, Enabled: true},
		},
		{
			Region:  "US",
			Node:    domain.Node{ID: "n2", Name: "[US] Edge", ServerAddr: "1.1.1.2", ServerPort: 443, SortOrder: 5, Visible: true},
			Inbound: domain.Inbound{ID: "i2", Protocol: domain.ProtocolTrojan, TLSMode: domain.TLSModeACMECert, Enabled: true},
		},
		{
			Region:  "jp",
			Node:    domain.Node{ID: "n-hidden", Name: "Hidden", ServerAddr: "1.1.1.4", ServerPort: 443, SortOrder: 0, Visible: false},
			Inbound: domain.Inbound{ID: "i4", Protocol: domain.ProtocolTrojan, TLSMode: domain.TLSModeACMECert, Enabled: true},
		},
		{
			Region:  "jp",
			Node:    domain.Node{ID: "n-disabled", Name: "DisabledInb", ServerAddr: "1.1.1.5", ServerPort: 443, SortOrder: 0, Visible: true},
			Inbound: domain.Inbound{ID: "i5", Protocol: domain.ProtocolTrojan, TLSMode: domain.TLSModeACMECert, Enabled: false},
		},
	}

	res, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatSingBox, Now: now})
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(res.Body, &doc); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if len(doc.Outbounds) != 3 {
		t.Fatalf("expected 3 visible/enabled outbounds, got %d", len(doc.Outbounds))
	}
	if doc.Outbounds[0]["tag"] != "[US] Edge" || doc.Outbounds[1]["tag"] != "[US] Edge-2" || doc.Outbounds[2]["tag"] != "[US] Edge-3" {
		t.Fatalf("unexpected deduped tags: %v, %v, %v", doc.Outbounds[0]["tag"], doc.Outbounds[1]["tag"], doc.Outbounds[2]["tag"])
	}
}

func TestRenderIPv6AndEmptySNIAndSpecialChars(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	u := activeUser(now)
	u.UUID = "pass:@/#?% 123"

	entries := []sub.NodeEntry{
		{
			Region: "",
			Node: domain.Node{
				ID:         "n-v6",
				Name:       "IPv6 家庭宽带 #1",
				ServerAddr: "[2001:db8::1]",
				ServerPort: 8443,
				SNI:        "",
				TLSEnabled: true,
				Visible:    true,
			},
			Inbound: domain.Inbound{
				ID:         "i-v6",
				Protocol:   domain.ProtocolTrojan,
				ListenPort: 8443,
				TLSMode:    domain.TLSModeACMECert,
				Enabled:    true,
			},
		},
	}

	// Clash: bare IPv6, empty SNI omitted
	clashRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatClash, Now: now})
	if err != nil {
		t.Fatalf("clash render failed: %v", err)
	}
	var clashDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	_ = yaml.Unmarshal(clashRes.Body, &clashDoc)
	p := clashDoc.Proxies[0]
	if p["server"] != "2001:db8::1" {
		t.Fatalf("expected bare IPv6 in clash, got %q", p["server"])
	}
	if _, hasSNI := p["sni"]; hasSNI {
		t.Fatalf("expected empty sni omitted in clash")
	}

	// sing-box: bare IPv6, empty server_name omitted
	sbRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatSingBox, Now: now})
	if err != nil {
		t.Fatalf("sing-box render failed: %v", err)
	}
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	_ = json.Unmarshal(sbRes.Body, &sbDoc)
	ob := sbDoc.Outbounds[0]
	if ob["server"] != "2001:db8::1" {
		t.Fatalf("expected bare IPv6 in sing-box, got %q", ob["server"])
	}
	if _, hasSNI := ob["tls"].(map[string]any)["server_name"]; hasSNI {
		t.Fatalf("expected empty server_name omitted in sing-box")
	}

	// URI: bracketed IPv6, escaped password & remark round-trip via url.Parse
	uriRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatURI, Now: now})
	if err != nil {
		t.Fatalf("uri render failed: %v", err)
	}
	decoded, _ := base64.StdEncoding.DecodeString(string(uriRes.Body))
	parsed, err := url.Parse(string(decoded))
	if err != nil {
		t.Fatalf("url.Parse failed on special chars URI %q: %v", string(decoded), err)
	}
	if parsed.Host != "[2001:db8::1]:8443" {
		t.Fatalf("expected bracketed IPv6 host in URI, got %q", parsed.Host)
	}
	if parsed.User.Username() != u.UUID {
		t.Fatalf("password round-trip mismatch: got %q want %q", parsed.User.Username(), u.UUID)
	}
	if parsed.Fragment != "IPv6 家庭宽带 #1" {
		t.Fatalf("fragment round-trip mismatch: got %q", parsed.Fragment)
	}
	if parsed.Query().Has("sni") {
		t.Fatalf("expected empty sni omitted in URI")
	}
}

func TestRenderHeadersAndSanitization(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	u := activeUser(now)

	res, err := sub.Render(sub.RenderRequest{
		User:                u,
		Entries:             sampleEntries(),
		UserAgent:           "ClashMeta/1.18",
		ProfileTitle:        "家庭\"宽带\\Node\r\nInjected: 1\t\x00",
		UpdateIntervalHours: 12,
		Now:                 now,
	})
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}

	wantUserInfo := "upload=1024; download=2048; total=1048576; expire=" + "1796126400"
	if got := res.Headers.Get("Subscription-Userinfo"); got != wantUserInfo {
		t.Fatalf("unexpected Subscription-Userinfo: got %q want %q", got, wantUserInfo)
	}
	if got := res.Headers.Get("Profile-Update-Interval"); got != "12" {
		t.Fatalf("unexpected Profile-Update-Interval: got %q", got)
	}
	title := res.Headers.Get("Profile-Title")
	if strings.ContainsAny(title, "\r\n\t\x00") {
		t.Fatalf("control chars not stripped from Profile-Title: %q", title)
	}
	if title != `家庭"宽带\NodeInjected: 1` {
		t.Fatalf("unexpected sanitized Profile-Title: %q", title)
	}
	cd := res.Headers.Get("Content-Disposition")
	if !strings.Contains(cd, `filename="__NodeInjected: 1"`) || !strings.Contains(cd, "filename*=UTF-8''") {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}
	if res.Headers.Get("Vary") != "User-Agent" {
		t.Fatalf("expected Vary: User-Agent, got %q", res.Headers.Get("Vary"))
	}

	// Default title & interval when omitted / control-only
	resDef, err := sub.Render(sub.RenderRequest{
		User:         u,
		Entries:      sampleEntries(),
		Format:       sub.FormatURI,
		ProfileTitle: "\r\n\t",
		Now:          now,
	})
	if err != nil {
		t.Fatalf("render default headers failed: %v", err)
	}
	if resDef.Headers.Get("Profile-Title") != "EdgeLink" || resDef.Headers.Get("Profile-Update-Interval") != "24" {
		t.Fatalf("unexpected defaults: title=%q interval=%q", resDef.Headers.Get("Profile-Title"), resDef.Headers.Get("Profile-Update-Interval"))
	}
}

func TestRenderAdversarialALPNMportEscapingAndCaseInsensitiveRegion(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	u := activeUser(now)

	entries := []sub.NodeEntry{
		{
			Region: "US",
			Node: domain.Node{
				ID:              "n-hy2-adv",
				Name:            "[us] Edge",
				ServerAddr:      "1.1.1.1",
				ServerPort:      443,
				SNI:             "hy2.example.com",
				TLSEnabled:      true,
				SortOrder:       1,
				ExtraParamsJSON: `{"mport":"1000-2000&injected=1"}`,
				Visible:         true,
			},
			Inbound: domain.Inbound{
				ID:           "i-hy2-adv",
				Tag:          "hy2-adv",
				Protocol:     domain.ProtocolHysteria2,
				ListenPort:   443,
				TLSMode:      domain.TLSModeACMECert,
				SettingsJSON: `{"alpn":["h3","bad#frag"]}`,
				Enabled:      true,
			},
		},
	}

	res, err := sub.Render(sub.RenderRequest{
		User:    u,
		Entries: entries,
		Format:  sub.FormatURI,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(res.Body))
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	rawURI := string(decoded)
	if !strings.Contains(rawURI, "alpn=h3,bad%23frag") {
		t.Fatalf("expected comma preserved and # escaped in alpn, got %q", rawURI)
	}
	parsed, err := url.Parse(rawURI)
	if err != nil {
		t.Fatalf("url.Parse failed: %v", err)
	}
	if parsed.Fragment != "[us] Edge" {
		t.Fatalf("expected case-insensitive region prefix preserved without double prefix, got %q", parsed.Fragment)
	}
	if got := parsed.Query().Get("alpn"); got != "h3,bad#frag" {
		t.Fatalf("expected alpn query round-trip %q, got %q", "h3,bad#frag", got)
	}
	if got := parsed.Query().Get("mport"); got != "1000-2000&injected=1" {
		t.Fatalf("expected mport query round-trip %q, got %q", "1000-2000&injected=1", got)
	}
	if got := parsed.Query().Get("injected"); got != "" {
		t.Fatalf("query parameter injection succeeded: injected=%q", got)
	}
}

func TestRenderHysteria2ObfsValidationAgreement(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	u := activeUser(now)

	makeEntry := func(settingsJSON, extraJSON string) []sub.NodeEntry {
		return []sub.NodeEntry{
			{
				Region: "US",
				Node: domain.Node{
					ID:              "n-hy2-obfs",
					Name:            "Hy2Obfs",
					ServerAddr:      "hy2.example.com",
					ServerPort:      8443,
					SNI:             "hy2.example.com",
					TLSEnabled:      true,
					ExtraParamsJSON: extraJSON,
					Visible:         true,
				},
				Inbound: domain.Inbound{
					ID:           "i-hy2-obfs",
					Tag:          "hy2-in",
					Protocol:     domain.ProtocolHysteria2,
					ListenPort:   8443,
					TLSMode:      domain.TLSModeACMECert,
					SettingsJSON: settingsJSON,
					Enabled:      true,
				},
			},
		}
	}

	validCases := []struct {
		name         string
		settingsJSON string
		extraJSON    string
		wantObfs     string
		wantPass     string
	}{
		{
			name:         "absent obfs",
			settingsJSON: `{}`,
		},
		{
			name:         "empty obfs string and password",
			settingsJSON: `{"obfs":"","obfs_password":""}`,
		},
		{
			name:         "string obfs salamander with password",
			settingsJSON: `{"obfs":"salamander","obfs_password":"pw1"}`,
			wantObfs:     "salamander",
			wantPass:     "pw1",
		},
		{
			name:         "object obfs salamander",
			settingsJSON: `{"obfs":{"type":"salamander","password":"pw2"}}`,
			wantObfs:     "salamander",
			wantPass:     "pw2",
		},
		{
			name:         "obfs_type salamander with password",
			settingsJSON: `{"obfs_type":"salamander","obfs_password":"pw3"}`,
			wantObfs:     "salamander",
			wantPass:     "pw3",
		},
	}

	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			res, err := sub.Render(sub.RenderRequest{
				User:    u,
				Entries: makeEntry(tc.settingsJSON, tc.extraJSON),
				Format:  sub.FormatSingBox,
				Now:     now,
			})
			if err != nil {
				t.Fatalf("expected valid render, got err=%v", err)
			}
			var doc struct {
				Outbounds []map[string]any `json:"outbounds"`
			}
			if err := json.Unmarshal(res.Body, &doc); err != nil {
				t.Fatalf("unmarshal sing-box json: %v", err)
			}
			ob := doc.Outbounds[0]
			if tc.wantObfs == "" {
				if _, ok := ob["obfs"]; ok {
					t.Fatalf("expected absent obfs, got %#v", ob["obfs"])
				}
			} else {
				obfsObj, ok := ob["obfs"].(map[string]any)
				if !ok || obfsObj["type"] != tc.wantObfs || obfsObj["password"] != tc.wantPass {
					t.Fatalf("unexpected obfs object: %#v", ob["obfs"])
				}
			}
		})
	}

	invalidCases := []struct {
		name         string
		settingsJSON string
		extraJSON    string
	}{
		{
			name:         "string obfs unknown with password",
			settingsJSON: `{"obfs":"unknown","obfs_password":"pw"}`,
		},
		{
			name:         "string obfs unknown without password",
			settingsJSON: `{"obfs":"unknown"}`,
		},
		{
			name:         "object obfs unknown with password",
			settingsJSON: `{"obfs":{"type":"unknown","password":"pw"}}`,
		},
		{
			name:         "string obfs salamander missing password",
			settingsJSON: `{"obfs":"salamander"}`,
		},
		{
			name:         "string obfs salamander empty password",
			settingsJSON: `{"obfs":"salamander","obfs_password":""}`,
		},
		{
			name:         "object obfs salamander empty password",
			settingsJSON: `{"obfs":{"type":"salamander","password":""}}`,
		},
		{
			name:         "non-object non-string obfs",
			settingsJSON: `{"obfs":123}`,
		},
		{
			name:         "obfs_type unknown",
			settingsJSON: `{"obfs_type":"unknown","obfs_password":"pw"}`,
		},
		{
			name:         "obfs_type salamander missing password",
			settingsJSON: `{"obfs_type":"salamander"}`,
		},
		{
			name:         "extra invalid obfs rejected",
			settingsJSON: `{}`,
			extraJSON:    `{"obfs":"unknown","obfs_password":"pw"}`,
		},
	}

	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			for _, format := range []sub.Format{sub.FormatClash, sub.FormatSingBox, sub.FormatURI} {
				_, err := sub.Render(sub.RenderRequest{
					User:    u,
					Entries: makeEntry(tc.settingsJSON, tc.extraJSON),
					Format:  format,
					Now:     now,
				})
				if !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("format %q: expected ErrInvalidInput, got %v", format, err)
				}
			}
		})
	}
}

func TestRenderClashHTTPAndH2OptsSequences(t *testing.T) {
	now := time.Now().UTC()
	u := activeUser(now)

	entries := []sub.NodeEntry{
		{
			Node: domain.Node{
				ID:         "n-h2",
				Name:       "Node-H2",
				ServerAddr: "h2.example.com",
				ServerPort: 443,
				TLSEnabled: true,
				Visible:    true,
			},
			Inbound: domain.Inbound{
				ID:            "in-h2",
				Tag:           "vless-h2",
				Protocol:      domain.ProtocolVLESS,
				ListenPort:    443,
				TLSMode:       domain.TLSModeACMECert,
				TransportJSON: `{"type":"http","host":["a.example.com","b.example.com"],"path":"/h2path"}`,
				SettingsJSON:  `{"server_name":"h2.example.com"}`,
				Enabled:       true,
			},
		},
		{
			Node: domain.Node{
				ID:         "n-http",
				Name:       "Node-HTTP",
				ServerAddr: "http.example.com",
				ServerPort: 80,
				Visible:    true,
			},
			Inbound: domain.Inbound{
				ID:            "in-http",
				Tag:           "vless-http",
				Protocol:      domain.ProtocolVLESS,
				ListenPort:    80,
				TLSMode:       domain.TLSModeNone,
				TransportJSON: `{"type":"http","host":["c.example.com"],"path":"/plain"}`,
				Enabled:       true,
			},
		},
	}

	out, err := sub.Render(sub.RenderRequest{
		User:    u,
		Entries: entries,
		Format:  sub.FormatClash,
		Now:     now,
	})
	if err != nil {
		t.Fatalf("sub.Render Clash failed: %v", err)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(out.Body, &doc); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v", err)
	}
	proxies := doc["proxies"].([]any)
	if len(proxies) != 2 {
		t.Fatalf("expected 2 proxies, got %d", len(proxies))
	}

	p0 := proxies[0].(map[string]any)
	if p0["network"] != "h2" {
		t.Fatalf("expected p0 network=h2, got %v", p0["network"])
	}
	h2Opts := p0["h2-opts"].(map[string]any)
	if h2Opts["path"] != "/h2path" {
		t.Fatalf("expected h2-opts.path=/h2path, got %v", h2Opts["path"])
	}
	hostsSeq, ok := h2Opts["host"].([]any)
	if !ok || len(hostsSeq) != 2 || hostsSeq[0] != "a.example.com" || hostsSeq[1] != "b.example.com" {
		t.Fatalf("expected h2-opts.host YAML sequence [a.example.com b.example.com], got %T %#v", h2Opts["host"], h2Opts["host"])
	}

	p1 := proxies[1].(map[string]any)
	if p1["network"] != "http" {
		t.Fatalf("expected p1 network=http, got %v", p1["network"])
	}
	httpOpts := p1["http-opts"].(map[string]any)
	pathSeq, ok := httpOpts["path"].([]any)
	if !ok || len(pathSeq) != 1 || pathSeq[0] != "/plain" {
		t.Fatalf("expected http-opts.path YAML sequence [/plain], got %T %#v", httpOpts["path"], httpOpts["path"])
	}
	headers := httpOpts["headers"].(map[string]any)
	hostHdrSeq, ok := headers["Host"].([]any)
	if !ok || len(hostHdrSeq) != 1 || hostHdrSeq[0] != "c.example.com" {
		t.Fatalf("expected http-opts.headers.Host YAML sequence [c.example.com], got %T %#v", headers["Host"], headers["Host"])
	}
}

func TestRenderHysteria2PortHoppingAllFormats(t *testing.T) {
	now := time.Now().UTC()
	u := activeUser(now)

	entries := []sub.NodeEntry{
		{
			Node: domain.Node{
				ID:         "n-hy2-inb-inherit",
				Name:       "Hy2-Inherited",
				ServerAddr: "hy2.example.com",
				ServerPort: 8443,
				TLSEnabled: true,
				Visible:    true,
			},
			Inbound: domain.Inbound{
				ID:           "in-hy2-1",
				Tag:          "hy2-1",
				Protocol:     domain.ProtocolHysteria2,
				ListenPort:   8443,
				TLSMode:      domain.TLSModeACMECert,
				SettingsJSON: `{"server_name":"hy2.example.com","port_hopping":"20000-30000, 40000:40010","hop_interval":"45s"}`,
				Enabled:      true,
			},
			Region: "SG",
		},
		{
			Node: domain.Node{
				ID:              "n-hy2-node-override",
				Name:            "Hy2-Override",
				ServerAddr:      "relay.example.com",
				ServerPort:      18444,
				TLSEnabled:      true,
				ExtraParamsJSON: `{"port_hopping":"50000-55000","hop-interval":60}`,
				Visible:         true,
			},
			Inbound: domain.Inbound{
				ID:           "in-hy2-2",
				Tag:          "hy2-2",
				Protocol:     domain.ProtocolHysteria2,
				ListenPort:   8443,
				TLSMode:      domain.TLSModeACMECert,
				SettingsJSON: `{"server_name":"hy2.example.com","port_hopping":"20000-30000","hop_interval":30}`,
				Enabled:      true,
			},
			Region: "JP",
		},
	}

	// 1. Clash YAML
	clashRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatClash, Now: now})
	if err != nil {
		t.Fatalf("Render Clash: %v", err)
	}
	var clashDoc map[string]any
	if err := yaml.Unmarshal(clashRes.Body, &clashDoc); err != nil {
		t.Fatalf("yaml.Unmarshal clash: %v", err)
	}
	proxies := clashDoc["proxies"].([]any)
	p0 := proxies[0].(map[string]any)
	if p0["ports"] != "20000-30000,40000-40010" || p0["hop-interval"] != 45 {
		t.Fatalf("unexpected clash hy2 port hopping fields: %#v", p0)
	}
	p1 := proxies[1].(map[string]any)
	if p1["ports"] != "50000-55000" || p1["hop-interval"] != 60 {
		t.Fatalf("expected node extra_params override in clash, got %#v", p1)
	}

	// 2. sing-box JSON (server_port must be omitted when server_ports is present)
	sbRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatSingBox, Now: now})
	if err != nil {
		t.Fatalf("Render SingBox: %v", err)
	}
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(sbRes.Body, &sbDoc); err != nil {
		t.Fatalf("json.Unmarshal sing-box: %v", err)
	}
	ob0 := sbDoc.Outbounds[0]
	if _, hasSinglePort := ob0["server_port"]; hasSinglePort {
		t.Fatalf("sing-box outbound must omit server_port when server_ports is set: %#v", ob0)
	}
	if ob0["hop_interval"] != "45s" {
		t.Fatalf("sing-box hop_interval = %v, want 45s", ob0["hop_interval"])
	}
	sp0, ok := ob0["server_ports"].([]any)
	if !ok || len(sp0) != 2 || sp0[0] != "20000:30000" || sp0[1] != "40000:40010" {
		t.Fatalf("sing-box server_ports = %#v", ob0["server_ports"])
	}

	// 3. URI mport
	uriRes, err := sub.Render(sub.RenderRequest{User: u, Entries: entries, Format: sub.FormatURI, Now: now})
	if err != nil {
		t.Fatalf("Render URI: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(uriRes.Body)))
	if err != nil {
		t.Fatalf("decode URI base64: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "mport=20000-30000%2C40000-40010") && !strings.Contains(lines[0], "mport=20000-30000,40000-40010") {
		t.Fatalf("expected mport query param in hysteria2 URI: %v", lines)
	}
}
