package compiler_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/compiler"
)

func decodeJSONMap(t *testing.T, data []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("decode compiled json: %v\nraw: %s", err, string(data))
	}
	return out
}

func TestCompileVLESSRealityWithEncryptedKeyAndUsers(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	key, err := crypto.DeriveKey("master-test-secret")
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	privKey, pubKey, err := crypto.GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("generate reality keypair: %v", err)
	}
	encPrivKey, err := crypto.EncryptAESGCM(key, []byte(privKey))
	if err != nil {
		t.Fatalf("encrypt reality key: %v", err)
	}

	future := now.Add(24 * time.Hour)
	past := now.Add(-1 * time.Hour)

	input := compiler.CompileInput{
		Now:        now,
		DecryptKey: key,
		Machine: domain.Machine{
			ID:      "m1",
			Name:    "edge-us-1",
			Region:  "US",
			DNSMode: domain.DNSModeUnboundLocal,
		},
		Inbounds: []compiler.InboundInput{
			{
				Inbound: domain.Inbound{
					ID:         "in-1",
					MachineID:  "m1",
					Tag:        "vless-reality-in",
					Protocol:   domain.ProtocolVLESS,
					Listen:     "",
					ListenPort: 443,
					TLSMode:    domain.TLSModeReality,
					SettingsJSON: `{
						"reality": {
							"server_name": "www.microsoft.com",
							"handshake_server": "www.microsoft.com",
							"handshake_port": 443,
							"private_key_enc": "` + encPrivKey + `",
							"public_key": "` + pubKey + `",
							"short_id": ["abcd1234", "00112233"]
						}
					}`,
					Enabled: true,
				},
				Users: []domain.User{
					{ID: "u2", UUID: "uuid-b", TrafficLimitBytes: 1000, TrafficUsedUp: 100, ExpiredAt: &future},
					{ID: "u1", UUID: "uuid-a", TrafficLimitBytes: 0},
					{ID: "u-banned", UUID: "uuid-banned", Banned: true},
					{ID: "u-expired", UUID: "uuid-expired", ExpiredAt: &past},
					{ID: "u-quota", UUID: "uuid-quota", TrafficLimitBytes: 100, TrafficUsedUp: 60, TrafficUsedDown: 40},
				},
			},
		},
	}

	c := compiler.NewCompiler()
	res, err := c.Compile(context.Background(), input)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}

	rawStr := string(res.ConfigJSON)
	if strings.Contains(rawStr, "private_key_enc") || strings.Contains(rawStr, encPrivKey) {
		t.Fatalf("compiled config leaked private_key_enc: %s", rawStr)
	}
	if strings.Contains(rawStr, "public_key") || strings.Contains(rawStr, pubKey) {
		t.Fatalf("compiled config leaked public_key: %s", rawStr)
	}

	sum := sha256.Sum256(res.ConfigJSON)
	wantDigest := hex.EncodeToString(sum[:])
	if res.SHA256 != wantDigest || len(res.SHA256) != 64 {
		t.Fatalf("unexpected SHA256: got %q want %q", res.SHA256, wantDigest)
	}

	doc := decodeJSONMap(t, res.ConfigJSON)
	inbounds := doc["inbounds"].([]any)
	if len(inbounds) != 1 {
		t.Fatalf("expected 1 inbound, got %d", len(inbounds))
	}
	in := inbounds[0].(map[string]any)
	if in["type"] != "vless" || in["listen"] != "::" || in["tag"] != "vless-reality-in" {
		t.Fatalf("unexpected inbound header fields: %#v", in)
	}

	users := in["users"].([]any)
	if len(users) != 2 {
		t.Fatalf("expected 2 active users, got %d: %#v", len(users), users)
	}
	u0 := users[0].(map[string]any)
	u1 := users[1].(map[string]any)
	if u0["name"] != "vless-reality-in::uuid-a" || u0["uuid"] != "uuid-a" || u0["flow"] != "xtls-rprx-vision" {
		t.Fatalf("unexpected user 0: %#v", u0)
	}
	if u1["name"] != "vless-reality-in::uuid-b" || u1["uuid"] != "uuid-b" || u1["flow"] != "xtls-rprx-vision" {
		t.Fatalf("unexpected user 1: %#v", u1)
	}

	tls := in["tls"].(map[string]any)
	if tls["enabled"] != true || tls["server_name"] != "www.microsoft.com" {
		t.Fatalf("unexpected tls block: %#v", tls)
	}
	reality := tls["reality"].(map[string]any)
	if reality["private_key"] != privKey {
		t.Fatalf("decrypted private_key mismatch: got %v want %s", reality["private_key"], privKey)
	}
	sids := reality["short_id"].([]any)
	if len(sids) != 2 || sids[0] != "00112233" || sids[1] != "abcd1234" {
		t.Fatalf("expected sorted short_ids, got %#v", sids)
	}

	exp := doc["experimental"].(map[string]any)
	v2api := exp["v2ray_api"].(map[string]any)
	if v2api["listen"] != "127.0.0.1:10085" {
		t.Fatalf("unexpected v2ray_api listen: %v", v2api["listen"])
	}
	stats := v2api["stats"].(map[string]any)
	if stats["enabled"] != true {
		t.Fatalf("expected stats enabled")
	}
	statsInbounds := stats["inbounds"].([]any)
	statsUsers := stats["users"].([]any)
	if len(statsInbounds) != 1 || statsInbounds[0] != "vless-reality-in" {
		t.Fatalf("unexpected stats.inbounds: %#v", statsInbounds)
	}
	if len(statsUsers) != 2 || statsUsers[0] != "vless-reality-in::uuid-a" || statsUsers[1] != "vless-reality-in::uuid-b" {
		t.Fatalf("unexpected stats.users: %#v", statsUsers)
	}
}

func TestCompileVLESSRealityMissingDecryptKeyFails(t *testing.T) {
	key, _ := crypto.DeriveKey("secret")
	privKey, _, _ := crypto.GenerateRealityKeypair()
	encPrivKey, _ := crypto.EncryptAESGCM(key, []byte(privKey))

	c := compiler.NewCompiler()

	for _, tc := range []struct {
		name     string
		settings string
	}{
		{
			name:     "private_key_enc without key",
			settings: `{"reality":{"server_name":"example.com","private_key_enc":"` + encPrivKey + `"}}`,
		},
		{
			name:     "aesgcm prefix without key",
			settings: `{"reality":{"server_name":"example.com","private_key":"aesgcm:` + encPrivKey + `"}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.Compile(context.Background(), compiler.CompileInput{
				Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
				Inbounds: []compiler.InboundInput{
					{
						Inbound: domain.Inbound{
							ID:           "in-1",
							Tag:          "vless-in",
							Protocol:     domain.ProtocolVLESS,
							ListenPort:   443,
							TLSMode:      domain.TLSModeReality,
							SettingsJSON: tc.settings,
							Enabled:      true,
						},
					},
				},
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput, got %v", err)
			}
		})
	}
}

func TestCompileVLESSStripsVisionOnWSAndPlaintext(t *testing.T) {
	c := compiler.NewCompiler()
	certID := "cert-1"

	res, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		CertPaths: map[string]compiler.CertPaths{
			certID: {CertPath: "/etc/edgelink/certs/c1.crt", KeyPath: "/etc/edgelink/certs/c1.key"},
		},
		Inbounds: []compiler.InboundInput{
			{
				Inbound: domain.Inbound{
					ID:            "in-ws",
					Tag:           "a-vless-ws",
					Protocol:      domain.ProtocolVLESS,
					ListenPort:    8443,
					TLSMode:       domain.TLSModeACMECert,
					CertificateID: &certID,
					TransportJSON: `{"type":"ws","path":"/ws","headers":{"Host":"cdn.example.com"}}`,
					SettingsJSON:  `{"flow":"xtls-rprx-vision","server_name":"cdn.example.com"}`,
					Enabled:       true,
				},
				Users: []domain.User{{ID: "u1", UUID: "uuid-1"}},
			},
			{
				Inbound: domain.Inbound{
					ID:           "in-plain",
					Tag:          "b-vless-plain",
					Protocol:     domain.ProtocolVLESS,
					ListenPort:   8080,
					TLSMode:      domain.TLSModeNone,
					SettingsJSON: `{"flow":"xtls-rprx-vision"}`,
					Enabled:      true,
				},
				Users: []domain.User{{ID: "u1", UUID: "uuid-1"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}

	doc := decodeJSONMap(t, res.ConfigJSON)
	inbounds := doc["inbounds"].([]any)
	wsIn := inbounds[0].(map[string]any)
	wsUsers := wsIn["users"].([]any)
	if _, hasFlow := wsUsers[0].(map[string]any)["flow"]; hasFlow {
		t.Fatalf("expected xtls-rprx-vision stripped on ws transport: %#v", wsUsers[0])
	}
	if _, hasTransport := wsIn["transport"]; !hasTransport {
		t.Fatalf("expected transport on ws inbound")
	}

	plainIn := inbounds[1].(map[string]any)
	plainUsers := plainIn["users"].([]any)
	if _, hasFlow := plainUsers[0].(map[string]any)["flow"]; hasFlow {
		t.Fatalf("expected xtls-rprx-vision stripped on plaintext inbound: %#v", plainUsers[0])
	}
	if _, hasTLS := plainIn["tls"]; hasTLS {
		t.Fatalf("expected tls omitted on TLSModeNone")
	}
}

func TestCompileHysteria2ValidationAndBuild(t *testing.T) {
	c := compiler.NewCompiler()
	certID := "cert-hy2"

	res, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		CertPaths: map[string]compiler.CertPaths{
			certID: {CertPath: "/etc/certs/hy2.crt", KeyPath: "/etc/certs/hy2.key"},
		},
		Inbounds: []compiler.InboundInput{
			{
				Inbound: domain.Inbound{
					ID:            "hy2-1",
					Tag:           "hy2-in",
					Protocol:      domain.ProtocolHysteria2,
					ListenPort:    4433,
					TLSMode:       domain.TLSModeACMECert,
					CertificateID: &certID,
					SettingsJSON:  `{"server_name":"hy2.example.com","up_mbps":200,"down_mbps":500,"obfs":{"type":"salamander","password":"obfs-secret"}}`,
					Enabled:       true,
				},
				Users: []domain.User{{ID: "u1", UUID: "uuid-1"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("compile hy2 failed: %v", err)
	}
	doc := decodeJSONMap(t, res.ConfigJSON)
	hy2 := doc["inbounds"].([]any)[0].(map[string]any)
	if hy2["type"] != "hysteria2" {
		t.Fatalf("unexpected type: %v", hy2["type"])
	}
	tls := hy2["tls"].(map[string]any)
	alpn := tls["alpn"].([]any)
	if tls["enabled"] != true || len(alpn) != 1 || alpn[0] != "h3" {
		t.Fatalf("unexpected hy2 tls: %#v", tls)
	}
	obfs := hy2["obfs"].(map[string]any)
	if obfs["type"] != "salamander" || obfs["password"] != "obfs-secret" {
		t.Fatalf("unexpected hy2 obfs: %#v", obfs)
	}

	// String obfs + obfs_password compatibility form
	resStrObfs, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		CertPaths: map[string]compiler.CertPaths{
			certID: {CertPath: "/etc/certs/hy2.crt", KeyPath: "/etc/certs/hy2.key"},
		},
		Inbounds: []compiler.InboundInput{
			{
				Inbound: domain.Inbound{
					ID:            "hy2-str-obfs",
					Tag:           "hy2-str-in",
					Protocol:      domain.ProtocolHysteria2,
					ListenPort:    4434,
					TLSMode:       domain.TLSModeACMECert,
					CertificateID: &certID,
					SettingsJSON:  `{"server_name":"hy2.example.com","obfs":"salamander","obfs_password":"str-obfs-secret"}`,
					Enabled:       true,
				},
				Users: []domain.User{{ID: "u1", UUID: "uuid-1"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("compile hy2 string obfs failed: %v", err)
	}
	docStr := decodeJSONMap(t, resStrObfs.ConfigJSON)
	hy2Str := docStr["inbounds"].([]any)[0].(map[string]any)
	obfsStrMap := hy2Str["obfs"].(map[string]any)
	if obfsStrMap["type"] != "salamander" || obfsStrMap["password"] != "str-obfs-secret" {
		t.Fatalf("unexpected hy2 string obfs: %#v", obfsStrMap)
	}

	// Validation failure cases
	cases := []struct {
		name     string
		tlsMode  domain.TLSMode
		certID   *string
		settings string
	}{
		{
			name:     "missing tls",
			tlsMode:  domain.TLSModeNone,
			settings: `{}`,
		},
		{
			name:     "missing cert paths",
			tlsMode:  domain.TLSModeACMECert,
			settings: `{}`,
		},
		{
			name:     "empty obfs password",
			tlsMode:  domain.TLSModeACMECert,
			certID:   &certID,
			settings: `{"obfs":{"type":"salamander","password":""}}`,
		},
		{
			name:     "bandwidth conflict",
			tlsMode:  domain.TLSModeACMECert,
			certID:   &certID,
			settings: `{"up_mbps":100,"ignore_client_bandwidth":true}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.Compile(context.Background(), compiler.CompileInput{
				Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
				CertPaths: map[string]compiler.CertPaths{
					certID: {CertPath: "/etc/certs/hy2.crt", KeyPath: "/etc/certs/hy2.key"},
				},
				Inbounds: []compiler.InboundInput{
					{
						Inbound: domain.Inbound{
							ID:            "hy2-bad",
							Tag:           "hy2-bad",
							Protocol:      domain.ProtocolHysteria2,
							ListenPort:    4433,
							TLSMode:       tc.tlsMode,
							CertificateID: tc.certID,
							SettingsJSON:  tc.settings,
							Enabled:       true,
						},
					},
				},
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestCompileTrojanACMEAndPlaintext(t *testing.T) {
	c := compiler.NewCompiler()
	certID := "cert-trojan"

	res, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		CertPaths: map[string]compiler.CertPaths{
			certID: {CertPath: "/etc/certs/tr.crt", KeyPath: "/etc/certs/tr.key"},
		},
		Inbounds: []compiler.InboundInput{
			{
				Inbound: domain.Inbound{
					ID:            "tr-1",
					Tag:           "a-trojan-tls",
					Protocol:      domain.ProtocolTrojan,
					ListenPort:    443,
					TLSMode:       domain.TLSModeACMECert,
					CertificateID: &certID,
					TransportJSON: `{"type":"grpc","service_name":"trgrpc"}`,
					SettingsJSON:  `{"server_name":"tr.example.com"}`,
					Enabled:       true,
				},
				Users: []domain.User{{ID: "u1", UUID: "uuid-tr"}},
			},
			{
				Inbound: domain.Inbound{
					ID:            "tr-2",
					Tag:           "b-trojan-nginx-term",
					Protocol:      domain.ProtocolTrojan,
					Listen:        "127.0.0.1",
					ListenPort:    1443,
					TLSMode:       domain.TLSModeNone,
					TransportJSON: `{"type":"ws","path":"/tr"}`,
					Enabled:       true,
				},
				Users: []domain.User{{ID: "u1", UUID: "uuid-tr"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("compile trojan failed: %v", err)
	}
	doc := decodeJSONMap(t, res.ConfigJSON)
	inbounds := doc["inbounds"].([]any)
	trTLS := inbounds[0].(map[string]any)
	if trTLS["type"] != "trojan" {
		t.Fatalf("expected trojan type")
	}
	if trTLS["tls"].(map[string]any)["certificate_path"] != "/etc/certs/tr.crt" {
		t.Fatalf("unexpected trojan tls: %#v", trTLS["tls"])
	}
	if trTLS["users"].([]any)[0].(map[string]any)["password"] != "uuid-tr" {
		t.Fatalf("expected trojan password == user.UUID")
	}

	trPlain := inbounds[1].(map[string]any)
	if _, hasTLS := trPlain["tls"]; hasTLS {
		t.Fatalf("expected tls omitted on TLSModeNone trojan inbound")
	}
	if trPlain["listen"] != "127.0.0.1" {
		t.Fatalf("expected explicit listen preserved")
	}
}

func TestCompileDNSModes(t *testing.T) {
	c := compiler.NewCompiler()

	resUnbound, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeUnboundLocal},
	})
	if err != nil {
		t.Fatalf("compile unbound_local failed: %v", err)
	}
	docU := decodeJSONMap(t, resUnbound.ConfigJSON)
	dnsU := docU["dns"].(map[string]any)
	if dnsU["final"] != "unbound-local" {
		t.Fatalf("expected final unbound-local, got %v", dnsU["final"])
	}
	srvU := dnsU["servers"].([]any)[0].(map[string]any)
	if srvU["type"] != "udp" || srvU["server"] != "127.0.0.1" || srvU["server_port"].(json.Number).String() != "53" {
		t.Fatalf("unexpected unbound server config: %#v", srvU)
	}

	resSys, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
	})
	if err != nil {
		t.Fatalf("compile system dns failed: %v", err)
	}
	docS := decodeJSONMap(t, resSys.ConfigJSON)
	dnsS := docS["dns"].(map[string]any)
	srvS := dnsS["servers"].([]any)[0].(map[string]any)
	if srvS["type"] != "local" || dnsS["final"] != "local" {
		t.Fatalf("unexpected system dns config: %#v", dnsS)
	}
}

func TestCompileOutboundsDetourAndRouteRules(t *testing.T) {
	c := compiler.NewCompiler()
	detourID := "out-entry"
	disabledID := "out-disabled"

	res, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeUnboundLocal},
		Outbounds: []domain.Outbound{
			{
				ID:           "out-entry",
				Tag:          "relay-wg",
				Type:         domain.OutboundTypeWireGuard,
				SettingsJSON: `{"server":"10.0.0.1","server_port":51820}`,
				Enabled:      true,
			},
			{
				ID:               "out-hop",
				Tag:              "relay-socks",
				Type:             domain.OutboundTypeSocks,
				DetourOutboundID: &detourID,
				SettingsJSON:     `{"server":"127.0.0.1","server_port":1080}`,
				Enabled:          true,
			},
			{
				ID:      disabledID,
				Tag:     "disabled-out",
				Type:    domain.OutboundTypeSocks,
				Enabled: false,
			},
		},
		RouteRules: []domain.RouteRule{
			{
				ID:          "r2",
				Priority:    20,
				MatchJSON:   `{"domain_suffix":[".internal"]}`,
				OutboundTag: "relay-socks",
				Enabled:     true,
			},
			{
				ID:          "r1",
				Priority:    10,
				MatchJSON:   `{"ip_is_private":true}`,
				OutboundTag: "block",
				Enabled:     true,
			},
			{
				ID:          "r-disabled",
				Priority:    1,
				MatchJSON:   `{"domain":["disabled.example"]}`,
				OutboundTag: "nonexistent",
				Enabled:     false,
			},
		},
	})
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}

	doc := decodeJSONMap(t, res.ConfigJSON)
	outbounds := doc["outbounds"].([]any)
	if len(outbounds) != 2 {
		t.Fatalf("expected 2 outbounds (direct, relay-socks), got %d: %#v", len(outbounds), outbounds)
	}
	var foundDirect, foundHop bool
	for _, raw := range outbounds {
		ob := raw.(map[string]any)
		if ob["type"] == "block" {
			t.Fatalf("unexpected deprecated block outbound: %#v", ob)
		}
		if ob["tag"] == "direct" && ob["type"] == "direct" {
			foundDirect = true
		}
		if ob["tag"] == "relay-socks" {
			foundHop = true
			if ob["detour"] != "relay-wg" {
				t.Fatalf("expected detour relay-wg, got %v", ob["detour"])
			}
		}
	}
	if !foundDirect || !foundHop {
		t.Fatalf("missing expected outbounds (direct=%v hop=%v): %#v", foundDirect, foundHop, outbounds)
	}

	endpoints, hasEndpoints := doc["endpoints"].([]any)
	if !hasEndpoints || len(endpoints) != 1 {
		t.Fatalf("expected 1 wireguard endpoint, got %#v", doc["endpoints"])
	}
	wg := endpoints[0].(map[string]any)
	if wg["type"] != "wireguard" || wg["tag"] != "relay-wg" {
		t.Fatalf("unexpected wireguard endpoint: %#v", wg)
	}
	if _, hasServer := wg["server"]; hasServer {
		t.Fatalf("legacy server key should be stripped from wireguard endpoint: %#v", wg)
	}
	peers := wg["peers"].([]any)
	if len(peers) != 1 || peers[0].(map[string]any)["address"] != "10.0.0.1" {
		t.Fatalf("unexpected normalized wireguard peers: %#v", peers)
	}

	route := doc["route"].(map[string]any)
	if route["final"] != "direct" || route["default_domain_resolver"] != "unbound-local" {
		t.Fatalf("unexpected route defaults: %#v", route)
	}
	rules := route["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("expected 3 rules (sniff + 2 custom), got %d", len(rules))
	}
	if rules[0].(map[string]any)["action"] != "sniff" {
		t.Fatalf("expected first route rule to be sniff, got %#v", rules[0])
	}
	r1Map := rules[1].(map[string]any)
	if r1Map["action"] != "reject" {
		t.Fatalf("expected priority 10 block rule to emit action=reject, got %#v", r1Map)
	}
	if _, hasOutbound := r1Map["outbound"]; hasOutbound {
		t.Fatalf("expected reject rule to omit outbound field, got %#v", r1Map)
	}
	if r1Map["ip_is_private"] != true {
		t.Fatalf("expected match field preserved on reject rule, got %#v", r1Map)
	}
	if rules[2].(map[string]any)["outbound"] != "relay-socks" || rules[2].(map[string]any)["action"] != "route" {
		t.Fatalf("expected priority 20 rule third: %#v", rules[2])
	}

	// Missing detour target fails
	_, err = c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		Outbounds: []domain.Outbound{
			{ID: "o1", Tag: "bad-detour", Type: domain.OutboundTypeSocks, DetourOutboundID: &disabledID, Enabled: true},
		},
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for missing detour target, got %v", err)
	}

	// Missing route outbound fails
	_, err = c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		RouteRules: []domain.RouteRule{
			{ID: "r-bad", Priority: 1, MatchJSON: `{}`, OutboundTag: "missing-out", Enabled: true},
		},
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for missing route outbound, got %v", err)
	}
}

type customAnyTLSAdapter struct{}

func (customAnyTLSAdapter) Protocol() domain.InboundProtocol {
	return domain.ProtocolAnyTLS
}

func (customAnyTLSAdapter) BuildInbound(_ context.Context, in domain.Inbound, users []domain.User, _ compiler.BuildContext) (map[string]any, error) {
	return map[string]any{
		"type":        "anytls",
		"tag":         in.Tag,
		"listen":      "::",
		"listen_port": in.ListenPort,
		"users":       []map[string]any{},
	}, nil
}

func TestCompileConflictsAndCustomAdapter(t *testing.T) {
	c := compiler.NewCompiler()

	// Duplicate inbound tag
	_, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		Inbounds: []compiler.InboundInput{
			{Inbound: domain.Inbound{ID: "1", Tag: "dup", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}},
			{Inbound: domain.Inbound{ID: "2", Tag: "dup", Protocol: domain.ProtocolTrojan, ListenPort: 8443, Enabled: true}},
		},
	})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate inbound tag, got %v", err)
	}

	// Unsupported protocol before registering
	_, err = c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		Inbounds: []compiler.InboundInput{
			{Inbound: domain.Inbound{ID: "1", Tag: "any", Protocol: domain.ProtocolAnyTLS, ListenPort: 443, Enabled: true}},
		},
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unregistered protocol, got %v", err)
	}

	// Register custom adapter
	if err := c.Register(domain.ProtocolAnyTLS, customAnyTLSAdapter{}); err != nil {
		t.Fatalf("register custom adapter: %v", err)
	}
	res, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		Inbounds: []compiler.InboundInput{
			{Inbound: domain.Inbound{ID: "1", Tag: "any", Protocol: domain.ProtocolAnyTLS, ListenPort: 443, Enabled: true}},
		},
	})
	if err != nil {
		t.Fatalf("compile with custom adapter failed: %v", err)
	}
	if !strings.Contains(string(res.ConfigJSON), `"type":"anytls"`) {
		t.Fatalf("expected custom adapter output in compiled json: %s", string(res.ConfigJSON))
	}
}

func TestCompileCanonicalDeterminismAndSHA256(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	c := compiler.NewCompiler()

	userA := domain.User{ID: "1", UUID: "11111111-1111-1111-1111-111111111111"}
	userB := domain.User{ID: "2", UUID: "22222222-2222-2222-2222-222222222222"}

	in1A := compiler.InboundInput{
		Inbound: domain.Inbound{
			ID:           "in-1",
			Tag:          "alpha-vless",
			Protocol:     domain.ProtocolVLESS,
			ListenPort:   443,
			TLSMode:      domain.TLSModeReality,
			SettingsJSON: `{"reality":{"short_id":["ff","aa"],"private_key":"priv123","handshake_port":443,"server_name":"example.com"}}`,
			Enabled:      true,
		},
		Users: []domain.User{userB, userA},
	}
	in1B := compiler.InboundInput{
		Inbound: domain.Inbound{
			ID:           "in-1",
			Tag:          "alpha-vless",
			Protocol:     domain.ProtocolVLESS,
			ListenPort:   443,
			TLSMode:      domain.TLSModeReality,
			SettingsJSON: `{"reality": {"server_name": "example.com", "handshake_port": 443, "private_key": "priv123", "short_id": ["aa", "ff"]}}`,
			Enabled:      true,
		},
		Users: []domain.User{userA, userB, userA},
	}

	in2 := compiler.InboundInput{
		Inbound: domain.Inbound{
			ID:         "in-2",
			Tag:        "beta-trojan",
			Protocol:   domain.ProtocolTrojan,
			ListenPort: 8443,
			TLSMode:    domain.TLSModeNone,
			Enabled:    true,
		},
		Users: []domain.User{userA},
	}

	out1 := domain.Outbound{ID: "o1", Tag: "z-socks", Type: domain.OutboundTypeSocks, SettingsJSON: `{"server_port":1080,"server":"127.0.0.1"}`, Enabled: true}
	out2 := domain.Outbound{ID: "o2", Tag: "a-wg", Type: domain.OutboundTypeWireGuard, SettingsJSON: `{"server":"10.0.0.1","server_port":51820}`, Enabled: true}

	r1 := domain.RouteRule{ID: "r1", Priority: 1, MatchJSON: `{"protocol":["bittorrent"],"ip_is_private":false}`, OutboundTag: "block", Enabled: true}
	r2 := domain.RouteRule{ID: "r2", Priority: 5, MatchJSON: `{"domain":["example.org"]}`, OutboundTag: "a-wg", Enabled: true}

	base, err := c.Compile(context.Background(), compiler.CompileInput{
		Now:        now,
		Machine:    domain.Machine{ID: "m1", DNSMode: domain.DNSModeUnboundLocal},
		Inbounds:   []compiler.InboundInput{in1A, in2},
		Outbounds:  []domain.Outbound{out1, out2},
		RouteRules: []domain.RouteRule{r1, r2},
	})
	if err != nil {
		t.Fatalf("base compile failed: %v", err)
	}

	for i := 0; i < 10; i++ {
		shuffled, err := c.Compile(context.Background(), compiler.CompileInput{
			Now:        now,
			Machine:    domain.Machine{ID: "m1", DNSMode: domain.DNSModeUnboundLocal},
			Inbounds:   []compiler.InboundInput{in2, in1B},
			Outbounds:  []domain.Outbound{out2, out1},
			RouteRules: []domain.RouteRule{r2, r1},
		})
		if err != nil {
			t.Fatalf("shuffled compile %d failed: %v", i, err)
		}
		if !bytes.Equal(base.ConfigJSON, shuffled.ConfigJSON) {
			t.Fatalf("determinism violated on run %d:\nbase: %s\ngot:  %s", i, string(base.ConfigJSON), string(shuffled.ConfigJSON))
		}
		if base.SHA256 != shuffled.SHA256 {
			t.Fatalf("digest mismatch on run %d: %s vs %s", i, base.SHA256, shuffled.SHA256)
		}
	}
}

func TestCompileDefaultDirectOnlyAndRejectActions(t *testing.T) {
	c := compiler.NewCompiler()

	// 1. Default config with no Outbounds and no RouteRules
	emptyRes, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
	})
	if err != nil {
		t.Fatalf("compile default config failed: %v", err)
	}
	emptyDoc := decodeJSONMap(t, emptyRes.ConfigJSON)
	if _, hasEndpoints := emptyDoc["endpoints"]; hasEndpoints {
		t.Fatalf("expected endpoints key omitted when empty, got %#v", emptyDoc["endpoints"])
	}
	defaultOutbounds := emptyDoc["outbounds"].([]any)
	if len(defaultOutbounds) != 1 {
		t.Fatalf("expected exactly 1 default outbound (direct), got %d: %#v", len(defaultOutbounds), defaultOutbounds)
	}
	d0 := defaultOutbounds[0].(map[string]any)
	if d0["type"] != "direct" || d0["tag"] != "direct" {
		t.Fatalf("expected direct outbound, got %#v", d0)
	}

	// 2. Explicit OutboundTypeBlock + "reject" + "block" rules + optional method/no_drop
	res, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		Outbounds: []domain.Outbound{
			{ID: "o-blk", Tag: "drop-all", Type: domain.OutboundTypeBlock, Enabled: true},
		},
		RouteRules: []domain.RouteRule{
			{
				ID:          "r1",
				Priority:    1,
				MatchJSON:   `{"domain":["ads.example"],"method":"drop","no_drop":true,"outbound":"stale"}`,
				OutboundTag: "reject",
				Enabled:     true,
			},
			{
				ID:          "r2",
				Priority:    2,
				MatchJSON:   `{"ip_cidr":["10.0.0.0/8"]}`,
				OutboundTag: "drop-all",
				Enabled:     true,
			},
		},
	})
	if err != nil {
		t.Fatalf("compile reject rules failed: %v", err)
	}
	doc := decodeJSONMap(t, res.ConfigJSON)
	outbounds := doc["outbounds"].([]any)
	if len(outbounds) != 1 || outbounds[0].(map[string]any)["tag"] != "direct" {
		t.Fatalf("expected OutboundTypeBlock omitted from outbounds, got %#v", outbounds)
	}
	rules := doc["route"].(map[string]any)["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(rules))
	}
	r1 := rules[1].(map[string]any)
	if r1["action"] != "reject" || r1["method"] != "drop" || r1["no_drop"] != true {
		t.Fatalf("unexpected reject rule 1: %#v", r1)
	}
	if _, hasOutbound := r1["outbound"]; hasOutbound {
		t.Fatalf("stale outbound should be deleted from reject rule: %#v", r1)
	}
	r2 := rules[2].(map[string]any)
	if r2["action"] != "reject" {
		t.Fatalf("unexpected reject rule 2: %#v", r2)
	}
	if _, hasOutbound := r2["outbound"]; hasOutbound {
		t.Fatalf("expected outbound omitted on explicit block outbound rule: %#v", r2)
	}

	// 3. DetourOutboundID targeting a block outbound must fail with ErrInvalidInput
	blockID := "o-blk"
	_, err = c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		Outbounds: []domain.Outbound{
			{ID: blockID, Tag: "drop-all", Type: domain.OutboundTypeBlock, Enabled: true},
			{ID: "o-socks", Tag: "bad-socks", Type: domain.OutboundTypeSocks, DetourOutboundID: &blockID, Enabled: true},
		},
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when detouring through block outbound, got %v", err)
	}
}

func TestCompileWireGuardEndpointsAndTagNamespace(t *testing.T) {
	c := compiler.NewCompiler()
	wgID := "wg-legacy-1"

	res, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		Outbounds: []domain.Outbound{
			{
				ID:   wgID,
				Tag:  "a-wg-legacy-single",
				Type: domain.OutboundTypeWireGuard,
				SettingsJSON: `{
					"server":"10.0.0.1",
					"server_port":51820,
					"local_address":["10.0.0.2/32"],
					"private_key":"priv-1",
					"peer_public_key":"pub-1",
					"pre_shared_key":"psk-1",
					"reserved":[1,2,3],
					"system_interface":true,
					"interface_name":"wg0",
					"gso":true,
					"network":"udp"
				}`,
				Enabled: true,
			},
			{
				ID:   "wg-legacy-multi",
				Tag:  "b-wg-legacy-multi",
				Type: domain.OutboundTypeWireGuard,
				SettingsJSON: `{
					"local_address":["10.1.0.2/32"],
					"private_key":"priv-2",
					"reserved":[7,8,9],
					"peers":[
						{"server":"1.2.3.4","server_port":51820,"public_key":"pk1","allowed_ips":["10.0.0.0/8"]},
						{"address":"5.6.7.8","port":51820,"public_key":"pk2","allowed_ips":["::/0"],"reserved":[4,5,6]}
					]
				}`,
				Enabled: true,
			},
			{
				ID:   "wg-modern",
				Tag:  "c-wg-modern",
				Type: domain.OutboundTypeWireGuard,
				SettingsJSON: `{
					"address":["10.2.0.2/32"],
					"private_key":"priv-3",
					"listen_port":51821,
					"mtu":1408,
					"peers":[
						{"address":"10.2.0.1","port":51820,"public_key":"pk3","allowed_ips":["0.0.0.0/0"],"persistent_keepalive_interval":25}
					]
				}`,
				Enabled: true,
			},
			{
				ID:               "o-socks",
				Tag:              "relay-socks",
				Type:             domain.OutboundTypeSocks,
				DetourOutboundID: &wgID,
				SettingsJSON:     `{"server":"127.0.0.1","server_port":1080}`,
				Enabled:          true,
			},
		},
		RouteRules: []domain.RouteRule{
			{ID: "r1", Priority: 1, MatchJSON: `{"domain":["wg.example"]}`, OutboundTag: "a-wg-legacy-single", Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("compile wireguard endpoints failed: %v", err)
	}

	doc := decodeJSONMap(t, res.ConfigJSON)
	outbounds := doc["outbounds"].([]any)
	if len(outbounds) != 2 {
		t.Fatalf("expected 2 outbounds (direct, relay-socks), got %d: %#v", len(outbounds), outbounds)
	}
	for _, raw := range outbounds {
		if raw.(map[string]any)["type"] == "wireguard" {
			t.Fatalf("wireguard must not be in outbounds: %#v", raw)
		}
	}

	endpoints := doc["endpoints"].([]any)
	if len(endpoints) != 3 {
		t.Fatalf("expected 3 endpoints, got %d", len(endpoints))
	}

	ep0 := endpoints[0].(map[string]any)
	for _, legacyKey := range []string{"server", "server_port", "local_address", "system_interface", "interface_name", "peer_public_key", "pre_shared_key", "reserved", "gso", "network"} {
		if _, exists := ep0[legacyKey]; exists {
			t.Fatalf("legacy key %q leaked into endpoint: %#v", legacyKey, ep0)
		}
	}
	if ep0["type"] != "wireguard" || ep0["system"] != true || ep0["name"] != "wg0" {
		t.Fatalf("unexpected normalized endpoint header: %#v", ep0)
	}
	addr0 := ep0["address"].([]any)
	if len(addr0) != 1 || addr0[0] != "10.0.0.2/32" {
		t.Fatalf("unexpected address: %#v", addr0)
	}
	ep0Peers := ep0["peers"].([]any)
	if len(ep0Peers) != 1 {
		t.Fatalf("expected 1 synthesized peer, got %#v", ep0Peers)
	}
	p0 := ep0Peers[0].(map[string]any)
	if p0["address"] != "10.0.0.1" || p0["port"].(json.Number).String() != "51820" || p0["public_key"] != "pub-1" || p0["pre_shared_key"] != "psk-1" {
		t.Fatalf("unexpected synthesized peer: %#v", p0)
	}
	if len(p0["allowed_ips"].([]any)) != 2 || len(p0["reserved"].([]any)) != 3 {
		t.Fatalf("unexpected synthesized peer allowed_ips/reserved: %#v", p0)
	}

	ep1 := endpoints[1].(map[string]any)
	ep1Peers := ep1["peers"].([]any)
	if len(ep1Peers) != 2 {
		t.Fatalf("expected 2 peers on ep1, got %d", len(ep1Peers))
	}
	ep1P0 := ep1Peers[0].(map[string]any)
	if ep1P0["address"] != "1.2.3.4" || ep1P0["port"].(json.Number).String() != "51820" || len(ep1P0["reserved"].([]any)) != 3 {
		t.Fatalf("unexpected normalized multi-peer 0: %#v", ep1P0)
	}
	if _, hasSrv := ep1P0["server"]; hasSrv {
		t.Fatalf("legacy server key leaked in peer 0: %#v", ep1P0)
	}
	ep1P1 := ep1Peers[1].(map[string]any)
	if ep1P1["reserved"].([]any)[0].(json.Number).String() != "4" {
		t.Fatalf("expected peer 1 own reserved preserved, got %#v", ep1P1["reserved"])
	}

	ep2 := endpoints[2].(map[string]any)
	if ep2["mtu"].(json.Number).String() != "1408" || ep2["listen_port"].(json.Number).String() != "51821" {
		t.Fatalf("modern wireguard fields not preserved: %#v", ep2)
	}

	routeRules := doc["route"].(map[string]any)["rules"].([]any)
	if routeRules[1].(map[string]any)["action"] != "route" || routeRules[1].(map[string]any)["outbound"] != "a-wg-legacy-single" {
		t.Fatalf("expected route rule targeting wireguard endpoint: %#v", routeRules[1])
	}

	// Shared tag conflict between outbound and WireGuard endpoint
	_, err = c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		Outbounds: []domain.Outbound{
			{ID: "o1", Tag: "shared-tag", Type: domain.OutboundTypeWireGuard, Enabled: true},
			{ID: "o2", Tag: "shared-tag", Type: domain.OutboundTypeSocks, Enabled: true},
		},
	})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for shared tag across outbound and endpoint, got %v", err)
	}
}

type reflectCanonicalAdapter struct{}

func (reflectCanonicalAdapter) Protocol() domain.InboundProtocol {
	return domain.ProtocolShadowsocks
}

func (reflectCanonicalAdapter) BuildInbound(_ context.Context, in domain.Inbound, _ []domain.User, _ compiler.BuildContext) (map[string]any, error) {
	return map[string]any{
		"type":        "shadowsocks",
		"tag":         in.Tag,
		"listen":      "::",
		"listen_port": in.ListenPort,
		"extra_map": map[string][]string{
			"z": {"b"},
			"a": {"c"},
		},
		"extra_ints":  []int{2, 1},
		"extra_bytes": []byte("hi"),
	}, nil
}

func TestCompileCanonicalReflectFallbackAndQuotaOverflow(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	c := compiler.NewCompiler()
	if err := c.Register(domain.ProtocolShadowsocks, reflectCanonicalAdapter{}); err != nil {
		t.Fatalf("register adapter failed: %v", err)
	}

	res, err := c.Compile(context.Background(), compiler.CompileInput{
		Now:     now,
		Machine: domain.Machine{ID: "m1", DNSMode: domain.DNSModeSystem},
		Inbounds: []compiler.InboundInput{
			{
				Inbound: domain.Inbound{
					ID:         "in-ss",
					Tag:        "ss-in",
					Protocol:   domain.ProtocolShadowsocks,
					ListenPort: 8388,
					Enabled:    true,
				},
			},
			{
				Inbound: domain.Inbound{
					ID:         "in-tr",
					Tag:        "tr-in",
					Protocol:   domain.ProtocolTrojan,
					ListenPort: 8443,
					TLSMode:    domain.TLSModeNone,
					Enabled:    true,
				},
				Users: []domain.User{
					{ID: "u-ok", UUID: "uuid-ok", TrafficLimitBytes: 1000, TrafficUsedUp: 100},
					{ID: "u-overflow", UUID: "uuid-overflow", TrafficLimitBytes: 1000, TrafficUsedUp: math.MaxInt64, TrafficUsedDown: 1},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}

	raw := string(res.ConfigJSON)
	if !strings.Contains(raw, `"extra_map":{"a":["c"],"z":["b"]}`) {
		t.Fatalf("expected reflect map keys canonically sorted, got: %s", raw)
	}
	if !strings.Contains(raw, `"extra_ints":[2,1]`) {
		t.Fatalf("expected reflect slice serialized as JSON array, got: %s", raw)
	}
	if !strings.Contains(raw, `"extra_bytes":"aGk="`) {
		t.Fatalf("expected []byte encoded as base64 string, got: %s", raw)
	}

	doc := decodeJSONMap(t, res.ConfigJSON)
	statsUsers := doc["experimental"].(map[string]any)["v2ray_api"].(map[string]any)["stats"].(map[string]any)["users"].([]any)
	if len(statsUsers) != 1 || statsUsers[0] != "tr-in::uuid-ok" {
		t.Fatalf("expected overflow user excluded from stats.users, got %#v", statsUsers)
	}
}

func TestCompileMultiInboundScopedStatsUsers(t *testing.T) {
	c := compiler.NewCompiler()
	sharedUser := domain.User{ID: "u-shared", UUID: "uuid-shared"}
	res, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m-multi", DNSMode: domain.DNSModeSystem},
		Inbounds: []compiler.InboundInput{
			{
				Inbound: domain.Inbound{
					ID:         "in-vless",
					Tag:        "vless-ws",
					Protocol:   domain.ProtocolVLESS,
					ListenPort: 20443,
					TLSMode:    domain.TLSModeNone,
					Enabled:    true,
				},
				Users: []domain.User{sharedUser},
			},
			{
				Inbound: domain.Inbound{
					ID:         "in-trojan",
					Tag:        "trojan-tcp",
					Protocol:   domain.ProtocolTrojan,
					ListenPort: 20444,
					TLSMode:    domain.TLSModeNone,
					Enabled:    true,
				},
				Users: []domain.User{sharedUser},
			},
		},
	})
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}

	doc := decodeJSONMap(t, res.ConfigJSON)
	inbounds := doc["inbounds"].([]any)
	if len(inbounds) != 2 {
		t.Fatalf("expected 2 compiled inbounds, got %d", len(inbounds))
	}
	gotNames := map[string]string{}
	for _, rawIn := range inbounds {
		inObj := rawIn.(map[string]any)
		tag := inObj["tag"].(string)
		users := inObj["users"].([]any)
		u0 := users[0].(map[string]any)
		gotNames[tag] = u0["name"].(string)
	}
	if gotNames["vless-ws"] != "vless-ws::uuid-shared" || gotNames["trojan-tcp"] != "trojan-tcp::uuid-shared" {
		t.Fatalf("expected scoped user names per inbound, got %#v", gotNames)
	}

	statsUsers := doc["experimental"].(map[string]any)["v2ray_api"].(map[string]any)["stats"].(map[string]any)["users"].([]any)
	if len(statsUsers) != 2 || statsUsers[0] != "trojan-tcp::uuid-shared" || statsUsers[1] != "vless-ws::uuid-shared" {
		t.Fatalf("expected sorted scoped stats.users, got %#v", statsUsers)
	}
}

func TestCompileDetourCycleDetection(t *testing.T) {
	c := compiler.NewCompiler()
	idA, idB, idC := "out-a", "out-b", "out-c"

	// 2-hop cycle A -> B -> A
	_, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m-cyc2", DNSMode: domain.DNSModeSystem},
		Outbounds: []domain.Outbound{
			{ID: idA, Tag: "tag-a", Type: domain.OutboundTypeSocks, Enabled: true, DetourOutboundID: &idB, SettingsJSON: `{"server":"1.1.1.1","server_port":1080}`},
			{ID: idB, Tag: "tag-b", Type: domain.OutboundTypeSocks, Enabled: true, DetourOutboundID: &idA, SettingsJSON: `{"server":"2.2.2.2","server_port":1080}`},
		},
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for 2-hop detour cycle, got %v", err)
	}

	// 3-hop cycle A -> B -> C -> A
	_, err = c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m-cyc3", DNSMode: domain.DNSModeSystem},
		Outbounds: []domain.Outbound{
			{ID: idA, Tag: "tag-a", Type: domain.OutboundTypeSocks, Enabled: true, DetourOutboundID: &idB, SettingsJSON: `{"server":"1.1.1.1","server_port":1080}`},
			{ID: idB, Tag: "tag-b", Type: domain.OutboundTypeSocks, Enabled: true, DetourOutboundID: &idC, SettingsJSON: `{"server":"2.2.2.2","server_port":1080}`},
			{ID: idC, Tag: "tag-c", Type: domain.OutboundTypeSocks, Enabled: true, DetourOutboundID: &idA, SettingsJSON: `{"server":"3.3.3.3","server_port":1080}`},
		},
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for 3-hop detour cycle, got %v", err)
	}

	// Valid acyclic chain A -> B -> C (no cycle) must succeed
	_, err = c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m-dag", DNSMode: domain.DNSModeSystem},
		Outbounds: []domain.Outbound{
			{ID: idA, Tag: "tag-a", Type: domain.OutboundTypeSocks, Enabled: true, DetourOutboundID: &idB, SettingsJSON: `{"server":"1.1.1.1","server_port":1080}`},
			{ID: idB, Tag: "tag-b", Type: domain.OutboundTypeSocks, Enabled: true, DetourOutboundID: &idC, SettingsJSON: `{"server":"2.2.2.2","server_port":1080}`},
			{ID: idC, Tag: "tag-c", Type: domain.OutboundTypeDirect, Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("expected acyclic detour chain to compile cleanly, got %v", err)
	}
}

func TestCompile_EnforcesSniffAndBlocksCrossMachineResolve(t *testing.T) {
	c := compiler.NewCompiler()

	// 1. Default route.rules[0] is {"action":"sniff"} and direct outbound allows action/domain_strategy
	res, err := c.Compile(context.Background(), compiler.CompileInput{
		Machine: domain.Machine{ID: "m-sniff", DNSMode: domain.DNSModeUnboundLocal},
		Outbounds: []domain.Outbound{
			{ID: "o-direct-custom", Tag: "local-direct", Type: domain.OutboundTypeDirect, Enabled: true},
			{ID: "o-socks", Tag: "relay-socks", Type: domain.OutboundTypeSocks, Enabled: true, SettingsJSON: `{"server":"127.0.0.1","server_port":1080}`},
		},
		RouteRules: []domain.RouteRule{
			{ID: "r-direct", Priority: 10, MatchJSON: `{"domain_suffix":[".cn"],"domain_strategy":"ipv4_only"}`, OutboundTag: "direct", Enabled: true},
			{ID: "r-custom-direct", Priority: 20, MatchJSON: `{"domain":["example.net"],"action":"resolve"}`, OutboundTag: "local-direct", Enabled: true},
			{ID: "r-socks", Priority: 30, MatchJSON: `{"domain":["target.example"]}`, OutboundTag: "relay-socks", Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("expected direct-outbound rules and clean socks rule to compile, got %v", err)
	}
	doc := decodeJSONMap(t, res.ConfigJSON)
	rules := doc["route"].(map[string]any)["rules"].([]any)
	if len(rules) < 1 {
		t.Fatalf("expected at least 1 route rule")
	}
	rule0 := rules[0].(map[string]any)
	if len(rule0) != 1 || rule0["action"] != "sniff" {
		t.Fatalf("expected route.rules[0] to be {\"action\":\"sniff\"}, got %#v", rule0)
	}

	// 2. Non-direct outbounds (socks, vless, wireguard) must reject action=resolve and domain_strategy
	nonDirectOutbounds := []domain.Outbound{
		{ID: "o-socks", Tag: "out-socks", Type: domain.OutboundTypeSocks, Enabled: true, SettingsJSON: `{"server":"127.0.0.1","server_port":1080}`},
		{ID: "o-vless", Tag: "out-vless", Type: domain.OutboundTypeVLESS, Enabled: true, SettingsJSON: `{"server":"1.2.3.4","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}`},
		{ID: "o-wg", Tag: "out-wg", Type: domain.OutboundTypeWireGuard, Enabled: true, SettingsJSON: `{"server":"10.0.0.1","server_port":51820}`},
	}

	for _, out := range nonDirectOutbounds {
		for _, badMatch := range []struct {
			name      string
			matchJSON string
		}{
			{"action resolve", `{"domain":["foo.example"],"action":"resolve"}`},
			{"action RESOLVE uppercase", `{"domain":["foo.example"],"action":"RESOLVE"}`},
			{"domain_strategy", `{"domain":["foo.example"],"domain_strategy":"ipv4_only"}`},
		} {
			t.Run(out.Tag+"_"+badMatch.name, func(t *testing.T) {
				_, err := c.Compile(context.Background(), compiler.CompileInput{
					Machine:   domain.Machine{ID: "m-block-resolve", DNSMode: domain.DNSModeUnboundLocal},
					Outbounds: []domain.Outbound{out},
					RouteRules: []domain.RouteRule{
						{ID: "r-bad", Priority: 1, MatchJSON: badMatch.matchJSON, OutboundTag: out.Tag, Enabled: true},
					},
				})
				if !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("expected ErrInvalidInput for %s on %s, got %v", badMatch.name, out.Tag, err)
				}
			})
		}
	}
}
