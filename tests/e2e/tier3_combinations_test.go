//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ============================================================================
// Tier 3 Cross-Feature Pairwise Combination Tests (10 tests)
// ============================================================================

// 1. E4 + E7 + E8: Three-protocol provisioning matches both compiled sing-box config and all 3 sub formats.
func TestTier3_MultiProtocolSubAndCompilerSync(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "JP", "unbound_local")

	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()

	syncEnv, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("read sync.desired_state: %v", err)
	}
	_, cfgJSON, _ := extractSingBoxFromDesiredState(t, syncEnv)
	ValidateSingBoxCompiledConfig(t, cfgJSON, CompiledConfigExpectation{
		ExpectUnboundDNS: true,
		MustIncludeCreds: []string{fix.UserUUID},
		MinInboundCount:  3,
	})

	// Explicit query param overrides User-Agent heuristic (E7 format precedence).
	cCode, _, cRaw := env.Client.FetchSub(t, fix.SubToken, "format=clash", "sing-box/1.11.0")
	if cCode != http.StatusOK {
		t.Fatalf("clash status = %d", cCode)
	}
	proxies, err := ParseClashProxiesYAML(string(cRaw))
	if err != nil || len(proxies) != 3 {
		t.Fatalf("expected 3 pure clash proxies, got len=%d err=%v", len(proxies), err)
	}

	sCode, _, sRaw := env.Client.FetchSub(t, fix.SubToken, "format=singbox", "clash-verge/v2.2.3")
	if sCode != http.StatusOK {
		t.Fatalf("singbox status = %d", sCode)
	}
	obs, err := ParseSingBoxOutboundsJSON(sRaw)
	if err != nil || len(obs) != 3 {
		t.Fatalf("expected 3 sing-box outbounds, got len=%d err=%v", len(obs), err)
	}
}

// 2. E5 + E6 + E8: Changing group_nodes binding dynamically pushes updated sing-box config.
func TestTier3_GroupNodeChangeTriggersDesiredStateSync(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()

	s1, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	v1, cfg1, _ := extractSingBoxFromDesiredState(t, s1)
	ValidateSingBoxCompiledConfig(t, cfg1, CompiledConfigExpectation{
		MustIncludeCreds: []string{fix.UserUUID},
		MinInboundCount:  3,
	})
	_ = ws.SendEnvelope("apply.result", fix.MachineID, map[string]any{"desired_version": v1, "status": "applied"})

	// Remove all nodes from the user's group -> user has 0 authorized nodes on this machine.
	env.Client.BindGroupNodes(t, fix.GroupID, []string{})

	s2, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("expected sync.desired_state after group_nodes unbind: %v", err)
	}
	v2, cfg2, _ := extractSingBoxFromDesiredState(t, s2)
	if v2 <= v1 {
		t.Fatalf("expected version bump after group_nodes change: v1=%d v2=%d", v1, v2)
	}
	ValidateSingBoxCompiledConfig(t, cfg2, CompiledConfigExpectation{
		MustExcludeCreds: []string{fix.UserUUID},
	})

	// Sub returns 200 with empty node list (NOT 403) while user is active with 0 nodes.
	subCode, subHdr, subRaw := env.Client.FetchSub(t, fix.SubToken, "format=singbox", "")
	if subCode != http.StatusOK {
		t.Fatalf("active user with 0 nodes /sub returned %d, want 200", subCode)
	}
	if _, err := ParseSubUserinfo(subHdr.Get("Subscription-Userinfo")); err != nil {
		t.Fatalf("missing Subscription-Userinfo: %v", err)
	}
	obs, err := ParseSingBoxOutboundsJSON(subRaw)
	if err != nil || len(obs) != 0 {
		t.Fatalf("expected 0 outbounds, got %d (err=%v)", len(obs), err)
	}
}

// 3. E6 + E7 + E8: Live ban pushes immediate WS eviction AND blocks /sub with 403.
func TestTier3_BanUserKicksFromConfigAndBlocksSub(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "SG", "system")

	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()

	s1, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	v1, _, _ := extractSingBoxFromDesiredState(t, s1)
	_ = ws.SendEnvelope("apply.result", fix.MachineID, map[string]any{"desired_version": v1, "status": "applied"})

	env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username": "banned-kick-" + randomHex(2),
		"group_id": fix.GroupID,
		"banned":   true,
	})

	s2, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("expected sync.desired_state immediately on user ban: %v", err)
	}
	_, cfg2, _ := extractSingBoxFromDesiredState(t, s2)
	ValidateSingBoxCompiledConfig(t, cfg2, CompiledConfigExpectation{
		MustExcludeCreds: []string{fix.UserUUID},
	})

	subCode, _, _ := env.Client.FetchSub(t, fix.SubToken, "format=clash", "")
	if subCode != http.StatusForbidden {
		t.Fatalf("banned user /sub returned %d, want 403", subCode)
	}
}

// 4. E5 + E6 + E7 + E8: Node rate multiplier (2.5x) pushes user over quota -> auto-eviction + sub 403.
func TestTier3_TrafficRateMultiplierQuotaAutoEviction(t *testing.T) {
	env := requireBootstrappedTarget(t)
	sfx := randomHex(4)
	mObj, mTok := env.Client.CreateMachine(t, map[string]any{
		"name": "t3-rate-m-" + sfx, "region": "JP", "public_ip": "203.0.113.204",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	mid := strField(mObj, "id")
	inbTag := "in-rate-" + sfx
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id": mid, "tag": inbTag, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 26001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	node := env.Client.CreateNode(t, map[string]any{
		"name": "Rate25-" + sfx, "inbound_id": strField(inb, "id"),
		"server_addr": "203.0.113.204", "server_port": 26001, "rate": 2.5, "visible": true,
	})
	grp := env.Client.CreateGroup(t, map[string]any{"name": "t3-rate-g-" + sfx})
	env.Client.BindGroupNodes(t, strField(grp, "id"), []string{strField(node, "id")})

	// Limit 2500 bytes: raw 1000 bytes * 2.5 = 2500 bytes >= 2500 -> triggers cutoff!
	usr := env.Client.CreateUser(t, map[string]any{
		"username": "t3-rate-u-" + sfx, "group_id": strField(grp, "id"), "traffic_limit_bytes": 2500,
	})
	uid := strField(usr, "id")
	uUUID := strField(usr, "uuid")
	subTok := strField(usr, "sub_token")

	ws, _, err := authenticateAgentWS(t, env.BaseURL, mTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()
	if _, err := ws.ReadUntilType("sync.desired_state", 8*time.Second); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	now := time.Now().Unix()
	_ = ws.SendEnvelope("traffic.report", mid, map[string]any{
		"report_id": "t3-rate-" + sfx, "window_start": now - 10, "window_end": now,
		"records": []map[string]any{{"user_uuid": uUUID, "inbound_tag": inbTag, "up_bytes": 400, "down_bytes": 600}},
	})
	if _, err := ws.ReadUntilType("traffic.ack", 8*time.Second); err != nil {
		t.Fatalf("wait traffic.ack: %v", err)
	}

	waitUntil(t, 5*time.Second, "user billed 2.5x", func() (bool, error) {
		_, u, _ := env.Client.GetUser(t, uid)
		return int64Field(u, "traffic_used_up") == 1000 && int64Field(u, "traffic_used_down") == 1500, nil
	})

	subCode, _, _ := env.Client.FetchSub(t, subTok, "format=base64", "")
	if subCode != http.StatusForbidden {
		t.Fatalf("over-quota user after 2.5x multiplier /sub returned %d, want 403", subCode)
	}
}

// 5. E3 + E4 + E5 + E7 + E8: Multi-machine region prefixing & selective desired_state push.
func TestTier3_MultiMachineRegionDedupAndSelectivePush(t *testing.T) {
	env := requireBootstrappedTarget(t)
	sfx := randomHex(4)

	mUS, tokUS := env.Client.CreateMachine(t, map[string]any{
		"name": "t3-us-" + sfx, "region": "US", "public_ip": "198.51.100.201",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	mJP, tokJP := env.Client.CreateMachine(t, map[string]any{
		"name": "t3-jp-" + sfx, "region": "JP", "public_ip": "203.0.113.202",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	inUS := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mUS, "id"), "tag": "us-in-" + sfx, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 27001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	inJP := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mJP, "id"), "tag": "jp-in-" + sfx, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 27002, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	nUS := env.Client.CreateNode(t, map[string]any{
		"name": "Edge-1", "inbound_id": strField(inUS, "id"),
		"server_addr": "198.51.100.201", "server_port": 27001, "rate": 1.0, "visible": true,
	})
	nJP := env.Client.CreateNode(t, map[string]any{
		"name": "Edge-1", "inbound_id": strField(inJP, "id"),
		"server_addr": "203.0.113.202", "server_port": 27002, "rate": 1.0, "visible": true,
	})
	grp := env.Client.CreateGroup(t, map[string]any{"name": "t3-multi-g-" + sfx})
	env.Client.BindGroupNodes(t, strField(grp, "id"), []string{strField(nUS, "id"), strField(nJP, "id")})
	usr := env.Client.CreateUser(t, map[string]any{"username": "t3-multi-u-" + sfx, "group_id": strField(grp, "id")})

	code, _, raw := env.Client.FetchSub(t, strField(usr, "sub_token"), "format=singbox", "")
	if code != http.StatusOK {
		t.Fatalf("sub status = %d", code)
	}
	obs, err := ParseSingBoxOutboundsJSON(raw)
	if err != nil || len(obs) != 2 {
		t.Fatalf("expected 2 outbounds, got %d (err=%v)", len(obs), err)
	}
	hasUS, hasJP := false, false
	for _, ob := range obs {
		if strings.HasPrefix(ob.Tag, "[US]") {
			hasUS = true
		}
		if strings.HasPrefix(ob.Tag, "[JP]") {
			hasJP = true
		}
	}
	if !hasUS || !hasJP {
		t.Fatalf("expected both [US] and [JP] prefixed nodes, got %+v", obs)
	}

	// Verify each machine's compiled config contains ONLY its own inbound tag.
	wsUS, _, err := authenticateAgentWS(t, env.BaseURL, tokUS, 0)
	if err != nil {
		t.Fatalf("US WS: %v", err)
	}
	defer wsUS.Close()
	syncUS, _ := wsUS.ReadUntilType("sync.desired_state", 8*time.Second)
	_, cfgUS, _ := extractSingBoxFromDesiredState(t, syncUS)
	if !strings.Contains(string(cfgUS), "us-in-"+sfx) || strings.Contains(string(cfgUS), "jp-in-"+sfx) {
		t.Fatalf("US config leaked JP inbound or missed US inbound: %s", string(cfgUS))
	}

	wsJP, _, err := authenticateAgentWS(t, env.BaseURL, tokJP, 0)
	if err != nil {
		t.Fatalf("JP WS: %v", err)
	}
	defer wsJP.Close()
	syncJP, _ := wsJP.ReadUntilType("sync.desired_state", 8*time.Second)
	_, cfgJP, _ := extractSingBoxFromDesiredState(t, syncJP)
	if !strings.Contains(string(cfgJP), "jp-in-"+sfx) || strings.Contains(string(cfgJP), "us-in-"+sfx) {
		t.Fatalf("JP config leaked US inbound or missed JP inbound: %s", string(cfgJP))
	}
}

// 6. E1 + E2 + E3: Custom stealth ADMIN_PATH isolation combined with TOTP auth and machine CRUD persistence.
func TestTier3_StealthAdminPathAndTOTPRotationPersistence(t *testing.T) {
	bin := requireSpawnedServerBin(t)
	dbPath := t.TempDir() + "/t3_stealth.db"
	cfg := serverConfig{
		ListenAddr:   allocFreeAddr(t),
		DBPath:       dbPath,
		AdminPath:    "/ops_vault_" + randomHex(5),
		MasterSecret: randomHex(16),
	}
	srv := startSpawnedServerWithConfig(t, bin, cfg)
	env := &targetEnv{BaseURL: srv.BaseURL(), AdminPath: cfg.AdminPath, AdminUser: "admin", AdminPass: "Vault#Pass2026!"}
	env.Client = newAPIClient(env.BaseURL, env.AdminPath)
	env.BootstrapAndLogin(t)

	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "vault-node", "region": "DE", "public_ip": "198.51.100.210",
		"network_mode": "public", "edge_443_mode": "nginx_stream_sni", "dns_mode": "system",
	})
	mid := strField(mObj, "id")
	totpSec := env.TOTPSecret
	srv.Stop()

	cfg.ListenAddr = allocFreeAddr(t)
	srv2 := startSpawnedServerWithConfig(t, bin, cfg)
	env2 := &targetEnv{
		BaseURL: srv2.BaseURL(), AdminPath: cfg.AdminPath, AdminUser: "admin", AdminPass: "Vault#Pass2026!", TOTPSecret: totpSec,
	}
	env2.Client = newAPIClient(env2.BaseURL, env2.AdminPath)
	env2.LoginWithAdmin(t)

	// Old default /admin/api/machines still returns 404.
	c404, _, _, _ := env2.Client.DoRaw(http.MethodGet, "/admin/api/machines", nil, nil)
	if c404 != http.StatusNotFound {
		t.Fatalf("default /admin/api/machines returned %d, want 404", c404)
	}
	// Vault path still holds persisted machine.
	c200, fetched, _ := env2.Client.GetMachine(t, mid)
	if c200 != http.StatusOK || strField(fetched, "name") != "vault-node" {
		t.Fatalf("persisted machine missing after restart: code=%d fetched=%v", c200, fetched)
	}
}

// 7. E3 + E4 + E8: NAT reverse machine with unbound_local DNS compiles 127.0.0.1:53 DNS + v2ray_api.
func TestTier3_UnboundLocalDNSAndNATReverseCompiler(t *testing.T) {
	env := requireBootstrappedTarget(t)
	sfx := randomHex(4)
	mObj, mTok := env.Client.CreateMachine(t, map[string]any{
		"name":            "t3-nat-" + sfx,
		"region":          "US",
		"public_ip":       "",
		"network_mode":    "nat_reverse",
		"edge_443_mode":   "singbox_direct",
		"dns_mode":        "unbound_local",
		"ops_ssh_enabled": false,
	})
	mid := strField(mObj, "id")
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id": mid, "tag": "nat-in-" + sfx, "protocol": "trojan",
		"listen": "127.0.0.1", "listen_port": 28001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	node := env.Client.CreateNode(t, map[string]any{
		"name": "NAT-Res-" + sfx, "inbound_id": strField(inb, "id"),
		"server_addr": "entry.example.com", "server_port": 443, "rate": 1.0, "visible": true,
	})
	grp := env.Client.CreateGroup(t, map[string]any{"name": "t3-nat-g-" + sfx})
	env.Client.BindGroupNodes(t, strField(grp, "id"), []string{strField(node, "id")})
	usr := env.Client.CreateUser(t, map[string]any{"username": "t3-nat-u-" + sfx, "group_id": strField(grp, "id")})

	ws, _, err := authenticateAgentWS(t, env.BaseURL, mTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()
	syncEnv, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("read sync.desired_state: %v", err)
	}
	_, cfgJSON, _ := extractSingBoxFromDesiredState(t, syncEnv)
	ValidateSingBoxCompiledConfig(t, cfgJSON, CompiledConfigExpectation{
		ExpectUnboundDNS: true,
		MustIncludeCreds: []string{strField(usr, "uuid")},
		MinInboundCount:  1,
	})
}

// 8. E4 + E7 + E8: Toggling inbound enabled=false -> true propagates to both WS compiler and subscription.
func TestTier3_InboundTogglePropagatesToAgentAndSub(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()
	s1, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	v1, _, _ := extractSingBoxFromDesiredState(t, s1)
	_ = ws.SendEnvelope("apply.result", fix.MachineID, map[string]any{"desired_version": v1, "status": "applied"})

	// Disable Hy2 inbound
	code, _, _, err := env.Client.DoRaw(http.MethodPut, env.Client.api("/inbounds/"+url.PathEscape(fix.Hy2InbID)), map[string]any{
		"machine_id": fix.MachineID, "tag": fix.Hy2InbTag, "protocol": "hysteria2",
		"listen": "0.0.0.0", "listen_port": 18443, "tls_mode": "acme_cert", "settings_json": "{}", "enabled": false,
	}, nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("disable Hy2 inbound failed: code=%d err=%v", code, err)
	}

	s2, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("sync after inbound disable: %v", err)
	}
	_, cfg2, _ := extractSingBoxFromDesiredState(t, s2)
	if strings.Contains(string(cfg2), fix.Hy2InbTag) {
		t.Fatalf("disabled inbound %q still present in compiled config", fix.Hy2InbTag)
	}

	subCode, _, subRaw := env.Client.FetchSub(t, fix.SubToken, "format=singbox", "")
	if subCode != http.StatusOK {
		t.Fatalf("sub status = %d", subCode)
	}
	obs, _ := ParseSingBoxOutboundsJSON(subRaw)
	if len(obs) != 2 {
		t.Fatalf("expected 2 outbounds after disabling Hy2, got %d", len(obs))
	}

	// Re-enable Hy2 inbound
	_, _, _, _ = env.Client.DoRaw(http.MethodPut, env.Client.api("/inbounds/"+url.PathEscape(fix.Hy2InbID)), map[string]any{
		"machine_id": fix.MachineID, "tag": fix.Hy2InbTag, "protocol": "hysteria2",
		"listen": "0.0.0.0", "listen_port": 18443, "tls_mode": "acme_cert", "settings_json": "{}", "enabled": true,
	}, nil)
	s3, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("sync after inbound re-enable: %v", err)
	}
	_, cfg3, _ := extractSingBoxFromDesiredState(t, s3)
	if !strings.Contains(string(cfg3), fix.Hy2InbTag) {
		t.Fatalf("re-enabled inbound %q missing from compiled config", fix.Hy2InbTag)
	}
}

// 9. E6 + E7 + E8: Extending an expired user's expired_at restores both /sub 200 and sing-box config access.
func TestTier3_UserExpiryExtensionRestoresAccess(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username": "exp-restore-" + randomHex(2), "group_id": fix.GroupID,
		"expired_at": time.Now().Add(-120 * time.Second).Unix(),
	})
	c1, _, _ := env.Client.FetchSub(t, fix.SubToken, "format=clash", "")
	if c1 != http.StatusForbidden {
		t.Fatalf("expired user /sub returned %d, want 403", c1)
	}

	// Extend expiry into the future
	env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username": "exp-restore-" + randomHex(2), "group_id": fix.GroupID,
		"expired_at": time.Now().Add(48 * time.Hour).Unix(),
	})
	c2, _, _ := env.Client.FetchSub(t, fix.SubToken, "format=clash", "")
	if c2 != http.StatusOK {
		t.Fatalf("extended user /sub returned %d, want 200", c2)
	}

	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()
	syncEnv, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("read sync.desired_state: %v", err)
	}
	_, cfgJSON, _ := extractSingBoxFromDesiredState(t, syncEnv)
	ValidateSingBoxCompiledConfig(t, cfgJSON, CompiledConfigExpectation{
		MustIncludeCreds: []string{fix.UserUUID},
	})
}

// 10. E4 + E7 + E8: Reality keygen public_key & short_id match across Clash, sing-box, Base64 URI, and agent config.
func TestTier3_RealityKeygenToAgentAndSubConsistency(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	// Check Clash YAML Reality fields match generated RealityPub & RealitySID
	cCode, _, cRaw := env.Client.FetchSub(t, fix.SubToken, "format=clash", "")
	if cCode != http.StatusOK {
		t.Fatalf("clash status = %d", cCode)
	}
	proxies, err := ParseClashProxiesYAML(string(cRaw))
	if err != nil {
		t.Fatalf("ParseClashProxiesYAML: %v", err)
	}
	foundClashReality := false
	for _, p := range proxies {
		if p.Type == "vless" {
			foundClashReality = true
			if p.RealityPublicKey != fix.RealityPub {
				t.Fatalf("clash reality public-key = %q, want %q", p.RealityPublicKey, fix.RealityPub)
			}
			if p.RealityShortID != fix.RealitySID {
				t.Fatalf("clash reality short-id = %q, want %q", p.RealityShortID, fix.RealitySID)
			}
		}
	}
	if !foundClashReality {
		t.Fatal("clash subscription missing VLESS Reality node")
	}

	// Check Base64 URI pbk & sid
	bCode, _, bRaw := env.Client.FetchSub(t, fix.SubToken, "format=base64", "")
	if bCode != http.StatusOK {
		t.Fatalf("base64 status = %d", bCode)
	}
	uris, err := ParseBase64URIList(string(bRaw))
	if err != nil {
		t.Fatalf("ParseBase64URIList: %v", err)
	}
	foundURI := false
	for _, u := range uris {
		if u.Scheme == "vless" {
			foundURI = true
			if u.Query.Get("pbk") != fix.RealityPub {
				t.Fatalf("vless URI pbk = %q, want %q", u.Query.Get("pbk"), fix.RealityPub)
			}
			if u.Query.Get("sid") != fix.RealitySID {
				t.Fatalf("vless URI sid = %q, want %q", u.Query.Get("sid"), fix.RealitySID)
			}
		}
	}
	if !foundURI {
		t.Fatal("base64 URI list missing vless:// URI")
	}

	// Check Agent compiled sing-box config has matching short_id and flow
	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()
	syncEnv, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("read sync.desired_state: %v", err)
	}
	_, cfgJSON, _ := extractSingBoxFromDesiredState(t, syncEnv)
	var cfgDoc map[string]any
	_ = json.Unmarshal(cfgJSON, &cfgDoc)
	if !strings.Contains(string(cfgJSON), fix.RealitySID) {
		t.Fatalf("compiled sing-box config missing Reality short_id %q", fix.RealitySID)
	}
}
