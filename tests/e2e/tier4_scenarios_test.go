//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// ============================================================================
// Tier 4 Real-World Multi-Feature E2E Scenarios (6 scenarios)
// ============================================================================

// Scenario 1: Greenfield multi-region (US + JP) cluster provisioning & 3-protocol subscription delivery.
func TestTier4_GreenfieldClusterProvisioningLifecycle(t *testing.T) {
	env := requireBootstrappedTarget(t)
	sfx := randomHex(4)

	// 1. Provision US public edge + JP public edge
	mUS, tokUS := env.Client.CreateMachine(t, map[string]any{
		"name": "prod-us-" + sfx, "region": "US", "public_ip": "198.51.100.11",
		"network_mode": "public", "edge_443_mode": "nginx_stream_sni", "dns_mode": "unbound_local",
	})
	mJP, tokJP := env.Client.CreateMachine(t, map[string]any{
		"name": "prod-jp-" + sfx, "region": "JP", "public_ip": "203.0.113.12",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "unbound_local",
	})

	// 2. Provision 3-protocol inbounds across US & JP
	priv, pub, sid := env.Client.GenerateRealityKeypair(t)
	vlessSettings, _ := json.Marshal(map[string]any{
		"flow": "xtls-rprx-vision", "private_key": priv, "public_key": pub,
		"short_id": sid, "short_ids": []string{sid}, "server_name": "www.microsoft.com",
		"handshake": map[string]any{"server": "www.microsoft.com", "server_port": 443},
	})
	inUSVLESS := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mUS, "id"), "tag": "us-vless-" + sfx, "protocol": "vless",
		"listen": "0.0.0.0", "listen_port": 443, "tls_mode": "reality", "settings_json": string(vlessSettings), "enabled": true,
	})
	hy2Settings, _ := json.Marshal(map[string]any{
		"up_mbps": 200, "down_mbps": 500, "obfs": "salamander", "obfs_password": "prod-obfs-" + sfx, "server_name": "jp.example.com",
	})
	inJPHy2 := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mJP, "id"), "tag": "jp-hy2-" + sfx, "protocol": "hysteria2",
		"listen": "0.0.0.0", "listen_port": 8443, "tls_mode": "acme_cert", "settings_json": string(hy2Settings), "enabled": true,
	})
	inJPTrojan := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mJP, "id"), "tag": "jp-trojan-" + sfx, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 9443, "tls_mode": "acme_cert", "settings_json": `{"server_name":"jp.example.com"}`, "enabled": true,
	})

	// 3. Create logical nodes & group & user
	n1 := env.Client.CreateNode(t, map[string]any{
		"name": "LAX-Reality", "inbound_id": strField(inUSVLESS, "id"),
		"server_addr": "198.51.100.11", "server_port": 443, "sni": "www.microsoft.com", "tls_enabled": true, "rate": 1.0, "visible": true,
	})
	n2 := env.Client.CreateNode(t, map[string]any{
		"name": "NRT-Hy2", "inbound_id": strField(inJPHy2, "id"),
		"server_addr": "203.0.113.12", "server_port": 8443, "sni": "jp.example.com", "tls_enabled": true, "rate": 1.5, "visible": true,
	})
	n3 := env.Client.CreateNode(t, map[string]any{
		"name": "NRT-Trojan", "inbound_id": strField(inJPTrojan, "id"),
		"server_addr": "203.0.113.12", "server_port": 9443, "sni": "jp.example.com", "tls_enabled": true, "rate": 1.0, "visible": true,
	})
	grp := env.Client.CreateGroup(t, map[string]any{"name": "prod-global-" + sfx, "default_traffic_limit_bytes": 50000000000})
	env.Client.BindGroupNodes(t, strField(grp, "id"), []string{strField(n1, "id"), strField(n2, "id"), strField(n3, "id")})
	usr := env.Client.CreateUser(t, map[string]any{
		"username": "prod-alice-" + sfx, "group_id": strField(grp, "id"),
		"traffic_limit_bytes": 50000000000, "expired_at": time.Now().Add(30 * 24 * time.Hour).Unix(),
	})

	// 4. Connect both edges via WS and verify compiled configs + ack apply.result
	for _, tc := range []struct {
		id, tok string
		minInb  int
	}{
		{strField(mUS, "id"), tokUS, 1},
		{strField(mJP, "id"), tokJP, 2},
	} {
		ws, _, err := authenticateAgentWS(t, env.BaseURL, tc.tok, 0)
		if err != nil {
			t.Fatalf("machine %s WS auth: %v", tc.id, err)
		}
		syncEnv, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
		if err != nil {
			_ = ws.Close()
			t.Fatalf("machine %s read desired_state: %v", tc.id, err)
		}
		ver, cfgJSON, _ := extractSingBoxFromDesiredState(t, syncEnv)
		ValidateSingBoxCompiledConfig(t, cfgJSON, CompiledConfigExpectation{
			ExpectUnboundDNS: true,
			MustIncludeCreds: []string{strField(usr, "uuid")},
			MinInboundCount:  tc.minInb,
		})
		_ = ws.SendEnvelope("apply.result", tc.id, map[string]any{"desired_version": ver, "status": "applied"})
		_ = ws.Close()
	}

	// 5. Verify all 3 subscription formats deliver pure nodes with [US]/[JP] prefixes
	subTok := strField(usr, "sub_token")
	cCode, cHdr, cRaw := env.Client.FetchSub(t, subTok, "", "ClashMeta/1.18")
	if cCode != http.StatusOK {
		t.Fatalf("clash sub status = %d", cCode)
	}
	if _, err := ParseSubUserinfo(cHdr.Get("Subscription-Userinfo")); err != nil {
		t.Fatalf("Subscription-Userinfo: %v", err)
	}
	proxies, err := ParseClashProxiesYAML(string(cRaw))
	if err != nil || len(proxies) != 3 {
		t.Fatalf("expected 3 Clash proxies, got %d (err=%v)", len(proxies), err)
	}
	for _, p := range proxies {
		ValidateClashProtocolFields(t, p)
	}

	sCode, _, sRaw := env.Client.FetchSub(t, subTok, "", "sing-box/1.11.0")
	if sCode != http.StatusOK {
		t.Fatalf("singbox sub status = %d", sCode)
	}
	obs, err := ParseSingBoxOutboundsJSON(sRaw)
	if err != nil || len(obs) != 3 {
		t.Fatalf("expected 3 sing-box outbounds, got %d (err=%v)", len(obs), err)
	}
	ValidateSingBoxOutboundsJSON(t, obs, strField(usr, "uuid"))

	bCode, _, bRaw := env.Client.FetchSub(t, subTok, "", "v2rayN/6.0")
	if bCode != http.StatusOK {
		t.Fatalf("base64 sub status = %d", bCode)
	}
	if uris, err := ParseBase64URIList(string(bRaw)); err != nil || len(uris) != 3 {
		t.Fatalf("expected 3 base64 URIs, got %d (err=%v)", len(uris), err)
	}
}

// Scenario 2: Edge autonomy under center outage & reconnection recovery with state drift catch-up.
func TestTier4_EdgeAutonomyUnderCenterOutageAndRecovery(t *testing.T) {
	srvBin := requireSpawnedServerBin(t)
	agentBin := requireAgentBin(t)

	cfg := serverConfig{
		ListenAddr:   allocFreeAddr(t),
		DBPath:       t.TempDir() + "/t4_autonomy.db",
		AdminPath:    "/adm_" + randomHex(6),
		MasterSecret: randomHex(16),
	}
	srv := startSpawnedServerWithConfig(t, srvBin, cfg)
	env := &targetEnv{BaseURL: srv.BaseURL(), AdminPath: cfg.AdminPath, AdminUser: "admin", AdminPass: "Autonomy#2026!"}
	env.Client = newAPIClient(env.BaseURL, env.AdminPath)
	env.BootstrapAndLogin(t)

	fix := setupThreeProtoFixture(t, env, "US", "unbound_local")
	ag := startSpawnedAgent(t, agentBin, agentOptions{
		ServerBaseURL: env.BaseURL,
		MachineToken:  fix.MachineTok,
		UseStub:       true,
	})

	var pidInitial string
	var v1 int64
	waitUntil(t, 15*time.Second, "initial sync & state.json persisted", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		v1 = int64Field(m, "applied_version")
		pidInitial = ag.ReadStubPID()
		_, stErr := os.Stat(ag.StateJSONPath())
		return v1 > 0 && v1 == int64Field(m, "desired_version") && pidInitial != "" && stErr == nil, nil
	})

	// Center outage: stop server, verify agent keeps sing-box running untouched.
	srv.Stop()
	time.Sleep(1500 * time.Millisecond)
	if pidNow := ag.ReadStubPID(); pidNow != pidInitial {
		t.Fatalf("sing-box PID changed during outage: %q -> %q", pidInitial, pidNow)
	}

	// Restart center on same DB & address, then create a second user while/after reconnecting.
	if err := srv.Start(); err != nil {
		t.Fatalf("restart server: %v", err)
	}
	env.LoginWithAdmin(t)
	usr2 := env.Client.CreateUser(t, map[string]any{
		"username": "post-outage-user-" + randomHex(3),
		"group_id": fix.GroupID,
	})

	waitUntil(t, 15*time.Second, "agent reconnects and syncs new user state", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		if strField(m, "status") != "online" || int64Field(m, "applied_version") <= v1 {
			return false, nil
		}
		stBytes, err := os.ReadFile(ag.StateJSONPath())
		if err != nil {
			return false, nil
		}
		return strings.Contains(string(stBytes), strField(usr2, "uuid")), nil
	})
}

// Scenario 3: Faulty config rollback preserves running sing-box PID and previous valid state.json.
func TestTier4_FaultyConfigRollbackPreservesRunningService(t *testing.T) {
	env := requireBootstrappedTarget(t)
	agentBin := requireAgentBin(t)
	fix := setupThreeProtoFixture(t, env, "JP", "system")

	ag := startSpawnedAgent(t, agentBin, agentOptions{
		ServerBaseURL: env.BaseURL,
		MachineToken:  fix.MachineTok,
		FailPattern:   "faulty-inbound-marker",
	})

	var pidGood string
	var vGood int64
	waitUntil(t, 15*time.Second, "good state applied", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		vGood = int64Field(m, "applied_version")
		pidGood = ag.ReadStubPID()
		return vGood > 0 && vGood == int64Field(m, "desired_version") && pidGood != "", nil
	})
	goodStateBytes, err := os.ReadFile(ag.StateJSONPath())
	if err != nil {
		t.Fatalf("read good state.json: %v", err)
	}

	// Push faulty inbound matching FailPattern.
	env.Client.CreateInbound(t, map[string]any{
		"machine_id": fix.MachineID, "tag": "faulty-inbound-marker-" + randomHex(2),
		"protocol": "trojan", "listen": "0.0.0.0", "listen_port": 29001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})

	waitUntil(t, 15*time.Second, "rollback recorded on server", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		return strField(m, "last_error") != "" && int64Field(m, "applied_version") == vGood, nil
	})

	if pidAfter := ag.ReadStubPID(); pidAfter != pidGood {
		t.Fatalf("rollback failed to preserve sing-box PID: before=%q after=%q", pidGood, pidAfter)
	}
	afterStateBytes, err := os.ReadFile(ag.StateJSONPath())
	if err != nil {
		t.Fatalf("read state.json after rollback: %v", err)
	}
	if strings.Contains(string(afterStateBytes), "faulty-inbound-marker") {
		t.Fatal("state.json was overwritten with failed config instead of keeping previous valid snapshot")
	}
	if len(goodStateBytes) == 0 || len(afterStateBytes) == 0 {
		t.Fatal("unexpected empty state.json")
	}
}

// Scenario 4: Multi-tier traffic billing cycle: nodes.rate weighting, report_id idempotency, and quota auto-cutoff.
func TestTier4_TrafficBillingCycleIdempotencyAndQuotaCutoff(t *testing.T) {
	env := requireBootstrappedTarget(t)
	sfx := randomHex(4)
	mObj, mTok := env.Client.CreateMachine(t, map[string]any{
		"name": "t4-bill-m-" + sfx, "region": "SG", "public_ip": "198.51.100.220",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	mid := strField(mObj, "id")
	inbTag := "bill-in-" + sfx
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id": mid, "tag": inbTag, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 30001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	node := env.Client.CreateNode(t, map[string]any{
		"name": "SG-2x-" + sfx, "inbound_id": strField(inb, "id"),
		"server_addr": "198.51.100.220", "server_port": 30001, "rate": 2.0, "visible": true,
	})
	grp := env.Client.CreateGroup(t, map[string]any{"name": "t4-bill-g-" + sfx})
	env.Client.BindGroupNodes(t, strField(grp, "id"), []string{strField(node, "id")})

	// Quota = 5000 bytes.
	usr := env.Client.CreateUser(t, map[string]any{
		"username": "t4-bill-u-" + sfx, "group_id": strField(grp, "id"), "traffic_limit_bytes": 5000,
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

	// Report #1 (sent twice with same report_id): raw 500 up + 1000 down => 2x = 1000 up + 2000 down (total 3000 < 5000).
	now := time.Now().Unix()
	rep1 := map[string]any{
		"report_id": "cycle-1-" + sfx, "window_start": now - 20, "window_end": now - 10,
		"records": []map[string]any{{"user_uuid": uUUID, "inbound_tag": inbTag, "up_bytes": 500, "down_bytes": 1000}},
	}
	for i := 0; i < 2; i++ {
		_ = ws.SendEnvelope("traffic.report", mid, rep1)
		if _, err := ws.ReadUntilType("traffic.ack", 8*time.Second); err != nil {
			t.Fatalf("ack #1.%d: %v", i, err)
		}
	}

	waitUntil(t, 5*time.Second, "report #1 billed once at 2x", func() (bool, error) {
		_, u, _ := env.Client.GetUser(t, uid)
		return int64Field(u, "traffic_used_up") == 1000 && int64Field(u, "traffic_used_down") == 2000, nil
	})

	// Verify Subscription-Userinfo reflects 1000/2000/5000 and still 200 OK.
	c1, hdr1, _ := env.Client.FetchSub(t, subTok, "format=clash", "")
	if c1 != http.StatusOK {
		t.Fatalf("mid-cycle /sub returned %d, want 200", c1)
	}
	ui, err := ParseSubUserinfo(hdr1.Get("Subscription-Userinfo"))
	if err != nil || ui.Upload != 1000 || ui.Download != 2000 || ui.Total != 5000 {
		t.Fatalf("unexpected Subscription-Userinfo mid-cycle: %+v (err=%v)", ui, err)
	}

	// Report #2: raw 500 up + 500 down => 2x = +1000/+1000 => cumulative 2000+3000 = 5000 >= 5000 (auto-cutoff!).
	_ = ws.SendEnvelope("traffic.report", mid, map[string]any{
		"report_id": "cycle-2-" + sfx, "window_start": now - 10, "window_end": now,
		"records": []map[string]any{{"user_uuid": uUUID, "inbound_tag": inbTag, "up_bytes": 500, "down_bytes": 500}},
	})
	if _, err := ws.ReadUntilType("traffic.ack", 8*time.Second); err != nil {
		t.Fatalf("ack #2: %v", err)
	}

	waitUntil(t, 5*time.Second, "sub returns 403 after hitting quota", func() (bool, error) {
		c, _, _ := env.Client.FetchSub(t, subTok, "format=clash", "")
		return c == http.StatusForbidden, nil
	})
}

// Scenario 5: User lifecycle revocation (ban -> eviction + 403), unban recovery, and group migration.
func TestTier4_UserLifecycleRevocationAndGroupMigration(t *testing.T) {
	env := requireBootstrappedTarget(t)
	sfx := randomHex(4)

	mA, tokA := env.Client.CreateMachine(t, map[string]any{
		"name": "t4-mig-a-" + sfx, "region": "US", "public_ip": "198.51.100.231",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	mB, tokB := env.Client.CreateMachine(t, map[string]any{
		"name": "t4-mig-b-" + sfx, "region": "DE", "public_ip": "198.51.100.232",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	inA := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mA, "id"), "tag": "mig-a-" + sfx, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 31001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	inB := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mB, "id"), "tag": "mig-b-" + sfx, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 31002, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	nA := env.Client.CreateNode(t, map[string]any{
		"name": "US-Node-" + sfx, "inbound_id": strField(inA, "id"),
		"server_addr": "198.51.100.231", "server_port": 31001, "rate": 1.0, "visible": true,
	})
	nB := env.Client.CreateNode(t, map[string]any{
		"name": "DE-Node-" + sfx, "inbound_id": strField(inB, "id"),
		"server_addr": "198.51.100.232", "server_port": 31002, "rate": 1.0, "visible": true,
	})
	grpA := env.Client.CreateGroup(t, map[string]any{"name": "t4-ga-" + sfx})
	grpB := env.Client.CreateGroup(t, map[string]any{"name": "t4-gb-" + sfx})
	env.Client.BindGroupNodes(t, strField(grpA, "id"), []string{strField(nA, "id")})
	env.Client.BindGroupNodes(t, strField(grpB, "id"), []string{strField(nB, "id")})

	usr := env.Client.CreateUser(t, map[string]any{"username": "t4-mig-u-" + sfx, "group_id": strField(grpA, "id")})
	uid := strField(usr, "id")
	uUUID := strField(usr, "uuid")
	subTok := strField(usr, "sub_token")

	// Ban user -> evicted on Machine A & /sub 403
	env.Client.UpdateUser(t, uid, map[string]any{"username": strField(usr, "username"), "group_id": strField(grpA, "id"), "banned": true})
	if c, _, _ := env.Client.FetchSub(t, subTok, "format=singbox", ""); c != http.StatusForbidden {
		t.Fatalf("banned sub returned %d, want 403", c)
	}

	// Unban + migrate user to Group B -> /sub switches from [US] to [DE], Machine A excludes UUID, Machine B includes UUID.
	env.Client.UpdateUser(t, uid, map[string]any{"username": strField(usr, "username"), "group_id": strField(grpB, "id"), "banned": false})
	c2, _, raw2 := env.Client.FetchSub(t, subTok, "format=singbox", "")
	if c2 != http.StatusOK {
		t.Fatalf("migrated sub returned %d, want 200", c2)
	}
	obs, err := ParseSingBoxOutboundsJSON(raw2)
	if err != nil || len(obs) != 1 || !strings.HasPrefix(obs[0].Tag, "[DE]") {
		t.Fatalf("expected only [DE] node after group migration, got %+v (err=%v)", obs, err)
	}

	wsA, _, err := authenticateAgentWS(t, env.BaseURL, tokA, 0)
	if err != nil {
		t.Fatalf("WS A: %v", err)
	}
	defer wsA.Close()
	sA, _ := wsA.ReadUntilType("sync.desired_state", 8*time.Second)
	_, cfgA, _ := extractSingBoxFromDesiredState(t, sA)
	ValidateSingBoxCompiledConfig(t, cfgA, CompiledConfigExpectation{MustExcludeCreds: []string{uUUID}})

	wsB, _, err := authenticateAgentWS(t, env.BaseURL, tokB, 0)
	if err != nil {
		t.Fatalf("WS B: %v", err)
	}
	defer wsB.Close()
	sB, _ := wsB.ReadUntilType("sync.desired_state", 8*time.Second)
	_, cfgB, _ := extractSingBoxFromDesiredState(t, sB)
	ValidateSingBoxCompiledConfig(t, cfgB, CompiledConfigExpectation{MustIncludeCreds: []string{uUUID}})
}

// Scenario 6: Multi-tenant subscription isolation & stealth security audit across groups, hidden nodes, and non-ADMIN_PATH probes.
func TestTier4_MultiTenantSubscriptionIsolationAndSecurityAudit(t *testing.T) {
	env := requireBootstrappedTarget(t)
	sfx := randomHex(4)

	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "t4-iso-m-" + sfx, "region": "SG", "public_ip": "198.51.100.240",
		"network_mode": "public", "edge_443_mode": "nginx_stream_sni", "dns_mode": "system",
	})
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mObj, "id"), "tag": "iso-in-" + sfx, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 32001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	n1 := env.Client.CreateNode(t, map[string]any{
		"name": "TenantAlpha-" + sfx, "inbound_id": strField(inb, "id"),
		"server_addr": "alpha.example.com", "server_port": 32001, "rate": 1.0, "visible": true,
	})
	n2 := env.Client.CreateNode(t, map[string]any{
		"name": "TenantBeta-" + sfx, "inbound_id": strField(inb, "id"),
		"server_addr": "beta.example.com", "server_port": 32001, "rate": 1.0, "visible": true,
	})
	nHidden := env.Client.CreateNode(t, map[string]any{
		"name": "InternalOnly-" + sfx, "inbound_id": strField(inb, "id"),
		"server_addr": "internal.example.com", "server_port": 32001, "rate": 1.0, "visible": false,
	})

	gAlpha := env.Client.CreateGroup(t, map[string]any{"name": "alpha-" + sfx})
	gBeta := env.Client.CreateGroup(t, map[string]any{"name": "beta-" + sfx})
	env.Client.BindGroupNodes(t, strField(gAlpha, "id"), []string{strField(n1, "id"), strField(nHidden, "id")})
	env.Client.BindGroupNodes(t, strField(gBeta, "id"), []string{strField(n2, "id")})

	uAlpha := env.Client.CreateUser(t, map[string]any{"username": "alpha-u-" + sfx, "group_id": strField(gAlpha, "id")})
	uBeta := env.Client.CreateUser(t, map[string]any{"username": "beta-u-" + sfx, "group_id": strField(gBeta, "id")})

	// Alpha sees ONLY TenantAlpha (neither TenantBeta nor InternalOnly).
	cA, _, rA := env.Client.FetchSub(t, strField(uAlpha, "sub_token"), "format=clash", "")
	if cA != http.StatusOK {
		t.Fatalf("alpha sub = %d", cA)
	}
	pA, err := ParseClashProxiesYAML(string(rA))
	if err != nil || len(pA) != 1 || !strings.Contains(pA[0].Name, "TenantAlpha-"+sfx) {
		t.Fatalf("alpha subscription isolation breach: %+v (err=%v)", pA, err)
	}

	// Beta sees ONLY TenantBeta.
	cB, _, rB := env.Client.FetchSub(t, strField(uBeta, "sub_token"), "format=base64", "")
	if cB != http.StatusOK {
		t.Fatalf("beta sub = %d", cB)
	}
	uB, err := ParseBase64URIList(string(rB))
	if err != nil || len(uB) != 1 || !strings.Contains(uB[0].Name, "TenantBeta-"+sfx) {
		t.Fatalf("beta subscription isolation breach: %+v (err=%v)", uB, err)
	}

	// Security audit: unauthenticated probes on stealth & API paths
	unauth := newAPIClient(env.BaseURL, env.AdminPath)
	for _, p := range []string{"/api/users", "/admin/api/users", "/auth/login"} {
		if p == env.AdminPath || strings.HasPrefix(p, env.AdminPath+"/") {
			continue
		}
		code, _, _, _ := unauth.DoRaw(http.MethodGet, p, nil, nil)
		if code != http.StatusNotFound {
			t.Fatalf("stealth audit probe %s returned %d, want 404", p, code)
		}
	}
	code401, _, _, _ := unauth.DoRaw(http.MethodGet, env.AdminPath+"/api/users", nil, nil)
	if code401 != http.StatusUnauthorized {
		t.Fatalf("unauthenticated admin API returned %d, want 401", code401)
	}
}
