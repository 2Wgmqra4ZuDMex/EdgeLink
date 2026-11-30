//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ============================================================================
// Tier 2 Data Plane Boundary & Negative Tests (E5–E8: 20 tests)
// ============================================================================

// --- E5 Boundaries (5 tests) ---

func TestTier2_E5_DuplicateUserGroupNameRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	gName := "t2-dup-grp-" + randomHex(4)
	env.Client.CreateGroup(t, map[string]any{"name": gName})

	route := env.Client.resolveGroupsRoute(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api(route), map[string]any{"name": gName}, nil)
	if err != nil {
		t.Fatalf("POST duplicate group: %v", err)
	}
	if code != http.StatusBadRequest && code != http.StatusConflict {
		t.Fatalf("duplicate group name returned %d, want 400/409 (body=%s)", code, string(raw))
	}
}

func TestTier2_E5_InvalidNodeRateOrPortRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "t2-node-m-" + randomHex(4), "region": "US", "public_ip": "198.51.100.161",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mObj, "id"), "tag": "t2-node-in-" + randomHex(3),
		"protocol": "trojan", "listen": "0.0.0.0", "listen_port": 23001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	iid := strField(inb, "id")

	badNodes := []map[string]any{
		{"name": "neg-rate", "inbound_id": iid, "server_addr": "a.example.com", "server_port": 443, "rate": -1.0, "visible": true},
		{"name": "bad-port-0", "inbound_id": iid, "server_addr": "a.example.com", "server_port": 0, "rate": 1.0, "visible": true},
		{"name": "bad-port-hi", "inbound_id": iid, "server_addr": "a.example.com", "server_port": 70000, "rate": 1.0, "visible": true},
	}
	for _, p := range badNodes {
		code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api("/nodes"), p, nil)
		if err != nil {
			t.Fatalf("POST /nodes: %v", err)
		}
		if code != http.StatusBadRequest && code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid node %v returned %d, want 400/422 (body=%s)", p, code, string(raw))
		}
	}
}

func TestTier2_E5_NodeWithMissingInboundRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api("/nodes"), map[string]any{
		"name": "orphan-node", "inbound_id": "nonexistent-inbound-" + randomHex(4),
		"server_addr": "a.example.com", "server_port": 443, "rate": 1.0, "visible": true,
	}, nil)
	if err != nil {
		t.Fatalf("POST /nodes: %v", err)
	}
	if code != http.StatusBadRequest && code != http.StatusNotFound && code != http.StatusUnprocessableEntity {
		t.Fatalf("node with nonexistent inbound_id returned %d, want 400/404/422 (body=%s)", code, string(raw))
	}
}

func TestTier2_E5_BindMissingNodeToGroupRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	grp := env.Client.CreateGroup(t, map[string]any{"name": "t2-bind-g-" + randomHex(4)})
	route := env.Client.resolveGroupsRoute(t)
	ep := env.Client.api(route + "/" + url.PathEscape(strField(grp, "id")) + "/nodes")
	code, _, raw, err := env.Client.DoRaw(http.MethodPut, ep, map[string]any{
		"node_ids": []string{"nonexistent-node-" + randomHex(4)},
	}, nil)
	if err == nil && code == http.StatusMethodNotAllowed {
		code, _, raw, err = env.Client.DoRaw(http.MethodPost, ep, map[string]any{
			"node_ids": []string{"nonexistent-node-" + randomHex(4)},
		}, nil)
	}
	if err != nil {
		t.Fatalf("bind missing node: %v", err)
	}
	if code != http.StatusBadRequest && code != http.StatusNotFound && code != http.StatusUnprocessableEntity {
		t.Fatalf("binding nonexistent node_id returned %d, want 400/404/422 (body=%s)", code, string(raw))
	}
}

func TestTier2_E5_DeleteGroupWithUsersHandledCleanly(t *testing.T) {
	env := requireBootstrappedTarget(t)
	grp := env.Client.CreateGroup(t, map[string]any{"name": "t2-delg-" + randomHex(4)})
	gid := strField(grp, "id")
	_ = env.Client.CreateUser(t, map[string]any{"username": "t2-delg-u-" + randomHex(4), "group_id": gid})

	route := env.Client.resolveGroupsRoute(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodDelete, env.Client.api(route+"/"+url.PathEscape(gid)), nil, nil)
	if err != nil {
		t.Fatalf("DELETE group: %v", err)
	}
	// Must never 500 due to SQLite FK constraint; should reject cleanly (400/409).
	if code >= 500 {
		t.Fatalf("deleting group with active users caused 5xx (%d): %s", code, string(raw))
	}
	if code != http.StatusBadRequest && code != http.StatusConflict {
		t.Fatalf("expected 400/409 when deleting group with users, got %d (body=%s)", code, string(raw))
	}
}

// --- E6 Boundaries (5 tests) ---

func TestTier2_E6_DuplicateUsernameRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	grp := env.Client.CreateGroup(t, map[string]any{"name": "t2-dupu-g-" + randomHex(4)})
	uname := "t2-dupuser-" + randomHex(4)
	env.Client.CreateUser(t, map[string]any{"username": uname, "group_id": strField(grp, "id")})

	code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api("/users"), map[string]any{
		"username": uname, "group_id": strField(grp, "id"),
	}, nil)
	if err != nil {
		t.Fatalf("POST duplicate user: %v", err)
	}
	if code != http.StatusBadRequest && code != http.StatusConflict {
		t.Fatalf("duplicate username returned %d, want 400/409 (body=%s)", code, string(raw))
	}
}

func TestTier2_E6_UserWithMissingGroupRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api("/users"), map[string]any{
		"username": "t2-nogrp-" + randomHex(4),
		"group_id": "nonexistent-group-" + randomHex(4),
	}, nil)
	if err != nil {
		t.Fatalf("POST user with missing group: %v", err)
	}
	if code != http.StatusBadRequest && code != http.StatusNotFound && code != http.StatusUnprocessableEntity {
		t.Fatalf("user with missing group_id returned %d, want 400/404/422 (body=%s)", code, string(raw))
	}
}

func TestTier2_E6_BannedUserExcludedFromCompiledConfig(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username": "u-ban-" + randomHex(2),
		"group_id": fix.GroupID,
		"banned":   true,
	})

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
		MustExcludeCreds: []string{fix.UserUUID},
		MinInboundCount:  3,
	})
}

func TestTier2_E6_ExpiredUserExcludedFromCompiledConfig(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username":   "u-exp-" + randomHex(2),
		"group_id":   fix.GroupID,
		"expired_at": time.Now().Add(-60 * time.Second).Unix(),
	})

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
		MustExcludeCreds: []string{fix.UserUUID},
		MinInboundCount:  3,
	})
}

func TestTier2_E6_OverQuotaUserExcludedFromCompiledConfig(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	// Set tight quota = 1000 bytes, then report exactly 1000 bytes (>= boundary).
	env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username":            "u-quota-" + randomHex(2),
		"group_id":            fix.GroupID,
		"traffic_limit_bytes": 1000,
	})

	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()

	// Drain initial sync
	if _, err := ws.ReadUntilType("sync.desired_state", 8*time.Second); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	now := time.Now().Unix()
	if err := ws.SendEnvelope("traffic.report", fix.MachineID, map[string]any{
		"report_id":    "quota-hit-" + randomHex(6),
		"window_start": now - 10,
		"window_end":   now,
		"records": []map[string]any{
			{"user_uuid": fix.UserUUID, "inbound_tag": fix.TrojanInbTag, "up_bytes": 400, "down_bytes": 600},
		},
	}); err != nil {
		t.Fatalf("send traffic.report: %v", err)
	}
	if _, err := ws.ReadUntilType("traffic.ack", 8*time.Second); err != nil {
		t.Fatalf("wait traffic.ack: %v", err)
	}

	// Reconnect with applied_version=0 or read pushed sync.desired_state to inspect compiled config.
	ws2, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS2 auth: %v", err)
	}
	defer ws2.Close()
	syncEnv, err := ws2.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("read updated sync.desired_state: %v", err)
	}
	_, cfgJSON, _ := extractSingBoxFromDesiredState(t, syncEnv)
	ValidateSingBoxCompiledConfig(t, cfgJSON, CompiledConfigExpectation{
		MustExcludeCreds: []string{fix.UserUUID},
		MinInboundCount:  3,
	})
}

// --- E7 Boundaries (5 tests) ---

func TestTier2_E7_UnknownSubTokenDenied(t *testing.T) {
	env := requireBootstrappedTarget(t)
	code, _, raw := env.Client.FetchSub(t, "unknown-sub-token-"+randomHex(8), "format=clash", "")
	if code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("unknown sub token returned %d, want 403/404 (body=%s)", code, string(raw))
	}
	if strings.Contains(string(raw), "proxies:") {
		t.Fatal("denied subscription must not output proxies")
	}
}

func TestTier2_E7_BannedUserSubReturns403(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username": "u-bansub-" + randomHex(2),
		"group_id": fix.GroupID,
		"banned":   true,
	})
	for _, fmtQ := range []string{"format=clash", "format=singbox", "format=base64"} {
		code, _, raw := env.Client.FetchSub(t, fix.SubToken, fmtQ, "")
		if code != http.StatusForbidden {
			t.Fatalf("banned user /sub (%s) returned %d, want 403 (body=%s)", fmtQ, code, string(raw))
		}
	}
}

func TestTier2_E7_ExpiredOrOverQuotaSubReturns403(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username":   "u-expsub-" + randomHex(2),
		"group_id":   fix.GroupID,
		"expired_at": time.Now().Add(-5 * time.Second).Unix(),
	})
	code, _, _ := env.Client.FetchSub(t, fix.SubToken, "format=clash", "")
	if code != http.StatusForbidden {
		t.Fatalf("expired user /sub returned %d, want 403", code)
	}

	// Restore expiry, exhaust quota.
	env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username":            "u-expsub-" + randomHex(2),
		"group_id":            fix.GroupID,
		"expired_at":          0,
		"traffic_limit_bytes": 500,
	})
	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()
	now := time.Now().Unix()
	_ = ws.SendEnvelope("traffic.report", fix.MachineID, map[string]any{
		"report_id": "sub-quota-" + randomHex(6), "window_start": now - 5, "window_end": now,
		"records": []map[string]any{{"user_uuid": fix.UserUUID, "inbound_tag": fix.TrojanInbTag, "up_bytes": 250, "down_bytes": 250}},
	})
	if _, err := ws.ReadUntilType("traffic.ack", 8*time.Second); err != nil {
		t.Fatalf("wait traffic.ack: %v", err)
	}

	code2, _, _ := env.Client.FetchSub(t, fix.SubToken, "format=singbox", "")
	if code2 != http.StatusForbidden {
		t.Fatalf("over-quota user /sub returned %d, want 403", code2)
	}
}

func TestTier2_E7_HiddenAndUnauthorizedNodesOmitted(t *testing.T) {
	env := requireBootstrappedTarget(t)
	sfx := randomHex(4)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "t2-vis-m-" + sfx, "region": "SG", "public_ip": "198.51.100.171",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mObj, "id"), "tag": "t2-vis-in-" + sfx,
		"protocol": "trojan", "listen": "0.0.0.0", "listen_port": 24001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	nVis := env.Client.CreateNode(t, map[string]any{
		"name": "VisibleNode-" + sfx, "inbound_id": strField(inb, "id"),
		"server_addr": "vis.example.com", "server_port": 24001, "rate": 1.0, "visible": true,
	})
	nHidden := env.Client.CreateNode(t, map[string]any{
		"name": "HiddenNode-" + sfx, "inbound_id": strField(inb, "id"),
		"server_addr": "hid.example.com", "server_port": 24001, "rate": 1.0, "visible": false,
	})
	nOtherGrp := env.Client.CreateNode(t, map[string]any{
		"name": "OtherGroupNode-" + sfx, "inbound_id": strField(inb, "id"),
		"server_addr": "other.example.com", "server_port": 24001, "rate": 1.0, "visible": true,
	})
	grp := env.Client.CreateGroup(t, map[string]any{"name": "t2-vis-g-" + sfx})
	// Bind both VisibleNode and HiddenNode, omit OtherGroupNode.
	env.Client.BindGroupNodes(t, strField(grp, "id"), []string{strField(nVis, "id"), strField(nHidden, "id")})
	_ = nOtherGrp

	usr := env.Client.CreateUser(t, map[string]any{"username": "t2-vis-u-" + sfx, "group_id": strField(grp, "id")})
	subTok := strField(usr, "sub_token")

	code, _, raw := env.Client.FetchSub(t, subTok, "format=singbox", "")
	if code != http.StatusOK {
		t.Fatalf("GET /sub status = %d, want 200", code)
	}
	obs, err := ParseSingBoxOutboundsJSON(raw)
	if err != nil {
		t.Fatalf("ParseSingBoxOutboundsJSON: %v", err)
	}
	if len(obs) != 1 || !strings.Contains(obs[0].Tag, "VisibleNode-"+sfx) {
		t.Fatalf("expected only VisibleNode, got %+v", obs)
	}
	body := string(raw)
	if strings.Contains(body, "HiddenNode-") || strings.Contains(body, "OtherGroupNode-") {
		t.Fatalf("subscription leaked hidden or unauthorized node: %s", body)
	}
}

func TestTier2_E7_DisabledInboundOmittedAndBadFormatHandled(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	// Disable Trojan inbound
	uCode, _, _, err := env.Client.DoRaw(http.MethodPut, env.Client.api("/inbounds/"+url.PathEscape(fix.TrojanInbID)), map[string]any{
		"machine_id":    fix.MachineID,
		"tag":           "in-trojan-disabled",
		"protocol":      "trojan",
		"listen":        "0.0.0.0",
		"listen_port":   19443,
		"tls_mode":      "acme_cert",
		"settings_json": "{}",
		"enabled":       false,
	}, nil)
	if err != nil || uCode != http.StatusOK {
		t.Fatalf("disable inbound failed: code=%d err=%v", uCode, err)
	}

	code, _, raw := env.Client.FetchSub(t, fix.SubToken, "format=singbox", "")
	if code != http.StatusOK {
		t.Fatalf("GET /sub status = %d", code)
	}
	obs, err := ParseSingBoxOutboundsJSON(raw)
	if err != nil {
		t.Fatalf("ParseSingBoxOutboundsJSON: %v", err)
	}
	for _, ob := range obs {
		if ob.Type == "trojan" {
			t.Fatalf("disabled trojan inbound appeared in subscription: %+v", ob)
		}
	}

	badCode, _, badRaw := env.Client.FetchSub(t, fix.SubToken, "format=nonexistent_format_xyz", "")
	if badCode >= 500 {
		t.Fatalf("unknown format caused 5xx (%d): %s", badCode, string(badRaw))
	}
}

// --- E8 Boundaries (5 tests) ---

func TestTier2_E8_TrafficReportIdempotentOnDuplicateReportID(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()

	repID := "idem-rep-" + randomHex(8)
	now := time.Now().Unix()
	payload := map[string]any{
		"report_id":    repID,
		"window_start": now - 30,
		"window_end":   now,
		"records": []map[string]any{
			{"user_uuid": fix.UserUUID, "inbound_tag": fix.VLESSInbTag, "up_bytes": 1234, "down_bytes": 5678},
		},
	}

	// Send exact same report_id 3 times.
	for i := 0; i < 3; i++ {
		if err := ws.SendEnvelope("traffic.report", fix.MachineID, payload); err != nil {
			t.Fatalf("send traffic.report #%d: %v", i+1, err)
		}
		ack, err := ws.ReadUntilType("traffic.ack", 8*time.Second)
		if err != nil {
			t.Fatalf("read traffic.ack #%d: %v", i+1, err)
		}
		var ap map[string]any
		_ = json.Unmarshal(ack.Payload, &ap)
		if strField(ap, "report_id") != repID {
			t.Fatalf("ack #%d report_id = %q, want %q", i+1, strField(ap, "report_id"), repID)
		}
	}

	// Give server brief moment to ensure no duplicate async billing happens, then verify exact 1x charge.
	time.Sleep(300 * time.Millisecond)
	_, u, _ := env.Client.GetUser(t, fix.UserID)
	if int64Field(u, "traffic_used_up") != 1234 || int64Field(u, "traffic_used_down") != 5678 {
		t.Fatalf("duplicate report_id caused wrong billing: up=%d down=%d, want up=1234 down=5678",
			int64Field(u, "traffic_used_up"), int64Field(u, "traffic_used_down"))
	}
}

func TestTier2_E8_RolledBackApplyResultPreservesAppliedVersion(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()

	syncEnv, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("read sync.desired_state: %v", err)
	}
	v1, _, _ := extractSingBoxFromDesiredState(t, syncEnv)

	// Apply v1 successfully
	_ = ws.SendEnvelope("apply.result", fix.MachineID, map[string]any{
		"desired_version": v1, "status": "applied", "error_message": "",
	})
	waitUntil(t, 5*time.Second, "applied_version == v1", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		return int64Field(m, "applied_version") == v1, nil
	})

	// Trigger v2 via machine update
	env.Client.UpdateMachine(t, fix.MachineID, map[string]any{
		"name": "rb-m-" + randomHex(3), "region": "US", "public_ip": "203.0.113.88",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "unbound_local",
	})
	sync2, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("read v2 sync.desired_state: %v", err)
	}
	v2, _, _ := extractSingBoxFromDesiredState(t, sync2)
	if v2 <= v1 {
		t.Fatalf("expected v2 > v1, got v1=%d v2=%d", v1, v2)
	}

	errMsg := "sing-box check failed: invalid inbound config"
	_ = ws.SendEnvelope("apply.result", fix.MachineID, map[string]any{
		"desired_version": v2,
		"status":          "rolled_back",
		"error_message":   errMsg,
	})

	waitUntil(t, 5*time.Second, "last_error recorded while applied_version remains v1", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		return strings.Contains(strField(m, "last_error"), "sing-box check failed") &&
			int64Field(m, "applied_version") == v1, nil
	})
}

func TestTier2_E8_AgentKeepsOldSingBoxWhenCheckFails(t *testing.T) {
	env := requireBootstrappedTarget(t)
	agentBin := requireAgentBin(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	// Start agent with FailPattern matching a marker we'll introduce in v2 ("bad-trigger-tag").
	ag := startSpawnedAgent(t, agentBin, agentOptions{
		ServerBaseURL: env.BaseURL,
		MachineToken:  fix.MachineTok,
		FailPattern:   "bad-trigger-tag",
	})

	var initialPID string
	var v1 int64
	waitUntil(t, 15*time.Second, "initial sing-box running and v1 applied", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		v1 = int64Field(m, "applied_version")
		initialPID = ag.ReadStubPID()
		return v1 > 0 && v1 == int64Field(m, "desired_version") && initialPID != "", nil
	})

	// Add an inbound whose tag triggers stub `sing-box check -c` failure.
	env.Client.CreateInbound(t, map[string]any{
		"machine_id": fix.MachineID, "tag": "bad-trigger-tag-" + randomHex(3),
		"protocol": "trojan", "listen": "0.0.0.0", "listen_port": 25001,
		"tls_mode": "none", "settings_json": "{}", "enabled": true,
	})

	waitUntil(t, 15*time.Second, "agent reports rolled_back while keeping old applied_version & PID", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		if strField(m, "last_error") == "" {
			return false, nil
		}
		if int64Field(m, "applied_version") != v1 {
			t.Fatalf("applied_version changed on failed check: got %d want %d", int64Field(m, "applied_version"), v1)
		}
		return true, nil
	})

	if pidNow := ag.ReadStubPID(); pidNow != initialPID {
		t.Fatalf("sing-box PID changed on check failure (old=%q, now=%q); old process should stay alive!", initialPID, pidNow)
	}
}

func TestTier2_E8_AgentSurvivesServerOutageAndReconnects(t *testing.T) {
	srvBin := requireSpawnedServerBin(t)
	agentBin := requireAgentBin(t)

	cfg := serverConfig{
		ListenAddr:   allocFreeAddr(t),
		DBPath:       t.TempDir() + "/outage.db",
		AdminPath:    "/adm_" + randomHex(6),
		MasterSecret: randomHex(16),
	}
	srv := startSpawnedServerWithConfig(t, srvBin, cfg)
	env := &targetEnv{
		BaseURL: srv.BaseURL(), AdminPath: cfg.AdminPath, AdminUser: "admin", AdminPass: "Outage#Test2026!",
	}
	env.Client = newAPIClient(env.BaseURL, env.AdminPath)
	env.BootstrapAndLogin(t)

	fix := setupThreeProtoFixture(t, env, "US", "system")
	ag := startSpawnedAgent(t, agentBin, agentOptions{
		ServerBaseURL: env.BaseURL,
		MachineToken:  fix.MachineTok,
		UseStub:       true,
	})

	var pidBefore string
	waitUntil(t, 15*time.Second, "agent online and sing-box started", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		pidBefore = ag.ReadStubPID()
		return int64Field(m, "applied_version") > 0 && pidBefore != "", nil
	})

	// Kill center server (simulate outage)
	srv.Stop()
	time.Sleep(1500 * time.Millisecond)

	// Verify agent kept sing-box running untouched during outage
	if pidDuring := ag.ReadStubPID(); pidDuring != pidBefore {
		t.Fatalf("sing-box PID changed during center outage: before=%q during=%q", pidBefore, pidDuring)
	}

	// Restart center server on same address & DB
	if err := srv.Start(); err != nil {
		t.Fatalf("restart server: %v", err)
	}
	env.LoginWithAdmin(t)

	// Agent must reconnect automatically and become online again
	waitUntil(t, 15*time.Second, "agent auto-reconnects after center restart", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		return strField(m, "status") == "online", nil
	})
}

func TestTier2_E8_MalformedWSMessageOrUnauthFrameRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, mTok := env.Client.CreateMachine(t, map[string]any{
		"name": "t2-malws-" + randomHex(4), "region": "US", "public_ip": "198.51.100.180",
		"network_mode": "public", "edge_443_mode": "nginx_stream_sni", "dns_mode": "system",
	})
	mid := strField(mObj, "id")

	assertRejectedFrame := func(label string, env *WSEnvelope, err error) {
		t.Helper()
		if err == nil {
			if env.Type == "auth.welcome" || env.Type == "traffic.ack" || env.Type == "sync.desired_state" {
				t.Fatalf("%s unexpectedly accepted with envelope %q: %s", label, env.Type, string(env.Payload))
			}
			return
		}
		if isCloseOrEOF(err) {
			return
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return
		}
		t.Fatalf("%s returned unexpected error %T: %v", label, err, err)
	}

	// 1. Unauthenticated traffic.report before auth.hello must be rejected or ignored (never acked/welcomed).
	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	ws1, err := DialWS(ctx1, toWSURL(env.BaseURL)+"/agent/ws", http.Header{
		"Authorization":   []string{"Bearer " + mTok},
		"X-Machine-Token": []string{mTok},
	})
	if err != nil {
		t.Fatalf("DialWS #1: %v", err)
	}
	if err := ws1.SendEnvelope("traffic.report", mid, map[string]any{
		"report_id":    "unauth-rep-" + randomHex(4),
		"window_start": time.Now().Unix() - 10,
		"window_end":   time.Now().Unix(),
		"records":      []any{},
	}); err != nil {
		_ = ws1.Close()
		t.Fatalf("send unauth traffic.report: %v", err)
	}
	env1, err1 := ws1.ReadEnvelope(2 * time.Second)
	_ = ws1.Close()
	assertRejectedFrame("unauthenticated traffic.report before auth.hello", env1, err1)

	// 2. Malformed JSON text frame must not crash or yield welcome/ack.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	ws2, err := DialWS(ctx2, toWSURL(env.BaseURL)+"/agent/ws", http.Header{
		"Authorization":   []string{"Bearer " + mTok},
		"X-Machine-Token": []string{mTok},
	})
	if err != nil {
		t.Fatalf("DialWS #2: %v", err)
	}
	if err := ws2.SendRawText("{not-valid-json"); err != nil {
		_ = ws2.Close()
		t.Fatalf("send malformed WS frame: %v", err)
	}
	env2, err2 := ws2.ReadEnvelope(2 * time.Second)
	_ = ws2.Close()
	assertRejectedFrame("malformed JSON WS frame", env2, err2)

	// 3. Server must still remain completely healthy and accept valid WS auth afterward.
	c, _, _, err := env.Client.DoRaw(http.MethodGet, "/healthz", nil, nil)
	if err != nil || c != http.StatusOK {
		t.Fatalf("server unhealthy after malformed WS frame: code=%d err=%v", c, err)
	}
	wsOK, welcome, err := authenticateAgentWS(t, env.BaseURL, mTok, 0)
	if err != nil {
		t.Fatalf("valid WS auth failed after malformed/unauth frames: %v", err)
	}
	_ = wsOK.Close()
	if welcome.Type != "auth.welcome" {
		t.Fatalf("expected auth.welcome on valid follow-up WS auth, got %q", welcome.Type)
	}
}
