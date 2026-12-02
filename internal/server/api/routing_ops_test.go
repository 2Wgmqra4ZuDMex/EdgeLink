package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/compiler"
)

func assertNoSecretLeak(t *testing.T, body string) {
	t.Helper()
	lower := strings.ToLower(body)
	for _, forbidden := range []string{
		"secret_enc",
		"private_key",
		"entry_private_key",
		"target_private_key",
		"shared_token",
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("response JSON leaked secret field %q: %s", forbidden, body)
		}
	}
}

func getMachineDesiredVersion(t *testing.T, srv *Server, authHdr map[string]string, machineID string) int64 {
	t.Helper()
	rec := doReq(t, srv, http.MethodGet, srv.AdminPath()+"/api/machines/"+machineID, nil, authHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET machine %s = %d: %s", machineID, rec.Code, rec.Body.String())
	}
	var m domain.Machine
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("unmarshal machine: %v", err)
	}
	return m.DesiredVersion
}

func TestRoutingAndOpsAPI(t *testing.T) {
	srv, st, hub, masterKey := newTestAPIServer(t, "/el-routex")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// 1. Stealth 404 & auth checks on new routing endpoints.
	for _, p := range []string{"/api/outbounds", "/api/route-rules", "/api/reverse-tunnels"} {
		if rec := doReq(t, srv, http.MethodGet, p, nil, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("stealth GET %s = %d, want 404", p, rec.Code)
		}
		if rec := doReq(t, srv, http.MethodGet, "/el-routex"+p, nil, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth GET %s = %d, want 401", "/el-routex"+p, rec.Code)
		}
	}

	// Create two machines: Entry (public) and Target (nat_reverse) + one extra machine.
	createMachine := func(name, netMode string, opsSSH bool) (id, mToken string) {
		rec := doReq(t, srv, http.MethodPost, "/el-routex/api/machines", map[string]any{
			"name":            name,
			"region":          "US",
			"public_ip":       "203.0.113.10",
			"network_mode":    netMode,
			"ops_ssh_enabled": opsSSH,
		}, authHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create machine %s = %d: %s", name, rec.Code, rec.Body.String())
		}
		var resp struct {
			ID           string `json:"id"`
			MachineToken string `json:"machine_token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return resp.ID, resp.MachineToken
	}

	entryID, entryToken := createMachine("entry-edge", "public", true)
	targetID, _ := createMachine("target-nat", "nat_reverse", true)
	otherID, _ := createMachine("other-edge", "public", false)

	// Create target inbound on targetID and another inbound on otherID.
	createInbound := func(machineID, tag string, port int) string {
		rec := doReq(t, srv, http.MethodPost, "/el-routex/api/inbounds", map[string]any{
			"machine_id":  machineID,
			"tag":         tag,
			"protocol":    "vless",
			"listen":      "127.0.0.1",
			"listen_port": port,
			"tls_mode":    "none",
		}, authHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create inbound %s = %d: %s", tag, rec.Code, rec.Body.String())
		}
		var inb domain.Inbound
		_ = json.Unmarshal(rec.Body.Bytes(), &inb)
		return inb.ID
	}
	targetInboundID := createInbound(targetID, "vless-nat-in", 20443)
	otherInboundID := createInbound(otherID, "vless-other-in", 21443)

	// =========================================================================
	// 2. Outbounds CRUD, detour cycle checks, conflict on delete, version bump
	// =========================================================================
	vEntryBefore := getMachineDesiredVersion(t, srv, authHdr, entryID)

	// Invalid outbound requests.
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/outbounds", map[string]any{
		"machine_id": entryID,
		"tag":        "",
		"type":       "socks",
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty tag outbound = %d, want 400", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/outbounds", map[string]any{
		"machine_id": entryID,
		"tag":        "bad-type",
		"type":       "vmess",
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid type outbound = %d, want 400", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/outbounds", map[string]any{
		"machine_id":    entryID,
		"tag":           "bad-json",
		"type":          "socks",
		"settings_json": "[1,2]",
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("non-object settings_json = %d, want 400", rec.Code)
	}

	// Create outbound A (socks) on entryID.
	outARec := doReq(t, srv, http.MethodPost, "/el-routex/api/outbounds", map[string]any{
		"machine_id":    entryID,
		"tag":           "socks-a",
		"type":          "socks",
		"settings_json": `{"server":"127.0.0.1","server_port":1080}`,
	}, authHdr)
	if outARec.Code != http.StatusCreated {
		t.Fatalf("create outbound A = %d: %s", outARec.Code, outARec.Body.String())
	}
	var outA domain.Outbound
	_ = json.Unmarshal(outARec.Body.Bytes(), &outA)

	vEntryAfterCreate := getMachineDesiredVersion(t, srv, authHdr, entryID)
	if vEntryAfterCreate <= vEntryBefore {
		t.Fatalf("expected entry desired_version bump on outbound create (%d -> %d)", vEntryBefore, vEntryAfterCreate)
	}

	// Duplicate tag -> 409 Conflict.
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/outbounds", map[string]any{
		"machine_id": entryID,
		"tag":        "socks-a",
		"type":       "direct",
	}, authHdr); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate outbound tag = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// Create outbound B (wireguard) detouring through A.
	outBRec := doReq(t, srv, http.MethodPost, "/el-routex/api/outbounds", map[string]any{
		"machine_id":         entryID,
		"tag":                "wg-b",
		"type":               "wireguard",
		"detour_outbound_id": outA.ID,
		"settings_json":      `{"address":["10.0.0.2/32"],"private_key":"priv","peers":[{"address":"1.2.3.4","port":51820,"public_key":"pub"}]}`,
	}, authHdr)
	if outBRec.Code != http.StatusCreated {
		t.Fatalf("create outbound B = %d: %s", outBRec.Code, outBRec.Body.String())
	}
	var outB domain.Outbound
	_ = json.Unmarshal(outBRec.Body.Bytes(), &outB)

	// Create outbound C on targetID and reject cross-machine detour.
	outCRec := doReq(t, srv, http.MethodPost, "/el-routex/api/outbounds", map[string]any{
		"machine_id": targetID,
		"tag":        "direct-custom",
		"type":       "direct",
	}, authHdr)
	if outCRec.Code != http.StatusCreated {
		t.Fatalf("create outbound C = %d: %s", outCRec.Code, outCRec.Body.String())
	}
	var outC domain.Outbound
	_ = json.Unmarshal(outCRec.Body.Bytes(), &outC)

	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/outbounds", map[string]any{
		"machine_id":         entryID,
		"tag":                "cross-detour",
		"type":               "socks",
		"detour_outbound_id": outC.ID,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("cross-machine detour = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// Self-detour -> 400.
	if rec := doReq(t, srv, http.MethodPatch, "/el-routex/api/outbounds/"+outA.ID, map[string]any{
		"detour_outbound_id": outA.ID,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("self-detour = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// Detour cycle (A -> B while B -> A) -> 400 (even when disabled!).
	if rec := doReq(t, srv, http.MethodPatch, "/el-routex/api/outbounds/"+outA.ID, map[string]any{
		"detour_outbound_id": outB.ID,
		"enabled":            false,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("detour cycle = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// List outbounds with ?machine_id= filter.
	listOutRec := doReq(t, srv, http.MethodGet, "/el-routex/api/outbounds?machine_id="+entryID, nil, authHdr)
	if listOutRec.Code != http.StatusOK {
		t.Fatalf("GET /outbounds?machine_id= = %d: %s", listOutRec.Code, listOutRec.Body.String())
	}
	var entryOuts []domain.Outbound
	_ = json.Unmarshal(listOutRec.Body.Bytes(), &entryOuts)
	if len(entryOuts) != 2 {
		t.Fatalf("len(entryOuts) = %d, want 2", len(entryOuts))
	}

	// Deleting A while enabled outbound B detours through A -> 409 Conflict!
	if rec := doReq(t, srv, http.MethodDelete, "/el-routex/api/outbounds/"+outA.ID, nil, authHdr); rec.Code != http.StatusConflict {
		t.Fatalf("delete outbound A referenced by B = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// =========================================================================
	// 3. Route Rules CRUD & strict action:resolve / domain_strategy guard
	// =========================================================================
	// Reject action: "resolve" toward non-direct outbound (wg-b) on enabled: true AND enabled: false!
	for _, enabled := range []bool{true, false} {
		if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/route-rules", map[string]any{
			"machine_id":   entryID,
			"priority":     10,
			"outbound_tag": "wg-b",
			"match_json":   `{"domain_suffix":["example.com"],"action":"resolve"}`,
			"enabled":      enabled,
		}, authHdr); rec.Code != http.StatusBadRequest {
			t.Fatalf("action:resolve to wg-b (enabled=%v) = %d, want 400: %s", enabled, rec.Code, rec.Body.String())
		}
		if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/route-rules", map[string]any{
			"machine_id":   entryID,
			"priority":     10,
			"outbound_tag": "wg-b",
			"match_json":   `{"domain_suffix":["example.com"],"domain_strategy":"ipv4_only"}`,
			"enabled":      enabled,
		}, authHdr); rec.Code != http.StatusBadRequest {
			t.Fatalf("domain_strategy to wg-b (enabled=%v) = %d, want 400: %s", enabled, rec.Code, rec.Body.String())
		}
		// Built-in "block" / "reject" must also reject action:resolve & domain_strategy!
		if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/route-rules", map[string]any{
			"machine_id":   entryID,
			"priority":     11,
			"outbound_tag": "block",
			"match_json":   `{"domain":["ads.example.com"],"action":"resolve"}`,
			"enabled":      enabled,
		}, authHdr); rec.Code != http.StatusBadRequest {
			t.Fatalf("action:resolve to block (enabled=%v) = %d, want 400: %s", enabled, rec.Code, rec.Body.String())
		}
	}

	// Reject unknown outbound_tag.
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/route-rules", map[string]any{
		"machine_id":   entryID,
		"priority":     10,
		"outbound_tag": "does-not-exist",
		"match_json":   `{"domain":["a.com"]}`,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown outbound_tag = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// Create valid route rule targeting wg-b.
	ruleRec := doReq(t, srv, http.MethodPost, "/el-routex/api/route-rules", map[string]any{
		"machine_id":   entryID,
		"priority":     20,
		"outbound_tag": "wg-b",
		"match_json":   `{"domain_suffix":["example.org"]}`,
	}, authHdr)
	if ruleRec.Code != http.StatusCreated {
		t.Fatalf("create route rule = %d: %s", ruleRec.Code, ruleRec.Body.String())
	}
	var rule domain.RouteRule
	_ = json.Unmarshal(ruleRec.Body.Bytes(), &rule)

	// Allow action: "resolve" toward "direct".
	directRuleRec := doReq(t, srv, http.MethodPost, "/el-routex/api/route-rules", map[string]any{
		"machine_id":   entryID,
		"priority":     30,
		"outbound_tag": "direct",
		"match_json":   `{"domain_suffix":["cn"],"action":"resolve"}`,
	}, authHdr)
	if directRuleRec.Code != http.StatusCreated {
		t.Fatalf("create direct resolve rule = %d: %s", directRuleRec.Code, directRuleRec.Body.String())
	}
	var directRule domain.RouteRule
	_ = json.Unmarshal(directRuleRec.Body.Bytes(), &directRule)

	// Deleting wg-b while enabled route rule references "wg-b" -> 409 Conflict!
	if rec := doReq(t, srv, http.MethodDelete, "/el-routex/api/outbounds/"+outB.ID, nil, authHdr); rec.Code != http.StatusConflict {
		t.Fatalf("delete outbound wg-b referenced by rule = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// Update rule via PATCH to switch to "direct" with invalid action? No, switch to valid "socks-a", or disable it.
	if rec := doReq(t, srv, http.MethodPatch, "/el-routex/api/route-rules/"+rule.ID, map[string]any{
		"enabled": false,
	}, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("disable route rule = %d: %s", rec.Code, rec.Body.String())
	}
	// Trying to PATCH disabled rule with action:resolve toward wg-b must still return 400!
	if rec := doReq(t, srv, http.MethodPatch, "/el-routex/api/route-rules/"+rule.ID, map[string]any{
		"match_json": `{"action":"resolve"}`,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("PATCH disabled rule with action:resolve = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	// List route rules with ?machine_id= and GET /{id}.
	listRulesRec := doReq(t, srv, http.MethodGet, "/el-routex/api/route-rules?machine_id="+entryID, nil, authHdr)
	if listRulesRec.Code != http.StatusOK {
		t.Fatalf("GET /route-rules?machine_id= = %d: %s", listRulesRec.Code, listRulesRec.Body.String())
	}
	var entryRules []domain.RouteRule
	_ = json.Unmarshal(listRulesRec.Body.Bytes(), &entryRules)
	if len(entryRules) != 2 {
		t.Fatalf("len(entryRules) = %d, want 2", len(entryRules))
	}
	if rec := doReq(t, srv, http.MethodGet, "/el-routex/api/route-rules/"+directRule.ID, nil, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("GET /route-rules/{id} = %d: %s", rec.Code, rec.Body.String())
	}
	// Custom OutboundTypeDirect on targetID allows domain_strategy.
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/route-rules", map[string]any{
		"machine_id":   targetID,
		"priority":     5,
		"outbound_tag": "direct-custom",
		"match_json":   `{"domain_suffix":["lan"],"domain_strategy":"ipv4_only"}`,
	}, authHdr); rec.Code != http.StatusCreated {
		t.Fatalf("custom direct outbound domain_strategy = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	// Negative priority -> 400.
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/route-rules", map[string]any{
		"machine_id":   entryID,
		"priority":     -1,
		"outbound_tag": "direct",
		"match_json":   `{}`,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("negative priority = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// Now wg-b has no enabled route rule referencing it -> delete wg-b succeeds -> then delete socks-a succeeds!
	if rec := doReq(t, srv, http.MethodDelete, "/el-routex/api/outbounds/"+outB.ID, nil, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("delete wg-b = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, srv, http.MethodDelete, "/el-routex/api/outbounds/"+outA.ID, nil, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("delete socks-a = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, srv, http.MethodDelete, "/el-routex/api/route-rules/"+rule.ID, nil, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("delete rule = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, srv, http.MethodDelete, "/el-routex/api/route-rules/"+directRule.ID, nil, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("delete directRule = %d: %s", rec.Code, rec.Body.String())
	}

	// =========================================================================
	// 4. Reverse Tunnels CRUD (wireguard + wss_yamux), zero secret leak, dual bump
	// =========================================================================
	// Reject same entry and target machine.
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/reverse-tunnels", map[string]any{
		"name":                  "same-machine",
		"entry_machine_id":      targetID,
		"target_machine_id":     targetID,
		"transport":             "wireguard",
		"entry_listen_endpoint": "203.0.113.10:51820",
		"entry_local_port":      18443,
		"target_inbound_id":     targetInboundID,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("same entry/target machine = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// Reject target_inbound_id owned by wrong machine.
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/reverse-tunnels", map[string]any{
		"name":                  "wrong-inbound-owner",
		"entry_machine_id":      entryID,
		"target_machine_id":     targetID,
		"transport":             "wireguard",
		"entry_listen_endpoint": "203.0.113.10:51820",
		"entry_local_port":      18443,
		"target_inbound_id":     otherInboundID,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong target_inbound_id owner = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// Reject entry_local_port == 0 and bad endpoint.
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/reverse-tunnels", map[string]any{
		"name":                  "bad-port",
		"entry_machine_id":      entryID,
		"target_machine_id":     targetID,
		"transport":             "wireguard",
		"entry_listen_endpoint": "203.0.113.10:51820",
		"entry_local_port":      0,
		"target_inbound_id":     targetInboundID,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("entry_local_port=0 = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/reverse-tunnels", map[string]any{
		"name":                  "bad-wss-ep",
		"entry_machine_id":      entryID,
		"target_machine_id":     targetID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "203.0.113.10:8443",
		"entry_local_port":      18444,
		"target_inbound_id":     targetInboundID,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("wss_yamux without ws/wss scheme = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	vEntry0 := getMachineDesiredVersion(t, srv, authHdr, entryID)
	vTarget0 := getMachineDesiredVersion(t, srv, authHdr, targetID)

	// Create WireGuard tunnel.
	wgCreateRec := doReq(t, srv, http.MethodPost, "/el-routex/api/reverse-tunnels", map[string]any{
		"name":                  "wg-nat-tunnel",
		"entry_machine_id":      entryID,
		"target_machine_id":     targetID,
		"transport":             "wireguard",
		"entry_listen_endpoint": "203.0.113.10:51820",
		"entry_local_port":      18443,
		"target_inbound_id":     targetInboundID,
	}, authHdr)
	if wgCreateRec.Code != http.StatusCreated {
		t.Fatalf("POST wireguard tunnel = %d: %s", wgCreateRec.Code, wgCreateRec.Body.String())
	}
	assertNoSecretLeak(t, wgCreateRec.Body.String())

	var wgTun domain.ReverseTunnel
	_ = json.Unmarshal(wgCreateRec.Body.Bytes(), &wgTun)

	vEntry1 := getMachineDesiredVersion(t, srv, authHdr, entryID)
	vTarget1 := getMachineDesiredVersion(t, srv, authHdr, targetID)
	if vEntry1 <= vEntry0 || vTarget1 <= vTarget0 {
		t.Fatalf("expected BOTH entry and target desired_version bump on tunnel create: entry %d->%d target %d->%d",
			vEntry0, vEntry1, vTarget0, vTarget1)
	}

	// Verify SecretEnc was generated and persisted encrypted in DB.
	storedWG, err := st.GetReverseTunnel(context.Background(), wgTun.ID)
	if err != nil {
		t.Fatalf("store.GetReverseTunnel: %v", err)
	}
	bundle, err := compiler.DecryptTunnelSecrets(masterKey, storedWG.SecretEnc)
	if err != nil {
		t.Fatalf("DecryptTunnelSecrets: %v", err)
	}
	if bundle.EntryPrivateKey == "" || bundle.EntryPublicKey == "" ||
		bundle.TargetPrivateKey == "" || bundle.TargetPublicKey == "" ||
		bundle.EntryTunnelIP == "" || bundle.TargetTunnelIP == "" ||
		bundle.SharedToken == "" {
		t.Fatalf("incomplete generated TunnelSecretBundle: %+v", bundle)
	}

	// Port collision on entry_machine_id -> 409 Conflict.
	if rec := doReq(t, srv, http.MethodPost, "/el-routex/api/reverse-tunnels", map[string]any{
		"name":                  "port-collision",
		"entry_machine_id":      entryID,
		"target_machine_id":     targetID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://entry.example.com:8443/tun",
		"entry_local_port":      18443,
		"target_inbound_id":     targetInboundID,
	}, authHdr); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate entry_local_port = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// Create wss_yamux tunnel on a distinct local port.
	wsCreateRec := doReq(t, srv, http.MethodPost, "/el-routex/api/reverse-tunnels", map[string]any{
		"name":                  "yamux-nat-tunnel",
		"entry_machine_id":      entryID,
		"target_machine_id":     targetID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://entry.example.com:8443/tun",
		"entry_local_port":      18445,
		"target_inbound_id":     targetInboundID,
	}, authHdr)
	if wsCreateRec.Code != http.StatusCreated {
		t.Fatalf("POST wss_yamux tunnel = %d: %s", wsCreateRec.Code, wsCreateRec.Body.String())
	}
	assertNoSecretLeak(t, wsCreateRec.Body.String())
	var wsTun domain.ReverseTunnel
	_ = json.Unmarshal(wsCreateRec.Body.Bytes(), &wsTun)

	// Verify Hub.CompileDesiredState succeeds for both entry and target machines!
	entryDesired, err := hub.CompileDesiredState(context.Background(), entryID)
	if err != nil {
		t.Fatalf("hub.CompileDesiredState(entry) = %v", err)
	}
	if len(entryDesired.Tunnels) != 1 || entryDesired.Tunnels[0].Role != "server" {
		t.Fatalf("unexpected entry desired wss_yamux tunnels: %+v", entryDesired.Tunnels)
	}
	targetDesired, err := hub.CompileDesiredState(context.Background(), targetID)
	if err != nil {
		t.Fatalf("hub.CompileDesiredState(target) = %v", err)
	}
	if len(targetDesired.Tunnels) != 1 || targetDesired.Tunnels[0].Role != "client" {
		t.Fatalf("unexpected target desired wss_yamux tunnels: %+v", targetDesired.Tunnels)
	}

	// GET list (?machine_id=) and GET /{id} must not leak secrets.
	listTunRec := doReq(t, srv, http.MethodGet, "/el-routex/api/reverse-tunnels?machine_id="+targetID, nil, authHdr)
	if listTunRec.Code != http.StatusOK {
		t.Fatalf("GET /reverse-tunnels?machine_id= = %d: %s", listTunRec.Code, listTunRec.Body.String())
	}
	assertNoSecretLeak(t, listTunRec.Body.String())
	var targetTuns []domain.ReverseTunnel
	_ = json.Unmarshal(listTunRec.Body.Bytes(), &targetTuns)
	if len(targetTuns) != 2 {
		t.Fatalf("len(targetTuns) = %d, want 2", len(targetTuns))
	}

	getTunRec := doReq(t, srv, http.MethodGet, "/el-routex/api/reverse-tunnels/"+wgTun.ID, nil, authHdr)
	if getTunRec.Code != http.StatusOK {
		t.Fatalf("GET /reverse-tunnels/{id} = %d: %s", getTunRec.Code, getTunRec.Body.String())
	}
	assertNoSecretLeak(t, getTunRec.Body.String())

	// Update tunnel -> preserves SecretEnc and bumps BOTH machines.
	vEntry2 := getMachineDesiredVersion(t, srv, authHdr, entryID)
	vTarget2 := getMachineDesiredVersion(t, srv, authHdr, targetID)
	updRec := doReq(t, srv, http.MethodPatch, "/el-routex/api/reverse-tunnels/"+wgTun.ID, map[string]any{
		"name":             "wg-nat-tunnel-v2",
		"entry_local_port": 18446,
	}, authHdr)
	if updRec.Code != http.StatusOK {
		t.Fatalf("PATCH reverse tunnel = %d: %s", updRec.Code, updRec.Body.String())
	}
	assertNoSecretLeak(t, updRec.Body.String())

	vEntry3 := getMachineDesiredVersion(t, srv, authHdr, entryID)
	vTarget3 := getMachineDesiredVersion(t, srv, authHdr, targetID)
	if vEntry3 <= vEntry2 || vTarget3 <= vTarget2 {
		t.Fatalf("expected BOTH entry and target desired_version bump on tunnel update: entry %d->%d target %d->%d",
			vEntry2, vEntry3, vTarget2, vTarget3)
	}
	storedAfterUpd, _ := st.GetReverseTunnel(context.Background(), wgTun.ID)
	if storedAfterUpd.SecretEnc != storedWG.SecretEnc {
		t.Fatal("expected PATCH reverse tunnel to preserve existing SecretEnc")
	}

	// Delete tunnel -> bumps BOTH machines.
	delTunRec := doReq(t, srv, http.MethodDelete, "/el-routex/api/reverse-tunnels/"+wgTun.ID, nil, authHdr)
	if delTunRec.Code != http.StatusOK {
		t.Fatalf("DELETE reverse tunnel = %d: %s", delTunRec.Code, delTunRec.Body.String())
	}
	vEntry4 := getMachineDesiredVersion(t, srv, authHdr, entryID)
	vTarget4 := getMachineDesiredVersion(t, srv, authHdr, targetID)
	if vEntry4 <= vEntry3 || vTarget4 <= vTarget3 {
		t.Fatalf("expected BOTH entry and target desired_version bump on tunnel delete: entry %d->%d target %d->%d",
			vEntry3, vEntry4, vTarget3, vTarget4)
	}
	if rec := doReq(t, srv, http.MethodGet, "/el-routex/api/reverse-tunnels/"+wgTun.ID, nil, authHdr); rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted reverse tunnel = %d, want 404", rec.Code)
	}

	// Reassign entry_machine_id on wsTun via PUT -> bumps old entry, new entry, and target!
	vEntry5 := getMachineDesiredVersion(t, srv, authHdr, entryID)
	vTarget5 := getMachineDesiredVersion(t, srv, authHdr, targetID)
	vOther0 := getMachineDesiredVersion(t, srv, authHdr, otherID)
	reassignRec := doReq(t, srv, http.MethodPut, "/el-routex/api/reverse-tunnels/"+wsTun.ID, map[string]any{
		"name":                  "yamux-moved",
		"entry_machine_id":      otherID,
		"target_machine_id":     targetID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://other.example.com:8443/tun",
		"entry_local_port":      18447,
		"target_inbound_id":     targetInboundID,
	}, authHdr)
	if reassignRec.Code != http.StatusOK {
		t.Fatalf("PUT reassign reverse tunnel = %d: %s", reassignRec.Code, reassignRec.Body.String())
	}
	assertNoSecretLeak(t, reassignRec.Body.String())
	if vEntry6 := getMachineDesiredVersion(t, srv, authHdr, entryID); vEntry6 <= vEntry5 {
		t.Fatalf("expected old entry desired_version bump on reassign: %d->%d", vEntry5, vEntry6)
	}
	if vOther1 := getMachineDesiredVersion(t, srv, authHdr, otherID); vOther1 <= vOther0 {
		t.Fatalf("expected new entry desired_version bump on reassign: %d->%d", vOther0, vOther1)
	}
	if vTarget6 := getMachineDesiredVersion(t, srv, authHdr, targetID); vTarget6 <= vTarget5 {
		t.Fatalf("expected target desired_version bump on reassign: %d->%d", vTarget5, vTarget6)
	}
	_ = doReq(t, srv, http.MethodDelete, "/el-routex/api/reverse-tunnels/"+wsTun.ID, nil, authHdr)

	// =========================================================================
	// 5. DNS Preview, control reload_dns, and Ops Sessions + Audit integration
	// =========================================================================
	dnsPrevRec := doReq(t, srv, http.MethodPost, "/el-routex/api/machines/"+entryID+"/dns/preview", map[string]any{
		"dns_mode":          "unbound_local",
		"dns_settings_json": `{"cache_limit_mb":32,"do_ip6":false,"qname_minimisation":true,"prefetch":true}`,
	}, authHdr)
	if dnsPrevRec.Code != http.StatusOK {
		t.Fatalf("POST /dns/preview = %d: %s", dnsPrevRec.Code, dnsPrevRec.Body.String())
	}
	if !strings.Contains(dnsPrevRec.Body.String(), "127.0.0.1") {
		t.Fatalf("unexpected dns preview body: %s", dnsPrevRec.Body.String())
	}

	ts := httptest.NewServer(srv)
	defer ts.Close()
	agentWS := connectTestAgentWS(t, ts.URL, entryID, entryToken)

	// Mock agent handling reload_dns control action and recording ops.session_open.
	ctrlErrCh := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			_ = agentWS.SetReadDeadline(deadline)
			_, raw, err := agentWS.ReadMessage()
			if err != nil {
				ctrlErrCh <- err
				return
			}
			env, err := protocol.DecodeEnvelope(raw)
			if err != nil {
				ctrlErrCh <- err
				return
			}
			if env.Type == protocol.TypeControlAction {
				act, err := protocol.DecodePayload[protocol.ControlActionPayload](env)
				if err != nil {
					ctrlErrCh <- err
					return
				}
				ackEnv, _ := protocol.NewEnvelope(protocol.TypeControlAck, entryID, protocol.ControlAckPayload{
					RequestID: act.RequestID,
					Action:    act.Action,
					Success:   true,
					Message:   "unbound reloaded",
				})
				ackBytes, _ := protocol.EncodeEnvelope(ackEnv)
				_ = agentWS.WriteMessage(websocket.TextMessage, ackBytes)
				ctrlErrCh <- nil
				return
			}
		}
	}()

	reloadRec := doReq(t, srv, http.MethodPost, "/el-routex/api/machines/"+entryID+"/control", map[string]any{
		"action": "reload_dns",
	}, authHdr)
	if reloadRec.Code != http.StatusOK {
		t.Fatalf("POST /control reload_dns = %d: %s", reloadRec.Code, reloadRec.Body.String())
	}
	if err := <-ctrlErrCh; err != nil {
		t.Fatalf("mock agent control loop err: %v", err)
	}

	// Open an ops session, close it, and verify audit log entry.
	opsOpenRec := doReq(t, srv, http.MethodPost, "/el-routex/api/machines/"+entryID+"/ops/sessions", map[string]any{
		"mode":    "web_pty",
		"ttl_sec": 120,
	}, authHdr)
	if opsOpenRec.Code != http.StatusCreated {
		t.Fatalf("POST /ops/sessions = %d: %s", opsOpenRec.Code, opsOpenRec.Body.String())
	}
	var opsResp struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(opsOpenRec.Body.Bytes(), &opsResp)
	_ = readOpsOpenEnvelope(t, agentWS)

	if delRec := doReq(t, srv, http.MethodDelete, "/el-routex/api/machines/"+entryID+"/ops/sessions/"+opsResp.SessionID, nil, authHdr); delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /ops/sessions/{id} = %d: %s", delRec.Code, delRec.Body.String())
	}

	auditRec := doReq(t, srv, http.MethodGet, "/el-routex/api/machines/"+entryID+"/ops/audit?limit=10", nil, authHdr)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("GET /ops/audit = %d: %s", auditRec.Code, auditRec.Body.String())
	}
	var audits []domain.OpsAuditLog
	_ = json.Unmarshal(auditRec.Body.Bytes(), &audits)
	if len(audits) != 1 || audits[0].SessionID != opsResp.SessionID || audits[0].Status != "closed" {
		t.Fatalf("unexpected ops audit logs: %+v", audits)
	}
}

func TestRoutingAPI_AdversarialDetourGroupAndStrategyGuards(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/el-adv-route")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	machRec := doReq(t, srv, http.MethodPost, "/el-adv-route/api/machines", map[string]any{
		"name":         "adv-edge",
		"region":       "US",
		"public_ip":    "198.51.100.10",
		"network_mode": "public",
	}, authHdr)
	if machRec.Code != http.StatusCreated {
		t.Fatalf("create machine = %d: %s", machRec.Code, machRec.Body.String())
	}
	var mach struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(machRec.Body.Bytes(), &mach)

	// Base valid proxy outbound.
	proxyRec := doReq(t, srv, http.MethodPost, "/el-adv-route/api/outbounds", map[string]any{
		"machine_id":    mach.ID,
		"tag":           "proxy-a",
		"type":          "socks",
		"settings_json": `{"server":"198.51.100.2","server_port":1080}`,
	}, authHdr)
	if proxyRec.Code != http.StatusCreated {
		t.Fatalf("create proxy-a = %d: %s", proxyRec.Code, proxyRec.Body.String())
	}
	var proxyA domain.Outbound
	_ = json.Unmarshal(proxyRec.Body.Bytes(), &proxyA)

	// 1. Reject settings_json.detour (self-loop, cross-outbound, disabled, direct+detour).
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{
			name: "self_detour_in_settings",
			body: map[string]any{
				"machine_id":    mach.ID,
				"tag":           "self-detour",
				"type":          "socks",
				"settings_json": `{"server":"198.51.100.3","server_port":1080,"detour":"self-detour"}`,
			},
		},
		{
			name: "direct_detour_in_settings",
			body: map[string]any{
				"machine_id":    mach.ID,
				"tag":           "fake-direct",
				"type":          "direct",
				"settings_json": `{"detour":"proxy-a"}`,
			},
		},
		{
			name: "disabled_settings_detour",
			body: map[string]any{
				"machine_id":    mach.ID,
				"tag":           "disabled-detour",
				"type":          "socks",
				"enabled":       false,
				"settings_json": `{"server":"198.51.100.4","server_port":1080,"detour":"proxy-a"}`,
			},
		},
	} {
		rec := doReq(t, srv, http.MethodPost, "/el-adv-route/api/outbounds", tc.body, authHdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Create a block outbound to verify group outbounds cannot reference block or OutboundTypeBlock tags.
	blkRec := doReq(t, srv, http.MethodPost, "/el-adv-route/api/outbounds", map[string]any{
		"machine_id":    mach.ID,
		"tag":           "blk-custom",
		"type":          "block",
		"settings_json": `{}`,
	}, authHdr)
	if blkRec.Code != http.StatusCreated {
		t.Fatalf("create blk-custom = %d: %s", blkRec.Code, blkRec.Body.String())
	}

	// 2. Reject selector/urltest with missing members, empty outbounds, self-ref, bad default, or block members.
	for _, tc := range []struct {
		name     string
		typ      string
		tag      string
		settings string
	}{
		{"missing_member", "selector", "sel-miss", `{"outbounds":["nonexistent-member"]}`},
		{"self_reference", "selector", "sel-self", `{"outbounds":["sel-self"]}`},
		{"empty_outbounds", "urltest", "url-empty", `{"outbounds":[]}`},
		{"bad_default", "selector", "sel-def", `{"outbounds":["proxy-a"],"default":"direct"}`},
		{"builtin_block_member_selector", "selector", "sel-blk", `{"outbounds":["proxy-a","block"]}`},
		{"custom_block_member_urltest", "urltest", "url-blk", `{"outbounds":["proxy-a","blk-custom"]}`},
	} {
		rec := doReq(t, srv, http.MethodPost, "/el-adv-route/api/outbounds", map[string]any{
			"machine_id":    mach.ID,
			"tag":           tc.tag,
			"type":          tc.typ,
			"settings_json": tc.settings,
		}, authHdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("group %s: expected 400, got %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 3. Create valid selector & urltest, then reject detour_outbound_id targeting them.
	selRec := doReq(t, srv, http.MethodPost, "/el-adv-route/api/outbounds", map[string]any{
		"machine_id":    mach.ID,
		"tag":           "sel-valid",
		"type":          "selector",
		"settings_json": `{"outbounds":["proxy-a","direct"],"default":"proxy-a"}`,
	}, authHdr)
	if selRec.Code != http.StatusCreated {
		t.Fatalf("create sel-valid = %d: %s", selRec.Code, selRec.Body.String())
	}
	var selOut domain.Outbound
	_ = json.Unmarshal(selRec.Body.Bytes(), &selOut)

	urlRec := doReq(t, srv, http.MethodPost, "/el-adv-route/api/outbounds", map[string]any{
		"machine_id":    mach.ID,
		"tag":           "url-valid",
		"type":          "urltest",
		"settings_json": `{"outbounds":["sel-valid","proxy-a"]}`,
	}, authHdr)
	if urlRec.Code != http.StatusCreated {
		t.Fatalf("create url-valid = %d: %s", urlRec.Code, urlRec.Body.String())
	}
	var urlOut domain.Outbound
	_ = json.Unmarshal(urlRec.Body.Bytes(), &urlOut)

	for _, targetID := range []string{selOut.ID, urlOut.ID} {
		rec := doReq(t, srv, http.MethodPost, "/el-adv-route/api/outbounds", map[string]any{
			"machine_id":         mach.ID,
			"tag":                "via-group",
			"type":               "socks",
			"detour_outbound_id": targetID,
			"settings_json":      `{"server":"198.51.100.5","server_port":1080}`,
		}, authHdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("detour to group %s: expected 400, got %d: %s", targetID, rec.Code, rec.Body.String())
		}
	}

	// 4. Updating sel-valid to reference url-valid creates cycle sel-valid <-> url-valid -> 400!
	cycRec := doReq(t, srv, http.MethodPatch, "/el-adv-route/api/outbounds/"+selOut.ID, map[string]any{
		"settings_json": `{"outbounds":["url-valid","proxy-a"]}`,
	}, authHdr)
	if cycRec.Code != http.StatusBadRequest {
		t.Fatalf("cross-group cycle PATCH = %d, want 400: %s", cycRec.Code, cycRec.Body.String())
	}

	// Deleting proxy-a while referenced by enabled sel-valid/url-valid -> 409 Conflict.
	delProxyRec := doReq(t, srv, http.MethodDelete, "/el-adv-route/api/outbounds/"+proxyA.ID, nil, authHdr)
	if delProxyRec.Code != http.StatusConflict {
		t.Fatalf("delete proxy-a referenced by group = %d, want 409: %s", delProxyRec.Code, delProxyRec.Body.String())
	}

	// 5. Reject "strategy" on non-direct route rule (both enabled=true and enabled=false), allow on "direct".
	for _, enabled := range []bool{true, false} {
		badRuleRec := doReq(t, srv, http.MethodPost, "/el-adv-route/api/route-rules", map[string]any{
			"machine_id":   mach.ID,
			"priority":     10,
			"outbound_tag": "proxy-a",
			"match_json":   `{"domain_suffix":["example.org"],"strategy":"ipv4_only"}`,
			"enabled":      enabled,
		}, authHdr)
		if badRuleRec.Code != http.StatusBadRequest {
			t.Fatalf("strategy on non-direct rule (enabled=%v) = %d, want 400: %s", enabled, badRuleRec.Code, badRuleRec.Body.String())
		}
	}
	okDirectStrat := doReq(t, srv, http.MethodPost, "/el-adv-route/api/route-rules", map[string]any{
		"machine_id":   mach.ID,
		"priority":     20,
		"outbound_tag": "direct",
		"match_json":   `{"domain_suffix":["direct.example"],"strategy":"ipv4_only"}`,
	}, authHdr)
	if okDirectStrat.Code != http.StatusCreated {
		t.Fatalf("strategy on direct rule = %d, want 201: %s", okDirectStrat.Code, okDirectStrat.Body.String())
	}
}

func TestReverseTunnelsV7AndMachineNetTune(t *testing.T) {
	srv, st, hub, _ := newTestAPIServer(t, "/el-v7-api")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()

	// 1. Machine net_tune_profile create / update / invalid validation.
	if badM := doReq(t, srv, http.MethodPost, "/el-v7-api/api/machines", map[string]any{
		"name":             "bad-tune",
		"net_tune_profile": "turbo_max",
	}, authHdr); badM.Code != http.StatusBadRequest {
		t.Fatalf("invalid net_tune_profile POST = %d, want 400: %s", badM.Code, badM.Body.String())
	}

	entryRec := doReq(t, srv, http.MethodPost, "/el-v7-api/api/machines", map[string]any{
		"name":             "entry-v7",
		"public_ip":        "203.0.113.70",
		"network_mode":     "public",
		"net_tune_profile": "bbr_fq",
	}, authHdr)
	if entryRec.Code != http.StatusCreated {
		t.Fatalf("create entry machine = %d: %s", entryRec.Code, entryRec.Body.String())
	}
	var entryM domain.Machine
	_ = json.Unmarshal(entryRec.Body.Bytes(), &entryM)
	if entryM.NetTuneProfile != domain.NetTuneProfileBBRFQ {
		t.Fatalf("expected NetTuneProfile=bbr_fq, got %q", entryM.NetTuneProfile)
	}

	if badUpd := doReq(t, srv, http.MethodPatch, "/el-v7-api/api/machines/"+entryM.ID, map[string]any{
		"net_tune_profile": "unknown",
	}, authHdr); badUpd.Code != http.StatusBadRequest {
		t.Fatalf("invalid net_tune_profile PATCH = %d, want 400", badUpd.Code)
	}

	updMRec := doReq(t, srv, http.MethodPatch, "/el-v7-api/api/machines/"+entryM.ID, map[string]any{
		"net_tune_profile": "bbr_cake",
	}, authHdr)
	if updMRec.Code != http.StatusOK {
		t.Fatalf("PATCH machine net_tune_profile = %d: %s", updMRec.Code, updMRec.Body.String())
	}
	var updM domain.Machine
	_ = json.Unmarshal(updMRec.Body.Bytes(), &updM)
	if updM.NetTuneProfile != domain.NetTuneProfileBBRCake {
		t.Fatalf("expected updated NetTuneProfile=bbr_cake, got %q", updM.NetTuneProfile)
	}

	targetRec := doReq(t, srv, http.MethodPost, "/el-v7-api/api/machines", map[string]any{
		"name":         "nat-v7",
		"network_mode": "nat_reverse",
	}, authHdr)
	if targetRec.Code != http.StatusCreated {
		t.Fatalf("create target machine = %d: %s", targetRec.Code, targetRec.Body.String())
	}
	var targetM domain.Machine
	_ = json.Unmarshal(targetRec.Body.Bytes(), &targetM)

	inbRec := doReq(t, srv, http.MethodPost, "/el-v7-api/api/inbounds", map[string]any{
		"machine_id":  targetM.ID,
		"tag":         "nat-vless-v7",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 24443,
		"tls_mode":    "none",
	}, authHdr)
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("create inbound = %d: %s", inbRec.Code, inbRec.Body.String())
	}
	var inb domain.Inbound
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inb)

	cert := &domain.Certificate{
		Domains: []string{"dls.mozheyu.top"},
		Status:  "active",
	}
	if err := st.CreateCertificate(ctx, cert); err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	// Create an http_proxy_transport Nginx site on entry with /existing-ws.
	trVars, _ := json.Marshal(compiler.HTTPProxyTransportVars{
		UpstreamURL: "https://example.org",
		Routes:      []compiler.HTTPTransportRoute{{Path: "/existing-ws", Transport: "ws", Backend: "127.0.0.1:10080"}},
	})
	if err := st.CreateNginxConfig(ctx, &domain.NginxConfig{
		MachineID:        entryM.ID,
		Kind:             domain.NginxKindHTTPSite,
		Name:             "entry-site",
		Domains:          []string{"dls.mozheyu.top"},
		ListenPorts:      []int{443},
		CertificateID:    &cert.ID,
		TemplateID:       compiler.NginxTemplateHTTPProxyTransport,
		TemplateVarsJSON: string(trVars),
		Enabled:          true,
	}); err != nil {
		t.Fatalf("CreateNginxConfig: %v", err)
	}

	// 2. Reject invalid quic_mux endpoint, unsafe entry_bind_addr, invalid protocols, invalid fingerprint, and Nginx path collision.
	for _, tc := range []struct {
		name string
		body map[string]any
		want int
	}{
		{
			name: "bad_quic_endpoint_scheme",
			body: map[string]any{
				"name": "bad-q1", "entry_machine_id": entryM.ID, "target_machine_id": targetM.ID,
				"transport": "quic_mux", "entry_listen_endpoint": "wss://dls.mozheyu.top:29443",
				"entry_local_port": 18443, "target_inbound_id": inb.ID,
			},
			want: http.StatusBadRequest,
		},
		{
			name: "bad_entry_bind_addr",
			body: map[string]any{
				"name": "bad-bind", "entry_machine_id": entryM.ID, "target_machine_id": targetM.ID,
				"transport": "wss_yamux", "entry_listen_endpoint": "wss://dls.mozheyu.top/el-tun-1",
				"entry_bind_addr": "127.0.0.1:28443;bad", "entry_local_port": 18443, "target_inbound_id": inb.ID,
			},
			want: http.StatusBadRequest,
		},
		{
			name: "bad_protocols",
			body: map[string]any{
				"name": "bad-proto", "entry_machine_id": entryM.ID, "target_machine_id": targetM.ID,
				"transport": "quic_mux", "entry_listen_endpoint": "quic://dls.mozheyu.top:29443",
				"protocols": "icmp", "entry_local_port": 18443, "target_inbound_id": inb.ID,
			},
			want: http.StatusBadRequest,
		},
		{
			name: "bad_tls_fingerprint",
			body: map[string]any{
				"name": "bad-fp", "entry_machine_id": entryM.ID, "target_machine_id": targetM.ID,
				"transport": "wss_yamux", "entry_listen_endpoint": "wss://dls.mozheyu.top/el-tun-1",
				"tls_fingerprint": "chrome;rm", "entry_local_port": 18443, "target_inbound_id": inb.ID,
			},
			want: http.StatusBadRequest,
		},
		{
			name: "nginx_path_collision",
			body: map[string]any{
				"name": "collide-ws", "entry_machine_id": entryM.ID, "target_machine_id": targetM.ID,
				"transport": "wss_yamux", "entry_listen_endpoint": "wss://dls.mozheyu.top/existing-ws",
				"entry_bind_addr": "127.0.0.1:28443", "entry_local_port": 18443, "target_inbound_id": inb.ID,
			},
			want: http.StatusConflict,
		},
	} {
		rec := doReq(t, srv, http.MethodPost, "/el-v7-api/api/reverse-tunnels", tc.body, authHdr)
		if rec.Code != tc.want {
			t.Fatalf("%s: POST /reverse-tunnels = %d, want %d: %s", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}

	// 3. Create valid quic_mux (with quic:// prefix, cert, protocols=tcp_udp, fingerprint=chrome) and host:port quic_mux.
	qRec := doReq(t, srv, http.MethodPost, "/el-v7-api/api/reverse-tunnels", map[string]any{
		"name":                  "quic-v7",
		"entry_machine_id":      entryM.ID,
		"target_machine_id":     targetM.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://dls.mozheyu.top:29443",
		"entry_bind_addr":       "0.0.0.0:29443",
		"entry_local_port":      18450,
		"target_inbound_id":     inb.ID,
		"certificate_id":        cert.ID,
		"protocols":             "tcp_udp",
		"tls_fingerprint":       "chrome",
	}, authHdr)
	if qRec.Code != http.StatusCreated {
		t.Fatalf("create quic_mux = %d: %s", qRec.Code, qRec.Body.String())
	}
	var qTun domain.ReverseTunnel
	_ = json.Unmarshal(qRec.Body.Bytes(), &qTun)
	if qTun.Transport != domain.TunnelTransportQUICMux || qTun.EntryBindAddr != "0.0.0.0:29443" ||
		qTun.CertificateID == nil || *qTun.CertificateID != cert.ID ||
		qTun.Protocols != domain.TunnelProtocolTCPUDP || qTun.TLSFingerprint != "chrome" {
		t.Fatalf("unexpected created quic_mux tunnel: %+v", qTun)
	}

	qHostPort := doReq(t, srv, http.MethodPost, "/el-v7-api/api/reverse-tunnels", map[string]any{
		"name":                  "quic-hostport",
		"entry_machine_id":      entryM.ID,
		"target_machine_id":     targetM.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "203.0.113.70:29444",
		"entry_local_port":      18451,
		"target_inbound_id":     inb.ID,
	}, authHdr)
	if qHostPort.Code != http.StatusCreated {
		t.Fatalf("create quic_mux host:port = %d: %s", qHostPort.Code, qHostPort.Body.String())
	}

	// Verify hub compiles quic_mux + NetTune cleanly.
	desired, err := hub.CompileDesiredState(ctx, entryM.ID)
	if err != nil {
		t.Fatalf("CompileDesiredState(entry): %v", err)
	}
	if desired.NetTune == nil || desired.NetTune.Profile != "bbr_cake" {
		t.Fatalf("expected DesiredNetTune bbr_cake, got %+v", desired.NetTune)
	}
	if len(desired.Tunnels) != 2 || desired.Tunnels[0].Transport != "quic_mux" {
		t.Fatalf("expected 2 quic_mux DesiredTunnels, got %+v", desired.Tunnels)
	}

	// 4. Machine with ZERO nginx_configs still eagerly rejects invalid wss_yamux loopback paths.
	bareEntryRec := doReq(t, srv, http.MethodPost, "/el-v7-api/api/machines", map[string]any{
		"name":         "bare-entry-no-nginx",
		"public_ip":    "203.0.113.71",
		"network_mode": "public",
	}, authHdr)
	if bareEntryRec.Code != http.StatusCreated {
		t.Fatalf("create bareEntry = %d: %s", bareEntryRec.Code, bareEntryRec.Body.String())
	}
	var bareEntry domain.Machine
	_ = json.Unmarshal(bareEntryRec.Body.Bytes(), &bareEntry)

	for _, badEP := range []string{
		"wss://bare.mozheyu.top",
		"wss://bare.mozheyu.top/",
		"wss://bare.mozheyu.top/bad;path",
		"wss://bare.mozheyu.top/el-tun?a=1",
		"wss://bare.mozheyu.top/el/../tun",
	} {
		rec := doReq(t, srv, http.MethodPost, "/el-v7-api/api/reverse-tunnels", map[string]any{
			"name":                  "bad-loopback-no-nginx",
			"entry_machine_id":      bareEntry.ID,
			"target_machine_id":     targetM.ID,
			"transport":             "wss_yamux",
			"entry_listen_endpoint": badEP,
			"entry_bind_addr":       "127.0.0.1:28443",
			"entry_local_port":      18452,
			"target_inbound_id":     inb.ID,
		}, authHdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("endpoint %q with zero nginx_configs = %d, want 400: %s", badEP, rec.Code, rec.Body.String())
		}
	}
}
