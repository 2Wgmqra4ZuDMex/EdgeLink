//go:build e2e

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ============================================================================
// Tier 1 Control Plane (E1: Stealth/Health, E2: Setup/2FA, E3: Machines, E4: Inbounds)
// ============================================================================

// --- E1: Stealth ADMIN_PATH & Health (5 tests) ---

func TestTier1_E1_HealthzReturns200(t *testing.T) {
	env := requireServerTarget(t)
	code, hdr, raw, err := env.Client.DoRaw(http.MethodGet, "/healthz", nil, nil)
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	if code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200 (body=%s)", code, string(raw))
	}
	body := strings.ToLower(strings.TrimSpace(string(raw)))
	if body == "" {
		t.Fatalf("GET /healthz returned empty body (Content-Type=%q)", hdr.Get("Content-Type"))
	}
	if !strings.Contains(body, "ok") && !strings.Contains(body, "healthy") {
		t.Fatalf("GET /healthz body %q does not indicate healthy status", string(raw))
	}
}

func TestTier1_E1_AdminPathServesEntrypoint(t *testing.T) {
	env := requireServerTarget(t)
	for _, p := range []string{env.AdminPath, env.AdminPath + "/"} {
		code, hdr, raw, err := env.Client.DoRaw(http.MethodGet, p, nil, nil)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		if code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200 (body=%s)", p, code, string(raw))
		}
		ct := strings.ToLower(hdr.Get("Content-Type"))
		if !strings.Contains(ct, "text/html") {
			t.Fatalf("GET %s Content-Type = %q, want text/html", p, ct)
		}
		lower := strings.ToLower(string(raw))
		if !strings.Contains(lower, "<html") && !strings.Contains(lower, "<!doctype html") {
			t.Fatalf("GET %s response does not look like HTML entrypoint: %s", p, string(raw))
		}
	}
}

func TestTier1_E1_AdminAuthStatusAccessible(t *testing.T) {
	env := requireServerTarget(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api/auth/status", nil, nil)
	if err != nil {
		t.Fatalf("GET auth/status: %v", err)
	}
	if code != http.StatusOK {
		t.Fatalf("GET auth/status status = %d, want 200 (body=%s)", code, string(raw))
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("auth/status invalid JSON: %v (%s)", err, string(raw))
	}
	m = unwrapObj(m)
	hasInitKey := false
	for _, k := range []string{"initialized", "is_initialized", "setup_completed"} {
		if _, ok := m[k]; ok {
			hasInitKey = true
			break
		}
	}
	if !hasInitKey {
		t.Fatalf("auth/status response missing initialized flag: %s", string(raw))
	}
}

func TestTier1_E1_AuthenticatedAdminAPIAccess(t *testing.T) {
	env := requireBootstrappedTarget(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api/machines", nil, nil)
	if err != nil {
		t.Fatalf("GET /api/machines: %v", err)
	}
	if code != http.StatusOK {
		t.Fatalf("GET /api/machines status = %d, want 200 (body=%s)", code, string(raw))
	}
	if _, err := extractList(raw); err != nil {
		t.Fatalf("GET /api/machines expected JSON array/list: %v (body=%s)", err, string(raw))
	}
}

func TestTier1_E1_SinglePortSharedEndpoints(t *testing.T) {
	env := requireBootstrappedTarget(t)

	// 1) /healthz on base URL
	c1, _, _, err := env.Client.DoRaw(http.MethodGet, "/healthz", nil, nil)
	if err != nil || c1 != http.StatusOK {
		t.Fatalf("single port /healthz failed: code=%d err=%v", c1, err)
	}
	// 2) {ADMIN_PATH}/api/machines on same port
	c2, _, _, err := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api/machines", nil, nil)
	if err != nil || c2 != http.StatusOK {
		t.Fatalf("single port admin API failed: code=%d err=%v", c2, err)
	}
	// 3) /sub/{token} on same port (create user -> fetch sub)
	grp := env.Client.CreateGroup(t, map[string]any{
		"name":                        "e1-singleport-grp-" + randomHex(4),
		"default_traffic_limit_bytes": 1073741824,
	})
	usr := env.Client.CreateUser(t, map[string]any{
		"username": "e1-sp-user-" + randomHex(4),
		"group_id": strField(grp, "id"),
	})
	subCode, subHdr, _ := env.Client.FetchSub(t, strField(usr, "sub_token"), "format=singbox", "")
	if subCode != http.StatusOK {
		t.Fatalf("single port /sub/{token} status = %d, want 200", subCode)
	}
	if _, err := ParseSubUserinfo(subHdr.Get("Subscription-Userinfo")); err != nil {
		t.Fatalf("single port /sub/{token} missing valid Subscription-Userinfo: %v", err)
	}
	// 4) /agent/ws on same port
	_, mTok := env.Client.CreateMachine(t, map[string]any{
		"name":          "e1-sp-node-" + randomHex(4),
		"region":        "US",
		"public_ip":     "198.51.100.10",
		"network_mode":  "public",
		"edge_443_mode": "nginx_stream_sni",
		"dns_mode":      "system",
	})
	ws, welcome, err := authenticateAgentWS(t, env.BaseURL, mTok, 0)
	if err != nil {
		t.Fatalf("single port /agent/ws failed: %v", err)
	}
	_ = ws.Close()
	if welcome.Type != "auth.welcome" {
		t.Fatalf("expected auth.welcome, got %q", welcome.Type)
	}
}

// --- E2: Bootstrap Setup & TOTP 2FA Login (5 tests) ---

func TestTier1_E2_BootstrapSetupReturnsTOTP(t *testing.T) {
	env := requireServerTarget(t)
	if env.IsLive {
		// Check if live target is uninitialized; skip only if already bootstrapped.
		c, _, raw, _ := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api/auth/status", nil, nil)
		if c == http.StatusOK {
			var m map[string]any
			if json.Unmarshal(raw, &m) == nil && boolField(unwrapObj(m), "initialized", "is_initialized") {
				t.Skip("live target already initialized; bootstrap setup tested via isolated spawned mode")
			}
		}
	}

	code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.AdminPath+"/api/auth/setup", map[string]any{
		"username": "admin",
		"password": "EdgeLink#Setup2026!",
	}, nil)
	if err != nil {
		t.Fatalf("POST auth/setup: %v", err)
	}
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("POST auth/setup status = %d, want 200/201 (body=%s)", code, string(raw))
	}
	sec := extractTOTPSecretFromBody(t, raw)
	totpCode, err := GenerateTOTP(sec, time.Now())
	if err != nil || len(totpCode) != 6 {
		t.Fatalf("returned TOTP secret %q could not generate 6-digit RFC 6238 code: %v", sec, err)
	}
}

func TestTier1_E2_LoginWithValidTOTP(t *testing.T) {
	env := requireServerTarget(t)
	env.BootstrapAndLogin(t)
	if env.Client.BearerToken == "" {
		// Verify session cookie works if token wasn't returned in JSON body.
		code, _, _, err := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api/machines", nil, nil)
		if err != nil || code != http.StatusOK {
			t.Fatalf("login succeeded yet neither Bearer token nor session cookie grants API access: code=%d err=%v", code, err)
		}
	}
}

func TestTier1_E2_SessionTokenAuthorizesCRUD(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name":          "e2-crud-check-" + randomHex(4),
		"region":        "SG",
		"public_ip":     "198.51.100.22",
		"network_mode":  "public",
		"edge_443_mode": "nginx_stream_sni",
		"dns_mode":      "system",
	})
	id := strField(mObj, "id")
	code, fetched, _ := env.Client.GetMachine(t, id)
	if code != http.StatusOK {
		t.Fatalf("GET /machines/%s with session token returned %d, want 200", id, code)
	}
	if strField(fetched, "id") != id {
		t.Fatalf("fetched machine id = %q, want %q", strField(fetched, "id"), id)
	}
}

func TestTier1_E2_CredentialsPersistAcrossRestart(t *testing.T) {
	bin := requireSpawnedServerBin(t)
	dbPath := t.TempDir() + "/persist.db"
	cfg := serverConfig{
		ListenAddr:   allocFreeAddr(t),
		DBPath:       dbPath,
		AdminPath:    "/adm_" + randomHex(6),
		MasterSecret: randomHex(16),
	}

	srv1 := startSpawnedServerWithConfig(t, bin, cfg)
	env1 := &targetEnv{
		BaseURL:   srv1.BaseURL(),
		AdminPath: cfg.AdminPath,
		AdminUser: "admin",
		AdminPass: "Persist#Pass2026!",
	}
	env1.Client = newAPIClient(env1.BaseURL, env1.AdminPath)
	env1.BootstrapAndLogin(t)
	savedSecret := env1.TOTPSecret
	srv1.Stop()

	// Start a second server on the exact same SQLite DB & MasterSecret.
	cfg.ListenAddr = allocFreeAddr(t)
	srv2 := startSpawnedServerWithConfig(t, bin, cfg)
	env2 := &targetEnv{
		BaseURL:    srv2.BaseURL(),
		AdminPath:  cfg.AdminPath,
		AdminUser:  "admin",
		AdminPass:  "Persist#Pass2026!",
		TOTPSecret: savedSecret,
	}
	env2.Client = newAPIClient(env2.BaseURL, env2.AdminPath)

	code, _, raw, err := env2.Client.DoRaw(http.MethodGet, env2.AdminPath+"/api/auth/status", nil, nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("after restart GET auth/status failed: code=%d err=%v", code, err)
	}
	var st map[string]any
	_ = json.Unmarshal(raw, &st)
	if !boolField(unwrapObj(st), "initialized", "is_initialized", "setup_completed") {
		t.Fatalf("expected initialized=true after restart, got: %s", string(raw))
	}

	env2.LoginWithAdmin(t)
	c2, _, _, err := env2.Client.DoRaw(http.MethodGet, env2.AdminPath+"/api/machines", nil, nil)
	if err != nil || c2 != http.StatusOK {
		t.Fatalf("post-restart authenticated GET /machines failed: code=%d err=%v", c2, err)
	}
}

func TestTier1_E2_StatusDoesNotLeakSecretAfterSetup(t *testing.T) {
	env := requireBootstrappedTarget(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api/auth/status", nil, nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("GET auth/status failed: code=%d err=%v", code, err)
	}
	body := string(raw)
	if env.TOTPSecret != "" && strings.Contains(body, env.TOTPSecret) {
		t.Fatalf("auth/status leaked TOTP secret after setup!")
	}
	for _, forbidden := range []string{"password_hash", "totp_secret", "otpauth://", "$2a$", "$2b$"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Fatalf("auth/status leaked sensitive material %q: %s", forbidden, body)
		}
	}
}

// --- E3: Machine CRUD & Token Auth (5 tests) ---

func TestTier1_E3_CreateMachineWithModes(t *testing.T) {
	env := requireBootstrappedTarget(t)
	name := "e3-jp-edge-" + randomHex(4)
	mObj, tok := env.Client.CreateMachine(t, map[string]any{
		"name":            name,
		"region":          "JP",
		"public_ip":       "203.0.113.10",
		"network_mode":    "public",
		"edge_443_mode":   "nginx_stream_sni",
		"dns_mode":        "unbound_local",
		"ops_ssh_enabled": false,
	})
	if tok == "" {
		t.Fatal("expected non-empty plaintext token on machine creation")
	}
	if strField(mObj, "name") != name {
		t.Fatalf("machine name = %q, want %q", strField(mObj, "name"), name)
	}
	if strField(mObj, "region") != "JP" {
		t.Fatalf("machine region = %q, want JP", strField(mObj, "region"))
	}
	if strField(mObj, "network_mode") != "public" {
		t.Fatalf("network_mode = %q, want public", strField(mObj, "network_mode"))
	}
	if strField(mObj, "edge_443_mode") != "nginx_stream_sni" {
		t.Fatalf("edge_443_mode = %q, want nginx_stream_sni", strField(mObj, "edge_443_mode"))
	}
	if strField(mObj, "dns_mode") != "unbound_local" {
		t.Fatalf("dns_mode = %q, want unbound_local", strField(mObj, "dns_mode"))
	}
}

func TestTier1_E3_ListAndGetMachines(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, tok := env.Client.CreateMachine(t, map[string]any{
		"name":          "e3-list-" + randomHex(4),
		"region":        "US",
		"public_ip":     "198.51.100.30",
		"network_mode":  "public",
		"edge_443_mode": "singbox_direct",
		"dns_mode":      "system",
	})
	id := strField(mObj, "id")

	code, fetched, raw := env.Client.GetMachine(t, id)
	if code != http.StatusOK {
		t.Fatalf("GET /machines/%s status = %d, want 200", id, code)
	}
	if strField(fetched, "id") != id {
		t.Fatalf("GET /machines/%s id mismatch: %q", id, strField(fetched, "id"))
	}
	// Token secrecy invariant: subsequent GET must NEVER expose plaintext token or raw token_hash.
	rawStr := string(raw)
	if strings.Contains(rawStr, tok) {
		t.Fatalf("GET /machines/%s leaked plaintext machine token!", id)
	}
	if _, hasHash := fetched["token_hash"]; hasHash && strField(fetched, "token_hash") != "" {
		t.Fatalf("GET /machines/%s leaked token_hash!", id)
	}

	listCode, _, listRaw, err := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api/machines", nil, nil)
	if err != nil || listCode != http.StatusOK {
		t.Fatalf("GET /machines status = %d err=%v", listCode, err)
	}
	items, err := extractList(listRaw)
	if err != nil {
		t.Fatalf("parse /machines list: %v", err)
	}
	found := false
	for _, it := range items {
		if strField(it, "id") == id {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("created machine %s missing from GET /machines list", id)
	}
}

func TestTier1_E3_UpdateMachineModesBumpsVersion(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name":            "e3-upd-" + randomHex(4),
		"region":          "DE",
		"public_ip":       "198.51.100.40",
		"network_mode":    "public",
		"edge_443_mode":   "nginx_stream_sni",
		"dns_mode":        "system",
		"ops_ssh_enabled": false,
	})
	id := strField(mObj, "id")
	vBefore := int64Field(mObj, "desired_version")

	updated := env.Client.UpdateMachine(t, id, map[string]any{
		"name":            strField(mObj, "name"),
		"region":          "DE",
		"public_ip":       "",
		"network_mode":    "nat_reverse",
		"edge_443_mode":   "singbox_direct",
		"dns_mode":        "unbound_local",
		"ops_ssh_enabled": true,
	})
	vAfter := int64Field(updated, "desired_version")
	if vAfter == 0 {
		_, refetched, _ := env.Client.GetMachine(t, id)
		updated = refetched
		vAfter = int64Field(updated, "desired_version")
	}
	if strField(updated, "network_mode") != "nat_reverse" {
		t.Fatalf("updated network_mode = %q, want nat_reverse", strField(updated, "network_mode"))
	}
	if strField(updated, "edge_443_mode") != "singbox_direct" {
		t.Fatalf("updated edge_443_mode = %q, want singbox_direct", strField(updated, "edge_443_mode"))
	}
	if !boolField(updated, "ops_ssh_enabled") {
		t.Fatalf("updated ops_ssh_enabled = false, want true")
	}
	if vAfter <= vBefore {
		t.Fatalf("expected desired_version to bump on machine update: before=%d after=%d", vBefore, vAfter)
	}
}

func TestTier1_E3_DeleteMachine(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name":          "e3-del-" + randomHex(4),
		"region":        "UK",
		"public_ip":     "198.51.100.50",
		"network_mode":  "public",
		"edge_443_mode": "nginx_stream_sni",
		"dns_mode":      "system",
	})
	id := strField(mObj, "id")
	delCode := env.Client.DeleteMachine(t, id)
	if delCode != http.StatusOK && delCode != http.StatusNoContent {
		t.Fatalf("DELETE /machines/%s status = %d, want 200/204", id, delCode)
	}
	getCode, _, _ := env.Client.GetMachine(t, id)
	if getCode != http.StatusNotFound {
		t.Fatalf("GET /machines/%s after delete returned %d, want 404", id, getCode)
	}
}

func TestTier1_E3_MachineTokenAuthenticatesWS(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, tok := env.Client.CreateMachine(t, map[string]any{
		"name":          "e3-ws-auth-" + randomHex(4),
		"region":        "US",
		"public_ip":     "198.51.100.60",
		"network_mode":  "public",
		"edge_443_mode": "nginx_stream_sni",
		"dns_mode":      "system",
	})
	id := strField(mObj, "id")

	ws, welcome, err := authenticateAgentWS(t, env.BaseURL, tok, 0)
	if err != nil {
		t.Fatalf("WS auth failed: %v", err)
	}
	defer ws.Close()

	var wp map[string]any
	if err := json.Unmarshal(welcome.Payload, &wp); err != nil {
		t.Fatalf("unmarshal auth.welcome payload: %v", err)
	}
	if strField(wp, "machine_id") != id && welcome.MachineID != id {
		t.Fatalf("auth.welcome machine_id mismatch: payload=%q env=%q want=%q", strField(wp, "machine_id"), welcome.MachineID, id)
	}

	waitUntil(t, 4*time.Second, "machine status=online", func() (bool, error) {
		_, fetched, _ := env.Client.GetMachine(t, id)
		return strField(fetched, "status") == "online", nil
	})
}

// --- E4: Inbound CRUD & Reality Keygen (5 tests) ---

func TestTier1_E4_GenerateRealityKeypair(t *testing.T) {
	env := requireBootstrappedTarget(t)
	priv1, pub1, sid1 := env.Client.GenerateRealityKeypair(t)
	priv2, pub2, sid2 := env.Client.GenerateRealityKeypair(t)

	if priv1 == "" || pub1 == "" {
		t.Fatal("reality-keypair returned empty private/public key")
	}
	if priv1 == priv2 || pub1 == pub2 {
		t.Fatalf("reality-keypair must generate fresh keys per call: (%q, %q)", pub1, pub2)
	}
	// X25519 keys are 32 bytes base64url (or base64) encoded (~43-44 chars).
	decPub, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(pub1, "="))
	if err != nil {
		decPub, err = base64.StdEncoding.DecodeString(pub1)
	}
	if err != nil || len(decPub) != 32 {
		t.Fatalf("public_key %q is not 32-byte X25519 key (len=%d err=%v)", pub1, len(decPub), err)
	}
	if sid1 == "" || sid2 == "" {
		t.Fatalf("expected non-empty hex short_id, got %q / %q", sid1, sid2)
	}
}

func TestTier1_E4_CreateVLESSRealityInbound(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name":          "e4-vless-m-" + randomHex(4),
		"region":        "US",
		"public_ip":     "198.51.100.71",
		"network_mode":  "public",
		"edge_443_mode": "singbox_direct",
		"dns_mode":      "system",
	})
	mid := strField(mObj, "id")
	vBefore := int64Field(mObj, "desired_version")

	priv, pub, sid := env.Client.GenerateRealityKeypair(t)
	settings := map[string]any{
		"flow":        "xtls-rprx-vision",
		"private_key": priv,
		"public_key":  pub,
		"short_id":    sid,
		"short_ids":   []string{sid},
		"server_name": "www.microsoft.com",
		"handshake":   map[string]any{"server": "www.microsoft.com", "server_port": 443},
	}
	settingsJSON, _ := json.Marshal(settings)

	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id":    mid,
		"tag":           "vless-reality-" + randomHex(3),
		"protocol":      "vless",
		"listen":        "0.0.0.0",
		"listen_port":   443,
		"tls_mode":      "reality",
		"settings_json": string(settingsJSON),
		"enabled":       true,
	})
	if strField(inb, "protocol") != "vless" {
		t.Fatalf("inbound protocol = %q, want vless", strField(inb, "protocol"))
	}
	if strField(inb, "tls_mode") != "reality" {
		t.Fatalf("inbound tls_mode = %q, want reality", strField(inb, "tls_mode"))
	}
	_, mAfter, _ := env.Client.GetMachine(t, mid)
	if int64Field(mAfter, "desired_version") <= vBefore {
		t.Fatalf("creating inbound did not bump machine desired_version: before=%d after=%d", vBefore, int64Field(mAfter, "desired_version"))
	}
}

func TestTier1_E4_CreateHysteria2Inbound(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name":          "e4-hy2-m-" + randomHex(4),
		"region":        "JP",
		"public_ip":     "203.0.113.72",
		"network_mode":  "public",
		"edge_443_mode": "singbox_direct",
		"dns_mode":      "system",
	})
	mid := strField(mObj, "id")
	settings := map[string]any{
		"up_mbps":       100,
		"down_mbps":     200,
		"obfs":          "salamander",
		"obfs_password": "salamander-secret-key",
		"server_name":   "hy2.example.com",
	}
	settingsJSON, _ := json.Marshal(settings)

	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id":    mid,
		"tag":           "hy2-" + randomHex(3),
		"protocol":      "hysteria2",
		"listen":        "::",
		"listen_port":   8443,
		"tls_mode":      "acme_cert",
		"settings_json": string(settingsJSON),
		"enabled":       true,
	})
	if strField(inb, "protocol") != "hysteria2" {
		t.Fatalf("inbound protocol = %q, want hysteria2", strField(inb, "protocol"))
	}
	if int64Field(inb, "listen_port") != 8443 {
		t.Fatalf("inbound listen_port = %d, want 8443", int64Field(inb, "listen_port"))
	}
}

func TestTier1_E4_CreateTrojanInbound(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name":          "e4-trojan-m-" + randomHex(4),
		"region":        "SG",
		"public_ip":     "198.51.100.73",
		"network_mode":  "public",
		"edge_443_mode": "nginx_stream_sni",
		"dns_mode":      "system",
	})
	mid := strField(mObj, "id")
	settingsJSON, _ := json.Marshal(map[string]any{
		"server_name": "trojan.example.com",
	})
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id":    mid,
		"tag":           "trojan-" + randomHex(3),
		"protocol":      "trojan",
		"listen":        "127.0.0.1",
		"listen_port":   10443,
		"tls_mode":      "acme_cert",
		"settings_json": string(settingsJSON),
		"enabled":       true,
	})
	if strField(inb, "protocol") != "trojan" {
		t.Fatalf("inbound protocol = %q, want trojan", strField(inb, "protocol"))
	}
	if int64Field(inb, "listen_port") != 10443 {
		t.Fatalf("inbound listen_port = %d, want 10443", int64Field(inb, "listen_port"))
	}
}

func TestTier1_E4_UpdateAndDeleteInbound(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name":          "e4-upddel-m-" + randomHex(4),
		"region":        "US",
		"public_ip":     "198.51.100.74",
		"network_mode":  "public",
		"edge_443_mode": "singbox_direct",
		"dns_mode":      "system",
	})
	mid := strField(mObj, "id")
	tag := "trojan-mut-" + randomHex(3)
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id":    mid,
		"tag":           tag,
		"protocol":      "trojan",
		"listen":        "0.0.0.0",
		"listen_port":   11443,
		"tls_mode":      "none",
		"settings_json": "{}",
		"enabled":       true,
	})
	id := strField(inb, "id")
	_, mBefore, _ := env.Client.GetMachine(t, mid)
	vBefore := int64Field(mBefore, "desired_version")

	updCode, _, updRaw, err := env.Client.DoRaw(http.MethodPut, env.AdminPath+"/api/inbounds/"+url.PathEscape(id), map[string]any{
		"machine_id":    mid,
		"tag":           tag,
		"protocol":      "trojan",
		"listen":        "0.0.0.0",
		"listen_port":   12443,
		"tls_mode":      "none",
		"settings_json": "{}",
		"enabled":       false,
	}, nil)
	if err != nil || updCode != http.StatusOK {
		t.Fatalf("PUT /inbounds/%s failed: code=%d err=%v body=%s", id, updCode, err, string(updRaw))
	}
	var updMap map[string]any
	_ = json.Unmarshal(updRaw, &updMap)
	updMap = unwrapObj(updMap)
	if int64Field(updMap, "listen_port") != 12443 {
		t.Fatalf("updated inbound listen_port = %d, want 12443", int64Field(updMap, "listen_port"))
	}
	_, mAfterUpd, _ := env.Client.GetMachine(t, mid)
	vAfterUpd := int64Field(mAfterUpd, "desired_version")
	if vAfterUpd <= vBefore {
		t.Fatalf("expected desired_version bump on inbound update: %d -> %d", vBefore, vAfterUpd)
	}

	delCode, _, _, err := env.Client.DoRaw(http.MethodDelete, env.AdminPath+"/api/inbounds/"+url.PathEscape(id), nil, nil)
	if err != nil || (delCode != http.StatusOK && delCode != http.StatusNoContent) {
		t.Fatalf("DELETE /inbounds/%s failed: code=%d err=%v", id, delCode, err)
	}
	getCode, _, _, _ := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api/inbounds/"+url.PathEscape(id), nil, nil)
	if getCode != http.StatusNotFound {
		t.Fatalf("GET /inbounds/%s after delete returned %d, want 404", id, getCode)
	}
	_, mAfterDel, _ := env.Client.GetMachine(t, mid)
	if int64Field(mAfterDel, "desired_version") <= vAfterUpd {
		t.Fatalf("expected desired_version bump on inbound delete: %d -> %d", vAfterUpd, int64Field(mAfterDel, "desired_version"))
	}
	_ = fmt.Sprintf("")
}
