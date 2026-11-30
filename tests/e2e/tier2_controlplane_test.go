//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ============================================================================
// Tier 2 Control Plane Boundary & Negative Tests (E1–E4: 20 tests)
// ============================================================================

// --- E1 Boundaries (5 tests) ---

func TestTier2_E1_NonAdminPathsStrictlyReturn404(t *testing.T) {
	env := requireServerTarget(t)
	probes := []string{
		"/admin",
		"/admin/",
		"/api",
		"/api/machines",
		"/api/auth/login",
		"/api/auth/setup",
		"/auth/login",
		"/login",
		"/machines",
		"/users",
	}
	for _, p := range probes {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if p == env.AdminPath || strings.HasPrefix(p, env.AdminPath+"/") {
				continue
			}
			code, hdr, raw, err := env.Client.DoRaw(method, p, nil, nil)
			if err != nil {
				t.Fatalf("%s %s: %v", method, p, err)
			}
			if code != http.StatusNotFound {
				t.Fatalf("stealth probe %s %s returned %d, want strictly 404 (location=%q body=%s)",
					method, p, code, hdr.Get("Location"), string(raw))
			}
			if hdr.Get("WWW-Authenticate") != "" || hdr.Get("Location") != "" {
				t.Fatalf("stealth probe %s %s leaked auth/redirect headers: %v", method, p, hdr)
			}
		}
	}
}

func TestTier2_E1_WrongAdminPrefixReturns404(t *testing.T) {
	env := requireServerTarget(t)
	wrong := "/wrong_" + randomHex(5)
	for _, sub := range []string{"", "/", "/api/machines", "/api/auth/status", "/api/auth/login"} {
		p := wrong + sub
		code, _, raw, err := env.Client.DoRaw(http.MethodGet, p, nil, nil)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		if code != http.StatusNotFound {
			t.Fatalf("GET %s returned %d, want 404 (body=%s)", p, code, string(raw))
		}
	}
}

func TestTier2_E1_AdminPathPrefixConfusionRejected(t *testing.T) {
	env := requireServerTarget(t)
	probes := []string{
		env.AdminPath + "_evil/api/machines",
		env.AdminPath + "-2/api/auth/status",
		env.AdminPath + "extra/",
		"/prefix" + env.AdminPath + "/api/machines",
	}
	for _, p := range probes {
		code, _, raw, err := env.Client.DoRaw(http.MethodGet, p, nil, nil)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		if code != http.StatusNotFound {
			t.Fatalf("prefix confusion probe %s returned %d, want strictly 404 (body=%s)", p, code, string(raw))
		}
	}
}

func TestTier2_E1_UnauthenticatedAdminAPIReturns401(t *testing.T) {
	env := requireBootstrappedTarget(t)
	unauth := newAPIClient(env.BaseURL, env.AdminPath)

	targets := []struct {
		method string
		path   string
	}{
		{http.MethodGet, env.AdminPath + "/api/machines"},
		{http.MethodPost, env.AdminPath + "/api/machines"},
		{http.MethodGet, env.AdminPath + "/api/inbounds"},
		{http.MethodGet, env.AdminPath + "/api/nodes"},
		{http.MethodGet, env.AdminPath + "/api/users"},
	}
	for _, tc := range targets {
		code, _, _, err := unauth.DoRaw(tc.method, tc.path, map[string]any{}, nil)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		if code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s returned %d, want 401", tc.method, tc.path, code)
		}
	}
}

func TestTier2_E1_TamperedBearerTokenReturns401(t *testing.T) {
	env := requireBootstrappedTarget(t)
	badTokens := []string{
		"not-a-jwt",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsImV4cCI6OTk5OTk5OTk5OX0.invalidsignature",
		"Bearer",
	}
	for _, tok := range badTokens {
		unauth := newAPIClient(env.BaseURL, env.AdminPath)
		unauth.BearerToken = tok
		code, _, _, err := unauth.DoRaw(http.MethodGet, env.AdminPath+"/api/machines", nil, nil)
		if err != nil {
			t.Fatalf("GET with bad token %q: %v", tok, err)
		}
		if code != http.StatusUnauthorized {
			t.Fatalf("tampered token %q returned %d, want 401", tok, code)
		}
	}
}

// --- E2 Boundaries (5 tests) ---

func TestTier2_E2_ReSetupAfterInitRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.AdminPath+"/api/auth/setup", map[string]any{
		"username": "attacker",
		"password": "Attacker#Pass2026!",
	}, nil)
	if err != nil {
		t.Fatalf("second POST auth/setup: %v", err)
	}
	if code != http.StatusForbidden && code != http.StatusConflict && code != http.StatusBadRequest {
		t.Fatalf("second POST auth/setup returned %d, want 403/409/400 (body=%s)", code, string(raw))
	}
	// Verify original admin credentials still work.
	env.LoginWithAdmin(t)
}

func TestTier2_E2_LoginWrongPasswordRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	totpCode, err := GenerateTOTP(env.TOTPSecret, time.Now())
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	c := newAPIClient(env.BaseURL, env.AdminPath)
	totpField := env.Client.LoginTOTPField()
	code, _, raw, err := c.DoRaw(http.MethodPost, env.AdminPath+"/api/auth/login", map[string]any{
		"username": env.AdminUser,
		"password": "CompletelyWrongPassword!123",
		totpField:  totpCode,
	}, nil)
	if err != nil {
		t.Fatalf("POST auth/login: %v", err)
	}
	if code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("wrong password returned %d, want 401/403 (body=%s)", code, string(raw))
	}
}

func TestTier2_E2_LoginWrongTOTPRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	validCode, err := GenerateTOTP(env.TOTPSecret, time.Now())
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	wrongCode := "000000"
	if validCode == "000000" {
		wrongCode = "999999"
	}
	c := newAPIClient(env.BaseURL, env.AdminPath)
	totpField := env.Client.LoginTOTPField()
	code, _, raw, err := c.DoRaw(http.MethodPost, env.AdminPath+"/api/auth/login", map[string]any{
		"username": env.AdminUser,
		"password": env.AdminPass,
		totpField:  wrongCode,
	}, nil)
	if err != nil {
		t.Fatalf("POST auth/login: %v", err)
	}
	if code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("wrong TOTP returned %d, want 401/403 (body=%s)", code, string(raw))
	}
}

func TestTier2_E2_LoginExpiredTOTPRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	expiredCode, err := GenerateTOTP(env.TOTPSecret, time.Now().Add(-5*30*time.Second))
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	currentCode, _ := GenerateTOTP(env.TOTPSecret, time.Now())
	if expiredCode == currentCode {
		expiredCode = "123456"
	}
	c := newAPIClient(env.BaseURL, env.AdminPath)
	totpField := env.Client.LoginTOTPField()
	code, _, raw, err := c.DoRaw(http.MethodPost, env.AdminPath+"/api/auth/login", map[string]any{
		"username": env.AdminUser,
		"password": env.AdminPass,
		totpField:  expiredCode,
	}, nil)
	if err != nil {
		t.Fatalf("POST auth/login: %v", err)
	}
	if code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("expired TOTP (-150s) returned %d, want 401/403 (body=%s)", code, string(raw))
	}
}

func TestTier2_E2_SetupEmptyOrWeakInputsRejected(t *testing.T) {
	bin := requireSpawnedServerBin(t)
	srv := startSpawnedServerWithConfig(t, bin, serverConfig{})
	c := newAPIClient(srv.BaseURL(), srv.Cfg.AdminPath)

	badPayloads := []map[string]any{
		{"username": "", "password": "Valid#Password2026"},
		{"username": "admin", "password": ""},
		{"username": "admin", "password": "123"},
	}
	for _, body := range badPayloads {
		code, _, raw, err := c.DoRaw(http.MethodPost, srv.Cfg.AdminPath+"/api/auth/setup", body, nil)
		if err != nil {
			t.Fatalf("POST auth/setup: %v", err)
		}
		if code != http.StatusBadRequest && code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid setup payload %v returned %d, want 400/422 (body=%s)", body, code, string(raw))
		}
	}
}

// --- E3 Boundaries (5 tests) ---

func TestTier2_E3_InvalidMachineEnumModesRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	badCases := []map[string]any{
		{"name": "bad-net-" + randomHex(3), "region": "US", "network_mode": "invalid_mode", "edge_443_mode": "nginx_stream_sni", "dns_mode": "system"},
		{"name": "bad-443-" + randomHex(3), "region": "US", "network_mode": "public", "edge_443_mode": "apache_proxy", "dns_mode": "system"},
		{"name": "bad-dns-" + randomHex(3), "region": "US", "network_mode": "public", "edge_443_mode": "nginx_stream_sni", "dns_mode": "public_8888"},
	}
	for _, payload := range badCases {
		code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api("/machines"), payload, nil)
		if err != nil {
			t.Fatalf("POST /machines: %v", err)
		}
		if code != http.StatusBadRequest && code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid machine enum %v returned %d, want 400/422 (body=%s)", payload, code, string(raw))
		}
	}
}

func TestTier2_E3_EmptyMachineNameRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api("/machines"), map[string]any{
		"name":          "",
		"region":        "US",
		"network_mode":  "public",
		"edge_443_mode": "nginx_stream_sni",
		"dns_mode":      "system",
	}, nil)
	if err != nil {
		t.Fatalf("POST /machines: %v", err)
	}
	if code != http.StatusBadRequest && code != http.StatusUnprocessableEntity {
		t.Fatalf("empty machine name returned %d, want 400/422 (body=%s)", code, string(raw))
	}
}

func TestTier2_E3_NonExistentMachineReturns404(t *testing.T) {
	env := requireBootstrappedTarget(t)
	missingID := "nonexistent-machine-" + randomHex(6)

	gCode, _, _ := env.Client.GetMachine(t, missingID)
	if gCode != http.StatusNotFound {
		t.Fatalf("GET nonexistent machine returned %d, want 404", gCode)
	}
	uCode, _, _, _ := env.Client.DoRaw(http.MethodPut, env.Client.api("/machines/"+missingID), map[string]any{"name": "x"}, nil)
	if uCode != http.StatusNotFound {
		t.Fatalf("PUT nonexistent machine returned %d, want 404", uCode)
	}
	dCode := env.Client.DeleteMachine(t, missingID)
	if dCode != http.StatusNotFound {
		t.Fatalf("DELETE nonexistent machine returned %d, want 404", dCode)
	}
}

func TestTier2_E3_DeletedMachineTokenRejectedOnWS(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, tok := env.Client.CreateMachine(t, map[string]any{
		"name": "t2-del-ws-" + randomHex(4), "region": "US", "public_ip": "198.51.100.141",
		"network_mode": "public", "edge_443_mode": "nginx_stream_sni", "dns_mode": "system",
	})
	id := strField(mObj, "id")
	delCode := env.Client.DeleteMachine(t, id)
	if delCode != http.StatusOK && delCode != http.StatusNoContent {
		t.Fatalf("DELETE machine returned %d", delCode)
	}

	ws, welcome, err := authenticateAgentWS(t, env.BaseURL, tok, 0)
	if err == nil {
		_ = ws.Close()
		t.Fatalf("deleted machine token unexpectedly authenticated WS: %+v", welcome)
	}
	assertWSAuthRejected(t, err, "deleted machine token WS auth")
}

func TestTier2_E3_RandomInvalidTokenRejectedOnWS(t *testing.T) {
	env := requireBootstrappedTarget(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	badTok := "invalid-machine-token-" + randomHex(12)
	ws, err := DialWS(ctx, toWSURL(env.BaseURL)+"/agent/ws", http.Header{
		"Authorization":   []string{"Bearer " + badTok},
		"X-Machine-Token": []string{badTok},
	})
	if err != nil {
		assertWSAuthRejected(t, err, "random invalid token WS handshake")
		return
	}
	defer ws.Close()

	// If server upgrades first and authenticates via auth.hello, auth.hello must fail explicitly.
	if err := ws.SendEnvelope("auth.hello", "", map[string]any{
		"machine_token": badTok,
		"agent_version": "1.0.0",
	}); err != nil {
		assertWSAuthRejected(t, err, "random invalid token send auth.hello")
		return
	}
	msg, err := ws.ReadEnvelope(4 * time.Second)
	if err == nil {
		if msg.Type == "auth.welcome" {
			t.Fatalf("invalid token received auth.welcome!")
		}
		if msg.Type != "auth.error" && msg.Type != "error" {
			t.Fatalf("invalid token received unexpected non-error WS envelope %q: %s", msg.Type, string(msg.Payload))
		}
		return
	}
	assertWSAuthRejected(t, err, "random invalid token auth.hello response")
}

// --- E4 Boundaries (5 tests) ---

func TestTier2_E4_UnsupportedProtocolRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "t2-badproto-" + randomHex(4), "region": "US", "public_ip": "198.51.100.151",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api("/inbounds"), map[string]any{
		"machine_id": strField(mObj, "id"), "tag": "badproto", "protocol": "unsupported_proto_xyz",
		"listen": "0.0.0.0", "listen_port": 15001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	}, nil)
	if err != nil {
		t.Fatalf("POST /inbounds: %v", err)
	}
	if code != http.StatusBadRequest && code != http.StatusUnprocessableEntity {
		t.Fatalf("unsupported protocol returned %d, want 400/422 (body=%s)", code, string(raw))
	}
}

func TestTier2_E4_InvalidPortRangeRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "t2-badport-" + randomHex(4), "region": "US", "public_ip": "198.51.100.152",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	for _, port := range []int{0, -1, 65536, 99999} {
		code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api("/inbounds"), map[string]any{
			"machine_id": strField(mObj, "id"), "tag": "badport-" + randomHex(2), "protocol": "trojan",
			"listen": "0.0.0.0", "listen_port": port, "tls_mode": "none", "settings_json": "{}", "enabled": true,
		}, nil)
		if err != nil {
			t.Fatalf("POST /inbounds port=%d: %v", port, err)
		}
		if code != http.StatusBadRequest && code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid listen_port=%d returned %d, want 400/422 (body=%s)", port, code, string(raw))
		}
	}
}

func TestTier2_E4_DuplicatePortOrTagOnSameMachineRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "t2-dup-inb-" + randomHex(4), "region": "US", "public_ip": "198.51.100.153",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	mid := strField(mObj, "id")
	tag := "dup-tag-" + randomHex(3)
	env.Client.CreateInbound(t, map[string]any{
		"machine_id": mid, "tag": tag, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 16001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})

	// Duplicate tag on same machine
	c1, _, raw1, _ := env.Client.DoRaw(http.MethodPost, env.Client.api("/inbounds"), map[string]any{
		"machine_id": mid, "tag": tag, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 16002, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	}, nil)
	if c1 != http.StatusBadRequest && c1 != http.StatusConflict {
		t.Fatalf("duplicate tag on same machine returned %d, want 400/409 (body=%s)", c1, string(raw1))
	}

	// Duplicate listen+port on same machine
	c2, _, raw2, _ := env.Client.DoRaw(http.MethodPost, env.Client.api("/inbounds"), map[string]any{
		"machine_id": mid, "tag": "other-tag-" + randomHex(3), "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 16001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	}, nil)
	if c2 != http.StatusBadRequest && c2 != http.StatusConflict {
		t.Fatalf("duplicate listen+port on same machine returned %d, want 400/409 (body=%s)", c2, string(raw2))
	}
}

func TestTier2_E4_InboundMissingMachineRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api("/inbounds"), map[string]any{
		"machine_id": "nonexistent-machine-" + randomHex(4),
		"tag":        "orphan-inbound", "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 17001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	}, nil)
	if err != nil {
		t.Fatalf("POST /inbounds: %v", err)
	}
	if code != http.StatusBadRequest && code != http.StatusNotFound && code != http.StatusUnprocessableEntity {
		t.Fatalf("inbound with nonexistent machine_id returned %d, want 400/404/422 (body=%s)", code, string(raw))
	}
}

func TestTier2_E4_InvalidRealitySettingsRejected(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "t2-badreal-" + randomHex(4), "region": "US", "public_ip": "198.51.100.154",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	badSettings, _ := json.Marshal(map[string]any{
		"flow": "xtls-rprx-vision",
		// Missing private_key, server_name, short_id
	})
	code, _, raw, err := env.Client.DoRaw(http.MethodPost, env.Client.api("/inbounds"), map[string]any{
		"machine_id": strField(mObj, "id"), "tag": "bad-reality-" + randomHex(3),
		"protocol": "vless", "listen": "0.0.0.0", "listen_port": 17443,
		"tls_mode": "reality", "settings_json": string(badSettings), "enabled": true,
	}, nil)
	if err != nil {
		t.Fatalf("POST /inbounds: %v", err)
	}
	if code != http.StatusBadRequest && code != http.StatusUnprocessableEntity {
		t.Fatalf("VLESS-Reality missing keys/server_name returned %d, want 400/422 (body=%s)", code, string(raw))
	}
	_ = url.PathEscape
}
