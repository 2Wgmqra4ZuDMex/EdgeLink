package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/store/sqlite"
	"edgelink/web"
)

func newTestAPIServer(t *testing.T, adminPath string) (*Server, *sqlite.Store, *cluster.Hub, []byte) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "api_test.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})

	masterKey, err := crypto.DeriveKey("test-api-master-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	hub := cluster.NewHub(st, comp)
	t.Cleanup(func() {
		_ = hub.Close()
	})

	webFS, err := web.DistFS()
	if err != nil {
		t.Fatalf("web.DistFS: %v", err)
	}

	srv, err := NewServer(st, hub, Config{
		AdminPath: adminPath,
		MasterKey: masterKey,
		WebFS:     webFS,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, st, hub, masterKey
}

func doReq(t *testing.T, h http.Handler, method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("json encode: %v", err)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func bootstrapAndLogin(t *testing.T, srv *Server) (token string, cookie *http.Cookie) {
	t.Helper()
	ap := srv.AdminPath()
	rec := doReq(t, srv, http.MethodPost, ap+"/api/auth/setup", map[string]any{
		"username": "admin",
		"password": "Strong#Password2026!",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var setupResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &setupResp); err != nil {
		t.Fatalf("unmarshal setup: %v", err)
	}
	totpSecret, _ := setupResp["totp_secret"].(string)
	code, err := crypto.GenerateTOTPCode(totpSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}

	loginRec := doReq(t, srv, http.MethodPost, ap+"/api/auth/login", map[string]any{
		"username":  "admin",
		"password":  "Strong#Password2026!",
		"totp_code": code,
	}, nil)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200: %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp map[string]any
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("unmarshal login: %v", err)
	}
	tok, _ := loginResp["token"].(string)
	if tok == "" {
		t.Fatal("expected non-empty token from login")
	}
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("expected session cookie from login")
	}
	return tok, cookie
}

func TestServer_StealthRoutingAndSPA(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "ops_vault/")
	if srv.AdminPath() != "/ops_vault" {
		t.Fatalf("AdminPath() = %q, want /ops_vault", srv.AdminPath())
	}

	// /healthz
	hz := doReq(t, srv, http.MethodGet, "/healthz", nil, nil)
	if hz.Code != http.StatusOK || !strings.Contains(hz.Body.String(), "ok") {
		t.Fatalf("/healthz failed: code=%d body=%s", hz.Code, hz.Body.String())
	}

	// Exact ADMIN_PATH, ADMIN_PATH/, and dot-containing asset filenames serve HTML directly without 301 redirect.
	for _, p := range []string{"/ops_vault", "/ops_vault/", "/ops_vault/index.html", "/ops_vault/app.123.js"} {
		rec := doReq(t, srv, http.MethodGet, p, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", p, rec.Code)
		}
		if rec.Header().Get("Location") != "" {
			t.Fatalf("GET %s unexpected Location header: %q", p, rec.Header().Get("Location"))
		}
		if !strings.Contains(strings.ToLower(rec.Header().Get("Content-Type")), "text/html") {
			t.Fatalf("GET %s Content-Type = %q", p, rec.Header().Get("Content-Type"))
		}
		if !strings.Contains(strings.ToLower(rec.Body.String()), "<html") {
			t.Fatalf("GET %s body is not HTML: %s", p, rec.Body.String())
		}
	}

	// Prefix confusion, dot-segments, encoded dot-segments, and non-admin paths strictly return 404 with no Location/WWW-Authenticate.
	probes := []string{
		"/",
		"/admin",
		"/admin/",
		"/admin/api/machines",
		"/api",
		"/api/users",
		"/ops_vault_evil/api/machines",
		"/ops_vault-2/api/auth/status",
		"/ops_vaultextra/",
		"/prefix/ops_vault/api/machines",
		"/ops_vault/../admin",
		"/ops_vault/../admin/api/users",
		"/ops_vault/../api/machines",
		"/ops_vault/./",
		"/ops_vault/%2e%2e/admin",
		"/ops_vault/%2E%2E/admin/api/users",
		"/sub/..",
	}
	for _, p := range probes {
		for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			rec := doReq(t, srv, m, p, nil, nil)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("stealth probe %s %s = %d, want 404 (body=%s)", m, p, rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" || rec.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("stealth probe %s %s leaked headers: %v", m, p, rec.Header())
			}
		}
	}
}

func TestServer_AuthSetupValidationLoginLogoutAndMiddleware(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/adm_test")
	ap := srv.AdminPath()

	// Uninitialized status
	st0 := doReq(t, srv, http.MethodGet, ap+"/api/auth/status", nil, nil)
	if st0.Code != http.StatusOK || !strings.Contains(st0.Body.String(), `"initialized":false`) {
		t.Fatalf("auth/status before setup = %d %s", st0.Code, st0.Body.String())
	}

	// Bad setup payloads rejected with 400
	for _, bad := range []map[string]any{
		{"username": "", "password": "Strong#Password2026!"},
		{"username": "admin", "password": ""},
		{"username": "admin", "password": "123"},
		{"username": "admin", "password": strings.Repeat("a", 73)},
	} {
		rec := doReq(t, srv, http.MethodPost, ap+"/api/auth/setup", bad, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad setup %v = %d, want 400", bad, rec.Code)
		}
	}

	tok, cookie := bootstrapAndLogin(t, srv)

	// Re-setup returns 409
	re := doReq(t, srv, http.MethodPost, ap+"/api/auth/setup", map[string]any{
		"username": "attacker",
		"password": "Another#Password2026!",
	}, nil)
	if re.Code != http.StatusConflict {
		t.Fatalf("re-setup status = %d, want 409", re.Code)
	}

	// auth/status does not leak secrets
	st1 := doReq(t, srv, http.MethodGet, ap+"/api/auth/status", nil, nil)
	if strings.Contains(st1.Body.String(), "totp_secret") || strings.Contains(st1.Body.String(), "password") {
		t.Fatalf("auth/status leaked secrets: %s", st1.Body.String())
	}

	// Invalid Authorization header must NOT fall back to valid session cookie.
	reqWithCookieAndBadAuth := httptest.NewRequest(http.MethodGet, ap+"/api/machines", nil)
	reqWithCookieAndBadAuth.AddCookie(cookie)
	reqWithCookieAndBadAuth.Header.Set("Authorization", "Bearer invalid-token")
	badAuthRec := httptest.NewRecorder()
	srv.ServeHTTP(badAuthRec, reqWithCookieAndBadAuth)
	if badAuthRec.Code != http.StatusUnauthorized {
		t.Fatalf("bad Bearer with valid cookie returned %d, want 401", badAuthRec.Code)
	}

	// Valid cookie works when Authorization header is absent.
	reqCookieOnly := httptest.NewRequest(http.MethodGet, ap+"/api/machines", nil)
	reqCookieOnly.AddCookie(cookie)
	okCookieRec := httptest.NewRecorder()
	srv.ServeHTTP(okCookieRec, reqCookieOnly)
	if okCookieRec.Code != http.StatusOK {
		t.Fatalf("valid cookie returned %d, want 200", okCookieRec.Code)
	}

	// Logout revokes token.
	loRec := doReq(t, srv, http.MethodPost, ap+"/api/auth/logout", nil, map[string]string{
		"Authorization": "Bearer " + tok,
	})
	if loRec.Code != http.StatusOK {
		t.Fatalf("logout = %d", loRec.Code)
	}
	afterLogout := doReq(t, srv, http.MethodGet, ap+"/api/machines", nil, map[string]string{
		"Authorization": "Bearer " + tok,
	})
	if afterLogout.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token still accepted: %d", afterLogout.Code)
	}
}

func TestServer_CRUD_RealityEncryption_UserDTO_AndSubscriptions(t *testing.T) {
	srv, st, _, masterKey := newTestAPIServer(t, "/adm_crud")
	ap := srv.AdminPath()
	tok, _ := bootstrapAndLogin(t, srv)
	auth := map[string]string{"Authorization": "Bearer " + tok}

	// 1. Create machine -> token returned once, never leaked on GET
	mRec := doReq(t, srv, http.MethodPost, ap+"/api/machines", map[string]any{
		"name": "edge-us", "region": "US", "public_ip": "198.51.100.1",
	}, auth)
	if mRec.Code != http.StatusCreated {
		t.Fatalf("create machine = %d: %s", mRec.Code, mRec.Body.String())
	}
	var mResp map[string]any
	_ = json.Unmarshal(mRec.Body.Bytes(), &mResp)
	mid, _ := mResp["id"].(string)
	mTok, _ := mResp["token"].(string)
	if mid == "" || mTok == "" {
		t.Fatalf("missing machine id/token: %v", mResp)
	}
	getM := doReq(t, srv, http.MethodGet, ap+"/api/machines/"+mid, nil, auth)
	if strings.Contains(getM.Body.String(), mTok) || strings.Contains(getM.Body.String(), "token_hash") {
		t.Fatalf("GET machine leaked secret: %s", getM.Body.String())
	}

	// 2. Reality keypair + Inbound validation & private_key encryption
	kpRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds/reality-keypair", nil, auth)
	if kpRec.Code != http.StatusOK {
		t.Fatalf("reality-keypair = %d", kpRec.Code)
	}
	var kp map[string]any
	_ = json.Unmarshal(kpRec.Body.Bytes(), &kp)
	priv, _ := kp["private_key"].(string)
	pub, _ := kp["public_key"].(string)
	sid, _ := kp["short_id"].(string)

	// Missing reality fields -> 400
	badInb := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id": mid, "tag": "bad-real", "protocol": "vless",
		"listen": "0.0.0.0", "listen_port": 443, "tls_mode": "reality", "settings_json": `{"flow":"xtls-rprx-vision"}`,
	}, auth)
	if badInb.Code != http.StatusBadRequest {
		t.Fatalf("invalid reality inbound = %d, want 400", badInb.Code)
	}

	settingsBytes, _ := json.Marshal(map[string]any{
		"flow":        "xtls-rprx-vision",
		"private_key": priv,
		"public_key":  pub,
		"short_id":    sid,
		"server_name": "www.microsoft.com",
	})
	inbRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id": mid, "tag": "vless-1", "protocol": "vless",
		"listen": "0.0.0.0", "listen_port": 443, "tls_mode": "reality", "settings_json": string(settingsBytes),
	}, auth)
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("create inbound = %d: %s", inbRec.Code, inbRec.Body.String())
	}
	if strings.Contains(inbRec.Body.String(), priv) {
		t.Fatalf("inbound response leaked plaintext private_key")
	}
	var inbResp map[string]any
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)
	iid, _ := inbResp["id"].(string)

	// Verify SQLite stored encrypted key decryptable by masterKey.
	storedInb, err := st.GetInbound(context.Background(), iid)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	var storedSettings map[string]any
	_ = json.Unmarshal([]byte(storedInb.SettingsJSON), &storedSettings)
	encKey, _ := storedSettings["private_key_enc"].(string)
	decKey, err := crypto.DecryptAESGCM(masterKey, encKey)
	if err != nil || string(decKey) != priv {
		t.Fatalf("decrypted private_key_enc = %q (err=%v), want %q", string(decKey), err, priv)
	}

	// Duplicate listen+port on same machine -> 409
	dupPort := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id": mid, "tag": "trojan-dup-port", "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 443, "tls_mode": "none", "settings_json": "{}",
	}, auth)
	if dupPort.Code != http.StatusConflict {
		t.Fatalf("duplicate listen+port = %d, want 409", dupPort.Code)
	}

	// 3. Node defaults (rate=1.0, visible=true) and empty entry_machine_id normalized to nil
	nRec := doReq(t, srv, http.MethodPost, ap+"/api/nodes", map[string]any{
		"name": "LAX-1", "inbound_id": iid, "entry_machine_id": "   ", "server_addr": "198.51.100.1", "server_port": 443,
	}, auth)
	if nRec.Code != http.StatusCreated {
		t.Fatalf("create node = %d: %s", nRec.Code, nRec.Body.String())
	}
	var nResp map[string]any
	_ = json.Unmarshal(nRec.Body.Bytes(), &nResp)
	nid, _ := nResp["id"].(string)
	if nResp["rate"] != 1.0 || nResp["visible"] != true {
		t.Fatalf("node defaults unexpected: %v", nResp)
	}
	if _, hasEntry := nResp["entry_machine_id"]; hasEntry {
		t.Fatalf("expected empty entry_machine_id to be omitted (nil), got %v", nResp["entry_machine_id"])
	}

	// 4. Group + Bind + Delete conflict 409 when user exists
	gRec := doReq(t, srv, http.MethodPost, ap+"/api/user-groups", map[string]any{
		"name": "vip", "default_traffic_limit_bytes": 5000,
	}, auth)
	if gRec.Code != http.StatusCreated {
		t.Fatalf("create group = %d", gRec.Code)
	}
	var gResp map[string]any
	_ = json.Unmarshal(gRec.Body.Bytes(), &gResp)
	gid, _ := gResp["id"].(string)

	bindRec := doReq(t, srv, http.MethodPut, ap+"/api/groups/"+gid+"/nodes", map[string]any{
		"node_ids": []string{nid},
	}, auth)
	if bindRec.Code != http.StatusOK {
		t.Fatalf("bind group nodes = %d: %s", bindRec.Code, bindRec.Body.String())
	}

	// 5. User DTO: int64 expired_at, partial PUT, reset-sub-token
	exp := time.Now().Add(24 * time.Hour).Unix()
	uRec := doReq(t, srv, http.MethodPost, ap+"/api/users", map[string]any{
		"username": "bob", "group_id": gid, "expired_at": exp,
	}, auth)
	if uRec.Code != http.StatusCreated {
		t.Fatalf("create user = %d: %s", uRec.Code, uRec.Body.String())
	}
	var uResp map[string]any
	_ = json.Unmarshal(uRec.Body.Bytes(), &uResp)
	uid, _ := uResp["id"].(string)
	subTok, _ := uResp["sub_token"].(string)
	if int64(uResp["traffic_limit_bytes"].(float64)) != 5000 {
		t.Fatalf("expected group default limit 5000, got %v", uResp["traffic_limit_bytes"])
	}
	if int64(uResp["expired_at"].(float64)) != exp {
		t.Fatalf("expired_at = %v, want %d", uResp["expired_at"], exp)
	}

	// Deleting group with active user -> 409 Conflict (never 500).
	delGrp := doReq(t, srv, http.MethodDelete, ap+"/api/groups/"+gid, nil, auth)
	if delGrp.Code != http.StatusConflict {
		t.Fatalf("delete group with active user = %d, want 409", delGrp.Code)
	}

	// Subscription GET & HEAD
	subGet := doReq(t, srv, http.MethodGet, "/sub/"+subTok+"?format=clash", nil, nil)
	if subGet.Code != http.StatusOK || !strings.Contains(subGet.Body.String(), "[US] LAX-1") {
		t.Fatalf("GET /sub failed: code=%d body=%s", subGet.Code, subGet.Body.String())
	}
	subHead := doReq(t, srv, http.MethodHead, "/sub/"+subTok+"?format=clash", nil, nil)
	if subHead.Code != http.StatusOK || subHead.Body.Len() != 0 || subHead.Header().Get("Subscription-Userinfo") == "" {
		t.Fatalf("HEAD /sub failed: code=%d len=%d hdr=%v", subHead.Code, subHead.Body.Len(), subHead.Header())
	}

	// Revoked secondary token returns 403.
	secTokPlain := "secondary-revoked-tok"
	now := time.Now().UTC()
	secTok := &domain.SubscriptionToken{
		UserID:    uid,
		TokenHash: crypto.HashToken(secTokPlain),
		Name:      "clash",
	}
	if err := st.CreateSubscriptionToken(context.Background(), secTok); err != nil {
		t.Fatalf("CreateSubscriptionToken: %v", err)
	}
	if err := st.RevokeSubscriptionToken(context.Background(), secTok.ID, now); err != nil {
		t.Fatalf("RevokeSubscriptionToken: %v", err)
	}
	revRec := doReq(t, srv, http.MethodGet, "/sub/"+secTokPlain, nil, nil)
	if revRec.Code != http.StatusForbidden {
		t.Fatalf("revoked secondary token returned %d, want 403", revRec.Code)
	}

	// Partial PUT banning user preserves expired_at & traffic_limit_bytes; expired_at=0 clears it.
	banRec := doReq(t, srv, http.MethodPut, ap+"/api/users/"+uid, map[string]any{
		"banned": true,
	}, auth)
	if banRec.Code != http.StatusOK {
		t.Fatalf("ban user = %d", banRec.Code)
	}
	var banResp map[string]any
	_ = json.Unmarshal(banRec.Body.Bytes(), &banResp)
	if banResp["banned"] != true || int64(banResp["traffic_limit_bytes"].(float64)) != 5000 || int64(banResp["expired_at"].(float64)) != exp {
		t.Fatalf("partial PUT clobbered fields: %v", banResp)
	}

	// Banned user sub returns 403
	banSub := doReq(t, srv, http.MethodGet, "/sub/"+subTok, nil, nil)
	if banSub.Code != http.StatusForbidden {
		t.Fatalf("banned sub returned %d, want 403", banSub.Code)
	}

	// Reset sub token + clear expired_at
	rstRec := doReq(t, srv, http.MethodPost, ap+"/api/users/"+uid+"/reset-sub-token", nil, auth)
	if rstRec.Code != http.StatusOK {
		t.Fatalf("reset-sub-token = %d", rstRec.Code)
	}
	var rstResp map[string]any
	_ = json.Unmarshal(rstRec.Body.Bytes(), &rstResp)
	if rstResp["sub_token"] == subTok || rstResp["sub_token"] == "" {
		t.Fatalf("sub_token was not rotated: %v", rstResp["sub_token"])
	}

	clrRec := doReq(t, srv, http.MethodPut, ap+"/api/users/"+uid, map[string]any{
		"expired_at": 0,
		"banned":     false,
	}, auth)
	var clrResp map[string]any
	_ = json.Unmarshal(clrRec.Body.Bytes(), &clrResp)
	if int64(clrResp["expired_at"].(float64)) != 0 {
		t.Fatalf("expected expired_at=0 after clear, got %v", clrResp["expired_at"])
	}

	// Traffic logs endpoint
	tlRec := doReq(t, srv, http.MethodGet, ap+"/api/traffic/logs?limit=10", nil, auth)
	if tlRec.Code != http.StatusOK {
		t.Fatalf("GET /traffic/logs = %d", tlRec.Code)
	}
}

func TestServer_DynamicAdminPathSPAInjectionAndAssets(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "spa_test.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	masterKey, err := crypto.DeriveKey("test-spa-master-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	mapFS := fstest.MapFS{
		"index.html": {
			Data: []byte(`<!doctype html><html><HEAD><meta charset="utf-8" /><script type="module" src="./assets/app.js"></script></HEAD><body><div id="root"></div></body></html>`),
		},
		"assets/app.js": {
			Data: []byte(`console.log("edgelink");`),
		},
		"assets/style.css": {
			Data: []byte(`body { margin: 0; }`),
		},
		"assets/icon.svg": {
			Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`),
		},
	}

	srv, err := NewServer(st, nil, Config{
		AdminPath: "/panel-x9k2/secret",
		MasterKey: masterKey,
		WebFS:     mapFS,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Entry without trailing slash, with trailing slash, and nested client route all inject <base>, <meta>, and window.__EDGELINK_ADMIN_PATH__ with no-store & no Location redirect.
	for _, p := range []string{"/panel-x9k2/secret", "/panel-x9k2/secret/", "/panel-x9k2/secret/users/123"} {
		rec := doReq(t, srv, http.MethodGet, p, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", p, rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			t.Fatalf("GET %s unexpected Location: %q", p, loc)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache, no-store, must-revalidate" {
			t.Fatalf("GET %s Cache-Control = %q", p, cc)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `<base href="/panel-x9k2/secret/" />`) {
			t.Fatalf("GET %s missing injected <base>: %s", p, body)
		}
		if !strings.Contains(body, `<meta name="edgelink-admin-path" content="/panel-x9k2/secret" />`) {
			t.Fatalf("GET %s missing injected <meta>: %s", p, body)
		}
		if !strings.Contains(body, `window.__EDGELINK_ADMIN_PATH__="/panel-x9k2/secret";`) {
			t.Fatalf("GET %s missing injected script var: %s", p, body)
		}
	}

	// 2. Static assets under {ADMIN_PATH}/assets/* return Alpine-safe Content-Type and immutable Cache-Control.
	assetCases := []struct {
		path string
		ct   string
		body string
	}{
		{"/panel-x9k2/secret/assets/app.js", "text/javascript; charset=utf-8", `console.log("edgelink");`},
		{"/panel-x9k2/secret/assets/style.css", "text/css; charset=utf-8", `body { margin: 0; }`},
		{"/panel-x9k2/secret/assets/icon.svg", "image/svg+xml", `<svg`},
	}
	for _, tc := range assetCases {
		rec := doReq(t, srv, http.MethodGet, tc.path, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", tc.path, rec.Code)
		}
		if gotCT := rec.Header().Get("Content-Type"); gotCT != tc.ct {
			t.Fatalf("GET %s Content-Type = %q, want %q", tc.path, gotCT, tc.ct)
		}
		if gotCC := rec.Header().Get("Cache-Control"); gotCC != "public, max-age=31536000, immutable" {
			t.Fatalf("GET %s Cache-Control = %q", tc.path, gotCC)
		}
		if !strings.Contains(rec.Body.String(), tc.body) {
			t.Fatalf("GET %s unexpected body: %s", tc.path, rec.Body.String())
		}
	}

	// 3. Root /assets/* and prefix-confused paths strictly return 404.
	for _, bad := range []string{"/assets/app.js", "/panel-x9k2/assets/app.js", "/panel-x9k2/secret-evil/assets/app.js", "/admin/assets/app.js"} {
		rec := doReq(t, srv, http.MethodGet, bad, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", bad, rec.Code)
		}
	}

	// 4. {ADMIN_PATH}/api/* takes precedence over SPA fallback.
	apiRec := doReq(t, srv, http.MethodGet, "/panel-x9k2/secret/api/auth/status", nil, nil)
	if apiRec.Code != http.StatusOK || !strings.Contains(apiRec.Body.String(), `"initialized":false`) {
		t.Fatalf("GET API status = %d %s", apiRec.Code, apiRec.Body.String())
	}
}

func TestAuthTOTPReplayRejectedAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "totp_replay.db")
	st1, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open 1: %v", err)
	}
	t.Cleanup(func() { _ = st1.Close() })
	masterKey, _ := crypto.DeriveKey("test-totp-master-key")
	srv1, err := NewServer(st1, nil, Config{AdminPath: "/ops", MasterKey: masterKey})
	if err != nil {
		t.Fatalf("NewServer 1: %v", err)
	}

	setupRec := doReq(t, srv1, http.MethodPost, "/ops/api/auth/setup", map[string]any{
		"username": "admin",
		"password": "Strong#Password2026!",
	}, nil)
	if setupRec.Code != http.StatusOK {
		t.Fatalf("setup = %d: %s", setupRec.Code, setupRec.Body.String())
	}
	var setupResp map[string]any
	_ = json.Unmarshal(setupRec.Body.Bytes(), &setupResp)
	totpSecret, _ := setupResp["totp_secret"].(string)

	now := time.Now().UTC()
	code0, err := crypto.GenerateTOTPCode(totpSecret, now)
	if err != nil {
		t.Fatalf("GenerateTOTPCode(now): %v", err)
	}

	// First login with code0 succeeds.
	rec1 := doReq(t, srv1, http.MethodPost, "/ops/api/auth/login", map[string]any{
		"username":  "admin",
		"password":  "Strong#Password2026!",
		"totp_code": code0,
	}, nil)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first login = %d: %s", rec1.Code, rec1.Body.String())
	}

	// Immediate replay of code0 on same server is rejected with 401.
	recReplay := doReq(t, srv1, http.MethodPost, "/ops/api/auth/login", map[string]any{
		"username":  "admin",
		"password":  "Strong#Password2026!",
		"totp_code": code0,
	}, nil)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for in-process TOTP replay, got %d: %s", recReplay.Code, recReplay.Body.String())
	}
	_ = st1.Close()

	// Reopen DB & construct fresh Server (simulating restart) -> replay of code0 MUST still fail!
	st2, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open 2: %v", err)
	}
	defer st2.Close()
	srv2, err := NewServer(st2, nil, Config{AdminPath: "/ops", MasterKey: masterKey})
	if err != nil {
		t.Fatalf("NewServer 2: %v", err)
	}
	recRestartReplay := doReq(t, srv2, http.MethodPost, "/ops/api/auth/login", map[string]any{
		"username":  "admin",
		"password":  "Strong#Password2026!",
		"totp_code": code0,
	}, nil)
	if recRestartReplay.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for cross-restart TOTP replay, got %d: %s", recRestartReplay.Code, recRestartReplay.Body.String())
	}

	// Next valid step (+30s, accepted within +1 window) succeeds!
	codeNext, err := crypto.GenerateTOTPCode(totpSecret, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("GenerateTOTPCode(+30s): %v", err)
	}
	recNext := doReq(t, srv2, http.MethodPost, "/ops/api/auth/login", map[string]any{
		"username":  "admin",
		"password":  "Strong#Password2026!",
		"totp_code": codeNext,
	}, nil)
	if recNext.Code != http.StatusOK {
		t.Fatalf("expected 200 for next TOTP step after restart, got %d: %s", recNext.Code, recNext.Body.String())
	}
}

func TestAuthLoginBruteForceRateLimit(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/ops")
	ap := srv.AdminPath()
	setupRec := doReq(t, srv, http.MethodPost, ap+"/api/auth/setup", map[string]any{
		"username": "admin",
		"password": "Strong#Password2026!",
	}, nil)
	if setupRec.Code != http.StatusOK {
		t.Fatalf("setup = %d: %s", setupRec.Code, setupRec.Body.String())
	}
	var setupResp map[string]any
	_ = json.Unmarshal(setupRec.Body.Bytes(), &setupResp)
	totpSecret, _ := setupResp["totp_secret"].(string)

	for i := 0; i < defaultMaxLoginFailures; i++ {
		req := httptest.NewRequest(http.MethodPost, ap+"/api/auth/login", strings.NewReader(`{"username":"admin","password":"wrong","totp_code":"000000"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.42:12345"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i+1, rec.Code)
		}
	}

	// Next attempt from locked IP is rejected with 429 + Retry-After even with valid credentials.
	validCode, _ := crypto.GenerateTOTPCode(totpSecret, time.Now().UTC())
	lockedPayload, _ := json.Marshal(map[string]any{
		"username":  "admin",
		"password":  "Strong#Password2026!",
		"totp_code": validCode,
	})
	lockedReq := httptest.NewRequest(http.MethodPost, ap+"/api/auth/login", bytes.NewReader(lockedPayload))
	lockedReq.Header.Set("Content-Type", "application/json")
	lockedReq.RemoteAddr = "198.51.100.42:54321"
	lockedRec := httptest.NewRecorder()
	srv.ServeHTTP(lockedRec, lockedReq)
	if lockedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on locked-out IP, got %d: %s", lockedRec.Code, lockedRec.Body.String())
	}
	if lockedRec.Header().Get("Retry-After") == "" {
		t.Fatal("expected non-empty Retry-After header on 429 response")
	}

	// Different IP is unaffected and succeeds cleanly.
	otherReq := httptest.NewRequest(http.MethodPost, ap+"/api/auth/login", bytes.NewReader(lockedPayload))
	otherReq.Header.Set("Content-Type", "application/json")
	otherReq.RemoteAddr = "203.0.113.99:9000"
	otherRec := httptest.NewRecorder()
	srv.ServeHTTP(otherRec, otherReq)
	if otherRec.Code != http.StatusOK {
		t.Fatalf("expected unblocked IP login=200, got %d: %s", otherRec.Code, otherRec.Body.String())
	}
}

func TestLogoutJWTRevocationPersistsAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "jti_persist.db")
	st1, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open 1: %v", err)
	}
	t.Cleanup(func() { _ = st1.Close() })
	masterKey, _ := crypto.DeriveKey("test-jti-master-key")
	srv1, err := NewServer(st1, nil, Config{AdminPath: "/ops", MasterKey: masterKey})
	if err != nil {
		t.Fatalf("NewServer 1: %v", err)
	}

	tok, _ := bootstrapAndLogin(t, srv1)
	authHdr := map[string]string{"Authorization": "Bearer " + tok}

	okRec := doReq(t, srv1, http.MethodGet, "/ops/api/groups", nil, authHdr)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 before logout, got %d", okRec.Code)
	}

	logoutRec := doReq(t, srv1, http.MethodPost, "/ops/api/auth/logout", nil, authHdr)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout = %d: %s", logoutRec.Code, logoutRec.Body.String())
	}

	afterRec := doReq(t, srv1, http.MethodGet, "/ops/api/groups", nil, authHdr)
	if afterRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", afterRec.Code)
	}
	_ = st1.Close()

	// Simulate process restart with empty in-memory revokedJTIs map.
	st2, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open 2: %v", err)
	}
	defer st2.Close()
	srv2, err := NewServer(st2, nil, Config{AdminPath: "/ops", MasterKey: masterKey})
	if err != nil {
		t.Fatalf("NewServer 2: %v", err)
	}
	restartRec := doReq(t, srv2, http.MethodGet, "/ops/api/groups", nil, authHdr)
	if restartRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected logged-out JWT to remain 401 after restart, got %d: %s", restartRec.Code, restartRec.Body.String())
	}
}

func TestAPIInputValidationAndErrorSanitization(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/ops")
	ap := srv.AdminPath()
	tok, _ := bootstrapAndLogin(t, srv)
	hdr := map[string]string{"Authorization": "Bearer " + tok}

	// Trailing JSON tokens rejected cleanly.
	trailReq := httptest.NewRequest(http.MethodPost, ap+"/api/groups", strings.NewReader(`{"name":"g1"}{"extra":true}`))
	trailReq.Header.Set("Authorization", "Bearer "+tok)
	trailReq.Header.Set("Content-Type", "application/json")
	trailRec := httptest.NewRecorder()
	srv.ServeHTTP(trailRec, trailReq)
	if trailRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for trailing JSON tokens, got %d: %s", trailRec.Code, trailRec.Body.String())
	}

	// Invalid group reset_strategy and negative limits rejected.
	for _, badGroup := range []map[string]any{
		{"name": "g-bad-strat", "reset_strategy": "weekly"},
		{"name": "g-neg-speed", "speed_limit_mbps": -1},
		{"name": "g-neg-dev", "device_limit": -2},
	} {
		rec := doReq(t, srv, http.MethodPost, ap+"/api/groups", badGroup, hdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad group %v, got %d: %s", badGroup, rec.Code, rec.Body.String())
		}
	}

	// Create valid group & machine for user/inbound/node checks.
	grpRec := doReq(t, srv, http.MethodPost, ap+"/api/groups", map[string]any{
		"name":           "valid-grp",
		"reset_strategy": "monthly",
	}, hdr)
	if grpRec.Code != http.StatusCreated {
		t.Fatalf("create valid group = %d: %s", grpRec.Code, grpRec.Body.String())
	}
	var grpResp domain.UserGroup
	_ = json.Unmarshal(grpRec.Body.Bytes(), &grpResp)

	// Invalid group updates rejected.
	if rec := doReq(t, srv, http.MethodPut, ap+"/api/groups/"+grpResp.ID, map[string]any{"reset_strategy": "hourly"}, hdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 updating invalid reset_strategy, got %d", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodPut, ap+"/api/groups/"+grpResp.ID, map[string]any{"device_limit": -5}, hdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 updating negative device_limit, got %d", rec.Code)
	}

	// Invalid user role on create and update rejected.
	if rec := doReq(t, srv, http.MethodPost, ap+"/api/users", map[string]any{
		"username": "badrole",
		"group_id": grpResp.ID,
		"role":     "superadmin",
	}, hdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid create user role, got %d: %s", rec.Code, rec.Body.String())
	}
	userRec := doReq(t, srv, http.MethodPost, ap+"/api/users", map[string]any{
		"username": "gooduser",
		"group_id": grpResp.ID,
	}, hdr)
	if userRec.Code != http.StatusCreated {
		t.Fatalf("create user = %d: %s", userRec.Code, userRec.Body.String())
	}
	var userResp map[string]any
	_ = json.Unmarshal(userRec.Body.Bytes(), &userResp)
	userID, _ := userResp["id"].(string)
	if rec := doReq(t, srv, http.MethodPut, ap+"/api/users/"+userID, map[string]any{"role": "root"}, hdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid update user role, got %d", rec.Code)
	}

	// Create machine, then inbound with certificate_id: "" -> normalized to nil and succeeds (201).
	m := &domain.Machine{Name: "api-val-m", TokenHash: crypto.HashToken("api-val-tok")}
	if err := st.CreateMachine(context.Background(), m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	inbRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":     m.ID,
		"tag":            "in-empty-cert",
		"protocol":       "vless",
		"listen_port":    443,
		"tls_mode":       "none",
		"certificate_id": "",
	}, hdr)
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for inbound with empty certificate_id, got %d: %s", inbRec.Code, inbRec.Body.String())
	}
	var inbResp domain.Inbound
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)

	// Node rate <= 0 rejected on create & update.
	if rec := doReq(t, srv, http.MethodPost, ap+"/api/nodes", map[string]any{
		"name":        "zero-rate",
		"inbound_id":  inbResp.ID,
		"server_addr": "1.2.3.4",
		"server_port": 443,
		"rate":        0,
	}, hdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for node rate=0, got %d: %s", rec.Code, rec.Body.String())
	}

	nodeRec := doReq(t, srv, http.MethodPost, ap+"/api/nodes", map[string]any{
		"name":        "pos-rate",
		"inbound_id":  inbResp.ID,
		"server_addr": "1.2.3.4",
		"server_port": 443,
		"rate":        1.5,
	}, hdr)
	if nodeRec.Code != http.StatusCreated {
		t.Fatalf("create valid node = %d: %s", nodeRec.Code, nodeRec.Body.String())
	}
	var nodeResp domain.Node
	_ = json.Unmarshal(nodeRec.Body.Bytes(), &nodeResp)
	if rec := doReq(t, srv, http.MethodPut, ap+"/api/nodes/"+nodeResp.ID, map[string]any{"rate": 0}, hdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 updating node rate=0, got %d: %s", rec.Code, rec.Body.String())
	}

	// Sanitize raw SQLite constraint errors & internal errors.
	errRec := httptest.NewRecorder()
	writeDomainError(errRec, errors.New(`sqlite: FOREIGN KEY constraint failed (787)`))
	if strings.Contains(strings.ToLower(errRec.Body.String()), "sqlite") || strings.Contains(errRec.Body.String(), "787") {
		t.Fatalf("expected raw SQLite error sanitized in HTTP response, got %s", errRec.Body.String())
	}
	fkRec := doReq(t, srv, http.MethodDelete, ap+"/api/groups/"+grpResp.ID, nil, hdr)
	if strings.Contains(strings.ToLower(fkRec.Body.String()), "sqlite") || strings.Contains(fkRec.Body.String(), "787") || strings.Contains(fkRec.Body.String(), "1811") {
		t.Fatalf("expected FK constraint error sanitized, got status=%d body=%s", fkRec.Code, fkRec.Body.String())
	}

	// Traffic summary and prune endpoints.
	uRec := doReq(t, srv, http.MethodPost, ap+"/api/users", map[string]any{
		"username":            "traffic-api-user",
		"group_id":            grpResp.ID,
		"traffic_limit_bytes": 100000,
	}, hdr)
	if uRec.Code != http.StatusCreated {
		t.Fatalf("create user = %d: %s", uRec.Code, uRec.Body.String())
	}
	var uResp struct {
		ID   string `json:"id"`
		UUID string `json:"uuid"`
	}
	_ = json.Unmarshal(uRec.Body.Bytes(), &uResp)
	_ = st.SetGroupNodes(context.Background(), grpResp.ID, []string{nodeResp.ID})
	nowSec := time.Now().UTC().Unix()
	if err := st.RecordTrafficBatch(context.Background(), m.ID, "api-sum-2", nowSec-60, nowSec-30, []domain.TrafficUsageRecord{
		{UserUUID: uResp.UUID, InboundTag: inbResp.Tag, UpBytes: 200, DownBytes: 400},
	}); err != nil {
		t.Fatalf("RecordTrafficBatch 2: %v", err)
	}
	if err := st.RecordTrafficBatch(context.Background(), m.ID, "api-sum-3", nowSec-30, nowSec, []domain.TrafficUsageRecord{
		{UserUUID: uResp.UUID, InboundTag: inbResp.Tag, UpBytes: 100, DownBytes: 100},
	}); err != nil {
		t.Fatalf("RecordTrafficBatch 3: %v", err)
	}

	badSumRec := doReq(t, srv, http.MethodGet, ap+"/api/traffic/summary?range=invalid", nil, hdr)
	if badSumRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid range, got %d", badSumRec.Code)
	}

	sumRec := doReq(t, srv, http.MethodGet, ap+"/api/traffic/summary?range=24h&user_id="+uResp.ID, nil, hdr)
	if sumRec.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/summary = %d: %s", sumRec.Code, sumRec.Body.String())
	}
	var sumResp domain.TrafficSummary
	_ = json.Unmarshal(sumRec.Body.Bytes(), &sumResp)
	// Rate=1.5 => (300*1.5=450) up, (500*1.5=750) down, total=1200, reports_count=2
	if sumResp.TotalBytes != 1200 || sumResp.ReportsCount != 2 || len(sumResp.ByNode) != 1 || len(sumResp.ByBucket) != 1 {
		t.Fatalf("unexpected summary response: %+v", sumResp)
	}

	pruneRec := doReq(t, srv, http.MethodDelete, ap+"/api/traffic/logs?before_days=0", nil, hdr)
	if pruneRec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/traffic/logs = %d: %s", pruneRec.Code, pruneRec.Body.String())
	}
	if !strings.Contains(pruneRec.Body.String(), `"deleted":2`) {
		t.Fatalf("expected deleted=2, got %s", pruneRec.Body.String())
	}
	uAfter, _ := st.GetUser(context.Background(), uResp.ID)
	if uAfter.TrafficUsedUp+uAfter.TrafficUsedDown != 1200 {
		t.Fatalf("user quota counters must stay 1200 after log prune, got %d", uAfter.TrafficUsedUp+uAfter.TrafficUsedDown)
	}
}

func TestInboundRelayUsersValidationOnCreateAndUpdate(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/ops")
	ap := srv.AdminPath()
	tok, _ := bootstrapAndLogin(t, srv)
	hdr := map[string]string{"Authorization": "Bearer " + tok}

	m := &domain.Machine{Name: "relay-val-m", TokenHash: crypto.HashToken("relay-val-tok")}
	if err := st.CreateMachine(context.Background(), m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	// 1. Invalid relay_users on create (even with enabled=false and acme_cert without cert) -> 400.
	badCreates := []struct {
		name string
		body map[string]any
	}{
		{
			name: "vless_empty_uuid_disabled",
			body: map[string]any{
				"machine_id":    m.ID,
				"tag":           "bad-vless-empty-uuid",
				"protocol":      "vless",
				"listen_port":   10443,
				"tls_mode":      "none",
				"enabled":       false,
				"settings_json": `{"relay_users":[{"name":"r1","uuid":"  "}]}`,
			},
		},
		{
			name: "trojan_empty_password_acme_no_cert",
			body: map[string]any{
				"machine_id":    m.ID,
				"tag":           "bad-trojan-empty-pw",
				"protocol":      "trojan",
				"listen_port":   10444,
				"tls_mode":      "acme_cert",
				"settings_json": `{"relay_users":[{"name":"r1","password":""}]}`,
			},
		},
		{
			name: "hysteria2_missing_password",
			body: map[string]any{
				"machine_id":    m.ID,
				"tag":           "bad-hy2-missing-pw",
				"protocol":      "hysteria2",
				"listen_port":   10445,
				"tls_mode":      "acme_cert",
				"settings_json": `{"relay_users":[{"name":"r1"}]}`,
			},
		},
		{
			name: "relay_users_not_array",
			body: map[string]any{
				"machine_id":    m.ID,
				"tag":           "bad-non-array",
				"protocol":      "vless",
				"listen_port":   10446,
				"tls_mode":      "none",
				"settings_json": `{"relay_users":{"uuid":"11111111-1111-1111-1111-111111111111"}}`,
			},
		},
		{
			name: "unsupported_protocol_with_relay_users",
			body: map[string]any{
				"machine_id":    m.ID,
				"tag":           "bad-ss-relay",
				"protocol":      "shadowsocks",
				"listen_port":   10447,
				"tls_mode":      "none",
				"settings_json": `{"relay_users":[{"name":"r1","password":"secret"}]}`,
			},
		},
	}

	for _, tc := range badCreates {
		t.Run("create_"+tc.name, func(t *testing.T) {
			rec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", tc.body, hdr)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s status = %d, want 400: %s", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// 2. Valid create with valid relay_users succeeds (201).
	validSettings := `{"relay_users":[{"name":"relay-1","uuid":"11111111-1111-1111-1111-111111111111"}]}`
	okCreate := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":    m.ID,
		"tag":           "good-vless",
		"protocol":      "vless",
		"listen_port":   10448,
		"tls_mode":      "none",
		"settings_json": validSettings,
	}, hdr)
	if okCreate.Code != http.StatusCreated {
		t.Fatalf("valid create status = %d, want 201: %s", okCreate.Code, okCreate.Body.String())
	}
	var created domain.Inbound
	if err := json.Unmarshal(okCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created inbound: %v", err)
	}

	// 3. Invalid update (bad relay_users or incompatible protocol change) -> 400 and DB remains unchanged.
	badUpdates := []struct {
		name string
		body map[string]any
	}{
		{
			name: "empty_uuid",
			body: map[string]any{
				"settings_json": `{"relay_users":[{"name":"r1","uuid":""}]}`,
			},
		},
		{
			name: "non_object_item",
			body: map[string]any{
				"settings_json": `{"relay_users":["not-an-object"]}`,
			},
		},
		{
			name: "protocol_switch_to_trojan_with_uuid_only_relay_user",
			body: map[string]any{
				"protocol": "trojan",
			},
		},
	}
	for _, tc := range badUpdates {
		t.Run("update_"+tc.name, func(t *testing.T) {
			rec := doReq(t, srv, http.MethodPut, ap+"/api/inbounds/"+created.ID, tc.body, hdr)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s status = %d, want 400: %s", tc.name, rec.Code, rec.Body.String())
			}
			stored, err := st.GetInbound(context.Background(), created.ID)
			if err != nil {
				t.Fatalf("GetInbound: %v", err)
			}
			if stored.Protocol != domain.ProtocolVLESS || !strings.Contains(stored.SettingsJSON, "11111111-1111-1111-1111-111111111111") {
				t.Fatalf("failed update mutated stored inbound: %+v", stored)
			}
		})
	}

	// 4. Valid update with valid relay_users succeeds (200).
	okUpdate := doReq(t, srv, http.MethodPut, ap+"/api/inbounds/"+created.ID, map[string]any{
		"settings_json": `{"relay_users":[{"name":"relay-2","uuid":"22222222-2222-2222-2222-222222222222"}]}`,
	}, hdr)
	if okUpdate.Code != http.StatusOK {
		t.Fatalf("valid update status = %d, want 200: %s", okUpdate.Code, okUpdate.Body.String())
	}
}
