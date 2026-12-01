package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/lifecycle"
	"edgelink/internal/server/store/sqlite"
)

func doReqFromIP(t *testing.T, h http.Handler, method, target string, body any, headers map[string]string, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader *strings.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("json marshal: %v", err)
		}
		bodyReader = strings.NewReader(string(raw))
	} else {
		bodyReader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, bodyReader)
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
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

func TestPortal_StealthIsolationAuthSeparationAndPasswordInvalidation(t *testing.T) {
	srv, st, _, masterKey := newTestAPIServer(t, "/el_vault_x9")
	ap := srv.AdminPath()
	ctx := context.Background()

	// 1. Portal disabled by default -> /, /portal, /portal/api/status, /portal/assets/* all return stealth 404.
	for _, path := range []string{"/", "/portal", "/portal/", "/portal/api/status", "/portal/assets/app.js"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			rec := doReq(t, srv, method, path, nil, nil)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("disabled portal %s %s = %d, want 404 (body=%s)", method, path, rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" || rec.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("disabled portal %s %s leaked headers: %v", method, path, rec.Header())
			}
		}
	}

	adminTok, adminCookie := bootstrapAndLogin(t, srv)
	adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}

	// 2. GET /api/portal/settings defaults & redaction
	getSetRec := doReq(t, srv, http.MethodGet, ap+"/api/portal/settings", nil, adminAuth)
	if getSetRec.Code != http.StatusOK {
		t.Fatalf("GET portal/settings = %d: %s", getSetRec.Code, getSetRec.Body.String())
	}
	var setResp map[string]any
	_ = json.Unmarshal(getSetRec.Body.Bytes(), &setResp)
	if setResp["enabled"] != false || setResp["portal_path"] != "/portal" || setResp["timezone"] != "Asia/Shanghai" {
		t.Fatalf("unexpected default portal settings: %v", setResp)
	}
	if setResp["invite_code_set"] != false || setResp["invite_code_required"] != false {
		t.Fatalf("expected invite_code_set/required false, got %v", setResp)
	}
	if _, hasPlain := setResp["invite_code"]; hasPlain {
		t.Fatalf("GET portal/settings must not expose invite_code key")
	}

	// 3. Invalid portal_path & timezone rejections
	badPayloads := []map[string]any{
		{"portal_path": "/"},
		{"portal_path": "   "},
		{"portal_path": ap},
		{"portal_path": ap + "/sub"},
		{"portal_path": "/api"},
		{"portal_path": "/api/v1"},
		{"portal_path": "/sub"},
		{"portal_path": "/healthz"},
		{"portal_path": "/agent"},
		{"portal_path": "/assets"},
		{"portal_path": "/portal/../admin"},
		{"portal_path": "/portal?foo=bar"},
		{"portal_path": "/portal bad"},
		{"timezone": "Invalid/Timezone"},
		{"timezone": "Local"},
		{"timezone": ""},
	}
	for _, payload := range badPayloads {
		rec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", payload, adminAuth)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT portal/settings %v = %d, want 400 (body=%s)", payload, rec.Code, rec.Body.String())
		}
	}

	// 4. Enable portal on custom path with encrypted invite code
	const inviteSecret = "vip-secret-2026"
	putRec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled":              true,
		"portal_path":          "/member-hub",
		"site_title":           "Acquaintance Club",
		"announcement":         "Welcome members",
		"registration_enabled": true,
		"invite_code":          inviteSecret,
		"timezone":             "Asia/Shanghai",
	}, adminAuth)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT portal/settings = %d: %s", putRec.Code, putRec.Body.String())
	}
	if strings.Contains(putRec.Body.String(), inviteSecret) || strings.Contains(putRec.Body.String(), "invite_code_enc") {
		t.Fatalf("PUT portal/settings leaked invite secret: %s", putRec.Body.String())
	}
	var putResp map[string]any
	_ = json.Unmarshal(putRec.Body.Bytes(), &putResp)
	if putResp["invite_code_set"] != true || putResp["invite_code_required"] != true || putResp["portal_path"] != "/member-hub" {
		t.Fatalf("unexpected PUT portal/settings response: %v", putResp)
	}

	// Verify AES-256-GCM encryption at rest in SQLite
	storedCfg, err := st.GetPortalSettings(ctx)
	if err != nil {
		t.Fatalf("GetPortalSettings: %v", err)
	}
	decInvite, err := crypto.DecryptAESGCM(masterKey, storedCfg.InviteCodeEnc)
	if err != nil || string(decInvite) != inviteSecret {
		t.Fatalf("decrypted invite code = %q (err=%v), want %q", string(decInvite), err, inviteSecret)
	}

	// 5. Root "/", old "/portal", prefix-confused, and dot-segment paths stay stealth 404
	for _, stealth := range []string{"/", "/portal", "/portal/api/status", "/member-hub-evil", "/member-hub_2/api/status", "/member-hub/../el_vault_x9"} {
		rec := doReq(t, srv, http.MethodGet, stealth, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("stealth path %s = %d, want 404", stealth, rec.Code)
		}
	}

	// 6. Enabled portal SPA HTML leaks zero adminPath or invite code
	for _, p := range []string{"/member-hub", "/member-hub/"} {
		spaRec := doReq(t, srv, http.MethodGet, p, nil, nil)
		if spaRec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", p, spaRec.Code)
		}
		body := spaRec.Body.String()
		if !strings.Contains(body, `window.__EDGELINK_APP_MODE__="portal"`) ||
			!strings.Contains(body, `window.__EDGELINK_PORTAL_PATH__="/member-hub"`) ||
			!strings.Contains(body, `<base href="/member-hub/" />`) {
			t.Fatalf("portal SPA missing portal bootstrap markers: %s", body)
		}
		for _, forbidden := range []string{"el_vault_x9", "edgelink-admin-path", "__EDGELINK_ADMIN_PATH__", inviteSecret} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("portal SPA leaked %q in HTML", forbidden)
			}
		}
	}

	// 7. Public /api/status leaks zero adminPath or invite code
	stRec := doReq(t, srv, http.MethodGet, "/member-hub/api/status", nil, nil)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /member-hub/api/status = %d: %s", stRec.Code, stRec.Body.String())
	}
	if strings.Contains(stRec.Body.String(), "el_vault_x9") || strings.Contains(stRec.Body.String(), inviteSecret) {
		t.Fatalf("portal status leaked secret: %s", stRec.Body.String())
	}
	var statusResp map[string]any
	_ = json.Unmarshal(stRec.Body.Bytes(), &statusResp)
	if statusResp["enabled"] != true || statusResp["registration_enabled"] != true || statusResp["invite_code_required"] != true {
		t.Fatalf("unexpected portal status: %v", statusResp)
	}

	// 8. Register portal user -> get token & cookie
	regRec := doReqFromIP(t, srv, http.MethodPost, "/member-hub/api/auth/register", map[string]any{
		"username":    "alice",
		"password":    "Alpha#Pass2026!",
		"email":       "alice@example.com",
		"invite_code": inviteSecret,
	}, nil, "198.51.100.11:12345")
	if regRec.Code != http.StatusCreated {
		t.Fatalf("portal register = %d: %s", regRec.Code, regRec.Body.String())
	}
	var regResp map[string]any
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)
	portalTok1, _ := regResp["token"].(string)
	if portalTok1 == "" {
		t.Fatalf("expected non-empty portal token")
	}
	var portalCookie *http.Cookie
	for _, c := range regRec.Result().Cookies() {
		if c.Name == portalSessionCookieName {
			portalCookie = c
		}
	}
	if portalCookie == nil || portalCookie.Path != "/member-hub" {
		t.Fatalf("unexpected portal session cookie: %+v", portalCookie)
	}

	// 9. Cross-auth rejection: Admin token/cookie on Portal API -> 401; Portal token/cookie on Admin API -> 401
	for _, hdr := range []map[string]string{
		{"Authorization": "Bearer " + adminTok},
		{"Cookie": adminCookie.Name + "=" + adminCookie.Value},
	} {
		for _, target := range []string{"/member-hub/api/me", "/member-hub/api/nodes", "/member-hub/api/auth/logout"} {
			rec := doReq(t, srv, http.MethodGet, target, nil, hdr)
			if target == "/member-hub/api/auth/logout" {
				rec = doReq(t, srv, http.MethodPost, target, nil, hdr)
			}
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("admin auth on portal %s = %d, want 401", target, rec.Code)
			}
		}
	}
	for _, hdr := range []map[string]string{
		{"Authorization": "Bearer " + portalTok1},
		{"Cookie": portalCookie.Name + "=" + portalCookie.Value},
	} {
		for _, target := range []string{ap + "/api/plans", ap + "/api/portal/settings", ap + "/api/users"} {
			rec := doReq(t, srv, http.MethodGet, target, nil, hdr)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("portal auth on admin %s = %d, want 401", target, rec.Code)
			}
		}
	}

	// 10. Strict Authorization header precedence: bad Bearer with valid cookie -> 401
	precRec := doReq(t, srv, http.MethodGet, "/member-hub/api/me", nil, map[string]string{
		"Authorization": "Bearer invalid-portal-jwt",
		"Cookie":        portalCookie.Name + "=" + portalCookie.Value,
	})
	if precRec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid Bearer with valid portal cookie = %d, want 401", precRec.Code)
	}

	// 11. Password change invalidates ALL prior portal JWTs via pwd_fp
	login2Rec := doReqFromIP(t, srv, http.MethodPost, "/member-hub/api/auth/login", map[string]any{
		"username": "alice",
		"password": "Alpha#Pass2026!",
	}, nil, "198.51.100.11:12346")
	if login2Rec.Code != http.StatusOK {
		t.Fatalf("portal login2 = %d: %s", login2Rec.Code, login2Rec.Body.String())
	}
	var login2Resp map[string]any
	_ = json.Unmarshal(login2Rec.Body.Bytes(), &login2Resp)
	portalTok2, _ := login2Resp["token"].(string)

	badChg := doReq(t, srv, http.MethodPost, "/member-hub/api/me/change-password", map[string]any{
		"current_password": "WrongPassword!",
		"new_password":     "Beta#Pass2026!",
	}, map[string]string{"Authorization": "Bearer " + portalTok2})
	if badChg.Code != http.StatusUnauthorized {
		t.Fatalf("change-password wrong current = %d, want 401", badChg.Code)
	}

	chgRec := doReq(t, srv, http.MethodPost, "/member-hub/api/me/change-password", map[string]any{
		"current_password": "Alpha#Pass2026!",
		"new_password":     "Beta#Pass2026!",
	}, map[string]string{"Authorization": "Bearer " + portalTok2})
	if chgRec.Code != http.StatusOK {
		t.Fatalf("change-password = %d: %s", chgRec.Code, chgRec.Body.String())
	}
	var chgResp map[string]any
	_ = json.Unmarshal(chgRec.Body.Bytes(), &chgResp)
	portalTok3, _ := chgResp["token"].(string)
	if portalTok3 == "" || portalTok3 == portalTok2 {
		t.Fatalf("expected new portal token after password change")
	}

	// Both prior tokens immediately fail with 401
	for i, oldTok := range []string{portalTok1, portalTok2} {
		rec := doReq(t, srv, http.MethodGet, "/member-hub/api/me", nil, map[string]string{"Authorization": "Bearer " + oldTok})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("old portal token #%d still accepted after password change: %d", i+1, rec.Code)
		}
	}
	okMe := doReq(t, srv, http.MethodGet, "/member-hub/api/me", nil, map[string]string{"Authorization": "Bearer " + portalTok3})
	if okMe.Code != http.StatusOK {
		t.Fatalf("new portal token after password change = %d: %s", okMe.Code, okMe.Body.String())
	}

	// Old password rejected, new password accepted
	oldPwLogin := doReqFromIP(t, srv, http.MethodPost, "/member-hub/api/auth/login", map[string]any{
		"username": "alice",
		"password": "Alpha#Pass2026!",
	}, nil, "198.51.100.12:1000")
	if oldPwLogin.Code != http.StatusUnauthorized {
		t.Fatalf("login with old password = %d, want 401", oldPwLogin.Code)
	}

	// 12. Logout JTI revocation persists across server restart
	outRec := doReq(t, srv, http.MethodPost, "/member-hub/api/auth/logout", nil, map[string]string{"Authorization": "Bearer " + portalTok3})
	if outRec.Code != http.StatusOK {
		t.Fatalf("portal logout = %d: %s", outRec.Code, outRec.Body.String())
	}
	afterOut := doReq(t, srv, http.MethodGet, "/member-hub/api/me", nil, map[string]string{"Authorization": "Bearer " + portalTok3})
	if afterOut.Code != http.StatusUnauthorized {
		t.Fatalf("revoked portal token after logout = %d, want 401", afterOut.Code)
	}

	restartedSrv, err := NewServer(st, nil, Config{
		AdminPath: ap,
		MasterKey: masterKey,
		WebFS: fstest.MapFS{
			"index.html":    &fstest.MapFile{Data: []byte(`<html><HEAD><title>EdgeLink</title></HEAD><body><div id="root"></div></body></html>`)},
			"assets/app.js": &fstest.MapFile{Data: []byte(`console.log("portal-ok");`)},
		},
	})
	if err != nil {
		t.Fatalf("NewServer restart: %v", err)
	}
	afterRestart := doReq(t, restartedSrv, http.MethodGet, "/member-hub/api/me", nil, map[string]string{"Authorization": "Bearer " + portalTok3})
	if afterRestart.Code != http.StatusUnauthorized {
		t.Fatalf("revoked portal token after restart = %d, want 401", afterRestart.Code)
	}

	// Verify static asset serving & HTML injection with MapFS on restarted server
	assetRec := doReq(t, restartedSrv, http.MethodGet, "/member-hub/assets/app.js", nil, nil)
	if assetRec.Code != http.StatusOK || !strings.Contains(assetRec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("portal static asset failed: code=%d hdr=%v", assetRec.Code, assetRec.Header())
	}

	// 13. Clear invite code & disable portal -> stealth 404 restored
	clrInvite := doReq(t, restartedSrv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"clear_invite_code": true,
	}, adminAuth)
	if clrInvite.Code != http.StatusOK {
		t.Fatalf("clear invite code = %d: %s", clrInvite.Code, clrInvite.Body.String())
	}
	var clrResp map[string]any
	_ = json.Unmarshal(clrInvite.Body.Bytes(), &clrResp)
	if clrResp["invite_code_set"] != false || clrResp["invite_code_required"] != false {
		t.Fatalf("expected invite_code cleared, got %v", clrResp)
	}

	disRec := doReq(t, restartedSrv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled": false,
	}, adminAuth)
	if disRec.Code != http.StatusOK {
		t.Fatalf("disable portal = %d: %s", disRec.Code, disRec.Body.String())
	}
	disabledStatus := doReq(t, restartedSrv, http.MethodGet, "/member-hub/api/status", nil, nil)
	if disabledStatus.Code != http.StatusNotFound {
		t.Fatalf("disabled portal status = %d, want 404", disabledStatus.Code)
	}
}

func TestPortal_RegistrationGatingPendingPlanAndAdminAssignment(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/adm_plans")
	ap := srv.AdminPath()
	ctx := context.Background()

	adminTok, _ := bootstrapAndLogin(t, srv)
	adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}

	// 1. Enable portal with registration disabled -> 403 on register
	rec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled":              true,
		"registration_enabled": false,
	}, adminAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable portal = %d: %s", rec.Code, rec.Body.String())
	}
	regDisabled := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
		"username": "nobody",
		"password": "Password123!",
	}, nil, "203.0.113.10:1111")
	if regDisabled.Code != http.StatusForbidden {
		t.Fatalf("register when disabled = %d, want 403", regDisabled.Code)
	}

	// 2. Enable registration + invite code gating + brute-force 429
	rec = doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"registration_enabled": true,
		"invite_code":          "friend-only",
	}, adminAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable registration = %d", rec.Code)
	}

	for i := 0; i < defaultMaxLoginFailures; i++ {
		badInv := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
			"username":    "bruteuser",
			"password":    "Password123!",
			"invite_code": "wrong-code",
		}, nil, "203.0.113.50:2000")
		if badInv.Code != http.StatusForbidden {
			t.Fatalf("bad invite attempt %d = %d, want 403", i+1, badInv.Code)
		}
	}
	lockedReg := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
		"username":    "bruteuser",
		"password":    "Password123!",
		"invite_code": "friend-only",
	}, nil, "203.0.113.50:2000")
	if lockedReg.Code != http.StatusTooManyRequests || lockedReg.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 + Retry-After after bad invite brute-force, got %d hdr=%v", lockedReg.Code, lockedReg.Header())
	}

	// 3. Username & password validation
	for _, bad := range []map[string]any{
		{"username": "ab", "password": "Password123!", "invite_code": "friend-only"},
		{"username": "-bad", "password": "Password123!", "invite_code": "friend-only"},
		{"username": "bad user", "password": "Password123!", "invite_code": "friend-only"},
		{"username": "valid_user", "password": "123", "invite_code": "friend-only"},
	} {
		badRec := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", bad, nil, "203.0.113.51:2001")
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("invalid register %v = %d, want 400", bad, badRec.Code)
		}
	}

	// 4. Valid registration creates user in system-pending-plan; duplicate casing -> 409; fold login -> 200
	regOK := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
		"username":    "Alice.User",
		"password":    "Strong#Pass2026!",
		"email":       "alice@example.com",
		"invite_code": "friend-only",
	}, nil, "203.0.113.52:2002")
	if regOK.Code != http.StatusCreated {
		t.Fatalf("valid register = %d: %s", regOK.Code, regOK.Body.String())
	}
	var regOKBody map[string]any
	_ = json.Unmarshal(regOK.Body.Bytes(), &regOKBody)
	userTok, _ := regOKBody["token"].(string)
	userObj, _ := regOKBody["user"].(map[string]any)
	uid, _ := userObj["id"].(string)
	if userObj["pending_plan"] != true || userObj["status"] != "pending_plan" || userObj["group_id"] != domain.PendingPlanGroupID {
		t.Fatalf("expected pending_plan user on register, got %v", userObj)
	}
	if tok, exists := userObj["sub_token"]; exists && tok != "" {
		t.Fatalf("expected empty/omitted sub_token for pending_plan user, got %v", tok)
	}

	dupReg := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
		"username":    "alice.user",
		"password":    "Strong#Pass2026!",
		"invite_code": "friend-only",
	}, nil, "203.0.113.53:2003")
	if dupReg.Code != http.StatusConflict {
		t.Fatalf("case-insensitive duplicate register = %d, want 409", dupReg.Code)
	}

	foldLogin := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/login", map[string]any{
		"username": "ALICE.USER",
		"password": "Strong#Pass2026!",
	}, nil, "203.0.113.54:2004")
	if foldLogin.Code != http.StatusOK {
		t.Fatalf("case-insensitive login = %d: %s", foldLogin.Code, foldLogin.Body.String())
	}

	// 5. Pending-plan isolation on portal, sub, active-users compilation, and group guards
	userAuth := map[string]string{"Authorization": "Bearer " + userTok}
	mePending := doReq(t, srv, http.MethodGet, "/portal/api/me", nil, userAuth)
	if mePending.Code != http.StatusOK {
		t.Fatalf("GET /portal/api/me = %d", mePending.Code)
	}
	if strings.Contains(mePending.Body.String(), `"sub_token"`) {
		t.Fatalf("pending_plan /api/me must omit sub_token: %s", mePending.Body.String())
	}

	nodesPending := doReq(t, srv, http.MethodGet, "/portal/api/nodes", nil, userAuth)
	if nodesPending.Code != http.StatusOK || strings.TrimSpace(nodesPending.Body.String()) != "[]" {
		t.Fatalf("pending_plan /portal/api/nodes = %d %s, want 200 []", nodesPending.Code, nodesPending.Body.String())
	}

	rstPending := doReq(t, srv, http.MethodPost, "/portal/api/me/reset-sub-token", nil, userAuth)
	if rstPending.Code != http.StatusForbidden {
		t.Fatalf("pending_plan reset-sub-token = %d, want 403", rstPending.Code)
	}

	storedAlice, err := st.GetUser(ctx, uid)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	subPending := doReq(t, srv, http.MethodGet, "/sub/"+storedAlice.SubToken, nil, nil)
	if subPending.Code != http.StatusForbidden {
		t.Fatalf("pending_plan /sub = %d, want 403", subPending.Code)
	}

	// Setup infrastructure (machine, inbound, node, vip group)
	m := &domain.Machine{Name: "edge-jp", Region: "JP", PublicIP: "198.51.100.77", TokenHash: crypto.HashToken("edge-jp-tok"), Status: domain.MachineStatusOnline, DesiredVersion: 1}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	inb := &domain.Inbound{MachineID: m.ID, Tag: "vless-in", Protocol: domain.ProtocolVLESS, Listen: "0.0.0.0", ListenPort: 443, TLSMode: domain.TLSModeNone, SettingsJSON: "{}", Enabled: true}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	node := &domain.Node{Name: "TYO-1", InboundID: inb.ID, ServerAddr: "jp.example.com", ServerPort: 443, Rate: 1.0, Visible: true}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	grp := &domain.UserGroup{Name: "VIP", DefaultTrafficLimitBytes: 10 << 30}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes: %v", err)
	}

	// Pending user excluded from ListActiveUsersForInbound
	activeBefore, err := st.ListActiveUsersForInbound(ctx, inb.ID, time.Now().UTC())
	if err != nil || len(activeBefore) != 0 {
		t.Fatalf("expected 0 active users before assignment, got %d (err=%v)", len(activeBefore), err)
	}

	// Guards on system-pending-plan
	delPend := doReq(t, srv, http.MethodDelete, ap+"/api/groups/"+domain.PendingPlanGroupID, nil, adminAuth)
	if delPend.Code != http.StatusForbidden {
		t.Fatalf("delete pending group = %d, want 403", delPend.Code)
	}
	bindPend := doReq(t, srv, http.MethodPut, ap+"/api/groups/"+domain.PendingPlanGroupID+"/nodes", map[string]any{
		"node_ids": []string{node.ID},
	}, adminAuth)
	if bindPend.Code != http.StatusForbidden {
		t.Fatalf("bind pending group nodes = %d, want 403", bindPend.Code)
	}
	badPlan := doReq(t, srv, http.MethodPost, ap+"/api/plans", map[string]any{
		"name":     "Illegal",
		"group_id": domain.PendingPlanGroupID,
	}, adminAuth)
	if badPlan.Code != http.StatusBadRequest {
		t.Fatalf("create plan targeting pending group = %d, want 400", badPlan.Code)
	}

	// 6. Plans CRUD + user_count
	planRec := doReq(t, srv, http.MethodPost, ap+"/api/plans", map[string]any{
		"name":                "Monthly 50GB",
		"description":         "Acquaintance standard plan",
		"group_id":            grp.ID,
		"traffic_limit_bytes": int64(50) << 30,
		"reset_strategy":      "monthly",
		"reset_day":           0,
		"duration_days":       30,
		"price_cents":         1990,
		"currency":            "CNY",
		"sort_order":          1,
	}, adminAuth)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d: %s", planRec.Code, planRec.Body.String())
	}
	var planResp map[string]any
	_ = json.Unmarshal(planRec.Body.Bytes(), &planResp)
	planID, _ := planResp["id"].(string)

	updPlan := doReq(t, srv, http.MethodPut, ap+"/api/plans/"+planID, map[string]any{
		"price_cents": 2000,
	}, adminAuth)
	if updPlan.Code != http.StatusOK {
		t.Fatalf("update plan = %d: %s", updPlan.Code, updPlan.Body.String())
	}

	// 7. Admin assigns plan -> user leaves pending-plan, machine bumped, /sub works, user_count == 1
	assignRec := doReq(t, srv, http.MethodPost, ap+"/api/users/"+uid+"/assign-plan", map[string]any{
		"plan_id": planID,
		"mode":    "replace",
	}, adminAuth)
	if assignRec.Code != http.StatusOK {
		t.Fatalf("assign-plan = %d: %s", assignRec.Code, assignRec.Body.String())
	}
	var assignResp map[string]any
	_ = json.Unmarshal(assignRec.Body.Bytes(), &assignResp)
	if assignResp["pending_plan"] != false || assignResp["group_id"] != grp.ID || assignResp["plan_id"] != planID {
		t.Fatalf("unexpected assign-plan response: %v", assignResp)
	}
	if assignResp["reset_strategy"] != "monthly" || assignResp["next_traffic_reset_at"] == nil {
		t.Fatalf("expected monthly reset schedule after assign-plan, got %v", assignResp)
	}

	machAfterAssign, _ := st.GetMachine(ctx, m.ID)
	if machAfterAssign.DesiredVersion <= m.DesiredVersion {
		t.Fatalf("expected machine DesiredVersion bump after assign-plan: before=%d after=%d", m.DesiredVersion, machAfterAssign.DesiredVersion)
	}

	listPlansRec := doReq(t, srv, http.MethodGet, ap+"/api/plans", nil, adminAuth)
	if listPlansRec.Code != http.StatusOK {
		t.Fatalf("list plans = %d", listPlansRec.Code)
	}
	var plansList []map[string]any
	_ = json.Unmarshal(listPlansRec.Body.Bytes(), &plansList)
	if len(plansList) != 1 || int64(plansList[0]["user_count"].(float64)) != 1 {
		t.Fatalf("expected user_count=1 in plans list, got %v", plansList)
	}

	// Portal /api/me & /sub & reset-sub-token now succeed
	meActive := doReq(t, srv, http.MethodGet, "/portal/api/me", nil, userAuth)
	var meActiveResp map[string]any
	_ = json.Unmarshal(meActive.Body.Bytes(), &meActiveResp)
	if meActiveResp["status"] != "active" || meActiveResp["sub_token"] != storedAlice.SubToken {
		t.Fatalf("expected active portal /api/me with sub_token, got %v", meActiveResp)
	}

	subOK := doReq(t, srv, http.MethodGet, "/sub/"+storedAlice.SubToken, nil, nil)
	if subOK.Code != http.StatusOK {
		t.Fatalf("GET /sub after plan assign = %d: %s", subOK.Code, subOK.Body.String())
	}

	rstOK := doReq(t, srv, http.MethodPost, "/portal/api/me/reset-sub-token", nil, userAuth)
	if rstOK.Code != http.StatusOK {
		t.Fatalf("portal reset-sub-token = %d: %s", rstOK.Code, rstOK.Body.String())
	}
	var rstResp map[string]any
	_ = json.Unmarshal(rstOK.Body.Bytes(), &rstResp)
	newSubTok, _ := rstResp["sub_token"].(string)
	if newSubTok == "" || newSubTok == storedAlice.SubToken {
		t.Fatalf("expected rotated sub_token, got %q", newSubTok)
	}
	if oldSub := doReq(t, srv, http.MethodGet, "/sub/"+storedAlice.SubToken, nil, nil); oldSub.Code != http.StatusNotFound {
		t.Fatalf("old sub_token = %d, want 404", oldSub.Code)
	}
	if newSub := doReq(t, srv, http.MethodGet, "/sub/"+newSubTok, nil, nil); newSub.Code != http.StatusOK {
		t.Fatalf("new sub_token = %d, want 200", newSub.Code)
	}

	// 8. Manual traffic reset & reset-logs
	uBeforeReset, err := st.GetUser(ctx, uid)
	if err != nil {
		t.Fatalf("GetUser before reset: %v", err)
	}
	uBeforeReset.TrafficUsedUp = 1234
	uBeforeReset.TrafficUsedDown = 5678
	if err := st.UpdateUser(ctx, uBeforeReset); err != nil {
		t.Fatalf("UpdateUser traffic: %v", err)
	}
	prevVer := machAfterAssign.DesiredVersion
	rstTrafficRec := doReq(t, srv, http.MethodPost, ap+"/api/users/"+uid+"/reset-traffic", nil, adminAuth)
	if rstTrafficRec.Code != http.StatusOK {
		t.Fatalf("reset-traffic = %d: %s", rstTrafficRec.Code, rstTrafficRec.Body.String())
	}
	var rstTrafficResp map[string]any
	_ = json.Unmarshal(rstTrafficRec.Body.Bytes(), &rstTrafficResp)
	if int64(rstTrafficResp["traffic_used_up"].(float64)) != 0 || int64(rstTrafficResp["traffic_used_down"].(float64)) != 0 {
		t.Fatalf("expected zeroed traffic after manual reset, got %v", rstTrafficResp)
	}
	machAfterReset, _ := st.GetMachine(ctx, m.ID)
	if machAfterReset.DesiredVersion <= prevVer {
		t.Fatalf("expected machine bump on manual traffic reset")
	}

	logsRec := doReq(t, srv, http.MethodGet, ap+"/api/users/"+uid+"/reset-logs?limit=10", nil, adminAuth)
	if logsRec.Code != http.StatusOK {
		t.Fatalf("GET reset-logs = %d: %s", logsRec.Code, logsRec.Body.String())
	}
	var logsResp []map[string]any
	_ = json.Unmarshal(logsRec.Body.Bytes(), &logsResp)
	if len(logsResp) < 1 || logsResp[0]["reason"] != "manual" || int64(logsResp[0]["prev_traffic_down"].(float64)) != 5678 {
		t.Fatalf("unexpected reset-logs: %v", logsResp)
	}

	// 9. Renew preserves next_traffic_reset_at and extends expired_at
	firstExp := int64(assignResp["expired_at"].(float64))
	firstNextReset := assignResp["next_traffic_reset_at"]
	renewRec := doReq(t, srv, http.MethodPost, ap+"/api/users/"+uid+"/assign-plan", map[string]any{
		"plan_id": planID,
		"mode":    "renew",
	}, adminAuth)
	if renewRec.Code != http.StatusOK {
		t.Fatalf("renew assign-plan = %d: %s", renewRec.Code, renewRec.Body.String())
	}
	var renewResp map[string]any
	_ = json.Unmarshal(renewRec.Body.Bytes(), &renewResp)
	if int64(renewResp["expired_at"].(float64)) <= firstExp {
		t.Fatalf("expected renew to extend expired_at: before=%d after=%v", firstExp, renewResp["expired_at"])
	}
	if renewResp["next_traffic_reset_at"] != firstNextReset {
		t.Fatalf("expected renew to preserve next_traffic_reset_at=%v, got %v", firstNextReset, renewResp["next_traffic_reset_at"])
	}

	// 10. Delete plan -> ON DELETE SET NULL clears user.plan_id while keeping user active
	delPlanRec := doReq(t, srv, http.MethodDelete, ap+"/api/plans/"+planID, nil, adminAuth)
	if delPlanRec.Code != http.StatusOK {
		t.Fatalf("delete plan = %d: %s", delPlanRec.Code, delPlanRec.Body.String())
	}
	getUserAfterDel := doReq(t, srv, http.MethodGet, ap+"/api/users/"+uid, nil, adminAuth)
	var userAfterDel map[string]any
	_ = json.Unmarshal(getUserAfterDel.Body.Bytes(), &userAfterDel)
	if _, hasPlanID := userAfterDel["plan_id"]; hasPlanID && userAfterDel["plan_id"] != nil {
		t.Fatalf("expected plan_id cleared on DeletePlan, got %v", userAfterDel["plan_id"])
	}
}

func TestPortal_NodesPrivacyRedactionAndMultiHopOnlineStatus(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/adm_nodes")
	ap := srv.AdminPath()
	ctx := context.Background()

	adminTok, _ := bootstrapAndLogin(t, srv)
	adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}

	if rec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled":              true,
		"registration_enabled": true,
	}, adminAuth); rec.Code != http.StatusOK {
		t.Fatalf("enable portal = %d", rec.Code)
	}

	now := time.Now().UTC()
	entryMachine := &domain.Machine{
		Name:          "entry-cn",
		Region:        "CN",
		PublicIP:      "203.0.113.10",
		TokenHash:     crypto.HashToken("entry-cn-tok"),
		Status:        domain.MachineStatusOnline,
		LastSeenAt:    &now,
		TelemetryJSON: `{"cpu":99}`,
		LastError:     "secret-entry-err",
	}
	targetMachine := &domain.Machine{
		Name:          "target-us",
		Region:        "US",
		PublicIP:      "198.51.100.20",
		TokenHash:     crypto.HashToken("target-us-tok"),
		Status:        domain.MachineStatusOnline,
		LastSeenAt:    &now,
		TelemetryJSON: `{"mem":88}`,
		LastError:     "secret-target-err",
	}
	if err := st.CreateMachine(ctx, entryMachine); err != nil {
		t.Fatalf("CreateMachine entry: %v", err)
	}
	if err := st.CreateMachine(ctx, targetMachine); err != nil {
		t.Fatalf("CreateMachine target: %v", err)
	}

	inbEnabled := &domain.Inbound{
		MachineID:    targetMachine.ID,
		Tag:          "vless-enabled",
		Protocol:     domain.ProtocolVLESS,
		Listen:       "0.0.0.0",
		ListenPort:   8443,
		TLSMode:      domain.TLSModeNone,
		SettingsJSON: `{"secret":"inbound-secret"}`,
		Enabled:      true,
	}
	inbDisabled := &domain.Inbound{
		MachineID:    targetMachine.ID,
		Tag:          "trojan-disabled",
		Protocol:     domain.ProtocolTrojan,
		Listen:       "0.0.0.0",
		ListenPort:   9443,
		TLSMode:      domain.TLSModeNone,
		SettingsJSON: "{}",
		Enabled:      false,
	}
	if err := st.CreateInbound(ctx, inbEnabled); err != nil {
		t.Fatalf("CreateInbound enabled: %v", err)
	}
	if err := st.CreateInbound(ctx, inbDisabled); err != nil {
		t.Fatalf("CreateInbound disabled: %v", err)
	}

	nodeDirect := &domain.Node{
		Name: "Direct-US", InboundID: inbEnabled.ID,
		ServerAddr: "direct.secret.internal", ServerPort: 8443, SNI: "sni.secret.internal",
		Rate: 1.0, Tags: []string{"direct"}, Visible: true,
	}
	nodeRelay := &domain.Node{
		Name: "Relay-CN-US", InboundID: inbEnabled.ID, EntryMachineID: &entryMachine.ID,
		ServerAddr: "relay.secret.internal", ServerPort: 8443,
		Rate: 1.5, Tags: []string{"relay"}, Visible: true,
	}
	nodeDisabledInb := &domain.Node{
		Name: "Disabled-Inb", InboundID: inbDisabled.ID,
		ServerAddr: "disabled.secret.internal", ServerPort: 9443,
		Rate: 1.0, Visible: true,
	}
	nodeHidden := &domain.Node{
		Name: "Hidden-Node", InboundID: inbEnabled.ID,
		ServerAddr: "hidden.secret.internal", ServerPort: 8443,
		Rate: 1.0, Visible: false,
	}
	nodeOtherGrp := &domain.Node{
		Name: "Other-Group-Node", InboundID: inbEnabled.ID,
		ServerAddr: "other.secret.internal", ServerPort: 8443,
		Rate: 1.0, Visible: true,
	}
	for _, n := range []*domain.Node{nodeDirect, nodeRelay, nodeDisabledInb, nodeHidden, nodeOtherGrp} {
		if err := st.CreateNode(ctx, n); err != nil {
			t.Fatalf("CreateNode %s: %v", n.Name, err)
		}
	}

	grpA := &domain.UserGroup{Name: "GroupA", DefaultTrafficLimitBytes: 10 << 30}
	grpB := &domain.UserGroup{Name: "GroupB", DefaultTrafficLimitBytes: 10 << 30}
	if err := st.CreateUserGroup(ctx, grpA); err != nil {
		t.Fatalf("CreateUserGroup A: %v", err)
	}
	if err := st.CreateUserGroup(ctx, grpB); err != nil {
		t.Fatalf("CreateUserGroup B: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grpA.ID, []string{nodeDirect.ID, nodeRelay.ID, nodeDisabledInb.ID, nodeHidden.ID}); err != nil {
		t.Fatalf("SetGroupNodes A: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grpB.ID, []string{nodeOtherGrp.ID}); err != nil {
		t.Fatalf("SetGroupNodes B: %v", err)
	}

	pwHash, _ := crypto.HashPassword("Member#Pass2026!")
	member := &domain.User{
		Username:          "member1",
		PasswordHash:      pwHash,
		Role:              domain.UserRoleMember,
		GroupID:           grpA.ID,
		TrafficLimitBytes: 10 << 30,
	}
	if err := st.CreateUser(ctx, member); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	loginRec := doReq(t, srv, http.MethodPost, "/portal/api/auth/login", map[string]any{
		"username": "member1",
		"password": "Member#Pass2026!",
	}, nil)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("portal login = %d: %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp map[string]any
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	auth := map[string]string{"Authorization": "Bearer " + loginResp["token"].(string)}

	// 1. Both machines online: Direct=online, Relay=online, DisabledInb=offline; hidden & other-group excluded; zero sensitive fields
	nodesRec := doReq(t, srv, http.MethodGet, "/portal/api/nodes", nil, auth)
	if nodesRec.Code != http.StatusOK {
		t.Fatalf("GET /portal/api/nodes = %d: %s", nodesRec.Code, nodesRec.Body.String())
	}
	rawBody := nodesRec.Body.String()
	for _, forbidden := range []string{
		"public_ip", "server_addr", "server_port", "sni", "host_header",
		"machine_id", "entry_machine_id", "inbound_id", "telemetry_json", "last_error", "settings_json",
		"203.0.113.10", "198.51.100.20", "direct.secret.internal", "relay.secret.internal",
		"8443", "9443", "secret-entry-err", "secret-target-err", "inbound-secret",
		entryMachine.ID, targetMachine.ID, inbEnabled.ID, inbDisabled.ID,
		"Hidden-Node", "Other-Group-Node",
	} {
		if strings.Contains(rawBody, forbidden) {
			t.Fatalf("/portal/api/nodes leaked %q in body: %s", forbidden, rawBody)
		}
	}

	statusByName := func(body []byte) map[string]bool {
		var list []map[string]any
		if err := json.Unmarshal(body, &list); err != nil {
			t.Fatalf("unmarshal nodes: %v", err)
		}
		if len(list) != 3 {
			t.Fatalf("expected 3 visible authorized nodes, got %d: %v", len(list), list)
		}
		m := make(map[string]bool, len(list))
		for _, item := range list {
			m[item["name"].(string)] = item["online"].(bool)
		}
		return m
	}

	m1 := statusByName(nodesRec.Body.Bytes())
	if !m1["Direct-US"] || !m1["Relay-CN-US"] || m1["Disabled-Inb"] {
		t.Fatalf("unexpected online status when both machines online: %v", m1)
	}

	// 2. Entry offline -> Relay becomes offline while Direct stays online
	entryMachine.Status = domain.MachineStatusOffline
	if err := st.UpdateMachine(ctx, entryMachine); err != nil {
		t.Fatalf("UpdateMachine entry offline: %v", err)
	}
	nodesRec2 := doReq(t, srv, http.MethodGet, "/portal/api/nodes", nil, auth)
	m2 := statusByName(nodesRec2.Body.Bytes())
	if !m2["Direct-US"] || m2["Relay-CN-US"] || m2["Disabled-Inb"] {
		t.Fatalf("expected Relay-CN-US offline when entryMachine offline: %v", m2)
	}

	// 3. Entry online, Target offline -> both Direct & Relay offline
	entryMachine.Status = domain.MachineStatusOnline
	targetMachine.Status = domain.MachineStatusOffline
	if err := st.UpdateMachine(ctx, entryMachine); err != nil {
		t.Fatalf("UpdateMachine entry online: %v", err)
	}
	if err := st.UpdateMachine(ctx, targetMachine); err != nil {
		t.Fatalf("UpdateMachine target offline: %v", err)
	}
	nodesRec3 := doReq(t, srv, http.MethodGet, "/portal/api/nodes", nil, auth)
	m3 := statusByName(nodesRec3.Body.Bytes())
	if m3["Direct-US"] || m3["Relay-CN-US"] || m3["Disabled-Inb"] {
		t.Fatalf("expected all nodes offline when targetMachine offline: %v", m3)
	}
}

func TestPortalPlans_EndToEndLifecycleResetAndExpiry(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "lifecycle_e2e.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	masterKey, _ := crypto.DeriveKey("test-lifecycle-master-secret")
	hub := cluster.NewHub(st, compiler.NewCompiler(compiler.WithDecryptKey(masterKey)))
	t.Cleanup(func() { _ = hub.Close() })

	srv, err := NewServer(st, hub, Config{AdminPath: "/adm_lc", MasterKey: masterKey})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ap := srv.AdminPath()
	ctx := context.Background()

	adminTok, _ := bootstrapAndLogin(t, srv)
	adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}

	if rec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled":              true,
		"registration_enabled": true,
		"timezone":             "Asia/Shanghai",
	}, adminAuth); rec.Code != http.StatusOK {
		t.Fatalf("enable portal = %d", rec.Code)
	}

	m := &domain.Machine{Name: "edge-lc", Region: "SG", PublicIP: "198.51.100.88", TokenHash: crypto.HashToken("edge-lc-tok"), Status: domain.MachineStatusOnline, DesiredVersion: 1}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	inb := &domain.Inbound{MachineID: m.ID, Tag: "vless-lc", Protocol: domain.ProtocolVLESS, Listen: "0.0.0.0", ListenPort: 443, TLSMode: domain.TLSModeNone, SettingsJSON: "{}", Enabled: true}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	node := &domain.Node{Name: "SG-1", InboundID: inb.ID, ServerAddr: "sg.example.com", ServerPort: 443, Rate: 1.0, Visible: true}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	grp := &domain.UserGroup{Name: "Standard", DefaultTrafficLimitBytes: 1000}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes: %v", err)
	}

	planRec := doReq(t, srv, http.MethodPost, ap+"/api/plans", map[string]any{
		"name":                "Starter 1KB",
		"group_id":            grp.ID,
		"traffic_limit_bytes": 1000,
		"reset_strategy":      "monthly",
		"duration_days":       45,
	}, adminAuth)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d: %s", planRec.Code, planRec.Body.String())
	}
	var planResp map[string]any
	_ = json.Unmarshal(planRec.Body.Bytes(), &planResp)
	planID := planResp["id"].(string)

	regRec := doReq(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
		"username": "bob_lc",
		"password": "Strong#Password2026!",
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register = %d: %s", regRec.Code, regRec.Body.String())
	}
	var regResp map[string]any
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)
	userTok := regResp["token"].(string)
	uid := regResp["user"].(map[string]any)["id"].(string)
	userAuth := map[string]string{"Authorization": "Bearer " + userTok}

	if assignRec := doReq(t, srv, http.MethodPost, ap+"/api/users/"+uid+"/assign-plan", map[string]any{
		"plan_id": planID,
		"mode":    "replace",
	}, adminAuth); assignRec.Code != http.StatusOK {
		t.Fatalf("assign-plan = %d: %s", assignRec.Code, assignRec.Body.String())
	}

	u, err := st.GetUser(ctx, uid)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if u.NextTrafficResetAt == nil || u.ExpiredAt == nil {
		t.Fatalf("expected NextTrafficResetAt and ExpiredAt after assign-plan")
	}

	// 1. Exhaust quota -> /sub 403 & portal /me quota_exceeded
	u.TrafficUsedDown = 1000
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatalf("UpdateUser exhaust quota: %v", err)
	}
	if subOver := doReq(t, srv, http.MethodGet, "/sub/"+u.SubToken, nil, nil); subOver.Code != http.StatusForbidden {
		t.Fatalf("over-quota /sub = %d, want 403", subOver.Code)
	}
	meOver := doReq(t, srv, http.MethodGet, "/portal/api/me", nil, userAuth)
	var meOverResp map[string]any
	_ = json.Unmarshal(meOver.Body.Bytes(), &meOverResp)
	if meOverResp["status"] != "quota_exceeded" {
		t.Fatalf("expected status=quota_exceeded, got %v", meOverResp["status"])
	}

	// 2. Scheduler.Tick past NextTrafficResetAt (and before ExpiredAt) restores user & writes scheduled reset log
	sched := lifecycle.NewScheduler(st, hub)
	machBeforeReset, _ := st.GetMachine(ctx, m.ID)
	resetAt := u.NextTrafficResetAt.Add(time.Minute)
	resetCnt, expCnt, err := sched.Tick(ctx, resetAt)
	if err != nil || resetCnt != 1 || expCnt != 0 {
		t.Fatalf("Tick at reset = (%d, %d, %v), want (1, 0, nil)", resetCnt, expCnt, err)
	}

	machAfterReset, _ := st.GetMachine(ctx, m.ID)
	if machAfterReset.DesiredVersion != machBeforeReset.DesiredVersion+1 {
		t.Fatalf("expected DesiredVersion +1 on scheduled reset: before=%d after=%d", machBeforeReset.DesiredVersion, machAfterReset.DesiredVersion)
	}
	if subRestored := doReq(t, srv, http.MethodGet, "/sub/"+u.SubToken, nil, nil); subRestored.Code != http.StatusOK {
		t.Fatalf("/sub after scheduled reset = %d, want 200", subRestored.Code)
	}
	logsRec := doReq(t, srv, http.MethodGet, ap+"/api/users/"+uid+"/reset-logs?limit=10", nil, adminAuth)
	var logs []map[string]any
	_ = json.Unmarshal(logsRec.Body.Bytes(), &logs)
	if len(logs) == 0 || logs[0]["reason"] != "scheduled" || int64(logs[0]["prev_traffic_down"].(float64)) != 1000 {
		t.Fatalf("expected scheduled reset log, got %v", logs)
	}

	// 3. Move ExpiredAt into the past (earlier than next scheduled reset) so both Scheduler.Tick and live /sub see expiry
	uAfterReset, _ := st.GetUser(ctx, uid)
	if uAfterReset.NextTrafficResetAt == nil {
		t.Fatalf("expected NextTrafficResetAt advanced")
	}
	soonExp := time.Now().UTC().Add(-time.Minute)
	if updRec := doReq(t, srv, http.MethodPut, ap+"/api/users/"+uid, map[string]any{
		"expired_at": soonExp.Unix(),
	}, adminAuth); updRec.Code != http.StatusOK {
		t.Fatalf("update user expired_at = %d: %s", updRec.Code, updRec.Body.String())
	}

	machBeforeExp, _ := st.GetMachine(ctx, m.ID)
	expTickAt := time.Now().UTC()
	resetCnt2, expCnt2, err := sched.Tick(ctx, expTickAt)
	if err != nil || resetCnt2 != 0 || expCnt2 != 1 {
		t.Fatalf("Tick at expiry = (%d, %d, %v), want (0, 1, nil)", resetCnt2, expCnt2, err)
	}
	machAfterExp, _ := st.GetMachine(ctx, m.ID)
	if machAfterExp.DesiredVersion != machBeforeExp.DesiredVersion+1 {
		t.Fatalf("expected DesiredVersion +1 on expiry: before=%d after=%d", machBeforeExp.DesiredVersion, machAfterExp.DesiredVersion)
	}

	uExpired, _ := st.GetUser(ctx, uid)
	if uExpired.ExpirySyncedAt == nil {
		t.Fatalf("expected ExpirySyncedAt set after expiry tick")
	}
	if subExp := doReq(t, srv, http.MethodGet, "/sub/"+u.SubToken, nil, nil); subExp.Code != http.StatusForbidden {
		t.Fatalf("expired /sub = %d, want 403", subExp.Code)
	}
	meExp := doReq(t, srv, http.MethodGet, "/portal/api/me", nil, userAuth)
	var meExpResp map[string]any
	_ = json.Unmarshal(meExp.Body.Bytes(), &meExpResp)
	if meExpResp["status"] != "expired" {
		t.Fatalf("expected status=expired, got %v", meExpResp["status"])
	}

	// Second tick is a no-op (no duplicate sync storm)
	resetCnt3, expCnt3, err := sched.Tick(ctx, expTickAt.Add(5*time.Minute))
	if err != nil || resetCnt3 != 0 || expCnt3 != 0 {
		t.Fatalf("second Tick after expiry = (%d, %d, %v), want (0, 0, nil)", resetCnt3, expCnt3, err)
	}
	machAfterRepeat, _ := st.GetMachine(ctx, m.ID)
	if machAfterRepeat.DesiredVersion != machAfterExp.DesiredVersion {
		t.Fatalf("expected no DesiredVersion bump on repeat expiry tick")
	}

	// 4. Admin renews plan -> clears ExpirySyncedAt and restores /sub; future expiry is caught again
	newExp := time.Now().UTC().Add(10 * 24 * time.Hour)
	if renewRec := doReq(t, srv, http.MethodPost, ap+"/api/users/"+uid+"/assign-plan", map[string]any{
		"plan_id":    planID,
		"mode":       "renew",
		"expired_at": newExp.Unix(),
	}, adminAuth); renewRec.Code != http.StatusOK {
		t.Fatalf("renew after expiry = %d: %s", renewRec.Code, renewRec.Body.String())
	}
	uRenewed, _ := st.GetUser(ctx, uid)
	if uRenewed.ExpirySyncedAt != nil {
		t.Fatalf("expected ExpirySyncedAt cleared on renew")
	}
	if subRenewed := doReq(t, srv, http.MethodGet, "/sub/"+u.SubToken, nil, nil); subRenewed.Code != http.StatusOK {
		t.Fatalf("/sub after renew = %d, want 200", subRenewed.Code)
	}

	// Verify next expiration is caught cleanly (using time just after newExp; update NextTrafficResetAt far future to isolate expiry count)
	farReset := newExp.Add(48 * time.Hour)
	uRenewed.NextTrafficResetAt = &farReset
	if err := st.UpdateUser(ctx, uRenewed); err != nil {
		t.Fatalf("UpdateUser farReset: %v", err)
	}
	_, expCnt4, err := sched.Tick(ctx, newExp.Add(time.Minute))
	if err != nil || expCnt4 != 1 {
		t.Fatalf("Tick at renewed expiry = expCnt=%d err=%v, want 1, nil", expCnt4, err)
	}
}

func TestPortal_AdminPathCollisionWhenPortalPathOmitted(t *testing.T) {
	for _, adminPath := range []string{"/portal", "/portal/admin"} {
		t.Run("adminPath="+adminPath, func(t *testing.T) {
			srv, _, _, _ := newTestAPIServer(t, adminPath)
			ap := srv.AdminPath()

			adminTok, _ := bootstrapAndLogin(t, srv)
			adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}

			// Enabling portal without specifying portal_path would use default "/portal", which collides with adminPath.
			enableRec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
				"enabled": true,
			}, adminAuth)
			if enableRec.Code != http.StatusBadRequest {
				t.Fatalf("PUT %s/api/portal/settings {enabled:true} = %d, want 400 (body=%s)", ap, enableRec.Code, enableRec.Body.String())
			}

			// Admin routes must remain unaffected (portal not enabled on /portal).
			if adminPath == "/portal" {
				stRec := doReq(t, srv, http.MethodGet, "/portal/api/status", nil, nil)
				if stRec.Code != http.StatusUnauthorized {
					t.Fatalf("GET /portal/api/status without auth on adminPath=/portal = %d, want 401", stRec.Code)
				}
			} else {
				stRec := doReq(t, srv, http.MethodGet, "/portal/api/status", nil, nil)
				if stRec.Code != http.StatusNotFound {
					t.Fatalf("GET /portal/api/status when rejected = %d, want 404", stRec.Code)
				}
			}

			// Supplying a non-colliding portal_path succeeds and serves the portal cleanly.
			okRec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
				"enabled":     true,
				"portal_path": "/member",
			}, adminAuth)
			if okRec.Code != http.StatusOK {
				t.Fatalf("PUT %s/api/portal/settings with /member = %d, want 200 (body=%s)", ap, okRec.Code, okRec.Body.String())
			}
			memberStatus := doReq(t, srv, http.MethodGet, "/member/api/status", nil, nil)
			if memberStatus.Code != http.StatusOK {
				t.Fatalf("GET /member/api/status = %d, want 200 (body=%s)", memberStatus.Code, memberStatus.Body.String())
			}
		})
	}
}

func TestPortal_ConcurrentMixedCaseRegistrationRace(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/adm_race")
	ap := srv.AdminPath()
	ctx := context.Background()

	adminTok, _ := bootstrapAndLogin(t, srv)
	adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}

	if rec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled":              true,
		"registration_enabled": true,
	}, adminAuth); rec.Code != http.StatusOK {
		t.Fatalf("enable portal = %d: %s", rec.Code, rec.Body.String())
	}

	candidates := []string{"RaceUser", "raceuser"}
	codes := make([]int, len(candidates))
	bodies := make([]string, len(candidates))

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, uname := range candidates {
		wg.Add(1)
		go func(idx int, username string) {
			defer wg.Done()
			<-start
			rec := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
				"username": username,
				"password": "Strong#Password2026!",
			}, nil, "198.51.100."+string(rune('1'+idx))+":1234")
			codes[idx] = rec.Code
			bodies[idx] = rec.Body.String()
		}(i, uname)
	}
	close(start)
	wg.Wait()

	createdCnt, conflictCnt := 0, 0
	for i, code := range codes {
		switch code {
		case http.StatusCreated:
			createdCnt++
		case http.StatusConflict:
			conflictCnt++
		default:
			t.Fatalf("unexpected status for candidate %d (%s): %d (%s)", i, candidates[i], code, bodies[i])
		}
	}
	if createdCnt != 1 || conflictCnt != 1 {
		t.Fatalf("concurrent mixed-case register codes=%v (created=%d, conflict=%d), want 1x201 and 1x409", codes, createdCnt, conflictCnt)
	}

	users, err := st.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	matched := 0
	for _, u := range users {
		if strings.EqualFold(u.Username, "raceuser") {
			matched++
		}
	}
	if matched != 1 {
		t.Fatalf("expected exactly 1 user matching raceuser case-insensitively, got %d", matched)
	}
}

func TestPortal_OpenRegistrationRateLimit(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/adm_rl")
	ap := srv.AdminPath()

	adminTok, _ := bootstrapAndLogin(t, srv)
	adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}

	if rec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled":              true,
		"registration_enabled": true,
		"clear_invite_code":    true,
	}, adminAuth); rec.Code != http.StatusOK {
		t.Fatalf("enable portal = %d: %s", rec.Code, rec.Body.String())
	}

	for i := 0; i < defaultPortalRegMaxAttempts; i++ {
		rec := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
			"username": fmt.Sprintf("openrl_a_%d", i),
			"password": "Strong#Password2026!",
		}, nil, "198.51.100.77:5001")
		if rec.Code != http.StatusCreated {
			t.Fatalf("attempt %d from IP A = %d, want 201 (%s)", i+1, rec.Code, rec.Body.String())
		}
	}

	throttled := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
		"username": "openrl_a_over",
		"password": "Strong#Password2026!",
	}, nil, "198.51.100.77:5002")
	if throttled.Code != http.StatusTooManyRequests {
		t.Fatalf("burst attempt beyond limit = %d, want 429 (%s)", throttled.Code, throttled.Body.String())
	}
	retryAfter := throttled.Header().Get("Retry-After")
	if retryAfter == "" {
		t.Fatalf("expected non-empty Retry-After header on 429 response")
	}
	if secs, err := strconv.Atoi(retryAfter); err != nil || secs < 1 {
		t.Fatalf("expected Retry-After >= 1 integer seconds, got %q (err=%v)", retryAfter, err)
	}

	otherIP := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
		"username": "openrl_b_ok",
		"password": "Strong#Password2026!",
	}, nil, "198.51.100.88:5003")
	if otherIP.Code != http.StatusCreated {
		t.Fatalf("distinct IP B = %d, want 201 (%s)", otherIP.Code, otherIP.Body.String())
	}
}

type portalGateStore struct {
	domain.Store
	gateMu            sync.Mutex
	armReadGate       bool
	readStarted       chan struct{}
	releaseRead       chan struct{}
	updateUserCalls   atomic.Int64
	onAssignPlanAfter func()
}

func (g *portalGateStore) GetPortalSettings(ctx context.Context) (*domain.PortalSettings, error) {
	cfg, err := g.Store.GetPortalSettings(ctx)
	if err != nil {
		return nil, err
	}
	g.gateMu.Lock()
	shouldBlock := g.armReadGate
	if shouldBlock {
		g.armReadGate = false
	}
	started := g.readStarted
	release := g.releaseRead
	g.gateMu.Unlock()

	if shouldBlock {
		close(started)
		<-release
	}
	return cfg, nil
}

func (g *portalGateStore) UpdateUser(ctx context.Context, u *domain.User) error {
	g.updateUserCalls.Add(1)
	return g.Store.UpdateUser(ctx, u)
}

func (g *portalGateStore) AssignUserPlanTx(ctx context.Context, req domain.AssignPlanRequest) (*domain.User, error) {
	u, err := g.Store.AssignUserPlanTx(ctx, req)
	if err == nil && g.onAssignPlanAfter != nil {
		g.onAssignPlanAfter()
	}
	return u, err
}

func newWrappedPortalTestServer(t *testing.T, adminPath string) (*Server, *portalGateStore, *sqlite.Store) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "portal_wrapped.db")
	rawStore, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = rawStore.Close() })

	wrapped := &portalGateStore{Store: rawStore}
	masterKey, err := crypto.DeriveKey("test-portal-wrapped-master-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	srv, err := NewServer(wrapped, nil, Config{
		AdminPath: adminPath,
		MasterKey: masterKey,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, wrapped, rawStore
}

// Regression test for Gap #1: TOCTOU stale-cache poisoning in getPortalSettings vs handleUpdatePortalSettings.
func TestPortal_GetPortalSettingsCachePoisoningRace(t *testing.T) {
	srv, wrapped, _ := newWrappedPortalTestServer(t, "/adm_cache_race")
	ap := srv.AdminPath()

	adminTok, _ := bootstrapAndLogin(t, srv)
	adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}

	// Phase A: Reader reads stale disabled settings (enabled=false, portal_path=/portal)
	// before admin enables portal on /member-v2, then resumes after invalidatePortalCache.
	wrapped.gateMu.Lock()
	wrapped.readStarted = make(chan struct{})
	wrapped.releaseRead = make(chan struct{})
	wrapped.armReadGate = true
	wrapped.gateMu.Unlock()

	readerCode := make(chan int, 1)
	go func() {
		rec := doReq(t, srv, http.MethodGet, "/portal/api/status", nil, nil)
		readerCode <- rec.Code
	}()

	<-wrapped.readStarted

	enableRec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled":     true,
		"portal_path": "/member-v2",
	}, adminAuth)
	if enableRec.Code != http.StatusOK {
		close(wrapped.releaseRead)
		t.Fatalf("PUT enable portal = %d: %s", enableRec.Code, enableRec.Body.String())
	}

	close(wrapped.releaseRead)
	if code := <-readerCode; code != http.StatusNotFound {
		t.Fatalf("in-flight pre-update reader status = %d, want 404", code)
	}

	// Cache must NOT be poisoned with stale {enabled:false, portal_path:/portal}.
	afterEnable := doReq(t, srv, http.MethodGet, "/member-v2/api/status", nil, nil)
	if afterEnable.Code != http.StatusOK {
		t.Fatalf("GET /member-v2/api/status after enable = %d (body=%s), want 200", afterEnable.Code, afterEnable.Body.String())
	}
	oldPath := doReq(t, srv, http.MethodGet, "/portal/api/status", nil, nil)
	if oldPath.Code != http.StatusNotFound {
		t.Fatalf("GET /portal/api/status after path move = %d, want 404", oldPath.Code)
	}

	// Phase B: Reverse race — reader reads enabled=true while admin disables portal.
	srv.invalidatePortalCache()
	wrapped.gateMu.Lock()
	wrapped.readStarted = make(chan struct{})
	wrapped.releaseRead = make(chan struct{})
	wrapped.armReadGate = true
	wrapped.gateMu.Unlock()

	readerCode2 := make(chan int, 1)
	go func() {
		rec := doReq(t, srv, http.MethodGet, "/member-v2/api/status", nil, nil)
		readerCode2 <- rec.Code
	}()

	<-wrapped.readStarted

	disableRec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled": false,
	}, adminAuth)
	if disableRec.Code != http.StatusOK {
		close(wrapped.releaseRead)
		t.Fatalf("PUT disable portal = %d: %s", disableRec.Code, disableRec.Body.String())
	}

	close(wrapped.releaseRead)
	<-readerCode2

	afterDisable := doReq(t, srv, http.MethodGet, "/member-v2/api/status", nil, nil)
	if afterDisable.Code != http.StatusNotFound {
		t.Fatalf("GET /member-v2/api/status after disable = %d (body=%s), want 404 (stale enabled=true poisoned cache)", afterDisable.Code, afterDisable.Body.String())
	}
}

// Regression test for Gap #2: handleAssignUserPlan must persist NextTrafficResetAt atomically
// inside AssignUserPlanTx without a post-commit UpdateUser that overwrites concurrent traffic.
func TestPortalPlans_AssignUserPlanAtomicDoesNotOverwriteTraffic(t *testing.T) {
	srv, wrapped, st := newWrappedPortalTestServer(t, "/adm_atomic_plan")
	ap := srv.AdminPath()
	ctx := context.Background()

	adminTok, _ := bootstrapAndLogin(t, srv)
	adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}

	m := &domain.Machine{Name: "edge-atomic-api", Region: "US", TokenHash: crypto.HashToken("edge-atomic-api-tok"), Status: domain.MachineStatusOnline}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	inb := &domain.Inbound{MachineID: m.ID, Tag: "vless-in", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	node := &domain.Node{Name: "US-Atomic", InboundID: inb.ID, ServerAddr: "us.example.com", ServerPort: 443, Rate: 1.0, Visible: true}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	grp := &domain.UserGroup{Name: "VIP-Atomic", DefaultTrafficLimitBytes: 10 << 30}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes: %v", err)
	}

	planRec := doReq(t, srv, http.MethodPost, ap+"/api/plans", map[string]any{
		"name":                "Monthly Atomic",
		"group_id":            grp.ID,
		"traffic_limit_bytes": int64(50) << 30,
		"reset_strategy":      "monthly",
		"reset_day":           0,
		"duration_days":       30,
	}, adminAuth)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d: %s", planRec.Code, planRec.Body.String())
	}
	var planResp map[string]any
	_ = json.Unmarshal(planRec.Body.Bytes(), &planResp)
	planID := planResp["id"].(string)

	if _, err := st.EnsurePendingPlanGroup(ctx); err != nil {
		t.Fatalf("EnsurePendingPlanGroup: %v", err)
	}
	u := &domain.User{
		Username: "atomic_api_user",
		GroupID:  domain.PendingPlanGroupID,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Inject a traffic report immediately after AssignUserPlanTx commits (the old TOCTOU window
	// before handleAssignUserPlan called UpdateUser).
	wrapped.onAssignPlanAfter = func() {
		_, _, _, repErr := st.RecordTrafficBatchWithUsers(ctx, m.ID, "concurrent-report-1", 100, 200, []domain.TrafficUsageRecord{
			{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 1234, DownBytes: 5678},
		})
		if repErr != nil {
			t.Errorf("RecordTrafficBatchWithUsers: %v", repErr)
		}
	}
	wrapped.updateUserCalls.Store(0)

	assignRec := doReq(t, srv, http.MethodPost, ap+"/api/users/"+u.ID+"/assign-plan", map[string]any{
		"plan_id":       planID,
		"mode":          "replace",
		"reset_traffic": false,
	}, adminAuth)
	if assignRec.Code != http.StatusOK {
		t.Fatalf("assign-plan = %d: %s", assignRec.Code, assignRec.Body.String())
	}

	if calls := wrapped.updateUserCalls.Load(); calls != 0 {
		t.Fatalf("expected 0 UpdateUser calls in handleAssignUserPlan, got %d", calls)
	}

	gotUser, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if gotUser.NextTrafficResetAt == nil {
		t.Fatalf("expected NextTrafficResetAt populated atomically by AssignUserPlanTx")
	}
	if gotUser.TrafficUsedUp != 1234 || gotUser.TrafficUsedDown != 5678 {
		t.Fatalf("concurrent traffic overwritten! got up=%d down=%d, want up=1234 down=5678",
			gotUser.TrafficUsedUp, gotUser.TrafficUsedDown)
	}
}

// Regression test for Gap #3: banned user with a pre-ban portal JWT must get 403 on change-password.
func TestPortal_BannedUserCannotChangePassword(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/adm_banned_pw")
	ap := srv.AdminPath()
	ctx := context.Background()

	adminTok, _ := bootstrapAndLogin(t, srv)
	adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}

	if rec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled":              true,
		"registration_enabled": true,
	}, adminAuth); rec.Code != http.StatusOK {
		t.Fatalf("enable portal = %d: %s", rec.Code, rec.Body.String())
	}

	const oldPass = "OldPass#2026!"
	const newPass = "NewPass#2026!"
	regRec := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
		"username": "ban_pw_user",
		"password": oldPass,
	}, nil, "198.51.100.61:3000")
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register = %d: %s", regRec.Code, regRec.Body.String())
	}
	var regResp map[string]any
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)
	portalTok := regResp["token"].(string)
	uid := regResp["user"].(map[string]any)["id"].(string)

	beforeBanUser, err := st.GetUser(ctx, uid)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	origHash := beforeBanUser.PasswordHash

	// Ban the user via admin API.
	banRec := doReq(t, srv, http.MethodPut, ap+"/api/users/"+uid, map[string]any{
		"banned": true,
	}, adminAuth)
	if banRec.Code != http.StatusOK {
		t.Fatalf("ban user = %d: %s", banRec.Code, banRec.Body.String())
	}

	// GET /portal/api/me still shows status=banned for UI banner, while change-password must reject 403.
	meRec := doReq(t, srv, http.MethodGet, "/portal/api/me", nil, map[string]string{
		"Authorization": "Bearer " + portalTok,
	})
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /portal/api/me for banned user = %d, want 200", meRec.Code)
	}

	chgRec := doReq(t, srv, http.MethodPost, "/portal/api/me/change-password", map[string]any{
		"current_password": oldPass,
		"new_password":     newPass,
	}, map[string]string{
		"Authorization": "Bearer " + portalTok,
	})
	if chgRec.Code != http.StatusForbidden {
		t.Fatalf("banned change-password = %d (body=%s), want 403", chgRec.Code, chgRec.Body.String())
	}
	if len(chgRec.Result().Cookies()) != 0 {
		t.Fatalf("banned change-password must not set session cookies: %v", chgRec.Result().Cookies())
	}
	var chgBody map[string]any
	_ = json.Unmarshal(chgRec.Body.Bytes(), &chgBody)
	if _, hasTok := chgBody["token"]; hasTok {
		t.Fatalf("banned change-password must not return token: %v", chgBody)
	}
	if _, hasAcc := chgBody["access_token"]; hasAcc {
		t.Fatalf("banned change-password must not return access_token: %v", chgBody)
	}

	afterAttemptUser, err := st.GetUser(ctx, uid)
	if err != nil {
		t.Fatalf("GetUser after banned change-password: %v", err)
	}
	if afterAttemptUser.PasswordHash != origHash {
		t.Fatalf("banned user PasswordHash mutated!")
	}

	// Unban user and confirm old password still works and attempted new password fails.
	unbanRec := doReq(t, srv, http.MethodPut, ap+"/api/users/"+uid, map[string]any{
		"banned": false,
	}, adminAuth)
	if unbanRec.Code != http.StatusOK {
		t.Fatalf("unban user = %d: %s", unbanRec.Code, unbanRec.Body.String())
	}
	badLogin := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/login", map[string]any{
		"username": "ban_pw_user",
		"password": newPass,
	}, nil, "198.51.100.62:3001")
	if badLogin.Code != http.StatusUnauthorized {
		t.Fatalf("login with attempted new password = %d, want 401", badLogin.Code)
	}
	okLogin := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/login", map[string]any{
		"username": "ban_pw_user",
		"password": oldPass,
	}, nil, "198.51.100.63:3002")
	if okLogin.Code != http.StatusOK {
		t.Fatalf("login with original password after unban = %d, want 200", okLogin.Code)
	}
}

// Regression test for Gap #4: bounded active-IP capacity & throttled O(1) sweep in
// allowPortalRegisterAttempt and recordLoginFailure.
func TestPortal_RateLimiterBoundedCapacityAndNoQuadraticScan(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/adm_rl_cap")
	ap := srv.AdminPath()

	adminTok, _ := bootstrapAndLogin(t, srv)
	adminAuth := map[string]string{"Authorization": "Bearer " + adminTok}
	if rec := doReq(t, srv, http.MethodPut, ap+"/api/portal/settings", map[string]any{
		"enabled":              true,
		"registration_enabled": true,
	}, adminAuth); rec.Code != http.StatusOK {
		t.Fatalf("enable portal = %d: %s", rec.Code, rec.Body.String())
	}

	base := time.Now().UTC()

	// 1. Portal registration rate limiter: fill up to maxTrackedIPs active distinct IPs,
	// verify saturation fails closed (429), bounded map size, fast execution, and post-window cleanup.
	startReg := time.Now()
	for i := 0; i < maxTrackedIPs+1000; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		retryAfter, allowed := srv.allowPortalRegisterAttempt(ip, base)
		if i < maxTrackedIPs {
			if !allowed || retryAfter != 0 {
				t.Fatalf("expected IP #%d (%s) allowed before cap, got allowed=%v retryAfter=%d", i, ip, allowed, retryAfter)
			}
		} else {
			if allowed || retryAfter < 1 {
				t.Fatalf("expected saturated IP #%d (%s) fail-closed, got allowed=%v retryAfter=%d", i, ip, allowed, retryAfter)
			}
		}
	}
	if elapsed := time.Since(startReg); elapsed > 2*time.Second {
		t.Fatalf("allowPortalRegisterAttempt took %v for %d active IPs (possible O(N^2) scan)", elapsed, maxTrackedIPs+1000)
	}

	srv.portalRegRateMu.Lock()
	regMapLen := len(srv.portalRegAttempts)
	srv.portalRegRateMu.Unlock()
	if regMapLen != maxTrackedIPs {
		t.Fatalf("expected portalRegAttempts len=%d, got %d", maxTrackedIPs, regMapLen)
	}

	// HTTP endpoint also fails closed with 429 + Retry-After when saturated.
	satRec := doReqFromIP(t, srv, http.MethodPost, "/portal/api/auth/register", map[string]any{
		"username": "sat_user_1",
		"password": "Strong#Password2026!",
	}, nil, "203.0.113.250:9999")
	if satRec.Code != http.StatusTooManyRequests || satRec.Header().Get("Retry-After") == "" {
		t.Fatalf("saturated HTTP register = %d hdr=%v, want 429 + Retry-After", satRec.Code, satRec.Header())
	}

	// After window elapses, stale sweep cleans expired entries and allows new IPs.
	afterRegWin := base.Add(defaultPortalRegWindow + time.Second)
	if retryAfter, allowed := srv.allowPortalRegisterAttempt("192.0.2.1", afterRegWin); !allowed || retryAfter != 0 {
		t.Fatalf("expected post-window IP allowed after sweep, got allowed=%v retryAfter=%d", allowed, retryAfter)
	}
	srv.portalRegRateMu.Lock()
	regAfterSweep := len(srv.portalRegAttempts)
	srv.portalRegRateMu.Unlock()
	if regAfterSweep != 1 {
		t.Fatalf("expected stale entries swept to len=1, got %d", regAfterSweep)
	}

	// 2. Login failure tracker: 20,000 active distinct IPs stays bounded <= maxTrackedIPs in O(1) amortized.
	startLogin := time.Now()
	for i := 0; i < maxTrackedIPs+4000; i++ {
		ip := fmt.Sprintf("172.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		srv.recordLoginFailure(ip, base)
	}
	if elapsed := time.Since(startLogin); elapsed > 2*time.Second {
		t.Fatalf("recordLoginFailure took %v for %d active IPs (possible O(N^2) scan)", elapsed, maxTrackedIPs+4000)
	}

	srv.loginMu.Lock()
	loginMapLen := len(srv.loginAttempts)
	srv.loginMu.Unlock()
	if loginMapLen > maxTrackedIPs {
		t.Fatalf("expected loginAttempts len <= %d, got %d", maxTrackedIPs, loginMapLen)
	}

	// After attempt window elapses, stale entries are swept on next call.
	afterLoginWin := base.Add(defaultLoginAttemptWin + time.Second)
	srv.recordLoginFailure("192.0.2.2", afterLoginWin)
	srv.loginMu.Lock()
	loginAfterSweep := len(srv.loginAttempts)
	srv.loginMu.Unlock()
	if loginAfterSweep != 1 {
		t.Fatalf("expected stale loginAttempts swept to len=1, got %d", loginAfterSweep)
	}
}
