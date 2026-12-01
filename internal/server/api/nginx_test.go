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
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/store/sqlite"
	"edgelink/web"
)

func TestAPI_NginxConfigsCRUDPreviewAndAuth(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/ops_nginx")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// 1. Stealth 404 on unmounted path, 401 without session token.
	if rec := doReq(t, srv, http.MethodGet, "/api/nginx-configs", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("stealth /api/nginx-configs = %d, want 404", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodGet, "/ops_nginx/api/nginx-configs", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET /ops_nginx/api/nginx-configs = %d, want 401", rec.Code)
	}

	// Create machine m1 (nginx_stream_sni), machine mDirect (singbox_direct + TCP 443 inbound), and cert c1.
	machRec := doReq(t, srv, http.MethodPost, "/ops_nginx/api/machines", map[string]any{
		"name":          "edge-nginx-1",
		"region":        "US",
		"edge_443_mode": "nginx_stream_sni",
	}, authHdr)
	if machRec.Code != http.StatusCreated {
		t.Fatalf("POST /machines = %d: %s", machRec.Code, machRec.Body.String())
	}
	var m1 struct {
		ID             string `json:"id"`
		DesiredVersion int64  `json:"desired_version"`
	}
	_ = json.Unmarshal(machRec.Body.Bytes(), &m1)

	directRec := doReq(t, srv, http.MethodPost, "/ops_nginx/api/machines", map[string]any{
		"name":          "edge-direct-1",
		"region":        "SG",
		"edge_443_mode": "singbox_direct",
	}, authHdr)
	if directRec.Code != http.StatusCreated {
		t.Fatalf("POST /machines direct = %d: %s", directRec.Code, directRec.Body.String())
	}
	var mDirect struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(directRec.Body.Bytes(), &mDirect)

	inbRec := doReq(t, srv, http.MethodPost, "/ops_nginx/api/inbounds", map[string]any{
		"machine_id":  mDirect.ID,
		"tag":         "vless-443",
		"protocol":    "vless",
		"listen_port": 443,
		"tls_mode":    "none",
	}, authHdr)
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("POST /inbounds = %d: %s", inbRec.Code, inbRec.Body.String())
	}

	certRec := doReq(t, srv, http.MethodPost, "/ops_nginx/api/certificates", map[string]any{
		"domains":       []string{"dls.example.com"},
		"acme_provider": "self_signed",
		"issue_now":     true,
	}, authHdr)
	if certRec.Code != http.StatusCreated {
		t.Fatalf("POST /certificates = %d: %s", certRec.Code, certRec.Body.String())
	}
	var c1 struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(certRec.Body.Bytes(), &c1)

	// 2. POST /nginx-configs/preview (dry-run, does not persist) + GET /nginx-configs/preview -> 405.
	if rec := doReq(t, srv, http.MethodGet, "/ops_nginx/api/nginx-configs/preview", nil, authHdr); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /nginx-configs/preview = %d, want 405", rec.Code)
	}
	prevRec := doReq(t, srv, http.MethodPost, "/ops_nginx/api/nginx-configs/preview", map[string]any{
		"machine_id":         m1.ID,
		"kind":               "http_site",
		"name":               "decoy-preview",
		"domains":            []string{"dls.example.com"},
		"listen_ports":       []int{443},
		"certificate_id":     c1.ID,
		"template_id":        "http_decoy",
		"template_vars_json": `{"upstream_url":"https://example.org"}`,
	}, authHdr)
	if prevRec.Code != http.StatusOK {
		t.Fatalf("POST /nginx-configs/preview = %d: %s", prevRec.Code, prevRec.Body.String())
	}
	var prevResp struct {
		Filename string `json:"filename"`
		Kind     string `json:"kind"`
		Content  string `json:"content"`
		SHA256   string `json:"sha256"`
	}
	_ = json.Unmarshal(prevRec.Body.Bytes(), &prevResp)
	if !strings.HasSuffix(prevResp.Filename, ".conf") || prevResp.Kind != "http_site" || !strings.Contains(prevResp.Content, "ssl_certificate") || prevResp.SHA256 == "" {
		t.Fatalf("unexpected preview response: %+v", prevResp)
	}
	if list, _ := st.ListNginxConfigs(context.Background()); len(list) != 0 {
		t.Fatalf("preview unexpectedly persisted %d configs", len(list))
	}

	// 3. Invalid injection domain -> 400 (not saved).
	injRec := doReq(t, srv, http.MethodPost, "/ops_nginx/api/nginx-configs", map[string]any{
		"machine_id":         m1.ID,
		"kind":               "http_site",
		"name":               "bad-inj",
		"domains":            []string{"bad.example.com; evil_directive on"},
		"listen_ports":       []int{443},
		"certificate_id":     c1.ID,
		"template_id":        "http_decoy",
		"template_vars_json": `{"upstream_url":"https://example.org"}`,
		"enabled":            true,
	}, authHdr)
	if injRec.Code != http.StatusBadRequest {
		t.Fatalf("POST injection domain = %d, want 400: %s", injRec.Code, injRec.Body.String())
	}

	// 4. enabled: false with invalid injection -> 400 (CompileSingleNginxConfig check).
	injDisabledRec := doReq(t, srv, http.MethodPost, "/ops_nginx/api/nginx-configs", map[string]any{
		"machine_id":         m1.ID,
		"kind":               "http_site",
		"name":               "bad-disabled-inj",
		"domains":            []string{"bad.example.com;\n"},
		"listen_ports":       []int{443},
		"certificate_id":     c1.ID,
		"template_id":        "http_decoy",
		"template_vars_json": `{"upstream_url":"https://example.org"}`,
		"enabled":            false,
	}, authHdr)
	if injDisabledRec.Code != http.StatusBadRequest {
		t.Fatalf("POST disabled injection = %d, want 400: %s", injDisabledRec.Code, injDisabledRec.Body.String())
	}
	if list, _ := st.ListNginxConfigs(context.Background()); len(list) != 0 {
		t.Fatalf("invalid POST persisted %d configs", len(list))
	}

	// 5. singbox_direct port-443 conflict -> 409.
	conflictRec := doReq(t, srv, http.MethodPost, "/ops_nginx/api/nginx-configs", map[string]any{
		"machine_id":         mDirect.ID,
		"kind":               "http_site",
		"name":               "conflict-443",
		"domains":            []string{"dls.example.com"},
		"listen_ports":       []int{443},
		"certificate_id":     c1.ID,
		"template_id":        "http_decoy",
		"template_vars_json": `{"upstream_url":"https://example.org"}`,
		"enabled":            true,
	}, authHdr)
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("POST 443 conflict = %d, want 409: %s", conflictRec.Code, conflictRec.Body.String())
	}

	// 6. Valid POST -> 201 + desired_version bumped.
	beforeCreateM, _ := st.GetMachine(context.Background(), m1.ID)
	createRec := doReq(t, srv, http.MethodPost, "/ops_nginx/api/nginx-configs", map[string]any{
		"machine_id":         m1.ID,
		"kind":               "http_site",
		"name":               "decoy-main",
		"domains":            []string{"dls.example.com"},
		"listen_ports":       []int{443},
		"certificate_id":     c1.ID,
		"template_id":        "http_decoy",
		"template_vars_json": `{"upstream_url":"https://example.org"}`,
	}, authHdr)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /nginx-configs = %d: %s", createRec.Code, createRec.Body.String())
	}
	var created domain.NginxConfig
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	if created.ID == "" || !created.Enabled || created.Version != 1 {
		t.Fatalf("unexpected created nginx_config: %+v", created)
	}
	afterCreateM, _ := st.GetMachine(context.Background(), m1.ID)
	if afterCreateM.DesiredVersion != beforeCreateM.DesiredVersion+1 {
		t.Fatalf("desired_version = %d, want %d", afterCreateM.DesiredVersion, beforeCreateM.DesiredVersion+1)
	}

	// 7. GET /certificates & GET /certificates/{id} -> nginx_configs_count == 1.
	listCertsRec := doReq(t, srv, http.MethodGet, "/ops_nginx/api/certificates", nil, authHdr)
	if listCertsRec.Code != http.StatusOK {
		t.Fatalf("GET /certificates = %d: %s", listCertsRec.Code, listCertsRec.Body.String())
	}
	var certViews []struct {
		ID                string `json:"id"`
		NginxConfigsCount int    `json:"nginx_configs_count"`
	}
	_ = json.Unmarshal(listCertsRec.Body.Bytes(), &certViews)
	if len(certViews) != 1 || certViews[0].NginxConfigsCount != 1 {
		t.Fatalf("GET /certificates views = %+v, want nginx_configs_count=1", certViews)
	}
	getCertRec := doReq(t, srv, http.MethodGet, "/ops_nginx/api/certificates/"+c1.ID, nil, authHdr)
	if getCertRec.Code != http.StatusOK {
		t.Fatalf("GET /certificates/{id} = %d: %s", getCertRec.Code, getCertRec.Body.String())
	}
	var oneCertView struct {
		NginxConfigsCount int `json:"nginx_configs_count"`
	}
	_ = json.Unmarshal(getCertRec.Body.Bytes(), &oneCertView)
	if oneCertView.NginxConfigsCount != 1 {
		t.Fatalf("GET /certificates/{id} nginx_configs_count = %d, want 1", oneCertView.NginxConfigsCount)
	}

	// 8. GET /nginx-configs?machine_id=...&kind=http_site.
	listRec := doReq(t, srv, http.MethodGet, "/ops_nginx/api/nginx-configs?machine_id="+m1.ID+"&kind=http_site", nil, authHdr)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /nginx-configs = %d: %s", listRec.Code, listRec.Body.String())
	}
	var listed []domain.NginxConfig
	_ = json.Unmarshal(listRec.Body.Bytes(), &listed)
	if len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("GET /nginx-configs = %+v, want [%s]", listed, created.ID)
	}

	// 9. PATCH {"enabled": false} preserves domains and certificate_id, bumps desired_version.
	patchRec := doReq(t, srv, http.MethodPatch, "/ops_nginx/api/nginx-configs/"+created.ID, map[string]any{
		"enabled": false,
	}, authHdr)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /nginx-configs/{id} = %d: %s", patchRec.Code, patchRec.Body.String())
	}
	var patched domain.NginxConfig
	_ = json.Unmarshal(patchRec.Body.Bytes(), &patched)
	if patched.Enabled || len(patched.Domains) != 1 || patched.Domains[0] != "dls.example.com" || patched.CertificateID == nil || *patched.CertificateID != c1.ID || patched.Version != 2 {
		t.Fatalf("PATCH result unexpected: %+v", patched)
	}
	afterPatchM, _ := st.GetMachine(context.Background(), m1.ID)
	if afterPatchM.DesiredVersion != afterCreateM.DesiredVersion+1 {
		t.Fatalf("desired_version after PATCH = %d, want %d", afterPatchM.DesiredVersion, afterCreateM.DesiredVersion+1)
	}

	// 10. PUT clearing certificate_id: null (with port 80 so TLS cert is not required).
	putRec := doReq(t, srv, http.MethodPut, "/ops_nginx/api/nginx-configs/"+created.ID, map[string]any{
		"listen_ports":   []int{80},
		"certificate_id": nil,
		"enabled":        true,
	}, authHdr)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /nginx-configs/{id} = %d: %s", putRec.Code, putRec.Body.String())
	}
	var putCfg domain.NginxConfig
	_ = json.Unmarshal(putRec.Body.Bytes(), &putCfg)
	if putCfg.CertificateID != nil || len(putCfg.ListenPorts) != 1 || putCfg.ListenPorts[0] != 80 || !putCfg.Enabled || putCfg.Version != 3 {
		t.Fatalf("PUT clear certificate_id unexpected: %+v", putCfg)
	}

	// 11. DELETE -> 200 {"deleted": true} + desired_version bumped.
	delRec := doReq(t, srv, http.MethodDelete, "/ops_nginx/api/nginx-configs/"+created.ID, nil, authHdr)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /nginx-configs/{id} = %d: %s", delRec.Code, delRec.Body.String())
	}
	var delResp map[string]bool
	_ = json.Unmarshal(delRec.Body.Bytes(), &delResp)
	if !delResp["deleted"] {
		t.Fatalf("DELETE response = %s, want deleted:true", delRec.Body.String())
	}
	afterDelM, _ := st.GetMachine(context.Background(), m1.ID)
	if afterDelM.DesiredVersion != afterPatchM.DesiredVersion+2 {
		t.Fatalf("desired_version after DELETE = %d, want %d", afterDelM.DesiredVersion, afterPatchM.DesiredVersion+2)
	}
	if getAfterDel := doReq(t, srv, http.MethodGet, "/ops_nginx/api/nginx-configs/"+created.ID, nil, authHdr); getAfterDel.Code != http.StatusNotFound {
		t.Fatalf("GET after DELETE = %d, want 404", getAfterDel.Code)
	}
}

func TestAPI_NginxConfigsNilHubSafe(t *testing.T) {
	st, err := sqlite.Open(t.TempDir() + "/nilhub.db")
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	masterKey, err := crypto.DeriveKey("nil-hub-master")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	webFS, err := web.DistFS()
	if err != nil {
		t.Fatalf("web.DistFS: %v", err)
	}
	srv, err := NewServer(st, nil, Config{
		AdminPath: "/ops_nil",
		MasterKey: masterKey,
		WebFS:     webFS,
	})
	if err != nil {
		t.Fatalf("NewServer(nil hub): %v", err)
	}
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	machRec := doReq(t, srv, http.MethodPost, "/ops_nil/api/machines", map[string]any{"name": "m-nilhub"}, authHdr)
	if machRec.Code != http.StatusCreated {
		t.Fatalf("POST /machines = %d: %s", machRec.Code, machRec.Body.String())
	}
	var mach struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(machRec.Body.Bytes(), &mach)

	createRec := doReq(t, srv, http.MethodPost, "/ops_nil/api/nginx-configs", map[string]any{
		"machine_id":   mach.ID,
		"kind":         "http_site",
		"name":         "nilhub-http",
		"domains":      []string{"nilhub.example.com"},
		"listen_ports": []int{80},
		"template_id":  "http_decoy",
	}, authHdr)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /nginx-configs (nil hub) = %d: %s", createRec.Code, createRec.Body.String())
	}
	var cfg domain.NginxConfig
	_ = json.Unmarshal(createRec.Body.Bytes(), &cfg)

	delRec := doReq(t, srv, http.MethodDelete, "/ops_nil/api/nginx-configs/"+cfg.ID, nil, authHdr)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /nginx-configs (nil hub) = %d: %s", delRec.Code, delRec.Body.String())
	}
}

func TestAPI_MachineControlAction(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/ops_ctrl")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	machRec := doReq(t, srv, http.MethodPost, "/ops_ctrl/api/machines", map[string]any{
		"name": "edge-ctrl-api",
	}, authHdr)
	if machRec.Code != http.StatusCreated {
		t.Fatalf("POST /machines = %d: %s", machRec.Code, machRec.Body.String())
	}
	var mach struct {
		ID           string `json:"id"`
		MachineToken string `json:"machine_token"`
	}
	_ = json.Unmarshal(machRec.Body.Bytes(), &mach)

	// 1. Unknown action -> 400.
	badActionRec := doReq(t, srv, http.MethodPost, "/ops_ctrl/api/machines/"+mach.ID+"/control", map[string]any{
		"action": "rm_rf",
	}, authHdr)
	if badActionRec.Code != http.StatusBadRequest {
		t.Fatalf("unknown action = %d, want 400: %s", badActionRec.Code, badActionRec.Body.String())
	}

	// 2. Non-POST -> 405.
	getCtrlRec := doReq(t, srv, http.MethodGet, "/ops_ctrl/api/machines/"+mach.ID+"/control", nil, authHdr)
	if getCtrlRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /control = %d, want 405: %s", getCtrlRec.Code, getCtrlRec.Body.String())
	}

	// 3. Nonexistent machine -> 404.
	missingRec := doReq(t, srv, http.MethodPost, "/ops_ctrl/api/machines/nonexistent-id/control", map[string]any{
		"action": "reload_nginx",
	}, authHdr)
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("nonexistent machine control = %d, want 404: %s", missingRec.Code, missingRec.Body.String())
	}

	// 4. Offline machine -> 503.
	offlineRec := doReq(t, srv, http.MethodPost, "/ops_ctrl/api/machines/"+mach.ID+"/control", map[string]any{
		"action": "reload_nginx",
	}, authHdr)
	if offlineRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("offline machine control = %d, want 503: %s", offlineRec.Code, offlineRec.Body.String())
	}

	// 5. nil hub -> 503.
	stNil, err := sqlite.Open(t.TempDir() + "/ctrl_nilhub.db")
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = stNil.Close() })
	mk, _ := crypto.DeriveKey("ctrl-nil-key")
	webFS, _ := web.DistFS()
	srvNil, err := NewServer(stNil, nil, Config{AdminPath: "/ops_ctrl_nil", MasterKey: mk, WebFS: webFS})
	if err != nil {
		t.Fatalf("NewServer nil hub: %v", err)
	}
	nilTok, _ := bootstrapAndLogin(t, srvNil)
	nilHdr := map[string]string{"Authorization": "Bearer " + nilTok}
	mNilRec := doReq(t, srvNil, http.MethodPost, "/ops_ctrl_nil/api/machines", map[string]any{"name": "m-nil"}, nilHdr)
	var mNil struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(mNilRec.Body.Bytes(), &mNil)
	nilCtrlRec := doReq(t, srvNil, http.MethodPost, "/ops_ctrl_nil/api/machines/"+mNil.ID+"/control", map[string]any{
		"action": "reload_nginx",
	}, nilHdr)
	if nilCtrlRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil hub control = %d, want 503: %s", nilCtrlRec.Code, nilCtrlRec.Body.String())
	}

	// 6. Live mock WS agent via httptest.NewServer handling reload_nginx -> 200 ControlAckPayload.
	ts := httptest.NewServer(srv)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/agent/ws"
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("WS Dial: %v", err)
	}
	defer ws.Close()

	helloEnv, _ := protocol.NewEnvelope(protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   mach.MachineToken,
		AgentVersion:   "0.2.0",
		AppliedVersion: 1,
	})
	helloBytes, _ := protocol.EncodeEnvelope(helloEnv)
	if err := ws.WriteMessage(websocket.TextMessage, helloBytes); err != nil {
		t.Fatalf("WriteMessage auth.hello: %v", err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, welcomeRaw, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage auth.welcome: %v", err)
	}
	if wEnv, err := protocol.DecodeEnvelope(welcomeRaw); err != nil || wEnv.Type != protocol.TypeAuthWelcome {
		t.Fatalf("unexpected welcome: err=%v env=%v", err, wEnv)
	}

	agentErrCh := make(chan error, 1)
	go func() {
		_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, raw, err := ws.ReadMessage()
		if err != nil {
			agentErrCh <- err
			return
		}
		env, err := protocol.DecodeEnvelope(raw)
		if err != nil {
			agentErrCh <- err
			return
		}
		if env.Type != protocol.TypeControlAction {
			agentErrCh <- context.Canceled
			return
		}
		act, err := protocol.DecodePayload[protocol.ControlActionPayload](env)
		if err != nil {
			agentErrCh <- err
			return
		}
		ackEnv, _ := protocol.NewEnvelope(protocol.TypeControlAck, mach.ID, protocol.ControlAckPayload{
			RequestID: act.RequestID,
			Action:    act.Action,
			Success:   true,
			Message:   "nginx reloaded",
		})
		ackBytes, _ := protocol.EncodeEnvelope(ackEnv)
		agentErrCh <- ws.WriteMessage(websocket.TextMessage, ackBytes)
	}()

	httpSrvClient := ts.Client()
	body := `{"action":"reload_nginx"}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/ops_ctrl/api/machines/"+mach.ID+"/control", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpSrvClient.Do(req)
	if err != nil {
		t.Fatalf("POST /control over HTTP: %v", err)
	}
	defer resp.Body.Close()

	if agentErr := <-agentErrCh; agentErr != nil {
		t.Fatalf("mock WS agent error: %v", agentErr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /control status = %d, want 200", resp.StatusCode)
	}
	var ackResp protocol.ControlAckPayload
	if err := json.NewDecoder(resp.Body).Decode(&ackResp); err != nil {
		t.Fatalf("decode ControlAckPayload: %v", err)
	}
	if !ackResp.Success || ackResp.Action != "reload_nginx" || ackResp.Message != "nginx reloaded" {
		t.Fatalf("unexpected ControlAckPayload: %+v", ackResp)
	}

	// 7. Timeout when agent never replies -> 504 Gateway Timeout.
	origTimeout := controlActionTimeout
	controlActionTimeout = 50 * time.Millisecond
	t.Cleanup(func() { controlActionTimeout = origTimeout })

	timeoutRec := doReq(t, srv, http.MethodPost, "/ops_ctrl/api/machines/"+mach.ID+"/control", map[string]any{
		"action": "check_status",
	}, authHdr)
	if timeoutRec.Code != http.StatusGatewayTimeout {
		t.Fatalf("control timeout = %d, want 504: %s", timeoutRec.Code, timeoutRec.Body.String())
	}
}

func TestAPI_NginxConfigsUpdateTemplateVarsPrecedence(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/ops_tv")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	machRec := doReq(t, srv, http.MethodPost, "/ops_tv/api/machines", map[string]any{
		"name":          "edge-tv-1",
		"edge_443_mode": "nginx_stream_sni",
	}, authHdr)
	if machRec.Code != http.StatusCreated {
		t.Fatalf("POST /machines = %d: %s", machRec.Code, machRec.Body.String())
	}
	var mach struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(machRec.Body.Bytes(), &mach)

	// 1. POST with template_vars_json: "" and template_vars object -> object persisted.
	createRec := doReq(t, srv, http.MethodPost, "/ops_tv/api/nginx-configs", map[string]any{
		"machine_id":         mach.ID,
		"kind":               "http_site",
		"name":               "tv-decoy",
		"domains":            []string{"tv.example.com"},
		"listen_ports":       []int{80},
		"template_id":        "http_decoy",
		"template_vars_json": "",
		"template_vars": map[string]any{
			"upstream_url":  "https://create.example.org",
			"redirect_http": true,
		},
	}, authHdr)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /nginx-configs = %d: %s", createRec.Code, createRec.Body.String())
	}
	var created domain.NginxConfig
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)

	assertVars := func(t *testing.T, raw string, wantUpstream string, wantRedirect *bool) {
		t.Helper()
		var got map[string]any
		if err := json.Unmarshal([]byte(raw), &got); err != nil {
			t.Fatalf("unmarshal template_vars_json %q: %v", raw, err)
		}
		if got["upstream_url"] != wantUpstream {
			t.Fatalf("template_vars_json = %q, want upstream_url=%q", raw, wantUpstream)
		}
		if wantRedirect != nil {
			if b, ok := got["redirect_http"].(bool); !ok || b != *wantRedirect {
				t.Fatalf("template_vars_json = %q, want redirect_http=%v", raw, *wantRedirect)
			}
		}
	}
	boolPtr := func(b bool) *bool { return &b }

	assertVars(t, created.TemplateVarsJSON, "https://create.example.org", boolPtr(true))

	// 2. PATCH with template_vars_json: "" and template_vars object -> preserves template_vars.
	patchRec := doReq(t, srv, http.MethodPatch, "/ops_tv/api/nginx-configs/"+created.ID, map[string]any{
		"template_vars_json": "",
		"template_vars": map[string]any{
			"upstream_url":  "https://updated.example.org",
			"redirect_http": false,
		},
	}, authHdr)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /nginx-configs/{id} = %d: %s", patchRec.Code, patchRec.Body.String())
	}
	var patched domain.NginxConfig
	_ = json.Unmarshal(patchRec.Body.Bytes(), &patched)
	assertVars(t, patched.TemplateVarsJSON, "https://updated.example.org", boolPtr(false))

	// Verify persisted via GET.
	getRec := doReq(t, srv, http.MethodGet, "/ops_tv/api/nginx-configs/"+created.ID, nil, authHdr)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /nginx-configs/{id} = %d: %s", getRec.Code, getRec.Body.String())
	}
	var fetched domain.NginxConfig
	_ = json.Unmarshal(getRec.Body.Bytes(), &fetched)
	assertVars(t, fetched.TemplateVarsJSON, "https://updated.example.org", boolPtr(false))

	// 3. PUT with whitespace template_vars_json and template_vars object -> preserves template_vars.
	putRec := doReq(t, srv, http.MethodPut, "/ops_tv/api/nginx-configs/"+created.ID, map[string]any{
		"template_vars_json": "   ",
		"template_vars": map[string]any{
			"upstream_url":  "https://put-updated.example.org",
			"redirect_http": true,
		},
	}, authHdr)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /nginx-configs/{id} = %d: %s", putRec.Code, putRec.Body.String())
	}
	var putCfg domain.NginxConfig
	_ = json.Unmarshal(putRec.Body.Bytes(), &putCfg)
	assertVars(t, putCfg.TemplateVarsJSON, "https://put-updated.example.org", boolPtr(true))

	// 4. PATCH with omitted template_vars_json and template_vars object -> updates.
	objOnlyRec := doReq(t, srv, http.MethodPatch, "/ops_tv/api/nginx-configs/"+created.ID, map[string]any{
		"template_vars": map[string]any{
			"upstream_url":  "https://obj-only.example.org",
			"redirect_http": false,
		},
	}, authHdr)
	if objOnlyRec.Code != http.StatusOK {
		t.Fatalf("PATCH template_vars only = %d: %s", objOnlyRec.Code, objOnlyRec.Body.String())
	}
	var objOnlyCfg domain.NginxConfig
	_ = json.Unmarshal(objOnlyRec.Body.Bytes(), &objOnlyCfg)
	assertVars(t, objOnlyCfg.TemplateVarsJSON, "https://obj-only.example.org", boolPtr(false))

	// 5. Non-empty template_vars_json takes precedence over template_vars.
	jsonWinsRec := doReq(t, srv, http.MethodPatch, "/ops_tv/api/nginx-configs/"+created.ID, map[string]any{
		"template_vars_json": `{"upstream_url":"https://json-wins.example.org"}`,
		"template_vars": map[string]any{
			"upstream_url": "https://ignored.example.org",
		},
	}, authHdr)
	if jsonWinsRec.Code != http.StatusOK {
		t.Fatalf("PATCH non-empty template_vars_json = %d: %s", jsonWinsRec.Code, jsonWinsRec.Body.String())
	}
	var jsonWinsCfg domain.NginxConfig
	_ = json.Unmarshal(jsonWinsRec.Body.Bytes(), &jsonWinsCfg)
	assertVars(t, jsonWinsCfg.TemplateVarsJSON, "https://json-wins.example.org", nil)

	// 6. PATCH omitting both template_vars_json and template_vars preserves existing vars.
	preserveRec := doReq(t, srv, http.MethodPatch, "/ops_tv/api/nginx-configs/"+created.ID, map[string]any{
		"enabled": false,
	}, authHdr)
	if preserveRec.Code != http.StatusOK {
		t.Fatalf("PATCH enabled=false = %d: %s", preserveRec.Code, preserveRec.Body.String())
	}
	var preservedCfg domain.NginxConfig
	_ = json.Unmarshal(preserveRec.Body.Bytes(), &preservedCfg)
	assertVars(t, preservedCfg.TemplateVarsJSON, "https://json-wins.example.org", nil)

	// 7. PATCH with explicit empty template_vars_json and no template_vars resets to "{}".
	resetRec := doReq(t, srv, http.MethodPatch, "/ops_tv/api/nginx-configs/"+created.ID, map[string]any{
		"template_vars_json": "",
	}, authHdr)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("PATCH empty template_vars_json = %d: %s", resetRec.Code, resetRec.Body.String())
	}
	var resetCfg domain.NginxConfig
	_ = json.Unmarshal(resetRec.Body.Bytes(), &resetCfg)
	if resetCfg.TemplateVarsJSON != "{}" {
		t.Fatalf("PATCH empty template_vars_json = %q, want \"{}\"", resetCfg.TemplateVarsJSON)
	}

	// 8. Re-populate then test PATCH {"template_vars_json": "", "template_vars": null} resets to "{}".
	repopRec := doReq(t, srv, http.MethodPatch, "/ops_tv/api/nginx-configs/"+created.ID, map[string]any{
		"template_vars": map[string]any{"upstream_url": "https://before-null.example.org"},
	}, authHdr)
	if repopRec.Code != http.StatusOK {
		t.Fatalf("PATCH repopulate = %d: %s", repopRec.Code, repopRec.Body.String())
	}
	resetWithNullRec := doReq(t, srv, http.MethodPatch, "/ops_tv/api/nginx-configs/"+created.ID, map[string]any{
		"template_vars_json": "",
		"template_vars":      nil,
	}, authHdr)
	if resetWithNullRec.Code != http.StatusOK {
		t.Fatalf("PATCH empty template_vars_json + null template_vars = %d: %s", resetWithNullRec.Code, resetWithNullRec.Body.String())
	}
	var resetNullCfg domain.NginxConfig
	_ = json.Unmarshal(resetWithNullRec.Body.Bytes(), &resetNullCfg)
	if resetNullCfg.TemplateVarsJSON != "{}" {
		t.Fatalf("PATCH empty + null = %q, want \"{}\"", resetNullCfg.TemplateVarsJSON)
	}

	// 9. Error cases -> 400 and persisted value unchanged.
	for _, tc := range []struct {
		name   string
		method string
		body   map[string]any
	}{
		{
			name:   "PATCH template_vars_json null string",
			method: http.MethodPatch,
			body:   map[string]any{"template_vars_json": "null"},
		},
		{
			name:   "PUT template_vars_json null string with template_vars",
			method: http.MethodPut,
			body: map[string]any{
				"template_vars_json": "null",
				"template_vars":      map[string]any{"upstream_url": "https://x.example.org"},
			},
		},
		{
			name:   "PATCH empty template_vars_json with array template_vars",
			method: http.MethodPatch,
			body: map[string]any{
				"template_vars_json": "",
				"template_vars":      []string{"bad"},
			},
		},
		{
			name:   "PUT non-object string template_vars",
			method: http.MethodPut,
			body:   map[string]any{"template_vars": "not-an-object"},
		},
	} {
		rec := doReq(t, srv, tc.method, "/ops_tv/api/nginx-configs/"+created.ID, tc.body, authHdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want 400: %s", tc.name, rec.Code, rec.Body.String())
		}
	}
}

func TestAPI_NginxSecurityPolicyAndLogSummary(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/ops_sec")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	machRec := doReq(t, srv, http.MethodPost, "/ops_sec/api/machines", map[string]any{
		"name":          "edge-sec-1",
		"edge_443_mode": "nginx_stream_sni",
	}, authHdr)
	if machRec.Code != http.StatusCreated {
		t.Fatalf("POST /machines = %d: %s", machRec.Code, machRec.Body.String())
	}
	var mach struct {
		ID           string `json:"id"`
		MachineToken string `json:"machine_token"`
	}
	_ = json.Unmarshal(machRec.Body.Bytes(), &mach)

	// 1. Preview and create nginx config with HTTPSecurityPolicy; invalid CIDR rejected with 400.
	badSecPreview := doReq(t, srv, http.MethodPost, "/ops_sec/api/nginx-configs/preview", map[string]any{
		"machine_id":   mach.ID,
		"kind":         "http_site",
		"name":         "sec-bad",
		"domains":      []string{"sec.example.com"},
		"listen_ports": []int{80},
		"template_id":  "http_decoy",
		"template_vars": map[string]any{
			"upstream_url": "https://example.org",
			"security": map[string]any{
				"ip_blacklist": []string{"1.2.3.4; include /etc/passwd"},
			},
		},
	}, authHdr)
	if badSecPreview.Code != http.StatusBadRequest {
		t.Fatalf("preview bad security = %d, want 400: %s", badSecPreview.Code, badSecPreview.Body.String())
	}

	goodSecCreate := doReq(t, srv, http.MethodPost, "/ops_sec/api/nginx-configs", map[string]any{
		"machine_id":   mach.ID,
		"kind":         "http_site",
		"name":         "sec-good",
		"domains":      []string{"sec.example.com"},
		"listen_ports": []int{80},
		"template_id":  "http_decoy",
		"template_vars": map[string]any{
			"upstream_url": "https://example.org",
			"security": map[string]any{
				"rate_limit_rps":        20,
				"rate_limit_burst":      40,
				"max_conns_per_ip":      10,
				"block_bad_bots":        true,
				"block_sensitive_paths": true,
				"ip_blacklist":          []string{"198.51.100.2"},
				"access_log_enabled":    true,
			},
		},
	}, authHdr)
	if goodSecCreate.Code != http.StatusCreated {
		t.Fatalf("create good security = %d, want 201: %s", goodSecCreate.Code, goodSecCreate.Body.String())
	}

	// 2. Auth, stealth, method, query param validation, missing/offline machine checks.
	if rec := doReq(t, srv, http.MethodGet, "/api/machines/"+mach.ID+"/nginx/logs/summary", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("stealth summary = %d, want 404", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodGet, "/ops_sec/api/machines/"+mach.ID+"/nginx/logs/summary", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth summary = %d, want 401", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodPost, "/ops_sec/api/machines/"+mach.ID+"/nginx/logs/summary", nil, authHdr); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST summary = %d, want 405", rec.Code)
	}
	for _, q := range []string{
		"window_minutes=0",
		"window_minutes=-5",
		"window_minutes=43201",
		"window_minutes=abc",
		"max_lines=0",
		"max_lines=-1",
		"max_lines=abc",
	} {
		if rec := doReq(t, srv, http.MethodGet, "/ops_sec/api/machines/"+mach.ID+"/nginx/logs/summary?"+q, nil, authHdr); rec.Code != http.StatusBadRequest {
			t.Fatalf("summary?%s = %d, want 400: %s", q, rec.Code, rec.Body.String())
		}
	}
	if rec := doReq(t, srv, http.MethodGet, "/ops_sec/api/machines/missing-machine/nginx/logs/summary", nil, authHdr); rec.Code != http.StatusNotFound {
		t.Fatalf("missing machine summary = %d, want 404", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodGet, "/ops_sec/api/machines/"+mach.ID+"/nginx/logs/summary", nil, authHdr); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("offline machine summary = %d, want 503: %s", rec.Code, rec.Body.String())
	}

	// 3. Connect mock WS agent and verify GET /nginx/logs/summary + POST /control nginx_log_summary + 502 + 504.
	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/agent/ws"
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("WS Dial: %v", err)
	}
	defer ws.Close()

	helloEnv, _ := protocol.NewEnvelope(protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   mach.MachineToken,
		AgentVersion:   "0.4.0",
		AppliedVersion: 1,
	})
	helloBytes, _ := protocol.EncodeEnvelope(helloEnv)
	if err := ws.WriteMessage(websocket.TextMessage, helloBytes); err != nil {
		t.Fatalf("WriteMessage auth.hello: %v", err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := ws.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage auth.welcome: %v", err)
	}

	type receivedCtrl struct {
		act protocol.ControlActionPayload
		err error
	}
	handleNextAction := func(respond func(act protocol.ControlActionPayload) protocol.ControlAckPayload) <-chan receivedCtrl {
		ch := make(chan receivedCtrl, 1)
		go func() {
			_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
			for {
				_, raw, err := ws.ReadMessage()
				if err != nil {
					ch <- receivedCtrl{err: err}
					return
				}
				env, err := protocol.DecodeEnvelope(raw)
				if err != nil {
					ch <- receivedCtrl{err: err}
					return
				}
				if env.Type != protocol.TypeControlAction {
					continue
				}
				act, err := protocol.DecodePayload[protocol.ControlActionPayload](env)
				if err != nil {
					ch <- receivedCtrl{err: err}
					return
				}
				ack := respond(act)
				ackEnv, _ := protocol.NewEnvelope(protocol.TypeControlAck, mach.ID, ack)
				ackBytes, _ := protocol.EncodeEnvelope(ackEnv)
				if werr := ws.WriteMessage(websocket.TextMessage, ackBytes); werr != nil {
					ch <- receivedCtrl{err: werr}
					return
				}
				ch <- receivedCtrl{act: act}
				return
			}
		}()
		return ch
	}

	sampleSummary := map[string]any{
		"window_minutes":    30,
		"total_requests":    42,
		"blocked_count":     7,
		"status_counts":     map[string]int{"2xx": 35, "4xx": 7},
		"top_ips":           []map[string]any{{"value": "198.51.100.2", "count": 7, "blocked_count": 7}},
		"top_paths":         []map[string]any{{"value": "/.env", "count": 7, "blocked_count": 7}},
		"top_user_agents":   []any{},
		"recent_suspicious": []any{},
		"files_scanned":     []string{"/var/log/edgelink/nginx/sec-good.access.log"},
	}
	sampleBytes, _ := json.Marshal(sampleSummary)

	// 3a. GET /nginx/logs/summary with max_lines=20000 (must cap to 10000) returns ack.Data directly.
	ch := handleNextAction(func(act protocol.ControlActionPayload) protocol.ControlAckPayload {
		return protocol.ControlAckPayload{
			RequestID: act.RequestID,
			Action:    act.Action,
			Success:   true,
			Message:   "ok",
			Data:      sampleBytes,
		}
	})
	rec := doReq(t, srv, http.MethodGet, "/ops_sec/api/machines/"+mach.ID+"/nginx/logs/summary?window_minutes=30&max_lines=20000", nil, authHdr)
	res := <-ch
	if res.err != nil {
		t.Fatalf("mock WS agent error: %v", res.err)
	}
	if res.act.Action != "nginx_log_summary" || res.act.Params["window_minutes"] != "30" || res.act.Params["max_lines"] != "10000" {
		t.Fatalf("unexpected forwarded control action: %+v", res.act)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /nginx/logs/summary = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var gotSummary map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &gotSummary); err != nil {
		t.Fatalf("unmarshal summary response: %v", err)
	}
	if gotSummary["total_requests"] != float64(42) || gotSummary["blocked_count"] != float64(7) {
		t.Fatalf("unexpected summary body: %s", rec.Body.String())
	}

	// 3b. POST /machines/{id}/control with action: "nginx_log_summary" is allowlisted -> 200 ControlAckPayload.
	chCtrl := handleNextAction(func(act protocol.ControlActionPayload) protocol.ControlAckPayload {
		return protocol.ControlAckPayload{
			RequestID: act.RequestID,
			Action:    act.Action,
			Success:   true,
			Message:   "ok",
			Data:      sampleBytes,
		}
	})
	ctrlRec := doReq(t, srv, http.MethodPost, "/ops_sec/api/machines/"+mach.ID+"/control", map[string]any{
		"action": "nginx_log_summary",
		"params": map[string]string{"window_minutes": "60", "max_lines": "5000"},
	}, authHdr)
	if res := <-chCtrl; res.err != nil {
		t.Fatalf("mock WS control error: %v", res.err)
	}
	if ctrlRec.Code != http.StatusOK {
		t.Fatalf("POST /control nginx_log_summary = %d, want 200: %s", ctrlRec.Code, ctrlRec.Body.String())
	}

	// 3c. Negative ack -> 502 Bad Gateway.
	chBad := handleNextAction(func(act protocol.ControlActionPayload) protocol.ControlAckPayload {
		return protocol.ControlAckPayload{
			RequestID: act.RequestID,
			Action:    act.Action,
			Success:   false,
			Message:   "invalid log_dir: traversal not allowed",
		}
	})
	badAckRec := doReq(t, srv, http.MethodGet, "/ops_sec/api/machines/"+mach.ID+"/nginx/logs/summary", nil, authHdr)
	if res := <-chBad; res.err != nil {
		t.Fatalf("mock WS error: %v", res.err)
	}
	if badAckRec.Code != http.StatusBadGateway {
		t.Fatalf("negative ack summary = %d, want 502: %s", badAckRec.Code, badAckRec.Body.String())
	}

	// 3c-2. Non-object JSON ack.Data (e.g. null or array) -> 502 Bad Gateway.
	for _, rawNonObj := range []string{`null`, `[]`} {
		chNonObj := handleNextAction(func(act protocol.ControlActionPayload) protocol.ControlAckPayload {
			return protocol.ControlAckPayload{
				RequestID: act.RequestID,
				Action:    act.Action,
				Success:   true,
				Message:   "ok",
				Data:      json.RawMessage(rawNonObj),
			}
		})
		nonObjRec := doReq(t, srv, http.MethodGet, "/ops_sec/api/machines/"+mach.ID+"/nginx/logs/summary", nil, authHdr)
		if res := <-chNonObj; res.err != nil {
			t.Fatalf("mock WS error (%s): %v", rawNonObj, res.err)
		}
		if nonObjRec.Code != http.StatusBadGateway {
			t.Fatalf("non-object ack.Data (%s) = %d, want 502: %s", rawNonObj, nonObjRec.Code, nonObjRec.Body.String())
		}
	}

	// 3d. Timeout -> 504 Gateway Timeout.
	origTimeout := controlActionTimeout
	controlActionTimeout = 50 * time.Millisecond
	t.Cleanup(func() { controlActionTimeout = origTimeout })
	timeoutRec := doReq(t, srv, http.MethodGet, "/ops_sec/api/machines/"+mach.ID+"/nginx/logs/summary", nil, authHdr)
	if timeoutRec.Code != http.StatusGatewayTimeout {
		t.Fatalf("summary timeout = %d, want 504: %s", timeoutRec.Code, timeoutRec.Body.String())
	}
}
