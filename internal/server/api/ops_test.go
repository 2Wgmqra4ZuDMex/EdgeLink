package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
)

func toWSURL(httpURL, path string) string {
	return "ws" + strings.TrimPrefix(httpURL, "http") + path
}

func connectTestAgentWS(t *testing.T, tsURL, machineID, machineToken string) *websocket.Conn {
	t.Helper()
	return connectTestAgentVersion(t, tsURL, machineID, machineToken, "0.3.0-test")
}

func connectTestAgentVersion(t *testing.T, tsURL, machineID, machineToken, version string) *websocket.Conn {
	t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial(toWSURL(tsURL, "/agent/ws"), http.Header{
		"X-Machine-Token": []string{machineToken},
	})
	if err != nil {
		t.Fatalf("dial /agent/ws: %v", err)
	}
	t.Cleanup(func() {
		_ = ws.Close()
	})

	env, err := protocol.NewEnvelope(protocol.TypeAuthHello, machineID, protocol.AuthHelloPayload{
		MachineToken: machineToken,
		AgentVersion: version,
		Hostname:     "api-ops-edge",
		OS:           "linux",
		Arch:         "amd64",
	})
	if err != nil {
		t.Fatalf("NewEnvelope(auth.hello): %v", err)
	}
	raw, _ := protocol.EncodeEnvelope(env)
	if err := ws.WriteMessage(websocket.TextMessage, raw); err != nil {
		t.Fatalf("write auth.hello: %v", err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, msg, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("read auth.welcome: %v", err)
	}
	welcomeEnv, err := protocol.DecodeEnvelope(msg)
	if err != nil || welcomeEnv.Type != protocol.TypeAuthWelcome {
		t.Fatalf("expected auth.welcome, got env=%v err=%v", welcomeEnv, err)
	}
	return ws
}

func readOpsOpenEnvelope(t *testing.T, ws *websocket.Conn) protocol.OpsSessionOpenPayload {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_ = ws.SetReadDeadline(deadline)
		_, raw, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("read control envelope: %v", err)
		}
		env, err := protocol.DecodeEnvelope(raw)
		if err != nil {
			t.Fatalf("DecodeEnvelope: %v", err)
		}
		if env.Type == protocol.TypeOpsSessionOpen {
			p, err := protocol.DecodePayload[protocol.OpsSessionOpenPayload](env)
			if err != nil {
				t.Fatalf("DecodePayload(ops.session_open): %v", err)
			}
			return p
		}
	}
	t.Fatal("timed out waiting for ops.session_open")
	return protocol.OpsSessionOpenPayload{}
}

func TestAPI_OpsSessionsAndAudit(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/el-ops")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// 1. Stealth 404 & strict auth preservation on unrelated endpoints.
	if rec := doReq(t, srv, http.MethodGet, "/api/machines/m1/ops/sessions", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("stealth /api/machines/m1/ops/sessions = %d, want 404", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodGet, "/agent/ops/", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("stealth /agent/ops/ = %d, want 404", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodPost, "/agent/ops/sess-1", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("stealth POST /agent/ops/sess-1 = %d, want 404", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodGet, "/el-ops/api/machines?token="+token, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("query token on /machines = %d, want 401", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodGet, "/el-ops/api/ops/sessions/missing/ws", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /ops/sessions/missing/ws = %d, want 401", rec.Code)
	}

	// 2. Create two machines (mDisabled and mEnabled).
	mDisRec := doReq(t, srv, http.MethodPost, "/el-ops/api/machines", map[string]any{
		"name":            "edge-disabled",
		"region":          "US",
		"ops_ssh_enabled": false,
	}, authHdr)
	if mDisRec.Code != http.StatusCreated {
		t.Fatalf("create mDisabled = %d: %s", mDisRec.Code, mDisRec.Body.String())
	}
	var mDis struct {
		ID           string `json:"id"`
		MachineToken string `json:"machine_token"`
	}
	_ = json.Unmarshal(mDisRec.Body.Bytes(), &mDis)

	mEnRec := doReq(t, srv, http.MethodPost, "/el-ops/api/machines", map[string]any{
		"name":            "edge-enabled",
		"region":          "CN",
		"network_mode":    "nat_reverse",
		"ops_ssh_enabled": true,
	}, authHdr)
	if mEnRec.Code != http.StatusCreated {
		t.Fatalf("create mEnabled = %d: %s", mEnRec.Code, mEnRec.Body.String())
	}
	var mEn struct {
		ID           string `json:"id"`
		MachineToken string `json:"machine_token"`
	}
	_ = json.Unmarshal(mEnRec.Body.Bytes(), &mEn)

	// Confirm dns/preview still routes properly on routeMachines.
	dnsPrevRec := doReq(t, srv, http.MethodPost, "/el-ops/api/machines/"+mEn.ID+"/dns/preview", map[string]any{
		"dns_mode": "unbound_local",
	}, authHdr)
	if dnsPrevRec.Code != http.StatusOK {
		t.Fatalf("POST /dns/preview = %d: %s", dnsPrevRec.Code, dnsPrevRec.Body.String())
	}

	// 3. Offline machine -> 503 Service Unavailable.
	offlineRec := doReq(t, srv, http.MethodPost, "/el-ops/api/machines/"+mEn.ID+"/ops/sessions", map[string]any{
		"mode": "web_pty",
	}, authHdr)
	if offlineRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST offline ops/sessions = %d, want 503: %s", offlineRec.Code, offlineRec.Body.String())
	}

	// Start real httptest server for live WS handshake tests.
	ts := httptest.NewServer(srv)
	defer ts.Close()

	_ = connectTestAgentWS(t, ts.URL, mDis.ID, mDis.MachineToken)
	agentCtrlWS := connectTestAgentWS(t, ts.URL, mEn.ID, mEn.MachineToken)

	// 4. Error status mappings: 403 disabled, 400 explicit bad TTL, 400 bad target_addr.
	forbRec := doReq(t, srv, http.MethodPost, "/el-ops/api/machines/"+mDis.ID+"/ops/sessions", map[string]any{
		"mode":    "web_pty",
		"ttl_sec": 300,
	}, authHdr)
	if forbRec.Code != http.StatusForbidden {
		t.Fatalf("disabled machine ops = %d, want 403: %s", forbRec.Code, forbRec.Body.String())
	}

	badTTLRec := doReq(t, srv, http.MethodPost, "/el-ops/api/machines/"+mEn.ID+"/ops/sessions", map[string]any{
		"mode":    "web_pty",
		"ttl_sec": 10,
	}, authHdr)
	if badTTLRec.Code != http.StatusBadRequest {
		t.Fatalf("explicit ttl_sec=10 = %d, want 400: %s", badTTLRec.Code, badTTLRec.Body.String())
	}

	badTargetRec := doReq(t, srv, http.MethodPost, "/el-ops/api/machines/"+mEn.ID+"/ops/sessions", map[string]any{
		"mode":        "reverse_ssh_tcp",
		"target_addr": "192.168.1.1:22",
	}, authHdr)
	if badTargetRec.Code != http.StatusBadRequest {
		t.Fatalf("bad target_addr = %d, want 400: %s", badTargetRec.Code, badTargetRec.Body.String())
	}

	// 5. Open reverse_ssh_tcp session with omitted ttl_sec (defaults to 600) and bind_local_tcp=true.
	openRec := doReq(t, srv, http.MethodPost, "/el-ops/api/machines/"+mEn.ID+"/ops/sessions", map[string]any{
		"mode":           "reverse_ssh_tcp",
		"bind_local_tcp": true,
	}, authHdr)
	if openRec.Code != http.StatusCreated {
		t.Fatalf("POST /ops/sessions = %d, want 201: %s", openRec.Code, openRec.Body.String())
	}
	var sshResp struct {
		SessionID    string `json:"session_id"`
		MachineID    string `json:"machine_id"`
		Mode         string `json:"mode"`
		TargetAddr   string `json:"target_addr"`
		TTLSec       int    `json:"ttl_sec"`
		WSURL        string `json:"ws_url"`
		TCPWSURL     string `json:"tcp_ws_url"`
		Ticket       string `json:"ticket"`
		LocalTCPAddr string `json:"local_tcp_addr"`
	}
	_ = json.Unmarshal(openRec.Body.Bytes(), &sshResp)
	if sshResp.SessionID == "" || sshResp.TTLSec != 600 || sshResp.TargetAddr != "127.0.0.1:22" ||
		sshResp.Ticket == "" || !strings.HasPrefix(sshResp.LocalTCPAddr, "127.0.0.1:") ||
		!strings.HasPrefix(sshResp.TCPWSURL, "/el-ops/api/ops/sessions/") {
		t.Fatalf("unexpected open ops response: %+v", sshResp)
	}
	sshOpenPayload := readOpsOpenEnvelope(t, agentCtrlWS)

	// Open second session (web_pty) to verify ticket isolation & ?token=<admin_jwt>.
	ptyRec := doReq(t, srv, http.MethodPost, "/el-ops/api/machines/"+mEn.ID+"/ops/sessions", map[string]any{
		"mode":    "web_pty",
		"ttl_sec": 180,
	}, authHdr)
	if ptyRec.Code != http.StatusCreated {
		t.Fatalf("POST /ops/sessions (web_pty) = %d: %s", ptyRec.Code, ptyRec.Body.String())
	}
	var ptyResp struct {
		SessionID string `json:"session_id"`
		WSURL     string `json:"ws_url"`
		Ticket    string `json:"ticket"`
	}
	_ = json.Unmarshal(ptyRec.Body.Bytes(), &ptyResp)
	ptyOpenPayload := readOpsOpenEnvelope(t, agentCtrlWS)

	// List active sessions -> must omit tickets.
	listRec := doReq(t, srv, http.MethodGet, "/el-ops/api/machines/"+mEn.ID+"/ops/sessions", nil, authHdr)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /ops/sessions = %d: %s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), sshResp.Ticket) || strings.Contains(listRec.Body.String(), ptyResp.Ticket) {
		t.Fatalf("GET /ops/sessions leaked session ticket: %s", listRec.Body.String())
	}

	// Cross-session ticket rejection (ptyResp.Ticket against sshResp.SessionID -> 401).
	_, crossResp, crossErr := websocket.DefaultDialer.Dial(toWSURL(ts.URL, sshResp.TCPWSURL+"?ticket="+ptyResp.Ticket), nil)
	if crossErr == nil || crossResp == nil || crossResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-session ticket dial = (%v, %v), want 401", crossErr, crossResp)
	}

	// Connect Agent Ops WS & Admin TCP-WS via one-time ticket query param.
	agentSSHWS, _, err := websocket.DefaultDialer.Dial(toWSURL(ts.URL, "/agent/ops/"+sshResp.SessionID), http.Header{
		"X-Machine-Token":     []string{mEn.MachineToken},
		"X-Ops-Session-Token": []string{sshOpenPayload.SessionToken},
	})
	if err != nil {
		t.Fatalf("dial /agent/ops ssh: %v", err)
	}
	defer agentSSHWS.Close()

	adminTCPWS, _, err := websocket.DefaultDialer.Dial(toWSURL(ts.URL, sshResp.TCPWSURL+"?ticket="+sshResp.Ticket), nil)
	if err != nil {
		t.Fatalf("dial /tcp-ws with ticket: %v", err)
	}
	defer adminTCPWS.Close()

	if err := adminTCPWS.WriteMessage(websocket.BinaryMessage, []byte("ping-ssh")); err != nil {
		t.Fatalf("adminTCPWS write: %v", err)
	}
	_ = agentSSHWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, gotPing, err := agentSSHWS.ReadMessage()
	if err != nil || string(gotPing) != "ping-ssh" {
		t.Fatalf("agentSSHWS read = (%q, %v), want ping-ssh", string(gotPing), err)
	}

	// Connect Web PTY WS using ?token=<admin_jwt>.
	agentPTYWS, _, err := websocket.DefaultDialer.Dial(toWSURL(ts.URL, "/agent/ops/"+ptyResp.SessionID), http.Header{
		"X-Machine-Token":     []string{mEn.MachineToken},
		"X-Ops-Session-Token": []string{ptyOpenPayload.SessionToken},
	})
	if err != nil {
		t.Fatalf("dial /agent/ops pty: %v", err)
	}
	defer agentPTYWS.Close()

	adminPTYWS, _, err := websocket.DefaultDialer.Dial(toWSURL(ts.URL, ptyResp.WSURL+"?token="+token), nil)
	if err != nil {
		t.Fatalf("dial /ws with ?token=jwt: %v", err)
	}
	defer adminPTYWS.Close()

	if err := agentPTYWS.WriteMessage(websocket.BinaryMessage, []byte("pty-out")); err != nil {
		t.Fatalf("agentPTYWS write: %v", err)
	}
	_ = adminPTYWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, gotPtyOut, err := adminPTYWS.ReadMessage()
	if err != nil || string(gotPtyOut) != "pty-out" {
		t.Fatalf("adminPTYWS read = (%q, %v), want pty-out", string(gotPtyOut), err)
	}

	// 6. Cross-machine DELETE -> 404; valid DELETE -> 200.
	crossDelRec := doReq(t, srv, http.MethodDelete, "/el-ops/api/machines/"+mDis.ID+"/ops/sessions/"+sshResp.SessionID, nil, authHdr)
	if crossDelRec.Code != http.StatusNotFound {
		t.Fatalf("cross-machine DELETE = %d, want 404: %s", crossDelRec.Code, crossDelRec.Body.String())
	}

	delRec := doReq(t, srv, http.MethodDelete, "/el-ops/api/machines/"+mEn.ID+"/ops/sessions/"+sshResp.SessionID, nil, authHdr)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /ops/sessions/{id} = %d, want 200: %s", delRec.Code, delRec.Body.String())
	}
	delPTYRec := doReq(t, srv, http.MethodDelete, "/el-ops/api/machines/"+mEn.ID+"/ops/sessions/"+ptyResp.SessionID, nil, authHdr)
	if delPTYRec.Code != http.StatusOK {
		t.Fatalf("DELETE pty session = %d, want 200: %s", delPTYRec.Code, delPTYRec.Body.String())
	}

	// 7. Audit endpoint validation & contents.
	badAuditRec := doReq(t, srv, http.MethodGet, "/el-ops/api/machines/"+mEn.ID+"/ops/audit?limit=0", nil, authHdr)
	if badAuditRec.Code != http.StatusBadRequest {
		t.Fatalf("GET /ops/audit?limit=0 = %d, want 400", badAuditRec.Code)
	}

	auditRec := doReq(t, srv, http.MethodGet, "/el-ops/api/machines/"+mEn.ID+"/ops/audit?limit=10", nil, authHdr)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("GET /ops/audit = %d: %s", auditRec.Code, auditRec.Body.String())
	}
	var audits []domain.OpsAuditLog
	_ = json.Unmarshal(auditRec.Body.Bytes(), &audits)
	if len(audits) != 2 {
		t.Fatalf("len(audits) = %d, want 2", len(audits))
	}
	for _, a := range audits {
		if a.Status != "closed" || a.ClosedAt == nil {
			t.Fatalf("expected closed audit entry, got %+v", a)
		}
		if a.SessionID == sshResp.SessionID && a.BytesTX != int64(len("ping-ssh")) {
			t.Fatalf("ssh audit bytes_tx = %d, want %d", a.BytesTX, len("ping-ssh"))
		}
		if a.SessionID == ptyResp.SessionID && a.BytesRX != int64(len("pty-out")) {
			t.Fatalf("pty audit bytes_rx = %d, want %d", a.BytesRX, len("pty-out"))
		}
	}
}
