package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/compiler"
)

type opsTestHarness struct {
	dialer *websocket.Dialer
}

func startInMemoryOpsServer(t *testing.T, hub *Hub, wrapConn ...func(net.Conn) net.Conn) *opsTestHarness {
	t.Helper()
	ln := newPipeListener()
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/ws", hub.HandleWS)
	mux.HandleFunc("/agent/ops/", func(w http.ResponseWriter, r *http.Request) {
		sessionID := strings.TrimPrefix(r.URL.Path, "/agent/ops/")
		hub.HandleAgentOpsWS(w, r, sessionID)
	})
	mux.HandleFunc("/admin/ops/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/admin/ops/")
		parts := strings.Split(rest, "/")
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		hub.HandleAdminOpsWS(w, r, parts[0], parts[1])
	})

	srv := &http.Server{Handler: mux}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			// Ignore expected shutdown errors.
		}
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	dialer := &websocket.Dialer{
		NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			clientConn, serverConn := net.Pipe()
			for _, wrap := range wrapConn {
				serverConn = wrap(serverConn)
			}
			select {
			case ln.ch <- serverConn:
				return clientConn, nil
			case <-ln.closed:
				_ = clientConn.Close()
				_ = serverConn.Close()
				return nil, io.EOF
			case <-ctx.Done():
				_ = clientConn.Close()
				_ = serverConn.Close()
				return nil, ctx.Err()
			}
		},
	}
	return &opsTestHarness{dialer: dialer}
}

type opsOutputWriteBarrier struct {
	net.Conn
	output    []byte
	delivered chan<- struct{}
	resume    <-chan struct{}
}

func (c opsOutputWriteBarrier) Write(data []byte) (int, error) {
	n, err := c.Conn.Write(data)
	if err == nil && bytes.Contains(data[:n], c.output) {
		close(c.delivered)
		<-c.resume
	}
	return n, err
}

type opsAuditCloseRecorder struct {
	domain.Store
	finalized chan error
}

func (s opsAuditCloseRecorder) CloseOpsAuditLog(ctx context.Context, sessionID, status, reason string, bytesTX, bytesRX int64, closedAt time.Time) error {
	err := s.Store.CloseOpsAuditLog(ctx, sessionID, status, reason, bytesTX, bytesRX, closedAt)
	s.finalized <- err
	return err
}

func TestOpsBroker_FinalAuditIncludesWebPTYOutputDeliveredDuringClose(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	machineToken := "ops-test-machine"
	m := &domain.Machine{Name: "ops-audit-edge", OpsSSHEnabled: true, TokenHash: crypto.HashToken(machineToken)}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatal(err)
	}
	finalized := make(chan error, 1)
	hub := NewHub(opsAuditCloseRecorder{Store: st, finalized: finalized}, compiler.NewCompiler())
	defer hub.Close()

	output := []byte("last output before closing the terminal")
	delivered := make(chan struct{})
	resume := make(chan struct{})
	resumeWrite := sync.OnceFunc(func() { close(resume) })
	defer resumeWrite()
	srv := startInMemoryOpsServer(t, hub, func(conn net.Conn) net.Conn {
		return opsOutputWriteBarrier{Conn: conn, output: output, delivered: delivered, resume: resume}
	})
	ctrl := connectMockAgent(t, srv, m.ID, machineToken)
	pty, err := hub.OpenOpsSession(ctx, OpsOpenRequest{MachineID: m.ID, Mode: domain.OpsSessionModeWebPTY, TTLSec: 120})
	if err != nil {
		t.Fatal(err)
	}
	open, err := protocol.DecodePayload[protocol.OpsSessionOpenPayload](waitForControlEnvelope(t, ctrl, protocol.TypeOpsSessionOpen, 2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	agent, _, err := srv.dialer.Dial("ws://in-memory/agent/ops/"+pty.SessionID, http.Header{
		"X-Machine-Token":     []string{machineToken},
		"X-Ops-Session-Token": []string{open.SessionToken},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	admin, _, err := srv.dialer.Dial("ws://in-memory/admin/ops/"+pty.SessionID+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if err := agent.WriteMessage(websocket.BinaryMessage, output); err != nil {
		t.Fatal(err)
	}
	_ = admin.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, got, err := admin.ReadMessage(); err != nil || !bytes.Equal(got, output) {
		t.Fatalf("terminal output = %q, %v", got, err)
	}
	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		t.Fatal("did not reach the write barrier")
	}

	if err := admin.Close(); err != nil {
		t.Fatal(err)
	}
	_ = agent.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := agent.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("agent did not receive the browser-triggered close frame: %v", err)
	}
	select {
	case err := <-finalized:
		if err != nil {
			t.Fatal(err)
		}
		log, err := st.GetOpsAuditLogBySessionID(ctx, pty.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		t.Fatalf("audit finalized before delivered output could be counted: bytes_rx=%d, want %d", log.BytesRX, len(output))
	case <-time.After(time.Second):
	}
	resumeWrite()
	select {
	case err := <-finalized:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("audit did not finalize after the pending write finished")
	}
	log, err := st.GetOpsAuditLogBySessionID(ctx, pty.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if log.Status != "closed" || log.CloseReason != "admin_disconnected" || log.BytesRX != int64(len(output)) {
		t.Fatalf("audit status=%s reason=%s bytes_rx=%d, want closed by admin disconnect and %d bytes", log.Status, log.CloseReason, log.BytesRX, len(output))
	}
}

func connectMockAgent(t *testing.T, h *opsTestHarness, machineID, machineToken string) *websocket.Conn {
	t.Helper()
	ws, _, err := h.dialer.Dial("ws://in-memory/agent/ws", http.Header{
		"X-Machine-Token": []string{machineToken},
	})
	if err != nil {
		t.Fatalf("dial /agent/ws: %v", err)
	}
	t.Cleanup(func() {
		_ = ws.Close()
	})

	sendEnvelope(t, ws, protocol.TypeAuthHello, machineID, protocol.AuthHelloPayload{
		MachineToken:   machineToken,
		AgentVersion:   "0.3.0-test",
		Hostname:       "edge-ops-test",
		OS:             "linux",
		Arch:           "amd64",
		AppliedVersion: 0,
	})
	env, err := readEnvelopeTimeout(t, ws, 2*time.Second)
	if err != nil {
		t.Fatalf("read auth.welcome: %v", err)
	}
	if env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("expected auth.welcome, got %s", env.Type)
	}
	return ws
}

func waitForControlEnvelope(t *testing.T, ws *websocket.Conn, wantType string, timeout time.Duration) *protocol.Envelope {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		env, err := readEnvelopeTimeout(t, ws, rem)
		if err != nil {
			t.Fatalf("read envelope waiting for %s: %v", wantType, err)
		}
		if env.Type == wantType {
			return env
		}
	}
	t.Fatalf("timed out waiting for envelope %s", wantType)
	return nil
}

func TestOpsBroker_GatesAllowlistAndTTLExpiry(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	disabledTok := "machine-ops-disabled-tok"
	mDisabled := &domain.Machine{
		Name:          "edge-ops-disabled",
		Region:        "US",
		OpsSSHEnabled: false,
		TokenHash:     crypto.HashToken(disabledTok),
	}
	if err := st.CreateMachine(ctx, mDisabled); err != nil {
		t.Fatalf("CreateMachine(disabled): %v", err)
	}

	enabledTok := "machine-ops-enabled-tok"
	mEnabled := &domain.Machine{
		Name:          "edge-ops-enabled",
		Region:        "US",
		OpsSSHEnabled: true,
		TokenHash:     crypto.HashToken(enabledTok),
	}
	if err := st.CreateMachine(ctx, mEnabled); err != nil {
		t.Fatalf("CreateMachine(enabled): %v", err)
	}

	// Standard Hub for gate, allowlist, and TTL bounds checks.
	hub := NewHub(st, compiler.NewCompiler(), WithAuthTimeout(2*time.Second))
	defer hub.Close()
	srv := startInMemoryOpsServer(t, hub)

	_ = connectMockAgent(t, srv, mDisabled.ID, disabledTok)
	agentCtrlWS := connectMockAgent(t, srv, mEnabled.ID, enabledTok)

	// 1. OpsSSHEnabled == false -> ErrForbidden.
	_, err := hub.OpenOpsSession(ctx, OpsOpenRequest{
		MachineID:  mDisabled.ID,
		OperatorID: "admin",
		Mode:       domain.OpsSessionModeReverseSSHTCP,
		TTLSec:     300,
	})
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("OpenOpsSession on disabled machine = %v, want ErrForbidden", err)
	}

	// 2. reverse_ssh_tcp allowlist: reject non-loopback or non-22 ports.
	for _, badTarget := range []string{"192.168.1.1:22", "127.0.0.1:80", "localhost:22", "127.0.0.1:2222"} {
		_, err = hub.OpenOpsSession(ctx, OpsOpenRequest{
			MachineID:  mEnabled.ID,
			OperatorID: "admin",
			Mode:       domain.OpsSessionModeReverseSSHTCP,
			TargetAddr: badTarget,
			TTLSec:     300,
		})
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("OpenOpsSession target=%q err=%v, want ErrInvalidInput", badTarget, err)
		}
	}

	// 3. TTL validation bounds [60, 3600].
	for _, badTTL := range []int{0, -10, 59, 3601} {
		_, err = hub.OpenOpsSession(ctx, OpsOpenRequest{
			MachineID:  mEnabled.ID,
			OperatorID: "admin",
			Mode:       domain.OpsSessionModeWebPTY,
			TTLSec:     badTTL,
		})
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("OpenOpsSession ttl=%d err=%v, want ErrInvalidInput", badTTL, err)
		}
	}

	// 4. Bidirectional Web PTY WS relay, byte counting, token gate, and clean CloseOpsSession.
	ptySess, err := hub.OpenOpsSession(ctx, OpsOpenRequest{
		MachineID:  mEnabled.ID,
		OperatorID: "admin-1",
		Mode:       domain.OpsSessionModeWebPTY,
		TTLSec:     120,
	})
	if err != nil {
		t.Fatalf("OpenOpsSession(web_pty): %v", err)
	}
	if ptySess.TargetAddr != "pty" || ptySess.Ticket == "" {
		t.Fatalf("unexpected web_pty session info: %+v", ptySess)
	}

	openEnv := waitForControlEnvelope(t, agentCtrlWS, protocol.TypeOpsSessionOpen, 2*time.Second)
	openPayload, err := protocol.DecodePayload[protocol.OpsSessionOpenPayload](openEnv)
	if err != nil {
		t.Fatalf("decode ops.session_open: %v", err)
	}
	if openPayload.SessionID != ptySess.SessionID || openPayload.SessionToken == "" || openPayload.Mode != "web_pty" {
		t.Fatalf("unexpected ops.session_open payload: %+v", openPayload)
	}

	// Reject invalid agent session token with 401.
	_, badResp, badErr := srv.dialer.Dial("ws://in-memory/agent/ops/"+ptySess.SessionID, http.Header{
		"X-Machine-Token":     []string{enabledTok},
		"X-Ops-Session-Token": []string{"wrong-session-token"},
	})
	if badErr == nil {
		t.Fatal("expected dial with invalid session token to fail")
	}
	if badResp == nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid session token status = %v, want 401", badResp)
	}

	// Reject invalid machine token with 401.
	_, badMachResp, badMachErr := srv.dialer.Dial("ws://in-memory/agent/ops/"+ptySess.SessionID, http.Header{
		"X-Machine-Token":     []string{disabledTok},
		"X-Ops-Session-Token": []string{openPayload.SessionToken},
	})
	if badMachErr == nil {
		t.Fatal("expected dial with wrong machine token to fail")
	}
	if badMachResp == nil || badMachResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong machine token status = %v, want 401", badMachResp)
	}

	// Reject mismatched admin WS kind (tcp-ws for web_pty) -> 400.
	_, badKindResp, badKindErr := srv.dialer.Dial("ws://in-memory/admin/ops/"+ptySess.SessionID+"/tcp-ws", nil)
	if badKindErr == nil {
		t.Fatal("expected mismatched admin kind to fail")
	}
	if badKindResp == nil || badKindResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("mismatched kind status = %v, want 400", badKindResp)
	}

	// Connect valid Agent Ops WS and valid Admin Ops WS.
	agentOpsWS, _, err := srv.dialer.Dial("ws://in-memory/agent/ops/"+ptySess.SessionID, http.Header{
		"X-Machine-Token":     []string{enabledTok},
		"X-Ops-Session-Token": []string{openPayload.SessionToken},
	})
	if err != nil {
		t.Fatalf("dial valid /agent/ops: %v", err)
	}
	defer agentOpsWS.Close()

	adminOpsWS, _, err := srv.dialer.Dial("ws://in-memory/admin/ops/"+ptySess.SessionID+"/ws", nil)
	if err != nil {
		t.Fatalf("dial valid /admin/ops/ws: %v", err)
	}
	defer adminOpsWS.Close()

	// Send resize TextMessage + stdin BinaryMessage Admin -> Agent.
	resizeMsg := `{"type":"resize","cols":120,"rows":40}`
	if err := adminOpsWS.WriteMessage(websocket.TextMessage, []byte(resizeMsg)); err != nil {
		t.Fatalf("admin write resize: %v", err)
	}
	mt, gotResize, err := agentOpsWS.ReadMessage()
	if err != nil || mt != websocket.TextMessage || string(gotResize) != resizeMsg {
		t.Fatalf("agent read resize = (%d, %q, %v), want (%d, %q)", mt, string(gotResize), err, websocket.TextMessage, resizeMsg)
	}

	stdinData := []byte("uname -a\n")
	if err := adminOpsWS.WriteMessage(websocket.BinaryMessage, stdinData); err != nil {
		t.Fatalf("admin write stdin: %v", err)
	}
	mt, gotStdin, err := agentOpsWS.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || string(gotStdin) != string(stdinData) {
		t.Fatalf("agent read stdin = (%d, %q, %v), want binary %q", mt, string(gotStdin), err, string(stdinData))
	}

	// Send stdout BinaryMessage Agent -> Admin.
	stdoutData := []byte("Linux edge-node 6.1.0\n")
	if err := agentOpsWS.WriteMessage(websocket.BinaryMessage, stdoutData); err != nil {
		t.Fatalf("agent write stdout: %v", err)
	}
	mt, gotStdout, err := adminOpsWS.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || string(gotStdout) != string(stdoutData) {
		t.Fatalf("admin read stdout = (%d, %q, %v), want binary %q", mt, string(gotStdout), err, string(stdoutData))
	}

	active := hub.ListActiveOpsSessions(mEnabled.ID)
	if len(active) != 1 || active[0].SessionID != ptySess.SessionID {
		t.Fatalf("ListActiveOpsSessions = %+v, want [%s]", active, ptySess.SessionID)
	}

	if err := hub.CloseOpsSession(ctx, ptySess.SessionID, "test_done"); err != nil {
		t.Fatalf("CloseOpsSession: %v", err)
	}
	closeEnv := waitForControlEnvelope(t, agentCtrlWS, protocol.TypeOpsSessionClose, 2*time.Second)
	closePayload, err := protocol.DecodePayload[protocol.OpsSessionClosePayload](closeEnv)
	if err != nil || closePayload.SessionID != ptySess.SessionID || closePayload.Reason != "test_done" {
		t.Fatalf("unexpected ops.session_close: %+v, err=%v", closePayload, err)
	}

	audit, err := st.GetOpsAuditLogBySessionID(ctx, ptySess.SessionID)
	if err != nil {
		t.Fatalf("GetOpsAuditLogBySessionID: %v", err)
	}
	wantTX := int64(len(resizeMsg) + len(stdinData))
	wantRX := int64(len(stdoutData))
	if audit.Status != "closed" || audit.CloseReason != "test_done" || audit.ClosedAt == nil {
		t.Fatalf("unexpected audit close state: %+v", audit)
	}
	if audit.BytesTX != wantTX || audit.BytesRX != wantRX {
		t.Fatalf("audit bytes = (tx=%d, rx=%d), want (tx=%d, rx=%d)", audit.BytesTX, audit.BytesRX, wantTX, wantRX)
	}

	// 5. bind_local_tcp loopback listener test for reverse_ssh_tcp.
	tcpSess, err := hub.OpenOpsSession(ctx, OpsOpenRequest{
		MachineID:    mEnabled.ID,
		OperatorID:   "admin-1",
		Mode:         domain.OpsSessionModeReverseSSHTCP,
		TTLSec:       120,
		BindLocalTCP: true,
	})
	if err != nil {
		t.Fatalf("OpenOpsSession(bind_local_tcp): %v", err)
	}
	if tcpSess.TargetAddr != "127.0.0.1:22" || !strings.HasPrefix(tcpSess.LocalTCPAddr, "127.0.0.1:") {
		t.Fatalf("unexpected local tcp session info: %+v", tcpSess)
	}

	tcpOpenEnv := waitForControlEnvelope(t, agentCtrlWS, protocol.TypeOpsSessionOpen, 2*time.Second)
	tcpOpenPayload, _ := protocol.DecodePayload[protocol.OpsSessionOpenPayload](tcpOpenEnv)

	agentTCPWS, _, err := srv.dialer.Dial("ws://in-memory/agent/ops/"+tcpSess.SessionID, http.Header{
		"X-Machine-Token":     []string{enabledTok},
		"X-Ops-Session-Token": []string{tcpOpenPayload.SessionToken},
	})
	if err != nil {
		t.Fatalf("dial /agent/ops for local tcp: %v", err)
	}
	defer agentTCPWS.Close()

	tcpConn, err := net.DialTimeout("tcp", tcpSess.LocalTCPAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("net.Dial(%s): %v", tcpSess.LocalTCPAddr, err)
	}
	defer tcpConn.Close()

	sshBanner := []byte("SSH-2.0-OpenSSH_9.6\r\n")
	if err := agentTCPWS.WriteMessage(websocket.BinaryMessage, sshBanner); err != nil {
		t.Fatalf("agent write ssh banner: %v", err)
	}
	buf := make([]byte, len(sshBanner))
	_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(tcpConn, buf); err != nil {
		t.Fatalf("tcp ReadFull banner: %v", err)
	}
	if string(buf) != string(sshBanner) {
		t.Fatalf("tcp banner = %q, want %q", string(buf), string(sshBanner))
	}

	clientHello := []byte("SSH-2.0-Client\r\n")
	if _, err := tcpConn.Write(clientHello); err != nil {
		t.Fatalf("tcp write client hello: %v", err)
	}
	mt, gotClientHello, err := agentTCPWS.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || string(gotClientHello) != string(clientHello) {
		t.Fatalf("agent read client hello = (%d, %q, %v)", mt, string(gotClientHello), err)
	}

	if err := hub.CloseOpsSession(ctx, tcpSess.SessionID, "tcp_done"); err != nil {
		t.Fatalf("CloseOpsSession(tcp): %v", err)
	}
	_ = waitForControlEnvelope(t, agentCtrlWS, protocol.TypeOpsSessionClose, 2*time.Second)

	// 6. Short TTL expiry test via test hook -> automatic teardown & status == "expired".
	shortHub := NewHub(
		st,
		compiler.NewCompiler(),
		WithAuthTimeout(2*time.Second),
		withOpsTTLBoundsForTest(1, 3600),
		withOpsTTLDurationForTest(func(ttlSec int) time.Duration {
			return 60 * time.Millisecond
		}),
	)
	defer shortHub.Close()
	shortSrv := startInMemoryOpsServer(t, shortHub)
	shortAgentCtrl := connectMockAgent(t, shortSrv, mEnabled.ID, enabledTok)

	expSess, err := shortHub.OpenOpsSession(ctx, OpsOpenRequest{
		MachineID:  mEnabled.ID,
		OperatorID: "admin-ttl",
		Mode:       domain.OpsSessionModeReverseSSHTCP,
		TargetAddr: "127.0.0.1:22",
		TTLSec:     60,
	})
	if err != nil {
		t.Fatalf("OpenOpsSession(shortTTL): %v", err)
	}
	_ = waitForControlEnvelope(t, shortAgentCtrl, protocol.TypeOpsSessionOpen, 2*time.Second)
	expCloseEnv := waitForControlEnvelope(t, shortAgentCtrl, protocol.TypeOpsSessionClose, 2*time.Second)
	expClosePayload, _ := protocol.DecodePayload[protocol.OpsSessionClosePayload](expCloseEnv)
	if expClosePayload.SessionID != expSess.SessionID || expClosePayload.Reason != "ttl_expired" {
		t.Fatalf("expected ttl_expired close payload, got %+v", expClosePayload)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		a, err := st.GetOpsAuditLogBySessionID(ctx, expSess.SessionID)
		if err == nil && a.Status == "expired" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	expAudit, err := st.GetOpsAuditLogBySessionID(ctx, expSess.SessionID)
	if err != nil {
		t.Fatalf("GetOpsAuditLogBySessionID(expired): %v", err)
	}
	if expAudit.Status != "expired" || expAudit.CloseReason != "ttl_expired" || expAudit.ClosedAt == nil {
		t.Fatalf("expired audit = %+v, want status=expired reason=ttl_expired", expAudit)
	}
	if active := shortHub.ListActiveOpsSessions(mEnabled.ID); len(active) != 0 {
		t.Fatalf("expected 0 active sessions after TTL expiry, got %d", len(active))
	}

	// Ensure subsequent CloseOpsSession does not overwrite "expired" status in audit log.
	if err := shortHub.CloseOpsSession(ctx, expSess.SessionID, "late_close"); err != nil {
		t.Fatalf("late CloseOpsSession: %v", err)
	}
	expAuditAfter, err := st.GetOpsAuditLogBySessionID(ctx, expSess.SessionID)
	if err != nil {
		t.Fatalf("GetOpsAuditLogBySessionID(after late close): %v", err)
	}
	if expAuditAfter.Status != "expired" || expAuditAfter.CloseReason != "ttl_expired" {
		t.Fatalf("late CloseOpsSession overwrote expired audit: %+v", expAuditAfter)
	}

	// Sanity check JSON serialization of OpsSessionInfo does not include unexpected secrets.
	rawInfo, _ := json.Marshal(expSess)
	if strings.Contains(string(rawInfo), "agent_token") {
		t.Fatalf("OpsSessionInfo unexpectedly leaked agent_token: %s", string(rawInfo))
	}
}
