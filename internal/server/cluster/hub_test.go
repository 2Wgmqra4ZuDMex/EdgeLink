package cluster

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/entitlement"
	"edgelink/internal/server/store/sqlite"
)

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
	})
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return pipeAddr{}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "in-memory-pipe" }

type wsHarness struct {
	dialer *websocket.Dialer
	url    string
}

func startInMemoryHubServer(t *testing.T, hub *Hub) *wsHarness {
	t.Helper()
	ln := newPipeListener()
	srv := &http.Server{
		Handler: http.HandlerFunc(hub.HandleWS),
	}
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
	return &wsHarness{
		dialer: dialer,
		url:    "ws://in-memory/agent/ws",
	}
}

func (h *wsHarness) dial(t *testing.T, hdr http.Header) *websocket.Conn {
	t.Helper()
	ws, _, err := h.dialer.Dial(h.url, hdr)
	if err != nil {
		t.Fatalf("WS Dial: %v", err)
	}
	return ws
}

func openTestStore(t *testing.T) *sqlite.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "cluster_test.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st
}

func readEnvelopeTimeout(t *testing.T, ws *websocket.Conn, timeout time.Duration) (*protocol.Envelope, error) {
	t.Helper()
	_ = ws.SetReadDeadline(time.Now().Add(timeout))
	_, raw, err := ws.ReadMessage()
	if err != nil {
		return nil, err
	}
	return protocol.DecodeEnvelope(raw)
}

func sendEnvelope(t *testing.T, ws *websocket.Conn, msgType, machineID string, payload any) {
	t.Helper()
	env, err := protocol.NewEnvelope(msgType, machineID, payload)
	if err != nil {
		t.Fatalf("NewEnvelope(%s): %v", msgType, err)
	}
	raw, err := protocol.EncodeEnvelope(env)
	if err != nil {
		t.Fatalf("EncodeEnvelope(%s): %v", msgType, err)
	}
	if err := ws.WriteMessage(websocket.TextMessage, raw); err != nil {
		t.Fatalf("WriteMessage(%s): %v", msgType, err)
	}
}

func TestUserIsActive_OverflowSafe(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name string
		user domain.User
		want bool
	}{
		{
			name: "unlimited_zero_limit",
			user: domain.User{TrafficUsedUp: math.MaxInt64, TrafficUsedDown: math.MaxInt64, TrafficLimitBytes: 0},
			want: true,
		},
		{
			name: "maxint64_plus_1_no_overflow",
			user: domain.User{TrafficUsedUp: math.MaxInt64, TrafficUsedDown: 1, TrafficLimitBytes: math.MaxInt64},
			want: false,
		},
		{
			name: "sum_exceeds_maxint64_via_split",
			user: domain.User{TrafficUsedUp: math.MaxInt64 - 1, TrafficUsedDown: 2, TrafficLimitBytes: math.MaxInt64},
			want: false,
		},
		{
			name: "exact_limit_boundary_exhausted",
			user: domain.User{TrafficUsedUp: 400, TrafficUsedDown: 600, TrafficLimitBytes: 1000},
			want: false,
		},
		{
			name: "under_limit_active",
			user: domain.User{TrafficUsedUp: 399, TrafficUsedDown: 600, TrafficLimitBytes: 1000},
			want: true,
		},
		{
			name: "negative_counters_clamped",
			user: domain.User{TrafficUsedUp: -50, TrafficUsedDown: 500, TrafficLimitBytes: 1000},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.user.IsActive(now); got != tc.want {
				t.Fatalf("User.IsActive() = %v, want %v (user=%+v)", got, tc.want, tc.user)
			}
		})
	}
}

func TestHub_StrictAuthHelloGatingAndTokenValidation(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	plainTok := "machine-secret-token-123"
	m := &domain.Machine{
		Name:      "edge-auth-test",
		Region:    "US",
		TokenHash: crypto.HashToken(plainTok),
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	hub := NewHub(st, compiler.NewCompiler(), WithAuthTimeout(2*time.Second))
	defer hub.Close()

	srv := startInMemoryHubServer(t, hub)

	// 1. Even with valid upgrade headers, traffic.report before auth.hello must be rejected with 1008 ClosePolicyViolation.
	ws1 := srv.dial(t, http.Header{
		"Authorization":   []string{"Bearer " + plainTok},
		"X-Machine-Token": []string{plainTok},
	})
	sendEnvelope(t, ws1, protocol.TypeTrafficReport, m.ID, protocol.TrafficReportPayload{
		ReportID: "unauth-1",
	})
	env, readErr := readEnvelopeTimeout(t, ws1, 2*time.Second)
	_ = ws1.Close()
	if readErr == nil {
		t.Fatalf("unauthenticated traffic.report unexpectedly yielded envelope %q", env.Type)
	}
	if !websocket.IsCloseError(readErr, websocket.ClosePolicyViolation) {
		t.Fatalf("expected ClosePolicyViolation (1008), got err=%v", readErr)
	}

	// 2. Malformed JSON before auth.hello must be rejected cleanly with 1008 ClosePolicyViolation.
	ws2 := srv.dial(t, http.Header{
		"X-Machine-Token": []string{plainTok},
	})
	if err := ws2.WriteMessage(websocket.TextMessage, []byte("{not-json")); err != nil {
		t.Fatalf("WriteMessage malformed: %v", err)
	}
	env2, readErr2 := readEnvelopeTimeout(t, ws2, 2*time.Second)
	_ = ws2.Close()
	if readErr2 == nil {
		t.Fatalf("malformed JSON unexpectedly yielded envelope %q", env2.Type)
	}
	if !websocket.IsCloseError(readErr2, websocket.ClosePolicyViolation) {
		t.Fatalf("expected ClosePolicyViolation (1008) for malformed JSON, got err=%v", readErr2)
	}

	// 3. Invalid token in auth.hello rejected with 1008 ClosePolicyViolation.
	ws3 := srv.dial(t, nil)
	sendEnvelope(t, ws3, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken: "wrong-token",
		AgentVersion: "1.0.0",
	})
	env3, readErr3 := readEnvelopeTimeout(t, ws3, 2*time.Second)
	_ = ws3.Close()
	if readErr3 == nil {
		t.Fatalf("wrong token unexpectedly yielded envelope %q", env3.Type)
	}
	if !websocket.IsCloseError(readErr3, websocket.ClosePolicyViolation) {
		t.Fatalf("expected ClosePolicyViolation (1008) for wrong token, got err=%v", readErr3)
	}
}

func TestHub_AuthSyncACMEFallback_ApplyResult_Telemetry_TrafficEviction(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	masterKey, err := crypto.DeriveKey("test-master-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	hub := NewHub(st, comp)
	defer hub.Close()

	srv := startInMemoryHubServer(t, hub)

	plainTok := "valid-edge-token-abc"
	m := &domain.Machine{
		Name:      "edge-us-1",
		Region:    "US",
		DNSMode:   domain.DNSModeUnboundLocal,
		TokenHash: crypto.HashToken(plainTok),
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	// Create acme_cert trojan inbound WITHOUT certificate_id or certificate_path/key_path.
	inb := &domain.Inbound{
		MachineID:    m.ID,
		Tag:          "trojan-acme",
		Protocol:     domain.ProtocolTrojan,
		Listen:       "0.0.0.0",
		ListenPort:   9443,
		TLSMode:      domain.TLSModeACMECert,
		SettingsJSON: `{"server_name":"edge.example.com"}`,
		Enabled:      true,
	}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	node := &domain.Node{
		Name:       "US-Trojan",
		InboundID:  inb.ID,
		ServerAddr: "203.0.113.10",
		ServerPort: 9443,
		Rate:       2.0,
		Visible:    true,
	}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	grp := &domain.UserGroup{Name: "vip"}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes: %v", err)
	}
	usr := &domain.User{
		Username:          "alice",
		GroupID:           grp.ID,
		TrafficLimitBytes: 1000,
	}
	if err := st.CreateUser(ctx, usr); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Connect WS and authenticate.
	ws := srv.dial(t, nil)
	defer ws.Close()

	sendEnvelope(t, ws, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   plainTok,
		AgentVersion:   "1.2.3",
		Hostname:       "edge-01",
		OS:             "linux",
		Arch:           "amd64",
		AppliedVersion: 0,
	})

	welcomeEnv, err := readEnvelopeTimeout(t, ws, 3*time.Second)
	if err != nil {
		t.Fatalf("read auth.welcome: %v", err)
	}
	if welcomeEnv.Type != protocol.TypeAuthWelcome {
		t.Fatalf("first envelope type = %q, want auth.welcome", welcomeEnv.Type)
	}
	welcome, err := protocol.DecodePayload[protocol.AuthWelcomePayload](welcomeEnv)
	if err != nil {
		t.Fatalf("decode auth.welcome: %v", err)
	}
	if !welcome.NeedFullSync || welcome.DesiredVersion != 1 || welcome.MachineID != m.ID {
		t.Fatalf("unexpected auth.welcome: %+v", welcome)
	}

	syncEnv, err := readEnvelopeTimeout(t, ws, 3*time.Second)
	if err != nil {
		t.Fatalf("read sync.desired_state: %v", err)
	}
	if syncEnv.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("second envelope type = %q, want sync.desired_state", syncEnv.Type)
	}
	syncPayload, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](syncEnv)
	if err != nil {
		t.Fatalf("decode sync.desired_state: %v", err)
	}
	if syncPayload.Singbox == nil || !strings.Contains(string(syncPayload.Singbox.ConfigJSON), usr.UUID) {
		t.Fatalf("expected compiled config to include user UUID %q", usr.UUID)
	}
	if !strings.Contains(string(syncPayload.Singbox.ConfigJSON), defaultACMECertPath) {
		t.Fatalf("expected ACME fallback cert path in compiled config: %s", string(syncPayload.Singbox.ConfigJSON))
	}

	// Verify SQLite inbound SettingsJSON was NOT mutated by ACME fallback.
	storedInb, err := st.GetInbound(ctx, inb.ID)
	if err != nil {
		t.Fatalf("GetInbound: %v", err)
	}
	if strings.Contains(storedInb.SettingsJSON, defaultACMECertPath) {
		t.Fatalf("SQLite inbound SettingsJSON was mutated by fallback: %s", storedInb.SettingsJSON)
	}

	// Apply result (applied without explicit applied_version field -> uses desired_version).
	sendEnvelope(t, ws, protocol.TypeApplyResult, m.ID, protocol.ApplyResultPayload{
		DesiredVersion: 1,
		Status:         "applied",
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := st.GetMachine(ctx, m.ID)
		if cur != nil && cur.AppliedVersion == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	curM, _ := st.GetMachine(ctx, m.ID)
	if curM.AppliedVersion != 1 {
		t.Fatalf("AppliedVersion = %d, want 1", curM.AppliedVersion)
	}

	// Rolled back apply result must preserve applied_version=1 and store last_error.
	if _, err := st.BumpMachineDesiredVersion(ctx, m.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion: %v", err)
	}
	sendEnvelope(t, ws, protocol.TypeApplyResult, m.ID, protocol.ApplyResultPayload{
		DesiredVersion: 2,
		Status:         "rolled_back",
		ErrorMessage:   "sing-box check failed: bad config",
	})
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := st.GetMachine(ctx, m.ID)
		if cur != nil && strings.Contains(cur.LastError, "sing-box check failed") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	curM, _ = st.GetMachine(ctx, m.ID)
	if curM.AppliedVersion != 1 || !strings.Contains(curM.LastError, "sing-box check failed") {
		t.Fatalf("rollback corrupted state: applied=%d last_error=%q", curM.AppliedVersion, curM.LastError)
	}

	// Heartbeat telemetry preserves last_error.
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{
		CPUPct:         25.5,
		UptimeSec:      999,
		SingboxAlive:   true,
		AppliedVersion: 2,
	})
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := st.GetMachine(ctx, m.ID)
		if cur != nil && strings.Contains(cur.TelemetryJSON, "999") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	curM, _ = st.GetMachine(ctx, m.ID)
	if !strings.Contains(curM.LastError, "sing-box check failed") {
		t.Fatalf("heartbeat overwrote last_error: %q", curM.LastError)
	}

	// Traffic report hits quota (raw 500 * 2.0 = 1000 >= 1000) -> ack + immediate eviction push!
	now := time.Now().Unix()
	sendEnvelope(t, ws, protocol.TypeTrafficReport, m.ID, protocol.TrafficReportPayload{
		ReportID:    "rep-evict-1",
		WindowStart: now - 10,
		WindowEnd:   now,
		Records: []protocol.TrafficRecordPayload{
			{UserUUID: usr.UUID, InboundTag: inb.Tag, UpBytes: 200, DownBytes: 300},
		},
	})

	var gotAck, gotEvictSync bool
	for !(gotAck && gotEvictSync) {
		ev, err := readEnvelopeTimeout(t, ws, 3*time.Second)
		if err != nil {
			t.Fatalf("waiting for ack & eviction sync: %v (gotAck=%v gotEvictSync=%v)", err, gotAck, gotEvictSync)
		}
		switch ev.Type {
		case protocol.TypeTrafficAck:
			ack, _ := protocol.DecodePayload[protocol.TrafficAckPayload](ev)
			if ack.ReportID == "rep-evict-1" && ack.Accepted {
				gotAck = true
			}
		case protocol.TypeSyncDesiredState:
			sp, _ := protocol.DecodePayload[protocol.SyncDesiredStatePayload](ev)
			if sp.Singbox != nil && !strings.Contains(string(sp.Singbox.ConfigJSON), usr.UUID) {
				gotEvictSync = true
			}
		}
	}
}

func TestHub_StaleDisconnectDoesNotMarkOfflineAndDisconnectEvicts(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	plainTok := "reconnect-race-token"
	m := &domain.Machine{
		Name:      "edge-race",
		Region:    "SG",
		TokenHash: crypto.HashToken(plainTok),
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	hub := NewHub(st, compiler.NewCompiler())
	defer hub.Close()

	srv := startInMemoryHubServer(t, hub)

	// Connect #1
	ws1 := srv.dial(t, nil)
	sendEnvelope(t, ws1, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   plainTok,
		AppliedVersion: 1,
	})
	if env, err := readEnvelopeTimeout(t, ws1, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("ws1 welcome failed: err=%v env=%v", err, env)
	}

	// Connect #2 (replaces ws1 while ws1's cleanup runs).
	ws2 := srv.dial(t, nil)
	defer ws2.Close()
	sendEnvelope(t, ws2, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   plainTok,
		AppliedVersion: 1,
	})
	if env, err := readEnvelopeTimeout(t, ws2, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("ws2 welcome failed: err=%v env=%v", err, env)
	}

	// Wait briefly for ws1 cleanup to finish; machine must remain online.
	time.Sleep(150 * time.Millisecond)
	cur, err := st.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatalf("GetMachine: %v", err)
	}
	if cur.Status != domain.MachineStatusOnline {
		t.Fatalf("stale ws1 disconnect marked machine %q instead of online", cur.Status)
	}

	// Test concurrent NotifyMachine + traffic ack without race.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = hub.NotifyMachine(ctx, m.ID)
		}()
	}
	wg.Wait()

	// DisconnectMachine evicts ws2.
	hub.DisconnectMachine(m.ID)
	if ids := hub.ConnectedMachineIDs(); len(ids) != 0 {
		t.Fatalf("expected 0 connected machines after DisconnectMachine, got %v", ids)
	}
}

func TestHub_HeartbeatResyncAndCloseWaitsForDetachedGoroutines(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	plainTok := "resync-close-token"
	m := &domain.Machine{
		Name:      "edge-resync",
		Region:    "JP",
		TokenHash: crypto.HashToken(plainTok),
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	hub := NewHub(st, compiler.NewCompiler())
	srv := startInMemoryHubServer(t, hub)

	ws := srv.dial(t, nil)
	defer ws.Close()
	sendEnvelope(t, ws, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   plainTok,
		AppliedVersion: 1,
	})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}

	// Bump desired_version without NotifyMachine, then send heartbeat with applied_version < desired_version.
	if _, err := st.BumpMachineDesiredVersion(ctx, m.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion: %v", err)
	}
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{
		SingboxAlive:   true,
		AppliedVersion: 1,
	})
	syncEnv, err := readEnvelopeTimeout(t, ws, 3*time.Second)
	if err != nil || syncEnv.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("expected sync.desired_state resync after heartbeat, got err=%v env=%v", err, syncEnv)
	}

	// Close hub cleanly before st.Close() (handled by t.Cleanup); must not race or hang.
	if err := hub.Close(); err != nil {
		t.Fatalf("hub.Close: %v", err)
	}
}

func TestHub_StaleApplyResultAndOutOfOrderGuard(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	plainTok := "stale-version-token"
	m := &domain.Machine{
		Name:           "edge-monotonic",
		Region:         "US",
		TokenHash:      crypto.HashToken(plainTok),
		DesiredVersion: 5,
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	hub := NewHub(st, compiler.NewCompiler())
	defer hub.Close()
	srv := startInMemoryHubServer(t, hub)

	ws := srv.dial(t, nil)
	defer ws.Close()
	sendEnvelope(t, ws, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   plainTok,
		AppliedVersion: 5,
	})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}

	// Apply v5 cleanly.
	sendEnvelope(t, ws, protocol.TypeApplyResult, m.ID, protocol.ApplyResultPayload{
		DesiredVersion: 5,
		AppliedVersion: 5,
		Status:         "applied",
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := st.GetMachine(ctx, m.ID)
		if cur != nil && cur.AppliedVersion == 5 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Now send stale out-of-order apply.result with DesiredVersion=4, AppliedVersion=4,
	// followed by a stale rolled_back for DesiredVersion=4.
	sendEnvelope(t, ws, protocol.TypeApplyResult, m.ID, protocol.ApplyResultPayload{
		DesiredVersion: 4,
		AppliedVersion: 4,
		Status:         "applied",
	})
	sendEnvelope(t, ws, protocol.TypeApplyResult, m.ID, protocol.ApplyResultPayload{
		DesiredVersion: 4,
		AppliedVersion: 4,
		Status:         "rolled_back",
		ErrorMessage:   "stale error must not clobber v5",
	})

	// Send a valid v6 heartbeat so we know the hub read loop processed all preceding frames.
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{
		UptimeSec:      42,
		SingboxAlive:   true,
		AppliedVersion: 5,
	})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := st.GetMachine(ctx, m.ID)
		if cur != nil && strings.Contains(cur.TelemetryJSON, "42") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	got, err := st.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatalf("GetMachine: %v", err)
	}
	if got.AppliedVersion != 5 {
		t.Fatalf("AppliedVersion regressed to %d, want 5", got.AppliedVersion)
	}
	if got.LastError != "" {
		t.Fatalf("stale rolled_back clobbered LastError: %q", got.LastError)
	}
}

func TestHub_HeartbeatZeroAppliedVersionTriggersResyncWithCooldown(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	const tok = "hb-zero-tok"
	m := &domain.Machine{
		Name:      "edge-hb-zero",
		TokenHash: crypto.HashToken(tok),
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	if _, err := st.BumpMachineDesiredVersion(ctx, m.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion: %v", err)
	}

	hub := NewHub(st, compiler.NewCompiler())
	defer func() { _ = hub.Close() }()

	srv := startInMemoryHubServer(t, hub)
	ws := srv.dial(t, nil)
	defer ws.Close()

	sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{
		MachineToken: tok,
		AgentVersion: "0.1.0",
	})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("initial sync.desired_state failed: err=%v env=%v", err, env)
	}

	// Omit applied_version on the wire, as a legacy edge would.
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, map[string]int64{"uptime_sec": 10})
	env, err := readEnvelopeTimeout(t, ws, 2*time.Second)
	if err != nil || env.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("expected resync sync.desired_state on AppliedVersion==0 heartbeat, got err=%v env=%v", err, env)
	}
	p1, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env)
	if err != nil || p1.DesiredVersion != 2 {
		t.Fatalf("expected DesiredVersion=2 in resync, got %+v err=%v", p1, err)
	}
	if status := hub.MachineSyncStatus(m.ID, 2); status.State != "pending" {
		t.Fatalf("legacy heartbeat without a version should stay pending: %+v", status)
	}

	// Immediate repeated heartbeat with AppliedVersion==0 & same DesiredVersion(2) must be suppressed by cooldown.
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{
		UptimeSec:      11,
		SingboxAlive:   false,
		AppliedVersion: 0,
	})
	// Wait briefly to ensure any un-throttled goroutine would have enqueued v2 sync before bumping to v3.
	time.Sleep(100 * time.Millisecond)

	// Once DesiredVersion advances to 3, cooldown resets and next heartbeat triggers sync immediately.
	// If the 2nd heartbeat above had flooded a v2 sync, we would read v2 here instead of v3!
	if _, err := st.BumpMachineDesiredVersion(ctx, m.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion(3): %v", err)
	}
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{
		UptimeSec:      12,
		SingboxAlive:   false,
		AppliedVersion: 0,
	})
	env3, err := readEnvelopeTimeout(t, ws, 2*time.Second)
	if err != nil || env3.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("expected immediate resync for bumped DesiredVersion=3, got err=%v env=%v", err, env3)
	}
	p3, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env3)
	if err != nil || p3.DesiredVersion != 3 {
		t.Fatalf("expected DesiredVersion=3 (no suppressed v2 in between), got %+v err=%v", p3, err)
	}

	// Verify exponential cooldown schedule directly on agentConn.
	ac := &agentConn{}
	t0 := time.Now().UTC()
	if !ac.shouldResyncOnHeartbeat(2, 0, t0) {
		t.Fatal("expected initial mismatch to resync immediately")
	}
	if ac.shouldResyncOnHeartbeat(2, 0, t0.Add(10*time.Second)) {
		t.Fatal("expected resync suppressed within 30s base cooldown")
	}
	if !ac.shouldResyncOnHeartbeat(2, 0, t0.Add(31*time.Second)) {
		t.Fatal("expected resync allowed after 30s base cooldown")
	}
	if ac.shouldResyncOnHeartbeat(2, 0, t0.Add(70*time.Second)) {
		t.Fatal("expected 2nd retry suppressed within doubled 60s backoff")
	}
	if !ac.shouldResyncOnHeartbeat(3, 0, t0.Add(71*time.Second)) {
		t.Fatal("expected desiredVersion bump to reset backoff immediately")
	}
}

func TestHub_ConcurrentOrdinarySyncSendsVersionsInOrder(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	const token = "sync-order-test"
	m := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token)}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce, compileOnce sync.Once
	resume := func() { releaseOnce.Do(func() { close(release) }) }
	hub := NewHub(st, compiler.NewCompiler(), WithCertBundleProvider(func(context.Context, string, []domain.Inbound, []domain.NginxConfig) (map[string]compiler.CertPaths, []protocol.DesiredCert, error) {
		compileOnce.Do(func() {
			close(entered)
			<-release
		})
		return nil, nil, nil
	}))
	defer hub.Close()
	defer resume()
	ws := startInMemoryHubServer(t, hub).dial(t, nil)
	defer ws.Close()
	sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: m.DesiredVersion})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome: %v, %v", env, err)
	}
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- hub.NotifyMachine(ctx, m.ID) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first sync did not enter compilation")
	}
	next, err := st.BumpMachineDesiredVersion(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	go func() { second <- hub.NotifyMachine(ctx, m.ID) }()
	resume()
	for _, want := range []int64{m.DesiredVersion, next} {
		env, err := readEnvelopeTimeout(t, ws, 2*time.Second)
		if err != nil || env.Type != protocol.TypeSyncDesiredState {
			t.Fatalf("sync.desired_state: %v, %v", env, err)
		}
		payload, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env)
		if err != nil || payload.DesiredVersion != want {
			t.Errorf("want version %d, got %d (%v)", want, payload.DesiredVersion, err)
		}
	}
	for _, result := range []<-chan error{first, second} {
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	}
}

type outboundsPauseStore struct {
	*sqlite.Store
	pause   chan struct{}
	entered chan struct{}
	resume  chan struct{}
}

func (s *outboundsPauseStore) ListOutboundsByMachine(ctx context.Context, id string) ([]domain.Outbound, error) {
	select {
	case <-s.pause:
		close(s.entered)
		select {
		case <-s.resume:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	default:
	}
	return s.Store.ListOutboundsByMachine(ctx, id)
}

func TestHub_ConcurrentNginxSaveKeepsConfigsWithTheirVersion(t *testing.T) {
	ctx := context.Background()
	for _, change := range []string{"blacklist", "site_edit"} {
		t.Run(change, func(t *testing.T) {
			store := &outboundsPauseStore{Store: openTestStore(t), pause: make(chan struct{}, 1), entered: make(chan struct{}), resume: make(chan struct{})}
			const token = "nginx-snapshot-test"
			m := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token)}
			if err := store.CreateMachine(ctx, m); err != nil {
				t.Fatal(err)
			}
			site := &domain.NginxConfig{MachineID: m.ID, Kind: domain.NginxKindHTTPSite, TemplateID: "http_decoy", Name: "site",
				Domains: []string{"site.invalid"}, ListenPorts: []int{80}, Enabled: true, TemplateVarsJSON: `{"root_dir":"/srv/decoy"}`}
			if err := store.CreateNginxConfig(ctx, site); err != nil {
				t.Fatal(err)
			}
			hub := NewHub(store, compiler.NewCompiler())
			defer hub.Close()
			ws := startInMemoryHubServer(t, hub).dial(t, nil)
			defer ws.Close()
			var resumeOnce sync.Once
			resume := func() { resumeOnce.Do(func() { close(store.resume) }) }
			defer resume()
			sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{MachineToken: token})
			if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
				t.Fatalf("auth.welcome: %v, %v", env, err)
			}
			readSync := func(want int64) protocol.SyncDesiredStatePayload {
				t.Helper()
				env, err := readEnvelopeTimeout(t, ws, 2*time.Second)
				if err != nil || env.Type != protocol.TypeSyncDesiredState {
					t.Fatalf("expected sync.desired_state: %v, %v", env, err)
				}
				payload, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env)
				if err != nil || payload.DesiredVersion != want || payload.Nginx == nil || len(payload.Nginx.Sites) != 1 {
					t.Fatalf("expected version %d with one site, got version %d (%v)", want, payload.DesiredVersion, err)
				}
				return payload
			}
			original := readSync(m.DesiredVersion)
			store.pause <- struct{}{}
			first, second := make(chan error, 1), make(chan error, 1)
			go func() { first <- hub.NotifyMachine(ctx, m.ID) }()
			select {
			case <-store.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("ordinary sync did not begin")
			}
			const deny = "192.0.2.44"
			if change == "blacklist" {
				if _, err := store.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: deny}); err != nil {
					t.Fatal(err)
				}
			} else {
				site.TemplateVarsJSON = `{"root_dir":"/srv/decoy","security":{"ip_blacklist":["192.0.2.44"]}}`
				if err := store.UpdateNginxConfigIfVersion(ctx, site, false); err != nil {
					t.Fatal(err)
				}
			}
			go func() { second <- hub.NotifyMachine(ctx, m.ID) }()
			resume()
			old := readSync(m.DesiredVersion)
			if old.Nginx.Sites[0].Content != original.Nginx.Sites[0].Content {
				t.Error("the old version contains different site rules after a concurrent write")
			}
			updated := readSync(m.DesiredVersion + 1)
			if !strings.Contains(updated.Nginx.Sites[0].Content, "deny "+deny+";") {
				t.Error("the new version is missing the deny rule")
			}
			for _, result := range []<-chan error{first, second} {
				if err := <-result; err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

type failingNginxSnapshotStore struct {
	*sqlite.Store
	fail        atomic.Bool
	failVersion atomic.Bool
}

var errTestNginxSnapshot = errors.New("fixture snapshot read failed")

func (s *failingNginxSnapshotStore) GetMachine(ctx context.Context, id string) (*domain.Machine, error) {
	if s.failVersion.Load() {
		return nil, errors.New("fixture version lookup failed")
	}
	return s.Store.GetMachine(ctx, id)
}

func (s *failingNginxSnapshotStore) GetNginxCompileInputs(ctx context.Context, id string) (*domain.Machine, []domain.Inbound, []domain.NginxConfig, error) {
	if s.fail.Load() {
		return nil, nil, nil, errTestNginxSnapshot
	}
	return s.Store.GetNginxCompileInputs(ctx, id)
}

func TestHub_SnapshotReadFailureShowsCompileErrorAndRecoversOnHeartbeat(t *testing.T) {
	ctx := context.Background()
	store := &failingNginxSnapshotStore{Store: openTestStore(t)}
	const token = "snapshot-failure-test"
	machine := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token), DesiredVersion: 5}
	if err := store.CreateMachine(ctx, machine); err != nil {
		t.Fatal(err)
	}
	hub := NewHub(store, compiler.NewCompiler())
	defer hub.Close()
	ws := startInMemoryHubServer(t, hub).dial(t, nil)
	defer ws.Close()
	sendEnvelope(t, ws, protocol.TypeAuthHello, machine.ID, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: machine.DesiredVersion})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome: %v, %v", env, err)
	}
	store.fail.Store(true)
	if err := hub.NotifyMachine(ctx, machine.ID); !errors.Is(err, errTestNginxSnapshot) {
		t.Fatalf("notify returned %v, want snapshot error", err)
	}
	if got := hub.MachineSyncStatus(machine.ID, machine.DesiredVersion); got.State != "compile_failed" {
		t.Errorf("snapshot error on version %d displayed as %s", machine.DesiredVersion, got.State)
	}
	store.failVersion.Store(true)
	if err := hub.NotifyMachine(ctx, machine.ID); !errors.Is(err, errTestNginxSnapshot) {
		t.Fatalf("notify returned %v, want snapshot error", err)
	}
	store.failVersion.Store(false)
	for _, desired := range []int64{machine.DesiredVersion, machine.DesiredVersion + 1} {
		if got := hub.MachineSyncStatus(machine.ID, desired); got.State != "status_unavailable" || got.ReportedVersion != 0 {
			t.Errorf("double read failure guessed a version or state: %+v", got)
		}
	}
	hub.mu.RLock()
	conn := hub.conns[machine.ID]
	hub.mu.RUnlock()
	conn.pushMu.Lock()
	pushed := conn.lastPushedVersion
	conn.pushMu.Unlock()
	if pushed != 0 {
		t.Fatalf("snapshot error sent version %d", pushed)
	}
	store.fail.Store(false)
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, machine.ID, protocol.HeartbeatTelemetryPayload{AppliedVersion: machine.DesiredVersion - 1})
	env, err := readEnvelopeTimeout(t, ws, 2*time.Second)
	if err != nil || env.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("lagging heartbeat did not send configuration: %v, %v", env, err)
	}
	payload, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env)
	if err != nil || payload.DesiredVersion != machine.DesiredVersion {
		t.Fatalf("heartbeat retry version = %d, want %d (%v)", payload.DesiredVersion, machine.DesiredVersion, err)
	}
	// Wait for the send path to clear the failure after queueing the frame.
	conn.pushMu.Lock()
	conn.pushMu.Unlock()
	if got := hub.MachineSyncStatus(machine.ID, machine.DesiredVersion); got.State != "pending" {
		t.Errorf("successful resend left status %s", got.State)
	}
}

type failedCapabilitiesStore struct{ *sqlite.Store }

func (*failedCapabilitiesStore) UpdateMachineCapabilitiesAndStatus(context.Context, string, string, domain.MachineStatus, time.Time) error {
	return errors.New("fixture capability update failed")
}

func TestHub_AuthCapabilitiesFailureStillPersistsOnlineStatus(t *testing.T) {
	ctx := context.Background()
	store := &failedCapabilitiesStore{Store: openTestStore(t)}
	const token = "auth-fallback-test"
	m := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token), DesiredVersion: 5, AppliedVersion: 4, LastError: "previous failure"}
	if err := store.CreateMachine(ctx, m); err != nil {
		t.Fatal(err)
	}
	hub := NewHub(store, compiler.NewCompiler())
	defer hub.Close()
	ws := startInMemoryHubServer(t, hub).dial(t, nil)
	defer ws.Close()
	start := time.Now().UTC()
	sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: m.DesiredVersion, AgentVersion: "0.6.4"})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome: %v, %v", env, err)
	}
	stored, err := store.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != domain.MachineStatusOnline || stored.LastSeenAt == nil || stored.LastSeenAt.Before(start) {
		t.Errorf("online state not persisted before any heartbeat: status=%s lastSeen=%v", stored.Status, stored.LastSeenAt)
	}
	if stored.DesiredVersion != m.DesiredVersion || stored.AppliedVersion != m.AppliedVersion || stored.LastError != m.LastError || stored.CapabilitiesJSON != m.CapabilitiesJSON {
		t.Errorf("status fallback changed other machine fields: %+v", stored)
	}
}

func TestHub_RecordedVersionFailureDoesNotDelayFirstLaggingHeartbeat(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	const token = "sync-failure-cooldown-test"
	m := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token), DesiredVersion: 5}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkMachineAppliedVersion(ctx, m.ID, m.DesiredVersion, ""); err != nil {
		t.Fatal(err)
	}
	hub := NewHub(st, compiler.NewCompiler())
	defer hub.Close()
	ws := startInMemoryHubServer(t, hub).dial(t, nil)
	defer ws.Close()
	running := m.DesiredVersion - 1
	sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: running})
	for _, want := range []string{protocol.TypeAuthWelcome, protocol.TypeSyncDesiredState} {
		if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != want {
			t.Fatalf("want %s: %v, %v", want, env, err)
		}
	}
	sendEnvelope(t, ws, protocol.TypeApplyResult, m.ID, protocol.ApplyResultPayload{
		DesiredVersion: m.DesiredVersion, AppliedVersion: running, Status: "rolled_back", ErrorMessage: "apply failed",
	})
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{AppliedVersion: running})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeSyncDesiredState {
		t.Errorf("first lagging heartbeat should immediately resend: %v, %v", env, err)
	}
	stored, err := st.GetMachine(ctx, m.ID)
	if err != nil || stored.LastError != "" || stored.AppliedVersion != m.DesiredVersion {
		t.Errorf("failure of an already recorded version changed stored result: %+v, %v", stored, err)
	}
	if got := hub.MachineSyncStatus(m.ID, m.DesiredVersion); got.State != "failed" {
		t.Errorf("current connection did not show failure: %+v", got)
	}
}

func TestHub_ReconnectSkipsFullSyncForNewerVersionOrStoredError(t *testing.T) {
	for _, test := range []struct {
		name      string
		ahead     int64
		lastError string
	}{
		{name: "edge_version_ahead", ahead: 1},
		{name: "same_version_with_stored_error", lastError: "previous apply failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			store := openTestStore(t)
			const token = "reconnect-test-token"
			machine := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token)}
			if err := store.CreateMachine(ctx, machine); err != nil {
				t.Fatal(err)
			}
			if err := store.MarkMachineAppliedVersion(ctx, machine.ID, machine.DesiredVersion, test.lastError); err != nil {
				t.Fatal(err)
			}
			hub := NewHub(store, compiler.NewCompiler())
			defer hub.Close()
			ws := startInMemoryHubServer(t, hub).dial(t, nil)
			defer ws.Close()
			sendEnvelope(t, ws, protocol.TypeAuthHello, machine.ID, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: machine.DesiredVersion + test.ahead})
			env, err := readEnvelopeTimeout(t, ws, 2*time.Second)
			if err != nil || env.Type != protocol.TypeAuthWelcome {
				t.Fatalf("auth.welcome: %v, %v", env, err)
			}
			welcome, err := protocol.DecodePayload[protocol.AuthWelcomePayload](env)
			if err != nil || welcome.NeedFullSync {
				t.Errorf("unexpected request for initial full sync: %+v, %v", welcome, err)
			}
			if got := hub.MachineSyncStatus(machine.ID, machine.DesiredVersion); got.State != "pending" || got.ReportedVersion != 0 {
				t.Errorf("expected to wait for a new report: %+v", got)
			}
			var timeout net.Error
			if env, err := readEnvelopeTimeout(t, ws, 150*time.Millisecond); !errors.As(err, &timeout) || !timeout.Timeout() || env != nil {
				t.Errorf("unexpected configuration after auth.welcome: %v, %v", env, err)
			}
		})
	}
}

func TestHub_MatchingHeartbeatsOnlyUpdateMachineSyncDisplay(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		result     string
		wantState  string
		wantTarget bool
	}{
		{name: "missing_receipt", wantState: "heartbeat_reported", wantTarget: true},
		{name: "confirmed_receipt", result: "applied", wantState: "reported", wantTarget: true},
		{name: "explicit_failure", result: "rolled_back", wantState: "rollback_failed"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			testMatchingHeartbeat(t, scenario.result, scenario.wantState, scenario.wantTarget)
		})
	}
}

func testMatchingHeartbeat(t *testing.T, result, wantState string, wantTarget bool) {
	t.Helper()
	ctx := context.Background()
	st := openTestStore(t)
	const token = "lost-apply-result-test"
	machine := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token)}
	if err := st.CreateMachine(ctx, machine); err != nil {
		t.Fatal(err)
	}
	initial := machine.DesiredVersion
	if err := st.MarkMachineAppliedVersion(ctx, machine.ID, initial, ""); err != nil {
		t.Fatal(err)
	}
	hub := NewHub(st, compiler.NewCompiler())
	defer hub.Close()
	srv := startInMemoryHubServer(t, hub)
	ws := srv.dial(t, nil)
	defer ws.Close()
	sendEnvelope(t, ws, protocol.TypeAuthHello, machine.ID, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: initial})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome: %v, %v", env, err)
	}
	if got := hub.MachineSyncStatus(machine.ID, initial); got.State != "pending" || got.ReportedVersion != 0 {
		t.Errorf("a matching handshake is not an apply receipt: %+v", got)
	}
	desired, err := st.BumpMachineDesiredVersion(ctx, machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := hub.NotifyMachine(ctx, machine.ID); err != nil {
		t.Fatal(err)
	}
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("expected initial sync.desired_state: %v, %v", env, err)
	}
	hub.mu.RLock()
	conn := hub.conns[machine.ID]
	hub.mu.RUnlock()
	conn.pushMu.Lock()
	conn.lastHeartbeatResyncAt = time.Now().Add(-heartbeatResyncBaseCooldown)
	conn.pushMu.Unlock()

	if result != "" {
		payload := protocol.ApplyResultPayload{DesiredVersion: desired, AppliedVersion: desired, Status: result}
		if result == "rolled_back" {
			payload.AppliedVersion = initial
			payload.ErrorMessage = "nginx apply failed (fixture); rollback failed: fixture"
		}
		sendEnvelope(t, ws, protocol.TypeApplyResult, machine.ID, payload)
	}
	for _, uptime := range []int64{10, 11, 12} {
		sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, machine.ID, protocol.HeartbeatTelemetryPayload{AppliedVersion: desired, UptimeSec: uptime})
	}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		machine, err = st.GetMachine(ctx, machine.ID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(machine.TelemetryJSON, `"uptime_sec":12`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("matching heartbeats were not processed")
		}
	}
	var timeout net.Error
	if env, err := readEnvelopeTimeout(t, ws, 150*time.Millisecond); !errors.As(err, &timeout) || !timeout.Timeout() || env != nil {
		t.Errorf("matching heartbeat must not send a frame: %v, %v", env, err)
	}
	wantReported, wantPersisted := initial, initial
	if wantTarget {
		wantReported = desired
	}
	if result == "applied" {
		wantPersisted = desired
	}
	status := hub.MachineSyncStatus(machine.ID, desired)
	if status.State != wantState || status.ReportedVersion != wantReported || machine.AppliedVersion != wantPersisted {
		t.Errorf("want state=%s reported=%d persisted=%d, got status=%+v persisted=%d", wantState, wantReported, wantPersisted, status, machine.AppliedVersion)
	}
	if result == "" {
		ws2 := srv.dial(t, nil)
		defer ws2.Close()
		sendEnvelope(t, ws2, protocol.TypeAuthHello, machine.ID, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: desired})
		if env, err := readEnvelopeTimeout(t, ws2, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
			t.Fatalf("reconnect auth.welcome: %v, %v", env, err)
		}
		if got := hub.MachineSyncStatus(machine.ID, desired); got.State != "pending" || got.ReportedVersion != 0 {
			t.Errorf("previous connection's heartbeat survived reconnect: %+v", got)
		}
	}
}

func TestHub_TrafficReportNoDesiredVersionChurn(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	const tok = "churn-tok"
	m := &domain.Machine{
		Name:      "edge-churn",
		TokenHash: crypto.HashToken(tok),
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	inb := &domain.Inbound{MachineID: m.ID, Tag: "vless-in", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	node := &domain.Node{InboundID: inb.ID, Name: "n1", ServerAddr: "1.2.3.4", ServerPort: 443, Rate: 1.0, Visible: true}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	grp := &domain.UserGroup{Name: "grp-churn"}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes: %v", err)
	}
	u := &domain.User{
		Username:          "quota-churn",
		GroupID:           grp.ID,
		TrafficLimitBytes: 1000,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	mCur, _ := st.GetMachine(ctx, m.ID)
	startDesired := mCur.DesiredVersion

	hub := NewHub(st, compiler.NewCompiler())
	defer func() { _ = hub.Close() }()

	srv := startInMemoryHubServer(t, hub)
	ws := srv.dial(t, nil)
	defer ws.Close()

	sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{
		MachineToken:   tok,
		AgentVersion:   "0.1.0",
		AppliedVersion: startDesired,
	})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}

	// Report 1: still under quota -> desired_version stays startDesired.
	sendEnvelope(t, ws, protocol.TypeTrafficReport, m.ID, protocol.TrafficReportPayload{
		ReportID: "rep-c1",
		Records:  []protocol.TrafficRecordPayload{{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 400, DownBytes: 100}},
	})
	if ack, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || ack.Type != protocol.TypeTrafficAck {
		t.Fatalf("ack1 failed: err=%v ack=%v", err, ack)
	}
	m1, _ := st.GetMachine(ctx, m.ID)
	if m1.DesiredVersion != startDesired {
		t.Fatalf("expected DesiredVersion=%d under quota, got %d", startDesired, m1.DesiredVersion)
	}

	// Report 2: pushes user over quota -> DesiredVersion bumps ONCE to startDesired+1.
	sendEnvelope(t, ws, protocol.TypeTrafficReport, m.ID, protocol.TrafficReportPayload{
		ReportID: "rep-c2",
		Records:  []protocol.TrafficRecordPayload{{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 300, DownBytes: 300}},
	})
	gotAck2, gotSync2 := false, false
	for !gotAck2 || !gotSync2 {
		env, err := readEnvelopeTimeout(t, ws, 2*time.Second)
		if err != nil {
			t.Fatalf("waiting for ack2 + sync2: %v", err)
		}
		if env.Type == protocol.TypeTrafficAck {
			gotAck2 = true
		} else if env.Type == protocol.TypeSyncDesiredState {
			gotSync2 = true
		}
	}
	m2, _ := st.GetMachine(ctx, m.ID)
	if m2.DesiredVersion != startDesired+1 {
		t.Fatalf("expected DesiredVersion=%d on exhaustion transition, got %d", startDesired+1, m2.DesiredVersion)
	}

	// Duplicate replay of rep-c2 must NOT bump DesiredVersion again.
	sendEnvelope(t, ws, protocol.TypeTrafficReport, m.ID, protocol.TrafficReportPayload{
		ReportID: "rep-c2",
		Records:  []protocol.TrafficRecordPayload{{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 300, DownBytes: 300}},
	})
	if ack, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || ack.Type != protocol.TypeTrafficAck {
		t.Fatalf("replay ack failed: err=%v ack=%v", err, ack)
	}
	m2Dup, _ := st.GetMachine(ctx, m.ID)
	if m2Dup.DesiredVersion != startDesired+1 {
		t.Fatalf("duplicate report bumped DesiredVersion to %d, want %d", m2Dup.DesiredVersion, startDesired+1)
	}

	// Report 3 for already-exhausted user must NOT bump DesiredVersion again.
	sendEnvelope(t, ws, protocol.TypeTrafficReport, m.ID, protocol.TrafficReportPayload{
		ReportID: "rep-c3",
		Records:  []protocol.TrafficRecordPayload{{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 100, DownBytes: 100}},
	})
	if ack, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || ack.Type != protocol.TypeTrafficAck {
		t.Fatalf("rep-c3 ack failed: err=%v ack=%v", err, ack)
	}
	if extra, err := readEnvelopeTimeout(t, ws, 150*time.Millisecond); err == nil {
		t.Fatalf("expected no sync.desired_state churn for already-inactive user, got %s", extra.Type)
	}
	m3, _ := st.GetMachine(ctx, m.ID)
	if m3.DesiredVersion != startDesired+1 {
		t.Fatalf("already-inactive report bumped DesiredVersion to %d, want %d", m3.DesiredVersion, startDesired+1)
	}
}

func TestHub_HeartbeatAndDisconnectPreserveLastError(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	const tok = "err-pres-tok"
	m := &domain.Machine{
		Name:      "edge-err-pres",
		TokenHash: crypto.HashToken(tok),
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	if _, err := st.BumpMachineDesiredVersion(ctx, m.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion: %v", err)
	}

	hub := NewHub(st, compiler.NewCompiler())
	defer func() { _ = hub.Close() }()

	srv := startInMemoryHubServer(t, hub)
	ws := srv.dial(t, nil)

	sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{
		MachineToken:   tok,
		AgentVersion:   "0.1.0",
		AppliedVersion: 0,
	})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("sync.desired_state failed: err=%v env=%v", err, env)
	}

	sendEnvelope(t, ws, protocol.TypeApplyResult, m.ID, protocol.ApplyResultPayload{
		DesiredVersion: 2,
		AppliedVersion: 0,
		Status:         "rolled_back",
		ErrorMessage:   "sing-box invalid tls config",
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := st.GetMachine(ctx, m.ID)
		if cur != nil && cur.LastError == "sing-box invalid tls config" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Send heartbeat telemetry immediately after apply_result error; LastError must remain intact.
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{
		UptimeSec:      77,
		SingboxAlive:   true,
		AppliedVersion: 0,
	})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := st.GetMachine(ctx, m.ID)
		if cur != nil && strings.Contains(cur.TelemetryJSON, "77") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	_ = ws.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := st.GetMachine(ctx, m.ID)
		if cur != nil && cur.Status == domain.MachineStatusOffline {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	got, err := st.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatalf("GetMachine: %v", err)
	}
	if got.LastError != "sing-box invalid tls config" {
		t.Fatalf("expected LastError preserved across heartbeat & disconnect, got %q", got.LastError)
	}
}

func TestHub_CompileDesiredStateIncludesNginxAndCerts(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	masterKey, err := crypto.DeriveKey("hub-nginx-compile-key")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	certSvc := cert.NewService(st, masterKey)
	comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	hub := NewHub(st, comp, WithCertBundleProvider(certSvc.BuildMachineCertsForInputs))
	defer func() { _ = hub.Close() }()

	m1 := &domain.Machine{
		Name:        "edge-nginx-hub",
		Region:      "US",
		Edge443Mode: domain.Edge443ModeNginxStreamSNI,
		TokenHash:   crypto.HashToken("tok-nginx-compile"),
	}
	if err := st.CreateMachine(ctx, m1); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	c1, err := certSvc.CreateCertificate(ctx, cert.CertificateInput{
		Domains:      []string{"decoy.hub.example.com"},
		ACMEProvider: "self_signed",
		IssueNow:     true,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	ncfg := &domain.NginxConfig{
		MachineID:        m1.ID,
		Kind:             domain.NginxKindHTTPSite,
		Name:             "hub-decoy",
		Domains:          []string{"decoy.hub.example.com"},
		ListenPorts:      []int{443},
		CertificateID:    &c1.ID,
		TemplateID:       compiler.NginxTemplateHTTPDecoy,
		TemplateVarsJSON: `{"upstream_url":"https://example.org"}`,
		Enabled:          true,
	}
	if err := st.CreateNginxConfig(ctx, ncfg); err != nil {
		t.Fatalf("CreateNginxConfig: %v", err)
	}

	payload, err := hub.CompileDesiredState(ctx, m1.ID)
	if err != nil {
		t.Fatalf("CompileDesiredState: %v", err)
	}
	if payload.Nginx == nil || len(payload.Nginx.Sites) != 1 {
		t.Fatalf("expected DesiredNginx with 1 site, got %+v", payload.Nginx)
	}
	if len(payload.Certs) != 1 || payload.Certs[0].ID != c1.ID {
		t.Fatalf("expected DesiredCerts containing %s, got %+v", c1.ID, payload.Certs)
	}

	// Switching to singbox_direct with an enabled TCP inbound on 443 must fail fast with domain.ErrConflict.
	m1.Edge443Mode = domain.Edge443ModeSingboxDirect
	if err := st.UpdateMachine(ctx, m1); err != nil {
		t.Fatalf("UpdateMachine(singbox_direct): %v", err)
	}
	inb := &domain.Inbound{
		MachineID:    m1.ID,
		Tag:          "vless-direct-443",
		Protocol:     domain.ProtocolVLESS,
		Listen:       "0.0.0.0",
		ListenPort:   443,
		TLSMode:      domain.TLSModeNone,
		SettingsJSON: `{}`,
		Enabled:      true,
	}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	if _, err := hub.CompileDesiredState(ctx, m1.ID); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("CompileDesiredState in singbox_direct 443 conflict = %v, want domain.ErrConflict", err)
	}
}

func TestHub_SendControlAction_RoundTripAndOffline(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	const tok = "ctrl-rpc-token"
	m := &domain.Machine{
		Name:      "edge-ctrl",
		Region:    "US",
		TokenHash: crypto.HashToken(tok),
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	hub := NewHub(st, compiler.NewCompiler())
	defer func() { _ = hub.Close() }()

	// 1. Offline machine -> ErrMachineOffline.
	if _, err := hub.SendControlAction(ctx, m.ID, "reload_nginx", nil); !errors.Is(err, ErrMachineOffline) {
		t.Fatalf("SendControlAction(offline) = %v, want ErrMachineOffline", err)
	}

	// Connect mock WS agent.
	srv := startInMemoryHubServer(t, hub)
	ws := srv.dial(t, nil)
	defer ws.Close()

	sendEnvelope(t, ws, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   tok,
		AgentVersion:   "0.2.0",
		AppliedVersion: 1,
	})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}

	// 2. Live WS round-trip.
	type ctrlRes struct {
		ack *protocol.ControlAckPayload
		err error
	}
	resCh := make(chan ctrlRes, 1)
	go func() {
		ack, err := hub.SendControlAction(ctx, m.ID, "reload_nginx", map[string]string{"reason": "test"})
		resCh <- ctrlRes{ack: ack, err: err}
	}()

	reqEnv, err := readEnvelopeTimeout(t, ws, 2*time.Second)
	if err != nil {
		t.Fatalf("read control.action: %v", err)
	}
	if reqEnv.Type != protocol.TypeControlAction {
		t.Fatalf("envelope type = %q, want %q", reqEnv.Type, protocol.TypeControlAction)
	}
	actionPayload, err := protocol.DecodePayload[protocol.ControlActionPayload](reqEnv)
	if err != nil {
		t.Fatalf("DecodePayload(control.action): %v", err)
	}
	if actionPayload.Action != "reload_nginx" || actionPayload.Params["reason"] != "test" || actionPayload.RequestID == "" {
		t.Fatalf("unexpected control.action payload: %+v", actionPayload)
	}

	sendEnvelope(t, ws, protocol.TypeControlAck, m.ID, protocol.ControlAckPayload{
		RequestID: actionPayload.RequestID,
		Action:    actionPayload.Action,
		Success:   true,
		Message:   "reloaded",
	})

	got := <-resCh
	if got.err != nil || got.ack == nil || !got.ack.Success || got.ack.Message != "reloaded" {
		t.Fatalf("SendControlAction round-trip = (%+v, %v)", got.ack, got.err)
	}

	// 3. Context timeout -> context.DeadlineExceeded and pendingCtrl cleaned up.
	timeoutCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := hub.SendControlAction(timeoutCtx, m.ID, "reload_nginx", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SendControlAction(timeout) = %v, want context.DeadlineExceeded", err)
	}
	// Drain the control.action frame that was written to the WS for the timed-out call.
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeControlAction {
		t.Fatalf("expected timed-out control.action frame on wire: err=%v env=%v", err, env)
	}
	hub.ctrlMu.Lock()
	pendingLen := len(hub.pendingCtrl)
	hub.ctrlMu.Unlock()
	if pendingLen != 0 {
		t.Fatalf("pendingCtrl not cleaned up after timeout: len=%d", pendingLen)
	}

	// 4. Mid-RPC disconnect -> ErrMachineOffline.
	disconnResCh := make(chan error, 1)
	go func() {
		_, err := hub.SendControlAction(ctx, m.ID, "check_status", nil)
		disconnResCh <- err
	}()
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeControlAction {
		t.Fatalf("read second control.action: %v env=%v", err, env)
	}
	_ = ws.Close()
	if err := <-disconnResCh; !errors.Is(err, ErrMachineOffline) {
		t.Fatalf("SendControlAction(mid-RPC disconnect) = %v, want ErrMachineOffline", err)
	}
	hub.ctrlMu.Lock()
	pendingLen = len(hub.pendingCtrl)
	hub.ctrlMu.Unlock()
	if pendingLen != 0 {
		t.Fatalf("pendingCtrl not cleaned up after disconnect: len=%d", pendingLen)
	}
}

func TestHub_NotifyMachineAndRollbackSuppressImmediateHeartbeatResync(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	const tok = "suppress-resync-tok"
	m := &domain.Machine{
		Name:      "edge-suppress-resync",
		TokenHash: crypto.HashToken(tok),
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	hub := NewHub(st, compiler.NewCompiler())
	defer func() { _ = hub.Close() }()

	srv := startInMemoryHubServer(t, hub)
	ws := srv.dial(t, nil)
	defer ws.Close()

	sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{
		MachineToken:   tok,
		AgentVersion:   "0.1.0",
		AppliedVersion: 1,
	})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}

	// 1. Bump DesiredVersion to 2 and push via NotifyMachine.
	if _, err := st.BumpMachineDesiredVersion(ctx, m.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion(2): %v", err)
	}
	if err := hub.NotifyMachine(ctx, m.ID); err != nil {
		t.Fatalf("NotifyMachine(2): %v", err)
	}
	env2, err := readEnvelopeTimeout(t, ws, 2*time.Second)
	if err != nil || env2.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("expected NotifyMachine sync.desired_state(2), got err=%v env=%v", err, env2)
	}

	// Immediate heartbeat with AppliedVersion=1 < DesiredVersion=2 must NOT trigger a duplicate v2 push.
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{
		UptimeSec:      5,
		AppliedVersion: 1,
	})
	// Also report rolled_back for v2 and send another heartbeat; still must NOT re-push v2 within cooldown.
	sendEnvelope(t, ws, protocol.TypeApplyResult, m.ID, protocol.ApplyResultPayload{
		DesiredVersion: 2,
		AppliedVersion: 1,
		Status:         "rolled_back",
		ErrorMessage:   "nginx -t failed",
	})
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{
		UptimeSec:      6,
		AppliedVersion: 1,
	})

	//Wait briefly for hub read loop to process those frames, then bump to v3 without NotifyMachine.
	// If any duplicate v2 had been enqueued, we would read DesiredVersion=2 before DesiredVersion=3.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := st.GetMachine(ctx, m.ID)
		if cur != nil && cur.LastError == "nginx -t failed" && strings.Contains(cur.TelemetryJSON, `"uptime_sec":6`) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if _, err := st.BumpMachineDesiredVersion(ctx, m.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion(3): %v", err)
	}
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{
		UptimeSec:      7,
		AppliedVersion: 1,
	})
	env3, err := readEnvelopeTimeout(t, ws, 2*time.Second)
	if err != nil || env3.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("expected sync.desired_state(3) after missed push, got err=%v env=%v", err, env3)
	}
	p3, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env3)
	if err != nil || p3.DesiredVersion != 3 {
		t.Fatalf("expected DesiredVersion=3 (no duplicate v2 in between), got %+v err=%v", p3, err)
	}
}

func TestHub_HookBusNodeOfflineOnlineAndTrafficEvents(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	grp := &domain.UserGroup{Name: "alert-grp", DefaultTrafficLimitBytes: 1000}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	u := &domain.User{
		Username:          "alice-alert",
		GroupID:           grp.ID,
		UUID:              "22222222-2222-2222-2222-222222222222",
		SubToken:          "sub-alice-alert",
		TrafficLimitBytes: 1000,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	const tok = "hub-hookbus-tok"
	m := &domain.Machine{Name: "edge-hooks", Region: "SG", TokenHash: crypto.HashToken(tok)}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	// Add an active traffic.anomaly rule with window_bytes_threshold=5000.
	rule := &domain.AlertRule{
		Name:          "Spike Alert",
		EventType:     domain.EventTrafficAnomaly,
		ThresholdJSON: `{"window_bytes_threshold":5000,"cooldown_sec":60}`,
		ChannelIDs:    []string{},
		Enabled:       true,
	}
	if err := st.CreateAlertRule(ctx, rule); err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}

	bus := entitlement.NewHookBus(64)
	defer bus.Close()

	var (
		mu     sync.Mutex
		events []domain.Event
	)
	unsub := bus.Subscribe(func(ev domain.Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	defer unsub()

	hub := NewHub(
		st,
		compiler.NewCompiler(),
		WithHookBus(bus),
		WithOfflineGracePeriod(150*time.Millisecond),
	)
	defer func() { _ = hub.Close() }()

	srv := startInMemoryHubServer(t, hub)
	ws1 := srv.dial(t, nil)

	sendEnvelope(t, ws1, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{
		MachineToken:   tok,
		AgentVersion:   "0.4.0",
		AppliedVersion: 1,
	})
	if env, err := readEnvelopeTimeout(t, ws1, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}

	// Traffic report 1: exhausts user quota (600+600=1200 >= 1000), under anomaly threshold (5000).
	sendEnvelope(t, ws1, protocol.TypeTrafficReport, m.ID, protocol.TrafficReportPayload{
		ReportID:    "rep-exceed",
		WindowStart: 100,
		WindowEnd:   200,
		Records: []protocol.TrafficRecordPayload{
			{UserUUID: u.UUID, UpBytes: 600, DownBytes: 600},
		},
	})
	if env, err := readEnvelopeTimeout(t, ws1, 2*time.Second); err != nil || env.Type != protocol.TypeTrafficAck {
		t.Fatalf("traffic.ack 1 failed: err=%v env=%v", err, env)
	}

	// Traffic report 2: user already exhausted (no duplicate EventTrafficExceeded),
	// but total bytes = 6000 >= 5000 -> triggers EventTrafficAnomaly.
	sendEnvelope(t, ws1, protocol.TypeTrafficReport, m.ID, protocol.TrafficReportPayload{
		ReportID:    "rep-anomaly",
		WindowStart: 200,
		WindowEnd:   300,
		Records: []protocol.TrafficRecordPayload{
			{UserUUID: u.UUID, UpBytes: 3000, DownBytes: 3000},
		},
	})
	if env, err := readEnvelopeTimeout(t, ws1, 2*time.Second); err != nil || env.Type != protocol.TypeTrafficAck {
		t.Fatalf("traffic.ack 2 failed: err=%v env=%v", err, env)
	}

	// Disconnect and wait past 150ms grace -> EventNodeOffline fires.
	_ = ws1.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		var hasOffline bool
		for _, ev := range events {
			if ev.Type == domain.EventNodeOffline {
				hasOffline = true
				break
			}
		}
		mu.Unlock()
		if hasOffline {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Reconnect -> EventNodeOnline fires.
	ws2 := srv.dial(t, nil)
	defer ws2.Close()
	sendEnvelope(t, ws2, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{
		MachineToken:   tok,
		AgentVersion:   "0.4.0",
		AppliedVersion: 1,
	})
	if env, err := readEnvelopeTimeout(t, ws2, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome 2 failed: err=%v env=%v", err, env)
	}

	deadline = time.Now().Add(2 * time.Second)
	var counts map[domain.EventType]int
	for time.Now().Before(deadline) {
		mu.Lock()
		counts = make(map[domain.EventType]int)
		for _, ev := range events {
			counts[ev.Type]++
		}
		mu.Unlock()
		if counts[domain.EventNodeOnline] == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if counts[domain.EventTrafficExceeded] != 1 {
		t.Fatalf("expected 1 EventTrafficExceeded, got %d (counts=%+v)", counts[domain.EventTrafficExceeded], counts)
	}
	if counts[domain.EventTrafficAnomaly] != 1 {
		t.Fatalf("expected 1 EventTrafficAnomaly, got %d (counts=%+v)", counts[domain.EventTrafficAnomaly], counts)
	}
	if counts[domain.EventNodeOffline] != 1 {
		t.Fatalf("expected 1 EventNodeOffline, got %d (counts=%+v)", counts[domain.EventNodeOffline], counts)
	}
	if counts[domain.EventNodeOnline] != 1 {
		t.Fatalf("expected 1 EventNodeOnline, got %d (counts=%+v)", counts[domain.EventNodeOnline], counts)
	}
}

func TestHub_TrafficAnomalyFirstWindowSpikeDoesNotPolluteEWMA(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	grp := &domain.UserGroup{Name: "ewma-grp", DefaultTrafficLimitBytes: 10000000}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	u := &domain.User{
		Username:          "ewma-user",
		GroupID:           grp.ID,
		UUID:              "33333333-3333-3333-3333-333333333333",
		SubToken:          "sub-ewma-user",
		TrafficLimitBytes: 10000000,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	const tok = "hub-ewma-tok"
	m := &domain.Machine{Name: "edge-ewma", Region: "US", TokenHash: crypto.HashToken(tok)}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	rule := &domain.AlertRule{
		Name:          "EWMA Anomaly Rule",
		EventType:     domain.EventTrafficAnomaly,
		ThresholdJSON: `{"window_bytes_threshold":10000,"baseline_multiplier":3.0,"min_baseline_samples":3,"min_anomaly_bytes":500,"cooldown_sec":1}`,
		ChannelIDs:    []string{},
		Enabled:       true,
	}
	if err := st.CreateAlertRule(ctx, rule); err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}

	bus := entitlement.NewHookBus(64)
	defer bus.Close()

	var (
		mu        sync.Mutex
		anomalies []domain.Event
	)
	unsub := bus.Subscribe(func(ev domain.Event) {
		if ev.Type == domain.EventTrafficAnomaly {
			mu.Lock()
			anomalies = append(anomalies, ev)
			mu.Unlock()
		}
	})
	defer unsub()

	hub := NewHub(st, compiler.NewCompiler(), WithHookBus(bus))
	defer func() { _ = hub.Close() }()

	srv := startInMemoryHubServer(t, hub)
	ws := srv.dial(t, nil)
	defer ws.Close()

	sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{
		MachineToken:   tok,
		AgentVersion:   "0.4.0",
		AppliedVersion: 1,
	})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}

	sendTraffic := func(reportID string, up, down int64) {
		sendEnvelope(t, ws, protocol.TypeTrafficReport, m.ID, protocol.TrafficReportPayload{
			ReportID:    reportID,
			WindowStart: 100,
			WindowEnd:   200,
			Records: []protocol.TrafficRecordPayload{
				{UserUUID: u.UUID, UpBytes: up, DownBytes: down},
			},
		})
		if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeTrafficAck {
			t.Fatalf("traffic.ack (%s) failed: err=%v env=%v", reportID, err, env)
		}
	}

	// Window 1: 12000 bytes (triggers static threshold >= 10000; must NOT seed EWMA baseline).
	sendTraffic("ewma-rep-1", 6000, 6000)
	// Windows 2..4: 3 normal windows of 1000 bytes each establish true EWMA = 1000.
	sendTraffic("ewma-rep-2", 500, 500)
	sendTraffic("ewma-rep-3", 500, 500)
	sendTraffic("ewma-rep-4", 500, 500)
	// Window 5: 3500 bytes (3.5x normal 1000 baseline >= 3.0x multiplier).
	sendTraffic("ewma-rep-5", 1750, 1750)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(anomalies)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(anomalies) != 2 {
		t.Fatalf("expected 2 traffic.anomaly events (first static spike + 3.5x baseline spike), got %d (%+v)", len(anomalies), anomalies)
	}
	if repID, _ := anomalies[1].Payload["report_id"].(string); repID != "ewma-rep-5" {
		t.Fatalf("expected 2nd anomaly for ewma-rep-5, got %+v", anomalies[1].Payload)
	}
	if base, _ := anomalies[1].Payload["baseline_bytes"].(int64); base != 1000 {
		t.Fatalf("expected baseline_bytes=1000 on 2nd anomaly, got %v", anomalies[1].Payload["baseline_bytes"])
	}
}

func TestHub_CloseConcurrentWithResyncAndTraffic(t *testing.T) {
	ctx := context.Background()
	for iter := 0; iter < 5; iter++ {
		st := openTestStore(t)

		grp := &domain.UserGroup{Name: "race-grp", DefaultTrafficLimitBytes: 100}
		if err := st.CreateUserGroup(ctx, grp); err != nil {
			t.Fatalf("CreateUserGroup: %v", err)
		}
		u := &domain.User{
			Username:          "race-user",
			GroupID:           grp.ID,
			UUID:              "44444444-4444-4444-4444-444444444444",
			SubToken:          "sub-race-user",
			TrafficLimitBytes: 100,
		}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser: %v", err)
		}

		const tok = "hub-close-race-tok"
		m := &domain.Machine{Name: "edge-close-race", Region: "JP", TokenHash: crypto.HashToken(tok)}
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		inb := &domain.Inbound{
			MachineID:    m.ID,
			Tag:          "vless-race",
			Protocol:     domain.ProtocolVLESS,
			Listen:       "0.0.0.0",
			ListenPort:   8443,
			TLSMode:      domain.TLSModeNone,
			SettingsJSON: `{}`,
			Enabled:      true,
		}
		if err := st.CreateInbound(ctx, inb); err != nil {
			t.Fatalf("CreateInbound: %v", err)
		}
		node := &domain.Node{
			InboundID:  inb.ID,
			Name:       "race-node",
			ServerAddr: "127.0.0.1",
			ServerPort: 8443,
			Rate:       1.0,
			Visible:    true,
		}
		if err := st.CreateNode(ctx, node); err != nil {
			t.Fatalf("CreateNode: %v", err)
		}
		if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
			t.Fatalf("SetGroupNodes: %v", err)
		}

		bus := entitlement.NewHookBus(64)
		hub := NewHub(st, compiler.NewCompiler(), WithHookBus(bus), WithOfflineGracePeriod(20*time.Millisecond))
		srv := startInMemoryHubServer(t, hub)

		ws := srv.dial(t, nil)
		sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{
			MachineToken:   tok,
			AgentVersion:   "0.4.0",
			AppliedVersion: 1,
		})
		if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
			t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
		}

		// Bump DesiredVersion so heartbeats trigger resync goroutines.
		if _, err := st.BumpMachineDesiredVersion(ctx, m.ID); err != nil {
			t.Fatalf("BumpMachineDesiredVersion: %v", err)
		}

		var senderWG sync.WaitGroup
		senderWG.Add(1)
		go func() {
			defer senderWG.Done()
			for i := 0; i < 6; i++ {
				_ = ws.WriteJSON(map[string]any{
					"v":          protocol.CurrentProtoVersion,
					"id":         "hb-" + string(rune('a'+i)),
					"type":       protocol.TypeHeartbeatTelemetry,
					"machine_id": m.ID,
					"ts":         time.Now().UTC().UnixMilli(),
					"payload": protocol.HeartbeatTelemetryPayload{
						UptimeSec:      int64(i + 1),
						AppliedVersion: 0,
					},
				})
				_ = ws.WriteJSON(map[string]any{
					"v":          protocol.CurrentProtoVersion,
					"id":         "tr-" + string(rune('a'+i)),
					"type":       protocol.TypeTrafficReport,
					"machine_id": m.ID,
					"ts":         time.Now().UTC().UnixMilli(),
					"payload": protocol.TrafficReportPayload{
						ReportID:    "race-rep-" + string(rune('a'+i)),
						WindowStart: 1,
						WindowEnd:   2,
						Records: []protocol.TrafficRecordPayload{
							{UserUUID: u.UUID, UpBytes: 80, DownBytes: 80},
						},
					},
				})
				time.Sleep(2 * time.Millisecond)
			}
		}()

		// Concurrently dial another connection and close Hub mid-flight.
		time.Sleep(5 * time.Millisecond)
		var dialWG sync.WaitGroup
		dialWG.Add(1)
		go func() {
			defer dialWG.Done()
			c, _, err := srv.dialer.Dial(srv.url, nil)
			if err == nil {
				_ = c.Close()
			}
		}()

		_ = hub.Close()
		_ = ws.Close()
		senderWG.Wait()
		dialWG.Wait()
		bus.Close()
	}
}

func TestHub_DisconnectMachineCancelsOfflineGraceTimerAndFireGuardsDeletedMachine(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	const tok = "disconnect-grace-tok"
	m := &domain.Machine{
		Name:      "edge-delete-during-grace",
		Region:    "US",
		PublicIP:  "203.0.113.55",
		TokenHash: crypto.HashToken(tok),
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	bus := entitlement.NewHookBus(64)
	defer bus.Close()

	var (
		mu      sync.Mutex
		offline []domain.Event
	)
	unsub := bus.Subscribe(func(ev domain.Event) {
		if ev.Type == domain.EventNodeOffline {
			mu.Lock()
			offline = append(offline, ev)
			mu.Unlock()
		}
	})
	defer unsub()

	hub := NewHub(st, compiler.NewCompiler(), WithHookBus(bus), WithOfflineGracePeriod(80*time.Millisecond))
	defer func() {
		if err := hub.Close(); err != nil {
			t.Fatalf("hub.Close: %v", err)
		}
	}()

	srv := startInMemoryHubServer(t, hub)
	ws := srv.dial(t, nil)
	sendEnvelope(t, ws, protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{
		MachineToken:   tok,
		AgentVersion:   "0.4.0",
		AppliedVersion: 1,
	})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}

	// Disconnect WS to start the offline grace timer, then wait until timer is armed.
	_ = ws.Close()
	deadline := time.Now().Add(2 * time.Second)
	armed := false
	for time.Now().Before(deadline) {
		hub.mu.RLock()
		_, armed = hub.offlineTimers[m.ID]
		hub.mu.RUnlock()
		if armed {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !armed {
		t.Fatal("expected offline grace timer to be armed after WS disconnect")
	}

	// Delete machine & call DisconnectMachine before grace expires.
	if err := st.DeleteMachine(ctx, m.ID); err != nil {
		t.Fatalf("DeleteMachine: %v", err)
	}
	hub.DisconnectMachine(m.ID)

	hub.mu.RLock()
	_, stillTimer := hub.offlineTimers[m.ID]
	_, stillAlerted := hub.offlineAlerted[m.ID]
	_, stillMeta := hub.machineMeta[m.ID]
	hub.mu.RUnlock()
	if stillTimer || stillAlerted || stillMeta {
		t.Fatalf("expected offline state cleaned up by DisconnectMachine: timer=%v alerted=%v meta=%v", stillTimer, stillAlerted, stillMeta)
	}

	// Wait well past the grace window; no EventNodeOffline may fire.
	time.Sleep(160 * time.Millisecond)
	mu.Lock()
	gotOffline := len(offline)
	mu.Unlock()
	if gotOffline != 0 {
		t.Fatalf("expected 0 EventNodeOffline alerts after DisconnectMachine, got %d", gotOffline)
	}

	// Directly verify fireOfflineAlert aborts when machine no longer exists in store
	// (guards race where timer fires concurrently with DeleteMachine).
	m2 := &domain.Machine{
		Name:      "edge-deleted-direct-fire",
		Region:    "JP",
		PublicIP:  "203.0.113.56",
		TokenHash: crypto.HashToken("direct-fire-tok"),
	}
	if err := st.CreateMachine(ctx, m2); err != nil {
		t.Fatalf("CreateMachine(m2): %v", err)
	}
	if err := st.DeleteMachine(ctx, m2.ID); err != nil {
		t.Fatalf("DeleteMachine(m2): %v", err)
	}
	hub.mu.Lock()
	hub.offlineGen[m2.ID] = 1
	hub.machineMeta[m2.ID] = machineSummary{name: m2.Name, region: m2.Region, publicIP: m2.PublicIP}
	hub.mu.Unlock()

	hub.fireOfflineAlert(m2.ID, 1)

	// Give HookBus a moment to dispatch any published event.
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	gotAfterDirect := len(offline)
	mu.Unlock()
	if gotAfterDirect != 0 {
		t.Fatalf("expected fireOfflineAlert to abort for deleted machine, got %d events", gotAfterDirect)
	}
	hub.mu.RLock()
	alertedM2 := hub.offlineAlerted[m2.ID]
	hub.mu.RUnlock()
	if alertedM2 {
		t.Fatal("expected offlineAlerted[m2.ID] to remain false when machine is deleted")
	}
}

func TestHub_QUICMuxReconnectCertBundleAndNetTune(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	masterKey, err := crypto.DeriveKey("hub-v7-master-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	const entryTok = "tok-v7-entry"
	const targetTok = "tok-v7-target"
	entryM := &domain.Machine{
		Name:           "v7-entry",
		Region:         "US",
		PublicIP:       "203.0.113.77",
		TokenHash:      crypto.HashToken(entryTok),
		NetTuneProfile: domain.NetTuneProfileBBRFQ,
		DesiredVersion: 3,
	}
	targetM := &domain.Machine{
		Name:           "v7-target",
		Region:         "CN",
		TokenHash:      crypto.HashToken(targetTok),
		NetTuneProfile: domain.NetTuneProfileBBRCake,
		DesiredVersion: 2,
	}
	for _, m := range []*domain.Machine{entryM, targetM} {
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine(%s): %v", m.Name, err)
		}
	}

	inb := &domain.Inbound{
		MachineID:  targetM.ID,
		Tag:        "nat-hy2",
		Protocol:   domain.ProtocolHysteria2,
		Listen:     "127.0.0.1",
		ListenPort: 25443,
		TLSMode:    domain.TLSModeACMECert,
		Enabled:    true,
	}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	certSvc := cert.NewService(st, masterKey)
	issuedPair, err := cert.GenerateSelfSigned([]string{"quic.v7.example"}, 90)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	createdCert, err := certSvc.CreateCertificate(ctx, cert.CertificateInput{
		Domains:       []string{"quic.v7.example"},
		ACMEProvider:  "manual",
		ChallengeType: "manual",
		CertPEM:       issuedPair.CertPEM,
		KeyPEM:        issuedPair.KeyPEM,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	enc, err := compiler.EncryptTunnelSecrets(masterKey, compiler.TunnelSecretBundle{
		SharedToken: "quic-v7-secret",
	})
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets: %v", err)
	}
	tun := &domain.ReverseTunnel{
		Name:                "v7-quic-tun",
		EntryMachineID:      entryM.ID,
		TargetMachineID:     targetM.ID,
		Transport:           domain.TunnelTransportQUICMux,
		EntryListenEndpoint: "quic://quic.v7.example:29443",
		EntryBindAddr:       "0.0.0.0:29443",
		EntryLocalPort:      18443,
		TargetInboundID:     inb.ID,
		CertificateID:       &createdCert.ID,
		Protocols:           domain.TunnelProtocolAuto,
		SecretEnc:           enc,
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, tun); err != nil {
		t.Fatalf("CreateReverseTunnel: %v", err)
	}

	comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	hub := NewHub(st, comp, WithMasterKey(masterKey), WithCertBundleProvider(certSvc.BuildMachineCertsForInputs))
	defer func() { _ = hub.Close() }()

	srv := startInMemoryHubServer(t, hub)

	// Reconnect entry with AppliedVersion == DesiredVersion -> NeedFullSync MUST be true for active quic_mux!
	wsEntry := srv.dial(t, nil)
	sendEnvelope(t, wsEntry, protocol.TypeAuthHello, entryM.ID, protocol.AuthHelloPayload{
		MachineToken:   entryTok,
		AgentVersion:   "0.6.0",
		AppliedVersion: entryM.DesiredVersion,
	})
	welcomeEnv, err := readEnvelopeTimeout(t, wsEntry, 2*time.Second)
	if err != nil || welcomeEnv.Type != protocol.TypeAuthWelcome {
		t.Fatalf("entry auth.welcome failed: err=%v env=%v", err, welcomeEnv)
	}
	welcome, err := protocol.DecodePayload[protocol.AuthWelcomePayload](welcomeEnv)
	if err != nil || !welcome.NeedFullSync {
		t.Fatalf("expected NeedFullSync=true for active quic_mux tunnel, got %+v err=%v", welcome, err)
	}

	syncEnv, err := readEnvelopeTimeout(t, wsEntry, 2*time.Second)
	if err != nil || syncEnv.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("entry sync.desired_state failed: err=%v env=%v", err, syncEnv)
	}
	syncPayload, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](syncEnv)
	if err != nil {
		t.Fatalf("DecodePayload SyncDesiredState: %v", err)
	}
	if syncPayload.NetTune == nil || syncPayload.NetTune.Profile != "bbr_fq" {
		t.Fatalf("expected NetTune=bbr_fq on entry, got %+v", syncPayload.NetTune)
	}
	if len(syncPayload.Certs) != 1 || syncPayload.Certs[0].ID != createdCert.ID {
		t.Fatalf("expected tunnel certificate bundled into entry DesiredCerts, got %+v", syncPayload.Certs)
	}
	if len(syncPayload.Tunnels) != 1 || syncPayload.Tunnels[0].Transport != "quic_mux" ||
		syncPayload.Tunnels[0].CertPath == "" || syncPayload.Tunnels[0].KeyPath == "" {
		t.Fatalf("expected quic_mux DesiredTunnel with CertPath/KeyPath, got %+v", syncPayload.Tunnels)
	}

	// A failure belongs to this connection's sync, even if hello reported the same version.
	const applyError = "fixture reconnect apply failed"
	sendEnvelope(t, wsEntry, protocol.TypeApplyResult, entryM.ID, protocol.ApplyResultPayload{
		DesiredVersion: entryM.DesiredVersion, AppliedVersion: entryM.DesiredVersion, Status: "rolled_back", ErrorMessage: applyError,
	})
	// Send heartbeat with NetTune* telemetry and verify persistence in telemetry_json.
	sendEnvelope(t, wsEntry, protocol.TypeHeartbeatTelemetry, entryM.ID, protocol.HeartbeatTelemetryPayload{
		UptimeSec:      100,
		AppliedVersion: entryM.DesiredVersion,
		NetTuneProfile: "bbr_fq",
		NetTuneCC:      "bbr",
		NetTuneQdisc:   "fq",
		NetTuneRmemMax: 16777216,
		NetTuneNote:    "applied",
	})
	deadline := time.Now().Add(2 * time.Second)
	persisted := false
	for time.Now().Before(deadline) {
		mGot, _ := st.GetMachine(ctx, entryM.ID)
		if mGot != nil && strings.Contains(mGot.TelemetryJSON, `"net_tune_cc":"bbr"`) &&
			strings.Contains(mGot.TelemetryJSON, `"net_tune_rmem_max":16777216`) {
			if got := hub.MachineSyncStatus(entryM.ID, entryM.DesiredVersion); mGot.LastError != applyError || got.State != "failed" {
				t.Errorf("same-version failure lost after reconnect or heartbeat: %+v, last error=%q", got, mGot.LastError)
			}
			persisted = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !persisted {
		t.Fatal("expected NetTune* telemetry fields persisted in machines.telemetry_json")
	}
}
