package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/agent/dnsmgr"
	"edgelink/internal/agent/nginx"
	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
)

type mockDriver struct {
	mu           sync.Mutex
	applyCalls   int
	reloadCalls  int
	stopCalls    int
	lastConfig   []byte
	lastSHA      string
	running      bool
	version      string
	applyErr     error
	reloadErr    error
	statsQueue   [][]domain.TrafficUsageRecord
	appliedConfs [][]byte
}

func (m *mockDriver) ApplyConfig(_ context.Context, configJSON []byte, sha256Hex string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applyCalls++
	if m.applyErr != nil {
		return m.applyErr
	}
	if norm := strings.ToLower(strings.TrimSpace(sha256Hex)); norm != "" {
		actual := shaHex(configJSON)
		if actual != norm {
			return fmt.Errorf("%w: sing-box config sha256 mismatch (want %s, got %s)", domain.ErrInvalidInput, norm, actual)
		}
	}
	m.lastConfig = append([]byte(nil), configJSON...)
	m.lastSHA = sha256Hex
	m.running = true
	m.appliedConfs = append(m.appliedConfs, append([]byte(nil), configJSON...))
	return nil
}

func (m *mockDriver) Reload(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadCalls++
	return m.reloadErr
}

func (m *mockDriver) Stats(_ context.Context) ([]domain.TrafficUsageRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.statsQueue) == 0 {
		return nil, nil
	}
	next := m.statsQueue[0]
	m.statsQueue = m.statsQueue[1:]
	return next, nil
}

func (m *mockDriver) Status(_ context.Context) (domain.CoreStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return domain.CoreStatus{
		Running:      m.running,
		PID:          4242,
		Version:      m.version,
		ConfigSHA256: m.lastSHA,
	}, nil
}

func (m *mockDriver) Stop(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopCalls++
	m.running = false
	return nil
}

func (m *mockDriver) Version(_ context.Context) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version
}

func (m *mockDriver) enqueueStats(recs []domain.TrafficUsageRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statsQueue = append(m.statsQueue, recs)
}

func (m *mockDriver) snapshot() (applyCalls int, running bool, lastSHA string, stopCalls int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.applyCalls, m.running, m.lastSHA, m.stopCalls
}

func waitCond(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestResolveStatePathsAndNormalizeWSURL(t *testing.T) {
	dir := t.TempDir()

	// Explicit .json file path
	d, f := ResolveStatePaths(filepath.Join(dir, "custom.json"), "")
	if d != dir || f != filepath.Join(dir, "custom.json") {
		t.Fatalf("got (%q, %q)", d, f)
	}

	// Dir-like StatePath (existing dir, trailing sep, or no .json extension)
	d2, f2 := ResolveStatePaths(dir, "")
	if d2 != dir || f2 != filepath.Join(dir, "state.json") {
		t.Fatalf("existing dir got (%q, %q)", d2, f2)
	}
	d3, f3 := ResolveStatePaths(filepath.Join(dir, "sub")+"/", "")
	if d3 != filepath.Join(dir, "sub") || f3 != filepath.Join(dir, "sub", "state.json") {
		t.Fatalf("trailing slash got (%q, %q)", d3, f3)
	}
	d4, f4 := ResolveStatePaths(filepath.Join(dir, "agentdir"), "")
	if d4 != filepath.Join(dir, "agentdir") || f4 != filepath.Join(dir, "agentdir", "state.json") {
		t.Fatalf("no-ext dir got (%q, %q)", d4, f4)
	}

	// StateDir fallback
	d5, f5 := ResolveStatePaths("", dir)
	if d5 != dir || f5 != filepath.Join(dir, "state.json") {
		t.Fatalf("StateDir got (%q, %q)", d5, f5)
	}

	cases := []struct {
		in   string
		want string
	}{
		{"http://127.0.0.1:8080", "ws://127.0.0.1:8080/agent/ws"},
		{"https://panel.example.com/", "wss://panel.example.com/agent/ws"},
		{"ws://127.0.0.1:8080/agent/ws", "ws://127.0.0.1:8080/agent/ws"},
		{"wss://panel.example.com/prefix/agent/ws", "wss://panel.example.com/prefix/agent/ws"},
	}
	for _, tc := range cases {
		got, err := NormalizeWSURL(tc.in)
		if err != nil {
			t.Fatalf("NormalizeWSURL(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeWSURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestClient_StartupOfflineAutonomy(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	cfgBytes := []byte(`{"inbounds":[{"tag":"vless-in","type":"vless"}]}`)
	sha := shaHex(cfgBytes)

	seed := LocalState{
		MachineID:      "mach-1",
		AppliedVersion: 3,
		SingboxSHA256:  sha,
		SingboxConfig:  cfgBytes,
	}
	raw, _ := json.Marshal(seed)
	if err := os.WriteFile(stateFile, raw, 0o600); err != nil {
		t.Fatalf("write seed state.json: %v", err)
	}

	drv := &mockDriver{}
	cl, err := NewClient(Config{
		ServerURL:    "http://127.0.0.1:1", // unreachable
		MachineToken: "tok-offline",
		StatePath:    stateFile,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 100 * time.Millisecond,
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cl.Run(ctx)
	}()

	waitCond(t, 3*time.Second, func() bool {
		calls, running, gotSHA, _ := drv.snapshot()
		return calls == 1 && running && gotSHA == sha
	}, "startup ApplyConfig from pre-seeded state.json while server unreachable")

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run exit: %v", err)
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "tcp" }
func (pipeAddr) String() string  { return "127.0.0.1:8080" }

type pipeListener struct {
	mu     sync.Mutex
	closed bool
	ch     chan net.Conn
	done   chan struct{}
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:   make(chan net.Conn, 16),
		done: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		close(l.done)
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}
	clientConn, serverConn := net.Pipe()
	select {
	case l.ch <- serverConn:
		return clientConn, nil
	case <-l.done:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, ctx.Err()
	}
}

type mockHub struct {
	srv            *http.Server
	ln             *pipeListener
	url            string
	upgrader       websocket.Upgrader
	mu             sync.Mutex
	conns          []*websocket.Conn
	headers        []http.Header
	received       []*protocol.Envelope
	autoWelcome    bool
	autoAck        bool
	trafficAckHook func(rep protocol.TrafficReportPayload) (reply bool, accepted bool)
}

func newMockHub(t *testing.T) *mockHub {
	t.Helper()
	ln := newPipeListener()
	h := &mockHub{
		ln:          ln,
		url:         "http://" + ln.Addr().String(),
		upgrader:    websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		autoWelcome: true,
		autoAck:     false,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := h.upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		h.mu.Lock()
		h.headers = append(h.headers, r.Header.Clone())
		h.conns = append(h.conns, conn)
		autoWelcome := h.autoWelcome
		h.mu.Unlock()

		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			env, err := protocol.DecodeEnvelope(data)
			if err != nil {
				continue
			}
			h.mu.Lock()
			h.received = append(h.received, env)
			autoAck := h.autoAck
			ackHook := h.trafficAckHook
			h.mu.Unlock()

			if env.Type == protocol.TypeAuthHello && autoWelcome {
				wEnv, _ := protocol.NewEnvelope(protocol.TypeAuthWelcome, "mach-test", protocol.AuthWelcomePayload{
					MachineID:            "mach-test",
					HeartbeatIntervalSec: 60, // test explicit override stays honored
					NeedFullSync:         false,
					DesiredVersion:       1,
				})
				wb, _ := protocol.EncodeEnvelope(wEnv)
				_ = conn.WriteMessage(websocket.TextMessage, wb)
			} else if env.Type == protocol.TypeTrafficReport {
				rep, err := protocol.DecodePayload[protocol.TrafficReportPayload](env)
				if err == nil {
					if ackHook != nil {
						if reply, accepted := ackHook(rep); reply {
							ackEnv, _ := protocol.NewEnvelope(protocol.TypeTrafficAck, "mach-test", protocol.TrafficAckPayload{
								ReportID: rep.ReportID,
								Accepted: accepted,
							})
							ab, _ := protocol.EncodeEnvelope(ackEnv)
							_ = conn.WriteMessage(websocket.TextMessage, ab)
						}
					} else if autoAck {
						ackEnv, _ := protocol.NewEnvelope(protocol.TypeTrafficAck, "mach-test", protocol.TrafficAckPayload{
							ReportID: rep.ReportID,
							Accepted: true,
						})
						ab, _ := protocol.EncodeEnvelope(ackEnv)
						_ = conn.WriteMessage(websocket.TextMessage, ab)
					}
				}
			}
		}
	})
	h.srv = &http.Server{Handler: mux}
	go func() {
		_ = h.srv.Serve(ln)
	}()
	t.Cleanup(func() {
		h.mu.Lock()
		for _, c := range h.conns {
			_ = c.Close()
		}
		h.mu.Unlock()
		_ = h.srv.Close()
		_ = ln.Close()
	})
	return h
}

func (h *mockHub) dialer() *websocket.Dialer {
	return &websocket.Dialer{
		HandshakeTimeout: 5 * time.Second,
		NetDialContext:   h.ln.DialContext,
	}
}

func (h *mockHub) sendToLatest(t *testing.T, msgType string, payload any) {
	t.Helper()
	env, err := protocol.NewEnvelope(msgType, "mach-test", payload)
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}
	b, err := protocol.EncodeEnvelope(env)
	if err != nil {
		t.Fatalf("EncodeEnvelope: %v", err)
	}
	h.mu.Lock()
	var conn *websocket.Conn
	if len(h.conns) > 0 {
		conn = h.conns[len(h.conns)-1]
	}
	h.mu.Unlock()
	if conn == nil {
		t.Fatal("no active connection in mockHub")
	}
	if err := conn.WriteMessage(websocket.TextMessage, b); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
}

func (h *mockHub) findEnvelopes(msgType string) []*protocol.Envelope {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []*protocol.Envelope
	for _, e := range h.received {
		if e.Type == msgType {
			out = append(out, e)
		}
	}
	return out
}

func (h *mockHub) closeAllConns() {
	h.mu.Lock()
	conns := append([]*websocket.Conn(nil), h.conns...)
	h.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestClient_AuthSyncDedupRollbackAndPermissions(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "sub", "state.json")
	certPath := filepath.Join(dir, "certs", "edge.crt")
	keyPath := filepath.Join(dir, "certs", "edge.key")

	drv := &mockDriver{version: "sing-box version 1.11.0-mock"}
	cl, err := NewClient(Config{
		ServerURL:         hub.url, // http:// -> ws://.../agent/ws
		MachineToken:      "secret-machine-token",
		StatePath:         stateFile,
		HeartbeatInterval: 80 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()

	// 1. Verify WS upgrade auth headers + auth.hello + heartbeat.telemetry honoring explicit 80ms interval.
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeHeartbeatTelemetry)) >= 2
	}, "auth.hello, auth.welcome, and periodic heartbeat.telemetry")

	hub.mu.Lock()
	hdr := hub.headers[0]
	hub.mu.Unlock()
	if hdr.Get("Authorization") != "Bearer secret-machine-token" {
		t.Fatalf("Authorization header = %q", hdr.Get("Authorization"))
	}
	if hdr.Get("X-Machine-Token") != "secret-machine-token" {
		t.Fatalf("X-Machine-Token header = %q", hdr.Get("X-Machine-Token"))
	}

	hellos := hub.findEnvelopes(protocol.TypeAuthHello)
	helloPayload, err := protocol.DecodePayload[protocol.AuthHelloPayload](hellos[0])
	if err != nil {
		t.Fatalf("DecodePayload hello: %v", err)
	}
	if helloPayload.MachineToken != "secret-machine-token" || helloPayload.SingboxVersion != "sing-box version 1.11.0-mock" {
		t.Fatalf("unexpected auth.hello payload: %+v", helloPayload)
	}

	// 2. sync.desired_state -> apply.result (applied) + Certs write.
	goodCfg := []byte(`{"inbounds":[{"tag":"good-v1"}]}`)
	goodSHA := shaHex(goodCfg)
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 5,
		Certs: []protocol.DesiredCert{
			{ID: "c1", CertPEM: "CERT-PEM", KeyPEM: "KEY-PEM", PathCert: certPath, PathKey: keyPath},
		},
		Singbox: &protocol.DesiredSingbox{
			ConfigJSON: goodCfg,
			SHA256:     goodSHA,
		},
	})

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
	}, "apply.result for v5")

	res1, err := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[0])
	if err != nil {
		t.Fatalf("decode apply.result 1: %v", err)
	}
	if res1.Status != "applied" || res1.AppliedVersion != 5 {
		t.Fatalf("expected applied v5, got %+v", res1)
	}

	// Verify state.json & cert file contents and 0600 permissions on POSIX.
	stInfo, err := os.Stat(stateFile)
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if runtime.GOOS != "windows" && stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("state.json mode = %o, want 0600", stInfo.Mode().Perm())
	}
	if keyInfo, err := os.Stat(keyPath); err != nil {
		t.Fatalf("stat key: %v", err)
	} else if runtime.GOOS != "windows" && keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 0600", keyInfo.Mode().Perm())
	}

	// 3. SHA-256 dedup: pushing v6 with identical SHA skips driver.ApplyConfig.
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 6,
		Singbox: &protocol.DesiredSingbox{
			ConfigJSON: goodCfg,
			SHA256:     goodSHA,
		},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
	}, "apply.result for dedup v6")

	callsAfterDedup, _, _, _ := drv.snapshot()
	if callsAfterDedup != 1 {
		t.Fatalf("expected ApplyConfig to be skipped on SHA dedup (calls=%d)", callsAfterDedup)
	}

	// 4. Faulty config -> apply.result (rolled_back) AND state.json NOT overwritten.
	drv.mu.Lock()
	drv.applyErr = errors.New("sing-box check failed: faulty-inbound-marker")
	drv.mu.Unlock()

	badCfg := []byte(`{"inbounds":[{"tag":"faulty-inbound-marker"}]}`)
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 7,
		Singbox: &protocol.DesiredSingbox{
			ConfigJSON: badCfg,
			SHA256:     shaHex(badCfg),
		},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 3
	}, "apply.result for rollback v7")

	res3, err := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[2])
	if err != nil {
		t.Fatalf("decode apply.result 3: %v", err)
	}
	if res3.Status != "rolled_back" || res3.AppliedVersion != 6 {
		t.Fatalf("expected rolled_back keeping v6, got %+v", res3)
	}

	diskState, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	if strings.Contains(string(diskState), "faulty-inbound-marker") {
		t.Fatal("state.json was overwritten with failed config")
	}

	// 5. control.action & ops.session_open keep WS alive.
	hub.sendToLatest(t, protocol.TypeControlAction, protocol.ControlActionPayload{
		RequestID: "req-1",
		Action:    "check_status",
	})
	hub.sendToLatest(t, protocol.TypeOpsSessionOpen, protocol.OpsSessionOpenPayload{
		SessionID: "sess-1",
		Mode:      "web_pty",
		TTLSec:    60,
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeControlAck)) >= 1
	}, "control.ack")

	// 6. Clean Close() does not stop CoreDriver.
	if err := cl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-runDone; err != nil {
		t.Fatalf("Run return: %v", err)
	}
	_, running, _, stopCalls := drv.snapshot()
	if !running || stopCalls != 0 {
		t.Fatalf("expected CoreDriver still running after Client.Close (running=%v, stopCalls=%d)", running, stopCalls)
	}
}

func TestClient_TrafficBufferOfflineReplayAndAck(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	drv := &mockDriver{running: true}
	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-traffic",
		StatePath:         stateFile,
		HeartbeatInterval: 200 * time.Millisecond,
		TrafficInterval:   40 * time.Millisecond,
		MaxPendingReports: 2, // test bounded ring buffer
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      80 * time.Millisecond,
		Dialer:            hub.dialer(),
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()

	// Wait for initial WS connection.
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
	}, "initial auth.hello")

	// Enqueue traffic batch #1; mockHub has autoAck=false so it stays un-acked in state.json.
	drv.enqueueStats([]domain.TrafficUsageRecord{
		{UserUUID: "u-1", InboundTag: "vless-in", UpBytes: 100, DownBytes: 200},
	})

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeTrafficReport)) >= 1
	}, "traffic.report #1")

	// Verify state.json holds the un-acked report.
	waitCond(t, 2*time.Second, func() bool {
		b, err := os.ReadFile(stateFile)
		if err != nil {
			return false
		}
		var st LocalState
		if json.Unmarshal(b, &st) != nil {
			return false
		}
		return len(st.PendingTraffic) == 1
	}, "state.json persists un-acked traffic report")

	// Force disconnect and pause auto-welcome briefly? Even simpler: close conns while collecting offline stats,
	// enable autoAck before reconnect, and verify un-acked reports are replayed and cleared!
	hub.mu.Lock()
	hub.autoAck = true
	hub.mu.Unlock()
	hub.closeAllConns()

	// Enqueue 2 more batches while reconnecting (ring cap = 2 keeps newest 2, or replays all buffered).
	drv.enqueueStats([]domain.TrafficUsageRecord{
		{UserUUID: "u-2", InboundTag: "vless-in", UpBytes: 300, DownBytes: 400},
	})

	waitCond(t, 5*time.Second, func() bool {
		// Wait until reconnected AND all pending traffic reports have been acked & cleared from state.json.
		if len(hub.findEnvelopes(protocol.TypeAuthHello)) < 2 {
			return false
		}
		b, err := os.ReadFile(stateFile)
		if err != nil {
			return false
		}
		var st LocalState
		if json.Unmarshal(b, &st) != nil {
			return false
		}
		return len(st.PendingTraffic) == 0 && len(hub.findEnvelopes(protocol.TypeTrafficReport)) >= 3
	}, "replayed traffic reports after reconnect and cleared state.json after traffic.ack")

	cancel()
	<-runDone
}

func TestClient_TrafficAckRejectedRetriesInSameSession(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	var acceptNext atomic.Bool
	var reportAttempts sync.Map // reportID -> *atomic.Int32
	var rejectedCount atomic.Int32
	var acceptedCount atomic.Int32

	hub.mu.Lock()
	hub.trafficAckHook = func(rep protocol.TrafficReportPayload) (bool, bool) {
		val, _ := reportAttempts.LoadOrStore(rep.ReportID, &atomic.Int32{})
		val.(*atomic.Int32).Add(1)
		if !acceptNext.Load() {
			rejectedCount.Add(1)
			return true, false
		}
		acceptedCount.Add(1)
		return true, true
	}
	hub.mu.Unlock()

	drv := &mockDriver{running: true}
	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-ack-retry",
		StatePath:         stateFile,
		HeartbeatInterval: 250 * time.Millisecond,
		TrafficInterval:   35 * time.Millisecond,
		ReconnectMin:      100 * time.Millisecond,
		ReconnectMax:      200 * time.Millisecond,
		Dialer:            hub.dialer(),
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) == 1
	}, "single WS session established")

	// Enqueue one traffic batch; server initially replies Accepted: false.
	drv.enqueueStats([]domain.TrafficUsageRecord{
		{UserUUID: "u-retry", InboundTag: "vless-in", UpBytes: 512, DownBytes: 1024},
	})

	waitCond(t, 3*time.Second, func() bool {
		if rejectedCount.Load() < 1 {
			return false
		}
		b, err := os.ReadFile(stateFile)
		if err != nil {
			return false
		}
		var st LocalState
		if json.Unmarshal(b, &st) != nil {
			return false
		}
		return len(st.PendingTraffic) == 1
	}, "initial traffic.report rejected and preserved in state.json")

	// Simulate server recovery while keeping the SAME WebSocket session open
	// and without generating any new Stats records.
	acceptNext.Store(true)

	deadline := time.Now().Add(3 * time.Second)
	cleared := false
	for time.Now().Before(deadline) {
		if acceptedCount.Load() >= 1 {
			if b, err := os.ReadFile(stateFile); err == nil {
				var st LocalState
				if json.Unmarshal(b, &st) == nil && len(st.PendingTraffic) == 0 {
					cleared = true
					break
				}
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !cleared {
		rawState, _ := os.ReadFile(stateFile)
		t.Fatalf("timed out waiting for retry & state clear: rejected=%d accepted=%d hellos=%d reports=%d state=%s",
			rejectedCount.Load(), acceptedCount.Load(),
			len(hub.findEnvelopes(protocol.TypeAuthHello)),
			len(hub.findEnvelopes(protocol.TypeTrafficReport)),
			string(rawState))
	}

	if hellos := len(hub.findEnvelopes(protocol.TypeAuthHello)); hellos != 1 {
		t.Fatalf("expected retry in same WS session (auth.hello count = %d, want 1)", hellos)
	}

	reports := hub.findEnvelopes(protocol.TypeTrafficReport)
	if len(reports) < 2 {
		t.Fatalf("expected at least 2 traffic.report attempts for same report, got %d", len(reports))
	}
	var firstID string
	for _, env := range reports {
		rep, err := protocol.DecodePayload[protocol.TrafficReportPayload](env)
		if err != nil {
			t.Fatalf("decode traffic.report: %v", err)
		}
		if firstID == "" {
			firstID = rep.ReportID
		} else if rep.ReportID != firstID {
			t.Fatalf("expected same ReportID retried, got %q vs %q", firstID, rep.ReportID)
		}
	}

	cancel()
	<-runDone
}

func TestClient_IgnoresStaleDesiredStateVersion(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	drv := &mockDriver{}
	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-stale-desired",
		StatePath:         stateFile,
		HeartbeatInterval: 200 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
	}, "auth.hello")

	// Apply v5 first.
	cfgV5 := []byte(`{"inbounds":[{"tag":"v5-in"}]}`)
	shaV5 := shaHex(cfgV5)
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 5,
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfgV5, SHA256: shaV5},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
	}, "apply.result v5")

	// Push stale out-of-order v4 with different config.
	cfgV4 := []byte(`{"inbounds":[{"tag":"stale-v4-in"}]}`)
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 4,
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfgV4, SHA256: shaHex(cfgV4)},
	})

	// Follow with v6 so we know readerLoop processed v4 before v6.
	cfgV6 := []byte(`{"inbounds":[{"tag":"v6-in"}]}`)
	shaV6 := shaHex(cfgV6)
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 6,
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfgV6, SHA256: shaV6},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
	}, "apply.result v6")

	calls, _, lastSHA, _ := drv.snapshot()
	if calls != 2 || lastSHA != shaV6 {
		t.Fatalf("expected exactly 2 ApplyConfig calls (v5, v6) skipping stale v4, got calls=%d lastSHA=%s", calls, lastSHA)
	}

	rawState, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	var st LocalState
	if err := json.Unmarshal(rawState, &st); err != nil {
		t.Fatalf("unmarshal state.json: %v", err)
	}
	if st.AppliedVersion != 6 || st.SingboxSHA256 != shaV6 {
		t.Fatalf("unexpected persisted state: %+v", st)
	}
	if strings.Contains(string(rawState), "stale-v4-in") {
		t.Fatalf("stale v4 config leaked into state.json: %s", string(rawState))
	}

	cancel()
	<-runDone
}

func TestClient_ColdBootPreservesSingboxSHA256(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	// Nested JSON with compact formatting: json.MarshalIndent over LocalState used to alter whitespace and SHA-256.
	origCfg := []byte(`{"log":{"level":"info"},"inbounds":[{"tag":"vless-in","type":"vless","listen":"0.0.0.0","listen_port":443,"users":[{"uuid":"11111111-2222-3333-4444-555555555555"}]}],"outbounds":[{"tag":"direct","type":"direct"}]}`)
	origSHA := shaHex(origCfg)

	drv1 := &mockDriver{}
	cl1, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-cold-boot",
		StatePath:         stateFile,
		HeartbeatInterval: 200 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      80 * time.Millisecond,
		Dialer:            hub.dialer(),
	}, drv1)
	if err != nil {
		t.Fatalf("NewClient cl1: %v", err)
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	go func() { done1 <- cl1.Run(ctx1) }()

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
	}, "cl1 auth.hello")

	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 9,
		Singbox: &protocol.DesiredSingbox{
			ConfigJSON: origCfg,
			SHA256:     origSHA,
		},
	})

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
	}, "cl1 apply.result")

	if err := cl1.Close(); err != nil {
		t.Fatalf("cl1.Close: %v", err)
	}
	cancel1()
	<-done1

	diskBytes, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	if !strings.Contains(string(diskBytes), "11111111-2222-3333-4444-555555555555") {
		t.Fatalf("state.json must preserve unencoded UUIDs for E2E inspection, got: %s", string(diskBytes))
	}
	var st LocalState
	if err := json.Unmarshal(diskBytes, &st); err != nil {
		t.Fatalf("unmarshal state.json: %v", err)
	}
	if st.AppliedVersion != 9 || st.SingboxSHA256 != origSHA {
		t.Fatalf("unexpected persisted state: %+v", st)
	}
	if gotSHA := shaHex(st.SingboxConfig); gotSHA != origSHA {
		t.Fatalf("persisted singbox_config sha256 = %s, want %s", gotSHA, origSHA)
	}

	// Cold-boot cl2 with unreachable server and verify SHA-256 enforcing mockDriver succeeds.
	drv2 := &mockDriver{}
	cl2, err := NewClient(Config{
		ServerURL:    "http://127.0.0.1:1",
		MachineToken: "tok-cold-boot",
		StatePath:    stateFile,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 100 * time.Millisecond,
	}, drv2)
	if err != nil {
		t.Fatalf("NewClient cl2: %v", err)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- cl2.Run(ctx2) }()

	waitCond(t, 3*time.Second, func() bool {
		calls, running, lastSHA, _ := drv2.snapshot()
		return calls == 1 && running && lastSHA == origSHA
	}, "cl2 cold-boot ApplyConfig succeeds with exact origSHA")

	cancel2()
	<-done2
}

func TestClient_ColdBootHealsLegacyIndentedState(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	origCfg := []byte(`{"log":{"level":"warn"},"inbounds":[{"tag":"hy2-in","type":"hysteria2","listen_port":8443}]}`)
	origSHA := shaHex(origCfg)

	// Simulate M4 legacy buggy state.json where json.MarshalIndent re-indented SingboxConfig.
	legacyState := LocalState{
		MachineID:      "mach-legacy",
		AppliedVersion: 4,
		SingboxSHA256:  origSHA,
		SingboxConfig:  origCfg,
	}
	legacyBytes, err := json.MarshalIndent(legacyState, "", "  ")
	if err != nil {
		t.Fatalf("marshal legacy state: %v", err)
	}
	if err := os.WriteFile(stateFile, legacyBytes, 0o600); err != nil {
		t.Fatalf("write legacy state.json: %v", err)
	}

	drv := &mockDriver{}
	cl, err := NewClient(Config{
		ServerURL:    "http://127.0.0.1:1",
		MachineToken: "tok-legacy-heal",
		StatePath:    stateFile,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 100 * time.Millisecond,
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cl.Run(ctx) }()

	waitCond(t, 3*time.Second, func() bool {
		calls, running, lastSHA, _ := drv.snapshot()
		return calls == 1 && running && lastSHA == origSHA
	}, "legacy indented state.json healed via json.Compact on cold boot")

	cancel()
	<-done
}

func TestClient_StartupApplyFailureResetsAppliedVersionAndLogs(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	cfgBytes := []byte(`{"inbounds":[{"tag":"broken-on-boot"}]}`)
	// Deliberately seed a mismatched SHA so mockDriver.ApplyConfig rejects startup apply.
	seed := LocalState{
		MachineID:      "mach-broken",
		AppliedVersion: 5,
		SingboxSHA256:  strings.Repeat("0", 64),
		SingboxConfig:  cfgBytes,
	}
	raw, _ := json.Marshal(seed)
	if err := os.WriteFile(stateFile, raw, 0o600); err != nil {
		t.Fatalf("write state.json: %v", err)
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := log.New(&syncWriter{mu: &logMu, buf: &logBuf}, "", 0)

	drv := &mockDriver{}
	cl, err := NewClient(Config{
		ServerURL:    "http://127.0.0.1:1",
		MachineToken: "tok-startup-fail",
		StatePath:    stateFile,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 100 * time.Millisecond,
		Logger:       logger,
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cl.Run(ctx) }()

	waitCond(t, 3*time.Second, func() bool {
		calls, _, _, _ := drv.snapshot()
		return calls == 1
	}, "startup ApplyConfig attempted")

	// AppliedVersion must be reset in memory so reconnect auth.hello triggers needFullSync.
	if got := cl.getAppliedVersion(); got != 0 {
		t.Fatalf("getAppliedVersion() = %d, want 0 after startup apply failure", got)
	}

	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logged, "startup apply persisted config failed") {
		t.Fatalf("expected startup failure log, got %q", logged)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run exit: %v", err)
	}
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

type mockFirewallMgr struct {
	mu    sync.Mutex
	calls [][]protocol.DesiredPortHop
	err   error
}

func (f *mockFirewallMgr) Reconcile(_ context.Context, hops []protocol.DesiredPortHop) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := append([]protocol.DesiredPortHop(nil), hops...)
	f.calls = append(f.calls, cp)
	return f.err
}

func TestClient_CertRotationReloadsSameSingboxSHAAndFirewallWarning(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	certPath := filepath.Join(dir, "certs", "c1", "fullchain.pem")
	keyPath := filepath.Join(dir, "certs", "c1", "privkey.pem")

	drv := &mockDriver{}
	fw := &mockFirewallMgr{err: errors.New("nft unavailable in container")}
	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-cert-rotate",
		StatePath:         stateFile,
		HeartbeatInterval: 200 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
		Firewall:          fw,
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
	}, "auth.hello")

	cfgBytes := []byte(`{"inbounds":[{"tag":"hy2-in"}]}`)
	cfgSHA := shaHex(cfgBytes)

	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 1,
		Certs: []protocol.DesiredCert{{
			ID:       "cert-1",
			CertPEM:  "CERT-V1",
			KeyPEM:   "KEY-V1",
			PathCert: certPath,
			PathKey:  keyPath,
		}},
		PortHops: []protocol.DesiredPortHop{{
			Tag:        "hy2-in",
			TargetPort: 8443,
			PortRanges: []string{"20000:40000"},
		}},
		Singbox: &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
	}, "apply.result v1")

	res1, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[0])
	if res1.Status != "applied" || res1.Steps["firewall"].Status != "warning" {
		t.Fatalf("expected non-fatal firewall warning and applied status, got %+v", res1)
	}

	// Push v2: identical singbox SHA256, but rotated CertPEM/KeyPEM -> must trigger drv.Reload!
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 2,
		Certs: []protocol.DesiredCert{{
			ID:       "cert-1",
			CertPEM:  "CERT-V2",
			KeyPEM:   "KEY-V2",
			PathCert: certPath,
			PathKey:  keyPath,
		}},
		PortHops: []protocol.DesiredPortHop{{
			Tag:        "hy2-in",
			TargetPort: 8443,
			PortRanges: []string{"20000:40000"},
		}},
		Singbox: &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
	}, "apply.result v2")

	drv.mu.Lock()
	applyCalls := drv.applyCalls
	reloadCalls := drv.reloadCalls
	drv.mu.Unlock()
	if applyCalls != 1 || reloadCalls != 1 {
		t.Fatalf("expected applyCalls=1 reloadCalls=1 on cert rotation, got apply=%d reload=%d", applyCalls, reloadCalls)
	}

	res2, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[1])
	if res2.Status != "applied" || res2.Steps["singbox"].Status != "reloaded" {
		t.Fatalf("expected singbox step reloaded, got %+v", res2)
	}

	rawCert, _ := os.ReadFile(certPath)
	if string(rawCert) != "CERT-V2" {
		t.Fatalf("cert file = %q, want CERT-V2", string(rawCert))
	}

	cancel()
	<-runDone
}

type mockNginxManager struct {
	mu              sync.Mutex
	version         string
	alive           bool
	applyCalls      int
	reloadCalls     int
	lastDesired     *protocol.DesiredNginx
	lastForceReload bool
	applyFn         func(ctx context.Context, desired *protocol.DesiredNginx, forceReload bool) (nginx.ApplyOutcome, error)
	reloadErr       error
}

func (m *mockNginxManager) Apply(ctx context.Context, desired *protocol.DesiredNginx, forceReload bool) (nginx.ApplyOutcome, error) {
	m.mu.Lock()
	m.applyCalls++
	m.lastDesired = desired
	m.lastForceReload = forceReload
	fn := m.applyFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, desired, forceReload)
	}
	return nginx.ApplyOutcome{
		Changed:  desired != nil,
		Reloaded: true,
		SHA256:   nginx.HashDesiredNginx(desired),
	}, nil
}

func (m *mockNginxManager) Reload(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadCalls++
	return m.reloadErr
}

func (m *mockNginxManager) Version(_ context.Context) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version
}

func (m *mockNginxManager) IsAlive(_ context.Context) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.alive
}

func TestClient_NginxApplyRollbackCertReloadAndControl(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	certPath := filepath.Join(dir, "certs", "c1", "fullchain.pem")
	keyPath := filepath.Join(dir, "certs", "c1", "privkey.pem")

	drv := &mockDriver{}
	ng := &mockNginxManager{version: "1.26.2", alive: true}
	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-nginx-client",
		StatePath:         stateFile,
		HeartbeatInterval: 80 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
		Nginx:             ng,
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()

	// 1. Assert auth.hello.NginxVersion and heartbeat.telemetry.NginxAlive.
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1 &&
			len(hub.findEnvelopes(protocol.TypeHeartbeatTelemetry)) >= 1
	}, "auth.hello and heartbeat.telemetry")

	helloPayload, err := protocol.DecodePayload[protocol.AuthHelloPayload](hub.findEnvelopes(protocol.TypeAuthHello)[0])
	if err != nil || helloPayload.NginxVersion != "1.26.2" {
		t.Fatalf("unexpected auth.hello payload: %+v (err=%v)", helloPayload, err)
	}
	hbPayload, err := protocol.DecodePayload[protocol.HeartbeatTelemetryPayload](hub.findEnvelopes(protocol.TypeHeartbeatTelemetry)[0])
	if err != nil || !hbPayload.NginxAlive {
		t.Fatalf("unexpected heartbeat.telemetry payload: %+v (err=%v)", hbPayload, err)
	}

	// 2. Push v1 with Certs + DesiredNginx + Singbox.
	cfgBytes := []byte(`{"inbounds":[{"tag":"vless-in"}]}`)
	cfgSHA := shaHex(cfgBytes)
	desiredNginx := &protocol.DesiredNginx{
		Sites: []protocol.DesiredNginxFile{{
			Name:    "site.conf",
			Content: "server { listen 443 ssl; }",
			SHA256:  shaHex([]byte("server { listen 443 ssl; }")),
		}},
		ReloadPolicy: "reload",
	}
	wantNginxSHA := nginx.HashDesiredNginx(desiredNginx)

	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 1,
		Certs: []protocol.DesiredCert{{
			ID:       "cert-1",
			CertPEM:  "CERT-V1",
			KeyPEM:   "KEY-V1",
			PathCert: certPath,
			PathKey:  keyPath,
		}},
		Nginx:   desiredNginx,
		Singbox: &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
	}, "apply.result v1")

	res1, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[0])
	if res1.Status != "applied" || res1.Steps["nginx"].Status != "ok" {
		t.Fatalf("expected v1 applied with nginx=ok, got %+v", res1)
	}
	ng.mu.Lock()
	if ng.applyCalls != 1 || !ng.lastForceReload {
		ng.mu.Unlock()
		t.Fatalf("expected applyCalls=1 forceReload=true on v1, got calls=%d force=%v", ng.applyCalls, ng.lastForceReload)
	}
	ng.mu.Unlock()

	rawState1, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	var st1 LocalState
	if err := json.Unmarshal(rawState1, &st1); err != nil || st1.NginxSHA256 != wantNginxSHA {
		t.Fatalf("expected nginx_sha256=%q in state.json, got %+v (err=%v)", wantNginxSHA, st1, err)
	}

	// 3. Push v2 with rotated CertPEM, identical Nginx & Singbox -> both reloaded.
	ng.mu.Lock()
	ng.applyFn = func(_ context.Context, d *protocol.DesiredNginx, forceReload bool) (nginx.ApplyOutcome, error) {
		return nginx.ApplyOutcome{
			Changed:  false,
			Reloaded: forceReload,
			SHA256:   nginx.HashDesiredNginx(d),
		}, nil
	}
	ng.mu.Unlock()

	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 2,
		Certs: []protocol.DesiredCert{{
			ID:       "cert-1",
			CertPEM:  "CERT-V2",
			KeyPEM:   "KEY-V2",
			PathCert: certPath,
			PathKey:  keyPath,
		}},
		Nginx:   desiredNginx,
		Singbox: &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
	}, "apply.result v2")

	res2, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[1])
	if res2.Status != "applied" || res2.Steps["nginx"].Status != "reloaded" || res2.Steps["singbox"].Status != "reloaded" {
		t.Fatalf("expected nginx=reloaded and singbox=reloaded on cert rotation, got %+v", res2)
	}
	ng.mu.Lock()
	if ng.applyCalls != 2 || !ng.lastForceReload {
		ng.mu.Unlock()
		t.Fatalf("expected applyCalls=2 forceReload=true on v2")
	}
	ng.mu.Unlock()

	// 4. Push v3 where nginx.Apply fails & rolls back -> rolled_back, AppliedVersion=2, singbox untouched.
	drv.mu.Lock()
	sbApplyBefore := drv.applyCalls
	drv.mu.Unlock()

	ng.mu.Lock()
	ng.applyFn = func(context.Context, *protocol.DesiredNginx, bool) (nginx.ApplyOutcome, error) {
		return nginx.ApplyOutcome{RolledBack: true}, errors.New("nginx -t failed: unexpected '}'")
	}
	ng.mu.Unlock()

	badNginx := &protocol.DesiredNginx{
		Sites: []protocol.DesiredNginxFile{{
			Name:    "site.conf",
			Content: "broken {",
			SHA256:  shaHex([]byte("broken {")),
		}},
	}
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 3,
		Nginx:          badNginx,
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: []byte(`{"inbounds":[]}`), SHA256: shaHex([]byte(`{"inbounds":[]}`))},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 3
	}, "apply.result v3")

	res3, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[2])
	if res3.Status != "rolled_back" || res3.AppliedVersion != 2 || res3.Steps["nginx"].Status != "rolled_back" || !strings.Contains(res3.ErrorMessage, "nginx -t failed") {
		t.Fatalf("expected v3 rolled_back at applied_version=2, got %+v", res3)
	}
	drv.mu.Lock()
	sbApplyAfter := drv.applyCalls
	drv.mu.Unlock()
	if sbApplyAfter != sbApplyBefore {
		t.Fatalf("expected singbox ApplyConfig NOT called when nginx rolled back (%d != %d)", sbApplyAfter, sbApplyBefore)
	}
	rawState3, _ := os.ReadFile(stateFile)
	var st3 LocalState
	_ = json.Unmarshal(rawState3, &st3)
	if st3.AppliedVersion != 2 || st3.NginxSHA256 != wantNginxSHA {
		t.Fatalf("expected state.json preserved at v2 and old nginx_sha256, got %+v", st3)
	}

	// 5. Control action "reload_nginx".
	hub.sendToLatest(t, protocol.TypeControlAction, protocol.ControlActionPayload{
		RequestID: "req-reload-1",
		Action:    "reload_nginx",
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeControlAck)) >= 1
	}, "control.ack reload_nginx")

	ack, _ := protocol.DecodePayload[protocol.ControlAckPayload](hub.findEnvelopes(protocol.TypeControlAck)[0])
	if ack.RequestID != "req-reload-1" || !ack.Success || ack.Action != "reload_nginx" {
		t.Fatalf("unexpected control.ack: %+v", ack)
	}
	ng.mu.Lock()
	rc := ng.reloadCalls
	ng.mu.Unlock()
	if rc != 1 {
		t.Fatalf("expected reloadCalls=1, got %d", rc)
	}

	cancel()
	<-runDone
}

func TestClient_NginxOnlyMachineAndClearSHA(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	drv := &mockDriver{}
	ng := &mockNginxManager{version: "1.26.2", alive: true}
	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-nginx-only",
		StatePath:         stateFile,
		HeartbeatInterval: 200 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
		Nginx:             ng,
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
	}, "auth.hello")

	desiredNginx := &protocol.DesiredNginx{
		Sites: []protocol.DesiredNginxFile{{
			Name:    "only.conf",
			Content: "server { listen 80; }",
			SHA256:  shaHex([]byte("server { listen 80; }")),
		}},
	}
	wantSHA := nginx.HashDesiredNginx(desiredNginx)

	// Push v1 with Singbox == nil (nginx-only machine).
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 1,
		Nginx:          desiredNginx,
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
	}, "apply.result v1")

	raw1, _ := os.ReadFile(stateFile)
	var st1 LocalState
	_ = json.Unmarshal(raw1, &st1)
	if st1.AppliedVersion != 1 || st1.NginxSHA256 != wantSHA {
		t.Fatalf("expected AppliedVersion=1 and NginxSHA256=%q, got %+v", wantSHA, st1)
	}

	// Push v2 deleting last nginx config (Singbox == nil, Nginx == nil).
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 2,
		Nginx:          nil,
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
	}, "apply.result v2")

	raw2, _ := os.ReadFile(stateFile)
	var st2 LocalState
	_ = json.Unmarshal(raw2, &st2)
	if st2.AppliedVersion != 2 || st2.NginxSHA256 != "" {
		t.Fatalf("expected AppliedVersion=2 and cleared NginxSHA256, got %+v", st2)
	}

	cancel()
	<-runDone
}

type mockDNSManager struct {
	mu          sync.Mutex
	version     string
	alive       bool
	applyCalls  int
	reloadCalls int
	lastDesired *protocol.DesiredDNS
	applyFn     func(ctx context.Context, desired *protocol.DesiredDNS) (dnsmgr.ApplyOutcome, error)
	reloadErr   error
}

func (m *mockDNSManager) Apply(ctx context.Context, desired *protocol.DesiredDNS) (dnsmgr.ApplyOutcome, error) {
	m.mu.Lock()
	m.applyCalls++
	m.lastDesired = desired
	fn := m.applyFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, desired)
	}
	return dnsmgr.ApplyOutcome{
		Changed:  desired != nil && desired.Mode == "unbound_local",
		Reloaded: true,
		SHA256:   dnsmgr.HashDesiredDNS(desired),
	}, nil
}

func (m *mockDNSManager) Reload(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadCalls++
	return m.reloadErr
}

func (m *mockDNSManager) Version(_ context.Context) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version
}

func (m *mockDNSManager) IsAlive(_ context.Context) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.alive
}

func TestClient_DNSRollbackAbortsSingboxApply(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	drv := &mockDriver{}
	dnsMock := &mockDNSManager{version: "1.17.1", alive: true}
	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-dns-client",
		StatePath:         stateFile,
		HeartbeatInterval: 80 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
		DNS:               dnsMock,
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()

	// 1. Assert auth.hello.UnboundVersion and heartbeat.telemetry.DNSAlive.
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1 &&
			len(hub.findEnvelopes(protocol.TypeHeartbeatTelemetry)) >= 1
	}, "auth.hello and heartbeat.telemetry")

	helloPayload, err := protocol.DecodePayload[protocol.AuthHelloPayload](hub.findEnvelopes(protocol.TypeAuthHello)[0])
	if err != nil || helloPayload.UnboundVersion != "1.17.1" {
		t.Fatalf("unexpected auth.hello payload: %+v (err=%v)", helloPayload, err)
	}
	hbPayload, err := protocol.DecodePayload[protocol.HeartbeatTelemetryPayload](hub.findEnvelopes(protocol.TypeHeartbeatTelemetry)[0])
	if err != nil || !hbPayload.DNSAlive {
		t.Fatalf("unexpected heartbeat.telemetry payload: %+v (err=%v)", hbPayload, err)
	}

	// 2. Push v1 with valid DesiredDNS + DesiredSingbox -> both applied, dns_sha256 persisted.
	cfgBytes := []byte(`{"inbounds":[{"tag":"vless-in"}]}`)
	cfgSHA := shaHex(cfgBytes)
	desiredDNS := &protocol.DesiredDNS{
		Mode:       "unbound_local",
		ListenAddr: "127.0.0.1:53",
		ConfigText: "server:\n  interface: 127.0.0.1\n  port: 53\n",
		SHA256:     shaHex([]byte("server:\n  interface: 127.0.0.1\n  port: 53\n")),
	}
	wantDNSSHA := dnsmgr.HashDesiredDNS(desiredDNS)

	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 1,
		DNS:            desiredDNS,
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
	}, "apply.result v1")

	res1, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[0])
	if res1.Status != "applied" || res1.Steps["dns"].Status != "ok" || res1.Steps["singbox"].Status != "ok" {
		t.Fatalf("expected v1 applied with dns=ok singbox=ok, got %+v", res1)
	}
	rawState1, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	var st1 LocalState
	if err := json.Unmarshal(rawState1, &st1); err != nil || st1.DNSSHA256 != wantDNSSHA {
		t.Fatalf("expected dns_sha256=%q in state.json, got %+v (err=%v)", wantDNSSHA, st1, err)
	}

	// 3. Push v2 where dnsMgr.Apply fails & rolls back -> rolled_back, AppliedVersion=1, singbox untouched.
	drv.mu.Lock()
	sbApplyBefore := drv.applyCalls
	drv.mu.Unlock()

	dnsMock.mu.Lock()
	dnsMock.applyFn = func(context.Context, *protocol.DesiredDNS) (dnsmgr.ApplyOutcome, error) {
		return dnsmgr.ApplyOutcome{RolledBack: true}, errors.New("unbound-checkconf failed: unknown keyword")
	}
	dnsMock.mu.Unlock()

	badDNS := &protocol.DesiredDNS{
		Mode:       "unbound_local",
		ListenAddr: "127.0.0.1:53",
		ConfigText: "server:\n  edgelink-invalid-directive: yes\n",
		SHA256:     shaHex([]byte("server:\n  edgelink-invalid-directive: yes\n")),
	}
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 2,
		DNS:            badDNS,
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: []byte(`{"inbounds":[]}`), SHA256: shaHex([]byte(`{"inbounds":[]}`))},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
	}, "apply.result v2")

	res2, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[1])
	if res2.Status != "rolled_back" || res2.AppliedVersion != 1 || res2.Steps["dns"].Status != "rolled_back" || !strings.Contains(res2.ErrorMessage, "unbound-checkconf failed") {
		t.Fatalf("expected v2 rolled_back at applied_version=1, got %+v", res2)
	}
	if _, hasSingbox := res2.Steps["singbox"]; hasSingbox {
		t.Fatalf("expected singbox step not executed on dns rollback, got steps=%+v", res2.Steps)
	}
	drv.mu.Lock()
	sbApplyAfter := drv.applyCalls
	drv.mu.Unlock()
	if sbApplyAfter != sbApplyBefore {
		t.Fatalf("expected singbox ApplyConfig NOT called when dns rolled back (%d != %d)", sbApplyAfter, sbApplyBefore)
	}
	rawState2, _ := os.ReadFile(stateFile)
	var st2 LocalState
	_ = json.Unmarshal(rawState2, &st2)
	if st2.AppliedVersion != 1 || st2.DNSSHA256 != wantDNSSHA {
		t.Fatalf("expected state.json preserved at v1 and old dns_sha256, got %+v", st2)
	}

	// 4. Control action "reload_dns".
	hub.sendToLatest(t, protocol.TypeControlAction, protocol.ControlActionPayload{
		RequestID: "req-reload-dns-1",
		Action:    "reload_dns",
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeControlAck)) >= 1
	}, "control.ack reload_dns")

	ack, _ := protocol.DecodePayload[protocol.ControlAckPayload](hub.findEnvelopes(protocol.TypeControlAck)[0])
	if ack.RequestID != "req-reload-dns-1" || !ack.Success || ack.Action != "reload_dns" {
		t.Fatalf("unexpected control.ack: %+v", ack)
	}
	dnsMock.mu.Lock()
	rc := dnsMock.reloadCalls
	dnsMock.mu.Unlock()
	if rc != 1 {
		t.Fatalf("expected dns reloadCalls=1, got %d", rc)
	}

	cancel()
	<-runDone
}

type mockOpsExecutor struct {
	mu       sync.Mutex
	opens    []protocol.OpsSessionOpenPayload
	closes   []protocol.OpsSessionClosePayload
	closeAll int
}

func (m *mockOpsExecutor) HandleOpen(_ context.Context, payload protocol.OpsSessionOpenPayload) {
	m.mu.Lock()
	m.opens = append(m.opens, payload)
	m.mu.Unlock()
}

func (m *mockOpsExecutor) HandleClose(payload protocol.OpsSessionClosePayload) {
	m.mu.Lock()
	m.closes = append(m.closes, payload)
	m.mu.Unlock()
}

func (m *mockOpsExecutor) CloseAll() {
	m.mu.Lock()
	m.closeAll++
	m.mu.Unlock()
}

func TestClient_OpsDispatchAndCloseAll(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()

	// 1. When Ops is nil, ops.session_open replies with ops_not_configured.
	clNil, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-ops-nil",
		StatePath:         filepath.Join(dir, "state-nil.json"),
		HeartbeatInterval: 200 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
	}, &mockDriver{})
	if err != nil {
		t.Fatalf("NewClient(nil ops): %v", err)
	}
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	go func() { done1 <- clNil.Run(ctx1) }()

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
	}, "auth.hello nil ops")

	hub.sendToLatest(t, protocol.TypeOpsSessionOpen, protocol.OpsSessionOpenPayload{
		SessionID:    "ops-nil-1",
		Mode:         "reverse_ssh_tcp",
		TargetAddr:   "127.0.0.1:22",
		TTLSec:       300,
		OperatorID:   "admin-1",
		SessionToken: "tok-1",
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeOpsSessionClose)) >= 1
	}, "ops.session_close ops_not_configured")

	closeEnv := hub.findEnvelopes(protocol.TypeOpsSessionClose)[0]
	closePayload, err := protocol.DecodePayload[protocol.OpsSessionClosePayload](closeEnv)
	if err != nil || closePayload.SessionID != "ops-nil-1" || closePayload.Reason != "ops_not_configured" {
		t.Fatalf("unexpected ops.session_close payload: %+v (err=%v)", closePayload, err)
	}
	cancel1()
	<-done1

	// 2. When Ops is wired, open/close dispatch asynchronously and Close() calls CloseAll().
	mockOps := &mockOpsExecutor{}
	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-ops-wired",
		StatePath:         filepath.Join(dir, "state-wired.json"),
		HeartbeatInterval: 200 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
		Ops:               mockOps,
	}, &mockDriver{})
	if err != nil {
		t.Fatalf("NewClient(wired ops): %v", err)
	}

	done2 := make(chan error, 1)
	go func() { done2 <- cl.Run(context.Background()) }()

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 2
	}, "auth.hello wired ops")

	hub.sendToLatest(t, protocol.TypeOpsSessionOpen, protocol.OpsSessionOpenPayload{
		SessionID:    "ops-wire-1",
		Mode:         "web_pty",
		TargetAddr:   "pty",
		TTLSec:       600,
		OperatorID:   "admin-2",
		SessionToken: "tok-2",
	})
	hub.sendToLatest(t, protocol.TypeOpsSessionClose, protocol.OpsSessionClosePayload{
		SessionID: "ops-wire-1",
		Mode:      "web_pty",
		Reason:    "operator_closed",
	})

	waitCond(t, 3*time.Second, func() bool {
		mockOps.mu.Lock()
		defer mockOps.mu.Unlock()
		return len(mockOps.opens) == 1 && len(mockOps.closes) == 1
	}, "ops open and close dispatched")

	if err := cl.Close(); err != nil {
		t.Fatalf("Client.Close: %v", err)
	}
	<-done2

	mockOps.mu.Lock()
	closeAll := mockOps.closeAll
	mockOps.mu.Unlock()
	if closeAll != 1 {
		t.Fatalf("expected CloseAll called once, got %d", closeAll)
	}
}

type mockTunnelManager struct {
	mu             sync.Mutex
	reconcileCalls int
	closeCalls     int
	lastDesired    []protocol.DesiredTunnel
	reconcileErr   error
	reconcileFn    func(ctx context.Context, desired []protocol.DesiredTunnel) error
	telemetry      []protocol.TunnelTelemetry
}

func (m *mockTunnelManager) Reconcile(ctx context.Context, desired []protocol.DesiredTunnel) error {
	m.mu.Lock()
	m.reconcileCalls++
	m.lastDesired = append([]protocol.DesiredTunnel(nil), desired...)
	fn := m.reconcileFn
	err := m.reconcileErr
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, desired)
	}
	return err
}

func (m *mockTunnelManager) Telemetry() []protocol.TunnelTelemetry {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]protocol.TunnelTelemetry, len(m.telemetry))
	copy(out, m.telemetry)
	return out
}

func (m *mockTunnelManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closeCalls++
	return nil
}

type orderRecordingFirewall struct {
	mu     sync.Mutex
	events *[]string
}

func (f *orderRecordingFirewall) Reconcile(_ context.Context, _ []protocol.DesiredPortHop) error {
	f.mu.Lock()
	*f.events = append(*f.events, "firewall")
	f.mu.Unlock()
	return nil
}

type orderRecordingDNS struct {
	mockDNSManager
	eventsMu *sync.Mutex
	events   *[]string
}

func (d *orderRecordingDNS) Apply(ctx context.Context, desired *protocol.DesiredDNS) (dnsmgr.ApplyOutcome, error) {
	d.eventsMu.Lock()
	*d.events = append(*d.events, "dns")
	d.eventsMu.Unlock()
	return d.mockDNSManager.Apply(ctx, desired)
}

func TestClient_TunnelReconcileOrderTelemetryAndClose(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	var eventsMu sync.Mutex
	var events []string

	drv := &mockDriver{}
	dnsMock := &orderRecordingDNS{
		mockDNSManager: mockDNSManager{version: "1.17.1", alive: true},
		eventsMu:       &eventsMu,
		events:         &events,
	}
	fwMock := &orderRecordingFirewall{events: &events}
	tunMock := &mockTunnelManager{
		telemetry: []protocol.TunnelTelemetry{
			{ID: "tun-e2e-1", Status: "connected", LatencyMS: 12},
		},
		reconcileFn: func(_ context.Context, _ []protocol.DesiredTunnel) error {
			eventsMu.Lock()
			events = append(events, "tunnels")
			eventsMu.Unlock()
			return nil
		},
	}

	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-tunnel-client",
		StatePath:         stateFile,
		HeartbeatInterval: 80 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
		DNS:               dnsMock,
		Firewall:          fwMock,
		Tunnel:            tunMock,
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- cl.Run(context.Background()) }()

	// 1. Heartbeat telemetry carries TunnelTelemetry.
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeHeartbeatTelemetry)) >= 1
	}, "heartbeat.telemetry with tunnels")
	hb, err := protocol.DecodePayload[protocol.HeartbeatTelemetryPayload](hub.findEnvelopes(protocol.TypeHeartbeatTelemetry)[0])
	if err != nil || len(hb.Tunnels) != 1 || hb.Tunnels[0].ID != "tun-e2e-1" || hb.Tunnels[0].Status != "connected" || hb.Tunnels[0].LatencyMS != 12 {
		t.Fatalf("unexpected heartbeat tunnels telemetry: %+v (err=%v)", hb.Tunnels, err)
	}

	// 2. Push v1 with DNS + Tunnel + PortHops + Singbox -> order dns -> tunnels -> firewall, steps["tunnels"] == ok.
	cfgBytes := []byte(`{"inbounds":[{"tag":"vless-tun-1"}]}`)
	cfgSHA := shaHex(cfgBytes)
	desiredDNS := &protocol.DesiredDNS{
		Mode:       "unbound_local",
		ListenAddr: "127.0.0.1:53",
		ConfigText: "server:\n  port: 53\n",
		SHA256:     shaHex([]byte("server:\n  port: 53\n")),
	}
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 1,
		DNS:            desiredDNS,
		Tunnels: []protocol.DesiredTunnel{
			{
				ID:         "tun-e2e-1",
				Role:       "client",
				Transport:  "wss_yamux",
				Endpoint:   "wss://entry.example.com:8443/tunnel",
				TargetAddr: "127.0.0.1:10001",
				Secret:     "sec-1",
			},
		},
		PortHops: []protocol.DesiredPortHop{{Tag: "hy2", TargetPort: 8443, PortRanges: []string{"20000:20010"}}},
		Singbox:  &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
	}, "apply.result v1")

	res1, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[0])
	if res1.Status != "applied" || res1.Steps["tunnels"].Status != "ok" {
		t.Fatalf("expected v1 applied with tunnels=ok, got %+v", res1)
	}
	eventsMu.Lock()
	gotOrder := append([]string(nil), events...)
	eventsMu.Unlock()
	if len(gotOrder) != 3 || gotOrder[0] != "dns" || gotOrder[1] != "tunnels" || gotOrder[2] != "firewall" {
		t.Fatalf("expected reconcile order [dns tunnels firewall], got %v", gotOrder)
	}

	// 3. Push v2 with unchanged Singbox SHA and updated Tunnels -> tunnels MUST still reconcile before singbox early-return!
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 2,
		DNS:            desiredDNS,
		Tunnels: []protocol.DesiredTunnel{
			{
				ID:         "tun-e2e-1",
				Role:       "client",
				Transport:  "wss_yamux",
				Endpoint:   "wss://entry.example.com:8443/tunnel",
				TargetAddr: "127.0.0.1:10002",
				Secret:     "sec-1",
			},
		},
		Singbox: &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
	}, "apply.result v2")

	res2, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[1])
	if res2.Status != "applied" || res2.Steps["tunnels"].Status != "ok" || res2.Steps["singbox"].Status != "skipped" {
		t.Fatalf("expected v2 applied with tunnels=ok singbox=skipped, got %+v", res2)
	}
	tunMock.mu.Lock()
	rc2 := tunMock.reconcileCalls
	lastTarget := tunMock.lastDesired[0].TargetAddr
	tunMock.mu.Unlock()
	if rc2 != 2 || lastTarget != "127.0.0.1:10002" {
		t.Fatalf("expected 2 tunnel reconciles with TargetAddr 127.0.0.1:10002, got calls=%d addr=%q", rc2, lastTarget)
	}

	// 4. Tunnel reconcile error aborts singbox apply and returns rolled_back.
	tunMock.mu.Lock()
	tunMock.reconcileFn = func(_ context.Context, _ []protocol.DesiredTunnel) error {
		return errors.New("forbidden target_addr host")
	}
	tunMock.mu.Unlock()

	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 3,
		DNS:            desiredDNS,
		Tunnels: []protocol.DesiredTunnel{
			{
				ID:         "tun-e2e-1",
				Role:       "client",
				Transport:  "wss_yamux",
				Endpoint:   "wss://entry.example.com:8443/tunnel",
				TargetAddr: "10.0.0.5:80",
				Secret:     "sec-1",
			},
		},
		Singbox: nil,
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 3
	}, "apply.result v3 failure")

	res3, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[2])
	if res3.Status != "rolled_back" || res3.AppliedVersion != 2 || res3.Steps["tunnels"].Status != "failed" {
		t.Fatalf("expected v3 rolled_back at AppliedVersion=2 with tunnels=failed, got %+v", res3)
	}

	// 5. Client.Close() closes Tunnel manager.
	if err := cl.Close(); err != nil {
		t.Fatalf("Client.Close: %v", err)
	}
	<-done
	tunMock.mu.Lock()
	cc := tunMock.closeCalls
	tunMock.mu.Unlock()
	if cc != 1 {
		t.Fatalf("expected tunnelMgr.Close called once, got %d", cc)
	}
}
