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
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/agent/dnsmgr"
	"edgelink/internal/agent/nettune"
	"edgelink/internal/agent/nginx"
	"edgelink/internal/agent/updater"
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

type mockConn struct {
	conn    *websocket.Conn
	writeMu sync.Mutex
}

func (mc *mockConn) writeMessage(messageType int, data []byte) error {
	mc.writeMu.Lock()
	defer mc.writeMu.Unlock()
	return mc.conn.WriteMessage(messageType, data)
}

type mockHub struct {
	srv            *http.Server
	ln             *pipeListener
	url            string
	upgrader       websocket.Upgrader
	mu             sync.Mutex
	conns          []*mockConn
	headers        []http.Header
	received       []*protocol.Envelope
	receivedChange chan struct{}
	autoWelcome    bool
	autoAck        bool
	trafficAckHook func(rep protocol.TrafficReportPayload) (reply bool, accepted bool)
}

func newMockHub(t *testing.T) *mockHub {
	t.Helper()
	ln := newPipeListener()
	h := &mockHub{
		ln:             ln,
		url:            "http://" + ln.Addr().String(),
		upgrader:       websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		autoWelcome:    true,
		autoAck:        false,
		receivedChange: make(chan struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := h.upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		mc := &mockConn{conn: conn}
		h.mu.Lock()
		h.headers = append(h.headers, r.Header.Clone())
		h.conns = append(h.conns, mc)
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
			close(h.receivedChange)
			h.receivedChange = make(chan struct{})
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
				_ = mc.writeMessage(websocket.TextMessage, wb)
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
							_ = mc.writeMessage(websocket.TextMessage, ab)
						}
					} else if autoAck {
						ackEnv, _ := protocol.NewEnvelope(protocol.TypeTrafficAck, "mach-test", protocol.TrafficAckPayload{
							ReportID: rep.ReportID,
							Accepted: true,
						})
						ab, _ := protocol.EncodeEnvelope(ackEnv)
						_ = mc.writeMessage(websocket.TextMessage, ab)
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
		for _, mc := range h.conns {
			_ = mc.conn.Close()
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
	var mc *mockConn
	if len(h.conns) > 0 {
		mc = h.conns[len(h.conns)-1]
	}
	h.mu.Unlock()
	if mc == nil {
		t.Fatal("no active connection in mockHub")
	}
	if err := mc.writeMessage(websocket.TextMessage, b); err != nil {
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

func awaitMockPayload[T any](t *testing.T, ctx context.Context, hub *mockHub, msgType, description string, start int, matches func(T) bool) (T, int) {
	t.Helper()
	for {
		hub.mu.Lock()
		end := len(hub.received)
		batch := hub.received[start:end]
		change := hub.receivedChange
		hub.mu.Unlock()
		for i, env := range batch {
			if env.Type != msgType {
				continue
			}
			payload, err := protocol.DecodePayload[T](env)
			if err != nil {
				t.Fatal(err)
			}
			if matches(payload) {
				return payload, start + i + 1
			}
		}
		start = end
		select {
		case <-change:
		case <-ctx.Done():
			t.Fatalf("waiting for %s: %v", description, ctx.Err())
			var zero T
			return zero, start
		}
	}
}

func (h *mockHub) closeAllConns() {
	h.mu.Lock()
	conns := append([]*mockConn(nil), h.conns...)
	h.mu.Unlock()
	for _, mc := range conns {
		_ = mc.conn.Close()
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()

	// 1. Verify WS upgrade auth headers + auth.hello + heartbeat.telemetry honoring explicit 80ms interval.
	_, firstHeartbeat := awaitMockPayload(t, ctx, hub, protocol.TypeHeartbeatTelemetry, "first heartbeat", 0, func(protocol.HeartbeatTelemetryPayload) bool { return true })
	awaitMockPayload(t, ctx, hub, protocol.TypeHeartbeatTelemetry, "periodic heartbeat", firstHeartbeat, func(protocol.HeartbeatTelemetryPayload) bool { return true })
	awaitApply := func(version int64) protocol.ApplyResultPayload {
		t.Helper()
		result, _ := awaitMockPayload(t, ctx, hub, protocol.TypeApplyResult, fmt.Sprintf("apply.result for v%d", version), 0, func(result protocol.ApplyResultPayload) bool {
			return result.DesiredVersion == version
		})
		return result
	}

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

	res1 := awaitApply(5)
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
	if res := awaitApply(6); res.Status != "applied" || res.AppliedVersion != 6 {
		t.Fatalf("expected applied v6, got %+v", res)
	}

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
	res3 := awaitApply(7)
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
	awaitMockPayload(t, ctx, hub, protocol.TypeControlAck, "control.ack req-1", 0, func(ack protocol.ControlAckPayload) bool { return ack.RequestID == "req-1" })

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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cl.Run(ctx) }()

	// Wait for initial WS connection.
	awaitMockPayload(t, ctx, hub, protocol.TypeAuthHello, "initial auth.hello", 0, func(protocol.AuthHelloPayload) bool { return true })

	// Enqueue traffic batch #1; mockHub has autoAck=false so it stays un-acked in state.json.
	drv.enqueueStats([]domain.TrafficUsageRecord{
		{UserUUID: "u-1", InboundTag: "vless-in", UpBytes: 100, DownBytes: 200},
	})

	first, lastFrame := awaitMockPayload(t, ctx, hub, protocol.TypeTrafficReport, "first traffic batch", 0, func(report protocol.TrafficReportPayload) bool {
		return report.ReportID != "" && len(report.Records) == 1 && report.Records[0].UserUUID == "u-1" && report.Records[0].UpBytes == 100 && report.Records[0].DownBytes == 200
	})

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
		return len(st.PendingTraffic) == 1 && st.PendingTraffic[0].ReportID == first.ReportID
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
	awaitMockPayload(t, ctx, hub, protocol.TypeTrafficReport, "replayed first traffic batch", lastFrame, func(report protocol.TrafficReportPayload) bool {
		return report.ReportID == first.ReportID
	})
	awaitMockPayload(t, ctx, hub, protocol.TypeTrafficReport, "second traffic batch", lastFrame, func(report protocol.TrafficReportPayload) bool {
		return report.ReportID != first.ReportID && len(report.Records) == 1 && report.Records[0].UserUUID == "u-2" && report.Records[0].UpBytes == 300 && report.Records[0].DownBytes == 400
	})

	waitCond(t, 5*time.Second, func() bool {
		// The expected batches were observed on the wire. Verify ACK cleanup on disk.
		b, err := os.ReadFile(stateFile)
		if err != nil {
			return false
		}
		var st LocalState
		if json.Unmarshal(b, &st) != nil {
			return false
		}
		return len(st.PendingTraffic) == 0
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

func (m *mockNginxManager) HasManagedArtifacts() bool { return false }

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
	siteContent := fmt.Sprintf("server { listen 443 ssl; ssl_certificate %q; ssl_certificate_key %q; }", filepath.ToSlash(certPath), filepath.ToSlash(keyPath))
	desiredNginx := &protocol.DesiredNginx{
		Sites: []protocol.DesiredNginxFile{{
			Name:    "site.conf",
			Content: siteContent,
			SHA256:  shaHex([]byte(siteContent)),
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

func TestClient_NginxReconcilesAfterSingboxFailure(t *testing.T) {
	baseline := &protocol.DesiredNginx{Sites: []protocol.DesiredNginxFile{{
		Name: "site.conf", Content: "server { listen 80; }",
	}}}
	blocked := &protocol.DesiredNginx{Sites: []protocol.DesiredNginxFile{{
		Name: "site.conf", Content: "server { listen 80; deny 192.0.2.1; }",
	}}}
	for _, tc := range []struct {
		name     string
		baseline *protocol.DesiredNginx
		changed  *protocol.DesiredNginx
	}{
		{"RemoveBlacklistRule", baseline, blocked},
		{"DisableLastSite", nil, baseline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drv := &mockDriver{}
			var activeNginxSHA string
			ng := &mockNginxManager{alive: true, applyFn: func(_ context.Context, desired *protocol.DesiredNginx, _ bool) (nginx.ApplyOutcome, error) {
				sha := nginx.HashDesiredNginx(desired)
				changed := sha != activeNginxSHA
				activeNginxSHA = sha
				return nginx.ApplyOutcome{Changed: changed, Reloaded: changed, Skipped: !changed, SHA256: sha}, nil
			}}
			fw := &mockFirewallMgr{}
			var reconciledTunnels [][]protocol.DesiredTunnel
			tunnels := &mockTunnelManager{reconcileFn: func(_ context.Context, desired []protocol.DesiredTunnel) error {
				reconciledTunnels = append(reconciledTunnels, desired)
				return nil
			}}
			cl, err := NewClient(Config{
				ServerURL:    "http://127.0.0.1:1",
				MachineToken: "test-machine",
				DataDir:      t.TempDir(),
				Nginx:        ng,
				Firewall:     fw,
				Tunnel:       tunnels,
			}, drv)
			if err != nil {
				t.Fatal(err)
			}
			cl.setActiveConn(nil, make(chan []byte, 1))
			baselineCore := &protocol.DesiredSingbox{ConfigJSON: json.RawMessage(`{"inbounds":[]}`)}
			baselineTunnels := []protocol.DesiredTunnel{{ID: "original"}}
			baselineHops := []protocol.DesiredPortHop{{TargetPort: 8443}}
			baselineFrame := protocol.SyncDesiredStatePayload{
				DesiredVersion: 1, Nginx: tc.baseline, Singbox: baselineCore, Tunnels: baselineTunnels, PortHops: baselineHops,
			}
			if res := applyNginxTestFrame(t, cl, baselineFrame); res.Status != "applied" || res.AppliedVersion != 1 {
				t.Fatalf("baseline apply result: %+v", res)
			}

			failedCore := &protocol.DesiredSingbox{ConfigJSON: json.RawMessage(`{"inbounds":[{"tag":"changed"}]}`)}
			changedTunnels := []protocol.DesiredTunnel{{ID: "changed"}}
			changedHops := []protocol.DesiredPortHop{{TargetPort: 9443}}
			drv.applyErr = errors.New("sing-box apply failed")
			res := applyNginxTestFrame(t, cl, protocol.SyncDesiredStatePayload{
				DesiredVersion: 2, Nginx: tc.changed, Singbox: failedCore, Tunnels: changedTunnels, PortHops: changedHops,
			})
			if res.Status != "rolled_back" || res.AppliedVersion != 1 || res.ErrorMessage != drv.applyErr.Error() ||
				res.Steps["nginx"].Status != "ok" || res.Steps["singbox"].Status != "failed" ||
				res.Steps["tunnels"].Status != "ok" || res.Steps["firewall"].Status != "ok" {
				t.Fatalf("failed frame apply result: %+v", res)
			}
			if ng.lastDesired != tc.changed {
				t.Fatal("Nginx did not switch before sing-box failed")
			}
			if !reflect.DeepEqual(reconciledTunnels, [][]protocol.DesiredTunnel{baselineTunnels, changedTunnels, baselineTunnels}) ||
				!reflect.DeepEqual(fw.calls, [][]protocol.DesiredPortHop{baselineHops, changedHops, baselineHops}) {
				t.Fatalf("tunnel or port hop rollback differs: tunnels=%+v hops=%+v", reconciledTunnels, fw.calls)
			}
			raw, err := os.ReadFile(cl.statePath)
			if err != nil {
				t.Fatal(err)
			}
			var state LocalState
			if err := json.Unmarshal(raw, &state); err != nil {
				t.Fatal(err)
			}
			if state.AppliedVersion != 1 || !bytes.Equal(state.SingboxConfig, baselineCore.ConfigJSON) ||
				!reflect.DeepEqual(state.Tunnels, baselineTunnels) || !reflect.DeepEqual(state.PortHops, baselineHops) {
				t.Fatalf("failed frame changed persisted Applied State: %+v", state)
			}
			if want := nginx.HashDesiredNginx(tc.changed); state.NginxSHA256 != want {
				t.Errorf("failed frame persisted Nginx SHA %q, want active SHA %q", state.NginxSHA256, want)
			}

			drv.applyErr = nil
			baselineFrame.DesiredVersion = 3
			applyCalls := ng.applyCalls
			res = applyNginxTestFrame(t, cl, baselineFrame)
			if res.Status != "applied" || res.AppliedVersion != 3 || res.Steps["nginx"].Status != "ok" ||
				ng.applyCalls != applyCalls+1 || ng.lastDesired != tc.baseline {
				t.Fatalf("return to baseline must apply Nginx: result=%+v calls before=%d after=%d", res, applyCalls, ng.applyCalls)
			}
			baselineFrame.DesiredVersion = 4
			res = applyNginxTestFrame(t, cl, baselineFrame)
			if res.Status != "applied" || res.AppliedVersion != 4 || res.Steps["nginx"].Status != "skipped" ||
				ng.applyCalls != applyCalls+1 {
				t.Fatalf("unchanged frame must skip Nginx: result=%+v calls=%d", res, ng.applyCalls)
			}
			if res.Steps["singbox"].Status != "skipped" || drv.applyCalls != 2 || drv.reloadCalls != 0 || drv.stopCalls != 0 {
				t.Fatalf("unexpected sing-box activity: step=%+v applies=%d reloads=%d stops=%d",
					res.Steps["singbox"], drv.applyCalls, drv.reloadCalls, drv.stopCalls)
			}
		})
	}
}

func applyNginxTestFrame(t *testing.T, cl *Client, frame protocol.SyncDesiredStatePayload) protocol.ApplyResultPayload {
	t.Helper()
	cl.handleDesiredState(t.Context(), frame)
	select {
	case raw := <-cl.sendCh:
		env, err := protocol.DecodeEnvelope(raw)
		if err != nil || env.Type != protocol.TypeApplyResult {
			t.Fatalf("want apply.result, got %s (err=%v)", raw, err)
		}
		res, err := protocol.DecodePayload[protocol.ApplyResultPayload](env)
		if err != nil || res.DesiredVersion != frame.DesiredVersion {
			t.Fatalf("unexpected apply.result: %+v (err=%v)", res, err)
		}
		return res
	default:
		t.Fatal("no apply.result")
		return protocol.ApplyResultPayload{}
	}
}

func TestClient_ProxyOnlyKeepsCertWhenKeyWriteFails(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "certificate.pem")
	// The certificate write makes the key's parent a file, so the key write fails.
	keyPath := filepath.Join(certPath, "private.key")
	autoInstall := false
	cl, err := NewClient(Config{
		ServerURL:    "http://127.0.0.1:1",
		MachineToken: "test-machine",
		DataDir:      dir,
		Nginx: nginx.NewHostManager(nginx.Config{
			MainConfigPath: filepath.Join(dir, "nginx.conf"),
			ManagedDir:     filepath.Join(dir, "managed"),
			AutoInstall:    &autoInstall,
		}),
	}, &mockDriver{})
	if err != nil {
		t.Fatal(err)
	}
	cl.setActiveConn(nil, make(chan []byte, 1))
	const certPEM = "new certificate\n"
	res := applyNginxTestFrame(t, cl, protocol.SyncDesiredStatePayload{
		DesiredVersion: 1,
		Certs: []protocol.DesiredCert{{
			ID: "cert", PathCert: certPath, PathKey: keyPath, CertPEM: certPEM, KeyPEM: "new key\n",
		}},
	})
	if step := res.Steps["certs"]; res.Status != "rolled_back" || res.AppliedVersion != 0 ||
		step.Status != "failed" || !strings.HasPrefix(step.Error, "write key ") {
		t.Fatalf("expected private key write to fail: %+v", res)
	}
	if got, err := os.ReadFile(certPath); err != nil || string(got) != certPEM {
		t.Fatalf("certificate written before the key failure must remain on disk (read error: %v)", err)
	}
}

func TestClient_NginxConfigTestFailureRestoresCertFiles(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux Nginx command shims and file permissions")
	}
	for _, name := range []string{"Retry", "PartialPEM", "DuplicateTarget", "Symlink", "RestoreFailure", "DeleteLastSite", "PartialWrite"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			managed := filepath.Join(dir, "managed")
			mainConf := filepath.Join(dir, "nginx.conf")
			nginxBin := filepath.Join(dir, "nginx")
			commandLog := filepath.Join(dir, "nginx.log")
			certPath := filepath.Join(dir, "cert.pem")
			keyPath := filepath.Join(dir, "key.pem")
			newCertPath := filepath.Join(dir, "new-cert.pem")
			newKeyPath := filepath.Join(dir, "new-key.pem")
			untouchedPath := filepath.Join(dir, "untouched.pem")
			write := func(path, content string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(path, []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			checkFile := func(path, want string) {
				t.Helper()
				if got, err := os.ReadFile(path); err != nil || string(got) != want {
					t.Errorf("%s: file bytes not restored (read error: %v)", filepath.Base(path), err)
				}
			}
			write(mainConf, "events {}\nhttp {}\n", 0o644)
			write(untouchedPath, "untouched\n", 0o600)
			write(filepath.Join(dir, "systemctl"), "#!/bin/sh\ntest \"$*\" = 'is-active --quiet nginx'\n", 0o755)
			write(nginxBin, `#!/bin/sh
printf '%s\n' "$3" >> "$CERT_TEST_DIR/nginx.log"
if [ "$3" = -t ] && [ -f "$CERT_TEST_DIR/reject" ]; then
	grep -qx "$CERT_TEST_CERT" "$CERT_TEST_DIR/cert.pem" || exit 2
	grep -qx "$CERT_TEST_KEY" "$CERT_TEST_DIR/key.pem" || exit 2
	test -f "$CERT_TEST_DIR/new-cert.pem" && test -f "$CERT_TEST_DIR/new-key.pem" || exit 2
	if [ "$CERT_TEST_SCENARIO" = RestoreFailure ]; then
		rm "$CERT_TEST_DIR/new-key.pem" && mkdir "$CERT_TEST_DIR/new-key.pem" && touch "$CERT_TEST_DIR/new-key.pem/keep" || exit 2
	fi
	echo 'invalid site directive' >&2
	exit 1
fi
`, 0o755)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("CERT_TEST_DIR", dir)
			t.Setenv("CERT_TEST_SCENARIO", name)
			t.Setenv("CERT_TEST_CERT", "cert B")
			t.Setenv("CERT_TEST_KEY", "key B")
			no := false
			drv := &mockDriver{}
			cl, err := NewClient(Config{
				ServerURL: "http://127.0.0.1:1", MachineToken: "test-machine", DataDir: dir,
				Nginx: nginx.NewHostManager(nginx.Config{NginxBin: nginxBin, MainConfigPath: mainConf, ManagedDir: managed, AutoInstall: &no}),
			}, drv)
			if err != nil {
				t.Fatal(err)
			}
			cl.setActiveConn(nil, make(chan []byte, 1))
			oldCert := protocol.DesiredCert{ID: "old", PathCert: certPath, PathKey: keyPath, CertPEM: "cert A\n", KeyPEM: "key A\n"}
			site := &protocol.DesiredNginx{Sites: []protocol.DesiredNginxFile{{Name: "site.conf", Content: "server {}\n"}}}
			base := protocol.SyncDesiredStatePayload{DesiredVersion: 1, Certs: []protocol.DesiredCert{oldCert}, Nginx: site}
			if res := applyNginxTestFrame(t, cl, base); res.Status != "applied" || res.Steps["nginx"].Status != "ok" {
				t.Fatalf("baseline apply: %+v", res)
			}
			if err := os.Chmod(keyPath, 0o400); err != nil {
				t.Fatal(err)
			}
			linkTarget := filepath.Join(dir, "original-key.pem")
			if name == "Symlink" {
				if err := os.Rename(keyPath, linkTarget); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Base(linkTarget), keyPath); err != nil {
					t.Fatal(err)
				}
			}
			before := cl.state
			bad := protocol.SyncDesiredStatePayload{
				DesiredVersion: 2, Nginx: &protocol.DesiredNginx{Sites: []protocol.DesiredNginxFile{{Name: "site.conf", Content: "invalid_site;\n"}}},
				Singbox: &protocol.DesiredSingbox{ConfigJSON: json.RawMessage(`{"inbounds":[]}`)},
				Certs: []protocol.DesiredCert{
					{ID: "old", PathCert: certPath, PathKey: keyPath, CertPEM: "cert B\n", KeyPEM: "key B\n"},
					{ID: "new", PathCert: newCertPath, PathKey: newKeyPath, CertPEM: "new cert\n", KeyPEM: "new key\n"},
					{ID: "unused", PathKey: untouchedPath},
				},
			}
			switch name {
			case "PartialPEM":
				bad.Certs[0].KeyPEM = ""
				t.Setenv("CERT_TEST_KEY", "key A")
			case "DuplicateTarget":
				bad.Certs = append(bad.Certs, protocol.DesiredCert{ID: "duplicate", PathCert: certPath, CertPEM: "cert C\n"})
				t.Setenv("CERT_TEST_CERT", "cert C")
			case "DeleteLastSite":
				bad.Nginx = nil
			case "PartialWrite":
				bad.Certs = append(bad.Certs, protocol.DesiredCert{ID: "blocked", PathKey: filepath.Join(newCertPath, "key.pem"), KeyPEM: "blocked\n"})
			}
			write(filepath.Join(dir, "reject"), "", 0o600)
			attempts := 1
			if name == "Retry" {
				attempts = 2
			}
			for range attempts {
				write(commandLog, "", 0o600)
				res := applyNginxTestFrame(t, cl, bad)
				if res.Status != "rolled_back" || res.AppliedVersion != 1 {
					t.Fatalf("failed apply changed the applied version: %+v", res)
				}
				if name == "PartialWrite" {
					checkFile(commandLog, "")
				} else {
					if res.Steps["nginx"].Status != "rolled_back" || !strings.Contains(res.ErrorMessage, "nginx -t failed: invalid site directive") {
						t.Fatalf("did not reach Nginx config test failure with the new files present: %+v", res)
					}
					checkFile(commandLog, "-t\n")
				}
				if name == "RestoreFailure" {
					if res.Steps["certs"].Status != "failed" || !strings.Contains(res.ErrorMessage, "rollback failed") {
						t.Errorf("certificate rollback error not reported: %+v", res)
					}
					checkFile(filepath.Join(newKeyPath, "keep"), "")
				} else if name != "PartialWrite" && res.Steps["certs"].Status != "rolled_back" {
					t.Errorf("certificate rollback not reported: %+v", res)
				}
				checkFile(certPath, oldCert.CertPEM)
				checkFile(keyPath, oldCert.KeyPEM)
				checkFile(untouchedPath, "untouched\n")
				checkFile(filepath.Join(managed, "http", "site.conf"), site.Sites[0].Content)
				if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o400 {
					t.Errorf("private key permission not restored: %v (stat error: %v)", info, err)
				}
				for _, path := range []string{newCertPath, newKeyPath} {
					if name == "RestoreFailure" && path == newKeyPath {
						continue
					}
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Errorf("new file %s was not removed: %v", filepath.Base(path), err)
					}
				}
				if !reflect.DeepEqual(cl.state, before) || drv.applyCalls != 0 || drv.reloadCalls != 0 {
					t.Error("failed frame changed applied state or invoked sing-box")
				}
			}
			if name == "Symlink" {
				if got, err := os.Readlink(keyPath); err != nil || got != filepath.Base(linkTarget) {
					t.Errorf("private key link not restored: %q (%v)", got, err)
				}
				checkFile(linkTarget, oldCert.KeyPEM)
			}
		})
	}
}

func TestClient_NginxColdStartUsesSavedDigest(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux Nginx and systemctl command shims")
	}
	for _, tc := range []struct {
		name          string
		badHostConfig bool
		failedChange  bool
		reload        bool
	}{
		{name: "NoReload"},
		{name: "UnchangedSiteWithInvalidHostConfig", badHostConfig: true},
		{name: "ReturnToUnchangedSiteAfterFailedChange", badHostConfig: true, failedChange: true},
		{name: "RetryReloadWhenDiskMatchesButSavedDigestDiffers", reload: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			managed := filepath.Join(dir, "managed")
			write := func(path, content string, mode os.FileMode) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			nginxBin := filepath.Join(dir, "nginx")
			commandLog := filepath.Join(dir, "nginx.log")
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("NGINX_TEST_COMMAND_LOG", commandLog)
			write(filepath.Join(dir, "systemctl"), "#!/bin/sh\ntest \"$*\" = 'is-active --quiet nginx'\n", 0o755)
			write(nginxBin, `#!/bin/sh
printf '%s\n' "$*" >> "$NGINX_TEST_COMMAND_LOG"
if [ "$3" = -t ] && grep -q invalid_host_directive "$2"; then
	echo invalid_host_directive >&2
	exit 1
fi
`, 0o755)
			mainConf := filepath.Join(dir, "nginx.conf")
			mainContent := fmt.Sprintf("events {}\nhttp {\n# BEGIN EDGELINK MANAGED HTTP\ninclude %s/http/*.conf;\n# END EDGELINK MANAGED HTTP\n}\n", managed)
			if tc.badHostConfig {
				mainContent += "invalid_host_directive;\n"
			}
			write(mainConf, mainContent, 0o644)
			const siteName = "site.conf"
			allowed := &protocol.DesiredNginx{Sites: []protocol.DesiredNginxFile{{Name: siteName, Content: "server {}\n"}}}
			blocked := &protocol.DesiredNginx{Sites: []protocol.DesiredNginxFile{{Name: siteName, Content: "server { deny 192.0.2.1; }\n"}}}
			desired := allowed
			if tc.reload {
				desired = blocked
			}
			sitePath := filepath.Join(managed, "http", siteName)
			write(sitePath, desired.Sites[0].Content, 0o644)
			onDisk := LocalState{AppliedVersion: 1, NginxSHA256: nginx.HashDesiredNginx(allowed)}
			raw, err := json.Marshal(onDisk)
			if err != nil {
				t.Fatal(err)
			}
			statePath := filepath.Join(dir, "state.json")
			write(statePath, string(raw), 0o600)

			drv, fw, tunnels := &mockDriver{}, &mockFirewallMgr{}, &mockTunnelManager{}
			no := false
			cl, err := NewClient(Config{
				ServerURL: "http://127.0.0.1:1", MachineToken: "test-machine", StatePath: statePath,
				Nginx:    nginx.NewHostManager(nginx.Config{NginxBin: nginxBin, MainConfigPath: mainConf, ManagedDir: managed, AutoInstall: &no}),
				Firewall: fw, Tunnel: tunnels,
			}, drv)
			if err != nil {
				t.Fatal(err)
			}
			if err := cl.loadState(); err != nil {
				t.Fatal(err)
			}
			cl.setActiveConn(nil, make(chan []byte, 1))
			if tc.failedChange {
				res := applyNginxTestFrame(t, cl, protocol.SyncDesiredStatePayload{DesiredVersion: 2, Nginx: blocked})
				if res.Status != "rolled_back" || res.AppliedVersion != 1 || res.Steps["nginx"].Status != "rolled_back" ||
					cl.state.NginxSHA256 != onDisk.NginxSHA256 {
					t.Fatalf("failed Nginx change must keep the saved digest: %+v", res)
				}
				if err := os.Remove(commandLog); err != nil {
					t.Fatal(err)
				}
			}
			res := applyNginxTestFrame(t, cl, protocol.SyncDesiredStatePayload{
				DesiredVersion: 3, Nginx: desired, Singbox: &protocol.DesiredSingbox{ConfigJSON: json.RawMessage(`{"inbounds":[]}`)},
				PortHops: []protocol.DesiredPortHop{{TargetPort: 8443}}, Tunnels: []protocol.DesiredTunnel{{ID: "test-tunnel"}},
			})
			if res.Status != "applied" || res.AppliedVersion != 3 || drv.applyCalls != 1 || len(fw.calls) != 1 || tunnels.reconcileCalls != 1 {
				t.Fatalf("proxy apply: %+v, sing-box=%d port hops=%d tunnels=%d", res, drv.applyCalls, len(fw.calls), tunnels.reconcileCalls)
			}
			commands, cmdErr := os.ReadFile(commandLog)
			if tc.reload {
				if res.Steps["nginx"].Status != "reloaded" || cmdErr != nil || !strings.Contains(string(commands), " -s reload") {
					t.Fatalf("expected Nginx to retry reload: result=%+v, commands=%q (err=%v)", res, commands, cmdErr)
				}
			} else if res.Steps["nginx"].Status != "skipped" || !os.IsNotExist(cmdErr) {
				t.Fatalf("matching Nginx must skip validation and reload: result=%+v commands=%q (err=%v)", res, commands, cmdErr)
			}
			data, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &onDisk); err != nil || onDisk.NginxSHA256 != nginx.HashDesiredNginx(desired) {
				t.Fatalf("expected disk digest to match desired Nginx: %+v (err=%v)", onDisk, err)
			}
		})
	}
}

func TestClient_NginxCertificateReconcileAfterSingboxFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		restore   bool
		unrelated bool
	}{
		{name: "RestoreOldCertAndReloadNginx", restore: true},
		{name: "RetrySingboxWithNewCert"},
		{name: "RestoreSingboxOnlyCertAlsoReloadsNginx", restore: true, unrelated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			newClient := func(drv *mockDriver, ng *mockNginxManager) *Client {
				t.Helper()
				cl, err := NewClient(Config{
					ServerURL: "http://127.0.0.1:1", MachineToken: "test-machine", DataDir: dir, Nginx: ng,
				}, drv)
				if err != nil {
					t.Fatal(err)
				}
				cl.setActiveConn(nil, make(chan []byte, 1))
				return cl
			}
			drv := &mockDriver{}
			ng := &mockNginxManager{alive: true, applyFn: func(_ context.Context, d *protocol.DesiredNginx, force bool) (nginx.ApplyOutcome, error) {
				return nginx.ApplyOutcome{Reloaded: force, SHA256: nginx.HashDesiredNginx(d)}, nil
			}}
			cl := newClient(drv, ng)
			certPath := filepath.Join(dir, "cert.pem")
			oldCert := protocol.DesiredCert{ID: "site-cert", PathCert: certPath, CertPEM: "old cert"}
			newCert := oldCert
			newCert.CertPEM = "new cert"
			oldCerts, newCerts := []protocol.DesiredCert{oldCert}, []protocol.DesiredCert{newCert}
			if tc.unrelated {
				proxyCert := protocol.DesiredCert{ID: "proxy-cert", PathCert: filepath.Join(dir, "proxy.pem"), CertPEM: "old proxy cert"}
				oldCerts = append(oldCerts, proxyCert)
				proxyCert.CertPEM = "new proxy cert"
				newCerts = []protocol.DesiredCert{oldCert, proxyCert}
			}
			siteContent := fmt.Sprintf("server {\n ssl_certificate %q;\n}\n# ssl_certificate %q;", filepath.ToSlash(certPath), filepath.ToSlash(filepath.Join(dir, "proxy.pem")))
			frame := protocol.SyncDesiredStatePayload{
				DesiredVersion: 1,
				Nginx:          &protocol.DesiredNginx{Sites: []protocol.DesiredNginxFile{{Name: "site.conf", Content: siteContent}}},
				Certs:          oldCerts,
				Singbox:        &protocol.DesiredSingbox{ConfigJSON: json.RawMessage(`{"inbounds":[]}`)},
			}
			if res := applyNginxTestFrame(t, cl, frame); res.Status != "applied" {
				t.Fatalf("baseline: %+v", res)
			}
			drv.reloadErr = errors.New("sing-box certificate reload failed")
			frame.DesiredVersion, frame.Certs = 2, newCerts
			if res := applyNginxTestFrame(t, cl, frame); res.Status != "rolled_back" || res.AppliedVersion != 1 ||
				res.Steps["singbox"].Status != "failed" {
				t.Fatalf("partial apply: %+v", res)
			}

			if tc.restore {
				cl = newClient(drv, ng)
				if err := cl.loadState(); err != nil {
					t.Fatal(err)
				}
				frame.Certs = oldCerts
			}
			frame.DesiredVersion = 3
			drv.reloadErr = nil
			res := applyNginxTestFrame(t, cl, frame)
			wantNginx, wantSingbox := "skipped", "reloaded"
			if tc.restore {
				wantNginx, wantSingbox = "reloaded", "skipped"
			}
			if res.Status != "applied" || res.AppliedVersion != 3 || res.Steps["nginx"].Status != wantNginx || res.Steps["singbox"].Status != wantSingbox {
				t.Fatalf("want Nginx=%s and sing-box=%s, got %+v", wantNginx, wantSingbox, res)
			}
		})
	}
}

func TestClient_NginxReloadsCertificatesWithIndirectPaths(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"RelativePaths", "server { ssl_certificate cert.pem; ssl_certificate_key key.pem; }"},
		{"SymlinkPaths", "server { ssl_certificate live-cert.pem; ssl_certificate_key live-key.pem; }"},
		{"HostInclude", "server { include host-tls.conf; }"},
		{"InheritedHostTLS", "server { listen 443 ssl; }"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ng := &mockNginxManager{alive: true, applyFn: func(_ context.Context, d *protocol.DesiredNginx, force bool) (nginx.ApplyOutcome, error) {
				return nginx.ApplyOutcome{Reloaded: force, SHA256: nginx.HashDesiredNginx(d)}, nil
			}}
			cl, err := NewClient(Config{
				ServerURL: "http://127.0.0.1:1", MachineToken: "test-machine", DataDir: dir, Nginx: ng,
			}, &mockDriver{})
			if err != nil {
				t.Fatal(err)
			}
			cl.setActiveConn(nil, make(chan []byte, 1))
			frame := protocol.SyncDesiredStatePayload{
				DesiredVersion: 1,
				Nginx:          &protocol.DesiredNginx{Sites: []protocol.DesiredNginxFile{{Name: "site.conf", Content: tc.content}}},
				Certs: []protocol.DesiredCert{{
					ID: "site-cert", PathCert: filepath.Join(dir, "cert.pem"), PathKey: filepath.Join(dir, "key.pem"),
					CertPEM: "old cert", KeyPEM: "key",
				}},
			}
			if res := applyNginxTestFrame(t, cl, frame); res.Status != "applied" {
				t.Fatalf("baseline: %+v", res)
			}
			frame.DesiredVersion++
			frame.Certs[0].CertPEM = "new cert"
			if res := applyNginxTestFrame(t, cl, frame); res.Status != "applied" || res.Steps["nginx"].Status != "reloaded" || !ng.lastForceReload {
				t.Fatalf("certificate rotation must reload Nginx: %+v", res)
			}
			frame.DesiredVersion++
			if res := applyNginxTestFrame(t, cl, frame); res.Status != "applied" || res.Steps["nginx"].Status != "skipped" || ng.applyCalls != 2 {
				t.Fatalf("unchanged certificates must skip Nginx: %+v", res)
			}
		})
	}
}

func TestClient_NginxStagedConfigKeepsSavedDigestOnFailure(t *testing.T) {
	drv := &mockDriver{}
	ng := &mockNginxManager{alive: true, applyFn: func(_ context.Context, d *protocol.DesiredNginx, _ bool) (nginx.ApplyOutcome, error) {
		return nginx.ApplyOutcome{Changed: true, Reloaded: d.ReloadPolicy == "reload", SHA256: nginx.HashDesiredNginx(d)}, nil
	}}
	cl, err := NewClient(Config{
		ServerURL: "http://127.0.0.1:1", MachineToken: "test-machine", DataDir: t.TempDir(), Nginx: ng,
	}, drv)
	if err != nil {
		t.Fatal(err)
	}
	cl.setActiveConn(nil, make(chan []byte, 1))
	frame := protocol.SyncDesiredStatePayload{DesiredVersion: 1, Nginx: &protocol.DesiredNginx{
		ReloadPolicy: "reload", Sites: []protocol.DesiredNginxFile{{Name: "site.conf", Content: "server { deny all; }"}},
	}}
	if res := applyNginxTestFrame(t, cl, frame); res.Status != "applied" {
		t.Fatalf("baseline: %+v", res)
	}
	drv.applyErr = errors.New("sing-box apply failed")
	frame.DesiredVersion++
	frame.Nginx = &protocol.DesiredNginx{
		ReloadPolicy: "none", Sites: []protocol.DesiredNginxFile{{Name: "site.conf", Content: "server {}"}},
	}
	frame.Singbox = &protocol.DesiredSingbox{ConfigJSON: json.RawMessage(`{"inbounds":[]}`)}
	if res := applyNginxTestFrame(t, cl, frame); res.Status != "rolled_back" || res.AppliedVersion != 1 {
		t.Fatalf("staged frame: %+v", res)
	}
	drv.applyErr = nil
	frame.DesiredVersion++
	frame.Nginx.ReloadPolicy = "reload"
	if res := applyNginxTestFrame(t, cl, frame); res.Status != "applied" || res.Steps["nginx"].Status != "ok" || ng.applyCalls != 3 {
		t.Fatalf("staged configuration must be reloaded: result=%+v nginx applies=%d", res, ng.applyCalls)
	}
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

type orderRecordingDriver struct {
	*mockDriver
	eventsMu *sync.Mutex
	events   *[]string
}

func (d *orderRecordingDriver) ApplyConfig(ctx context.Context, configJSON []byte, sha256Hex string) error {
	d.eventsMu.Lock()
	*d.events = append(*d.events, "singbox")
	d.eventsMu.Unlock()
	return d.mockDriver.ApplyConfig(ctx, configJSON, sha256Hex)
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestClient_PersistsAndRestoresTunnelsAcrossRestart(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	wantTun := protocol.DesiredTunnel{
		ID:         "tun-persist-1",
		Role:       "client",
		Transport:  "wss_yamux",
		Endpoint:   "wss://entry.example.com:8443/tunnel",
		LocalPort:  18443,
		TargetAddr: "127.0.0.1:24443",
		Secret:     "persist-secret-token",
	}
	cfgBytes := []byte(`{"inbounds":[{"tag":"vless-persist-1"}]}`)
	cfgSHA := shaHex(cfgBytes)

	// 1. Initial client receives SyncDesiredState with Singbox + 1 wss_yamux DesiredTunnel.
	drv1 := &mockDriver{}
	tunMock1 := &mockTunnelManager{}
	cl1, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-persist-1",
		StatePath:         stateFile,
		HeartbeatInterval: 80 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
		Tunnel:            tunMock1,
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
		DesiredVersion: 1,
		Tunnels:        []protocol.DesiredTunnel{wantTun},
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
	})

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
	}, "cl1 apply.result")
	res1, err := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[0])
	if err != nil || res1.Status != "applied" || res1.AppliedVersion != 1 {
		t.Fatalf("unexpected cl1 apply.result: %+v (err=%v)", res1, err)
	}

	cancel1()
	_ = cl1.Close()
	if err := <-done1; err != nil {
		t.Fatalf("cl1 Run exit: %v", err)
	}

	// Verify state.json permissions (0600 on POSIX) and persisted Tunnels.
	stInfo, err := os.Stat(stateFile)
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if runtime.GOOS != "windows" && stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("state.json mode = %o, want 0600", stInfo.Mode().Perm())
	}
	rawState1, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	var st1 LocalState
	if err := json.Unmarshal(rawState1, &st1); err != nil {
		t.Fatalf("unmarshal state.json: %v", err)
	}
	if len(st1.Tunnels) != 1 || !reflect.DeepEqual(st1.Tunnels[0], wantTun) {
		t.Fatalf("persisted Tunnels = %+v, want [%+v]", st1.Tunnels, wantTun)
	}

	// 2. Restart a brand-new Client with the same StatePath and an offline dialer:
	//    tunnelMgr.Reconcile MUST run with persisted DesiredTunnel BEFORE driver.ApplyConfig.
	offlineDialer := &websocket.Dialer{
		NetDialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("offline")
		},
	}
	var eventsMu sync.Mutex
	var events []string
	drv2 := &orderRecordingDriver{
		mockDriver: &mockDriver{},
		eventsMu:   &eventsMu,
		events:     &events,
	}
	tunMock2 := &mockTunnelManager{
		reconcileFn: func(_ context.Context, _ []protocol.DesiredTunnel) error {
			eventsMu.Lock()
			events = append(events, "tunnels")
			eventsMu.Unlock()
			return nil
		},
	}
	cl2, err := NewClient(Config{
		ServerURL:    "http://127.0.0.1:1",
		MachineToken: "tok-persist-1",
		StatePath:    stateFile,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 100 * time.Millisecond,
		Dialer:       offlineDialer,
		Tunnel:       tunMock2,
	}, drv2)
	if err != nil {
		t.Fatalf("NewClient cl2: %v", err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- cl2.Run(ctx2) }()

	waitCond(t, 3*time.Second, func() bool {
		eventsMu.Lock()
		defer eventsMu.Unlock()
		return len(events) >= 2
	}, "startup reconcile order [tunnels, singbox]")

	cancel2()
	_ = cl2.Close()
	if err := <-done2; err != nil {
		t.Fatalf("cl2 Run exit: %v", err)
	}

	eventsMu.Lock()
	gotEvents := append([]string(nil), events...)
	eventsMu.Unlock()
	if len(gotEvents) != 2 || gotEvents[0] != "tunnels" || gotEvents[1] != "singbox" {
		t.Fatalf("startup reconcile order = %v, want [tunnels singbox]", gotEvents)
	}
	tunMock2.mu.Lock()
	restoredTunnels := append([]protocol.DesiredTunnel(nil), tunMock2.lastDesired...)
	tunMock2.mu.Unlock()
	if len(restoredTunnels) != 1 || !reflect.DeepEqual(restoredTunnels[0], wantTun) {
		t.Fatalf("startup tunnelMgr.Reconcile got %+v, want [%+v]", restoredTunnels, wantTun)
	}

	// 3. Startup tunnelMgr.Reconcile error logs a warning, preserves state.json, and still applies sing-box.
	var logBuf syncLogBuffer
	drvErr := &mockDriver{}
	tunErr := &mockTunnelManager{
		reconcileErr: errors.New("startup tunnel bind failure"),
	}
	clErr, err := NewClient(Config{
		ServerURL:    "http://127.0.0.1:1",
		MachineToken: "tok-persist-1",
		StatePath:    stateFile,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 100 * time.Millisecond,
		Dialer:       offlineDialer,
		Tunnel:       tunErr,
		Logger:       log.New(&logBuf, "", 0),
	}, drvErr)
	if err != nil {
		t.Fatalf("NewClient clErr: %v", err)
	}
	ctxErr, cancelErr := context.WithCancel(context.Background())
	doneErr := make(chan error, 1)
	go func() { doneErr <- clErr.Run(ctxErr) }()

	waitCond(t, 3*time.Second, func() bool {
		calls, running, _, _ := drvErr.snapshot()
		return calls == 1 && running
	}, "startup ApplyConfig despite tunnel reconcile error")

	cancelErr()
	_ = clErr.Close()
	if err := <-doneErr; err != nil {
		t.Fatalf("clErr Run exit: %v", err)
	}
	if !strings.Contains(logBuf.String(), "startup reverse tunnel reconcile warning") {
		t.Fatalf("expected startup reverse tunnel reconcile warning log, got %q", logBuf.String())
	}
	rawAfterWarn, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state.json after warn: %v", err)
	}
	var stAfterWarn LocalState
	if err := json.Unmarshal(rawAfterWarn, &stAfterWarn); err != nil {
		t.Fatalf("unmarshal state.json after warn: %v", err)
	}
	if len(stAfterWarn.Tunnels) != 1 || !reflect.DeepEqual(stAfterWarn.Tunnels[0], wantTun) {
		t.Fatalf("state.json tunnels wiped on startup warning: %+v", stAfterWarn.Tunnels)
	}

	// 4. Subsequent desired state with Tunnels: nil (both Singbox == nil and Singbox skipped paths) clears tunnels in state.json.
	drv3 := &mockDriver{}
	tunMock3 := &mockTunnelManager{}
	cl3, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-persist-1",
		StatePath:         stateFile,
		HeartbeatInterval: 80 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
		Tunnel:            tunMock3,
	}, drv3)
	if err != nil {
		t.Fatalf("NewClient cl3: %v", err)
	}
	ctx3, cancel3 := context.WithCancel(context.Background())
	done3 := make(chan error, 1)
	go func() { done3 <- cl3.Run(ctx3) }()

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 2
	}, "cl3 auth.hello")

	// 4a. Singbox == nil path clears persisted tunnels.
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 2,
		Tunnels:        nil,
		Singbox:        nil,
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
	}, "cl3 apply.result v2 (Singbox nil)")

	rawAfterNil, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state.json after nil: %v", err)
	}
	var stAfterNil LocalState
	if err := json.Unmarshal(rawAfterNil, &stAfterNil); err != nil {
		t.Fatalf("unmarshal state.json after nil: %v", err)
	}
	if len(stAfterNil.Tunnels) != 0 || strings.Contains(string(rawAfterNil), "\"tunnels\"") {
		t.Fatalf("expected tunnels cleared in state.json (Singbox nil), got %s", string(rawAfterNil))
	}

	// 4b. Singbox skipped path updates and then clears persisted tunnels.
	wantTun2 := wantTun
	wantTun2.ID = "tun-persist-2"
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 3,
		Tunnels:        []protocol.DesiredTunnel{wantTun2},
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 3
	}, "cl3 apply.result v3 (Singbox skipped, add tun-persist-2)")

	rawAfterV3, _ := os.ReadFile(stateFile)
	var stAfterV3 LocalState
	_ = json.Unmarshal(rawAfterV3, &stAfterV3)
	if len(stAfterV3.Tunnels) != 1 || !reflect.DeepEqual(stAfterV3.Tunnels[0], wantTun2) {
		t.Fatalf("expected tun-persist-2 persisted on singbox skip path, got %+v", stAfterV3.Tunnels)
	}

	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 4,
		Tunnels:        nil,
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 4
	}, "cl3 apply.result v4 (Singbox skipped, clear tunnels)")

	rawAfterV4, _ := os.ReadFile(stateFile)
	var stAfterV4 LocalState
	_ = json.Unmarshal(rawAfterV4, &stAfterV4)
	if len(stAfterV4.Tunnels) != 0 || strings.Contains(string(rawAfterV4), "\"tunnels\"") {
		t.Fatalf("expected tunnels cleared in state.json (singbox skip path), got %s", string(rawAfterV4))
	}

	cancel3()
	_ = cl3.Close()
	if err := <-done3; err != nil {
		t.Fatalf("cl3 Run exit: %v", err)
	}
}

type mockUpdater struct {
	mu            sync.Mutex
	requests      []updater.UpgradeRequest
	res           updater.UpgradeResult
	err           error
	scheduleCalls int
	onSchedule    func()
}

func (m *mockUpdater) Upgrade(_ context.Context, req updater.UpgradeRequest) (updater.UpgradeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests = append(m.requests, req)
	if m.err != nil {
		return updater.UpgradeResult{}, m.err
	}
	return m.res, nil
}

func (m *mockUpdater) ScheduleRestart() {
	m.mu.Lock()
	m.scheduleCalls++
	cb := m.onSchedule
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func TestClient_UpgradeAgentControlAction(t *testing.T) {
	// 1. Updater == nil -> returns control.ack (success: false).
	t.Run("disabled when updater is nil", func(t *testing.T) {
		hub := newMockHub(t)
		dir := t.TempDir()
		drv := &mockDriver{version: "sing-box version 1.11.0-mock"}
		cl, err := NewClient(Config{
			ServerURL:    hub.url,
			MachineToken: "tok-upgrade-disabled",
			StatePath:    filepath.Join(dir, "state.json"),
			Dialer:       hub.dialer(),
		}, drv)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- cl.Run(ctx) }()

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
		}, "auth.hello")

		hub.sendToLatest(t, protocol.TypeControlAction, protocol.ControlActionPayload{
			RequestID: "req-disabled",
			Action:    "upgrade_agent",
			Params: map[string]string{
				"target_version": "v0.4.0",
				"download_url":   "https://example.com/agent",
				"sha256":         strings.Repeat("a", 64),
			},
		})

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeControlAck)) >= 1
		}, "control.ack disabled")

		ackEnv := hub.findEnvelopes(protocol.TypeControlAck)[0]
		ack, err := protocol.DecodePayload[protocol.ControlAckPayload](ackEnv)
		if err != nil {
			t.Fatalf("DecodePayload: %v", err)
		}
		if ack.RequestID != "req-disabled" || ack.Success || !strings.Contains(ack.Message, "disabled") {
			t.Fatalf("unexpected disabled ack: %+v", ack)
		}

		cancel()
		_ = cl.Close()
		<-done
	})

	// 2. Upgrade failure -> control.ack (success: false), ScheduleRestart NOT called.
	t.Run("failure sends negative ack and never schedules restart", func(t *testing.T) {
		hub := newMockHub(t)
		dir := t.TempDir()
		drv := &mockDriver{version: "sing-box version 1.11.0-mock"}
		up := &mockUpdater{err: errors.New("sha256 mismatch")}

		cl, err := NewClient(Config{
			ServerURL:    hub.url,
			MachineToken: "tok-upgrade-fail",
			StatePath:    filepath.Join(dir, "state.json"),
			Dialer:       hub.dialer(),
			Updater:      up,
		}, drv)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- cl.Run(ctx) }()

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
		}, "auth.hello")

		hub.sendToLatest(t, protocol.TypeControlAction, protocol.ControlActionPayload{
			RequestID: "req-fail",
			Action:    "upgrade_agent",
			Params: map[string]string{
				"target_version": "v0.4.0",
				"download_url":   "https://example.com/agent",
				"sha256":         strings.Repeat("b", 64),
			},
		})

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeControlAck)) >= 1
		}, "control.ack fail")

		ackEnv := hub.findEnvelopes(protocol.TypeControlAck)[0]
		ack, err := protocol.DecodePayload[protocol.ControlAckPayload](ackEnv)
		if err != nil {
			t.Fatalf("DecodePayload: %v", err)
		}
		if ack.RequestID != "req-fail" || ack.Success || !strings.Contains(ack.Message, "sha256 mismatch") {
			t.Fatalf("unexpected fail ack: %+v", ack)
		}
		up.mu.Lock()
		sched := up.scheduleCalls
		up.mu.Unlock()
		if sched != 0 {
			t.Fatalf("expected ScheduleRestart calls = 0 on failure, got %d", sched)
		}

		cancel()
		_ = cl.Close()
		<-done
	})

	// 3. Upgrade success -> control.ack (success: true) with UpgradeResult, followed by ScheduleRestart.
	t.Run("success enqueues ack before scheduling restart", func(t *testing.T) {
		hub := newMockHub(t)
		dir := t.TempDir()
		drv := &mockDriver{version: "sing-box version 1.11.0-mock"}

		var eventsMu sync.Mutex
		var order []string
		scheduledCh := make(chan struct{}, 1)
		up := &mockUpdater{
			res: updater.UpgradeResult{
				TargetVersion:  "v0.4.0",
				PreviousPath:   "/usr/local/bin/edgelink-agent",
				BackupPath:     "/usr/local/bin/edgelink-agent.bak",
				SHA256:         strings.Repeat("c", 64),
				Bytes:          12345,
				SmokeOutput:    "edgelink-agent v0.4.0",
				RestartPending: true,
			},
			onSchedule: func() {
				eventsMu.Lock()
				order = append(order, "schedule_restart")
				eventsMu.Unlock()
				select {
				case scheduledCh <- struct{}{}:
				default:
				}
			},
		}

		cl, err := NewClient(Config{
			ServerURL:    hub.url,
			MachineToken: "tok-upgrade-ok",
			StatePath:    filepath.Join(dir, "state.json"),
			Dialer:       hub.dialer(),
			Updater:      up,
		}, drv)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- cl.Run(ctx) }()

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
		}, "auth.hello")

		hub.sendToLatest(t, protocol.TypeControlAction, protocol.ControlActionPayload{
			RequestID: "req-ok",
			Action:    "upgrade_agent",
			Params: map[string]string{
				"target_version": "v0.4.0",
				"download_url":   "https://example.com/agent",
				"sha256":         strings.Repeat("c", 64),
				"auth_token":     "bearer-tok",
			},
		})

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeControlAck)) >= 1
		}, "control.ack ok")

		select {
		case <-scheduledCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for ScheduleRestart")
		}

		ackEnv := hub.findEnvelopes(protocol.TypeControlAck)[0]
		ack, err := protocol.DecodePayload[protocol.ControlAckPayload](ackEnv)
		if err != nil {
			t.Fatalf("DecodePayload: %v", err)
		}
		if ack.RequestID != "req-ok" || !ack.Success || ack.Action != "upgrade_agent" {
			t.Fatalf("unexpected success ack: %+v", ack)
		}
		var res updater.UpgradeResult
		if err := json.Unmarshal(ack.Data, &res); err != nil {
			t.Fatalf("unmarshal ack.Data: %v", err)
		}
		if res.TargetVersion != "v0.4.0" || res.Bytes != 12345 || !res.RestartPending {
			t.Fatalf("unexpected UpgradeResult in ack.Data: %+v", res)
		}
		up.mu.Lock()
		reqs := append([]updater.UpgradeRequest(nil), up.requests...)
		sched := up.scheduleCalls
		up.mu.Unlock()
		if len(reqs) != 1 || reqs[0].AuthToken != "bearer-tok" || reqs[0].TargetVersion != "v0.4.0" {
			t.Fatalf("unexpected UpgradeRequest passed to updater: %+v", reqs)
		}
		if sched != 1 {
			t.Fatalf("expected ScheduleRestart called once, got %d", sched)
		}

		cancel()
		_ = cl.Close()
		<-done
	})

	// 4. Enqueue failure (disconnected or full sendCh) -> ScheduleRestart must NOT be called.
	t.Run("skips ScheduleRestart if control.ack fails to enqueue", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			fullSendCh bool
		}{
			{name: "disconnected sendCh nil", fullSendCh: false},
			{name: "full sendCh", fullSendCh: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				drv := &mockDriver{version: "sing-box version 1.11.0-mock"}
				up := &mockUpdater{
					res: updater.UpgradeResult{
						TargetVersion:  "v0.4.0",
						SHA256:         strings.Repeat("d", 64),
						Bytes:          1024,
						SmokeOutput:    "edgelink-agent v0.4.0",
						RestartPending: true,
					},
				}
				cl, err := NewClient(Config{
					ServerURL:    "https://center.example.com",
					MachineToken: "tok-enqueue-fail",
					StatePath:    filepath.Join(dir, "state.json"),
					Updater:      up,
				}, drv)
				if err != nil {
					t.Fatalf("NewClient: %v", err)
				}
				if tc.fullSendCh {
					ch := make(chan []byte, 1)
					ch <- []byte("already-full")
					cl.setActiveConn(nil, ch)
				}

				cl.handleUpgradeAction(context.Background(), protocol.ControlActionPayload{
					RequestID: "req-drop-ack",
					Action:    "upgrade_agent",
					Params: map[string]string{
						"target_version": "v0.4.0",
						"download_url":   "https://example.com/agent",
						"sha256":         strings.Repeat("d", 64),
					},
				})

				up.mu.Lock()
				sched := up.scheduleCalls
				up.mu.Unlock()
				if sched != 0 {
					t.Fatalf("expected ScheduleRestart NOT called when enqueueEnvelope fails, got %d", sched)
				}
			})
		}
	})
}

func TestClient_NginxLogSummaryControlAction(t *testing.T) {
	t.Run("analyzes allowlisted access log and returns AccessLogSummary JSON", func(t *testing.T) {
		hub := newMockHub(t)
		dir := t.TempDir()
		logDir := filepath.Join(dir, "nginx-logs")
		if err := os.MkdirAll(logDir, 0o755); err != nil {
			t.Fatalf("mkdir logDir: %v", err)
		}
		now := time.Now().UTC()
		logBody := strings.Join([]string{
			fmt.Sprintf("203.0.113.10 - - [%s] \"GET /index.html HTTP/1.1\" 200 128 \"-\" \"Mozilla/5.0\"", now.Add(-5*time.Minute).Format("02/Jan/2006:15:04:05 -0700")),
			fmt.Sprintf("198.51.100.77 - - [%s] \"GET /.env HTTP/1.1\" 444 0 \"-\" \"sqlmap/1.7\"", now.Add(-2*time.Minute).Format("02/Jan/2006:15:04:05 -0700")),
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(logDir, "site.access.log"), []byte(logBody), 0o644); err != nil {
			t.Fatalf("write access log: %v", err)
		}

		drv := &mockDriver{version: "sing-box version 1.11.0-mock"}
		cl, err := NewClient(Config{
			ServerURL:    hub.url,
			MachineToken: "tok-log-summary",
			StatePath:    filepath.Join(dir, "state.json"),
			Dialer:       hub.dialer(),
			NginxLogDirs: []string{logDir},
		}, drv)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- cl.Run(ctx) }()

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
		}, "auth.hello")

		hub.sendToLatest(t, protocol.TypeControlAction, protocol.ControlActionPayload{
			RequestID: "req-log-ok",
			Action:    "nginx_log_summary",
			Params: map[string]string{
				"window_minutes": "60",
				"max_lines":      "500",
			},
		})

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeControlAck)) >= 1
		}, "control.ack ok")

		ackEnv := hub.findEnvelopes(protocol.TypeControlAck)[0]
		ack, err := protocol.DecodePayload[protocol.ControlAckPayload](ackEnv)
		if err != nil {
			t.Fatalf("DecodePayload: %v", err)
		}
		if ack.RequestID != "req-log-ok" || !ack.Success || ack.Action != "nginx_log_summary" {
			t.Fatalf("unexpected control.ack: %+v", ack)
		}
		var summary nginx.AccessLogSummary
		if err := json.Unmarshal(ack.Data, &summary); err != nil {
			t.Fatalf("unmarshal AccessLogSummary: %v", err)
		}
		if summary.WindowMinutes != 60 || summary.TotalRequests != 2 || summary.BlockedCount != 1 {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		if len(summary.RecentSuspicious) != 1 || summary.RecentSuspicious[0].ClientIP != "198.51.100.77" {
			t.Fatalf("unexpected RecentSuspicious: %+v", summary.RecentSuspicious)
		}

		cancel()
		_ = cl.Close()
		<-done
	})

	t.Run("missing log dir returns zeroed summary and required JSON keys", func(t *testing.T) {
		hub := newMockHub(t)
		dir := t.TempDir()
		missingDir := filepath.Join(dir, "missing-logs")
		drv := &mockDriver{version: "sing-box version 1.11.0-mock"}
		cl, err := NewClient(Config{
			ServerURL:    hub.url,
			MachineToken: "tok-log-empty",
			StatePath:    filepath.Join(dir, "state.json"),
			Dialer:       hub.dialer(),
			NginxLogDirs: []string{missingDir},
		}, drv)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- cl.Run(ctx) }()

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
		}, "auth.hello")

		hub.sendToLatest(t, protocol.TypeControlAction, protocol.ControlActionPayload{
			RequestID: "req-log-empty",
			Action:    "nginx_log_summary",
		})

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeControlAck)) >= 1
		}, "control.ack empty")

		ack, err := protocol.DecodePayload[protocol.ControlAckPayload](hub.findEnvelopes(protocol.TypeControlAck)[0])
		if err != nil {
			t.Fatalf("DecodePayload: %v", err)
		}
		if !ack.Success {
			t.Fatalf("expected success=true for missing/empty log dir, got %+v", ack)
		}
		var obj map[string]any
		if err := json.Unmarshal(ack.Data, &obj); err != nil {
			t.Fatalf("unmarshal ack.Data: %v", err)
		}
		for _, key := range []string{"window_minutes", "total_requests", "blocked_count", "status_counts", "top_ips", "top_paths"} {
			if _, ok := obj[key]; !ok {
				t.Fatalf("missing required key %q in ack.Data=%s", key, string(ack.Data))
			}
		}

		cancel()
		_ = cl.Close()
		<-done
	})

	t.Run("rejects traversal, outside log_dir, and invalid params with negative ack", func(t *testing.T) {
		hub := newMockHub(t)
		dir := t.TempDir()
		logDir := filepath.Join(dir, "nginx-logs")
		_ = os.MkdirAll(logDir, 0o755)

		drv := &mockDriver{version: "sing-box version 1.11.0-mock"}
		cl, err := NewClient(Config{
			ServerURL:    hub.url,
			MachineToken: "tok-log-bad",
			StatePath:    filepath.Join(dir, "state.json"),
			Dialer:       hub.dialer(),
			NginxLogDirs: []string{logDir},
		}, drv)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- cl.Run(ctx) }()

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
		}, "auth.hello")

		badCases := []struct {
			reqID  string
			params map[string]string
		}{
			{reqID: "req-trav", params: map[string]string{"log_dir": "../../etc"}},
			{reqID: "req-outside", params: map[string]string{"log_dir": "/etc"}},
			{reqID: "req-bad-win", params: map[string]string{"window_minutes": "0"}},
			{reqID: "req-over-max-win", params: map[string]string{"window_minutes": "43201"}},
			{reqID: "req-overflow-win", params: map[string]string{"window_minutes": "200000000"}},
			{reqID: "req-bad-lines", params: map[string]string{"max_lines": "-5"}},
		}

		for i, tc := range badCases {
			hub.sendToLatest(t, protocol.TypeControlAction, protocol.ControlActionPayload{
				RequestID: tc.reqID,
				Action:    "nginx_log_summary",
				Params:    tc.params,
			})
			wantCount := i + 1
			waitCond(t, 3*time.Second, func() bool {
				return len(hub.findEnvelopes(protocol.TypeControlAck)) >= wantCount
			}, "control.ack "+tc.reqID)

			ack, err := protocol.DecodePayload[protocol.ControlAckPayload](hub.findEnvelopes(protocol.TypeControlAck)[i])
			if err != nil {
				t.Fatalf("DecodePayload(%s): %v", tc.reqID, err)
			}
			if ack.RequestID != tc.reqID || ack.Success {
				t.Fatalf("%s: expected negative control.ack, got %+v", tc.reqID, ack)
			}
		}

		// Boundary: window_minutes == 43200 (30 days) must succeed.
		hub.sendToLatest(t, protocol.TypeControlAction, protocol.ControlActionPayload{
			RequestID: "req-max-win-ok",
			Action:    "nginx_log_summary",
			Params:    map[string]string{"window_minutes": "43200"},
		})
		wantOKCount := len(badCases) + 1
		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeControlAck)) >= wantOKCount
		}, "control.ack req-max-win-ok")
		okAck, err := protocol.DecodePayload[protocol.ControlAckPayload](hub.findEnvelopes(protocol.TypeControlAck)[len(badCases)])
		if err != nil {
			t.Fatalf("DecodePayload(req-max-win-ok): %v", err)
		}
		if okAck.RequestID != "req-max-win-ok" || !okAck.Success {
			t.Fatalf("req-max-win-ok: expected success=true, got %+v", okAck)
		}
		var maxWinSummary nginx.AccessLogSummary
		if err := json.Unmarshal(okAck.Data, &maxWinSummary); err != nil {
			t.Fatalf("unmarshal req-max-win-ok summary: %v", err)
		}
		if maxWinSummary.WindowMinutes != 43200 {
			t.Fatalf("req-max-win-ok WindowMinutes = %d, want 43200", maxWinSummary.WindowMinutes)
		}

		cancel()
		_ = cl.Close()
		<-done
	})
}

func TestClient_ClearsCertsSHA256AndRollsBackTunnelsOnSingboxFailure(t *testing.T) {
	t.Run("clears certs_sha256 on empty Certs when Singbox is nil or skipped", func(t *testing.T) {
		hub := newMockHub(t)
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "state.json")
		certPath := filepath.Join(dir, "certs", "edge.crt")
		keyPath := filepath.Join(dir, "certs", "edge.key")

		drv := &mockDriver{}
		cl, err := NewClient(Config{
			ServerURL:         hub.url,
			MachineToken:      "tok-certs-clear",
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
		done := make(chan error, 1)
		go func() { done <- cl.Run(ctx) }()

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
		}, "auth.hello")

		cfgBytes := []byte(`{"inbounds":[{"tag":"vless-cert"}]}`)
		cfgSHA := shaHex(cfgBytes)
		certs := []protocol.DesiredCert{{
			ID: "c1", CertPEM: "CERT", KeyPEM: "KEY", PathCert: certPath, PathKey: keyPath,
		}}

		// v1: sets CertsSHA256.
		hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
			DesiredVersion: 1,
			Certs:          certs,
			Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
		})
		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
		}, "apply.result v1")

		readState := func() LocalState {
			raw, err := os.ReadFile(stateFile)
			if err != nil {
				t.Fatalf("read state.json: %v", err)
			}
			var st LocalState
			if err := json.Unmarshal(raw, &st); err != nil {
				t.Fatalf("unmarshal state.json: %v", err)
			}
			return st
		}
		if st1 := readState(); st1.CertsSHA256 == "" {
			t.Fatalf("expected non-empty CertsSHA256 at v1")
		}

		// v2: Singbox == nil and Certs == nil -> CertsSHA256 cleared.
		hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
			DesiredVersion: 2,
			Certs:          nil,
			Singbox:        nil,
		})
		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
		}, "apply.result v2")
		if st2 := readState(); st2.CertsSHA256 != "" {
			t.Fatalf("expected CertsSHA256 cleared when Singbox == nil, got %q", st2.CertsSHA256)
		}

		// v3: re-seed CertsSHA256.
		hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
			DesiredVersion: 3,
			Certs:          certs,
			Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
		})
		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 3
		}, "apply.result v3")
		if st3 := readState(); st3.CertsSHA256 == "" {
			t.Fatalf("expected non-empty CertsSHA256 at v3")
		}

		// v4: Singbox unchanged (skip path) and Certs == nil -> CertsSHA256 cleared.
		hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
			DesiredVersion: 4,
			Certs:          nil,
			Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfgBytes, SHA256: cfgSHA},
		})
		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 4
		}, "apply.result v4")
		if st4 := readState(); st4.CertsSHA256 != "" {
			t.Fatalf("expected CertsSHA256 cleared on singbox skip path, got %q", st4.CertsSHA256)
		}

		cancel()
		_ = cl.Close()
		<-done
	})

	t.Run("rolls back tunnelMgr to previous tunnels when singbox ApplyConfig or Reload fails", func(t *testing.T) {
		hub := newMockHub(t)
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "state.json")
		certPath := filepath.Join(dir, "certs", "edge.crt")
		keyPath := filepath.Join(dir, "certs", "edge.key")

		drv := &mockDriver{}
		tunMock := &mockTunnelManager{}
		cl, err := NewClient(Config{
			ServerURL:         hub.url,
			MachineToken:      "tok-tun-rb",
			StatePath:         stateFile,
			HeartbeatInterval: 200 * time.Millisecond,
			TrafficInterval:   5 * time.Second,
			ReconnectMin:      30 * time.Millisecond,
			ReconnectMax:      100 * time.Millisecond,
			Dialer:            hub.dialer(),
			Tunnel:            tunMock,
		}, drv)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- cl.Run(ctx) }()

		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
		}, "auth.hello")

		tun1 := protocol.DesiredTunnel{
			ID: "tun-1", Role: "client", Transport: "wss_yamux",
			Endpoint: "wss://entry.example.com:8443/t", TargetAddr: "127.0.0.1:10001", Secret: "s1",
		}
		tun2 := protocol.DesiredTunnel{
			ID: "tun-2", Role: "client", Transport: "wss_yamux",
			Endpoint: "wss://entry.example.com:8443/t", TargetAddr: "127.0.0.1:10002", Secret: "s2",
		}
		cfg1 := []byte(`{"inbounds":[{"tag":"v1"}]}`)
		sha1 := shaHex(cfg1)
		cfg2 := []byte(`{"inbounds":[{"tag":"v2-bad"}]}`)
		sha2 := shaHex(cfg2)

		// v1 applies cleanly with tun1.
		hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
			DesiredVersion: 1,
			Tunnels:        []protocol.DesiredTunnel{tun1},
			Certs: []protocol.DesiredCert{{
				ID: "c1", CertPEM: "C1", KeyPEM: "K1", PathCert: certPath, PathKey: keyPath,
			}},
			Singbox: &protocol.DesiredSingbox{ConfigJSON: cfg1, SHA256: sha1},
		})
		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
		}, "apply.result v1")

		// v2 fails in driver.ApplyConfig -> must roll back tunnelMgr to [tun1].
		drv.mu.Lock()
		drv.applyErr = errors.New("apply boom")
		drv.mu.Unlock()

		hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
			DesiredVersion: 2,
			Tunnels:        []protocol.DesiredTunnel{tun2},
			Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfg2, SHA256: sha2},
		})
		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
		}, "apply.result v2 rollback")

		res2, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[1])
		if res2.Status != "rolled_back" || res2.AppliedVersion != 1 {
			t.Fatalf("expected rolled_back at v1, got %+v", res2)
		}
		tunMock.mu.Lock()
		callsAfterApplyFail := tunMock.reconcileCalls
		lastAfterApplyFail := append([]protocol.DesiredTunnel(nil), tunMock.lastDesired...)
		tunMock.mu.Unlock()
		if callsAfterApplyFail != 3 || len(lastAfterApplyFail) != 1 || lastAfterApplyFail[0].ID != "tun-1" {
			t.Fatalf("expected tunnelMgr rolled back to tun-1 (calls=%d), got %+v", callsAfterApplyFail, lastAfterApplyFail)
		}

		// v3 fails in driver.Reload (unchanged Singbox + rotated Certs) -> must roll back tunnelMgr to [tun1].
		drv.mu.Lock()
		drv.applyErr = nil
		drv.reloadErr = errors.New("reload boom")
		drv.mu.Unlock()

		hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
			DesiredVersion: 3,
			Tunnels:        []protocol.DesiredTunnel{tun2},
			Certs: []protocol.DesiredCert{{
				ID: "c1", CertPEM: "C2", KeyPEM: "K2", PathCert: certPath, PathKey: keyPath,
			}},
			Singbox: &protocol.DesiredSingbox{ConfigJSON: cfg1, SHA256: sha1},
		})
		waitCond(t, 3*time.Second, func() bool {
			return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 3
		}, "apply.result v3 reload rollback")

		res3, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[2])
		if res3.Status != "rolled_back" || res3.AppliedVersion != 1 {
			t.Fatalf("expected reload rolled_back at v1, got %+v", res3)
		}
		tunMock.mu.Lock()
		callsAfterReloadFail := tunMock.reconcileCalls
		lastAfterReloadFail := append([]protocol.DesiredTunnel(nil), tunMock.lastDesired...)
		tunMock.mu.Unlock()
		if callsAfterReloadFail != 5 || len(lastAfterReloadFail) != 1 || lastAfterReloadFail[0].ID != "tun-1" {
			t.Fatalf("expected tunnelMgr rolled back to tun-1 after reload fail (calls=%d), got %+v", callsAfterReloadFail, lastAfterReloadFail)
		}

		cancel()
		_ = cl.Close()
		<-done
	})
}

func TestClient_CertDirRemappingAndTraversalSafety(t *testing.T) {
	customDir := t.TempDir()
	if got := resolveCertTargetPath("/etc/edgelink/certs/c1/fullchain.pem", ""); got != "/etc/edgelink/certs/c1/fullchain.pem" {
		t.Fatalf("expected empty certDir to preserve original path, got %q", got)
	}
	want := filepath.Join(customDir, "c1", "fullchain.pem")
	if got := resolveCertTargetPath("/etc/edgelink/certs/c1/fullchain.pem", customDir); got != want {
		t.Fatalf("resolveCertTargetPath = %q, want %q", got, want)
	}
	if got := resolveCertTargetPath("/etc/edgelink/certs/../../etc/passwd", customDir); got != "/etc/edgelink/certs/../../etc/passwd" {
		t.Fatalf("expected traversal path not to remap into certDir, got %q", got)
	}
	if got := resolveCertTargetPath("/custom/ssl/cert.pem", customDir); got != "/custom/ssl/cert.pem" {
		t.Fatalf("expected non-default path preserved, got %q", got)
	}

	cl := &Client{certDir: customDir}
	if _, err := cl.deployCerts([]protocol.DesiredCert{{
		ID:       "c1",
		CertPEM:  "CERT-DATA",
		KeyPEM:   "KEY-DATA",
		PathCert: "/etc/edgelink/certs/c1/fullchain.pem",
		PathKey:  "/etc/edgelink/certs/c1/privkey.pem",
	}}, false); err != nil {
		t.Fatalf("deployCerts: %v", err)
	}
	gotCert, err := os.ReadFile(filepath.Join(customDir, "c1", "fullchain.pem"))
	if err != nil || string(gotCert) != "CERT-DATA" {
		t.Fatalf("remapped cert mismatch: %q (err=%v)", string(gotCert), err)
	}
	gotKey, err := os.ReadFile(filepath.Join(customDir, "c1", "privkey.pem"))
	if err != nil || string(gotKey) != "KEY-DATA" {
		t.Fatalf("remapped key mismatch: %q (err=%v)", string(gotKey), err)
	}
}

type mockNetTuneManager struct {
	mu       sync.Mutex
	calls    int
	last     *protocol.DesiredNetTune
	applyErr error
	outcome  nettune.ApplyOutcome
	live     nettune.LiveStatus
}

func (m *mockNetTuneManager) Apply(_ context.Context, desired *protocol.DesiredNetTune) (nettune.ApplyOutcome, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if desired != nil {
		cp := *desired
		m.last = &cp
	} else {
		m.last = nil
	}
	if m.applyErr != nil {
		return m.outcome, m.applyErr
	}
	out := m.outcome
	if out.SHA256 == "" && desired != nil {
		out.SHA256 = desired.SHA256
	}
	return out, nil
}

func (m *mockNetTuneManager) LiveStatus(_ context.Context) nettune.LiveStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.live
}

func TestClient_NetTuneNonFatalPersistenceAndTelemetry(t *testing.T) {
	hub := newMockHub(t)
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")

	drv := &mockDriver{}
	ntMock := &mockNetTuneManager{
		applyErr: errors.New("sysctl failed in container"),
		outcome:  nettune.ApplyOutcome{RolledBack: true},
		live: nettune.LiveStatus{
			Profile: "bbr_fq",
			CC:      "bbr",
			Qdisc:   "fq",
			RmemMax: 16777216,
			Note:    "fallback note",
		},
	}

	cl, err := NewClient(Config{
		ServerURL:         hub.url,
		MachineToken:      "tok-nettune",
		StatePath:         stateFile,
		HeartbeatInterval: 80 * time.Millisecond,
		TrafficInterval:   5 * time.Second,
		ReconnectMin:      30 * time.Millisecond,
		ReconnectMax:      100 * time.Millisecond,
		Dialer:            hub.dialer(),
		NetTune:           ntMock,
	}, drv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cl.Run(ctx) }()

	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeAuthHello)) >= 1
	}, "auth.hello")

	// 1. Even when NetTune fails, sing-box startup MUST NOT be blocked and apply.result must be "applied" with net_tune step warning.
	cfg1 := []byte(`{"inbounds":[{"tag":"vless-1"}]}`)
	sha1 := shaHex(cfg1)
	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 1,
		NetTune:        &protocol.DesiredNetTune{Profile: "bbr_fq", SHA256: "nt-sha-1"},
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfg1, SHA256: sha1},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 1
	}, "apply.result v1")

	res1, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[0])
	if res1.Status != "applied" || res1.AppliedVersion != 1 {
		t.Fatalf("expected sing-box applied even if nettune warns, got %+v", res1)
	}
	if res1.Steps["net_tune"].Status != "warning" {
		t.Fatalf("expected net_tune step status=warning, got %+v", res1.Steps["net_tune"])
	}
	_, running, _, _ := drv.snapshot()
	if !running {
		t.Fatal("expected sing-box running despite nettune failure")
	}

	// 2. Next sync succeeds and persists NetTuneSHA256 in state.json.
	ntMock.mu.Lock()
	ntMock.applyErr = nil
	ntMock.outcome = nettune.ApplyOutcome{Changed: true, SHA256: "nt-sha-2"}
	ntMock.mu.Unlock()

	hub.sendToLatest(t, protocol.TypeSyncDesiredState, protocol.SyncDesiredStatePayload{
		DesiredVersion: 2,
		NetTune:        &protocol.DesiredNetTune{Profile: "bbr_cake", SHA256: "nt-sha-2"},
		Singbox:        &protocol.DesiredSingbox{ConfigJSON: cfg1, SHA256: sha1},
	})
	waitCond(t, 3*time.Second, func() bool {
		return len(hub.findEnvelopes(protocol.TypeApplyResult)) >= 2
	}, "apply.result v2")

	res2, _ := protocol.DecodePayload[protocol.ApplyResultPayload](hub.findEnvelopes(protocol.TypeApplyResult)[1])
	if res2.Steps["net_tune"].Status != "ok" {
		t.Fatalf("expected net_tune step status=ok, got %+v", res2.Steps["net_tune"])
	}

	rawState, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	var st LocalState
	if err := json.Unmarshal(rawState, &st); err != nil {
		t.Fatalf("unmarshal state.json: %v", err)
	}
	if st.NetTuneSHA256 != "nt-sha-2" {
		t.Fatalf("expected NetTuneSHA256='nt-sha-2' persisted in state.json, got %q", st.NetTuneSHA256)
	}

	// 3. HeartbeatTelemetryPayload includes live NetTune* fields.
	waitCond(t, 3*time.Second, func() bool {
		for _, env := range hub.findEnvelopes(protocol.TypeHeartbeatTelemetry) {
			hb, err := protocol.DecodePayload[protocol.HeartbeatTelemetryPayload](env)
			if err == nil && hb.NetTuneProfile == "bbr_fq" && hb.NetTuneCC == "bbr" &&
				hb.NetTuneQdisc == "fq" && hb.NetTuneRmemMax == 16777216 && hb.NetTuneNote == "fallback note" {
				return true
			}
		}
		return false
	}, "heartbeat telemetry includes NetTune fields")

	cancel()
	_ = cl.Close()
	<-done
}
