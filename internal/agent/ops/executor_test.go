package ops

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/pkg/protocol"
)

type mockPTYSession struct {
	mu       sync.Mutex
	inR      *io.PipeReader
	inW      *io.PipeWriter
	outR     *io.PipeReader
	outW     *io.PipeWriter
	resizes  [][2]uint16
	closed   bool
	waitCh   chan struct{}
	resizeCh chan [2]uint16
}

func newMockPTYSession() *mockPTYSession {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	return &mockPTYSession{
		inR:      inR,
		inW:      inW,
		outR:     outR,
		outW:     outW,
		waitCh:   make(chan struct{}),
		resizeCh: make(chan [2]uint16, 8),
	}
}

func (m *mockPTYSession) Read(p []byte) (int, error) {
	return m.outR.Read(p)
}

func (m *mockPTYSession) Write(p []byte) (int, error) {
	return m.inW.Write(p)
}

func (m *mockPTYSession) Resize(cols, rows uint16) error {
	m.mu.Lock()
	m.resizes = append(m.resizes, [2]uint16{cols, rows})
	m.mu.Unlock()
	select {
	case m.resizeCh <- [2]uint16{cols, rows}:
	default:
	}
	return nil
}

func (m *mockPTYSession) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.waitCh)
		_ = m.inW.Close()
		_ = m.inR.Close()
		_ = m.outW.Close()
		_ = m.outR.Close()
	}
	m.mu.Unlock()
	return nil
}

func (m *mockPTYSession) Wait() error {
	<-m.waitCh
	return nil
}

type mockPTYFactory struct {
	mu       sync.Mutex
	starts   int
	lastInit [2]uint16
	session  *mockPTYSession
	err      error
}

func (f *mockPTYFactory) Start(_ context.Context, _ string, cols, rows uint16) (PTYSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	f.lastInit = [2]uint16{cols, rows}
	if f.err != nil {
		return nil, f.err
	}
	return f.session, nil
}

func TestNormalizeOpsWSURL(t *testing.T) {
	cases := []struct {
		serverURL string
		sessionID string
		want      string
		wantErr   bool
	}{
		{"http://127.0.0.1:8080", "sess-1", "ws://127.0.0.1:8080/agent/ops/sess-1", false},
		{"https://panel.example.com/edge/agent/ws/", "sess-2", "wss://panel.example.com/edge/agent/ops/sess-2", false},
		{"wss://panel.example.com/agent/ws", "sess-3", "wss://panel.example.com/agent/ops/sess-3", false},
		{"", "sess-1", "", true},
		{"https://panel.example.com", "", "", true},
		{"https://panel.example.com", "../evil", "", true},
		{"ftp://panel.example.com", "sess-1", "", true},
	}

	for _, tc := range cases {
		got, err := NormalizeOpsWSURL(tc.serverURL, tc.sessionID)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeOpsWSURL(%q, %q) expected error, got %q", tc.serverURL, tc.sessionID, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeOpsWSURL(%q, %q) unexpected error: %v", tc.serverURL, tc.sessionID, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeOpsWSURL(%q, %q) = %q, want %q", tc.serverURL, tc.sessionID, got, tc.want)
		}
	}
}

func TestOpsExecutor_RejectsNonLoopbackSSHAndEnforcesTTL(t *testing.T) {
	type wsConnInfo struct {
		path         string
		machineToken string
		sessionToken string
		conn         *websocket.Conn
	}

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	wsConns := make(chan wsConnInfo, 16)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/agent/ops/") {
			http.NotFound(w, r)
			return
		}
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		wsConns <- wsConnInfo{
			path:         r.URL.Path,
			machineToken: r.Header.Get("X-Machine-Token"),
			sessionToken: r.Header.Get("X-Ops-Session-Token"),
			conn:         c,
		}
	}))
	defer srv.Close()

	// 1. AllowOpsSSH == false rejects all modes without dialing WS, TCP, or PTY.
	var (
		closeMu     sync.Mutex
		closeEvents []protocol.OpsSessionClosePayload
	)
	recordClose := func(p protocol.OpsSessionClosePayload) error {
		closeMu.Lock()
		closeEvents = append(closeEvents, p)
		closeMu.Unlock()
		return nil
	}
	popCloseEvents := func() []protocol.OpsSessionClosePayload {
		closeMu.Lock()
		defer closeMu.Unlock()
		out := append([]protocol.OpsSessionClosePayload(nil), closeEvents...)
		closeEvents = nil
		return out
	}

	tcpDialCount := 0
	ptyFactDisabled := &mockPTYFactory{session: newMockPTYSession()}
	execDisabled := NewExecutor(Config{
		ServerURL:    srv.URL,
		MachineToken: "mach-tok-1",
		AllowOpsSSH:  false,
		TCPDialer: func(context.Context, string, string) (net.Conn, error) {
			tcpDialCount++
			return nil, errors.New("should not dial")
		},
		PTYFactory:    ptyFactDisabled,
		ControlSender: recordClose,
	})
	defer execDisabled.CloseAll()

	execDisabled.HandleOpen(context.Background(), protocol.OpsSessionOpenPayload{
		SessionID:    "s-disabled-ssh",
		Mode:         "reverse_ssh_tcp",
		TargetAddr:   "127.0.0.1:22",
		TTLSec:       300,
		SessionToken: "st-1",
	})
	execDisabled.HandleOpen(context.Background(), protocol.OpsSessionOpenPayload{
		SessionID:    "s-disabled-pty",
		Mode:         "web_pty",
		TargetAddr:   "pty",
		TTLSec:       300,
		SessionToken: "st-2",
	})
	if tcpDialCount != 0 || ptyFactDisabled.starts != 0 || len(wsConns) != 0 {
		t.Fatalf("disabled executor should never dial/start resources (tcp=%d pty=%d ws=%d)", tcpDialCount, ptyFactDisabled.starts, len(wsConns))
	}
	evts := popCloseEvents()
	if len(evts) != 2 || evts[0].Reason != "ops_ssh_disabled" || evts[1].Reason != "ops_ssh_disabled" {
		t.Fatalf("expected two ops_ssh_disabled events, got %+v", evts)
	}

	// 2. Rejects any reverse_ssh_tcp TargetAddr != "127.0.0.1:22" and invalid TTLs.
	var dialedTargets []string
	var dialMu sync.Mutex
	var serverConns []net.Conn
	var srvConnMu sync.Mutex

	mockTCPDialer := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialMu.Lock()
		dialedTargets = append(dialedTargets, addr)
		dialMu.Unlock()

		clientSide, serverSide := net.Pipe()
		srvConnMu.Lock()
		serverConns = append(serverConns, serverSide)
		srvConnMu.Unlock()
		// Echo loop on server side of TCP pipe.
		go func() {
			defer serverSide.Close()
			_, _ = io.Copy(serverSide, serverSide)
		}()
		return clientSide, nil
	}

	ptyMock := newMockPTYSession()
	ptyFact := &mockPTYFactory{session: ptyMock}
	exec := NewExecutor(Config{
		ServerURL:     srv.URL,
		MachineToken:  "mach-tok-2",
		AllowOpsSSH:   true,
		TCPDialer:     mockTCPDialer,
		PTYFactory:    ptyFact,
		ControlSender: recordClose,
	})
	defer exec.CloseAll()

	for _, badTarget := range []string{"", "10.0.0.1:22", "127.0.0.1:2222", "localhost:22", "[::1]:22", "192.168.1.1:22"} {
		exec.HandleOpen(context.Background(), protocol.OpsSessionOpenPayload{
			SessionID:    "bad-target-" + badTarget,
			Mode:         "reverse_ssh_tcp",
			TargetAddr:   badTarget,
			TTLSec:       300,
			SessionToken: "st-bad",
		})
	}
	for _, badTTL := range []int{0, -1, 59, 3601} {
		exec.HandleOpen(context.Background(), protocol.OpsSessionOpenPayload{
			SessionID:    "bad-ttl",
			Mode:         "reverse_ssh_tcp",
			TargetAddr:   "127.0.0.1:22",
			TTLSec:       badTTL,
			SessionToken: "st-ttl",
		})
	}
	dialMu.Lock()
	if len(dialedTargets) != 0 {
		dialMu.Unlock()
		t.Fatalf("expected 0 TCP dials for rejected targets/TTLs, got %+v", dialedTargets)
	}
	dialMu.Unlock()
	if len(wsConns) != 0 {
		t.Fatalf("expected 0 WS dials for rejected targets/TTLs, got %d", len(wsConns))
	}
	evts = popCloseEvents()
	if len(evts) != 10 {
		t.Fatalf("expected 10 rejection close notifications, got %d (%+v)", len(evts), evts)
	}

	// 3. Valid reverse_ssh_tcp bridges mock TCP echo server over /agent/ops/{id} WS and closes on HandleClose.
	exec.HandleOpen(context.Background(), protocol.OpsSessionOpenPayload{
		SessionID:    "ssh-ok-1",
		Mode:         "reverse_ssh_tcp",
		TargetAddr:   "127.0.0.1:22",
		TTLSec:       300,
		OperatorID:   "admin-1",
		SessionToken: "sess-secret-1",
	})

	var info wsConnInfo
	select {
	case info = <-wsConns:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for /agent/ops/ssh-ok-1 WS connection")
	}
	if info.path != "/agent/ops/ssh-ok-1" || info.machineToken != "mach-tok-2" || info.sessionToken != "sess-secret-1" {
		t.Fatalf("unexpected WS request metadata: %+v", info)
	}
	dialMu.Lock()
	if len(dialedTargets) != 1 || dialedTargets[0] != "127.0.0.1:22" {
		dialMu.Unlock()
		t.Fatalf("expected dial strictly to 127.0.0.1:22, got %+v", dialedTargets)
	}
	dialMu.Unlock()

	if err := info.conn.WriteMessage(websocket.BinaryMessage, []byte("SSH-2.0-Test\r\n")); err != nil {
		t.Fatalf("WS write binary: %v", err)
	}
	_ = info.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, echoed, err := info.conn.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || string(echoed) != "SSH-2.0-Test\r\n" {
		t.Fatalf("expected binary echo from TCP pipe, got (%d, %q, %v)", mt, string(echoed), err)
	}
	_ = info.conn.SetReadDeadline(time.Time{})

	exec.HandleClose(protocol.OpsSessionClosePayload{
		SessionID: "ssh-ok-1",
		Mode:      "reverse_ssh_tcp",
		Reason:    "operator_closed",
	})
	_ = info.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := info.conn.ReadMessage(); err == nil {
		t.Fatal("expected WS connection closed after HandleClose")
	}
	_ = info.conn.Close()

	// 4. Valid web_pty bridges mock PTY stdin/stdout + JSON resize frames cleanly.
	exec.HandleOpen(context.Background(), protocol.OpsSessionOpenPayload{
		SessionID:    "pty-ok-1",
		Mode:         "web_pty",
		TargetAddr:   "pty",
		TTLSec:       300,
		OperatorID:   "admin-2",
		SessionToken: "sess-secret-pty",
	})
	var ptyWS wsConnInfo
	select {
	case ptyWS = <-wsConns:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for /agent/ops/pty-ok-1 WS connection")
	}

	// Send resize frame (TextMessage JSON) -> must call PTY.Resize(132, 42) and NOT write to PTY stdin.
	if err := ptyWS.conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"resize","cols":132,"rows":42}`)); err != nil {
		t.Fatalf("WS write resize: %v", err)
	}
	select {
	case sz := <-ptyMock.resizeCh:
		if sz != [2]uint16{132, 42} {
			t.Fatalf("unexpected resize dimensions: %+v", sz)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PTY Resize")
	}

	// Send stdin (BinaryMessage + TextMessage) -> must reach PTY stdin reader.
	stdinReadDone := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		var sb strings.Builder
		for sb.Len() < len("id\nwhoami\n") {
			n, rerr := ptyMock.inR.Read(buf)
			if n > 0 {
				sb.Write(buf[:n])
			}
			if rerr != nil {
				break
			}
		}
		stdinReadDone <- sb.String()
	}()
	if err := ptyWS.conn.WriteMessage(websocket.BinaryMessage, []byte("id\n")); err != nil {
		t.Fatalf("WS write binary stdin: %v", err)
	}
	if err := ptyWS.conn.WriteMessage(websocket.TextMessage, []byte("whoami\n")); err != nil {
		t.Fatalf("WS write text stdin: %v", err)
	}
	select {
	case gotStdin := <-stdinReadDone:
		if gotStdin != "id\nwhoami\n" {
			t.Fatalf("PTY stdin = %q, want %q", gotStdin, "id\nwhoami\n")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PTY stdin data")
	}

	// PTY stdout -> must arrive as BinaryMessage on WS.
	if _, err := ptyMock.outW.Write([]byte("uid=0(root)\n")); err != nil {
		t.Fatalf("PTY stdout write: %v", err)
	}
	_ = ptyWS.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, gotStdout, err := ptyWS.conn.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || string(gotStdout) != "uid=0(root)\n" {
		t.Fatalf("WS read PTY stdout = (%d, %q, %v)", mt, string(gotStdout), err)
	}
	_ = ptyWS.conn.Close()

	// 5. Independent Agent-side TTL watchdog expires session even if Center never sends HandleClose.
	_ = popCloseEvents()
	shortExec := NewExecutor(Config{
		ServerURL:     srv.URL,
		MachineToken:  "mach-tok-ttl",
		AllowOpsSSH:   true,
		TCPDialer:     mockTCPDialer,
		ControlSender: recordClose,
	}, withTTLBoundsForTest(1, 3600), withTTLDurationForTest(func(int) time.Duration {
		return 70 * time.Millisecond
	}))
	defer shortExec.CloseAll()

	shortExec.HandleOpen(context.Background(), protocol.OpsSessionOpenPayload{
		SessionID:    "ssh-ttl-1",
		Mode:         "reverse_ssh_tcp",
		TargetAddr:   "127.0.0.1:22",
		TTLSec:       60,
		OperatorID:   "admin-ttl",
		SessionToken: "sess-secret-ttl",
	})

	var ttlWS wsConnInfo
	select {
	case ttlWS = <-wsConns:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for /agent/ops/ssh-ttl-1 WS connection")
	}
	defer ttlWS.conn.Close()

	_ = ttlWS.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := ttlWS.conn.ReadMessage(); err == nil {
		t.Fatal("expected WS connection to be terminated by Agent-side TTL watchdog")
	}

	deadline := time.Now().Add(2 * time.Second)
	foundTTLExpired := false
	for time.Now().Before(deadline) {
		if shortExec.activeCount() == 0 {
			for _, ev := range popCloseEvents() {
				if ev.SessionID == "ssh-ttl-1" && ev.Reason == "ttl_expired" {
					foundTTLExpired = true
					break
				}
			}
			if foundTTLExpired {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if shortExec.activeCount() != 0 {
		t.Fatalf("expected activeCount == 0 after TTL expiry, got %d", shortExec.activeCount())
	}
	if !foundTTLExpired {
		t.Fatalf("expected ttl_expired close notification from Agent watchdog, got %+v", popCloseEvents())
	}

	srvConnMu.Lock()
	for _, c := range serverConns {
		_ = c.Close()
	}
	srvConnMu.Unlock()
}
