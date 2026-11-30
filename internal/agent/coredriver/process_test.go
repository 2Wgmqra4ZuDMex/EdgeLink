package coredriver

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"edgelink/internal/domain"
)

func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") == "1" {
		os.Exit(runHelperSingbox(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func runHelperSingbox(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "helper: missing subcommand")
		return 2
	}
	subcmd := args[0]
	var cfgPath string
	for i := 1; i < len(args)-1; i++ {
		if args[i] == "-c" || args[i] == "--config" {
			cfgPath = args[i+1]
			break
		}
	}

	logEvent := func(line string) {
		p := os.Getenv("HELPER_LOG_FILE")
		if p == "" {
			return
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintln(f, line)
		_ = f.Close()
	}

	switch subcmd {
	case "version":
		logEvent("version")
		fmt.Println("sing-box version 1.11.0-test")
		return 0

	case "check":
		if dStr := os.Getenv("HELPER_CHECK_DELAY"); dStr != "" {
			if d, err := time.ParseDuration(dStr); err == nil && d > 0 {
				time.Sleep(d)
			}
		}
		if os.Getenv("HELPER_FAIL_CHECK") == "1" {
			logEvent("check_fail_env")
			fmt.Fprintln(os.Stderr, "helper check failed: HELPER_FAIL_CHECK=1")
			return 1
		}
		if cfgPath == "" {
			fmt.Fprintln(os.Stderr, "helper check: missing -c")
			return 2
		}
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "helper check: read %s: %v\n", cfgPath, err)
			return 1
		}
		if pat := os.Getenv("HELPER_FAIL_PATTERN"); pat != "" && strings.Contains(string(data), pat) {
			logEvent("check_fail_pattern")
			fmt.Fprintf(os.Stderr, "helper check failed: matched %s\n", pat)
			return 1
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			fmt.Fprintf(os.Stderr, "helper check invalid json: %v\n", err)
			return 1
		}
		if _, ok := doc["inbounds"]; !ok {
			fmt.Fprintln(os.Stderr, "helper check missing inbounds")
			return 1
		}
		sum := sha256.Sum256(data)
		logEvent("check_ok:" + hex.EncodeToString(sum[:]))
		return 0

	case "run":
		if cfgPath == "" {
			fmt.Fprintln(os.Stderr, "helper run: missing -c")
			return 2
		}
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "helper run: read %s: %v\n", cfgPath, err)
			return 1
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			fmt.Fprintf(os.Stderr, "helper run invalid json: %v\n", err)
			return 1
		}
		sum := sha256.Sum256(data)
		pid := os.Getpid()
		logEvent(fmt.Sprintf("run_start:%d:%s", pid, hex.EncodeToString(sum[:])))

		if os.Getenv("HELPER_ALWAYS_CRASH") == "1" {
			logEvent(fmt.Sprintf("run_crash:%d", pid))
			return 1
		}

		if crashFile := os.Getenv("HELPER_CRASH_ONCE_FILE"); crashFile != "" {
			if _, err := os.Stat(crashFile); err == nil {
				_ = os.Remove(crashFile)
				logEvent(fmt.Sprintf("run_crash:%d", pid))
				return 1
			}
		}

		if pidFile := os.Getenv("HELPER_PID_FILE"); pidFile != "" {
			_ = os.WriteFile(pidFile, []byte(fmt.Sprintf("%d\n", pid)), 0o600)
		}

		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		logEvent(fmt.Sprintf("run_stop:%d", pid))
		return 0

	default:
		fmt.Fprintf(os.Stderr, "helper: unknown subcommand %s\n", subcmd)
		return 2
	}
}

func testConfigJSON(tag string) ([]byte, string) {
	doc := map[string]any{
		"inbounds": []map[string]any{
			{
				"type": "vless",
				"tag":  tag,
			},
		},
		"experimental": map[string]any{
			"v2ray_api": map[string]any{
				"listen": "127.0.0.1:10085",
			},
		},
	}
	b, _ := json.Marshal(doc)
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:])
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, msg)
}

func TestProcessDriver_ApplyConfigAndStatus(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dir := t.TempDir()
	logFile := filepath.Join(dir, "helper.log")

	d := NewProcessDriver(Config{
		BinaryPath:       exe,
		WorkDir:          dir,
		DebounceInterval: -1,
		ExtraEnv: []string{
			"GO_WANT_HELPER_PROCESS=1",
			"HELPER_LOG_FILE=" + logFile,
		},
	})
	t.Cleanup(func() {
		_ = d.Stop(context.Background())
	})

	ctx := context.Background()
	if ver := d.Version(ctx); ver != "sing-box version 1.11.0-test" {
		t.Fatalf("unexpected version %q", ver)
	}

	cfg, sha := testConfigJSON("vless-in-1")
	if err := d.ApplyConfig(ctx, cfg, sha); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	st, err := d.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Running || st.PID <= 0 {
		t.Fatalf("expected running process with PID > 0, got %+v", st)
	}
	if st.ConfigSHA256 != sha {
		t.Fatalf("ConfigSHA256 = %q, want %q", st.ConfigSHA256, sha)
	}
	if st.Version != "sing-box version 1.11.0-test" {
		t.Fatalf("Status.Version = %q", st.Version)
	}
	if st.StartedAt == nil {
		t.Fatal("expected StartedAt to be populated")
	}

	if err := d.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	stAfter, err := d.Status(ctx)
	if err != nil {
		t.Fatalf("Status after stop: %v", err)
	}
	if stAfter.Running || stAfter.PID != 0 {
		t.Fatalf("expected stopped status, got %+v", stAfter)
	}
}

func TestProcessDriver_PreflightFailurePreservesOldProcess(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sing-box.json")

	d := NewProcessDriver(Config{
		BinaryPath:       exe,
		ConfigPath:       cfgPath,
		WorkDir:          dir,
		DebounceInterval: -1,
		ExtraEnv: []string{
			"GO_WANT_HELPER_PROCESS=1",
			"HELPER_FAIL_PATTERN=faulty-inbound-marker",
		},
	})
	t.Cleanup(func() {
		_ = d.Stop(context.Background())
	})

	ctx := context.Background()
	goodCfg, goodSHA := testConfigJSON("good-inbound")
	if err := d.ApplyConfig(ctx, goodCfg, goodSHA); err != nil {
		t.Fatalf("ApplyConfig good: %v", err)
	}
	stBefore, _ := d.Status(ctx)
	if !stBefore.Running || stBefore.PID <= 0 {
		t.Fatalf("expected good process running, got %+v", stBefore)
	}

	badCfg, badSHA := testConfigJSON("faulty-inbound-marker")
	if err := d.ApplyConfig(ctx, badCfg, badSHA); err == nil {
		t.Fatal("expected ApplyConfig to fail on preflight check")
	}

	stAfter, _ := d.Status(ctx)
	if !stAfter.Running || stAfter.PID != stBefore.PID {
		t.Fatalf("expected old process PID %d to stay alive, got %+v", stBefore.PID, stAfter)
	}
	if stAfter.ConfigSHA256 != goodSHA {
		t.Fatalf("ConfigSHA256 changed to %q, want %q", stAfter.ConfigSHA256, goodSHA)
	}
	if stAfter.LastError == "" {
		t.Fatal("expected LastError to be recorded on preflight failure")
	}

	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile active config: %v", err)
	}
	if strings.Contains(string(diskBytes), "faulty-inbound-marker") {
		t.Fatalf("active ConfigPath was overwritten by faulty config: %s", string(diskBytes))
	}
}

func TestProcessDriver_IdempotentSkipAndDebouncedReload(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dir := t.TempDir()
	logFile := filepath.Join(dir, "helper.log")

	d := NewProcessDriver(Config{
		BinaryPath:       exe,
		WorkDir:          dir,
		DebounceInterval: 120 * time.Millisecond,
		ExtraEnv: []string{
			"GO_WANT_HELPER_PROCESS=1",
			"HELPER_LOG_FILE=" + logFile,
		},
	})
	t.Cleanup(func() {
		_ = d.Stop(context.Background())
	})

	ctx := context.Background()
	cfg1, sha1 := testConfigJSON("in-1")
	if err := d.ApplyConfig(ctx, cfg1, sha1); err != nil {
		t.Fatalf("ApplyConfig 1: %v", err)
	}
	st1, _ := d.Status(ctx)

	// Idempotent apply with same SHA should skip restart.
	if err := d.ApplyConfig(ctx, cfg1, sha1); err != nil {
		t.Fatalf("ApplyConfig idempotent: %v", err)
	}
	st1Again, _ := d.Status(ctx)
	if st1Again.PID != st1.PID {
		t.Fatalf("expected idempotent apply to preserve PID %d, got %d", st1.PID, st1Again.PID)
	}

	// Burst 3 distinct configs concurrently -> should coalesce into 1 restart for the burst.
	cfg2, sha2 := testConfigJSON("in-2")
	cfg3, sha3 := testConfigJSON("in-3")
	cfg4, sha4 := testConfigJSON("in-4")

	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for _, item := range []struct {
		cfg []byte
		sha string
	}{
		{cfg2, sha2},
		{cfg3, sha3},
		{cfg4, sha4},
	} {
		wg.Add(1)
		go func(b []byte, s string) {
			defer wg.Done()
			errs <- d.ApplyConfig(ctx, b, s)
		}(item.cfg, item.sha)
		time.Sleep(15 * time.Millisecond)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("burst ApplyConfig error: %v", err)
		}
	}

	stFinal, _ := d.Status(ctx)
	if !stFinal.Running || stFinal.ConfigSHA256 != sha4 {
		t.Fatalf("expected final SHA %s running, got %+v", sha4, stFinal)
	}

	waitUntil(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(logFile)
		if err != nil {
			return false
		}
		return strings.Count(string(b), "run_start:") >= 2
	}, "coalesced burst run_start log entry")

	logData, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read helper log: %v", err)
	}
	runStarts := strings.Count(string(logData), "run_start:")
	if runStarts != 2 {
		t.Fatalf("expected 2 total run_start events (1 initial + 1 coalesced burst), got %d\nlog:\n%s", runStarts, string(logData))
	}
}

func TestProcessDriver_WatchdogRestartsOnUnexpectedExit(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dir := t.TempDir()
	logFile := filepath.Join(dir, "helper.log")
	crashMarker := filepath.Join(dir, "crash-once")
	if err := os.WriteFile(crashMarker, []byte("1"), 0o600); err != nil {
		t.Fatalf("write crashMarker: %v", err)
	}

	d := NewProcessDriver(Config{
		BinaryPath:        exe,
		WorkDir:           dir,
		DebounceInterval:  -1,
		RestartBackoffMin: 40 * time.Millisecond,
		RestartBackoffMax: 100 * time.Millisecond,
		ExtraEnv: []string{
			"GO_WANT_HELPER_PROCESS=1",
			"HELPER_LOG_FILE=" + logFile,
			"HELPER_CRASH_ONCE_FILE=" + crashMarker,
		},
	})
	t.Cleanup(func() {
		_ = d.Stop(context.Background())
	})

	cfg, sha := testConfigJSON("watchdog-in")
	if err := d.ApplyConfig(context.Background(), cfg, sha); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	waitUntil(t, 5*time.Second, func() bool {
		b, err := os.ReadFile(logFile)
		if err != nil {
			return false
		}
		if strings.Count(string(b), "run_start:") < 2 {
			return false
		}
		st, _ := d.Status(context.Background())
		return st.Running && st.PID > 0
	}, "watchdog to restart exited child process")
}

// --- Mock h2c gRPC StatsService server for Stats() tests ---

type pipeAddr struct{}

func (pipeAddr) Network() string { return "tcp" }
func (pipeAddr) String() string  { return "127.0.0.1:10085" }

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

type mockStatsServer struct {
	server        *http.Server
	ln            *pipeListener
	addr          string
	mu            sync.Mutex
	responses     [][]v2rayStat
	callIdx       int
	grpcErrorCode string
	grpcErrorMsg  string
	lastReqBytes  []byte
	lastHeaders   http.Header
}

func startMockStatsServer(t *testing.T) *mockStatsServer {
	t.Helper()
	ln := newPipeListener()

	ms := &mockStatsServer{
		ln:   ln,
		addr: ln.Addr().String(),
	}

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)

	mux := http.NewServeMux()
	mux.HandleFunc(v2rayQueryStatsPath, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ms.mu.Lock()
		ms.lastReqBytes = body
		ms.lastHeaders = r.Header.Clone()
		errCode := ms.grpcErrorCode
		errMsg := ms.grpcErrorMsg
		var stats []v2rayStat
		if ms.callIdx < len(ms.responses) {
			stats = ms.responses[ms.callIdx]
			ms.callIdx++
		}
		ms.mu.Unlock()

		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Add("Trailer", "Grpc-Status")
		w.Header().Add("Trailer", "Grpc-Message")
		w.WriteHeader(http.StatusOK)

		if errCode != "" {
			w.Header().Set("Grpc-Status", errCode)
			w.Header().Set("Grpc-Message", errMsg)
			return
		}

		pb := encodeQueryStatsResponseForTest(stats)
		_, _ = w.Write(encodeGRPCFrame(pb))
		w.Header().Set("Grpc-Status", "0")
	})

	ms.server = &http.Server{
		Handler:   mux,
		Protocols: &protos,
	}
	go func() {
		_ = ms.server.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = ms.server.Close()
		_ = ln.Close()
	})
	return ms
}

func encodeQueryStatsResponseForTest(stats []v2rayStat) []byte {
	var out []byte
	for _, st := range stats {
		var sub []byte
		// field 1: name (string, wire type 2 -> tag 0x0A)
		sub = append(sub, 0x0A)
		sub = binary.AppendUvarint(sub, uint64(len(st.Name)))
		sub = append(sub, st.Name...)
		// field 2: value (int64, wire type 0 -> tag 0x10)
		sub = append(sub, 0x10)
		sub = binary.AppendUvarint(sub, uint64(st.Value))

		// QueryStatsResponse field 1: repeated Stat (wire type 2 -> tag 0x0A)
		out = append(out, 0x0A)
		out = binary.AppendUvarint(out, uint64(len(sub)))
		out = append(out, sub...)
	}
	return out
}

func TestProcessDriver_StatsH2CAndErrorHandling(t *testing.T) {
	ms := startMockStatsServer(t)
	ms.responses = [][]v2rayStat{
		{
			{Name: "user>>>uuid-a>>>traffic>>>uplink", Value: 1024},
			{Name: "user>>>uuid-a>>>traffic>>>downlink", Value: 4096},
			{Name: "user>>>uuid-b>>>traffic>>>uplink", Value: 256},
			{Name: "inbound>>>vless-in>>>traffic>>>uplink", Value: 1280},
			{Name: "inbound>>>vless-in>>>traffic>>>downlink", Value: 4096},
		},
		{
			{Name: "user>>>uuid-a>>>traffic>>>uplink", Value: 500},
			{Name: "inbound>>>vless-in>>>traffic>>>uplink", Value: 200},
			{Name: "inbound>>>hy2-in>>>traffic>>>uplink", Value: 300},
		},
	}

	d := NewProcessDriver(Config{
		StatsAddr:   ms.addr,
		DialContext: ms.ln.DialContext,
	})
	t.Cleanup(func() {
		_ = d.Stop(context.Background())
	})

	ctx := context.Background()
	// 1. Single active inbound -> InboundTag attributed.
	recs, err := d.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats 1: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 records, got %+v", recs)
	}
	if recs[0].UserUUID != "uuid-a" || recs[0].InboundTag != "vless-in" || recs[0].UpBytes != 1024 || recs[0].DownBytes != 4096 {
		t.Fatalf("unexpected record[0]: %+v", recs[0])
	}
	if recs[1].UserUUID != "uuid-b" || recs[1].InboundTag != "vless-in" || recs[1].UpBytes != 256 || recs[1].DownBytes != 0 {
		t.Fatalf("unexpected record[1]: %+v", recs[1])
	}

	// Verify gRPC request headers and QueryStatsRequest(reset=true, patterns=empty).
	ms.mu.Lock()
	reqBytes := append([]byte(nil), ms.lastReqBytes...)
	hdrs := ms.lastHeaders.Clone()
	ms.mu.Unlock()
	if hdrs.Get("Content-Type") != "application/grpc" {
		t.Fatalf("Content-Type = %q", hdrs.Get("Content-Type"))
	}
	if hdrs.Get("Te") != "trailers" {
		t.Fatalf("TE = %q", hdrs.Get("Te"))
	}
	wantFrame := []byte{0x00, 0x00, 0x00, 0x00, 0x02, 0x10, 0x01}
	if string(reqBytes) != string(wantFrame) {
		t.Fatalf("request frame = %x, want %x", reqBytes, wantFrame)
	}

	// 2. Multi-inbound simultaneous traffic -> InboundTag falls back to "".
	recs2, err := d.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats 2: %v", err)
	}
	if len(recs2) != 1 || recs2[0].InboundTag != "" || recs2[0].UpBytes != 500 {
		t.Fatalf("expected multi-inbound fallback InboundTag=\"\", got %+v", recs2)
	}

	// 3. Non-zero Grpc-Status returns error.
	ms.mu.Lock()
	ms.grpcErrorCode = "13"
	ms.grpcErrorMsg = "internal failure"
	ms.mu.Unlock()
	if _, err := d.Stats(ctx); err == nil {
		t.Fatal("expected error for Grpc-Status: 13")
	}

	// 4. Stopped/unreachable stats server returns empty slice gracefully without error.
	_ = ms.server.Close()
	_ = ms.ln.Close()
	recsStopped, err := d.Stats(ctx)
	if err != nil {
		t.Fatalf("expected graceful nil error when stats unreachable, got %v", err)
	}
	if len(recsStopped) != 0 {
		t.Fatalf("expected empty records when unreachable, got %+v", recsStopped)
	}
}

func TestProcessDriver_DrainsStatsBeforeRestart(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dir := t.TempDir()

	var queryCount atomic.Int32
	ln := newPipeListener()
	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	mux := http.NewServeMux()
	mux.HandleFunc(v2rayQueryStatsPath, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		n := queryCount.Add(1)
		var stats []v2rayStat
		switch n {
		case 1:
			// Pre-restart drain during ApplyConfig v2
			stats = []v2rayStat{
				{Name: "user>>>uuid-1>>>traffic>>>uplink", Value: 500},
				{Name: "user>>>uuid-1>>>traffic>>>downlink", Value: 1200},
				{Name: "inbound>>>in-1>>>traffic>>>uplink", Value: 500},
			}
		case 2:
			// Post-restart Stats() poll
			stats = []v2rayStat{
				{Name: "user>>>uuid-1>>>traffic>>>uplink", Value: 300},
				{Name: "inbound>>>in-2>>>traffic>>>uplink", Value: 300},
			}
		default:
			stats = nil
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Add("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(encodeGRPCFrame(encodeQueryStatsResponseForTest(stats)))
		w.Header().Set("Grpc-Status", "0")
	})
	srv := &http.Server{Handler: mux, Protocols: &protos}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	d := NewProcessDriver(Config{
		BinaryPath:       exe,
		WorkDir:          dir,
		StatsAddr:        ln.Addr().String(),
		DebounceInterval: -1,
		DialContext:      ln.DialContext,
		ExtraEnv: []string{
			"GO_WANT_HELPER_PROCESS=1",
		},
	})
	t.Cleanup(func() {
		_ = d.Stop(context.Background())
	})

	ctx := context.Background()
	cfg1, sha1 := testConfigJSON("in-1")
	if err := d.ApplyConfig(ctx, cfg1, sha1); err != nil {
		t.Fatalf("ApplyConfig v1: %v", err)
	}

	cfg2, sha2 := testConfigJSON("in-2")
	if err := d.ApplyConfig(ctx, cfg2, sha2); err != nil {
		t.Fatalf("ApplyConfig v2: %v", err)
	}

	// Drain during v2 restart + post-restart stats should both be returned.
	recs, err := d.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	var totalUp, totalDown int64
	for _, r := range recs {
		if r.UserUUID == "uuid-1" {
			totalUp += r.UpBytes
			totalDown += r.DownBytes
		}
	}
	if totalUp != 800 || totalDown != 1200 {
		t.Fatalf("expected preserved drained+live bytes (800 up, 1200 down), got %d up, %d down (records: %+v)", totalUp, totalDown, recs)
	}

	// Next poll returns empty (pendingRecords were cleared).
	recsNext, err := d.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats next: %v", err)
	}
	if len(recsNext) != 0 {
		t.Fatalf("expected empty next stats, got %+v", recsNext)
	}
}

func TestProcessDriver_StopDuringWatchdogBackoffAndOpMuContention(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	for iter := 0; iter < 5; iter++ {
		dir := t.TempDir()
		logFile := filepath.Join(dir, "helper.log")

		d := NewProcessDriver(Config{
			BinaryPath:        exe,
			WorkDir:           dir,
			DebounceInterval:  -1,
			RestartBackoffMin: 20 * time.Millisecond,
			RestartBackoffMax: 80 * time.Millisecond,
			ExtraEnv: []string{
				"GO_WANT_HELPER_PROCESS=1",
				"HELPER_LOG_FILE=" + logFile,
				"HELPER_ALWAYS_CRASH=1",
				"HELPER_CHECK_DELAY=120ms",
			},
		})

		cfg, sha := testConfigJSON("crash-loop-in")
		if err := d.ApplyConfig(context.Background(), cfg, sha); err != nil {
			t.Fatalf("iter %d ApplyConfig: %v", iter, err)
		}

		waitUntil(t, 3*time.Second, func() bool {
			b, err := os.ReadFile(logFile)
			return err == nil && strings.Contains(string(b), "run_crash:")
		}, "helper child to crash into watchdog backoff")

		// Hold opMu via Reload (runs check with 120ms delay) while watchChild timer (20ms)
		// fires and contends on opMu, then call Stop(ctx) concurrently.
		reloadDone := make(chan error, 1)
		go func() {
			reloadDone <- d.Reload(context.Background())
		}()

		// Wait long enough for Reload to acquire opMu and watchChild timer (20ms) to fire onto opMu.
		time.Sleep(45 * time.Millisecond)

		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		stopErr := d.Stop(stopCtx)
		cancel()
		if stopErr != nil {
			t.Fatalf("iter %d Stop deadlocked or failed: %v", iter, stopErr)
		}

		select {
		case <-reloadDone:
		case <-time.After(2 * time.Second):
			t.Fatalf("iter %d Reload did not finish", iter)
		}

		st, err := d.Status(context.Background())
		if err != nil {
			t.Fatalf("iter %d Status: %v", iter, err)
		}
		if st.Running || st.PID != 0 {
			t.Fatalf("iter %d expected stopped driver, got %+v", iter, st)
		}
	}
}

func TestProcessDriver_WatchdogCrashLoopBackoff(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dir := t.TempDir()
	logFile := filepath.Join(dir, "helper.log")

	d := NewProcessDriver(Config{
		BinaryPath:        exe,
		WorkDir:           dir,
		DebounceInterval:  -1,
		RestartBackoffMin: 40 * time.Millisecond,
		RestartBackoffMax: 160 * time.Millisecond,
		ExtraEnv: []string{
			"GO_WANT_HELPER_PROCESS=1",
			"HELPER_LOG_FILE=" + logFile,
			"HELPER_ALWAYS_CRASH=1",
		},
	})
	t.Cleanup(func() {
		_ = d.Stop(context.Background())
	})

	cfg, sha := testConfigJSON("backoff-in")
	start := time.Now()
	if err := d.ApplyConfig(context.Background(), cfg, sha); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	// 4 starts = 1 initial + 3 crash restarts (backoffs: 40ms + 80ms + 160ms = 280ms).
	// Without persistent crashBackoff, 3 restarts at 40ms would take ~120ms.
	waitUntil(t, 4*time.Second, func() bool {
		b, err := os.ReadFile(logFile)
		if err != nil {
			return false
		}
		return strings.Count(string(b), "run_start:") >= 4
	}, "4 crash-loop run_start attempts")

	elapsed := time.Since(start)
	if elapsed < 220*time.Millisecond {
		t.Fatalf("expected exponential crash-loop backoff >= 220ms across 3 restarts, got %v", elapsed)
	}

	if err := d.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func TestProcessDriver_DebounceRevertToRunningSHA(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sing-box.json")

	d := NewProcessDriver(Config{
		BinaryPath:       exe,
		ConfigPath:       cfgPath,
		WorkDir:          dir,
		DebounceInterval: 300 * time.Millisecond,
		ExtraEnv: []string{
			"GO_WANT_HELPER_PROCESS=1",
		},
	})
	t.Cleanup(func() {
		_ = d.Stop(context.Background())
	})

	ctx := context.Background()
	cfg1, sha1 := testConfigJSON("in-v1")
	cfg2, sha2 := testConfigJSON("in-v2")

	// 1. Start with cfg1.
	if err := d.ApplyConfig(ctx, cfg1, sha1); err != nil {
		t.Fatalf("ApplyConfig cfg1: %v", err)
	}

	// 2. Apply cfg2 (debounced) concurrently, wait for ConfigPath to be updated to cfg2,
	// then revert to cfg1 BEFORE the debounce timer fires.
	err2Ch := make(chan error, 1)
	go func() {
		err2Ch <- d.ApplyConfig(ctx, cfg2, sha2)
	}()

	waitUntil(t, 2*time.Second, func() bool {
		b, err := os.ReadFile(cfgPath)
		return err == nil && strings.Contains(string(b), "in-v2")
	}, "cfg2 written to ConfigPath during debounce")

	if err := d.ApplyConfig(ctx, cfg1, sha1); err != nil {
		t.Fatalf("ApplyConfig revert cfg1: %v", err)
	}
	if err := <-err2Ch; err != nil {
		t.Fatalf("ApplyConfig cfg2 err: %v", err)
	}

	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile ConfigPath: %v", err)
	}
	if string(diskBytes) != string(cfg1) {
		t.Fatalf("disk ConfigPath = %s, want cfg1 %s", string(diskBytes), string(cfg1))
	}
	st, err := d.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Running || st.ConfigSHA256 != sha1 {
		t.Fatalf("expected running sha1 %s, got %+v", sha1, st)
	}

	// 3. Also verify sequential revert after caller ctx cancels during debounce.
	ctx3, cancel3 := context.WithCancel(ctx)
	err3Ch := make(chan error, 1)
	go func() {
		err3Ch <- d.ApplyConfig(ctx3, cfg2, sha2)
	}()
	waitUntil(t, 2*time.Second, func() bool {
		b, err := os.ReadFile(cfgPath)
		return err == nil && strings.Contains(string(b), "in-v2")
	}, "cfg2 written to ConfigPath before ctx cancel")
	cancel3()
	errShort := <-err3Ch
	if !errors.Is(errShort, context.Canceled) {
		t.Fatalf("expected context.Canceled on cancelled cfg2, got %v", errShort)
	}
	if err := d.ApplyConfig(ctx, cfg1, sha1); err != nil {
		t.Fatalf("ApplyConfig sequential revert cfg1: %v", err)
	}

	diskBytes2, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile ConfigPath 2: %v", err)
	}
	if string(diskBytes2) != string(cfg1) {
		t.Fatalf("disk ConfigPath after sequential revert = %s, want cfg1 %s", string(diskBytes2), string(cfg1))
	}
	st2, err := d.Status(ctx)
	if err != nil {
		t.Fatalf("Status 2: %v", err)
	}
	if !st2.Running || st2.ConfigSHA256 != sha1 {
		t.Fatalf("expected running sha1 %s after sequential revert, got %+v", sha1, st2)
	}

	// 4. Stop() during pending debounce immediately wakes blocked ApplyConfig with context.Canceled.
	blockedErrCh := make(chan error, 1)
	go func() {
		blockedErrCh <- d.ApplyConfig(ctx, cfg2, sha2)
	}()
	waitUntil(t, 2*time.Second, func() bool {
		b, err := os.ReadFile(cfgPath)
		return err == nil && strings.Contains(string(b), "in-v2")
	}, "cfg2 scheduled before Stop")

	stopCtx, stopCancel := context.WithTimeout(ctx, 2*time.Second)
	defer stopCancel()
	if err := d.Stop(stopCtx); err != nil {
		t.Fatalf("Stop during debounce: %v", err)
	}
	select {
	case err := <-blockedErrCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from stopped debounced ApplyConfig, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked ApplyConfig did not wake up on Stop()")
	}
}

func TestMapStatsToTrafficRecords_MultiInboundScopedAndFallback(t *testing.T) {
	stats := []v2rayStat{
		{Name: "user>>>in-1x::uuid-shared>>>traffic>>>uplink", Value: 100},
		{Name: "user>>>in-1x::uuid-shared>>>traffic>>>downlink", Value: 200},
		{Name: "user>>>in-2x::uuid-shared>>>traffic>>>uplink", Value: 300},
		{Name: "user>>>in-2x::uuid-shared>>>traffic>>>downlink", Value: 400},
		{Name: "inbound>>>in-1x>>>traffic>>>uplink", Value: 100},
		{Name: "inbound>>>in-2x>>>traffic>>>uplink", Value: 300},
	}

	recs := mapStatsToTrafficRecords(stats, []string{"in-1x", "in-2x"})
	if len(recs) != 2 {
		t.Fatalf("expected 2 per-inbound traffic records, got %+v", recs)
	}
	if recs[0] != (domain.TrafficUsageRecord{UserUUID: "uuid-shared", InboundTag: "in-1x", UpBytes: 100, DownBytes: 200}) {
		t.Fatalf("unexpected record 0: %+v", recs[0])
	}
	if recs[1] != (domain.TrafficUsageRecord{UserUUID: "uuid-shared", InboundTag: "in-2x", UpBytes: 300, DownBytes: 400}) {
		t.Fatalf("unexpected record 1: %+v", recs[1])
	}

	// Backward-compatible fallback for bare UUID stats when a single active inbound is present.
	bareStats := []v2rayStat{
		{Name: "user>>>uuid-legacy>>>traffic>>>uplink", Value: 50},
		{Name: "user>>>uuid-legacy>>>traffic>>>downlink", Value: 60},
		{Name: "inbound>>>only-active>>>traffic>>>uplink", Value: 50},
	}
	bareRecs := mapStatsToTrafficRecords(bareStats, []string{"only-active", "other"})
	if len(bareRecs) != 1 || bareRecs[0] != (domain.TrafficUsageRecord{UserUUID: "uuid-legacy", InboundTag: "only-active", UpBytes: 50, DownBytes: 60}) {
		t.Fatalf("unexpected bare fallback records: %+v", bareRecs)
	}
}
