package server_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/miekg/dns"
	"gopkg.in/yaml.v3"

	"edgelink/internal/agent/client"
	"edgelink/internal/agent/coredriver"
	"edgelink/internal/agent/dnsmgr"
	"edgelink/internal/agent/nginx"
	"edgelink/internal/agent/ops"
	"edgelink/internal/agent/tunnel"
	"edgelink/internal/agent/updater"
	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/alert"
	"edgelink/internal/server/api"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/entitlement"
	"edgelink/internal/server/store/sqlite"
	"edgelink/web"
)

const v2rayQueryStatsPath = "/v2ray.core.app.stats.command.StatsService/QueryStats"

func TestMain(m *testing.M) {
	baseName := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	if strings.EqualFold(baseName, "nginx") || (os.Getenv("GO_WANT_HELPER_PROCESS") == "1" && os.Getenv("GO_WANT_HELPER_MODE") == "nginx") {
		os.Exit(runNginxHelper(os.Args[1:]))
	}
	if strings.EqualFold(baseName, "unbound") || (os.Getenv("GO_WANT_HELPER_PROCESS") == "1" && os.Getenv("GO_WANT_HELPER_MODE") == "unbound") {
		os.Exit(runUnboundHelper(os.Args[1:]))
	}
	if strings.EqualFold(baseName, "unbound-checkconf") || (os.Getenv("GO_WANT_HELPER_PROCESS") == "1" && os.Getenv("GO_WANT_HELPER_MODE") == "unbound-checkconf") {
		os.Exit(runUnboundCheckconfHelper(os.Args[1:]))
	}
	if strings.EqualFold(baseName, "unbound-control") || (os.Getenv("GO_WANT_HELPER_PROCESS") == "1" && os.Getenv("GO_WANT_HELPER_MODE") == "unbound-control") {
		os.Exit(runUnboundControlHelper(os.Args[1:]))
	}
	if os.Getenv("GO_WANT_HELPER_PROCESS") == "1" {
		os.Exit(runSingboxHelper(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func runSingboxHelper(args []string) int {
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

	switch subcmd {
	case "version":
		fmt.Println("sing-box version 1.11.0-e2e")
		return 0

	case "check":
		if cfgPath == "" {
			fmt.Fprintln(os.Stderr, "helper check: missing -c")
			return 2
		}
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "helper check: read %s: %v\n", cfgPath, err)
			return 1
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			fmt.Fprintf(os.Stderr, "helper check invalid json: %v\n", err)
			return 1
		}
		for _, key := range []string{"inbounds", "outbounds", "dns", "route", "experimental"} {
			if _, ok := doc[key]; !ok {
				fmt.Fprintf(os.Stderr, "helper check missing required key %q\n", key)
				return 1
			}
		}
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
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		return 0

	default:
		fmt.Fprintf(os.Stderr, "helper: unknown subcommand %s\n", subcmd)
		return 2
	}
}

func runNginxHelper(args []string) int {
	var (
		confPath  string
		testMode  bool
		signalCmd string
	)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-v":
			fmt.Fprintln(os.Stderr, "nginx version: nginx/1.26.2")
			return 0
		case "-V":
			fmt.Fprintln(os.Stderr, "nginx version: nginx/1.26.2")
			fmt.Fprintln(os.Stderr, "configure arguments: --with-stream")
			return 0
		case "-t":
			testMode = true
		case "-c":
			if i+1 < len(args) {
				confPath = args[i+1]
				i++
			}
		case "-s":
			if i+1 < len(args) {
				signalCmd = args[i+1]
				i++
			}
		}
	}

	binDir := filepath.Dir(os.Args[0])
	logCall := func(entry string) {
		f, err := os.OpenFile(filepath.Join(binDir, "nginx-calls.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			_, _ = f.WriteString(entry + "\n")
			_ = f.Close()
		}
	}

	if testMode {
		if confPath == "" {
			fmt.Fprintln(os.Stderr, "nginx: [emerg] missing -c config path")
			return 1
		}
		if err := validateNginxHelperTree(confPath, make(map[string]struct{})); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return 1
		}
		logCall("test")
		return 0
	}

	if signalCmd == "reload" {
		logCall("reload")
		return 0
	}

	return 0
}

func validateNginxHelperTree(path string, visited map[string]struct{}) error {
	clean := filepath.Clean(path)
	if _, seen := visited[clean]; seen {
		return nil
	}
	visited[clean] = struct{}{}

	data, err := os.ReadFile(clean)
	if err != nil {
		return fmt.Errorf("nginx: [emerg] open() %q failed: %v", clean, err)
	}
	content := string(data)
	if strings.Contains(content, "INVALID_DIRECTIVE") {
		return fmt.Errorf(`nginx: [emerg] unknown directive "INVALID_DIRECTIVE" in %s:1`, clean)
	}

	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if idx := strings.Index(trimmed, "#"); idx >= 0 {
			trimmed = strings.TrimSpace(trimmed[:idx])
		}
		if !strings.HasPrefix(trimmed, "include") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "include"))
		rest = strings.TrimSpace(strings.TrimSuffix(rest, ";"))
		if rest == "" {
			continue
		}
		matches, gerr := filepath.Glob(filepath.FromSlash(rest))
		if gerr != nil {
			continue
		}
		for _, m := range matches {
			if err := validateNginxHelperTree(m, visited); err != nil {
				return err
			}
		}
	}
	return nil
}

func appendHelperLog(binDir, filename, entry string) {
	f, err := os.OpenFile(filepath.Join(binDir, filename), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err == nil {
		_, _ = f.WriteString(entry + "\n")
		_ = f.Close()
	}
}

func runUnboundHelper(args []string) int {
	for _, a := range args {
		if a == "-V" || a == "-h" {
			fmt.Println("Version 1.17.1")
			fmt.Println("Configure line: --with-libevent")
			return 0
		}
	}
	return 0
}

// expandUnboundIncludes returns the config lines of path with include: globs
// expanded, mirroring how unbound-checkconf reads the main config.
func expandUnboundIncludes(path string, depth int) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "include:") && depth < 4 {
			pattern := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "include:")), "\"")
			matches, _ := filepath.Glob(pattern)
			for _, m := range matches {
				sub, err := expandUnboundIncludes(m, depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, sub...)
			}
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

var e2eUnboundOptionDefaults = map[string]string{
	"interface-automatic": "no",
	"port":                "53",
	"do-udp":              "yes",
	"do-tcp":              "yes",
	"tcp-upstream":        "no",
	"tls-upstream":        "no",
	"outgoing-num-tcp":    "10",
	"discard-timeout":     "1900",
	"control-enable":      "yes",
}

func runUnboundCheckconfHelper(args []string) int {
	var confPath, opt string
	for i := 0; i < len(args); i++ {
		if args[i] == "-o" && i+1 < len(args) {
			opt = args[i+1]
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			confPath = args[i]
		}
	}
	if confPath == "" {
		fmt.Fprintln(os.Stderr, "unbound-checkconf: missing config path")
		return 1
	}
	lines, err := expandUnboundIncludes(confPath, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unbound-checkconf: read %s: %v\n", confPath, err)
		return 1
	}
	if opt != "" {
		var vals []string
		for _, l := range lines {
			if idx := strings.Index(l, ":"); idx > 0 && strings.TrimSpace(l[:idx]) == opt {
				vals = append(vals, strings.TrimSpace(l[idx+1:]))
			}
		}
		switch {
		case opt == "interface" || opt == "access-control":
			for _, v := range vals {
				fmt.Println(v)
			}
		case len(vals) > 0:
			fmt.Println(vals[len(vals)-1])
		default:
			fmt.Println(e2eUnboundOptionDefaults[opt])
		}
		return 0
	}
	content := strings.Join(lines, "\n")
	if strings.Contains(content, "edgelink-invalid-directive") {
		fmt.Fprintf(os.Stderr, "%s: error: unknown keyword 'edgelink-invalid-directive'\n", confPath)
		return 1
	}
	appendHelperLog(filepath.Dir(os.Args[0]), "unbound-calls.log", "checkconf")
	return 0
}

// writeE2EUnboundMain writes a host-owned main config that includes the managed
// directory, as the Debian package does, with remote control explicitly off.
func writeE2EUnboundMain(t testing.TB, mainConf, confD string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(mainConf), 0o755); err != nil {
		t.Fatalf("mkdir unbound main dir: %v", err)
	}
	body := "server:\n  verbosity: 1\nremote-control:\n  control-enable: no\ninclude: \"" + filepath.Join(confD, "*.conf") + "\"\n"
	if err := os.WriteFile(mainConf, []byte(body), 0o644); err != nil {
		t.Fatalf("write unbound main config: %v", err)
	}
}

// e2eFakeDNSExchange answers authoritative path samples and local first-ask
// samples in memory so E2E tests never send a real DNS query.
func e2eFakeDNSExchange(_ context.Context, _ string, _ string, q *dns.Msg) (*dns.Msg, error) {
	r := new(dns.Msg)
	r.SetReply(q)
	if len(q.Question) != 1 {
		return r, nil
	}
	qq := q.Question[0]
	if !q.RecursionDesired {
		r.Authoritative = true
		soa, err := dns.NewRR(qq.Name + " 86400 IN SOA a.example. hostmaster.example. 1 1800 900 604800 86400")
		if err != nil {
			return nil, err
		}
		r.Answer = append(r.Answer, soa)
		return r, nil
	}
	r.RecursionAvailable = true
	var rrText string
	switch qq.Qtype {
	case dns.TypeA:
		rrText = qq.Name + " 60 IN A 1.2.3.4"
	case dns.TypeAAAA:
		rrText = qq.Name + " 60 IN AAAA 2606:4700::1"
	default:
		return r, nil
	}
	rr, err := dns.NewRR(rrText)
	if err != nil {
		return nil, err
	}
	r.Answer = append(r.Answer, rr)
	return r, nil
}

func runUnboundControlHelper(args []string) int {
	appendHelperLog(filepath.Dir(os.Args[0]), "unbound-calls.log", strings.Join(args, " "))
	return 0
}

type pipeAddr string

func (a pipeAddr) Network() string { return "tcp" }
func (a pipeAddr) String() string  { return string(a) }

type pipeListener struct {
	addr   string
	mu     sync.Mutex
	closed bool
	ch     chan net.Conn
	done   chan struct{}
}

func newPipeListener(addr string) *pipeListener {
	return &pipeListener{
		addr: addr,
		ch:   make(chan net.Conn, 32),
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

func (l *pipeListener) Addr() net.Addr { return pipeAddr(l.addr) }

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

type mockStatItem struct {
	Name  string
	Value int64
}

func encodeQueryStatsResponse(stats []mockStatItem) []byte {
	var out []byte
	for _, st := range stats {
		var item []byte
		item = append(item, 0x0A)
		item = binary.AppendUvarint(item, uint64(len(st.Name)))
		item = append(item, st.Name...)
		item = append(item, 0x10)
		item = binary.AppendUvarint(item, uint64(st.Value))

		out = append(out, 0x0A)
		out = binary.AppendUvarint(out, uint64(len(item)))
		out = append(out, item...)
	}
	return out
}

func encodeGRPCFrame(pb []byte) []byte {
	frame := make([]byte, 5+len(pb))
	frame[0] = 0
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(pb)))
	copy(frame[5:], pb)
	return frame
}

type mockStatsServer struct {
	pipe *pipeListener
	srv  *http.Server

	mu    sync.Mutex
	queue [][]mockStatItem
}

func newMockStatsServer() *mockStatsServer {
	ms := &mockStatsServer{
		pipe: newPipeListener("127.0.0.1:10085"),
	}
	var h2cProtos http.Protocols
	h2cProtos.SetUnencryptedHTTP2(true)

	mux := http.NewServeMux()
	mux.HandleFunc(v2rayQueryStatsPath, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		ms.mu.Lock()
		var batch []mockStatItem
		if len(ms.queue) > 0 {
			batch = ms.queue[0]
			ms.queue = ms.queue[1:]
		}
		ms.mu.Unlock()

		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Add("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(encodeGRPCFrame(encodeQueryStatsResponse(batch)))
		w.Header().Set("Grpc-Status", "0")
	})

	ms.srv = &http.Server{
		Handler:   mux,
		Protocols: &h2cProtos,
	}
	go func() {
		if err := ms.srv.Serve(ms.pipe); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			// Ignore shutdown error.
		}
	}()
	return ms
}

func (ms *mockStatsServer) enqueue(items ...mockStatItem) {
	ms.mu.Lock()
	ms.queue = append(ms.queue, items)
	ms.mu.Unlock()
}

func (ms *mockStatsServer) close() {
	_ = ms.srv.Close()
	_ = ms.pipe.Close()
}

type e2eEnvConfig struct {
	enableAlerts       bool
	offlineGracePeriod time.Duration
	releaseConfig      api.ReleaseConfig
}

type e2eEnv struct {
	t           *testing.T
	adminPath   string
	masterKey   []byte
	store       *sqlite.Store
	hookBus     *entitlement.HookBus
	alertSvc    *alert.Service
	certSvc     *cert.Service
	compiler    *compiler.Compiler
	hub         *cluster.Hub
	apiServer   *api.Server
	controlPipe *pipeListener
	controlSrv  *http.Server
	statsSrv    *mockStatsServer
	httpClient  *http.Client
	baseURL     string
	bearerToken string
}

func newE2EEnv(t *testing.T) *e2eEnv {
	t.Helper()
	return newE2EEnvWithConfig(t, e2eEnvConfig{})
}

func newE2EEnvWithConfig(t *testing.T, cfg e2eEnvConfig) *e2eEnv {
	t.Helper()

	masterKey, err := crypto.DeriveKey("e2e-master-secret-for-edgelink-test")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "e2e.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}

	certDir := t.TempDir()
	defaultCert := filepath.Join(certDir, "default.crt")
	defaultKey := filepath.Join(certDir, "default.key")

	var (
		hookBus  *entitlement.HookBus
		alertSvc *alert.Service
		certOpts []cert.ServiceOption
		hubOpts  = []cluster.HubOption{
			cluster.WithHeartbeatIntervalSec(1),
			cluster.WithMasterKey(masterKey),
			cluster.WithDefaultCertPaths(defaultCert, defaultKey),
		}
	)
	if cfg.enableAlerts || cfg.offlineGracePeriod > 0 {
		hookBus = entitlement.NewHookBus(256)
		alertSvc = alert.NewService(st, masterKey, hookBus)
		certOpts = append(certOpts, cert.WithHookBus(hookBus))
		hubOpts = append(hubOpts, cluster.WithHookBus(hookBus))
	}
	if cfg.offlineGracePeriod > 0 {
		hubOpts = append(hubOpts, cluster.WithOfflineGracePeriod(cfg.offlineGracePeriod))
	}

	certSvc := cert.NewService(st, masterKey, certOpts...)
	hubOpts = append(hubOpts, cluster.WithCertBundleProvider(certSvc.BuildMachineCerts))
	comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	hub := cluster.NewHub(st, comp, hubOpts...)
	certSvc.SetNotifier(hub.NotifyMachineStrict)

	webFS, err := web.DistFS()
	if err != nil {
		_ = hub.Close()
		if hookBus != nil {
			hookBus.Close()
		}
		if alertSvc != nil {
			_ = alertSvc.Close()
		}
		_ = st.Close()
		t.Fatalf("web.DistFS: %v", err)
	}

	const adminPath = "/ops_e2e"
	apiSrv, err := api.NewServer(st, hub, api.Config{
		AdminPath:     adminPath,
		MasterKey:     masterKey,
		WebFS:         webFS,
		CertService:   certSvc,
		AlertService:  alertSvc,
		HookBus:       hookBus,
		ReleaseConfig: cfg.releaseConfig,
	})
	if err != nil {
		_ = hub.Close()
		if hookBus != nil {
			hookBus.Close()
		}
		if alertSvc != nil {
			_ = alertSvc.Close()
		}
		_ = st.Close()
		t.Fatalf("api.NewServer: %v", err)
	}

	controlPipe := newPipeListener("127.0.0.1:8080")
	controlSrv := &http.Server{Handler: apiSrv}
	go func() {
		if err := controlSrv.Serve(controlPipe); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			// Ignore shutdown error.
		}
	}()

	statsSrv := newMockStatsServer()

	// Strict server cleanup registered before any agent cleanup so LIFO closes
	// agent + ProcessDriver BEFORE controlSrv/statsSrv/hub/hookBus/alertSvc/store.
	t.Cleanup(func() {
		_ = controlSrv.Close()
		_ = controlPipe.Close()
		statsSrv.close()
		_ = hub.Close()
		if hookBus != nil {
			hookBus.Close()
		}
		if alertSvc != nil {
			_ = alertSvc.Close()
		}
		if err := st.Close(); err != nil {
			t.Errorf("store.Close: %v", err)
		}
	})

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: controlPipe.DialContext,
		},
		Jar:     jar,
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &e2eEnv{
		t:           t,
		adminPath:   adminPath,
		masterKey:   masterKey,
		store:       st,
		hookBus:     hookBus,
		alertSvc:    alertSvc,
		certSvc:     certSvc,
		compiler:    comp,
		hub:         hub,
		apiServer:   apiSrv,
		controlPipe: controlPipe,
		controlSrv:  controlSrv,
		statsSrv:    statsSrv,
		httpClient:  httpClient,
		baseURL:     "http://in-memory",
	}
}

type agentHandle struct {
	dir            string
	statePath      string
	cfgPath        string
	driver         *coredriver.ProcessDriver
	client         *client.Client
	nginxManaged   string
	nginxMain      string
	nginxConfD     string
	nginxLogPath   string
	nginxLogDir    string
	dnsManagedConf string
	dnsMainConf    string
	dnsLogPath     string
	dnsApplyDone   *atomic.Int64
	tunnelMgr      tunnel.Manager
	stopOnce       sync.Once
	stopFn         func()
}

func (a *agentHandle) stop() {
	if a != nil && a.stopFn != nil {
		a.stopOnce.Do(a.stopFn)
	}
}

func (e *e2eEnv) startAgent(machineToken string) *agentHandle {
	e.t.Helper()

	exe, err := os.Executable()
	if err != nil {
		e.t.Fatalf("os.Executable: %v", err)
	}

	dir := e.t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	cfgPath := filepath.Join(dir, "sing-box.json")

	drv := coredriver.NewProcessDriver(coredriver.Config{
		BinaryPath:       exe,
		ConfigPath:       cfgPath,
		WorkDir:          dir,
		StatsAddr:        "127.0.0.1:10085",
		CheckTimeout:     15 * time.Second,
		StopTimeout:      15 * time.Second,
		DebounceInterval: -1,
		DialContext:      e.statsSrv.pipe.DialContext,
		ExtraEnv:         []string{"GO_WANT_HELPER_PROCESS=1"},
	})

	cl, err := client.NewClient(client.Config{
		ServerURL:         e.baseURL,
		MachineToken:      machineToken,
		StatePath:         statePath,
		DataDir:           dir,
		HeartbeatInterval: 100 * time.Millisecond,
		TrafficInterval:   60 * time.Millisecond,
		ReconnectMin:      50 * time.Millisecond,
		ReconnectMax:      200 * time.Millisecond,
		Dialer: &websocket.Dialer{
			NetDialContext: e.controlPipe.DialContext,
		},
	}, drv)
	if err != nil {
		_ = drv.Stop(context.Background())
		e.t.Fatalf("client.NewClient: %v", err)
	}

	agentCtx, cancelAgent := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- cl.Run(agentCtx)
	}()

	// Registered after server cleanup so LIFO stops agent first, then ProcessDriver.
	e.t.Cleanup(func() {
		cancelAgent()
		_ = cl.Close()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			e.t.Errorf("agent client Run did not exit in time")
		}
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := drv.Stop(stopCtx); err != nil {
			e.t.Errorf("ProcessDriver.Stop: %v", err)
		}
	})

	return &agentHandle{
		dir:       dir,
		statePath: statePath,
		cfgPath:   cfgPath,
		driver:    drv,
		client:    cl,
	}
}

func spaceFreeTempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if !strings.ContainsAny(d, " \t") {
		return d
	}
	fallback, err := os.MkdirTemp("", "edgelink-e2e-*")
	if err != nil {
		t.Fatalf("os.MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fallback) })
	return fallback
}

func (e *e2eEnv) startAgentWithNginx(machineToken string) *agentHandle {
	e.t.Helper()

	exe, err := os.Executable()
	if err != nil {
		e.t.Fatalf("os.Executable: %v", err)
	}

	dir := spaceFreeTempDir(e.t)
	statePath := filepath.Join(dir, "state.json")
	cfgPath := filepath.Join(dir, "sing-box.json")

	nginxRoot := filepath.Join(dir, "nginx-host")
	binDir := filepath.Join(nginxRoot, "bin")
	confD := filepath.Join(nginxRoot, "conf.d")
	managedDir := filepath.Join(nginxRoot, "managed")
	mainConf := filepath.Join(nginxRoot, "nginx.conf")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		e.t.Fatalf("mkdir nginx bin: %v", err)
	}
	if err := os.MkdirAll(confD, 0o755); err != nil {
		e.t.Fatalf("mkdir nginx conf.d: %v", err)
	}
	initialConf := fmt.Sprintf("events {\n    worker_connections 1024;\n}\nhttp {\n    include %s/*.conf;\n}\n", filepath.ToSlash(confD))
	if err := os.WriteFile(mainConf, []byte(initialConf), 0o644); err != nil {
		e.t.Fatalf("write nginx.conf: %v", err)
	}

	nginxBinName := "nginx"
	if runtime.GOOS == "windows" {
		nginxBinName = "nginx.exe"
	}
	nginxBinPath := filepath.Join(binDir, nginxBinName)
	if err := os.Link(exe, nginxBinPath); err != nil {
		rawExe, rerr := os.ReadFile(exe)
		if rerr != nil {
			e.t.Fatalf("read executable: %v", rerr)
		}
		if werr := os.WriteFile(nginxBinPath, rawExe, 0o755); werr != nil {
			e.t.Fatalf("copy executable to nginx helper: %v", werr)
		}
	}

	autoInstall := false
	nginxMgr := nginx.NewHostManager(nginx.Config{
		NginxBin:       nginxBinPath,
		MainConfigPath: mainConf,
		ConfDDir:       confD,
		ManagedDir:     managedDir,
		AutoInstall:    &autoInstall,
	})

	drv := coredriver.NewProcessDriver(coredriver.Config{
		BinaryPath:       exe,
		ConfigPath:       cfgPath,
		WorkDir:          dir,
		StatsAddr:        "127.0.0.1:10085",
		CheckTimeout:     15 * time.Second,
		StopTimeout:      15 * time.Second,
		DebounceInterval: -1,
		DialContext:      e.statsSrv.pipe.DialContext,
		ExtraEnv:         []string{"GO_WANT_HELPER_PROCESS=1"},
	})

	cl, err := client.NewClient(client.Config{
		ServerURL:         e.baseURL,
		MachineToken:      machineToken,
		StatePath:         statePath,
		DataDir:           dir,
		HeartbeatInterval: 100 * time.Millisecond,
		TrafficInterval:   60 * time.Millisecond,
		ReconnectMin:      50 * time.Millisecond,
		ReconnectMax:      200 * time.Millisecond,
		Dialer: &websocket.Dialer{
			NetDialContext: e.controlPipe.DialContext,
		},
		Nginx: nginxMgr,
	}, drv)
	if err != nil {
		_ = drv.Stop(context.Background())
		e.t.Fatalf("client.NewClient: %v", err)
	}

	agentCtx, cancelAgent := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- cl.Run(agentCtx)
	}()

	e.t.Cleanup(func() {
		cancelAgent()
		_ = cl.Close()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			e.t.Errorf("agent client Run did not exit in time")
		}
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := drv.Stop(stopCtx); err != nil {
			e.t.Errorf("ProcessDriver.Stop: %v", err)
		}
	})

	return &agentHandle{
		dir:          dir,
		statePath:    statePath,
		cfgPath:      cfgPath,
		driver:       drv,
		client:       cl,
		nginxManaged: managedDir,
		nginxMain:    mainConf,
		nginxConfD:   confD,
		nginxLogPath: filepath.Join(binDir, "nginx-calls.log"),
	}
}

func linkOrCopyHelper(t *testing.T, srcExe, dstPath string) {
	t.Helper()
	if err := os.Link(srcExe, dstPath); err == nil {
		return
	}
	rawExe, rerr := os.ReadFile(srcExe)
	if rerr != nil {
		t.Fatalf("read executable: %v", rerr)
	}
	if werr := os.WriteFile(dstPath, rawExe, 0o755); werr != nil {
		t.Fatalf("copy executable to %s: %v", dstPath, werr)
	}
}

type trackingDNSManager struct {
	dnsmgr.Manager
	applyDone *atomic.Int64
}

func (m *trackingDNSManager) Apply(ctx context.Context, desired *protocol.DesiredDNS) (dnsmgr.ApplyOutcome, error) {
	out, err := m.Manager.Apply(ctx, desired)
	m.applyDone.Add(1)
	return out, err
}

func (e *e2eEnv) startAgentWithDNS(machineToken string, probeFn func(context.Context) error) *agentHandle {
	e.t.Helper()

	exe, err := os.Executable()
	if err != nil {
		e.t.Fatalf("os.Executable: %v", err)
	}

	dir := spaceFreeTempDir(e.t)
	statePath := filepath.Join(dir, "state.json")
	cfgPath := filepath.Join(dir, "sing-box.json")

	dnsRoot := filepath.Join(dir, "unbound-host")
	binDir := filepath.Join(dnsRoot, "bin")
	confD := filepath.Join(dnsRoot, "unbound.conf.d")
	managedConf := filepath.Join(confD, "zz-edgelink.conf")
	mainConf := filepath.Join(dnsRoot, "unbound.conf")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		e.t.Fatalf("mkdir unbound bin: %v", err)
	}
	if err := os.MkdirAll(confD, 0o755); err != nil {
		e.t.Fatalf("mkdir unbound.conf.d: %v", err)
	}

	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	unboundBinPath := filepath.Join(binDir, "unbound"+suffix)
	linkOrCopyHelper(e.t, exe, unboundBinPath)
	linkOrCopyHelper(e.t, exe, filepath.Join(binDir, "unbound-checkconf"+suffix))
	linkOrCopyHelper(e.t, exe, filepath.Join(binDir, "unbound-control"+suffix))
	writeE2EUnboundMain(e.t, mainConf, confD)

	autoInstall := false
	dnsApplyDone := &atomic.Int64{}
	dnsMgr := &trackingDNSManager{
		Manager: dnsmgr.NewUnboundHostManager(dnsmgr.Config{
			UnboundBin:      unboundBinPath,
			MainConfigPath:  mainConf,
			ManagedConfPath: managedConf,
			AutoInstall:     &autoInstall,
			ProbeFunc:       probeFn,
			Exchange:        e2eFakeDNSExchange,
		}),
		applyDone: dnsApplyDone,
	}

	drv := coredriver.NewProcessDriver(coredriver.Config{
		BinaryPath:       exe,
		ConfigPath:       cfgPath,
		WorkDir:          dir,
		StatsAddr:        "127.0.0.1:10085",
		CheckTimeout:     15 * time.Second,
		StopTimeout:      15 * time.Second,
		DebounceInterval: -1,
		DialContext:      e.statsSrv.pipe.DialContext,
		ExtraEnv:         []string{"GO_WANT_HELPER_PROCESS=1"},
	})

	cl, err := client.NewClient(client.Config{
		ServerURL:         e.baseURL,
		MachineToken:      machineToken,
		StatePath:         statePath,
		DataDir:           dir,
		HeartbeatInterval: 100 * time.Millisecond,
		TrafficInterval:   60 * time.Millisecond,
		ReconnectMin:      50 * time.Millisecond,
		ReconnectMax:      200 * time.Millisecond,
		Dialer: &websocket.Dialer{
			NetDialContext: e.controlPipe.DialContext,
		},
		DNS: dnsMgr,
	}, drv)
	if err != nil {
		_ = drv.Stop(context.Background())
		e.t.Fatalf("client.NewClient: %v", err)
	}

	agentCtx, cancelAgent := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- cl.Run(agentCtx)
	}()

	e.t.Cleanup(func() {
		cancelAgent()
		_ = cl.Close()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			e.t.Errorf("agent client Run did not exit in time")
		}
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := drv.Stop(stopCtx); err != nil {
			e.t.Errorf("ProcessDriver.Stop: %v", err)
		}
	})

	return &agentHandle{
		dir:            dir,
		statePath:      statePath,
		cfgPath:        cfgPath,
		driver:         drv,
		client:         cl,
		dnsManagedConf: managedConf,
		dnsMainConf:    mainConf,
		dnsLogPath:     filepath.Join(binDir, "unbound-calls.log"),
		dnsApplyDone:   dnsApplyDone,
	}
}

type agentStartOptions struct {
	StateDir         string
	WSNetDialContext func(context.Context, string, string) (net.Conn, error)
	EnablePhase24    bool
	AllowOpsSSH      bool
	PTYFactory       ops.PTYFactory
	SSHTCPDialer     func(context.Context, string, string) (net.Conn, error)
	EnableNginx      bool
	NginxLogDirs     []string
	Updater          updater.Updater
}

func (e *e2eEnv) startAgentWithOptions(machineToken string, opts agentStartOptions) *agentHandle {
	e.t.Helper()

	exe, err := os.Executable()
	if err != nil {
		e.t.Fatalf("os.Executable: %v", err)
	}

	dir := strings.TrimSpace(opts.StateDir)
	if dir == "" {
		dir = spaceFreeTempDir(e.t)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		e.t.Fatalf("mkdir agent dir %s: %v", dir, err)
	}
	statePath := filepath.Join(dir, "state.json")
	cfgPath := filepath.Join(dir, "sing-box.json")

	drv := coredriver.NewProcessDriver(coredriver.Config{
		BinaryPath:       exe,
		ConfigPath:       cfgPath,
		WorkDir:          dir,
		StatsAddr:        "127.0.0.1:10085",
		CheckTimeout:     15 * time.Second,
		StopTimeout:      15 * time.Second,
		DebounceInterval: -1,
		DialContext:      e.statsSrv.pipe.DialContext,
		ExtraEnv:         []string{"GO_WANT_HELPER_PROCESS=1"},
	})

	dialCtxFn := opts.WSNetDialContext
	if dialCtxFn == nil {
		dialCtxFn = e.controlPipe.DialContext
	}
	wsDialer := &websocket.Dialer{
		NetDialContext: dialCtxFn,
	}

	clientCfg := client.Config{
		ServerURL:         e.baseURL,
		MachineToken:      machineToken,
		StatePath:         statePath,
		DataDir:           dir,
		HeartbeatInterval: 100 * time.Millisecond,
		TrafficInterval:   60 * time.Millisecond,
		ReconnectMin:      50 * time.Millisecond,
		ReconnectMax:      200 * time.Millisecond,
		Dialer:            wsDialer,
		NginxLogDirs:      opts.NginxLogDirs,
		Updater:           opts.Updater,
	}

	var (
		opsExec      *ops.Executor
		tunMgr       tunnel.Manager
		managedDir   string
		mainConf     string
		confD        string
		nginxLogPath string
		nginxLogDir  string
	)
	if opts.EnableNginx {
		nginxRoot := filepath.Join(dir, "nginx-host")
		binDir := filepath.Join(nginxRoot, "bin")
		confD = filepath.Join(nginxRoot, "conf.d")
		managedDir = filepath.Join(nginxRoot, "managed")
		mainConf = filepath.Join(nginxRoot, "nginx.conf")
		if len(opts.NginxLogDirs) > 0 {
			nginxLogDir = opts.NginxLogDirs[0]
		} else {
			nginxLogDir = filepath.Join(nginxRoot, "logs")
			clientCfg.NginxLogDirs = []string{nginxLogDir}
		}
		for _, d := range []string{binDir, confD, managedDir, nginxLogDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				e.t.Fatalf("mkdir nginx dir %s: %v", d, err)
			}
		}
		if _, err := os.Stat(mainConf); errors.Is(err, os.ErrNotExist) {
			initialConf := fmt.Sprintf("events {\n    worker_connections 1024;\n}\nhttp {\n    include %s/*.conf;\n}\n", filepath.ToSlash(confD))
			if err := os.WriteFile(mainConf, []byte(initialConf), 0o644); err != nil {
				e.t.Fatalf("write nginx.conf: %v", err)
			}
		}
		nginxBinName := "nginx"
		if runtime.GOOS == "windows" {
			nginxBinName = "nginx.exe"
		}
		nginxBinPath := filepath.Join(binDir, nginxBinName)
		if _, err := os.Stat(nginxBinPath); errors.Is(err, os.ErrNotExist) {
			linkOrCopyHelper(e.t, exe, nginxBinPath)
		}
		autoInstall := false
		clientCfg.Nginx = nginx.NewHostManager(nginx.Config{
			NginxBin:       nginxBinPath,
			MainConfigPath: mainConf,
			ConfDDir:       confD,
			ManagedDir:     managedDir,
			LogDir:         nginxLogDir,
			AutoInstall:    &autoInstall,
		})
		nginxLogPath = filepath.Join(binDir, "nginx-calls.log")
	}

	if opts.EnablePhase24 {
		opsExec = ops.NewExecutor(ops.Config{
			ServerURL:    e.baseURL,
			MachineToken: machineToken,
			AllowOpsSSH:  opts.AllowOpsSSH,
			Dialer:       wsDialer,
			TCPDialer:    opts.SSHTCPDialer,
			PTYFactory:   opts.PTYFactory,
		})
		tunMgr = tunnel.NewWSSYamuxManager(tunnel.Config{
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 250 * time.Millisecond,
		})
		clientCfg.Ops = opsExec
		clientCfg.Tunnel = tunMgr
	}

	cl, err := client.NewClient(clientCfg, drv)
	if err != nil {
		if tunMgr != nil {
			_ = tunMgr.Close()
		}
		_ = drv.Stop(context.Background())
		e.t.Fatalf("client.NewClient: %v", err)
	}
	if opsExec != nil {
		opsExec.SetControlSender(func(payload protocol.OpsSessionClosePayload) error {
			if !cl.SendOpsClose(payload) {
				return errors.New("control ws unavailable")
			}
			return nil
		})
	}

	agentCtx, cancelAgent := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- cl.Run(agentCtx)
	}()

	handle := &agentHandle{
		dir:          dir,
		statePath:    statePath,
		cfgPath:      cfgPath,
		driver:       drv,
		client:       cl,
		nginxManaged: managedDir,
		nginxMain:    mainConf,
		nginxConfD:   confD,
		nginxLogPath: nginxLogPath,
		nginxLogDir:  nginxLogDir,
		tunnelMgr:    tunMgr,
		stopFn: func() {
			cancelAgent()
			_ = cl.Close()
			select {
			case <-runDone:
			case <-time.After(5 * time.Second):
				e.t.Errorf("agent client Run did not exit in time")
			}
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := drv.Stop(stopCtx); err != nil {
				e.t.Errorf("ProcessDriver.Stop: %v", err)
			}
		},
	}

	e.t.Cleanup(handle.stop)
	return handle
}

func (e *e2eEnv) startAgentWithPhase24(
	machineToken string,
	allowOpsSSH bool,
	ptyFactory ops.PTYFactory,
	sshTCPDialer func(context.Context, string, string) (net.Conn, error),
) *agentHandle {
	e.t.Helper()
	return e.startAgentWithOptions(machineToken, agentStartOptions{
		EnablePhase24: true,
		AllowOpsSSH:   allowOpsSSH,
		PTYFactory:    ptyFactory,
		SSHTCPDialer:  sshTCPDialer,
	})
}

func (e *e2eEnv) doReq(method, path string, body any, auth bool) (int, http.Header, []byte) {
	e.t.Helper()
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal request body: %v", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.baseURL+path, bodyReader)
	if err != nil {
		e.t.Fatalf("http.NewRequest(%s %s): %v", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth && e.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+e.bearerToken)
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.t.Fatalf("HTTP %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read response %s %s: %v", method, path, err)
	}
	return resp.StatusCode, resp.Header, respBody
}

func (e *e2eEnv) doJSON(method, path string, body any, auth bool, wantStatus int, out any) []byte {
	e.t.Helper()
	status, _, respBody := e.doReq(method, path, body, auth)
	if status != wantStatus {
		e.t.Fatalf("%s %s status = %d, want %d; body=%s", method, path, status, wantStatus, string(respBody))
	}
	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			e.t.Fatalf("unmarshal %s %s: %v; body=%s", method, path, err, string(respBody))
		}
	}
	return respBody
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, desc)
}

func readLocalStateFile(path string) (*client.LocalState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st client.LocalState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func assertSingboxConfigHasUser(cfgBytes []byte, wantUUID string, expectPresent bool) bool {
	var doc map[string]any
	if err := json.Unmarshal(cfgBytes, &doc); err != nil {
		return false
	}
	inbs, ok := doc["inbounds"].([]any)
	if !ok || len(inbs) == 0 {
		return false
	}
	found := false
	for _, rawInb := range inbs {
		inb, ok := rawInb.(map[string]any)
		if !ok {
			continue
		}
		users, ok := inb["users"].([]any)
		if !ok {
			continue
		}
		for _, rawU := range users {
			u, ok := rawU.(map[string]any)
			if !ok {
				continue
			}
			if u["uuid"] == wantUUID || u["password"] == wantUUID || u["name"] == wantUUID {
				found = true
				break
			}
		}
	}
	return found == expectPresent
}

func TestFullStackE2E(t *testing.T) {
	env := newE2EEnv(t)

	// ------------------------------------------------------------------------
	// 1. Stealth 404, Dot-Segment Rejection, SPA, Healthz & Unauth Gate
	// ------------------------------------------------------------------------
	status, hdr, body := env.doReq(http.MethodGet, "/healthz", nil, false)
	if status != http.StatusOK || !strings.Contains(string(body), `"ok"`) {
		t.Fatalf("/healthz = %d %s", status, string(body))
	}

	stealthPaths := []string{
		"/",
		"/admin",
		"/admin/api/users",
		"/api/machines",
		"/ops_e2e_evil/api/machines",
		"/ops_e2e/../admin/api/users",
		"/ops_e2e/%2e%2e/admin",
		"/ops_e2e/api/..",
	}
	for _, p := range stealthPaths {
		for _, m := range []string{http.MethodGet, http.MethodPost} {
			st, h, _ := env.doReq(m, p, nil, false)
			if st != http.StatusNotFound {
				t.Fatalf("stealth probe %s %s = %d, want 404", m, p, st)
			}
			if loc := h.Get("Location"); loc != "" {
				t.Fatalf("stealth probe %s %s leaked Location=%q", m, p, loc)
			}
			if wwwAuth := h.Get("WWW-Authenticate"); wwwAuth != "" {
				t.Fatalf("stealth probe %s %s leaked WWW-Authenticate=%q", m, p, wwwAuth)
			}
		}
	}

	for _, spaPath := range []string{"/ops_e2e", "/ops_e2e/"} {
		st, h, b := env.doReq(http.MethodGet, spaPath, nil, false)
		if st != http.StatusOK {
			t.Fatalf("SPA %s status = %d, want 200", spaPath, st)
		}
		if ct := h.Get("Content-Type"); !strings.Contains(strings.ToLower(ct), "text/html") {
			t.Fatalf("SPA %s Content-Type = %q", spaPath, ct)
		}
		if !strings.Contains(strings.ToLower(string(b)), "<html") {
			t.Fatalf("SPA %s body missing <html: %s", spaPath, string(b))
		}
	}

	stCode, _, _ := env.doReq(http.MethodGet, "/ops_e2e/api/machines", nil, false)
	if stCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated admin API status = %d, want 401", stCode)
	}
	_ = hdr

	// ------------------------------------------------------------------------
	// 2. Bootstrap Setup & RFC 6238 TOTP 2FA Login
	// ------------------------------------------------------------------------
	var statusResp struct {
		Initialized bool `json:"initialized"`
	}
	env.doJSON(http.MethodGet, "/ops_e2e/api/auth/status", nil, false, http.StatusOK, &statusResp)
	if statusResp.Initialized {
		t.Fatal("expected initialized=false before setup")
	}

	var setupResp struct {
		Initialized bool   `json:"initialized"`
		Username    string `json:"username"`
		TOTPSecret  string `json:"totp_secret"`
		OTPAuthURL  string `json:"otpauth_url"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/setup", map[string]any{
		"username": "rootadmin",
		"password": "SuperSecretPassword123!",
	}, false, http.StatusOK, &setupResp)
	if !setupResp.Initialized || setupResp.TOTPSecret == "" || !strings.HasPrefix(setupResp.OTPAuthURL, "otpauth://totp/") {
		t.Fatalf("unexpected setup response: %+v", setupResp)
	}

	// Re-setup must return 409 Conflict.
	stCode, _, _ = env.doReq(http.MethodPost, "/ops_e2e/api/auth/setup", map[string]any{
		"username": "attacker",
		"password": "SuperSecretPassword123!",
	}, false)
	if stCode != http.StatusConflict {
		t.Fatalf("re-setup status = %d, want 409", stCode)
	}

	// Wrong TOTP code must return 401.
	stCode, _, _ = env.doReq(http.MethodPost, "/ops_e2e/api/auth/login", map[string]any{
		"username":  "rootadmin",
		"password":  "SuperSecretPassword123!",
		"totp_code": "000000",
	}, false)
	if stCode != http.StatusUnauthorized {
		t.Fatalf("wrong TOTP login status = %d, want 401", stCode)
	}

	totpCode, err := crypto.GenerateTOTPCode(setupResp.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	if totpCode == "000000" {
		// Edge guard: if current code happened to be 000000, wrong code check above would still have matched.
		t.Fatalf("unexpected 000000 TOTP collision")
	}

	loginStatus, loginHdr, loginBody := env.doReq(http.MethodPost, "/ops_e2e/api/auth/login", map[string]any{
		"username":  "rootadmin",
		"password":  "SuperSecretPassword123!",
		"totp_code": totpCode,
	}, false)
	if loginStatus != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", loginStatus, string(loginBody))
	}
	var loginResp struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		Username    string `json:"username"`
	}
	if err := json.Unmarshal(loginBody, &loginResp); err != nil {
		t.Fatalf("unmarshal loginResp: %v", err)
	}
	if loginResp.Token == "" || loginResp.AccessToken == "" {
		t.Fatalf("missing bearer token in login response: %+v", loginResp)
	}
	hasSessionCookie := false
	for _, sc := range loginHdr.Values("Set-Cookie") {
		if strings.Contains(sc, "edgelink_session=") {
			hasSessionCookie = true
		}
	}
	if !hasSessionCookie {
		t.Fatalf("expected edgelink_session cookie in Set-Cookie headers: %v", loginHdr.Values("Set-Cookie"))
	}
	env.bearerToken = loginResp.Token

	// ------------------------------------------------------------------------
	// 3. Provision Machine, Start Edge Agent, 3-Protocol Inbounds, Nodes, Group, Users
	// ------------------------------------------------------------------------
	var machResp struct {
		domain.Machine
		Token        string `json:"token"`
		MachineToken string `json:"machine_token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines", map[string]any{
		"name":          "edge-us-1",
		"region":        "US",
		"public_ip":     "203.0.113.10",
		"network_mode":  "public",
		"edge_443_mode": "nginx_stream_sni",
		"dns_mode":      "unbound_local",
	}, true, http.StatusCreated, &machResp)
	if machResp.ID == "" || machResp.Token == "" {
		t.Fatalf("unexpected machine create response: %+v", machResp)
	}

	agent := env.startAgent(machResp.Token)

	// Wait for agent to connect & appear online.
	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		return m.Status == domain.MachineStatusOnline
	}, "machine status == online")

	var kpResp struct {
		PrivateKey string   `json:"private_key"`
		PublicKey  string   `json:"public_key"`
		ShortID    string   `json:"short_id"`
		ShortIDs   []string `json:"short_ids"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds/reality-keypair", nil, true, http.StatusOK, &kpResp)
	if kpResp.PrivateKey == "" || kpResp.PublicKey == "" || kpResp.ShortID == "" {
		t.Fatalf("invalid reality-keypair response: %+v", kpResp)
	}

	vlessSettings, _ := json.Marshal(map[string]any{
		"flow": "xtls-rprx-vision",
		"reality": map[string]any{
			"private_key": kpResp.PrivateKey,
			"public_key":  kpResp.PublicKey,
			"server_name": "www.microsoft.com",
			"handshake": map[string]any{
				"server":      "www.microsoft.com",
				"server_port": 443,
			},
			"short_ids": []string{kpResp.ShortID},
		},
	})
	var vlessInb domain.Inbound
	vlessCreateRaw := env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":    machResp.ID,
		"tag":           "vless-reality-in",
		"protocol":      "vless",
		"listen":        "0.0.0.0",
		"listen_port":   443,
		"tls_mode":      "reality",
		"settings_json": string(vlessSettings),
	}, true, http.StatusCreated, &vlessInb)
	if strings.Contains(string(vlessCreateRaw), kpResp.PrivateKey) {
		t.Fatalf("inbound create response leaked plaintext Reality private_key")
	}

	hy2Settings, _ := json.Marshal(map[string]any{
		"server_name": "hy2.example.com",
		"up_mbps":     100,
		"down_mbps":   200,
		"obfs": map[string]any{
			"type":     "salamander",
			"password": "sal-secret-password",
		},
	})
	var hy2Inb domain.Inbound
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":    machResp.ID,
		"tag":           "hy2-in",
		"protocol":      "hysteria2",
		"listen":        "0.0.0.0",
		"listen_port":   8443,
		"tls_mode":      "acme_cert",
		"settings_json": string(hy2Settings),
	}, true, http.StatusCreated, &hy2Inb)

	trojanSettings, _ := json.Marshal(map[string]any{
		"server_name": "trojan.example.com",
	})
	trojanTransport, _ := json.Marshal(map[string]any{
		"type": "ws",
		"path": "/ws-trojan",
		"headers": map[string]any{
			"Host": "cdn.example.com",
		},
	})
	var trojanInb domain.Inbound
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":     machResp.ID,
		"tag":            "trojan-in",
		"protocol":       "trojan",
		"listen":         "0.0.0.0",
		"listen_port":    9443,
		"tls_mode":       "acme_cert",
		"transport_json": string(trojanTransport),
		"settings_json":  string(trojanSettings),
	}, true, http.StatusCreated, &trojanInb)

	// Nodes: VLESS (Edge-Alpha, rate=2.0), Hysteria2 (duplicate Edge-Alpha -> -2 dedup), Trojan (Edge-Trojan).
	var nodeVLESS, nodeHy2, nodeTrojan domain.Node
	env.doJSON(http.MethodPost, "/ops_e2e/api/nodes", map[string]any{
		"name":        "Edge-Alpha",
		"inbound_id":  vlessInb.ID,
		"server_addr": "203.0.113.10",
		"server_port": 443,
		"sni":         "www.microsoft.com",
		"tls_enabled": true,
		"rate":        2.0,
		"sort_order":  1,
		"visible":     true,
	}, true, http.StatusCreated, &nodeVLESS)

	env.doJSON(http.MethodPost, "/ops_e2e/api/nodes", map[string]any{
		"name":        "Edge-Alpha",
		"inbound_id":  hy2Inb.ID,
		"server_addr": "203.0.113.10",
		"server_port": 8443,
		"sni":         "hy2.example.com",
		"tls_enabled": true,
		"rate":        1.0,
		"sort_order":  2,
		"visible":     true,
	}, true, http.StatusCreated, &nodeHy2)

	env.doJSON(http.MethodPost, "/ops_e2e/api/nodes", map[string]any{
		"name":        "Edge-Trojan",
		"inbound_id":  trojanInb.ID,
		"server_addr": "203.0.113.10",
		"server_port": 9443,
		"sni":         "trojan.example.com",
		"host_header": "cdn.example.com",
		"tls_enabled": true,
		"rate":        1.0,
		"sort_order":  3,
		"visible":     true,
	}, true, http.StatusCreated, &nodeTrojan)

	// Group + Node binding + 2 Users.
	var grp domain.UserGroup
	env.doJSON(http.MethodPost, "/ops_e2e/api/groups", map[string]any{
		"name":                        "VIP",
		"default_traffic_limit_bytes": 10000,
	}, true, http.StatusCreated, &grp)

	env.doJSON(http.MethodPut, "/ops_e2e/api/groups/"+grp.ID+"/nodes", map[string]any{
		"node_ids": []string{nodeVLESS.ID, nodeHy2.ID, nodeTrojan.ID},
	}, true, http.StatusOK, nil)

	type apiUser struct {
		ID                string `json:"id"`
		Username          string `json:"username"`
		GroupID           string `json:"group_id"`
		UUID              string `json:"uuid"`
		SubToken          string `json:"sub_token"`
		TrafficUsedUp     int64  `json:"traffic_used_up"`
		TrafficUsedDown   int64  `json:"traffic_used_down"`
		TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
		Banned            bool   `json:"banned"`
	}
	var userA, userB apiUser
	env.doJSON(http.MethodPost, "/ops_e2e/api/users", map[string]any{
		"username":            "alice",
		"group_id":            grp.ID,
		"traffic_limit_bytes": 10000,
	}, true, http.StatusCreated, &userA)

	env.doJSON(http.MethodPost, "/ops_e2e/api/users", map[string]any{
		"username":            "bob",
		"group_id":            grp.ID,
		"traffic_limit_bytes": 1000,
	}, true, http.StatusCreated, &userB)

	// Wait for machine applied_version == desired_version and verify state.json + sing-box.json.
	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		if m.DesiredVersion <= 0 || m.AppliedVersion != m.DesiredVersion {
			return false
		}
		ls, err := readLocalStateFile(agent.statePath)
		if err != nil || ls.AppliedVersion != m.DesiredVersion {
			return false
		}
		return assertSingboxConfigHasUser(ls.SingboxConfig, userA.UUID, true) &&
			assertSingboxConfigHasUser(ls.SingboxConfig, userB.UUID, true)
	}, "machine applied_version == desired_version with both users")

	ls, err := readLocalStateFile(agent.statePath)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	cfgDisk, err := os.ReadFile(agent.cfgPath)
	if err != nil {
		t.Fatalf("read sing-box.json: %v", err)
	}
	diskSum := sha256.Sum256(cfgDisk)
	if hex.EncodeToString(diskSum[:]) != ls.SingboxSHA256 {
		t.Fatalf("sing-box.json sha256 mismatch: disk=%s state=%s", hex.EncodeToString(diskSum[:]), ls.SingboxSHA256)
	}

	var sbDoc map[string]any
	if err := json.Unmarshal(cfgDisk, &sbDoc); err != nil {
		t.Fatalf("unmarshal sing-box.json: %v", err)
	}
	cfgText := string(cfgDisk)
	dnsMap, _ := sbDoc["dns"].(map[string]any)
	dnsServers, _ := dnsMap["servers"].([]any)
	if len(dnsServers) == 0 {
		t.Fatalf("expected unbound_local DNS server in sing-box.json: %s", cfgText)
	}
	dns0, _ := dnsServers[0].(map[string]any)
	if dns0["server"] != "127.0.0.1" || dns0["server_port"] != float64(53) || dns0["tag"] != "unbound-local" {
		t.Fatalf("expected unbound_local DNS 127.0.0.1:53 in sing-box.json, got %+v", dns0)
	}
	if !strings.Contains(cfgText, "127.0.0.1:10085") {
		t.Fatalf("expected v2ray_api 127.0.0.1:10085 in sing-box.json: %s", cfgText)
	}
	if !strings.Contains(cfgText, kpResp.PrivateKey) {
		t.Fatalf("expected decrypted Reality private_key in compiled sing-box.json")
	}
	rawInbs, _ := sbDoc["inbounds"].([]any)
	if len(rawInbs) != 3 {
		t.Fatalf("expected 3 compiled inbounds in sing-box.json, got %d", len(rawInbs))
	}

	// ------------------------------------------------------------------------
	// 4. Traffic Reporting (nodes.rate=2.0x), traffic.ack & Pending Buffer Clear
	// ------------------------------------------------------------------------
	env.statsSrv.enqueue(
		mockStatItem{Name: "user>>>" + userA.UUID + ">>>traffic>>>uplink", Value: 300},
		mockStatItem{Name: "user>>>" + userA.UUID + ">>>traffic>>>downlink", Value: 700},
		mockStatItem{Name: "inbound>>>vless-reality-in>>>traffic>>>uplink", Value: 300},
	)

	waitUntil(t, 20*time.Second, func() bool {
		var u apiUser
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/users/"+userA.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &u) != nil {
			return false
		}
		if u.TrafficUsedUp != 600 || u.TrafficUsedDown != 1400 {
			return false
		}
		curState, err := readLocalStateFile(agent.statePath)
		return err == nil && len(curState.PendingTraffic) == 0
	}, "userA 2.0x rate traffic billed (600/1400) and state.json pending_traffic acked/cleared")

	var logs []domain.TrafficLog
	env.doJSON(http.MethodGet, "/ops_e2e/api/traffic/logs?user_id="+userA.ID, nil, true, http.StatusOK, &logs)
	if len(logs) == 0 || logs[0].RateApplied != 2.0 || logs[0].UploadBytes != 600 || logs[0].DownloadBytes != 1400 {
		t.Fatalf("unexpected traffic logs for userA: %+v", logs)
	}

	// ------------------------------------------------------------------------
	// 5. Three Pure-Node Subscription Formats + [REGION] + -2 Dedup + Headers
	// ------------------------------------------------------------------------
	// 5a. Clash YAML
	subStatus, subHdr, clashBody := env.doReq(http.MethodGet, "/sub/"+userA.SubToken+"?format=clash", nil, false)
	if subStatus != http.StatusOK {
		t.Fatalf("clash sub status = %d, body = %s", subStatus, string(clashBody))
	}
	wantUserinfo := "upload=600; download=1400; total=10000; expire=0"
	if got := subHdr.Get("Subscription-Userinfo"); got != wantUserinfo {
		t.Fatalf("Subscription-Userinfo = %q, want %q", got, wantUserinfo)
	}
	var clashDoc map[string]any
	if err := yaml.Unmarshal(clashBody, &clashDoc); err != nil {
		t.Fatalf("yaml.Unmarshal clash: %v\n%s", err, string(clashBody))
	}
	if _, hasRules := clashDoc["rules"]; hasRules {
		t.Fatalf("clash subscription must not contain rules: %s", string(clashBody))
	}
	if len(clashDoc) != 1 {
		t.Fatalf("clash subscription must only have top-level 'proxies', got keys: %v", clashDoc)
	}
	proxiesRaw, ok := clashDoc["proxies"].([]any)
	if !ok || len(proxiesRaw) != 3 {
		t.Fatalf("expected 3 clash proxies, got %v", clashDoc["proxies"])
	}
	p0 := proxiesRaw[0].(map[string]any)
	p1 := proxiesRaw[1].(map[string]any)
	p2 := proxiesRaw[2].(map[string]any)
	if p0["name"] != "[US] Edge-Alpha" || p0["type"] != "vless" || p0["udp"] != true || p0["packet-encoding"] != "xudp" || p0["flow"] != "xtls-rprx-vision" {
		t.Fatalf("unexpected clash vless proxy: %+v", p0)
	}
	if p1["name"] != "[US] Edge-Alpha-2" || p1["type"] != "hysteria2" {
		t.Fatalf("unexpected clash hy2 proxy: %+v", p1)
	}
	if alpn, ok := p1["alpn"].([]any); !ok || len(alpn) != 1 || alpn[0] != "h3" {
		t.Fatalf("expected clash hysteria2 alpn [h3], got %v", p1["alpn"])
	}
	if p2["name"] != "[US] Edge-Trojan" || p2["type"] != "trojan" || p2["udp"] != true {
		t.Fatalf("unexpected clash trojan proxy: %+v", p2)
	}

	// 5b. sing-box JSON
	subStatus, subHdr, sbSubBody := env.doReq(http.MethodGet, "/sub/"+userA.SubToken+"?format=sing-box", nil, false)
	if subStatus != http.StatusOK || subHdr.Get("Subscription-Userinfo") != wantUserinfo {
		t.Fatalf("sing-box sub status=%d header=%q", subStatus, subHdr.Get("Subscription-Userinfo"))
	}
	var sbSubDoc map[string]any
	if err := json.Unmarshal(sbSubBody, &sbSubDoc); err != nil {
		t.Fatalf("unmarshal sing-box sub: %v", err)
	}
	if len(sbSubDoc) != 1 {
		t.Fatalf("sing-box sub must only have 'outbounds', got: %v", sbSubDoc)
	}
	sbOutbounds, ok := sbSubDoc["outbounds"].([]any)
	if !ok || len(sbOutbounds) != 3 {
		t.Fatalf("expected 3 sing-box outbounds, got %v", sbSubDoc["outbounds"])
	}

	// 5c. Base64 URI list
	subStatus, subHdr, uriB64Body := env.doReq(http.MethodGet, "/sub/"+userA.SubToken+"?format=uri", nil, false)
	if subStatus != http.StatusOK || subHdr.Get("Subscription-Userinfo") != wantUserinfo {
		t.Fatalf("uri sub status=%d header=%q", subStatus, subHdr.Get("Subscription-Userinfo"))
	}
	decodedURIs, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(uriB64Body)))
	if err != nil {
		t.Fatalf("base64 decode uri sub: %v", err)
	}
	uriLines := strings.Split(strings.TrimSpace(string(decodedURIs)), "\n")
	if len(uriLines) != 3 ||
		!strings.HasPrefix(uriLines[0], "vless://") ||
		!strings.HasPrefix(uriLines[1], "hysteria2://") ||
		!strings.HasPrefix(uriLines[2], "trojan://") {
		t.Fatalf("unexpected decoded URI lines: %v", uriLines)
	}

	// ------------------------------------------------------------------------
	// 5d. Idempotent report_id Replay Deduplication
	// ------------------------------------------------------------------------
	nowSec := time.Now().UTC().Unix()
	dedupRecs := []domain.TrafficUsageRecord{{
		UserUUID:   userA.UUID,
		InboundTag: "vless-reality-in",
		UpBytes:    50,
		DownBytes:  100,
	}}
	if err := env.store.RecordTrafficBatch(context.Background(), machResp.ID, "rep-idemp-e2e-1", nowSec-10, nowSec, dedupRecs); err != nil {
		t.Fatalf("RecordTrafficBatch first: %v", err)
	}
	if err := env.store.RecordTrafficBatch(context.Background(), machResp.ID, "rep-idemp-e2e-1", nowSec-10, nowSec, dedupRecs); err != nil {
		t.Fatalf("RecordTrafficBatch replay: %v", err)
	}
	var userAAfterReplay apiUser
	env.doJSON(http.MethodGet, "/ops_e2e/api/users/"+userA.ID, nil, true, http.StatusOK, &userAAfterReplay)
	if userAAfterReplay.TrafficUsedUp != 700 || userAAfterReplay.TrafficUsedDown != 1600 {
		t.Fatalf("expected idempotent 2.0x replay total 700/1600, got %d/%d", userAAfterReplay.TrafficUsedUp, userAAfterReplay.TrafficUsedDown)
	}
	var logsAfterReplay []domain.TrafficLog
	env.doJSON(http.MethodGet, "/ops_e2e/api/traffic/logs?user_id="+userA.ID, nil, true, http.StatusOK, &logsAfterReplay)
	if len(logsAfterReplay) != len(logs)+1 {
		t.Fatalf("expected exactly 1 new traffic log after duplicate report_id replay, got %d (was %d)", len(logsAfterReplay), len(logs))
	}

	// ------------------------------------------------------------------------
	// 6. User Ban & Quota Exhaustion Eviction (WS sync + /sub 403)
	// ------------------------------------------------------------------------
	// 6a. Ban userA -> immediate WS sync removes userA.UUID & /sub returns 403.
	env.doJSON(http.MethodPut, "/ops_e2e/api/users/"+userA.ID, map[string]any{
		"banned": true,
	}, true, http.StatusOK, nil)

	waitUntil(t, 20*time.Second, func() bool {
		curState, err := readLocalStateFile(agent.statePath)
		if err != nil {
			return false
		}
		return assertSingboxConfigHasUser(curState.SingboxConfig, userA.UUID, false) &&
			assertSingboxConfigHasUser(curState.SingboxConfig, userB.UUID, true)
	}, "banned userA evicted from agent state.json while userB remains")

	bannedSubStatus, _, _ := env.doReq(http.MethodGet, "/sub/"+userA.SubToken+"?format=clash", nil, false)
	if bannedSubStatus != http.StatusForbidden {
		t.Fatalf("banned user subscription status = %d, want 403", bannedSubStatus)
	}

	// 6b. Quota exhaustion on userB: 300+300 * 2.0 = 1200 >= 1000 limit -> auto-evict + /sub 403.
	env.statsSrv.enqueue(
		mockStatItem{Name: "user>>>" + userB.UUID + ">>>traffic>>>uplink", Value: 300},
		mockStatItem{Name: "user>>>" + userB.UUID + ">>>traffic>>>downlink", Value: 300},
		mockStatItem{Name: "inbound>>>vless-reality-in>>>traffic>>>uplink", Value: 300},
	)

	waitUntil(t, 20*time.Second, func() bool {
		curState, err := readLocalStateFile(agent.statePath)
		if err != nil {
			return false
		}
		return assertSingboxConfigHasUser(curState.SingboxConfig, userB.UUID, false)
	}, "quota-exhausted userB evicted from agent state.json")

	quotaSubStatus, _, _ := env.doReq(http.MethodGet, "/sub/"+userB.SubToken+"?format=clash", nil, false)
	if quotaSubStatus != http.StatusForbidden {
		t.Fatalf("quota-exhausted user subscription status = %d, want 403", quotaSubStatus)
	}
}

func TestFullStackMultiInboundDistinctRateE2E(t *testing.T) {
	env := newE2EEnv(t)

	var setupResp struct {
		TOTPSecret string `json:"totp_secret"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/setup", map[string]any{
		"username": "rootadmin",
		"password": "SuperSecretPassword123!",
	}, false, http.StatusOK, &setupResp)

	totpCode, err := crypto.GenerateTOTPCode(setupResp.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/login", map[string]any{
		"username":  "rootadmin",
		"password":  "SuperSecretPassword123!",
		"totp_code": totpCode,
	}, false, http.StatusOK, &loginResp)
	env.bearerToken = loginResp.Token

	var machResp struct {
		domain.Machine
		Token string `json:"token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines", map[string]any{
		"name":      "edge-multi-rate",
		"region":    "JP",
		"public_ip": "198.51.100.55",
	}, true, http.StatusCreated, &machResp)

	agent := env.startAgent(machResp.Token)

	var inFast, inSlow domain.Inbound
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":  machResp.ID,
		"tag":         "in-fast",
		"protocol":    "vless",
		"listen":      "0.0.0.0",
		"listen_port": 20443,
		"tls_mode":    "none",
	}, true, http.StatusCreated, &inFast)
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":  machResp.ID,
		"tag":         "in-slow",
		"protocol":    "trojan",
		"listen":      "0.0.0.0",
		"listen_port": 20444,
		"tls_mode":    "none",
	}, true, http.StatusCreated, &inSlow)

	var nodeFast, nodeSlow domain.Node
	env.doJSON(http.MethodPost, "/ops_e2e/api/nodes", map[string]any{
		"name":        "Edge-1x",
		"inbound_id":  inFast.ID,
		"server_addr": "198.51.100.55",
		"server_port": 20443,
		"rate":        1.0,
		"visible":     true,
	}, true, http.StatusCreated, &nodeFast)
	env.doJSON(http.MethodPost, "/ops_e2e/api/nodes", map[string]any{
		"name":        "Edge-3.5x",
		"inbound_id":  inSlow.ID,
		"server_addr": "198.51.100.55",
		"server_port": 20444,
		"rate":        3.5,
		"visible":     true,
	}, true, http.StatusCreated, &nodeSlow)

	var grp domain.UserGroup
	env.doJSON(http.MethodPost, "/ops_e2e/api/groups", map[string]any{
		"name":                        "MultiRate",
		"default_traffic_limit_bytes": 100000,
	}, true, http.StatusCreated, &grp)
	env.doJSON(http.MethodPut, "/ops_e2e/api/groups/"+grp.ID+"/nodes", map[string]any{
		"node_ids": []string{nodeFast.ID, nodeSlow.ID},
	}, true, http.StatusOK, nil)

	var userResp struct {
		ID              string `json:"id"`
		UUID            string `json:"uuid"`
		TrafficUsedUp   int64  `json:"traffic_used_up"`
		TrafficUsedDown int64  `json:"traffic_used_down"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/users", map[string]any{
		"username": "multi-user",
		"group_id": grp.ID,
	}, true, http.StatusCreated, &userResp)

	// Wait until both scoped v2ray_api stats.users entries appear in agent state.json.
	wantFast := "in-fast::" + userResp.UUID
	wantSlow := "in-slow::" + userResp.UUID
	waitUntil(t, 20*time.Second, func() bool {
		curState, err := readLocalStateFile(agent.statePath)
		if err != nil {
			return false
		}
		var doc map[string]any
		if json.Unmarshal(curState.SingboxConfig, &doc) != nil {
			return false
		}
		exp, _ := doc["experimental"].(map[string]any)
		v2, _ := exp["v2ray_api"].(map[string]any)
		st, _ := v2["stats"].(map[string]any)
		users, _ := st["users"].([]any)
		hasFast, hasSlow := false, false
		for _, raw := range users {
			if raw == wantFast {
				hasFast = true
			}
			if raw == wantSlow {
				hasSlow = true
			}
		}
		return hasFast && hasSlow
	}, "compiled state.json contains scoped stats.users for both inbounds")

	// Enqueue simultaneous stats on BOTH inbounds for the SAME user UUID.
	env.statsSrv.enqueue(
		mockStatItem{Name: "user>>>" + wantFast + ">>>traffic>>>uplink", Value: 100},
		mockStatItem{Name: "user>>>" + wantFast + ">>>traffic>>>downlink", Value: 200},
		mockStatItem{Name: "user>>>" + wantSlow + ">>>traffic>>>uplink", Value: 100},
		mockStatItem{Name: "user>>>" + wantSlow + ">>>traffic>>>downlink", Value: 200},
		mockStatItem{Name: "inbound>>>in-fast>>>traffic>>>uplink", Value: 100},
		mockStatItem{Name: "inbound>>>in-slow>>>traffic>>>uplink", Value: 100},
	)

	// Expected billed totals: (100*1.0 + 100*3.5 = 450 up), (200*1.0 + 200*3.5 = 900 down).
	waitUntil(t, 20*time.Second, func() bool {
		var u struct {
			TrafficUsedUp   int64 `json:"traffic_used_up"`
			TrafficUsedDown int64 `json:"traffic_used_down"`
		}
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/users/"+userResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &u) != nil {
			return false
		}
		return u.TrafficUsedUp == 450 && u.TrafficUsedDown == 900
	}, "multi-inbound distinct rate traffic attribution (450 up / 900 down)")

	var logs []domain.TrafficLog
	env.doJSON(http.MethodGet, "/ops_e2e/api/traffic/logs?user_id="+userResp.ID, nil, true, http.StatusOK, &logs)
	if len(logs) != 2 {
		t.Fatalf("expected 2 per-inbound traffic logs, got %d: %+v", len(logs), logs)
	}
	rateSeen := map[float64]bool{}
	for _, l := range logs {
		rateSeen[l.RateApplied] = true
	}
	if !rateSeen[1.0] || !rateSeen[3.5] {
		t.Fatalf("expected distinct rates 1.0 and 3.5 in traffic logs, got %+v", logs)
	}
}

func countNginxCall(logPath, want string) int {
	b, err := os.ReadFile(logPath)
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == want {
			count++
		}
	}
	return count
}

func snapshotDirFiles(root string) map[string]string {
	out := make(map[string]string)
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		b, ferr := os.ReadFile(p)
		if ferr == nil {
			out[filepath.ToSlash(rel)] = string(b)
		}
		return nil
	})
	return out
}

func TestE2E_NginxAtomicApplyRollbackAndCertReload(t *testing.T) {
	env := newE2EEnv(t)

	// 1. Setup admin & login.
	var setupResp struct {
		TOTPSecret string `json:"totp_secret"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/setup", map[string]any{
		"username": "rootadmin",
		"password": "SuperSecretPassword123!",
	}, false, http.StatusOK, &setupResp)

	totpCode, err := crypto.GenerateTOTPCode(setupResp.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/login", map[string]any{
		"username":  "rootadmin",
		"password":  "SuperSecretPassword123!",
		"totp_code": totpCode,
	}, false, http.StatusOK, &loginResp)
	env.bearerToken = loginResp.Token

	// 2. Create machine (nginx_stream_sni) & connect agent with helper nginx.
	var machResp struct {
		domain.Machine
		Token string `json:"token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines", map[string]any{
		"name":          "edge-nginx-e2e",
		"region":        "US",
		"public_ip":     "203.0.113.88",
		"edge_443_mode": "nginx_stream_sni",
	}, true, http.StatusCreated, &machResp)

	agent := env.startAgentWithNginx(machResp.Token)

	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		return m.Status == domain.MachineStatusOnline && strings.Contains(m.CapabilitiesJSON, "1.26.2")
	}, "machine online with nginx version 1.26.2")

	// 3. Issue self-signed cert & bind edge_machine deployment inside space-free temp dir.
	var certResp struct {
		ID string `json:"id"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/certificates", map[string]any{
		"domains":       []string{"dls.example.com"},
		"acme_provider": "self_signed",
		"issue_now":     true,
	}, true, http.StatusCreated, &certResp)

	certPath := filepath.ToSlash(filepath.Join(agent.dir, "certs", certResp.ID, "fullchain.pem"))
	keyPath := filepath.ToSlash(filepath.Join(agent.dir, "certs", certResp.ID, "privkey.pem"))
	env.doJSON(http.MethodPost, "/ops_e2e/api/certificates/"+certResp.ID+"/deployments", map[string]any{
		"deployer_type":     "edge_machine",
		"target_machine_id": machResp.ID,
		"target_path_cert":  certPath,
		"target_path_key":   keyPath,
	}, true, http.StatusCreated, nil)

	// 4. Create sing-box inbound + valid http_decoy + valid stream_sni_router.
	var inb domain.Inbound
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":     machResp.ID,
		"tag":            "vless-ws-in",
		"protocol":       "vless",
		"listen":         "127.0.0.1",
		"listen_port":    10443,
		"tls_mode":       "acme_cert",
		"certificate_id": certResp.ID,
	}, true, http.StatusCreated, &inb)

	env.doJSON(http.MethodPost, "/ops_e2e/api/nginx-configs", map[string]any{
		"machine_id":     machResp.ID,
		"kind":           "http_site",
		"name":           "decoy-site",
		"domains":        []string{"dls.example.com"},
		"listen_ports":   []int{8443},
		"certificate_id": certResp.ID,
		"template_id":    "http_decoy",
		"template_vars": map[string]any{
			"upstream_url": "https://example.org",
		},
	}, true, http.StatusCreated, nil)

	env.doJSON(http.MethodPost, "/ops_e2e/api/nginx-configs", map[string]any{
		"machine_id":   machResp.ID,
		"kind":         "stream_sni",
		"name":         "sni-443",
		"listen_ports": []int{443},
		"template_id":  "stream_sni_router",
		"template_vars": map[string]any{
			"routes": []map[string]any{
				{"sni": "dls.example.com", "inbound_id": inb.ID},
			},
			"default_backend": "127.0.0.1:8443",
		},
	}, true, http.StatusCreated, nil)

	var appliedV1 int64
	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		if m.DesiredVersion > 0 && m.AppliedVersion == m.DesiredVersion && m.LastError == "" {
			stSB, errSB := agent.driver.Status(context.Background())
			if errSB == nil && stSB.Running {
				appliedV1 = m.AppliedVersion
				return true
			}
		}
		return false
	}, "valid nginx + sing-box applied")

	validSnapshot := snapshotDirFiles(agent.nginxManaged)
	if len(validSnapshot) != 2 {
		t.Fatalf("expected 2 rendered nginx files on disk, got %+v", validSnapshot)
	}
	certV1Bytes, err := os.ReadFile(filepath.FromSlash(certPath))
	if err != nil || len(certV1Bytes) == 0 {
		t.Fatalf("expected cert deployed to %s: %v", certPath, err)
	}

	// 5. Inject broken raw config containing INVALID_DIRECTIVE -> must roll back and populate LastError.
	var brokenCfg domain.NginxConfig
	env.doJSON(http.MethodPost, "/ops_e2e/api/nginx-configs", map[string]any{
		"machine_id":  machResp.ID,
		"kind":        "http_site",
		"name":        "broken-site",
		"template_id": "raw",
		"raw_content": "server {\n    listen 8080;\n    INVALID_DIRECTIVE on;\n}\n",
	}, true, http.StatusCreated, &brokenCfg)

	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		return m.LastError != ""
	}, "broken nginx config reported in machines.last_error")

	var machAfterFail domain.Machine
	env.doJSON(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true, http.StatusOK, &machAfterFail)
	if !strings.Contains(machAfterFail.LastError, "INVALID_DIRECTIVE") {
		t.Fatalf("expected LastError to contain INVALID_DIRECTIVE, got %q", machAfterFail.LastError)
	}
	if machAfterFail.AppliedVersion != appliedV1 {
		t.Fatalf("expected AppliedVersion to remain %d on rollback, got %d", appliedV1, machAfterFail.AppliedVersion)
	}
	afterFailSnapshot := snapshotDirFiles(agent.nginxManaged)
	if fmt.Sprint(afterFailSnapshot) != fmt.Sprint(validSnapshot) {
		t.Fatalf("expected ManagedDir restored byte-for-byte after rollback:\ngot:  %+v\nwant: %+v", afterFailSnapshot, validSnapshot)
	}

	// 6. Delete broken config -> machine converges cleanly.
	env.doJSON(http.MethodDelete, "/ops_e2e/api/nginx-configs/"+brokenCfg.ID, nil, true, http.StatusOK, nil)
	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		return m.AppliedVersion == m.DesiredVersion && m.LastError == ""
	}, "machine converged after deleting broken nginx config")

	// 7. Renew cert -> both nginx and sing-box reload with updated cert PEM.
	reloadBefore := countNginxCall(agent.nginxLogPath, "reload")
	sbStatusBefore, err := agent.driver.Status(context.Background())
	if err != nil || !sbStatusBefore.Running {
		t.Fatalf("expected sing-box running before cert renew, got %+v (err=%v)", sbStatusBefore, err)
	}

	env.doJSON(http.MethodPost, "/ops_e2e/api/certificates/"+certResp.ID+"/renew", nil, true, http.StatusOK, nil)

	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		if m.AppliedVersion != m.DesiredVersion || m.LastError != "" {
			return false
		}
		certV2Bytes, rerr := os.ReadFile(filepath.FromSlash(certPath))
		if rerr != nil || string(certV2Bytes) == string(certV1Bytes) {
			return false
		}
		if countNginxCall(agent.nginxLogPath, "reload") <= reloadBefore {
			return false
		}
		sbStatusAfter, serr := agent.driver.Status(context.Background())
		return serr == nil && sbStatusAfter.Running && sbStatusAfter.PID != sbStatusBefore.PID
	}, "cert renewal triggers both nginx reload and sing-box reload")

	// 8. Control action reload_nginx -> 200 success:true and another nginx reload.
	reloadBeforeCtrl := countNginxCall(agent.nginxLogPath, "reload")
	var ctrlResp struct {
		Success bool   `json:"success"`
		Action  string `json:"action"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines/"+machResp.ID+"/control", map[string]any{
		"action": "reload_nginx",
	}, true, http.StatusOK, &ctrlResp)
	if !ctrlResp.Success || ctrlResp.Action != "reload_nginx" {
		t.Fatalf("unexpected control action response: %+v", ctrlResp)
	}
	if got := countNginxCall(agent.nginxLogPath, "reload"); got <= reloadBeforeCtrl {
		t.Fatalf("expected nginx reload count > %d after control action, got %d", reloadBeforeCtrl, got)
	}
}

func TestE2E_DNSApplyRollbackAndReloadControl(t *testing.T) {
	env := newE2EEnv(t)

	// 1. Setup admin & login.
	var setupResp struct {
		TOTPSecret string `json:"totp_secret"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/setup", map[string]any{
		"username": "rootadmin",
		"password": "SuperSecretPassword123!",
	}, false, http.StatusOK, &setupResp)

	totpCode, err := crypto.GenerateTOTPCode(setupResp.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/login", map[string]any{
		"username":  "rootadmin",
		"password":  "SuperSecretPassword123!",
		"totp_code": totpCode,
	}, false, http.StatusOK, &loginResp)
	env.bearerToken = loginResp.Token

	// 2. Create machine with unbound_local DNS mode & connect agent with helper unbound.
	var machResp struct {
		domain.Machine
		Token string `json:"token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines", map[string]any{
		"name":              "edge-dns-e2e",
		"region":            "US",
		"public_ip":         "203.0.113.99",
		"dns_mode":          "unbound_local",
		"dns_settings_json": `{"cache_limit_mb":32,"do_ip6":false}`,
	}, true, http.StatusCreated, &machResp)

	agent := env.startAgentWithDNS(machResp.Token, func(context.Context) error { return nil })

	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		return m.Status == domain.MachineStatusOnline &&
			strings.Contains(m.CapabilitiesJSON, `"unbound_version":"1.17.1"`) &&
			strings.Contains(m.TelemetryJSON, `"dns_alive":true`)
	}, "machine online with unbound_version 1.17.1 and dns_alive=true")

	// 3. Create inbound and wait for valid unbound_local + sing-box convergence.
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":  machResp.ID,
		"tag":         "vless-dns-v1",
		"protocol":    "vless",
		"listen":      "0.0.0.0",
		"listen_port": 14443,
		"tls_mode":    "none",
	}, true, http.StatusCreated, nil)

	var appliedV1 int64
	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		if m.DesiredVersion > 0 && m.AppliedVersion == m.DesiredVersion && m.LastError == "" {
			stSB, errSB := agent.driver.Status(context.Background())
			if errSB == nil && stSB.Running {
				appliedV1 = m.AppliedVersion
				return true
			}
		}
		return false
	}, "valid unbound_local + sing-box applied")

	validDNSBytes, err := os.ReadFile(agent.dnsManagedConf)
	if err != nil {
		t.Fatalf("read managed unbound conf %s: %v", agent.dnsManagedConf, err)
	}
	validDNSStr := string(validDNSBytes)
	for _, want := range []string{
		"interface: 127.0.0.1",
		"port: 53",
		"access-control: 127.0.0.0/8 allow",
		"access-control: 0.0.0.0/0 refuse",
		"do-ip6: no",
	} {
		if !strings.Contains(validDNSStr, want) {
			t.Fatalf("zz-edgelink.conf missing %q:\n%s", want, validDNSStr)
		}
	}
	validSingboxBytes, err := os.ReadFile(agent.cfgPath)
	if err != nil || !strings.Contains(string(validSingboxBytes), "unbound-local") {
		t.Fatalf("expected unbound-local in sing-box.json (err=%v)", err)
	}

	// 4. POST /api/machines/{id}/dns/preview returns dry-run preview without mutating DB.
	stPreviewGet, _, _ := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID+"/dns/preview", nil, true)
	if stPreviewGet != http.StatusMethodNotAllowed {
		t.Fatalf("GET dns/preview status = %d, want 405", stPreviewGet)
	}
	var previewResp struct {
		Mode       string `json:"mode"`
		ListenAddr string `json:"listen_addr"`
		ConfigText string `json:"config_text"`
		SHA256     string `json:"sha256"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines/"+machResp.ID+"/dns/preview", map[string]any{
		"dns_mode":          "unbound_local",
		"dns_settings_json": `{"cache_limit_mb":64,"do_ip6":true}`,
	}, true, http.StatusOK, &previewResp)
	if previewResp.Mode != "unbound_local" || previewResp.ListenAddr != "127.0.0.1:53" || previewResp.SHA256 == "" {
		t.Fatalf("unexpected dns/preview response: %+v", previewResp)
	}
	if !strings.Contains(previewResp.ConfigText, "do-ip6: yes") || !strings.Contains(previewResp.ConfigText, "rrset-cache-size: 43m") {
		t.Fatalf("dns/preview did not reflect override settings:\n%s", previewResp.ConfigText)
	}

	// 5. Control action reload_dns -> 200 success:true and triggers unbound-control reload.
	reloadBefore := countNginxCall(agent.dnsLogPath, "reload")
	var ctrlResp struct {
		Success bool   `json:"success"`
		Action  string `json:"action"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines/"+machResp.ID+"/control", map[string]any{
		"action": "reload_dns",
	}, true, http.StatusOK, &ctrlResp)
	if !ctrlResp.Success || ctrlResp.Action != "reload_dns" {
		t.Fatalf("unexpected control action response: %+v", ctrlResp)
	}
	if got := countNginxCall(agent.dnsLogPath, "reload"); got <= reloadBefore {
		t.Fatalf("expected unbound-control reload count > %d, got %d", reloadBefore, got)
	}

	// 6. Inject broken custom_conf -> unbound-checkconf fails, rolls back zz-edgelink.conf byte-for-byte,
	//    and aborts downstream sing-box apply.
	env.doJSON(http.MethodPut, "/ops_e2e/api/machines/"+machResp.ID, map[string]any{
		"dns_settings_json": `{"custom_conf":"edgelink-invalid-directive: yes"}`,
	}, true, http.StatusOK, nil)

	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		return strings.Contains(m.LastError, "edgelink-invalid-directive")
	}, "broken dns config reported in machines.last_error")

	// Add a second inbound while DNS is broken to prove sing-box apply is aborted by DNS rollback.
	appliesBefore := agent.dnsApplyDone.Load()
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":  machResp.ID,
		"tag":         "trojan-blocked-by-dns",
		"protocol":    "trojan",
		"listen":      "0.0.0.0",
		"listen_port": 14444,
		"tls_mode":    "none",
	}, true, http.StatusCreated, nil)

	waitUntil(t, 20*time.Second, func() bool {
		if agent.dnsApplyDone.Load() <= appliesBefore {
			return false
		}
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		return m.DesiredVersion > appliedV1+1 && strings.Contains(m.LastError, "edgelink-invalid-directive")
	}, "second sync also blocked by dns rollback")

	var machAfterFail domain.Machine
	env.doJSON(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true, http.StatusOK, &machAfterFail)
	if machAfterFail.AppliedVersion != appliedV1 {
		t.Fatalf("expected AppliedVersion preserved at %d on dns rollback, got %d", appliedV1, machAfterFail.AppliedVersion)
	}
	afterFailDNSBytes, err := os.ReadFile(agent.dnsManagedConf)
	if err != nil || string(afterFailDNSBytes) != validDNSStr {
		t.Fatalf("expected zz-edgelink.conf restored byte-for-byte after rollback (err=%v):\ngot:\n%s\nwant:\n%s", err, string(afterFailDNSBytes), validDNSStr)
	}
	afterFailSingboxBytes, err := os.ReadFile(agent.cfgPath)
	if err != nil || string(afterFailSingboxBytes) != string(validSingboxBytes) {
		t.Fatalf("expected sing-box.json untouched when dns rolled back (err=%v)", err)
	}

	// 7. Clear broken custom_conf -> machine converges cleanly and applies pending sing-box inbound.
	env.doJSON(http.MethodPut, "/ops_e2e/api/machines/"+machResp.ID, map[string]any{
		"dns_settings_json": `{}`,
	}, true, http.StatusOK, nil)

	waitUntil(t, 20*time.Second, func() bool {
		var m domain.Machine
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machResp.ID, nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
			return false
		}
		if m.AppliedVersion != m.DesiredVersion || m.LastError != "" {
			return false
		}
		sbBytes, serr := os.ReadFile(agent.cfgPath)
		return serr == nil && strings.Contains(string(sbBytes), "trojan-blocked-by-dns")
	}, "machine converged and applied sing-box after clearing broken dns custom_conf")
}

type e2eMockPTYFactory struct {
	mu      sync.Mutex
	resizes [][2]uint16
	inputs  [][]byte
}

func (f *e2eMockPTYFactory) Start(_ context.Context, _ string, cols, rows uint16) (ops.PTYSession, error) {
	pr, pw := io.Pipe()
	return &e2eMockPTYSession{
		factory: f,
		pr:      pr,
		pw:      pw,
		cols:    cols,
		rows:    rows,
	}, nil
}

type e2eMockPTYSession struct {
	factory *e2eMockPTYFactory
	pr      *io.PipeReader
	pw      *io.PipeWriter
	cols    uint16
	rows    uint16
	once    sync.Once
}

func (s *e2eMockPTYSession) Read(p []byte) (int, error) {
	return s.pr.Read(p)
}

func (s *e2eMockPTYSession) Write(p []byte) (int, error) {
	s.factory.mu.Lock()
	s.factory.inputs = append(s.factory.inputs, append([]byte(nil), p...))
	s.factory.mu.Unlock()
	reply := append([]byte("pty-out:"), p...)
	_, err := s.pw.Write(reply)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *e2eMockPTYSession) Resize(cols, rows uint16) error {
	s.factory.mu.Lock()
	s.factory.resizes = append(s.factory.resizes, [2]uint16{cols, rows})
	s.factory.mu.Unlock()
	return nil
}

func (s *e2eMockPTYSession) Close() error {
	s.once.Do(func() {
		_ = s.pw.Close()
		_ = s.pr.Close()
	})
	return nil
}

func (s *e2eMockPTYSession) Wait() error {
	return nil
}

func e2eFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(127.0.0.1:0): %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func e2eStartEchoServer(t *testing.T) (addr string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start echo server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), ln.Addr().(*net.TCPAddr).Port
}

func TestE2E_Phase24_OpsAndPeerToPeerTunnel(t *testing.T) {
	env := newE2EEnv(t)

	// 1. Setup admin & login.
	var setupResp struct {
		TOTPSecret string `json:"totp_secret"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/setup", map[string]any{
		"username": "rootadmin",
		"password": "SuperSecretPassword123!",
	}, false, http.StatusOK, &setupResp)

	totpCode, err := crypto.GenerateTOTPCode(setupResp.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/login", map[string]any{
		"username":  "rootadmin",
		"password":  "SuperSecretPassword123!",
		"totp_code": totpCode,
	}, false, http.StatusOK, &loginResp)
	env.bearerToken = loginResp.Token

	// 2. Create Entry (ops_ssh_enabled=false) and NAT Target (ops_ssh_enabled=true) machines.
	var entryMach struct {
		domain.Machine
		Token string `json:"token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines", map[string]any{
		"name":            "entry-public-p24",
		"region":          "US",
		"public_ip":       "203.0.113.50",
		"network_mode":    "public",
		"ops_ssh_enabled": false,
	}, true, http.StatusCreated, &entryMach)

	var targetMach struct {
		domain.Machine
		Token string `json:"token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines", map[string]any{
		"name":            "nat-target-p24",
		"region":          "CN",
		"public_ip":       "",
		"network_mode":    "nat_reverse",
		"ops_ssh_enabled": true,
	}, true, http.StatusCreated, &targetMach)

	// Mock 127.0.0.1:22 SSH echo server for Target agent's TCPDialer.
	mockSSHAddr, _ := e2eStartEchoServer(t)
	ptyFactory := &e2eMockPTYFactory{}

	entryAgent := env.startAgentWithPhase24(entryMach.Token, false, nil, nil)
	targetAgent := env.startAgentWithPhase24(targetMach.Token, true, ptyFactory, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "127.0.0.1:22" {
			return nil, fmt.Errorf("unexpected ssh dial target: %s", addr)
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, mockSSHAddr)
	})

	waitUntil(t, 20*time.Second, func() bool {
		var mE, mT domain.Machine
		s1, _, b1 := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+entryMach.ID, nil, true)
		s2, _, b2 := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+targetMach.ID, nil, true)
		if s1 != http.StatusOK || s2 != http.StatusOK {
			return false
		}
		if json.Unmarshal(b1, &mE) != nil || json.Unmarshal(b2, &mT) != nil {
			return false
		}
		return mE.Status == domain.MachineStatusOnline && mT.Status == domain.MachineStatusOnline
	}, "entry and target machines online")

	// 3. Part A: Ops Web PTY session + resize + stdin/stdout + close + ops_audit_logs verification.
	var ptySessResp struct {
		SessionID string `json:"session_id"`
		WSURL     string `json:"ws_url"`
		Ticket    string `json:"ticket"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines/"+targetMach.ID+"/ops/sessions", map[string]any{
		"mode":    "web_pty",
		"ttl_sec": 120,
	}, true, http.StatusCreated, &ptySessResp)

	wsDialer := &websocket.Dialer{
		NetDialContext: env.controlPipe.DialContext,
	}
	ptyWS, _, err := wsDialer.Dial("ws://in-memory"+ptySessResp.WSURL, http.Header{
		"Authorization": []string{"Bearer " + env.bearerToken},
	})
	if err != nil {
		t.Fatalf("dial web_pty ws: %v", err)
	}
	if err := ptyWS.WriteMessage(websocket.TextMessage, []byte(`{"type":"resize","cols":108,"rows":36}`)); err != nil {
		t.Fatalf("write resize: %v", err)
	}
	if err := ptyWS.WriteMessage(websocket.BinaryMessage, []byte("uname -a\n")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}

	_ = ptyWS.SetReadDeadline(time.Now().Add(5 * time.Second))
	mt, gotPTYOut, err := ptyWS.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || string(gotPTYOut) != "pty-out:uname -a\n" {
		t.Fatalf("web_pty read = (%d, %q, %v), want binary %q", mt, string(gotPTYOut), err, "pty-out:uname -a\n")
	}
	_ = ptyWS.Close()

	ptyFactory.mu.Lock()
	gotResizes := append([][2]uint16(nil), ptyFactory.resizes...)
	ptyFactory.mu.Unlock()
	if len(gotResizes) != 1 || gotResizes[0] != [2]uint16{108, 36} {
		t.Fatalf("expected mock PTY resize (108,36), got %v", gotResizes)
	}

	env.doJSON(http.MethodDelete, "/ops_e2e/api/machines/"+targetMach.ID+"/ops/sessions/"+ptySessResp.SessionID, nil, true, http.StatusOK, nil)

	waitUntil(t, 5*time.Second, func() bool {
		var logs []domain.OpsAuditLog
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+targetMach.ID+"/ops/audit?limit=10", nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &logs) != nil {
			return false
		}
		for _, l := range logs {
			if l.SessionID == ptySessResp.SessionID && l.Status == "closed" && l.BytesTX > 0 && l.BytesRX > 0 {
				return true
			}
		}
		return false
	}, "web_pty ops_audit_logs finalized with bytes")

	// 4. Part B: Ops Reverse SSH (127.0.0.1:22 allowlist, bind_local_tcp, and /tcp-ws).
	stForbidden, _, _ := env.doReq(http.MethodPost, "/ops_e2e/api/machines/"+entryMach.ID+"/ops/sessions", map[string]any{
		"mode":    "reverse_ssh_tcp",
		"ttl_sec": 120,
	}, true)
	if stForbidden != http.StatusForbidden {
		t.Fatalf("expected 403 for ops_ssh_enabled=false machine, got %d", stForbidden)
	}

	for _, badTarget := range []string{"10.0.0.2:22", "127.0.0.1:2222", "localhost:22"} {
		stBad, _, _ := env.doReq(http.MethodPost, "/ops_e2e/api/machines/"+targetMach.ID+"/ops/sessions", map[string]any{
			"mode":        "reverse_ssh_tcp",
			"target_addr": badTarget,
			"ttl_sec":     120,
		}, true)
		if stBad != http.StatusBadRequest {
			t.Fatalf("expected 400 for non-127.0.0.1:22 target %q, got %d", badTarget, stBad)
		}
	}

	var localSSHSess struct {
		SessionID    string `json:"session_id"`
		TargetAddr   string `json:"target_addr"`
		LocalTCPAddr string `json:"local_tcp_addr"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines/"+targetMach.ID+"/ops/sessions", map[string]any{
		"mode":           "reverse_ssh_tcp",
		"target_addr":    "127.0.0.1:22",
		"ttl_sec":        120,
		"bind_local_tcp": true,
	}, true, http.StatusCreated, &localSSHSess)
	if localSSHSess.TargetAddr != "127.0.0.1:22" || !strings.HasPrefix(localSSHSess.LocalTCPAddr, "127.0.0.1:") {
		t.Fatalf("unexpected local ssh session: %+v", localSSHSess)
	}

	sshConn, err := net.DialTimeout("tcp", localSSHSess.LocalTCPAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial bind_local_tcp %s: %v", localSSHSess.LocalTCPAddr, err)
	}
	_ = sshConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := sshConn.Write([]byte("SSH-2.0-LocalTCP\r\n")); err != nil {
		t.Fatalf("write local ssh tcp: %v", err)
	}
	sshBuf := make([]byte, len("SSH-2.0-LocalTCP\r\n"))
	if _, err := io.ReadFull(sshConn, sshBuf); err != nil {
		t.Fatalf("read local ssh tcp echo: %v", err)
	}
	if string(sshBuf) != "SSH-2.0-LocalTCP\r\n" {
		t.Fatalf("local ssh tcp echo mismatch: %q", string(sshBuf))
	}
	_ = sshConn.Close()
	env.doJSON(http.MethodDelete, "/ops_e2e/api/machines/"+targetMach.ID+"/ops/sessions/"+localSSHSess.SessionID, nil, true, http.StatusOK, nil)

	// Verify /tcp-ws endpoint via single-use ticket.
	var tcpWSSess struct {
		SessionID string `json:"session_id"`
		TCPWSURL  string `json:"tcp_ws_url"`
		Ticket    string `json:"ticket"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines/"+targetMach.ID+"/ops/sessions", map[string]any{
		"mode":    "reverse_ssh_tcp",
		"ttl_sec": 120,
	}, true, http.StatusCreated, &tcpWSSess)

	tcpWS, _, err := wsDialer.Dial("ws://in-memory"+tcpWSSess.TCPWSURL, http.Header{
		"X-Ops-Ticket": []string{tcpWSSess.Ticket},
	})
	if err != nil {
		t.Fatalf("dial /tcp-ws: %v", err)
	}
	if err := tcpWS.WriteMessage(websocket.BinaryMessage, []byte("SSH-2.0-TicketWS\r\n")); err != nil {
		t.Fatalf("write /tcp-ws: %v", err)
	}
	_ = tcpWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	mt, gotTCPWS, err := tcpWS.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || string(gotTCPWS) != "SSH-2.0-TicketWS\r\n" {
		t.Fatalf("/tcp-ws read = (%d, %q, %v)", mt, string(gotTCPWS), err)
	}
	_ = tcpWS.Close()
	env.doJSON(http.MethodDelete, "/ops_e2e/api/machines/"+targetMach.ID+"/ops/sessions/"+tcpWSSess.SessionID, nil, true, http.StatusOK, nil)

	// 5. Part C: Peer-to-peer wss_yamux reverse tunnel (Entry <-> Target direct, telemetry, and reconnect).
	_, targetInboundPort := e2eStartEchoServer(t)

	var targetInb domain.Inbound
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":  targetMach.ID,
		"tag":         "nat-local-in",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": targetInboundPort,
		"tls_mode":    "none",
	}, true, http.StatusCreated, &targetInb)

	entryWSPort := e2eFreeLoopbackPort(t)
	entryLocalPort := e2eFreeLoopbackPort(t)
	secEnc, err := compiler.EncryptTunnelSecrets(env.masterKey, compiler.TunnelSecretBundle{
		SharedToken: "e2e-p2p-shared-secret",
	})
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets: %v", err)
	}

	ctx := context.Background()
	p2pTun := &domain.ReverseTunnel{
		Name:                "e2e-wss-yamux",
		EntryMachineID:      entryMach.ID,
		TargetMachineID:     targetMach.ID,
		Transport:           domain.TunnelTransportWSSYamux,
		EntryListenEndpoint: fmt.Sprintf("wss://127.0.0.1:%d/tunnel/e2e", entryWSPort),
		EntryLocalPort:      entryLocalPort,
		TargetInboundID:     targetInb.ID,
		SecretEnc:           secEnc,
		Enabled:             true,
	}
	if err := env.store.CreateReverseTunnel(ctx, p2pTun); err != nil {
		t.Fatalf("CreateReverseTunnel: %v", err)
	}
	if _, err := env.store.BumpMachineDesiredVersion(ctx, entryMach.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion(entry): %v", err)
	}
	if _, err := env.store.BumpMachineDesiredVersion(ctx, targetMach.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion(target): %v", err)
	}
	if err := env.hub.NotifyMachine(ctx, entryMach.ID); err != nil {
		t.Fatalf("NotifyMachine(entry): %v", err)
	}
	if err := env.hub.NotifyMachine(ctx, targetMach.ID); err != nil {
		t.Fatalf("NotifyMachine(target): %v", err)
	}

	waitUntil(t, 20*time.Second, func() bool {
		tun, gErr := env.store.GetReverseTunnel(ctx, p2pTun.ID)
		if gErr != nil || tun.Status != "connected" || tun.LatencyMS < 0 || tun.LastConnectedAt == nil {
			return false
		}
		eTel := entryAgent.tunnelMgr.Telemetry()
		tTel := targetAgent.tunnelMgr.Telemetry()
		return len(eTel) == 1 && eTel[0].Status == "connected" &&
			len(tTel) == 1 && tTel[0].Status == "connected"
	}, "p2p wss_yamux tunnel connected and reported to Center")

	entryLocalAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
	assertDirectTCPEcho := func(msg string) {
		t.Helper()
		c, dErr := net.DialTimeout("tcp", entryLocalAddr, 3*time.Second)
		if dErr != nil {
			t.Fatalf("dial entry local %s: %v", entryLocalAddr, dErr)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, wErr := c.Write([]byte(msg)); wErr != nil {
			t.Fatalf("write entry local: %v", wErr)
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		got, rErr := io.ReadAll(c)
		if rErr != nil {
			t.Fatalf("read entry local: %v", rErr)
		}
		if string(got) != msg {
			t.Fatalf("p2p echo mismatch: got %q, want %q", string(got), msg)
		}
	}

	assertDirectTCPEcho("p2p-direct-entry-to-target-1")

	// Simulate Entry tunnel restart: tear down Entry listener, wait for Target disconnect,
	// then re-push Entry desired state from Center and confirm auto-reconnect & forwarding!
	if err := entryAgent.tunnelMgr.Reconcile(ctx, nil); err != nil {
		t.Fatalf("entry tunnelMgr.Reconcile(nil): %v", err)
	}
	waitUntil(t, 5*time.Second, func() bool {
		tTel := targetAgent.tunnelMgr.Telemetry()
		return len(tTel) == 1 && tTel[0].Status != "connected"
	}, "target tunnel disconnected after entry restart")

	if _, err := env.store.BumpMachineDesiredVersion(ctx, entryMach.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion(entry restore): %v", err)
	}
	if err := env.hub.NotifyMachine(ctx, entryMach.ID); err != nil {
		t.Fatalf("NotifyMachine(entry restore): %v", err)
	}

	waitUntil(t, 10*time.Second, func() bool {
		eTel := entryAgent.tunnelMgr.Telemetry()
		tTel := targetAgent.tunnelMgr.Telemetry()
		return len(eTel) == 1 && eTel[0].Status == "connected" &&
			len(tTel) == 1 && tTel[0].Status == "connected"
	}, "target auto-reconnected after entry tunnel restart")

	assertDirectTCPEcho("p2p-direct-after-entry-restart")
}

func compileE2EMockAgentBinary(t *testing.T) ([]byte, string) {
	t.Helper()

	buildDir := spaceFreeTempDir(t)
	srcPath := filepath.Join(buildDir, "mock_agent.go")
	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	binPath := filepath.Join(buildDir, "edgelink-agent-mock"+exeSuffix)

	src := `package main

import (
	"flag"
	"fmt"
)

func main() {
	v := flag.Bool("version", false, "print version")
	flag.Parse()
	if *v {
		fmt.Println("edgelink-agent v0.4.0-e2e")
	}
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write mock agent src: %v", err)
	}

	cmd := exec.Command("go", "build", "-o", binPath, srcPath)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile mock agent binary: %v\n%s", err, string(out))
	}

	raw, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read mock agent binary: %v", err)
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestE2E_Phase3_ChainsExternalCertsAlertsUpgradeAndNginxLogs(t *testing.T) {
	env := newE2EEnvWithConfig(t, e2eEnvConfig{
		enableAlerts:       true,
		offlineGracePeriod: 200 * time.Millisecond,
	})

	// Bootstrap Admin + TOTP login.
	var setupResp struct {
		TOTPSecret string `json:"totp_secret"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/setup", map[string]any{
		"username": "rootadmin",
		"password": "SuperSecretPassword123!",
	}, false, http.StatusOK, &setupResp)

	totpCode, err := crypto.GenerateTOTPCode(setupResp.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/auth/login", map[string]any{
		"username":  "rootadmin",
		"password":  "SuperSecretPassword123!",
		"totp_code": totpCode,
	}, false, http.StatusOK, &loginResp)
	env.bearerToken = loginResp.Token

	// Compile mock new agent binary & seed HostUpdater TargetPath on temp disk.
	newAgentBytes, newAgentSHA := compileE2EMockAgentBinary(t)
	updaterDir := spaceFreeTempDir(t)
	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	targetAgentBin := filepath.Join(updaterDir, "edgelink-agent"+exeSuffix)
	oldAgentBytes := []byte("edgelink-agent v0.3.1-seed\n")
	if err := os.WriteFile(targetAgentBin, oldAgentBytes, 0o755); err != nil {
		t.Fatalf("seed target agent binary: %v", err)
	}

	var restartCount atomic.Int32
	var restartNano atomic.Int64
	hostUpdater, err := updater.NewHostUpdater(updater.HostConfig{
		TargetPath:            targetAgentBin,
		AllowInsecureLoopback: true,
		RestartDelay:          250 * time.Millisecond,
		OnRestart: func() {
			restartNano.Store(time.Now().UnixNano())
			restartCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewHostUpdater: %v", err)
	}

	// Create 3 machines: Entry (public + nginx + tunnel + updater), NAT Target, Landing (public).
	type machineResp struct {
		domain.Machine
		Token string `json:"token"`
	}
	var entryMach, natMach, landMach machineResp
	env.doJSON(http.MethodPost, "/ops_e2e/api/machines", map[string]any{
		"name":          "p3-entry-us",
		"region":        "US",
		"public_ip":     "203.0.113.10",
		"network_mode":  "public",
		"edge_443_mode": "nginx_stream_sni",
		"dns_mode":      "system",
	}, true, http.StatusCreated, &entryMach)

	env.doJSON(http.MethodPost, "/ops_e2e/api/machines", map[string]any{
		"name":         "p3-nat-cn",
		"region":       "CN",
		"public_ip":    "",
		"network_mode": "nat_reverse",
		"dns_mode":     "system",
	}, true, http.StatusCreated, &natMach)

	env.doJSON(http.MethodPost, "/ops_e2e/api/machines", map[string]any{
		"name":         "p3-landing-jp",
		"region":       "JP",
		"public_ip":    "198.51.100.20",
		"network_mode": "public",
		"dns_mode":     "system",
	}, true, http.StatusCreated, &landMach)

	entryDir := spaceFreeTempDir(t)
	natDir := spaceFreeTempDir(t)
	landDir := spaceFreeTempDir(t)
	entryNginxLogDir := filepath.Join(entryDir, "nginx-logs")

	var wsGated atomic.Bool
	gatedDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if wsGated.Load() {
			return nil, errors.New("center ws dialer gated (offline)")
		}
		return env.controlPipe.DialContext(ctx, network, addr)
	}

	entryOpts := agentStartOptions{
		StateDir:         entryDir,
		WSNetDialContext: gatedDial,
		EnablePhase24:    true,
		EnableNginx:      true,
		NginxLogDirs:     []string{entryNginxLogDir},
		Updater:          hostUpdater,
	}
	natOpts := agentStartOptions{
		StateDir:         natDir,
		WSNetDialContext: gatedDial,
		EnablePhase24:    true,
	}

	entryAgent := env.startAgentWithOptions(entryMach.Token, entryOpts)
	natAgent := env.startAgentWithOptions(natMach.Token, natOpts)
	landAgent := env.startAgentWithOptions(landMach.Token, agentStartOptions{
		StateDir: landDir,
	})

	waitMachinesOnline := func(ids ...string) {
		t.Helper()
		waitUntil(t, 20*time.Second, func() bool {
			for _, id := range ids {
				var m domain.Machine
				st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+id, nil, true)
				if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
					return false
				}
				if m.Status != domain.MachineStatusOnline {
					return false
				}
			}
			return true
		}, "machines online")
	}
	waitMachinesOnline(entryMach.ID, natMach.ID, landMach.ID)

	// ========================================================================
	// 1. DesiredTunnel Restart Persistence (state.json 0600, Zero Manual Resync)
	// ========================================================================
	_, targetEchoPort := e2eStartEchoServer(t)
	var natInb domain.Inbound
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":  natMach.ID,
		"tag":         "nat-echo-in",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": targetEchoPort,
		"tls_mode":    "none",
	}, true, http.StatusCreated, &natInb)

	entryWSPort := e2eFreeLoopbackPort(t)
	entryLocalPort := e2eFreeLoopbackPort(t)
	var revTun domain.ReverseTunnel
	env.doJSON(http.MethodPost, "/ops_e2e/api/reverse-tunnels", map[string]any{
		"name":                  "p3-persist-wss",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     natMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": fmt.Sprintf("wss://127.0.0.1:%d/tunnel/p3", entryWSPort),
		"entry_local_port":      entryLocalPort,
		"target_inbound_id":     natInb.ID,
		"enabled":               true,
	}, true, http.StatusCreated, &revTun)

	waitUntil(t, 20*time.Second, func() bool {
		eTel := entryAgent.tunnelMgr.Telemetry()
		tTel := natAgent.tunnelMgr.Telemetry()
		return len(eTel) == 1 && eTel[0].Status == "connected" &&
			len(tTel) == 1 && tTel[0].Status == "connected"
	}, "initial wss_yamux tunnel connected")

	assertTunnelEcho := func(port int, msg string) {
		t.Helper()
		c, dErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if dErr != nil {
			t.Fatalf("dial tunnel local 127.0.0.1:%d: %v", port, dErr)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, wErr := c.Write([]byte(msg)); wErr != nil {
			t.Fatalf("write tunnel local: %v", wErr)
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		got, rErr := io.ReadAll(c)
		if rErr != nil {
			t.Fatalf("read tunnel local: %v", rErr)
		}
		if string(got) != msg {
			t.Fatalf("tunnel echo mismatch: got %q, want %q", string(got), msg)
		}
	}
	assertTunnelEcho(entryLocalPort, "phase3-tunnel-initial")

	// Stop both Entry and NAT agents so zero Center interaction occurs on restart.
	natAgent.stop()
	entryAgent.stop()

	for _, stPath := range []string{natAgent.statePath, entryAgent.statePath} {
		stInfo, statErr := os.Stat(stPath)
		if statErr != nil {
			t.Fatalf("stat %s: %v", stPath, statErr)
		}
		if runtime.GOOS != "windows" && stInfo.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", stPath, stInfo.Mode().Perm())
		}
		ls, lErr := readLocalStateFile(stPath)
		if lErr != nil {
			t.Fatalf("readLocalStateFile(%s): %v", stPath, lErr)
		}
		if len(ls.Tunnels) != 1 || ls.Tunnels[0].ID != revTun.ID {
			t.Fatalf("%s persisted tunnels = %+v, want [%s]", stPath, ls.Tunnels, revTun.ID)
		}
	}

	// Gate Center WS dialer offline and restart both agents on the exact same StateDir.
	wsGated.Store(true)
	entryAgent = env.startAgentWithOptions(entryMach.Token, entryOpts)
	natAgent = env.startAgentWithOptions(natMach.Token, natOpts)

	waitUntil(t, 10*time.Second, func() bool {
		eTel := entryAgent.tunnelMgr.Telemetry()
		tTel := natAgent.tunnelMgr.Telemetry()
		return len(eTel) == 1 && eTel[0].Status == "connected" &&
			len(tTel) == 1 && tTel[0].Status == "connected"
	}, "wss_yamux tunnel restored autonomously while Center WS dialer is offline")

	assertTunnelEcho(entryLocalPort, "phase3-tunnel-restored-offline")

	// Release WS gate so agents reconnect cleanly to Center.
	wsGated.Store(false)
	waitMachinesOnline(entryMach.ID, natMach.ID)

	// ========================================================================
	// 2. Dual-End Entry -> Landing Chain Provisioning (sniff, rule_set, relay_users)
	// ========================================================================
	var kpResp struct {
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
		ShortID    string `json:"short_id"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds/reality-keypair", nil, true, http.StatusOK, &kpResp)

	makeRealitySettings := func(sni string) string {
		b, _ := json.Marshal(map[string]any{
			"flow": "xtls-rprx-vision",
			"reality": map[string]any{
				"private_key": kpResp.PrivateKey,
				"public_key":  kpResp.PublicKey,
				"server_name": sni,
				"handshake": map[string]any{
					"server":      sni,
					"server_port": 443,
				},
				"short_ids": []string{kpResp.ShortID},
			},
		})
		return string(b)
	}

	var entryInb, landInb domain.Inbound
	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":    entryMach.ID,
		"tag":           "p3-entry-vless",
		"protocol":      "vless",
		"listen":        "0.0.0.0",
		"listen_port":   443,
		"tls_mode":      "reality",
		"settings_json": makeRealitySettings("www.microsoft.com"),
	}, true, http.StatusCreated, &entryInb)

	env.doJSON(http.MethodPost, "/ops_e2e/api/inbounds", map[string]any{
		"machine_id":    landMach.ID,
		"tag":           "p3-landing-vless",
		"protocol":      "vless",
		"listen":        "0.0.0.0",
		"listen_port":   1443,
		"tls_mode":      "reality",
		"settings_json": makeRealitySettings("www.cloudflare.com"),
	}, true, http.StatusCreated, &landInb)

	var grp domain.UserGroup
	env.doJSON(http.MethodPost, "/ops_e2e/api/groups", map[string]any{
		"name":                        "P3-Chain-VIP",
		"default_traffic_limit_bytes": 100000,
	}, true, http.StatusCreated, &grp)

	var chainUser struct {
		ID   string `json:"id"`
		UUID string `json:"uuid"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/users", map[string]any{
		"username":            "p3-alice",
		"group_id":            grp.ID,
		"traffic_limit_bytes": 100000,
	}, true, http.StatusCreated, &chainUser)

	chainPayload := map[string]any{
		"mode":               "edgelink_machine",
		"entry_machine_id":   entryMach.ID,
		"entry_inbound_id":   entryInb.ID,
		"landing_machine_id": landMach.ID,
		"landing_inbound_id": landInb.ID,
		"route_mode":         "ai_split",
		"rule_set":           []string{"geosite-openai", "geosite-anthropic"},
		"node_name":          "P3-Relay-AI",
		"rate":               1.5,
		"group_ids":          []string{grp.ID},
	}

	var previewResp struct {
		Valid              bool `json:"valid"`
		SingboxDiffSummary struct {
			EntrySingboxSHA256   string   `json:"entry_singbox_sha256"`
			LandingSingboxSHA256 string   `json:"landing_singbox_sha256"`
			RuleSets             []string `json:"rule_sets"`
			RelayUserInjected    bool     `json:"relay_user_injected"`
		} `json:"singbox_diff_summary"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/chains/preview", chainPayload, true, http.StatusOK, &previewResp)
	if !previewResp.Valid || !previewResp.SingboxDiffSummary.RelayUserInjected ||
		previewResp.SingboxDiffSummary.EntrySingboxSHA256 == "" ||
		previewResp.SingboxDiffSummary.LandingSingboxSHA256 == "" {
		t.Fatalf("unexpected chain preview response: %+v", previewResp)
	}

	// Verify preview performed zero DB mutations.
	var chainsBefore []any
	env.doJSON(http.MethodGet, "/ops_e2e/api/chains", nil, true, http.StatusOK, &chainsBefore)
	if len(chainsBefore) != 0 {
		t.Fatalf("expected 0 chains after dry-run preview, got %d", len(chainsBefore))
	}

	var provisionResp struct {
		ChainID string `json:"chain_id"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/chains/provision", chainPayload, true, http.StatusCreated, &provisionResp)
	if provisionResp.ChainID == "" {
		t.Fatal("expected non-empty chain_id from /api/chains/provision")
	}

	waitMachineConverged := func(machID string, ah *agentHandle) {
		t.Helper()
		waitUntil(t, 20*time.Second, func() bool {
			var m domain.Machine
			st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/machines/"+machID, nil, true)
			if st != http.StatusOK || json.Unmarshal(b, &m) != nil {
				return false
			}
			if m.DesiredVersion <= 0 || m.AppliedVersion != m.DesiredVersion || m.LastError != "" {
				return false
			}
			ls, lErr := readLocalStateFile(ah.statePath)
			return lErr == nil && ls.AppliedVersion == m.DesiredVersion
		}, "machine "+machID+" converged")
	}
	waitMachineConverged(entryMach.ID, entryAgent)
	waitMachineConverged(landMach.ID, landAgent)

	// Inspect compiled Entry sing-box.json on disk.
	entryCfgBytes, err := os.ReadFile(entryAgent.cfgPath)
	if err != nil {
		t.Fatalf("read entry sing-box.json: %v", err)
	}
	var entryDoc map[string]any
	if err := json.Unmarshal(entryCfgBytes, &entryDoc); err != nil {
		t.Fatalf("unmarshal entry sing-box.json: %v", err)
	}
	httpClients, _ := entryDoc["http_clients"].([]any)
	if len(httpClients) == 0 {
		t.Fatalf("expected top-level http_clients in entry sing-box.json, got %v", entryDoc["http_clients"])
	}
	entryRoute, _ := entryDoc["route"].(map[string]any)
	if entryRoute["default_http_client"] != "default" {
		t.Fatalf("expected route.default_http_client == default, got %v", entryRoute["default_http_client"])
	}
	entryRules, _ := entryRoute["rules"].([]any)
	if len(entryRules) < 2 {
		t.Fatalf("expected >= 2 route rules on entry, got %d", len(entryRules))
	}
	rule0, _ := entryRules[0].(map[string]any)
	if rule0["action"] != "sniff" {
		t.Fatalf("expected route.rules[0] action=sniff, got %+v", rule0)
	}
	for i, rawR := range entryRules {
		rMap, _ := rawR.(map[string]any)
		outTag, _ := rMap["outbound"].(string)
		if outTag != "" && outTag != "direct" {
			if rMap["action"] == "resolve" {
				t.Fatalf("route rule[%d] must not set action=resolve on non-direct outbound %q", i, outTag)
			}
			if ds, hasDS := rMap["domain_strategy"]; hasDS && ds != "" {
				t.Fatalf("route rule[%d] must not set domain_strategy on non-direct outbound %q", i, outTag)
			}
		}
	}
	entryRuleSets, _ := entryRoute["rule_set"].([]any)
	seenRuleSets := map[string]bool{}
	for _, rawRS := range entryRuleSets {
		rs, _ := rawRS.(map[string]any)
		tag, _ := rs["tag"].(string)
		if rs["type"] == "remote" && rs["format"] == "binary" {
			seenRuleSets[tag] = true
		}
	}
	if !seenRuleSets["geosite-openai"] || !seenRuleSets["geosite-anthropic"] {
		t.Fatalf("expected geosite-openai and geosite-anthropic in entry route.rule_set, got %+v", entryRuleSets)
	}
	entryOutbounds, _ := entryDoc["outbounds"].([]any)
	foundLandingRelay := false
	for _, rawOut := range entryOutbounds {
		om, _ := rawOut.(map[string]any)
		if om["type"] == "vless" && om["server"] == "198.51.100.20" && om["server_port"] == float64(1443) {
			foundLandingRelay = true
			break
		}
	}
	if !foundLandingRelay {
		t.Fatalf("expected entry outbound targeting landing 198.51.100.20:1443, got %+v", entryOutbounds)
	}

	// Inspect compiled Landing sing-box.json on disk.
	landCfgBytes, err := os.ReadFile(landAgent.cfgPath)
	if err != nil {
		t.Fatalf("read landing sing-box.json: %v", err)
	}
	var landDoc map[string]any
	if err := json.Unmarshal(landCfgBytes, &landDoc); err != nil {
		t.Fatalf("unmarshal landing sing-box.json: %v", err)
	}
	relayUserName := "relay-" + provisionResp.ChainID[:8]
	if !assertSingboxConfigHasUser(landCfgBytes, relayUserName, true) {
		t.Fatalf("expected landing inbound users[] to contain %q; cfg=%s", relayUserName, string(landCfgBytes))
	}
	landExp, _ := landDoc["experimental"].(map[string]any)
	landV2, _ := landExp["v2ray_api"].(map[string]any)
	landStats, _ := landV2["stats"].(map[string]any)
	landStatsUsers, _ := landStats["users"].([]any)
	for _, su := range landStatsUsers {
		if s, _ := su.(string); strings.Contains(s, relayUserName) {
			t.Fatalf("expected relay user %q excluded from v2ray_api.stats.users, got %v", relayUserName, landStatsUsers)
		}
	}

	// ========================================================================
	// 3. Concurrent Certificate Distribution (edge_machine + HMAC webhook)
	// ========================================================================
	const certHMACSecret = "e2e-cert-webhook-hmac-secret"
	var (
		certWHMu   sync.Mutex
		certWHHits []struct {
			sig    string
			custom string
			body   []byte
		}
	)
	certWHSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		certWHMu.Lock()
		certWHHits = append(certWHHits, struct {
			sig    string
			custom string
			body   []byte
		}{
			sig:    r.Header.Get("X-EdgeLink-Signature"),
			custom: r.Header.Get("X-EdgeLink-Test"),
			body:   raw,
		})
		certWHMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer certWHSrv.Close()

	var p3Cert struct {
		ID string `json:"id"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/certificates", map[string]any{
		"domains":       []string{"p3-cert.example.com"},
		"acme_provider": "self_signed",
		"issue_now":     true,
	}, true, http.StatusCreated, &p3Cert)

	certPath := filepath.ToSlash(filepath.Join(entryAgent.dir, "certs", p3Cert.ID, "fullchain.pem"))
	keyPath := filepath.ToSlash(filepath.Join(entryAgent.dir, "certs", p3Cert.ID, "privkey.pem"))
	env.doJSON(http.MethodPost, "/ops_e2e/api/certificates/"+p3Cert.ID+"/deployments", map[string]any{
		"deployer_type":     "edge_machine",
		"target_machine_id": entryMach.ID,
		"target_path_cert":  certPath,
		"target_path_key":   keyPath,
	}, true, http.StatusCreated, nil)

	whCertCfgJSON, _ := json.Marshal(map[string]any{
		"url":         certWHSrv.URL,
		"hmac_secret": certHMACSecret,
		"headers": map[string]string{
			"X-EdgeLink-Test": "p3-cert",
		},
	})
	env.doJSON(http.MethodPost, "/ops_e2e/api/certificates/"+p3Cert.ID+"/deployments", map[string]any{
		"deployer_type": "webhook",
		"config_json":   string(whCertCfgJSON),
	}, true, http.StatusCreated, nil)

	env.doJSON(http.MethodPost, "/ops_e2e/api/certificates/"+p3Cert.ID+"/distribute", nil, true, http.StatusOK, nil)

	certWHMu.Lock()
	if len(certWHHits) != 1 {
		certWHMu.Unlock()
		t.Fatalf("expected 1 cert webhook delivery, got %d", len(certWHHits))
	}
	hit := certWHHits[0]
	certWHMu.Unlock()

	mac := hmac.New(sha256.New, []byte(certHMACSecret))
	_, _ = mac.Write(hit.body)
	wantCertSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if hit.sig != wantCertSig {
		t.Fatalf("cert webhook X-EdgeLink-Signature = %q, want %q", hit.sig, wantCertSig)
	}
	if hit.custom != "p3-cert" {
		t.Fatalf("cert webhook custom header = %q, want p3-cert", hit.custom)
	}
	var certWHPayload struct {
		CertificateID string `json:"certificate_id"`
		CertPEM       string `json:"cert_pem"`
		KeyPEM        string `json:"key_pem"`
	}
	if err := json.Unmarshal(hit.body, &certWHPayload); err != nil {
		t.Fatalf("unmarshal cert webhook body: %v", err)
	}
	if certWHPayload.CertificateID != p3Cert.ID || !strings.Contains(certWHPayload.CertPEM, "BEGIN CERTIFICATE") || !strings.Contains(certWHPayload.KeyPEM, "PRIVATE KEY") {
		t.Fatalf("unexpected cert webhook payload: %+v", certWHPayload)
	}

	waitMachineConverged(entryMach.ID, entryAgent)
	diskCert, err := os.ReadFile(filepath.FromSlash(certPath))
	if err != nil || !strings.Contains(string(diskCert), "BEGIN CERTIFICATE") {
		t.Fatalf("expected fullchain.pem written to %s: err=%v", certPath, err)
	}
	diskKeyInfo, err := os.Stat(filepath.FromSlash(keyPath))
	if err != nil {
		t.Fatalf("stat privkey.pem: %v", err)
	}
	if runtime.GOOS != "windows" && diskKeyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("privkey.pem mode = %o, want 0600", diskKeyInfo.Mode().Perm())
	}

	var deployments []domain.CertDeployment
	env.doJSON(http.MethodGet, "/ops_e2e/api/cert-deployments?certificate_id="+p3Cert.ID, nil, true, http.StatusOK, &deployments)
	if len(deployments) != 2 {
		t.Fatalf("expected 2 cert deployments, got %d", len(deployments))
	}
	for _, dep := range deployments {
		if dep.Status != "deployed" {
			t.Fatalf("expected deployment %s (%s) status=deployed, got %q (last_error=%q)", dep.ID, dep.DeployerType, dep.Status, dep.LastError)
		}
	}

	// ========================================================================
	// 4. Alerting Engine Live Events (EventNodeOffline + EventCertRenewFailed)
	// ========================================================================
	const alertHMACSecret = "e2e-alert-webhook-hmac-secret"
	type receivedAlert struct {
		sig     string
		raw     []byte
		payload alert.AlertPayload
	}
	var (
		alertWHMu   sync.Mutex
		alertWHHits []receivedAlert
	)
	alertWHSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var p alert.AlertPayload
		_ = json.Unmarshal(raw, &p)
		alertWHMu.Lock()
		alertWHHits = append(alertWHHits, receivedAlert{
			sig:     r.Header.Get("X-EdgeLink-Signature"),
			raw:     raw,
			payload: p,
		})
		alertWHMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer alertWHSrv.Close()

	var alertChan alert.AlertChannelView
	env.doJSON(http.MethodPost, "/ops_e2e/api/alerts/channels", map[string]any{
		"name": "p3-webhook-alerts",
		"type": "webhook",
		"config": map[string]any{
			"url":         alertWHSrv.URL,
			"hmac_secret": alertHMACSecret,
			"timeout_sec": 5,
		},
		"enabled": true,
	}, true, http.StatusCreated, &alertChan)

	env.doJSON(http.MethodPost, "/ops_e2e/api/alerts/rules", map[string]any{
		"name":        "p3-rule-node-offline",
		"event_type":  domain.EventNodeOffline,
		"threshold":   map[string]any{"cooldown_sec": 1},
		"channel_ids": []string{alertChan.ID},
		"enabled":     true,
	}, true, http.StatusCreated, nil)

	env.doJSON(http.MethodPost, "/ops_e2e/api/alerts/rules", map[string]any{
		"name":        "p3-rule-cert-renew-failed",
		"event_type":  domain.EventCertRenewFailed,
		"threshold":   map[string]any{"cooldown_sec": 1},
		"channel_ids": []string{alertChan.ID},
		"enabled":     true,
	}, true, http.StatusCreated, nil)

	// Trigger EventNodeOffline by stopping natAgent and waiting past offlineGracePeriod (200ms).
	natAgent.stop()

	// Trigger EventCertRenewFailed by renewing a letsencrypt cert with nil access_id.
	var failingCert struct {
		ID string `json:"id"`
	}
	env.doJSON(http.MethodPost, "/ops_e2e/api/certificates", map[string]any{
		"domains":       []string{"p3-fail-renew.example.com"},
		"acme_provider": "letsencrypt",
		"issue_now":     false,
	}, true, http.StatusCreated, &failingCert)

	renewFailStatus, _, renewFailBody := env.doReq(http.MethodPost, "/ops_e2e/api/certificates/"+failingCert.ID+"/renew", nil, true)
	if renewFailStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 for letsencrypt renew without access_id, got %d (%s)", renewFailStatus, string(renewFailBody))
	}

	waitUntil(t, 10*time.Second, func() bool {
		alertWHMu.Lock()
		defer alertWHMu.Unlock()
		var gotOffline, gotCertFail bool
		for _, h := range alertWHHits {
			if h.payload.EventType == string(domain.EventNodeOffline) && h.payload.MachineID == natMach.ID {
				gotOffline = true
			}
			if h.payload.EventType == string(domain.EventCertRenewFailed) && h.payload.CertificateID == failingCert.ID {
				gotCertFail = true
			}
		}
		return gotOffline && gotCertFail
	}, "alert webhook receives both node.offline and cert.renew_failed")

	alertWHMu.Lock()
	for _, h := range alertWHHits {
		wantSig := "sha256=" + crypto.ComputeHMACSHA256Hex(alertHMACSecret, string(h.raw))
		if h.sig != wantSig {
			alertWHMu.Unlock()
			t.Fatalf("alert webhook X-EdgeLink-Signature = %q, want %q", h.sig, wantSig)
		}
	}
	alertWHMu.Unlock()

	waitUntil(t, 5*time.Second, func() bool {
		var events []domain.AlertEvent
		st, _, b := env.doReq(http.MethodGet, "/ops_e2e/api/alerts/events?limit=50", nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &events) != nil {
			return false
		}
		var sentOffline, sentCertFail bool
		for _, ev := range events {
			if ev.EventType == domain.EventNodeOffline && ev.MachineID != nil && *ev.MachineID == natMach.ID && ev.DeliveryStatus == "sent" {
				sentOffline = true
			}
			if ev.EventType == domain.EventCertRenewFailed && ev.CertificateID != nil && *ev.CertificateID == failingCert.ID && ev.DeliveryStatus == "sent" {
				sentCertFail = true
			}
		}
		return sentOffline && sentCertFail
	}, "GET /api/alerts/events records both sent events")

	// ========================================================================
	// 5. Fail-Closed Agent Self-Update + Center Artifact Proxy
	// ========================================================================
	httpSrv := httptest.NewServer(env.apiServer)
	defer httpSrv.Close()

	artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(newAgentBytes)
	}))
	defer artSrv.Close()

	doLoopbackJSON := func(method, path string, body any, wantStatus int, out any) {
		t.Helper()
		rawBody, merr := json.Marshal(body)
		if merr != nil {
			t.Fatalf("marshal loopback body: %v", merr)
		}
		req, rerr := http.NewRequest(method, httpSrv.URL+path, bytes.NewReader(rawBody))
		if rerr != nil {
			t.Fatalf("NewRequest(%s %s): %v", method, path, rerr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+env.bearerToken)
		resp, derr := (&http.Client{Timeout: 15 * time.Second}).Do(req)
		if derr != nil {
			t.Fatalf("HTTP %s %s: %v", method, path, derr)
		}
		defer resp.Body.Close()
		respBytes, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != wantStatus {
			t.Fatalf("loopback %s %s status = %d, want %d; body=%s", method, path, resp.StatusCode, wantStatus, string(respBytes))
		}
		if out != nil {
			if uerr := json.Unmarshal(respBytes, out); uerr != nil {
				t.Fatalf("unmarshal loopback %s %s: %v", method, path, uerr)
			}
		}
	}

	// 5a. Bad SHA-256 via proxy_via_center: true -> rejected fail-closed without OnRestart or TargetPath mutation.
	var badProxyAck protocol.ControlAckPayload
	doLoopbackJSON(http.MethodPost, "/ops_e2e/api/machines/"+entryMach.ID+"/upgrade", map[string]any{
		"target_version":   "v0.4.0-bad",
		"download_url":     artSrv.URL + "/edgelink-agent",
		"sha256":           strings.Repeat("0", 64),
		"proxy_via_center": true,
	}, http.StatusOK, &badProxyAck)
	if badProxyAck.Success {
		t.Fatalf("expected proxy upgrade with bad sha256 to fail, got %+v", badProxyAck)
	}

	// 5b. Bad SHA-256 directly to HostUpdater via control action -> rejected fail-closed without OnRestart or .bak.
	var badDirectAck protocol.ControlAckPayload
	doLoopbackJSON(http.MethodPost, "/ops_e2e/api/machines/"+entryMach.ID+"/control", map[string]any{
		"action": "upgrade_agent",
		"params": map[string]string{
			"target_version": "v0.4.0-bad-direct",
			"download_url":   artSrv.URL + "/edgelink-agent",
			"sha256":         strings.Repeat("a", 64),
		},
	}, http.StatusOK, &badDirectAck)
	if badDirectAck.Success || !strings.Contains(strings.ToLower(badDirectAck.Message), "sha256") {
		t.Fatalf("expected direct upgrade_agent sha256 mismatch error, got %+v", badDirectAck)
	}
	if restartCount.Load() != 0 {
		t.Fatalf("OnRestart must not fire on failed upgrades, got count=%d", restartCount.Load())
	}
	curBinBytes, err := os.ReadFile(targetAgentBin)
	if err != nil || !bytes.Equal(curBinBytes, oldAgentBytes) {
		t.Fatalf("TargetPath must remain unchanged after failed upgrades (err=%v)", err)
	}
	if _, statErr := os.Stat(targetAgentBin + ".bak"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected no .bak file after failed upgrades, got statErr=%v", statErr)
	}

	// 5c. Valid upgrade via Center artifact proxy -> HTTP 200 + ack.Success BEFORE OnRestart fires.
	var goodAck protocol.ControlAckPayload
	doLoopbackJSON(http.MethodPost, "/ops_e2e/api/machines/"+entryMach.ID+"/upgrade", map[string]any{
		"target_version":   "v0.4.0",
		"download_url":     artSrv.URL + "/edgelink-agent",
		"sha256":           newAgentSHA,
		"proxy_via_center": true,
	}, http.StatusOK, &goodAck)
	ackReturnedAt := time.Now().UnixNano()
	if !goodAck.Success {
		t.Fatalf("expected valid proxy upgrade ack.Success=true, got %+v", goodAck)
	}
	if got := restartCount.Load(); got != 0 {
		t.Fatalf("expected OnRestart NOT fired before HTTP 200 control.ack returned, got count=%d", got)
	}

	waitUntil(t, 5*time.Second, func() bool {
		return restartCount.Load() == 1
	}, "OnRestart invoked once after RestartDelay")
	if restartNano.Load() < ackReturnedAt {
		t.Fatalf("expected OnRestart (%d) after control.ack response (%d)", restartNano.Load(), ackReturnedAt)
	}

	upgradedBytes, err := os.ReadFile(targetAgentBin)
	if err != nil || !bytes.Equal(upgradedBytes, newAgentBytes) {
		t.Fatalf("expected TargetPath to contain new binary after upgrade (err=%v, len=%d)", err, len(upgradedBytes))
	}
	bakBytes, err := os.ReadFile(targetAgentBin + ".bak")
	if err != nil || !bytes.Equal(bakBytes, oldAgentBytes) {
		t.Fatalf("expected TargetPath.bak to contain old binary (err=%v, got=%q)", err, string(bakBytes))
	}

	// ========================================================================
	// 6. Nginx Access Log Summary
	// ========================================================================
	nowTS := time.Now().UTC().Format("02/Jan/2006:15:04:05 -0700")
	logLines := strings.Join([]string{
		fmt.Sprintf(`198.51.100.5 - - [%s] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"`, nowTS),
		fmt.Sprintf(`198.51.100.5 - - [%s] "GET /assets/app.js HTTP/1.1" 200 2048 "-" "Mozilla/5.0"`, nowTS),
		fmt.Sprintf(`203.0.113.77 - - [%s] "GET /.env HTTP/1.1" 444 0 "-" "sqlmap/1.7"`, nowTS),
		fmt.Sprintf(`203.0.113.77 - - [%s] "GET /wp-login.php HTTP/1.1" 444 0 "-" "sqlmap/1.7"`, nowTS),
	}, "\n") + "\n"
	accessLogPath := filepath.Join(entryAgent.nginxLogDir, "decoy.access.log")
	if err := os.WriteFile(accessLogPath, []byte(logLines), 0o644); err != nil {
		t.Fatalf("write nginx access log: %v", err)
	}

	var logSummary nginx.AccessLogSummary
	env.doJSON(http.MethodGet, "/ops_e2e/api/machines/"+entryMach.ID+"/nginx/logs/summary?window_minutes=60&max_lines=5000", nil, true, http.StatusOK, &logSummary)
	if logSummary.WindowMinutes != 60 || logSummary.TotalRequests != 4 || logSummary.BlockedCount != 2 || len(logSummary.FilesScanned) < 1 {
		t.Fatalf("unexpected nginx AccessLogSummary: %+v", logSummary)
	}
	if logSummary.StatusCounts["2xx"] != 2 || logSummary.StatusCounts["4xx"] != 2 {
		t.Fatalf("unexpected nginx StatusCounts: %+v", logSummary.StatusCounts)
	}
	if len(logSummary.RecentSuspicious) != 2 || logSummary.RecentSuspicious[0].Status != 444 || logSummary.RecentSuspicious[1].Status != 444 {
		t.Fatalf("expected 2 recent 444 suspicious entries, got %+v", logSummary.RecentSuspicious)
	}
	foundBlockedIP := false
	for _, entry := range logSummary.TopIPs {
		if entry.Value == "203.0.113.77" && entry.Count == 2 && entry.BlockedCount == 2 {
			foundBlockedIP = true
		}
	}
	if !foundBlockedIP {
		t.Fatalf("expected 203.0.113.77 (count=2, blocked=2) in TopIPs, got %+v", logSummary.TopIPs)
	}
	foundEnvPath := false
	for _, entry := range logSummary.TopPaths {
		if entry.Value == "/.env" && entry.Count == 1 {
			foundEnvPath = true
		}
	}
	if !foundEnvPath {
		t.Fatalf("expected /.env in TopPaths, got %+v", logSummary.TopPaths)
	}
}
