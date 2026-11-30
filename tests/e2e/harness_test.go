//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	sharedStubMu  sync.Mutex
	sharedStubDir string
	sharedStubBin string
)

func TestMain(m *testing.M) {
	base := strings.ToLower(filepath.Base(os.Args[0]))
	if strings.HasPrefix(base, "sing-box") {
		os.Exit(runSingBoxStub(os.Args[1:]))
	}
	code := m.Run()
	sharedStubMu.Lock()
	dir := sharedStubDir
	sharedStubMu.Unlock()
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
	os.Exit(code)
}

func runSingBoxStub(args []string) int {
	logPath := os.Getenv("EDGELINK_STUB_SINGBOX_LOG")
	appendStubLog := func(event string, extra map[string]any) {
		if logPath == "" {
			return
		}
		entry := map[string]any{
			"ts":    time.Now().UTC().Format(time.RFC3339Nano),
			"pid":   os.Getpid(),
			"event": event,
			"args":  args,
		}
		for k, v := range extra {
			entry[k] = v
		}
		b, _ := json.Marshal(entry)
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			_, _ = f.Write(append(b, '\n'))
			_ = f.Close()
		}
	}

	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "sing-box stub: missing command")
		return 1
	}

	subcmd := args[0]
	var cfgPath string
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-c" || args[i] == "--config" {
			cfgPath = args[i+1]
		}
	}

	switch subcmd {
	case "version":
		appendStubLog("version", nil)
		fmt.Println("sing-box version 1.11.0-e2e-stub")
		return 0

	case "check":
		if os.Getenv("EDGELINK_STUB_FAIL_CHECK") == "1" {
			appendStubLog("check_failed_forced", map[string]any{"config": cfgPath})
			fmt.Fprintln(os.Stderr, "stub: forced sing-box check failure")
			return 1
		}
		if cfgPath == "" {
			appendStubLog("check_failed_no_config", nil)
			fmt.Fprintln(os.Stderr, "stub: missing -c config path")
			return 1
		}
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			appendStubLog("check_failed_read", map[string]any{"err": err.Error()})
			fmt.Fprintf(os.Stderr, "stub: read config: %v\n", err)
			return 1
		}
		if pat := os.Getenv("EDGELINK_STUB_FAIL_PATTERN"); pat != "" && strings.Contains(string(data), pat) {
			appendStubLog("check_failed_pattern", map[string]any{"pattern": pat})
			fmt.Fprintf(os.Stderr, "stub: config matched failure pattern %q\n", pat)
			return 1
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			appendStubLog("check_failed_json", map[string]any{"err": err.Error()})
			fmt.Fprintf(os.Stderr, "stub: invalid JSON: %v\n", err)
			return 1
		}
		if _, ok := doc["inbounds"]; !ok {
			appendStubLog("check_failed_no_inbounds", nil)
			fmt.Fprintln(os.Stderr, "stub: missing inbounds field")
			return 1
		}
		sum := sha256.Sum256(data)
		appendStubLog("check_ok", map[string]any{
			"config": cfgPath,
			"sha256": hex.EncodeToString(sum[:]),
		})
		return 0

	case "run":
		var shaHex string
		if cfgPath != "" {
			data, err := os.ReadFile(cfgPath)
			if err != nil {
				appendStubLog("run_failed_read", map[string]any{"err": err.Error()})
				fmt.Fprintf(os.Stderr, "stub: read config: %v\n", err)
				return 1
			}
			var doc map[string]any
			if err := json.Unmarshal(data, &doc); err != nil {
				appendStubLog("run_failed_json", map[string]any{"err": err.Error()})
				return 1
			}
			sum := sha256.Sum256(data)
			shaHex = hex.EncodeToString(sum[:])
		}
		if pidFile := os.Getenv("EDGELINK_STUB_PID_FILE"); pidFile != "" {
			_ = os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0o600)
		}
		appendStubLog("run_started", map[string]any{
			"config": cfgPath,
			"sha256": shaHex,
		})
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		appendStubLog("run_stopped", nil)
		return 0

	default:
		appendStubLog("unknown_cmd", map[string]any{"cmd": subcmd})
		return 0
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func binExt() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func findBinary(envKey string, candidates []string) string {
	if p := strings.TrimSpace(os.Getenv(envKey)); p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			abs, err := filepath.Abs(p)
			if err == nil {
				return abs
			}
			return p
		}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			abs, err := filepath.Abs(c)
			if err == nil {
				return abs
			}
			return c
		}
	}
	return ""
}

func resolveServerBin() string {
	ext := binExt()
	return findBinary("EDGELINK_SERVER_BIN", []string{
		filepath.Join("..", "..", "bin", "edgelink-server"+ext),
		filepath.Join("bin", "edgelink-server"+ext),
	})
}

func resolveAgentBin() string {
	ext := binExt()
	return findBinary("EDGELINK_AGENT_BIN", []string{
		filepath.Join("..", "..", "bin", "edgelink-agent"+ext),
		filepath.Join("bin", "edgelink-agent"+ext),
	})
}

func requireAgentBin(t *testing.T) string {
	t.Helper()
	bin := resolveAgentBin()
	if bin == "" {
		t.Skipf("E2E agent binary not found (set EDGELINK_AGENT_BIN or build bin/edgelink-agent%s in M4)", binExt())
	}
	return bin
}

func requireSpawnedServerBin(t *testing.T) string {
	t.Helper()
	bin := resolveServerBin()
	if bin == "" {
		t.Skipf("edgelink-server binary not found (required for isolated spawn/restart test; build bin/edgelink-server%s in M4)", binExt())
	}
	return bin
}

func allocFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// targetEnv abstracts either a live EDGELINK_SERVER_URL or an isolated spawned edgelink-server.
type targetEnv struct {
	BaseURL    string
	AdminPath  string
	IsLive     bool
	Server     *spawnedServer
	Client     *apiClient
	AdminUser  string
	AdminPass  string
	TOTPSecret string
}

type serverConfig struct {
	ListenAddr   string
	DBPath       string
	AdminPath    string
	MasterSecret string
}

type spawnedServer struct {
	Bin      string
	Cfg      serverConfig
	cmd      *exec.Cmd
	waitDone chan error
	logs     *syncBuffer
}

var (
	helpCacheMu sync.Mutex
	helpCache   = map[string]string{}
)

func probeHelpText(bin string) string {
	helpCacheMu.Lock()
	defer helpCacheMu.Unlock()
	if v, ok := helpCache[bin]; ok {
		return v
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, "--help").CombinedOutput()
	s := string(out)
	helpCache[bin] = s
	return s
}

func hasHelpFlag(help, flagName string) bool {
	if help == "" || flagName == "" {
		return false
	}
	re := regexp.MustCompile(`(?:^|[\s,])` + regexp.QuoteMeta(flagName) + `(?:$|[\s=,])`)
	return re.MatchString(help)
}

func buildServerArgs(bin string, cfg serverConfig) []string {
	help := probeHelpText(bin)
	var args []string
	appendFlag := func(candidates []string, val string) {
		for _, f := range candidates {
			if hasHelpFlag(help, f) {
				args = append(args, f+"="+val)
				return
			}
		}
	}
	appendFlag([]string{"--listen-addr", "-listen-addr", "--listen", "-listen", "--addr", "-addr"}, cfg.ListenAddr)
	appendFlag([]string{"--db-path", "-db-path", "--db_path", "-db_path", "--db", "-db"}, cfg.DBPath)
	appendFlag([]string{"--admin-path", "-admin-path"}, cfg.AdminPath)
	appendFlag([]string{"--master-secret", "-master-secret"}, cfg.MasterSecret)
	return args
}

func startSpawnedServerWithConfig(t *testing.T, bin string, cfg serverConfig) *spawnedServer {
	t.Helper()
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = allocFreeAddr(t)
	}
	if cfg.AdminPath == "" {
		cfg.AdminPath = "/adm_" + randomHex(6)
	}
	if !strings.HasPrefix(cfg.AdminPath, "/") {
		cfg.AdminPath = "/" + cfg.AdminPath
	}
	if cfg.MasterSecret == "" {
		cfg.MasterSecret = randomHex(16)
	}
	if cfg.DBPath == "" {
		cfg.DBPath = filepath.Join(t.TempDir(), "edgelink.db")
	}

	s := &spawnedServer{
		Bin:  bin,
		Cfg:  cfg,
		logs: &syncBuffer{},
	}
	if err := s.Start(); err != nil {
		t.Fatalf("start edgelink-server: %v", err)
	}
	t.Cleanup(func() {
		s.Stop()
	})
	return s
}

func (s *spawnedServer) BaseURL() string {
	return "http://" + s.Cfg.ListenAddr
}

func (s *spawnedServer) Start() error {
	args := buildServerArgs(s.Bin, s.Cfg)
	cmd := exec.Command(s.Bin, args...)
	cmd.Stdout = s.logs
	cmd.Stderr = s.logs
	env := append(os.Environ(),
		"LISTEN_ADDR="+s.Cfg.ListenAddr,
		"ADDR="+s.Cfg.ListenAddr,
		"EDGELINK_LISTEN_ADDR="+s.Cfg.ListenAddr,
		"DB_PATH="+s.Cfg.DBPath,
		"EDGELINK_DB_PATH="+s.Cfg.DBPath,
		"ADMIN_PATH="+s.Cfg.AdminPath,
		"EDGELINK_ADMIN_PATH="+s.Cfg.AdminPath,
		"MASTER_SECRET="+s.Cfg.MasterSecret,
		"JWT_SECRET="+s.Cfg.MasterSecret,
		"EDGELINK_MASTER_SECRET="+s.Cfg.MasterSecret,
	)
	cmd.Env = env
	prepareCmdProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("exec %s: %w", s.Bin, err)
	}
	s.cmd = cmd

	waitDone := make(chan error, 1)
	s.waitDone = waitDone
	go func() {
		waitDone <- cmd.Wait()
	}()

	hc := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(12 * time.Second)
	healthURL := s.BaseURL() + "/healthz"
	for time.Now().Before(deadline) {
		select {
		case err := <-waitDone:
			s.cmd = nil
			s.waitDone = nil
			return fmt.Errorf("edgelink-server exited prematurely (%v); logs:\n%s", err, s.logs.String())
		default:
		}
		resp, err := hc.Get(healthURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	terminateProcessTree(cmd.Process.Pid)
	_ = cmd.Process.Kill()
	<-waitDone
	s.cmd = nil
	s.waitDone = nil
	return fmt.Errorf("timed out waiting for %s; logs:\n%s", healthURL, s.logs.String())
}

func (s *spawnedServer) Stop() {
	if s == nil || s.cmd == nil || s.cmd.Process == nil {
		return
	}
	terminateProcessTree(s.cmd.Process.Pid)
	_ = s.cmd.Process.Kill()
	if s.waitDone != nil {
		<-s.waitDone
	}
	s.cmd = nil
	s.waitDone = nil
}

// requireServerTarget resolves either EDGELINK_SERVER_URL (live) or spawns an isolated
// edgelink-server instance. Skips ONLY when neither URL nor binary is present.
func requireServerTarget(t *testing.T) *targetEnv {
	t.Helper()
	if liveURL := strings.TrimSpace(os.Getenv("EDGELINK_SERVER_URL")); liveURL != "" {
		adminPath := strings.TrimSpace(os.Getenv("EDGELINK_ADMIN_PATH"))
		if adminPath == "" {
			adminPath = "/admin"
		}
		if !strings.HasPrefix(adminPath, "/") {
			adminPath = "/" + adminPath
		}
		adminPath = strings.TrimRight(adminPath, "/")
		env := &targetEnv{
			BaseURL:    strings.TrimRight(liveURL, "/"),
			AdminPath:  adminPath,
			IsLive:     true,
			AdminUser:  firstNonEmpty(os.Getenv("EDGELINK_ADMIN_USER"), "admin"),
			AdminPass:  firstNonEmpty(os.Getenv("EDGELINK_ADMIN_PASS"), "EdgeLink#Test2026!"),
			TOTPSecret: strings.TrimSpace(os.Getenv("EDGELINK_TOTP_SECRET")),
		}
		env.Client = newAPIClient(env.BaseURL, env.AdminPath)
		return env
	}

	bin := resolveServerBin()
	if bin == "" {
		t.Skipf("E2E server target unavailable: neither EDGELINK_SERVER_URL nor edgelink-server binary found (expected before M4)")
	}
	srv := startSpawnedServerWithConfig(t, bin, serverConfig{})
	env := &targetEnv{
		BaseURL:   srv.BaseURL(),
		AdminPath: srv.Cfg.AdminPath,
		IsLive:    false,
		Server:    srv,
		AdminUser: "admin",
		AdminPass: "EdgeLink#Test2026!",
	}
	env.Client = newAPIClient(env.BaseURL, env.AdminPath)
	return env
}

// requireBootstrappedTarget returns a server target with authenticated Admin API client.
func requireBootstrappedTarget(t *testing.T) *targetEnv {
	t.Helper()
	env := requireServerTarget(t)
	env.BootstrapAndLogin(t)
	return env
}

func (e *targetEnv) BootstrapAndLogin(t *testing.T) {
	t.Helper()
	statusCode, _, statusRaw, err := e.Client.DoRaw(http.MethodGet, e.AdminPath+"/api/auth/status", nil, nil)
	if err != nil {
		t.Fatalf("GET auth/status: %v", err)
	}
	initialized := false
	if statusCode == http.StatusOK {
		var m map[string]any
		if json.Unmarshal(statusRaw, &m) == nil {
			m = unwrapObj(m)
			initialized = boolField(m, "initialized", "is_initialized", "setup_completed")
		}
	}

	if !initialized {
		setupBody := map[string]any{
			"username": e.AdminUser,
			"password": e.AdminPass,
		}
		code, _, raw, err := e.Client.DoRaw(http.MethodPost, e.AdminPath+"/api/auth/setup", setupBody, nil)
		if err != nil {
			t.Fatalf("POST auth/setup: %v", err)
		}
		if code == http.StatusOK || code == http.StatusCreated {
			sec := extractTOTPSecretFromBody(t, raw)
			e.TOTPSecret = sec
		} else if !e.IsLive {
			t.Fatalf("POST auth/setup returned %d: %s", code, string(raw))
		}
	}

	if e.TOTPSecret == "" {
		t.Fatalf("TOTP secret is empty (for live pre-initialized server set EDGELINK_TOTP_SECRET)")
	}
	e.LoginWithAdmin(t)
}

func (e *targetEnv) LoginWithAdmin(t *testing.T) {
	t.Helper()
	fields := []string{"totp_code", "code", "totp"}
	if e.Client.totpField != "" {
		ordered := []string{e.Client.totpField}
		for _, f := range fields {
			if f != e.Client.totpField {
				ordered = append(ordered, f)
			}
		}
		fields = ordered
	}

	tryLogin := func(field string, ts time.Time) (int, []byte) {
		totpCode, err := GenerateTOTP(e.TOTPSecret, ts)
		if err != nil {
			t.Fatalf("generate TOTP: %v", err)
		}
		body := map[string]any{
			"username": e.AdminUser,
			"password": e.AdminPass,
			field:      totpCode,
		}
		code, _, raw, err := e.Client.DoRaw(http.MethodPost, e.AdminPath+"/api/auth/login", body, nil)
		if err != nil {
			t.Fatalf("POST auth/login: %v", err)
		}
		if code == http.StatusOK {
			e.Client.totpField = field
			var m map[string]any
			if json.Unmarshal(raw, &m) == nil {
				m = unwrapObj(m)
				if tok := strField(m, "token", "access_token", "jwt"); tok != "" {
					e.Client.BearerToken = tok
				}
			}
		}
		return code, raw
	}

	now := time.Now()
	var lastCode int
	var lastRaw []byte

	// Fast path using primary field first so single-use TOTP replay advances cleanly
	// without burning brute-force attempts across alternate field names.
	for _, ts := range []time.Time{now, now.Add(30 * time.Second)} {
		code, raw := tryLogin(fields[0], ts)
		lastCode, lastRaw = code, raw
		if code == http.StatusOK {
			return
		}
		if code >= http.StatusInternalServerError {
			t.Fatalf("POST auth/login failed: HTTP %d: %s", lastCode, string(lastRaw))
		}
	}

	// Fallback: alternate field names or waiting for next 30s TOTP step boundary.
	for _, field := range fields[1:] {
		for _, ts := range []time.Time{now, now.Add(30 * time.Second)} {
			code, raw := tryLogin(field, ts)
			lastCode, lastRaw = code, raw
			if code == http.StatusOK {
				return
			}
		}
	}

	t.Fatalf("POST auth/login failed: HTTP %d: %s", lastCode, string(lastRaw))
}

func extractTOTPSecretFromBody(t *testing.T, raw []byte) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse setup response JSON: %v (%s)", err, string(raw))
	}
	m = unwrapObj(m)
	for _, k := range []string{"totp_secret", "secret", "otpauth_url", "totp_uri", "provisioning_uri"} {
		if v := strField(m, k); v != "" {
			sec, err := ParseTOTPSecret(v)
			if err != nil {
				t.Fatalf("invalid TOTP secret in field %s=%q: %v", k, v, err)
			}
			return sec
		}
	}
	t.Fatalf("setup response missing TOTP secret/otpauth_url: %s", string(raw))
	return ""
}

// Agent spawning and sing-box stub management
type agentOptions struct {
	ServerBaseURL string
	MachineToken  string
	StateDir      string
	UseStub       bool
	FailCheck     bool
	FailPattern   string
	StubLogPath   string
	StubPIDFile   string
	ExtraEnv      []string
}

type spawnedAgent struct {
	Bin        string
	StateDir   string
	StubLog    string
	StubPID    string
	SingBoxBin string
	cmd        *exec.Cmd
	waitDone   chan error
	logs       *syncBuffer
}

func ensureSharedStubBinary(t *testing.T) (string, string) {
	t.Helper()
	sharedStubMu.Lock()
	defer sharedStubMu.Unlock()

	if sharedStubBin != "" {
		if st, err := os.Stat(sharedStubBin); err == nil && !st.IsDir() {
			return sharedStubBin, sharedStubDir
		}
	}

	dir, err := os.MkdirTemp("", "edgelink-e2e-stub-*")
	if err != nil {
		t.Fatalf("create shared stub dir: %v", err)
	}
	exeSelf, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	stubName := "sing-box" + binExt()
	dst := filepath.Join(dir, stubName)
	in, err := os.Open(exeSelf)
	if err != nil {
		t.Fatalf("open test executable for sing-box stub: %v", err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatalf("write sing-box stub %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy sing-box stub: %v", err)
	}
	_ = out.Close()
	sharedStubDir = dir
	sharedStubBin = dst
	return sharedStubBin, sharedStubDir
}

func ensureSingBoxOnPath(t *testing.T, forceStub bool) (string, string) {
	t.Helper()
	if !forceStub {
		if explicit := strings.TrimSpace(os.Getenv("EDGELINK_SINGBOX_BIN")); explicit != "" {
			if _, err := os.Stat(explicit); err == nil {
				return explicit, filepath.Dir(explicit)
			}
		}
		if p, err := exec.LookPath("sing-box"); err == nil {
			return p, filepath.Dir(p)
		}
	}
	return ensureSharedStubBinary(t)
}

func startSpawnedAgent(t *testing.T, agentBin string, opt agentOptions) *spawnedAgent {
	t.Helper()
	if opt.StateDir == "" {
		opt.StateDir = t.TempDir()
	}
	forceStub := opt.UseStub || opt.FailCheck || opt.FailPattern != "" || opt.StubPIDFile != ""
	sbBin, sbDir := ensureSingBoxOnPath(t, forceStub)

	logPath := opt.StubLogPath
	if logPath == "" {
		logPath = filepath.Join(opt.StateDir, "singbox_stub.log")
	}
	pidPath := opt.StubPIDFile
	if pidPath == "" {
		pidPath = filepath.Join(opt.StateDir, "singbox_stub.pid")
	}
	stateFile := filepath.Join(opt.StateDir, "state.json")

	wsURL := toWSURL(opt.ServerBaseURL) + "/agent/ws"
	help := probeHelpText(agentBin)
	var args []string
	appendFlag := func(candidates []string, val string) {
		for _, f := range candidates {
			if hasHelpFlag(help, f) {
				args = append(args, f+"="+val)
				return
			}
		}
	}
	appendFlag([]string{"--server-url", "-server-url", "--server", "-server"}, wsURL)
	appendFlag([]string{"--machine-token", "-machine-token", "--token", "-token"}, opt.MachineToken)
	if hasHelpFlag(help, "--state-dir") || hasHelpFlag(help, "-state-dir") {
		appendFlag([]string{"--state-dir", "-state-dir"}, opt.StateDir)
	} else {
		appendFlag([]string{"--state-path", "-state-path", "--state", "-state"}, stateFile)
	}
	appendFlag([]string{"--singbox-bin", "-singbox-bin"}, sbBin)

	logs := &syncBuffer{}
	cmd := exec.Command(agentBin, args...)
	cmd.Stdout = logs
	cmd.Stderr = logs

	pathVal := os.Getenv("PATH")
	if sbDir != "" {
		pathVal = sbDir + string(os.PathListSeparator) + pathVal
	}
	env := make([]string, 0, len(os.Environ())+16)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(kv), "PATH=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"PATH="+pathVal,
		"SERVER_URL="+wsURL,
		"EDGELINK_SERVER="+wsURL,
		"MACHINE_TOKEN="+opt.MachineToken,
		"TOKEN="+opt.MachineToken,
		"STATE_PATH="+stateFile,
		"STATE_DIR="+opt.StateDir,
		"SINGBOX_BIN="+sbBin,
		"TRAFFIC_INTERVAL=500ms",
		"HEARTBEAT_INTERVAL=500ms",
		"EDGELINK_STUB_SINGBOX_LOG="+logPath,
		"EDGELINK_STUB_PID_FILE="+pidPath,
	)
	if opt.FailCheck {
		env = append(env, "EDGELINK_STUB_FAIL_CHECK=1")
	}
	if opt.FailPattern != "" {
		env = append(env, "EDGELINK_STUB_FAIL_PATTERN="+opt.FailPattern)
	}
	env = append(env, opt.ExtraEnv...)
	cmd.Env = env
	prepareCmdProcessGroup(cmd)

	if err := cmd.Start(); err != nil {
		t.Fatalf("start edgelink-agent: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	ag := &spawnedAgent{
		Bin:        agentBin,
		StateDir:   opt.StateDir,
		StubLog:    logPath,
		StubPID:    pidPath,
		SingBoxBin: sbBin,
		cmd:        cmd,
		waitDone:   waitDone,
		logs:       logs,
	}
	t.Cleanup(func() {
		ag.Stop()
	})
	return ag
}

func (a *spawnedAgent) Stop() {
	if a == nil || a.cmd == nil || a.cmd.Process == nil {
		return
	}
	terminateProcessTree(a.cmd.Process.Pid)
	_ = a.cmd.Process.Kill()
	if a.waitDone != nil {
		<-a.waitDone
	}
	if pidStr := a.ReadStubPID(); pidStr != "" {
		if childPID, err := strconv.Atoi(pidStr); err == nil && childPID > 0 {
			terminateProcessTree(childPID)
		}
	}
	a.cmd = nil
	a.waitDone = nil
}

func (a *spawnedAgent) StateJSONPath() string {
	return filepath.Join(a.StateDir, "state.json")
}

func (a *spawnedAgent) ReadStubPID() string {
	b, err := os.ReadFile(a.StubPID)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (a *spawnedAgent) ReadStubLog() string {
	b, err := os.ReadFile(a.StubLog)
	if err != nil {
		return ""
	}
	return string(b)
}

func toWSURL(httpURL string) string {
	u := strings.TrimRight(httpURL, "/")
	if strings.HasPrefix(u, "https://") {
		return "wss://" + strings.TrimPrefix(u, "https://")
	}
	if strings.HasPrefix(u, "http://") {
		return "ws://" + strings.TrimPrefix(u, "http://")
	}
	return u
}

// HTTP API Client
type apiClient struct {
	BaseURL     string
	AdminPath   string
	HTTP        *http.Client
	BearerToken string
	groupsRoute string
	totpField   string
}

func (c *apiClient) LoginTOTPField() string {
	if c != nil && c.totpField != "" {
		return c.totpField
	}
	return "totp_code"
}

func newAPIClient(baseURL, adminPath string) *apiClient {
	jar, _ := cookiejar.New(nil)
	return &apiClient{
		BaseURL:   strings.TrimRight(baseURL, "/"),
		AdminPath: strings.TrimRight(adminPath, "/"),
		HTTP: &http.Client{
			Timeout: 10 * time.Second,
			Jar:     jar,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *apiClient) DoRaw(method, path string, body any, headers http.Header) (int, http.Header, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		switch v := body.(type) {
		case []byte:
			bodyReader = bytes.NewReader(v)
		case string:
			bodyReader = strings.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				return 0, nil, nil, err
			}
			bodyReader = bytes.NewReader(b)
		}
	}

	target := c.BaseURL + path
	req, err := http.NewRequest(method, target, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.BearerToken)
	}
	for k, vals := range headers {
		req.Header.Del(k)
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, raw, err
}

func (c *apiClient) api(sub string) string {
	return c.AdminPath + "/api" + sub
}

func (c *apiClient) resolveGroupsRoute(t *testing.T) string {
	t.Helper()
	if c.groupsRoute != "" {
		return c.groupsRoute
	}
	code, _, _, err := c.DoRaw(http.MethodGet, c.api("/groups"), nil, nil)
	if err == nil && code != http.StatusNotFound {
		c.groupsRoute = "/groups"
		return c.groupsRoute
	}
	c.groupsRoute = "/user-groups"
	return c.groupsRoute
}

func (c *apiClient) CreateMachine(t *testing.T, payload map[string]any) (map[string]any, string) {
	t.Helper()
	code, _, raw, err := c.DoRaw(http.MethodPost, c.api("/machines"), payload, nil)
	if err != nil {
		t.Fatalf("POST /machines: %v", err)
	}
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("POST /machines returned %d: %s", code, string(raw))
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse POST /machines JSON: %v (%s)", err, string(raw))
	}
	m = unwrapObj(m)
	machineObj := m
	if nested, ok := m["machine"].(map[string]any); ok {
		machineObj = nested
	}
	id := strField(machineObj, "id")
	if id == "" {
		id = strField(m, "id")
	}
	tok := strField(m, "token", "machine_token", "plaintext_token")
	if tok == "" {
		tok = strField(machineObj, "token", "machine_token", "plaintext_token")
	}
	if id == "" {
		t.Fatalf("POST /machines missing id: %s", string(raw))
	}
	if tok == "" {
		t.Fatalf("POST /machines missing plaintext machine token: %s", string(raw))
	}
	t.Cleanup(func() {
		_, _, _, _ = c.DoRaw(http.MethodDelete, c.api("/machines/"+url.PathEscape(id)), nil, nil)
	})
	return machineObj, tok
}

func (c *apiClient) GetMachine(t *testing.T, id string) (int, map[string]any, []byte) {
	t.Helper()
	code, _, raw, err := c.DoRaw(http.MethodGet, c.api("/machines/"+url.PathEscape(id)), nil, nil)
	if err != nil {
		t.Fatalf("GET /machines/%s: %v", id, err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return code, unwrapObj(m), raw
}

func (c *apiClient) UpdateMachine(t *testing.T, id string, payload map[string]any) map[string]any {
	t.Helper()
	code, _, raw, err := c.DoRaw(http.MethodPut, c.api("/machines/"+url.PathEscape(id)), payload, nil)
	if err == nil && code == http.StatusMethodNotAllowed {
		code, _, raw, err = c.DoRaw(http.MethodPatch, c.api("/machines/"+url.PathEscape(id)), payload, nil)
	}
	if err != nil {
		t.Fatalf("PUT /machines/%s: %v", id, err)
	}
	if code != http.StatusOK {
		t.Fatalf("PUT /machines/%s returned %d: %s", id, code, string(raw))
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return unwrapObj(m)
}

func (c *apiClient) DeleteMachine(t *testing.T, id string) int {
	t.Helper()
	code, _, _, err := c.DoRaw(http.MethodDelete, c.api("/machines/"+url.PathEscape(id)), nil, nil)
	if err != nil {
		t.Fatalf("DELETE /machines/%s: %v", id, err)
	}
	return code
}

func (c *apiClient) GenerateRealityKeypair(t *testing.T) (priv, pub, shortID string) {
	t.Helper()
	endpoints := []string{"/inbounds/reality-keypair", "/reality-keypair"}
	for _, ep := range endpoints {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			code, _, raw, err := c.DoRaw(method, c.api(ep), nil, nil)
			if err != nil {
				continue
			}
			if code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
				continue
			}
			if code != http.StatusOK {
				t.Fatalf("%s %s returned %d: %s", method, ep, code, string(raw))
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatalf("parse reality-keypair JSON: %v", err)
			}
			m = unwrapObj(m)
			priv = strField(m, "private_key", "privateKey")
			pub = strField(m, "public_key", "publicKey")
			shortID = strField(m, "short_id", "shortId")
			if shortID == "" {
				if arr, ok := m["short_ids"].([]any); ok && len(arr) > 0 {
					shortID = anyToString(arr[0])
				}
			}
			if priv == "" || pub == "" {
				t.Fatalf("reality-keypair missing keys: %s", string(raw))
			}
			return priv, pub, shortID
		}
	}
	t.Fatalf("could not locate working reality-keypair endpoint")
	return "", "", ""
}

func (c *apiClient) CreateInbound(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	code, _, raw, err := c.DoRaw(http.MethodPost, c.api("/inbounds"), payload, nil)
	if err != nil {
		t.Fatalf("POST /inbounds: %v", err)
	}
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("POST /inbounds returned %d: %s", code, string(raw))
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse POST /inbounds JSON: %v", err)
	}
	m = unwrapObj(m)
	id := strField(m, "id")
	if id == "" {
		t.Fatalf("POST /inbounds missing id: %s", string(raw))
	}
	t.Cleanup(func() {
		_, _, _, _ = c.DoRaw(http.MethodDelete, c.api("/inbounds/"+url.PathEscape(id)), nil, nil)
	})
	return m
}

func (c *apiClient) CreateNode(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	code, _, raw, err := c.DoRaw(http.MethodPost, c.api("/nodes"), payload, nil)
	if err != nil {
		t.Fatalf("POST /nodes: %v", err)
	}
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("POST /nodes returned %d: %s", code, string(raw))
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse POST /nodes JSON: %v", err)
	}
	m = unwrapObj(m)
	id := strField(m, "id")
	if id == "" {
		t.Fatalf("POST /nodes missing id: %s", string(raw))
	}
	t.Cleanup(func() {
		_, _, _, _ = c.DoRaw(http.MethodDelete, c.api("/nodes/"+url.PathEscape(id)), nil, nil)
	})
	return m
}

func (c *apiClient) CreateGroup(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	route := c.resolveGroupsRoute(t)
	code, _, raw, err := c.DoRaw(http.MethodPost, c.api(route), payload, nil)
	if err != nil {
		t.Fatalf("POST %s: %v", route, err)
	}
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("POST %s returned %d: %s", route, code, string(raw))
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse POST %s JSON: %v", route, err)
	}
	m = unwrapObj(m)
	id := strField(m, "id")
	if id == "" {
		t.Fatalf("POST %s missing id: %s", route, string(raw))
	}
	t.Cleanup(func() {
		_, _, _, _ = c.DoRaw(http.MethodDelete, c.api(route+"/"+url.PathEscape(id)), nil, nil)
	})
	return m
}

func (c *apiClient) BindGroupNodes(t *testing.T, groupID string, nodeIDs []string) {
	t.Helper()
	route := c.resolveGroupsRoute(t)
	ep := c.api(route + "/" + url.PathEscape(groupID) + "/nodes")
	body := map[string]any{"node_ids": nodeIDs}
	code, _, raw, err := c.DoRaw(http.MethodPut, ep, body, nil)
	if err == nil && code == http.StatusMethodNotAllowed {
		code, _, raw, err = c.DoRaw(http.MethodPost, ep, body, nil)
	}
	if err != nil {
		t.Fatalf("PUT %s: %v", ep, err)
	}
	if code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("PUT %s returned %d: %s", ep, code, string(raw))
	}
}

func (c *apiClient) CreateUser(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	code, _, raw, err := c.DoRaw(http.MethodPost, c.api("/users"), payload, nil)
	if err != nil {
		t.Fatalf("POST /users: %v", err)
	}
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("POST /users returned %d: %s", code, string(raw))
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse POST /users JSON: %v", err)
	}
	m = unwrapObj(m)
	id := strField(m, "id")
	if id == "" {
		t.Fatalf("POST /users missing id: %s", string(raw))
	}
	t.Cleanup(func() {
		_, _, _, _ = c.DoRaw(http.MethodDelete, c.api("/users/"+url.PathEscape(id)), nil, nil)
	})
	return m
}

func (c *apiClient) GetUser(t *testing.T, id string) (int, map[string]any, []byte) {
	t.Helper()
	code, _, raw, err := c.DoRaw(http.MethodGet, c.api("/users/"+url.PathEscape(id)), nil, nil)
	if err != nil {
		t.Fatalf("GET /users/%s: %v", id, err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return code, unwrapObj(m), raw
}

func (c *apiClient) UpdateUser(t *testing.T, id string, payload map[string]any) map[string]any {
	t.Helper()
	code, _, raw, err := c.DoRaw(http.MethodPut, c.api("/users/"+url.PathEscape(id)), payload, nil)
	if err == nil && code == http.StatusMethodNotAllowed {
		code, _, raw, err = c.DoRaw(http.MethodPatch, c.api("/users/"+url.PathEscape(id)), payload, nil)
	}
	if err != nil {
		t.Fatalf("PUT /users/%s: %v", id, err)
	}
	if code != http.StatusOK {
		t.Fatalf("PUT /users/%s returned %d: %s", id, code, string(raw))
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return unwrapObj(m)
}

func (c *apiClient) FetchSub(t *testing.T, subToken, query, userAgent string) (int, http.Header, []byte) {
	t.Helper()
	path := "/sub/" + url.PathEscape(subToken)
	if query != "" {
		if !strings.HasPrefix(query, "?") {
			path += "?"
		}
		path += query
	}
	var hdr http.Header
	if userAgent != "" {
		hdr = http.Header{"User-Agent": []string{userAgent}}
	}
	// Do NOT send Bearer admin token on public subscription requests.
	req, err := http.NewRequest(http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		t.Fatalf("new sub request: %v", err)
	}
	for k, vals := range hdr {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	hc := &http.Client{Timeout: 10 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read sub response: %v", err)
	}
	return resp.StatusCode, resp.Header, raw
}

func authenticateAgentWS(t *testing.T, serverBaseURL, machineToken string, appliedVersion int64) (*WSConn, *WSEnvelope, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hdr := http.Header{
		"Authorization":   []string{"Bearer " + machineToken},
		"X-Machine-Token": []string{machineToken},
	}
	wsURL := toWSURL(serverBaseURL) + "/agent/ws"
	ws, err := DialWS(ctx, wsURL, hdr)
	if err != nil {
		return nil, nil, err
	}
	hello := map[string]any{
		"machine_token":   machineToken,
		"agent_version":   "1.0.0-e2e",
		"hostname":        "e2e-agent-host",
		"os":              runtime.GOOS,
		"arch":            runtime.GOARCH,
		"nginx_version":   "1.26.0",
		"singbox_version": "1.11.0",
		"applied_version": appliedVersion,
	}
	if err := ws.SendEnvelope("auth.hello", "", hello); err != nil {
		_ = ws.Close()
		return nil, nil, err
	}
	welcome, err := ws.ReadUntilType("auth.welcome", 8*time.Second)
	if err != nil {
		_ = ws.Close()
		return nil, nil, err
	}
	return ws, welcome, nil
}

// ExtractSingBoxFromDesiredState parses sync.desired_state payload into desired_version, config_json, sha256.
func extractSingBoxFromDesiredState(t *testing.T, env *WSEnvelope) (desiredVersion int64, configJSON []byte, shaHex string) {
	t.Helper()
	if env == nil || env.Type != "sync.desired_state" {
		t.Fatalf("expected sync.desired_state envelope, got %+v", env)
	}
	var p map[string]any
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		t.Fatalf("unmarshal sync.desired_state payload: %v", err)
	}
	desiredVersion = int64Field(p, "desired_version", "version")
	sb, ok := p["singbox"].(map[string]any)
	if !ok {
		t.Fatalf("sync.desired_state payload missing 'singbox' object: %s", string(env.Payload))
	}
	shaHex = strField(sb, "sha256")
	switch v := sb["config_json"].(type) {
	case string:
		configJSON = []byte(v)
	case map[string]any:
		configJSON, _ = json.Marshal(v)
	default:
		if rawCfg, ok := sb["config"]; ok {
			switch c := rawCfg.(type) {
			case string:
				configJSON = []byte(c)
			default:
				configJSON, _ = json.Marshal(c)
			}
		}
	}
	if len(configJSON) == 0 {
		t.Fatalf("sync.desired_state.singbox missing config_json: %s", string(env.Payload))
	}
	return desiredVersion, configJSON, shaHex
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() (bool, error)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		ok, err := cond()
		if ok {
			return
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("timed out waiting for %s: %v", desc, lastErr)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func unwrapObj(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	if d, ok := m["data"].(map[string]any); ok {
		return d
	}
	return m
}

func extractList(raw []byte) ([]map[string]any, error) {
	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	for _, k := range []string{"items", "data", "machines", "inbounds", "nodes", "groups", "user_groups", "users"} {
		if rawList, ok := obj[k].([]any); ok {
			out := make([]map[string]any, 0, len(rawList))
			for _, it := range rawList {
				if mp, ok := it.(map[string]any); ok {
					out = append(out, mp)
				}
			}
			return out, nil
		}
	}
	return nil, errors.New("JSON response is neither array nor wrapped list")
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func int64Field(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch x := v.(type) {
			case float64:
				return int64(x)
			case int64:
				return x
			case int:
				return int64(x)
			case json.Number:
				n, _ := x.Int64()
				return n
			}
		}
	}
	return 0
}

func float64Field(m map[string]any, keys ...string) float64 {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch x := v.(type) {
			case float64:
				return x
			case int:
				return float64(x)
			case int64:
				return float64(x)
			}
		}
	}
	return 0
}

func boolField(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if b, ok := v.(bool); ok {
				return b
			}
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func isCloseOrEOF(err error) bool {
	if err == nil {
		return false
	}
	var ce *WSCloseError
	return errors.As(err, &ce) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func assertWSAuthRejected(t *testing.T, err error, contextDesc string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected WS auth rejection error, got nil", contextDesc)
	}
	var he *WSHandshakeError
	if errors.As(err, &he) {
		if he.StatusCode == http.StatusUnauthorized || he.StatusCode == http.StatusForbidden {
			return
		}
		t.Fatalf("%s: expected 401/403 WS handshake rejection, got HTTP %d (%v)", contextDesc, he.StatusCode, err)
	}
	if isCloseOrEOF(err) {
		return
	}
	t.Fatalf("%s: expected 401/403 WS handshake or close/EOF rejection, got %T: %v", contextDesc, err, err)
}
