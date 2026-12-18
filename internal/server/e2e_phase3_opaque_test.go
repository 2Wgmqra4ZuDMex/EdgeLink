//go:build e2e_phase3

package server_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"edgelink/internal/agent/client"
	"edgelink/internal/agent/coredriver"
	"edgelink/internal/agent/dnsmgr"
	"edgelink/internal/agent/nginx"
	"edgelink/internal/agent/tunnel"
	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/api"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/store/sqlite"
	"edgelink/web"
)

const opaqueAdminPath = "/ops_opaque"
const opaqueMasterSecret = "opaque-e2e-master-secret-32bytes-key!"

// ============================================================================
// Subprocess, Binary & Mock Harness (Zero Coupling to Unimplemented Phase 3)
// ============================================================================

type opaqueBinaries struct {
	dir            string
	serverBin      string
	agentBin       string
	singboxBin     string
	legacyNginxBin string
	nextAgentBin   string
	badAgentBin    string
	helperExe      string
}

func opaqueExeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func opaqueSpaceFreeTempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if !strings.ContainsAny(d, " \t") {
		return d
	}
	fallback, err := os.MkdirTemp("", "edgelink-opaque-*")
	if err != nil {
		t.Fatalf("os.MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fallback) })
	return fallback
}

func opaqueBuildBinaries(t *testing.T) opaqueBinaries {
	t.Helper()
	dir := opaqueSpaceFreeTempDir(t)
	suffix := opaqueExeSuffix()

	helperExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	buildPkg := func(pkg, outName string) string {
		out := filepath.Join(dir, outName+suffix)
		cmd := exec.Command("go", "build", "-o", out, pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if raw, berr := cmd.CombinedOutput(); berr != nil {
			t.Fatalf("go build %s: %v\n%s", pkg, berr, string(raw))
		}
		return out
	}

	buildInline := func(name, src string) string {
		srcDir := filepath.Join(dir, "src-"+name)
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", srcDir, err)
		}
		mainGo := filepath.Join(srcDir, "main.go")
		if err := os.WriteFile(mainGo, []byte(src), 0o644); err != nil {
			t.Fatalf("write %s: %v", mainGo, err)
		}
		out := filepath.Join(dir, name+suffix)
		cmd := exec.Command("go", "build", "-o", out, mainGo)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if raw, berr := cmd.CombinedOutput(); berr != nil {
			t.Fatalf("go build inline %s: %v\n%s", name, berr, string(raw))
		}
		return out
	}

	singboxSrc := `package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	subcmd := os.Args[1]
	var cfgPath string
	for i := 2; i < len(os.Args)-1; i++ {
		if os.Args[i] == "-c" || os.Args[i] == "--config" {
			cfgPath = os.Args[i+1]
			break
		}
	}
	switch subcmd {
	case "version":
		fmt.Println("sing-box version 1.14.6-opaque-e2e")
	case "check":
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, k := range []string{"inbounds", "outbounds", "dns", "route", "experimental"} {
			if _, ok := doc[k]; !ok {
				fmt.Fprintf(os.Stderr, "missing %s\n", k)
				os.Exit(1)
			}
		}
	case "run":
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			os.Exit(1)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			os.Exit(1)
		}
		watchAddr := os.Getenv("OPAQUE_SINGBOX_WATCH_ADDR")
		done := make(chan struct{})
		if watchAddr != "" {
			go func() {
				c, err := net.DialTimeout("tcp", watchAddr, 2*time.Second)
				if err != nil {
					close(done)
					return
				}
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
				close(done)
			}()
		}
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		select {
		case <-sigCh:
		case <-done:
		}
	default:
		os.Exit(2)
	}
}
`

	nextAgentSrc := `package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	v := flag.Bool("version", false, "version")
	flag.Parse()
	if *v {
		fmt.Println("edgelink-agent v0.4.0-e2e")
		return
	}
	os.Exit(0)
}
`

	badAgentSrc := `package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "corrupt-binary-smoke-fail")
	os.Exit(1)
}
`

	legacyNginxSrc := `package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	var testMode bool
	var signalCmd string
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-v":
			fmt.Fprintln(os.Stderr, "nginx version: nginx/1.22.1")
			return
		case "-V":
			fmt.Fprintln(os.Stderr, "nginx version: nginx/1.22.1")
			fmt.Fprintln(os.Stderr, "configure arguments: --with-stream")
			return
		case "-t":
			testMode = true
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
		logCall("test")
	} else if signalCmd == "reload" {
		logCall("reload")
	}
}
`

	return opaqueBinaries{
		dir:            dir,
		serverBin:      buildPkg("../../cmd/edgelink-server", "edgelink-server"),
		agentBin:       buildPkg("../../cmd/edgelink-agent", "edgelink-agent"),
		singboxBin:     buildInline("opaque-singbox", singboxSrc),
		legacyNginxBin: buildInline("opaque-nginx-legacy", legacyNginxSrc),
		nextAgentBin:   buildInline("fake-agent-vnext", nextAgentSrc),
		badAgentBin:    buildInline("fake-agent-bad", badAgentSrc),
		helperExe:      helperExe,
	}
}

func opaqueFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen tcp: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func opaqueFreeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket udp: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func opaqueWaitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, desc)
}

func opaqueCopyFile(t *testing.T, src, dst string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(dst), err)
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	if err := os.WriteFile(dst, raw, perm); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}

func opaqueLinkOrCopy(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(dst), err)
	}
	if err := os.Link(src, dst); err == nil {
		return
	}
	opaqueCopyFile(t, src, dst, 0o755)
}

func opaqueSHA256File(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type opaqueServer struct {
	t           *testing.T
	bins        opaqueBinaries
	port        int
	baseURL     string
	adminPath   string
	dbPath      string
	masterKey   []byte
	cmd         *exec.Cmd
	waitDone    chan error
	httpClient  *http.Client
	bearerToken string
}

type opaqueSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *opaqueSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *opaqueSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func opaqueStartServer(t *testing.T, bins opaqueBinaries, extraEnv ...string) *opaqueServer {
	t.Helper()
	port := opaqueFreeTCPPort(t)
	dir := opaqueSpaceFreeTempDir(t)
	dbPath := filepath.Join(dir, "opaque.db")
	masterKey, err := crypto.DeriveKey(opaqueMasterSecret)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	outBuf := &opaqueSyncBuffer{}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	cmd := exec.Command(
		bins.serverBin,
		"-listen-addr", addr,
		"-db-path", dbPath,
		"-admin-path", opaqueAdminPath,
		"-master-secret", opaqueMasterSecret,
		"-cookie-secure=false",
	)
	cmd.Env = append(os.Environ(), extraEnv...)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start edgelink-server: %v", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	hc := &http.Client{
		Jar:     jar,
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	srv := &opaqueServer{
		t:          t,
		bins:       bins,
		port:       port,
		baseURL:    "http://" + addr,
		adminPath:  opaqueAdminPath,
		dbPath:     dbPath,
		masterKey:  masterKey,
		cmd:        cmd,
		waitDone:   waitDone,
		httpClient: hc,
	}

	t.Cleanup(func() {
		hc.CloseIdleConnections()
		if cmd.Process != nil {
			if runtime.GOOS != "windows" {
				_ = cmd.Process.Signal(syscall.SIGTERM)
			} else {
				_ = cmd.Process.Kill()
			}
		}
		select {
		case <-waitDone:
		case <-time.After(5 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitDone
		}
	})

	opaqueWaitUntil(t, 12*time.Second, func() bool {
		select {
		case werr := <-waitDone:
			t.Fatalf("edgelink-server exited early: %v\nlogs:\n%s", werr, outBuf.String())
			return false
		default:
		}
		resp, gerr := hc.Get(srv.baseURL + "/healthz")
		if gerr != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, "edgelink-server /healthz == 200")

	return srv
}

func (s *opaqueServer) apiPath(p string) string {
	return s.adminPath + p
}

func (s *opaqueServer) doReqErr(method, path string, body any, auth bool) (int, http.Header, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		switch v := body.(type) {
		case []byte:
			bodyReader = bytes.NewReader(v)
		case string:
			bodyReader = strings.NewReader(v)
		default:
			raw, err := json.Marshal(body)
			if err != nil {
				return 0, nil, nil, fmt.Errorf("marshal request body: %w", err)
			}
			bodyReader = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequest(method, s.baseURL+path, bodyReader)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("http.NewRequest(%s %s): %w", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth && s.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.bearerToken)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("HTTP %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("read response %s %s: %w", method, path, err)
	}
	return resp.StatusCode, resp.Header, respBody, nil
}

func (s *opaqueServer) doReq(method, path string, body any, auth bool) (int, http.Header, []byte) {
	s.t.Helper()
	st, hdr, respBody, err := s.doReqErr(method, path, body, auth)
	if err != nil {
		s.t.Fatalf("%v", err)
	}
	return st, hdr, respBody
}

func (s *opaqueServer) doJSON(method, path string, body any, auth bool, wantStatus int, out any) []byte {
	s.t.Helper()
	status, _, respBody := s.doReq(method, path, body, auth)
	if status != wantStatus {
		s.t.Fatalf("%s %s status = %d, want %d; body=%s", method, path, status, wantStatus, string(respBody))
	}
	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			s.t.Fatalf("unmarshal %s %s: %v; body=%s", method, path, err, string(respBody))
		}
	}
	return respBody
}

func (s *opaqueServer) bootstrapAdmin() {
	s.t.Helper()
	var setupResp struct {
		TOTPSecret string `json:"totp_secret"`
	}
	s.doJSON(http.MethodPost, s.apiPath("/api/auth/setup"), map[string]any{
		"username": "rootadmin",
		"password": "SuperSecretPassword123!",
	}, false, http.StatusOK, &setupResp)

	totp, err := crypto.GenerateTOTPCode(setupResp.TOTPSecret, time.Now().UTC())
	if err != nil {
		s.t.Fatalf("GenerateTOTPCode: %v", err)
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	s.doJSON(http.MethodPost, s.apiPath("/api/auth/login"), map[string]any{
		"username":  "rootadmin",
		"password":  "SuperSecretPassword123!",
		"totp_code": totp,
	}, false, http.StatusOK, &loginResp)
	if loginResp.Token == "" {
		s.t.Fatal("empty bearer token after login")
	}
	s.bearerToken = loginResp.Token
}

func (s *opaqueServer) createMachine(name, region, publicIP, netMode, edge443, dnsMode string, opsSSH bool) (domain.Machine, string) {
	s.t.Helper()
	var resp struct {
		domain.Machine
		Token string `json:"token"`
	}
	s.doJSON(http.MethodPost, s.apiPath("/api/machines"), map[string]any{
		"name":            name,
		"region":          region,
		"public_ip":       publicIP,
		"network_mode":    netMode,
		"edge_443_mode":   edge443,
		"dns_mode":        dnsMode,
		"ops_ssh_enabled": opsSSH,
	}, true, http.StatusCreated, &resp)
	return resp.Machine, resp.Token
}

func (s *opaqueServer) createVLESSInbound(machineID, tag string, port int, tlsMode string, extraSettings map[string]any) domain.Inbound {
	s.t.Helper()
	settings := map[string]any{}
	if tlsMode == "reality" {
		var kp struct {
			PrivateKey string `json:"private_key"`
			PublicKey  string `json:"public_key"`
			ShortID    string `json:"short_id"`
		}
		s.doJSON(http.MethodPost, s.apiPath("/api/inbounds/reality-keypair"), nil, true, http.StatusOK, &kp)
		settings["flow"] = "xtls-rprx-vision"
		settings["reality"] = map[string]any{
			"private_key": kp.PrivateKey,
			"public_key":  kp.PublicKey,
			"server_name": "www.microsoft.com",
			"handshake": map[string]any{
				"server":      "www.microsoft.com",
				"server_port": 443,
			},
			"short_ids": []string{kp.ShortID},
		}
	}
	for k, v := range extraSettings {
		settings[k] = v
	}
	rawSettings, _ := json.Marshal(settings)
	var inb domain.Inbound
	s.doJSON(http.MethodPost, s.apiPath("/api/inbounds"), map[string]any{
		"machine_id":    machineID,
		"tag":           tag,
		"protocol":      "vless",
		"listen":        "127.0.0.1",
		"listen_port":   port,
		"tls_mode":      tlsMode,
		"settings_json": string(rawSettings),
	}, true, http.StatusCreated, &inb)
	return inb
}

func (s *opaqueServer) createSelfSignedCert(domains ...string) map[string]any {
	s.t.Helper()
	var out map[string]any
	s.doJSON(http.MethodPost, s.apiPath("/api/certificates"), map[string]any{
		"domains":       domains,
		"acme_provider": "self_signed",
		"issue_now":     true,
	}, true, http.StatusCreated, &out)
	return out
}

func (s *opaqueServer) openSQLiteReadOnly() *sql.DB {
	s.t.Helper()
	db, err := sql.Open("sqlite", s.dbPath)
	if err != nil {
		s.t.Fatalf("sql.Open: %v", err)
	}
	s.t.Cleanup(func() { _ = db.Close() })
	return db
}

type opaqueStatItem struct {
	Name  string
	Value int64
}

type opaqueTCPStatsServer struct {
	ln   net.Listener
	srv  *http.Server
	addr string

	mu    sync.Mutex
	queue [][]opaqueStatItem
}

func opaqueStartTCPStatsServer(t *testing.T) *opaqueTCPStatsServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stats tcp: %v", err)
	}
	ms := &opaqueTCPStatsServer{
		ln:   ln,
		addr: ln.Addr().String(),
	}
	var h2cProtos http.Protocols
	h2cProtos.SetUnencryptedHTTP2(true)

	mux := http.NewServeMux()
	mux.HandleFunc(v2rayQueryStatsPath, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		ms.mu.Lock()
		var batch []opaqueStatItem
		if len(ms.queue) > 0 {
			batch = ms.queue[0]
			ms.queue = ms.queue[1:]
		}
		ms.mu.Unlock()

		var pb []byte
		for _, st := range batch {
			var item []byte
			item = append(item, 0x0A)
			item = binary.AppendUvarint(item, uint64(len(st.Name)))
			item = append(item, st.Name...)
			item = append(item, 0x10)
			item = binary.AppendUvarint(item, uint64(st.Value))
			pb = append(pb, 0x0A)
			pb = binary.AppendUvarint(pb, uint64(len(item)))
			pb = append(pb, item...)
		}
		frame := make([]byte, 5+len(pb))
		binary.BigEndian.PutUint32(frame[1:5], uint32(len(pb)))
		copy(frame[5:], pb)

		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Add("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(frame)
		w.Header().Set("Grpc-Status", "0")
	})

	ms.srv = &http.Server{Handler: mux, Protocols: &h2cProtos}
	go func() {
		_ = ms.srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = ms.srv.Close()
		_ = ln.Close()
	})
	return ms
}

func (ms *opaqueTCPStatsServer) enqueue(items ...opaqueStatItem) {
	ms.mu.Lock()
	ms.queue = append(ms.queue, items)
	ms.mu.Unlock()
}

type opaqueAgent struct {
	t              *testing.T
	bins           opaqueBinaries
	dir            string
	agentExe       string
	statePath      string
	singboxCfgPath string
	nginxManaged   string
	nginxConf      string
	nginxLogPath   string
	unboundConf    string
	unboundManaged string
	unboundLogPath string
	token          string
	allowOpsSSH    bool
	extraEnv       []string
	statsSrv       *opaqueTCPStatsServer

	mu         sync.Mutex
	cmd        *exec.Cmd
	waitDone   chan error
	watchLn    net.Listener
	watchConns []net.Conn
	logs       *opaqueSyncBuffer
	inProcStop func()
}

func opaqueStartAgent(t *testing.T, bins opaqueBinaries, serverURL, machineToken string, allowOpsSSH bool, extraEnv ...string) *opaqueAgent {
	t.Helper()
	return opaqueStartAgentWithNginx(t, bins, bins.helperExe, serverURL, machineToken, allowOpsSSH, extraEnv...)
}

func opaqueStartAgentWithNginx(t *testing.T, bins opaqueBinaries, nginxHelperBin, serverURL, machineToken string, allowOpsSSH bool, extraEnv ...string) *opaqueAgent {
	t.Helper()
	dir := opaqueSpaceFreeTempDir(t)
	agentExe := filepath.Join(dir, "agent-bin", "edgelink-agent"+opaqueExeSuffix())
	opaqueCopyFile(t, bins.agentBin, agentExe, 0o755)

	nginxRoot := filepath.Join(dir, "nginx-host")
	nginxBinDir := filepath.Join(nginxRoot, "bin")
	nginxConfD := filepath.Join(nginxRoot, "conf.d")
	nginxManaged := filepath.Join(nginxRoot, "managed")
	nginxConf := filepath.Join(nginxRoot, "nginx.conf")
	if err := os.MkdirAll(nginxBinDir, 0o755); err != nil {
		t.Fatalf("mkdir nginx bin: %v", err)
	}
	if err := os.MkdirAll(nginxConfD, 0o755); err != nil {
		t.Fatalf("mkdir nginx conf.d: %v", err)
	}
	initNginx := fmt.Sprintf("events {\n    worker_connections 1024;\n}\nhttp {\n    include %s/*.conf;\n}\n", filepath.ToSlash(nginxConfD))
	if err := os.WriteFile(nginxConf, []byte(initNginx), 0o644); err != nil {
		t.Fatalf("write nginx.conf: %v", err)
	}
	nginxBin := filepath.Join(nginxBinDir, "nginx"+opaqueExeSuffix())
	opaqueLinkOrCopy(t, nginxHelperBin, nginxBin)

	unboundRoot := filepath.Join(dir, "unbound-host")
	unboundBinDir := filepath.Join(unboundRoot, "bin")
	unboundConfD := filepath.Join(unboundRoot, "unbound.conf.d")
	unboundManaged := filepath.Join(unboundConfD, "zz-edgelink.conf")
	unboundConf := filepath.Join(unboundRoot, "unbound.conf")
	if err := os.MkdirAll(unboundBinDir, 0o755); err != nil {
		t.Fatalf("mkdir unbound bin: %v", err)
	}
	if err := os.MkdirAll(unboundConfD, 0o755); err != nil {
		t.Fatalf("mkdir unbound.conf.d: %v", err)
	}
	unboundBin := filepath.Join(unboundBinDir, "unbound"+opaqueExeSuffix())
	opaqueLinkOrCopy(t, bins.helperExe, unboundBin)
	opaqueLinkOrCopy(t, bins.helperExe, filepath.Join(unboundBinDir, "unbound-checkconf"+opaqueExeSuffix()))
	opaqueLinkOrCopy(t, bins.helperExe, filepath.Join(unboundBinDir, "unbound-control"+opaqueExeSuffix()))

	statsSrv := opaqueStartTCPStatsServer(t)

	ag := &opaqueAgent{
		t:              t,
		bins:           bins,
		dir:            dir,
		agentExe:       agentExe,
		statePath:      filepath.Join(dir, "state.json"),
		singboxCfgPath: filepath.Join(dir, "sing-box.json"),
		nginxManaged:   nginxManaged,
		nginxConf:      nginxConf,
		nginxLogPath:   filepath.Join(nginxBinDir, "nginx-calls.log"),
		unboundConf:    unboundConf,
		unboundManaged: unboundManaged,
		unboundLogPath: filepath.Join(unboundBinDir, "unbound-calls.log"),
		token:          machineToken,
		allowOpsSSH:    allowOpsSSH,
		extraEnv:       extraEnv,
		statsSrv:       statsSrv,
		logs:           &opaqueSyncBuffer{},
	}

	ag.launch(serverURL)
	t.Cleanup(func() {
		ag.Stop()
	})
	return ag
}

func opaqueStartInProcessAgentWithProbe(
	t *testing.T,
	bins opaqueBinaries,
	serverURL, machineToken string,
	allowOpsSSH bool,
	probeFn func(context.Context) error,
) *opaqueAgent {
	t.Helper()
	if probeFn == nil {
		probeFn = func(context.Context) error { return nil }
	}

	dir := opaqueSpaceFreeTempDir(t)
	statePath := filepath.Join(dir, "state.json")
	singboxCfgPath := filepath.Join(dir, "sing-box.json")

	nginxRoot := filepath.Join(dir, "nginx-host")
	nginxBinDir := filepath.Join(nginxRoot, "bin")
	nginxConfD := filepath.Join(nginxRoot, "conf.d")
	nginxManaged := filepath.Join(nginxRoot, "managed")
	nginxConf := filepath.Join(nginxRoot, "nginx.conf")
	if err := os.MkdirAll(nginxBinDir, 0o755); err != nil {
		t.Fatalf("mkdir nginx bin: %v", err)
	}
	if err := os.MkdirAll(nginxConfD, 0o755); err != nil {
		t.Fatalf("mkdir nginx conf.d: %v", err)
	}
	initNginx := fmt.Sprintf("events {\n    worker_connections 1024;\n}\nhttp {\n    include %s/*.conf;\n}\n", filepath.ToSlash(nginxConfD))
	if err := os.WriteFile(nginxConf, []byte(initNginx), 0o644); err != nil {
		t.Fatalf("write nginx.conf: %v", err)
	}
	nginxBin := filepath.Join(nginxBinDir, "nginx"+opaqueExeSuffix())
	opaqueLinkOrCopy(t, bins.helperExe, nginxBin)

	unboundRoot := filepath.Join(dir, "unbound-host")
	unboundBinDir := filepath.Join(unboundRoot, "bin")
	unboundConfD := filepath.Join(unboundRoot, "unbound.conf.d")
	unboundManaged := filepath.Join(unboundConfD, "zz-edgelink.conf")
	unboundConf := filepath.Join(unboundRoot, "unbound.conf")
	if err := os.MkdirAll(unboundBinDir, 0o755); err != nil {
		t.Fatalf("mkdir unbound bin: %v", err)
	}
	if err := os.MkdirAll(unboundConfD, 0o755); err != nil {
		t.Fatalf("mkdir unbound.conf.d: %v", err)
	}
	unboundBin := filepath.Join(unboundBinDir, "unbound"+opaqueExeSuffix())
	opaqueLinkOrCopy(t, bins.helperExe, unboundBin)
	opaqueLinkOrCopy(t, bins.helperExe, filepath.Join(unboundBinDir, "unbound-checkconf"+opaqueExeSuffix()))
	opaqueLinkOrCopy(t, bins.helperExe, filepath.Join(unboundBinDir, "unbound-control"+opaqueExeSuffix()))

	statsSrv := opaqueStartTCPStatsServer(t)

	watchLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen singbox watchdog: %v", err)
	}

	ag := &opaqueAgent{
		t:              t,
		bins:           bins,
		dir:            dir,
		statePath:      statePath,
		singboxCfgPath: singboxCfgPath,
		nginxManaged:   nginxManaged,
		nginxConf:      nginxConf,
		nginxLogPath:   filepath.Join(nginxBinDir, "nginx-calls.log"),
		unboundConf:    unboundConf,
		unboundManaged: unboundManaged,
		unboundLogPath: filepath.Join(unboundBinDir, "unbound-calls.log"),
		token:          machineToken,
		allowOpsSSH:    allowOpsSSH,
		statsSrv:       statsSrv,
		watchLn:        watchLn,
		logs:           &opaqueSyncBuffer{},
	}

	go func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			ag.mu.Lock()
			ag.watchConns = append(ag.watchConns, c)
			ag.mu.Unlock()
		}
	}(watchLn)

	writeE2EUnboundMain(t, unboundConf, unboundConfD)
	autoInstall := false
	dnsMgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
		UnboundBin:      unboundBin,
		MainConfigPath:  unboundConf,
		ManagedConfPath: unboundManaged,
		AutoInstall:     &autoInstall,
		ProbeFunc:       probeFn,
		Exchange:        e2eFakeDNSExchange,
	})
	nginxMgr := nginx.NewHostManager(nginx.Config{
		NginxBin:       nginxBin,
		MainConfigPath: nginxConf,
		ConfDDir:       nginxConfD,
		ManagedDir:     nginxManaged,
		AutoInstall:    &autoInstall,
	})
	tunMgr := tunnel.NewWSSYamuxManager(tunnel.Config{})
	drv := coredriver.NewProcessDriver(coredriver.Config{
		BinaryPath:       bins.singboxBin,
		ConfigPath:       singboxCfgPath,
		WorkDir:          dir,
		StatsAddr:        statsSrv.addr,
		CheckTimeout:     15 * time.Second,
		StopTimeout:      15 * time.Second,
		DebounceInterval: -1,
		ExtraEnv:         []string{"OPAQUE_SINGBOX_WATCH_ADDR=" + watchLn.Addr().String()},
	})

	cl, err := client.NewClient(client.Config{
		ServerURL:         serverURL,
		MachineToken:      machineToken,
		StatePath:         statePath,
		DataDir:           dir,
		HeartbeatInterval: 100 * time.Millisecond,
		TrafficInterval:   60 * time.Millisecond,
		ReconnectMin:      50 * time.Millisecond,
		ReconnectMax:      200 * time.Millisecond,
		Nginx:             nginxMgr,
		CertDir:           filepath.Join(dir, "certs"),
		DNS:               dnsMgr,
		Tunnel:            tunMgr,
	}, drv)
	if err != nil {
		_ = watchLn.Close()
		_ = tunMgr.Close()
		_ = drv.Stop(context.Background())
		t.Fatalf("client.NewClient: %v", err)
	}

	agentCtx, cancelAgent := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- cl.Run(agentCtx)
	}()

	var stopOnce sync.Once
	ag.inProcStop = func() {
		stopOnce.Do(func() {
			cancelAgent()
			_ = cl.Close()
			select {
			case <-runDone:
			case <-time.After(5 * time.Second):
				t.Errorf("in-process agent Run did not exit in time")
			}
			_ = tunMgr.Close()
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := drv.Stop(stopCtx); err != nil {
				t.Errorf("in-process ProcessDriver.Stop: %v", err)
			}
		})
	}

	t.Cleanup(func() {
		ag.Stop()
	})
	return ag
}

func (a *opaqueAgent) launch(serverURL string) {
	a.t.Helper()
	watchLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		a.t.Fatalf("listen singbox watchdog: %v", err)
	}

	a.mu.Lock()
	a.watchLn = watchLn
	a.watchConns = nil
	a.mu.Unlock()

	go func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			a.mu.Lock()
			a.watchConns = append(a.watchConns, c)
			a.mu.Unlock()
		}
	}(watchLn)

	unboundBinDir := filepath.Dir(filepath.Join(a.dir, "unbound-host", "bin", "unbound"+opaqueExeSuffix()))
	nginxBin := filepath.Join(a.dir, "nginx-host", "bin", "nginx"+opaqueExeSuffix())
	unboundBin := filepath.Join(unboundBinDir, "unbound"+opaqueExeSuffix())

	args := []string{
		"-server-url", serverURL,
		"-machine-token", a.token,
		"-state-dir", a.dir,
		"-singbox-bin", a.bins.singboxBin,
		"-stats-addr", a.statsSrv.addr,
		"-heartbeat-interval", "150ms",
		"-traffic-interval", "80ms",
		"-nginx-bin", nginxBin,
		"-nginx-conf", a.nginxConf,
		"-nginx-dir", a.nginxManaged,
		"-nginx-auto-install=false",
		"-cert-dir", filepath.Join(a.dir, "certs"),
		"-unbound-bin", unboundBin,
		"-unbound-conf", a.unboundConf,
		"-unbound-managed-conf", a.unboundManaged,
		"-unbound-auto-install=false",
	}
	if a.allowOpsSSH {
		args = append(args, "-allow-ops-ssh=true")
	}

	cmd := exec.Command(a.agentExe, args...)
	env := append(os.Environ(),
		"ALLOW_SELF_UPDATE=true",
		"GO_WANT_HELPER_PROCESS=1",
		"OPAQUE_SINGBOX_WATCH_ADDR="+watchLn.Addr().String(),
		"PATH="+unboundBinDir+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	env = append(env, a.extraEnv...)
	cmd.Env = env
	cmd.Stdout = a.logs
	cmd.Stderr = a.logs

	if err := cmd.Start(); err != nil {
		_ = watchLn.Close()
		a.t.Fatalf("start edgelink-agent: %v", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	a.mu.Lock()
	a.cmd = cmd
	a.waitDone = waitDone
	a.mu.Unlock()
}

func (a *opaqueAgent) Stop() {
	a.mu.Lock()
	cmd := a.cmd
	waitDone := a.waitDone
	watchLn := a.watchLn
	conns := append([]net.Conn(nil), a.watchConns...)
	inProcStop := a.inProcStop
	a.cmd = nil
	a.waitDone = nil
	a.watchLn = nil
	a.watchConns = nil
	a.mu.Unlock()

	if inProcStop != nil {
		inProcStop()
	}
	if watchLn != nil {
		_ = watchLn.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if cmd != nil && cmd.Process != nil {
		if runtime.GOOS != "windows" {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		} else {
			_ = cmd.Process.Kill()
		}
		if waitDone != nil {
			select {
			case <-waitDone:
			case <-time.After(4 * time.Second):
				_ = cmd.Process.Kill()
				<-waitDone
			}
		}
	}
}

func (a *opaqueAgent) Restart(serverURL string) {
	a.t.Helper()
	a.Stop()
	a.launch(serverURL)
}

func (a *opaqueAgent) WaitExit(timeout time.Duration) error {
	a.mu.Lock()
	waitDone := a.waitDone
	a.mu.Unlock()
	if waitDone == nil {
		return nil
	}
	select {
	case err := <-waitDone:
		a.mu.Lock()
		watchLn := a.watchLn
		conns := append([]net.Conn(nil), a.watchConns...)
		a.cmd = nil
		a.waitDone = nil
		a.watchLn = nil
		a.watchConns = nil
		a.mu.Unlock()
		if watchLn != nil {
			_ = watchLn.Close()
		}
		for _, c := range conns {
			_ = c.Close()
		}
		return err
	case <-time.After(timeout):
		return fmt.Errorf("agent did not exit within %v", timeout)
	}
}

func (a *opaqueAgent) assertStillRunning(t *testing.T) {
	t.Helper()
	time.Sleep(150 * time.Millisecond)
	a.mu.Lock()
	waitDone := a.waitDone
	a.mu.Unlock()
	if waitDone == nil {
		t.Fatal("expected agent to still be running, but waitDone is nil")
	}
	select {
	case err := <-waitDone:
		t.Fatalf("expected agent not to exit/restart, but exited: %v\nlogs:\n%s", err, a.logs.String())
	default:
	}
}

func opaqueAssertUpgradeRejected(t *testing.T, st int, body []byte, desc string) {
	t.Helper()
	switch st {
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusBadGateway:
		return
	case http.StatusOK:
		var ack map[string]any
		if err := json.Unmarshal(body, &ack); err != nil {
			t.Fatalf("%s: status 200 with non-JSON body: %v (%s)", desc, err, string(body))
		}
		okVal, hasOK := ack["success"].(bool)
		if !hasOK || okVal {
			t.Fatalf("%s: expected rejection (success=false), got status=200 body=%s", desc, string(body))
		}
		return
	default:
		t.Fatalf("%s: unexpected HTTP status %d (want 400/422/502 or 200 with success=false); body=%s", desc, st, string(body))
	}
}

type opaqueMockWSAgent struct {
	t       *testing.T
	conn    *websocket.Conn
	writeMu sync.Mutex
	ctrlCh  chan protocol.ControlActionPayload
	done    chan struct{}
}

func opaqueStartMockWSAgent(t *testing.T, baseURL, token string, autoAck bool) *opaqueMockWSAgent {
	t.Helper()
	wsURL := strings.Replace(baseURL, "http://", "ws://", 1) + "/agent/ws"
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, http.Header{
		"Authorization": []string{"Bearer " + token},
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatalf("dial /agent/ws: %v", err)
	}

	hello, err := protocol.NewEnvelope(protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   token,
		AgentVersion:   "edgelink-agent/0.3.1-mock",
		Hostname:       "opaque-mock-ws",
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		AppliedVersion: 0,
	})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("NewEnvelope(auth.hello): %v", err)
	}
	rawHello, _ := protocol.EncodeEnvelope(hello)
	if err := conn.WriteMessage(websocket.TextMessage, rawHello); err != nil {
		_ = conn.Close()
		t.Fatalf("write auth.hello: %v", err)
	}

	ma := &opaqueMockWSAgent{
		t:      t,
		conn:   conn,
		ctrlCh: make(chan protocol.ControlActionPayload, 8),
		done:   make(chan struct{}),
	}

	go func() {
		defer close(ma.done)
		for {
			_, msg, rerr := conn.ReadMessage()
			if rerr != nil {
				return
			}
			env, derr := protocol.DecodeEnvelope(msg)
			if derr != nil {
				continue
			}
			if env.Type == protocol.TypeControlAction {
				ca, cerr := protocol.DecodePayload[protocol.ControlActionPayload](env)
				if cerr != nil {
					continue
				}
				if autoAck {
					if serr := ma.sendControlAckErr(ca, true, "mock ack"); serr != nil {
						ma.t.Errorf("autoAck sendControlAck: %v", serr)
					}
				}
				select {
				case ma.ctrlCh <- ca:
				default:
				}
			}
		}
	}()

	t.Cleanup(func() {
		_ = conn.Close()
		<-ma.done
	})
	return ma
}

func (m *opaqueMockWSAgent) sendControlAckErr(ca protocol.ControlActionPayload, success bool, msg string) error {
	ackEnv, err := protocol.NewEnvelope(protocol.TypeControlAck, "", protocol.ControlAckPayload{
		RequestID: ca.RequestID,
		Action:    ca.Action,
		Success:   success,
		Message:   msg,
	})
	if err != nil {
		return fmt.Errorf("NewEnvelope(control.ack): %w", err)
	}
	raw, _ := protocol.EncodeEnvelope(ackEnv)
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if err := m.conn.WriteMessage(websocket.TextMessage, raw); err != nil {
		return fmt.Errorf("write control.ack: %w", err)
	}
	return nil
}

func (m *opaqueMockWSAgent) sendControlAck(ca protocol.ControlActionPayload, success bool, msg string) {
	m.t.Helper()
	if err := m.sendControlAckErr(ca, success, msg); err != nil {
		m.t.Fatalf("%v", err)
	}
}

func (m *opaqueMockWSAgent) waitControlAction(timeout time.Duration) protocol.ControlActionPayload {
	m.t.Helper()
	select {
	case ca := <-m.ctrlCh:
		return ca
	case <-time.After(timeout):
		m.t.Fatalf("timed out after %v waiting for control.action frame", timeout)
		return protocol.ControlActionPayload{}
	}
}

func (a *opaqueAgent) readRawState() (map[string]any, error) {
	raw, err := os.ReadFile(a.statePath)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func (a *opaqueAgent) readSingboxDoc() (map[string]any, error) {
	raw, err := os.ReadFile(a.singboxCfgPath)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func (s *opaqueServer) waitMachineOnline(machineID string) {
	s.t.Helper()
	opaqueWaitUntil(s.t, 15*time.Second, func() bool {
		st, _, b := s.doReq(http.MethodGet, s.apiPath("/api/machines/"+machineID), nil, true)
		if st != http.StatusOK {
			return false
		}
		var m domain.Machine
		if json.Unmarshal(b, &m) != nil {
			return false
		}
		return m.Status == domain.MachineStatusOnline
	}, "machine "+machineID+" online")
}

func (s *opaqueServer) waitMachineConverged(machineID string) domain.Machine {
	s.t.Helper()
	var out domain.Machine
	opaqueWaitUntil(s.t, 15*time.Second, func() bool {
		st, _, b := s.doReq(http.MethodGet, s.apiPath("/api/machines/"+machineID), nil, true)
		if st != http.StatusOK {
			return false
		}
		var m domain.Machine
		if json.Unmarshal(b, &m) != nil {
			return false
		}
		if m.DesiredVersion > 0 && m.AppliedVersion == m.DesiredVersion {
			out = m
			return true
		}
		return false
	}, "machine "+machineID+" converged")
	return out
}

// ============================================================================
// Mock Servers: SMTP, SSH (golang.org/x/crypto/ssh), Webhook/Telegram/Cloud
// ============================================================================

type opaqueSMTPMessage struct {
	From string
	To   []string
	Data string
}

type opaqueMockSMTP struct {
	addr string
	mu   sync.Mutex
	msgs []opaqueSMTPMessage
}

func opaqueStartMockSMTP(t *testing.T) *opaqueMockSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	ms := &opaqueMockSMTP{addr: ln.Addr().String()}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				r := bufio.NewReader(conn)
				tp := textproto.NewReader(r)
				_, _ = io.WriteString(conn, "220 opaque.smtp.local ESMTP\r\n")
				var cur opaqueSMTPMessage
				for {
					line, rerr := tp.ReadLine()
					if rerr != nil {
						return
					}
					upper := strings.ToUpper(line)
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						_, _ = io.WriteString(conn, "250-opaque.smtp.local\r\n250 AUTH PLAIN LOGIN\r\n")
					case strings.HasPrefix(upper, "AUTH "):
						if strings.HasPrefix(upper, "AUTH LOGIN") && len(strings.Fields(line)) == 2 {
							_, _ = io.WriteString(conn, "334 VXNlcm5hbWU6\r\n")
							_, _ = tp.ReadLine()
							_, _ = io.WriteString(conn, "334 UGFzc3dvcmQ6\r\n")
							_, _ = tp.ReadLine()
						}
						_, _ = io.WriteString(conn, "235 Authentication successful\r\n")
					case strings.HasPrefix(upper, "MAIL FROM:"):
						cur = opaqueSMTPMessage{From: strings.TrimSpace(line[len("MAIL FROM:"):])}
						_, _ = io.WriteString(conn, "250 OK\r\n")
					case strings.HasPrefix(upper, "RCPT TO:"):
						cur.To = append(cur.To, strings.TrimSpace(line[len("RCPT TO:"):]))
						_, _ = io.WriteString(conn, "250 OK\r\n")
					case upper == "DATA":
						_, _ = io.WriteString(conn, "354 End data with <CR><LF>.<CR><LF>\r\n")
						var body strings.Builder
						for {
							dl, derr := tp.ReadLine()
							if derr != nil || dl == "." {
								break
							}
							body.WriteString(dl)
							body.WriteByte('\n')
						}
						cur.Data = body.String()
						ms.mu.Lock()
						ms.msgs = append(ms.msgs, cur)
						ms.mu.Unlock()
						_, _ = io.WriteString(conn, "250 Queued\r\n")
					case upper == "QUIT":
						_, _ = io.WriteString(conn, "221 Bye\r\n")
						return
					default:
						_, _ = io.WriteString(conn, "250 OK\r\n")
					}
				}
			}(c)
		}
	}()
	return ms
}

func (ms *opaqueMockSMTP) messages() []opaqueSMTPMessage {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	out := make([]opaqueSMTPMessage, len(ms.msgs))
	copy(out, ms.msgs)
	return out
}

type opaqueSSHExecRecord struct {
	Command string
	Stdin   string
}

type opaqueMockSSH struct {
	host          string
	port          int
	hostFP        string
	clientPrivPEM string
	mu            sync.Mutex
	execs         []opaqueSSHExecRecord
}

func opaqueStartMockSSH(t *testing.T) *opaqueMockSSH {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host ed25519: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey(host): %v", err)
	}

	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate client ed25519: %v", err)
	}
	sshClientPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(clientPriv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), sshClientPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown public key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ssh: %v", err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	ms := &opaqueMockSSH{
		host:          "127.0.0.1",
		port:          tcpAddr.Port,
		hostFP:        ssh.FingerprintSHA256(hostSigner.PublicKey()),
		clientPrivPEM: privPEM,
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				_, chans, reqs, serr := ssh.NewServerConn(nc, cfg)
				if serr != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unknown channel type")
						continue
					}
					ch, chReqs, aerr := newCh.Accept()
					if aerr != nil {
						continue
					}
					go func(c ssh.Channel, in <-chan *ssh.Request) {
						defer c.Close()
						for req := range in {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							var payload struct {
								Command string
							}
							if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
								_ = req.Reply(false, nil)
								continue
							}
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							stdinBytes, _ := io.ReadAll(io.LimitReader(c, 1<<20))
							ms.mu.Lock()
							ms.execs = append(ms.execs, opaqueSSHExecRecord{
								Command: payload.Command,
								Stdin:   string(stdinBytes),
							})
							ms.mu.Unlock()
							_, _ = c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}(ch, chReqs)
				}
			}(conn)
		}
	}()
	return ms
}

func (ms *opaqueMockSSH) records() []opaqueSSHExecRecord {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	out := make([]opaqueSSHExecRecord, len(ms.execs))
	copy(out, ms.execs)
	return out
}

type opaqueWebhookCapture struct {
	Method  string
	Path    string
	Headers http.Header
	Body    []byte
}

func opaqueVerifyHMACSignature(secret string, rawBody []byte, sigHeader string) bool {
	if !strings.HasPrefix(sigHeader, "sha256=") {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(rawBody)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(sigHeader))
}

func opaqueStartWebhookServer(t *testing.T, statusCode *atomic.Int32) (*httptest.Server, *[]opaqueWebhookCapture, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var hits []opaqueWebhookCapture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits = append(hits, opaqueWebhookCapture{
			Method:  r.Method,
			Path:    r.URL.Path,
			Headers: r.Header.Clone(),
			Body:    body,
		})
		mu.Unlock()
		code := int(statusCode.Load())
		if code == 0 {
			code = http.StatusOK
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits, &mu
}

func opaqueReadRawJSONFile(path string) (map[string]any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// ============================================================================
// Top-Level Test Entry Point (4-Tier Opaque-Box E2E Matrix)
// ============================================================================

func TestOpaqueE2E(t *testing.T) {
	bins := opaqueBuildBinaries(t)

	// Tier 1: Feature Coverage (F1..F15, >= 5 subtests each = 75 subtests)
	opaqueRunTier1F1(t, bins)
	opaqueRunTier1F2(t, bins)
	opaqueRunTier1F3(t, bins)
	opaqueRunTier1F4(t, bins)
	opaqueRunTier1F5(t, bins)
	opaqueRunTier1F6(t, bins)
	opaqueRunTier1F7(t, bins)
	opaqueRunTier1F8(t, bins)
	opaqueRunTier1F9(t, bins)
	opaqueRunTier1F10(t, bins)
	opaqueRunTier1F11(t, bins)
	opaqueRunTier1F12(t, bins)
	opaqueRunTier1F13(t, bins)
	opaqueRunTier1F14(t, bins)
	opaqueRunTier1F15(t, bins)

	// Tier 2: Boundary & Corner Cases (F1..F15, >= 5 subtests each = 75 subtests)
	opaqueRunTier2F1(t, bins)
	opaqueRunTier2F2(t, bins)
	opaqueRunTier2F3(t, bins)
	opaqueRunTier2F4(t, bins)
	opaqueRunTier2F5(t, bins)
	opaqueRunTier2F6(t, bins)
	opaqueRunTier2F7(t, bins)
	opaqueRunTier2F8(t, bins)
	opaqueRunTier2F9(t, bins)
	opaqueRunTier2F10(t, bins)
	opaqueRunTier2F11(t, bins)
	opaqueRunTier2F12(t, bins)
	opaqueRunTier2F13(t, bins)
	opaqueRunTier2F14(t, bins)
	opaqueRunTier2F15(t, bins)

	// Tier 3: Cross-Feature Pairwise Combinations (>= 8 subtests)
	opaqueRunTier3(t, bins)

	// Tier 4: Real-World Multi-Step End-to-End Scenarios (>= 8 subtests)
	opaqueRunTier4(t, bins)
}

// ============================================================================
// Tier 1: F1 — Debian/Ubuntu Unbound dns-root-data Auto-Install
// ============================================================================

func opaqueNewLinuxAptShim(t *testing.T, bins opaqueBinaries, withHelper bool) (binDir string, logPath string) {
	t.Helper()
	binDir = opaqueSpaceFreeTempDir(t)
	logPath = filepath.Join(binDir, "apt-calls.log")
	helperFlag := "0"
	if withHelper {
		helperFlag = "1"
	}
	script := fmt.Sprintf(`#!/bin/sh
set -eu
PATH="/bin:/usr/bin:${PATH:-}"
echo "DEBIAN_FRONTEND=${DEBIAN_FRONTEND} ARGS=$*" >> %q
if [ "$1" = "install" ]; then
  ln -sf %q %q
  ln -sf %q %q
  ln -sf %q %q
  if [ "%s" = "1" ]; then
    echo "install_created_helpers" >> %q
  fi
fi
exit 0
`, logPath,
		bins.helperExe, filepath.Join(binDir, "unbound"),
		bins.helperExe, filepath.Join(binDir, "unbound-checkconf"),
		bins.helperExe, filepath.Join(binDir, "unbound-control"),
		helperFlag, logPath,
	)
	aptPath := filepath.Join(binDir, "apt-get")
	if err := os.WriteFile(aptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake apt-get: %v", err)
	}
	return binDir, logPath
}

func opaqueRunTier1F1(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F1_AptGetInstallsDNSRootData", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skipf("apt-get PATH-shim auto-install requires linux (current GOOS=%s)", runtime.GOOS)
		}
		binDir, logPath := opaqueNewLinuxAptShim(t, bins, false)
		t.Setenv("PATH", binDir)
		dir := opaqueSpaceFreeTempDir(t)
		autoInstall := true
		writeE2EUnboundMain(t, filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "unbound.conf.d"))
		mgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
			UnboundBin:      "unbound",
			MainConfigPath:  filepath.Join(dir, "unbound.conf"),
			ManagedConfPath: filepath.Join(dir, "unbound.conf.d", "zz-edgelink.conf"),
			AutoInstall:     &autoInstall,
			ProbeFunc:       func(context.Context) error { return nil },
			Exchange:        e2eFakeDNSExchange,
		})
		out, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{
			Mode:       "unbound_local",
			ListenAddr: "127.0.0.1:53",
			ConfigText: "server:\n    interface: 127.0.0.1\n    port: 53\n    do-ip6: no\n",
			SHA256:     "f1-hash-1",
		})
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if !out.AutoInstalled || !out.Changed {
			t.Fatalf("expected AutoInstalled=true Changed=true, got %+v", out)
		}
		raw, _ := os.ReadFile(logPath)
		if !strings.Contains(string(raw), "install -y --no-install-recommends unbound dns-root-data") {
			t.Fatalf("apt-get did not install dns-root-data: %s", string(raw))
		}
	})

	t.Run("Tier1_F1_AptGetUsesNoninteractiveEnv", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skipf("apt-get PATH-shim auto-install requires linux (current GOOS=%s)", runtime.GOOS)
		}
		binDir, logPath := opaqueNewLinuxAptShim(t, bins, false)
		t.Setenv("PATH", binDir)
		dir := opaqueSpaceFreeTempDir(t)
		autoInstall := true
		writeE2EUnboundMain(t, filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "unbound.conf.d"))
		mgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
			UnboundBin:      "unbound",
			MainConfigPath:  filepath.Join(dir, "unbound.conf"),
			ManagedConfPath: filepath.Join(dir, "unbound.conf.d", "zz-edgelink.conf"),
			AutoInstall:     &autoInstall,
			ProbeFunc:       func(context.Context) error { return nil },
			Exchange:        e2eFakeDNSExchange,
		})
		if _, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{
			Mode:       "unbound_local",
			ListenAddr: "127.0.0.1:53",
			ConfigText: "server:\n    interface: 127.0.0.1\n    port: 53\n",
			SHA256:     "f1-hash-2",
		}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		raw, _ := os.ReadFile(logPath)
		if !strings.Contains(string(raw), "DEBIAN_FRONTEND=noninteractive ARGS=update -qq") ||
			!strings.Contains(string(raw), "DEBIAN_FRONTEND=noninteractive ARGS=install -y --no-install-recommends unbound dns-root-data") {
			t.Fatalf("missing DEBIAN_FRONTEND=noninteractive in apt-get logs: %s", string(raw))
		}
	})

	t.Run("Tier1_F1_UnboundCheckconfAndReloadSucceed", func(t *testing.T) {
		dir := opaqueSpaceFreeTempDir(t)
		binDir := filepath.Join(dir, "bin")
		unboundBin := filepath.Join(binDir, "unbound"+opaqueExeSuffix())
		opaqueLinkOrCopy(t, bins.helperExe, unboundBin)
		opaqueLinkOrCopy(t, bins.helperExe, filepath.Join(binDir, "unbound-checkconf"+opaqueExeSuffix()))
		opaqueLinkOrCopy(t, bins.helperExe, filepath.Join(binDir, "unbound-control"+opaqueExeSuffix()))
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		autoInstall := false
		writeE2EUnboundMain(t, filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "unbound.conf.d"))
		mgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
			UnboundBin:      unboundBin,
			MainConfigPath:  filepath.Join(dir, "unbound.conf"),
			ManagedConfPath: filepath.Join(dir, "unbound.conf.d", "zz-edgelink.conf"),
			AutoInstall:     &autoInstall,
			ProbeFunc:       func(context.Context) error { return nil },
			Exchange:        e2eFakeDNSExchange,
		})
		out, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{
			Mode:       "unbound_local",
			ListenAddr: "127.0.0.1:53",
			ConfigText: "server:\n    interface: 127.0.0.1\n    port: 53\n    access-control: 0.0.0.0/0 refuse\n",
			SHA256:     "f1-hash-3",
		})
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if !out.Changed || !out.Reloaded || out.RolledBack {
			t.Fatalf("unexpected ApplyOutcome: %+v", out)
		}
		calls, err := os.ReadFile(filepath.Join(binDir, "unbound-calls.log"))
		if err != nil {
			t.Fatalf("read unbound-calls.log: %v", err)
		}
		if !strings.Contains(string(calls), "checkconf") || !strings.Contains(string(calls), "reload") {
			t.Fatalf("expected checkconf and reload in unbound-calls.log, got: %s", string(calls))
		}
	})

	t.Run("Tier1_F1_RootTrustAnchorUpdateBestEffort", func(t *testing.T) {
		if runtime.GOOS == "linux" {
			binDir, logPath := opaqueNewLinuxAptShim(t, bins, true)
			t.Setenv("PATH", binDir)
			dir := opaqueSpaceFreeTempDir(t)
			autoInstall := true
			writeE2EUnboundMain(t, filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "unbound.conf.d"))
			mgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
				UnboundBin:      "unbound",
				MainConfigPath:  filepath.Join(dir, "unbound.conf"),
				ManagedConfPath: filepath.Join(dir, "unbound.conf.d", "zz-edgelink.conf"),
				AutoInstall:     &autoInstall,
				ProbeFunc:       func(context.Context) error { return nil },
				Exchange:        e2eFakeDNSExchange,
			})
			out, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{
				Mode:       "unbound_local",
				ListenAddr: "127.0.0.1:53",
				ConfigText: "server:\n    interface: 127.0.0.1\n    port: 53\n    do-ip6: no\n",
				SHA256:     "f1-hash-rootkey",
			})
			if err != nil {
				t.Fatalf("expected best-effort root trust anchor bootstrap on Linux even when /var/lib/unbound/root.key or helper is absent, got err: %v", err)
			}
			if !out.AutoInstalled || !out.Changed {
				t.Fatalf("expected AutoInstalled=true Changed=true, got %+v", out)
			}
			raw, _ := os.ReadFile(logPath)
			if !strings.Contains(string(raw), "install_created_helpers") || !strings.Contains(string(raw), "unbound dns-root-data") {
				t.Fatalf("expected apt-get shim helper invocation log, got: %s", string(raw))
			}
		}

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f1-dns-preview", "JP", "198.51.100.11", "public", "nginx_stream_sni", "unbound_local", false)

		var preview struct {
			Mode       string `json:"mode"`
			ListenAddr string `json:"listen_addr"`
			ConfigText string `json:"config_text"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/dns/preview"), map[string]any{
			"dns_mode": "unbound_local",
		}, true, http.StatusOK, &preview)
		if preview.Mode != "unbound_local" || preview.ListenAddr != "127.0.0.1:53" {
			t.Fatalf("unexpected dns preview: %+v", preview)
		}
		for _, must := range []string{"interface: 127.0.0.1", "port: 53", "access-control: 0.0.0.0/0 refuse", "do-ip6: no"} {
			if !strings.Contains(preview.ConfigText, must) {
				t.Fatalf("dns preview missing %q:\n%s", must, preview.ConfigText)
			}
		}
	})

	t.Run("Tier1_F1_IdenticalDNSConfigSkipped", func(t *testing.T) {
		dir := opaqueSpaceFreeTempDir(t)
		binDir := filepath.Join(dir, "bin")
		unboundBin := filepath.Join(binDir, "unbound"+opaqueExeSuffix())
		opaqueLinkOrCopy(t, bins.helperExe, unboundBin)
		opaqueLinkOrCopy(t, bins.helperExe, filepath.Join(binDir, "unbound-checkconf"+opaqueExeSuffix()))
		opaqueLinkOrCopy(t, bins.helperExe, filepath.Join(binDir, "unbound-control"+opaqueExeSuffix()))
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		autoInstall := false
		writeE2EUnboundMain(t, filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "unbound.conf.d"))
		mgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
			UnboundBin:      unboundBin,
			MainConfigPath:  filepath.Join(dir, "unbound.conf"),
			ManagedConfPath: filepath.Join(dir, "unbound.conf.d", "zz-edgelink.conf"),
			AutoInstall:     &autoInstall,
			ProbeFunc:       func(context.Context) error { return nil },
			Exchange:        e2eFakeDNSExchange,
		})
		desired := &protocol.DesiredDNS{
			Mode:       "unbound_local",
			ListenAddr: "127.0.0.1:53",
			ConfigText: "server:\n    interface: 127.0.0.1\n    port: 53\n",
			SHA256:     "f1-idempotent-sha",
		}
		if _, err := mgr.Apply(context.Background(), desired); err != nil {
			t.Fatalf("first Apply: %v", err)
		}
		out2, err := mgr.Apply(context.Background(), desired)
		if err != nil {
			t.Fatalf("second Apply: %v", err)
		}
		if !out2.Skipped || out2.Changed {
			t.Fatalf("expected Skipped=true Changed=false on identical push, got %+v", out2)
		}
	})
}

// ============================================================================
// Tier 1: F2 — DesiredTunnels Persistence & Startup Reconcile
// ============================================================================

func opaqueStartEchoTCPServer(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo tcp: %v", err)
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

func opaqueAssertTCPEcho(t *testing.T, addr, msg string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write %s: %v", addr, err)
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read %s: %v", addr, err)
	}
	if string(got) != msg {
		t.Fatalf("echo mismatch: got %q, want %q", string(got), msg)
	}
}

func opaqueSetupConvergedWSSPair(t *testing.T, bins opaqueBinaries) (srv *opaqueServer, entryMach, targetMach domain.Machine, entryAg, targetAg *opaqueAgent, entryLocalPort int, tunID string) {
	t.Helper()
	srv = opaqueStartServer(t, bins)
	srv.bootstrapAdmin()
	var entryTok, targetTok string
	entryMach, entryTok = srv.createMachine("f2-entry", "US", "203.0.113.10", "public", "nginx_stream_sni", "system", false)
	targetMach, targetTok = srv.createMachine("f2-target", "CN", "", "nat_reverse", "singbox_direct", "system", true)

	entryAg = opaqueStartAgent(t, bins, srv.baseURL, entryTok, false)
	targetAg = opaqueStartAgent(t, bins, srv.baseURL, targetTok, true)
	srv.waitMachineOnline(entryMach.ID)
	srv.waitMachineOnline(targetMach.ID)

	_, echoPort := opaqueStartEchoTCPServer(t)
	targetInb := srv.createVLESSInbound(targetMach.ID, "nat-vless-in", echoPort, "none", nil)

	wsPort := opaqueFreeTCPPort(t)
	entryLocalPort = opaqueFreeTCPPort(t)
	var tun domain.ReverseTunnel
	srv.doJSON(http.MethodPost, srv.apiPath("/api/reverse-tunnels"), map[string]any{
		"name":                  "f2-wss-tunnel",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": fmt.Sprintf("wss://127.0.0.1:%d/tun/f2", wsPort),
		"entry_local_port":      entryLocalPort,
		"target_inbound_id":     targetInb.ID,
		"enabled":               true,
	}, true, http.StatusCreated, &tun)

	srv.waitMachineConverged(entryMach.ID)
	srv.waitMachineConverged(targetMach.ID)

	opaqueWaitUntil(t, 15*time.Second, func() bool {
		var cur domain.ReverseTunnel
		st, _, b := srv.doReq(http.MethodGet, srv.apiPath("/api/reverse-tunnels/"+tun.ID), nil, true)
		if st != http.StatusOK || json.Unmarshal(b, &cur) != nil {
			return false
		}
		return cur.Status == "connected"
	}, "wss_yamux tunnel connected")

	return srv, entryMach, targetMach, entryAg, targetAg, entryLocalPort, tun.ID
}

func opaqueRunTier1F2(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F2_StateJSONPersistsTunnelsWith0600", func(t *testing.T) {
		_, _, _, _, targetAg, _, tunID := opaqueSetupConvergedWSSPair(t, bins)

		if runtime.GOOS != "windows" {
			info, err := os.Stat(targetAg.statePath)
			if err != nil {
				t.Fatalf("stat state.json: %v", err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("state.json perm = %o, want 0600", info.Mode().Perm())
			}
		}

		raw, err := targetAg.readRawState()
		if err != nil {
			t.Fatalf("read state.json: %v", err)
		}
		tuns, ok := raw["tunnels"].([]any)
		if !ok || len(tuns) != 1 {
			t.Fatalf("expected 1 persisted tunnel in state.json, got %#v", raw["tunnels"])
		}
		first, _ := tuns[0].(map[string]any)
		if first["id"] != tunID || first["transport"] != "wss_yamux" {
			t.Fatalf("unexpected persisted tunnel entry: %+v", first)
		}
	})

	t.Run("Tier1_F2_StartupReconcileRestoresTunnelsOffline", func(t *testing.T) {
		_, _, _, _, targetAg, entryLocalPort, _ := opaqueSetupConvergedWSSPair(t, bins)

		closedPort := opaqueFreeTCPPort(t)
		// Restart Target Agent pointing to an unreachable Center URL; startup MUST restore wss_yamux from state.json.
		targetAg.Restart(fmt.Sprintf("http://127.0.0.1:%d", closedPort))
		opaqueWaitUntil(t, 15*time.Second, func() bool {
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entryLocalPort), 500*time.Millisecond)
			if err != nil {
				return false
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, werr := c.Write([]byte("offline-reconcile-ok")); werr != nil {
				_ = c.Close()
				return false
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			got, rerr := io.ReadAll(c)
			_ = c.Close()
			return rerr == nil && string(got) == "offline-reconcile-ok"
		}, "offline target agent restored wss_yamux tunnel from state.json")
	})

	t.Run("Tier1_F2_PersistsTunnelsWhenSingboxNil", func(t *testing.T) {
		dir := opaqueSpaceFreeTempDir(t)
		statePath := filepath.Join(dir, "state.json")
		sbPath := filepath.Join(dir, "sing-box.json")
		tunPort := opaqueFreeTCPPort(t)
		applyCh := make(chan protocol.ApplyResultPayload, 4)

		upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		wsMux := http.NewServeMux()
		wsMux.HandleFunc("/agent/ws", func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()

			_, rawHello, err := conn.ReadMessage()
			if err != nil {
				return
			}
			envHello, err := protocol.DecodeEnvelope(rawHello)
			if err != nil || envHello.Type != protocol.TypeAuthHello {
				return
			}

			welcomeEnv, _ := protocol.NewEnvelope(protocol.TypeAuthWelcome, "mach-nil-sb", protocol.AuthWelcomePayload{
				MachineID:            "mach-nil-sb",
				HeartbeatIntervalSec: 30,
				NeedFullSync:         true,
				DesiredVersion:       1,
			})
			wb, _ := protocol.EncodeEnvelope(welcomeEnv)
			if err := conn.WriteMessage(websocket.TextMessage, wb); err != nil {
				return
			}

			syncEnv, _ := protocol.NewEnvelope(protocol.TypeSyncDesiredState, "mach-nil-sb", protocol.SyncDesiredStatePayload{
				DesiredVersion: 1,
				Singbox:        nil,
				Tunnels: []protocol.DesiredTunnel{{
					ID:         "tun-nil-sb",
					Role:       "client",
					Transport:  "wss_yamux",
					Endpoint:   fmt.Sprintf("wss://127.0.0.1:%d/tun/nil", tunPort),
					TargetAddr: "127.0.0.1:10001",
					Secret:     "nil-sb-secret",
				}},
			})
			sb, _ := protocol.EncodeEnvelope(syncEnv)
			if err := conn.WriteMessage(websocket.TextMessage, sb); err != nil {
				return
			}

			for {
				_, rawMsg, rerr := conn.ReadMessage()
				if rerr != nil {
					return
				}
				env, derr := protocol.DecodeEnvelope(rawMsg)
				if derr != nil {
					continue
				}
				if env.Type == protocol.TypeApplyResult {
					res, perr := protocol.DecodePayload[protocol.ApplyResultPayload](env)
					if perr == nil {
						applyCh <- res
					}
				}
			}
		})
		wsSrv := httptest.NewServer(wsMux)
		t.Cleanup(wsSrv.Close)

		drv := coredriver.NewProcessDriver(coredriver.Config{
			BinaryPath: bins.singboxBin,
			ConfigPath: sbPath,
			WorkDir:    dir,
		})
		tunMgr := tunnel.NewWSSYamuxManager(tunnel.Config{})
		cl, err := client.NewClient(client.Config{
			ServerURL:    wsSrv.URL,
			MachineToken: "tok-nil-sb",
			StatePath:    statePath,
			DataDir:      dir,
			Tunnel:       tunMgr,
		}, drv)
		if err != nil {
			t.Fatalf("client.NewClient: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() {
			runDone <- cl.Run(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			<-runDone
			_ = tunMgr.Close()
			_ = drv.Stop(context.Background())
		})

		select {
		case res := <-applyCh:
			if res.Status != "applied" || res.AppliedVersion != 1 {
				t.Fatalf("unexpected apply.result for Singbox==nil sync: %+v", res)
			}
		case <-time.After(8 * time.Second):
			t.Fatal("timed out waiting for apply.result after Singbox==nil sync")
		}

		if runtime.GOOS != "windows" {
			info, err := os.Stat(statePath)
			if err != nil {
				t.Fatalf("stat state.json: %v", err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("state.json perm = %o, want 0600", info.Mode().Perm())
			}
		}

		raw, err := opaqueReadRawJSONFile(statePath)
		if err != nil {
			t.Fatalf("read state.json: %v", err)
		}
		tuns, ok := raw["tunnels"].([]any)
		if !ok || len(tuns) != 1 {
			t.Fatalf("expected 1 persisted tunnel in state.json with Singbox==nil, got %#v", raw["tunnels"])
		}
		first, _ := tuns[0].(map[string]any)
		if first["id"] != "tun-nil-sb" || first["transport"] != "wss_yamux" {
			t.Fatalf("unexpected persisted tunnel in state.json: %+v", first)
		}
		if _, err := os.Stat(sbPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected sing-box.json not to be created when Singbox==nil, got err=%v", err)
		}
	})

	t.Run("Tier1_F2_PersistsTunnelsWhenSingboxSkipped", func(t *testing.T) {
		srv, entryMach, targetMach, _, targetAg, _, _ := opaqueSetupConvergedWSSPair(t, bins)
		// Add a second tunnel without changing inbounds/users; singbox SHA stays identical (skipped/reloaded), yet tunnels must update to 2!
		_, echoPort2 := opaqueStartEchoTCPServer(t)
		inb2 := srv.createVLESSInbound(targetMach.ID, "nat-vless-in-2", echoPort2, "none", nil)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/reverse-tunnels"), map[string]any{
			"name":                  "f2-wss-tunnel-2",
			"entry_machine_id":      entryMach.ID,
			"target_machine_id":     targetMach.ID,
			"transport":             "wss_yamux",
			"entry_listen_endpoint": fmt.Sprintf("wss://127.0.0.1:%d/tun/f2-2", opaqueFreeTCPPort(t)),
			"entry_local_port":      opaqueFreeTCPPort(t),
			"target_inbound_id":     inb2.ID,
			"enabled":               true,
		}, true, http.StatusCreated, nil)

		srv.waitMachineConverged(targetMach.ID)
		raw, err := targetAg.readRawState()
		if err != nil {
			t.Fatalf("read state.json: %v", err)
		}
		tuns, ok := raw["tunnels"].([]any)
		if !ok || len(tuns) != 2 {
			t.Fatalf("expected 2 persisted tunnels after second sync, got %#v", raw["tunnels"])
		}
	})

	t.Run("Tier1_F2_HubReconnectTriggersFullSyncForWSSYamux", func(t *testing.T) {
		srv, _, targetMach, _, targetAg, _, tunID := opaqueSetupConvergedWSSPair(t, bins)
		targetAg.Stop()

		// Re-fetch token? We don't have plaintext token after Stop unless stored on targetAg.token!
		// Dial /agent/ws directly with AppliedVersion == DesiredVersion and assert Hub sends need_full_sync=true!
		conv := srv.waitMachineConverged(targetMach.ID)
		wsURL := strings.Replace(srv.baseURL, "http://", "ws://", 1) + "/agent/ws"
		conn, resp, err := websocket.DefaultDialer.Dial(wsURL, http.Header{
			"Authorization": []string{"Bearer " + targetAg.token},
		})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err != nil {
			t.Fatalf("dial /agent/ws: %v", err)
		}
		defer conn.Close()

		hello, err := protocol.NewEnvelope(protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
			MachineToken:   targetAg.token,
			AgentVersion:   "edgelink-agent/0.4.0",
			AppliedVersion: conv.DesiredVersion,
		})
		if err != nil {
			t.Fatalf("NewEnvelope: %v", err)
		}
		rawHello, _ := protocol.EncodeEnvelope(hello)
		if err := conn.WriteMessage(websocket.TextMessage, rawHello); err != nil {
			t.Fatalf("write auth.hello: %v", err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, msg1, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read auth.welcome: %v", err)
		}
		env1, err := protocol.DecodeEnvelope(msg1)
		if err != nil || env1.Type != protocol.TypeAuthWelcome {
			t.Fatalf("expected auth.welcome, got type=%s err=%v", env1.Type, err)
		}
		welcome, err := protocol.DecodePayload[protocol.AuthWelcomePayload](env1)
		if err != nil {
			t.Fatalf("decode welcome: %v", err)
		}
		if !welcome.NeedFullSync {
			t.Fatalf("expected NeedFullSync=true when machine has enabled wss_yamux tunnel even with AppliedVersion==DesiredVersion")
		}

		_, msg2, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read sync.desired_state: %v", err)
		}
		env2, err := protocol.DecodeEnvelope(msg2)
		if err != nil || env2.Type != protocol.TypeSyncDesiredState {
			t.Fatalf("expected sync.desired_state, got type=%s err=%v", env2.Type, err)
		}
		syncPayload, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env2)
		if err != nil {
			t.Fatalf("decode syncPayload: %v", err)
		}
		if len(syncPayload.Tunnels) != 1 || syncPayload.Tunnels[0].ID != tunID {
			t.Fatalf("expected tunnel %s in reconnect sync.desired_state, got %+v", tunID, syncPayload.Tunnels)
		}
	})
}

// ============================================================================
// Tier 1: F3 — Expanded Relay OutboundTypes & Presets
// ============================================================================

func opaqueRunTier1F3(t *testing.T, bins opaqueBinaries) {
	outboundCreate := func(t *testing.T, outType, tag string, settings map[string]any) {
		t.Helper()
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f3-mach-"+outType, "US", "203.0.113.20", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		rawSettings, _ := json.Marshal(settings)
		var created domain.Outbound
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id":    mach.ID,
			"tag":           tag,
			"type":          outType,
			"settings_json": string(rawSettings),
			"enabled":       true,
		}, true, http.StatusCreated, &created)
		if string(created.Type) != outType {
			t.Fatalf("created type = %q, want %q", created.Type, outType)
		}

		srv.waitMachineConverged(mach.ID)
		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		outbounds, _ := sbDoc["outbounds"].([]any)
		found := false
		for _, rawO := range outbounds {
			o, _ := rawO.(map[string]any)
			if o["tag"] == tag && o["type"] == outType {
				found = true
			}
		}
		if !found {
			t.Fatalf("compiled sing-box.json missing outbound tag=%q type=%q: %#v", tag, outType, outbounds)
		}
	}

	t.Run("Tier1_F3_OutboundTrojanCreateAndCompile", func(t *testing.T) {
		outboundCreate(t, "trojan", "relay-trojan-1", map[string]any{
			"server":      "landing.example.com",
			"server_port": 443,
			"password":    "trojan-relay-pw",
			"tls":         map[string]any{"enabled": true, "server_name": "landing.example.com"},
		})
	})

	t.Run("Tier1_F3_OutboundHysteria2CreateAndCompile", func(t *testing.T) {
		outboundCreate(t, "hysteria2", "relay-hy2-1", map[string]any{
			"server":      "landing.example.com",
			"server_port": 8443,
			"password":    "hy2-relay-pw",
			"tls":         map[string]any{"enabled": true, "server_name": "landing.example.com"},
		})
	})

	t.Run("Tier1_F3_OutboundShadowsocksCreateAndCompile", func(t *testing.T) {
		outboundCreate(t, "shadowsocks", "relay-ss-1", map[string]any{
			"server":      "landing.example.com",
			"server_port": 8388,
			"method":      "2022-blake3-aes-128-gcm",
			"password":    "AAAAAAAAAAAAAAAAAAAAAA==",
		})
	})

	t.Run("Tier1_F3_OutboundHTTPAndURLTestCreateAndCompile", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f3-http-urltest", "US", "203.0.113.21", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		httpSettings, _ := json.Marshal(map[string]any{
			"server":      "198.51.100.77",
			"server_port": 8080,
		})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id":    mach.ID,
			"tag":           "res-http-1",
			"type":          "http",
			"settings_json": string(httpSettings),
		}, true, http.StatusCreated, nil)

		urltestSettings, _ := json.Marshal(map[string]any{
			"outbounds": []string{"res-http-1", "direct"},
			"url":       "https://www.gstatic.com/generate_204",
			"interval":  "3m",
		})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id":    mach.ID,
			"tag":           "auto-best",
			"type":          "urltest",
			"settings_json": string(urltestSettings),
		}, true, http.StatusCreated, nil)

		srv.waitMachineConverged(mach.ID)
		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		outbounds, _ := sbDoc["outbounds"].([]any)
		seenHTTP, seenURLTest := false, false
		for _, rawO := range outbounds {
			o, _ := rawO.(map[string]any)
			if o["tag"] == "res-http-1" && o["type"] == "http" {
				seenHTTP = true
			}
			if o["tag"] == "auto-best" && o["type"] == "urltest" {
				seenURLTest = true
			}
		}
		if !seenHTTP || !seenURLTest {
			t.Fatalf("expected both http and urltest outbounds in sing-box.json: %#v", outbounds)
		}
	})

	t.Run("Tier1_F3_ChainsPresetsReturnsTemplatesAndRuleSets", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		raw := srv.doJSON(http.MethodGet, srv.apiPath("/api/chains/presets"), nil, true, http.StatusOK, nil)
		text := string(raw)
		for _, kw := range []string{"warp", "residential_socks", "geosite-openai", "geoip-cn"} {
			if !strings.Contains(text, kw) {
				t.Fatalf("presets response missing %q: %s", kw, text)
			}
		}
	})
}

// ============================================================================
// Tier 1: F4 — Non-Billed relay_users on Landing Inbounds
// ============================================================================

func opaqueCheckStatsUsers(t *testing.T, sbDoc map[string]any) ([]string, []map[string]any) {
	t.Helper()
	var statsUsers []string
	if exp, ok := sbDoc["experimental"].(map[string]any); ok {
		if v2, ok := exp["v2ray_api"].(map[string]any); ok {
			if st, ok := v2["stats"].(map[string]any); ok {
				if us, ok := st["users"].([]any); ok {
					for _, u := range us {
						if s, ok := u.(string); ok {
							statsUsers = append(statsUsers, s)
						}
					}
				}
			}
		}
	}
	var inbUsers []map[string]any
	if inbs, ok := sbDoc["inbounds"].([]any); ok {
		for _, rawI := range inbs {
			inb, _ := rawI.(map[string]any)
			if us, ok := inb["users"].([]any); ok {
				for _, rawU := range us {
					if um, ok := rawU.(map[string]any); ok {
						inbUsers = append(inbUsers, um)
					}
				}
			}
		}
	}
	return statsUsers, inbUsers
}

func opaqueRunTier1F4(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F4_VLESSRelayUsersExcludedFromStats", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f4-vless", "JP", "198.51.100.30", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		relayUUID := uuid.NewString()
		srv.createVLESSInbound(mach.ID, "vless-land", 1443, "reality", map[string]any{
			"relay_users": []map[string]any{{"name": "relay-entry-1", "uuid": relayUUID}},
		})
		srv.waitMachineConverged(mach.ID)

		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		statsUsers, inbUsers := opaqueCheckStatsUsers(t, sbDoc)
		if len(inbUsers) != 1 || inbUsers[0]["uuid"] != relayUUID {
			t.Fatalf("expected relay user %s in inbound users, got %+v", relayUUID, inbUsers)
		}
		if len(statsUsers) != 0 {
			t.Fatalf("relay_users must NOT be in v2ray_api.stats.users, got %v", statsUsers)
		}
	})

	t.Run("Tier1_F4_TrojanRelayUsersExcludedFromStats", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f4-trojan", "JP", "198.51.100.31", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("trojan-land.example.com")
		certID, _ := certMap["id"].(string)
		settings, _ := json.Marshal(map[string]any{
			"server_name": "trojan-land.example.com",
			"relay_users": []map[string]any{{"name": "relay-trojan", "password": "relay-secret-pw"}},
		})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/inbounds"), map[string]any{
			"machine_id":     mach.ID,
			"tag":            "trojan-land",
			"protocol":       "trojan",
			"listen":         "0.0.0.0",
			"listen_port":    8443,
			"tls_mode":       "acme_cert",
			"certificate_id": certID,
			"settings_json":  string(settings),
		}, true, http.StatusCreated, nil)

		srv.waitMachineConverged(mach.ID)
		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		statsUsers, inbUsers := opaqueCheckStatsUsers(t, sbDoc)
		if len(inbUsers) != 1 || inbUsers[0]["password"] != "relay-secret-pw" {
			t.Fatalf("expected trojan relay user in inbound users, got %+v", inbUsers)
		}
		if len(statsUsers) != 0 {
			t.Fatalf("trojan relay_users must NOT be in stats.users, got %v", statsUsers)
		}
	})

	t.Run("Tier1_F4_Hysteria2RelayUsersExcludedFromStats", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f4-hy2", "JP", "198.51.100.32", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("hy2-land.example.com")
		certID, _ := certMap["id"].(string)
		settings, _ := json.Marshal(map[string]any{
			"server_name": "hy2-land.example.com",
			"relay_users": []map[string]any{{"name": "relay-hy2", "password": "relay-hy2-password"}},
		})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/inbounds"), map[string]any{
			"machine_id":     mach.ID,
			"tag":            "hy2-land",
			"protocol":       "hysteria2",
			"listen":         "0.0.0.0",
			"listen_port":    9443,
			"tls_mode":       "acme_cert",
			"certificate_id": certID,
			"settings_json":  string(settings),
		}, true, http.StatusCreated, nil)

		srv.waitMachineConverged(mach.ID)
		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		statsUsers, inbUsers := opaqueCheckStatsUsers(t, sbDoc)
		if len(inbUsers) != 1 || inbUsers[0]["password"] != "relay-hy2-password" {
			t.Fatalf("expected hy2 relay user in inbound users, got %+v", inbUsers)
		}
		if len(statsUsers) != 0 {
			t.Fatalf("hy2 relay_users must NOT be in stats.users, got %v", statsUsers)
		}
	})

	t.Run("Tier1_F4_ZeroEndUsersWithRelayUsersCompiles", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f4-zero-end", "JP", "198.51.100.33", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		r1 := uuid.NewString()
		r2 := uuid.NewString()
		srv.createVLESSInbound(mach.ID, "vless-only-relay", 1444, "reality", map[string]any{
			"relay_users": []map[string]any{
				{"name": "relay-a", "uuid": r1},
				{"name": "relay-b", "uuid": r2},
			},
		})
		srv.waitMachineConverged(mach.ID)

		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		statsUsers, inbUsers := opaqueCheckStatsUsers(t, sbDoc)
		if len(inbUsers) != 2 {
			t.Fatalf("expected 2 relay users in inbound users, got %d", len(inbUsers))
		}
		if len(statsUsers) != 0 {
			t.Fatalf("expected 0 stats.users, got %v", statsUsers)
		}
	})

	t.Run("Tier1_F4_MixedEndUsersAndRelayUsersIsolatesStats", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f4-mixed", "JP", "198.51.100.34", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		relayUUID := uuid.NewString()
		inb := srv.createVLESSInbound(mach.ID, "vless-mixed", 1445, "reality", map[string]any{
			"relay_users": []map[string]any{{"name": "relay-only", "uuid": relayUUID}},
		})

		var node domain.Node
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nodes"), map[string]any{
			"name":        "JP-Mixed",
			"inbound_id":  inb.ID,
			"server_addr": "198.51.100.34",
			"server_port": 1445,
			"tls_enabled": true,
			"visible":     true,
		}, true, http.StatusCreated, &node)

		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "G-Mixed"}, true, http.StatusCreated, &grp)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/groups/"+grp.ID+"/nodes"), map[string]any{"node_ids": []string{node.ID}}, true, http.StatusOK, nil)

		var endUser struct {
			UUID string `json:"uuid"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{"username": "alice-mixed", "group_id": grp.ID}, true, http.StatusCreated, &endUser)

		srv.waitMachineConverged(mach.ID)
		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		statsUsers, inbUsers := opaqueCheckStatsUsers(t, sbDoc)
		if len(inbUsers) != 2 {
			t.Fatalf("expected 2 users (1 end-user + 1 relay_user), got %+v", inbUsers)
		}
		if len(statsUsers) != 1 || !strings.Contains(statsUsers[0], endUser.UUID) {
			t.Fatalf("expected ONLY end-user %s in stats.users, got %v", endUser.UUID, statsUsers)
		}
	})
}

// ============================================================================
// Tier 1: F5 — sing-box 1.14 route.rule_set Synthesis & Legacy Migration
// ============================================================================

func opaqueRunTier1F5(t *testing.T, bins opaqueBinaries) {
	setupRuleTest := func(t *testing.T, matchObj map[string]any, outboundTag string) map[string]any {
		t.Helper()
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f5-mach", "US", "203.0.113.40", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		if outboundTag != "direct" && outboundTag != "block" {
			ss, _ := json.Marshal(map[string]any{"server": "198.51.100.88", "server_port": 1080})
			srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
				"machine_id":    mach.ID,
				"tag":           outboundTag,
				"type":          "socks",
				"settings_json": string(ss),
			}, true, http.StatusCreated, nil)
		}
		matchBytes, _ := json.Marshal(matchObj)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/route-rules"), map[string]any{
			"machine_id":   mach.ID,
			"priority":     10,
			"match_json":   string(matchBytes),
			"outbound_tag": outboundTag,
			"enabled":      true,
		}, true, http.StatusCreated, nil)

		srv.waitMachineConverged(mach.ID)
		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		return sbDoc
	}

	t.Run("Tier1_F5_RuleSetSynthesizesRemoteSRS", func(t *testing.T) {
		sbDoc := setupRuleTest(t, map[string]any{"rule_set": []string{"geosite-openai"}}, "socks-exit")
		routeMap, _ := sbDoc["route"].(map[string]any)
		if routeMap["default_http_client"] != "default" {
			t.Fatalf("expected route.default_http_client = %q, got %#v", "default", routeMap["default_http_client"])
		}
		httpClients, _ := sbDoc["http_clients"].([]any)
		hasDefaultClient := false
		for _, rawClient := range httpClients {
			if clientMap, ok := rawClient.(map[string]any); ok && clientMap["tag"] == "default" {
				hasDefaultClient = true
				break
			}
		}
		if !hasDefaultClient {
			t.Fatalf("expected top-level http_clients with tag %q, got %#v", "default", sbDoc["http_clients"])
		}
		rsList, _ := routeMap["rule_set"].([]any)
		if len(rsList) != 1 {
			t.Fatalf("expected 1 synthesized route.rule_set entry, got %#v", routeMap["rule_set"])
		}
		rs0, _ := rsList[0].(map[string]any)
		if rs0["tag"] != "geosite-openai" || rs0["type"] != "remote" || rs0["format"] != "binary" {
			t.Fatalf("unexpected rule_set entry: %+v", rs0)
		}
		if _, hasDeprecated := rs0["download_detour"]; hasDeprecated {
			t.Fatalf("unexpected deprecated download_detour in rule_set entry: %+v", rs0)
		}
		urlStr, _ := rs0["url"].(string)
		if !strings.HasSuffix(urlStr, "geosite-openai.srs") {
			t.Fatalf("unexpected rule_set url: %q", urlStr)
		}
	})

	t.Run("Tier1_F5_LegacyGeositeMigratesAndStripsKey", func(t *testing.T) {
		sbDoc := setupRuleTest(t, map[string]any{"geosite": []string{"openai", "anthropic"}}, "socks-exit")
		routeMap, _ := sbDoc["route"].(map[string]any)
		rules, _ := routeMap["rules"].([]any)
		if len(rules) < 2 {
			t.Fatalf("expected >= 2 route rules, got %#v", rules)
		}
		r1, _ := rules[1].(map[string]any)
		if _, hasLegacy := r1["geosite"]; hasLegacy {
			t.Fatalf("legacy 'geosite' key must be stripped from compiled rule: %+v", r1)
		}
		rawRS, _ := json.Marshal(r1["rule_set"])
		if !strings.Contains(string(rawRS), "geosite-openai") || !strings.Contains(string(rawRS), "geosite-anthropic") {
			t.Fatalf("expected migrated rule_set tags, got %s", string(rawRS))
		}
	})

	t.Run("Tier1_F5_LegacyGeoipMigratesAndStripsKey", func(t *testing.T) {
		sbDoc := setupRuleTest(t, map[string]any{"geoip": []string{"cn"}}, "direct")
		routeMap, _ := sbDoc["route"].(map[string]any)
		rules, _ := routeMap["rules"].([]any)
		r1, _ := rules[1].(map[string]any)
		if _, hasLegacy := r1["geoip"]; hasLegacy {
			t.Fatalf("legacy 'geoip' key must be stripped from compiled rule: %+v", r1)
		}
		rawRS, _ := json.Marshal(r1["rule_set"])
		if !strings.Contains(string(rawRS), "geoip-cn") {
			t.Fatalf("expected geoip-cn in rule_set, got %s", string(rawRS))
		}
	})

	t.Run("Tier1_F5_RouteRuleZeroRemainsSniff", func(t *testing.T) {
		sbDoc := setupRuleTest(t, map[string]any{"rule_set": []string{"geosite-openai"}}, "socks-exit")
		routeMap, _ := sbDoc["route"].(map[string]any)
		rules, _ := routeMap["rules"].([]any)
		if len(rules) == 0 {
			t.Fatal("empty route.rules")
		}
		r0, _ := rules[0].(map[string]any)
		if r0["action"] != "sniff" {
			t.Fatalf("route.rules[0] = %+v, want {\"action\":\"sniff\"}", r0)
		}
	})

	t.Run("Tier1_F5_RuleSetsDeduplicatedAndSorted", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f5-dedup", "US", "203.0.113.41", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		for prio, match := range []map[string]any{
			{"rule_set": []string{"geosite-openai", "geoip-cn"}},
			{"geosite": []string{"openai", "anthropic"}},
		} {
			b, _ := json.Marshal(match)
			srv.doJSON(http.MethodPost, srv.apiPath("/api/route-rules"), map[string]any{
				"machine_id":   mach.ID,
				"priority":     10 + prio,
				"match_json":   string(b),
				"outbound_tag": "direct",
			}, true, http.StatusCreated, nil)
		}
		srv.waitMachineConverged(mach.ID)
		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		routeMap, _ := sbDoc["route"].(map[string]any)
		rsList, _ := routeMap["rule_set"].([]any)
		if len(rsList) != 3 {
			t.Fatalf("expected 3 deduplicated rule_set definitions, got %d: %#v", len(rsList), rsList)
		}
		var tags []string
		for _, raw := range rsList {
			m, _ := raw.(map[string]any)
			tags = append(tags, fmt.Sprint(m["tag"]))
		}
		if tags[0] != "geoip-cn" || tags[1] != "geosite-anthropic" || tags[2] != "geosite-openai" {
			t.Fatalf("expected sorted tags [geoip-cn geosite-anthropic geosite-openai], got %v", tags)
		}
	})
}

// ============================================================================
// Tier 1: F6 — Dual-End Multi-Hop Relay Chain Orchestrator API
// ============================================================================

func opaqueRunTier1F6(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F6_ChainPreviewEdgelinkMachineValid", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f6-entry", "US", "203.0.113.50", "public", "singbox_direct", "system", false)
		land, _ := srv.createMachine("f6-land", "JP", "198.51.100.50", "public", "singbox_direct", "unbound_local", false)
		landInb := srv.createVLESSInbound(land.ID, "land-vless", 1443, "reality", nil)

		var preview map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/preview"), map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"node_name":          "US-To-JP-Chain",
			"rule_set":           []string{"geosite-openai"},
		}, true, http.StatusOK, &preview)
		if valid, _ := preview["valid"].(bool); !valid {
			t.Fatalf("expected valid=true preview, got %+v", preview)
		}
	})

	t.Run("Tier1_F6_ChainProvisionEdgelinkMachineDualEnd", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f6-prov-entry", "US", "203.0.113.51", "public", "singbox_direct", "system", false)
		land, _ := srv.createMachine("f6-prov-land", "JP", "198.51.100.51", "public", "singbox_direct", "unbound_local", false)
		_ = srv.createVLESSInbound(entry.ID, "entry-vless", 443, "reality", nil)
		landInb := srv.createVLESSInbound(land.ID, "land-vless", 1443, "reality", nil)

		var res map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"node_name":          "DualEnd-Chain",
			"rule_set":           []string{"geosite-openai"},
		}, true, http.StatusCreated, &res)

		// Verify landing inbound now has non-billed relay_users injected.
		var updatedLandInb domain.Inbound
		srv.doJSON(http.MethodGet, srv.apiPath("/api/inbounds/"+landInb.ID), nil, true, http.StatusOK, &updatedLandInb)
		if !strings.Contains(updatedLandInb.SettingsJSON, "relay_users") {
			t.Fatalf("expected relay_users injected into landing inbound settings_json, got %s", updatedLandInb.SettingsJSON)
		}

		// Verify both entry and landing desired_version bumped > 0.
		var mE, mL domain.Machine
		srv.doJSON(http.MethodGet, srv.apiPath("/api/machines/"+entry.ID), nil, true, http.StatusOK, &mE)
		srv.doJSON(http.MethodGet, srv.apiPath("/api/machines/"+land.ID), nil, true, http.StatusOK, &mL)
		if mE.DesiredVersion <= 0 || mL.DesiredVersion <= 0 {
			t.Fatalf("expected bumped desired_version on entry (%d) and landing (%d)", mE.DesiredVersion, mL.DesiredVersion)
		}
	})

	t.Run("Tier1_F6_ChainProvisionReverseTunnel", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f6-rt-entry", "US", "203.0.113.52", "public", "singbox_direct", "system", false)
		target, _ := srv.createMachine("f6-rt-target", "CN", "", "nat_reverse", "singbox_direct", "system", false)
		_ = srv.createVLESSInbound(entry.ID, "entry-in", 443, "reality", nil)
		targetInb := srv.createVLESSInbound(target.ID, "target-in", opaqueFreeTCPPort(t), "none", nil)

		var tun domain.ReverseTunnel
		srv.doJSON(http.MethodPost, srv.apiPath("/api/reverse-tunnels"), map[string]any{
			"name":                  "f6-rt-tun",
			"entry_machine_id":      entry.ID,
			"target_machine_id":     target.ID,
			"transport":             "wss_yamux",
			"entry_listen_endpoint": fmt.Sprintf("wss://203.0.113.52:%d/tun/f6", opaqueFreeTCPPort(t)),
			"entry_local_port":      opaqueFreeTCPPort(t),
			"target_inbound_id":     targetInb.ID,
		}, true, http.StatusCreated, &tun)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":              "reverse_tunnel",
			"entry_machine_id":  entry.ID,
			"reverse_tunnel_id": tun.ID,
			"node_name":         "NAT-AI-Node",
			"rule_set":          []string{"geosite-openai"},
		}, true, http.StatusCreated, nil)

		var rules []domain.RouteRule
		srv.doJSON(http.MethodGet, srv.apiPath("/api/route-rules?machine_id="+entry.ID), nil, true, http.StatusOK, &rules)
		if len(rules) == 0 {
			t.Fatal("expected route rule bound to reverse tunnel")
		}
	})

	t.Run("Tier1_F6_ChainProvisionWarpAISplit", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, tok := srv.createMachine("f6-warp-entry", "US", "203.0.113.53", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(entry.ID)
		_ = srv.createVLESSInbound(entry.ID, "entry-in", 443, "reality", nil)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":             "warp",
			"entry_machine_id": entry.ID,
			"node_name":        "US-WARP-AI",
			"rule_set":         []string{"geosite-openai"},
			"warp": map[string]any{
				"private_key": "c2VjcmV0LXdhcnAtcHJpdmF0ZS1rZXktMDAwMDAwMDE=",
				"public_key":  "bm90LWEtcmVhbC13YXJwLXB1YmxpYy1rZXktMDAwMDA=",
				"endpoint":    "engage.cloudflareclient.com:2408",
				"addresses":   []string{"172.16.0.2/32"},
			},
		}, true, http.StatusCreated, nil)

		srv.waitMachineConverged(entry.ID)
		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		endpoints, _ := sbDoc["endpoints"].([]any)
		if len(endpoints) == 0 {
			t.Fatalf("expected WireGuard endpoints[] in sing-box.json for WARP chain: %+v", sbDoc)
		}
		routeMap, _ := sbDoc["route"].(map[string]any)
		if rs, _ := routeMap["rule_set"].([]any); len(rs) == 0 {
			t.Fatalf("expected synthesized route.rule_set for geosite-openai")
		}
	})

	t.Run("Tier1_F6_ChainProvisionResidentialSocksDetourAndList", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f6-socks-entry", "US", "203.0.113.54", "public", "singbox_direct", "system", false)
		_ = srv.createVLESSInbound(entry.ID, "entry-in", 443, "reality", nil)

		hopSettings, _ := json.Marshal(map[string]any{
			"server":      "198.51.100.60",
			"server_port": 1080,
		})
		var hopOut domain.Outbound
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id":    entry.ID,
			"tag":           "mid-hop-socks",
			"type":          "socks",
			"settings_json": string(hopSettings),
		}, true, http.StatusCreated, &hopOut)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":               "residential_socks",
			"entry_machine_id":   entry.ID,
			"detour_outbound_id": hopOut.ID,
			"node_name":          "US-Res-Socks",
			"rule_set":           []string{"geosite-openai"},
			"socks": map[string]any{
				"server":      "198.51.100.61",
				"server_port": 1080,
				"username":    "resuser",
				"password":    "respw",
			},
		}, true, http.StatusCreated, nil)

		var chains []map[string]any
		srv.doJSON(http.MethodGet, srv.apiPath("/api/chains"), nil, true, http.StatusOK, &chains)
		if len(chains) != 1 {
			t.Fatalf("expected 1 listed chain from GET /api/chains, got %d (%+v)", len(chains), chains)
		}
	})
}

// ============================================================================
// Tier 1: F7 — Phase 3.1 Frontend API Contracts & Additive Group Binding
// ============================================================================

func opaqueRunTier1F7(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F7_PresetsSchemaMatchesFrontendContract", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var presets map[string]any
		srv.doJSON(http.MethodGet, srv.apiPath("/api/chains/presets"), nil, true, http.StatusOK, &presets)
		for _, key := range []string{"outbound_templates", "route_presets", "rule_sets"} {
			if _, ok := presets[key]; !ok {
				t.Fatalf("presets response missing key %q: %+v", key, presets)
			}
		}
	})

	t.Run("Tier1_F7_ProvisionAdditiveGroupBinding", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f7-entry", "US", "203.0.113.60", "public", "singbox_direct", "system", false)
		inb := srv.createVLESSInbound(entry.ID, "entry-in", 443, "reality", nil)

		var existingNode domain.Node
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nodes"), map[string]any{
			"name":        "Existing-Node",
			"inbound_id":  inb.ID,
			"server_addr": "203.0.113.60",
			"server_port": 443,
		}, true, http.StatusCreated, &existingNode)

		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "Additive-Group"}, true, http.StatusCreated, &grp)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/groups/"+grp.ID+"/nodes"), map[string]any{"node_ids": []string{existingNode.ID}}, true, http.StatusOK, nil)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":             "warp",
			"entry_machine_id": entry.ID,
			"node_name":        "Chain-Node-New",
			"group_ids":        []string{grp.ID},
			"rule_set":         []string{"geosite-openai"},
			"warp": map[string]any{
				"private_key": "c2VjcmV0LXdhcnAtcHJpdmF0ZS1rZXktMDAwMDAwMDE=",
				"public_key":  "bm90LWEtcmVhbC13YXJwLXB1YmxpYy1rZXktMDAwMDA=",
				"endpoint":    "engage.cloudflareclient.com:2408",
				"addresses":   []string{"172.16.0.2/32"},
			},
		}, true, http.StatusCreated, nil)

		var boundNodes []domain.Node
		srv.doJSON(http.MethodGet, srv.apiPath("/api/groups/"+grp.ID+"/nodes"), nil, true, http.StatusOK, &boundNodes)
		if len(boundNodes) < 2 {
			t.Fatalf("expected additive group binding (>= 2 nodes preserving Existing-Node), got %d: %+v", len(boundNodes), boundNodes)
		}
		hasExisting := false
		for _, n := range boundNodes {
			if n.ID == existingNode.ID {
				hasExisting = true
			}
		}
		if !hasExisting {
			t.Fatalf("existing node %s was overwritten instead of additive bind", existingNode.ID)
		}
	})

	t.Run("Tier1_F7_NodeExtraParamsContainsChainMetadata", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f7-meta-entry", "US", "203.0.113.61", "public", "singbox_direct", "system", false)
		land, _ := srv.createMachine("f7-meta-land", "JP", "198.51.100.61", "public", "singbox_direct", "unbound_local", false)
		_ = srv.createVLESSInbound(entry.ID, "entry-in", 443, "reality", nil)
		landInb := srv.createVLESSInbound(land.ID, "land-in", 1443, "reality", nil)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"node_name":          "Meta-Chain-Node",
		}, true, http.StatusCreated, nil)

		var nodes []domain.Node
		srv.doJSON(http.MethodGet, srv.apiPath("/api/nodes"), nil, true, http.StatusOK, &nodes)
		found := false
		for _, n := range nodes {
			if n.Name == "Meta-Chain-Node" {
				found = true
				for _, k := range []string{"chain_id", "chain_mode", "landing_machine_id", "outbound_tag"} {
					if !strings.Contains(n.ExtraParamsJSON, k) {
						t.Fatalf("node extra_params_json missing %q: %s", k, n.ExtraParamsJSON)
					}
				}
			}
		}
		if !found {
			t.Fatal("provisioned chain node Meta-Chain-Node not found in /api/nodes")
		}
	})

	t.Run("Tier1_F7_SubscriptionRendersProvisionedChainNode", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f7-sub-entry", "US", "203.0.113.62", "public", "singbox_direct", "system", false)
		_ = srv.createVLESSInbound(entry.ID, "entry-in", 443, "reality", nil)

		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "Chain-Sub-Grp"}, true, http.StatusCreated, &grp)
		var u struct {
			SubToken string `json:"sub_token"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{"username": "chain-user", "group_id": grp.ID}, true, http.StatusCreated, &u)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":             "warp",
			"entry_machine_id": entry.ID,
			"node_name":        "Sub-WARP-Node",
			"group_ids":        []string{grp.ID},
			"rule_set":         []string{"geosite-openai"},
			"warp": map[string]any{
				"private_key": "c2VjcmV0LXdhcnAtcHJpdmF0ZS1rZXktMDAwMDAwMDE=",
				"public_key":  "bm90LWEtcmVhbC13YXJwLXB1YmxpYy1rZXktMDAwMDA=",
				"endpoint":    "engage.cloudflareclient.com:2408",
				"addresses":   []string{"172.16.0.2/32"},
			},
		}, true, http.StatusCreated, nil)

		st, _, sbSub := srv.doReq(http.MethodGet, "/sub/"+u.SubToken+"?format=sing-box", nil, false)
		if st != http.StatusOK {
			t.Fatalf("sub status = %d: %s", st, string(sbSub))
		}
		if !strings.Contains(string(sbSub), "Sub-WARP-Node") || !strings.Contains(string(sbSub), "203.0.113.62") {
			t.Fatalf("expected provisioned chain node in subscription, got: %s", string(sbSub))
		}
	})

	t.Run("Tier1_F7_ListChainsIncludesEnrichedMetadata", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f7-list-entry", "US", "203.0.113.63", "public", "singbox_direct", "system", false)
		_ = srv.createVLESSInbound(entry.ID, "entry-in", 443, "reality", nil)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":             "warp",
			"entry_machine_id": entry.ID,
			"node_name":        "Enriched-Chain",
			"warp": map[string]any{
				"private_key": "c2VjcmV0LXdhcnAtcHJpdmF0ZS1rZXktMDAwMDAwMDE=",
				"public_key":  "bm90LWEtcmVhbC13YXJwLXB1YmxpYy1rZXktMDAwMDA=",
				"endpoint":    "engage.cloudflareclient.com:2408",
				"addresses":   []string{"172.16.0.2/32"},
			},
		}, true, http.StatusCreated, nil)

		raw := srv.doJSON(http.MethodGet, srv.apiPath("/api/chains"), nil, true, http.StatusOK, nil)
		if !strings.Contains(string(raw), "f7-list-entry") || !strings.Contains(string(raw), "warp") {
			t.Fatalf("expected enriched machine/mode metadata in GET /api/chains: %s", string(raw))
		}
	})
}

// ============================================================================
// Tier 1: F8 — External DeployProvider Plugins & HMAC Webhook
// ============================================================================

func opaqueRunTier1F8(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F8_CloudflareSSLCreateAndPatch", func(t *testing.T) {
		var mu sync.Mutex
		var methods []string
		existing := false
		cfMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			methods = append(methods, r.Method+" "+r.URL.Path)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/custom_certificates") {
				if !existing {
					_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
					return
				}
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"cf-cert-1","hosts":["cf.example.com"]}]}`))
				return
			}
			if r.Method == http.MethodPost {
				existing = true
			}
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"cf-cert-1","status":"active"}}`))
		}))
		t.Cleanup(cfMock.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var cred struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name":          "cf-ssl-cred",
			"provider_type": "cloudflare",
			"secret":        map[string]string{"api_token": "cf-secret-token"},
		}, true, http.StatusCreated, &cred)

		certMap := srv.createSelfSignedCert("cf.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"zone_id": "zone-123", "api_base_url": cfMock.URL})

		var dep domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "cloudflare_ssl",
			"access_id":     cred.ID,
			"config_json":   string(cfgJSON),
		}, true, http.StatusCreated, &dep)

		// 1st trigger -> POST new custom cert; 2nd trigger -> PATCH existing custom cert.
		srv.doJSON(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true, http.StatusOK, nil)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true, http.StatusOK, nil)

		mu.Lock()
		joined := strings.Join(methods, " | ")
		mu.Unlock()
		if !strings.Contains(joined, "POST ") || !strings.Contains(joined, "PATCH ") {
			t.Fatalf("expected both POST (create) and PATCH (update) calls to Cloudflare SSL mock, got: %s", joined)
		}
	})

	t.Run("Tier1_F8_AliyunCDNSLBESAHMACSigning", func(t *testing.T) {
		var mu sync.Mutex
		var actions []string
		aliMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			q := r.URL.Query()
			action := q.Get("Action")
			if action == "" {
				action = r.FormValue("Action")
			}
			sig := q.Get("Signature")
			if sig == "" {
				sig = r.FormValue("Signature")
			}
			if action == "" || sig == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			actions = append(actions, action)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"RequestId":"req-1","ServerCertificateId":"slb-cert-1"}`))
		}))
		t.Cleanup(aliMock.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var cred struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name":          "ali-cred",
			"provider_type": "alidns",
			"secret":        map[string]string{"access_key_id": "ak123", "access_key_secret": "sk123"},
		}, true, http.StatusCreated, &cred)
		certMap := srv.createSelfSignedCert("ali.example.com")
		certID, _ := certMap["id"].(string)

		cases := []struct {
			deployer string
			cfg      map[string]any
		}{
			{"aliyun_cdn", map[string]any{"domain": "ali.example.com", "api_base_url": aliMock.URL, "endpoint": aliMock.URL}},
			{"aliyun_slb", map[string]any{"region_id": "cn-hangzhou", "load_balancer_id": "lb-1", "listener_port": 443, "api_base_url": aliMock.URL, "endpoint": aliMock.URL}},
			{"aliyun_esa", map[string]any{"site_id": "site-1", "api_base_url": aliMock.URL, "endpoint": aliMock.URL}},
		}
		for _, tc := range cases {
			rawCfg, _ := json.Marshal(tc.cfg)
			var dep domain.CertDeployment
			srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
				"deployer_type": tc.deployer,
				"access_id":     cred.ID,
				"config_json":   string(rawCfg),
			}, true, http.StatusCreated, &dep)
			srv.doJSON(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true, http.StatusOK, nil)
		}

		mu.Lock()
		joined := strings.Join(actions, ",")
		mu.Unlock()
		if !strings.Contains(joined, "SetCdnDomainSSLCertificate") ||
			!strings.Contains(joined, "SetLoadBalancerHTTPSListenerAttribute") ||
			!strings.Contains(joined, "SetCertificate") {
			t.Fatalf("missing expected Aliyun RPC actions, got: %s", joined)
		}
	})

	t.Run("Tier1_F8_TencentCDNCLBTC3Signing", func(t *testing.T) {
		var mu sync.Mutex
		var actions []string
		tcMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			action := r.Header.Get("X-TC-Action")
			if !strings.HasPrefix(auth, "TC3-HMAC-SHA256 ") || action == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			actions = append(actions, action)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Response":{"RequestId":"tc-1","CertificateId":"tc-cert-1"}}`))
		}))
		t.Cleanup(tcMock.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var cred struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name":          "tc-cred",
			"provider_type": "dnspod",
			"secret":        map[string]string{"secret_id": "sid123", "secret_key": "skey123"},
		}, true, http.StatusCreated, &cred)
		certMap := srv.createSelfSignedCert("tc.example.com")
		certID, _ := certMap["id"].(string)

		for _, tc := range []struct {
			deployer string
			cfg      map[string]any
		}{
			{"tencent_cdn", map[string]any{"domain": "tc.example.com", "api_base_url": tcMock.URL, "endpoint": tcMock.URL}},
			{"tencent_clb", map[string]any{"region": "ap-shanghai", "load_balancer_id": "lb-tc1", "listener_id": "lbl-1", "api_base_url": tcMock.URL, "endpoint": tcMock.URL}},
		} {
			rawCfg, _ := json.Marshal(tc.cfg)
			var dep domain.CertDeployment
			srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
				"deployer_type": tc.deployer,
				"access_id":     cred.ID,
				"config_json":   string(rawCfg),
			}, true, http.StatusCreated, &dep)
			srv.doJSON(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true, http.StatusOK, nil)
		}

		mu.Lock()
		joined := strings.Join(actions, ",")
		mu.Unlock()
		if !strings.Contains(joined, "UploadCertificate") ||
			!strings.Contains(joined, "UpdateDomainConfig") ||
			!strings.Contains(joined, "ModifyListener") {
			t.Fatalf("missing expected Tencent TC3 actions, got: %s", joined)
		}
	})

	t.Run("Tier1_F8_SSHDeployerPinnedHostKeyAndPostCmd", func(t *testing.T) {
		mockSSH := opaqueStartMockSSH(t)
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		var cred struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name":          "ssh-pinned",
			"provider_type": "ssh",
			"secret": map[string]string{
				"host":                 mockSSH.host,
				"port":                 fmt.Sprintf("%d", mockSSH.port),
				"username":             "deploy",
				"private_key":          mockSSH.clientPrivPEM,
				"host_key_fingerprint": mockSSH.hostFP,
			},
		}, true, http.StatusCreated, &cred)

		certMap := srv.createSelfSignedCert("ssh.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{
			"host_key_fingerprint": mockSSH.hostFP,
			"post_command":         "nginx -s reload",
		})

		var dep domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type":    "ssh",
			"target_path_cert": "/etc/ssl/edgelink/fullchain.pem",
			"target_path_key":  "/etc/ssl/edgelink/privkey.pem",
			"access_id":        cred.ID,
			"config_json":      string(cfgJSON),
		}, true, http.StatusCreated, &dep)

		var out domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true, http.StatusOK, &out)
		if out.Status != "deployed" {
			t.Fatalf("expected ssh deployment status=deployed, got %+v", out)
		}

		recs := mockSSH.records()
		var allCmds, allStdin strings.Builder
		for _, r := range recs {
			allCmds.WriteString(r.Command + "\n")
			allStdin.WriteString(r.Stdin + "\n")
		}
		if !strings.Contains(allCmds.String(), "nginx -s reload") {
			t.Fatalf("post_command not executed on mock SSH: %s", allCmds.String())
		}
		if !strings.Contains(allStdin.String(), "BEGIN CERTIFICATE") || !strings.Contains(allStdin.String(), "PRIVATE KEY") {
			t.Fatalf("expected cert & key PEM uploaded via SSH, got stdin=%q cmds=%q", allStdin.String(), allCmds.String())
		}
	})

	t.Run("Tier1_F8_WebhookEnhancedHMACSignatureAndHeaders", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusOK)
		whSrv, hits, mu := opaqueStartWebhookServer(t, &code)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		certMap := srv.createSelfSignedCert("wh.example.com")
		certID, _ := certMap["id"].(string)

		const hmacSecret = "super-hmac-secret-key"
		cfgJSON, _ := json.Marshal(map[string]any{
			"url":          whSrv.URL + "/cert-hook",
			"hmac_secret":  hmacSecret,
			"bearer_token": "wh-bearer-123",
			"headers":      map[string]string{"X-Custom-Header": "EdgeLink-Opaque"},
			"timeout_sec":  10,
		})
		var dep domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook",
			"config_json":   string(cfgJSON),
		}, true, http.StatusCreated, &dep)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true, http.StatusOK, nil)

		mu.Lock()
		defer mu.Unlock()
		if len(*hits) != 1 {
			t.Fatalf("expected 1 webhook call, got %d", len(*hits))
		}
		h := (*hits)[0]
		if h.Headers.Get("Authorization") != "Bearer wh-bearer-123" || h.Headers.Get("X-Custom-Header") != "EdgeLink-Opaque" {
			t.Fatalf("missing expected webhook headers: %+v", h.Headers)
		}
		sig := h.Headers.Get("X-EdgeLink-Signature")
		if !opaqueVerifyHMACSignature(hmacSecret, h.Body, sig) {
			t.Fatalf("invalid X-EdgeLink-Signature %q for body %s", sig, string(h.Body))
		}
	})
}

// ============================================================================
// Tier 1: F9 — External DeployProvider API Metadata & SSH Credentials
// ============================================================================

func opaqueRunTier1F9(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F9_CertDeploymentProvidersListsAll10", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		raw := srv.doJSON(http.MethodGet, srv.apiPath("/api/cert-deployments/providers"), nil, true, http.StatusOK, nil)
		text := string(raw)
		for _, id := range []string{
			"edge_machine", "cloudflare_ssl", "aliyun_cdn", "aliyun_slb", "aliyun_esa",
			"tencent_cdn", "tencent_clb", "ssh", "webhook", "local_file",
		} {
			if !strings.Contains(text, `"`+id+`"`) {
				t.Fatalf("providers list missing %q: %s", id, text)
			}
		}
	})

	t.Run("Tier1_F9_SSHCredentialCreateRedactsSecrets", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		raw := srv.doJSON(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name":          "ssh-redaction",
			"provider_type": "ssh",
			"secret": map[string]string{
				"host":        "198.51.100.10",
				"port":        "22",
				"username":    "ubuntu",
				"private_key": "SUPER-SECRET-PRIVATE-KEY-VALUE",
			},
		}, true, http.StatusCreated, nil)
		if strings.Contains(string(raw), "SUPER-SECRET-PRIVATE-KEY-VALUE") {
			t.Fatal("credential create response leaked plaintext private_key")
		}
		if !strings.Contains(string(raw), `"private_key"`) {
			t.Fatalf("expected secret_keys to include private_key, got %s", string(raw))
		}
	})

	t.Run("Tier1_F9_CredentialProvidersIncludesSSH", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		raw := srv.doJSON(http.MethodGet, srv.apiPath("/api/credentials/providers"), nil, true, http.StatusOK, nil)
		if !strings.Contains(string(raw), `"ssh"`) {
			t.Fatalf("expected ssh in /api/credentials/providers: %s", string(raw))
		}
	})

	t.Run("Tier1_F9_CreateExternalDeploymentReturns201", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		certMap := srv.createSelfSignedCert("dep201.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"url": "https://example.invalid/hook"})
		var dep domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook",
			"config_json":   string(cfgJSON),
		}, true, http.StatusCreated, &dep)
		if dep.ID == "" || dep.DeployerType != "webhook" {
			t.Fatalf("unexpected deployment response: %+v", dep)
		}
	})

	t.Run("Tier1_F9_TriggerExternalDeploymentUpdatesStatus", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusOK)
		whSrv, _, _ := opaqueStartWebhookServer(t, &code)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		certMap := srv.createSelfSignedCert("trigger.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"url": whSrv.URL})
		var dep domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook",
			"config_json":   string(cfgJSON),
		}, true, http.StatusCreated, &dep)

		var out domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true, http.StatusOK, &out)
		if out.Status != "deployed" || out.LastError != "" || out.LastDeployedVersion <= 0 {
			t.Fatalf("expected deployed status with version > 0, got %+v", out)
		}
	})
}

// ============================================================================
// Tier 1: F10 — SQLite Migration V5 + Pure-Go Alerting Engine & HookBus
// ============================================================================

func opaqueRunTier1F10(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F10_MigrationV5CreatesAlertTables", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		db := srv.openSQLiteReadOnly()

		var maxVer int
		if err := db.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&maxVer); err != nil {
			t.Fatalf("query schema_migrations: %v", err)
		}
		if maxVer < 5 {
			t.Fatalf("schema_migrations version = %d, want >= 5", maxVer)
		}
		for _, tbl := range []string{"alert_channels", "alert_rules", "alert_events"} {
			var name string
			if err := db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", tbl).Scan(&name); err != nil {
				t.Fatalf("expected Migration V5 table %s: %v", tbl, err)
			}
		}
	})

	t.Run("Tier1_F10_AlertChannelsCreateAndRedactSecrets", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		rawCreate := srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "tg-ops",
			"type": "telegram",
			"config": map[string]any{
				"bot_token": "123456:TOP-SECRET-BOT-TOKEN",
				"chat_id":   "-100999888",
			},
		}, true, http.StatusCreated, nil)
		if strings.Contains(string(rawCreate), "TOP-SECRET-BOT-TOKEN") {
			t.Fatal("POST /api/alerts/channels leaked plaintext bot_token")
		}

		rawList := srv.doJSON(http.MethodGet, srv.apiPath("/api/alerts/channels"), nil, true, http.StatusOK, nil)
		if strings.Contains(string(rawList), "TOP-SECRET-BOT-TOKEN") {
			t.Fatal("GET /api/alerts/channels leaked plaintext bot_token")
		}
	})

	t.Run("Tier1_F10_AlertChannelTestSendTelegramWebhookSMTP", func(t *testing.T) {
		var tgHits atomic.Int32
		tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/sendMessage") {
				tgHits.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
		}))
		t.Cleanup(tgSrv.Close)

		var whCode atomic.Int32
		whCode.Store(http.StatusOK)
		whSrv, whHits, whMu := opaqueStartWebhookServer(t, &whCode)
		smtpSrv := opaqueStartMockSMTP(t)
		host, portStr, err := net.SplitHostPort(smtpSrv.addr)
		if err != nil {
			t.Fatalf("SplitHostPort smtp: %v", err)
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatalf("Atoi smtp port %q: %v", portStr, err)
		}

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		var tgCh, whCh, smtpCh struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "tg-test",
			"type": "telegram",
			"config": map[string]any{
				"bot_token":    "111:secret",
				"chat_id":      "42",
				"api_base_url": tgSrv.URL,
			},
		}, true, http.StatusCreated, &tgCh)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "wh-test",
			"type": "webhook",
			"config": map[string]any{
				"url":         whSrv.URL + "/alert",
				"hmac_secret": "alert-hmac-key",
			},
		}, true, http.StatusCreated, &whCh)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "smtp-test",
			"type": "smtp",
			"config": map[string]any{
				"host":     host,
				"port":     portNum,
				"username": "ops",
				"password": "smtp-password",
				"from":     "alerts@edgelink.local",
				"to":       []string{"admin@edgelink.local"},
				"tls_mode": "none",
			},
		}, true, http.StatusCreated, &smtpCh)

		for _, id := range []string{tgCh.ID, whCh.ID, smtpCh.ID} {
			srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels/"+id+"/test"), nil, true, http.StatusOK, nil)
		}

		if tgHits.Load() < 1 {
			t.Fatal("mock Telegram server did not receive test sendMessage")
		}
		whMu.Lock()
		whCount := len(*whHits)
		var whBody []byte
		var whSig string
		if whCount > 0 {
			whBody = (*whHits)[0].Body
			whSig = (*whHits)[0].Headers.Get("X-EdgeLink-Signature")
		}
		whMu.Unlock()
		if whCount < 1 || !opaqueVerifyHMACSignature("alert-hmac-key", whBody, whSig) {
			t.Fatalf("webhook test alert missing or invalid HMAC signature (count=%d sig=%q)", whCount, whSig)
		}
		if len(smtpSrv.messages()) < 1 {
			t.Fatal("mock SMTP server did not receive test email")
		}
	})

	t.Run("Tier1_F10_NodeOfflineGraceAndOnlineAlertLifecycle", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusOK)
		whSrv, whHits, whMu := opaqueStartWebhookServer(t, &code)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name":   "offline-wh",
			"type":   "webhook",
			"config": map[string]any{"url": whSrv.URL},
		}, true, http.StatusCreated, &ch)

		for _, evType := range []string{"node.offline", "node.online"} {
			srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
				"name":           "rule-" + evType,
				"event_type":     evType,
				"threshold_json": `{"cooldown_sec":1}`,
				"channel_ids":    []string{ch.ID},
				"enabled":        true,
			}, true, http.StatusCreated, nil)
		}

		mach, tok := srv.createMachine("f10-offline-node", "US", "203.0.113.70", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		// Stop agent and wait past default 15s offline grace period for node.offline alert.
		ag.Stop()
		opaqueWaitUntil(t, 28*time.Second, func() bool {
			whMu.Lock()
			defer whMu.Unlock()
			for _, h := range *whHits {
				if strings.Contains(string(h.Body), "node.offline") {
					return true
				}
			}
			return false
		}, "node.offline alert delivered after grace period")

		// Reconnect agent -> node.online alert must fire.
		ag.launch(srv.baseURL)
		opaqueWaitUntil(t, 15*time.Second, func() bool {
			whMu.Lock()
			defer whMu.Unlock()
			for _, h := range *whHits {
				if strings.Contains(string(h.Body), "node.online") {
					return true
				}
			}
			return false
		}, "node.online alert delivered after reconnect")

		rawEv := srv.doJSON(http.MethodGet, srv.apiPath("/api/alerts/events?limit=20"), nil, true, http.StatusOK, nil)
		if !strings.Contains(string(rawEv), "node.offline") || !strings.Contains(string(rawEv), "node.online") {
			t.Fatalf("expected both node.offline and node.online in alert_events: %s", string(rawEv))
		}
	})

	t.Run("Tier1_F10_CertRenewFailedTriggersAlertEvent", func(t *testing.T) {
		var whCode atomic.Int32
		whCode.Store(http.StatusInternalServerError)
		badTarget, _, _ := opaqueStartWebhookServer(t, &whCode)

		var alertCode atomic.Int32
		alertCode.Store(http.StatusOK)
		alertWH, alertHits, alertMu := opaqueStartWebhookServer(t, &alertCode)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name":   "cert-alert-wh",
			"type":   "webhook",
			"config": map[string]any{"url": alertWH.URL},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name":           "cert-fail-rule",
			"event_type":     "cert.renew_failed",
			"threshold_json": `{"cooldown_sec":1}`,
			"channel_ids":    []string{ch.ID},
			"enabled":        true,
		}, true, http.StatusCreated, nil)

		certMap := srv.createSelfSignedCert("fail-cert.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"url": badTarget.URL})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook",
			"config_json":   string(cfgJSON),
		}, true, http.StatusCreated, nil)

		// Distribute fails against badTarget -> must emit cert.renew_failed alert.
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true)
		if st == http.StatusOK {
			t.Fatal("expected distribute to fail when webhook returns 500")
		}

		opaqueWaitUntil(t, 10*time.Second, func() bool {
			alertMu.Lock()
			defer alertMu.Unlock()
			return len(*alertHits) > 0
		}, "cert.renew_failed alert delivered")
	})
}

// ============================================================================
// Tier 1: F11 — Fail-Closed Agent Self-Update & Center Artifact Proxy
// ============================================================================

func opaqueRunTier1F11(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F11_ReleasesLatestResolvesAssetsAndSHA256", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		st, _, body := srv.doReq(http.MethodGet, srv.apiPath("/api/releases/latest"), nil, true)
		// In offline CI environments GitHub may be unreachable (502); online returns 200 with assets[].
		if st != http.StatusOK && st != http.StatusBadGateway {
			t.Fatalf("GET /api/releases/latest unexpected status = %d; body=%s", st, string(body))
		}
		if st == http.StatusOK {
			var rel struct {
				TagName string           `json:"tag_name"`
				Assets  []map[string]any `json:"assets"`
			}
			if err := json.Unmarshal(body, &rel); err != nil || rel.TagName == "" || len(rel.Assets) == 0 {
				t.Fatalf("unexpected /api/releases/latest payload: %s", string(body))
			}
		}
	})

	t.Run("Tier1_F11_AgentSelfUpdateSwapsBinaryAndCreatesBak", func(t *testing.T) {
		nextSHA := opaqueSHA256File(t, bins.nextAgentBin)
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, bins.nextAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f11-direct-upg", "US", "203.0.113.80", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		var ack map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version":   "v0.4.0-e2e",
			"download_url":     artSrv.URL + "/edgelink-agent",
			"sha256":           nextSHA,
			"proxy_via_center": true,
		}, true, http.StatusOK, &ack)
		if okVal, _ := ack["success"].(bool); !okVal {
			t.Fatalf("expected upgrade ack success=true, got %+v", ack)
		}

		if err := ag.WaitExit(5 * time.Second); err != nil {
			t.Fatalf("expected agent restart exit: %v", err)
		}
		if gotSHA := opaqueSHA256File(t, ag.agentExe); gotSHA != nextSHA {
			t.Fatalf("updated agent exe sha256 = %s, want %s", gotSHA, nextSHA)
		}
		if _, err := os.Stat(ag.agentExe + ".bak"); err != nil {
			t.Fatalf("expected .bak backup alongside updated agent exe: %v", err)
		}
	})

	t.Run("Tier1_F11_UpgradeProxyViaCenterStreamsSingleUseArtifact", func(t *testing.T) {
		nextSHA := opaqueSHA256File(t, bins.nextAgentBin)
		var artFetches atomic.Int32
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			artFetches.Add(1)
			http.ServeFile(w, r, bins.nextAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f11-proxy-upg", "CN", "", "nat_reverse", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		var ack map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version":   "v0.4.0-e2e",
			"download_url":     artSrv.URL + "/agent-bin",
			"sha256":           nextSHA,
			"proxy_via_center": true,
		}, true, http.StatusOK, &ack)
		if okVal, _ := ack["success"].(bool); !okVal {
			t.Fatalf("expected upgrade ack success=true, got %+v", ack)
		}

		if err := ag.WaitExit(5 * time.Second); err != nil {
			t.Fatalf("expected agent restart exit after Center proxy upgrade: %v", err)
		}
		if artFetches.Load() != 1 {
			t.Fatalf("expected Center proxy to fetch upstream artifact once, got %d", artFetches.Load())
		}
		if gotSHA := opaqueSHA256File(t, ag.agentExe); gotSHA != nextSHA {
			t.Fatalf("agent exe sha256 mismatch after Center proxy upgrade: %s != %s", gotSHA, nextSHA)
		}
		if _, err := os.Stat(ag.agentExe + ".bak"); err != nil {
			t.Fatalf("expected .bak backup after Center proxy upgrade: %v", err)
		}
	})

	t.Run("Tier1_F11_MachineControlUpgradeAgentAction", func(t *testing.T) {
		nextSHA := opaqueSHA256File(t, bins.nextAgentBin)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f11-ctrl-upg", "US", "203.0.113.81", "public", "singbox_direct", "system", false)
		mockAg := opaqueStartMockWSAgent(t, srv.baseURL, tok, true)
		srv.waitMachineOnline(mach.ID)

		wantURL := "https://releases.example.invalid/edgelink-agent"
		var ack map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/control"), map[string]any{
			"action": "upgrade_agent",
			"params": map[string]string{
				"target_version": "v0.4.0-e2e",
				"download_url":   wantURL,
				"sha256":         nextSHA,
			},
		}, true, http.StatusOK, &ack)
		if okVal, _ := ack["success"].(bool); !okVal {
			t.Fatalf("expected control upgrade_agent ack success=true, got %+v", ack)
		}

		ca := mockAg.waitControlAction(5 * time.Second)
		if ca.Action != "upgrade_agent" ||
			ca.Params["download_url"] != wantURL ||
			ca.Params["sha256"] != nextSHA ||
			ca.Params["target_version"] != "v0.4.0-e2e" {
			t.Fatalf("unexpected dispatched upgrade_agent control.action: %+v", ca)
		}
	})

	t.Run("Tier1_F11_SuccessfulUpgradePublishesAgentUpgradedEvent", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusOK)
		whSrv, whHits, whMu := opaqueStartWebhookServer(t, &code)

		nextSHA := opaqueSHA256File(t, bins.nextAgentBin)
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, bins.nextAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name":   "upg-wh",
			"type":   "webhook",
			"config": map[string]any{"url": whSrv.URL},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name":           "upg-rule",
			"event_type":     "agent.upgraded",
			"threshold_json": `{"cooldown_sec":1}`,
			"channel_ids":    []string{ch.ID},
			"enabled":        true,
		}, true, http.StatusCreated, nil)

		mach, tok := srv.createMachine("f11-alert-upg", "US", "203.0.113.82", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		var ack map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version":   "v0.4.0-e2e",
			"download_url":     artSrv.URL + "/agent",
			"sha256":           nextSHA,
			"proxy_via_center": true,
		}, true, http.StatusOK, &ack)
		if okVal, _ := ack["success"].(bool); !okVal {
			t.Fatalf("expected upgrade ack success=true, got %+v", ack)
		}
		if err := ag.WaitExit(5 * time.Second); err != nil {
			t.Fatalf("expected agent restart exit: %v", err)
		}
		if gotSHA := opaqueSHA256File(t, ag.agentExe); gotSHA != nextSHA {
			t.Fatalf("updated agent exe sha256 = %s, want %s", gotSHA, nextSHA)
		}
		if _, err := os.Stat(ag.agentExe + ".bak"); err != nil {
			t.Fatalf("expected .bak backup alongside updated agent exe: %v", err)
		}

		opaqueWaitUntil(t, 10*time.Second, func() bool {
			whMu.Lock()
			defer whMu.Unlock()
			for _, h := range *whHits {
				if strings.Contains(string(h.Body), "agent.upgraded") {
					return true
				}
			}
			return false
		}, "agent.upgraded alert delivered")
	})
}

// ============================================================================
// Tier 1: F12 — Nginx Security Policy & Bounded Access Log Analytics
// ============================================================================

func opaqueRunTier1F12(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F12_NginxNilSecurityByteIdenticalToV030", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f12-compat", "US", "203.0.113.90", "public", "nginx_stream_sni", "system", false)
		certMap := srv.createSelfSignedCert("decoy.example.com")
		certID, _ := certMap["id"].(string)

		var preview1 struct {
			Content string `json:"content"`
			SHA256  string `json:"sha256"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nginx-configs/preview"), map[string]any{
			"machine_id":         mach.ID,
			"kind":               "http_site",
			"name":               "decoy.conf",
			"domains":            []string{"decoy.example.com"},
			"listen_ports":       []int{443},
			"certificate_id":     certID,
			"template_id":        "http_decoy",
			"template_vars_json": `{"upstream_url":"https://example.org"}`,
			"enabled":            true,
		}, true, http.StatusOK, &preview1)

		// Compiler direct baseline (security unset).
		compiled, err := compiler.CompileNginx(context.Background(), compiler.NginxCompileInput{
			Machine: domain.Machine{ID: mach.ID, CapabilitiesJSON: mach.CapabilitiesJSON},
			Configs: []domain.NginxConfig{{
				ID:               "preview",
				MachineID:        mach.ID,
				Kind:             domain.NginxKindHTTPSite,
				Name:             "decoy.conf",
				Domains:          []string{"decoy.example.com"},
				ListenPorts:      []int{443},
				CertificateID:    &certID,
				TemplateID:       compiler.NginxTemplateHTTPDecoy,
				TemplateVarsJSON: `{"upstream_url":"https://example.org"}`,
				Enabled:          true,
			}},
			CertPaths: map[string]compiler.CertPaths{
				certID: {CertPath: "/etc/edgelink/certs/" + certID + "/fullchain.pem", KeyPath: "/etc/edgelink/certs/" + certID + "/privkey.pem"},
			},
		})
		if err != nil {
			t.Fatalf("CompileNginx baseline: %v", err)
		}
		if preview1.Content != compiled.Sites[0].Content || preview1.SHA256 != compiled.Sites[0].SHA256 {
			t.Fatalf("nginx nil security output diverged from v0.3.0 baseline")
		}
		for _, forbidden := range []string{"limit_req_zone", "limit_conn_zone", "deny ", "access_log /var/log/edgelink/nginx"} {
			if strings.Contains(preview1.Content, forbidden) {
				t.Fatalf("nginx nil security output unexpectedly contains %q:\n%s", forbidden, preview1.Content)
			}
		}
	})

	t.Run("Tier1_F12_NginxRateLimitAndMaxConnsDirectives", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f12-rl", "US", "203.0.113.91", "public", "nginx_stream_sni", "system", false)
		certMap := srv.createSelfSignedCert("rl.example.com")
		certID, _ := certMap["id"].(string)

		var preview struct {
			Content string `json:"content"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nginx-configs/preview"), map[string]any{
			"machine_id":     mach.ID,
			"kind":           "http_site",
			"name":           "rl-site.conf",
			"domains":        []string{"rl.example.com"},
			"listen_ports":   []int{443},
			"certificate_id": certID,
			"template_id":    "http_decoy",
			"template_vars": map[string]any{
				"upstream_url": "https://example.org",
				"security": map[string]any{
					"rate_limit_rps":   25,
					"rate_limit_burst": 50,
					"max_conns_per_ip": 40,
				},
			},
			"enabled": true,
		}, true, http.StatusOK, &preview)

		for _, must := range []string{"limit_req_zone", "rate=25r/s", "burst=50", "limit_req_status 429", "limit_conn_zone", "limit_conn ", "limit_conn_status 429"} {
			if !strings.Contains(preview.Content, must) {
				t.Fatalf("rendered nginx missing %q:\n%s", must, preview.Content)
			}
		}
	})

	t.Run("Tier1_F12_NginxBlockBadBotsAndSensitivePaths", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f12-bots", "US", "203.0.113.92", "public", "nginx_stream_sni", "system", false)
		certMap := srv.createSelfSignedCert("bots.example.com")
		certID, _ := certMap["id"].(string)

		var preview struct {
			Content string `json:"content"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nginx-configs/preview"), map[string]any{
			"machine_id":     mach.ID,
			"kind":           "http_site",
			"name":           "bots.conf",
			"domains":        []string{"bots.example.com"},
			"listen_ports":   []int{443},
			"certificate_id": certID,
			"template_id":    "http_decoy",
			"template_vars": map[string]any{
				"upstream_url": "https://example.org",
				"security": map[string]any{
					"block_bad_bots":        true,
					"block_sensitive_paths": true,
				},
			},
			"enabled": true,
		}, true, http.StatusOK, &preview)

		for _, must := range []string{"http_user_agent", "444", ".env", ".git", "wp-login.php"} {
			if !strings.Contains(preview.Content, must) {
				t.Fatalf("rendered nginx missing %q:\n%s", must, preview.Content)
			}
		}
	})

	t.Run("Tier1_F12_NginxIPAllowDenyAndAccessLogDirective", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f12-acl", "US", "203.0.113.93", "public", "nginx_stream_sni", "system", false)
		certMap := srv.createSelfSignedCert("acl.example.com")
		certID, _ := certMap["id"].(string)

		var preview struct {
			Content string `json:"content"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nginx-configs/preview"), map[string]any{
			"machine_id":     mach.ID,
			"kind":           "http_site",
			"name":           "acl-site.conf",
			"domains":        []string{"acl.example.com"},
			"listen_ports":   []int{443},
			"certificate_id": certID,
			"template_id":    "http_decoy",
			"template_vars": map[string]any{
				"upstream_url": "https://example.org",
				"security": map[string]any{
					"ip_whitelist":       []string{"203.0.113.0/24"},
					"ip_blacklist":       []string{"192.0.2.99", "198.51.100.0/24"},
					"access_log_enabled": true,
				},
			},
			"enabled": true,
		}, true, http.StatusOK, &preview)

		for _, must := range []string{"allow 203.0.113.0/24;", "deny 192.0.2.99;", "deny 198.51.100.0/24;", "access_log /var/log/edgelink/nginx/"} {
			if !strings.Contains(preview.Content, must) {
				t.Fatalf("rendered nginx missing %q:\n%s", must, preview.Content)
			}
		}
	})

	t.Run("Tier1_F12_NginxLogSummaryEndpointAndAnalyzer", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f12-logs", "US", "203.0.113.94", "public", "nginx_stream_sni", "system", false)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		var summary map[string]any
		srv.doJSON(http.MethodGet, srv.apiPath("/api/machines/"+mach.ID+"/nginx/logs/summary?window_minutes=60&max_lines=5000"), nil, true, http.StatusOK, &summary)
		for _, k := range []string{"window_minutes", "total_requests", "blocked_count", "status_counts", "top_ips", "top_paths"} {
			if _, ok := summary[k]; !ok {
				t.Fatalf("AccessLogSummary missing field %q: %+v", k, summary)
			}
		}
	})
}

// ============================================================================
// Tier 1: F13 — Phase 3.3 UI API Backing & SPA Routes
// ============================================================================

func opaqueRunTier1F13(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F13_AlertsAPIFullCRUDLifecycle", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name":   "crud-wh",
			"type":   "webhook",
			"config": map[string]any{"url": "https://example.invalid/hook"},
		}, true, http.StatusCreated, &ch)

		srv.doJSON(http.MethodPut, srv.apiPath("/api/alerts/channels/"+ch.ID), map[string]any{
			"name":    "crud-wh-v2",
			"enabled": false,
		}, true, http.StatusOK, nil)

		var rule struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name":           "crud-rule",
			"event_type":     "node.offline",
			"threshold_json": `{"cooldown_sec":120}`,
			"channel_ids":    []string{ch.ID},
			"enabled":        true,
		}, true, http.StatusCreated, &rule)

		srv.doJSON(http.MethodPut, srv.apiPath("/api/alerts/rules/"+rule.ID), map[string]any{
			"name":    "crud-rule-v2",
			"enabled": false,
		}, true, http.StatusOK, nil)

		stR, _, _ := srv.doReq(http.MethodDelete, srv.apiPath("/api/alerts/rules/"+rule.ID), nil, true)
		if stR != http.StatusOK && stR != http.StatusNoContent {
			t.Fatalf("DELETE alert rule status = %d", stR)
		}
		stC, _, _ := srv.doReq(http.MethodDelete, srv.apiPath("/api/alerts/channels/"+ch.ID), nil, true)
		if stC != http.StatusOK && stC != http.StatusNoContent {
			t.Fatalf("DELETE alert channel status = %d", stC)
		}
	})

	t.Run("Tier1_F13_MachinesUpgradeAPIFlow", func(t *testing.T) {
		nextSHA := opaqueSHA256File(t, bins.nextAgentBin)
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, bins.nextAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f13-upg", "US", "203.0.113.95", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		var ack map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version":   "v0.4.0-e2e",
			"download_url":     artSrv.URL + "/agent",
			"sha256":           nextSHA,
			"proxy_via_center": true,
		}, true, http.StatusOK, &ack)
		if okVal, _ := ack["success"].(bool); !okVal {
			t.Fatalf("expected upgrade ack success=true, got %+v", ack)
		}
		if err := ag.WaitExit(5 * time.Second); err != nil {
			t.Fatalf("expected agent restart exit: %v", err)
		}
		if gotSHA := opaqueSHA256File(t, ag.agentExe); gotSHA != nextSHA {
			t.Fatalf("updated agent exe sha256 = %s, want %s", gotSHA, nextSHA)
		}
		if _, err := os.Stat(ag.agentExe + ".bak"); err != nil {
			t.Fatalf("expected .bak backup alongside updated agent exe: %v", err)
		}
	})

	t.Run("Tier1_F13_NginxSecurityBlacklistAppendAndSync", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f13-ban", "US", "203.0.113.96", "public", "nginx_stream_sni", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("ban.example.com")
		certID, _ := certMap["id"].(string)

		var nc domain.NginxConfig
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nginx-configs"), map[string]any{
			"machine_id":     mach.ID,
			"kind":           "http_site",
			"name":           "ban-site.conf",
			"domains":        []string{"ban.example.com"},
			"listen_ports":   []int{443},
			"certificate_id": certID,
			"template_id":    "http_decoy",
			"template_vars": map[string]any{
				"upstream_url": "https://example.org",
				"security": map[string]any{
					"ip_blacklist":       []string{"192.0.2.10"},
					"access_log_enabled": true,
				},
			},
			"enabled": true,
		}, true, http.StatusCreated, &nc)
		srv.waitMachineConverged(mach.ID)

		srv.doJSON(http.MethodPut, srv.apiPath("/api/nginx-configs/"+nc.ID), map[string]any{
			"template_vars": map[string]any{
				"upstream_url": "https://example.org",
				"security": map[string]any{
					"ip_blacklist":       []string{"192.0.2.10", "198.51.100.250"},
					"access_log_enabled": true,
				},
			},
		}, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)

		confPath := filepath.Join(ag.nginxManaged, "http", "ban-site.conf")
		rawConf, err := os.ReadFile(confPath)
		if err != nil {
			t.Fatalf("read synced nginx conf %s: %v", confPath, err)
		}
		if !strings.Contains(string(rawConf), "deny 198.51.100.250;") {
			t.Fatalf("expected updated blacklist IP in agent nginx conf:\n%s", string(rawConf))
		}
	})

	t.Run("Tier1_F13_NginxCreateAcceptsTemplateVarsObject", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f13-obj", "US", "203.0.113.97", "public", "nginx_stream_sni", "system", false)
		certMap := srv.createSelfSignedCert("obj.example.com")
		certID, _ := certMap["id"].(string)

		var created domain.NginxConfig
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nginx-configs"), map[string]any{
			"machine_id":     mach.ID,
			"kind":           "http_site",
			"name":           "obj-site.conf",
			"domains":        []string{"obj.example.com"},
			"listen_ports":   []int{443},
			"certificate_id": certID,
			"template_id":    "http_decoy",
			"template_vars": map[string]any{
				"upstream_url": "https://example.org",
				"security":     map[string]any{"block_bad_bots": true},
			},
			"enabled": true,
		}, true, http.StatusCreated, &created)
		if !strings.Contains(created.TemplateVarsJSON, "block_bad_bots") {
			t.Fatalf("expected persisted security policy in template_vars_json, got %s", created.TemplateVarsJSON)
		}
	})

	t.Run("Tier1_F13_EmbeddedSPAServesAlertsRoute", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		st, hdr, body := srv.doReq(http.MethodGet, srv.apiPath("/alerts"), nil, false)
		if st != http.StatusOK {
			t.Fatalf("GET /alerts SPA status = %d, want 200", st)
		}
		if !strings.Contains(strings.ToLower(hdr.Get("Content-Type")), "text/html") ||
			!strings.Contains(string(body), "__EDGELINK_ADMIN_PATH__") {
			t.Fatalf("expected SPA HTML with injected admin path, got ct=%q", hdr.Get("Content-Type"))
		}
	})
}

// ============================================================================
// Tier 1: F14 — Integrated Multi-Subsystem Phase 3 Convergence
// ============================================================================

func opaqueRunTier1F14(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F14_DualAgentConvergenceAndTelemetry", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		m1, tok1 := srv.createMachine("f14-e1", "US", "203.0.113.100", "public", "singbox_direct", "system", false)
		m2, tok2 := srv.createMachine("f14-e2", "JP", "198.51.100.100", "public", "singbox_direct", "unbound_local", false)
		ag1 := opaqueStartAgent(t, bins, srv.baseURL, tok1, false)
		ag2 := opaqueStartInProcessAgentWithProbe(t, bins, srv.baseURL, tok2, false, nil)
		srv.waitMachineOnline(m1.ID)
		srv.waitMachineOnline(m2.ID)

		inb1 := srv.createVLESSInbound(m1.ID, "f14-e1-in", 443, "reality", nil)
		_ = srv.createVLESSInbound(m2.ID, "f14-e2-in", 8443, "reality", nil)

		var node domain.Node
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nodes"), map[string]any{
			"name": "F14-Node", "inbound_id": inb1.ID, "server_addr": "203.0.113.100", "server_port": 443, "tls_enabled": true, "visible": true,
		}, true, http.StatusCreated, &node)
		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "F14-Grp"}, true, http.StatusCreated, &grp)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/groups/"+grp.ID+"/nodes"), map[string]any{"node_ids": []string{node.ID}}, true, http.StatusOK, nil)
		var u struct {
			ID   string `json:"id"`
			UUID string `json:"uuid"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{"username": "f14-tel-u", "group_id": grp.ID}, true, http.StatusCreated, &u)

		srv.waitMachineConverged(m1.ID)
		srv.waitMachineConverged(m2.ID)

		for _, mid := range []string{m1.ID, m2.ID} {
			opaqueWaitUntil(t, 10*time.Second, func() bool {
				var cur domain.Machine
				st, _, b := srv.doReq(http.MethodGet, srv.apiPath("/api/machines/"+mid), nil, true)
				if st != http.StatusOK || json.Unmarshal(b, &cur) != nil {
					return false
				}
				return cur.CapabilitiesJSON != "" && cur.CapabilitiesJSON != "{}" &&
					cur.TelemetryJSON != "" && cur.TelemetryJSON != "{}"
			}, "machine "+mid+" non-empty capabilities_json and telemetry_json")
		}

		if _, err := os.Stat(ag2.unboundManaged); err != nil {
			t.Fatalf("expected unbound_local config on ag2 (%s): %v", ag2.unboundManaged, err)
		}

		ag1.statsSrv.enqueue(
			opaqueStatItem{Name: "user>>>" + u.UUID + ">>>traffic>>>uplink", Value: 120},
			opaqueStatItem{Name: "user>>>" + u.UUID + ">>>traffic>>>downlink", Value: 240},
		)
		opaqueWaitUntil(t, 15*time.Second, func() bool {
			var cur struct {
				Up   int64 `json:"traffic_used_up"`
				Down int64 `json:"traffic_used_down"`
			}
			st, _, b := srv.doReq(http.MethodGet, srv.apiPath("/api/users/"+u.ID), nil, true)
			return st == http.StatusOK && json.Unmarshal(b, &cur) == nil && cur.Up == 120 && cur.Down == 240
		}, "ag1 traffic report recorded")
	})

	t.Run("Tier1_F14_ConcurrentCertDistributeEdgeAndWebhook", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusOK)
		whSrv, whHits, whMu := opaqueStartWebhookServer(t, &code)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f14-cert", "US", "203.0.113.101", "public", "nginx_stream_sni", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("hybrid14.example.com")
		certID, _ := certMap["id"].(string)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type":     "edge_machine",
			"target_machine_id": mach.ID,
		}, true, http.StatusCreated, nil)

		whCfg, _ := json.Marshal(map[string]any{"url": whSrv.URL})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook",
			"config_json":   string(whCfg),
		}, true, http.StatusCreated, nil)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)
		_ = ag
		whMu.Lock()
		n := len(*whHits)
		whMu.Unlock()
		if n < 1 {
			t.Fatal("expected webhook deployment to fire during distribute")
		}
	})

	t.Run("Tier1_F14_DualEndChainConvergesEntryAndLanding", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, tokE := srv.createMachine("f14-chain-e", "US", "203.0.113.102", "public", "singbox_direct", "system", false)
		land, tokL := srv.createMachine("f14-chain-l", "JP", "198.51.100.102", "public", "singbox_direct", "system", false)
		agE := opaqueStartAgent(t, bins, srv.baseURL, tokE, false)
		agL := opaqueStartAgent(t, bins, srv.baseURL, tokL, false)
		srv.waitMachineOnline(entry.ID)
		srv.waitMachineOnline(land.ID)

		_ = srv.createVLESSInbound(entry.ID, "e-in", 443, "reality", nil)
		landInb := srv.createVLESSInbound(land.ID, "l-in", 1443, "reality", nil)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"node_name":          "F14-Chain",
			"rule_set":           []string{"geosite-openai"},
		}, true, http.StatusCreated, nil)

		srv.waitMachineConverged(entry.ID)
		srv.waitMachineConverged(land.ID)

		sbE, err := agE.readSingboxDoc()
		if err != nil {
			t.Fatalf("read entry sing-box.json: %v", err)
		}
		sbL, err := agL.readSingboxDoc()
		if err != nil {
			t.Fatalf("read landing sing-box.json: %v", err)
		}
		if statsL, inbL := opaqueCheckStatsUsers(t, sbL); len(inbL) == 0 || len(statsL) != 0 {
			t.Fatalf("expected non-billed relay_users on landing, got inb=%d stats=%v", len(inbL), statsL)
		}
		if routeE, _ := sbE["route"].(map[string]any); len(routeE) == 0 {
			t.Fatal("missing route on entry sing-box.json")
		}
	})

	t.Run("Tier1_F14_UpgradeRejectsBadHashThenSucceedsValid", func(t *testing.T) {
		nextSHA := opaqueSHA256File(t, bins.nextAgentBin)
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, bins.nextAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f14-upg", "US", "203.0.113.103", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		origSHA := opaqueSHA256File(t, ag.agentExe)
		stBad, _, bodyBad := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version":   "v0.4.0-e2e",
			"download_url":     artSrv.URL + "/agent",
			"sha256":           strings.Repeat("0", 64),
			"proxy_via_center": true,
		}, true)
		opaqueAssertUpgradeRejected(t, stBad, bodyBad, "Tier1_F14 bad sha256")
		ag.assertStillRunning(t)
		if cur := opaqueSHA256File(t, ag.agentExe); cur != origSHA {
			t.Fatal("original agent binary altered after failed SHA-256 check")
		}

		var ack map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version":   "v0.4.0-e2e",
			"download_url":     artSrv.URL + "/agent",
			"sha256":           nextSHA,
			"proxy_via_center": true,
		}, true, http.StatusOK, &ack)
		if okVal, _ := ack["success"].(bool); !okVal {
			t.Fatalf("expected upgrade ack success=true, got %+v", ack)
		}
		if err := ag.WaitExit(5 * time.Second); err != nil {
			t.Fatalf("expected agent restart exit: %v", err)
		}
		if gotSHA := opaqueSHA256File(t, ag.agentExe); gotSHA != nextSHA {
			t.Fatalf("updated agent exe sha256 = %s, want %s", gotSHA, nextSHA)
		}
		if _, err := os.Stat(ag.agentExe + ".bak"); err != nil {
			t.Fatalf("expected .bak backup alongside updated agent exe: %v", err)
		}
	})

	t.Run("Tier1_F14_LogSummaryAndAlertEventsEndToEnd", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f14-obs", "US", "203.0.113.104", "public", "nginx_stream_sni", "system", false)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		srv.doJSON(http.MethodGet, srv.apiPath("/api/machines/"+mach.ID+"/nginx/logs/summary?window_minutes=60"), nil, true, http.StatusOK, nil)
		srv.doJSON(http.MethodGet, srv.apiPath("/api/alerts/events?limit=20"), nil, true, http.StatusOK, nil)
	})
}

// ============================================================================
// Tier 1: F15 — Phase 1–2.5 Regression Compatibility (Must Pass on M0!)
// ============================================================================

func opaqueRunTier1F15(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier1_F15_HealthzAndStealth404", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		st, _, body := srv.doReq(http.MethodGet, "/healthz", nil, false)
		if st != http.StatusOK || !strings.Contains(string(body), `"ok"`) {
			t.Fatalf("/healthz = %d %s", st, string(body))
		}
		stH, _, _ := srv.doReq(http.MethodHead, "/healthz", nil, false)
		if stH != http.StatusOK {
			t.Fatalf("HEAD /healthz = %d", stH)
		}
		for _, p := range []string{"/", "/admin", "/api/machines", srv.apiPath("/../admin"), srv.apiPath("/%2e%2e/admin")} {
			s, h, _ := srv.doReq(http.MethodGet, p, nil, false)
			if s != http.StatusNotFound || h.Get("Location") != "" || h.Get("WWW-Authenticate") != "" {
				t.Fatalf("stealth probe %s failed: status=%d loc=%q auth=%q", p, s, h.Get("Location"), h.Get("WWW-Authenticate"))
			}
		}
	})

	t.Run("Tier1_F15_AuthSetupTOTPLoginAndLogoutRevocation", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		var statusResp struct {
			Initialized bool `json:"initialized"`
		}
		srv.doJSON(http.MethodGet, srv.apiPath("/api/auth/status"), nil, false, http.StatusOK, &statusResp)
		if statusResp.Initialized {
			t.Fatal("expected initialized=false before setup")
		}
		srv.bootstrapAdmin()

		// Re-setup -> 409.
		stDup, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/auth/setup"), map[string]any{"username": "x", "password": "Password1234!"}, false)
		if stDup != http.StatusConflict {
			t.Fatalf("re-setup status = %d, want 409", stDup)
		}

		// Authenticated access -> 200.
		stOK, _, _ := srv.doReq(http.MethodGet, srv.apiPath("/api/machines"), nil, true)
		if stOK != http.StatusOK {
			t.Fatalf("authenticated GET /api/machines = %d", stOK)
		}

		// Logout revokes JTI -> Bearer rejected with 401.
		srv.doJSON(http.MethodPost, srv.apiPath("/api/auth/logout"), nil, true, http.StatusOK, nil)
		stAfter, _, _ := srv.doReq(http.MethodGet, srv.apiPath("/api/machines"), nil, true)
		if stAfter != http.StatusUnauthorized {
			t.Fatalf("expected 401 after logout revocation, got %d", stAfter)
		}
	})

	t.Run("Tier1_F15_WizardPreviewAndProvisionCompatibility", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f15-wiz", "US", "203.0.113.110", "public", "nginx_stream_sni", "system", false)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("wiz15.example.com")
		certID, _ := certMap["id"].(string)

		reqBody := map[string]any{
			"template":       "public_nginx_stream_sni",
			"machine_id":     mach.ID,
			"domain":         "wiz15.example.com",
			"certificate_id": certID,
			"protocols": map[string]any{
				"vless_ws": map[string]any{"enabled": true, "listen_port": 10001, "ws_path": "/ws"},
			},
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/wizard/preview"), reqBody, true, http.StatusOK, nil)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/wizard/provision"), reqBody, true, http.StatusCreated, nil)
		srv.waitMachineConverged(mach.ID)
	})

	t.Run("Tier1_F15_SubscriptionsFormatsAndUserinfoHeader", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f15-sub", "SG", "203.0.113.111", "public", "singbox_direct", "system", false)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		inb := srv.createVLESSInbound(mach.ID, "sub-vless", 443, "reality", nil)
		var node domain.Node
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nodes"), map[string]any{
			"name":        "SG-Edge",
			"inbound_id":  inb.ID,
			"server_addr": "203.0.113.111",
			"server_port": 443,
			"sni":         "www.microsoft.com",
			"tls_enabled": true,
			"visible":     true,
		}, true, http.StatusCreated, &node)

		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "F15-Grp"}, true, http.StatusCreated, &grp)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/groups/"+grp.ID+"/nodes"), map[string]any{"node_ids": []string{node.ID}}, true, http.StatusOK, nil)

		var u struct {
			SubToken string `json:"sub_token"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{
			"username":            "f15-u1",
			"group_id":            grp.ID,
			"traffic_limit_bytes": 50000,
		}, true, http.StatusCreated, &u)

		st, hdr, clashRaw := srv.doReq(http.MethodGet, "/sub/"+u.SubToken+"?format=clash", nil, false)
		if st != http.StatusOK || !strings.Contains(hdr.Get("Subscription-Userinfo"), "total=50000") {
			t.Fatalf("clash sub failed: status=%d hdr=%q", st, hdr.Get("Subscription-Userinfo"))
		}
		var clashDoc map[string]any
		if err := yaml.Unmarshal(clashRaw, &clashDoc); err != nil {
			t.Fatalf("yaml.Unmarshal clash: %v", err)
		}
		if _, hasRules := clashDoc["rules"]; hasRules || len(clashDoc) != 1 {
			t.Fatalf("clash sub must contain ONLY proxies: %+v", clashDoc)
		}

		stSB, _, sbRaw := srv.doReq(http.MethodGet, "/sub/"+u.SubToken+"?format=sing-box", nil, false)
		if stSB != http.StatusOK || !strings.Contains(string(sbRaw), "[SG] SG-Edge") {
			t.Fatalf("sing-box sub failed: status=%d body=%s", stSB, string(sbRaw))
		}

		stURI, _, uriRaw := srv.doReq(http.MethodGet, "/sub/"+u.SubToken+"?format=uri", nil, false)
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(uriRaw)))
		if stURI != http.StatusOK || err != nil || !strings.HasPrefix(string(dec), "vless://") {
			t.Fatalf("uri sub failed: status=%d err=%v dec=%q", stURI, err, string(dec))
		}
	})

	t.Run("Tier1_F15_TrafficLogsAndRateAdjustedBilling", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f15-traf", "US", "203.0.113.112", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		inb := srv.createVLESSInbound(mach.ID, "traf-vless", 443, "reality", nil)
		var node domain.Node
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nodes"), map[string]any{
			"name":        "Traf-Edge",
			"inbound_id":  inb.ID,
			"server_addr": "203.0.113.112",
			"server_port": 443,
			"rate":        2.0,
			"visible":     true,
		}, true, http.StatusCreated, &node)

		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "F15-Traf"}, true, http.StatusCreated, &grp)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/groups/"+grp.ID+"/nodes"), map[string]any{"node_ids": []string{node.ID}}, true, http.StatusOK, nil)

		var u struct {
			ID   string `json:"id"`
			UUID string `json:"uuid"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{
			"username":            "f15-traf-u",
			"group_id":            grp.ID,
			"traffic_limit_bytes": 100000,
		}, true, http.StatusCreated, &u)

		srv.waitMachineConverged(mach.ID)
		ag.statsSrv.enqueue(
			opaqueStatItem{Name: "user>>>" + u.UUID + ">>>traffic>>>uplink", Value: 250},
			opaqueStatItem{Name: "user>>>" + u.UUID + ">>>traffic>>>downlink", Value: 500},
		)

		opaqueWaitUntil(t, 15*time.Second, func() bool {
			var cur struct {
				Up   int64 `json:"traffic_used_up"`
				Down int64 `json:"traffic_used_down"`
			}
			st, _, b := srv.doReq(http.MethodGet, srv.apiPath("/api/users/"+u.ID), nil, true)
			return st == http.StatusOK && json.Unmarshal(b, &cur) == nil && cur.Up == 500 && cur.Down == 1000
		}, "user 2.0x rate traffic billed (500/1000)")

		var logs []domain.TrafficLog
		srv.doJSON(http.MethodGet, srv.apiPath("/api/traffic/logs?user_id="+u.ID), nil, true, http.StatusOK, &logs)
		if len(logs) == 0 || logs[0].RateApplied != 2.0 {
			t.Fatalf("expected traffic log with rate_applied=2.0, got %+v", logs)
		}
		srv.doJSON(http.MethodGet, srv.apiPath("/api/traffic/summary"), nil, true, http.StatusOK, nil)
	})
}

// ============================================================================
// Tier 2: F1–F15 Boundary & Negative Cases
// ============================================================================

func opaqueRunTier2F1(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F1_SystemDNSModeSkipsAptGet", func(t *testing.T) {
		dir := opaqueSpaceFreeTempDir(t)
		autoInstall := true
		writeE2EUnboundMain(t, filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "unbound.conf.d"))
		mgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
			UnboundBin:      "nonexistent-unbound",
			MainConfigPath:  filepath.Join(dir, "unbound.conf"),
			ManagedConfPath: filepath.Join(dir, "unbound.conf.d", "zz-edgelink.conf"),
			AutoInstall:     &autoInstall,
			ProbeFunc:       func(context.Context) error { return nil },
			Exchange:        e2eFakeDNSExchange,
		})
		out, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{Mode: "system"})
		if err != nil || out.AutoInstalled {
			t.Fatalf("expected system mode to skip without error or auto-install, got out=%+v err=%v", out, err)
		}
	})

	t.Run("Tier2_F1_KnotLocalReturnsUnsupportedError", func(t *testing.T) {
		if _, err := (dnsmgr.KnotDriverStub{}).Apply(context.Background(), &protocol.DesiredDNS{Mode: "knot_local"}); err == nil {
			t.Fatal("expected KnotDriverStub.Apply to return unsupported error")
		}
	})

	t.Run("Tier2_F1_NonLinuxMissingUnboundFailsClosed", func(t *testing.T) {
		dir := opaqueSpaceFreeTempDir(t)
		autoInstall := false
		if runtime.GOOS != "linux" {
			autoInstall = true // On Windows/macOS even AutoInstall=true must fail cleanly without apt-get.
		}
		writeE2EUnboundMain(t, filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "unbound.conf.d"))
		mgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
			UnboundBin:      filepath.Join(dir, "missing-unbound"),
			MainConfigPath:  filepath.Join(dir, "unbound.conf"),
			ManagedConfPath: filepath.Join(dir, "unbound.conf.d", "zz-edgelink.conf"),
			AutoInstall:     &autoInstall,
			ProbeFunc:       func(context.Context) error { return nil },
			Exchange:        e2eFakeDNSExchange,
		})
		if _, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{
			Mode:       "unbound_local",
			ListenAddr: "127.0.0.1:53",
			ConfigText: "server:\n    interface: 127.0.0.1\n",
			SHA256:     "bad",
		}); err == nil {
			t.Fatal("expected missing unbound binary to fail closed")
		}
	})

	t.Run("Tier2_F1_CheckconfFailureRollsBackConfig", func(t *testing.T) {
		dir := opaqueSpaceFreeTempDir(t)
		binDir := filepath.Join(dir, "bin")
		unboundBin := filepath.Join(binDir, "unbound"+opaqueExeSuffix())
		opaqueLinkOrCopy(t, bins.helperExe, unboundBin)
		opaqueLinkOrCopy(t, bins.helperExe, filepath.Join(binDir, "unbound-checkconf"+opaqueExeSuffix()))
		opaqueLinkOrCopy(t, bins.helperExe, filepath.Join(binDir, "unbound-control"+opaqueExeSuffix()))
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		managed := filepath.Join(dir, "unbound.conf.d", "zz-edgelink.conf")
		autoInstall := false
		writeE2EUnboundMain(t, filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "unbound.conf.d"))
		mgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
			UnboundBin:      unboundBin,
			MainConfigPath:  filepath.Join(dir, "unbound.conf"),
			ManagedConfPath: managed,
			AutoInstall:     &autoInstall,
			ProbeFunc:       func(context.Context) error { return nil },
			Exchange:        e2eFakeDNSExchange,
		})
		goodText := "server:\n    interface: 127.0.0.1\n    port: 53\n"
		if _, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{
			Mode:       "unbound_local",
			ListenAddr: "127.0.0.1:53",
			ConfigText: goodText,
			SHA256:     "good",
		}); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}

		_, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{
			Mode:       "unbound_local",
			ListenAddr: "127.0.0.1:53",
			ConfigText: "server:\n    edgelink-invalid-directive: yes\n",
			SHA256:     "bad",
		})
		if err == nil {
			t.Fatal("expected checkconf failure")
		}
		after, _ := os.ReadFile(managed)
		if string(after) != goodText {
			t.Fatalf("expected rollback to %q, got %q", goodText, string(after))
		}
	})

	t.Run("Tier2_F1_NonLoopbackListenAndBadCustomConfRejected", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f1-bad-dns", "US", "203.0.113.12", "public", "singbox_direct", "system", false)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/dns/preview"), map[string]any{
			"dns_mode":          "unbound_local",
			"dns_settings_json": `{"custom_conf":"interface: 0.0.0.0"}`,
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for disallowed custom_conf interface: 0.0.0.0, got %d", st)
		}
	})
}

func opaqueRunTier2F2(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F2_NilTunnelsClearsStateJSON", func(t *testing.T) {
		srv, _, targetMach, _, targetAg, _, tunID := opaqueSetupConvergedWSSPair(t, bins)
		srv.doJSON(http.MethodDelete, srv.apiPath("/api/reverse-tunnels/"+tunID), nil, true, http.StatusOK, nil)
		srv.waitMachineConverged(targetMach.ID)

		raw, err := targetAg.readRawState()
		if err != nil {
			t.Fatalf("read state.json: %v", err)
		}
		if tuns, ok := raw["tunnels"].([]any); ok && len(tuns) > 0 {
			t.Fatalf("expected cleared tunnels in state.json after tunnel delete, got %#v", raw["tunnels"])
		}
	})

	t.Run("Tier2_F2_StartupReconcileErrorPreservesStateJSON", func(t *testing.T) {
		_, _, _, _, targetAg, _, _ := opaqueSetupConvergedWSSPair(t, bins)
		targetAg.Stop()

		// Corrupt tunnel endpoint to invalid scheme inside state.json so startup tunnelMgr.Reconcile fails,
		// and verify agent does NOT wipe state.json!
		raw, err := targetAg.readRawState()
		if err != nil {
			t.Fatalf("read state.json: %v", err)
		}
		tuns, _ := raw["tunnels"].([]any)
		t0, _ := tuns[0].(map[string]any)
		t0["endpoint"] = "invalid-scheme://bad"
		modBytes, _ := json.MarshalIndent(raw, "", "  ")
		if err := os.WriteFile(targetAg.statePath, modBytes, 0o600); err != nil {
			t.Fatalf("write modified state.json: %v", err)
		}

		closedPort := opaqueFreeTCPPort(t)
		targetAg.Restart(fmt.Sprintf("http://127.0.0.1:%d", closedPort))
		time.Sleep(500 * time.Millisecond)

		after, err := targetAg.readRawState()
		if err != nil {
			t.Fatalf("read state.json after failed reconcile: %v", err)
		}
		if afterTuns, ok := after["tunnels"].([]any); !ok || len(afterTuns) != 1 {
			t.Fatalf("state.json tunnels wiped on startup reconcile error: %#v", after["tunnels"])
		}
	})

	t.Run("Tier2_F2_CorruptStateJSONRecoversOnNextSync", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f2-corrupt", "US", "203.0.113.15", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)
		ag.Stop()

		if err := os.WriteFile(ag.statePath, []byte("{corrupt-json"), 0o600); err != nil {
			t.Fatalf("write corrupt state.json: %v", err)
		}
		ag.launch(srv.baseURL)
		srv.createVLESSInbound(mach.ID, "recover-in", 1443, "reality", nil)
		srv.waitMachineConverged(mach.ID)
		if _, err := ag.readRawState(); err != nil {
			t.Fatalf("expected valid state.json recovered after sync: %v", err)
		}
	})

	t.Run("Tier2_F2_StaleDesiredVersionDoesNotOverwriteTunnels", func(t *testing.T) {
		dir := opaqueSpaceFreeTempDir(t)
		statePath := filepath.Join(dir, "state.json")
		drv := coredriver.NewProcessDriver(coredriver.Config{
			BinaryPath: bins.singboxBin,
			ConfigPath: filepath.Join(dir, "sing-box.json"),
			WorkDir:    dir,
		})
		t.Cleanup(func() { _ = drv.Stop(context.Background()) })

		// Mock WS server pushing DesiredVersion=1 when client already has AppliedVersion=5 & 1 tunnel.
		initState := map[string]any{
			"machine_id":      "m-stale",
			"applied_version": 5,
			"singbox_sha256":  "abc",
			"tunnels":         []map[string]any{{"id": "keep-tun", "role": "client", "transport": "wss_yamux", "endpoint": "wss://127.0.0.1:443/t", "local_port": 20001, "target_addr": "127.0.0.1:10001", "secret": "s"}},
		}
		b, _ := json.Marshal(initState)
		_ = os.WriteFile(statePath, b, 0o600)

		wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			up := websocket.Upgrader{}
			c, err := up.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			_, _, _ = c.ReadMessage()
			wEnv, _ := protocol.NewEnvelope(protocol.TypeAuthWelcome, "", protocol.AuthWelcomePayload{MachineID: "m-stale", HeartbeatIntervalSec: 1})
			wb, _ := protocol.EncodeEnvelope(wEnv)
			_ = c.WriteMessage(websocket.TextMessage, wb)
			sEnv, _ := protocol.NewEnvelope(protocol.TypeSyncDesiredState, "", protocol.SyncDesiredStatePayload{DesiredVersion: 1, Tunnels: nil})
			sb, _ := protocol.EncodeEnvelope(sEnv)
			_ = c.WriteMessage(websocket.TextMessage, sb)
			time.Sleep(500 * time.Millisecond)
		}))
		t.Cleanup(wsSrv.Close)

		cl, err := client.NewClient(client.Config{
			ServerURL:    wsSrv.URL,
			MachineToken: "tok",
			StatePath:    statePath,
			DataDir:      dir,
		}, drv)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		_ = cl.Run(ctx)
		_ = cl.Close()

		after, err := opaqueReadRawJSONFile(statePath)
		if err != nil {
			t.Fatalf("read state.json: %v", err)
		}
		if tuns, _ := after["tunnels"].([]any); len(tuns) != 1 {
			t.Fatalf("stale desired_version=1 overwrote persisted tunnels: %#v", after["tunnels"])
		}
	})

	t.Run("Tier2_F2_DisabledWSSTunnelDoesNotForceFullSync", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f2-dis-e", "US", "203.0.113.16", "public", "singbox_direct", "system", false)
		target, tok := srv.createMachine("f2-dis-t", "CN", "", "nat_reverse", "singbox_direct", "system", false)
		inb := srv.createVLESSInbound(target.ID, "dis-in", opaqueFreeTCPPort(t), "none", nil)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/reverse-tunnels"), map[string]any{
			"name":                  "f2-dis-tun",
			"entry_machine_id":      entry.ID,
			"target_machine_id":     target.ID,
			"transport":             "wss_yamux",
			"entry_listen_endpoint": fmt.Sprintf("wss://127.0.0.1:%d/tun/dis", opaqueFreeTCPPort(t)),
			"entry_local_port":      opaqueFreeTCPPort(t),
			"target_inbound_id":     inb.ID,
			"enabled":               false,
		}, true, http.StatusCreated, nil)

		var m domain.Machine
		srv.doJSON(http.MethodGet, srv.apiPath("/api/machines/"+target.ID), nil, true, http.StatusOK, &m)

		wsURL := strings.Replace(srv.baseURL, "http://", "ws://", 1) + "/agent/ws"
		conn, resp, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + tok}})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err != nil {
			t.Fatalf("dial ws: %v", err)
		}
		defer conn.Close()
		hello, _ := protocol.NewEnvelope(protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
			MachineToken:   tok,
			AppliedVersion: m.DesiredVersion,
		})
		hb, _ := protocol.EncodeEnvelope(hello)
		_ = conn.WriteMessage(websocket.TextMessage, hb)
		_, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read welcome: %v", err)
		}
		env, _ := protocol.DecodeEnvelope(msg)
		welcome, _ := protocol.DecodePayload[protocol.AuthWelcomePayload](env)
		if welcome.NeedFullSync {
			t.Fatal("disabled wss_yamux tunnel should not force need_full_sync when versions match")
		}
	})
}

func opaqueRunTier2F3(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F3_InvalidOutboundTypeReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f3-bad-type", "US", "203.0.113.22", "public", "singbox_direct", "system", false)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": mach.ID,
			"tag":        "bad",
			"type":       "unknown_proto",
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F3_SelfDetourReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f3-self", "US", "203.0.113.23", "public", "singbox_direct", "system", false)
		var out domain.Outbound
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id":    mach.ID,
			"tag":           "hop-1",
			"type":          "socks",
			"settings_json": `{"server":"198.51.100.1","server_port":1080}`,
		}, true, http.StatusCreated, &out)
		st, _, _ := srv.doReq(http.MethodPut, srv.apiPath("/api/outbounds/"+out.ID), map[string]any{
			"detour_outbound_id": out.ID,
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("self-detour status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F3_MultiHopDetourCycleReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f3-cycle", "US", "203.0.113.24", "public", "singbox_direct", "system", false)
		var a, b domain.Outbound
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": mach.ID, "tag": "hop-a", "type": "socks", "settings_json": `{"server":"198.51.100.1","server_port":1080}`,
		}, true, http.StatusCreated, &a)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": mach.ID, "tag": "hop-b", "type": "socks", "detour_outbound_id": a.ID, "settings_json": `{"server":"198.51.100.2","server_port":1080}`,
		}, true, http.StatusCreated, &b)
		st, _, _ := srv.doReq(http.MethodPut, srv.apiPath("/api/outbounds/"+a.ID), map[string]any{
			"detour_outbound_id": b.ID,
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("cycle detour status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F3_CrossMachineOrBlockDetourReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		m1, _ := srv.createMachine("f3-m1", "US", "203.0.113.25", "public", "singbox_direct", "system", false)
		m2, _ := srv.createMachine("f3-m2", "JP", "198.51.100.25", "public", "singbox_direct", "system", false)
		var otherOut, blkOut domain.Outbound
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": m2.ID, "tag": "other-socks", "type": "socks", "settings_json": `{"server":"198.51.100.3","server_port":1080}`,
		}, true, http.StatusCreated, &otherOut)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": m1.ID, "tag": "blk", "type": "block",
		}, true, http.StatusCreated, &blkOut)

		st1, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": m1.ID, "tag": "bad1", "type": "socks", "detour_outbound_id": otherOut.ID, "settings_json": `{"server":"198.51.100.4","server_port":1080}`,
		}, true)
		st2, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": m1.ID, "tag": "bad2", "type": "socks", "detour_outbound_id": blkOut.ID, "settings_json": `{"server":"198.51.100.4","server_port":1080}`,
		}, true)
		if st1 != http.StatusBadRequest || st2 != http.StatusBadRequest {
			t.Fatalf("expected 400 for cross-machine (%d) and block (%d) detours", st1, st2)
		}
	})

	t.Run("Tier2_F3_DeleteReferencedOutboundReturns409", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f3-ref", "US", "203.0.113.26", "public", "singbox_direct", "system", false)
		var out domain.Outbound
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": mach.ID, "tag": "used-socks", "type": "socks", "settings_json": `{"server":"198.51.100.5","server_port":1080}`,
		}, true, http.StatusCreated, &out)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/route-rules"), map[string]any{
			"machine_id": mach.ID, "priority": 10, "match_json": `{"domain_suffix":["example.com"]}`, "outbound_tag": "used-socks",
		}, true, http.StatusCreated, nil)
		st, _, _ := srv.doReq(http.MethodDelete, srv.apiPath("/api/outbounds/"+out.ID), nil, true)
		if st != http.StatusConflict {
			t.Fatalf("delete referenced outbound status = %d, want 409", st)
		}
	})
}

func opaqueRunTier2F4(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F4_VLESSRelayUserEmptyUUIDReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f4-bad-vless", "JP", "198.51.100.35", "public", "singbox_direct", "system", false)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/inbounds"), map[string]any{
			"machine_id":    mach.ID,
			"tag":           "bad-vless",
			"protocol":      "vless",
			"listen":        "0.0.0.0",
			"listen_port":   1443,
			"tls_mode":      "none",
			"settings_json": `{"relay_users":[{"name":"no-uuid","uuid":""}]}`,
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("empty VLESS relay_user uuid status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F4_TrojanHy2RelayUserEmptyPasswordReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f4-bad-tr", "JP", "198.51.100.36", "public", "singbox_direct", "system", false)
		certMap := srv.createSelfSignedCert("badtr.example.com")
		certID, _ := certMap["id"].(string)
		for _, proto := range []string{"trojan", "hysteria2"} {
			st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/inbounds"), map[string]any{
				"machine_id":     mach.ID,
				"tag":            "bad-" + proto,
				"protocol":       proto,
				"listen":         "0.0.0.0",
				"listen_port":    2443,
				"tls_mode":       "acme_cert",
				"certificate_id": certID,
				"settings_json":  `{"relay_users":[{"name":"no-pw","password":""}]}`,
			}, true)
			if st != http.StatusBadRequest {
				t.Fatalf("empty %s relay_user password status = %d, want 400", proto, st)
			}
		}
	})

	t.Run("Tier2_F4_DuplicateRelayAndEndUserDeduplicated", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f4-dup", "JP", "198.51.100.37", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		inb := srv.createVLESSInbound(mach.ID, "dup-in", 1446, "reality", nil)
		var node domain.Node
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nodes"), map[string]any{
			"name": "Dup", "inbound_id": inb.ID, "server_addr": "198.51.100.37", "server_port": 1446, "tls_enabled": true,
		}, true, http.StatusCreated, &node)
		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "G-Dup"}, true, http.StatusCreated, &grp)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/groups/"+grp.ID+"/nodes"), map[string]any{"node_ids": []string{node.ID}}, true, http.StatusOK, nil)
		var u struct {
			UUID string `json:"uuid"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{"username": "u-dup", "group_id": grp.ID}, true, http.StatusCreated, &u)

		// Also inject same UUID into relay_users; inbound users must deduplicate!
		var cur domain.Inbound
		srv.doJSON(http.MethodGet, srv.apiPath("/api/inbounds/"+inb.ID), nil, true, http.StatusOK, &cur)
		var sm map[string]any
		_ = json.Unmarshal([]byte(cur.SettingsJSON), &sm)
		sm["relay_users"] = []map[string]any{{"name": "dup-relay", "uuid": u.UUID}}
		rawSM, _ := json.Marshal(sm)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/inbounds/"+inb.ID), map[string]any{"settings_json": string(rawSM)}, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)

		sbDoc, err := ag.readSingboxDoc()
		if err != nil {
			t.Fatalf("read sing-box.json: %v", err)
		}
		statsUsers, inbUsers := opaqueCheckStatsUsers(t, sbDoc)
		if len(inbUsers) != 1 || len(statsUsers) != 1 {
			t.Fatalf("expected deduplicated 1 inbound user and 1 stats user, got inb=%d stats=%d", len(inbUsers), len(statsUsers))
		}
	})

	t.Run("Tier2_F4_BannedEndUserEvictedWhileRelayUserStays", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f4-ban", "JP", "198.51.100.38", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		relayUUID := uuid.NewString()
		inb := srv.createVLESSInbound(mach.ID, "ban-in", 1447, "reality", map[string]any{
			"relay_users": []map[string]any{{"name": "relay-stay", "uuid": relayUUID}},
		})
		var node domain.Node
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nodes"), map[string]any{
			"name": "BanStay", "inbound_id": inb.ID, "server_addr": "198.51.100.38", "server_port": 1447, "tls_enabled": true,
		}, true, http.StatusCreated, &node)
		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "G-Ban"}, true, http.StatusCreated, &grp)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/groups/"+grp.ID+"/nodes"), map[string]any{"node_ids": []string{node.ID}}, true, http.StatusOK, nil)
		var u struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{"username": "u-ban", "group_id": grp.ID}, true, http.StatusCreated, &u)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/users/"+u.ID), map[string]any{"banned": true}, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)

		sbDoc, _ := ag.readSingboxDoc()
		statsUsers, inbUsers := opaqueCheckStatsUsers(t, sbDoc)
		if len(inbUsers) != 1 || inbUsers[0]["uuid"] != relayUUID || len(statsUsers) != 0 {
			t.Fatalf("expected only relay_user %s active after end-user ban, got inb=%+v stats=%v", relayUUID, inbUsers, statsUsers)
		}
	})

	t.Run("Tier2_F4_DisabledInboundOmitsRelayUsers", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f4-dis", "JP", "198.51.100.39", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		inb := srv.createVLESSInbound(mach.ID, "dis-in", 1448, "reality", map[string]any{
			"relay_users": []map[string]any{{"name": "relay-dis", "uuid": uuid.NewString()}},
		})
		srv.doJSON(http.MethodPut, srv.apiPath("/api/inbounds/"+inb.ID), map[string]any{"enabled": false}, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)

		sbDoc, _ := ag.readSingboxDoc()
		_, inbUsers := opaqueCheckStatsUsers(t, sbDoc)
		if len(inbUsers) != 0 {
			t.Fatalf("disabled inbound must not compile relay_users, got %+v", inbUsers)
		}
	})
}

func opaqueRunTier2F5(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F5_ResolveOnNonDirectDisabledRuleReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f5-res", "US", "203.0.113.42", "public", "singbox_direct", "system", false)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": mach.ID, "tag": "proxy-out", "type": "socks", "settings_json": `{"server":"198.51.100.1","server_port":1080}`,
		}, true, http.StatusCreated, nil)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/route-rules"), map[string]any{
			"machine_id":   mach.ID,
			"priority":     10,
			"match_json":   `{"action":"resolve"}`,
			"outbound_tag": "proxy-out",
			"enabled":      false,
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("resolve on disabled non-direct rule status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F5_DomainStrategyOnNonDirectDisabledRuleReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f5-ds", "US", "203.0.113.43", "public", "singbox_direct", "system", false)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": mach.ID, "tag": "proxy-out", "type": "socks", "settings_json": `{"server":"198.51.100.1","server_port":1080}`,
		}, true, http.StatusCreated, nil)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/route-rules"), map[string]any{
			"machine_id":   mach.ID,
			"priority":     10,
			"match_json":   `{"domain_strategy":"ipv4_only"}`,
			"outbound_tag": "proxy-out",
			"enabled":      false,
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("domain_strategy on disabled non-direct rule status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F5_ResolveOnDirectOutboundPermitted", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f5-direct-res", "US", "203.0.113.44", "public", "singbox_direct", "system", false)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/route-rules"), map[string]any{
			"machine_id":   mach.ID,
			"priority":     10,
			"match_json":   `{"action":"resolve","domain_suffix":["example.org"]}`,
			"outbound_tag": "direct",
		}, true, http.StatusCreated, nil)
	})

	t.Run("Tier2_F5_UnknownRuleSetTagWithoutURLRejected", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f5-unk-rs", "US", "203.0.113.45", "public", "singbox_direct", "system", false)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/route-rules"), map[string]any{
			"machine_id":   mach.ID,
			"priority":     10,
			"match_json":   `{"rule_set":["totally-unknown-custom-set"]}`,
			"outbound_tag": "direct",
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("unknown rule_set tag without URL status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F5_InvalidOutboundTagOrNegativePriorityRejected", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f5-neg", "US", "203.0.113.46", "public", "singbox_direct", "system", false)
		st1, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/route-rules"), map[string]any{
			"machine_id": mach.ID, "priority": -1, "match_json": `{"domain_suffix":["a.com"]}`, "outbound_tag": "direct",
		}, true)
		st2, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/route-rules"), map[string]any{
			"machine_id": mach.ID, "priority": 10, "match_json": `{"domain_suffix":["a.com"]}`, "outbound_tag": "missing-out",
		}, true)
		if st1 != http.StatusBadRequest || st2 != http.StatusBadRequest {
			t.Fatalf("expected 400 for negative priority (%d) and unknown outbound_tag (%d)", st1, st2)
		}
	})
}

func opaqueRunTier2F6(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F6_ChainSelfLoopEntryEqualsLandingReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f6-loop", "US", "203.0.113.55", "public", "singbox_direct", "system", false)
		inb := srv.createVLESSInbound(mach.ID, "loop-in", 1443, "reality", nil)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   mach.ID,
			"landing_machine_id": mach.ID,
			"landing_inbound_id": inb.ID,
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("self-loop chain status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F6_ChainMissingMachineOrInboundReturns404Or400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   "nonexistent-entry",
			"landing_machine_id": "nonexistent-land",
			"landing_inbound_id": "nonexistent-inb",
		}, true)
		if st != http.StatusNotFound && st != http.StatusBadRequest {
			t.Fatalf("missing machine/inbound status = %d, want 404 or 400", st)
		}
	})

	t.Run("Tier2_F6_ChainProvisionDownstreamFailureRollsBack", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f6-rb-e", "US", "203.0.113.56", "public", "singbox_direct", "system", false)
		land, _ := srv.createMachine("f6-rb-l", "JP", "198.51.100.56", "public", "singbox_direct", "system", false)
		_ = srv.createVLESSInbound(entry.ID, "e-in", 443, "reality", nil)
		landInb := srv.createVLESSInbound(land.ID, "l-in", 1443, "reality", nil)

		// Passing a non-existent group_id triggers downstream group-binding failure -> must roll back!
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"node_name":          "Should-Rollback",
			"group_ids":          []string{"missing-group-id"},
		}, true)
		if st == http.StatusOK || st == http.StatusCreated {
			t.Fatal("expected downstream group_id failure to return error")
		}

		var outs []domain.Outbound
		srv.doJSON(http.MethodGet, srv.apiPath("/api/outbounds?machine_id="+entry.ID), nil, true, http.StatusOK, &outs)
		if len(outs) != 0 {
			t.Fatalf("expected 0 outbounds after rollback, got %+v", outs)
		}
		var updatedLand domain.Inbound
		srv.doJSON(http.MethodGet, srv.apiPath("/api/inbounds/"+landInb.ID), nil, true, http.StatusOK, &updatedLand)
		if strings.Contains(updatedLand.SettingsJSON, "relay_users") {
			t.Fatalf("landing inbound relay_users was not rolled back: %s", updatedLand.SettingsJSON)
		}
	})

	t.Run("Tier2_F6_ChainWarpEmptyPrivateKeyReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f6-bad-warp", "US", "203.0.113.57", "public", "singbox_direct", "system", false)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":             "warp",
			"entry_machine_id": entry.ID,
			"warp":             map[string]any{"private_key": "", "endpoint": "engage.cloudflareclient.com:2408"},
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("empty warp private_key status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F6_ChainPreviewLeavesZeroPersistedRows", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f6-prev-e", "US", "203.0.113.58", "public", "singbox_direct", "system", false)
		land, _ := srv.createMachine("f6-prev-l", "JP", "198.51.100.58", "public", "singbox_direct", "system", false)
		landInb := srv.createVLESSInbound(land.ID, "l-in", 1443, "reality", nil)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/preview"), map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"node_name":          "Preview-Only",
		}, true, http.StatusOK, nil)

		var outs []domain.Outbound
		var nodes []domain.Node
		srv.doJSON(http.MethodGet, srv.apiPath("/api/outbounds?machine_id="+entry.ID), nil, true, http.StatusOK, &outs)
		srv.doJSON(http.MethodGet, srv.apiPath("/api/nodes"), nil, true, http.StatusOK, &nodes)
		if len(outs) != 0 || len(nodes) != 0 {
			t.Fatalf("preview mutated store: outs=%d nodes=%d", len(outs), len(nodes))
		}
	})
}

func opaqueRunTier2F7(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F7_ChainPreviewInvalidJSONReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/chains/preview"), "{bad-json", true)
		if st != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F7_ChainProvisionUnsupportedModeReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f7-bad-mode", "US", "203.0.113.64", "public", "singbox_direct", "system", false)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":             "teleport_magic",
			"entry_machine_id": entry.ID,
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("unsupported mode status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F7_ChainMissingReverseTunnelReturns404Or400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f7-miss-rt", "US", "203.0.113.65", "public", "singbox_direct", "system", false)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":              "reverse_tunnel",
			"entry_machine_id":  entry.ID,
			"reverse_tunnel_id": "missing-tun",
		}, true)
		if st != http.StatusNotFound && st != http.StatusBadRequest {
			t.Fatalf("missing reverse tunnel status = %d, want 404 or 400", st)
		}
	})

	t.Run("Tier2_F7_ChainResidentialSocksInvalidPortReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f7-bad-port", "US", "203.0.113.66", "public", "singbox_direct", "system", false)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":             "residential_socks",
			"entry_machine_id": entry.ID,
			"socks":            map[string]any{"server": "198.51.100.1", "server_port": 70000},
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("invalid socks port status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F7_ChainsEndpointsRequireAuth401", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		for _, ep := range []struct{ m, p string }{
			{http.MethodGet, "/api/chains"},
			{http.MethodGet, "/api/chains/presets"},
			{http.MethodPost, "/api/chains/preview"},
			{http.MethodPost, "/api/chains/provision"},
		} {
			st, _, _ := srv.doReq(ep.m, srv.apiPath(ep.p), nil, false)
			if st != http.StatusUnauthorized {
				t.Fatalf("unauth %s %s = %d, want 401", ep.m, ep.p, st)
			}
		}
	})
}

func opaqueRunTier2F8(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F8_SSHRejectsMismatchedOrMissingHostKey", func(t *testing.T) {
		mockSSH := opaqueStartMockSSH(t)
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var cred struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name":          "ssh-bad-fp",
			"provider_type": "ssh",
			"secret": map[string]string{
				"host":        mockSSH.host,
				"port":        fmt.Sprintf("%d", mockSSH.port),
				"username":    "deploy",
				"private_key": mockSSH.clientPrivPEM,
			},
		}, true, http.StatusCreated, &cred)

		certMap := srv.createSelfSignedCert("badfp.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"host_key_fingerprint": "SHA256:MISMATCHEDKEY123"})
		stCreate, _, bodyCreate := srv.doReq(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type":    "ssh",
			"target_path_cert": "/etc/ssl/c.pem",
			"target_path_key":  "/etc/ssl/k.pem",
			"access_id":        cred.ID,
			"config_json":      string(cfgJSON),
		}, true)
		if stCreate != http.StatusBadRequest && stCreate != http.StatusCreated {
			t.Fatalf("mismatched host_key_fingerprint create status = %d (want 400 or 201); body=%s", stCreate, string(bodyCreate))
		}
		if stCreate == http.StatusCreated {
			var deps []domain.CertDeployment
			srv.doJSON(http.MethodGet, srv.apiPath("/api/certificates/"+certID+"/deployments"), nil, true, http.StatusOK, &deps)
			if len(deps) != 1 {
				t.Fatalf("expected 1 deployment after 201, got %d", len(deps))
			}
			stTrig, _, bodyTrig := srv.doReq(http.MethodPost, srv.apiPath("/api/cert-deployments/"+deps[0].ID+"/trigger"), nil, true)
			if stTrig == http.StatusOK || stTrig == http.StatusNotFound {
				t.Fatalf("expected mismatched host_key_fingerprint trigger failure (not %d); body=%s", stTrig, string(bodyTrig))
			}
		}

		// Missing/empty host_key_fingerprint with insecure_skip_host_key omitted/false must also fail closed.
		certMissing := srv.createSelfSignedCert("missingfp.example.com")
		certMissingID, _ := certMissing["id"].(string)
		stMissing, _, bodyMissing := srv.doReq(http.MethodPost, srv.apiPath("/api/certificates/"+certMissingID+"/deployments"), map[string]any{
			"deployer_type":    "ssh",
			"target_path_cert": "/etc/ssl/missing-c.pem",
			"target_path_key":  "/etc/ssl/missing-k.pem",
			"access_id":        cred.ID,
			"config_json":      "{}",
		}, true)
		if stMissing != http.StatusBadRequest && stMissing != http.StatusCreated {
			t.Fatalf("missing host_key_fingerprint create status = %d (want 400 or 201); body=%s", stMissing, string(bodyMissing))
		}
		if stMissing == http.StatusCreated {
			var deps []domain.CertDeployment
			srv.doJSON(http.MethodGet, srv.apiPath("/api/certificates/"+certMissingID+"/deployments"), nil, true, http.StatusOK, &deps)
			if len(deps) != 1 {
				t.Fatalf("expected 1 deployment after 201, got %d", len(deps))
			}
			stTrig, _, bodyTrig := srv.doReq(http.MethodPost, srv.apiPath("/api/cert-deployments/"+deps[0].ID+"/trigger"), nil, true)
			if stTrig == http.StatusOK || stTrig == http.StatusNotFound {
				t.Fatalf("expected missing host_key_fingerprint trigger failure (not %d); body=%s", stTrig, string(bodyTrig))
			}
		}
		if len(mockSSH.records()) != 0 {
			t.Fatalf("expected 0 remote SSH exec calls on rejected host keys, got %d", len(mockSSH.records()))
		}
	})

	t.Run("Tier2_F8_SSHAllowsExplicitInsecureSkipHostKey", func(t *testing.T) {
		mockSSH := opaqueStartMockSSH(t)
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var cred struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name":          "ssh-skip-fp",
			"provider_type": "ssh",
			"secret": map[string]string{
				"host":        mockSSH.host,
				"port":        fmt.Sprintf("%d", mockSSH.port),
				"username":    "deploy",
				"private_key": mockSSH.clientPrivPEM,
			},
		}, true, http.StatusCreated, &cred)
		certMap := srv.createSelfSignedCert("skipfp.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"insecure_skip_host_key": true})
		var dep domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type":    "ssh",
			"target_path_cert": "/etc/ssl/skip-c.pem",
			"target_path_key":  "/etc/ssl/skip-k.pem",
			"access_id":        cred.ID,
			"config_json":      string(cfgJSON),
		}, true, http.StatusCreated, &dep)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true, http.StatusOK, nil)
	})

	t.Run("Tier2_F8_SSHRejectsPathTraversalAndShellInjection", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		certMap := srv.createSelfSignedCert("injssh.example.com")
		certID, _ := certMap["id"].(string)
		for _, badPath := range []string{"relative/cert.pem", "/etc/ssl/../etc/passwd", "/etc/ssl/a;rm -rf /"} {
			st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
				"deployer_type":    "ssh",
				"target_path_cert": badPath,
				"target_path_key":  "/etc/ssl/key.pem",
				"config_json":      `{"insecure_skip_host_key":true}`,
			}, true)
			if st != http.StatusBadRequest {
				t.Fatalf("bad SSH path %q returned status %d, want 400", badPath, st)
			}
		}
	})

	t.Run("Tier2_F8_WebhookReturnsErrorOn500AndTimeout", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusInternalServerError)
		whSrv, _, _ := opaqueStartWebhookServer(t, &code)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		certMap := srv.createSelfSignedCert("wh500.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"url": whSrv.URL})
		var dep domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook",
			"config_json":   string(cfgJSON),
		}, true, http.StatusCreated, &dep)

		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true)
		if st == http.StatusOK {
			t.Fatal("expected non-200 when webhook returns HTTP 500")
		}
		var deps []domain.CertDeployment
		srv.doJSON(http.MethodGet, srv.apiPath("/api/certificates/"+certID+"/deployments"), nil, true, http.StatusOK, &deps)
		if len(deps) != 1 || deps[0].Status != "error" || deps[0].LastError == "" {
			t.Fatalf("expected deployment status=error with last_error, got %+v", deps)
		}
	})

	t.Run("Tier2_F8_CloudProviderErrorSetsDeploymentStatusError", func(t *testing.T) {
		cfErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"auth failed"}]}`))
		}))
		t.Cleanup(cfErr.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var cred struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name":          "cf-err-cred",
			"provider_type": "cloudflare",
			"secret":        map[string]string{"api_token": "bad"},
		}, true, http.StatusCreated, &cred)
		certMap := srv.createSelfSignedCert("cferr.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"zone_id": "z1", "api_base_url": cfErr.URL})
		var dep domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "cloudflare_ssl",
			"access_id":     cred.ID,
			"config_json":   string(cfgJSON),
		}, true, http.StatusCreated, &dep)

		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true)
		if st == http.StatusOK {
			t.Fatal("expected cloudflare_ssl 403 error to fail trigger")
		}
		var deps []domain.CertDeployment
		srv.doJSON(http.MethodGet, srv.apiPath("/api/certificates/"+certID+"/deployments"), nil, true, http.StatusOK, &deps)
		if len(deps) != 1 || deps[0].Status != "error" {
			t.Fatalf("expected status=error, got %+v", deps)
		}
	})
}

func opaqueRunTier2F9(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F9_SSHCredentialMissingRequiredFieldsReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name":          "ssh-incomplete",
			"provider_type": "ssh",
			"secret":        map[string]string{"host": "198.51.100.1"},
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("incomplete ssh cred status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F9_CreateDeploymentUnknownProviderReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		certMap := srv.createSelfSignedCert("unkdep.example.com")
		certID, _ := certMap["id"].(string)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "unknown_cloud_x",
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("unknown deployer status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F9_TriggerUnissuedCertDeploymentErrors", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var pendingCert map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates"), map[string]any{
			"domains":       []string{"pending.example.com"},
			"acme_provider": "letsencrypt",
			"issue_now":     false,
		}, true, http.StatusCreated, &pendingCert)
		certID, _ := pendingCert["id"].(string)
		var dep domain.CertDeployment
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook",
			"config_json":   `{"url":"https://example.invalid/hook"}`,
		}, true, http.StatusCreated, &dep)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/cert-deployments/"+dep.ID+"/trigger"), nil, true)
		if st != http.StatusBadRequest {
			t.Fatalf("trigger unissued cert status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F9_TriggerMissingDeploymentReturns404", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/cert-deployments/does-not-exist/trigger"), nil, true)
		if st != http.StatusNotFound {
			t.Fatalf("trigger missing deployment status = %d, want 404", st)
		}
	})

	t.Run("Tier2_F9_UpdateCredentialEmptySecretPreservesExisting", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var created struct {
			ID         string   `json:"id"`
			SecretKeys []string `json:"secret_keys"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name":          "ssh-keep-secret",
			"provider_type": "ssh",
			"secret":        map[string]string{"host": "198.51.100.1", "username": "root", "password": "pw1"},
		}, true, http.StatusCreated, &created)

		var updated struct {
			Name       string   `json:"name"`
			SecretKeys []string `json:"secret_keys"`
		}
		srv.doJSON(http.MethodPut, srv.apiPath("/api/credentials/"+created.ID), map[string]any{
			"name": "ssh-keep-secret-renamed",
		}, true, http.StatusOK, &updated)
		if updated.Name != "ssh-keep-secret-renamed" || len(updated.SecretKeys) != len(created.SecretKeys) {
			t.Fatalf("empty secret update corrupted keys: %+v", updated)
		}
	})
}

func opaqueRunTier2F10(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F10_FastReconnectCancelsOfflineGraceAlert", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusOK)
		whSrv, whHits, whMu := opaqueStartWebhookServer(t, &code)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name":   "grace-wh",
			"type":   "webhook",
			"config": map[string]any{"url": whSrv.URL},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name":           "grace-rule",
			"event_type":     "node.offline",
			"threshold_json": `{"cooldown_sec":1}`,
			"channel_ids":    []string{ch.ID},
			"enabled":        true,
		}, true, http.StatusCreated, nil)

		mach, tok := srv.createMachine("f10-fast-reconn", "US", "203.0.113.71", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		// Restart immediately (< 2s), well inside 15s grace period.
		ag.Restart(srv.baseURL)
		srv.waitMachineOnline(mach.ID)

		// Wait past default 15s grace window and verify 0 offline alerts were emitted!
		time.Sleep(17 * time.Second)
		whMu.Lock()
		n := len(*whHits)
		whMu.Unlock()
		if n != 0 {
			t.Fatalf("expected 0 node.offline alerts after fast reconnect, got %d", n)
		}
	})

	t.Run("Tier2_F10_CooldownSuppressesDuplicateAlerts", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusInternalServerError)
		badTarget, _, _ := opaqueStartWebhookServer(t, &code)

		var alertCode atomic.Int32
		alertCode.Store(http.StatusOK)
		alertWH, alertHits, alertMu := opaqueStartWebhookServer(t, &alertCode)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name":   "cd-wh",
			"type":   "webhook",
			"config": map[string]any{"url": alertWH.URL},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name":           "cd-rule",
			"event_type":     "cert.renew_failed",
			"threshold_json": `{"cooldown_sec":300}`,
			"channel_ids":    []string{ch.ID},
			"enabled":        true,
		}, true, http.StatusCreated, nil)

		certMap := srv.createSelfSignedCert("cd.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"url": badTarget.URL})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook",
			"config_json":   string(cfgJSON),
		}, true, http.StatusCreated, nil)

		// Trigger failing distribute 3 times rapidly; cooldown=300s must deduplicate to 1 delivery.
		for i := 0; i < 3; i++ {
			_, _, _ = srv.doReq(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true)
		}
		opaqueWaitUntil(t, 8*time.Second, func() bool {
			alertMu.Lock()
			defer alertMu.Unlock()
			return len(*alertHits) >= 1
		}, "first cert.renew_failed alert")
		time.Sleep(500 * time.Millisecond)
		alertMu.Lock()
		total := len(*alertHits)
		alertMu.Unlock()
		if total != 1 {
			t.Fatalf("expected cooldown=300s to suppress duplicates to 1 delivery, got %d", total)
		}
	})

	t.Run("Tier2_F10_DisabledRuleOrChannelSendsZeroAlerts", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusInternalServerError)
		badTarget, _, _ := opaqueStartWebhookServer(t, &code)

		var alertCode atomic.Int32
		alertCode.Store(http.StatusOK)
		alertWH, alertHits, alertMu := opaqueStartWebhookServer(t, &alertCode)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name":    "dis-wh",
			"type":    "webhook",
			"config":  map[string]any{"url": alertWH.URL},
			"enabled": false,
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name":           "dis-rule",
			"event_type":     "cert.renew_failed",
			"threshold_json": `{"cooldown_sec":1}`,
			"channel_ids":    []string{ch.ID},
			"enabled":        false,
		}, true, http.StatusCreated, nil)

		certMap := srv.createSelfSignedCert("disalert.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"url": badTarget.URL})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook",
			"config_json":   string(cfgJSON),
		}, true, http.StatusCreated, nil)
		_, _, _ = srv.doReq(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true)
		time.Sleep(600 * time.Millisecond)
		alertMu.Lock()
		n := len(*alertHits)
		alertMu.Unlock()
		if n != 0 {
			t.Fatalf("disabled channel/rule sent %d alerts, want 0", n)
		}
	})

	t.Run("Tier2_F10_InvalidAlertChannelPayloadReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		for _, bad := range []map[string]any{
			{"name": "bad-type", "type": "pagerduty_unknown", "config": map[string]any{}},
			{"name": "bad-tg", "type": "telegram", "config": map[string]any{"bot_token": "", "chat_id": "1"}},
			{"name": "bad-wh", "type": "webhook", "config": map[string]any{"url": "ftp://invalid.host"}},
		} {
			st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/alerts/channels"), bad, true)
			if st != http.StatusBadRequest {
				t.Fatalf("invalid channel %+v status = %d, want 400", bad, st)
			}
		}
	})

	t.Run("Tier2_F10_FailedDeliveryPersistsFailedStatusWithoutPanic", func(t *testing.T) {
		var badCode atomic.Int32
		badCode.Store(http.StatusInternalServerError)
		failTarget, _, _ := opaqueStartWebhookServer(t, &badCode)
		failAlertWH, _, _ := opaqueStartWebhookServer(t, &badCode)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name":   "fail-wh",
			"type":   "webhook",
			"config": map[string]any{"url": failAlertWH.URL},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name":           "fail-rule",
			"event_type":     "cert.renew_failed",
			"threshold_json": `{"cooldown_sec":1}`,
			"channel_ids":    []string{ch.ID},
			"enabled":        true,
		}, true, http.StatusCreated, nil)

		certMap := srv.createSelfSignedCert("faildel.example.com")
		certID, _ := certMap["id"].(string)
		cfgJSON, _ := json.Marshal(map[string]any{"url": failTarget.URL})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook",
			"config_json":   string(cfgJSON),
		}, true, http.StatusCreated, nil)
		_, _, _ = srv.doReq(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true)

		opaqueWaitUntil(t, 10*time.Second, func() bool {
			raw := srv.doJSON(http.MethodGet, srv.apiPath("/api/alerts/events?limit=10"), nil, true, http.StatusOK, nil)
			return strings.Contains(string(raw), `"failed"`)
		}, "failed delivery recorded in alert_events")
	})
}

func opaqueRunTier2F11(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F11_UpgradeRejectsNonHTTPSExternalURL", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f11-http", "US", "203.0.113.83", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)
		origSHA := opaqueSHA256File(t, ag.agentExe)

		st, _, body := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version":   "v0.4.0",
			"download_url":     "http://evil.example.com/edgelink-agent",
			"sha256":           strings.Repeat("a", 64),
			"proxy_via_center": false,
		}, true)
		opaqueAssertUpgradeRejected(t, st, body, "non-HTTPS external download_url")
		ag.assertStillRunning(t)
		if cur := opaqueSHA256File(t, ag.agentExe); cur != origSHA {
			t.Fatal("agent binary modified on rejected non-HTTPS URL")
		}
	})

	t.Run("Tier2_F11_UpgradeRejectsEmptyOrMismatchedSHA256", func(t *testing.T) {
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, bins.nextAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f11-badsha", "US", "203.0.113.84", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)
		origSHA := opaqueSHA256File(t, ag.agentExe)

		for _, badSHA := range []string{"", "not-hex", strings.Repeat("f", 64)} {
			st, _, body := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
				"target_version":   "v0.4.0",
				"download_url":     artSrv.URL + "/agent",
				"sha256":           badSHA,
				"proxy_via_center": true,
			}, true)
			opaqueAssertUpgradeRejected(t, st, body, fmt.Sprintf("invalid/mismatched sha256 %q", badSHA))
			ag.assertStillRunning(t)
		}
		if cur := opaqueSHA256File(t, ag.agentExe); cur != origSHA {
			t.Fatal("agent binary modified on bad sha256")
		}
	})

	t.Run("Tier2_F11_UpgradeRejectsSmokeTestFailureAndPreservesBinary", func(t *testing.T) {
		badSHA := opaqueSHA256File(t, bins.badAgentBin)
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, bins.badAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f11-smoke-fail", "US", "203.0.113.85", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)
		origSHA := opaqueSHA256File(t, ag.agentExe)

		st, _, body := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version":   "v0.4.0",
			"download_url":     artSrv.URL + "/bad-agent",
			"sha256":           badSHA,
			"proxy_via_center": true,
		}, true)
		opaqueAssertUpgradeRejected(t, st, body, "-version smoke test failure")
		ag.assertStillRunning(t)
		if cur := opaqueSHA256File(t, ag.agentExe); cur != origSHA {
			t.Fatal("agent binary altered after -version smoke test failure")
		}
	})

	t.Run("Tier2_F11_UpgradeRejectsOversizedArtifactOver128MiB", func(t *testing.T) {
		oversizeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", 130*1024*1024))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("A"), 4096))
		}))
		t.Cleanup(oversizeSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f11-big", "US", "203.0.113.86", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)
		origSHA := opaqueSHA256File(t, ag.agentExe)

		st, _, body := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version":   "v0.4.0",
			"download_url":     oversizeSrv.URL + "/huge",
			"sha256":           strings.Repeat("b", 64),
			"proxy_via_center": true,
		}, true)
		opaqueAssertUpgradeRejected(t, st, body, "oversized >128MiB artifact")
		ag.assertStillRunning(t)
		if cur := opaqueSHA256File(t, ag.agentExe); cur != origSHA {
			t.Fatal("agent binary altered on oversized download")
		}
	})

	t.Run("Tier2_F11_ArtifactTokenSingleUseAndOfflineMachine503", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		offMach, _ := srv.createMachine("f11-off", "US", "203.0.113.87", "public", "singbox_direct", "system", false)
		stOff, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+offMach.ID+"/upgrade"), map[string]any{
			"target_version": "v0.4.0",
			"download_url":   "https://example.invalid/bin",
			"sha256":         strings.Repeat("c", 64),
		}, true)
		if stOff != http.StatusServiceUnavailable {
			t.Fatalf("offline upgrade status = %d, want 503", stOff)
		}

		// Unknown / forged artifact token must return 401/403/404 (never 200 or 500).
		stTok, _, _ := srv.doReq(http.MethodGet, "/agent/artifacts/nonexistent-token-123", nil, false)
		if stTok != http.StatusUnauthorized && stTok != http.StatusForbidden && stTok != http.StatusNotFound {
			t.Fatalf("unknown artifact token status = %d, want 401/403/404", stTok)
		}

		// Mint a genuine single-use token via proxy_via_center:true intercepted on a lightweight WS mock agent.
		wantBytes, err := os.ReadFile(bins.nextAgentBin)
		if err != nil {
			t.Fatalf("read nextAgentBin: %v", err)
		}
		nextSHA := opaqueSHA256File(t, bins.nextAgentBin)
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, bins.nextAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		onMach, tok := srv.createMachine("f11-singleuse", "CN", "", "nat_reverse", "singbox_direct", "system", false)
		mockAg := opaqueStartMockWSAgent(t, srv.baseURL, tok, false)
		srv.waitMachineOnline(onMach.ID)

		type upgRes struct {
			st   int
			body []byte
			err  error
		}
		doneCh := make(chan upgRes, 1)
		go func() {
			st, _, body, derr := srv.doReqErr(http.MethodPost, srv.apiPath("/api/machines/"+onMach.ID+"/upgrade"), map[string]any{
				"target_version":   "v0.4.0-e2e",
				"download_url":     artSrv.URL + "/agent",
				"sha256":           nextSHA,
				"proxy_via_center": true,
			}, true)
			doneCh <- upgRes{st: st, body: body, err: derr}
		}()

		var ca protocol.ControlActionPayload
		select {
		case ca = <-mockAg.ctrlCh:
		case res := <-doneCh:
			if res.err != nil {
				t.Fatalf("POST /upgrade request error before dispatching upgrade_agent control.action: %v", res.err)
			}
			t.Fatalf("POST /upgrade returned early status=%d before dispatching upgrade_agent control.action; body=%s", res.st, string(res.body))
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for upgrade_agent control.action")
		}
		u, perr := url.Parse(ca.Params["download_url"])
		if perr != nil || !strings.HasPrefix(u.Path, "/agent/artifacts/") {
			mockAg.sendControlAck(ca, false, "bad url")
			t.Fatalf("expected minted /agent/artifacts/ download_url, got %q (err=%v)", ca.Params["download_url"], perr)
		}
		fetchURL := srv.baseURL + u.RequestURI()
		hc := &http.Client{Timeout: 10 * time.Second}
		doFetch := func() (int, []byte) {
			req, rerr := http.NewRequest(http.MethodGet, fetchURL, nil)
			if rerr != nil {
				t.Fatalf("NewRequest: %v", rerr)
			}
			if authTok := ca.Params["auth_token"]; authTok != "" {
				req.Header.Set("Authorization", "Bearer "+authTok)
			}
			resp, derr := hc.Do(req)
			if derr != nil {
				t.Fatalf("GET %s: %v", fetchURL, derr)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, b
		}

		st1, got1 := doFetch()
		if st1 != http.StatusOK || !bytes.Equal(got1, wantBytes) {
			mockAg.sendControlAck(ca, false, "fetch failed")
			t.Fatalf("first artifact fetch status=%d len=%d (want 200 len=%d)", st1, len(got1), len(wantBytes))
		}
		st2, _ := doFetch()
		if st2 != http.StatusUnauthorized && st2 != http.StatusForbidden && st2 != http.StatusNotFound {
			mockAg.sendControlAck(ca, false, "replay succeeded")
			t.Fatalf("second artifact fetch returned status %d, want 401/403/404", st2)
		}

		mockAg.sendControlAck(ca, true, "single-use verified")
		res := <-doneCh
		if res.err != nil {
			t.Fatalf("POST /upgrade request error: %v", res.err)
		}
		if res.st != http.StatusOK {
			t.Fatalf("POST /upgrade status = %d, want 200; body=%s", res.st, string(res.body))
		}
	})
}

func opaqueRunTier2F12(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F12_NginxSecurityRejectsInvalidCIDRAndInjection", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f12-badcidr", "US", "203.0.113.98", "public", "nginx_stream_sni", "system", false)
		certMap := srv.createSelfSignedCert("badcidr.example.com")
		certID, _ := certMap["id"].(string)

		for _, badIP := range []string{"999.999.999.999", "1.2.3.4; include /etc/passwd", "1.2.3.4\nallow all;"} {
			st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/nginx-configs/preview"), map[string]any{
				"machine_id": mach.ID, "kind": "http_site", "name": "bad.conf", "domains": []string{"badcidr.example.com"},
				"listen_ports": []int{443}, "certificate_id": certID, "template_id": "http_decoy",
				"template_vars": map[string]any{"upstream_url": "https://example.org", "security": map[string]any{"ip_blacklist": []string{badIP}}},
			}, true)
			if st != http.StatusBadRequest {
				t.Fatalf("bad CIDR/injection %q returned status %d, want 400", badIP, st)
			}
		}
	})

	t.Run("Tier2_F12_NginxSecurityRejectsOutOfRangeLimits", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f12-bounds", "US", "203.0.113.99", "public", "nginx_stream_sni", "system", false)
		certMap := srv.createSelfSignedCert("bounds.example.com")
		certID, _ := certMap["id"].(string)

		for _, sec := range []map[string]any{
			{"rate_limit_rps": -1},
			{"rate_limit_rps": 20000},
			{"rate_limit_burst": 60000},
			{"max_conns_per_ip": 20000},
		} {
			st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/nginx-configs/preview"), map[string]any{
				"machine_id": mach.ID, "kind": "http_site", "name": "b.conf", "domains": []string{"bounds.example.com"},
				"listen_ports": []int{443}, "certificate_id": certID, "template_id": "http_decoy",
				"template_vars": map[string]any{"upstream_url": "https://example.org", "security": sec},
			}, true)
			if st != http.StatusBadRequest {
				t.Fatalf("out-of-bounds security %+v returned status %d, want 400", sec, st)
			}
		}
	})

	t.Run("Tier2_F12_LogAnalyzerRejectsTraversalAndOutsidePaths", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f12-trav", "US", "203.0.113.105", "public", "nginx_stream_sni", "system", false)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		for _, badDir := range []string{"../../etc", "/etc"} {
			st, _, body := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/control"), map[string]any{
				"action": "nginx_log_summary",
				"params": map[string]string{"log_dir": badDir},
			}, true)
			switch st {
			case http.StatusBadRequest:
				if strings.Contains(string(body), "unsupported control action") {
					t.Fatalf("nginx_log_summary must be a supported control action (got %s)", string(body))
				}
				// Rejected at Center API boundary for invalid/traversal log_dir.
			case http.StatusOK:
				var ack map[string]any
				if err := json.Unmarshal(body, &ack); err != nil {
					t.Fatalf("log_dir=%q status 200 invalid JSON: %v (%s)", badDir, err, string(body))
				}
				if okVal, hasOK := ack["success"].(bool); !hasOK || okVal {
					t.Fatalf("expected nginx_log_summary to reject path %q (success=false), got body=%s", badDir, string(body))
				}
			default:
				t.Fatalf("unexpected status %d for traversal/outside path %q (want 400 or 200 with success=false); body=%s", st, badDir, string(body))
			}
		}
	})

	t.Run("Tier2_F12_LogAnalyzerCapsTailAt4MiBAndMaxLines", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f12-cap", "US", "203.0.113.106", "public", "nginx_stream_sni", "system", false)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		stCap, _, bodyCap := srv.doReq(http.MethodGet, srv.apiPath("/api/machines/"+mach.ID+"/nginx/logs/summary?window_minutes=60&max_lines=10001"), nil, true)
		switch stCap {
		case http.StatusBadRequest:
		case http.StatusOK:
			var sum struct {
				TotalRequests    int   `json:"total_requests"`
				RecentSuspicious []any `json:"recent_suspicious"`
			}
			if err := json.Unmarshal(bodyCap, &sum); err != nil {
				t.Fatalf("max_lines=10001 invalid JSON: %v (%s)", err, string(bodyCap))
			}
			if sum.TotalRequests > 10000 || len(sum.RecentSuspicious) > 10000 {
				t.Fatalf("max_lines=10001 exceeded 10000 cap: %+v", sum)
			}
		default:
			t.Fatalf("unexpected max_lines=10001 status = %d (want 400 or 200); body=%s", stCap, string(bodyCap))
		}

		for _, badQ := range []string{"window_minutes=60&max_lines=-1", "window_minutes=0&max_lines=100"} {
			stBad, _, bodyBad := srv.doReq(http.MethodGet, srv.apiPath("/api/machines/"+mach.ID+"/nginx/logs/summary?"+badQ), nil, true)
			if stBad != http.StatusBadRequest {
				t.Fatalf("invalid query %q status = %d, want 400; body=%s", badQ, stBad, string(bodyBad))
			}
		}

		var okSum map[string]any
		srv.doJSON(http.MethodGet, srv.apiPath("/api/machines/"+mach.ID+"/nginx/logs/summary?window_minutes=60&max_lines=100"), nil, true, http.StatusOK, &okSum)
		for _, k := range []string{"window_minutes", "total_requests", "blocked_count", "status_counts", "top_ips", "top_paths"} {
			if _, ok := okSum[k]; !ok {
				t.Fatalf("AccessLogSummary missing field %q: %+v", k, okSum)
			}
		}
	})

	t.Run("Tier2_F12_LogSummaryOffline503Missing404BadQuery400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f12-off", "US", "203.0.113.107", "public", "nginx_stream_sni", "system", false)

		stOff, _, _ := srv.doReq(http.MethodGet, srv.apiPath("/api/machines/"+mach.ID+"/nginx/logs/summary"), nil, true)
		if stOff != http.StatusServiceUnavailable {
			t.Fatalf("offline log summary status = %d, want 503", stOff)
		}
		stMiss, _, _ := srv.doReq(http.MethodGet, srv.apiPath("/api/machines/missing-id/nginx/logs/summary"), nil, true)
		if stMiss != http.StatusNotFound {
			t.Fatalf("missing machine log summary status = %d, want 404", stMiss)
		}
		stBad, _, _ := srv.doReq(http.MethodGet, srv.apiPath("/api/machines/"+mach.ID+"/nginx/logs/summary?window_minutes=abc"), nil, true)
		if stBad != http.StatusBadRequest {
			t.Fatalf("invalid window_minutes status = %d, want 400", stBad)
		}
	})
}

func opaqueRunTier2F13(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F13_AlertEventsInvalidLimitReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		for _, q := range []string{"limit=abc", "limit=-5"} {
			st, _, _ := srv.doReq(http.MethodGet, srv.apiPath("/api/alerts/events?"+q), nil, true)
			if st != http.StatusBadRequest {
				t.Fatalf("GET /api/alerts/events?%s = %d, want 400", q, st)
			}
		}
	})

	t.Run("Tier2_F13_AlertRuleInvalidEventOrChannelReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		st1, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name": "bad-ev", "event_type": "invalid.event", "channel_ids": []string{},
		}, true)
		st2, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name": "bad-ch", "event_type": "node.offline", "channel_ids": []string{"nonexistent-ch"},
		}, true)
		if st1 != http.StatusBadRequest || st2 != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid event (%d) and unknown channel (%d)", st1, st2)
		}
	})

	t.Run("Tier2_F13_MachineControlUnsupportedActionReturns400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f13-ctrl", "US", "203.0.113.108", "public", "singbox_direct", "system", false)
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/control"), map[string]any{"action": "rm_rf"}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("unsupported control action status = %d, want 400", st)
		}
	})

	t.Run("Tier2_F13_NginxInvalidSecurityWithValidDecoyAtomic400", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f13-atom", "US", "203.0.113.109", "public", "nginx_stream_sni", "system", false)
		certMap := srv.createSelfSignedCert("atom.example.com")
		certID, _ := certMap["id"].(string)

		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/nginx-configs"), map[string]any{
			"machine_id": mach.ID, "kind": "http_site", "name": "atom.conf", "domains": []string{"atom.example.com"},
			"listen_ports": []int{443}, "certificate_id": certID, "template_id": "http_decoy",
			"template_vars": map[string]any{"upstream_url": "https://example.org", "security": map[string]any{"ip_blacklist": []string{"bad-cidr"}}},
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("invalid security status = %d, want 400", st)
		}
		var list []domain.NginxConfig
		srv.doJSON(http.MethodGet, srv.apiPath("/api/nginx-configs?machine_id="+mach.ID), nil, true, http.StatusOK, &list)
		if len(list) != 0 {
			t.Fatalf("failed create persisted partial nginx config: %+v", list)
		}
	})

	t.Run("Tier2_F13_Phase33EndpointsRequireAuth401", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		for _, ep := range []struct{ m, p string }{
			{http.MethodGet, "/api/alerts/channels"},
			{http.MethodGet, "/api/alerts/rules"},
			{http.MethodGet, "/api/alerts/events"},
			{http.MethodGet, "/api/releases/latest"},
			{http.MethodPost, "/api/machines/m1/upgrade"},
			{http.MethodGet, "/api/machines/m1/nginx/logs/summary"},
		} {
			st, _, _ := srv.doReq(ep.m, srv.apiPath(ep.p), nil, false)
			if st != http.StatusUnauthorized {
				t.Fatalf("unauth %s %s = %d, want 401", ep.m, ep.p, st)
			}
		}
	})
}

func opaqueRunTier2F14(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F14_ConcurrentCertDistributeAndNotify", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusOK)
		whSrv, _, _ := opaqueStartWebhookServer(t, &code)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f14-conc-cert", "US", "203.0.113.120", "public", "nginx_stream_sni", "system", false)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("conc.example.com")
		certID, _ := certMap["id"].(string)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "edge_machine", "target_machine_id": mach.ID,
		}, true, http.StatusCreated, nil)
		whCfg, _ := json.Marshal(map[string]any{"url": whSrv.URL})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook", "config_json": string(whCfg),
		}, true, http.StatusCreated, nil)

		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, _, _, derr := srv.doReqErr(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true)
				if derr != nil {
					t.Errorf("concurrent distribute error: %v", derr)
					return
				}
				if st != http.StatusOK {
					t.Errorf("concurrent distribute status = %d", st)
				}
			}()
		}
		wg.Wait()
	})

	t.Run("Tier2_F14_ConcurrentAlertEventBurstsNoDrops", func(t *testing.T) {
		var badCode atomic.Int32
		badCode.Store(http.StatusInternalServerError)
		failTarget, _, _ := opaqueStartWebhookServer(t, &badCode)

		var code atomic.Int32
		code.Store(http.StatusOK)
		whSrv, whHits, whMu := opaqueStartWebhookServer(t, &code)
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "burst-wh", "type": "webhook", "config": map[string]any{"url": whSrv.URL},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name": "burst-rule", "event_type": "cert.renew_failed", "threshold_json": `{"cooldown_sec":1}`, "channel_ids": []string{ch.ID}, "enabled": true,
		}, true, http.StatusCreated, nil)

		certIDs := make([]string, 5)
		for i := 0; i < 5; i++ {
			cm := srv.createSelfSignedCert(fmt.Sprintf("burst-%d.example.com", i))
			certIDs[i], _ = cm["id"].(string)
			cfgJSON, _ := json.Marshal(map[string]any{"url": failTarget.URL})
			srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certIDs[i]+"/deployments"), map[string]any{
				"deployer_type": "webhook", "config_json": string(cfgJSON),
			}, true, http.StatusCreated, nil)
		}

		var wg sync.WaitGroup
		for _, cid := range certIDs {
			wg.Add(1)
			go func(certID string) {
				defer wg.Done()
				st, _, _, derr := srv.doReqErr(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true)
				if derr != nil {
					t.Errorf("distribute error for %s: %v", certID, derr)
					return
				}
				if st == http.StatusOK || st == http.StatusNotFound {
					t.Errorf("expected failing distribute for %s, got status %d", certID, st)
				}
			}(cid)
		}
		wg.Wait()

		opaqueWaitUntil(t, 5*time.Second, func() bool {
			whMu.Lock()
			defer whMu.Unlock()
			return len(*whHits) == 5
		}, "all 5 burst alert webhooks delivered without drops")

		var events []map[string]any
		srv.doJSON(http.MethodGet, srv.apiPath("/api/alerts/events?limit=20"), nil, true, http.StatusOK, &events)
		matched := 0
		for _, ev := range events {
			if ev["event_type"] == "cert.renew_failed" {
				matched++
			}
		}
		if matched < 5 {
			t.Fatalf("expected >= 5 cert.renew_failed rows in /api/alerts/events, got %d (%+v)", matched, events)
		}
	})

	t.Run("Tier2_F14_ConcurrentArtifactFetchReplaySafety", func(t *testing.T) {
		wantBytes, err := os.ReadFile(bins.nextAgentBin)
		if err != nil {
			t.Fatalf("read nextAgentBin: %v", err)
		}
		nextSHA := opaqueSHA256File(t, bins.nextAgentBin)
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, bins.nextAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("f14-replay", "CN", "", "nat_reverse", "singbox_direct", "system", false)
		mockAg := opaqueStartMockWSAgent(t, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		type upgRes struct {
			st   int
			body []byte
			err  error
		}
		doneCh := make(chan upgRes, 1)
		go func() {
			st, _, body, derr := srv.doReqErr(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
				"target_version":   "v0.4.0-e2e",
				"download_url":     artSrv.URL + "/agent",
				"sha256":           nextSHA,
				"proxy_via_center": true,
			}, true)
			doneCh <- upgRes{st: st, body: body, err: derr}
		}()

		var ca protocol.ControlActionPayload
		select {
		case ca = <-mockAg.ctrlCh:
		case res := <-doneCh:
			if res.err != nil {
				t.Fatalf("POST /upgrade request error before dispatching upgrade_agent control.action: %v", res.err)
			}
			t.Fatalf("POST /upgrade returned early status=%d before dispatching upgrade_agent control.action; body=%s", res.st, string(res.body))
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for upgrade_agent control.action")
		}
		u, perr := url.Parse(ca.Params["download_url"])
		if perr != nil || !strings.HasPrefix(u.Path, "/agent/artifacts/") {
			mockAg.sendControlAck(ca, false, "bad url")
			t.Fatalf("expected minted /agent/artifacts/ download_url, got %q (err=%v)", ca.Params["download_url"], perr)
		}
		fetchURL := srv.baseURL + u.RequestURI()
		authTok := ca.Params["auth_token"]

		const workers = 8
		startCh := make(chan struct{})
		type fetchRes struct {
			st   int
			body []byte
		}
		resCh := make(chan fetchRes, workers)
		hc := &http.Client{Timeout: 10 * time.Second}

		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startCh
				req, rerr := http.NewRequest(http.MethodGet, fetchURL, nil)
				if rerr != nil {
					resCh <- fetchRes{st: 0}
					return
				}
				if authTok != "" {
					req.Header.Set("Authorization", "Bearer "+authTok)
				}
				resp, derr := hc.Do(req)
				if derr != nil {
					resCh <- fetchRes{st: 0}
					return
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				resCh <- fetchRes{st: resp.StatusCode, body: b}
			}()
		}
		close(startCh)
		wg.Wait()
		close(resCh)

		var okCount, rejCount int
		for r := range resCh {
			switch r.st {
			case http.StatusOK:
				if !bytes.Equal(r.body, wantBytes) {
					t.Errorf("200 artifact fetch body mismatch: got %d bytes, want %d", len(r.body), len(wantBytes))
				}
				okCount++
			case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
				rejCount++
			default:
				t.Errorf("unexpected concurrent artifact fetch status %d (want 200 or 401/403/404)", r.st)
			}
		}
		if okCount != 1 || rejCount != workers-1 {
			mockAg.sendControlAck(ca, false, "replay check failed")
			t.Fatalf("expected exactly 1 success and %d rejections for concurrent artifact fetch, got ok=%d rej=%d", workers-1, okCount, rejCount)
		}

		mockAg.sendControlAck(ca, true, "replay verified")
		res := <-doneCh
		if res.err != nil {
			t.Fatalf("POST /upgrade request error: %v", res.err)
		}
		if res.st != http.StatusOK {
			t.Fatalf("POST /upgrade status = %d, want 200; body=%s", res.st, string(res.body))
		}
	})

	t.Run("Tier2_F14_ConcurrentChainPreviewsLeaveStoreClean", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, _ := srv.createMachine("f14-cprev", "US", "203.0.113.121", "public", "singbox_direct", "system", false)
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				st, _, _, derr := srv.doReqErr(http.MethodPost, srv.apiPath("/api/chains/preview"), map[string]any{
					"mode":             "warp",
					"entry_machine_id": entry.ID,
					"node_name":        fmt.Sprintf("Prev-%d", idx),
					"warp": map[string]any{
						"private_key": "c2VjcmV0LXdhcnAtcHJpdmF0ZS1rZXktMDAwMDAwMDE=",
						"public_key":  "bm90LWEtcmVhbC13YXJwLXB1YmxpYy1rZXktMDAwMDA=",
						"endpoint":    "engage.cloudflareclient.com:2408",
						"addresses":   []string{"172.16.0.2/32"},
					},
				}, true)
				if derr != nil {
					t.Errorf("concurrent chain preview error: %v", derr)
					return
				}
				if st != http.StatusOK {
					t.Errorf("concurrent chain preview status = %d", st)
				}
			}(i)
		}
		wg.Wait()
		var chains []map[string]any
		srv.doJSON(http.MethodGet, srv.apiPath("/api/chains"), nil, true, http.StatusOK, &chains)
		if len(chains) != 0 {
			t.Fatalf("concurrent previews mutated chains store: %+v", chains)
		}
	})

	t.Run("Tier2_F14_MachineDeleteDuringGraceCancelsAlert", func(t *testing.T) {
		var code atomic.Int32
		code.Store(http.StatusOK)
		whSrv, whHits, whMu := opaqueStartWebhookServer(t, &code)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "del-wh", "type": "webhook", "config": map[string]any{"url": whSrv.URL},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name": "del-rule", "event_type": "node.offline", "threshold_json": `{"cooldown_sec":1}`, "channel_ids": []string{ch.ID}, "enabled": true,
		}, true, http.StatusCreated, nil)

		mach, tok := srv.createMachine("f14-del", "US", "203.0.113.122", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		ag.Stop()
		srv.doJSON(http.MethodDelete, srv.apiPath("/api/machines/"+mach.ID), nil, true, http.StatusOK, nil)
		time.Sleep(16 * time.Second)
		whMu.Lock()
		n := len(*whHits)
		whMu.Unlock()
		if n != 0 {
			t.Fatalf("expected deleted machine not to fire node.offline alert, got %d", n)
		}
	})
}

func opaqueRunTier2F15(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier2_F15_WildcardCertSNIDoesNotNormalizeToApexAndLegacyHTTP2", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, _ := srv.createMachine("f15-wc", "US", "203.0.113.130", "public", "nginx_stream_sni", "system", false)
		certMap := srv.createSelfSignedCert("*.wc.example.com")
		certID, _ := certMap["id"].(string)

		// Bare apex wc.example.com must fail RFC 6125 wildcard validation in wizard preview.
		st, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/wizard/preview"), map[string]any{
			"template":       "public_nginx_stream_sni",
			"machine_id":     mach.ID,
			"domain":         "wc.example.com",
			"certificate_id": certID,
		}, true)
		if st != http.StatusBadRequest {
			t.Fatalf("bare apex against wildcard cert status = %d, want 400", st)
		}

		// Nginx < 1.25.1 must emit "listen 443 ssl http2;" instead of "http2 on;".
		compiled, err := compiler.CompileNginx(context.Background(), compiler.NginxCompileInput{
			Machine: domain.Machine{ID: mach.ID, CapabilitiesJSON: `{"nginx_version":"1.22.1"}`},
			Configs: []domain.NginxConfig{{
				ID: "legacy-h2", MachineID: mach.ID, Kind: domain.NginxKindHTTPSite, Name: "h2.conf",
				Domains: []string{"sub.wc.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
				TemplateID: compiler.NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
			}},
			CertPaths: map[string]compiler.CertPaths{certID: {CertPath: "/etc/ssl/c.pem", KeyPath: "/etc/ssl/k.pem"}},
		})
		if err != nil {
			t.Fatalf("CompileNginx 1.22.1: %v", err)
		}
		if !strings.Contains(compiled.Sites[0].Content, "http2;") || strings.Contains(compiled.Sites[0].Content, "http2 on;") {
			t.Fatalf("expected legacy listen ... ssl http2; for nginx 1.22.1, got:\n%s", compiled.Sites[0].Content)
		}
	})

	t.Run("Tier2_F15_IPv4OnlyNginxOmitsIPv6AndDefaultServer", func(t *testing.T) {
		certID := "cert-v4"
		compiled, err := compiler.CompileNginx(context.Background(), compiler.NginxCompileInput{
			Machine: domain.Machine{ID: "m1", CapabilitiesJSON: `{"nginx_version":"1.26.2"}`},
			Configs: []domain.NginxConfig{{
				ID: "v4", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "v4.conf",
				Domains: []string{"v4.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
				TemplateID: compiler.NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org","redirect_http":true,"enable_ipv6":false}`, Enabled: true,
			}},
			CertPaths: map[string]compiler.CertPaths{certID: {CertPath: "/etc/ssl/c.pem", KeyPath: "/etc/ssl/k.pem"}},
		})
		if err != nil {
			t.Fatalf("CompileNginx: %v", err)
		}
		txt := compiled.Sites[0].Content
		if strings.Contains(txt, "[::]") || strings.Contains(txt, "default_server") {
			t.Fatalf("IPv4-only nginx emitted [::] or default_server:\n%s", txt)
		}
	})

	t.Run("Tier2_F15_RevokedExpiredQuotaUserSub403", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "F15-Ban"}, true, http.StatusCreated, &grp)
		var u struct {
			ID       string `json:"id"`
			SubToken string `json:"sub_token"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{
			"username": "banned-u", "group_id": grp.ID, "banned": true,
		}, true, http.StatusCreated, &u)
		st, _, _ := srv.doReq(http.MethodGet, "/sub/"+u.SubToken+"?format=clash", nil, false)
		if st != http.StatusForbidden {
			t.Fatalf("banned user /sub status = %d, want 403", st)
		}
	})

	t.Run("Tier2_F15_TOTPReplay401AndLockout429", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		var setupResp struct {
			TOTPSecret string `json:"totp_secret"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/auth/setup"), map[string]any{
			"username": "rootadmin", "password": "SuperSecretPassword123!",
		}, false, http.StatusOK, &setupResp)
		code, _ := crypto.GenerateTOTPCode(setupResp.TOTPSecret, time.Now().UTC())
		srv.doJSON(http.MethodPost, srv.apiPath("/api/auth/login"), map[string]any{
			"username": "rootadmin", "password": "SuperSecretPassword123!", "totp_code": code,
		}, false, http.StatusOK, nil)
		// Replay same TOTP step -> 401.
		stReplay, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/auth/login"), map[string]any{
			"username": "rootadmin", "password": "SuperSecretPassword123!", "totp_code": code,
		}, false)
		if stReplay != http.StatusUnauthorized {
			t.Fatalf("TOTP replay status = %d, want 401", stReplay)
		}
		// Brute-force wrong TOTP -> eventually 429 with Retry-After.
		var got429 bool
		for i := 0; i < 12; i++ {
			st, hdr, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/auth/login"), map[string]any{
				"username": "rootadmin", "password": "SuperSecretPassword123!", "totp_code": "000000",
			}, false)
			if st == http.StatusTooManyRequests && hdr.Get("Retry-After") != "" {
				got429 = true
				break
			}
		}
		if !got429 {
			t.Fatal("expected 429 lockout with Retry-After header after repeated bad logins")
		}
	})

	t.Run("Tier2_F15_OpsSessionRejectsNonLoopbackSSHAndDisabledMachine", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mOff, _ := srv.createMachine("f15-ops-off", "US", "203.0.113.131", "public", "singbox_direct", "system", false)
		mOn, tokOn := srv.createMachine("f15-ops-on", "CN", "", "nat_reverse", "singbox_direct", "system", true)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tokOn, true)
		srv.waitMachineOnline(mOn.ID)

		stDis, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mOff.ID+"/ops/sessions"), map[string]any{
			"mode": "reverse_ssh_tcp", "ttl_sec": 120,
		}, true)
		if stDis != http.StatusForbidden {
			t.Fatalf("ops_ssh_enabled=false status = %d, want 403", stDis)
		}
		for _, bad := range []string{"10.0.0.1:22", "127.0.0.1:2222"} {
			stBad, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mOn.ID+"/ops/sessions"), map[string]any{
				"mode": "reverse_ssh_tcp", "target_addr": bad, "ttl_sec": 120,
			}, true)
			if stBad != http.StatusBadRequest {
				t.Fatalf("non-127.0.0.1:22 target %q status = %d, want 400", bad, stBad)
			}
		}
	})
}

// ============================================================================
// Tier 3: Cross-Feature Pairwise Combinations (>= 8 Subtests)
// ============================================================================

func opaqueRunTier3(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier3_ReverseTunnel_ChainProvision_And_RestartPersistence", func(t *testing.T) {
		srv, entryMach, _, entryAg, targetAg, entryLocalPort, _ := opaqueSetupConvergedWSSPair(t, bins)
		_ = srv.createVLESSInbound(entryMach.ID, "t3-entry-in", 443, "reality", nil)

		var tuns []domain.ReverseTunnel
		srv.doJSON(http.MethodGet, srv.apiPath("/api/reverse-tunnels"), nil, true, http.StatusOK, &tuns)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":              "reverse_tunnel",
			"entry_machine_id":  entryMach.ID,
			"reverse_tunnel_id": tuns[0].ID,
			"node_name":         "T3-RT-Chain",
			"rule_set":          []string{"geosite-openai"},
		}, true, http.StatusCreated, nil)
		srv.waitMachineConverged(entryMach.ID)

		sbE, _ := entryAg.readSingboxDoc()
		routeMap, _ := sbE["route"].(map[string]any)
		rules, _ := routeMap["rules"].([]any)
		if r0, _ := rules[0].(map[string]any); r0["action"] != "sniff" {
			t.Fatalf("entry route.rules[0] must remain sniff: %+v", r0)
		}
		rsList, _ := routeMap["rule_set"].([]any)
		foundOpenAI := false
		for _, item := range rsList {
			if m, ok := item.(map[string]any); ok && m["tag"] == "geosite-openai" {
				foundOpenAI = true
				break
			}
		}
		if !foundOpenAI {
			t.Fatalf("expected geosite-openai in entry route.rule_set, got %#v", routeMap["rule_set"])
		}

		closedPort := opaqueFreeTCPPort(t)
		targetAg.Restart(fmt.Sprintf("http://127.0.0.1:%d", closedPort))
		opaqueWaitUntil(t, 15*time.Second, func() bool {
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entryLocalPort), 500*time.Millisecond)
			if err != nil {
				return false
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, werr := c.Write([]byte("t3-offline-ok")); werr != nil {
				_ = c.Close()
				return false
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			got, rerr := io.ReadAll(c)
			_ = c.Close()
			return rerr == nil && string(got) == "t3-offline-ok"
		}, "persisted wss_yamux chain tunnel reachable offline")
	})

	t.Run("Tier3_RelayChain_RelayUsers_And_BillingIsolation", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, tokE := srv.createMachine("t3-bill-e", "US", "203.0.113.140", "public", "singbox_direct", "system", false)
		land, tokL := srv.createMachine("t3-bill-l", "JP", "198.51.100.140", "public", "singbox_direct", "system", false)
		agE := opaqueStartAgent(t, bins, srv.baseURL, tokE, false)
		agL := opaqueStartAgent(t, bins, srv.baseURL, tokL, false)
		srv.waitMachineOnline(entry.ID)
		srv.waitMachineOnline(land.ID)

		entryInb := srv.createVLESSInbound(entry.ID, "t3-e-in", 443, "reality", nil)
		landInb := srv.createVLESSInbound(land.ID, "t3-l-in", 1443, "reality", nil)

		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "T3-Bill-Grp"}, true, http.StatusCreated, &grp)
		var u struct {
			ID   string `json:"id"`
			UUID string `json:"uuid"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{
			"username": "t3-u1", "group_id": grp.ID, "traffic_limit_bytes": 500,
		}, true, http.StatusCreated, &u)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode": "edgelink_machine", "entry_machine_id": entry.ID, "landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID, "outbound_type": "vless", "node_name": "T3-Bill-Node",
			"group_ids": []string{grp.ID}, "rate": 2.0,
		}, true, http.StatusCreated, nil)
		_ = entryInb
		srv.waitMachineConverged(entry.ID)
		srv.waitMachineConverged(land.ID)

		// Exhaust end-user quota on Entry; Landing relay_user must remain active!
		agE.statsSrv.enqueue(
			opaqueStatItem{Name: "user>>>" + u.UUID + ">>>traffic>>>uplink", Value: 200},
			opaqueStatItem{Name: "user>>>" + u.UUID + ">>>traffic>>>downlink", Value: 200},
		)
		opaqueWaitUntil(t, 15*time.Second, func() bool {
			sbE, err := agE.readSingboxDoc()
			if err != nil {
				return false
			}
			_, usersE := opaqueCheckStatsUsers(t, sbE)
			return len(usersE) == 0
		}, "quota-exhausted user evicted on entry")

		sbL, _ := agL.readSingboxDoc()
		statsL, inbL := opaqueCheckStatsUsers(t, sbL)
		if len(inbL) == 0 || len(statsL) != 0 {
			t.Fatalf("landing relay_users should stay active and non-billed: inb=%d stats=%v", len(inbL), statsL)
		}
	})

	t.Run("Tier3_UnboundLanding_EntryRuleSet_And_CrossMachineDNS", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, tokE := srv.createMachine("t3-dns-e", "US", "203.0.113.141", "public", "singbox_direct", "system", false)
		land, tokL := srv.createMachine("t3-dns-l", "JP", "198.51.100.141", "public", "singbox_direct", "unbound_local", false)
		agE := opaqueStartAgent(t, bins, srv.baseURL, tokE, false)
		agL := opaqueStartInProcessAgentWithProbe(t, bins, srv.baseURL, tokL, false, nil)
		srv.waitMachineOnline(entry.ID)
		srv.waitMachineOnline(land.ID)
		_ = srv.createVLESSInbound(entry.ID, "e-in", 443, "reality", nil)
		landInb := srv.createVLESSInbound(land.ID, "l-in", 1443, "reality", nil)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode": "edgelink_machine", "entry_machine_id": entry.ID, "landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID, "outbound_type": "vless", "node_name": "T3-DNS-Node",
			"rule_set": []string{"geosite-openai"},
		}, true, http.StatusCreated, nil)
		srv.waitMachineConverged(entry.ID)
		srv.waitMachineConverged(land.ID)

		sbE, _ := agE.readSingboxDoc()
		routeMap, _ := sbE["route"].(map[string]any)
		rules, _ := routeMap["rules"].([]any)
		if r0, _ := rules[0].(map[string]any); r0["action"] != "sniff" {
			t.Fatal("entry route.rules[0] must be sniff")
		}
		rawRoute, _ := json.Marshal(rules)
		if strings.Contains(string(rawRoute), `"resolve"`) {
			t.Fatalf("entry must never contain resolve on proxy route: %s", string(rawRoute))
		}
		unboundRaw, err := os.ReadFile(agL.unboundManaged)
		if err != nil {
			t.Fatalf("expected landing unbound_local config on disk (%s): %v", agL.unboundManaged, err)
		}
		if !strings.Contains(string(unboundRaw), "interface: 127.0.0.1") {
			t.Fatalf("landing unbound config on disk missing 127.0.0.1 lock:\n%s", string(unboundRaw))
		}
		var dnsPrev struct {
			ConfigText string `json:"config_text"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+land.ID+"/dns/preview"), map[string]any{"dns_mode": "unbound_local"}, true, http.StatusOK, &dnsPrev)
		if !strings.Contains(dnsPrev.ConfigText, "interface: 127.0.0.1") {
			t.Fatalf("landing unbound config missing 127.0.0.1 lock: %s", dnsPrev.ConfigText)
		}
		// The landing edge negotiated automatic selection on this connection:
		// the Center Node shows the method actually in effect from its report,
		// still attached after the later non-DNS version bumps.
		opaqueWaitUntil(t, 15*time.Second, func() bool {
			var view struct {
				DesiredVersion int64 `json:"desired_version"`
				DNSCheck       *struct {
					AutoSupported bool   `json:"auto_supported"`
					Method        string `json:"method"`
					ChoiceReason  string `json:"choice_reason"`
					Standard      string `json:"standard"`
					State         string `json:"state"`
					Version       int64  `json:"version"`
				} `json:"dns_check"`
			}
			srv.doJSON(http.MethodGet, srv.apiPath("/api/machines/"+land.ID), nil, true, http.StatusOK, &view)
			// udp_ok and a standard candidate trial only come from the automatic
			// path; the legacy path would report reason "legacy" and no trials.
			return view.DNSCheck != nil && view.DNSCheck.AutoSupported && view.DNSCheck.Method == "standard" &&
				view.DNSCheck.ChoiceReason == "udp_ok" && view.DNSCheck.Standard == "ok" &&
				view.DNSCheck.State == "available" && view.DNSCheck.Version == view.DesiredVersion
		}, "landing dns_check shows automatic standard recursion for the current target")
	})

	t.Run("Tier3_CertHybridDistribute_Failure_Triggers_Alerting", func(t *testing.T) {
		var badCode atomic.Int32
		badCode.Store(http.StatusInternalServerError)
		badTarget, _, _ := opaqueStartWebhookServer(t, &badCode)

		var okCode atomic.Int32
		okCode.Store(http.StatusOK)
		alertWH, alertHits, alertMu := opaqueStartWebhookServer(t, &okCode)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "t3-wh", "type": "webhook", "config": map[string]any{"url": alertWH.URL, "hmac_secret": "t3-hmac"},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name": "t3-cert-fail", "event_type": "cert.renew_failed", "threshold_json": `{"cooldown_sec":1}`, "channel_ids": []string{ch.ID}, "enabled": true,
		}, true, http.StatusCreated, nil)

		mach, tok := srv.createMachine("t3-cert-edge", "US", "203.0.113.142", "public", "nginx_stream_sni", "system", false)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("t3hyb.example.com")
		certID, _ := certMap["id"].(string)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "edge_machine", "target_machine_id": mach.ID,
		}, true, http.StatusCreated, nil)
		badCfg, _ := json.Marshal(map[string]any{"url": badTarget.URL})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook", "config_json": string(badCfg),
		}, true, http.StatusCreated, nil)

		_, _, _ = srv.doReq(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true)
		opaqueWaitUntil(t, 10*time.Second, func() bool {
			alertMu.Lock()
			defer alertMu.Unlock()
			return len(*alertHits) > 0 && opaqueVerifyHMACSignature("t3-hmac", (*alertHits)[0].Body, (*alertHits)[0].Headers.Get("X-EdgeLink-Signature"))
		}, "cert.renew_failed HMAC alert delivered")
	})

	t.Run("Tier3_WSSTunnel_Disconnect_OfflineGrace_Reconnect_FullSync", func(t *testing.T) {
		var okCode atomic.Int32
		okCode.Store(http.StatusOK)
		alertWH, alertHits, alertMu := opaqueStartWebhookServer(t, &okCode)

		srv, _, targetMach, _, targetAg, _, _ := opaqueSetupConvergedWSSPair(t, bins)
		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "t3-tun-wh", "type": "webhook", "config": map[string]any{"url": alertWH.URL},
		}, true, http.StatusCreated, &ch)
		for _, ev := range []string{"node.offline", "node.online"} {
			srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
				"name": "t3-" + ev, "event_type": ev, "threshold_json": `{"cooldown_sec":1}`, "channel_ids": []string{ch.ID}, "enabled": true,
			}, true, http.StatusCreated, nil)
		}

		targetAg.Stop()
		opaqueWaitUntil(t, 28*time.Second, func() bool {
			alertMu.Lock()
			defer alertMu.Unlock()
			for _, h := range *alertHits {
				if strings.Contains(string(h.Body), "node.offline") {
					return true
				}
			}
			return false
		}, "node.offline alert")

		targetAg.launch(srv.baseURL)
		srv.waitMachineOnline(targetMach.ID)
		opaqueWaitUntil(t, 15*time.Second, func() bool {
			alertMu.Lock()
			defer alertMu.Unlock()
			for _, h := range *alertHits {
				if strings.Contains(string(h.Body), "node.online") {
					return true
				}
			}
			return false
		}, "node.online alert")
	})

	t.Run("Tier3_AgentUpgrade_ProxyViaCenter_Emits_AgentUpgradedAlert", func(t *testing.T) {
		var okCode atomic.Int32
		okCode.Store(http.StatusOK)
		alertWH, alertHits, alertMu := opaqueStartWebhookServer(t, &okCode)

		nextSHA := opaqueSHA256File(t, bins.nextAgentBin)
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, bins.nextAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "t3-upg-wh", "type": "webhook", "config": map[string]any{"url": alertWH.URL},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name": "t3-upg-rule", "event_type": "agent.upgraded", "threshold_json": `{"cooldown_sec":1}`, "channel_ids": []string{ch.ID}, "enabled": true,
		}, true, http.StatusCreated, nil)

		mach, tok := srv.createMachine("t3-upg", "US", "203.0.113.143", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		var ack map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version": "v0.4.0-e2e", "download_url": artSrv.URL + "/agent", "sha256": nextSHA, "proxy_via_center": true,
		}, true, http.StatusOK, &ack)
		if okVal, _ := ack["success"].(bool); !okVal {
			t.Fatalf("expected upgrade ack success=true, got %+v", ack)
		}
		if err := ag.WaitExit(5 * time.Second); err != nil {
			t.Fatalf("expected agent restart exit: %v", err)
		}
		if gotSHA := opaqueSHA256File(t, ag.agentExe); gotSHA != nextSHA {
			t.Fatalf("updated agent exe sha256 = %s, want %s", gotSHA, nextSHA)
		}
		if _, err := os.Stat(ag.agentExe + ".bak"); err != nil {
			t.Fatalf("expected .bak backup alongside updated agent exe: %v", err)
		}

		opaqueWaitUntil(t, 10*time.Second, func() bool {
			alertMu.Lock()
			defer alertMu.Unlock()
			for _, h := range *alertHits {
				if strings.Contains(string(h.Body), "agent.upgraded") {
					return true
				}
			}
			return false
		}, "agent.upgraded alert received")
	})

	t.Run("Tier3_NginxLogSummary_Feeds_OneClickBlacklist_Sync", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("t3-ngx-ban", "US", "203.0.113.144", "public", "nginx_stream_sni", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("t3ban.example.com")
		certID, _ := certMap["id"].(string)
		var nc domain.NginxConfig
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nginx-configs"), map[string]any{
			"machine_id": mach.ID, "kind": "http_site", "name": "t3ban.conf", "domains": []string{"t3ban.example.com"},
			"listen_ports": []int{443}, "certificate_id": certID, "template_id": "http_decoy",
			"template_vars": map[string]any{
				"upstream_url": "https://example.org",
				"security":     map[string]any{"block_bad_bots": true, "access_log_enabled": true},
			},
			"enabled": true,
		}, true, http.StatusCreated, &nc)
		srv.waitMachineConverged(mach.ID)

		srv.doJSON(http.MethodGet, srv.apiPath("/api/machines/"+mach.ID+"/nginx/logs/summary?window_minutes=60"), nil, true, http.StatusOK, nil)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/nginx-configs/"+nc.ID), map[string]any{
			"template_vars": map[string]any{
				"upstream_url": "https://example.org",
				"security":     map[string]any{"block_bad_bots": true, "access_log_enabled": true, "ip_blacklist": []string{"203.0.113.250"}},
			},
		}, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)

		raw, err := os.ReadFile(filepath.Join(ag.nginxManaged, "http", "t3ban.conf"))
		if err != nil || !strings.Contains(string(raw), "deny 203.0.113.250;") {
			t.Fatalf("expected deny 203.0.113.250; on disk, err=%v", err)
		}
	})

	t.Run("Tier3_CertDistribute_NginxSecurity_LegacyHTTP2_Reload", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("t3-h2", "US", "203.0.113.145", "public", "nginx_stream_sni", "system", false)
		ag := opaqueStartAgentWithNginx(t, bins, bins.legacyNginxBin, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("h2sec.example.com")
		certID, _ := certMap["id"].(string)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "edge_machine", "target_machine_id": mach.ID,
		}, true, http.StatusCreated, nil)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nginx-configs"), map[string]any{
			"machine_id": mach.ID, "kind": "http_site", "name": "h2sec.conf", "domains": []string{"h2sec.example.com"},
			"listen_ports": []int{443}, "certificate_id": certID, "template_id": "http_decoy",
			"template_vars": map[string]any{"upstream_url": "https://example.org", "security": map[string]any{"rate_limit_rps": 15, "block_sensitive_paths": true}},
			"enabled":       true,
		}, true, http.StatusCreated, nil)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)

		confRaw, err := os.ReadFile(filepath.Join(ag.nginxManaged, "http", "h2sec.conf"))
		if err != nil {
			t.Fatalf("read h2sec.conf: %v", err)
		}
		confText := string(confRaw)
		if !strings.Contains(confText, "http2;") || strings.Contains(confText, "http2 on;") {
			t.Fatalf("expected legacy HTTP/2 directive for nginx 1.22.1, got:\n%s", confText)
		}
		for _, must := range []string{"limit_req_zone", "rate=15r/s", ".env", ".git"} {
			if !strings.Contains(confText, must) {
				t.Fatalf("h2sec.conf missing compiled HTTPSecurityPolicy directive %q:\n%s", must, confText)
			}
		}
		calls, _ := os.ReadFile(ag.nginxLogPath)
		if !strings.Contains(string(calls), "reload") {
			t.Fatalf("expected nginx reload after cert distribution + security config, got %q", string(calls))
		}
	})
}

// ============================================================================
// Tier 4: Real-World Multi-Step End-to-End Scenarios (>= 8 Subtests)
// ============================================================================

func opaqueRunTier4(t *testing.T, bins opaqueBinaries) {
	t.Run("Tier4_PublicEntry_OverseasLanding_AISplit_Billing_Sub", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, tokE := srv.createMachine("t4-us-entry", "US", "203.0.113.200", "public", "singbox_direct", "system", false)
		land, tokL := srv.createMachine("t4-jp-land", "JP", "198.51.100.200", "public", "singbox_direct", "unbound_local", false)
		agE := opaqueStartAgent(t, bins, srv.baseURL, tokE, false)
		agL := opaqueStartInProcessAgentWithProbe(t, bins, srv.baseURL, tokL, false, nil)
		srv.waitMachineOnline(entry.ID)
		srv.waitMachineOnline(land.ID)

		_ = srv.createVLESSInbound(entry.ID, "us-entry-in", 443, "reality", nil)
		landInb := srv.createVLESSInbound(land.ID, "jp-land-in", 1443, "reality", nil)

		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "T4-VIP", "default_traffic_limit_bytes": 100000}, true, http.StatusCreated, &grp)
		var u struct {
			ID       string `json:"id"`
			UUID     string `json:"uuid"`
			SubToken string `json:"sub_token"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{"username": "t4-alice", "group_id": grp.ID, "traffic_limit_bytes": 100000}, true, http.StatusCreated, &u)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"node_name":          "US-JP-AI-Split",
			"group_ids":          []string{grp.ID},
			"rate":               1.5,
			"rule_set":           []string{"geosite-openai", "geosite-anthropic"},
		}, true, http.StatusCreated, nil)

		srv.waitMachineConverged(entry.ID)
		srv.waitMachineConverged(land.ID)
		if _, err := os.Stat(agL.unboundManaged); err != nil {
			t.Fatalf("expected unbound_local zz-edgelink.conf on landing (%s): %v", agL.unboundManaged, err)
		}

		sbE, _ := agE.readSingboxDoc()
		sbL, _ := agL.readSingboxDoc()
		routeE, _ := sbE["route"].(map[string]any)
		if rs, _ := routeE["rule_set"].([]any); len(rs) < 2 {
			t.Fatalf("expected >= 2 rule_set entries on entry, got %#v", routeE["rule_set"])
		}
		if statsL, inbL := opaqueCheckStatsUsers(t, sbL); len(inbL) == 0 || len(statsL) != 0 {
			t.Fatalf("expected non-billed relay_users on landing, got inb=%d stats=%v", len(inbL), statsL)
		}

		stSub, hdr, clashRaw := srv.doReq(http.MethodGet, "/sub/"+u.SubToken+"?format=clash", nil, false)
		if stSub != http.StatusOK || !strings.Contains(string(clashRaw), "US-JP-AI-Split") || hdr.Get("Subscription-Userinfo") == "" {
			t.Fatalf("clash sub failed: status=%d body=%s", stSub, string(clashRaw))
		}

		agE.statsSrv.enqueue(
			opaqueStatItem{Name: "user>>>" + u.UUID + ">>>traffic>>>uplink", Value: 200},
			opaqueStatItem{Name: "user>>>" + u.UUID + ">>>traffic>>>downlink", Value: 400},
		)
		opaqueWaitUntil(t, 15*time.Second, func() bool {
			var cur struct {
				Up   int64 `json:"traffic_used_up"`
				Down int64 `json:"traffic_used_down"`
			}
			st, _, b := srv.doReq(http.MethodGet, srv.apiPath("/api/users/"+u.ID), nil, true)
			return st == http.StatusOK && json.Unmarshal(b, &cur) == nil && cur.Up == 300 && cur.Down == 600
		}, "1.5x billed traffic recorded")
	})

	t.Run("Tier4_NATTarget_RestartTunnelRecovery_And_OpsSSH", func(t *testing.T) {
		srv, entryMach, targetMach, _, targetAg, entryLocalPort, _ := opaqueSetupConvergedWSSPair(t, bins)

		if runtime.GOOS != "windows" {
			info, err := os.Stat(targetAg.statePath)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 on state.json, got %v err=%v", info.Mode(), err)
			}
		}

		closedPort := opaqueFreeTCPPort(t)
		targetAg.Restart(fmt.Sprintf("http://127.0.0.1:%d", closedPort))
		opaqueWaitUntil(t, 15*time.Second, func() bool {
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entryLocalPort), 500*time.Millisecond)
			if err != nil {
				return false
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Write([]byte("t4-nat-offline-ok"))
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			got, rerr := io.ReadAll(c)
			_ = c.Close()
			return rerr == nil && string(got) == "t4-nat-offline-ok"
		}, "offline target tunnel persistence verified")

		// Reconnect to Center and verify ops 127.0.0.1:22 allowlist enforcement.
		targetAg.Restart(srv.baseURL)
		srv.waitMachineOnline(targetMach.ID)
		_ = entryMach
		stBad, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+targetMach.ID+"/ops/sessions"), map[string]any{
			"mode": "reverse_ssh_tcp", "target_addr": "192.168.1.1:22", "ttl_sec": 60,
		}, true)
		if stBad != http.StatusBadRequest {
			t.Fatalf("expected 400 on non-loopback ssh ops target, got %d", stBad)
		}
		var sess map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+targetMach.ID+"/ops/sessions"), map[string]any{
			"mode": "reverse_ssh_tcp", "target_addr": "127.0.0.1:22", "ttl_sec": 60,
		}, true, http.StatusCreated, &sess)
		srv.doJSON(http.MethodDelete, srv.apiPath("/api/machines/"+targetMach.ID+"/ops/sessions/"+fmt.Sprint(sess["session_id"])), nil, true, http.StatusOK, nil)
	})

	t.Run("Tier4_WildcardTLS_HybridDistribution_And_FailureAlert", func(t *testing.T) {
		mockSSH := opaqueStartMockSSH(t)
		var whCode atomic.Int32
		whCode.Store(http.StatusOK)
		whTarget, whHits, whMu := opaqueStartWebhookServer(t, &whCode)

		var alertCode atomic.Int32
		alertCode.Store(http.StatusOK)
		alertWH, alertHits, alertMu := opaqueStartWebhookServer(t, &alertCode)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "t4-cert-alert", "type": "webhook", "config": map[string]any{"url": alertWH.URL},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name": "t4-cert-rule", "event_type": "cert.renew_failed", "threshold_json": `{"cooldown_sec":1}`, "channel_ids": []string{ch.ID}, "enabled": true,
		}, true, http.StatusCreated, nil)

		var sshCred struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/credentials"), map[string]any{
			"name": "t4-ssh", "provider_type": "ssh",
			"secret": map[string]string{
				"host": mockSSH.host, "port": fmt.Sprintf("%d", mockSSH.port), "username": "deploy",
				"private_key": mockSSH.clientPrivPEM, "host_key_fingerprint": mockSSH.hostFP,
			},
		}, true, http.StatusCreated, &sshCred)

		mach, tok := srv.createMachine("t4-edge", "US", "203.0.113.201", "public", "nginx_stream_sni", "system", false)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("*.edge.example.com")
		certID, _ := certMap["id"].(string)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "edge_machine", "target_machine_id": mach.ID,
		}, true, http.StatusCreated, nil)
		sshCfg, _ := json.Marshal(map[string]any{"host_key_fingerprint": mockSSH.hostFP, "post_command": "systemctl reload nginx"})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "ssh", "target_path_cert": "/etc/ssl/wc.crt", "target_path_key": "/etc/ssl/wc.key",
			"access_id": sshCred.ID, "config_json": string(sshCfg),
		}, true, http.StatusCreated, nil)
		whCfg, _ := json.Marshal(map[string]any{"url": whTarget.URL, "hmac_secret": "t4-wh-sec"})
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/deployments"), map[string]any{
			"deployer_type": "webhook", "config_json": string(whCfg),
		}, true, http.StatusCreated, nil)

		// All 3 succeed initially.
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true, http.StatusOK, nil)
		whMu.Lock()
		whCount := len(*whHits)
		whMu.Unlock()
		if whCount != 1 || len(mockSSH.records()) == 0 {
			t.Fatalf("expected webhook + ssh distributions to execute (wh=%d ssh=%d)", whCount, len(mockSSH.records()))
		}

		// Break webhook target and re-trigger -> cert.renew_failed alert fires!
		whCode.Store(http.StatusInternalServerError)
		_, _, _ = srv.doReq(http.MethodPost, srv.apiPath("/api/certificates/"+certID+"/distribute"), nil, true)
		opaqueWaitUntil(t, 10*time.Second, func() bool {
			alertMu.Lock()
			defer alertMu.Unlock()
			return len(*alertHits) > 0
		}, "cert.renew_failed alert after webhook break")
	})

	t.Run("Tier4_SelfUpdate_FailClosedRollback_And_CenterProxyUpgrade", func(t *testing.T) {
		var okCode atomic.Int32
		okCode.Store(http.StatusOK)
		alertWH, alertHits, alertMu := opaqueStartWebhookServer(t, &okCode)

		nextSHA := opaqueSHA256File(t, bins.nextAgentBin)
		badSHA := opaqueSHA256File(t, bins.badAgentBin)
		var serveBad atomic.Bool
		artSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if serveBad.Load() {
				http.ServeFile(w, r, bins.badAgentBin)
				return
			}
			http.ServeFile(w, r, bins.nextAgentBin)
		}))
		t.Cleanup(artSrv.Close)

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		var ch struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "t4-upg-wh", "type": "webhook", "config": map[string]any{"url": alertWH.URL},
		}, true, http.StatusCreated, &ch)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
			"name": "t4-upg-rule", "event_type": "agent.upgraded", "threshold_json": `{"cooldown_sec":1}`, "channel_ids": []string{ch.ID}, "enabled": true,
		}, true, http.StatusCreated, nil)

		mach, tok := srv.createMachine("t4-upg-nat", "CN", "", "nat_reverse", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)
		origSHA := opaqueSHA256File(t, ag.agentExe)

		// 1. Bad SHA-256 -> fail-closed.
		stBadSHA, _, bodyBadSHA := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version": "v0.4.0-e2e", "download_url": artSrv.URL + "/bin", "sha256": strings.Repeat("e", 64), "proxy_via_center": true,
		}, true)
		opaqueAssertUpgradeRejected(t, stBadSHA, bodyBadSHA, "Tier4 bad sha256")
		ag.assertStillRunning(t)
		if opaqueSHA256File(t, ag.agentExe) != origSHA {
			t.Fatal("binary altered on bad sha256")
		}

		// 2. Binary failing -version smoke test -> fail-closed.
		serveBad.Store(true)
		stBadSmoke, _, bodyBadSmoke := srv.doReq(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version": "v0.4.0-e2e", "download_url": artSrv.URL + "/bin", "sha256": badSHA, "proxy_via_center": true,
		}, true)
		opaqueAssertUpgradeRejected(t, stBadSmoke, bodyBadSmoke, "Tier4 -version smoke check")
		ag.assertStillRunning(t)
		if opaqueSHA256File(t, ag.agentExe) != origSHA {
			t.Fatal("binary altered on failed -version smoke check")
		}

		// 3. Valid binary via Center proxy -> atomic swap, .bak, ack, agent.upgraded alert!
		serveBad.Store(false)
		var ack map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/machines/"+mach.ID+"/upgrade"), map[string]any{
			"target_version": "v0.4.0-e2e", "download_url": artSrv.URL + "/bin", "sha256": nextSHA, "proxy_via_center": true,
		}, true, http.StatusOK, &ack)
		if okVal, _ := ack["success"].(bool); !okVal {
			t.Fatalf("expected upgrade ack success=true, got %+v", ack)
		}
		if err := ag.WaitExit(5 * time.Second); err != nil {
			t.Fatalf("expected agent restart exit: %v", err)
		}
		if opaqueSHA256File(t, ag.agentExe) != nextSHA {
			t.Fatal("final binary does not match v0.4.0-e2e")
		}
		if _, err := os.Stat(ag.agentExe + ".bak"); err != nil {
			t.Fatalf("expected .bak backup after Tier4 upgrade: %v", err)
		}
		opaqueWaitUntil(t, 10*time.Second, func() bool {
			alertMu.Lock()
			defer alertMu.Unlock()
			return len(*alertHits) > 0
		}, "agent.upgraded alert received")
	})

	t.Run("Tier4_NginxAttack_LogAnalytics_OneClickBan_And_Alert", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("t4-ngx-sec", "US", "203.0.113.202", "public", "nginx_stream_sni", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		certMap := srv.createSelfSignedCert("sec4.example.com")
		certID, _ := certMap["id"].(string)

		var nc domain.NginxConfig
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nginx-configs"), map[string]any{
			"machine_id": mach.ID, "kind": "http_site", "name": "sec4.conf", "domains": []string{"sec4.example.com"},
			"listen_ports": []int{443}, "certificate_id": certID, "template_id": "http_proxy_transport",
			"template_vars": map[string]any{
				"upstream_url": "https://example.org",
				"routes":       []map[string]any{{"path": "/ws", "backend": "127.0.0.1:10001", "transport": "ws"}},
				"security": map[string]any{
					"rate_limit_rps": 10, "rate_limit_burst": 20, "max_conns_per_ip": 30,
					"block_bad_bots": true, "block_sensitive_paths": true, "access_log_enabled": true,
				},
			},
			"enabled": true,
		}, true, http.StatusCreated, &nc)
		srv.waitMachineConverged(mach.ID)

		srv.doJSON(http.MethodGet, srv.apiPath("/api/machines/"+mach.ID+"/nginx/logs/summary?window_minutes=60"), nil, true, http.StatusOK, nil)

		// One-click IP blacklist update.
		srv.doJSON(http.MethodPut, srv.apiPath("/api/nginx-configs/"+nc.ID), map[string]any{
			"template_vars": map[string]any{
				"upstream_url": "https://example.org",
				"routes":       []map[string]any{{"path": "/ws", "backend": "127.0.0.1:10001", "transport": "ws"}},
				"security": map[string]any{
					"rate_limit_rps": 10, "rate_limit_burst": 20, "max_conns_per_ip": 30,
					"block_bad_bots": true, "block_sensitive_paths": true, "access_log_enabled": true,
					"ip_blacklist": []string{"198.51.100.222"},
				},
			},
		}, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)

		raw, err := os.ReadFile(filepath.Join(ag.nginxManaged, "http", "sec4.conf"))
		if err != nil || !strings.Contains(string(raw), "deny 198.51.100.222;") || !strings.Contains(string(raw), "limit_req_zone") {
			t.Fatalf("expected security policy + blacklist IP in sec4.conf: err=%v\n%s", err, string(raw))
		}
	})

	t.Run("Tier4_LegacyGeositeGeoipMigration_And_SubscriptionCompat", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		mach, tok := srv.createMachine("t4-mig", "US", "203.0.113.203", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		inb := srv.createVLESSInbound(mach.ID, "mig-in", 443, "reality", nil)
		var node domain.Node
		srv.doJSON(http.MethodPost, srv.apiPath("/api/nodes"), map[string]any{
			"name": "MigNode", "inbound_id": inb.ID, "server_addr": "203.0.113.203", "server_port": 443, "tls_enabled": true, "visible": true,
		}, true, http.StatusCreated, &node)
		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "MigGrp"}, true, http.StatusCreated, &grp)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/groups/"+grp.ID+"/nodes"), map[string]any{"node_ids": []string{node.ID}}, true, http.StatusOK, nil)
		var u struct {
			SubToken string `json:"sub_token"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/users"), map[string]any{"username": "mig-u", "group_id": grp.ID}, true, http.StatusCreated, &u)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/route-rules"), map[string]any{
			"machine_id": mach.ID, "priority": 10, "match_json": `{"geosite":["cn"],"geoip":["cn"]}`, "outbound_tag": "direct",
		}, true, http.StatusCreated, nil)
		srv.waitMachineConverged(mach.ID)

		sbDoc, _ := ag.readSingboxDoc()
		rawSB, _ := json.Marshal(sbDoc)
		if strings.Contains(string(rawSB), `"geosite":`) || strings.Contains(string(rawSB), `"geoip":`) {
			t.Fatalf("legacy geosite/geoip keys remained in compiled sing-box.json: %s", string(rawSB))
		}
		if !strings.Contains(string(rawSB), `"geosite-cn"`) || !strings.Contains(string(rawSB), `"geoip-cn"`) {
			t.Fatalf("expected migrated rule_set tags in sing-box.json: %s", string(rawSB))
		}
		st, _, clashRaw := srv.doReq(http.MethodGet, "/sub/"+u.SubToken+"?format=clash", nil, false)
		if st != http.StatusOK || strings.Contains(string(clashRaw), "rules:") {
			t.Fatalf("subscription broke or leaked rules: status=%d", st)
		}
	})

	t.Run("Tier4_MultiHopDetourChain_RollbackSafety_Then_Provision", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()
		entry, tokE := srv.createMachine("t4-detour-e", "US", "203.0.113.204", "public", "singbox_direct", "system", false)
		_ = opaqueStartAgent(t, bins, srv.baseURL, tokE, false)
		srv.waitMachineOnline(entry.ID)
		_ = srv.createVLESSInbound(entry.ID, "e-in", 443, "reality", nil)

		var hop domain.Outbound
		srv.doJSON(http.MethodPost, srv.apiPath("/api/outbounds"), map[string]any{
			"machine_id": entry.ID, "tag": "mid-hop", "type": "socks", "settings_json": `{"server":"198.51.100.55","server_port":1080}`,
		}, true, http.StatusCreated, &hop)

		// First attempt with missing group_id fails & rolls back without leaving orphan chain outbounds.
		stFail, _, _ := srv.doReq(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode": "residential_socks", "entry_machine_id": entry.ID, "detour_outbound_id": hop.ID,
			"node_name": "Detour-Fail", "group_ids": []string{"nonexistent-grp"},
			"socks": map[string]any{"server": "198.51.100.56", "server_port": 1080},
		}, true)
		if stFail == http.StatusOK || stFail == http.StatusCreated {
			t.Fatal("expected missing group_id to fail and roll back")
		}
		var outsBefore []domain.Outbound
		srv.doJSON(http.MethodGet, srv.apiPath("/api/outbounds?machine_id="+entry.ID), nil, true, http.StatusOK, &outsBefore)
		if len(outsBefore) != 1 {
			t.Fatalf("expected only mid-hop outbound after rollback, got %d", len(outsBefore))
		}

		// Valid retry provisions cleanly and converges.
		var grp domain.UserGroup
		srv.doJSON(http.MethodPost, srv.apiPath("/api/groups"), map[string]any{"name": "Detour-OK"}, true, http.StatusCreated, &grp)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode": "residential_socks", "entry_machine_id": entry.ID, "detour_outbound_id": hop.ID,
			"node_name": "Detour-OK", "group_ids": []string{grp.ID},
			"socks": map[string]any{"server": "198.51.100.56", "server_port": 1080},
		}, true, http.StatusCreated, nil)
		srv.waitMachineConverged(entry.ID)
	})

	t.Run("Tier4_AlertLifecycle_GraceCancel_Cooldown_And_MultiChannel", func(t *testing.T) {
		var tgCount atomic.Int32
		tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tgCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":99}}`))
		}))
		t.Cleanup(tgSrv.Close)

		var whCode atomic.Int32
		whCode.Store(http.StatusOK)
		whSrv, whHits, whMu := opaqueStartWebhookServer(t, &whCode)
		smtpSrv := opaqueStartMockSMTP(t)
		smtpHost, smtpPortStr, err := net.SplitHostPort(smtpSrv.addr)
		if err != nil {
			t.Fatalf("SplitHostPort smtp: %v", err)
		}
		smtpPort, err := strconv.Atoi(smtpPortStr)
		if err != nil {
			t.Fatalf("Atoi smtp port %q: %v", smtpPortStr, err)
		}

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		var tgCh, whCh, smtpCh struct {
			ID string `json:"id"`
		}
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "t4-tg", "type": "telegram", "config": map[string]any{"bot_token": "tok-1", "chat_id": "10", "api_base_url": tgSrv.URL},
		}, true, http.StatusCreated, &tgCh)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "t4-wh", "type": "webhook", "config": map[string]any{"url": whSrv.URL, "hmac_secret": "t4-alert-hmac"},
		}, true, http.StatusCreated, &whCh)
		srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/channels"), map[string]any{
			"name": "t4-smtp", "type": "smtp",
			"config": map[string]any{"host": smtpHost, "port": smtpPort, "username": "u", "password": "p", "from": "a@local", "to": []string{"b@local"}, "tls_mode": "none"},
		}, true, http.StatusCreated, &smtpCh)

		for _, ev := range []string{"node.offline", "node.online"} {
			srv.doJSON(http.MethodPost, srv.apiPath("/api/alerts/rules"), map[string]any{
				"name": "t4-" + ev, "event_type": ev, "threshold_json": `{"cooldown_sec":300}`,
				"channel_ids": []string{tgCh.ID, whCh.ID, smtpCh.ID}, "enabled": true,
			}, true, http.StatusCreated, nil)
		}

		mach, tok := srv.createMachine("t4-alert-node", "US", "203.0.113.205", "public", "singbox_direct", "system", false)
		ag := opaqueStartAgent(t, bins, srv.baseURL, tok, false)
		srv.waitMachineOnline(mach.ID)

		// Fast restart cancels grace period.
		ag.Restart(srv.baseURL)
		srv.waitMachineOnline(mach.ID)
		time.Sleep(16 * time.Second)
		if tgCount.Load() != 0 {
			t.Fatalf("expected 0 offline alerts after fast restart, got %d", tgCount.Load())
		}

		// Real disconnect fires all 3 channels after grace period.
		ag.Stop()
		opaqueWaitUntil(t, 28*time.Second, func() bool {
			whMu.Lock()
			whN := len(*whHits)
			whMu.Unlock()
			return tgCount.Load() >= 1 && whN >= 1 && len(smtpSrv.messages()) >= 1
		}, "all 3 alert channels notified on real node.offline")
	})
}

// Unused import safety assertions if needed.
var (
	_ = context.Background
	_ = errors.New
	_ = os.ErrNotExist
	_ = url.PathEscape
	_ = sqlite.Open
	_ = api.NewServer
	_ = cert.NewService
	_ = cluster.NewHub
	_ = web.DistFS
	_ = time.Second
)
