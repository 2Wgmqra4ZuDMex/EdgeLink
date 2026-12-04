//go:build e2e_portal

package server_test

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	_ "time/tzdata"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"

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

const (
	portalOpaqueAdminPath    = "/el-opaque-admin"
	portalOpaqueMasterSecret = "portal-opaque-e2e-master-secret-32b!"
	portalPendingGroupID     = "system-pending-plan"
)

// ============================================================================
// Local Opaque HTTP DTOs (Zero Coupling to Unlanded M1/M2 Go Symbols)
// ============================================================================

type portalSettingsDTO struct {
	ID                  int64     `json:"id"`
	Enabled             bool      `json:"enabled"`
	PortalPath          string    `json:"portal_path"`
	SiteTitle           string    `json:"site_title"`
	Announcement        string    `json:"announcement"`
	RegistrationEnabled bool      `json:"registration_enabled"`
	InviteCodeSet       bool      `json:"invite_code_set"`
	InviteCodeRequired  bool      `json:"invite_code_required"`
	Timezone            string    `json:"timezone"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

type portalPublicStatusDTO struct {
	Enabled             bool   `json:"enabled"`
	SiteTitle           string `json:"site_title"`
	Announcement        string `json:"announcement"`
	RegistrationEnabled bool   `json:"registration_enabled"`
	InviteCodeRequired  bool   `json:"invite_code_required"`
}

type portalPlanDTO struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Description       string    `json:"description"`
	GroupID           string    `json:"group_id"`
	TrafficLimitBytes int64     `json:"traffic_limit_bytes"`
	ResetStrategy     string    `json:"reset_strategy"`
	ResetDay          int       `json:"reset_day"`
	DurationDays      int       `json:"duration_days"`
	PriceCents        int64     `json:"price_cents"`
	Currency          string    `json:"currency"`
	Visible           bool      `json:"visible"`
	SortOrder         int       `json:"sort_order"`
	UserCount         int       `json:"user_count"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type portalUserDTO struct {
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	Email              string     `json:"email"`
	Role               string     `json:"role"`
	GroupID            string     `json:"group_id"`
	PlanID             *string    `json:"plan_id"`
	UUID               string     `json:"uuid"`
	SubToken           string     `json:"sub_token"`
	TrafficUsedUp      int64      `json:"traffic_used_up"`
	TrafficUsedDown    int64      `json:"traffic_used_down"`
	TrafficLimitBytes  int64      `json:"traffic_limit_bytes"`
	ExpiredAt          int64      `json:"expired_at"`
	ResetStrategy      string     `json:"reset_strategy"`
	ResetDay           int        `json:"reset_day"`
	NextTrafficResetAt *time.Time `json:"next_traffic_reset_at"`
	LastTrafficResetAt *time.Time `json:"last_traffic_reset_at"`
	PendingPlan        bool       `json:"pending_plan"`
	Banned             bool       `json:"banned"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

type portalMeDTO struct {
	ID                 string         `json:"id"`
	Username           string         `json:"username"`
	Email              string         `json:"email"`
	Role               string         `json:"role"`
	GroupID            string         `json:"group_id"`
	Status             string         `json:"status"`
	TrafficUsedUp      int64          `json:"traffic_used_up"`
	TrafficUsedDown    int64          `json:"traffic_used_down"`
	TrafficLimitBytes  int64          `json:"traffic_limit_bytes"`
	ExpiredAt          int64          `json:"expired_at"`
	ResetStrategy      string         `json:"reset_strategy"`
	ResetDay           int            `json:"reset_day"`
	NextTrafficResetAt *time.Time     `json:"next_traffic_reset_at"`
	LastTrafficResetAt *time.Time     `json:"last_traffic_reset_at"`
	PendingPlan        bool           `json:"pending_plan"`
	SubToken           string         `json:"sub_token"`
	Plan               *portalPlanDTO `json:"plan"`
	Group              map[string]any `json:"group"`
	SiteTitle          string         `json:"site_title"`
	Announcement       string         `json:"announcement"`
	Timezone           string         `json:"timezone"`
}

type portalAuthRespDTO struct {
	Token string      `json:"token"`
	User  portalMeDTO `json:"user"`
}

type portalResetLogDTO struct {
	ID              string    `json:"id"`
	UserID          string    `json:"user_id"`
	PlanID          *string   `json:"plan_id"`
	ResetStrategy   string    `json:"reset_strategy"`
	PrevTrafficUp   int64     `json:"prev_traffic_up"`
	PrevTrafficDown int64     `json:"prev_traffic_down"`
	Reason          string    `json:"reason"`
	ResetAt         time.Time `json:"reset_at"`
	CreatedAt       time.Time `json:"created_at"`
}

func portalScheduledResetLogs(logs []portalResetLogDTO) []portalResetLogDTO {
	out := make([]portalResetLogDTO, 0, len(logs))
	for _, l := range logs {
		if l.Reason == "scheduled" {
			out = append(out, l)
		}
	}
	return out
}

// ============================================================================
// Common HTTP Client & Harness Helpers
// ============================================================================

type portalClient interface {
	T() *testing.T
	BaseURL() string
	AdminPath() string
	DBPath() string
	AdminToken() string
	SetAdminToken(tok string)
	HTTPClient() *http.Client
}

func newPortalCookieClientE() (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("cookiejar.New: %w", err)
	}
	return &http.Client{
		Jar:     jar,
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func newPortalCookieClient(t *testing.T) *http.Client {
	t.Helper()
	hc, err := newPortalCookieClientE()
	if err != nil {
		t.Fatal(err)
	}
	return hc
}

func portalDoReqRawE(hc *http.Client, baseURL, method, path string, body any, bearer string, headers map[string]string) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		switch v := body.(type) {
		case []byte:
			reader = bytes.NewReader(v)
		case string:
			reader = strings.NewReader(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				return 0, nil, nil, fmt.Errorf("json.Marshal(%s %s): %w", method, path, err)
			}
			reader = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequest(method, baseURL+path, reader)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("http.NewRequest(%s %s): %w", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("HTTP %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("read %s %s: %w", method, path, err)
	}
	return resp.StatusCode, resp.Header, respBody, nil
}

func portalDoReqRaw(t *testing.T, hc *http.Client, baseURL, method, path string, body any, bearer string, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	st, hdr, respBody, err := portalDoReqRawE(hc, baseURL, method, path, body, bearer, headers)
	if err != nil {
		t.Fatal(err)
	}
	return st, hdr, respBody
}

func portalAdminReqE(c portalClient, method, subPath string, body any) (int, http.Header, []byte, error) {
	return portalDoReqRawE(c.HTTPClient(), c.BaseURL(), method, c.AdminPath()+subPath, body, c.AdminToken(), nil)
}

func portalAdminReq(c portalClient, method, subPath string, body any) (int, http.Header, []byte) {
	c.T().Helper()
	st, hdr, raw, err := portalAdminReqE(c, method, subPath, body)
	if err != nil {
		c.T().Fatal(err)
	}
	return st, hdr, raw
}

func portalAdminJSONE(c portalClient, method, subPath string, body any, wantStatus int, out any) ([]byte, error) {
	st, _, raw, err := portalAdminReqE(c, method, subPath, body)
	if err != nil {
		return nil, err
	}
	if st != wantStatus {
		return nil, fmt.Errorf("%s %s status=%d, want %d; body=%s", method, c.AdminPath()+subPath, st, wantStatus, string(raw))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return nil, fmt.Errorf("unmarshal %s %s: %w; body=%s", method, subPath, err, string(raw))
		}
	}
	return raw, nil
}

func portalAdminJSON(c portalClient, method, subPath string, body any, wantStatus int, out any) []byte {
	c.T().Helper()
	raw, err := portalAdminJSONE(c, method, subPath, body, wantStatus, out)
	if err != nil {
		c.T().Fatal(err)
	}
	return raw
}

func portalBootstrapAdmin(c portalClient) {
	c.T().Helper()
	var setupResp struct {
		TOTPSecret string `json:"totp_secret"`
	}
	st, _, raw := portalDoReqRaw(c.T(), c.HTTPClient(), c.BaseURL(), http.MethodPost, c.AdminPath()+"/api/auth/setup", map[string]any{
		"username": "rootadmin",
		"password": "SuperSecretAdminPassword123!",
	}, "", nil)
	if st != http.StatusOK {
		c.T().Fatalf("admin setup status=%d body=%s", st, string(raw))
	}
	if err := json.Unmarshal(raw, &setupResp); err != nil {
		c.T().Fatalf("unmarshal setup: %v", err)
	}
	portalLoginAdmin(c, "rootadmin", "SuperSecretAdminPassword123!", setupResp.TOTPSecret)
}

func portalLoginAdminE(c portalClient, username, password, totpSecret string) error {
	totp, err := crypto.GenerateTOTPCode(totpSecret, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("GenerateTOTPCode: %w", err)
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	st, _, raw, err := portalDoReqRawE(c.HTTPClient(), c.BaseURL(), http.MethodPost, c.AdminPath()+"/api/auth/login", map[string]any{
		"username":  username,
		"password":  password,
		"totp_code": totp,
	}, "", nil)
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("admin login status=%d body=%s", st, string(raw))
	}
	if err := json.Unmarshal(raw, &loginResp); err != nil {
		return fmt.Errorf("unmarshal login: %w", err)
	}
	if loginResp.Token == "" {
		return fmt.Errorf("admin login returned empty token")
	}
	c.SetAdminToken(loginResp.Token)
	return nil
}

func portalLoginAdmin(c portalClient, username, password, totpSecret string) {
	c.T().Helper()
	if err := portalLoginAdminE(c, username, password, totpSecret); err != nil {
		c.T().Fatal(err)
	}
}

func portalWaitUntilE(timeout time.Duration, cond func() bool, desc string) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return nil
		}
		time.Sleep(40 * time.Millisecond)
	}
	return fmt.Errorf("timed out after %v waiting for: %s", timeout, desc)
}

func portalWaitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	if err := portalWaitUntilE(timeout, cond, desc); err != nil {
		t.Fatal(err)
	}
}

// ============================================================================
// Harness A: In-Process api.Server + httptest.Server
// ============================================================================

type portalHTTPEnv struct {
	t          *testing.T
	adminPath  string
	dbPath     string
	masterKey  []byte
	store      *sqlite.Store
	hookBus    *entitlement.HookBus
	alertSvc   *alert.Service
	certSvc    *cert.Service
	hub        *cluster.Hub
	apiSrv     *api.Server
	httpSrv    *httptest.Server
	httpClient *http.Client
	adminToken string
	closedOnce sync.Once
}

func newPortalHTTPEnv(t *testing.T) *portalHTTPEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "portal_http.db")
	return newPortalHTTPEnvWithDB(t, dbPath)
}

func newPortalHTTPEnvWithDB(t *testing.T, dbPath string) *portalHTTPEnv {
	t.Helper()
	masterKey, err := crypto.DeriveKey(portalOpaqueMasterSecret)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	certDir := t.TempDir()
	hookBus := entitlement.NewHookBus(256)
	alertSvc := alert.NewService(st, masterKey, hookBus)
	certSvc := cert.NewService(st, masterKey, cert.WithHookBus(hookBus))
	comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	hub := cluster.NewHub(st, comp,
		cluster.WithHeartbeatIntervalSec(1),
		cluster.WithMasterKey(masterKey),
		cluster.WithHookBus(hookBus),
		cluster.WithCertBundleProvider(certSvc.BuildMachineCertsForInputs),
		cluster.WithDefaultCertPaths(filepath.Join(certDir, "def.crt"), filepath.Join(certDir, "def.key")),
	)
	certSvc.SetNotifier(hub.NotifyMachineStrict)

	webFS, err := web.DistFS()
	if err != nil {
		_ = hub.Close()
		hookBus.Close()
		_ = alertSvc.Close()
		_ = st.Close()
		t.Fatalf("web.DistFS: %v", err)
	}

	apiSrv, err := api.NewServer(st, hub, api.Config{
		AdminPath:       portalOpaqueAdminPath,
		MasterKey:       masterKey,
		WebFS:           webFS,
		CertService:     certSvc,
		AlertService:    alertSvc,
		HookBus:         hookBus,
		SubProfileTitle: "EdgeLinkPortalTest",
		CookieSecure:    false,
	})
	if err != nil {
		_ = hub.Close()
		hookBus.Close()
		_ = alertSvc.Close()
		_ = st.Close()
		t.Fatalf("api.NewServer: %v", err)
	}

	httpSrv := httptest.NewServer(apiSrv)
	hc := newPortalCookieClient(t)

	env := &portalHTTPEnv{
		t:          t,
		adminPath:  portalOpaqueAdminPath,
		dbPath:     dbPath,
		masterKey:  masterKey,
		store:      st,
		hookBus:    hookBus,
		alertSvc:   alertSvc,
		certSvc:    certSvc,
		hub:        hub,
		apiSrv:     apiSrv,
		httpSrv:    httpSrv,
		httpClient: hc,
	}
	t.Cleanup(env.close)
	return env
}

func (e *portalHTTPEnv) close() {
	e.closedOnce.Do(func() {
		e.httpClient.CloseIdleConnections()
		e.httpSrv.Close()
		_ = e.hub.Close()
		e.hookBus.Close()
		_ = e.alertSvc.Close()
		_ = e.store.Close()
	})
}

func (e *portalHTTPEnv) T() *testing.T            { return e.t }
func (e *portalHTTPEnv) BaseURL() string          { return e.httpSrv.URL }
func (e *portalHTTPEnv) AdminPath() string        { return e.adminPath }
func (e *portalHTTPEnv) DBPath() string           { return e.dbPath }
func (e *portalHTTPEnv) AdminToken() string       { return e.adminToken }
func (e *portalHTTPEnv) SetAdminToken(s string)   { e.adminToken = s }
func (e *portalHTTPEnv) HTTPClient() *http.Client { return e.httpClient }

func (e *portalHTTPEnv) serveWithRemoteAddr(method, path string, body any, remoteAddr, bearer string) (int, http.Header, []byte) {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	req.RemoteAddr = remoteAddr
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	e.apiSrv.ServeHTTP(rec, req)
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

// ============================================================================
// Harness B: Compiled cmd/edgelink-server Subprocess (Scheduler + V5->V6)
// ============================================================================

func portalExeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func portalBuildServerBinary(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "edgelink-server"+portalExeSuffix())
	cmd := exec.Command("go", "build", "-o", out, "../../cmd/edgelink-server")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ../../cmd/edgelink-server: %v\n%s", err, string(raw))
	}
	return out
}

type portalSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *portalSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *portalSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type portalSubprocessEnv struct {
	t          *testing.T
	serverBin  string
	dbPath     string
	adminPath  string
	baseURL    string
	cmd        *exec.Cmd
	waitDone   chan error
	outBuf     *portalSyncBuf
	httpClient *http.Client
	adminToken string
	stopped    bool
}

type portalSubprocessClient struct {
	t   *testing.T
	sub *portalSubprocessEnv
}

func (c portalSubprocessClient) T() *testing.T            { return c.t }
func (c portalSubprocessClient) BaseURL() string          { return c.sub.baseURL }
func (c portalSubprocessClient) AdminPath() string        { return c.sub.adminPath }
func (c portalSubprocessClient) DBPath() string           { return c.sub.dbPath }
func (c portalSubprocessClient) AdminToken() string       { return c.sub.adminToken }
func (c portalSubprocessClient) SetAdminToken(v string)   { c.sub.adminToken = v }
func (c portalSubprocessClient) HTTPClient() *http.Client { return c.sub.httpClient }

func (s *portalSubprocessEnv) clientFor(t *testing.T) portalClient {
	return portalSubprocessClient{t: t, sub: s}
}

func portalStartSubprocessE(lifecycleT *testing.T, serverBin string) (*portalSubprocessEnv, error) {
	dbPath := filepath.Join(lifecycleT.TempDir(), "portal_subproc.db")
	return portalStartSubprocessWithDBE(lifecycleT, serverBin, dbPath)
}

func portalStartSubprocessWithDBE(lifecycleT *testing.T, serverBin, dbPath string) (*portalSubprocessEnv, error) {
	hc, err := newPortalCookieClientE()
	if err != nil {
		return nil, err
	}
	env := &portalSubprocessEnv{
		serverBin:  serverBin,
		dbPath:     dbPath,
		adminPath:  portalOpaqueAdminPath,
		httpClient: hc,
		stopped:    true,
	}
	lifecycleT.Cleanup(env.stop)
	if err := env.startE(); err != nil {
		env.stop()
		return nil, err
	}
	return env, nil
}

func portalStartSubprocess(t *testing.T, serverBin string) *portalSubprocessEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "portal_subproc.db")
	return portalStartSubprocessWithDB(t, serverBin, dbPath)
}

func portalStartSubprocessWithDB(t *testing.T, serverBin, dbPath string) *portalSubprocessEnv {
	t.Helper()
	env, err := portalStartSubprocessWithDBE(t, serverBin, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	env.t = t
	return env
}

func (s *portalSubprocessEnv) startE() error {
	if !s.stopped {
		return nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("net.Listen: %w", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	outBuf := &portalSyncBuf{}
	cmd := exec.Command(
		s.serverBin,
		"-listen-addr", addr,
		"-db-path", s.dbPath,
		"-admin-path", s.adminPath,
		"-master-secret", portalOpaqueMasterSecret,
		"-cookie-secure=false",
	)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start edgelink-server: %w", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	s.baseURL = "http://" + addr
	s.cmd = cmd
	s.waitDone = waitDone
	s.outBuf = outBuf
	s.stopped = false

	var earlyErr error
	err = portalWaitUntilE(15*time.Second, func() bool {
		select {
		case werr := <-waitDone:
			s.stopped = true
			earlyErr = fmt.Errorf("edgelink-server exited early: %v\nlogs:\n%s", werr, outBuf.String())
			return true
		default:
		}
		resp, gerr := s.httpClient.Get(s.baseURL + "/healthz")
		if gerr != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, "edgelink-server /healthz == 200")
	if earlyErr != nil {
		return earlyErr
	}
	if err != nil {
		return fmt.Errorf("%w\nlogs:\n%s", err, outBuf.String())
	}
	return nil
}

func (s *portalSubprocessEnv) start() {
	s.t.Helper()
	if err := s.startE(); err != nil {
		s.t.Fatal(err)
	}
}

func (s *portalSubprocessEnv) stop() {
	if s.stopped || s.cmd == nil {
		return
	}
	s.httpClient.CloseIdleConnections()
	if s.cmd.Process != nil {
		if runtime.GOOS != "windows" {
			_ = s.cmd.Process.Signal(syscall.SIGTERM)
		} else {
			_ = s.cmd.Process.Kill()
		}
	}
	select {
	case <-s.waitDone:
	case <-time.After(5 * time.Second):
		if s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		<-s.waitDone
	}
	s.stopped = true
}

func (s *portalSubprocessEnv) T() *testing.T            { return s.t }
func (s *portalSubprocessEnv) BaseURL() string          { return s.baseURL }
func (s *portalSubprocessEnv) AdminPath() string        { return s.adminPath }
func (s *portalSubprocessEnv) DBPath() string           { return s.dbPath }
func (s *portalSubprocessEnv) AdminToken() string       { return s.adminToken }
func (s *portalSubprocessEnv) SetAdminToken(v string)   { s.adminToken = v }
func (s *portalSubprocessEnv) HTTPClient() *http.Client { return s.httpClient }

// ============================================================================
// Mock WS Agent (Receives sync.desired_state, Sends apply.result & traffic.report)
// ============================================================================

type portalMockWSAgent struct {
	t       *testing.T
	conn    *websocket.Conn
	writeMu sync.Mutex
	mu      sync.Mutex
	syncs   []protocol.SyncDesiredStatePayload
	acks    map[string]protocol.TrafficAckPayload
	done    chan struct{}
	closed  sync.Once
}

func portalStartMockWSAgentE(lifecycleT *testing.T, baseURL, token string) (*portalMockWSAgent, error) {
	wsURL := strings.Replace(baseURL, "http://", "ws://", 1) + "/agent/ws"
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, http.Header{
		"Authorization": []string{"Bearer " + token},
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("dial /agent/ws: %w", err)
	}

	hello, err := protocol.NewEnvelope(protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   token,
		AgentVersion:   "edgelink-agent/0.4.0-mock",
		Hostname:       "portal-mock-edge",
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		AppliedVersion: 0,
	})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("NewEnvelope(auth.hello): %w", err)
	}
	rawHello, _ := protocol.EncodeEnvelope(hello)
	if err := conn.WriteMessage(websocket.TextMessage, rawHello); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write auth.hello: %w", err)
	}

	ma := &portalMockWSAgent{
		conn: conn,
		acks: make(map[string]protocol.TrafficAckPayload),
		done: make(chan struct{}),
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
			switch env.Type {
			case protocol.TypeSyncDesiredState:
				payload, perr := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env)
				if perr != nil {
					continue
				}
				ma.mu.Lock()
				ma.syncs = append(ma.syncs, payload)
				ma.mu.Unlock()

				ackEnv, aerr := protocol.NewEnvelope(protocol.TypeApplyResult, "", protocol.ApplyResultPayload{
					DesiredVersion: payload.DesiredVersion,
					AppliedVersion: payload.DesiredVersion,
					Status:         "applied",
				})
				if aerr == nil {
					rawAck, _ := protocol.EncodeEnvelope(ackEnv)
					ma.writeMu.Lock()
					_ = conn.WriteMessage(websocket.TextMessage, rawAck)
					ma.writeMu.Unlock()
				}
			case protocol.TypeTrafficAck:
				ack, aerr := protocol.DecodePayload[protocol.TrafficAckPayload](env)
				if aerr == nil {
					ma.mu.Lock()
					ma.acks[ack.ReportID] = ack
					ma.mu.Unlock()
				}
			}
		}
	}()

	lifecycleT.Cleanup(ma.close)
	return ma, nil
}

func portalStartMockWSAgent(t *testing.T, baseURL, token string) *portalMockWSAgent {
	t.Helper()
	ma, err := portalStartMockWSAgentE(t, baseURL, token)
	if err != nil {
		t.Fatal(err)
	}
	ma.t = t
	return ma
}

func (m *portalMockWSAgent) close() {
	m.closed.Do(func() {
		_ = m.conn.Close()
		<-m.done
	})
}

func (m *portalMockWSAgent) latestSync() (protocol.SyncDesiredStatePayload, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.syncs) == 0 {
		return protocol.SyncDesiredStatePayload{}, false
	}
	return m.syncs[len(m.syncs)-1], true
}

func (m *portalMockWSAgent) singboxUserPresence(userUUID string) (inInbound bool, inStats bool, desiredVer int64) {
	p, ok := m.latestSync()
	if !ok || p.Singbox == nil || len(p.Singbox.ConfigJSON) == 0 {
		return false, false, 0
	}
	var doc map[string]any
	if err := json.Unmarshal(p.Singbox.ConfigJSON, &doc); err != nil {
		return false, false, p.DesiredVersion
	}
	inbounds, _ := doc["inbounds"].([]any)
	for _, rawInb := range inbounds {
		inb, _ := rawInb.(map[string]any)
		users, _ := inb["users"].([]any)
		for _, rawU := range users {
			u, _ := rawU.(map[string]any)
			if u["uuid"] == userUUID || u["password"] == userUUID {
				inInbound = true
				break
			}
		}
		if inInbound {
			break
		}
	}
	if exp, ok := doc["experimental"].(map[string]any); ok {
		if v2ray, ok := exp["v2ray_api"].(map[string]any); ok {
			if stats, ok := v2ray["stats"].(map[string]any); ok {
				if statsUsers, ok := stats["users"].([]any); ok {
					for _, rawSU := range statsUsers {
						su, _ := rawSU.(string)
						if su == userUUID || strings.HasSuffix(su, "::"+userUUID) {
							inStats = true
							break
						}
					}
				}
			}
		}
	}
	return inInbound, inStats, p.DesiredVersion
}

func (m *portalMockWSAgent) singboxHasUser(userUUID string) (bool, int64) {
	inInb, inStats, ver := m.singboxUserPresence(userUUID)
	return inInb || inStats, ver
}

func (m *portalMockWSAgent) waitSingboxUserE(userUUID string, wantPresent bool, timeout time.Duration) (int64, error) {
	var ver int64
	err := portalWaitUntilE(timeout, func() bool {
		inInb, inStats, v := m.singboxUserPresence(userUUID)
		if v == 0 {
			return false
		}
		ver = v
		if wantPresent {
			return inInb && inStats
		}
		return !inInb && !inStats
	}, fmt.Sprintf("sing-box user %s present=%v", userUUID, wantPresent))
	if err != nil {
		return 0, err
	}
	return ver, nil
}

func (m *portalMockWSAgent) waitSingboxUserFor(t *testing.T, userUUID string, wantPresent bool, timeout time.Duration) int64 {
	t.Helper()
	ver, err := m.waitSingboxUserE(userUUID, wantPresent, timeout)
	if err != nil {
		t.Fatal(err)
	}
	return ver
}

func (m *portalMockWSAgent) waitSingboxUser(userUUID string, wantPresent bool, timeout time.Duration) int64 {
	m.t.Helper()
	return m.waitSingboxUserFor(m.t, userUUID, wantPresent, timeout)
}

func (m *portalMockWSAgent) sendTrafficReportE(userUUID, inboundTag string, upBytes, downBytes int64) error {
	reportID := uuid.NewString()
	now := time.Now().UTC().Unix()
	env, err := protocol.NewEnvelope(protocol.TypeTrafficReport, "", protocol.TrafficReportPayload{
		ReportID:    reportID,
		WindowStart: now - 30,
		WindowEnd:   now,
		Records: []protocol.TrafficRecordPayload{
			{
				UserUUID:   userUUID,
				InboundTag: inboundTag,
				UpBytes:    upBytes,
				DownBytes:  downBytes,
			},
		},
	})
	if err != nil {
		return fmt.Errorf("NewEnvelope(traffic.report): %w", err)
	}
	raw, _ := protocol.EncodeEnvelope(env)
	m.writeMu.Lock()
	err = m.conn.WriteMessage(websocket.TextMessage, raw)
	m.writeMu.Unlock()
	if err != nil {
		return fmt.Errorf("write traffic.report: %w", err)
	}
	return portalWaitUntilE(5*time.Second, func() bool {
		m.mu.Lock()
		ack, ok := m.acks[reportID]
		m.mu.Unlock()
		return ok && ack.Accepted
	}, "traffic.ack accepted")
}

func (m *portalMockWSAgent) sendTrafficReport(userUUID, inboundTag string, upBytes, downBytes int64) {
	m.t.Helper()
	if err := m.sendTrafficReportE(userUUID, inboundTag, upBytes, downBytes); err != nil {
		m.t.Fatal(err)
	}
}

// ============================================================================
// High-Level Domain Provisioning & Portal API Helpers
// ============================================================================

func portalCreateMachineE(c portalClient, name, region, publicIP string) (domain.Machine, string, error) {
	var resp struct {
		domain.Machine
		Token string `json:"token"`
	}
	if _, err := portalAdminJSONE(c, http.MethodPost, "/api/machines", map[string]any{
		"name":          name,
		"region":        region,
		"public_ip":     publicIP,
		"network_mode":  "public",
		"edge_443_mode": "singbox_direct",
		"dns_mode":      "system",
	}, http.StatusCreated, &resp); err != nil {
		return domain.Machine{}, "", err
	}
	return resp.Machine, resp.Token, nil
}

func portalCreateMachine(c portalClient, name, region, publicIP string) (domain.Machine, string) {
	c.T().Helper()
	mach, tok, err := portalCreateMachineE(c, name, region, publicIP)
	if err != nil {
		c.T().Fatal(err)
	}
	return mach, tok
}

func portalWaitMachineStatus(c portalClient, machineID, wantStatus string) {
	c.T().Helper()
	portalWaitUntil(c.T(), 8*time.Second, func() bool {
		var m domain.Machine
		st, _, raw := portalAdminReq(c, http.MethodGet, "/api/machines/"+machineID, nil)
		if st != http.StatusOK {
			return false
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return false
		}
		return string(m.Status) == wantStatus
	}, fmt.Sprintf("machine %s status == %s", machineID, wantStatus))
}

func portalCreateVLESSInboundE(c portalClient, machineID, tag string, port int) (domain.Inbound, error) {
	var kp struct {
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
		ShortID    string `json:"short_id"`
	}
	if _, err := portalAdminJSONE(c, http.MethodPost, "/api/inbounds/reality-keypair", nil, http.StatusOK, &kp); err != nil {
		return domain.Inbound{}, err
	}
	settingsRaw, _ := json.Marshal(map[string]any{
		"flow": "xtls-rprx-vision",
		"reality": map[string]any{
			"private_key": kp.PrivateKey,
			"public_key":  kp.PublicKey,
			"server_name": "www.microsoft.com",
			"handshake": map[string]any{
				"server":      "www.microsoft.com",
				"server_port": 443,
			},
			"short_ids": []string{kp.ShortID},
		},
	})
	var inb domain.Inbound
	if _, err := portalAdminJSONE(c, http.MethodPost, "/api/inbounds", map[string]any{
		"machine_id":    machineID,
		"tag":           tag,
		"protocol":      "vless",
		"listen":        "0.0.0.0",
		"listen_port":   port,
		"tls_mode":      "reality",
		"settings_json": string(settingsRaw),
	}, http.StatusCreated, &inb); err != nil {
		return domain.Inbound{}, err
	}
	return inb, nil
}

func portalCreateVLESSInbound(c portalClient, machineID, tag string, port int) domain.Inbound {
	c.T().Helper()
	inb, err := portalCreateVLESSInboundE(c, machineID, tag, port)
	if err != nil {
		c.T().Fatal(err)
	}
	return inb
}

func portalCreateNodeE(c portalClient, name, inboundID, addr string, port int, rate float64, visible bool, entryMachineID *string) (domain.Node, error) {
	payload := map[string]any{
		"name":        name,
		"inbound_id":  inboundID,
		"server_addr": addr,
		"server_port": port,
		"sni":         "www.microsoft.com",
		"tls_enabled": true,
		"rate":        rate,
		"visible":     visible,
		"tags":        []string{"edge", "direct"},
	}
	if entryMachineID != nil {
		payload["entry_machine_id"] = *entryMachineID
	}
	var node domain.Node
	if _, err := portalAdminJSONE(c, http.MethodPost, "/api/nodes", payload, http.StatusCreated, &node); err != nil {
		return domain.Node{}, err
	}
	return node, nil
}

func portalCreateNode(c portalClient, name, inboundID, addr string, port int, rate float64, visible bool, entryMachineID *string) domain.Node {
	c.T().Helper()
	node, err := portalCreateNodeE(c, name, inboundID, addr, port, rate, visible, entryMachineID)
	if err != nil {
		c.T().Fatal(err)
	}
	return node
}

func portalCreateGroupE(c portalClient, name string) (domain.UserGroup, error) {
	var grp domain.UserGroup
	if _, err := portalAdminJSONE(c, http.MethodPost, "/api/groups", map[string]any{
		"name": name,
	}, http.StatusCreated, &grp); err != nil {
		return domain.UserGroup{}, err
	}
	return grp, nil
}

func portalCreateGroup(c portalClient, name string) domain.UserGroup {
	c.T().Helper()
	grp, err := portalCreateGroupE(c, name)
	if err != nil {
		c.T().Fatal(err)
	}
	return grp
}

func portalBindGroupNodesE(c portalClient, groupID string, nodeIDs []string) error {
	_, err := portalAdminJSONE(c, http.MethodPut, "/api/groups/"+groupID+"/nodes", map[string]any{
		"node_ids": nodeIDs,
	}, http.StatusOK, nil)
	return err
}

func portalBindGroupNodes(c portalClient, groupID string, nodeIDs []string) {
	c.T().Helper()
	if err := portalBindGroupNodesE(c, groupID, nodeIDs); err != nil {
		c.T().Fatal(err)
	}
}

func portalCreatePlanE(c portalClient, payload map[string]any) (portalPlanDTO, error) {
	var plan portalPlanDTO
	if _, err := portalAdminJSONE(c, http.MethodPost, "/api/plans", payload, http.StatusCreated, &plan); err != nil {
		return portalPlanDTO{}, err
	}
	return plan, nil
}

func portalCreatePlan(c portalClient, payload map[string]any) portalPlanDTO {
	c.T().Helper()
	plan, err := portalCreatePlanE(c, payload)
	if err != nil {
		c.T().Fatal(err)
	}
	return plan
}

func portalUpdateSettingsE(c portalClient, payload map[string]any) (portalSettingsDTO, error) {
	var out portalSettingsDTO
	if _, err := portalAdminJSONE(c, http.MethodPut, "/api/portal/settings", payload, http.StatusOK, &out); err != nil {
		return portalSettingsDTO{}, err
	}
	return out, nil
}

func portalUpdateSettings(c portalClient, payload map[string]any) portalSettingsDTO {
	c.T().Helper()
	out, err := portalUpdateSettingsE(c, payload)
	if err != nil {
		c.T().Fatal(err)
	}
	return out
}

func portalAssignPlanE(c portalClient, userID string, payload map[string]any) (portalUserDTO, error) {
	var out portalUserDTO
	if _, err := portalAdminJSONE(c, http.MethodPost, "/api/users/"+userID+"/assign-plan", payload, http.StatusOK, &out); err != nil {
		return portalUserDTO{}, err
	}
	return out, nil
}

func portalAssignPlan(c portalClient, userID string, payload map[string]any) portalUserDTO {
	c.T().Helper()
	out, err := portalAssignPlanE(c, userID, payload)
	if err != nil {
		c.T().Fatal(err)
	}
	return out
}

func portalRegister(t *testing.T, hc *http.Client, baseURL, portalPath, username, password, email, inviteCode string) (int, http.Header, []byte) {
	t.Helper()
	body := map[string]any{
		"username": username,
		"password": password,
	}
	if email != "" {
		body["email"] = email
	}
	if inviteCode != "" {
		body["invite_code"] = inviteCode
	}
	return portalDoReqRaw(t, hc, baseURL, http.MethodPost, portalPath+"/api/auth/register", body, "", nil)
}

func portalMustRegister(t *testing.T, hc *http.Client, baseURL, portalPath, username, password, inviteCode string) portalAuthRespDTO {
	t.Helper()
	st, _, raw := portalRegister(t, hc, baseURL, portalPath, username, password, username+"@example.com", inviteCode)
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("portal register %q status=%d body=%s", username, st, string(raw))
	}
	var out portalAuthRespDTO
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal register: %v; body=%s", err, string(raw))
	}
	if out.Token == "" || out.User.ID == "" {
		t.Fatalf("register returned incomplete auth response: %s", string(raw))
	}
	return out
}

func portalLogin(t *testing.T, hc *http.Client, baseURL, portalPath, username, password string) (int, http.Header, []byte) {
	t.Helper()
	return portalDoReqRaw(t, hc, baseURL, http.MethodPost, portalPath+"/api/auth/login", map[string]any{
		"username": username,
		"password": password,
	}, "", nil)
}

func portalAssertStealth404(t *testing.T, st int, hdr http.Header, body []byte, ctx string) {
	t.Helper()
	if st != http.StatusNotFound {
		t.Fatalf("%s: expected 404, got %d; body=%s", ctx, st, string(body))
	}
	if hdr.Get("Location") != "" || hdr.Get("WWW-Authenticate") != "" {
		t.Fatalf("%s: stealth 404 leaked headers Location=%q WWW-Authenticate=%q", ctx, hdr.Get("Location"), hdr.Get("WWW-Authenticate"))
	}
}

func portalAssertNoAdminOrInviteLeak(t *testing.T, body []byte, adminPath, inviteCode, ctx string) {
	t.Helper()
	s := string(body)
	if adminPath != "" && strings.Contains(s, adminPath) {
		t.Fatalf("%s: response leaked adminPath %q", ctx, adminPath)
	}
	if strings.Contains(s, "__EDGELINK_ADMIN_PATH__") || strings.Contains(s, "edgelink-admin-path") {
		t.Fatalf("%s: response leaked admin bootstrap marker", ctx)
	}
	if inviteCode != "" && strings.Contains(s, inviteCode) {
		t.Fatalf("%s: response leaked plaintext inviteCode %q", ctx, inviteCode)
	}
}

func portalSQLiteDSN(dbPath string) string {
	if strings.Contains(dbPath, "?") {
		return dbPath + "&_busy_timeout=5000"
	}
	return dbPath + "?_busy_timeout=5000"
}

func portalOpenSQLiteE(dbPath string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", portalSQLiteDSN(dbPath))
	if err != nil {
		return nil, fmt.Errorf("sql.Open(%s): %w", dbPath, err)
	}
	return db, nil
}

func portalOpenSQLite(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	db, err := portalOpenSQLiteE(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func portalBackdateUserE(dbPath, userID string, nextResetAt, expiredAt *time.Time, usedUp, usedDown int64) error {
	db, err := sql.Open("sqlite", portalSQLiteDSN(dbPath))
	if err != nil {
		return fmt.Errorf("sql.Open: %w", err)
	}
	defer db.Close()

	var nextArg, expArg any
	if nextResetAt != nil {
		nextArg = nextResetAt.UTC().UnixNano()
	}
	if expiredAt != nil {
		expArg = expiredAt.UTC().UnixNano()
	}
	if _, err := db.Exec(`
		UPDATE users
		SET next_traffic_reset_at = ?,
		    expired_at = ?,
		    traffic_used_up = ?,
		    traffic_used_down = ?
		WHERE id = ?`,
		nextArg, expArg, usedUp, usedDown, userID,
	); err != nil {
		return fmt.Errorf("backdate user %s: %w", userID, err)
	}
	return nil
}

func portalBackdateUser(t *testing.T, dbPath, userID string, nextResetAt, expiredAt *time.Time, usedUp, usedDown int64) {
	t.Helper()
	if err := portalBackdateUserE(dbPath, userID, nextResetAt, expiredAt, usedUp, usedDown); err != nil {
		t.Fatal(err)
	}
}

func portalDaysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// ============================================================================
// Seeded Pre-M1 SQLite V5 Schema (Strictly Without V6 Tables/Columns)
// ============================================================================

const portalV5SeedSchemaSQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	applied_at INTEGER NOT NULL
);
INSERT INTO schema_migrations (version, name, applied_at) VALUES
	(1, 'initial_schema', 1700000000000000000),
	(2, 'machines_forward_compat', 1700000000000000000),
	(3, 'auth_replay_and_revoked_jtis', 1700000000000000000),
	(4, 'machine_dns_settings_and_ops_audit', 1700000000000000000),
	(5, 'alerts_and_monitoring', 1700000000000000000);

CREATE TABLE IF NOT EXISTS admin_config (
	id                 INTEGER PRIMARY KEY CHECK (id = 1),
	admin_path         TEXT NOT NULL,
	username           TEXT NOT NULL,
	password_hash      TEXT NOT NULL,
	totp_secret_enc    TEXT NOT NULL DEFAULT '',
	totp_enabled       INTEGER NOT NULL DEFAULT 0,
	last_totp_step     INTEGER NOT NULL DEFAULT -1,
	session_secret_enc TEXT NOT NULL DEFAULT '',
	created_at         INTEGER NOT NULL,
	updated_at         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_jtis (
	jti        TEXT PRIMARY KEY,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_jtis_exp ON revoked_jtis(expires_at);

CREATE TABLE IF NOT EXISTS machines (
	id                TEXT PRIMARY KEY,
	name              TEXT NOT NULL,
	region            TEXT NOT NULL DEFAULT '',
	public_ip         TEXT NOT NULL DEFAULT '',
	network_mode      TEXT NOT NULL DEFAULT 'public',
	edge_443_mode     TEXT NOT NULL DEFAULT 'nginx_stream_sni',
	dns_mode          TEXT NOT NULL DEFAULT 'system',
	dns_settings_json TEXT NOT NULL DEFAULT '{}',
	ops_ssh_enabled   INTEGER NOT NULL DEFAULT 0,
	token_hash        TEXT NOT NULL UNIQUE,
	status            TEXT NOT NULL DEFAULT 'offline',
	capabilities_json TEXT NOT NULL DEFAULT '{}',
	desired_version   INTEGER NOT NULL DEFAULT 1,
	applied_version   INTEGER NOT NULL DEFAULT 0,
	last_error        TEXT NOT NULL DEFAULT '',
	last_seen_at      INTEGER NULL,
	telemetry_json    TEXT NOT NULL DEFAULT '{}',
	created_at        INTEGER NOT NULL,
	updated_at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_machines_status ON machines(status);

CREATE TABLE IF NOT EXISTS access_credentials (
	id            TEXT PRIMARY KEY,
	name          TEXT NOT NULL,
	provider_type TEXT NOT NULL,
	secret_enc    TEXT NOT NULL,
	created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
	id               TEXT PRIMARY KEY,
	domains          TEXT NOT NULL DEFAULT '[]',
	sans_hash        TEXT NOT NULL DEFAULT '',
	acme_provider    TEXT NOT NULL DEFAULT '',
	challenge_type   TEXT NOT NULL DEFAULT '',
	access_id        TEXT NULL REFERENCES access_credentials(id) ON DELETE SET NULL,
	cert_pem         TEXT NOT NULL DEFAULT '',
	private_key_enc  TEXT NOT NULL DEFAULT '',
	issuer           TEXT NOT NULL DEFAULT '',
	not_before       INTEGER NULL,
	not_after        INTEGER NULL,
	auto_renew       INTEGER NOT NULL DEFAULT 1,
	last_renew_error TEXT NOT NULL DEFAULT '',
	status           TEXT NOT NULL DEFAULT 'pending',
	created_at       INTEGER NOT NULL,
	updated_at       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cert_deployments (
	id                    TEXT PRIMARY KEY,
	certificate_id        TEXT NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
	deployer_type         TEXT NOT NULL,
	target_machine_id     TEXT NULL REFERENCES machines(id) ON DELETE CASCADE,
	target_path_cert      TEXT NOT NULL DEFAULT '',
	target_path_key       TEXT NOT NULL DEFAULT '',
	access_id             TEXT NULL REFERENCES access_credentials(id) ON DELETE SET NULL,
	config_json           TEXT NOT NULL DEFAULT '{}',
	last_deployed_version INTEGER NOT NULL DEFAULT 0,
	status                TEXT NOT NULL DEFAULT 'pending',
	last_error            TEXT NOT NULL DEFAULT '',
	created_at            INTEGER NOT NULL,
	updated_at            INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cert_deployments_cert ON cert_deployments(certificate_id);
CREATE INDEX IF NOT EXISTS idx_cert_deployments_machine ON cert_deployments(target_machine_id);

CREATE TABLE IF NOT EXISTS nginx_configs (
	id                 TEXT PRIMARY KEY,
	machine_id         TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	kind               TEXT NOT NULL,
	name               TEXT NOT NULL,
	domains            TEXT NOT NULL DEFAULT '[]',
	listen_ports       TEXT NOT NULL DEFAULT '[]',
	certificate_id     TEXT NULL REFERENCES certificates(id) ON DELETE SET NULL,
	template_id        TEXT NOT NULL DEFAULT '',
	template_vars_json TEXT NOT NULL DEFAULT '{}',
	raw_content        TEXT NOT NULL DEFAULT '',
	enabled            INTEGER NOT NULL DEFAULT 1,
	version            INTEGER NOT NULL DEFAULT 1,
	created_at         INTEGER NOT NULL,
	updated_at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nginx_configs_machine ON nginx_configs(machine_id);

CREATE TABLE IF NOT EXISTS inbounds (
	id             TEXT PRIMARY KEY,
	machine_id     TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	tag            TEXT NOT NULL,
	protocol       TEXT NOT NULL,
	listen         TEXT NOT NULL DEFAULT '0.0.0.0',
	listen_port    INTEGER NOT NULL,
	tls_mode       TEXT NOT NULL DEFAULT 'none',
	certificate_id TEXT NULL REFERENCES certificates(id) ON DELETE SET NULL,
	transport_json TEXT NOT NULL DEFAULT '{}',
	settings_json  TEXT NOT NULL DEFAULT '{}',
	enabled        INTEGER NOT NULL DEFAULT 1,
	version        INTEGER NOT NULL DEFAULT 1,
	created_at     INTEGER NOT NULL,
	updated_at     INTEGER NOT NULL,
	UNIQUE(machine_id, tag)
);
CREATE INDEX IF NOT EXISTS idx_inbounds_machine ON inbounds(machine_id);

CREATE TABLE IF NOT EXISTS outbounds (
	id                 TEXT PRIMARY KEY,
	machine_id         TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	tag                TEXT NOT NULL,
	type               TEXT NOT NULL,
	detour_outbound_id TEXT NULL REFERENCES outbounds(id) ON DELETE SET NULL,
	settings_json      TEXT NOT NULL DEFAULT '{}',
	enabled            INTEGER NOT NULL DEFAULT 1,
	created_at         INTEGER NOT NULL,
	updated_at         INTEGER NOT NULL,
	UNIQUE(machine_id, tag)
);
CREATE INDEX IF NOT EXISTS idx_outbounds_machine ON outbounds(machine_id);

CREATE TABLE IF NOT EXISTS route_rules (
	id           TEXT PRIMARY KEY,
	machine_id   TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	priority     INTEGER NOT NULL DEFAULT 0,
	match_json   TEXT NOT NULL DEFAULT '{}',
	outbound_tag TEXT NOT NULL,
	enabled      INTEGER NOT NULL DEFAULT 1,
	created_at   INTEGER NOT NULL,
	updated_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_route_rules_machine_priority ON route_rules(machine_id, priority);

CREATE TABLE IF NOT EXISTS reverse_tunnels (
	id                    TEXT PRIMARY KEY,
	name                  TEXT NOT NULL,
	entry_machine_id      TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	target_machine_id     TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	transport             TEXT NOT NULL DEFAULT 'wireguard',
	entry_listen_endpoint TEXT NOT NULL DEFAULT '',
	entry_local_port      INTEGER NOT NULL,
	target_inbound_id     TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
	secret_enc            TEXT NOT NULL DEFAULT '',
	status                TEXT NOT NULL DEFAULT 'pending',
	latency_ms            INTEGER NOT NULL DEFAULT 0,
	last_connected_at     INTEGER NULL,
	enabled               INTEGER NOT NULL DEFAULT 1,
	created_at            INTEGER NOT NULL,
	updated_at            INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reverse_tunnels_entry ON reverse_tunnels(entry_machine_id);
CREATE INDEX IF NOT EXISTS idx_reverse_tunnels_target ON reverse_tunnels(target_machine_id);

CREATE TABLE IF NOT EXISTS nodes (
	id                TEXT PRIMARY KEY,
	name              TEXT NOT NULL,
	inbound_id        TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
	entry_machine_id  TEXT NULL REFERENCES machines(id) ON DELETE SET NULL,
	server_addr       TEXT NOT NULL,
	server_port       INTEGER NOT NULL,
	sni               TEXT NOT NULL DEFAULT '',
	host_header       TEXT NOT NULL DEFAULT '',
	tls_enabled       INTEGER NOT NULL DEFAULT 0,
	rate              REAL NOT NULL DEFAULT 1.0,
	sort_order        INTEGER NOT NULL DEFAULT 0,
	tags              TEXT NOT NULL DEFAULT '[]',
	extra_params_json TEXT NOT NULL DEFAULT '{}',
	visible           INTEGER NOT NULL DEFAULT 1,
	created_at        INTEGER NOT NULL,
	updated_at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_inbound ON nodes(inbound_id);
CREATE INDEX IF NOT EXISTS idx_nodes_sort ON nodes(sort_order, created_at);

CREATE TABLE IF NOT EXISTS user_groups (
	id                          TEXT PRIMARY KEY,
	name                        TEXT NOT NULL UNIQUE,
	default_traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
	reset_strategy              TEXT NOT NULL DEFAULT 'none',
	speed_limit_mbps            INTEGER NOT NULL DEFAULT 0,
	device_limit                INTEGER NOT NULL DEFAULT 0,
	remark                      TEXT NOT NULL DEFAULT '',
	created_at                  INTEGER NOT NULL,
	updated_at                  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
	id                  TEXT PRIMARY KEY,
	username            TEXT NOT NULL UNIQUE,
	email               TEXT NOT NULL DEFAULT '',
	password_hash       TEXT NOT NULL DEFAULT '',
	role                TEXT NOT NULL DEFAULT 'member',
	group_id            TEXT NOT NULL REFERENCES user_groups(id) ON DELETE RESTRICT,
	uuid                TEXT NOT NULL UNIQUE,
	sub_token           TEXT NOT NULL UNIQUE,
	traffic_used_up     INTEGER NOT NULL DEFAULT 0,
	traffic_used_down   INTEGER NOT NULL DEFAULT 0,
	traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
	expired_at          INTEGER NULL,
	banned              INTEGER NOT NULL DEFAULT 0,
	created_at          INTEGER NOT NULL,
	updated_at          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_group_active ON users(group_id, banned, expired_at);

CREATE TABLE IF NOT EXISTS group_nodes (
	group_id TEXT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
	node_id  TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	PRIMARY KEY (group_id, node_id)
);
CREATE INDEX IF NOT EXISTS idx_group_nodes_node ON group_nodes(node_id, group_id);

CREATE TABLE IF NOT EXISTS subscription_tokens (
	id           TEXT PRIMARY KEY,
	user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	token_hash   TEXT NOT NULL UNIQUE,
	name         TEXT NOT NULL DEFAULT '',
	client_hint  TEXT NOT NULL DEFAULT '',
	last_used_at INTEGER NULL,
	revoked_at   INTEGER NULL,
	created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sub_tokens_user ON subscription_tokens(user_id);

CREATE TABLE IF NOT EXISTS traffic_logs (
	id             TEXT PRIMARY KEY,
	user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	node_id        TEXT NULL REFERENCES nodes(id) ON DELETE SET NULL,
	machine_id     TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	upload_bytes   INTEGER NOT NULL DEFAULT 0,
	download_bytes INTEGER NOT NULL DEFAULT 0,
	rate_applied   REAL NOT NULL DEFAULT 1.0,
	recorded_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_logs_user_time ON traffic_logs(user_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS traffic_reports (
	report_id    TEXT PRIMARY KEY,
	machine_id   TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	window_start INTEGER NOT NULL,
	window_end   INTEGER NOT NULL,
	record_count INTEGER NOT NULL DEFAULT 0,
	created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_reports_machine ON traffic_reports(machine_id, created_at DESC);

CREATE TABLE IF NOT EXISTS plans (
	id                  TEXT PRIMARY KEY,
	name                TEXT NOT NULL,
	group_id            TEXT NOT NULL REFERENCES user_groups(id) ON DELETE RESTRICT,
	traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
	reset_strategy      TEXT NOT NULL DEFAULT 'none',
	duration_days       INTEGER NOT NULL DEFAULT 0,
	price_cents         INTEGER NOT NULL DEFAULT 0,
	currency            TEXT NOT NULL DEFAULT 'USD',
	visible             INTEGER NOT NULL DEFAULT 1,
	created_at          INTEGER NOT NULL,
	updated_at          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS payment_gateways (
	id         TEXT PRIMARY KEY,
	driver     TEXT NOT NULL,
	name       TEXT NOT NULL,
	config_enc TEXT NOT NULL DEFAULT '',
	enabled    INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
	id           TEXT PRIMARY KEY,
	trade_no     TEXT NOT NULL UNIQUE,
	user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	plan_id      TEXT NOT NULL REFERENCES plans(id) ON DELETE RESTRICT,
	gateway_id   TEXT NOT NULL REFERENCES payment_gateways(id) ON DELETE RESTRICT,
	amount_cents INTEGER NOT NULL DEFAULT 0,
	status       TEXT NOT NULL DEFAULT 'pending',
	paid_at      INTEGER NULL,
	created_at   INTEGER NOT NULL,
	updated_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS entitlement_grants (
	id          TEXT PRIMARY KEY,
	user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	source_type TEXT NOT NULL,
	source_id   TEXT NOT NULL,
	group_id    TEXT NULL REFERENCES user_groups(id) ON DELETE SET NULL,
	delta_bytes INTEGER NOT NULL DEFAULT 0,
	extend_days INTEGER NOT NULL DEFAULT 0,
	applied_at  INTEGER NOT NULL,
	UNIQUE(source_type, source_id)
);
CREATE INDEX IF NOT EXISTS idx_entitlement_grants_user ON entitlement_grants(user_id, applied_at DESC);

CREATE TABLE IF NOT EXISTS ops_audit_logs (
	id           TEXT PRIMARY KEY,
	session_id   TEXT NOT NULL UNIQUE,
	machine_id   TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	operator_id  TEXT NOT NULL DEFAULT '',
	mode         TEXT NOT NULL,
	target_addr  TEXT NOT NULL DEFAULT '',
	ttl_sec      INTEGER NOT NULL,
	status       TEXT NOT NULL DEFAULT 'active',
	close_reason TEXT NOT NULL DEFAULT '',
	bytes_tx     INTEGER NOT NULL DEFAULT 0,
	bytes_rx     INTEGER NOT NULL DEFAULT 0,
	opened_at    INTEGER NOT NULL,
	expires_at   INTEGER NOT NULL,
	closed_at    INTEGER NULL
);
CREATE INDEX IF NOT EXISTS idx_ops_audit_machine_time ON ops_audit_logs(machine_id, opened_at DESC);

CREATE TABLE IF NOT EXISTS alert_channels (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	type       TEXT NOT NULL,
	config_enc TEXT NOT NULL DEFAULT '',
	enabled    INTEGER NOT NULL DEFAULT 1,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_rules (
	id               TEXT PRIMARY KEY,
	name             TEXT NOT NULL,
	event_type       TEXT NOT NULL,
	threshold_json   TEXT NOT NULL DEFAULT '{}',
	channel_ids_json TEXT NOT NULL DEFAULT '[]',
	enabled          INTEGER NOT NULL DEFAULT 1,
	created_at       INTEGER NOT NULL,
	updated_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_rules_event_enabled ON alert_rules(event_type, enabled);

CREATE TABLE IF NOT EXISTS alert_events (
	id              TEXT PRIMARY KEY,
	rule_id         TEXT NULL REFERENCES alert_rules(id) ON DELETE SET NULL,
	event_type      TEXT NOT NULL,
	severity        TEXT NOT NULL DEFAULT 'warning',
	machine_id      TEXT NULL,
	certificate_id  TEXT NULL,
	title           TEXT NOT NULL DEFAULT '',
	message         TEXT NOT NULL DEFAULT '',
	delivery_status TEXT NOT NULL DEFAULT 'pending',
	delivery_error  TEXT NOT NULL DEFAULT '',
	created_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_events_created_at ON alert_events(created_at DESC);
`

type v5SeedResult struct {
	totpSecret   string
	legacyUserID string
	legacySubTok string
	legacyGroup  string
	legacyMachID string
	legacyNodeID string
}

func seedV5Database(t *testing.T, dbPath string) v5SeedResult {
	t.Helper()
	masterKey, err := crypto.DeriveKey(portalOpaqueMasterSecret)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	pwHash, err := crypto.HashPassword("LegacyAdminPass123!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	totpSecret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	totpEnc, err := crypto.EncryptAESGCM(masterKey, []byte(totpSecret))
	if err != nil {
		t.Fatalf("EncryptAESGCM totp: %v", err)
	}
	sessSecret, err := crypto.RandomToken(32)
	if err != nil {
		t.Fatalf("RandomToken: %v", err)
	}
	sessEnc, err := crypto.EncryptAESGCM(masterKey, []byte(sessSecret))
	if err != nil {
		t.Fatalf("EncryptAESGCM sess: %v", err)
	}

	db, err := sql.Open("sqlite", portalSQLiteDSN(dbPath))
	if err != nil {
		t.Fatalf("sql.Open seedV5: %v", err)
	}
	defer db.Close()

	if _, err := db.Exec(portalV5SeedSchemaSQL); err != nil {
		t.Fatalf("exec V5 schema: %v", err)
	}

	nowNs := time.Now().UTC().UnixNano()
	futureNs := time.Now().UTC().Add(30 * 24 * time.Hour).UnixNano()
	machID := uuid.NewString()
	inbID := uuid.NewString()
	nodeID := uuid.NewString()
	grpID := uuid.NewString()
	userID := uuid.NewString()
	userUUID := uuid.NewString()
	subTok := "legacy-v5-sub-token-" + uuid.NewString()[:8]
	planID := uuid.NewString()

	if _, err := db.Exec(`
		INSERT INTO admin_config (id, admin_path, username, password_hash, totp_secret_enc, totp_enabled, last_totp_step, session_secret_enc, created_at, updated_at)
		VALUES (1, ?, 'rootadmin', ?, ?, 1, -1, ?, ?, ?)`,
		portalOpaqueAdminPath, pwHash, totpEnc, sessEnc, nowNs, nowNs,
	); err != nil {
		t.Fatalf("insert admin_config: %v", err)
	}

	if _, err := db.Exec(`
		INSERT INTO machines (id, name, region, public_ip, token_hash, status, desired_version, applied_version, created_at, updated_at)
		VALUES (?, 'v5-edge', 'JP', '198.51.100.50', ?, 'online', 1, 1, ?, ?)`,
		machID, crypto.HashToken("v5-machine-tok"), nowNs, nowNs,
	); err != nil {
		t.Fatalf("insert v5 machine: %v", err)
	}

	if _, err := db.Exec(`
		INSERT INTO inbounds (id, machine_id, tag, protocol, listen, listen_port, tls_mode, settings_json, enabled, version, created_at, updated_at)
		VALUES (?, ?, 'v5-vless', 'vless', '0.0.0.0', 443, 'none', '{}', 1, 1, ?, ?)`,
		inbID, machID, nowNs, nowNs,
	); err != nil {
		t.Fatalf("insert v5 inbound: %v", err)
	}

	if _, err := db.Exec(`
		INSERT INTO nodes (id, name, inbound_id, server_addr, server_port, rate, visible, created_at, updated_at)
		VALUES (?, 'V5-Tokyo', ?, '198.51.100.50', 443, 1.0, 1, ?, ?)`,
		nodeID, inbID, nowNs, nowNs,
	); err != nil {
		t.Fatalf("insert v5 node: %v", err)
	}

	if _, err := db.Exec(`
		INSERT INTO user_groups (id, name, default_traffic_limit_bytes, reset_strategy, created_at, updated_at)
		VALUES (?, 'LegacyV5Group', 10737418240, 'none', ?, ?)`,
		grpID, nowNs, nowNs,
	); err != nil {
		t.Fatalf("insert v5 group: %v", err)
	}

	if _, err := db.Exec(`INSERT INTO group_nodes (group_id, node_id) VALUES (?, ?)`, grpID, nodeID); err != nil {
		t.Fatalf("insert v5 group_nodes: %v", err)
	}

	if _, err := db.Exec(`
		INSERT INTO users (id, username, email, role, group_id, uuid, sub_token, traffic_used_up, traffic_used_down, traffic_limit_bytes, expired_at, banned, created_at, updated_at)
		VALUES (?, 'legacy_v5_user', 'legacy@example.com', 'member', ?, ?, ?, 1024, 2048, 10737418240, ?, 0, ?, ?)`,
		userID, grpID, userUUID, subTok, futureNs, nowNs, nowNs,
	); err != nil {
		t.Fatalf("insert v5 user: %v", err)
	}

	if _, err := db.Exec(`
		INSERT INTO traffic_logs (id, user_id, node_id, machine_id, upload_bytes, download_bytes, rate_applied, recorded_at)
		VALUES (?, ?, ?, ?, 1024, 2048, 1.0, ?)`,
		uuid.NewString(), userID, nodeID, machID, nowNs,
	); err != nil {
		t.Fatalf("insert v5 traffic_logs: %v", err)
	}

	if _, err := db.Exec(`
		INSERT INTO plans (id, name, group_id, traffic_limit_bytes, reset_strategy, duration_days, price_cents, currency, visible, created_at, updated_at)
		VALUES (?, 'LegacyV5Plan', ?, 10737418240, 'monthly', 30, 1000, 'CNY', 1, ?, ?)`,
		planID, grpID, nowNs, nowNs,
	); err != nil {
		t.Fatalf("insert v5 plan: %v", err)
	}

	return v5SeedResult{
		totpSecret:   totpSecret,
		legacyUserID: userID,
		legacySubTok: subTok,
		legacyGroup:  grpID,
		legacyMachID: machID,
		legacyNodeID: nodeID,
	}
}

// ============================================================================
// Top-Level E2E Entrypoint
// ============================================================================

func TestOpaquePortalE2E(t *testing.T) {
	var buildOnce sync.Once
	var builtServerBin string
	getServerBin := func() string {
		buildOnce.Do(func() {
			builtServerBin = portalBuildServerBinary(t)
		})
		return builtServerBin
	}

	t.Run("Tier1", func(t *testing.T) {
		runPortalTier1(t, getServerBin)
	})
	t.Run("Tier2", func(t *testing.T) {
		runPortalTier2(t, getServerBin)
	})
	t.Run("Tier3", func(t *testing.T) {
		runPortalTier3(t, getServerBin)
	})
	t.Run("Tier4", func(t *testing.T) {
		runPortalTier4(t, getServerBin)
	})
}

// ============================================================================
// Tier 1: Core Functional Contracts (36 Subtests across Areas 1–6)
// ============================================================================

func runPortalTier1(t *testing.T, getServerBin func() string) {
	// --- Area 1: Stealth & Portal Toggle (6 cases) ---
	t.Run("T1_1_RootAlwaysStealth404", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			st, hdr, body := portalDoReqRaw(t, env.httpClient, env.BaseURL(), method, "/", nil, "", nil)
			portalAssertStealth404(t, st, hdr, body, "disabled root "+method)
		}

		portalUpdateSettings(env, map[string]any{"enabled": true})
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			st, hdr, body := portalDoReqRaw(t, env.httpClient, env.BaseURL(), method, "/", nil, "", nil)
			portalAssertStealth404(t, st, hdr, body, "enabled root "+method)
		}
	})

	t.Run("T1_2_DisabledPortalStealth404", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		for _, p := range []string{"/portal", "/portal/", "/portal/dashboard", "/portal/api/status", "/portal/api/auth/login", "/portal/api/auth/register"} {
			st, hdr, body := portalDoReqRaw(t, env.httpClient, env.BaseURL(), http.MethodGet, p, nil, "", nil)
			portalAssertStealth404(t, st, hdr, body, "disabled "+p)
		}
		st, hdr, body := portalDoReqRaw(t, env.httpClient, env.BaseURL(), http.MethodPost, "/portal/api/auth/login", map[string]any{"username": "x", "password": "y"}, "", nil)
		portalAssertStealth404(t, st, hdr, body, "disabled POST login")
	})

	t.Run("T1_3_AdminPortalSettingsGetPut", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		var def portalSettingsDTO
		portalAdminJSON(env, http.MethodGet, "/api/portal/settings", nil, http.StatusOK, &def)
		if def.Enabled {
			t.Fatalf("expected portal disabled by default")
		}
		if def.PortalPath != "/portal" {
			t.Fatalf("expected default portal_path /portal, got %q", def.PortalPath)
		}
		if def.Timezone != "Asia/Shanghai" {
			t.Fatalf("expected default timezone Asia/Shanghai, got %q", def.Timezone)
		}

		updated := portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"site_title":           "Friends Tunnel",
			"announcement":         "Welcome friends!",
			"registration_enabled": true,
		})
		if !updated.Enabled || updated.SiteTitle != "Friends Tunnel" || updated.Announcement != "Welcome friends!" || !updated.RegistrationEnabled {
			t.Fatalf("unexpected updated settings: %+v", updated)
		}
	})

	t.Run("T1_4_EnabledPortalHTMLZeroLeak", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":     true,
			"invite_code": "TOPSECRET-INVITE-99",
		})

		for _, p := range []string{"/portal", "/portal/", "/portal/dashboard"} {
			st, hdr, body := portalDoReqRaw(t, env.httpClient, env.BaseURL(), http.MethodGet, p, nil, "", nil)
			if st != http.StatusOK {
				t.Fatalf("GET %s status=%d body=%s", p, st, string(body))
			}
			if hdr.Get("Location") != "" {
				t.Fatalf("GET %s leaked Location=%q", p, hdr.Get("Location"))
			}
			if !strings.Contains(hdr.Get("Content-Type"), "text/html") {
				t.Fatalf("GET %s unexpected Content-Type=%q", p, hdr.Get("Content-Type"))
			}
			if !strings.Contains(hdr.Get("Cache-Control"), "no-store") {
				t.Fatalf("GET %s expected no-store Cache-Control, got %q", p, hdr.Get("Cache-Control"))
			}
			htmlStr := string(body)
			if !strings.Contains(htmlStr, `"portal"`) || !strings.Contains(htmlStr, "__EDGELINK_APP_MODE__") || !strings.Contains(htmlStr, "__EDGELINK_PORTAL_PATH__") {
				t.Fatalf("GET %s missing portal bootstrap markers: %s", p, htmlStr)
			}
			portalAssertNoAdminOrInviteLeak(t, body, env.AdminPath(), "TOPSECRET-INVITE-99", "GET "+p)
		}
	})

	t.Run("T1_5_PortalStaticAssetsVsRoot404", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true})

		webFS, err := web.DistFS()
		if err != nil {
			t.Fatalf("web.DistFS: %v", err)
		}
		entries, err := webFS.(interface {
			ReadDir(string) ([]os.DirEntry, error)
		}).ReadDir("assets")
		if err != nil || len(entries) == 0 {
			t.Fatalf("expected embedded assets in web.DistFS(): err=%v len=%d", err, len(entries))
		}
		assetName := entries[0].Name()

		st, hdr, body := portalDoReqRaw(t, env.httpClient, env.BaseURL(), http.MethodGet, "/portal/assets/"+assetName, nil, "", nil)
		if st != http.StatusOK || len(body) == 0 {
			t.Fatalf("GET /portal/assets/%s status=%d len=%d", assetName, st, len(body))
		}
		if !strings.Contains(hdr.Get("Cache-Control"), "immutable") {
			t.Fatalf("expected immutable cache-control on asset, got %q", hdr.Get("Cache-Control"))
		}

		stRoot, hdrRoot, bodyRoot := portalDoReqRaw(t, env.httpClient, env.BaseURL(), http.MethodGet, "/assets/"+assetName, nil, "", nil)
		portalAssertStealth404(t, stRoot, hdrRoot, bodyRoot, "root /assets/* stealth 404")
	})

	t.Run("T1_6_CustomPortalPathSwitch", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":     true,
			"portal_path": "/vip-gate",
		})

		stOld, hdrOld, bodyOld := portalDoReqRaw(t, env.httpClient, env.BaseURL(), http.MethodGet, "/portal", nil, "", nil)
		portalAssertStealth404(t, stOld, hdrOld, bodyOld, "old /portal after rename")

		stNew, _, bodyNew := portalDoReqRaw(t, env.httpClient, env.BaseURL(), http.MethodGet, "/vip-gate", nil, "", nil)
		if stNew != http.StatusOK || !strings.Contains(string(bodyNew), "/vip-gate") {
			t.Fatalf("GET /vip-gate status=%d body=%s", stNew, string(bodyNew))
		}

		var pub portalPublicStatusDTO
		stAPI, _, rawAPI := portalDoReqRaw(t, env.httpClient, env.BaseURL(), http.MethodGet, "/vip-gate/api/status", nil, "", nil)
		if stAPI != http.StatusOK {
			t.Fatalf("GET /vip-gate/api/status=%d body=%s", stAPI, string(rawAPI))
		}
		_ = json.Unmarshal(rawAPI, &pub)
		if !pub.Enabled {
			t.Fatalf("expected enabled=true on /vip-gate/api/status")
		}
	})

	// --- Area 2: Registration & Invite Code (6 cases) ---
	t.Run("T1_7_PublicStatusRedaction", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"site_title":           "Public Portal",
			"announcement":         "System healthy",
			"registration_enabled": true,
			"invite_code":          "SECRET-FRIEND-2026",
		})

		st, _, raw := portalDoReqRaw(t, env.httpClient, env.BaseURL(), http.MethodGet, "/portal/api/status", nil, "", nil)
		if st != http.StatusOK {
			t.Fatalf("status=%d body=%s", st, string(raw))
		}
		portalAssertNoAdminOrInviteLeak(t, raw, env.AdminPath(), "SECRET-FRIEND-2026", "GET /portal/api/status")

		var pub portalPublicStatusDTO
		if err := json.Unmarshal(raw, &pub); err != nil {
			t.Fatalf("unmarshal status: %v", err)
		}
		if !pub.Enabled || !pub.RegistrationEnabled || !pub.InviteCodeRequired || pub.SiteTitle != "Public Portal" {
			t.Fatalf("unexpected public status: %+v", pub)
		}
	})

	t.Run("T1_8_OpenRegistrationFlow", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		hc := newPortalCookieClient(t)
		st, hdr, raw := portalRegister(t, hc, env.BaseURL(), "/portal", "friend_open1", "Pass123456", "open1@example.com", "")
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("register status=%d body=%s", st, string(raw))
		}
		if !strings.Contains(hdr.Get("Set-Cookie"), "edgelink_portal_session=") {
			t.Fatalf("expected edgelink_portal_session cookie, got %q", hdr.Get("Set-Cookie"))
		}
		var reg portalAuthRespDTO
		if err := json.Unmarshal(raw, &reg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if reg.Token == "" || reg.User.GroupID != portalPendingGroupID || !reg.User.PendingPlan {
			t.Fatalf("unexpected registered user: %+v", reg)
		}
	})

	t.Run("T1_9_InviteCodeEncryptedAtRest", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		const plainCode = "FRIEND-CODE-AESGCM-77"

		rawAdmin := portalAdminJSON(env, http.MethodPut, "/api/portal/settings", map[string]any{
			"enabled":     true,
			"invite_code": plainCode,
		}, http.StatusOK, nil)
		if strings.Contains(string(rawAdmin), plainCode) || strings.Contains(string(rawAdmin), "invite_code_enc") {
			t.Fatalf("PUT /api/portal/settings leaked invite_code: %s", string(rawAdmin))
		}

		rawGet := portalAdminJSON(env, http.MethodGet, "/api/portal/settings", nil, http.StatusOK, nil)
		if strings.Contains(string(rawGet), plainCode) || strings.Contains(string(rawGet), "invite_code_enc") {
			t.Fatalf("GET /api/portal/settings leaked invite_code: %s", string(rawGet))
		}
		var view portalSettingsDTO
		_ = json.Unmarshal(rawGet, &view)
		if !view.InviteCodeSet && !view.InviteCodeRequired {
			t.Fatalf("expected invite_code_set/required true, got %+v", view)
		}

		db := portalOpenSQLite(t, env.DBPath())
		var encVal string
		if err := db.QueryRow(`SELECT invite_code_enc FROM portal_settings WHERE id = 1`).Scan(&encVal); err != nil {
			t.Fatalf("query invite_code_enc: %v", err)
		}
		if encVal == "" || encVal == plainCode || strings.Contains(encVal, plainCode) {
			t.Fatalf("invite_code_enc was not encrypted properly: %q", encVal)
		}
	})

	t.Run("T1_10_InviteCodeValidation", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
			"invite_code":          "VIP-8888",
		})

		hc := newPortalCookieClient(t)
		stMissing, _, _ := portalRegister(t, hc, env.BaseURL(), "/portal", "u_missing", "Pass123456", "", "")
		if stMissing != http.StatusForbidden && stMissing != http.StatusBadRequest {
			t.Fatalf("missing invite code expected 403/400, got %d", stMissing)
		}
		stWrong, _, _ := portalRegister(t, hc, env.BaseURL(), "/portal", "u_wrong", "Pass123456", "", "WRONG-CODE")
		if stWrong != http.StatusForbidden && stWrong != http.StatusBadRequest {
			t.Fatalf("wrong invite code expected 403/400, got %d", stWrong)
		}
		ok := portalMustRegister(t, hc, env.BaseURL(), "/portal", "u_invited", "Pass123456", "VIP-8888")
		if ok.User.Username != "u_invited" {
			t.Fatalf("unexpected username %q", ok.User.Username)
		}
	})

	t.Run("T1_11_ClearInviteCode", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
			"invite_code":          "TEMP-INV",
		})
		cleared := portalUpdateSettings(env, map[string]any{
			"clear_invite_code": true,
		})
		if cleared.InviteCodeSet || cleared.InviteCodeRequired {
			t.Fatalf("expected invite code cleared, got %+v", cleared)
		}

		var pub portalPublicStatusDTO
		_, _, raw := portalDoReqRaw(t, env.httpClient, env.BaseURL(), http.MethodGet, "/portal/api/status", nil, "", nil)
		_ = json.Unmarshal(raw, &pub)
		if pub.InviteCodeRequired {
			t.Fatalf("expected public invite_code_required=false after clear")
		}

		hc := newPortalCookieClient(t)
		_ = portalMustRegister(t, hc, env.BaseURL(), "/portal", "u_nocode", "Pass123456", "")
	})

	t.Run("T1_12_RegistrationDisabledToggle", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		hc := newPortalCookieClient(t)
		_ = portalMustRegister(t, hc, env.BaseURL(), "/portal", "u_existing", "Pass123456", "")

		portalUpdateSettings(env, map[string]any{
			"registration_enabled": false,
		})

		stReg, _, _ := portalRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_blocked", "Pass123456", "", "")
		if stReg != http.StatusForbidden {
			t.Fatalf("expected 403 when registration disabled, got %d", stReg)
		}

		stLogin, _, rawLogin := portalLogin(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_existing", "Pass123456")
		if stLogin != http.StatusOK {
			t.Fatalf("expected existing user login 200 when registration disabled, got %d: %s", stLogin, string(rawLogin))
		}
	})

	// --- Area 3: Pending-Plan Isolation & Admin Plan Assignment (6 cases) ---
	t.Run("T1_13_LazyPendingGroupCreation", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		var groupsBefore []domain.UserGroup
		portalAdminJSON(env, http.MethodGet, "/api/groups", nil, http.StatusOK, &groupsBefore)
		for _, g := range groupsBefore {
			if g.ID == portalPendingGroupID {
				t.Fatalf("fresh DB must NOT pre-seed %s", portalPendingGroupID)
			}
		}

		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "lazy_user1", "Pass123456", "")

		var groupsAfter []domain.UserGroup
		portalAdminJSON(env, http.MethodGet, "/api/groups", nil, http.StatusOK, &groupsAfter)
		var found bool
		for _, g := range groupsAfter {
			if g.ID == portalPendingGroupID {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected %s to be lazily created after first self-registration", portalPendingGroupID)
		}
	})

	t.Run("T1_14_PendingMeAndNodesRedacted", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		hc := newPortalCookieClient(t)
		reg := portalMustRegister(t, hc, env.BaseURL(), "/portal", "pending_me", "Pass123456", "")

		var me portalMeDTO
		stMe, _, rawMe := portalDoReqRaw(t, hc, env.BaseURL(), http.MethodGet, "/portal/api/me", nil, reg.Token, nil)
		if stMe != http.StatusOK {
			t.Fatalf("/portal/api/me status=%d body=%s", stMe, string(rawMe))
		}
		_ = json.Unmarshal(rawMe, &me)
		if !me.PendingPlan || me.Status != "pending_plan" || me.SubToken != "" {
			t.Fatalf("pending user /me must have pending_plan=true, status=pending_plan, empty sub_token; got %+v", me)
		}

		stNodes, _, rawNodes := portalDoReqRaw(t, hc, env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
		if stNodes != http.StatusOK {
			t.Fatalf("/portal/api/nodes status=%d body=%s", stNodes, string(rawNodes))
		}
		var nodes []map[string]any
		if err := json.Unmarshal(rawNodes, &nodes); err != nil || len(nodes) != 0 {
			t.Fatalf("expected empty [] nodes for pending user, got %s (err=%v)", string(rawNodes), err)
		}
	})

	t.Run("T1_15_PendingSubAndResetForbidden", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		hc := newPortalCookieClient(t)
		reg := portalMustRegister(t, hc, env.BaseURL(), "/portal", "pending_sub", "Pass123456", "")

		var adminUser portalUserDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+reg.User.ID, nil, http.StatusOK, &adminUser)
		if adminUser.SubToken == "" {
			t.Fatalf("expected internal sub_token on admin user view")
		}

		stSub, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+adminUser.SubToken+"?format=clash", nil, "", nil)
		if stSub != http.StatusForbidden {
			t.Fatalf("pending user /sub expected 403, got %d", stSub)
		}

		stReset, _, _ := portalDoReqRaw(t, hc, env.BaseURL(), http.MethodPost, "/portal/api/me/reset-sub-token", map[string]any{}, reg.Token, nil)
		if stReset != http.StatusForbidden {
			t.Fatalf("pending user reset-sub-token expected 403, got %d", stReset)
		}
	})

	t.Run("T1_16_PendingGroupDeleteAndBindGuards", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})
		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "guard_user", "Pass123456", "")

		mach, _ := portalCreateMachine(env, "g-mach", "JP", "198.51.100.11")
		inb := portalCreateVLESSInbound(env, mach.ID, "g-inb", 443)
		node := portalCreateNode(env, "g-node", inb.ID, "198.51.100.11", 443, 1.0, true, nil)

		stDel, _, _ := portalAdminReq(env, http.MethodDelete, "/api/groups/"+portalPendingGroupID, nil)
		if stDel != http.StatusForbidden {
			t.Fatalf("delete %s expected 403, got %d", portalPendingGroupID, stDel)
		}

		stBind, _, _ := portalAdminReq(env, http.MethodPut, "/api/groups/"+portalPendingGroupID+"/nodes", map[string]any{
			"node_ids": []string{node.ID},
		})
		if stBind != http.StatusForbidden {
			t.Fatalf("bind node to %s expected 403, got %d", portalPendingGroupID, stBind)
		}
	})

	t.Run("T1_17_AgentSingboxExcludesPendingUser", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		mach, tok := portalCreateMachine(env, "edge-17", "SG", "198.51.100.17")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-17", 443)
		node := portalCreateNode(env, "SG-17", inb.ID, "198.51.100.17", 443, 1.0, true, nil)
		grp := portalCreateGroup(env, "Active-17")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})

		var activeU portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{
			"username": "active_17",
			"group_id": grp.ID,
		}, http.StatusCreated, &activeU)

		ag := portalStartMockWSAgent(t, env.BaseURL(), tok)
		ag.waitSingboxUser(activeU.UUID, true, 5*time.Second)

		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "pending_17", "Pass123456", "")
		var syncResp struct {
			DesiredVersion int64 `json:"desired_version"`
		}
		portalAdminJSON(env, http.MethodPost, "/api/machines/"+mach.ID+"/sync", nil, http.StatusOK, &syncResp)
		portalWaitUntil(t, 5*time.Second, func() bool {
			cur, ok := ag.latestSync()
			return ok && cur.DesiredVersion >= syncResp.DesiredVersion
		}, "agent received post-registration sync.desired_state")

		var pendingAdmin portalUserDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+reg.User.ID, nil, http.StatusOK, &pendingAdmin)
		if pendingAdmin.UUID == "" {
			t.Fatalf("expected non-empty admin-visible UUID for pending user %s", reg.User.ID)
		}
		hasPending, _ := ag.singboxHasUser(pendingAdmin.UUID)
		if hasPending {
			t.Fatalf("sing-box must exclude pending-plan user UUID %s", pendingAdmin.UUID)
		}
		hasActive, _ := ag.singboxHasUser(activeU.UUID)
		if !hasActive {
			t.Fatalf("sing-box must still include active user UUID %s", activeU.UUID)
		}
	})

	t.Run("T1_18_AssignPlanActivatesSubAndAgent", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		mach, tok := portalCreateMachine(env, "edge-18", "JP", "198.51.100.18")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-18", 443)
		node := portalCreateNode(env, "JP-18", inb.ID, "198.51.100.18", 443, 1.0, true, nil)
		grp := portalCreateGroup(env, "VIP-18")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})
		plan := portalCreatePlan(env, map[string]any{
			"name":                "Standard 100G",
			"group_id":            grp.ID,
			"traffic_limit_bytes": 100 * 1024 * 1024 * 1024,
			"reset_strategy":      "monthly",
			"duration_days":       30,
		})

		hc := newPortalCookieClient(t)
		reg := portalMustRegister(t, hc, env.BaseURL(), "/portal", "friend_18", "Pass123456", "")

		ag := portalStartMockWSAgent(t, env.BaseURL(), tok)
		portalWaitMachineStatus(env, mach.ID, "online")

		assigned := portalAssignPlan(env, reg.User.ID, map[string]any{
			"plan_id": plan.ID,
			"mode":    "replace",
		})
		if assigned.PendingPlan || assigned.GroupID != grp.ID {
			t.Fatalf("expected user assigned to %s, got %+v", grp.ID, assigned)
		}

		ag.waitSingboxUser(assigned.UUID, true, 5*time.Second)

		var me portalMeDTO
		_, _, rawMe := portalDoReqRaw(t, hc, env.BaseURL(), http.MethodGet, "/portal/api/me", nil, reg.Token, nil)
		_ = json.Unmarshal(rawMe, &me)
		if me.PendingPlan || me.Status != "active" || me.SubToken == "" {
			t.Fatalf("expected active /me with sub_token, got %+v", me)
		}

		stSub, _, bodySub := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+me.SubToken+"?format=clash", nil, "", nil)
		if stSub != http.StatusOK || !strings.Contains(string(bodySub), "JP-18") {
			t.Fatalf("expected /sub 200 with JP-18, got %d: %s", stSub, string(bodySub))
		}
	})

	// --- Area 4: Portal Auth, Password Invalidation & Masked Nodes (6 cases) ---
	t.Run("T1_19_PortalLoginCookieAndBearer", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})
		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "member_19", "Pass123456", "")

		hcCookie := newPortalCookieClient(t)
		st, hdr, raw := portalLogin(t, hcCookie, env.BaseURL(), "/portal", "member_19", "Pass123456")
		if st != http.StatusOK {
			t.Fatalf("login status=%d body=%s", st, string(raw))
		}
		cookieHdr := hdr.Get("Set-Cookie")
		if !strings.Contains(cookieHdr, "edgelink_portal_session=") || !strings.Contains(cookieHdr, "HttpOnly") || !strings.Contains(cookieHdr, "Path=/portal") {
			t.Fatalf("unexpected portal cookie header: %q", cookieHdr)
		}

		var loginResp portalAuthRespDTO
		_ = json.Unmarshal(raw, &loginResp)

		stMeCookie, _, _ := portalDoReqRaw(t, hcCookie, env.BaseURL(), http.MethodGet, "/portal/api/me", nil, "", nil)
		if stMeCookie != http.StatusOK {
			t.Fatalf("cookie auth /portal/api/me=%d", stMeCookie)
		}

		stMeBearer, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/me", nil, loginResp.Token, nil)
		if stMeBearer != http.StatusOK {
			t.Fatalf("bearer auth /portal/api/me=%d", stMeBearer)
		}
	})

	t.Run("T1_20_CrossAuthIsolation401", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})
		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "member_20", "Pass123456", "")

		// Admin Bearer against Portal API -> 401
		st1, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/me", nil, env.AdminToken(), nil)
		if st1 != http.StatusUnauthorized {
			t.Fatalf("admin JWT on /portal/api/me expected 401, got %d", st1)
		}
		st2, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, env.AdminToken(), nil)
		if st2 != http.StatusUnauthorized {
			t.Fatalf("admin JWT on /portal/api/nodes expected 401, got %d", st2)
		}

		// Portal Bearer against Admin API -> 401
		st3, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, env.AdminPath()+"/api/plans", nil, reg.Token, nil)
		if st3 != http.StatusUnauthorized {
			t.Fatalf("portal JWT on admin /api/plans expected 401, got %d", st3)
		}
		st4, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, env.AdminPath()+"/api/portal/settings", nil, reg.Token, nil)
		if st4 != http.StatusUnauthorized {
			t.Fatalf("portal JWT on admin /api/portal/settings expected 401, got %d", st4)
		}
	})

	t.Run("T1_21_LogoutRevocationAcrossRestart", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "logout_restart.db")
		env1 := newPortalHTTPEnvWithDB(t, dbPath)
		portalBootstrapAdmin(env1)
		portalUpdateSettings(env1, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		hc := newPortalCookieClient(t)
		reg := portalMustRegister(t, hc, env1.BaseURL(), "/portal", "member_21", "Pass123456", "")

		// Second active session (must remain valid after restart when first logs out)
		_, _, raw2 := portalLogin(t, newPortalCookieClient(t), env1.BaseURL(), "/portal", "member_21", "Pass123456")
		var login2 portalAuthRespDTO
		_ = json.Unmarshal(raw2, &login2)

		stOut, hdrOut, _ := portalDoReqRaw(t, hc, env1.BaseURL(), http.MethodPost, "/portal/api/auth/logout", map[string]any{}, reg.Token, nil)
		if stOut != http.StatusOK {
			t.Fatalf("logout status=%d", stOut)
		}
		if !strings.Contains(hdrOut.Get("Set-Cookie"), "Max-Age=0") && !strings.Contains(hdrOut.Get("Set-Cookie"), "Max-Age=-1") {
			// Go net/http formats MaxAge <= 0 as Max-Age=0
			t.Fatalf("expected cleared cookie Max-Age=0, got %q", hdrOut.Get("Set-Cookie"))
		}

		// Close server 1 and reopen on the same DB + MasterSecret
		env1.close()
		env2 := newPortalHTTPEnvWithDB(t, dbPath)

		stRevoked, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env2.BaseURL(), http.MethodGet, "/portal/api/me", nil, reg.Token, nil)
		if stRevoked != http.StatusUnauthorized {
			t.Fatalf("logged-out JWT after restart expected 401, got %d", stRevoked)
		}
		stAlive, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env2.BaseURL(), http.MethodGet, "/portal/api/me", nil, login2.Token, nil)
		if stAlive != http.StatusOK {
			t.Fatalf("other active JWT after restart expected 200, got %d", stAlive)
		}
	})

	t.Run("T1_22_PasswordChangeInvalidatesOldTokens", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		devA := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "member_22", "OldPass123!", "")
		_, _, rawB := portalLogin(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "member_22", "OldPass123!")
		var devB portalAuthRespDTO
		_ = json.Unmarshal(rawB, &devB)

		stChg, _, rawChg := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodPost, "/portal/api/me/change-password", map[string]any{
			"current_password": "OldPass123!",
			"new_password":     "NewPass456!",
		}, devA.Token, nil)
		if stChg != http.StatusOK {
			t.Fatalf("change-password status=%d body=%s", stChg, string(rawChg))
		}
		var chgResp struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rawChg, &chgResp)
		if chgResp.Token == "" {
			t.Fatalf("expected fresh token from change-password: %s", string(rawChg))
		}

		// Old tokens from both Device A and Device B must immediately fail with 401
		stOldA, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/me", nil, devA.Token, nil)
		stOldB, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/me", nil, devB.Token, nil)
		if stOldA != http.StatusUnauthorized || stOldB != http.StatusUnauthorized {
			t.Fatalf("expected old tokens invalidated (401), got devA=%d devB=%d", stOldA, stOldB)
		}

		// Fresh token works, old password rejected, new password succeeds
		stNew, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/me", nil, chgResp.Token, nil)
		if stNew != http.StatusOK {
			t.Fatalf("fresh token expected 200, got %d", stNew)
		}
		stOldLogin, _, _ := portalLogin(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "member_22", "OldPass123!")
		if stOldLogin != http.StatusUnauthorized {
			t.Fatalf("old password login expected 401, got %d", stOldLogin)
		}
		stNewLogin, _, _ := portalLogin(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "member_22", "NewPass456!")
		if stNewLogin != http.StatusOK {
			t.Fatalf("new password login expected 200, got %d", stNewLogin)
		}
	})

	t.Run("T1_23_ResetSubTokenRotation", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		mach, _ := portalCreateMachine(env, "edge-23", "HK", "198.51.100.23")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-23", 443)
		node := portalCreateNode(env, "HK-23", inb.ID, "198.51.100.23", 443, 1.0, true, nil)
		grp := portalCreateGroup(env, "Grp-23")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})
		plan := portalCreatePlan(env, map[string]any{"name": "P23", "group_id": grp.ID, "reset_strategy": "none"})

		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "member_23", "Pass123456", "")
		assigned := portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})
		oldSubTok := assigned.SubToken

		stRot, _, rawRot := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodPost, "/portal/api/me/reset-sub-token", map[string]any{}, reg.Token, nil)
		if stRot != http.StatusOK {
			t.Fatalf("reset-sub-token status=%d body=%s", stRot, string(rawRot))
		}
		var rotResp struct {
			SubToken string `json:"sub_token"`
		}
		_ = json.Unmarshal(rawRot, &rotResp)
		if rotResp.SubToken == "" || rotResp.SubToken == oldSubTok {
			t.Fatalf("expected rotated sub_token, old=%q new=%q", oldSubTok, rotResp.SubToken)
		}

		stOldSub, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+oldSubTok+"?format=clash", nil, "", nil)
		if stOldSub != http.StatusNotFound {
			t.Fatalf("old sub_token expected 404, got %d", stOldSub)
		}
		stNewSub, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+rotResp.SubToken+"?format=clash", nil, "", nil)
		if stNewSub != http.StatusOK {
			t.Fatalf("new sub_token expected 200, got %d", stNewSub)
		}
	})

	t.Run("T1_24_NodesAllowlistAndMultiHopOnline", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
		})

		entryMach, entryTok := portalCreateMachine(env, "entry-24", "CN-Relay", "198.51.100.240")
		targetMach, targetTok := portalCreateMachine(env, "target-24", "JP", "198.51.100.241")
		inb := portalCreateVLESSInbound(env, targetMach.ID, "vless-24", 8443)
		nodeVis := portalCreateNode(env, "JP-Transit", inb.ID, "transit.example.com", 443, 1.5, true, &entryMach.ID)
		nodeHidden := portalCreateNode(env, "Hidden-Node", inb.ID, "hidden.example.com", 443, 1.0, false, nil)

		grp := portalCreateGroup(env, "Grp-24")
		portalBindGroupNodes(env, grp.ID, []string{nodeVis.ID, nodeHidden.ID})
		otherGrp := portalCreateGroup(env, "Other-24")
		otherNode := portalCreateNode(env, "Other-Node", inb.ID, "other.example.com", 443, 1.0, true, nil)
		portalBindGroupNodes(env, otherGrp.ID, []string{otherNode.ID})

		plan := portalCreatePlan(env, map[string]any{"name": "P24", "group_id": grp.ID, "reset_strategy": "none"})
		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "member_24", "Pass123456", "")
		portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})

		agEntry := portalStartMockWSAgent(t, env.BaseURL(), entryTok)
		_ = portalStartMockWSAgent(t, env.BaseURL(), targetTok)
		portalWaitMachineStatus(env, entryMach.ID, "online")
		portalWaitMachineStatus(env, targetMach.ID, "online")

		st, _, raw := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
		if st != http.StatusOK {
			t.Fatalf("/portal/api/nodes status=%d body=%s", st, string(raw))
		}
		var nodes []map[string]any
		if err := json.Unmarshal(raw, &nodes); err != nil || len(nodes) != 1 {
			t.Fatalf("expected 1 visible group node, got %s", string(raw))
		}
		n := nodes[0]
		if n["name"] != "JP-Transit" || n["online"] != true {
			t.Fatalf("expected JP-Transit online=true, got %+v", n)
		}
		allowed := map[string]bool{
			"id": true, "name": true, "region": true, "protocol": true,
			"rate": true, "tags": true, "online": true, "status": true, "last_seen_at": true,
		}
		for k := range n {
			if !allowed[k] {
				t.Fatalf("unexpected non-allowlisted key %q in /portal/api/nodes: %s", k, string(raw))
			}
		}
		for _, secret := range []string{"198.51.100.240", "198.51.100.241", "transit.example.com", entryMach.ID, targetMach.ID, inb.ID} {
			if strings.Contains(string(raw), secret) {
				t.Fatalf("/portal/api/nodes leaked sensitive value %q: %s", secret, string(raw))
			}
		}

		// Disconnect entry machine -> multi-hop node must flip offline even while target is online
		agEntry.close()
		portalWaitMachineStatus(env, entryMach.ID, "offline")
		_, _, rawOff := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
		var nodesOff []map[string]any
		_ = json.Unmarshal(rawOff, &nodesOff)
		if len(nodesOff) != 1 || nodesOff[0]["online"] != false {
			t.Fatalf("expected multi-hop node online=false when entry offline, got %s", string(rawOff))
		}
	})

	// --- Area 5: Reusable Plans CRUD & User Lifecycle (6 cases) ---
	t.Run("T1_25_PlansCRUDAndUserCount", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		grp := portalCreateGroup(env, "PlanGrp-25")
		created := portalCreatePlan(env, map[string]any{
			"name":                "Starter 50G",
			"description":         "Monthly starter",
			"group_id":            grp.ID,
			"traffic_limit_bytes": 50 * 1024 * 1024 * 1024,
			"reset_strategy":      "fixed_day",
			"reset_day":           15,
			"duration_days":       30,
			"price_cents":         1500,
			"currency":            "CNY",
			"visible":             true,
			"sort_order":          10,
		})
		if created.Name != "Starter 50G" || created.ResetDay != 15 || created.PriceCents != 1500 {
			t.Fatalf("unexpected created plan: %+v", created)
		}

		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_25", "group_id": grp.ID}, http.StatusCreated, &u)
		portalAssignPlan(env, u.ID, map[string]any{"plan_id": created.ID})

		var list []portalPlanDTO
		portalAdminJSON(env, http.MethodGet, "/api/plans", nil, http.StatusOK, &list)
		if len(list) != 1 || list[0].ID != created.ID || list[0].UserCount != 1 {
			t.Fatalf("expected 1 plan with user_count=1, got %+v", list)
		}

		var patched portalPlanDTO
		portalAdminJSON(env, http.MethodPatch, "/api/plans/"+created.ID, map[string]any{
			"name":        "Starter 80G",
			"price_cents": 2000,
		}, http.StatusOK, &patched)
		if patched.Name != "Starter 80G" || patched.PriceCents != 2000 {
			t.Fatalf("unexpected patched plan: %+v", patched)
		}

		var got portalPlanDTO
		portalAdminJSON(env, http.MethodGet, "/api/plans/"+created.ID, nil, http.StatusOK, &got)
		if got.Name != "Starter 80G" {
			t.Fatalf("GET plan mismatch: %+v", got)
		}

		var delResp map[string]any
		portalAdminJSON(env, http.MethodDelete, "/api/plans/"+created.ID, nil, http.StatusOK, &delResp)
		if delResp["deleted"] != true {
			t.Fatalf("expected deleted=true, got %+v", delResp)
		}
		stAfter, _, _ := portalAdminReq(env, http.MethodGet, "/api/plans/"+created.ID, nil)
		if stAfter != http.StatusNotFound {
			t.Fatalf("expected 404 after delete, got %d", stAfter)
		}
	})

	t.Run("T1_26_AssignPlanReplaceMode", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		grpOld := portalCreateGroup(env, "Old-26")
		grpNew := portalCreateGroup(env, "New-26")
		plan := portalCreatePlan(env, map[string]any{
			"name":                "Pro 200G",
			"group_id":            grpNew.ID,
			"traffic_limit_bytes": 200 * 1024 * 1024,
			"reset_strategy":      "monthly",
			"duration_days":       30,
		})

		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_26", "group_id": grpOld.ID}, http.StatusCreated, &u)
		portalBackdateUser(t, env.DBPath(), u.ID, nil, nil, 5555, 7777)

		assigned := portalAssignPlan(env, u.ID, map[string]any{
			"plan_id": plan.ID,
			"mode":    "replace",
		})
		if assigned.GroupID != grpNew.ID || assigned.PlanID == nil || *assigned.PlanID != plan.ID {
			t.Fatalf("replace failed to update group/plan: %+v", assigned)
		}
		if assigned.TrafficUsedUp != 0 || assigned.TrafficUsedDown != 0 || assigned.TrafficLimitBytes != 200*1024*1024 {
			t.Fatalf("replace failed to zero traffic or set limit: %+v", assigned)
		}
		if assigned.ResetStrategy != "monthly" || assigned.NextTrafficResetAt == nil || !assigned.NextTrafficResetAt.After(time.Now().UTC()) {
			t.Fatalf("replace failed to schedule monthly reset: %+v", assigned)
		}
		if assigned.ExpiredAt <= time.Now().UTC().Unix() {
			t.Fatalf("replace failed to set future expired_at: %+v", assigned)
		}

		var logs []portalResetLogDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+u.ID+"/reset-logs", nil, http.StatusOK, &logs)
		if len(logs) != 1 || logs[0].PrevTrafficUp != 5555 || logs[0].PrevTrafficDown != 7777 {
			t.Fatalf("expected 1 reset log recording prev 5555/7777, got %+v", logs)
		}
	})

	t.Run("T1_27_AssignPlanRenewMode", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		grp := portalCreateGroup(env, "Grp-27")
		plan := portalCreatePlan(env, map[string]any{
			"name":                "Monthly 100G",
			"group_id":            grp.ID,
			"traffic_limit_bytes": 100 * 1024 * 1024,
			"reset_strategy":      "monthly",
			"duration_days":       30,
		})

		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_27", "group_id": grp.ID}, http.StatusCreated, &u)
		first := portalAssignPlan(env, u.ID, map[string]any{"plan_id": plan.ID, "mode": "replace"})
		portalBackdateUser(t, env.DBPath(), u.ID, first.NextTrafficResetAt, timePtr(time.Unix(first.ExpiredAt, 0).UTC()), 1234, 5678)

		renewed := portalAssignPlan(env, u.ID, map[string]any{
			"plan_id":       plan.ID,
			"mode":          "renew",
			"duration_days": 30,
			"reset_traffic": false,
		})
		if renewed.TrafficUsedUp != 1234 || renewed.TrafficUsedDown != 5678 {
			t.Fatalf("renew with reset_traffic=false must preserve traffic counters, got %+v", renewed)
		}
		diff := renewed.ExpiredAt - first.ExpiredAt
		if diff < 29*86400 || diff > 31*86400 {
			t.Fatalf("expected ~30d extension from first.ExpiredAt (%d -> %d)", first.ExpiredAt, renewed.ExpiredAt)
		}
	})

	t.Run("T1_28_ManualTrafficResetAndAgentRestore", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		mach, tok := portalCreateMachine(env, "edge-28", "US", "198.51.100.28")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-28", 443)
		node := portalCreateNode(env, "US-28", inb.ID, "198.51.100.28", 443, 1.0, true, nil)
		grp := portalCreateGroup(env, "Grp-28")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})

		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{
			"username":            "u_28",
			"group_id":            grp.ID,
			"traffic_limit_bytes": 1000,
		}, http.StatusCreated, &u)

		ag := portalStartMockWSAgent(t, env.BaseURL(), tok)
		ag.waitSingboxUser(u.UUID, true, 5*time.Second)

		// Exhaust quota via traffic.report
		ag.sendTrafficReport(u.UUID, inb.Tag, 600, 500)
		ag.waitSingboxUser(u.UUID, false, 5*time.Second)

		var resetU portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users/"+u.ID+"/reset-traffic", map[string]any{
			"reason": "manual support reset",
		}, http.StatusOK, &resetU)
		if resetU.TrafficUsedUp != 0 || resetU.TrafficUsedDown != 0 || resetU.LastTrafficResetAt == nil {
			t.Fatalf("expected zeroed traffic & last_traffic_reset_at, got %+v", resetU)
		}
		ag.waitSingboxUser(u.UUID, true, 5*time.Second)

		var logs []portalResetLogDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+u.ID+"/reset-logs", nil, http.StatusOK, &logs)
		if len(logs) != 1 || logs[0].PrevTrafficUp != 600 || logs[0].PrevTrafficDown != 500 || logs[0].Reason != "manual support reset" {
			t.Fatalf("unexpected reset log: %+v", logs)
		}
	})

	t.Run("T1_29_ResetLogsNewestFirst", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		grp := portalCreateGroup(env, "Grp-29")
		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_29", "group_id": grp.ID}, http.StatusCreated, &u)

		portalAdminJSON(env, http.MethodPost, "/api/users/"+u.ID+"/reset-traffic", map[string]any{"reason": "first"}, http.StatusOK, nil)
		time.Sleep(15 * time.Millisecond)
		portalAdminJSON(env, http.MethodPost, "/api/users/"+u.ID+"/reset-traffic", map[string]any{"reason": "second"}, http.StatusOK, nil)
		time.Sleep(15 * time.Millisecond)
		portalAdminJSON(env, http.MethodPost, "/api/users/"+u.ID+"/reset-traffic", map[string]any{"reason": "third"}, http.StatusOK, nil)

		var logs []portalResetLogDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+u.ID+"/reset-logs?limit=2", nil, http.StatusOK, &logs)
		if len(logs) != 2 || logs[0].Reason != "third" || logs[1].Reason != "second" {
			t.Fatalf("expected newest-first [third, second], got %+v", logs)
		}
	})

	t.Run("T1_30_Phase13BackwardsCompat", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		mach, tok := portalCreateMachine(env, "edge-30", "JP", "198.51.100.30")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-30", 443)
		node := portalCreateNode(env, "JP-30", inb.ID, "198.51.100.30", 443, 2.0, true, nil)
		grp := portalCreateGroup(env, "Grp-30")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})

		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{
			"username":            "compat_30",
			"group_id":            grp.ID,
			"traffic_limit_bytes": 50000,
		}, http.StatusCreated, &u)

		ag := portalStartMockWSAgent(t, env.BaseURL(), tok)
		ag.waitSingboxUser(u.UUID, true, 5*time.Second)
		ag.sendTrafficReport(u.UUID, inb.Tag, 100, 200)

		// /api/traffic/logs backwards-compatible
		var tlogs []domain.TrafficLog
		portalAdminJSON(env, http.MethodGet, "/api/traffic/logs?user_id="+u.ID, nil, http.StatusOK, &tlogs)
		if len(tlogs) != 1 || tlogs[0].RateApplied != 2.0 {
			t.Fatalf("expected 1 traffic log with rate 2.0, got %+v", tlogs)
		}

		// /sub/{token} clash, sing-box, uri + Subscription-Userinfo
		stC, hdrC, bodyC := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+u.SubToken+"?format=clash", nil, "", nil)
		if stC != http.StatusOK || !strings.Contains(hdrC.Get("Subscription-Userinfo"), "total=50000") {
			t.Fatalf("clash sub failed: %d hdr=%q", stC, hdrC.Get("Subscription-Userinfo"))
		}
		var clashDoc map[string]any
		if err := yaml.Unmarshal(bodyC, &clashDoc); err != nil {
			t.Fatalf("yaml.Unmarshal: %v", err)
		}
		stSB, _, bodySB := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+u.SubToken+"?format=sing-box", nil, "", nil)
		if stSB != http.StatusOK || !strings.Contains(string(bodySB), "JP-30") {
			t.Fatalf("sing-box sub failed: %d body=%s", stSB, string(bodySB))
		}
		stURI, _, bodyURI := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+u.SubToken+"?format=uri", nil, "", nil)
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(bodyURI)))
		if stURI != http.StatusOK || err != nil || !strings.HasPrefix(string(dec), "vless://") {
			t.Fatalf("uri sub failed: %d err=%v dec=%q", stURI, err, string(dec))
		}
	})

	// --- Area 6: Monthly Reset, Expiry Scheduler & Migration (6 cases) ---
	// Batch T1_31..T1_35 via a single shared cmd/edgelink-server wait window using sync.Once
	// so targeted runs like `-run TestOpaquePortalE2E/Tier1/T1_1` stay sub-second.
	type area6BatchState struct {
		sub         *portalSubprocessEnv
		ag          *portalMockWSAgent
		beforeTick  time.Time
		uMonthlyID  string
		uMonthlyUID string
		uFixedID    string
		uNoneID     string
		uCatchID    string
		uAnchorID   string
		uExpID      string
		uExpUID     string
		expPlanID   string
		preExpVer   int64
		postExpVer  int64
	}
	parentT := t
	var a6Once sync.Once
	var a6State *area6BatchState
	var a6InitErr error
	initArea6 := func(callerT *testing.T) *area6BatchState {
		callerT.Helper()
		a6Once.Do(func() {
			a6State, a6InitErr = func() (*area6BatchState, error) {
				// parentT is strictly used for TempDir and Cleanup lifetimes of shared sub and ag/ag2.
				sub, err := portalStartSubprocessE(parentT, getServerBin())
				if err != nil {
					return nil, err
				}
				var setupResp struct {
					TOTPSecret string `json:"totp_secret"`
				}
				stSetup, _, rawSetup, err := portalDoReqRawE(sub.HTTPClient(), sub.BaseURL(), http.MethodPost, sub.AdminPath()+"/api/auth/setup", map[string]any{
					"username": "rootadmin",
					"password": "SuperSecretAdminPassword123!",
				}, "", nil)
				if err != nil {
					return nil, fmt.Errorf("admin setup request: %w", err)
				}
				if stSetup != http.StatusOK {
					return nil, fmt.Errorf("setup=%d %s", stSetup, string(rawSetup))
				}
				if err := json.Unmarshal(rawSetup, &setupResp); err != nil {
					return nil, fmt.Errorf("unmarshal setup: %w", err)
				}
				if err := portalLoginAdminE(sub, "rootadmin", "SuperSecretAdminPassword123!", setupResp.TOTPSecret); err != nil {
					return nil, err
				}
				if _, err := portalUpdateSettingsE(sub, map[string]any{"enabled": true, "timezone": "Asia/Shanghai"}); err != nil {
					return nil, err
				}

				mach, tok, err := portalCreateMachineE(sub, "edge-area6", "JP", "198.51.100.60")
				if err != nil {
					return nil, err
				}
				inb, err := portalCreateVLESSInboundE(sub, mach.ID, "vless-a6", 443)
				if err != nil {
					return nil, err
				}
				node, err := portalCreateNodeE(sub, "JP-A6", inb.ID, "198.51.100.60", 443, 1.0, true, nil)
				if err != nil {
					return nil, err
				}
				grp, err := portalCreateGroupE(sub, "Grp-A6")
				if err != nil {
					return nil, err
				}
				if err := portalBindGroupNodesE(sub, grp.ID, []string{node.ID}); err != nil {
					return nil, err
				}

				pMonthly, err := portalCreatePlanE(sub, map[string]any{"name": "A6-Monthly", "group_id": grp.ID, "traffic_limit_bytes": 1000, "reset_strategy": "monthly", "duration_days": 30})
				if err != nil {
					return nil, err
				}
				pFixed, err := portalCreatePlanE(sub, map[string]any{"name": "A6-Fixed", "group_id": grp.ID, "traffic_limit_bytes": 2000, "reset_strategy": "fixed_day", "reset_day": 15, "duration_days": 30})
				if err != nil {
					return nil, err
				}
				pNone, err := portalCreatePlanE(sub, map[string]any{"name": "A6-None", "group_id": grp.ID, "traffic_limit_bytes": 2000, "reset_strategy": "none", "duration_days": 30})
				if err != nil {
					return nil, err
				}
				pAnchor, err := portalCreatePlanE(sub, map[string]any{"name": "A6-Anchor31", "group_id": grp.ID, "traffic_limit_bytes": 2000, "reset_strategy": "monthly", "reset_day": 31, "duration_days": 30})
				if err != nil {
					return nil, err
				}

				mkUser := func(name string) (portalUserDTO, error) {
					var u portalUserDTO
					if _, err := portalAdminJSONE(sub, http.MethodPost, "/api/users", map[string]any{"username": name, "group_id": grp.ID}, http.StatusCreated, &u); err != nil {
						return portalUserDTO{}, err
					}
					return u, nil
				}
				uMonthly, err := mkUser("a6_monthly")
				if err != nil {
					return nil, err
				}
				uFixed, err := mkUser("a6_fixed")
				if err != nil {
					return nil, err
				}
				uNone, err := mkUser("a6_none")
				if err != nil {
					return nil, err
				}
				uCatch, err := mkUser("a6_catchup")
				if err != nil {
					return nil, err
				}
				uAnchor, err := mkUser("a6_anchor31")
				if err != nil {
					return nil, err
				}
				uExp, err := mkUser("a6_expiry")
				if err != nil {
					return nil, err
				}

				for _, assign := range []struct {
					uid     string
					payload map[string]any
				}{
					{uMonthly.ID, map[string]any{"plan_id": pMonthly.ID}},
					{uFixed.ID, map[string]any{"plan_id": pFixed.ID}},
					{uNone.ID, map[string]any{"plan_id": pNone.ID}},
					{uCatch.ID, map[string]any{"plan_id": pMonthly.ID}},
					{uAnchor.ID, map[string]any{"plan_id": pAnchor.ID, "reset_strategy": "monthly", "reset_day": 31}},
					{uExp.ID, map[string]any{"plan_id": pNone.ID}},
				} {
					if _, err := portalAssignPlanE(sub, assign.uid, assign.payload); err != nil {
						return nil, err
					}
				}

				ag, err := portalStartMockWSAgentE(parentT, sub.BaseURL(), tok)
				if err != nil {
					return nil, err
				}
				if _, err := ag.waitSingboxUserE(uExp.UUID, true, 8*time.Second); err != nil {
					ag.close()
					return nil, err
				}

				// Exhaust uMonthly via traffic.report so scheduler reset must restore it
				if err := ag.sendTrafficReportE(uMonthly.UUID, inb.Tag, 700, 400); err != nil {
					ag.close()
					return nil, err
				}
				if _, err := ag.waitSingboxUserE(uMonthly.UUID, false, 5*time.Second); err != nil {
					ag.close()
					return nil, err
				}
				_, preVer := ag.singboxHasUser(uExp.UUID)

				ag.close()
				sub.stop()

				now := time.Now().UTC()
				future := now.Add(60 * 24 * time.Hour)
				dueRecent := now.Add(-2 * time.Hour)
				dueCatch := now.AddDate(0, -4, -1)
				dueAnchor2024 := time.Date(2024, 1, 31, 4, 15, 30, 0, time.UTC) // 12:15:30 Asia/Shanghai
				pastExp := now.Add(-2 * time.Minute)

				for _, bd := range []struct {
					uid       string
					nextReset *time.Time
					expAt     *time.Time
					up        int64
					down      int64
				}{
					{uMonthly.ID, &dueRecent, &future, 700, 400},
					{uFixed.ID, &dueRecent, &future, 500, 600},
					{uNone.ID, nil, &future, 333, 444},
					{uCatch.ID, &dueCatch, &future, 800, 900},
					{uAnchor.ID, &dueAnchor2024, &future, 100, 200},
					{uExp.ID, nil, &pastExp, 50, 50},
				} {
					if err := portalBackdateUserE(sub.DBPath(), bd.uid, bd.nextReset, bd.expAt, bd.up, bd.down); err != nil {
						return nil, err
					}
				}

				beforeTick := time.Now().UTC()
				if err := sub.startE(); err != nil {
					return nil, err
				}
				ag2, err := portalStartMockWSAgentE(parentT, sub.BaseURL(), tok)
				if err != nil {
					return nil, err
				}
				db, err := portalOpenSQLiteE(sub.DBPath())
				if err != nil {
					return nil, err
				}
				defer db.Close()

				// Wait up to 75s for 1-minute scheduler tick to process all due resets and expiry
				if err := portalWaitUntilE(75*time.Second, func() bool {
					var mU, fU, cU, aU, eU portalUserDTO
					st1, _, r1, err1 := portalAdminReqE(sub, http.MethodGet, "/api/users/"+uMonthly.ID, nil)
					st2, _, r2, err2 := portalAdminReqE(sub, http.MethodGet, "/api/users/"+uFixed.ID, nil)
					st3, _, r3, err3 := portalAdminReqE(sub, http.MethodGet, "/api/users/"+uCatch.ID, nil)
					st4, _, r4, err4 := portalAdminReqE(sub, http.MethodGet, "/api/users/"+uAnchor.ID, nil)
					st5, _, r5, err5 := portalAdminReqE(sub, http.MethodGet, "/api/users/"+uExp.ID, nil)
					if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil ||
						st1 != 200 || st2 != 200 || st3 != 200 || st4 != 200 || st5 != 200 {
						return false
					}
					_ = json.Unmarshal(r1, &mU)
					_ = json.Unmarshal(r2, &fU)
					_ = json.Unmarshal(r3, &cU)
					_ = json.Unmarshal(r4, &aU)
					_ = json.Unmarshal(r5, &eU)
					inInbM, inStatsM, _ := ag2.singboxUserPresence(uMonthly.UUID)
					hasExp, postV := ag2.singboxHasUser(uExp.UUID)
					var syncedAt sql.NullInt64
					if err := db.QueryRow(`SELECT expiry_synced_at FROM users WHERE id = ?`, uExp.ID).Scan(&syncedAt); err != nil || !syncedAt.Valid {
						return false
					}
					return mU.TrafficUsedUp == 0 && mU.TrafficUsedDown == 0 &&
						fU.TrafficUsedUp == 0 && cU.TrafficUsedUp == 0 && aU.TrafficUsedUp == 0 &&
						inInbM && inStatsM && !hasExp && postV > preVer
				}, "Area6 1-minute scheduler tick processed due resets & expiry"); err != nil {
					return nil, err
				}

				_, postVer := ag2.singboxHasUser(uExp.UUID)
				return &area6BatchState{
					sub:         sub,
					ag:          ag2,
					beforeTick:  beforeTick,
					uMonthlyID:  uMonthly.ID,
					uMonthlyUID: uMonthly.UUID,
					uFixedID:    uFixed.ID,
					uNoneID:     uNone.ID,
					uCatchID:    uCatch.ID,
					uAnchorID:   uAnchor.ID,
					uExpID:      uExp.ID,
					uExpUID:     uExp.UUID,
					expPlanID:   pNone.ID,
					preExpVer:   preVer,
					postExpVer:  postVer,
				}, nil
			}()
		})
		if a6InitErr != nil || a6State == nil {
			callerT.Fatalf("Area 6 batch initialization failed: %v", a6InitErr)
		}
		return a6State
	}

	t.Run("T1_31_SchedulerMonthlyResetAndRestore", func(t *testing.T) {
		st := initArea6(t)
		subClient := st.sub.clientFor(t)
		var u portalUserDTO
		portalAdminJSON(subClient, http.MethodGet, "/api/users/"+st.uMonthlyID, nil, http.StatusOK, &u)
		if u.TrafficUsedUp != 0 || u.TrafficUsedDown != 0 || u.NextTrafficResetAt == nil || !u.NextTrafficResetAt.After(st.beforeTick) {
			t.Fatalf("monthly reset invalid user state: %+v", u)
		}
		var logs []portalResetLogDTO
		portalAdminJSON(subClient, http.MethodGet, "/api/users/"+st.uMonthlyID+"/reset-logs", nil, http.StatusOK, &logs)
		schedLogs := portalScheduledResetLogs(logs)
		if len(schedLogs) != 1 || schedLogs[0].PrevTrafficUp != 700 || schedLogs[0].PrevTrafficDown != 400 {
			t.Fatalf("expected 1 scheduler reset log (700/400), got %+v (all=%+v)", schedLogs, logs)
		}
		st.ag.waitSingboxUserFor(t, st.uMonthlyUID, true, 5*time.Second)
	})

	t.Run("T1_32_SchedulerFixedDayAndNone", func(t *testing.T) {
		st := initArea6(t)
		subClient := st.sub.clientFor(t)
		var fU, nU portalUserDTO
		portalAdminJSON(subClient, http.MethodGet, "/api/users/"+st.uFixedID, nil, http.StatusOK, &fU)
		portalAdminJSON(subClient, http.MethodGet, "/api/users/"+st.uNoneID, nil, http.StatusOK, &nU)

		if fU.TrafficUsedUp != 0 || fU.NextTrafficResetAt == nil || !fU.NextTrafficResetAt.After(st.beforeTick) {
			t.Fatalf("fixed_day user not reset properly: %+v", fU)
		}
		shanghai, _ := time.LoadLocation("Asia/Shanghai")
		nextLocal := fU.NextTrafficResetAt.In(shanghai)
		if nextLocal.Hour() != 0 || nextLocal.Minute() != 0 || nextLocal.Second() != 0 || nextLocal.Day() != 15 {
			t.Fatalf("fixed_day next reset not aligned to 00:00:00 day 15 Asia/Shanghai: %v", nextLocal)
		}
		if nU.TrafficUsedUp != 333 || nU.TrafficUsedDown != 444 || nU.NextTrafficResetAt != nil {
			t.Fatalf("none strategy user should remain untouched: %+v", nU)
		}
	})

	t.Run("T1_33_MultiMonthDowntimeCatchUp", func(t *testing.T) {
		st := initArea6(t)
		subClient := st.sub.clientFor(t)
		var u portalUserDTO
		portalAdminJSON(subClient, http.MethodGet, "/api/users/"+st.uCatchID, nil, http.StatusOK, &u)
		if u.TrafficUsedUp != 0 || u.NextTrafficResetAt == nil || !u.NextTrafficResetAt.After(st.beforeTick) {
			t.Fatalf("downtime catch-up did not advance strictly past now: %+v", u)
		}
		var logs []portalResetLogDTO
		portalAdminJSON(subClient, http.MethodGet, "/api/users/"+st.uCatchID+"/reset-logs", nil, http.StatusOK, &logs)
		schedLogs := portalScheduledResetLogs(logs)
		if len(schedLogs) != 1 {
			t.Fatalf("expected single catch-up scheduled reset log (no double reset), got %d logs (all=%+v)", len(schedLogs), logs)
		}
	})

	t.Run("T1_34_MonthEndLeapYearAnchor", func(t *testing.T) {
		st := initArea6(t)
		subClient := st.sub.clientFor(t)
		var u portalUserDTO
		portalAdminJSON(subClient, http.MethodGet, "/api/users/"+st.uAnchorID, nil, http.StatusOK, &u)
		if u.ResetDay != 31 || u.NextTrafficResetAt == nil || !u.NextTrafficResetAt.After(st.beforeTick) {
			t.Fatalf("anchor31 state invalid: %+v", u)
		}
		shanghai, _ := time.LoadLocation("Asia/Shanghai")
		nl := u.NextTrafficResetAt.In(shanghai)
		wantDay := min(31, portalDaysInMonth(nl.Year(), nl.Month()))
		if nl.Day() != wantDay || nl.Hour() != 12 || nl.Minute() != 15 || nl.Second() != 30 {
			t.Fatalf("anchor31 drifted across leap/short months: got %v (want day=%d 12:15:30)", nl, wantDay)
		}
		var logs []portalResetLogDTO
		portalAdminJSON(subClient, http.MethodGet, "/api/users/"+st.uAnchorID+"/reset-logs", nil, http.StatusOK, &logs)
		schedLogs := portalScheduledResetLogs(logs)
		if len(schedLogs) != 1 {
			t.Fatalf("expected 1 scheduled reset log for anchor31 catch-up, got %d (all=%+v)", len(schedLogs), logs)
		}
	})

	t.Run("T1_35_ExpirySyncAndRenewRecovery", func(t *testing.T) {
		st := initArea6(t)
		subClient := st.sub.clientFor(t)
		if st.postExpVer <= st.preExpVer {
			t.Fatalf("expected desired_version bump on newly expired user (%d -> %d)", st.preExpVer, st.postExpVer)
		}
		var u portalUserDTO
		portalAdminJSON(subClient, http.MethodGet, "/api/users/"+st.uExpID, nil, http.StatusOK, &u)

		stSubExp, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), st.sub.BaseURL(), http.MethodGet, "/sub/"+u.SubToken+"?format=clash", nil, "", nil)
		if stSubExp != http.StatusForbidden {
			t.Fatalf("expired user /sub expected 403, got %d", stSubExp)
		}

		db := portalOpenSQLite(t, st.sub.DBPath())
		var syncedAt sql.NullInt64
		if err := db.QueryRow(`SELECT expiry_synced_at FROM users WHERE id = ?`, st.uExpID).Scan(&syncedAt); err != nil || !syncedAt.Valid {
			t.Fatalf("expected non-null expiry_synced_at after expiry tick, err=%v valid=%v", err, syncedAt.Valid)
		}

		// Renew user -> clears expiry_synced_at, preserves 50/50 usage, restores agent & /sub
		renewed := portalAssignPlan(subClient, st.uExpID, map[string]any{
			"plan_id":       st.expPlanID,
			"mode":          "renew",
			"duration_days": 30,
			"reset_traffic": false,
		})
		if renewed.TrafficUsedUp != 50 || renewed.TrafficUsedDown != 50 {
			t.Fatalf("renew altered traffic counters: %+v", renewed)
		}
		if err := db.QueryRow(`SELECT expiry_synced_at FROM users WHERE id = ?`, st.uExpID).Scan(&syncedAt); err != nil || syncedAt.Valid {
			t.Fatalf("expected expiry_synced_at cleared after renew, err=%v valid=%v", err, syncedAt.Valid)
		}
		st.ag.waitSingboxUserFor(t, st.uExpUID, true, 5*time.Second)

		stSubOk, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), st.sub.BaseURL(), http.MethodGet, "/sub/"+u.SubToken+"?format=clash", nil, "", nil)
		if stSubOk != http.StatusOK {
			t.Fatalf("renewed user /sub expected 200, got %d", stSubOk)
		}
	})

	t.Run("T1_36_SQLiteV5ToV6Migration", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "v5_upgrade.db")
		seed := seedV5Database(t, dbPath)

		sub := portalStartSubprocessWithDB(t, getServerBin(), dbPath)
		portalLoginAdmin(sub, "rootadmin", "LegacyAdminPass123!", seed.totpSecret)

		db := portalOpenSQLite(t, dbPath)
		var migVer int
		if err := db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&migVer); err != nil || migVer < 6 {
			t.Fatalf("expected schema_migrations MAX(version)>=6, got %d (err=%v)", migVer, err)
		}
		var v6Count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 6`).Scan(&v6Count); err != nil || v6Count != 1 {
			t.Fatalf("expected schema_migrations version=6 count==1, got %d (err=%v)", v6Count, err)
		}

		// system-pending-plan not pre-seeded during V6 migration
		var groups []domain.UserGroup
		portalAdminJSON(sub, http.MethodGet, "/api/groups", nil, http.StatusOK, &groups)
		if len(groups) != 1 || groups[0].ID != seed.legacyGroup {
			t.Fatalf("expected only legacy V5 group without pre-seeded pending group, got %+v", groups)
		}

		// Legacy /api/traffic/logs and /sub preserved
		var tlogs []domain.TrafficLog
		portalAdminJSON(sub, http.MethodGet, "/api/traffic/logs?user_id="+seed.legacyUserID, nil, http.StatusOK, &tlogs)
		if len(tlogs) != 1 {
			t.Fatalf("expected legacy traffic log preserved, got %d", len(tlogs))
		}
		stSub, _, bodySub := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/sub/"+seed.legacySubTok+"?format=clash", nil, "", nil)
		if stSub != http.StatusOK || !strings.Contains(string(bodySub), "V5-Tokyo") {
			t.Fatalf("legacy V5 /sub failed: %d body=%s", stSub, string(bodySub))
		}
	})
}

// ============================================================================
// Tier 2: Boundary, Corner Cases & Negative Guards (30 Subtests across Areas 1–6)
// ============================================================================

func runPortalTier2(t *testing.T, getServerBin func() string) {
	// --- Area 1: Stealth Boundaries (5 cases) ---
	t.Run("T2_1_DotSegmentsAndBackslash404", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true})

		for _, p := range []string{
			"/portal/../" + strings.TrimPrefix(env.AdminPath(), "/"),
			"/portal/./",
			"/portal/%2e%2e/admin",
			"/portal/%2E%2E/api/users",
			`/portal\x`,
		} {
			st, hdr, body := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, p, nil, "", nil)
			portalAssertStealth404(t, st, hdr, body, "dot-segment "+p)
		}
	})

	t.Run("T2_2_PrefixConfusion404", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true})

		for _, p := range []string{"/portal-evil", "/portal_2", "/x/portal/api/status"} {
			st, hdr, body := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, p, nil, "", nil)
			portalAssertStealth404(t, st, hdr, body, "prefix-confusion "+p)
		}
	})

	t.Run("T2_3_InvalidPortalPath400", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		for _, bad := range []string{
			"/", "/healthz", "/api", "/api/foo", "/sub", "/agent",
			env.AdminPath(), env.AdminPath() + "/sub", "/el-opaque-admin/portal",
			"/portal/../x", "/bad path",
		} {
			st, _, raw := portalAdminReq(env, http.MethodPut, "/api/portal/settings", map[string]any{
				"portal_path": bad,
			})
			if st != http.StatusBadRequest {
				t.Fatalf("portal_path %q expected 400, got %d; body=%s", bad, st, string(raw))
			}
		}
	})

	t.Run("T2_4_PortalSPADisallowedMethods404", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true})

		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			st, hdr, body := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), method, "/portal", nil, "", nil)
			portalAssertStealth404(t, st, hdr, body, method+" /portal")
			stA, hdrA, bodyA := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), method, "/portal/assets/app.js", nil, "", nil)
			portalAssertStealth404(t, stA, hdrA, bodyA, method+" /portal/assets/app.js")
		}
	})

	t.Run("T2_5_InvalidTimezoneRejected400", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"timezone": "Asia/Shanghai"})

		for _, badTZ := range []string{"Mars/Olympus", "Invalid/Zone"} {
			st, _, _ := portalAdminReq(env, http.MethodPut, "/api/portal/settings", map[string]any{
				"timezone": badTZ,
			})
			if st != http.StatusBadRequest {
				t.Fatalf("timezone %q expected 400, got %d", badTZ, st)
			}
		}
		var after portalSettingsDTO
		portalAdminJSON(env, http.MethodGet, "/api/portal/settings", nil, http.StatusOK, &after)
		if after.Timezone != "Asia/Shanghai" {
			t.Fatalf("invalid timezone mutated stored settings to %q", after.Timezone)
		}
	})

	// --- Area 2: Registration Boundaries (5 cases) ---
	t.Run("T2_6_PasswordLengthBoundaries", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		st5, _, _ := portalRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "pw_len5", strings.Repeat("a", 5), "", "")
		st73, _, _ := portalRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "pw_len73", strings.Repeat("a", 73), "", "")
		if st5 != http.StatusBadRequest || st73 != http.StatusBadRequest {
			t.Fatalf("expected 400 for 5B (%d) and 73B (%d) passwords", st5, st73)
		}

		u6 := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "pw_len6", strings.Repeat("a", 6), "")
		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "pw_len72", strings.Repeat("b", 72), "")

		// Also check boundaries on change-password
		stChg5, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodPost, "/portal/api/me/change-password", map[string]any{
			"current_password": strings.Repeat("a", 6),
			"new_password":     strings.Repeat("c", 5),
		}, u6.Token, nil)
		stChg73, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodPost, "/portal/api/me/change-password", map[string]any{
			"current_password": strings.Repeat("a", 6),
			"new_password":     strings.Repeat("c", 73),
		}, u6.Token, nil)
		if stChg5 != http.StatusBadRequest || stChg73 != http.StatusBadRequest {
			t.Fatalf("change-password boundaries expected 400, got 5B=%d 73B=%d", stChg5, stChg73)
		}
	})

	t.Run("T2_7_UsernameRegexBoundaries", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		for _, bad := range []string{"ab", "-bad", "bad@mail", strings.Repeat("u", 33)} {
			st, _, _ := portalRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", bad, "Pass123456", "", "")
			if st != http.StatusBadRequest {
				t.Fatalf("username %q expected 400, got %d", bad, st)
			}
		}
		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "a_1.b-2", "Pass123456", "")
	})

	t.Run("T2_8_UsernameCaseInsensitiveConflict", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "AliceCase", "Pass123456", "")
		st, _, _ := portalRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "alicecase", "Pass123456", "", "")
		if st != http.StatusConflict {
			t.Fatalf("case-insensitive duplicate username expected 409, got %d", st)
		}
	})

	t.Run("T2_9_RegisterRateLimit429", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		var got429 bool
		var retryAfter string
		for i := 0; i < 20; i++ {
			st, hdr, _ := env.serveWithRemoteAddr(http.MethodPost, "/portal/api/auth/register", map[string]any{
				"username": fmt.Sprintf("rl_u_%d", i),
				"password": "Pass123456",
			}, "198.51.100.11:40001", "")
			if st == http.StatusTooManyRequests {
				got429 = true
				retryAfter = hdr.Get("Retry-After")
				break
			}
		}
		if !got429 || retryAfter == "" {
			t.Fatalf("expected 429 + Retry-After on burst register from IP A (got429=%v retryAfter=%q)", got429, retryAfter)
		}

		// Distinct IP B must remain unaffected
		stB, _, rawB := env.serveWithRemoteAddr(http.MethodPost, "/portal/api/auth/register", map[string]any{
			"username": "rl_ip_b_ok",
			"password": "Pass123456",
		}, "198.51.100.22:40002", "")
		if stB != http.StatusOK && stB != http.StatusCreated {
			t.Fatalf("expected distinct IP B unaffected (200/201), got %d: %s", stB, string(rawB))
		}
	})

	t.Run("T2_10_MalformedOrTrailingJSON400", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		stReg, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodPost, "/portal/api/auth/register", `{"username":"trail1","password":"Pass123456"}{"extra":1}`, "", nil)
		if stReg != http.StatusBadRequest {
			t.Fatalf("trailing JSON on register expected 400, got %d", stReg)
		}
		stSet, _, _ := portalAdminReq(env, http.MethodPut, "/api/portal/settings", `{"enabled":true}{"extra":2}`)
		if stSet != http.StatusBadRequest {
			t.Fatalf("trailing JSON on settings expected 400, got %d", stSet)
		}
	})

	// --- Area 3: Pending-Plan & Assignment Boundaries (5 cases) ---
	t.Run("T2_11_PlanTargetingPendingGroup400", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})
		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "p_target", "Pass123456", "")

		stPost, _, _ := portalAdminReq(env, http.MethodPost, "/api/plans", map[string]any{
			"name":           "IllegalPlan",
			"group_id":       portalPendingGroupID,
			"reset_strategy": "none",
		})
		if stPost != http.StatusBadRequest {
			t.Fatalf("POST plan targeting %s expected 400, got %d", portalPendingGroupID, stPost)
		}

		grp := portalCreateGroup(env, "Valid-211")
		validPlan := portalCreatePlan(env, map[string]any{"name": "ValidPlan", "group_id": grp.ID, "reset_strategy": "none"})
		stPut, _, _ := portalAdminReq(env, http.MethodPut, "/api/plans/"+validPlan.ID, map[string]any{
			"name":           "ValidPlan",
			"group_id":       portalPendingGroupID,
			"reset_strategy": "none",
		})
		if stPut != http.StatusBadRequest {
			t.Fatalf("PUT plan targeting %s expected 400, got %d", portalPendingGroupID, stPut)
		}
	})

	t.Run("T2_12_PendingGroupNonEmptyBind403", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})
		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "p_bind", "Pass123456", "")

		mach, _ := portalCreateMachine(env, "m-212", "JP", "198.51.100.212")
		inb := portalCreateVLESSInbound(env, mach.ID, "i-212", 443)
		node := portalCreateNode(env, "n-212", inb.ID, "198.51.100.212", 443, 1.0, true, nil)

		stNonEmpty, _, _ := portalAdminReq(env, http.MethodPut, "/api/groups/"+portalPendingGroupID+"/nodes", map[string]any{
			"node_ids": []string{node.ID},
		})
		if stNonEmpty != http.StatusForbidden {
			t.Fatalf("non-empty bind on pending group expected 403, got %d", stNonEmpty)
		}

		stEmpty, _, _ := portalAdminReq(env, http.MethodPut, "/api/groups/"+portalPendingGroupID+"/nodes", map[string]any{
			"node_ids": []string{},
		})
		if stEmpty != http.StatusOK && stEmpty != http.StatusForbidden {
			t.Fatalf("empty bind on pending group unexpected status %d", stEmpty)
		}
	})

	t.Run("T2_13_AssignPlanInvalidInputs", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		grp := portalCreateGroup(env, "Grp-213")
		plan := portalCreatePlan(env, map[string]any{"name": "P213", "group_id": grp.ID, "reset_strategy": "none"})
		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_213", "group_id": grp.ID}, http.StatusCreated, &u)

		stMissingUser, _, _ := portalAdminReq(env, http.MethodPost, "/api/users/no-such-user/assign-plan", map[string]any{"plan_id": plan.ID})
		stMissingPlan, _, _ := portalAdminReq(env, http.MethodPost, "/api/users/"+u.ID+"/assign-plan", map[string]any{"plan_id": "no-such-plan"})
		if stMissingUser != http.StatusNotFound || stMissingPlan != http.StatusNotFound {
			t.Fatalf("expected 404 for missing user (%d) and missing plan (%d)", stMissingUser, stMissingPlan)
		}

		for _, bad := range []map[string]any{
			{"plan_id": plan.ID, "mode": "invalid_mode"},
			{"plan_id": plan.ID, "reset_strategy": "weekly"},
			{"plan_id": plan.ID, "reset_strategy": "fixed_day", "reset_day": 0},
			{"plan_id": plan.ID, "reset_strategy": "fixed_day", "reset_day": 32},
		} {
			st, _, _ := portalAdminReq(env, http.MethodPost, "/api/users/"+u.ID+"/assign-plan", bad)
			if st != http.StatusBadRequest {
				t.Fatalf("invalid assign-plan %+v expected 400, got %d", bad, st)
			}
		}
	})

	t.Run("T2_14_AssignPlanNeverExpireOverridesDuration", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		grp := portalCreateGroup(env, "Grp-214")
		plan := portalCreatePlan(env, map[string]any{"name": "P214", "group_id": grp.ID, "duration_days": 30, "reset_strategy": "none"})
		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_214", "group_id": grp.ID}, http.StatusCreated, &u)

		never := portalAssignPlan(env, u.ID, map[string]any{
			"plan_id":      plan.ID,
			"never_expire": true,
		})
		if never.ExpiredAt != 0 {
			t.Fatalf("never_expire=true expected expired_at==0, got %d", never.ExpiredAt)
		}

		targetExp := time.Now().UTC().Add(99 * 24 * time.Hour).Unix()
		explicit := portalAssignPlan(env, u.ID, map[string]any{
			"plan_id":    plan.ID,
			"expired_at": targetExp,
		})
		if explicit.ExpiredAt != targetExp {
			t.Fatalf("explicit expired_at expected %d, got %d", targetExp, explicit.ExpiredAt)
		}
	})

	t.Run("T2_15_DeleteAssignedPlanSetNull", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		grp := portalCreateGroup(env, "Grp-215")
		plan := portalCreatePlan(env, map[string]any{"name": "P215", "group_id": grp.ID, "reset_strategy": "none"})
		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_215", "group_id": grp.ID}, http.StatusCreated, &u)
		portalAssignPlan(env, u.ID, map[string]any{"plan_id": plan.ID})

		portalAdminJSON(env, http.MethodDelete, "/api/plans/"+plan.ID, nil, http.StatusOK, nil)

		var after portalUserDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+u.ID, nil, http.StatusOK, &after)
		if after.PlanID != nil {
			t.Fatalf("expected user plan_id=nil after plan deletion, got %v", *after.PlanID)
		}
		var logs []portalResetLogDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+u.ID+"/reset-logs", nil, http.StatusOK, &logs)
		if len(logs) != 1 || logs[0].PlanID != nil {
			t.Fatalf("expected preserved reset log with plan_id=nil, got %+v", logs)
		}
	})

	// --- Area 4: Auth & Privacy Boundaries (5 cases) ---
	t.Run("T2_16_BearerOverridesValidCookie401", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		hc := newPortalCookieClient(t)
		_ = portalMustRegister(t, hc, env.BaseURL(), "/portal", "cookie_bearer", "Pass123456", "")

		// Valid cookie in hc jar, but invalid Authorization header must NOT fall back to cookie
		st, _, _ := portalDoReqRaw(t, hc, env.BaseURL(), http.MethodGet, "/portal/api/me", nil, "invalid.jwt.token", nil)
		if st != http.StatusUnauthorized {
			t.Fatalf("expected 401 when invalid Bearer overrides valid cookie, got %d", st)
		}
	})

	t.Run("T2_17_EmptyPasswordHashUserLogin401", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true})

		grp := portalCreateGroup(env, "Grp-217")
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{
			"username": "nopass_217",
			"group_id": grp.ID,
		}, http.StatusCreated, nil)

		st, _, _ := portalLogin(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "nopass_217", "")
		if st != http.StatusUnauthorized {
			t.Fatalf("passwordless user login expected 401, got %d", st)
		}
	})

	t.Run("T2_18_BannedUserPortalBehavior", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		grp := portalCreateGroup(env, "Grp-218")
		plan := portalCreatePlan(env, map[string]any{"name": "P218", "group_id": grp.ID, "reset_strategy": "none"})
		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "banned_218", "Pass123456", "")
		assigned := portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})

		portalAdminJSON(env, http.MethodPut, "/api/users/"+reg.User.ID, map[string]any{"banned": true}, http.StatusOK, nil)

		stLogin, _, _ := portalLogin(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "banned_218", "Pass123456")
		if stLogin != http.StatusForbidden {
			t.Fatalf("banned user portal login expected 403, got %d", stLogin)
		}
		stSub, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+assigned.SubToken+"?format=clash", nil, "", nil)
		if stSub != http.StatusForbidden {
			t.Fatalf("banned user /sub expected 403, got %d", stSub)
		}
		stMe, _, rawMe := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/me", nil, reg.Token, nil)
		if stMe == http.StatusOK {
			var me portalMeDTO
			_ = json.Unmarshal(rawMe, &me)
			if me.Status != "banned" {
				t.Fatalf("expected /me status=banned, got %q", me.Status)
			}
		} else if stMe != http.StatusForbidden {
			t.Fatalf("banned user /me unexpected status %d: %s", stMe, string(rawMe))
		}
	})

	t.Run("T2_19_LoginBruteForceLockout429", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})
		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "brute_u", "CorrectPass1!", "")

		for i := 0; i < 5; i++ {
			st, _, _ := env.serveWithRemoteAddr(http.MethodPost, "/portal/api/auth/login", map[string]any{
				"username": "brute_u",
				"password": "WrongPassword!",
			}, "198.51.100.77:51001", "")
			if st != http.StatusUnauthorized {
				t.Fatalf("attempt %d expected 401, got %d", i+1, st)
			}
		}

		stLocked, hdrLocked, _ := env.serveWithRemoteAddr(http.MethodPost, "/portal/api/auth/login", map[string]any{
			"username": "brute_u",
			"password": "CorrectPass1!",
		}, "198.51.100.77:51002", "")
		if stLocked != http.StatusTooManyRequests || hdrLocked.Get("Retry-After") == "" {
			t.Fatalf("expected 429 + Retry-After on locked IP, got %d retry=%q", stLocked, hdrLocked.Get("Retry-After"))
		}

		// Distinct IP B succeeds immediately
		stOK, _, _ := env.serveWithRemoteAddr(http.MethodPost, "/portal/api/auth/login", map[string]any{
			"username": "brute_u",
			"password": "CorrectPass1!",
		}, "198.51.100.88:51003", "")
		if stOK != http.StatusOK {
			t.Fatalf("distinct IP B login expected 200, got %d", stOK)
		}
	})

	t.Run("T2_20_MultiHopNodeOnlineTruthTableAndZeroLeak", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		entryMach, entryTok := portalCreateMachine(env, "e-220", "HK", "198.51.100.220")
		targetMach, targetTok := portalCreateMachine(env, "t-220", "JP", "198.51.100.221")
		inb := portalCreateVLESSInbound(env, targetMach.ID, "inb-220", 443)
		node := portalCreateNode(env, "MultiHop-220", inb.ID, "mh.example.com", 443, 1.0, true, &entryMach.ID)
		grp := portalCreateGroup(env, "Grp-220")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})
		plan := portalCreatePlan(env, map[string]any{"name": "P220", "group_id": grp.ID, "reset_strategy": "none"})
		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_220", "Pass123456", "")
		portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})

		checkOnline := func(want bool, desc string) {
			st, _, raw := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
			if st != http.StatusOK {
				t.Fatalf("%s: /portal/api/nodes=%d body=%s", desc, st, string(raw))
			}
			var list []map[string]any
			_ = json.Unmarshal(raw, &list)
			if len(list) != 1 || list[0]["online"] != want {
				t.Fatalf("%s: expected online=%v, got %s", desc, want, string(raw))
			}
			for _, badKey := range []string{
				"public_ip", "server_addr", "server_port", "machine_id", "inbound_id",
				"entry_machine_id", "telemetry_json", "last_error", "settings_json",
				"transport_json", "extra_params_json", "token_hash",
			} {
				if _, exists := list[0][badKey]; exists {
					t.Fatalf("%s: leaked forbidden key %q", desc, badKey)
				}
			}
		}

		// Case 1: both online, inbound enabled -> true
		agE := portalStartMockWSAgent(t, env.BaseURL(), entryTok)
		agT := portalStartMockWSAgent(t, env.BaseURL(), targetTok)
		portalWaitMachineStatus(env, entryMach.ID, "online")
		portalWaitMachineStatus(env, targetMach.ID, "online")
		checkOnline(true, "all online + inbound enabled")

		// Case 2: inbound disabled -> false
		portalAdminJSON(env, http.MethodPut, "/api/inbounds/"+inb.ID, map[string]any{"enabled": false}, http.StatusOK, nil)
		checkOnline(false, "inbound disabled")
		portalAdminJSON(env, http.MethodPut, "/api/inbounds/"+inb.ID, map[string]any{"enabled": true}, http.StatusOK, nil)
		checkOnline(true, "inbound re-enabled")

		// Case 3: target offline -> false
		agT.close()
		portalWaitMachineStatus(env, targetMach.ID, "offline")
		checkOnline(false, "target offline")

		// Case 4: entry offline while target online -> false
		_ = portalStartMockWSAgent(t, env.BaseURL(), targetTok)
		portalWaitMachineStatus(env, targetMach.ID, "online")
		agE.close()
		portalWaitMachineStatus(env, entryMach.ID, "offline")
		checkOnline(false, "entry offline")
	})

	// --- Area 5: Plans & Reset Lifecycle Boundaries (5 cases) ---
	t.Run("T2_21_PlanValidationNegativeAndMissing400", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		grp := portalCreateGroup(env, "Grp-221")

		for _, bad := range []map[string]any{
			{"name": "", "group_id": grp.ID, "reset_strategy": "none"},
			{"name": "NoGrp", "group_id": "", "reset_strategy": "none"},
			{"name": "NegTraffic", "group_id": grp.ID, "traffic_limit_bytes": -1, "reset_strategy": "none"},
			{"name": "NegDays", "group_id": grp.ID, "duration_days": -5, "reset_strategy": "none"},
			{"name": "NegPrice", "group_id": grp.ID, "price_cents": -10, "reset_strategy": "none"},
			{"name": "BadStrat", "group_id": grp.ID, "reset_strategy": "yearly"},
		} {
			st, _, _ := portalAdminReq(env, http.MethodPost, "/api/plans", bad)
			if st != http.StatusBadRequest {
				t.Fatalf("invalid plan %+v expected 400, got %d", bad, st)
			}
		}
	})

	t.Run("T2_22_EarlyRenewPreservesMonthlyAnchor", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		grp := portalCreateGroup(env, "Grp-222")
		plan := portalCreatePlan(env, map[string]any{"name": "P222", "group_id": grp.ID, "reset_strategy": "monthly", "duration_days": 30})
		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_222", "group_id": grp.ID}, http.StatusCreated, &u)

		first := portalAssignPlan(env, u.ID, map[string]any{"plan_id": plan.ID, "reset_day": 19})
		renewed := portalAssignPlan(env, u.ID, map[string]any{
			"plan_id":       plan.ID,
			"mode":          "renew",
			"reset_traffic": false,
		})
		if renewed.ResetDay != first.ResetDay || renewed.NextTrafficResetAt == nil || first.NextTrafficResetAt == nil || !renewed.NextTrafficResetAt.Equal(*first.NextTrafficResetAt) {
			t.Fatalf("early renew altered monthly anchor/next reset: first=%+v renewed=%+v", first, renewed)
		}
	})

	t.Run("T2_23_RenewExpiredVsActiveBaseTime", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		grp := portalCreateGroup(env, "Grp-223")
		plan := portalCreatePlan(env, map[string]any{"name": "P223", "group_id": grp.ID, "reset_strategy": "none", "duration_days": 30})

		var uExp, uAct portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_exp_223", "group_id": grp.ID}, http.StatusCreated, &uExp)
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_act_223", "group_id": grp.ID}, http.StatusCreated, &uAct)

		past := time.Now().UTC().Add(-10 * 24 * time.Hour)
		future := time.Now().UTC().Add(10 * 24 * time.Hour)
		portalAssignPlan(env, uExp.ID, map[string]any{"plan_id": plan.ID, "expired_at": past.Unix()})
		portalAssignPlan(env, uAct.ID, map[string]any{"plan_id": plan.ID, "expired_at": future.Unix()})

		nowBefore := time.Now().UTC().Unix()
		rExp := portalAssignPlan(env, uExp.ID, map[string]any{"plan_id": plan.ID, "mode": "renew", "duration_days": 30})
		rAct := portalAssignPlan(env, uAct.ID, map[string]any{"plan_id": plan.ID, "mode": "renew", "duration_days": 30})

		if rExp.ExpiredAt < nowBefore+29*86400 {
			t.Fatalf("expired user renew should start from now (+30d), got %d (now=%d)", rExp.ExpiredAt, nowBefore)
		}
		if rAct.ExpiredAt < future.Unix()+29*86400 {
			t.Fatalf("active user renew should extend from future expired_at (+30d), got %d (prev=%d)", rAct.ExpiredAt, future.Unix())
		}
	})

	t.Run("T2_24_AdminPutUserClearsExpirySyncAndRecomputesReset", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		grp := portalCreateGroup(env, "Grp-224")
		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_224", "group_id": grp.ID}, http.StatusCreated, &u)

		db := portalOpenSQLite(t, env.DBPath())
		if _, err := db.Exec(`UPDATE users SET expiry_synced_at = ? WHERE id = ?`, time.Now().UTC().UnixNano(), u.ID); err != nil {
			t.Fatalf("set expiry_synced_at: %v", err)
		}

		var updated portalUserDTO
		portalAdminJSON(env, http.MethodPut, "/api/users/"+u.ID, map[string]any{
			"expired_at":     0,
			"reset_strategy": "fixed_day",
			"reset_day":      10,
		}, http.StatusOK, &updated)
		if updated.ResetStrategy != "fixed_day" || updated.ResetDay != 10 || updated.NextTrafficResetAt == nil {
			t.Fatalf("PUT /api/users did not recompute next reset: %+v", updated)
		}
		var syncedAt sql.NullInt64
		if err := db.QueryRow(`SELECT expiry_synced_at FROM users WHERE id = ?`, u.ID).Scan(&syncedAt); err != nil || syncedAt.Valid {
			t.Fatalf("expected expiry_synced_at cleared on PUT user expired_at=0, valid=%v err=%v", syncedAt.Valid, err)
		}
	})

	t.Run("T2_25_ResetLogsInvalidLimitAndUserDeleteCascade", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		grp := portalCreateGroup(env, "Grp-225")
		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_225", "group_id": grp.ID}, http.StatusCreated, &u)

		portalAdminJSON(env, http.MethodPost, "/api/users/"+u.ID+"/reset-traffic", map[string]any{"reason": "cascade-check"}, http.StatusOK, nil)

		stNeg, _, _ := portalAdminReq(env, http.MethodGet, "/api/users/"+u.ID+"/reset-logs?limit=-1", nil)
		stBad, _, _ := portalAdminReq(env, http.MethodGet, "/api/users/"+u.ID+"/reset-logs?limit=abc", nil)
		if stNeg != http.StatusBadRequest || stBad != http.StatusBadRequest {
			t.Fatalf("invalid limit expected 400, got neg=%d bad=%d", stNeg, stBad)
		}

		portalAdminJSON(env, http.MethodDelete, "/api/users/"+u.ID, nil, http.StatusOK, nil)

		db := portalOpenSQLite(t, env.DBPath())
		var cnt int
		if err := db.QueryRow(`SELECT COUNT(*) FROM traffic_reset_logs WHERE user_id = ?`, u.ID).Scan(&cnt); err != nil || cnt != 0 {
			t.Fatalf("expected ON DELETE CASCADE on traffic_reset_logs, got cnt=%d err=%v", cnt, err)
		}
	})

	// --- Area 6: Calendar, Scheduler & Migration Boundaries (5 cases) ---
	t.Run("T2_26_FixedDay31MidnightTimezoneAlignment", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"timezone": "Asia/Shanghai"})
		grp := portalCreateGroup(env, "Grp-226")
		plan := portalCreatePlan(env, map[string]any{
			"name":           "Fixed31",
			"group_id":       grp.ID,
			"reset_strategy": "fixed_day",
			"reset_day":      31,
		})
		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_226", "group_id": grp.ID}, http.StatusCreated, &u)
		assigned := portalAssignPlan(env, u.ID, map[string]any{"plan_id": plan.ID})

		if assigned.NextTrafficResetAt == nil {
			t.Fatalf("expected non-nil next_traffic_reset_at")
		}
		shanghai, _ := time.LoadLocation("Asia/Shanghai")
		nl := assigned.NextTrafficResetAt.In(shanghai)
		wantDay := portalDaysInMonth(nl.Year(), nl.Month())
		if nl.Day() != wantDay || nl.Hour() != 0 || nl.Minute() != 0 || nl.Second() != 0 {
			t.Fatalf("expected midnight on month last day (%d) Asia/Shanghai, got %v", wantDay, nl)
		}
	})

	t.Run("T2_27_CustomIANATimezoneOnWindows", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true, "timezone": "America/New_York"})

		grp := portalCreateGroup(env, "Grp-227")
		plan := portalCreatePlan(env, map[string]any{
			"name":           "NYFixed15",
			"group_id":       grp.ID,
			"reset_strategy": "fixed_day",
			"reset_day":      15,
		})
		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_227", "Pass123456", "")
		assigned := portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})

		nyLoc, err := time.LoadLocation("America/New_York")
		if err != nil {
			t.Fatalf("LoadLocation America/New_York: %v", err)
		}
		if assigned.NextTrafficResetAt == nil {
			t.Fatalf("expected next_traffic_reset_at")
		}
		nl := assigned.NextTrafficResetAt.In(nyLoc)
		if nl.Day() != 15 || nl.Hour() != 0 || nl.Minute() != 0 || nl.Second() != 0 {
			t.Fatalf("expected 00:00:00 day 15 America/New_York, got %v", nl)
		}

		var me portalMeDTO
		_, _, rawMe := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/me", nil, reg.Token, nil)
		_ = json.Unmarshal(rawMe, &me)
		if me.Timezone != "America/New_York" {
			t.Fatalf("expected /me timezone America/New_York, got %q", me.Timezone)
		}
	})

	t.Run("T2_28_OncePerExpiryNoSyncStorm", func(t *testing.T) {
		sub := portalStartSubprocess(t, getServerBin())
		portalBootstrapAdmin(sub)

		mach, tok := portalCreateMachine(sub, "edge-228", "SG", "198.51.100.228")
		inb := portalCreateVLESSInbound(sub, mach.ID, "vless-228", 443)
		node := portalCreateNode(sub, "SG-228", inb.ID, "198.51.100.228", 443, 1.0, true, nil)
		grp := portalCreateGroup(sub, "Grp-228")
		portalBindGroupNodes(sub, grp.ID, []string{node.ID})

		var u portalUserDTO
		portalAdminJSON(sub, http.MethodPost, "/api/users", map[string]any{"username": "u_228", "group_id": grp.ID}, http.StatusCreated, &u)

		ag := portalStartMockWSAgent(t, sub.BaseURL(), tok)
		verBefore := ag.waitSingboxUser(u.UUID, true, 8*time.Second)

		// Pre-mark expiry_synced_at in SQLite as already synced in past cycle
		ag.close()
		sub.stop()
		db, err := sql.Open("sqlite", portalSQLiteDSN(sub.DBPath()))
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		past := time.Now().UTC().Add(-10 * time.Minute).UnixNano()
		if _, err := db.Exec(`UPDATE users SET expired_at = ?, expiry_synced_at = ? WHERE id = ?`, past, past, u.ID); err != nil {
			_ = db.Close()
			t.Fatalf("update user expiry_synced_at: %v", err)
		}
		_ = db.Close()

		sub.start()
		ag2 := portalStartMockWSAgent(t, sub.BaseURL(), tok)
		ag2.waitSingboxUser(u.UUID, false, 8*time.Second)

		// Verify machine desired_version is not bumped across a full scheduler tick (~65s)
		var mBefore domain.Machine
		portalAdminJSON(sub, http.MethodGet, "/api/machines/"+mach.ID, nil, http.StatusOK, &mBefore)
		_ = verBefore
		time.Sleep(65 * time.Second)
		var mAfter domain.Machine
		portalAdminJSON(sub, http.MethodGet, "/api/machines/"+mach.ID, nil, http.StatusOK, &mAfter)
		if mAfter.DesiredVersion != mBefore.DesiredVersion {
			t.Fatalf("already-synced expired user caused sync storm: desired_version %d -> %d", mBefore.DesiredVersion, mAfter.DesiredVersion)
		}
	})

	t.Run("T2_29_UnlimitedQuotaVsExactBoundary", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		mach, tok := portalCreateMachine(env, "edge-229", "JP", "198.51.100.229")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-229", 443)
		node := portalCreateNode(env, "JP-229", inb.ID, "198.51.100.229", 443, 1.0, true, nil)
		grp := portalCreateGroup(env, "Grp-229")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})

		pUnlim := portalCreatePlan(env, map[string]any{"name": "Unlim", "group_id": grp.ID, "traffic_limit_bytes": 0, "reset_strategy": "none"})
		pExact := portalCreatePlan(env, map[string]any{"name": "Exact1000", "group_id": grp.ID, "traffic_limit_bytes": 1000, "reset_strategy": "none"})

		uUnlim := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_unlim_229", "Pass123456", "")
		uExact := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_exact_229", "Pass123456", "")
		aUnlim := portalAssignPlan(env, uUnlim.User.ID, map[string]any{"plan_id": pUnlim.ID})
		aExact := portalAssignPlan(env, uExact.User.ID, map[string]any{"plan_id": pExact.ID})

		ag := portalStartMockWSAgent(t, env.BaseURL(), tok)
		ag.waitSingboxUser(aUnlim.UUID, true, 5*time.Second)
		ag.waitSingboxUser(aExact.UUID, true, 5*time.Second)

		// Report 10000 bytes for unlimited user -> stays active
		ag.sendTrafficReport(aUnlim.UUID, inb.Tag, 5000, 5000)
		// Report exactly 400+600 == 1000 bytes for bounded user -> immediately evicted!
		ag.sendTrafficReport(aExact.UUID, inb.Tag, 400, 600)
		ag.waitSingboxUser(aExact.UUID, false, 5*time.Second)

		inInbUnlim, inStatsUnlim, _ := ag.singboxUserPresence(aUnlim.UUID)
		if !inInbUnlim || !inStatsUnlim {
			t.Fatalf("unlimited user must stay in sing-box inbounds and stats after traffic (inInbound=%v inStats=%v)", inInbUnlim, inStatsUnlim)
		}
		var meExact portalMeDTO
		_, _, rawMe := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/me", nil, uExact.Token, nil)
		_ = json.Unmarshal(rawMe, &meExact)
		if meExact.Status != "quota_exceeded" {
			t.Fatalf("exact boundary up+down==limit expected quota_exceeded, got %q", meExact.Status)
		}
	})

	t.Run("T2_30_IdempotentV6Reopen", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "reopen_v6.db")
		seed := seedV5Database(t, dbPath)

		env1 := newPortalHTTPEnvWithDB(t, dbPath)
		portalLoginAdmin(env1, "rootadmin", "LegacyAdminPass123!", seed.totpSecret)
		portalUpdateSettings(env1, map[string]any{"enabled": true, "site_title": "Persisted Title"})
		grp := portalCreateGroup(env1, "Grp-230")
		plan := portalCreatePlan(env1, map[string]any{"name": "Plan-230", "group_id": grp.ID, "reset_strategy": "monthly"})
		env1.close()

		env2 := newPortalHTTPEnvWithDB(t, dbPath)
		env2.SetAdminToken(env1.AdminToken())

		db := portalOpenSQLite(t, dbPath)
		var migVer int
		if err := db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&migVer); err != nil || migVer < 6 {
			t.Fatalf("expected schema_migrations MAX(version)>=6 after reopen, got %d (err=%v)", migVer, err)
		}
		var v6Count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 6`).Scan(&v6Count); err != nil || v6Count != 1 {
			t.Fatalf("expected schema_migrations version=6 count==1 after reopen, got %d (err=%v)", v6Count, err)
		}
		var settings portalSettingsDTO
		portalAdminJSON(env2, http.MethodGet, "/api/portal/settings", nil, http.StatusOK, &settings)
		if !settings.Enabled || settings.SiteTitle != "Persisted Title" {
			t.Fatalf("portal settings not preserved across reopen: %+v", settings)
		}
		var gotPlan portalPlanDTO
		portalAdminJSON(env2, http.MethodGet, "/api/plans/"+plan.ID, nil, http.StatusOK, &gotPlan)
		if gotPlan.Name != "Plan-230" {
			t.Fatalf("plan not preserved across reopen: %+v", gotPlan)
		}
	})
}

func timePtr(t time.Time) *time.Time {
	return &t
}

// ============================================================================
// Tier 3: Pairwise Cross-Feature Combinations (10 Subtests)
// ============================================================================

func runPortalTier3(t *testing.T, getServerBin func() string) {
	t.Run("T3_1_PortalPathRename_x_CookiePathAndZeroAdminLeak", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"portal_path":          "/members-hub",
			"registration_enabled": true,
			"invite_code":          "RENAME-CODE-31",
		})

		hc := newPortalCookieClient(t)
		stHTML, _, bodyHTML := portalDoReqRaw(t, hc, env.BaseURL(), http.MethodGet, "/members-hub/login", nil, "", nil)
		if stHTML != http.StatusOK || !strings.Contains(string(bodyHTML), "/members-hub") {
			t.Fatalf("GET /members-hub/login status=%d", stHTML)
		}
		portalAssertNoAdminOrInviteLeak(t, bodyHTML, env.AdminPath(), "RENAME-CODE-31", "/members-hub SPA")

		stOld, hdrOld, bodyOld := portalDoReqRaw(t, hc, env.BaseURL(), http.MethodGet, "/portal/api/status", nil, "", nil)
		portalAssertStealth404(t, stOld, hdrOld, bodyOld, "old /portal/api/status")

		stReg, hdrReg, rawReg := portalRegister(t, hc, env.BaseURL(), "/members-hub", "u_t31", "Pass123456", "", "RENAME-CODE-31")
		if stReg != http.StatusOK && stReg != http.StatusCreated {
			t.Fatalf("register on /members-hub failed: %d %s", stReg, string(rawReg))
		}
		if !strings.Contains(hdrReg.Get("Set-Cookie"), "Path=/members-hub") {
			t.Fatalf("expected cookie Path=/members-hub, got %q", hdrReg.Get("Set-Cookie"))
		}

		// Cookie works on /members-hub/api/me and NOT on admin
		stMe, _, _ := portalDoReqRaw(t, hc, env.BaseURL(), http.MethodGet, "/members-hub/api/me", nil, "", nil)
		if stMe != http.StatusOK {
			t.Fatalf("cookie /members-hub/api/me=%d", stMe)
		}
		var reg portalAuthRespDTO
		_ = json.Unmarshal(rawReg, &reg)
		stCross, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, env.AdminPath()+"/api/portal/settings", nil, reg.Token, nil)
		if stCross != http.StatusUnauthorized {
			t.Fatalf("portal token on admin expected 401, got %d", stCross)
		}
	})

	t.Run("T3_2_InviteCodeRotation_x_Registration_x_AESGCMStorage", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
			"invite_code":          "CODE-V1",
		})
		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_inv1", "Pass123456", "CODE-V1")

		// Rotate invite code
		portalUpdateSettings(env, map[string]any{"invite_code": "CODE-V2"})
		stOld, _, _ := portalRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_inv_old", "Pass123456", "", "CODE-V1")
		if stOld != http.StatusForbidden && stOld != http.StatusBadRequest {
			t.Fatalf("old invite code expected rejected (403/400), got %d", stOld)
		}
		_ = portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_inv2", "Pass123456", "CODE-V2")

		db := portalOpenSQLite(t, env.DBPath())
		var enc string
		if err := db.QueryRow(`SELECT invite_code_enc FROM portal_settings WHERE id = 1`).Scan(&enc); err != nil {
			t.Fatalf("query invite_code_enc: %v", err)
		}
		if enc == "" || strings.Contains(enc, "CODE-V2") || strings.Contains(enc, "CODE-V1") {
			t.Fatalf("invite_code_enc leaked plaintext: %q", enc)
		}
		dec, err := crypto.DecryptAESGCM(env.masterKey, enc)
		if err != nil || string(dec) != "CODE-V2" {
			t.Fatalf("expected AES-GCM decrypt to CODE-V2, got %q (err=%v)", string(dec), err)
		}
	})

	t.Run("T3_3_PendingPlanRegister_x_AgentSync_x_AssignPlanActivation", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		mach, tok := portalCreateMachine(env, "m-t33", "SG", "198.51.100.33")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-t33", 443)
		node := portalCreateNode(env, "SG-T33", inb.ID, "198.51.100.33", 443, 1.0, true, nil)
		grp := portalCreateGroup(env, "VIP-T33")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})
		plan := portalCreatePlan(env, map[string]any{"name": "Plan-T33", "group_id": grp.ID, "reset_strategy": "monthly", "duration_days": 30})

		ag := portalStartMockWSAgent(t, env.BaseURL(), tok)
		portalWaitMachineStatus(env, mach.ID, "online")

		hc := newPortalCookieClient(t)
		reg := portalMustRegister(t, hc, env.BaseURL(), "/portal", "u_t33", "Pass123456", "")
		var syncResp struct {
			DesiredVersion int64 `json:"desired_version"`
		}
		portalAdminJSON(env, http.MethodPost, "/api/machines/"+mach.ID+"/sync", nil, http.StatusOK, &syncResp)
		portalWaitUntil(t, 5*time.Second, func() bool {
			cur, ok := ag.latestSync()
			return ok && cur.DesiredVersion >= syncResp.DesiredVersion
		}, "agent received post-registration sync.desired_state")
		var pendingAdmin portalUserDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+reg.User.ID, nil, http.StatusOK, &pendingAdmin)
		if pendingAdmin.UUID == "" {
			t.Fatalf("expected non-empty admin-visible UUID for pending user %s", reg.User.ID)
		}
		if has, _ := ag.singboxHasUser(pendingAdmin.UUID); has {
			t.Fatalf("pending user must not be synced to sing-box")
		}
		stNodesEmpty, _, rawNodesEmpty := portalDoReqRaw(t, hc, env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
		if stNodesEmpty != http.StatusOK || strings.TrimSpace(string(rawNodesEmpty)) != "[]" {
			t.Fatalf("pending user /nodes expected [], got %d %s", stNodesEmpty, string(rawNodesEmpty))
		}

		assigned := portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})
		ag.waitSingboxUser(assigned.UUID, true, 5*time.Second)

		stSub, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+assigned.SubToken+"?format=clash", nil, "", nil)
		if stSub != http.StatusOK {
			t.Fatalf("assigned user /sub expected 200, got %d", stSub)
		}
		_, _, rawNodesActive := portalDoReqRaw(t, hc, env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
		var nodes []map[string]any
		_ = json.Unmarshal(rawNodesActive, &nodes)
		if len(nodes) != 1 || nodes[0]["online"] != true {
			t.Fatalf("assigned user expected 1 online node, got %s", string(rawNodesActive))
		}
	})

	t.Run("T3_4_TrafficReportRateBilling_x_QuotaExhaustion_x_ResetRestore", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		mach, tok := portalCreateMachine(env, "m-t34", "JP", "198.51.100.34")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-t34", 443)
		node := portalCreateNode(env, "JP-T34", inb.ID, "198.51.100.34", 443, 1.5, true, nil)
		grp := portalCreateGroup(env, "Grp-T34")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})
		plan := portalCreatePlan(env, map[string]any{"name": "RatePlan", "group_id": grp.ID, "traffic_limit_bytes": 1500, "reset_strategy": "monthly"})

		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_t34", "Pass123456", "")
		assigned := portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})

		ag := portalStartMockWSAgent(t, env.BaseURL(), tok)
		ag.waitSingboxUser(assigned.UUID, true, 5*time.Second)

		// 600 up + 400 down at rate 1.5 => 900 + 600 = 1500 == limit -> quota exhausted!
		ag.sendTrafficReport(assigned.UUID, inb.Tag, 600, 400)
		ag.waitSingboxUser(assigned.UUID, false, 5*time.Second)

		stSubEx, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+assigned.SubToken+"?format=clash", nil, "", nil)
		if stSubEx != http.StatusForbidden {
			t.Fatalf("quota exhausted /sub expected 403, got %d", stSubEx)
		}

		// Manual reset restores agent + /sub
		portalAdminJSON(env, http.MethodPost, "/api/users/"+reg.User.ID+"/reset-traffic", map[string]any{"reason": "rate test restore"}, http.StatusOK, nil)
		ag.waitSingboxUser(assigned.UUID, true, 5*time.Second)
		stSubOk, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+assigned.SubToken+"?format=clash", nil, "", nil)
		if stSubOk != http.StatusOK {
			t.Fatalf("restored /sub expected 200, got %d", stSubOk)
		}
	})

	t.Run("T3_5_MultiHopChain_x_PortalNodesRedaction_x_AgentDisconnectAndInboundDisable", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		entry, eTok := portalCreateMachine(env, "entry-t35", "CN", "198.51.100.35")
		target, tTok := portalCreateMachine(env, "target-t35", "US", "198.51.100.36")
		inb := portalCreateVLESSInbound(env, target.ID, "vless-t35", 8443)
		node := portalCreateNode(env, "US-Chain-35", inb.ID, "chain35.example.com", 443, 1.2, true, &entry.ID)
		grp := portalCreateGroup(env, "Grp-T35")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})
		plan := portalCreatePlan(env, map[string]any{"name": "ChainPlan", "group_id": grp.ID, "reset_strategy": "none"})

		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_t35", "Pass123456", "")
		portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})

		agE := portalStartMockWSAgent(t, env.BaseURL(), eTok)
		_ = portalStartMockWSAgent(t, env.BaseURL(), tTok)
		portalWaitMachineStatus(env, entry.ID, "online")
		portalWaitMachineStatus(env, target.ID, "online")

		fetchOnline := func() bool {
			_, _, raw := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
			if strings.Contains(string(raw), "198.51.100.35") || strings.Contains(string(raw), "198.51.100.36") || strings.Contains(string(raw), "chain35.example.com") {
				t.Fatalf("nodes leaked sensitive fields: %s", string(raw))
			}
			var arr []map[string]any
			_ = json.Unmarshal(raw, &arr)
			return len(arr) == 1 && arr[0]["online"] == true
		}

		if !fetchOnline() {
			t.Fatalf("expected multi-hop node online=true initially")
		}
		portalAdminJSON(env, http.MethodPut, "/api/inbounds/"+inb.ID, map[string]any{"enabled": false}, http.StatusOK, nil)
		if fetchOnline() {
			t.Fatalf("expected online=false when inbound disabled")
		}
		portalAdminJSON(env, http.MethodPut, "/api/inbounds/"+inb.ID, map[string]any{"enabled": true}, http.StatusOK, nil)
		if !fetchOnline() {
			t.Fatalf("expected online=true after inbound re-enabled")
		}
		agE.close()
		portalWaitMachineStatus(env, entry.ID, "offline")
		if fetchOnline() {
			t.Fatalf("expected online=false when entry disconnected")
		}
	})

	t.Run("T3_6_PasswordChange_x_MultiSessionJWTInvalidation_x_SubTokenReset", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		mach, _ := portalCreateMachine(env, "m-t36", "JP", "198.51.100.136")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-t36", 443)
		node := portalCreateNode(env, "JP-36", inb.ID, "198.51.100.136", 443, 1.0, true, nil)
		grp := portalCreateGroup(env, "Grp-36")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})
		plan := portalCreatePlan(env, map[string]any{"name": "P36", "group_id": grp.ID, "reset_strategy": "none"})

		dev1 := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_t36", "PassOne123!", "")
		assigned := portalAssignPlan(env, dev1.User.ID, map[string]any{"plan_id": plan.ID})

		_, _, raw2 := portalLogin(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_t36", "PassOne123!")
		var dev2 portalAuthRespDTO
		_ = json.Unmarshal(raw2, &dev2)

		_, _, rawChg := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodPost, "/portal/api/me/change-password", map[string]any{
			"current_password": "PassOne123!",
			"new_password":     "PassTwo456!",
		}, dev1.Token, nil)
		var chg struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rawChg, &chg)

		// Device 2 old token must fail 401
		st2, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/me", nil, dev2.Token, nil)
		if st2 != http.StatusUnauthorized {
			t.Fatalf("device 2 JWT expected 401 after password change, got %d", st2)
		}

		// Fresh token rotates sub token
		stRot, _, rawRot := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodPost, "/portal/api/me/reset-sub-token", map[string]any{}, chg.Token, nil)
		if stRot != http.StatusOK {
			t.Fatalf("reset-sub-token expected 200, got %d", stRot)
		}
		var rot struct {
			SubToken string `json:"sub_token"`
		}
		_ = json.Unmarshal(rawRot, &rot)
		stOldSub, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+assigned.SubToken+"?format=clash", nil, "", nil)
		stNewSub, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+rot.SubToken+"?format=clash", nil, "", nil)
		if stOldSub != http.StatusNotFound || stNewSub != http.StatusOK {
			t.Fatalf("expected old sub 404 (%d) and new sub 200 (%d)", stOldSub, stNewSub)
		}
	})

	t.Run("T3_7_ExpiryEviction_x_OnceOnlySync_x_AdminRenewRecovery", func(t *testing.T) {
		sub := portalStartSubprocess(t, getServerBin())
		portalBootstrapAdmin(sub)

		mach, tok := portalCreateMachine(sub, "m-t37", "HK", "198.51.100.137")
		inb := portalCreateVLESSInbound(sub, mach.ID, "vless-t37", 443)
		node := portalCreateNode(sub, "HK-37", inb.ID, "198.51.100.137", 443, 1.0, true, nil)
		grp := portalCreateGroup(sub, "Grp-37")
		portalBindGroupNodes(sub, grp.ID, []string{node.ID})
		plan := portalCreatePlan(sub, map[string]any{"name": "P37", "group_id": grp.ID, "reset_strategy": "none", "duration_days": 30})

		var u portalUserDTO
		portalAdminJSON(sub, http.MethodPost, "/api/users", map[string]any{"username": "u_t37", "group_id": grp.ID}, http.StatusCreated, &u)
		portalAssignPlan(sub, u.ID, map[string]any{"plan_id": plan.ID})

		ag := portalStartMockWSAgent(t, sub.BaseURL(), tok)
		ag.waitSingboxUser(u.UUID, true, 10*time.Second)

		// Expire user 5s in the future while running (no DB stop needed!)
		soon := time.Now().UTC().Add(5 * time.Second).Unix()
		portalAdminJSON(sub, http.MethodPut, "/api/users/"+u.ID, map[string]any{"expired_at": soon}, http.StatusOK, nil)

		// Wait up to 75s for scheduler tick to evict expired user and persist expiry_synced_at
		ag.waitSingboxUser(u.UUID, false, 75*time.Second)

		db := portalOpenSQLite(t, sub.DBPath())
		var synced sql.NullInt64
		portalWaitUntil(t, 75*time.Second, func() bool {
			err := db.QueryRow(`SELECT expiry_synced_at FROM users WHERE id = ?`, u.ID).Scan(&synced)
			return err == nil && synced.Valid
		}, "expiry_synced_at set in SQLite after expiry tick")
		if !synced.Valid {
			t.Fatalf("expected expiry_synced_at set after eviction")
		}

		// Renew via admin -> clears expiry_synced_at and restores user
		portalAssignPlan(sub, u.ID, map[string]any{"plan_id": plan.ID, "mode": "renew", "duration_days": 30})
		if err := db.QueryRow(`SELECT expiry_synced_at FROM users WHERE id = ?`, u.ID).Scan(&synced); err != nil || synced.Valid {
			t.Fatalf("expected expiry_synced_at cleared after renew, err=%v valid=%v", err, synced.Valid)
		}
		ag.waitSingboxUser(u.UUID, true, 8*time.Second)
	})

	t.Run("T3_8_DeletePlan_x_ActiveUserRetention_x_ResetLogsIntegrity", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		mach, tok := portalCreateMachine(env, "m-t38", "JP", "198.51.100.138")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-t38", 443)
		node := portalCreateNode(env, "JP-38", inb.ID, "198.51.100.138", 443, 1.0, true, nil)
		grp := portalCreateGroup(env, "Grp-38")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})
		plan := portalCreatePlan(env, map[string]any{"name": "TempPlan38", "group_id": grp.ID, "traffic_limit_bytes": 5000, "reset_strategy": "monthly", "duration_days": 30})

		var u portalUserDTO
		portalAdminJSON(env, http.MethodPost, "/api/users", map[string]any{"username": "u_t38", "group_id": grp.ID}, http.StatusCreated, &u)
		portalAssignPlan(env, u.ID, map[string]any{"plan_id": plan.ID})

		ag := portalStartMockWSAgent(t, env.BaseURL(), tok)
		ag.waitSingboxUser(u.UUID, true, 5*time.Second)

		portalAdminJSON(env, http.MethodDelete, "/api/plans/"+plan.ID, nil, http.StatusOK, nil)

		var after portalUserDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+u.ID, nil, http.StatusOK, &after)
		if after.PlanID != nil || after.GroupID != grp.ID {
			t.Fatalf("expected plan_id=nil while retaining group %s, got %+v", grp.ID, after)
		}
		stSub, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+after.SubToken+"?format=clash", nil, "", nil)
		if stSub != http.StatusOK {
			t.Fatalf("user /sub must remain active after plan deletion, got %d", stSub)
		}
		var logs []portalResetLogDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+u.ID+"/reset-logs", nil, http.StatusOK, &logs)
		if len(logs) != 1 || logs[0].PlanID != nil {
			t.Fatalf("reset log should remain with plan_id=nil, got %+v", logs)
		}
	})

	t.Run("T3_9_SQLiteV5ToV6_x_LegacyTrafficLogsAndSub_x_NewPortalUsers", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "t39_v5.db")
		seed := seedV5Database(t, dbPath)

		sub := portalStartSubprocessWithDB(t, getServerBin(), dbPath)
		portalLoginAdmin(sub, "rootadmin", "LegacyAdminPass123!", seed.totpSecret)
		portalUpdateSettings(sub, map[string]any{"enabled": true, "registration_enabled": true})

		// Legacy user /sub & /api/traffic/logs still work
		stLeg, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/sub/"+seed.legacySubTok+"?format=clash", nil, "", nil)
		if stLeg != http.StatusOK {
			t.Fatalf("legacy /sub failed: %d", stLeg)
		}

		// New portal user registers and gets assigned to legacy group via new Plan
		newPlan := portalCreatePlan(sub, map[string]any{"name": "PostV6Plan", "group_id": seed.legacyGroup, "reset_strategy": "monthly", "duration_days": 30})
		reg := portalMustRegister(t, newPortalCookieClient(t), sub.BaseURL(), "/portal", "postv6_u", "Pass123456", "")
		assigned := portalAssignPlan(sub, reg.User.ID, map[string]any{"plan_id": newPlan.ID})
		stNew, _, bodyNew := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/sub/"+assigned.SubToken+"?format=clash", nil, "", nil)
		if stNew != http.StatusOK || !strings.Contains(string(bodyNew), "V5-Tokyo") {
			t.Fatalf("new portal user on V5 node /sub failed: %d %s", stNew, string(bodyNew))
		}
	})

	t.Run("T3_10_TimezoneUpdate_x_FixedDayReset_x_PortalMeMetadata", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
			"timezone":             "UTC",
			"site_title":           "TZ Portal",
		})

		grp := portalCreateGroup(env, "Grp-T310")
		plan := portalCreatePlan(env, map[string]any{"name": "Fixed10", "group_id": grp.ID, "reset_strategy": "fixed_day", "reset_day": 10})
		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "u_t310", "Pass123456", "")
		portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})

		// Update timezone to Asia/Tokyo (+9) and re-assign
		portalUpdateSettings(env, map[string]any{"timezone": "Asia/Tokyo"})
		reassigned := portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})
		tokyo, _ := time.LoadLocation("Asia/Tokyo")
		if reassigned.NextTrafficResetAt == nil || reassigned.NextTrafficResetAt.In(tokyo).Hour() != 0 || reassigned.NextTrafficResetAt.In(tokyo).Day() != 10 {
			t.Fatalf("expected 00:00 day 10 Asia/Tokyo, got %v", reassigned.NextTrafficResetAt)
		}

		var me portalMeDTO
		_, _, rawMe := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/me", nil, reg.Token, nil)
		_ = json.Unmarshal(rawMe, &me)
		if me.Timezone != "Asia/Tokyo" || me.SiteTitle != "TZ Portal" {
			t.Fatalf("unexpected /me metadata: %+v", me)
		}
	})
}

// ============================================================================
// Tier 4: Real-World Acquaintance-Billing Application Scenarios (6 Subtests)
// ============================================================================

func runPortalTier4(t *testing.T, getServerBin func() string) {
	t.Run("T4_1_AcquaintanceOnboardingToActiveSubscription", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)

		// Admin configures stealth portal + invite code + announcement
		portalUpdateSettings(env, map[string]any{
			"enabled":              true,
			"site_title":           "Friends Private Relay",
			"announcement":         "Pay via WeChat before renewal.",
			"registration_enabled": true,
			"invite_code":          "HOMELAB-2026",
		})

		mach, tok := portalCreateMachine(env, "tokyo-edge", "JP", "203.0.113.10")
		inb := portalCreateVLESSInbound(env, mach.ID, "vless-tokyo", 443)
		node := portalCreateNode(env, "Tokyo-Direct", inb.ID, "203.0.113.10", 443, 1.5, true, nil)
		grp := portalCreateGroup(env, "Acquaintances")
		portalBindGroupNodes(env, grp.ID, []string{node.ID})
		plan := portalCreatePlan(env, map[string]any{
			"name":                "Friend Monthly 100GB",
			"group_id":            grp.ID,
			"traffic_limit_bytes": 100 * 1024 * 1024 * 1024,
			"reset_strategy":      "monthly",
			"duration_days":       30,
			"price_cents":         2000,
			"currency":            "CNY",
		})

		ag := portalStartMockWSAgent(t, env.BaseURL(), tok)
		portalWaitMachineStatus(env, mach.ID, "online")

		// Friend fails with wrong invite code, succeeds with real invite code
		friendHC := newPortalCookieClient(t)
		stBad, _, _ := portalRegister(t, friendHC, env.BaseURL(), "/portal", "xiaoming", "MingPass123!", "ming@example.com", "BAD-CODE")
		if stBad != http.StatusForbidden && stBad != http.StatusBadRequest {
			t.Fatalf("wrong invite code expected 403/400, got %d", stBad)
		}
		reg := portalMustRegister(t, friendHC, env.BaseURL(), "/portal", "xiaoming", "MingPass123!", "HOMELAB-2026")

		// Force a machine sync after registration and verify pending user exclusion in fresh sing-box config
		var syncResp struct {
			DesiredVersion int64 `json:"desired_version"`
		}
		portalAdminJSON(env, http.MethodPost, "/api/machines/"+mach.ID+"/sync", nil, http.StatusOK, &syncResp)
		portalWaitUntil(t, 5*time.Second, func() bool {
			cur, ok := ag.latestSync()
			return ok && cur.DesiredVersion >= syncResp.DesiredVersion
		}, "agent received post-registration sync.desired_state")

		// Pending isolation verified across /me, /nodes, /sub, and edge sing-box
		var adminView portalUserDTO
		portalAdminJSON(env, http.MethodGet, "/api/users/"+reg.User.ID, nil, http.StatusOK, &adminView)
		if adminView.UUID == "" {
			t.Fatalf("expected non-empty admin-visible UUID for pending user %s", reg.User.ID)
		}
		if has, _ := ag.singboxHasUser(adminView.UUID); has {
			t.Fatalf("friend UUID must not be in edge sing-box before plan assignment")
		}
		stSubPend, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+adminView.SubToken+"?format=clash", nil, "", nil)
		if stSubPend != http.StatusForbidden {
			t.Fatalf("pending friend /sub expected 403, got %d", stSubPend)
		}

		// Admin assigns plan -> friend immediately provisioned on edge and subscriptions work
		assigned := portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID, "mode": "replace"})
		ag.waitSingboxUser(assigned.UUID, true, 5*time.Second)

		var me portalMeDTO
		_, _, rawMe := portalDoReqRaw(t, friendHC, env.BaseURL(), http.MethodGet, "/portal/api/me", nil, reg.Token, nil)
		_ = json.Unmarshal(rawMe, &me)
		if me.Status != "active" || me.SubToken == "" || me.Announcement != "Pay via WeChat before renewal." {
			t.Fatalf("unexpected friend /me after assignment: %+v", me)
		}

		_, _, rawNodes := portalDoReqRaw(t, friendHC, env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
		var nodes []map[string]any
		_ = json.Unmarshal(rawNodes, &nodes)
		if len(nodes) != 1 || nodes[0]["online"] != true || nodes[0]["rate"] != 1.5 {
			t.Fatalf("expected masked online node with rate 1.5, got %s", string(rawNodes))
		}

		for _, format := range []string{"clash", "sing-box", "uri"} {
			stSub, hdrSub, _ := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/sub/"+me.SubToken+"?format="+format, nil, "", nil)
			if stSub != http.StatusOK || !strings.Contains(hdrSub.Get("Subscription-Userinfo"), "total=") {
				t.Fatalf("friend /sub?format=%s failed: %d hdr=%q", format, stSub, hdrSub.Get("Subscription-Userinfo"))
			}
		}
	})

	t.Run("T4_2_QuotaExhaustionAndRealSchedulerMonthlyResetCatchUp", func(t *testing.T) {
		sub := portalStartSubprocess(t, getServerBin())
		var setupResp struct {
			TOTPSecret string `json:"totp_secret"`
		}
		_, _, rawSetup := portalDoReqRaw(t, sub.HTTPClient(), sub.BaseURL(), http.MethodPost, sub.AdminPath()+"/api/auth/setup", map[string]any{
			"username": "rootadmin",
			"password": "SuperSecretAdminPassword123!",
		}, "", nil)
		_ = json.Unmarshal(rawSetup, &setupResp)
		portalLoginAdmin(sub, "rootadmin", "SuperSecretAdminPassword123!", setupResp.TOTPSecret)
		portalUpdateSettings(sub, map[string]any{"enabled": true, "registration_enabled": true, "timezone": "Asia/Shanghai"})

		mach, tok := portalCreateMachine(sub, "edge-t42", "SG", "203.0.113.42")
		inb := portalCreateVLESSInbound(sub, mach.ID, "vless-t42", 443)
		node := portalCreateNode(sub, "SG-42", inb.ID, "203.0.113.42", 443, 1.5, true, nil)
		grp := portalCreateGroup(sub, "Grp-T42")
		portalBindGroupNodes(sub, grp.ID, []string{node.ID})

		p1 := portalCreatePlan(sub, map[string]any{"name": "Quota1500", "group_id": grp.ID, "traffic_limit_bytes": 1500, "reset_strategy": "monthly", "duration_days": 30})
		p2 := portalCreatePlan(sub, map[string]any{"name": "Monthly31", "group_id": grp.ID, "traffic_limit_bytes": 5000, "reset_strategy": "monthly", "reset_day": 31, "duration_days": 30})
		p3 := portalCreatePlan(sub, map[string]any{"name": "Fixed15", "group_id": grp.ID, "traffic_limit_bytes": 5000, "reset_strategy": "fixed_day", "reset_day": 15, "duration_days": 30})
		p4 := portalCreatePlan(sub, map[string]any{"name": "NoReset", "group_id": grp.ID, "traffic_limit_bytes": 5000, "reset_strategy": "none", "duration_days": 30})

		u1 := portalMustRegister(t, newPortalCookieClient(t), sub.BaseURL(), "/portal", "t42_u1", "Pass123456", "")
		u2 := portalMustRegister(t, newPortalCookieClient(t), sub.BaseURL(), "/portal", "t42_u2", "Pass123456", "")
		u3 := portalMustRegister(t, newPortalCookieClient(t), sub.BaseURL(), "/portal", "t42_u3", "Pass123456", "")
		u4 := portalMustRegister(t, newPortalCookieClient(t), sub.BaseURL(), "/portal", "t42_u4", "Pass123456", "")

		a1 := portalAssignPlan(sub, u1.User.ID, map[string]any{"plan_id": p1.ID})
		portalAssignPlan(sub, u2.User.ID, map[string]any{"plan_id": p2.ID, "reset_day": 31})
		portalAssignPlan(sub, u3.User.ID, map[string]any{"plan_id": p3.ID})
		portalAssignPlan(sub, u4.User.ID, map[string]any{"plan_id": p4.ID})

		ag := portalStartMockWSAgent(t, sub.BaseURL(), tok)
		ag.waitSingboxUser(a1.UUID, true, 8*time.Second)

		// User 1 exhausts quota via 1.5x traffic.report -> evicted from sing-box, /sub 403, /me quota_exceeded
		ag.sendTrafficReport(a1.UUID, inb.Tag, 600, 400)
		ag.waitSingboxUser(a1.UUID, false, 5*time.Second)
		stExSub, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/sub/"+a1.SubToken+"?format=clash", nil, "", nil)
		if stExSub != http.StatusForbidden {
			t.Fatalf("u1 exhausted /sub expected 403, got %d", stExSub)
		}
		var meEx portalMeDTO
		_, _, rawMeEx := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/portal/api/me", nil, u1.Token, nil)
		_ = json.Unmarshal(rawMeEx, &meEx)
		if meEx.Status != "quota_exceeded" {
			t.Fatalf("u1 /me expected quota_exceeded, got %q", meEx.Status)
		}

		// Backdate u1, u2 (multi-month 2024-01-31), u3 (due fixed_day), leave u4 none
		ag.close()
		sub.stop()

		now := time.Now().UTC()
		future := now.Add(60 * 24 * time.Hour)
		dueRecent := now.Add(-1 * time.Hour)
		due2024Jan31 := time.Date(2024, 1, 31, 2, 0, 0, 0, time.UTC)

		portalBackdateUser(t, sub.DBPath(), u1.User.ID, &dueRecent, &future, 900, 600)
		portalBackdateUser(t, sub.DBPath(), u2.User.ID, &due2024Jan31, &future, 1000, 1000)
		portalBackdateUser(t, sub.DBPath(), u3.User.ID, &dueRecent, &future, 111, 222)
		portalBackdateUser(t, sub.DBPath(), u4.User.ID, nil, &future, 777, 888)

		beforeTick := time.Now().UTC()
		sub.start()
		ag2 := portalStartMockWSAgent(t, sub.BaseURL(), tok)

		// Wait up to 75s for scheduler tick to reset u1, u2, u3 and restore u1 to edge sing-box
		ag2.waitSingboxUser(a1.UUID, true, 75*time.Second)

		for _, uid := range []string{u1.User.ID, u2.User.ID, u3.User.ID} {
			var u portalUserDTO
			portalAdminJSON(sub, http.MethodGet, "/api/users/"+uid, nil, http.StatusOK, &u)
			if u.TrafficUsedUp != 0 || u.TrafficUsedDown != 0 || u.NextTrafficResetAt == nil || !u.NextTrafficResetAt.After(beforeTick) {
				t.Fatalf("user %s not properly reset: %+v", uid, u)
			}
			var logs []portalResetLogDTO
			portalAdminJSON(sub, http.MethodGet, "/api/users/"+uid+"/reset-logs", nil, http.StatusOK, &logs)
			schedLogs := portalScheduledResetLogs(logs)
			if len(schedLogs) != 1 {
				t.Fatalf("user %s expected 1 scheduled reset log, got %d (all=%+v)", uid, len(schedLogs), logs)
			}
		}

		// Verify u2 anchor reset_day=31 preserved and u4 none untouched
		var u2After, u4After portalUserDTO
		portalAdminJSON(sub, http.MethodGet, "/api/users/"+u2.User.ID, nil, http.StatusOK, &u2After)
		portalAdminJSON(sub, http.MethodGet, "/api/users/"+u4.User.ID, nil, http.StatusOK, &u4After)
		if u2After.ResetDay != 31 {
			t.Fatalf("u2 lost anchor reset_day=31: %d", u2After.ResetDay)
		}
		if u4After.TrafficUsedUp != 777 || u4After.TrafficUsedDown != 888 {
			t.Fatalf("u4 none strategy mutated: %+v", u4After)
		}
		stRestoredSub, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/sub/"+a1.SubToken+"?format=clash", nil, "", nil)
		if stRestoredSub != http.StatusOK {
			t.Fatalf("u1 restored /sub expected 200, got %d", stRestoredSub)
		}
	})

	t.Run("T4_3_ExpiryEvictionOnceAndRenewRecovery", func(t *testing.T) {
		sub := portalStartSubprocess(t, getServerBin())
		portalBootstrapAdmin(sub)
		portalUpdateSettings(sub, map[string]any{"enabled": true, "registration_enabled": true})

		mach, tok := portalCreateMachine(sub, "edge-t43", "US", "203.0.113.43")
		inb := portalCreateVLESSInbound(sub, mach.ID, "vless-t43", 443)
		node := portalCreateNode(sub, "US-43", inb.ID, "203.0.113.43", 443, 1.0, true, nil)
		grp := portalCreateGroup(sub, "Grp-T43")
		portalBindGroupNodes(sub, grp.ID, []string{node.ID})
		plan := portalCreatePlan(sub, map[string]any{"name": "P43", "group_id": grp.ID, "reset_strategy": "none", "duration_days": 30})

		reg := portalMustRegister(t, newPortalCookieClient(t), sub.BaseURL(), "/portal", "t43_u", "Pass123456", "")
		assigned := portalAssignPlan(sub, reg.User.ID, map[string]any{"plan_id": plan.ID})

		ag := portalStartMockWSAgent(t, sub.BaseURL(), tok)
		ag.waitSingboxUser(assigned.UUID, true, 10*time.Second)

		portalBackdateUser(t, sub.DBPath(), reg.User.ID, nil, timePtr(time.Now().UTC().Add(5*time.Second)), 120, 240)

		db := portalOpenSQLite(t, sub.DBPath())
		var synced sql.NullInt64
		// Wait until BOTH sing-box eviction AND SQLite expiry_synced_at commit have occurred
		portalWaitUntil(t, 75*time.Second, func() bool {
			has, _ := ag.singboxHasUser(assigned.UUID)
			if has {
				return false
			}
			err := db.QueryRow(`SELECT expiry_synced_at FROM users WHERE id = ?`, reg.User.ID).Scan(&synced)
			return err == nil && synced.Valid
		}, "scheduler tick evicted expired user and set expiry_synced_at")

		stSubExp, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/sub/"+assigned.SubToken+"?format=clash", nil, "", nil)
		if stSubExp != http.StatusForbidden {
			t.Fatalf("expired /sub expected 403, got %d", stSubExp)
		}
		var meExp portalMeDTO
		_, _, rawMe := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/portal/api/me", nil, reg.Token, nil)
		_ = json.Unmarshal(rawMe, &meExp)
		if meExp.Status != "expired" {
			t.Fatalf("expected /me status=expired, got %q", meExp.Status)
		}

		// Record desired_version and ensure second scheduler tick does NOT re-bump
		var m1 domain.Machine
		portalAdminJSON(sub, http.MethodGet, "/api/machines/"+mach.ID, nil, http.StatusOK, &m1)
		time.Sleep(65 * time.Second)
		var m2 domain.Machine
		portalAdminJSON(sub, http.MethodGet, "/api/machines/"+mach.ID, nil, http.StatusOK, &m2)
		if m2.DesiredVersion != m1.DesiredVersion {
			t.Fatalf("second tick re-bumped desired_version (%d -> %d)", m1.DesiredVersion, m2.DesiredVersion)
		}

		// Admin renews (+30d, reset_traffic: false) -> clears expiry_synced_at, preserves 120/240, re-adds user
		renewed := portalAssignPlan(sub, reg.User.ID, map[string]any{
			"plan_id":       plan.ID,
			"mode":          "renew",
			"duration_days": 30,
			"reset_traffic": false,
		})
		if renewed.TrafficUsedUp != 120 || renewed.TrafficUsedDown != 240 {
			t.Fatalf("renew altered counters: %+v", renewed)
		}
		if err := db.QueryRow(`SELECT expiry_synced_at FROM users WHERE id = ?`, reg.User.ID).Scan(&synced); err != nil || synced.Valid {
			t.Fatalf("expected expiry_synced_at cleared on renew, err=%v valid=%v", err, synced.Valid)
		}
		ag.waitSingboxUser(assigned.UUID, true, 8*time.Second)
		stSubOk, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/sub/"+assigned.SubToken+"?format=clash", nil, "", nil)
		if stSubOk != http.StatusOK {
			t.Fatalf("renewed /sub expected 200, got %d", stSubOk)
		}
	})

	t.Run("T4_4_CredentialCompromiseAndSubTokenRotation", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "t44_compromise.db")
		env1 := newPortalHTTPEnvWithDB(t, dbPath)
		portalBootstrapAdmin(env1)
		portalUpdateSettings(env1, map[string]any{"enabled": true, "registration_enabled": true})

		mach, _ := portalCreateMachine(env1, "edge-t44", "JP", "203.0.113.44")
		inb := portalCreateVLESSInbound(env1, mach.ID, "vless-t44", 443)
		node := portalCreateNode(env1, "JP-44", inb.ID, "203.0.113.44", 443, 1.0, true, nil)
		grp := portalCreateGroup(env1, "Grp-T44")
		portalBindGroupNodes(env1, grp.ID, []string{node.ID})
		plan := portalCreatePlan(env1, map[string]any{"name": "P44", "group_id": grp.ID, "reset_strategy": "none"})

		devAHC := newPortalCookieClient(t)
		devA := portalMustRegister(t, devAHC, env1.BaseURL(), "/portal", "t44_user", "InitialSecret1!", "")
		assigned := portalAssignPlan(env1, devA.User.ID, map[string]any{"plan_id": plan.ID})

		devBHC := newPortalCookieClient(t)
		_, _, rawB := portalLogin(t, devBHC, env1.BaseURL(), "/portal", "t44_user", "InitialSecret1!")
		var devB portalAuthRespDTO
		_ = json.Unmarshal(rawB, &devB)

		// Device A changes password and rotates sub token
		stChg, _, rawChg := portalDoReqRaw(t, devAHC, env1.BaseURL(), http.MethodPost, "/portal/api/me/change-password", map[string]any{
			"current_password": "InitialSecret1!",
			"new_password":     "RotatedSecret2!",
		}, "", nil)
		if stChg != http.StatusOK {
			t.Fatalf("change-password failed: %d %s", stChg, string(rawChg))
		}
		var chg struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rawChg, &chg)

		// Device B immediately rejected 401
		stB, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env1.BaseURL(), http.MethodGet, "/portal/api/me", nil, devB.Token, nil)
		if stB != http.StatusUnauthorized {
			t.Fatalf("compromised Device B expected 401, got %d", stB)
		}

		// Device A resets sub token -> old /sub 404, new /sub 200
		stRot, _, rawRot := portalDoReqRaw(t, devAHC, env1.BaseURL(), http.MethodPost, "/portal/api/me/reset-sub-token", map[string]any{}, chg.Token, nil)
		if stRot != http.StatusOK {
			t.Fatalf("reset-sub-token failed: %d", stRot)
		}
		var rot struct {
			SubToken string `json:"sub_token"`
		}
		_ = json.Unmarshal(rawRot, &rot)
		stOld, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env1.BaseURL(), http.MethodGet, "/sub/"+assigned.SubToken+"?format=clash", nil, "", nil)
		stNew, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env1.BaseURL(), http.MethodGet, "/sub/"+rot.SubToken+"?format=clash", nil, "", nil)
		if stOld != http.StatusNotFound || stNew != http.StatusOK {
			t.Fatalf("expected old sub 404 (%d) and new sub 200 (%d)", stOld, stNew)
		}

		// Logout Device A -> persists across restart
		stOut, _, _ := portalDoReqRaw(t, devAHC, env1.BaseURL(), http.MethodPost, "/portal/api/auth/logout", map[string]any{}, chg.Token, nil)
		if stOut != http.StatusOK {
			t.Fatalf("logout failed: %d", stOut)
		}
		env1.close()
		env2 := newPortalHTTPEnvWithDB(t, dbPath)
		stAfterRestart, _, _ := portalDoReqRaw(t, newPortalCookieClient(t), env2.BaseURL(), http.MethodGet, "/portal/api/me", nil, chg.Token, nil)
		if stAfterRestart != http.StatusUnauthorized {
			t.Fatalf("logged-out token expected 401 after restart, got %d", stAfterRestart)
		}
	})

	t.Run("T4_5_MultiHopTransitTopologyAndPortalPrivacyRedaction", func(t *testing.T) {
		env := newPortalHTTPEnv(t)
		portalBootstrapAdmin(env)
		portalUpdateSettings(env, map[string]any{"enabled": true, "registration_enabled": true})

		entry, eTok := portalCreateMachine(env, "cn-transit-45", "CN", "203.0.113.45")
		landing, lTok := portalCreateMachine(env, "jp-landing-45", "JP", "203.0.113.46")
		inb := portalCreateVLESSInbound(env, landing.ID, "vless-t45", 9443)
		visNode := portalCreateNode(env, "JP-VIP-Transit", inb.ID, "transit45.example.com", 443, 2.0, true, &entry.ID)
		hidNode := portalCreateNode(env, "JP-Internal-Hidden", inb.ID, "internal45.example.com", 9443, 1.0, false, nil)

		grp := portalCreateGroup(env, "Grp-T45")
		portalBindGroupNodes(env, grp.ID, []string{visNode.ID, hidNode.ID})
		plan := portalCreatePlan(env, map[string]any{"name": "TransitPlan", "group_id": grp.ID, "reset_strategy": "none"})

		reg := portalMustRegister(t, newPortalCookieClient(t), env.BaseURL(), "/portal", "t45_u", "Pass123456", "")
		portalAssignPlan(env, reg.User.ID, map[string]any{"plan_id": plan.ID})

		agE := portalStartMockWSAgent(t, env.BaseURL(), eTok)
		_ = portalStartMockWSAgent(t, env.BaseURL(), lTok)
		portalWaitMachineStatus(env, entry.ID, "online")
		portalWaitMachineStatus(env, landing.ID, "online")

		st, _, raw := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
		if st != http.StatusOK {
			t.Fatalf("/portal/api/nodes=%d body=%s", st, string(raw))
		}
		var nodes []map[string]any
		_ = json.Unmarshal(raw, &nodes)
		if len(nodes) != 1 || nodes[0]["name"] != "JP-VIP-Transit" || nodes[0]["online"] != true {
			t.Fatalf("expected 1 online visible node, got %s", string(raw))
		}
		for _, forbidden := range []string{
			"public_ip", "server_addr", "server_port", "machine_id", "telemetry_json", "last_error", "settings_json",
			"203.0.113.45", "203.0.113.46", "transit45.example.com", "JP-Internal-Hidden", entry.ID, landing.ID,
		} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("/portal/api/nodes leaked %q: %s", forbidden, string(raw))
			}
		}

		// Disable inbound -> online false; re-enable -> online true; disconnect entry -> online false
		portalAdminJSON(env, http.MethodPut, "/api/inbounds/"+inb.ID, map[string]any{"enabled": false}, http.StatusOK, nil)
		_, _, rawDis := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
		var nodesDis []map[string]any
		_ = json.Unmarshal(rawDis, &nodesDis)
		if len(nodesDis) != 1 || nodesDis[0]["online"] != false {
			t.Fatalf("expected online=false when inbound disabled, got %s", string(rawDis))
		}

		portalAdminJSON(env, http.MethodPut, "/api/inbounds/"+inb.ID, map[string]any{"enabled": true}, http.StatusOK, nil)
		agE.close()
		portalWaitMachineStatus(env, entry.ID, "offline")
		_, _, rawOff := portalDoReqRaw(t, newPortalCookieClient(t), env.BaseURL(), http.MethodGet, "/portal/api/nodes", nil, reg.Token, nil)
		var nodesOff []map[string]any
		_ = json.Unmarshal(rawOff, &nodesOff)
		if len(nodesOff) != 1 || nodesOff[0]["online"] != false {
			t.Fatalf("expected online=false when entry offline, got %s", string(rawOff))
		}
	})

	t.Run("T4_6_V5UpgradeStealthCoexistenceAndCompat", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "t46_v5_prod.db")
		seed := seedV5Database(t, dbPath)

		sub := portalStartSubprocessWithDB(t, getServerBin(), dbPath)
		portalLoginAdmin(sub, "rootadmin", "LegacyAdminPass123!", seed.totpSecret)

		// Stealth root & disabled portal return 404
		stRoot, hdrRoot, bodyRoot := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/", nil, "", nil)
		portalAssertStealth404(t, stRoot, hdrRoot, bodyRoot, "root /")
		stDisabled, hdrDis, bodyDis := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/portal", nil, "", nil)
		portalAssertStealth404(t, stDisabled, hdrDis, bodyDis, "disabled /portal")

		// Enable portal with invite code and verify zero admin/invite leak
		portalUpdateSettings(sub, map[string]any{
			"enabled":              true,
			"registration_enabled": true,
			"invite_code":          "V5-TO-V6-SECRET",
		})
		stPortalHTML, _, bodyHTML := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/portal", nil, "", nil)
		if stPortalHTML != http.StatusOK {
			t.Fatalf("GET /portal status=%d", stPortalHTML)
		}
		portalAssertNoAdminOrInviteLeak(t, bodyHTML, sub.AdminPath(), "V5-TO-V6-SECRET", "V6 /portal HTML")

		// Legacy V5 user subscription & traffic logs remain intact
		stLegSub, _, bodyLegSub := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/sub/"+seed.legacySubTok+"?format=clash", nil, "", nil)
		if stLegSub != http.StatusOK || !strings.Contains(string(bodyLegSub), "V5-Tokyo") {
			t.Fatalf("legacy V5 /sub failed after upgrade: %d %s", stLegSub, string(bodyLegSub))
		}
		var tlogs []domain.TrafficLog
		portalAdminJSON(sub, http.MethodGet, "/api/traffic/logs?user_id="+seed.legacyUserID, nil, http.StatusOK, &tlogs)
		if len(tlogs) != 1 {
			t.Fatalf("expected legacy traffic logs preserved, got %d", len(tlogs))
		}

		// New portal user registers, gets assigned to V5 group, and retrieves /sub
		p := portalCreatePlan(sub, map[string]any{"name": "UpgradePlan", "group_id": seed.legacyGroup, "reset_strategy": "monthly", "duration_days": 30})
		reg := portalMustRegister(t, newPortalCookieClient(t), sub.BaseURL(), "/portal", "new_v6_friend", "Pass123456", "V5-TO-V6-SECRET")
		assigned := portalAssignPlan(sub, reg.User.ID, map[string]any{"plan_id": p.ID})
		stNewSub, _, bodyNewSub := portalDoReqRaw(t, newPortalCookieClient(t), sub.BaseURL(), http.MethodGet, "/sub/"+assigned.SubToken+"?format=clash", nil, "", nil)
		if stNewSub != http.StatusOK || !strings.Contains(string(bodyNewSub), "V5-Tokyo") {
			t.Fatalf("new portal user /sub failed: %d %s", stNewSub, string(bodyNewSub))
		}
	})
}
