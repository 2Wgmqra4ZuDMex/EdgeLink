package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"edgelink/internal/agent/dnsmgr"
	"edgelink/internal/agent/firewall"
	"edgelink/internal/agent/nettune"
	"edgelink/internal/agent/nginx"
	"edgelink/internal/agent/tunnel"
	"edgelink/internal/agent/updater"
	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
)

const (
	defaultAgentVersion      = "edgelink-agent/0.1.0"
	defaultHeartbeatInterval = 15 * time.Second
	defaultTrafficInterval   = 30 * time.Second
	defaultMaxPendingReports = 1024
	defaultReconnectMin      = 1 * time.Second
	defaultReconnectMax      = 30 * time.Second
	authWelcomeTimeout       = 15 * time.Second
)

// LocalState represents the agent's persisted offline autonomy state in state.json.
type LocalState struct {
	MachineID      string                          `json:"machine_id"`
	AppliedVersion int64                           `json:"applied_version"`
	SingboxSHA256  string                          `json:"singbox_sha256"`
	NginxSHA256    string                          `json:"nginx_sha256,omitempty"`
	DNSSHA256      string                          `json:"dns_sha256,omitempty"`
	NetTuneSHA256  string                          `json:"net_tune_sha256,omitempty"`
	CertsSHA256    string                          `json:"certs_sha256,omitempty"`
	PortHops       []protocol.DesiredPortHop       `json:"port_hops,omitempty"`
	Tunnels        []protocol.DesiredTunnel        `json:"tunnels,omitempty"`
	SingboxConfig  json.RawMessage                 `json:"singbox_config,omitempty"`
	PendingTraffic []protocol.TrafficReportPayload `json:"pending_traffic,omitempty"`

	// Certificate batch from an Nginx reload ahead of the applied version.
	NginxCertsSHA256 string                                   `json:"nginx_certs_sha256,omitempty"`
	NginxAutoLogs    map[string]nginx.AutoBlacklistLogBinding `json:"nginx_auto_logs,omitempty"`

	// Local DNS method actually in effect. DNSSHA256 is the effective file
	// digest; DNSBaseSHA256 is the Center Node template digest.
	DNSBaseSHA256     string   `json:"dns_base_sha256,omitempty"`
	DNSMethod         string   `json:"dns_method,omitempty"`
	DNSChoiceReason   string   `json:"dns_choice_reason,omitempty"`
	DNSAppliedOptions []string `json:"dns_applied_options,omitempty"`
	DNSOmittedOptions []string `json:"dns_omitted_options,omitempty"`
}

// OpsExecutor handles ephemeral Web PTY and reverse SSH operations sessions.
type OpsExecutor interface {
	HandleOpen(ctx context.Context, payload protocol.OpsSessionOpenPayload)
	HandleClose(payload protocol.OpsSessionClosePayload)
	CloseAll()
}

// Config configures an edge agent Client.
type Config struct {
	ServerURL          string
	MachineToken       string
	StatePath          string
	DataDir            string
	AgentVersion       string
	Hostname           string
	HeartbeatInterval  time.Duration // > 0 overrides auth.welcome.heartbeat_interval_sec
	TrafficInterval    time.Duration
	MaxPendingReports  int
	ReconnectMin       time.Duration
	ReconnectMax       time.Duration
	Dialer             *websocket.Dialer
	TLSConfig          *tls.Config
	Firewall           firewall.PortHopManager
	Nginx              nginx.Manager
	NginxLogDirs       []string
	CertDir            string
	DNS                dnsmgr.Manager
	NetTune            nettune.Manager
	Tunnel             tunnel.Manager
	Ops                OpsExecutor
	Updater            updater.Updater
	TelemetryCollector func(context.Context) protocol.HeartbeatTelemetryPayload
	Logger             *log.Logger
}

type versionProvider interface {
	Version(context.Context) string
}

// Client manages the edge agent's state.json autonomy, WebSocket lifecycle,
// desired-state reconciliation, telemetry, and buffered traffic reporting.
type Client struct {
	cfg           Config
	wsURL         string
	stateDir      string
	statePath     string
	driver        domain.CoreDriver
	firewall      firewall.PortHopManager
	nginx         nginx.Manager
	nginxLogDirs  []string
	certDir       string
	dnsMgr        dnsmgr.Manager
	netTuneMgr    nettune.Manager
	tunnelMgr     tunnel.Manager
	ops           OpsExecutor
	updater       updater.Updater
	logger        *log.Logger
	startedAt     time.Time
	explicitHB    bool
	dialer        *websocket.Dialer
	telemetryFunc func(context.Context) protocol.HeartbeatTelemetryPayload

	stateMu  sync.Mutex
	state    LocalState
	inFlight map[string]struct{}

	connMu     sync.Mutex
	activeConn *websocket.Conn
	sendCh     chan []byte

	lifecycleMu sync.Mutex
	runCtx      context.Context
	runCancel   context.CancelFunc
	runDone     chan struct{}
	closed      bool

	// Automatic local DNS selection (dns_auto_v1). dnsOpMu serializes every
	// DNS manager operation; dnsMu guards the fields below it.
	dnsAuto         dnsmgr.AutoResolver
	dnsOpMu         sync.Mutex
	dnsMu           sync.Mutex
	dnsPeerAuto     bool
	dnsSession      uint64
	dnsEpoch        uint64
	dnsSeq          uint64
	dnsReport       *protocol.DNSCheckReport
	dnsFail         *dnsFailure
	dnsJobCh        chan dnsJob
	dnsJobKind      string
	dnsJobCancel    context.CancelFunc
	dnsJobDone      chan struct{}
	dnsLastTrial    dnsTrial
	dnsFailLog      dnsFailureLogState
	dnsLastApplyAt  time.Time
	dnsCompatLogged bool
	dnsInterval     time.Duration
	dnsInitialDelay time.Duration
	// dnsReloadYieldWait bounds reload_dns waiting for a cancelled check.
	dnsReloadYieldWait time.Duration
	now                func() time.Time
}

// ResolveStatePaths normalizes StatePath and StateDir into concrete (dir, file) paths.
// If statePath is dir-like (existing directory, trailing slash, or lacks .json extension),
// stateFile resolves to filepath.Join(statePath, "state.json").
func ResolveStatePaths(statePath, stateDir string) (dir string, file string) {
	sp := strings.TrimSpace(statePath)
	sd := strings.TrimSpace(stateDir)

	if sp != "" {
		hasTrailingSep := strings.HasSuffix(sp, "/") || strings.HasSuffix(sp, `\`)
		info, err := os.Stat(sp)
		isExistingDir := err == nil && info.IsDir()
		hasJSONExt := strings.EqualFold(filepath.Ext(sp), ".json")
		if hasTrailingSep || isExistingDir || !hasJSONExt {
			dir = filepath.Clean(sp)
			file = filepath.Join(dir, "state.json")
			return dir, file
		}
		file = filepath.Clean(sp)
		if sd != "" {
			dir = filepath.Clean(sd)
		} else {
			dir = filepath.Dir(file)
		}
		return dir, file
	}

	if sd != "" {
		dir = filepath.Clean(sd)
		file = filepath.Join(dir, "state.json")
		return dir, file
	}

	dir = filepath.Join(".", "data", "agent")
	file = filepath.Join(dir, "state.json")
	return dir, file
}

// NormalizeWSURL converts http(s):// URLs to ws(s):// and appends /agent/ws only if missing.
func NormalizeWSURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: server url must not be empty", domain.ErrInvalidInput)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: parse server url: %v", domain.ErrInvalidInput, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("%w: unsupported server url scheme %q", domain.ErrInvalidInput, u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("%w: server url missing host", domain.ErrInvalidInput)
	}
	p := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(p, "/agent/ws") {
		p += "/agent/ws"
	}
	u.Path = p
	return u.String(), nil
}

// NewClient constructs a Client bound to driver.
func NewClient(cfg Config, driver domain.CoreDriver) (*Client, error) {
	if driver == nil {
		return nil, fmt.Errorf("%w: core driver must not be nil", domain.ErrInvalidInput)
	}
	wsURL, err := NormalizeWSURL(cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.MachineToken) == "" {
		return nil, fmt.Errorf("%w: machine token must not be empty", domain.ErrInvalidInput)
	}

	stateDir, statePath := ResolveStatePaths(cfg.StatePath, cfg.DataDir)
	explicitHB := cfg.HeartbeatInterval > 0
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = defaultHeartbeatInterval
	}
	if cfg.TrafficInterval <= 0 {
		cfg.TrafficInterval = defaultTrafficInterval
	}
	if cfg.MaxPendingReports <= 0 {
		cfg.MaxPendingReports = defaultMaxPendingReports
	}
	if cfg.ReconnectMin <= 0 {
		cfg.ReconnectMin = defaultReconnectMin
	}
	if cfg.ReconnectMax <= 0 {
		cfg.ReconnectMax = defaultReconnectMax
	}
	if cfg.ReconnectMax < cfg.ReconnectMin {
		cfg.ReconnectMax = cfg.ReconnectMin
	}
	if strings.TrimSpace(cfg.AgentVersion) == "" {
		cfg.AgentVersion = defaultAgentVersion
	}
	if strings.TrimSpace(cfg.Hostname) == "" {
		if h, herr := os.Hostname(); herr == nil && h != "" {
			cfg.Hostname = h
		} else {
			cfg.Hostname = "unknown"
		}
	}

	dialer := cfg.Dialer
	if dialer == nil {
		d := *websocket.DefaultDialer
		d.HandshakeTimeout = 10 * time.Second
		if cfg.TLSConfig != nil {
			d.TLSClientConfig = cfg.TLSConfig.Clone()
		}
		dialer = &d
	} else if cfg.TLSConfig != nil {
		cp := *dialer
		cp.TLSClientConfig = cfg.TLSConfig.Clone()
		dialer = &cp
	}

	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	c := &Client{
		cfg:          cfg,
		wsURL:        wsURL,
		stateDir:     stateDir,
		statePath:    statePath,
		driver:       driver,
		firewall:     cfg.Firewall,
		nginx:        cfg.Nginx,
		nginxLogDirs: append([]string(nil), cfg.NginxLogDirs...),
		certDir:      strings.TrimSpace(cfg.CertDir),
		dnsMgr:       cfg.DNS,
		netTuneMgr:   cfg.NetTune,
		tunnelMgr:    cfg.Tunnel,
		ops:          cfg.Ops,
		updater:      cfg.Updater,
		logger:       logger,
		startedAt:    time.Now(),
		explicitHB:   explicitHB,
		dialer:       dialer,
		inFlight:     make(map[string]struct{}),
	}
	if cfg.TelemetryCollector != nil {
		c.telemetryFunc = cfg.TelemetryCollector
	} else {
		c.telemetryFunc = c.defaultTelemetry
	}
	if auto, ok := cfg.DNS.(dnsmgr.AutoResolver); ok && cfg.DNS != nil {
		c.dnsAuto = auto
	}
	c.dnsInterval = defaultDNSCheckInterval
	c.dnsInitialDelay = defaultDNSCheckInitialDelay
	c.dnsReloadYieldWait = defaultDNSReloadYieldWait
	c.now = time.Now
	return c, nil
}

// StatePath returns the resolved filesystem path of state.json.
func (c *Client) StatePath() string {
	return c.statePath
}

// Run loads state.json for immediate offline autonomy, starts periodic traffic collection,
// and maintains the outbound WebSocket session with exponential backoff until ctx is cancelled or Close is called.
func (c *Client) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	c.lifecycleMu.Lock()
	if c.closed {
		c.lifecycleMu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	c.runCtx = runCtx
	c.runCancel = cancel
	c.runDone = runDone
	c.lifecycleMu.Unlock()

	defer func() {
		cancel()
		close(runDone)
	}()

	// 1. Offline autonomy first: load state.json and apply last known-good sing-box config
	// BEFORE attempting any network dial to the center node.
	if err := c.loadState(); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Corrupt or unreadable state.json should not brick startup; log and continue with empty state.
		c.logf("client: load state %s failed (continuing with empty state): %v", c.statePath, err)
	}
	c.applyPersistedConfigOnStartup(runCtx)

	// 2. Start independent traffic drain loop (persists batches offline too).
	var bgWG sync.WaitGroup
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		c.trafficLoop(runCtx)
	}()
	defer bgWG.Wait()

	// 3. Reconnect loop with exponential backoff + jitter.
	backoff := c.cfg.ReconnectMin
	for {
		if runCtx.Err() != nil {
			return nil
		}

		authed, err := c.runSession(runCtx)
		if runCtx.Err() != nil {
			return nil
		}
		if authed {
			backoff = c.cfg.ReconnectMin
		} else if err != nil {
			backoff = nextBackoff(backoff, c.cfg.ReconnectMax)
		}

		wait := addJitter(backoff)
		timer := time.NewTimer(wait)
		select {
		case <-runCtx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

// Close cancels the active Run loop and closes any active WebSocket connection cleanly.
// Note: Close does not stop CoreDriver so callers control sing-box shutdown explicitly.
func (c *Client) Close() error {
	c.lifecycleMu.Lock()
	c.closed = true
	cancel := c.runCancel
	done := c.runDone
	c.lifecycleMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if c.ops != nil {
		c.ops.CloseAll()
	}
	if c.tunnelMgr != nil {
		_ = c.tunnelMgr.Close()
	}

	c.connMu.Lock()
	conn := c.activeConn
	c.connMu.Unlock()
	if conn != nil {
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "agent shutdown"), time.Now().Add(time.Second))
		_ = conn.Close()
	}

	if done != nil {
		<-done
	}
	return nil
}

func (c *Client) logf(format string, args ...any) {
	if c.logger != nil {
		c.logger.Printf(format, args...)
	}
}

func (c *Client) applyPersistedConfigOnStartup(ctx context.Context) {
	c.stateMu.Lock()
	cfgCopy := append([]byte(nil), c.state.SingboxConfig...)
	sha := c.state.SingboxSHA256
	appliedVer := c.state.AppliedVersion
	portHops := append([]protocol.DesiredPortHop(nil), c.state.PortHops...)
	tunnels := append([]protocol.DesiredTunnel(nil), c.state.Tunnels...)
	c.stateMu.Unlock()

	if c.tunnelMgr != nil && len(tunnels) > 0 {
		if err := c.tunnelMgr.Reconcile(ctx, tunnels); err != nil {
			c.logf("client: startup reverse tunnel reconcile warning: %v", err)
		}
	}

	if c.firewall != nil && len(portHops) > 0 {
		if err := c.firewall.Reconcile(ctx, portHops); err != nil {
			c.logf("client: startup port-hopping firewall reconcile warning: %v", err)
		}
	}

	if len(cfgCopy) == 0 {
		return
	}
	if err := c.driver.ApplyConfig(ctx, cfgCopy, sha); err != nil {
		c.logf("client: startup apply persisted config failed (applied_version=%d sha=%s): %v", appliedVer, sha, err)
		c.stateMu.Lock()
		c.state.AppliedVersion = 0
		c.state.SingboxSHA256 = ""
		c.stateMu.Unlock()
	}
}

func (c *Client) runSession(ctx context.Context) (authed bool, err error) {
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.cfg.MachineToken)
	headers.Set("X-Machine-Token", c.cfg.MachineToken)

	conn, _, err := c.dialer.DialContext(ctx, c.wsURL, headers)
	if err != nil {
		return false, err
	}
	sessCtx, sessCancel := context.WithCancel(ctx)
	stopConn := context.AfterFunc(sessCtx, func() {
		_ = conn.Close()
	})
	defer func() {
		sessCancel()
		stopConn()
		c.clearActiveConn(conn)
		_ = conn.Close()
	}()

	// Send auth.hello.
	sbVer := c.querySingboxVersion(sessCtx)
	ngVer := c.queryNginxVersion(sessCtx)
	ubVer := c.queryUnboundVersion(sessCtx)
	hello := protocol.AuthHelloPayload{
		MachineToken:       c.cfg.MachineToken,
		AgentVersion:       c.cfg.AgentVersion,
		NginxAutoBlacklist: c.nginx != nil,
		Hostname:           c.cfg.Hostname,
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		NginxVersion:       ngVer,
		SingboxVersion:     sbVer,
		UnboundVersion:     ubVer,
		AppliedVersion:     c.getAppliedVersion(),
		DNSAutoV1:          c.dnsAuto != nil,
	}
	helloEnv, err := protocol.NewEnvelope(protocol.TypeAuthHello, c.getMachineID(), hello)
	if err != nil {
		return false, err
	}
	helloBytes, err := protocol.EncodeEnvelope(helloEnv)
	if err != nil {
		return false, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, helloBytes); err != nil {
		return false, err
	}
	_ = conn.SetWriteDeadline(time.Time{})

	// Read auth.welcome.
	_ = conn.SetReadDeadline(time.Now().Add(authWelcomeTimeout))
	_, msgData, err := conn.ReadMessage()
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return false, err
	}
	welcomeEnv, err := protocol.DecodeEnvelope(msgData)
	if err != nil {
		return false, err
	}
	if welcomeEnv.Type != protocol.TypeAuthWelcome {
		return false, fmt.Errorf("client: expected %s, got %s", protocol.TypeAuthWelcome, welcomeEnv.Type)
	}
	welcome, err := protocol.DecodePayload[protocol.AuthWelcomePayload](welcomeEnv)
	if err != nil {
		return false, err
	}

	c.stateMu.Lock()
	changed := c.state.MachineID != welcome.MachineID
	c.state.MachineID = welcome.MachineID
	c.inFlight = make(map[string]struct{})
	if changed {
		_ = c.persistStateLocked()
	}
	c.stateMu.Unlock()

	hbInterval := c.cfg.HeartbeatInterval
	if !c.explicitHB && welcome.HeartbeatIntervalSec > 0 {
		hbInterval = time.Duration(welcome.HeartbeatIntervalSec) * time.Second
	}

	sendCh := make(chan []byte, 128)
	c.setActiveConn(conn, sendCh)
	dnsNegotiated := hello.DNSAutoV1 && welcome.DNSAutoV1
	c.beginDNSSession(dnsNegotiated)
	defer c.endDNSSession()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.writerLoop(sessCtx, conn, sendCh, sessCancel)
	}()

	if dnsNegotiated {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.dnsCheckLoop(sessCtx)
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		c.heartbeatLoop(sessCtx, hbInterval)
	}()

	// Flush any buffered un-acked traffic batches immediately upon reconnect.
	c.flushPendingTraffic()

	// Reader loop on main session goroutine.
	readErr := c.readerLoop(sessCtx, conn)
	sessCancel()
	wg.Wait()
	return true, readErr
}

func (c *Client) setActiveConn(conn *websocket.Conn, sendCh chan []byte) {
	c.connMu.Lock()
	c.activeConn = conn
	c.sendCh = sendCh
	c.connMu.Unlock()
}

func (c *Client) clearActiveConn(conn *websocket.Conn) {
	c.connMu.Lock()
	if c.activeConn == conn {
		c.activeConn = nil
		c.sendCh = nil
	}
	c.connMu.Unlock()
}

func (c *Client) enqueueEnvelope(msgType string, payload any) bool {
	env, err := protocol.NewEnvelope(msgType, c.getMachineID(), payload)
	if err != nil {
		return false
	}
	data, err := protocol.EncodeEnvelope(env)
	if err != nil {
		return false
	}

	c.connMu.Lock()
	ch := c.sendCh
	c.connMu.Unlock()
	if ch == nil {
		return false
	}

	select {
	case ch <- data:
		return true
	default:
		return false
	}
}

// SendOpsClose enqueues an ops.session_close frame over the active control WebSocket.
func (c *Client) SendOpsClose(payload protocol.OpsSessionClosePayload) bool {
	return c.enqueueEnvelope(protocol.TypeOpsSessionClose, payload)
}

func (c *Client) opsParentContext(fallback context.Context) context.Context {
	c.lifecycleMu.Lock()
	runCtx := c.runCtx
	c.lifecycleMu.Unlock()
	if runCtx != nil {
		return runCtx
	}
	return fallback
}

func (c *Client) writerLoop(ctx context.Context, conn *websocket.Conn, sendCh <-chan []byte, cancel context.CancelFunc) {
	for {
		select {
		case <-ctx.Done():
			return
		case data := <-sendCh:
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			err := conn.WriteMessage(websocket.TextMessage, data)
			_ = conn.SetWriteDeadline(time.Time{})
			if err != nil {
				cancel()
				_ = conn.Close()
				return
			}
		}
	}
}

func (c *Client) readerLoop(ctx context.Context, conn *websocket.Conn) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, data, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		env, err := protocol.DecodeEnvelope(data)
		if err != nil {
			continue
		}
		switch env.Type {
		case protocol.TypeSyncDesiredState:
			payload, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env)
			if err != nil {
				continue
			}
			c.handleDesiredState(ctx, payload)
		case protocol.TypeTrafficAck:
			ack, err := protocol.DecodePayload[protocol.TrafficAckPayload](env)
			if err != nil {
				continue
			}
			c.handleTrafficAck(ack)
		case protocol.TypeControlAction:
			act, err := protocol.DecodePayload[protocol.ControlActionPayload](env)
			if err != nil {
				continue
			}
			c.handleControlAction(ctx, act)
		case protocol.TypeOpsSessionOpen:
			payload, err := protocol.DecodePayload[protocol.OpsSessionOpenPayload](env)
			if err != nil {
				continue
			}
			if c.ops == nil {
				c.enqueueEnvelope(protocol.TypeOpsSessionClose, protocol.OpsSessionClosePayload{
					SessionID:  payload.SessionID,
					Mode:       payload.Mode,
					Reason:     "ops_not_configured",
					OperatorID: payload.OperatorID,
				})
				continue
			}
			opsCtx := c.opsParentContext(ctx)
			go c.ops.HandleOpen(opsCtx, payload)
		case protocol.TypeOpsSessionClose:
			payload, err := protocol.DecodePayload[protocol.OpsSessionClosePayload](env)
			if err != nil {
				continue
			}
			if c.ops != nil {
				c.ops.HandleClose(payload)
			}
		default:
			// Ignore unexpected message types without tearing down the session.
		}
	}
}

func (c *Client) heartbeatLoop(ctx context.Context, interval time.Duration) {
	c.enqueueEnvelope(protocol.TypeHeartbeatTelemetry, c.telemetryWithDNS(ctx))

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.enqueueEnvelope(protocol.TypeHeartbeatTelemetry, c.telemetryWithDNS(ctx))
		}
	}
}

func (c *Client) defaultTelemetry(ctx context.Context) protocol.HeartbeatTelemetryPayload {
	st, err := c.driver.Status(ctx)
	var tunnels []protocol.TunnelTelemetry
	if c.tunnelMgr != nil {
		tunnels = c.tunnelMgr.Telemetry()
	}
	var nt nettune.LiveStatus
	if c.netTuneMgr != nil {
		nt = c.netTuneMgr.LiveStatus(ctx)
	}
	return protocol.HeartbeatTelemetryPayload{
		UptimeSec:      int64(time.Since(c.startedAt).Seconds()),
		NginxAlive:     c.queryNginxAlive(ctx),
		SingboxAlive:   err == nil && st.Running,
		DNSAlive:       c.queryDNSAlive(ctx),
		AppliedVersion: c.getAppliedVersion(),
		Tunnels:        tunnels,
		NetTuneProfile: nt.Profile,
		NetTuneCC:      nt.CC,
		NetTuneQdisc:   nt.Qdisc,
		NetTuneRmemMax: nt.RmemMax,
		NetTuneNote:    nt.Note,
	}
}

func (c *Client) trafficLoop(ctx context.Context) {
	windowStart := time.Now().Unix()
	ticker := time.NewTicker(c.cfg.TrafficInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			windowEnd := now.Unix()
			if windowEnd < windowStart {
				windowEnd = windowStart
			}

			records, err := c.driver.Stats(ctx)
			if err == nil && len(records) > 0 {
				payloadRecords := make([]protocol.TrafficRecordPayload, 0, len(records))
				for _, r := range records {
					if r.UpBytes <= 0 && r.DownBytes <= 0 {
						continue
					}
					payloadRecords = append(payloadRecords, protocol.TrafficRecordPayload{
						UserUUID:   r.UserUUID,
						InboundTag: r.InboundTag,
						UpBytes:    r.UpBytes,
						DownBytes:  r.DownBytes,
					})
				}
				if len(payloadRecords) > 0 {
					report := protocol.TrafficReportPayload{
						ReportID:    uuid.NewString(),
						WindowStart: windowStart,
						WindowEnd:   windowEnd,
						Records:     payloadRecords,
					}
					c.appendPendingTraffic(report)
				}
			}
			c.flushPendingTraffic()
			windowStart = windowEnd
		}
	}
}

func (c *Client) appendPendingTraffic(report protocol.TrafficReportPayload) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()

	c.state.PendingTraffic = append(c.state.PendingTraffic, report)
	if len(c.state.PendingTraffic) > c.cfg.MaxPendingReports {
		excess := len(c.state.PendingTraffic) - c.cfg.MaxPendingReports
		for i := 0; i < excess; i++ {
			delete(c.inFlight, c.state.PendingTraffic[i].ReportID)
		}
		c.state.PendingTraffic = append([]protocol.TrafficReportPayload(nil), c.state.PendingTraffic[excess:]...)
	}
	_ = c.persistStateLocked()
}

func (c *Client) flushPendingTraffic() {
	c.connMu.Lock()
	connected := c.sendCh != nil
	c.connMu.Unlock()
	if !connected {
		return
	}

	c.stateMu.Lock()
	toSend := make([]protocol.TrafficReportPayload, 0, len(c.state.PendingTraffic))
	for _, rep := range c.state.PendingTraffic {
		if _, sent := c.inFlight[rep.ReportID]; sent {
			continue
		}
		c.inFlight[rep.ReportID] = struct{}{}
		toSend = append(toSend, rep)
	}
	c.stateMu.Unlock()

	for _, rep := range toSend {
		if !c.enqueueEnvelope(protocol.TypeTrafficReport, rep) {
			c.stateMu.Lock()
			delete(c.inFlight, rep.ReportID)
			c.stateMu.Unlock()
		}
	}
}

func (c *Client) handleTrafficAck(ack protocol.TrafficAckPayload) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()

	delete(c.inFlight, ack.ReportID)
	if !ack.Accepted {
		return
	}

	filtered := c.state.PendingTraffic[:0]
	removed := false
	for _, rep := range c.state.PendingTraffic {
		if rep.ReportID == ack.ReportID {
			removed = true
			continue
		}
		filtered = append(filtered, rep)
	}
	c.state.PendingTraffic = filtered
	if removed {
		_ = c.persistStateLocked()
	}
}

func (c *Client) handleDesiredState(ctx context.Context, payload protocol.SyncDesiredStatePayload) {
	curApplied := c.getAppliedVersion()
	if payload.DesiredVersion > 0 && curApplied > 0 && payload.DesiredVersion < curApplied {
		return
	}

	steps := make(map[string]protocol.ApplyStepResult)

	certsSHA := hashDesiredCerts(payload.Certs)
	c.stateMu.Lock()
	curCertsSHA := c.state.CertsSHA256
	curNginxSHA := c.state.NginxSHA256
	curNginxCertsSHA := c.state.NginxCertsSHA256
	c.stateMu.Unlock()
	certsChanged := len(payload.Certs) > 0 && certsSHA != curCertsSHA
	if curNginxCertsSHA == "" {
		curNginxCertsSHA = curCertsSHA
	}
	nginxCertsChanged := certsSHA != "" && certsSHA != curNginxCertsSHA
	var desiredNginxSHA string
	var applyNginx bool
	if c.nginx != nil {
		desiredNginxSHA = nginx.HashDesiredNginx(payload.Nginx)
		applyNginx = desiredNginxSHA != curNginxSHA || nginxCertsChanged || (desiredNginxSHA != "" && !c.nginx.IsAlive(ctx))
	}

	var restoreCerts func() error
	if len(payload.Certs) > 0 {
		certStart := time.Now()
		snapshotCerts := applyNginx && (desiredNginxSHA != "" || c.nginx.HasManagedArtifacts())
		var err error
		restoreCerts, err = c.deployCerts(payload.Certs, snapshotCerts)
		if err != nil {
			steps["certs"] = protocol.ApplyStepResult{
				Status:     "failed",
				DurationMS: time.Since(certStart).Milliseconds(),
				Error:      err.Error(),
			}
			c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
				DesiredVersion: payload.DesiredVersion,
				AppliedVersion: c.getAppliedVersion(),
				Status:         "rolled_back",
				Steps:          steps,
				ErrorMessage:   err.Error(),
			})
			return
		}
		steps["certs"] = protocol.ApplyStepResult{
			Status:     "ok",
			DurationMS: time.Since(certStart).Milliseconds(),
		}
	}

	var nextNginxSHA string
	if c.nginx != nil {
		nextNginxSHA = curNginxSHA
		logBindingsReady := !applyNginx
		if !applyNginx {
			steps["nginx"] = protocol.ApplyStepResult{
				Status:     "skipped",
				DurationMS: 0,
			}
		} else {
			nginxStart := time.Now()
			outcome, err := c.nginx.Apply(ctx, payload.Nginx, nginxCertsChanged)
			dur := time.Since(nginxStart).Milliseconds()
			if err != nil {
				stepStatus := "failed"
				if outcome.RolledBack {
					stepStatus = "rolled_back"
				}
				var rollback *nginx.RollbackError
				if !outcome.RolledBack || (errors.As(err, &rollback) && rollback.RollbackErr != nil) {
					c.bindNginxAutoLogs(nil)
				}
				steps["nginx"] = protocol.ApplyStepResult{
					Status:     stepStatus,
					DurationMS: dur,
					Error:      err.Error(),
				}
				if restoreCerts != nil && errors.Is(err, nginx.ErrConfigTest) {
					start := time.Now()
					step := steps["certs"]
					step.Status = "rolled_back"
					if restoreErr := restoreCerts(); restoreErr != nil {
						step.Status = "failed"
						step.Error = fmt.Sprintf("certificate rollback failed: %v", restoreErr)
						err = fmt.Errorf("%w; %s", err, step.Error)
					}
					step.DurationMS += time.Since(start).Milliseconds()
					steps["certs"] = step
				}
				c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
					DesiredVersion: payload.DesiredVersion,
					AppliedVersion: c.getAppliedVersion(),
					Status:         "rolled_back",
					Steps:          steps,
					ErrorMessage:   err.Error(),
				})
				return
			}
			nextNginxSHA = outcome.SHA256
			if nextNginxSHA == "" && outcome.Skipped && desiredNginxSHA != "" {
				nextNginxSHA = desiredNginxSHA
			}
			// A reload survives later failures. Disk-only writes wait for full success.
			if outcome.Reloaded && (nextNginxSHA != curNginxSHA || nginxCertsChanged) {
				c.stateMu.Lock()
				c.state.NginxSHA256 = nextNginxSHA
				if certsSHA != "" {
					c.state.NginxCertsSHA256 = certsSHA
				}
				if err := c.persistStateLocked(); err != nil {
					c.logf("client: persist Nginx digests: %v", err)
				}
				c.stateMu.Unlock()
			}
			stepStatus := "ok"
			if outcome.Skipped {
				stepStatus = "skipped"
			} else if !outcome.Changed && outcome.Reloaded {
				stepStatus = "reloaded"
			}
			steps["nginx"] = protocol.ApplyStepResult{
				Status:     stepStatus,
				DurationMS: dur,
			}
			logBindingsReady = outcome.Skipped || outcome.Reloaded
		}
		if logBindingsReady {
			c.bindNginxAutoLogs(payload.Nginx)
		} else {
			c.bindNginxAutoLogs(nil)
		}
	}

	var nextDNS dnsRecord
	var dnsStep *dnsAutoStep
	if c.dnsMgr != nil && c.dnsAutoActive() {
		// Checks yield to whole-machine applies; manager work is serialized.
		c.invalidateDNSChecks()
		c.dnsOpMu.Lock()
		defer c.dnsOpMu.Unlock()
		st, ok := c.applyDNSAuto(ctx, payload, steps)
		if !ok {
			return
		}
		dnsStep = &st
		nextDNS = st.next
	} else if c.dnsMgr != nil {
		desiredDNSSHA := hashDesiredDNS(payload.DNS)
		c.stateMu.Lock()
		curRec := c.dnsRecordLocked()
		c.stateMu.Unlock()
		curDNSSHA := curRec.sha
		nextDNS = curRec

		dnsUnchanged := desiredDNSSHA == curDNSSHA && (desiredDNSSHA == "" || c.dnsMgr.IsAlive(ctx))
		if dnsUnchanged {
			steps["dns"] = protocol.ApplyStepResult{
				Status:     "skipped",
				DurationMS: 0,
			}
		} else {
			dnsStart := time.Now()
			outcome, err := c.dnsMgr.Apply(ctx, payload.DNS)
			dur := time.Since(dnsStart).Milliseconds()
			if err != nil {
				stepStatus := "failed"
				if outcome.RolledBack {
					stepStatus = "rolled_back"
				}
				steps["dns"] = protocol.ApplyStepResult{
					Status:     stepStatus,
					DurationMS: dur,
					Error:      err.Error(),
				}
				c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
					DesiredVersion: payload.DesiredVersion,
					AppliedVersion: c.getAppliedVersion(),
					Status:         "rolled_back",
					Steps:          steps,
					ErrorMessage:   err.Error(),
				})
				return
			}
			nextDNSSHA := outcome.SHA256
			if nextDNSSHA == "" && outcome.Skipped && desiredDNSSHA != "" {
				nextDNSSHA = desiredDNSSHA
			}
			// Without dns_auto_v1 the delivered template is applied as standard recursion.
			nextDNS = dnsRecord{}
			if nextDNSSHA != "" {
				nextDNS = dnsRecord{sha: nextDNSSHA, base: nextDNSSHA, method: dnsmgr.MethodStandard, reason: dnsmgr.ChoiceLegacy}
			}
			stepStatus := "ok"
			if outcome.Skipped {
				stepStatus = "skipped"
			} else if !outcome.Changed && outcome.Reloaded {
				stepStatus = "reloaded"
			}
			steps["dns"] = protocol.ApplyStepResult{
				Status:     stepStatus,
				DurationMS: dur,
			}
		}
	}

	c.stateMu.Lock()
	prevTunnels := append([]protocol.DesiredTunnel(nil), c.state.Tunnels...)
	prevPortHops := append([]protocol.DesiredPortHop(nil), c.state.PortHops...)
	c.stateMu.Unlock()

	tunnelsReconciled := false
	if c.tunnelMgr != nil {
		tunStart := time.Now()
		if err := c.tunnelMgr.Reconcile(ctx, payload.Tunnels); err != nil {
			steps["tunnels"] = protocol.ApplyStepResult{
				Status:     "failed",
				DurationMS: time.Since(tunStart).Milliseconds(),
				Error:      err.Error(),
			}
			c.compensateDNS(ctx, dnsStep, steps, payload.DesiredVersion)
			c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
				DesiredVersion: payload.DesiredVersion,
				AppliedVersion: c.getAppliedVersion(),
				Status:         "rolled_back",
				Steps:          steps,
				ErrorMessage:   err.Error(),
			})
			return
		}
		tunnelsReconciled = true
		steps["tunnels"] = protocol.ApplyStepResult{
			Status:     "ok",
			DurationMS: time.Since(tunStart).Milliseconds(),
		}
	}

	firewallReconciled := false
	if c.firewall != nil {
		fwStart := time.Now()
		if err := c.firewall.Reconcile(ctx, payload.PortHops); err != nil {
			steps["firewall"] = protocol.ApplyStepResult{
				Status:     "warning",
				DurationMS: time.Since(fwStart).Milliseconds(),
				Error:      err.Error(),
			}
			c.logf("client: port-hopping firewall reconcile warning: %v", err)
		} else {
			firewallReconciled = true
			steps["firewall"] = protocol.ApplyStepResult{
				Status:     "ok",
				DurationMS: time.Since(fwStart).Milliseconds(),
			}
		}
	}

	var nextNetTuneSHA string
	if c.netTuneMgr != nil {
		desiredNetTuneSHA := nettune.HashDesiredNetTune(payload.NetTune)
		c.stateMu.Lock()
		curNetTuneSHA := c.state.NetTuneSHA256
		c.stateMu.Unlock()
		nextNetTuneSHA = curNetTuneSHA

		if desiredNetTuneSHA == curNetTuneSHA {
			steps["net_tune"] = protocol.ApplyStepResult{
				Status:     "skipped",
				DurationMS: 0,
			}
		} else {
			ntStart := time.Now()
			outcome, err := c.netTuneMgr.Apply(ctx, payload.NetTune)
			dur := time.Since(ntStart).Milliseconds()
			if err != nil {
				steps["net_tune"] = protocol.ApplyStepResult{
					Status:     "warning",
					DurationMS: dur,
					Error:      err.Error(),
				}
				c.logf("client: net_tune apply warning: %v", err)
			} else {
				nextNetTuneSHA = outcome.SHA256
				if nextNetTuneSHA == "" && outcome.Skipped && desiredNetTuneSHA != "" {
					nextNetTuneSHA = desiredNetTuneSHA
				}
				stepStatus := "ok"
				if outcome.Skipped {
					stepStatus = "skipped"
				}
				steps["net_tune"] = protocol.ApplyStepResult{
					Status:     stepStatus,
					DurationMS: dur,
				}
			}
		}
	}

	rollbackPreSingbox := func() {
		if tunnelsReconciled && c.tunnelMgr != nil {
			if rbErr := c.tunnelMgr.Reconcile(ctx, prevTunnels); rbErr != nil {
				c.logf("client: rollback reverse tunnels failed: %v", rbErr)
			}
		}
		if firewallReconciled && c.firewall != nil {
			if rbErr := c.firewall.Reconcile(ctx, prevPortHops); rbErr != nil {
				c.logf("client: rollback port-hopping firewall failed: %v", rbErr)
			}
		}
	}

	if payload.Singbox == nil {
		c.stateMu.Lock()
		c.state.AppliedVersion = payload.DesiredVersion
		if c.nginx != nil {
			c.state.NginxSHA256 = nextNginxSHA
			c.state.NginxCertsSHA256 = ""
		}
		if c.dnsMgr != nil {
			c.setDNSRecordLocked(nextDNS)
		}
		if c.netTuneMgr != nil {
			c.state.NetTuneSHA256 = nextNetTuneSHA
		}
		if certsSHA != "" {
			c.state.CertsSHA256 = certsSHA
		} else if len(payload.Certs) == 0 {
			c.state.CertsSHA256 = ""
		}
		c.state.PortHops = append([]protocol.DesiredPortHop(nil), payload.PortHops...)
		c.state.Tunnels = append([]protocol.DesiredTunnel(nil), payload.Tunnels...)
		persistErr := c.persistStateLocked()
		c.stateMu.Unlock()
		c.finishDNSAuto(dnsStep, curApplied, payload.DesiredVersion, persistErr)

		c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
			DesiredVersion: payload.DesiredVersion,
			AppliedVersion: payload.DesiredVersion,
			Status:         "applied",
			Steps:          steps,
		})
		return
	}

	desiredSHA := strings.ToLower(strings.TrimSpace(payload.Singbox.SHA256))
	if desiredSHA == "" && len(payload.Singbox.ConfigJSON) > 0 {
		sum := sha256.Sum256(payload.Singbox.ConfigJSON)
		desiredSHA = hex.EncodeToString(sum[:])
	}

	st, stErr := c.driver.Status(ctx)
	c.stateMu.Lock()
	curSHA := c.state.SingboxSHA256
	c.stateMu.Unlock()

	if desiredSHA != "" && desiredSHA == curSHA && stErr == nil && st.Running {
		if certsChanged {
			reloadStart := time.Now()
			if err := c.driver.Reload(ctx); err != nil {
				rollbackPreSingbox()
				steps["singbox"] = protocol.ApplyStepResult{
					Status:     "failed",
					DurationMS: time.Since(reloadStart).Milliseconds(),
					Error:      err.Error(),
				}
				c.compensateDNS(ctx, dnsStep, steps, payload.DesiredVersion)
				c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
					DesiredVersion: payload.DesiredVersion,
					AppliedVersion: c.getAppliedVersion(),
					Status:         "rolled_back",
					Steps:          steps,
					ErrorMessage:   err.Error(),
				})
				return
			}
			steps["singbox"] = protocol.ApplyStepResult{
				Status:     "reloaded",
				DurationMS: time.Since(reloadStart).Milliseconds(),
			}
		} else {
			steps["singbox"] = protocol.ApplyStepResult{
				Status:     "skipped",
				DurationMS: 0,
			}
		}

		c.stateMu.Lock()
		c.state.AppliedVersion = payload.DesiredVersion
		if c.nginx != nil {
			c.state.NginxSHA256 = nextNginxSHA
			c.state.NginxCertsSHA256 = ""
		}
		if c.dnsMgr != nil {
			c.setDNSRecordLocked(nextDNS)
		}
		if c.netTuneMgr != nil {
			c.state.NetTuneSHA256 = nextNetTuneSHA
		}
		if certsSHA != "" {
			c.state.CertsSHA256 = certsSHA
		} else if len(payload.Certs) == 0 {
			c.state.CertsSHA256 = ""
		}
		c.state.PortHops = append([]protocol.DesiredPortHop(nil), payload.PortHops...)
		c.state.Tunnels = append([]protocol.DesiredTunnel(nil), payload.Tunnels...)
		persistErr := c.persistStateLocked()
		c.stateMu.Unlock()
		c.finishDNSAuto(dnsStep, curApplied, payload.DesiredVersion, persistErr)

		c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
			DesiredVersion: payload.DesiredVersion,
			AppliedVersion: payload.DesiredVersion,
			Status:         "applied",
			Steps:          steps,
		})
		return
	}

	applyStart := time.Now()
	err := c.driver.ApplyConfig(ctx, payload.Singbox.ConfigJSON, desiredSHA)
	dur := time.Since(applyStart).Milliseconds()
	if err != nil {
		// Roll back tunnels and port hops and keep the previous sing-box config and applied version.
		rollbackPreSingbox()
		steps["singbox"] = protocol.ApplyStepResult{
			Status:     "failed",
			DurationMS: dur,
			Error:      err.Error(),
		}
		c.compensateDNS(ctx, dnsStep, steps, payload.DesiredVersion)
		c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
			DesiredVersion: payload.DesiredVersion,
			AppliedVersion: c.getAppliedVersion(),
			Status:         "rolled_back",
			Steps:          steps,
			ErrorMessage:   err.Error(),
		})
		return
	}

	c.stateMu.Lock()
	c.state.AppliedVersion = payload.DesiredVersion
	c.state.SingboxSHA256 = desiredSHA
	if c.nginx != nil {
		c.state.NginxSHA256 = nextNginxSHA
		c.state.NginxCertsSHA256 = ""
	}
	if c.dnsMgr != nil {
		c.setDNSRecordLocked(nextDNS)
	}
	if c.netTuneMgr != nil {
		c.state.NetTuneSHA256 = nextNetTuneSHA
	}
	if certsSHA != "" {
		c.state.CertsSHA256 = certsSHA
	} else if len(payload.Certs) == 0 {
		c.state.CertsSHA256 = ""
	}
	c.state.PortHops = append([]protocol.DesiredPortHop(nil), payload.PortHops...)
	c.state.Tunnels = append([]protocol.DesiredTunnel(nil), payload.Tunnels...)
	c.state.SingboxConfig = append(json.RawMessage(nil), payload.Singbox.ConfigJSON...)
	persistErr := c.persistStateLocked()
	c.stateMu.Unlock()
	c.finishDNSAuto(dnsStep, curApplied, payload.DesiredVersion, persistErr)

	if persistErr != nil {
		steps["singbox"] = protocol.ApplyStepResult{
			Status:     "ok",
			DurationMS: dur,
			Error:      fmt.Sprintf("state persist warning: %v", persistErr),
		}
	} else {
		steps["singbox"] = protocol.ApplyStepResult{
			Status:     "ok",
			DurationMS: dur,
		}
	}

	c.enqueueEnvelope(protocol.TypeApplyResult, protocol.ApplyResultPayload{
		DesiredVersion: payload.DesiredVersion,
		AppliedVersion: payload.DesiredVersion,
		Status:         "applied",
		Steps:          steps,
	})
}

func (c *Client) handleControlAction(ctx context.Context, act protocol.ControlActionPayload) {
	ack := protocol.ControlAckPayload{
		RequestID: act.RequestID,
		Action:    act.Action,
	}

	switch act.Action {
	case "restart_singbox", "reload_singbox":
		if err := c.driver.Reload(ctx); err != nil {
			ack.Success = false
			ack.Message = err.Error()
		} else {
			ack.Success = true
			ack.Message = "reloaded"
		}
	case "reload_nginx":
		if c.nginx == nil {
			ack.Success = false
			ack.Message = "nginx manager not configured"
		} else if err := c.nginx.Reload(ctx); err != nil {
			ack.Success = false
			ack.Message = err.Error()
		} else {
			ack.Success = true
			ack.Message = "reloaded"
		}
	case "reload_dns":
		if c.dnsMgr == nil {
			ack.Success = false
			ack.Message = "dns manager not configured"
		} else if !c.lockDNSForReload() {
			// Never queue behind a reapply on the read loop; a read-only
			// check gives way instead.
			ack.Success = false
			ack.Message = "dns busy"
		} else {
			err := c.dnsMgr.Reload(ctx)
			c.dnsOpMu.Unlock()
			if err != nil {
				ack.Success = false
				ack.Message = err.Error()
			} else {
				ack.Success = true
				ack.Message = "reloaded"
				// A reload is not proof of resolution: re-check read-only.
				c.requestDNSCheck()
			}
		}
	case protocol.DNSCheckAction, protocol.DNSReapplyAction:
		ack = c.submitDNSJob(act)
	case "check_status":
		st, err := c.driver.Status(ctx)
		if err != nil {
			ack.Success = false
			ack.Message = err.Error()
		} else {
			ack.Success = true
			if b, merr := json.Marshal(st); merr == nil {
				ack.Data = b
			}
		}
	case "upgrade_agent":
		if c.updater == nil {
			ack.Success = false
			ack.Message = "agent self-update is disabled or not configured"
		} else {
			upgradeCtx := c.opsParentContext(ctx)
			go c.handleUpgradeAction(upgradeCtx, act)
			return
		}
	case "nginx_log_summary":
		summaryCtx := c.opsParentContext(ctx)
		go c.handleNginxLogSummaryAction(summaryCtx, act)
		return
	case protocol.NginxAutoBlacklistLogAction:
		go c.handleNginxAutoBlacklistLog(ctx, act)
		return
	default:
		ack.Success = false
		ack.Message = fmt.Sprintf("unsupported control action %q", act.Action)
	}

	c.enqueueEnvelope(protocol.TypeControlAck, ack)
}

func (c *Client) handleUpgradeAction(ctx context.Context, act protocol.ControlActionPayload) {
	ack := protocol.ControlAckPayload{
		RequestID: act.RequestID,
		Action:    act.Action,
	}
	var req updater.UpgradeRequest
	if act.Params != nil {
		req.TargetVersion = strings.TrimSpace(act.Params["target_version"])
		req.DownloadURL = strings.TrimSpace(act.Params["download_url"])
		req.SHA256 = strings.TrimSpace(act.Params["sha256"])
		req.AuthToken = strings.TrimSpace(act.Params["auth_token"])
	}

	res, err := c.updater.Upgrade(ctx, req)
	if err != nil {
		ack.Success = false
		ack.Message = err.Error()
		c.enqueueEnvelope(protocol.TypeControlAck, ack)
		return
	}

	ack.Success = true
	ack.Message = "upgraded"
	if b, merr := json.Marshal(res); merr == nil {
		ack.Data = b
	}
	if !c.enqueueEnvelope(protocol.TypeControlAck, ack) {
		c.logf("client: upgrade succeeded but failed to enqueue control.ack (request_id=%s); skipping automatic restart", act.RequestID)
		return
	}
	c.updater.ScheduleRestart()
}

func (c *Client) handleNginxLogSummaryAction(ctx context.Context, act protocol.ControlActionPayload) {
	ack := protocol.ControlAckPayload{
		RequestID: act.RequestID,
		Action:    act.Action,
	}

	windowMinutes := nginx.DefaultAccessLogWindowMinutes
	maxLines := nginx.DefaultAccessLogMaxLines
	logDir := ""

	if act.Params != nil {
		if rawWin := strings.TrimSpace(act.Params["window_minutes"]); rawWin != "" {
			v, err := strconv.Atoi(rawWin)
			if err != nil || v <= 0 || v > nginx.MaxAccessLogWindowMinutes {
				ack.Success = false
				ack.Message = fmt.Sprintf("invalid window_minutes %q", rawWin)
				c.enqueueEnvelope(protocol.TypeControlAck, ack)
				return
			}
			windowMinutes = v
		}
		if rawMax := strings.TrimSpace(act.Params["max_lines"]); rawMax != "" {
			v, err := strconv.Atoi(rawMax)
			if err != nil || v <= 0 {
				ack.Success = false
				ack.Message = fmt.Sprintf("invalid max_lines %q", rawMax)
				c.enqueueEnvelope(protocol.TypeControlAck, ack)
				return
			}
			maxLines = v
		}
		logDir = strings.TrimSpace(act.Params["log_dir"])
	}

	if err := ctx.Err(); err != nil {
		ack.Success = false
		ack.Message = err.Error()
		c.enqueueEnvelope(protocol.TypeControlAck, ack)
		return
	}

	summary, err := nginx.AnalyzeAccessLogs(nginx.LogAnalyzeOptions{
		LogDir:        logDir,
		AllowedDirs:   c.nginxLogDirs,
		WindowMinutes: windowMinutes,
		MaxLines:      maxLines,
	})
	if err != nil {
		ack.Success = false
		ack.Message = err.Error()
		c.enqueueEnvelope(protocol.TypeControlAck, ack)
		return
	}

	data, err := json.Marshal(summary)
	if err != nil {
		ack.Success = false
		ack.Message = fmt.Sprintf("marshal nginx log summary: %v", err)
		c.enqueueEnvelope(protocol.TypeControlAck, ack)
		return
	}
	ack.Success = true
	ack.Message = "ok"
	ack.Data = data
	c.enqueueEnvelope(protocol.TypeControlAck, ack)
}

func (c *Client) querySingboxVersion(ctx context.Context) string {
	if vp, ok := c.driver.(versionProvider); ok {
		if v := vp.Version(ctx); v != "" {
			return v
		}
	}
	if st, err := c.driver.Status(ctx); err == nil {
		return st.Version
	}
	return ""
}

func (c *Client) queryNginxVersion(ctx context.Context) string {
	if c.nginx == nil {
		return ""
	}
	return c.nginx.Version(ctx)
}

func (c *Client) queryNginxAlive(ctx context.Context) bool {
	if c.nginx == nil {
		return false
	}
	return c.nginx.IsAlive(ctx)
}

func (c *Client) queryUnboundVersion(ctx context.Context) string {
	if c.dnsMgr == nil {
		return ""
	}
	return c.dnsMgr.Version(ctx)
}

func (c *Client) queryDNSAlive(ctx context.Context) bool {
	if c.dnsMgr == nil {
		return false
	}
	return c.dnsMgr.IsAlive(ctx)
}

func hashDesiredDNS(desired *protocol.DesiredDNS) string {
	return dnsmgr.HashDesiredDNS(desired)
}

func (c *Client) getMachineID() string {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.state.MachineID
}

func (c *Client) getAppliedVersion() int64 {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.state.AppliedVersion
}

func (c *Client) loadState() error {
	data, err := os.ReadFile(c.statePath)
	if err != nil {
		return err
	}
	var loaded LocalState
	if err := json.Unmarshal(data, &loaded); err != nil {
		return fmt.Errorf("client: parse state.json: %w", err)
	}
	if wantSHA := strings.ToLower(strings.TrimSpace(loaded.SingboxSHA256)); wantSHA != "" && len(loaded.SingboxConfig) > 0 {
		rawSum := sha256.Sum256(loaded.SingboxConfig)
		if hex.EncodeToString(rawSum[:]) != wantSHA {
			var compact bytes.Buffer
			if json.Compact(&compact, loaded.SingboxConfig) == nil {
				compactSum := sha256.Sum256(compact.Bytes())
				if hex.EncodeToString(compactSum[:]) == wantSHA {
					loaded.SingboxConfig = compact.Bytes()
				}
			}
		}
	}
	c.stateMu.Lock()
	c.state = loaded
	c.stateMu.Unlock()
	return nil
}

type localStateEnvelope struct {
	MachineID      string                          `json:"machine_id"`
	AppliedVersion int64                           `json:"applied_version"`
	SingboxSHA256  string                          `json:"singbox_sha256"`
	NginxSHA256    string                          `json:"nginx_sha256,omitempty"`
	DNSSHA256      string                          `json:"dns_sha256,omitempty"`
	NetTuneSHA256  string                          `json:"net_tune_sha256,omitempty"`
	CertsSHA256    string                          `json:"certs_sha256,omitempty"`
	PortHops       []protocol.DesiredPortHop       `json:"port_hops,omitempty"`
	Tunnels        []protocol.DesiredTunnel        `json:"tunnels,omitempty"`
	PendingTraffic []protocol.TrafficReportPayload `json:"pending_traffic,omitempty"`

	NginxCertsSHA256 string                                   `json:"nginx_certs_sha256,omitempty"`
	NginxAutoLogs    map[string]nginx.AutoBlacklistLogBinding `json:"nginx_auto_logs,omitempty"`

	DNSBaseSHA256     string   `json:"dns_base_sha256,omitempty"`
	DNSMethod         string   `json:"dns_method,omitempty"`
	DNSChoiceReason   string   `json:"dns_choice_reason,omitempty"`
	DNSAppliedOptions []string `json:"dns_applied_options,omitempty"`
	DNSOmittedOptions []string `json:"dns_omitted_options,omitempty"`
}

func (c *Client) persistStateLocked() error {
	env := localStateEnvelope{
		MachineID:      c.state.MachineID,
		AppliedVersion: c.state.AppliedVersion,
		SingboxSHA256:  c.state.SingboxSHA256,
		NginxSHA256:    c.state.NginxSHA256,
		DNSSHA256:      c.state.DNSSHA256,
		NetTuneSHA256:  c.state.NetTuneSHA256,
		CertsSHA256:    c.state.CertsSHA256,
		PortHops:       c.state.PortHops,
		Tunnels:        c.state.Tunnels,
		PendingTraffic: c.state.PendingTraffic,

		NginxCertsSHA256: c.state.NginxCertsSHA256,
		NginxAutoLogs:    c.state.NginxAutoLogs,

		DNSBaseSHA256:     c.state.DNSBaseSHA256,
		DNSMethod:         c.state.DNSMethod,
		DNSChoiceReason:   c.state.DNSChoiceReason,
		DNSAppliedOptions: c.state.DNSAppliedOptions,
		DNSOmittedOptions: c.state.DNSOmittedOptions,
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("client: marshal state.json: %w", err)
	}

	if rawCfg := bytes.TrimSpace(c.state.SingboxConfig); len(rawCfg) > 0 {
		if !json.Valid(rawCfg) {
			return fmt.Errorf("client: marshal state.json: singbox_config is not valid json")
		}
		// Splice raw SingboxConfig bytes directly before the closing brace so json.MarshalIndent
		// never re-indents or escapes singbox_config and alters its SHA-256 digest.
		if bytes.HasSuffix(data, []byte("\n}")) {
			prefix := data[:len(data)-2]
			var buf bytes.Buffer
			buf.Grow(len(prefix) + len(rawCfg) + 32)
			buf.Write(prefix)
			buf.WriteString(",\n  \"singbox_config\": ")
			buf.Write(rawCfg)
			buf.WriteString("\n}")
			data = buf.Bytes()
		} else if bytes.Equal(data, []byte("{}")) {
			var buf bytes.Buffer
			buf.Grow(len(rawCfg) + 32)
			buf.WriteString("{\n  \"singbox_config\": ")
			buf.Write(rawCfg)
			buf.WriteString("\n}")
			data = buf.Bytes()
		} else {
			return fmt.Errorf("client: unexpected envelope format")
		}
	}

	data = append(data, '\n')
	return writeAtomicFile(c.statePath, data, 0o600, 0o700)
}

func hashDesiredCerts(certs []protocol.DesiredCert) string {
	if len(certs) == 0 {
		return ""
	}
	ordered := make([]protocol.DesiredCert, len(certs))
	copy(ordered, certs)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].ID != ordered[j].ID {
			return ordered[i].ID < ordered[j].ID
		}
		return ordered[i].PathCert < ordered[j].PathCert
	})
	h := sha256.New()
	for _, cert := range ordered {
		h.Write([]byte(cert.ID))
		h.Write([]byte{0})
		h.Write([]byte(cert.PathCert))
		h.Write([]byte{0})
		h.Write([]byte(cert.PathKey))
		h.Write([]byte{0})
		h.Write([]byte(cert.CertPEM))
		h.Write([]byte{0})
		h.Write([]byte(cert.KeyPEM))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *Client) deployCerts(certs []protocol.DesiredCert, snapshot bool) (func() error, error) {
	type certWrite struct {
		path, pem, kind   string
		fileMode, dirMode os.FileMode
	}
	writes := make([]certWrite, 0, 2*len(certs))
	for _, cert := range certs {
		for _, file := range []certWrite{
			{resolveCertTargetPath(cert.PathCert, c.certDir), cert.CertPEM, "cert", 0o644, 0o755},
			{resolveCertTargetPath(cert.PathKey, c.certDir), cert.KeyPEM, "key", 0o600, 0o700},
		} {
			if file.path != "" && file.pem != "" {
				writes = append(writes, file)
			}
		}
	}

	var backups map[string]func() error
	if snapshot {
		backups = make(map[string]func() error, len(writes))
		for _, file := range writes {
			if _, exists := backups[file.path]; exists {
				continue
			}
			restoreFile, err := snapshotCertFile(file.path, file.dirMode)
			if err != nil {
				return nil, fmt.Errorf("snapshot %s %s: %w", file.kind, file.path, err)
			}
			backups[file.path] = restoreFile
		}
	}
	written := 0
	rollback := func() error {
		var failures []error
		for i := written - 1; i >= 0; i-- {
			target := writes[i].path
			restoreFile, exists := backups[target]
			if !exists {
				continue
			}
			delete(backups, target)
			if err := restoreFile(); err != nil {
				failures = append(failures, fmt.Errorf("restore %s: %w", target, err))
			}
		}
		return errors.Join(failures...)
	}
	for _, file := range writes {
		if err := writeAtomicFile(file.path, []byte(file.pem), file.fileMode, file.dirMode); err != nil {
			writeErr := fmt.Errorf("write %s %s: %w", file.kind, file.path, err)
			if restoreErr := rollback(); restoreErr != nil {
				writeErr = fmt.Errorf("%w; certificate rollback failed: %v", writeErr, restoreErr)
			}
			return nil, writeErr
		}
		written++
	}
	if len(backups) == 0 {
		return nil, nil
	}
	return rollback, nil
}

func snapshotCertFile(target string, dirMode os.FileMode) (func() error, error) {
	info, err := os.Lstat(target)
	switch {
	case os.IsNotExist(err):
		return func() error {
			info, err := os.Lstat(target)
			if os.IsNotExist(err) {
				return nil
			}
			if err != nil {
				return err
			}
			if info.IsDir() {
				return errors.New("certificate destination became a directory")
			}
			return os.Remove(target)
		}, nil
	case err != nil:
		return nil, err
	case info.Mode().IsRegular():
		data, err := os.ReadFile(target)
		if err != nil {
			return nil, err
		}
		return func() error {
			return writeAtomicFile(target, data, info.Mode().Perm(), dirMode)
		}, nil
	case info.Mode()&os.ModeSymlink != 0:
		link, err := os.Readlink(target)
		if err != nil {
			return nil, err
		}
		return func() error {
			tmp, err := os.MkdirTemp(filepath.Dir(target), ".edgelink-link-*")
			if err != nil {
				return err
			}
			defer os.Remove(tmp)
			linkPath := filepath.Join(tmp, "link")
			if err := os.Symlink(link, linkPath); err != nil {
				return err
			}
			defer os.Remove(linkPath)
			return renameAtomic(linkPath, target)
		}, nil
	default:
		return nil, errors.New("certificate destination is not a regular file or symlink")
	}
}

func resolveCertTargetPath(rawPath, certDir string) string {
	trimmed := strings.TrimSpace(rawPath)
	baseDir := strings.TrimSpace(certDir)
	if trimmed == "" || baseDir == "" {
		return trimmed
	}
	slashed := path.Clean(filepath.ToSlash(trimmed))
	const defaultPrefix = "/etc/edgelink/certs/"
	if strings.HasPrefix(slashed, defaultPrefix) {
		rel := strings.TrimPrefix(slashed, defaultPrefix)
		if rel != "" && rel != "." && !strings.HasPrefix(rel, "../") {
			return filepath.Join(baseDir, filepath.FromSlash(rel))
		}
	}
	return trimmed
}

func writeAtomicFile(targetPath string, data []byte, filePerm, dirPerm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".edgelink-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := renameAtomic(tmpName, targetPath); err != nil {
		return err
	}
	keep = true
	return nil
}

func renameAtomic(src, dst string) error {
	err := os.Rename(src, dst)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	for i := 0; i < 6; i++ {
		time.Sleep(5 * time.Millisecond)
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
	}
	return err
}

func nextBackoff(current, max time.Duration) time.Duration {
	next := current * 2
	if next > max {
		return max
	}
	return next
}

func addJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	// +/- 20% jitter using crypto/rand.
	span := int64(d / 5)
	if span <= 0 {
		return d
	}
	n, err := rand.Int(rand.Reader, big.NewInt(span*2+1))
	if err != nil {
		return d
	}
	return d - time.Duration(span) + time.Duration(n.Int64())
}
