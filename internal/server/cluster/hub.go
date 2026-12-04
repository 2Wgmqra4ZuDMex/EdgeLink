package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/porthop"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/entitlement"
)

const (
	defaultHeartbeatIntervalSec = 15
	defaultAuthTimeout          = 10 * time.Second
	defaultWriteTimeout         = 10 * time.Second
	defaultOpTimeout            = 10 * time.Second
	defaultOfflineGracePeriod   = 15 * time.Second
	defaultSendQueueSize        = 64
	defaultACMECertPath         = "/etc/panel/certs/default.crt"
	defaultACMEKeyPath          = "/etc/panel/certs/default.key"
)

// ErrMachineOffline indicates the target edge node has no active WebSocket session.
var ErrMachineOffline = domain.ErrMachineOffline

// CertPathsProvider resolves deployed certificate filesystem paths for a machine.
type CertPathsProvider func(ctx context.Context, machineID string) (map[string]compiler.CertPaths, error)

// CertBundleProvider resolves least-privilege certificate paths and PEM bundles for a machine.
type CertBundleProvider func(ctx context.Context, machineID string) (map[string]compiler.CertPaths, []protocol.DesiredCert, error)

// HubOption configures a cluster Hub.
type HubOption func(*Hub)

// WithHeartbeatIntervalSec configures the heartbeat interval advertised in auth.welcome.
func WithHeartbeatIntervalSec(sec int) HubOption {
	return func(h *Hub) {
		if sec > 0 {
			h.heartbeatIntervalSec = sec
		}
	}
}

// WithAuthTimeout configures how long HandleWS waits for the initial auth.hello frame.
func WithAuthTimeout(d time.Duration) HubOption {
	return func(h *Hub) {
		if d > 0 {
			h.authTimeout = d
		}
	}
}

// WithWriteTimeout configures per-frame WebSocket write deadlines.
func WithWriteTimeout(d time.Duration) HubOption {
	return func(h *Hub) {
		if d > 0 {
			h.writeTimeout = d
		}
	}
}

// WithDefaultCertPaths overrides fallback cert/key paths injected for acme_cert inbounds
// when no certificate_id deployment or inline path is configured.
func WithDefaultCertPaths(certPath, keyPath string) HubOption {
	return func(h *Hub) {
		if strings.TrimSpace(certPath) != "" {
			h.defaultCertPath = strings.TrimSpace(certPath)
		}
		if strings.TrimSpace(keyPath) != "" {
			h.defaultKeyPath = strings.TrimSpace(keyPath)
		}
	}
}

// WithCertPathsProvider configures an optional deployed certificate path lookup callback.
func WithCertPathsProvider(fn CertPathsProvider) HubOption {
	return func(h *Hub) {
		h.certPathsProvider = fn
	}
}

// WithCertBundleProvider configures least-privilege certificate path + PEM bundle resolution.
func WithCertBundleProvider(fn CertBundleProvider) HubOption {
	return func(h *Hub) {
		h.certBundleProvider = fn
	}
}

// WithLogger configures the logger used for non-fatal hub diagnostics.
func WithLogger(l *log.Logger) HubOption {
	return func(h *Hub) {
		if l != nil {
			h.logger = l
		}
	}
}

// WithMasterKey configures the 32-byte AES-256-GCM key used to decrypt
// encrypted reverse tunnel secret bundles during desired-state compilation.
func WithMasterKey(key []byte) HubOption {
	return func(h *Hub) {
		if len(key) > 0 {
			cp := make([]byte, len(key))
			copy(cp, key)
			h.masterKey = cp
		}
	}
}

// WithHookBus wires an asynchronous HookBus for node offline/online and traffic alert events.
func WithHookBus(bus *entitlement.HookBus) HubOption {
	return func(h *Hub) {
		h.hookBus = bus
	}
}

// WithOfflineGracePeriod overrides the grace delay before publishing EventNodeOffline
// after a machine disconnects (default 15s).
func WithOfflineGracePeriod(d time.Duration) HubOption {
	return func(h *Hub) {
		if d > 0 {
			h.offlineGracePeriod = d
		}
	}
}

type machineSummary struct {
	name     string
	region   string
	publicIP string
}

type trafficBaselineState struct {
	ewma    float64
	samples int
}

// Hub orchestrates connected edge node WebSocket sessions, state compilation,
// desired_state pushes, telemetry updates, apply results, and traffic billing.
type Hub struct {
	store                domain.Store
	compiler             *compiler.Compiler
	masterKey            []byte
	hookBus              *entitlement.HookBus
	offlineGracePeriod   time.Duration
	upgrader             websocket.Upgrader
	heartbeatIntervalSec int
	authTimeout          time.Duration
	writeTimeout         time.Duration
	defaultCertPath      string
	defaultKeyPath       string
	certPathsProvider    CertPathsProvider
	certBundleProvider   CertBundleProvider
	logger               *log.Logger

	ctx    context.Context
	cancel context.CancelFunc
	closed atomic.Bool
	wg     sync.WaitGroup

	mu             sync.RWMutex
	conns          map[string]*agentConn
	offlineTimers  map[string]*time.Timer
	offlineGen     map[string]uint64
	offlineAlerted map[string]bool
	machineMeta    map[string]machineSummary

	trafficBaselineMu sync.Mutex
	trafficBaselines  map[string]*trafficBaselineState

	ctrlMu      sync.Mutex
	pendingCtrl map[string]pendingControl

	ops *opsBroker
}

type pendingControl struct {
	machineID string
	ch        chan protocol.ControlAckPayload
}

type telemetryUpdaterStore interface {
	UpdateMachineTelemetry(ctx context.Context, id string, status domain.MachineStatus, telemetryJSON string, lastSeenAt time.Time) (int64, error)
}

type appliedVersionConfirmer interface {
	ConfirmMachineAppliedVersion(context.Context, string, int64, bool) error
}

type statusUpdaterStore interface {
	UpdateMachineStatus(ctx context.Context, id string, status domain.MachineStatus, lastSeenAt time.Time) error
}

type capabilitiesUpdaterStore interface {
	UpdateMachineCapabilitiesAndStatus(ctx context.Context, id, capabilitiesJSON string, status domain.MachineStatus, lastSeenAt time.Time) error
}

type detailedTrafficStore interface {
	RecordTrafficBatchDetailed(ctx context.Context, machineID, reportID string, windowStart, windowEnd int64, records []domain.TrafficUsageRecord) (bool, []string, error)
}

type detailedTrafficUsersStore interface {
	RecordTrafficBatchWithUsers(ctx context.Context, machineID, reportID string, windowStart, windowEnd int64, records []domain.TrafficUsageRecord) (bool, []string, []domain.User, error)
}

const (
	heartbeatResyncBaseCooldown = 30 * time.Second
	heartbeatResyncMaxCooldown  = 5 * time.Minute
)

type agentConn struct {
	connID                     string
	machineID                  string
	supportsSalamander         bool
	ws                         *websocket.Conn
	sendCh                     chan []byte
	done                       chan struct{}
	closeOnce                  sync.Once
	pushMu                     sync.Mutex
	lastPushedVersion          int64
	lastHeartbeatResyncDesired int64
	lastHeartbeatResyncAt      time.Time
	heartbeatResyncStreak      int
	runtimeMu                  sync.Mutex
	nginxRuntime               domain.NginxBlacklistRuntime
}

func (c *agentConn) recordPush(desiredVer int64, now time.Time) {
	c.pushMu.Lock()
	defer c.pushMu.Unlock()
	c.recordPushLocked(desiredVer, now)
}

func (c *agentConn) recordPushLocked(desiredVer int64, now time.Time) {
	if desiredVer <= 0 {
		return
	}
	if desiredVer != c.lastHeartbeatResyncDesired {
		c.lastHeartbeatResyncDesired = desiredVer
		c.lastHeartbeatResyncAt = now
		c.heartbeatResyncStreak = 1
		return
	}
	if c.lastHeartbeatResyncAt.IsZero() {
		c.lastHeartbeatResyncAt = now
	}
	if c.heartbeatResyncStreak <= 0 {
		c.heartbeatResyncStreak = 1
	}
}

func (c *agentConn) shouldResyncOnHeartbeat(desiredVer, appliedVer int64, now time.Time) bool {
	c.pushMu.Lock()
	defer c.pushMu.Unlock()

	if desiredVer <= 0 || appliedVer >= desiredVer {
		c.heartbeatResyncStreak = 0
		c.lastHeartbeatResyncDesired = 0
		return false
	}

	if desiredVer != c.lastHeartbeatResyncDesired {
		c.lastHeartbeatResyncDesired = desiredVer
		c.lastHeartbeatResyncAt = now
		c.heartbeatResyncStreak = 1
		return true
	}

	cooldown := heartbeatResyncBaseCooldown
	for i := 1; i < c.heartbeatResyncStreak; i++ {
		cooldown *= 2
		if cooldown >= heartbeatResyncMaxCooldown {
			cooldown = heartbeatResyncMaxCooldown
			break
		}
	}
	if now.Sub(c.lastHeartbeatResyncAt) < cooldown {
		return false
	}
	c.lastHeartbeatResyncAt = now
	c.heartbeatResyncStreak++
	return true
}

func (c *agentConn) enqueue(frame []byte) bool {
	select {
	case <-c.done:
		return false
	default:
	}
	select {
	case c.sendCh <- frame:
		return true
	case <-c.done:
		return false
	default:
		return false
	}
}

func (c *agentConn) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.ws.Close()
	})
}

// NewHub constructs a Hub wired to store and comp.
func NewHub(store domain.Store, comp *compiler.Compiler, opts ...HubOption) *Hub {
	if comp == nil {
		comp = compiler.NewCompiler()
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &Hub{
		store:              store,
		compiler:           comp,
		offlineGracePeriod: defaultOfflineGracePeriod,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			CheckOrigin: func(r *http.Request) bool {
				return true
			},
		},
		heartbeatIntervalSec: defaultHeartbeatIntervalSec,
		authTimeout:          defaultAuthTimeout,
		writeTimeout:         defaultWriteTimeout,
		defaultCertPath:      defaultACMECertPath,
		defaultKeyPath:       defaultACMEKeyPath,
		logger:               log.New(io.Discard, "", 0),
		ctx:                  ctx,
		cancel:               cancel,
		conns:                make(map[string]*agentConn),
		offlineTimers:        make(map[string]*time.Timer),
		offlineGen:           make(map[string]uint64),
		offlineAlerted:       make(map[string]bool),
		machineMeta:          make(map[string]machineSummary),
		trafficBaselines:     make(map[string]*trafficBaselineState),
		pendingCtrl:          make(map[string]pendingControl),
		ops:                  newOpsBroker(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

// HandleWS upgrades an incoming HTTP request to an edge node WebSocket session.
func (h *Hub) HandleWS(w http.ResponseWriter, r *http.Request) {
	if h.closed.Load() {
		http.Error(w, "server shutting down", http.StatusServiceUnavailable)
		return
	}
	ws, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	headerToken := extractHeaderMachineToken(r)
	h.mu.Lock()
	if h.closed.Load() {
		h.mu.Unlock()
		_ = ws.Close()
		return
	}
	h.wg.Add(1)
	h.mu.Unlock()
	go h.serveConn(ws, headerToken)
}

func (h *Hub) spawnTracked(fn func()) bool {
	h.mu.Lock()
	if h.closed.Load() {
		h.mu.Unlock()
		return false
	}
	h.wg.Add(1)
	h.mu.Unlock()
	go func() {
		defer h.wg.Done()
		fn()
	}()
	return true
}

func extractHeaderMachineToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Machine-Token")); tok != "" {
		return tok
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

func (h *Hub) serveConn(ws *websocket.Conn, headerToken string) {
	defer h.wg.Done()

	ac := &agentConn{
		connID: uuid.NewString(),
		ws:     ws,
		sendCh: make(chan []byte, defaultSendQueueSize),
		done:   make(chan struct{}),
	}
	defer ac.close()

	// Step 1: Enforce strict auth.hello gating as the first frame.
	_ = ws.SetReadDeadline(time.Now().Add(h.authTimeout))
	msgType, raw, err := ws.ReadMessage()
	if err != nil {
		return
	}
	if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
		h.writeClose(ws, websocket.CloseUnsupportedData, "unsupported frame type")
		return
	}

	env, err := protocol.DecodeEnvelope(raw)
	if err != nil || env.Type != protocol.TypeAuthHello {
		h.sendAuthErrorAndClose(ws, "auth.hello required")
		return
	}

	hello, err := protocol.DecodePayload[protocol.AuthHelloPayload](env)
	if err != nil {
		h.sendAuthErrorAndClose(ws, "invalid auth.hello payload")
		return
	}

	token := strings.TrimSpace(hello.MachineToken)
	if token != "" && headerToken != "" && token != headerToken {
		h.sendAuthErrorAndClose(ws, "machine token mismatch")
		return
	}
	if token == "" {
		token = headerToken
	}
	if token == "" {
		h.sendAuthErrorAndClose(ws, "missing machine token")
		return
	}

	opCtx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
	machine, err := h.store.GetMachineByTokenHash(opCtx, crypto.HashToken(token))
	cancel()
	if err != nil || machine == nil {
		h.sendAuthErrorAndClose(ws, "unauthorized machine token")
		return
	}

	ac.machineID = machine.ID
	ac.supportsSalamander = protocol.SupportsTunnelSalamander(hello.AgentVersion)
	_ = ws.SetReadDeadline(time.Time{})

	// Start dedicated writer goroutine before queuing any outbound messages.
	var writeWG sync.WaitGroup
	writeWG.Add(1)
	go func() {
		defer writeWG.Done()
		h.writeLoop(ac)
	}()
	defer func() {
		ac.close()
		writeWG.Wait()
	}()

	// Register connection and ensure stale disconnects cannot clobber newer sessions.
	// Hold the push lock before registration so peer refreshes cannot precede auth.welcome.
	ac.pushMu.Lock()
	ac.nginxRuntime.Online = true
	if failures, ok := h.store.(interface {
		LastMachineApplyFailure(context.Context, string) (*domain.NginxSyncFailure, error)
	}); ok {
		readCtx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
		failure, err := failures.LastMachineApplyFailure(readCtx, machine.ID)
		cancel()
		if err == nil {
			if failure != nil {
				ac.nginxRuntime.PartialVersion = failure.UncertainNginxVersion
				if failure.State != "partial" {
					ac.nginxRuntime.EdgeFailure = failure
				}
			}
		}
	}
	running := ac.observeRunningVersion(hello.AppliedVersion, machine.DesiredVersion, false)
	h.updateMachineMeta(machine)
	h.registerConn(machine.ID, ac)
	defer h.unregisterConn(machine.ID, ac.connID)

	// Persist capabilities + online status.
	h.persistAuthHelloMachineState(machine.ID, hello)

	// Serialize initial auth.welcome and any initial sync ahead of concurrent NotifyMachine pushes.
	opCtx, cancel = context.WithTimeout(h.ctx, defaultOpTimeout)
	latest, err := h.store.GetMachine(opCtx, machine.ID)
	cancel()
	if err == nil && latest != nil {
		machine = latest
	}

	partialApply := ac.hasPartialNginxApply()
	if !partialApply {
		h.recoverAppliedVersion(machine.ID, machine.DesiredVersion, running)
	}
	needFullSync := running < machine.DesiredVersion || partialApply
	if hello.AppliedVersion == machine.DesiredVersion && machine.LastError != "" {
		// Ask for an explicit result when a previous failure makes the passive report ambiguous.
		needFullSync = true
	}
	if !needFullSync {
		if store, ok := h.store.(interface {
			HasUnconfirmedNginxActivation(context.Context, string) (bool, error)
		}); ok {
			readCtx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
			needsConfirmation, err := store.HasUnconfirmedNginxActivation(readCtx, machine.ID)
			cancel()
			if err == nil {
				needFullSync = needsConfirmation
			}
		}
	}
	if !needFullSync {
		opCtx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
		tunnels, tErr := h.store.ListReverseTunnelsByMachine(opCtx, machine.ID)
		cancel()
		if tErr != nil {
			h.logger.Printf("hub: check reverse tunnels on reconnect for %s failed: %v", machine.ID, tErr)
		} else {
			for _, tun := range tunnels {
				if tun.Enabled &&
					(tun.Transport == domain.TunnelTransportWSSYamux || tun.Transport == domain.TunnelTransportQUICMux) &&
					(tun.EntryMachineID == machine.ID || tun.TargetMachineID == machine.ID) {
					needFullSync = true
					break
				}
			}
		}
	}
	welcome := protocol.AuthWelcomePayload{
		MachineID:            machine.ID,
		HeartbeatIntervalSec: h.heartbeatIntervalSec,
		NeedFullSync:         needFullSync,
		DesiredVersion:       machine.DesiredVersion,
	}
	if err := h.sendEnvelope(ac, protocol.TypeAuthWelcome, machine.ID, welcome); err != nil {
		ac.pushMu.Unlock()
		return
	}

	if needFullSync {
		opCtx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
		if _, err := h.pushDesiredStateLocked(opCtx, ac); err != nil {
			h.logger.Printf("hub: initial sync compile failed for machine %s: %v", machine.ID, err)
		}
		cancel()
	}
	ac.pushMu.Unlock()
	h.spawnTracked(func() {
		h.refreshSalamanderPeers(machine.ID)
	})

	// Step 2: Main read loop for authenticated edge node frames.
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-ac.done:
			return
		default:
		}

		msgType, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
			continue
		}

		frameEnv, err := protocol.DecodeEnvelope(data)
		if err != nil {
			h.logger.Printf("hub: malformed envelope from machine %s: %v", machine.ID, err)
			return
		}
		h.handleAuthenticatedEnvelope(ac, machine.ID, frameEnv)
	}
}

func (h *Hub) writeLoop(ac *agentConn) {
	for {
		select {
		case <-ac.done:
			return
		case <-h.ctx.Done():
			return
		case frame := <-ac.sendCh:
			_ = ac.ws.SetWriteDeadline(time.Now().Add(h.writeTimeout))
			if err := ac.ws.WriteMessage(websocket.TextMessage, frame); err != nil {
				ac.close()
				return
			}
		}
	}
}

func (h *Hub) sendAuthErrorAndClose(ws *websocket.Conn, reason string) {
	h.writeClose(ws, websocket.ClosePolicyViolation, reason)
}

func (h *Hub) writeClose(ws *websocket.Conn, code int, reason string) {
	_ = ws.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason))
	_ = ws.Close()
}

func (h *Hub) updateMachineMeta(m *domain.Machine) {
	if m == nil || m.ID == "" {
		return
	}
	h.mu.Lock()
	h.machineMeta[m.ID] = machineSummary{
		name:     m.Name,
		region:   m.Region,
		publicIP: m.PublicIP,
	}
	h.mu.Unlock()
}

func (h *Hub) publishEvent(evType domain.EventType, payload map[string]any) {
	if h == nil || h.hookBus == nil || h.closed.Load() {
		return
	}
	h.hookBus.Publish(domain.Event{
		ID:        uuid.NewString(),
		Type:      evType,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	})
}

func (h *Hub) registerConn(machineID string, ac *agentConn) {
	h.mu.Lock()
	prev := h.conns[machineID]
	h.conns[machineID] = ac
	h.offlineGen[machineID]++
	if t, exists := h.offlineTimers[machineID]; exists {
		delete(h.offlineTimers, machineID)
		if t.Stop() {
			h.wg.Done()
		}
	}
	wasOfflineAlerted := h.offlineAlerted[machineID]
	h.offlineAlerted[machineID] = false
	meta := h.machineMeta[machineID]
	h.mu.Unlock()

	if prev != nil && prev.connID != ac.connID {
		prev.close()
	}
	if wasOfflineAlerted {
		h.publishEvent(domain.EventNodeOnline, map[string]any{
			"machine_id":   machineID,
			"machine_name": meta.name,
			"region":       meta.region,
			"public_ip":    meta.publicIP,
		})
	}
}

func (h *Hub) unregisterConn(machineID, connID string) {
	h.mu.Lock()
	cur, ok := h.conns[machineID]
	removed := false
	if ok && cur.connID == connID {
		delete(h.conns, machineID)
		removed = true
	}
	if removed && !h.closed.Load() && h.hookBus != nil {
		if prevTimer, exists := h.offlineTimers[machineID]; exists {
			delete(h.offlineTimers, machineID)
			if prevTimer.Stop() {
				h.wg.Done()
			}
		}
		gen := h.offlineGen[machineID] + 1
		h.offlineGen[machineID] = gen
		grace := h.offlineGracePeriod
		if grace <= 0 {
			grace = defaultOfflineGracePeriod
		}
		h.wg.Add(1)
		h.offlineTimers[machineID] = time.AfterFunc(grace, func() {
			defer h.wg.Done()
			h.fireOfflineAlert(machineID, gen)
		})
	}
	h.mu.Unlock()

	if !removed || h.closed.Load() {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	now := time.Now().UTC()
	if su, ok := h.store.(statusUpdaterStore); ok {
		_ = su.UpdateMachineStatus(ctx, machineID, domain.MachineStatusOffline, now)
		return
	}
	m, err := h.store.GetMachine(ctx, machineID)
	if err != nil || m == nil {
		return
	}
	_ = h.store.UpdateMachineStatusAndTelemetry(ctx, machineID, domain.MachineStatusOffline, m.TelemetryJSON, now, m.LastError)
}

// TunnelSalamanderReady uses only the current authenticated connections.
func (h *Hub) TunnelSalamanderReady(entryID, targetID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return supportsLiveSalamander(h.conns[entryID]) && supportsLiveSalamander(h.conns[targetID])
}

func supportsLiveSalamander(ac *agentConn) bool {
	if ac == nil || !ac.supportsSalamander {
		return false
	}
	select {
	case <-ac.done:
		return false
	default:
		return true
	}
}

func (h *Hub) refreshSalamanderPeers(machineID string) {
	ctx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
	defer cancel()
	tunnels, err := h.store.ListReverseTunnelsByMachine(ctx, machineID)
	if err != nil {
		h.logger.Printf("hub: look up Salamander peers for %s: %v", machineID, err)
		return
	}
	peers := make(map[string]struct{})
	for _, tun := range tunnels {
		if !tun.Enabled || tun.ObfsType != domain.TunnelObfsSalamander {
			continue
		}
		peer := tun.EntryMachineID
		if peer == machineID {
			peer = tun.TargetMachineID
		}
		peers[peer] = struct{}{}
	}
	for peer := range peers {
		if err := h.NotifyMachine(ctx, peer); err != nil {
			h.logger.Printf("hub: refresh Salamander peer %s: %v", peer, err)
		}
	}
}

func (h *Hub) fireOfflineAlert(machineID string, gen uint64) {
	h.mu.Lock()
	if h.closed.Load() || h.offlineGen[machineID] != gen || h.conns[machineID] != nil {
		h.mu.Unlock()
		return
	}
	delete(h.offlineTimers, machineID)
	meta := h.machineMeta[machineID]
	h.mu.Unlock()

	if h.store != nil {
		ctx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
		m, err := h.store.GetMachine(ctx, machineID)
		cancel()
		if errors.Is(err, domain.ErrNotFound) || m == nil {
			return
		}
		if err != nil && (h.closed.Load() || errors.Is(err, context.Canceled)) {
			return
		}
		if m != nil && meta.name == "" {
			meta = machineSummary{
				name:     m.Name,
				region:   m.Region,
				publicIP: m.PublicIP,
			}
		}
	}

	h.mu.Lock()
	if h.closed.Load() || h.offlineGen[machineID] != gen || h.conns[machineID] != nil {
		h.mu.Unlock()
		return
	}
	h.offlineAlerted[machineID] = true
	h.mu.Unlock()

	h.publishEvent(domain.EventNodeOffline, map[string]any{
		"machine_id":   machineID,
		"machine_name": meta.name,
		"region":       meta.region,
		"public_ip":    meta.publicIP,
	})
}

func (h *Hub) persistAuthHelloMachineState(machineID string, hello protocol.AuthHelloPayload) {
	ctx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
	defer cancel()

	caps := map[string]any{
		"agent_version":   hello.AgentVersion,
		"hostname":        hello.Hostname,
		"os":              hello.OS,
		"arch":            hello.Arch,
		"nginx_version":   hello.NginxVersion,
		"singbox_version": hello.SingboxVersion,
		"unbound_version": hello.UnboundVersion,
	}
	capBytes, err := json.Marshal(caps)
	if err != nil {
		capBytes = []byte("{}")
	}

	now := time.Now().UTC()
	if cu, ok := h.store.(capabilitiesUpdaterStore); ok {
		if err := cu.UpdateMachineCapabilitiesAndStatus(ctx, machineID, string(capBytes), domain.MachineStatusOnline, now); err == nil {
			return
		}
	}

	m, err := h.store.GetMachine(ctx, machineID)
	if err != nil || m == nil {
		return
	}
	m.CapabilitiesJSON = string(capBytes)
	m.Status = domain.MachineStatusOnline
	m.LastSeenAt = &now
	if err := h.store.UpdateMachine(ctx, m); err != nil {
		_ = h.store.UpdateMachineStatusAndTelemetry(ctx, machineID, domain.MachineStatusOnline, m.TelemetryJSON, now, m.LastError)
	}
}

func (h *Hub) recoverAppliedVersion(machineID string, desired, applied int64) {
	if desired == 0 || desired != applied {
		return
	}
	if store, ok := h.store.(appliedVersionConfirmer); ok {
		ctx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
		defer cancel()
		if err := store.ConfirmMachineAppliedVersion(ctx, machineID, applied, true); err != nil {
			h.logger.Printf("hub: recover applied version for %s: %v", machineID, err)
		}
	}
}

func (h *Hub) NginxBlacklistRuntime(machineID string) domain.NginxBlacklistRuntime {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if ac := h.conns[machineID]; ac != nil {
		ac.runtimeMu.Lock()
		defer ac.runtimeMu.Unlock()
		return ac.nginxRuntime
	}
	return domain.NginxBlacklistRuntime{}
}

// Heartbeats and apply results can arrive out of sampling order because the
// edge sends them from different goroutines. A heartbeat cannot undo a newer
// explicit result on this connection. A new connection starts without that
// floor and may report an older configuration after a cold start.
func (ac *agentConn) observeRunningVersion(version, desired int64, explicit bool) int64 {
	ac.runtimeMu.Lock()
	defer ac.runtimeMu.Unlock()
	runtime := &ac.nginxRuntime
	if version >= 0 && version <= desired && (explicit || (version >= runtime.ConfirmedVersion &&
		(runtime.EdgeFailure == nil || version != runtime.EdgeFailure.Version))) {
		runtime.RunningVersion = version
		if explicit {
			runtime.ConfirmedVersion = version
		}
		if runtime.EdgeFailure != nil && runtime.EdgeFailure.Version <= version {
			runtime.EdgeFailure = nil
		}
	}
	return runtime.RunningVersion
}

func (ac *agentConn) hasPartialNginxApply() bool {
	ac.runtimeMu.Lock()
	defer ac.runtimeMu.Unlock()
	return ac.nginxRuntime.PartialVersion > 0
}

func (ac *agentConn) confirmCompleteApply(version int64) {
	ac.runtimeMu.Lock()
	defer ac.runtimeMu.Unlock()
	if version >= ac.nginxRuntime.PartialVersion {
		ac.nginxRuntime.PartialVersion = 0
	}
}

func (ac *agentConn) recordRuntimeApplyFailure(version int64, message string, rolledBack, partial bool) (int64, bool) {
	ac.runtimeMu.Lock()
	defer ac.runtimeMu.Unlock()
	runtime := &ac.nginxRuntime
	if version <= runtime.ConfirmedVersion || (runtime.EdgeFailure != nil && version < runtime.EdgeFailure.Version) {
		return runtime.RunningVersion, false
	}
	if runtime.RunningVersion >= version {
		runtime.RunningVersion = runtime.ConfirmedVersion
	}
	if partial {
		runtime.PartialVersion = max(runtime.PartialVersion, version)
		runtime.EdgeFailure = nil
		return runtime.RunningVersion, true
	}
	state := "failed"
	if rolledBack {
		state = "rolled_back"
	}
	runtime.EdgeFailure = &domain.NginxSyncFailure{Version: version, State: state, Message: message}
	return runtime.RunningVersion, true
}

func (h *Hub) handleAuthenticatedEnvelope(ac *agentConn, machineID string, env *protocol.Envelope) {
	switch env.Type {
	case protocol.TypeHeartbeatTelemetry:
		payload, err := protocol.DecodePayload[protocol.HeartbeatTelemetryPayload](env)
		if err != nil {
			h.logger.Printf("hub: invalid heartbeat.telemetry from %s: %v", machineID, err)
			return
		}
		telBytes, err := json.Marshal(payload)
		if err != nil {
			telBytes = []byte("{}")
		}
		now := time.Now().UTC()
		ctx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
		var desiredVer int64
		if tu, ok := h.store.(telemetryUpdaterStore); ok {
			desiredVer, _ = tu.UpdateMachineTelemetry(ctx, machineID, domain.MachineStatusOnline, string(telBytes), now)
		} else {
			m, mErr := h.store.GetMachine(ctx, machineID)
			lastErr := ""
			if mErr == nil && m != nil {
				lastErr = m.LastError
				desiredVer = m.DesiredVersion
			}
			_ = h.store.UpdateMachineStatusAndTelemetry(ctx, machineID, domain.MachineStatusOnline, string(telBytes), now, lastErr)
		}
		appliedForResync := ac.observeRunningVersion(payload.AppliedVersion, desiredVer, false)
		if ac.hasPartialNginxApply() {
			appliedForResync = 0
		} else {
			h.recoverAppliedVersion(machineID, desiredVer, appliedForResync)
		}
		if len(payload.Tunnels) > 0 {
			h.persistTunnelTelemetry(ctx, machineID, payload.Tunnels, now)
		}
		cancel()

		if desiredVer > 0 && appliedForResync < desiredVer && ac.shouldResyncOnHeartbeat(desiredVer, appliedForResync, now) {
			h.spawnTracked(func() {
				pushCtx, pushCancel := context.WithTimeout(h.ctx, defaultOpTimeout)
				defer pushCancel()
				_ = h.NotifyMachine(pushCtx, machineID)
			})
		}

	case protocol.TypeApplyResult:
		payload, err := protocol.DecodePayload[protocol.ApplyResultPayload](env)
		if err != nil {
			h.logger.Printf("hub: invalid apply.result from %s: %v", machineID, err)
			return
		}
		ctx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
		defer cancel()
		if strings.EqualFold(strings.TrimSpace(payload.Status), "applied") {
			appliedVer := payload.AppliedVersion
			if appliedVer == 0 {
				appliedVer = payload.DesiredVersion
			}
			if payload.DesiredVersion != 0 && appliedVer != payload.DesiredVersion {
				return
			}
			cur, err := h.store.GetMachine(ctx, machineID)
			if err != nil || appliedVer <= 0 || appliedVer > cur.DesiredVersion {
				return
			}
			ac.observeRunningVersion(appliedVer, cur.DesiredVersion, true)
			ac.confirmCompleteApply(appliedVer)
			if store, ok := h.store.(appliedVersionConfirmer); ok {
				err = store.ConfirmMachineAppliedVersion(ctx, machineID, appliedVer, false)
			} else {
				err = h.store.MarkMachineAppliedVersion(ctx, machineID, appliedVer, "")
			}
			if err != nil {
				h.logger.Printf("hub: MarkMachineAppliedVersion(%s) failed: %v", machineID, err)
			}
		} else {
			cur, gErr := h.store.GetMachine(ctx, machineID)
			if gErr == nil && cur != nil {
				if payload.DesiredVersion > cur.DesiredVersion {
					return
				}
				if payload.DesiredVersion > 0 {
					nginx := payload.Steps["nginx"]
					rolledBack := nginx.Status == "rolled_back" && strings.HasPrefix(nginx.Error, "nginx apply failed (rolled back):")
					// A successful Nginx step describes the attempted apply. The old
					// whole-machine version does not certify the final Nginx revision
					// after a downstream failure. Batch two needs per-step revisions.
					partial := nginx.Status == "ok" || nginx.Status == "reloaded" || nginx.Status == "skipped"
					if payload.AppliedVersion > 0 && payload.AppliedVersion < payload.DesiredVersion {
						ac.observeRunningVersion(payload.AppliedVersion, cur.DesiredVersion, true)
					}
					running, accepted := ac.recordRuntimeApplyFailure(payload.DesiredVersion, payload.ErrorMessage, rolledBack, partial)
					if !accepted {
						return
					}
					ac.recordPush(payload.DesiredVersion, time.Now().UTC())
					if recorder, ok := h.store.(interface {
						RecordMachineApplyFailureOnConnection(context.Context, string, int64, string, bool, bool, int64) error
					}); ok {
						if err := recorder.RecordMachineApplyFailureOnConnection(ctx, machineID, payload.DesiredVersion, payload.ErrorMessage, rolledBack, partial, running); err != nil {
							h.logger.Printf("hub: record apply failure for %s: %v", machineID, err)
						}
						return
					}
				}
				_ = h.store.MarkMachineAppliedVersion(ctx, machineID, cur.AppliedVersion, payload.ErrorMessage)
			}
		}

	case protocol.TypeTrafficReport:
		payload, err := protocol.DecodePayload[protocol.TrafficReportPayload](env)
		if err != nil {
			h.logger.Printf("hub: invalid traffic.report from %s: %v", machineID, err)
			return
		}
		records := make([]domain.TrafficUsageRecord, 0, len(payload.Records))
		for _, rec := range payload.Records {
			records = append(records, domain.TrafficUsageRecord{
				UserUUID:   rec.UserUUID,
				InboundTag: rec.InboundTag,
				UpBytes:    rec.UpBytes,
				DownBytes:  rec.DownBytes,
			})
		}

		ctx, cancel := context.WithTimeout(h.ctx, defaultOpTimeout)
		var (
			recErr              error
			applied             bool
			newlyExhaustedUsers []domain.User
			affectedMachines    []string
		)
		if dsu, ok := h.store.(detailedTrafficUsersStore); ok {
			var newlyInactiveGroups []string
			applied, newlyInactiveGroups, newlyExhaustedUsers, recErr = dsu.RecordTrafficBatchWithUsers(ctx, machineID, payload.ReportID, payload.WindowStart, payload.WindowEnd, records)
			if recErr == nil && applied && len(newlyInactiveGroups) > 0 {
				affectedMachines = h.bumpMachinesForGroups(ctx, newlyInactiveGroups)
			}
		} else if ds, ok := h.store.(detailedTrafficStore); ok {
			var newlyInactiveGroups []string
			applied, newlyInactiveGroups, recErr = ds.RecordTrafficBatchDetailed(ctx, machineID, payload.ReportID, payload.WindowStart, payload.WindowEnd, records)
			if recErr == nil && applied && len(newlyInactiveGroups) > 0 {
				affectedMachines = h.bumpMachinesForGroups(ctx, newlyInactiveGroups)
			}
		} else {
			recErr = h.store.RecordTrafficBatch(ctx, machineID, payload.ReportID, payload.WindowStart, payload.WindowEnd, records)
			applied = recErr == nil
			if recErr == nil && len(records) > 0 {
				affectedMachines = h.checkQuotaExhaustedMachines(ctx, records)
			}
		}
		if recErr == nil && applied && h.hookBus != nil {
			for _, u := range newlyExhaustedUsers {
				h.publishEvent(domain.EventTrafficExceeded, map[string]any{
					"user_id":             u.ID,
					"username":            u.Username,
					"group_id":            u.GroupID,
					"machine_id":          machineID,
					"traffic_used_up":     u.TrafficUsedUp,
					"traffic_used_down":   u.TrafficUsedDown,
					"traffic_limit_bytes": u.TrafficLimitBytes,
				})
			}
			h.evaluateTrafficAnomaly(ctx, machineID, payload, records)
		}
		cancel()

		ack := protocol.TrafficAckPayload{
			ReportID: payload.ReportID,
			Accepted: recErr == nil,
		}
		if recErr != nil {
			ack.Error = recErr.Error()
		}
		_ = h.sendEnvelope(ac, protocol.TypeTrafficAck, machineID, ack)

		if len(affectedMachines) > 0 {
			ids := affectedMachines
			h.spawnTracked(func() {
				pushCtx, pushCancel := context.WithTimeout(h.ctx, defaultOpTimeout)
				defer pushCancel()
				for _, mid := range ids {
					_ = h.NotifyMachine(pushCtx, mid)
				}
			})
		}

	case protocol.TypeControlAck:
		ack, err := protocol.DecodePayload[protocol.ControlAckPayload](env)
		if err != nil {
			h.logger.Printf("hub: invalid control.ack from %s: %v", machineID, err)
			return
		}
		if strings.TrimSpace(ack.RequestID) == "" {
			return
		}
		h.ctrlMu.Lock()
		if entry, ok := h.pendingCtrl[ack.RequestID]; ok && entry.machineID == machineID {
			delete(h.pendingCtrl, ack.RequestID)
			select {
			case entry.ch <- ack:
			default:
			}
		}
		h.ctrlMu.Unlock()
	default:
		h.logger.Printf("hub: ignoring unsupported envelope type %q from %s", env.Type, machineID)
	}
}

type trafficAnomalyThreshold struct {
	WindowBytesThreshold int64   `json:"window_bytes_threshold"`
	BaselineMultiplier   float64 `json:"baseline_multiplier"`
	MinBaselineSamples   int     `json:"min_baseline_samples"`
	MinAnomalyBytes      int64   `json:"min_anomaly_bytes"`
}

func saturatingAddInt64(a, b int64) int64 {
	const maxInt64 = 1<<63 - 1
	if b <= 0 {
		return a
	}
	if a >= maxInt64-b {
		return maxInt64
	}
	return a + b
}

func (h *Hub) evaluateTrafficAnomaly(ctx context.Context, machineID string, payload protocol.TrafficReportPayload, records []domain.TrafficUsageRecord) {
	if h == nil || h.hookBus == nil || h.store == nil || len(records) == 0 {
		return
	}
	var windowTotalBytes int64
	for _, rec := range records {
		if rec.UpBytes > 0 {
			windowTotalBytes = saturatingAddInt64(windowTotalBytes, rec.UpBytes)
		}
		if rec.DownBytes > 0 {
			windowTotalBytes = saturatingAddInt64(windowTotalBytes, rec.DownBytes)
		}
	}
	if windowTotalBytes <= 0 {
		return
	}

	rules, err := h.store.ListAlertRules(ctx)
	if err != nil {
		return
	}

	h.trafficBaselineMu.Lock()
	var prevEWMA float64
	var prevSamples int
	if st := h.trafficBaselines[machineID]; st != nil {
		prevEWMA = st.ewma
		prevSamples = st.samples
	}
	h.trafficBaselineMu.Unlock()

	var matchedRuleIDs []string
	for _, r := range rules {
		if !r.Enabled || r.EventType != domain.EventTrafficAnomaly {
			continue
		}
		var th trafficAnomalyThreshold
		if strings.TrimSpace(r.ThresholdJSON) != "" {
			if err := json.Unmarshal([]byte(r.ThresholdJSON), &th); err != nil {
				continue
			}
		}
		minSamples := th.MinBaselineSamples
		if minSamples <= 0 {
			minSamples = 3
		}
		staticMatch := th.WindowBytesThreshold > 0 && windowTotalBytes >= th.WindowBytesThreshold
		baselineMatch := th.BaselineMultiplier > 0 &&
			prevSamples >= minSamples &&
			prevEWMA > 0 &&
			float64(windowTotalBytes) >= prevEWMA*th.BaselineMultiplier &&
			windowTotalBytes >= th.MinAnomalyBytes
		if staticMatch || baselineMatch {
			matchedRuleIDs = append(matchedRuleIDs, r.ID)
		}
	}

	h.trafficBaselineMu.Lock()
	if len(matchedRuleIDs) == 0 {
		st := h.trafficBaselines[machineID]
		if st == nil {
			h.trafficBaselines[machineID] = &trafficBaselineState{
				ewma:    float64(windowTotalBytes),
				samples: 1,
			}
		} else {
			const ewmaAlpha = 0.2
			st.ewma = ewmaAlpha*float64(windowTotalBytes) + (1-ewmaAlpha)*st.ewma
			st.samples++
		}
	}
	h.trafficBaselineMu.Unlock()

	if len(matchedRuleIDs) == 0 {
		return
	}

	h.mu.RLock()
	meta := h.machineMeta[machineID]
	h.mu.RUnlock()

	h.publishEvent(domain.EventTrafficAnomaly, map[string]any{
		"machine_id":       machineID,
		"machine_name":     meta.name,
		"report_id":        payload.ReportID,
		"window_start":     payload.WindowStart,
		"window_end":       payload.WindowEnd,
		"window_bytes":     windowTotalBytes,
		"baseline_bytes":   int64(prevEWMA),
		"matched_rule_ids": matchedRuleIDs,
	})
}

func (h *Hub) checkQuotaExhaustedMachines(ctx context.Context, records []domain.TrafficUsageRecord) []string {
	now := time.Now().UTC()
	seenUUID := make(map[string]struct{}, len(records))
	exhaustedGroups := make(map[string]struct{})

	for _, rec := range records {
		if rec.UserUUID == "" {
			continue
		}
		if _, done := seenUUID[rec.UserUUID]; done {
			continue
		}
		seenUUID[rec.UserUUID] = struct{}{}

		u, err := h.store.GetUserByUUID(ctx, rec.UserUUID)
		if err != nil || u == nil {
			continue
		}
		if !u.IsActive(now) && u.GroupID != "" {
			exhaustedGroups[u.GroupID] = struct{}{}
		}
	}

	if len(exhaustedGroups) == 0 {
		return nil
	}
	groupIDs := make([]string, 0, len(exhaustedGroups))
	for gid := range exhaustedGroups {
		groupIDs = append(groupIDs, gid)
	}
	return h.bumpMachinesForGroups(ctx, groupIDs)
}

func (h *Hub) bumpMachinesForGroups(ctx context.Context, groupIDs []string) []string {
	machineSet := make(map[string]struct{})
	for _, groupID := range groupIDs {
		nodes, err := h.store.ListNodesForGroup(ctx, groupID)
		if err != nil {
			continue
		}
		for _, n := range nodes {
			inb, err := h.store.GetInbound(ctx, n.InboundID)
			if err != nil || inb == nil {
				continue
			}
			machineSet[inb.MachineID] = struct{}{}
		}
	}

	affected := make([]string, 0, len(machineSet))
	for mid := range machineSet {
		if _, err := h.store.BumpMachineDesiredVersion(ctx, mid); err == nil {
			affected = append(affected, mid)
		}
	}
	sort.Strings(affected)
	return affected
}

// CompileDesiredState builds the declarative desired state payload for machineID.
func (h *Hub) CompileDesiredState(ctx context.Context, machineID string) (*protocol.SyncDesiredStatePayload, error) {
	if strings.TrimSpace(machineID) == "" {
		return nil, fmt.Errorf("%w: machineID must not be empty", domain.ErrInvalidInput)
	}
	machine, err := h.store.GetMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}
	inbounds, err := h.store.ListInboundsByMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}
	outbounds, err := h.store.ListOutboundsByMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}
	rules, err := h.store.ListRouteRulesByMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}
	nginxCfgs, err := h.store.ListNginxConfigsByMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}

	var (
		certPaths    map[string]compiler.CertPaths
		desiredCerts []protocol.DesiredCert
	)
	if h.certBundleProvider != nil {
		certPaths, desiredCerts, err = h.certBundleProvider(ctx, machineID)
		if err != nil {
			return nil, err
		}
	} else if h.certPathsProvider != nil {
		certPaths, err = h.certPathsProvider(ctx, machineID)
		if err != nil {
			return nil, err
		}
	}

	tunnels, err := h.store.ListReverseTunnelsByMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}
	// Never silently replace an obfuscated listener with a plaintext one. Suppress
	// only the unavailable tunnel and leave its saved settings ready for recovery.
	for i := range tunnels {
		tun := &tunnels[i]
		if tun.Enabled && tun.ObfsType == domain.TunnelObfsSalamander && !h.TunnelSalamanderReady(tun.EntryMachineID, tun.TargetMachineID) {
			tun.Enabled = false
		}
	}

	desiredNginx, err := compiler.CompileNginx(ctx, compiler.NginxCompileInput{
		Machine:        *machine,
		Configs:        nginxCfgs,
		Inbounds:       inbounds,
		ReverseTunnels: tunnels,
		CertPaths:      certPaths,
	})
	if err != nil {
		return nil, err
	}

	desiredDNS, err := compiler.CompileDNS(ctx, *machine)
	if err != nil {
		return nil, err
	}

	inboundsByID := make(map[string]domain.Inbound, len(inbounds)+len(tunnels))
	for _, in := range inbounds {
		inboundsByID[in.ID] = in
	}
	for _, tun := range tunnels {
		if !tun.Enabled || strings.TrimSpace(tun.TargetInboundID) == "" {
			continue
		}
		if _, exists := inboundsByID[tun.TargetInboundID]; exists {
			continue
		}
		targetInb, gErr := h.store.GetInbound(ctx, tun.TargetInboundID)
		if gErr == nil && targetInb != nil {
			inboundsByID[targetInb.ID] = *targetInb
		} else if gErr != nil && !errors.Is(gErr, domain.ErrNotFound) {
			return nil, gErr
		}
	}

	compiledTunnels, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
		Machine:      *machine,
		Tunnels:      tunnels,
		InboundsByID: inboundsByID,
		CertPaths:    certPaths,
		DecryptKey:   h.tunnelDecryptKey(),
	})
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	inboundInputs := make([]compiler.InboundInput, 0, len(inbounds))
	for _, in := range inbounds {
		inCopy := h.withACMECertFallback(in, certPaths)
		var users []domain.User
		if inCopy.Enabled {
			users, err = h.store.ListActiveUsersForInbound(ctx, inCopy.ID, now)
			if err != nil {
				return nil, err
			}
		}
		inboundInputs = append(inboundInputs, compiler.InboundInput{
			Inbound: inCopy,
			Users:   users,
		})
	}

	compiled, err := h.compiler.Compile(ctx, compiler.CompileInput{
		Machine:             *machine,
		Inbounds:            inboundInputs,
		Outbounds:           outbounds,
		RouteRules:          rules,
		CertPaths:           certPaths,
		SyntheticInbounds:   compiledTunnels.SyntheticInbounds,
		SyntheticOutbounds:  compiledTunnels.SyntheticOutbounds,
		SyntheticEndpoints:  compiledTunnels.SyntheticEndpoints,
		SyntheticRouteRules: compiledTunnels.SyntheticRouteRules,
		Now:                 now,
	})
	if err != nil {
		return nil, err
	}

	portHops := extractPortHops(inbounds)

	return &protocol.SyncDesiredStatePayload{
		DesiredVersion: machine.DesiredVersion,
		Certs:          desiredCerts,
		Tunnels:        compiledTunnels.DesiredTunnels,
		PortHops:       portHops,
		Singbox: &protocol.DesiredSingbox{
			ConfigJSON: json.RawMessage(compiled.ConfigJSON),
			SHA256:     compiled.SHA256,
		},
		Nginx:   desiredNginx,
		DNS:     desiredDNS,
		NetTune: compiler.CompileNetTune(*machine),
	}, nil
}

func (h *Hub) tunnelDecryptKey() []byte {
	if len(h.masterKey) > 0 {
		return h.masterKey
	}
	if h.compiler != nil {
		return h.compiler.DecryptKey()
	}
	return nil
}

func (h *Hub) persistTunnelTelemetry(ctx context.Context, machineID string, reported []protocol.TunnelTelemetry, now time.Time) {
	tunnels, err := h.store.ListReverseTunnelsByMachine(ctx, machineID)
	if err != nil {
		h.logger.Printf("hub: list reverse tunnels for telemetry (%s) failed: %v", machineID, err)
		return
	}
	owned := make(map[string]struct{}, len(tunnels))
	for _, tun := range tunnels {
		if tun.EntryMachineID == machineID || tun.TargetMachineID == machineID {
			owned[tun.ID] = struct{}{}
		}
	}
	for _, item := range reported {
		tunID := strings.TrimSpace(item.ID)
		status := strings.TrimSpace(item.Status)
		if tunID == "" || status == "" {
			continue
		}
		if _, ok := owned[tunID]; !ok {
			continue
		}
		var connAt *time.Time
		if status == "connected" {
			ts := now
			connAt = &ts
		}
		if err := h.store.UpdateReverseTunnelStatus(ctx, tunID, status, item.LatencyMS, connAt); err != nil {
			h.logger.Printf("hub: UpdateReverseTunnelStatus(%s, %s) failed: %v", machineID, tunID, err)
		}
	}
}

func extractPortHops(inbounds []domain.Inbound) []protocol.DesiredPortHop {
	var hops []protocol.DesiredPortHop
	for _, in := range inbounds {
		if !in.Enabled || in.Protocol != domain.ProtocolHysteria2 {
			continue
		}
		if strings.TrimSpace(in.SettingsJSON) == "" {
			continue
		}
		var settings map[string]any
		if err := json.Unmarshal([]byte(in.SettingsJSON), &settings); err != nil {
			continue
		}
		var spec string
		for _, key := range []string{"port_hopping", "ports", "mport"} {
			if raw, ok := settings[key].(string); ok && strings.TrimSpace(raw) != "" {
				spec = strings.TrimSpace(raw)
				break
			}
		}
		if spec == "" {
			continue
		}
		ranges, err := porthop.Parse(spec)
		if err != nil || len(ranges) == 0 {
			continue
		}
		hops = append(hops, protocol.DesiredPortHop{
			Tag:        in.Tag,
			TargetPort: in.ListenPort,
			PortRanges: porthop.FormatSingBox(ranges),
		})
	}
	return hops
}

func (h *Hub) withACMECertFallback(in domain.Inbound, certPaths map[string]compiler.CertPaths) domain.Inbound {
	if !in.Enabled || in.TLSMode != domain.TLSModeACMECert {
		return in
	}
	if in.CertificateID != nil && *in.CertificateID != "" {
		if _, ok := certPaths[*in.CertificateID]; ok {
			return in
		}
	}

	settings := map[string]any{}
	if strings.TrimSpace(in.SettingsJSON) != "" {
		if err := json.Unmarshal([]byte(in.SettingsJSON), &settings); err != nil {
			return in
		}
	}

	changed := false
	if v, _ := settings["certificate_path"].(string); strings.TrimSpace(v) == "" {
		settings["certificate_path"] = h.defaultCertPath
		changed = true
	}
	if v, _ := settings["key_path"].(string); strings.TrimSpace(v) == "" {
		settings["key_path"] = h.defaultKeyPath
		changed = true
	}
	if !changed {
		return in
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		return in
	}
	in.SettingsJSON = string(raw)
	return in
}

func (h *Hub) pushDesiredStateToConn(ctx context.Context, ac *agentConn) error {
	ac.pushMu.Lock()
	defer ac.pushMu.Unlock()
	pushedVer, err := h.pushDesiredStateLocked(ctx, ac)
	if err == nil && pushedVer > 0 {
		ac.recordPushLocked(pushedVer, time.Now().UTC())
	}
	return err
}

func (h *Hub) pushDesiredStateLocked(ctx context.Context, ac *agentConn) (int64, error) {
	var desired *protocol.SyncDesiredStatePayload
	for attempt := 0; ; attempt++ {
		before, err := h.store.GetMachine(ctx, ac.machineID)
		if err != nil {
			return 0, err
		}
		var compileErr error
		desired, compileErr = h.CompileDesiredState(ctx, ac.machineID)
		machine, err := h.store.GetMachine(ctx, ac.machineID)
		if err != nil {
			return 0, err
		}
		if machine.DesiredVersion == before.DesiredVersion && (compileErr != nil || machine.DesiredVersion == desired.DesiredVersion) {
			if compileErr != nil {
				failure := domain.NginxSyncFailure{Version: before.DesiredVersion, State: "compile_failed", Message: "整机配置编译失败，请检查该边缘服务器的配置。"}
				var configErr *compiler.NginxConfigCompileError
				if errors.As(compileErr, &configErr) {
					failure.ConfigID = configErr.ConfigID
					failure.Message = "Nginx 站点配置未通过编译，请检查引用和设置。"
				}
				var missing *compiler.NginxMissingInboundError
				if errors.As(compileErr, &missing) {
					failure.Message = "Nginx 站点引用的入站已不存在。"
				}
				ac.setCenterFailure(&failure, before.DesiredVersion)
				return 0, compileErr
			}
			break
		}
		if attempt == 2 {
			ac.setCenterFailure(&domain.NginxSyncFailure{Version: machine.DesiredVersion, State: "delivery_failed", Message: "编译期间配置连续变更，请重试同步。"}, machine.DesiredVersion)
			return 0, fmt.Errorf("%w: desired state changed during compilation", domain.ErrConflict)
		}
	}
	if desired.DesiredVersion > 0 && ac.lastPushedVersion > 0 && desired.DesiredVersion < ac.lastPushedVersion {
		return 0, nil
	}
	h.mu.RLock()
	if h.conns[ac.machineID] != ac {
		h.mu.RUnlock()
		return 0, ErrMachineOffline
	}
	err := h.sendEnvelope(ac, protocol.TypeSyncDesiredState, ac.machineID, desired)
	h.mu.RUnlock()
	if err != nil {
		ac.setCenterFailure(&domain.NginxSyncFailure{Version: desired.DesiredVersion, State: "delivery_failed", Message: "配置未能放入边缘服务器的发送队列。"}, desired.DesiredVersion)
		return 0, err
	}
	ac.setCenterFailure(nil, desired.DesiredVersion)
	if desired.DesiredVersion > ac.lastPushedVersion {
		ac.lastPushedVersion = desired.DesiredVersion
	}
	return desired.DesiredVersion, nil
}

func (ac *agentConn) setCenterFailure(failure *domain.NginxSyncFailure, version int64) {
	ac.runtimeMu.Lock()
	defer ac.runtimeMu.Unlock()
	if previous := ac.nginxRuntime.CenterFailure; previous == nil || previous.Version <= version {
		ac.nginxRuntime.CenterFailure = failure
	}
}

func (h *Hub) sendEnvelope(ac *agentConn, msgType, machineID string, payload any) error {
	env, err := protocol.NewEnvelope(msgType, machineID, payload)
	if err != nil {
		return err
	}
	raw, err := protocol.EncodeEnvelope(env)
	if err != nil {
		return err
	}
	if !ac.enqueue(raw) {
		return errors.New("cluster: connection send queue full or closed")
	}
	return nil
}

// NotifyMachine compiles desired state and pushes sync.desired_state if machineID is currently online.
func (h *Hub) NotifyMachine(ctx context.Context, machineID string) error {
	if h.closed.Load() {
		return nil
	}
	h.mu.RLock()
	ac := h.conns[machineID]
	h.mu.RUnlock()
	if ac == nil {
		return nil
	}
	return h.pushDesiredStateToConn(ctx, ac)
}

// NotifyMachineStrict compiles desired state and pushes sync.desired_state,
// returning ErrMachineOffline if machineID is not currently connected.
func (h *Hub) NotifyMachineStrict(ctx context.Context, machineID string) error {
	if h.closed.Load() {
		return ErrMachineOffline
	}
	h.mu.RLock()
	ac := h.conns[machineID]
	h.mu.RUnlock()
	if ac == nil {
		return ErrMachineOffline
	}
	return h.pushDesiredStateToConn(ctx, ac)
}

// SendControlAction dispatches an immediate control.action RPC to machineID and awaits control.ack.
func (h *Hub) SendControlAction(ctx context.Context, machineID, action string, params map[string]string) (*protocol.ControlAckPayload, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.closed.Load() {
		return nil, ErrMachineOffline
	}
	if strings.TrimSpace(machineID) == "" {
		return nil, fmt.Errorf("%w: machineID must not be empty", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(action) == "" {
		return nil, fmt.Errorf("%w: action must not be empty", domain.ErrInvalidInput)
	}

	h.mu.RLock()
	ac := h.conns[machineID]
	h.mu.RUnlock()
	if ac == nil {
		return nil, ErrMachineOffline
	}

	requestID := uuid.NewString()
	ackCh := make(chan protocol.ControlAckPayload, 1)

	h.ctrlMu.Lock()
	if h.closed.Load() {
		h.ctrlMu.Unlock()
		return nil, ErrMachineOffline
	}
	if h.pendingCtrl == nil {
		h.pendingCtrl = make(map[string]pendingControl)
	}
	h.pendingCtrl[requestID] = pendingControl{
		machineID: machineID,
		ch:        ackCh,
	}
	h.ctrlMu.Unlock()

	defer func() {
		h.ctrlMu.Lock()
		delete(h.pendingCtrl, requestID)
		h.ctrlMu.Unlock()
	}()

	payload := protocol.ControlActionPayload{
		RequestID: requestID,
		Action:    action,
		Params:    params,
	}
	if err := h.sendEnvelope(ac, protocol.TypeControlAction, machineID, payload); err != nil {
		select {
		case <-ac.done:
			return nil, ErrMachineOffline
		default:
			return nil, err
		}
	}

	select {
	case ack, ok := <-ackCh:
		if !ok {
			return nil, ErrMachineOffline
		}
		return &ack, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-ac.done:
		select {
		case ack, ok := <-ackCh:
			if ok {
				return &ack, nil
			}
		default:
		}
		return nil, ErrMachineOffline
	case <-h.ctx.Done():
		return nil, h.ctx.Err()
	}
}

// NotifyAll pushes sync.desired_state to every currently connected edge machine.
func (h *Hub) NotifyAll(ctx context.Context) error {
	ids := h.ConnectedMachineIDs()
	var firstErr error
	for _, id := range ids {
		if err := h.NotifyMachine(ctx, id); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// DisconnectMachine closes any active WebSocket session for machineID (e.g., on deletion).
func (h *Hub) DisconnectMachine(machineID string) {
	h.mu.Lock()
	ac, ok := h.conns[machineID]
	if ok {
		delete(h.conns, machineID)
	}
	h.offlineGen[machineID]++
	if t, exists := h.offlineTimers[machineID]; exists {
		delete(h.offlineTimers, machineID)
		if t.Stop() {
			h.wg.Done()
		}
	}
	delete(h.offlineAlerted, machineID)
	delete(h.machineMeta, machineID)
	h.mu.Unlock()
	if ok && ac != nil {
		ac.close()
	}
}

// IsMachineConnected uses the current hub's authenticated sessions.
func (h *Hub) IsMachineConnected(id string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.conns[id] != nil
}

// ConnectedMachineIDs returns a sorted slice of machine IDs with active WS sessions.
func (h *Hub) ConnectedMachineIDs() []string {
	h.mu.RLock()
	ids := make([]string, 0, len(h.conns))
	for id := range h.conns {
		ids = append(ids, id)
	}
	h.mu.RUnlock()
	sort.Strings(ids)
	return ids
}

// Close gracefully terminates all active WebSocket sessions and waits for worker goroutines.
func (h *Hub) Close() error {
	h.mu.Lock()
	if !h.closed.CompareAndSwap(false, true) {
		h.mu.Unlock()
		return nil
	}
	h.cancel()

	conns := make([]*agentConn, 0, len(h.conns))
	for id, ac := range h.conns {
		conns = append(conns, ac)
		delete(h.conns, id)
	}
	for id, t := range h.offlineTimers {
		h.offlineGen[id]++
		delete(h.offlineTimers, id)
		if t.Stop() {
			h.wg.Done()
		}
	}
	h.mu.Unlock()

	for _, ac := range conns {
		ac.close()
	}

	h.ctrlMu.Lock()
	for id, entry := range h.pendingCtrl {
		close(entry.ch)
		delete(h.pendingCtrl, id)
	}
	h.ctrlMu.Unlock()

	if h.ops != nil {
		h.ops.closeAll(h, "hub_shutdown")
	}

	h.wg.Wait()
	return nil
}
