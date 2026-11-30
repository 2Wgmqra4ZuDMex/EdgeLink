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
)

const (
	defaultHeartbeatIntervalSec = 15
	defaultAuthTimeout          = 10 * time.Second
	defaultWriteTimeout         = 10 * time.Second
	defaultOpTimeout            = 10 * time.Second
	defaultSendQueueSize        = 64
	defaultACMECertPath         = "/etc/panel/certs/default.crt"
	defaultACMEKeyPath          = "/etc/panel/certs/default.key"
)

// ErrMachineOffline indicates the target edge node has no active WebSocket session.
var ErrMachineOffline = errors.New("cluster: machine is offline")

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

// Hub orchestrates connected edge node WebSocket sessions, state compilation,
// desired_state pushes, telemetry updates, apply results, and traffic billing.
type Hub struct {
	store                domain.Store
	compiler             *compiler.Compiler
	masterKey            []byte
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

	mu    sync.RWMutex
	conns map[string]*agentConn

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

type statusUpdaterStore interface {
	UpdateMachineStatus(ctx context.Context, id string, status domain.MachineStatus, lastSeenAt time.Time) error
}

type capabilitiesUpdaterStore interface {
	UpdateMachineCapabilitiesAndStatus(ctx context.Context, id, capabilitiesJSON string, status domain.MachineStatus, lastSeenAt time.Time) error
}

type detailedTrafficStore interface {
	RecordTrafficBatchDetailed(ctx context.Context, machineID, reportID string, windowStart, windowEnd int64, records []domain.TrafficUsageRecord) (bool, []string, error)
}

const (
	heartbeatResyncBaseCooldown = 30 * time.Second
	heartbeatResyncMaxCooldown  = 5 * time.Minute
)

type agentConn struct {
	connID                     string
	machineID                  string
	ws                         *websocket.Conn
	sendCh                     chan []byte
	done                       chan struct{}
	closeOnce                  sync.Once
	pushMu                     sync.Mutex
	lastPushedVersion          int64
	lastHeartbeatResyncDesired int64
	lastHeartbeatResyncAt      time.Time
	heartbeatResyncStreak      int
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
		store:    store,
		compiler: comp,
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
	h.wg.Add(1)
	go h.serveConn(ws, headerToken)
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
	h.registerConn(machine.ID, ac)
	defer h.unregisterConn(machine.ID, ac.connID)

	// Persist capabilities + online status.
	h.persistAuthHelloMachineState(machine.ID, hello)

	// Serialize initial auth.welcome and any initial sync ahead of concurrent NotifyMachine pushes.
	ac.pushMu.Lock()
	opCtx, cancel = context.WithTimeout(h.ctx, defaultOpTimeout)
	latest, err := h.store.GetMachine(opCtx, machine.ID)
	cancel()
	if err == nil && latest != nil {
		machine = latest
	}

	needFullSync := hello.AppliedVersion < machine.DesiredVersion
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

func (h *Hub) registerConn(machineID string, ac *agentConn) {
	h.mu.Lock()
	prev := h.conns[machineID]
	h.conns[machineID] = ac
	h.mu.Unlock()

	if prev != nil && prev.connID != ac.connID {
		prev.close()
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
		if len(payload.Tunnels) > 0 {
			h.persistTunnelTelemetry(ctx, machineID, payload.Tunnels, now)
		}
		cancel()

		if desiredVer > 0 && payload.AppliedVersion < desiredVer && ac.shouldResyncOnHeartbeat(desiredVer, payload.AppliedVersion, now) {
			h.wg.Add(1)
			go func() {
				defer h.wg.Done()
				pushCtx, pushCancel := context.WithTimeout(h.ctx, defaultOpTimeout)
				defer pushCancel()
				_ = h.NotifyMachine(pushCtx, machineID)
			}()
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
			if err := h.store.MarkMachineAppliedVersion(ctx, machineID, appliedVer, ""); err != nil {
				h.logger.Printf("hub: MarkMachineAppliedVersion(%s) failed: %v", machineID, err)
			}
		} else {
			cur, gErr := h.store.GetMachine(ctx, machineID)
			if gErr == nil && cur != nil {
				if payload.DesiredVersion > 0 && cur.AppliedVersion > 0 && payload.DesiredVersion <= cur.AppliedVersion {
					return
				}
				if payload.DesiredVersion > 0 {
					ac.recordPush(payload.DesiredVersion, time.Now().UTC())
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
			recErr           error
			affectedMachines []string
		)
		if ds, ok := h.store.(detailedTrafficStore); ok {
			applied, newlyInactiveGroups, err := ds.RecordTrafficBatchDetailed(ctx, machineID, payload.ReportID, payload.WindowStart, payload.WindowEnd, records)
			recErr = err
			if recErr == nil && applied && len(newlyInactiveGroups) > 0 {
				affectedMachines = h.bumpMachinesForGroups(ctx, newlyInactiveGroups)
			}
		} else {
			recErr = h.store.RecordTrafficBatch(ctx, machineID, payload.ReportID, payload.WindowStart, payload.WindowEnd, records)
			if recErr == nil && len(records) > 0 {
				affectedMachines = h.checkQuotaExhaustedMachines(ctx, records)
			}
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
			h.wg.Add(1)
			go func(ids []string) {
				defer h.wg.Done()
				pushCtx, pushCancel := context.WithTimeout(h.ctx, defaultOpTimeout)
				defer pushCancel()
				for _, mid := range ids {
					_ = h.NotifyMachine(pushCtx, mid)
				}
			}(affectedMachines)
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

	desiredNginx, err := compiler.CompileNginx(ctx, compiler.NginxCompileInput{
		Machine:   *machine,
		Configs:   nginxCfgs,
		Inbounds:  inbounds,
		CertPaths: certPaths,
	})
	if err != nil {
		return nil, err
	}

	desiredDNS, err := compiler.CompileDNS(ctx, *machine)
	if err != nil {
		return nil, err
	}

	tunnels, err := h.store.ListReverseTunnelsByMachine(ctx, machineID)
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
		Nginx: desiredNginx,
		DNS:   desiredDNS,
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
	desired, err := h.CompileDesiredState(ctx, ac.machineID)
	if err != nil {
		return 0, err
	}
	if desired.DesiredVersion > 0 && ac.lastPushedVersion > 0 && desired.DesiredVersion < ac.lastPushedVersion {
		return 0, nil
	}
	if err := h.sendEnvelope(ac, protocol.TypeSyncDesiredState, ac.machineID, desired); err != nil {
		return 0, err
	}
	if desired.DesiredVersion > ac.lastPushedVersion {
		ac.lastPushedVersion = desired.DesiredVersion
	}
	return desired.DesiredVersion, nil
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
	h.mu.Unlock()
	if ok && ac != nil {
		ac.close()
	}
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
	if !h.closed.CompareAndSwap(false, true) {
		return nil
	}
	h.cancel()

	h.mu.Lock()
	conns := make([]*agentConn, 0, len(h.conns))
	for id, ac := range h.conns {
		conns = append(conns, ac)
		delete(h.conns, id)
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
