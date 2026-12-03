package cluster

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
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
	"edgelink/internal/pkg/protocol"
)

const (
	defaultOpsMinTTLSec    = 60
	defaultOpsMaxTTLSec    = 3600
	defaultOpsDefaultTTL   = 600
	opsAllowedSSHTarget    = "127.0.0.1:22"
	opsAgentWaitTimeout    = 10 * time.Second
	opsControlCloseTimeout = 200 * time.Millisecond
)

// OpsOpenRequest describes a request to open an ephemeral operations session to a machine.
type OpsOpenRequest struct {
	MachineID    string
	OperatorID   string
	Mode         domain.OpsSessionMode
	TargetAddr   string
	TTLSec       int
	BindLocalTCP bool
}

// OpsSessionInfo describes an active ephemeral operations session.
type OpsSessionInfo struct {
	SessionID    string                `json:"session_id"`
	MachineID    string                `json:"machine_id"`
	OperatorID   string                `json:"operator_id,omitempty"`
	Mode         domain.OpsSessionMode `json:"mode"`
	TargetAddr   string                `json:"target_addr"`
	TTLSec       int                   `json:"ttl_sec"`
	OpenedAt     time.Time             `json:"opened_at"`
	ExpiresAt    time.Time             `json:"expires_at"`
	Ticket       string                `json:"ticket,omitempty"`
	LocalTCPAddr string                `json:"local_tcp_addr,omitempty"`
}

func withOpsTTLBoundsForTest(minSec, maxSec int) HubOption {
	return func(h *Hub) {
		if h.ops != nil && minSec > 0 && maxSec >= minSec {
			h.ops.minTTLSec = minSec
			h.ops.maxTTLSec = maxSec
		}
	}
}

func withOpsTTLDurationForTest(fn func(ttlSec int) time.Duration) HubOption {
	return func(h *Hub) {
		if h.ops != nil && fn != nil {
			h.ops.ttlDurationFn = fn
		}
	}
}

type opsBroker struct {
	mu            sync.RWMutex
	sessions      map[string]*opsSession
	minTTLSec     int
	maxTTLSec     int
	ttlDurationFn func(ttlSec int) time.Duration
}

type opsSession struct {
	sessionID    string
	machineID    string
	operatorID   string
	mode         domain.OpsSessionMode
	targetAddr   string
	ttlSec       int
	openedAt     time.Time
	expiresAt    time.Time
	agentToken   string
	adminTicket  string
	localTCPAddr string

	mu          sync.Mutex
	closed      bool
	peerClaimed bool
	timer       *time.Timer
	agentWS     *websocket.Conn
	adminWS     *websocket.Conn
	localTCP    net.Conn
	localLn     net.Listener

	agentWriteMu sync.Mutex
	adminWriteMu sync.Mutex
	tcpWriteMu   sync.Mutex

	agentReadyCh chan struct{}
	peerReadyCh  chan struct{}
	done         chan struct{}
	closeOnce    sync.Once

	bytesTX atomic.Int64
	bytesRX atomic.Int64
}

func newOpsBroker() *opsBroker {
	return &opsBroker{
		sessions:  make(map[string]*opsSession),
		minTTLSec: defaultOpsMinTTLSec,
		maxTTLSec: defaultOpsMaxTTLSec,
		ttlDurationFn: func(ttlSec int) time.Duration {
			return time.Duration(ttlSec) * time.Second
		},
	}
}

func (b *opsBroker) ttlDuration(ttlSec int) time.Duration {
	if b.ttlDurationFn != nil {
		if d := b.ttlDurationFn(ttlSec); d > 0 {
			return d
		}
	}
	return time.Duration(ttlSec) * time.Second
}

func (b *opsBroker) getSession(sessionID string) *opsSession {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil
	}
	b.mu.RLock()
	sess := b.sessions[sessionID]
	b.mu.RUnlock()
	return sess
}

func (b *opsBroker) closeAll(h *Hub, reason string) {
	if b == nil {
		return
	}
	b.mu.RLock()
	list := make([]*opsSession, 0, len(b.sessions))
	for _, sess := range b.sessions {
		list = append(list, sess)
	}
	b.mu.RUnlock()

	for _, sess := range list {
		b.finalizeSession(h, sess, "closed", reason, false)
	}
}

// OpenOpsSession validates policy gates, persists an ops audit log, opens an agent ops session,
// and starts a server-side TTL expiry watchdog.
func (h *Hub) OpenOpsSession(ctx context.Context, req OpsOpenRequest) (*OpsSessionInfo, error) {
	if h.closed.Load() {
		return nil, ErrMachineOffline
	}
	if h.ops == nil {
		return nil, fmt.Errorf("%w: ops broker unavailable", domain.ErrInvalidInput)
	}

	machineID := strings.TrimSpace(req.MachineID)
	if machineID == "" {
		return nil, fmt.Errorf("%w: machine_id is required", domain.ErrInvalidInput)
	}
	if !req.Mode.Valid() {
		return nil, fmt.Errorf("%w: invalid ops session mode", domain.ErrInvalidInput)
	}
	if req.TTLSec < h.ops.minTTLSec || req.TTLSec > h.ops.maxTTLSec {
		return nil, fmt.Errorf("%w: ttl_sec must be between %d and %d", domain.ErrInvalidInput, h.ops.minTTLSec, h.ops.maxTTLSec)
	}

	targetAddr := strings.TrimSpace(req.TargetAddr)
	switch req.Mode {
	case domain.OpsSessionModeReverseSSHTCP:
		if targetAddr == "" {
			targetAddr = opsAllowedSSHTarget
		}
		if targetAddr != opsAllowedSSHTarget {
			return nil, fmt.Errorf("%w: reverse_ssh_tcp target_addr must be %s", domain.ErrInvalidInput, opsAllowedSSHTarget)
		}
	case domain.OpsSessionModeWebPTY:
		targetAddr = "pty"
	}

	machine, err := h.store.GetMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}
	if !machine.OpsSSHEnabled {
		return nil, fmt.Errorf("%w: ops ssh is disabled on machine", domain.ErrForbidden)
	}

	h.mu.RLock()
	ac := h.conns[machine.ID]
	h.mu.RUnlock()
	if ac == nil || h.closed.Load() {
		return nil, ErrMachineOffline
	}

	sessionID := uuid.NewString()
	agentToken, err := crypto.RandomToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate ops session token: %w", err)
	}
	adminTicket, err := crypto.RandomToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate ops admin ticket: %w", err)
	}

	openedAt := time.Now().UTC()
	expiresAt := openedAt.Add(time.Duration(req.TTLSec) * time.Second)

	auditEntry := &domain.OpsAuditLog{
		SessionID:  sessionID,
		MachineID:  machine.ID,
		OperatorID: strings.TrimSpace(req.OperatorID),
		Mode:       req.Mode,
		TargetAddr: targetAddr,
		TTLSec:     req.TTLSec,
		Status:     "active",
		OpenedAt:   openedAt,
		ExpiresAt:  expiresAt,
	}
	if err := h.store.CreateOpsAuditLog(ctx, auditEntry); err != nil {
		return nil, err
	}

	var (
		localLn      net.Listener
		localTCPAddr string
	)
	if req.BindLocalTCP && req.Mode == domain.OpsSessionModeReverseSSHTCP {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = h.store.CloseOpsAuditLog(closeCtx, sessionID, "failed", "local_tcp_bind_failed", 0, 0, time.Now().UTC())
			cancel()
			return nil, fmt.Errorf("bind local loopback tcp listener: %w", err)
		}
		localLn = ln
		localTCPAddr = ln.Addr().String()
	}

	sess := &opsSession{
		sessionID:    sessionID,
		machineID:    machine.ID,
		operatorID:   strings.TrimSpace(req.OperatorID),
		mode:         req.Mode,
		targetAddr:   targetAddr,
		ttlSec:       req.TTLSec,
		openedAt:     openedAt,
		expiresAt:    expiresAt,
		agentToken:   agentToken,
		adminTicket:  adminTicket,
		localTCPAddr: localTCPAddr,
		localLn:      localLn,
		agentReadyCh: make(chan struct{}),
		peerReadyCh:  make(chan struct{}),
		done:         make(chan struct{}),
	}

	h.ops.mu.Lock()
	h.ops.sessions[sessionID] = sess
	h.ops.mu.Unlock()

	openPayload := protocol.OpsSessionOpenPayload{
		SessionID:    sessionID,
		Mode:         string(req.Mode),
		TargetAddr:   targetAddr,
		TTLSec:       req.TTLSec,
		OperatorID:   sess.operatorID,
		SessionToken: agentToken,
	}
	if err := h.sendEnvelope(ac, protocol.TypeOpsSessionOpen, machine.ID, openPayload); err != nil {
		h.ops.finalizeSession(h, sess, "failed", "send_open_failed", false)
		select {
		case <-ac.done:
			return nil, ErrMachineOffline
		default:
			return nil, err
		}
	}

	ttlDur := h.ops.ttlDuration(req.TTLSec)
	sess.mu.Lock()
	if !sess.closed {
		sess.timer = time.AfterFunc(ttlDur, func() {
			h.ops.finalizeSession(h, sess, "expired", "ttl_expired", true)
		})
	}
	sess.mu.Unlock()

	if localLn != nil {
		h.wg.Add(1)
		go h.ops.acceptLocalTCPLoop(h, sess, localLn)
	}

	return &OpsSessionInfo{
		SessionID:    sess.sessionID,
		MachineID:    sess.machineID,
		OperatorID:   sess.operatorID,
		Mode:         sess.mode,
		TargetAddr:   sess.targetAddr,
		TTLSec:       sess.ttlSec,
		OpenedAt:     sess.openedAt,
		ExpiresAt:    sess.expiresAt,
		Ticket:       sess.adminTicket,
		LocalTCPAddr: sess.localTCPAddr,
	}, nil
}

// CloseOpsSession terminates an active ops session, notifies the edge node,
// closes connected WebSocket/TCP handles, and records the final audit state.
func (h *Hub) CloseOpsSession(ctx context.Context, sessionID, reason string) error {
	if h.ops == nil {
		return nil
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return fmt.Errorf("%w: session_id is required", domain.ErrInvalidInput)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "operator_closed"
	}

	sess := h.ops.getSession(sessionID)
	if sess != nil {
		h.ops.finalizeSession(h, sess, "closed", reason, true)
		return nil
	}

	// Verify existence in persistent audit log so unknown session IDs return ErrNotFound,
	// while already-closed/expired sessions remain idempotent without overwriting status.
	if _, err := h.store.GetOpsAuditLogBySessionID(ctx, sessionID); err != nil {
		return err
	}
	return nil
}

// ListActiveOpsSessions returns active ops sessions, optionally filtered by machineID.
// Session tickets are omitted from list views.
func (h *Hub) ListActiveOpsSessions(machineID string) []OpsSessionInfo {
	if h.ops == nil {
		return []OpsSessionInfo{}
	}
	machineID = strings.TrimSpace(machineID)

	h.ops.mu.RLock()
	out := make([]OpsSessionInfo, 0, len(h.ops.sessions))
	for _, sess := range h.ops.sessions {
		if machineID != "" && sess.machineID != machineID {
			continue
		}
		out = append(out, OpsSessionInfo{
			SessionID:    sess.sessionID,
			MachineID:    sess.machineID,
			OperatorID:   sess.operatorID,
			Mode:         sess.mode,
			TargetAddr:   sess.targetAddr,
			TTLSec:       sess.ttlSec,
			OpenedAt:     sess.openedAt,
			ExpiresAt:    sess.expiresAt,
			LocalTCPAddr: sess.localTCPAddr,
		})
	}
	h.ops.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].OpenedAt.Equal(out[j].OpenedAt) {
			return out[i].SessionID < out[j].SessionID
		}
		return out[i].OpenedAt.After(out[j].OpenedAt)
	})
	return out
}

// ValidateOpsTicket validates a session-scoped admin ticket using constant-time comparison.
func (h *Hub) ValidateOpsTicket(sessionID, ticket string) bool {
	if h.ops == nil || h.closed.Load() {
		return false
	}
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return false
	}
	sess := h.ops.getSession(sessionID)
	if sess == nil {
		return false
	}
	sess.mu.Lock()
	closed := sess.closed
	sess.mu.Unlock()
	if closed {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(ticket), []byte(sess.adminTicket)) == 1
}

// HandleAgentOpsWS authenticates and bridges an edge node's dedicated /agent/ops/{session_id} WebSocket.
func (h *Hub) HandleAgentOpsWS(w http.ResponseWriter, r *http.Request, sessionID string) {
	if h.closed.Load() || h.ops == nil {
		writeOpsJSONError(w, http.StatusServiceUnavailable, "server shutting down")
		return
	}

	machineToken := extractHeaderMachineToken(r)
	sessionToken := strings.TrimSpace(r.Header.Get("X-Ops-Session-Token"))
	if sessionToken == "" {
		sessionToken = strings.TrimSpace(r.URL.Query().Get("session_token"))
	}
	if machineToken == "" || sessionToken == "" {
		writeOpsJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	sess := h.ops.getSession(sessionID)
	if sess == nil {
		writeOpsJSONError(w, http.StatusNotFound, "ops session not found")
		return
	}

	if subtle.ConstantTimeCompare([]byte(sessionToken), []byte(sess.agentToken)) != 1 {
		writeOpsJSONError(w, http.StatusUnauthorized, "invalid ops session token")
		return
	}

	opCtx, cancel := context.WithTimeout(r.Context(), defaultOpTimeout)
	machine, err := h.store.GetMachineByTokenHash(opCtx, crypto.HashToken(machineToken))
	cancel()
	if err != nil || machine == nil || machine.ID != sess.machineID {
		writeOpsJSONError(w, http.StatusUnauthorized, "unauthorized machine token")
		return
	}

	sess.mu.Lock()
	if sess.closed || sess.agentWS != nil {
		sess.mu.Unlock()
		writeOpsJSONError(w, http.StatusConflict, "ops agent stream already connected or closed")
		return
	}
	sess.mu.Unlock()

	ws, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	sess.mu.Lock()
	if sess.closed || sess.agentWS != nil {
		sess.mu.Unlock()
		_ = ws.Close()
		return
	}
	sess.agentWS = ws
	sess.mu.Unlock()
	close(sess.agentReadyCh)

	// Wait until admin WS or local TCP peer attaches, or session closes.
	select {
	case <-sess.peerReadyCh:
	case <-sess.done:
		return
	case <-h.ctx.Done():
		return
	}

	h.ops.pumpAgentToPeer(h, sess, ws)
}

// HandleAdminOpsWS bridges an authenticated admin WebSocket ("ws" for web_pty or "tcp-ws" for reverse_ssh_tcp).
func (h *Hub) HandleAdminOpsWS(w http.ResponseWriter, r *http.Request, sessionID, kind string) {
	if h.closed.Load() || h.ops == nil {
		writeOpsJSONError(w, http.StatusServiceUnavailable, "server shutting down")
		return
	}

	sess := h.ops.getSession(sessionID)
	if sess == nil {
		writeOpsJSONError(w, http.StatusNotFound, "ops session not found")
		return
	}

	switch kind {
	case "ws":
		if sess.mode != domain.OpsSessionModeWebPTY {
			writeOpsJSONError(w, http.StatusBadRequest, "session mode is not web_pty")
			return
		}
	case "tcp-ws":
		if sess.mode != domain.OpsSessionModeReverseSSHTCP {
			writeOpsJSONError(w, http.StatusBadRequest, "session mode is not reverse_ssh_tcp")
			return
		}
	default:
		writeOpsJSONError(w, http.StatusNotFound, "not found")
		return
	}

	sess.mu.Lock()
	if sess.closed || sess.peerClaimed {
		sess.mu.Unlock()
		writeOpsJSONError(w, http.StatusConflict, "ops session already attached or closed")
		return
	}
	sess.mu.Unlock()

	ws, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	sess.mu.Lock()
	if sess.closed || sess.peerClaimed {
		sess.mu.Unlock()
		_ = ws.Close()
		return
	}
	sess.peerClaimed = true
	sess.adminWS = ws
	sess.mu.Unlock()
	close(sess.peerReadyCh)

	timer := time.NewTimer(opsAgentWaitTimeout)
	defer timer.Stop()
	select {
	case <-sess.agentReadyCh:
	case <-sess.done:
		return
	case <-h.ctx.Done():
		return
	case <-timer.C:
		h.ops.finalizeSession(h, sess, "closed", "agent_connect_timeout", true)
		return
	}

	h.ops.pumpAdminWSToAgent(h, sess, ws)
}

func (b *opsBroker) acceptLocalTCPLoop(h *Hub, sess *opsSession, ln net.Listener) {
	defer h.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}

		sess.mu.Lock()
		if sess.closed || sess.peerClaimed {
			sess.mu.Unlock()
			_ = conn.Close()
			continue
		}
		sess.peerClaimed = true
		sess.localTCP = conn
		sess.mu.Unlock()
		close(sess.peerReadyCh)

		timer := time.NewTimer(opsAgentWaitTimeout)
		select {
		case <-sess.agentReadyCh:
			timer.Stop()
		case <-sess.done:
			timer.Stop()
			_ = conn.Close()
			return
		case <-h.ctx.Done():
			timer.Stop()
			_ = conn.Close()
			return
		case <-timer.C:
			_ = conn.Close()
			b.finalizeSession(h, sess, "closed", "agent_connect_timeout", true)
			return
		}

		b.pumpTCPToAgentWS(h, sess, conn)
		b.finalizeSession(h, sess, "closed", "tcp_disconnected", true)
		return
	}
}

func (b *opsBroker) pumpAgentToPeer(h *Hub, sess *opsSession, agentWS *websocket.Conn) {
	for {
		msgType, data, err := agentWS.ReadMessage()
		if err != nil {
			b.finalizeSession(h, sess, "closed", "agent_disconnected", false)
			return
		}
		if msgType != websocket.BinaryMessage && msgType != websocket.TextMessage {
			continue
		}

		sess.mu.Lock()
		adminWS := sess.adminWS
		localTCP := sess.localTCP
		sess.mu.Unlock()

		if adminWS != nil {
			sess.adminWriteMu.Lock()
			_ = adminWS.SetWriteDeadline(time.Now().Add(h.writeTimeout))
			wErr := adminWS.WriteMessage(msgType, data)
			if wErr == nil {
				sess.bytesRX.Add(int64(len(data)))
			}
			sess.adminWriteMu.Unlock()
			if wErr != nil {
				b.finalizeSession(h, sess, "closed", "admin_write_error", true)
				return
			}
		} else if localTCP != nil {
			sess.tcpWriteMu.Lock()
			_ = localTCP.SetWriteDeadline(time.Now().Add(h.writeTimeout))
			wErr := writeAllTCP(localTCP, data)
			_ = localTCP.SetWriteDeadline(time.Time{})
			if wErr == nil {
				sess.bytesRX.Add(int64(len(data)))
			}
			sess.tcpWriteMu.Unlock()
			if wErr != nil {
				b.finalizeSession(h, sess, "closed", "tcp_write_error", true)
				return
			}
		}
	}
}

func (b *opsBroker) pumpAdminWSToAgent(h *Hub, sess *opsSession, adminWS *websocket.Conn) {
	for {
		msgType, data, err := adminWS.ReadMessage()
		if err != nil {
			b.finalizeSession(h, sess, "closed", "admin_disconnected", true)
			return
		}
		if msgType != websocket.BinaryMessage && msgType != websocket.TextMessage {
			continue
		}

		sess.mu.Lock()
		agentWS := sess.agentWS
		sess.mu.Unlock()
		if agentWS == nil {
			b.finalizeSession(h, sess, "closed", "agent_unavailable", true)
			return
		}

		sess.agentWriteMu.Lock()
		_ = agentWS.SetWriteDeadline(time.Now().Add(h.writeTimeout))
		wErr := agentWS.WriteMessage(msgType, data)
		if wErr == nil {
			sess.bytesTX.Add(int64(len(data)))
		}
		sess.agentWriteMu.Unlock()
		if wErr != nil {
			b.finalizeSession(h, sess, "closed", "agent_write_error", true)
			return
		}
	}
}

func (b *opsBroker) pumpTCPToAgentWS(h *Hub, sess *opsSession, conn net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			sess.mu.Lock()
			agentWS := sess.agentWS
			sess.mu.Unlock()
			if agentWS == nil {
				return
			}
			sess.agentWriteMu.Lock()
			_ = agentWS.SetWriteDeadline(time.Now().Add(h.writeTimeout))
			wErr := agentWS.WriteMessage(websocket.BinaryMessage, buf[:n])
			if wErr == nil {
				sess.bytesTX.Add(int64(n))
			}
			sess.agentWriteMu.Unlock()
			if wErr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (b *opsBroker) finalizeSession(h *Hub, sess *opsSession, status, reason string, notifyAgent bool) {
	if sess == nil {
		return
	}
	sess.closeOnce.Do(func() {
		sess.mu.Lock()
		sess.closed = true
		timer := sess.timer
		agentWS := sess.agentWS
		adminWS := sess.adminWS
		localTCP := sess.localTCP
		localLn := sess.localLn
		sess.mu.Unlock()

		if timer != nil {
			timer.Stop()
		}

		b.mu.Lock()
		if cur, ok := b.sessions[sess.sessionID]; ok && cur == sess {
			delete(b.sessions, sess.sessionID)
		}
		b.mu.Unlock()

		close(sess.done)

		if localLn != nil {
			_ = localLn.Close()
		}
		if localTCP != nil {
			_ = localTCP.Close()
		}
		if adminWS != nil {
			_ = adminWS.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseNormalClosure, reason),
				time.Now().Add(opsControlCloseTimeout),
			)
			_ = adminWS.Close()
		}
		if agentWS != nil {
			_ = agentWS.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseNormalClosure, reason),
				time.Now().Add(opsControlCloseTimeout),
			)
			_ = agentWS.Close()
		}

		if notifyAgent && !h.closed.Load() {
			h.mu.RLock()
			ac := h.conns[sess.machineID]
			h.mu.RUnlock()
			if ac != nil {
				_ = h.sendEnvelope(ac, protocol.TypeOpsSessionClose, sess.machineID, protocol.OpsSessionClosePayload{
					SessionID:  sess.sessionID,
					Mode:       string(sess.mode),
					Reason:     reason,
					OperatorID: sess.operatorID,
				})
			}
		}

		// A peer can read a frame before the writer returns and counts its bytes.
		// Close the connections first to unblock pending I/O, then wait for accounting.
		sess.agentWriteMu.Lock()
		sess.adminWriteMu.Lock()
		sess.tcpWriteMu.Lock()
		bytesTX, bytesRX := sess.bytesTX.Load(), sess.bytesRX.Load()
		sess.tcpWriteMu.Unlock()
		sess.adminWriteMu.Unlock()
		sess.agentWriteMu.Unlock()

		auditCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = h.store.CloseOpsAuditLog(
			auditCtx,
			sess.sessionID,
			status,
			reason,
			bytesTX,
			bytesRX,
			time.Now().UTC(),
		)
	})
}

func writeAllTCP(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return net.ErrClosed
		}
		data = data[n:]
	}
	return nil
}

func writeOpsJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
