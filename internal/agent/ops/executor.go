package ops

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
)

const (
	allowedReverseSSHTarget = "127.0.0.1:22"
	defaultMinTTLSec        = 60
	defaultMaxTTLSec        = 3600
	defaultPTYCols          = 80
	defaultPTYRows          = 24
	defaultWSDialTimeout    = 10 * time.Second
	defaultTCPDialTimeout   = 5 * time.Second
	wsCloseGraceTimeout     = 200 * time.Millisecond
)

// ErrUnsupportedOS is returned when Web PTY is requested on a non-Linux host.
var ErrUnsupportedOS = errors.New("ops: pty is only supported on linux")

// PTYSession abstracts an interactive pseudo-terminal session.
type PTYSession interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Resize(cols, rows uint16) error
	Close() error
	Wait() error
}

// PTYFactory creates new interactive pseudo-terminal sessions.
type PTYFactory interface {
	Start(ctx context.Context, shell string, cols, rows uint16) (PTYSession, error)
}

// Config configures an edge agent Ops Executor.
type Config struct {
	ServerURL     string
	MachineToken  string
	AllowOpsSSH   bool
	Shell         string
	Dialer        *websocket.Dialer
	TLSConfig     *tls.Config
	TCPDialer     func(ctx context.Context, network, addr string) (net.Conn, error)
	PTYFactory    PTYFactory
	Logger        *slog.Logger
	ControlSender func(protocol.OpsSessionClosePayload) error
}

// Option customizes Executor behavior (primarily for testing).
type Option func(*Executor)

func withTTLBoundsForTest(minSec, maxSec int) Option {
	return func(e *Executor) {
		if minSec > 0 && maxSec >= minSec {
			e.minTTLSec = minSec
			e.maxTTLSec = maxSec
		}
	}
}

func withTTLDurationForTest(fn func(ttlSec int) time.Duration) Option {
	return func(e *Executor) {
		if fn != nil {
			e.ttlDurationFn = fn
		}
	}
}

// Executor manages ephemeral Web PTY and 127.0.0.1:22 reverse SSH sessions on the edge node.
type Executor struct {
	cfg           Config
	dialer        *websocket.Dialer
	tcpDialer     func(ctx context.Context, network, addr string) (net.Conn, error)
	ptyFactory    PTYFactory
	logger        *slog.Logger
	minTTLSec     int
	maxTTLSec     int
	ttlDurationFn func(ttlSec int) time.Duration

	mu            sync.Mutex
	controlSender func(protocol.OpsSessionClosePayload) error
	sessions      map[string]*activeSession
	closed        bool
	wg            sync.WaitGroup
}

type activeSession struct {
	sessionID  string
	mode       string
	operatorID string
	ws         *websocket.Conn
	tcpConn    net.Conn
	ptySess    PTYSession
	cancel     context.CancelFunc
	stopAfter  func() bool
	timer      *time.Timer

	wsWriteMu sync.Mutex
	closeOnce sync.Once
}

type ptyResizeMessage struct {
	Type string `json:"type"`
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// NewExecutor constructs an Ops Executor with default dialers and TTL bounds [60, 3600]s.
func NewExecutor(cfg Config, opts ...Option) *Executor {
	dialer := cfg.Dialer
	if dialer == nil {
		d := *websocket.DefaultDialer
		d.HandshakeTimeout = defaultWSDialTimeout
		if cfg.TLSConfig != nil {
			d.TLSClientConfig = cfg.TLSConfig.Clone()
		}
		dialer = &d
	} else if cfg.TLSConfig != nil {
		cp := *dialer
		cp.TLSClientConfig = cfg.TLSConfig.Clone()
		dialer = &cp
	}

	tcpDialer := cfg.TCPDialer
	if tcpDialer == nil {
		d := &net.Dialer{Timeout: defaultTCPDialTimeout}
		tcpDialer = d.DialContext
	}

	ptyFactory := cfg.PTYFactory
	if ptyFactory == nil {
		ptyFactory = defaultPTYFactory()
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	e := &Executor{
		cfg:           cfg,
		dialer:        dialer,
		tcpDialer:     tcpDialer,
		ptyFactory:    ptyFactory,
		logger:        logger,
		minTTLSec:     defaultMinTTLSec,
		maxTTLSec:     defaultMaxTTLSec,
		controlSender: cfg.ControlSender,
		sessions:      make(map[string]*activeSession),
		ttlDurationFn: func(ttlSec int) time.Duration {
			return time.Duration(ttlSec) * time.Second
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// SetControlSender configures the callback used to send ops.session_close frames back to Center.
func (e *Executor) SetControlSender(fn func(protocol.OpsSessionClosePayload) error) {
	e.mu.Lock()
	e.controlSender = fn
	e.mu.Unlock()
}

// NormalizeOpsWSURL converts serverURL (http/https/ws/wss, with or without /agent/ws)
// into the dedicated agent ops WebSocket endpoint <prefix>/agent/ops/<sessionID>.
func NormalizeOpsWSURL(serverURL, sessionID string) (string, error) {
	trimmedURL := strings.TrimSpace(serverURL)
	if trimmedURL == "" {
		return "", fmt.Errorf("%w: server url must not be empty", domain.ErrInvalidInput)
	}
	trimmedID := strings.TrimSpace(sessionID)
	if trimmedID == "" || strings.ContainsAny(trimmedID, "/\\") {
		return "", fmt.Errorf("%w: invalid ops session_id", domain.ErrInvalidInput)
	}

	u, err := url.Parse(trimmedURL)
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
	p = strings.TrimSuffix(p, "/agent/ws")
	p = strings.TrimRight(p, "/")
	u.Path = p + "/agent/ops/" + url.PathEscape(trimmedID)
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// HandleOpen validates an ops.session_open command, connects to Center /agent/ops/{id},
// starts an independent Agent-side TTL watchdog, and bridges either PTY or 127.0.0.1:22 TCP.
func (e *Executor) HandleOpen(ctx context.Context, payload protocol.OpsSessionOpenPayload) {
	if ctx == nil {
		ctx = context.Background()
	}

	if !e.cfg.AllowOpsSSH {
		e.logger.Warn("ops session rejected: allow-ops-ssh disabled", "session_id", payload.SessionID, "mode", payload.Mode)
		e.notifyClose(payload.SessionID, payload.Mode, "ops_ssh_disabled", payload.OperatorID)
		return
	}

	sessionID := strings.TrimSpace(payload.SessionID)
	sessionToken := strings.TrimSpace(payload.SessionToken)
	mode := domain.OpsSessionMode(strings.TrimSpace(payload.Mode))
	if sessionID == "" || sessionToken == "" || !mode.Valid() {
		e.logger.Warn("ops session rejected: invalid open payload", "session_id", payload.SessionID, "mode", payload.Mode)
		e.notifyClose(sessionID, payload.Mode, "invalid_ops_request", payload.OperatorID)
		return
	}

	if payload.TTLSec < e.minTTLSec || payload.TTLSec > e.maxTTLSec {
		e.logger.Warn("ops session rejected: ttl out of range", "session_id", sessionID, "ttl_sec", payload.TTLSec)
		e.notifyClose(sessionID, string(mode), "invalid_ttl", payload.OperatorID)
		return
	}

	// Hardcoded independent loopback SSH allowlist: never trust non-127.0.0.1:22 targets even if Center requests them.
	if mode == domain.OpsSessionModeReverseSSHTCP && payload.TargetAddr != allowedReverseSSHTarget {
		e.logger.Warn("ops session rejected: forbidden reverse_ssh_tcp target", "session_id", sessionID, "target_addr", payload.TargetAddr)
		e.notifyClose(sessionID, string(mode), "forbidden_target_addr", payload.OperatorID)
		return
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	if _, exists := e.sessions[sessionID]; exists {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	wsURL, err := NormalizeOpsWSURL(e.cfg.ServerURL, sessionID)
	if err != nil {
		e.logger.Warn("ops session rejected: invalid server url", "session_id", sessionID, "err", err)
		e.notifyClose(sessionID, string(mode), "invalid_server_url", payload.OperatorID)
		return
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, defaultWSDialTimeout)
	headers := http.Header{}
	if tok := strings.TrimSpace(e.cfg.MachineToken); tok != "" {
		headers.Set("X-Machine-Token", tok)
		headers.Set("Authorization", "Bearer "+tok)
	}
	headers.Set("X-Ops-Session-Token", sessionToken)

	ws, _, err := e.dialer.DialContext(dialCtx, wsURL, headers)
	dialCancel()
	if err != nil {
		e.logger.Warn("ops session ws dial failed", "session_id", sessionID, "url", wsURL, "err", err)
		e.notifyClose(sessionID, string(mode), "ws_dial_failed", payload.OperatorID)
		return
	}

	var (
		tcpConn net.Conn
		ptySess PTYSession
	)
	sessCtx, sessCancel := context.WithCancel(ctx)

	switch mode {
	case domain.OpsSessionModeReverseSSHTCP:
		tcpCtx, tcpCancel := context.WithTimeout(sessCtx, defaultTCPDialTimeout)
		tcpConn, err = e.tcpDialer(tcpCtx, "tcp", allowedReverseSSHTarget)
		tcpCancel()
		if err != nil {
			sessCancel()
			_ = ws.Close()
			e.logger.Warn("ops session local ssh dial failed", "session_id", sessionID, "target", allowedReverseSSHTarget, "err", err)
			e.notifyClose(sessionID, string(mode), "target_dial_failed", payload.OperatorID)
			return
		}
	case domain.OpsSessionModeWebPTY:
		ptySess, err = e.ptyFactory.Start(sessCtx, e.cfg.Shell, defaultPTYCols, defaultPTYRows)
		if err != nil {
			sessCancel()
			_ = ws.Close()
			e.logger.Warn("ops session pty start failed", "session_id", sessionID, "err", err)
			e.notifyClose(sessionID, string(mode), "pty_start_failed", payload.OperatorID)
			return
		}
	}

	sess := &activeSession{
		sessionID:  sessionID,
		mode:       string(mode),
		operatorID: payload.OperatorID,
		ws:         ws,
		tcpConn:    tcpConn,
		ptySess:    ptySess,
		cancel:     sessCancel,
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		e.cleanupUnregisteredSession(sess)
		return
	}
	if _, exists := e.sessions[sessionID]; exists {
		e.mu.Unlock()
		e.cleanupUnregisteredSession(sess)
		return
	}
	e.sessions[sessionID] = sess
	e.wg.Add(2)
	e.mu.Unlock()

	sess.stopAfter = context.AfterFunc(sessCtx, func() {
		e.closeSession(sessionID, "context_cancelled", false)
	})

	ttlDur := e.ttlDuration(payload.TTLSec)
	sess.timer = time.AfterFunc(ttlDur, func() {
		e.closeSession(sessionID, "ttl_expired", true)
	})

	switch mode {
	case domain.OpsSessionModeReverseSSHTCP:
		go e.pumpTCPToWS(sess)
		go e.pumpWSToTCP(sess)
	case domain.OpsSessionModeWebPTY:
		go e.pumpPTYToWS(sess)
		go e.pumpWSToPTY(sess)
	}
}

// HandleClose terminates an active ops session requested by Center.
func (e *Executor) HandleClose(payload protocol.OpsSessionClosePayload) {
	sessionID := strings.TrimSpace(payload.SessionID)
	if sessionID == "" {
		return
	}
	reason := strings.TrimSpace(payload.Reason)
	if reason == "" {
		reason = "center_closed"
	}
	e.closeSession(sessionID, reason, false)
}

// CloseAll shuts down all active ops sessions and waits for pump goroutines to exit.
func (e *Executor) CloseAll() {
	e.mu.Lock()
	e.closed = true
	list := make([]*activeSession, 0, len(e.sessions))
	for id, sess := range e.sessions {
		list = append(list, sess)
		delete(e.sessions, id)
	}
	e.mu.Unlock()

	for _, sess := range list {
		e.finalizeSession(sess, "agent_shutdown", false)
	}
	e.wg.Wait()
}

func (e *Executor) activeCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.sessions)
}

func (e *Executor) ttlDuration(ttlSec int) time.Duration {
	if e.ttlDurationFn != nil {
		if d := e.ttlDurationFn(ttlSec); d > 0 {
			return d
		}
	}
	return time.Duration(ttlSec) * time.Second
}

func (e *Executor) notifyClose(sessionID, mode, reason, operatorID string) {
	if strings.TrimSpace(sessionID) == "" {
		return
	}
	e.mu.Lock()
	sender := e.controlSender
	e.mu.Unlock()
	if sender == nil {
		return
	}
	if err := sender(protocol.OpsSessionClosePayload{
		SessionID:  sessionID,
		Mode:       mode,
		Reason:     reason,
		OperatorID: operatorID,
	}); err != nil {
		e.logger.Debug("ops notifyClose failed", "session_id", sessionID, "reason", reason, "err", err)
	}
}

func (e *Executor) closeSession(sessionID, reason string, notifyCenter bool) {
	e.mu.Lock()
	sess, ok := e.sessions[sessionID]
	if ok {
		delete(e.sessions, sessionID)
	}
	e.mu.Unlock()
	if !ok || sess == nil {
		return
	}
	e.finalizeSession(sess, reason, notifyCenter)
}

func (e *Executor) cleanupUnregisteredSession(sess *activeSession) {
	if sess.cancel != nil {
		sess.cancel()
	}
	if sess.ws != nil {
		_ = sess.ws.Close()
	}
	if sess.tcpConn != nil {
		_ = sess.tcpConn.Close()
	}
	if sess.ptySess != nil {
		_ = sess.ptySess.Close()
		_ = sess.ptySess.Wait()
	}
}

func (e *Executor) finalizeSession(sess *activeSession, reason string, notifyCenter bool) {
	sess.closeOnce.Do(func() {
		if sess.timer != nil {
			sess.timer.Stop()
		}
		if sess.stopAfter != nil {
			sess.stopAfter()
		}
		if sess.cancel != nil {
			sess.cancel()
		}
		if sess.ws != nil {
			sess.wsWriteMu.Lock()
			_ = sess.ws.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseNormalClosure, reason),
				time.Now().Add(wsCloseGraceTimeout),
			)
			sess.wsWriteMu.Unlock()
			_ = sess.ws.Close()
		}
		if sess.tcpConn != nil {
			_ = sess.tcpConn.Close()
		}
		if sess.ptySess != nil {
			_ = sess.ptySess.Close()
			_ = sess.ptySess.Wait()
		}
		if notifyCenter {
			e.notifyClose(sess.sessionID, sess.mode, reason, sess.operatorID)
		}
	})
}

func (s *activeSession) writeWS(msgType int, data []byte) error {
	s.wsWriteMu.Lock()
	defer s.wsWriteMu.Unlock()
	return s.ws.WriteMessage(msgType, data)
}

func (e *Executor) pumpTCPToWS(sess *activeSession) {
	defer e.wg.Done()
	buf := make([]byte, 32*1024)
	for {
		n, err := sess.tcpConn.Read(buf)
		if n > 0 {
			if werr := sess.writeWS(websocket.BinaryMessage, buf[:n]); werr != nil {
				e.closeSession(sess.sessionID, "ws_write_failed", true)
				return
			}
		}
		if err != nil {
			e.closeSession(sess.sessionID, "tcp_closed", true)
			return
		}
	}
}

func (e *Executor) pumpWSToTCP(sess *activeSession) {
	defer e.wg.Done()
	for {
		msgType, data, err := sess.ws.ReadMessage()
		if err != nil {
			e.closeSession(sess.sessionID, "ws_closed", false)
			return
		}
		if msgType != websocket.BinaryMessage && msgType != websocket.TextMessage {
			continue
		}
		if len(data) == 0 {
			continue
		}
		if werr := writeAll(sess.tcpConn, data); werr != nil {
			e.closeSession(sess.sessionID, "tcp_write_failed", true)
			return
		}
	}
}

func (e *Executor) pumpPTYToWS(sess *activeSession) {
	defer e.wg.Done()
	buf := make([]byte, 32*1024)
	for {
		n, err := sess.ptySess.Read(buf)
		if n > 0 {
			if werr := sess.writeWS(websocket.BinaryMessage, buf[:n]); werr != nil {
				e.closeSession(sess.sessionID, "ws_write_failed", true)
				return
			}
		}
		if err != nil {
			e.closeSession(sess.sessionID, "pty_exited", true)
			return
		}
	}
}

func (e *Executor) pumpWSToPTY(sess *activeSession) {
	defer e.wg.Done()
	for {
		msgType, data, err := sess.ws.ReadMessage()
		if err != nil {
			e.closeSession(sess.sessionID, "ws_closed", false)
			return
		}
		switch msgType {
		case websocket.BinaryMessage:
			if len(data) > 0 {
				if _, werr := sess.ptySess.Write(data); werr != nil {
					e.closeSession(sess.sessionID, "pty_write_failed", true)
					return
				}
			}
		case websocket.TextMessage:
			var resize ptyResizeMessage
			if json.Unmarshal(data, &resize) == nil && resize.Type == "resize" {
				if resize.Cols > 0 && resize.Rows > 0 {
					_ = sess.ptySess.Resize(resize.Cols, resize.Rows)
				}
				continue
			}
			if len(data) > 0 {
				if _, werr := sess.ptySess.Write(data); werr != nil {
					e.closeSession(sess.sessionID, "pty_write_failed", true)
					return
				}
			}
		}
	}
}

func writeAll(conn net.Conn, data []byte) error {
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
