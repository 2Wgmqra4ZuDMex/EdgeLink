package tunnel

import (
	"context"
	"crypto/hmac"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
)

const (
	TransportQUICMux = "quic_mux"

	quicAuthTimeout      = 5 * time.Second
	quicControlMaxFrame  = 16 * 1024
	quicMaxInStreams     = 4096
	quicMaxIdleTimeout   = 30 * time.Second
)

// QUICConfig configures a QUICMuxManager.
type QUICConfig struct {
	Logger             *slog.Logger
	LocalBindHost      string
	CertDir            string
	PingInterval       time.Duration
	ReconnectMin       time.Duration
	ReconnectMax       time.Duration
	AuthWindow         time.Duration
	UDPIdleTimeout     time.Duration
	TLSConfig          *tls.Config
	InsecureSkipVerify *bool
	ServerTLSConfig    *tls.Config
	ListenTCP          func(ctx context.Context, network, addr string) (net.Listener, error)
	ListenPacket       func(ctx context.Context, network, addr string) (net.PacketConn, error)
	DialTarget         func(ctx context.Context, network, addr string) (net.Conn, error)
}

// QUICMuxManager manages native TLS 1.3 quic_mux Entry ("server") and Target ("client") tunnels.
type QUICMuxManager struct {
	cfg            QUICConfig
	logger         *slog.Logger
	localBindHost  string
	certDir        string
	pingInterval   time.Duration
	reconnectMin   time.Duration
	reconnectMax   time.Duration
	authWindow     time.Duration
	udpIdleTimeout time.Duration
	skipTLSVerify  bool
	listenTCP      func(ctx context.Context, network, addr string) (net.Listener, error)
	listenPacket   func(ctx context.Context, network, addr string) (net.PacketConn, error)
	dialTarget     func(ctx context.Context, network, addr string) (net.Conn, error)
	serverTLSProto *tls.Config

	applyMu sync.Mutex
	stateMu sync.RWMutex
	closed  bool
	tunnels map[string]*quicManagedTunnel
}

type parsedQUICEndpoint struct {
	host       string
	port       string
	listenAddr string
}

type validatedQUICTunnel struct {
	spec     protocol.DesiredTunnel
	endpoint parsedQUICEndpoint
	bindAddr string
	hasTCP   bool
	hasUDP   bool
}

type quicManagedTunnel struct {
	mgr      *QUICMuxManager
	spec     protocol.DesiredTunnel
	endpoint parsedQUICEndpoint
	bindAddr string
	hasTCP   bool
	hasUDP   bool

	cancel context.CancelFunc
	wg     sync.WaitGroup

	statusMu  sync.RWMutex
	status    string
	latencyMS int
	lastError string

	// Entry server fields
	quicUDPConn  net.PacketConn
	quicTransp   *quic.Transport
	quicLn       *quic.Listener
	localLn      net.Listener
	localUDPConn net.PacketConn
	udpEntry     *quicUDPEntryRelay

	connMu     sync.Mutex
	stopped    bool
	activeConn *quic.Conn

	nonceMu    sync.Mutex
	seenNonces map[string]int64
}

type quicControlMessage struct {
	Type     string `json:"type"`
	TunnelID string `json:"tunnel_id,omitempty"`
	TS       int64  `json:"ts,omitempty"`
	Nonce    string `json:"nonce,omitempty"`
	Sig      string `json:"sig,omitempty"`
	Error    string `json:"error,omitempty"`
}

// NewQUICMuxManager constructs a native TLS 1.3 quic_mux reverse tunnel manager.
func NewQUICMuxManager(cfg QUICConfig) *QUICMuxManager {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	localHost := strings.TrimSpace(cfg.LocalBindHost)
	if localHost == "" {
		localHost = defaultLocalBindHost
	}
	pingInterval := cfg.PingInterval
	if pingInterval <= 0 {
		pingInterval = defaultPingInterval
	}
	reconnectMin := cfg.ReconnectMin
	if reconnectMin <= 0 {
		reconnectMin = defaultReconnectMin
	}
	reconnectMax := cfg.ReconnectMax
	if reconnectMax <= 0 {
		reconnectMax = defaultReconnectMax
	}
	if reconnectMax < reconnectMin {
		reconnectMax = reconnectMin
	}
	authWindow := cfg.AuthWindow
	if authWindow <= 0 {
		authWindow = defaultAuthWindow
	}
	udpIdleTimeout := cfg.UDPIdleTimeout
	if udpIdleTimeout <= 0 {
		udpIdleTimeout = defaultUDPIdleTimeout
	}
	skipVerify := true
	if cfg.InsecureSkipVerify != nil {
		skipVerify = *cfg.InsecureSkipVerify
	}
	listenTCP := cfg.ListenTCP
	if listenTCP == nil {
		lc := &net.ListenConfig{}
		listenTCP = lc.Listen
	}
	listenPacket := cfg.ListenPacket
	if listenPacket == nil {
		lc := &net.ListenConfig{}
		listenPacket = lc.ListenPacket
	}
	dialTarget := cfg.DialTarget
	if dialTarget == nil {
		d := &net.Dialer{Timeout: defaultTargetDialWait}
		dialTarget = d.DialContext
	}
	var serverTLS *tls.Config
	if cfg.ServerTLSConfig != nil {
		serverTLS = cfg.ServerTLSConfig.Clone()
	}

	return &QUICMuxManager{
		cfg:            cfg,
		logger:         logger,
		localBindHost:  localHost,
		certDir:        strings.TrimSpace(cfg.CertDir),
		pingInterval:   pingInterval,
		reconnectMin:   reconnectMin,
		reconnectMax:   reconnectMax,
		authWindow:     authWindow,
		udpIdleTimeout: udpIdleTimeout,
		skipTLSVerify:  skipVerify,
		listenTCP:      listenTCP,
		listenPacket:   listenPacket,
		dialTarget:     dialTarget,
		serverTLSProto: serverTLS,
		tunnels:        make(map[string]*quicManagedTunnel),
	}
}

// Prune validates desired quic_mux tunnels and stops any running tunnel that was
// removed or modified before new listeners are bound across engines.
func (m *QUICMuxManager) Prune(ctx context.Context, desired []protocol.DesiredTunnel) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	validated, err := validateQUICTunnels(desired)
	if err != nil {
		return err
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	return m.pruneLocked(validated)
}

func (m *QUICMuxManager) pruneLocked(validated []validatedQUICTunnel) error {
	m.stateMu.RLock()
	if m.closed {
		m.stateMu.RUnlock()
		return net.ErrClosed
	}
	existingSnapshot := make(map[string]*quicManagedTunnel, len(m.tunnels))
	for id, t := range m.tunnels {
		existingSnapshot[id] = t
	}
	m.stateMu.RUnlock()

	wantByID := make(map[string]validatedQUICTunnel, len(validated))
	for _, vt := range validated {
		wantByID[vt.spec.ID] = vt
	}

	toStop := make([]*quicManagedTunnel, 0)
	for id, cur := range existingSnapshot {
		want, ok := wantByID[id]
		if !ok || !desiredTunnelEqual(cur.spec, want.spec) {
			toStop = append(toStop, cur)
			m.stateMu.Lock()
			delete(m.tunnels, id)
			m.stateMu.Unlock()
		}
	}
	for _, t := range toStop {
		t.stop()
	}
	return nil
}

// Reconcile converges running quic_mux tunnels to match desired.
func (m *QUICMuxManager) Reconcile(ctx context.Context, desired []protocol.DesiredTunnel) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	validated, err := validateQUICTunnels(desired)
	if err != nil {
		return err
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if err := m.pruneLocked(validated); err != nil {
		return err
	}

	for _, vt := range validated {
		m.stateMu.RLock()
		_, alreadyRunning := m.tunnels[vt.spec.ID]
		m.stateMu.RUnlock()
		if alreadyRunning {
			continue
		}

		mt, startErr := m.startTunnel(vt)
		if startErr != nil {
			return startErr
		}
		m.stateMu.Lock()
		m.tunnels[vt.spec.ID] = mt
		m.stateMu.Unlock()
	}

	return nil
}

// Telemetry returns runtime connectivity and RTT latency for all managed quic_mux tunnels.
func (m *QUICMuxManager) Telemetry() []protocol.TunnelTelemetry {
	m.stateMu.RLock()
	list := make([]*quicManagedTunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		list = append(list, t)
	}
	m.stateMu.RUnlock()

	out := make([]protocol.TunnelTelemetry, 0, len(list))
	for _, t := range list {
		out = append(out, t.telemetry())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// Close stops all active quic_mux tunnels and listeners cleanly.
func (m *QUICMuxManager) Close() error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.stateMu.Lock()
	if m.closed {
		m.stateMu.Unlock()
		return nil
	}
	m.closed = true
	active := make([]*quicManagedTunnel, 0, len(m.tunnels))
	for id, t := range m.tunnels {
		active = append(active, t)
		delete(m.tunnels, id)
	}
	m.stateMu.Unlock()

	for _, t := range active {
		t.stop()
	}
	return nil
}

func validateQUICTunnels(desired []protocol.DesiredTunnel) ([]validatedQUICTunnel, error) {
	out := make([]validatedQUICTunnel, 0, len(desired))
	seen := make(map[string]struct{}, len(desired))

	for _, raw := range desired {
		transport := strings.TrimSpace(raw.Transport)
		if transport == "" {
			return nil, fmt.Errorf("%w: tunnel %q transport must not be empty", domain.ErrInvalidInput, raw.ID)
		}
		if transport != TransportQUICMux {
			continue
		}

		tun := raw
		tun.ID = strings.TrimSpace(raw.ID)
		tun.Role = strings.ToLower(strings.TrimSpace(raw.Role))
		tun.Transport = transport
		tun.Endpoint = strings.TrimSpace(raw.Endpoint)
		tun.BindAddr = strings.TrimSpace(raw.BindAddr)
		tun.TargetAddr = strings.TrimSpace(raw.TargetAddr)
		tun.Secret = strings.TrimSpace(raw.Secret)
		tun.TLSServerName = strings.TrimSpace(raw.TLSServerName)
		tun.TLSFingerprint = strings.ToLower(strings.TrimSpace(raw.TLSFingerprint))
		tun.CertPath = strings.TrimSpace(raw.CertPath)
		tun.KeyPath = strings.TrimSpace(raw.KeyPath)

		if tun.ID == "" {
			return nil, fmt.Errorf("%w: quic_mux tunnel id must not be empty", domain.ErrInvalidInput)
		}
		if _, dup := seen[tun.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate quic_mux tunnel id %q", domain.ErrInvalidInput, tun.ID)
		}
		seen[tun.ID] = struct{}{}

		if tun.Secret == "" {
			return nil, fmt.Errorf("%w: quic_mux tunnel %q secret must not be empty", domain.ErrInvalidInput, tun.ID)
		}

		ep, err := parseQUICTunnelEndpoint(tun.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("%w: quic_mux tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
		}

		protocols, hasTCP, hasUDP, err := normalizeTunnelProtocols(tun.Protocols)
		if err != nil {
			return nil, fmt.Errorf("%w: quic_mux tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
		}
		tun.Protocols = protocols

		bindAddr, err := normalizeBindAddr(tun.BindAddr, false)
		if err != nil {
			return nil, fmt.Errorf("%w: quic_mux tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
		}

		switch tun.Role {
		case "server":
			if tun.LocalPort < 1 || tun.LocalPort > 65535 {
				return nil, fmt.Errorf("%w: quic_mux server tunnel %q local_port %d out of range [1, 65535]", domain.ErrInvalidInput, tun.ID, tun.LocalPort)
			}
		case "client":
			if err := ValidateLoopbackTargetAddr(tun.TargetAddr); err != nil {
				return nil, fmt.Errorf("%w: quic_mux client tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
			}
		default:
			return nil, fmt.Errorf("%w: quic_mux tunnel %q unsupported role %q", domain.ErrInvalidInput, tun.ID, tun.Role)
		}

		out = append(out, validatedQUICTunnel{
			spec:     tun,
			endpoint: ep,
			bindAddr: bindAddr,
			hasTCP:   hasTCP,
			hasUDP:   hasUDP,
		})
	}
	return out, nil
}

func parseQUICTunnelEndpoint(raw string) (parsedQUICEndpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return parsedQUICEndpoint{}, errors.New("endpoint must not be empty")
	}
	if idx := strings.Index(trimmed, "://"); idx >= 0 {
		scheme := strings.ToLower(trimmed[:idx])
		if scheme != "quic" {
			return parsedQUICEndpoint{}, fmt.Errorf("unsupported endpoint scheme %q (expected quic)", scheme)
		}
		trimmed = trimmed[idx+3:]
	}
	if strings.ContainsAny(trimmed, "/?#") {
		return parsedQUICEndpoint{}, fmt.Errorf("invalid quic endpoint %q", raw)
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return parsedQUICEndpoint{}, fmt.Errorf("parse endpoint %q: %v", raw, err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return parsedQUICEndpoint{}, errors.New("endpoint missing host")
	}
	pNum, err := strconv.Atoi(port)
	if err != nil || pNum < 1 || pNum > 65535 {
		return parsedQUICEndpoint{}, fmt.Errorf("invalid endpoint port %q", port)
	}
	return parsedQUICEndpoint{
		host:       host,
		port:       strconv.Itoa(pNum),
		listenAddr: net.JoinHostPort(host, strconv.Itoa(pNum)),
	}, nil
}

func (m *QUICMuxManager) startTunnel(vt validatedQUICTunnel) (*quicManagedTunnel, error) {
	runCtx, cancel := context.WithCancel(context.Background())
	mt := &quicManagedTunnel{
		mgr:        m,
		spec:       vt.spec,
		endpoint:   vt.endpoint,
		bindAddr:   vt.bindAddr,
		hasTCP:     vt.hasTCP,
		hasUDP:     vt.hasUDP,
		cancel:     cancel,
		status:     "connecting",
		seenNonces: make(map[string]int64),
	}

	if vt.spec.Role == "server" {
		if err := m.startServerTunnel(runCtx, mt); err != nil {
			cancel()
			mt.stop()
			return nil, err
		}
		return mt, nil
	}

	mt.wg.Add(1)
	go func() {
		defer mt.wg.Done()
		m.runClientLoop(runCtx, mt)
	}()
	return mt, nil
}

func (m *QUICMuxManager) buildServerTLSConfig(mt *quicManagedTunnel) (*tls.Config, error) {
	var tlsCfg *tls.Config
	if m.serverTLSProto != nil {
		tlsCfg = m.serverTLSProto.Clone()
	} else if mt.spec.CertPath != "" && mt.spec.KeyPath != "" {
		certPath := resolveTunnelCertPath(mt.spec.CertPath, m.certDir)
		keyPath := resolveTunnelCertPath(mt.spec.KeyPath, m.certDir)
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("tunnel %s load QUIC TLS cert (%s, %s): %w", mt.spec.ID, certPath, keyPath, err)
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
		}
	} else {
		certHost := mt.spec.TLSServerName
		if certHost == "" {
			certHost = mt.endpoint.host
		}
		cert, err := generateSelfSignedCert(certHost)
		if err != nil {
			return nil, fmt.Errorf("tunnel %s generate self-signed QUIC TLS cert: %w", mt.spec.ID, err)
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
		}
	}
	tlsCfg.MinVersion = tls.VersionTLS13
	tlsCfg.NextProtos = []string{"h3"}
	return tlsCfg, nil
}

func (m *QUICMuxManager) buildClientTLSConfig(mt *quicManagedTunnel) *tls.Config {
	var tlsCfg *tls.Config
	if m.cfg.TLSConfig != nil {
		tlsCfg = m.cfg.TLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	insecure := m.skipTLSVerify
	if m.cfg.InsecureSkipVerify != nil {
		insecure = *m.cfg.InsecureSkipVerify
	}
	if mt.spec.TLSInsecure != nil {
		insecure = *mt.spec.TLSInsecure
	}
	tlsCfg.InsecureSkipVerify = insecure
	tlsCfg.MinVersion = tls.VersionTLS13
	tlsCfg.NextProtos = []string{"h3"}

	sni := strings.TrimSpace(mt.spec.TLSServerName)
	if sni == "" {
		sni = mt.endpoint.host
	}
	if sni != "" && (strings.TrimSpace(mt.spec.TLSServerName) != "" || tlsCfg.ServerName == "") {
		tlsCfg.ServerName = sni
	}
	return tlsCfg
}

func (m *QUICMuxManager) newQUICConfig() *quic.Config {
	keepAlive := m.pingInterval
	if keepAlive <= 0 || keepAlive > 15*time.Second {
		keepAlive = 10 * time.Second
	}
	return &quic.Config{
		EnableDatagrams:      true,
		MaxIncomingStreams:   quicMaxInStreams,
		HandshakeIdleTimeout: defaultDialTimeout,
		MaxIdleTimeout:       quicMaxIdleTimeout,
		KeepAlivePeriod:      keepAlive,
	}
}

func (m *QUICMuxManager) startServerTunnel(runCtx context.Context, mt *quicManagedTunnel) error {
	localAddr := net.JoinHostPort(m.localBindHost, strconv.Itoa(mt.spec.LocalPort))
	if mt.hasTCP {
		localLn, err := m.listenTCP(runCtx, "tcp", localAddr)
		if err != nil {
			return fmt.Errorf("tunnel %s listen local tcp %s: %w", mt.spec.ID, localAddr, err)
		}
		mt.localLn = localLn
	}

	if mt.hasUDP {
		localUDP, err := m.listenPacket(runCtx, "udp", localAddr)
		if err != nil {
			if mt.localLn != nil {
				_ = mt.localLn.Close()
				mt.localLn = nil
			}
			return fmt.Errorf("tunnel %s listen local udp %s: %w", mt.spec.ID, localAddr, err)
		}
		mt.localUDPConn = localUDP
	}

	tlsCfg, err := m.buildServerTLSConfig(mt)
	if err != nil {
		mt.closeLocalListeners()
		return err
	}

	listenAddr := mt.endpoint.listenAddr
	allowHostnameWildcardFallback := true
	if mt.bindAddr != "" {
		listenAddr = mt.bindAddr
		allowHostnameWildcardFallback = false
	}

	quicCfg := m.newQUICConfig()
	quicUDPConn, err := m.listenPacket(runCtx, "udp", listenAddr)
	if err != nil && allowHostnameWildcardFallback && net.ParseIP(mt.endpoint.host) == nil {
		quicUDPConn, err = m.listenPacket(runCtx, "udp", net.JoinHostPort("0.0.0.0", mt.endpoint.port))
	}
	if err != nil {
		mt.closeLocalListeners()
		return fmt.Errorf("tunnel %s listen quic %s: %w", mt.spec.ID, listenAddr, err)
	}
	tr := &quic.Transport{Conn: quicUDPConn}
	quicLn, err := tr.Listen(tlsCfg, quicCfg)
	if err != nil {
		_ = tr.Close()
		_ = quicUDPConn.Close()
		mt.closeLocalListeners()
		return fmt.Errorf("tunnel %s listen quic %s: %w", mt.spec.ID, listenAddr, err)
	}
	mt.quicUDPConn = quicUDPConn
	mt.quicTransp = tr
	mt.quicLn = quicLn

	if mt.localUDPConn != nil {
		mt.udpEntry = newQUICUDPEntryRelay(runCtx, mt.localUDPConn, mt, m.udpIdleTimeout, maxUDPSessions)
	}

	if mt.localLn != nil {
		mt.wg.Add(1)
		go func() {
			defer mt.wg.Done()
			m.acceptLocalTCPForwardLoop(runCtx, mt, mt.localLn)
		}()
	}

	mt.wg.Add(1)
	go func() {
		defer mt.wg.Done()
		m.acceptQUICLoop(runCtx, mt, quicLn)
	}()

	return nil
}

func (m *QUICMuxManager) acceptQUICLoop(ctx context.Context, mt *quicManagedTunnel, ln *quic.Listener) {
	for {
		qConn, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, quic.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
				return
			}
			mt.setStatus("error", 0, err.Error())
			return
		}

		mt.wg.Add(1)
		go func(qc *quic.Conn) {
			defer mt.wg.Done()
			m.handleServerQUICConn(ctx, mt, qc)
		}(qConn)
	}
}

func (m *QUICMuxManager) handleServerQUICConn(ctx context.Context, mt *quicManagedTunnel, qConn *quic.Conn) {
	authCtx, authCancel := context.WithTimeout(ctx, quicAuthTimeout)
	ctrlStream, err := qConn.AcceptStream(authCtx)
	authCancel()
	if err != nil {
		_ = qConn.CloseWithError(0x401, "missing control stream")
		return
	}

	raw, err := readBoundedControlFrame(ctrlStream, quicControlMaxFrame)
	if err != nil {
		_ = qConn.CloseWithError(0x401, "invalid auth frame")
		return
	}
	var authMsg quicControlMessage
	if err := json.Unmarshal(raw, &authMsg); err != nil || authMsg.Type != "auth" {
		_ = qConn.CloseWithError(0x401, "invalid auth payload")
		return
	}
	if !m.verifyQUICAuth(mt, authMsg) {
		errBytes, _ := json.Marshal(quicControlMessage{Type: "auth_err", Error: "unauthorized"})
		_ = writeFramedDatagram(ctrlStream, errBytes)
		_ = ctrlStream.Close()
		_ = qConn.CloseWithError(0x401, "unauthorized")
		return
	}

	okBytes, _ := json.Marshal(quicControlMessage{Type: "auth_ok"})
	if err := writeFramedDatagram(ctrlStream, okBytes); err != nil {
		_ = qConn.CloseWithError(0x500, "write auth_ok failed")
		return
	}

	if !mt.tryAttachConn(qConn) {
		_ = qConn.CloseWithError(0, "tunnel stopped")
		return
	}
	mt.setStatus("connected", 0, "")

	connCtx, connCancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(connCtx, func() {
		_ = qConn.CloseWithError(0, "session closed")
	})
	defer func() {
		connCancel()
		stopAfter()
		_ = qConn.CloseWithError(0, "session closed")
		if mt.clearActiveConn(qConn) {
			mt.setStatus("disconnected", 0, "peer disconnected")
		}
	}()

	var connWG sync.WaitGroup

	// Control stream ping/pong loop.
	connWG.Add(1)
	go func() {
		defer connWG.Done()
		defer connCancel()
		var ctrlWriteMu sync.Mutex
		for {
			frame, rErr := readBoundedControlFrame(ctrlStream, quicControlMaxFrame)
			if rErr != nil {
				return
			}
			var msg quicControlMessage
			if jErr := json.Unmarshal(frame, &msg); jErr != nil {
				continue
			}
			if msg.Type == "ping" {
				pongBytes, _ := json.Marshal(quicControlMessage{Type: "pong", TS: msg.TS})
				ctrlWriteMu.Lock()
				wErr := writeFramedDatagram(ctrlStream, pongBytes)
				ctrlWriteMu.Unlock()
				if wErr != nil {
					return
				}
			}
		}
	}()

	// Incoming RFC 9221 datagrams from Target (UDP replies).
	if mt.udpEntry != nil {
		connWG.Add(1)
		go func() {
			defer connWG.Done()
			for {
				dgram, dErr := qConn.ReceiveDatagram(connCtx)
				if dErr != nil {
					return
				}
				if len(dgram) < 5 || dgram[0] != StreamProtoUDP {
					continue
				}
				sid := binary.BigEndian.Uint32(dgram[1:5])
				mt.udpEntry.writeReplyToClient(sid, dgram[5:])
			}
		}()
	}

	// Incoming fallback streams from Target (e.g. oversized UDP replies > MTU).
	connWG.Add(1)
	go func() {
		defer connWG.Done()
		for {
			st, aErr := qConn.AcceptStream(connCtx)
			if aErr != nil {
				return
			}
			connWG.Add(1)
			go func(stream *quic.Stream) {
				defer connWG.Done()
				var hdr [1]byte
				if _, rErr := io.ReadFull(stream, hdr[:]); rErr != nil || hdr[0] != StreamProtoUDP || mt.udpEntry == nil {
					stream.CancelRead(0)
					_ = stream.Close()
					return
				}
				var sidBuf [4]byte
				if _, rErr := io.ReadFull(stream, sidBuf[:]); rErr != nil {
					stream.CancelRead(0)
					_ = stream.Close()
					return
				}
				sid := binary.BigEndian.Uint32(sidBuf[:])
				var buf []byte
				for {
					pkt, fErr := readFramedDatagram(stream, buf)
					if fErr != nil {
						stream.CancelRead(0)
						_ = stream.Close()
						return
					}
					buf = pkt
					mt.udpEntry.writeReplyToClient(sid, pkt)
				}
			}(st)
		}
	}()

	select {
	case <-connCtx.Done():
	case <-qConn.Context().Done():
		connCancel()
	}
	connWG.Wait()
}

func (m *QUICMuxManager) acceptLocalTCPForwardLoop(ctx context.Context, mt *quicManagedTunnel, localLn net.Listener) {
	for {
		localConn, err := localLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			mt.setStatus("error", 0, err.Error())
			return
		}

		qConn := mt.getActiveConn()
		if qConn == nil {
			_ = localConn.Close()
			continue
		}

		mt.wg.Add(1)
		go func(lc net.Conn, qc *quic.Conn) {
			defer mt.wg.Done()
			openCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
			stream, oErr := qc.OpenStreamSync(openCtx)
			cancel()
			if oErr != nil {
				m.logger.Warn("quic entry open stream failed", "tunnel_id", mt.spec.ID, "err", oErr)
				_ = lc.Close()
				return
			}
			if wErr := writeFull(stream, []byte{StreamProtoTCP}); wErr != nil {
				m.logger.Warn("quic entry write tcp proto failed", "tunnel_id", mt.spec.ID, "err", wErr)
				_ = lc.Close()
				stream.CancelWrite(0)
				_ = stream.Close()
				return
			}
			relayQUICStreamTCP(ctx, lc, stream, qc)
		}(localConn, qConn)
	}
}

func (m *QUICMuxManager) runClientLoop(ctx context.Context, mt *quicManagedTunnel) {
	backoff := m.reconnectMin
	for {
		if ctx.Err() != nil {
			return
		}

		mt.setStatus("connecting", 0, "")
		established, err := m.runClientSession(ctx, mt)
		if ctx.Err() != nil {
			return
		}

		if established {
			backoff = m.reconnectMin
		} else {
			backoff = nextBackoff(backoff, m.reconnectMax)
		}

		errText := ""
		if err != nil {
			errText = err.Error()
		}
		mt.setStatus("disconnected", 0, errText)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (m *QUICMuxManager) runClientSession(ctx context.Context, mt *quicManagedTunnel) (bool, error) {
	dialCtx, dialCancel := context.WithTimeout(ctx, defaultDialTimeout)
	qConn, err := quic.DialAddr(dialCtx, mt.endpoint.listenAddr, m.buildClientTLSConfig(mt), m.newQUICConfig())
	dialCancel()
	if err != nil {
		return false, fmt.Errorf("quic dial %s: %w", mt.endpoint.listenAddr, err)
	}

	sessCtx, sessCancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(sessCtx, func() {
		_ = qConn.CloseWithError(0, "session closed")
	})
	defer func() {
		sessCancel()
		stopAfter()
		_ = qConn.CloseWithError(0, "session closed")
	}()

	// Stream 0 control handshake.
	authCtx, authCancel := context.WithTimeout(sessCtx, quicAuthTimeout)
	ctrlStream, err := qConn.OpenStreamSync(authCtx)
	authCancel()
	if err != nil {
		return false, fmt.Errorf("quic open control stream: %w", err)
	}

	authMsg, err := buildQUICAuthMessage(mt.spec.ID, mt.spec.Secret)
	if err != nil {
		return false, err
	}
	authBytes, _ := json.Marshal(authMsg)
	if err := writeFramedDatagram(ctrlStream, authBytes); err != nil {
		return false, fmt.Errorf("quic write auth: %w", err)
	}
	respBytes, err := readBoundedControlFrame(ctrlStream, quicControlMaxFrame)
	if err != nil {
		return false, fmt.Errorf("quic read auth ack: %w", err)
	}
	var respMsg quicControlMessage
	if err := json.Unmarshal(respBytes, &respMsg); err != nil || respMsg.Type != "auth_ok" {
		if respMsg.Error != "" {
			return false, fmt.Errorf("quic auth rejected: %s", respMsg.Error)
		}
		return false, errors.New("quic auth rejected")
	}

	var ctrlWriteMu sync.Mutex
	sendPing := func() error {
		pingBytes, _ := json.Marshal(quicControlMessage{
			Type: "ping",
			TS:   time.Now().UnixNano(),
		})
		ctrlWriteMu.Lock()
		defer ctrlWriteMu.Unlock()
		return writeFramedDatagram(ctrlStream, pingBytes)
	}

	if err := sendPing(); err != nil {
		return false, fmt.Errorf("quic initial ping: %w", err)
	}
	firstPong, err := readBoundedControlFrame(ctrlStream, quicControlMaxFrame)
	if err != nil {
		return false, fmt.Errorf("quic initial pong: %w", err)
	}
	var pongMsg quicControlMessage
	if err := json.Unmarshal(firstPong, &pongMsg); err != nil || pongMsg.Type != "pong" {
		return false, errors.New("quic invalid initial pong")
	}
	rtt := time.Since(time.Unix(0, pongMsg.TS))
	mt.setStatus("connected", maxInt(0, int(rtt.Milliseconds())), "")

	udpTargetHub := newQUICUDPTargetHub(sessCtx, qConn, mt, m.dialTarget, m.udpIdleTimeout, maxUDPSessions)
	defer udpTargetHub.closeAll()

	var sessWG sync.WaitGroup

	// Control reader loop (updates live RTT latency from pong responses).
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		defer sessCancel()
		for {
			frame, rErr := readBoundedControlFrame(ctrlStream, quicControlMaxFrame)
			if rErr != nil {
				return
			}
			var msg quicControlMessage
			if jErr := json.Unmarshal(frame, &msg); jErr != nil {
				continue
			}
			if msg.Type == "pong" && msg.TS > 0 {
				d := time.Since(time.Unix(0, msg.TS))
				mt.setStatus("connected", maxInt(0, int(d.Milliseconds())), "")
			}
		}
	}()

	// Periodic ping sender.
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		ticker := time.NewTicker(m.pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				if pErr := sendPing(); pErr != nil {
					if sessCtx.Err() == nil {
						mt.setStatus("disconnected", 0, pErr.Error())
					}
					sessCancel()
					return
				}
			}
		}
	}()

	// Receive RFC 9221 datagrams from Entry.
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		for {
			dgram, dErr := qConn.ReceiveDatagram(sessCtx)
			if dErr != nil {
				return
			}
			if len(dgram) < 5 || dgram[0] != StreamProtoUDP {
				continue
			}
			sid := binary.BigEndian.Uint32(dgram[1:5])
			udpTargetHub.handleDatagram(sid, dgram[5:], nil)
		}
	}()

	// Accept data streams (0x01 TCP or 0x02 oversized UDP fallback stream).
	for {
		stream, aErr := qConn.AcceptStream(sessCtx)
		if aErr != nil {
			sessCancel()
			sessWG.Wait()
			return true, aErr
		}

		sessWG.Add(1)
		go func(st *quic.Stream) {
			defer sessWG.Done()

			var protoHdr [1]byte
			if _, rErr := io.ReadFull(st, protoHdr[:]); rErr != nil {
				m.logger.Warn("quic client read stream proto failed", "tunnel_id", mt.spec.ID, "err", rErr)
				st.CancelRead(0)
				_ = st.Close()
				return
			}

			switch protoHdr[0] {
			case StreamProtoTCP:
				if vErr := ValidateLoopbackTargetAddr(mt.spec.TargetAddr); vErr != nil {
					mt.setStatus("error", 0, vErr.Error())
					st.CancelRead(0)
					_ = st.Close()
					return
				}
				dCtx, dCancel := context.WithTimeout(sessCtx, defaultTargetDialWait)
				targetConn, dErr := m.dialTarget(dCtx, "tcp", mt.spec.TargetAddr)
				dCancel()
				if dErr != nil {
					m.logger.Warn("quic client dial tcp target failed", "tunnel_id", mt.spec.ID, "err", dErr)
					st.CancelRead(0)
					_ = st.Close()
					return
				}
				relayQUICStreamTCP(sessCtx, targetConn, st, qConn)

			case StreamProtoUDP:
				var sidBuf [4]byte
				if _, rErr := io.ReadFull(st, sidBuf[:]); rErr != nil {
					st.CancelRead(0)
					_ = st.Close()
					return
				}
				sid := binary.BigEndian.Uint32(sidBuf[:])
				udpTargetHub.handleFallbackStream(sid, st)

			default:
				st.CancelRead(0)
				_ = st.Close()
			}
		}(stream)
	}
}

func buildQUICAuthMessage(tunnelID, secret string) (quicControlMessage, error) {
	ts := time.Now().UTC().Unix()
	nonce, err := crypto.RandomToken(16)
	if err != nil {
		return quicControlMessage{}, fmt.Errorf("generate quic tunnel nonce: %w", err)
	}
	msg := tunnelID + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce
	sig := crypto.ComputeHMACSHA256Hex(secret, msg)
	return quicControlMessage{
		Type:     "auth",
		TunnelID: tunnelID,
		TS:       ts,
		Nonce:    nonce,
		Sig:      sig,
	}, nil
}

func (m *QUICMuxManager) verifyQUICAuth(mt *quicManagedTunnel, msg quicControlMessage) bool {
	tid := strings.TrimSpace(msg.TunnelID)
	nonce := strings.TrimSpace(msg.Nonce)
	sigHex := strings.TrimSpace(msg.Sig)
	if tid == "" || nonce == "" || sigHex == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(tid), []byte(mt.spec.ID)) != 1 {
		return false
	}

	nowUnix := time.Now().UTC().Unix()
	windowSec := int64(m.authWindow.Seconds())
	if windowSec <= 0 {
		windowSec = 60
	}
	diff := nowUnix - msg.TS
	if diff < 0 {
		diff = -diff
	}
	if diff > windowSec {
		return false
	}

	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) == 0 {
		return false
	}
	expectedHex := crypto.ComputeHMACSHA256Hex(mt.spec.Secret, tid+"\n"+strconv.FormatInt(msg.TS, 10)+"\n"+nonce)
	expectedBytes, err := hex.DecodeString(expectedHex)
	if err != nil || !hmac.Equal(sigBytes, expectedBytes) {
		return false
	}

	return mt.recordNonce(nonce, nowUnix, windowSec)
}

func (mt *quicManagedTunnel) recordNonce(nonce string, nowUnix, windowSec int64) bool {
	mt.nonceMu.Lock()
	defer mt.nonceMu.Unlock()

	if exp, seen := mt.seenNonces[nonce]; seen && exp >= nowUnix {
		return false
	}
	if len(mt.seenNonces) >= maxNonceCacheEntries {
		for k, exp := range mt.seenNonces {
			if exp < nowUnix {
				delete(mt.seenNonces, k)
			}
		}
		if len(mt.seenNonces) >= maxNonceCacheEntries {
			mt.seenNonces = make(map[string]int64)
		}
	}
	mt.seenNonces[nonce] = nowUnix + windowSec
	return true
}

func (mt *quicManagedTunnel) tryAttachConn(qConn *quic.Conn) bool {
	mt.connMu.Lock()
	if mt.stopped {
		mt.connMu.Unlock()
		return false
	}
	prev := mt.activeConn
	mt.activeConn = qConn
	mt.connMu.Unlock()

	if prev != nil && prev != qConn {
		_ = prev.CloseWithError(0, "superseded")
	}
	return true
}

func (mt *quicManagedTunnel) getActiveConn() *quic.Conn {
	mt.connMu.Lock()
	c := mt.activeConn
	mt.connMu.Unlock()
	return c
}

func (mt *quicManagedTunnel) clearActiveConn(qConn *quic.Conn) bool {
	mt.connMu.Lock()
	defer mt.connMu.Unlock()
	if mt.activeConn == qConn {
		mt.activeConn = nil
		return true
	}
	return false
}

func (mt *quicManagedTunnel) setStatus(status string, latencyMS int, lastErr string) {
	mt.statusMu.Lock()
	mt.status = status
	mt.latencyMS = latencyMS
	mt.lastError = lastErr
	mt.statusMu.Unlock()
}

func (mt *quicManagedTunnel) telemetry() protocol.TunnelTelemetry {
	mt.statusMu.RLock()
	st := mt.status
	lat := mt.latencyMS
	lastErr := mt.lastError
	mt.statusMu.RUnlock()
	return protocol.TunnelTelemetry{
		ID:        mt.spec.ID,
		Status:    st,
		LatencyMS: lat,
		LastError: lastErr,
	}
}

func (mt *quicManagedTunnel) closeLocalListeners() {
	if mt.udpEntry != nil {
		mt.udpEntry.close()
		mt.udpEntry = nil
	}
	if mt.localUDPConn != nil {
		_ = mt.localUDPConn.Close()
		mt.localUDPConn = nil
	}
	if mt.localLn != nil {
		_ = mt.localLn.Close()
		mt.localLn = nil
	}
}

func (mt *quicManagedTunnel) stop() {
	if mt.cancel != nil {
		mt.cancel()
	}
	if mt.quicLn != nil {
		_ = mt.quicLn.Close()
		mt.quicLn = nil
	}
	mt.closeLocalListeners()
	mt.connMu.Lock()
	mt.stopped = true
	qc := mt.activeConn
	mt.activeConn = nil
	mt.connMu.Unlock()
	if qc != nil {
		_ = qc.CloseWithError(0, "tunnel stopped")
	}
	if mt.quicTransp != nil {
		_ = mt.quicTransp.Close()
		mt.quicTransp = nil
	}
	if mt.quicUDPConn != nil {
		_ = mt.quicUDPConn.Close()
		mt.quicUDPConn = nil
	}
	mt.wg.Wait()
}

func readBoundedControlFrame(r io.Reader, maxLen int) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > maxLen {
		return nil, fmt.Errorf("control frame size %d out of range [1, %d]", n, maxLen)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func relayQUICStreamTCP(ctx context.Context, tcpConn net.Conn, stream *quic.Stream, qConn *quic.Conn) {
	if tcpConn == nil || stream == nil {
		if tcpConn != nil {
			_ = tcpConn.Close()
		}
		if stream != nil {
			stream.CancelRead(0)
			_ = stream.Close()
		}
		return
	}

	relayCtx, cancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(relayCtx, func() {
		_ = tcpConn.Close()
		stream.CancelRead(0)
		stream.CancelWrite(0)
		_ = stream.Close()
	})
	defer func() {
		stopAfter()
		cancel()
		_ = tcpConn.Close()
		_ = stream.Close()
	}()
	_ = qConn

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, tcpConn)
		_ = stream.Close()
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(tcpConn, stream)
		if cw, ok := tcpConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = tcpConn.Close()
		}
	}()

	wg.Wait()
}

// quicUDPEntryRelay multiplexes local UDP clients over QUIC RFC 9221 datagrams with automatic
// 0x02 stream fallback whenever payloads exceed the active QUIC path's datagram limit.
type quicUDPEntryRelay struct {
	pktConn     net.PacketConn
	mt          *quicManagedTunnel
	idleTimeout time.Duration
	maxSessions int

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	nextID atomic.Uint32

	mu       sync.Mutex
	closed   bool
	byAddr   map[string]*quicUDPEntrySession
	byID     map[uint32]*quicUDPEntrySession
}

type quicUDPEntrySession struct {
	relay      *quicUDPEntryRelay
	id         uint32
	key        string
	clientAddr net.Addr
	qConn      *quic.Conn
	sendCh     chan []byte
	stopCh     chan struct{}
	lastActive atomic.Int64
	closeOnce  sync.Once

	maxDgramPayload atomic.Int64
	streamMu        sync.Mutex
	fallbackStream  *quic.Stream
}

func newQUICUDPEntryRelay(
	parent context.Context,
	pktConn net.PacketConn,
	mt *quicManagedTunnel,
	idleTimeout time.Duration,
	maxSessions int,
) *quicUDPEntryRelay {
	if idleTimeout <= 0 {
		idleTimeout = defaultUDPIdleTimeout
	}
	if maxSessions <= 0 {
		maxSessions = maxUDPSessions
	}
	ctx, cancel := context.WithCancel(parent)
	r := &quicUDPEntryRelay{
		pktConn:     pktConn,
		mt:          mt,
		idleTimeout: idleTimeout,
		maxSessions: maxSessions,
		ctx:         ctx,
		cancel:      cancel,
		byAddr:      make(map[string]*quicUDPEntrySession),
		byID:        make(map[uint32]*quicUDPEntrySession),
	}
	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		r.readLocalLoop()
	}()
	go func() {
		defer r.wg.Done()
		r.reapLoop()
	}()
	return r
}

func (r *quicUDPEntryRelay) close() {
	r.cancel()
	_ = r.pktConn.Close()

	r.mu.Lock()
	r.closed = true
	toClose := make([]*quicUDPEntrySession, 0, len(r.byAddr))
	for _, s := range r.byAddr {
		toClose = append(toClose, s)
	}
	r.byAddr = make(map[string]*quicUDPEntrySession)
	r.byID = make(map[uint32]*quicUDPEntrySession)
	r.mu.Unlock()

	for _, s := range toClose {
		s.terminate()
	}
	r.wg.Wait()
}

func (r *quicUDPEntryRelay) readLocalLoop() {
	buf := make([]byte, MaxUDPPayloadSize+1)
	for {
		n, addr, err := r.pktConn.ReadFrom(buf)
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n > MaxUDPPayloadSize || addr == nil {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		r.dispatchClientPacket(addr, pkt)
	}
}

func (r *quicUDPEntryRelay) dispatchClientPacket(clientAddr net.Addr, pkt []byte) {
	qConn := r.mt.getActiveConn()
	if qConn == nil {
		return
	}
	key := clientAddr.String()

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	sess := r.byAddr[key]
	if sess != nil && sess.qConn == qConn {
		r.mu.Unlock()
		sess.touch()
		select {
		case sess.sendCh <- pkt:
		case <-sess.stopCh:
		default:
		}
		return
	}

	var replaced *quicUDPEntrySession
	if sess != nil {
		replaced = sess
		delete(r.byAddr, key)
		delete(r.byID, sess.id)
	}

	var evicted []*quicUDPEntrySession
	if len(r.byAddr) >= r.maxSessions {
		cutoff := time.Now().Add(-r.idleTimeout).UnixNano()
		for k, s := range r.byAddr {
			if s.lastActive.Load() <= cutoff {
				evicted = append(evicted, s)
				delete(r.byAddr, k)
				delete(r.byID, s.id)
			}
		}
		for len(r.byAddr) >= r.maxSessions {
			var oldestKey string
			var oldest *quicUDPEntrySession
			for k, s := range r.byAddr {
				if oldest == nil || s.lastActive.Load() < oldest.lastActive.Load() {
					oldestKey = k
					oldest = s
				}
			}
			if oldest == nil {
				break
			}
			evicted = append(evicted, oldest)
			delete(r.byAddr, oldestKey)
			delete(r.byID, oldest.id)
		}
	}

	sid := r.nextID.Add(1)
	if sid == 0 {
		sid = r.nextID.Add(1)
	}
	newSess := &quicUDPEntrySession{
		relay:      r,
		id:         sid,
		key:        key,
		clientAddr: clientAddr,
		qConn:      qConn,
		sendCh:     make(chan []byte, udpSessionSendQueue),
		stopCh:     make(chan struct{}),
	}
	newSess.touch()
	r.byAddr[key] = newSess
	r.byID[sid] = newSess
	r.wg.Add(1)
	r.mu.Unlock()

	if replaced != nil {
		replaced.terminate()
	}
	for _, s := range evicted {
		s.terminate()
	}

	go func() {
		defer r.wg.Done()
		newSess.writeLoop()
	}()

	select {
	case newSess.sendCh <- pkt:
	default:
	}
}

func (r *quicUDPEntryRelay) writeReplyToClient(sid uint32, payload []byte) {
	r.mu.Lock()
	sess := r.byID[sid]
	r.mu.Unlock()
	if sess == nil {
		return
	}
	sess.touch()
	if _, err := r.pktConn.WriteTo(payload, sess.clientAddr); err != nil {
		if r.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			return
		}
	}
}

func (r *quicUDPEntryRelay) removeSession(s *quicUDPEntrySession) {
	r.mu.Lock()
	if cur, ok := r.byAddr[s.key]; ok && cur == s {
		delete(r.byAddr, s.key)
	}
	if cur, ok := r.byID[s.id]; ok && cur == s {
		delete(r.byID, s.id)
	}
	r.mu.Unlock()
	s.terminate()
}

func (r *quicUDPEntryRelay) reapLoop() {
	interval := r.idleTimeout / 2
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	if interval < 20*time.Millisecond {
		interval = 20 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-r.idleTimeout).UnixNano()
			var expired []*quicUDPEntrySession
			r.mu.Lock()
			for k, s := range r.byAddr {
				if s.lastActive.Load() <= cutoff {
					expired = append(expired, s)
					delete(r.byAddr, k)
					delete(r.byID, s.id)
				}
			}
			r.mu.Unlock()
			for _, s := range expired {
				s.terminate()
			}
		}
	}
}

func (s *quicUDPEntrySession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *quicUDPEntrySession) terminate() {
	s.closeOnce.Do(func() {
		close(s.stopCh)
		s.streamMu.Lock()
		st := s.fallbackStream
		s.fallbackStream = nil
		s.streamMu.Unlock()
		if st != nil {
			st.CancelRead(0)
			st.CancelWrite(0)
			_ = st.Close()
		}
	})
}

func (s *quicUDPEntrySession) writeLoop() {
	defer s.relay.removeSession(s)
	for {
		select {
		case <-s.relay.ctx.Done():
			return
		case <-s.stopCh:
			return
		case pkt := <-s.sendCh:
			if err := s.sendPacket(pkt); err != nil {
				return
			}
			s.touch()
		}
	}
}

func (s *quicUDPEntrySession) sendPacket(pkt []byte) error {
	maxKnown := s.maxDgramPayload.Load()
	frameLen := int64(5 + len(pkt))
	if maxKnown <= 0 || frameLen <= maxKnown {
		dgram := make([]byte, 5+len(pkt))
		dgram[0] = StreamProtoUDP
		binary.BigEndian.PutUint32(dgram[1:5], s.id)
		copy(dgram[5:], pkt)
		err := s.qConn.SendDatagram(dgram)
		if err == nil {
			return nil
		}
		var dtl *quic.DatagramTooLargeError
		if !errors.As(err, &dtl) {
			return err
		}
		if dtl.MaxDatagramPayloadSize > 0 {
			s.maxDgramPayload.Store(dtl.MaxDatagramPayloadSize)
		}
	}

	st, err := s.ensureFallbackStream()
	if err != nil {
		return err
	}
	return writeFramedDatagram(st, pkt)
}

func (s *quicUDPEntrySession) ensureFallbackStream() (*quic.Stream, error) {
	s.streamMu.Lock()
	if s.fallbackStream != nil {
		st := s.fallbackStream
		s.streamMu.Unlock()
		return st, nil
	}
	s.streamMu.Unlock()

	openCtx, cancel := context.WithTimeout(s.relay.ctx, defaultDialTimeout)
	st, err := s.qConn.OpenStreamSync(openCtx)
	cancel()
	if err != nil {
		return nil, err
	}
	var hdr [5]byte
	hdr[0] = StreamProtoUDP
	binary.BigEndian.PutUint32(hdr[1:5], s.id)
	if err := writeFull(st, hdr[:]); err != nil {
		st.CancelWrite(0)
		_ = st.Close()
		return nil, err
	}

	s.streamMu.Lock()
	if s.fallbackStream != nil {
		existing := s.fallbackStream
		s.streamMu.Unlock()
		st.CancelRead(0)
		st.CancelWrite(0)
		_ = st.Close()
		return existing, nil
	}
	select {
	case <-s.stopCh:
		s.streamMu.Unlock()
		st.CancelRead(0)
		st.CancelWrite(0)
		_ = st.Close()
		return nil, net.ErrClosed
	default:
	}
	s.fallbackStream = st
	s.streamMu.Unlock()

	// Read oversized fallback replies returned on this same stream.
	s.relay.wg.Add(1)
	go func(stream *quic.Stream) {
		defer s.relay.wg.Done()
		var buf []byte
		for {
			pkt, rErr := readFramedDatagram(stream, buf)
			if rErr != nil {
				return
			}
			buf = pkt
			s.touch()
			_, _ = s.relay.pktConn.WriteTo(pkt, s.clientAddr)
		}
	}(st)

	return st, nil
}

// quicUDPTargetHub manages Target-side UDP sockets per sessionID for an active QUIC connection.
type quicUDPTargetHub struct {
	ctx         context.Context
	qConn       *quic.Conn
	mt          *quicManagedTunnel
	dialTarget  func(ctx context.Context, network, addr string) (net.Conn, error)
	idleTimeout time.Duration
	maxSessions int

	wg        sync.WaitGroup
	stopOnce  sync.Once
	stopCh    chan struct{}
	mu        sync.Mutex
	closed    bool
	sessions  map[uint32]*quicUDPTargetSession
}

type quicUDPTargetSession struct {
	hub             *quicUDPTargetHub
	id              uint32
	udpConn         net.Conn
	lastActive      atomic.Int64
	maxDgramPayload atomic.Int64
	closeOnce       sync.Once

	streamMu       sync.Mutex
	streamWriteMu  sync.Mutex
	fallbackStream *quic.Stream
}

func newQUICUDPTargetHub(
	ctx context.Context,
	qConn *quic.Conn,
	mt *quicManagedTunnel,
	dialTarget func(ctx context.Context, network, addr string) (net.Conn, error),
	idleTimeout time.Duration,
	maxSessions int,
) *quicUDPTargetHub {
	if idleTimeout <= 0 {
		idleTimeout = defaultUDPIdleTimeout
	}
	if maxSessions <= 0 {
		maxSessions = maxUDPSessions
	}
	h := &quicUDPTargetHub{
		ctx:         ctx,
		qConn:       qConn,
		mt:          mt,
		dialTarget:  dialTarget,
		idleTimeout: idleTimeout,
		maxSessions: maxSessions,
		stopCh:      make(chan struct{}),
		sessions:    make(map[uint32]*quicUDPTargetSession),
	}
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		h.reapLoop()
	}()
	return h
}

func (h *quicUDPTargetHub) closeAll() {
	h.stopOnce.Do(func() {
		close(h.stopCh)
	})
	h.mu.Lock()
	h.closed = true
	list := make([]*quicUDPTargetSession, 0, len(h.sessions))
	for _, s := range h.sessions {
		list = append(list, s)
	}
	h.sessions = make(map[uint32]*quicUDPTargetSession)
	h.mu.Unlock()

	for _, s := range list {
		s.terminate()
	}
	h.wg.Wait()
}

func (h *quicUDPTargetHub) getOrCreateSession(sid uint32, initialStream *quic.Stream) (*quicUDPTargetSession, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, net.ErrClosed
	}
	if s, ok := h.sessions[sid]; ok {
		h.mu.Unlock()
		s.touch()
		if initialStream != nil {
			s.attachFallbackStream(initialStream)
		}
		return s, nil
	}
	h.mu.Unlock()

	// Defense-in-depth: validate literal 127.0.0.1:<port> before every UDP target dial.
	if vErr := ValidateLoopbackTargetAddr(h.mt.spec.TargetAddr); vErr != nil {
		h.mt.setStatus("error", 0, vErr.Error())
		return nil, vErr
	}

	dCtx, dCancel := context.WithTimeout(h.ctx, defaultTargetDialWait)
	udpConn, err := h.dialTarget(dCtx, "udp", h.mt.spec.TargetAddr)
	dCancel()
	if err != nil {
		return nil, err
	}

	newSess := &quicUDPTargetSession{
		hub:            h,
		id:             sid,
		udpConn:        udpConn,
		fallbackStream: initialStream,
	}
	newSess.touch()

	var evicted []*quicUDPTargetSession

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = udpConn.Close()
		return nil, net.ErrClosed
	}
	if cur, ok := h.sessions[sid]; ok {
		h.mu.Unlock()
		_ = udpConn.Close()
		cur.touch()
		if initialStream != nil {
			cur.attachFallbackStream(initialStream)
		}
		return cur, nil
	}

	if len(h.sessions) >= h.maxSessions {
		cutoff := time.Now().Add(-h.idleTimeout).UnixNano()
		for k, s := range h.sessions {
			if s.lastActive.Load() <= cutoff {
				evicted = append(evicted, s)
				delete(h.sessions, k)
			}
		}
		for len(h.sessions) >= h.maxSessions {
			var oldestID uint32
			var oldest *quicUDPTargetSession
			for k, s := range h.sessions {
				if oldest == nil || s.lastActive.Load() < oldest.lastActive.Load() {
					oldestID = k
					oldest = s
				}
			}
			if oldest == nil {
				break
			}
			evicted = append(evicted, oldest)
			delete(h.sessions, oldestID)
		}
	}

	h.sessions[sid] = newSess
	h.wg.Add(1)
	h.mu.Unlock()

	for _, s := range evicted {
		s.terminate()
	}

	go func() {
		defer h.wg.Done()
		newSess.readTargetLoop()
	}()

	return newSess, nil
}

func (h *quicUDPTargetHub) handleDatagram(sid uint32, payload []byte, initialStream *quic.Stream) {
	sess, err := h.getOrCreateSession(sid, initialStream)
	if err != nil {
		return
	}
	sess.touch()
	_, _ = sess.udpConn.Write(payload)
}

func (h *quicUDPTargetHub) handleFallbackStream(sid uint32, st *quic.Stream) {
	sess, err := h.getOrCreateSession(sid, st)
	if err != nil {
		st.CancelRead(0)
		_ = st.Close()
		return
	}
	defer func() {
		st.CancelRead(0)
		if sess.detachFallbackStream(st) {
			sess.streamWriteMu.Lock()
			_ = st.Close()
			sess.streamWriteMu.Unlock()
		} else {
			_ = st.Close()
		}
	}()

	var buf []byte
	for {
		pkt, rErr := readFramedDatagram(st, buf)
		if rErr != nil {
			return
		}
		buf = pkt
		sess.touch()
		if _, wErr := sess.udpConn.Write(pkt); wErr != nil {
			return
		}
	}
}

func (h *quicUDPTargetHub) removeSession(s *quicUDPTargetSession) {
	h.mu.Lock()
	if cur, ok := h.sessions[s.id]; ok && cur == s {
		delete(h.sessions, s.id)
	}
	h.mu.Unlock()
	s.terminate()
}

func (h *quicUDPTargetHub) reapLoop() {
	interval := h.idleTimeout / 2
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	if interval < 20*time.Millisecond {
		interval = 20 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-h.ctx.Done():
			return
		case <-h.stopCh:
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-h.idleTimeout).UnixNano()
			var expired []*quicUDPTargetSession
			h.mu.Lock()
			for k, s := range h.sessions {
				if s.lastActive.Load() <= cutoff {
					expired = append(expired, s)
					delete(h.sessions, k)
				}
			}
			h.mu.Unlock()
			for _, s := range expired {
				s.terminate()
			}
		}
	}
}

func (s *quicUDPTargetSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *quicUDPTargetSession) attachFallbackStream(st *quic.Stream) {
	s.streamMu.Lock()
	if s.fallbackStream == nil {
		s.fallbackStream = st
	}
	s.streamMu.Unlock()
}

func (s *quicUDPTargetSession) detachFallbackStream(st *quic.Stream) bool {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.fallbackStream == st {
		s.fallbackStream = nil
		return true
	}
	return false
}

func (s *quicUDPTargetSession) terminate() {
	s.closeOnce.Do(func() {
		_ = s.udpConn.Close()
		s.streamMu.Lock()
		st := s.fallbackStream
		s.fallbackStream = nil
		s.streamMu.Unlock()
		if st != nil {
			st.CancelRead(0)
			st.CancelWrite(0)
			_ = st.Close()
		}
	})
}

func (s *quicUDPTargetSession) readTargetLoop() {
	defer s.hub.removeSession(s)
	buf := make([]byte, MaxUDPPayloadSize+1)
	for {
		n, err := s.udpConn.Read(buf)
		if err != nil {
			return
		}
		if n > MaxUDPPayloadSize {
			continue
		}
		s.touch()
		if sErr := s.sendReply(buf[:n]); sErr != nil {
			return
		}
	}
}

func (s *quicUDPTargetSession) sendReply(pkt []byte) error {
	maxKnown := s.maxDgramPayload.Load()
	frameLen := int64(5 + len(pkt))
	if maxKnown <= 0 || frameLen <= maxKnown {
		dgram := make([]byte, 5+len(pkt))
		dgram[0] = StreamProtoUDP
		binary.BigEndian.PutUint32(dgram[1:5], s.id)
		copy(dgram[5:], pkt)
		err := s.hub.qConn.SendDatagram(dgram)
		if err == nil {
			return nil
		}
		var dtl *quic.DatagramTooLargeError
		if !errors.As(err, &dtl) {
			return err
		}
		if dtl.MaxDatagramPayloadSize > 0 {
			s.maxDgramPayload.Store(dtl.MaxDatagramPayloadSize)
		}
	}

	st, err := s.ensureFallbackStream()
	if err != nil {
		return err
	}
	s.streamWriteMu.Lock()
	defer s.streamWriteMu.Unlock()
	return writeFramedDatagram(st, pkt)
}

func (s *quicUDPTargetSession) ensureFallbackStream() (*quic.Stream, error) {
	s.streamMu.Lock()
	if s.fallbackStream != nil {
		st := s.fallbackStream
		s.streamMu.Unlock()
		return st, nil
	}
	s.streamMu.Unlock()

	openCtx, cancel := context.WithTimeout(s.hub.ctx, defaultDialTimeout)
	st, err := s.hub.qConn.OpenStreamSync(openCtx)
	cancel()
	if err != nil {
		return nil, err
	}
	var hdr [5]byte
	hdr[0] = StreamProtoUDP
	binary.BigEndian.PutUint32(hdr[1:5], s.id)
	if err := writeFull(st, hdr[:]); err != nil {
		st.CancelWrite(0)
		_ = st.Close()
		return nil, err
	}

	s.streamMu.Lock()
	if s.fallbackStream != nil {
		existing := s.fallbackStream
		s.streamMu.Unlock()
		st.CancelRead(0)
		st.CancelWrite(0)
		_ = st.Close()
		return existing, nil
	}
	s.fallbackStream = st
	s.streamMu.Unlock()
	return st, nil
}
