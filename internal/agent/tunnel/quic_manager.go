package tunnel

import (
	"context"
	"crypto/hmac"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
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

	"github.com/sagernet/quic-go"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	hyCC "github.com/sagernet/sing-quic/hysteria/congestion"
	"github.com/sagernet/sing-quic/hysteria2"
	singLogger "github.com/sagernet/sing/common/logger"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
)

const (
	TransportQUICMux = "quic_mux"

	quicAuthTimeout     = 5 * time.Second
	quicControlMaxFrame = 16 * 1024
	quicMaxInStreams    = 4096
	quicMaxIdleTimeout  = 30 * time.Second

	quicCapUDPFrag  = "udp_frag_v1"
	quicCapConnPool = "conn_pool_v1"

	defaultQUICConnPoolSize  = 1
	maxQUICConnPoolSize      = 8
	maxQUICBandwidthMbps     = 10000
	minQUICBrutalBytesPerSec = 65536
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
	ConnPoolSize       int
	DisableUDPFrag     bool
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
	connPoolSize   int
	disableUDPFrag bool
	skipTLSVerify  bool
	listenTCP      func(ctx context.Context, network, addr string) (net.Listener, error)
	listenPacket   func(ctx context.Context, network, addr string) (net.PacketConn, error)
	dialTarget     func(ctx context.Context, network, addr string) (net.Conn, error)
	serverTLSProto *tls.Config

	applyMu       sync.Mutex
	stateMu       sync.RWMutex
	closed        bool
	tunnels       map[string]*quicManagedTunnel
	quicServersMu sync.Mutex
	quicServers   map[string]*sharedQUICServer
}

type quicRouteCert struct {
	tunnelID   string
	serverName string
	cert       *tls.Certificate
}

type sharedQUICServer struct {
	key          string
	udpConn      net.PacketConn
	tr           *quic.Transport
	ln           *quic.Listener
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	obfsType     string
	obfsPassword string

	routesMu    sync.RWMutex
	routes      map[string]*quicManagedTunnel
	certs       map[string]quicRouteCert
	sortedCerts []quicRouteCert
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

type quicPoolConn struct {
	qConn           *quic.Conn
	poolID          string
	poolIndex       int
	supportsUDPFrag bool
}

type quicManagedTunnel struct {
	mgr      *QUICMuxManager
	spec     protocol.DesiredTunnel
	endpoint parsedQUICEndpoint
	bindAddr string
	hasTCP   bool
	hasUDP   bool

	runCtx context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	statusMu  sync.RWMutex
	status    string
	latencyMS int
	lastError string

	// Entry server fields
	quicUnregister func()
	localLn        net.Listener
	localUDPConn   net.PacketConn
	udpEntry       *quicUDPEntryRelay

	connMu          sync.Mutex
	stopped         bool
	activePoolID    string
	poolEpoch       uint64
	activeConns     []*quicPoolConn
	activeTargetHub *quicUDPTargetHub
	tcpRR           atomic.Uint64

	nonceMu    sync.Mutex
	seenNonces map[string]int64
}

type quicControlMessage struct {
	Type      string   `json:"type"`
	TunnelID  string   `json:"tunnel_id,omitempty"`
	TS        int64    `json:"ts,omitempty"`
	Nonce     string   `json:"nonce,omitempty"`
	Sig       string   `json:"sig,omitempty"`
	Error     string   `json:"error,omitempty"`
	Caps      []string `json:"caps,omitempty"`
	PoolID    string   `json:"pool_id,omitempty"`
	PoolIndex int      `json:"pool_index,omitempty"`
	PoolSize  int      `json:"pool_size,omitempty"`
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
	connPoolSize := cfg.ConnPoolSize
	if connPoolSize <= 0 {
		connPoolSize = defaultQUICConnPoolSize
	} else if connPoolSize > maxQUICConnPoolSize {
		connPoolSize = maxQUICConnPoolSize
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
		connPoolSize:   connPoolSize,
		disableUDPFrag: cfg.DisableUDPFrag,
		skipTLSVerify:  skipVerify,
		listenTCP:      listenTCP,
		listenPacket:   listenPacket,
		dialTarget:     dialTarget,
		serverTLSProto: serverTLS,
		tunnels:        make(map[string]*quicManagedTunnel),
		quicServers:    make(map[string]*sharedQUICServer),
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
		tun.CongestionControl = strings.ToLower(strings.TrimSpace(raw.CongestionControl))
		if tun.CongestionControl == "" {
			tun.CongestionControl = "bbr"
		}
		tun.ObfsType = strings.ToLower(strings.TrimSpace(raw.ObfsType))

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

		switch tun.CongestionControl {
		case "bbr", "brutal", "reno":
		default:
			return nil, fmt.Errorf("%w: quic_mux tunnel %q unsupported congestion_control %q", domain.ErrInvalidInput, tun.ID, raw.CongestionControl)
		}
		if tun.UpMbps < 0 || tun.UpMbps > maxQUICBandwidthMbps {
			return nil, fmt.Errorf("%w: quic_mux tunnel %q up_mbps %d out of range [0, %d]", domain.ErrInvalidInput, tun.ID, tun.UpMbps, maxQUICBandwidthMbps)
		}
		if tun.DownMbps < 0 || tun.DownMbps > maxQUICBandwidthMbps {
			return nil, fmt.Errorf("%w: quic_mux tunnel %q down_mbps %d out of range [0, %d]", domain.ErrInvalidInput, tun.ID, tun.DownMbps, maxQUICBandwidthMbps)
		}
		if tun.CongestionControl == "brutal" && tun.UpMbps == 0 && tun.DownMbps == 0 {
			return nil, fmt.Errorf("%w: quic_mux tunnel %q brutal congestion_control requires up_mbps > 0 or down_mbps > 0", domain.ErrInvalidInput, tun.ID)
		}
		switch tun.ObfsType {
		case "":
			if tun.ObfsPassword != "" {
				return nil, fmt.Errorf("%w: quic_mux tunnel %q obfs_password must be empty when obfs_type is empty", domain.ErrInvalidInput, tun.ID)
			}
		case hysteria2.ObfsTypeSalamander:
			if strings.TrimSpace(tun.ObfsPassword) == "" {
				return nil, fmt.Errorf("%w: quic_mux tunnel %q obfs_type %q requires non-empty obfs_password", domain.ErrInvalidInput, tun.ID, tun.ObfsType)
			}
		default:
			return nil, fmt.Errorf("%w: quic_mux tunnel %q unsupported obfs_type %q", domain.ErrInvalidInput, tun.ID, raw.ObfsType)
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
		runCtx:     runCtx,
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

func ensureCertLeaf(cert *tls.Certificate) {
	if cert == nil || cert.Leaf != nil || len(cert.Certificate) == 0 {
		return
	}
	if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
		cert.Leaf = leaf
	}
}

func (m *QUICMuxManager) loadServerTunnelCert(mt *quicManagedTunnel) (quicRouteCert, error) {
	serverName := strings.TrimSuffix(strings.TrimSpace(mt.spec.TLSServerName), ".")
	if serverName == "" {
		serverName = strings.TrimSuffix(strings.TrimSpace(mt.endpoint.host), ".")
	}

	if m.serverTLSProto != nil && len(m.serverTLSProto.Certificates) > 0 && mt.spec.CertPath == "" {
		cert := m.serverTLSProto.Certificates[0]
		ensureCertLeaf(&cert)
		return quicRouteCert{
			tunnelID:   mt.spec.ID,
			serverName: serverName,
			cert:       &cert,
		}, nil
	}
	if mt.spec.CertPath != "" && mt.spec.KeyPath != "" {
		certPath := resolveTunnelCertPath(mt.spec.CertPath, m.certDir)
		keyPath := resolveTunnelCertPath(mt.spec.KeyPath, m.certDir)
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return quicRouteCert{}, fmt.Errorf("tunnel %s load QUIC TLS cert (%s, %s): %w", mt.spec.ID, certPath, keyPath, err)
		}
		ensureCertLeaf(&cert)
		return quicRouteCert{
			tunnelID:   mt.spec.ID,
			serverName: serverName,
			cert:       &cert,
		}, nil
	}
	if m.serverTLSProto != nil && m.serverTLSProto.GetCertificate != nil {
		return quicRouteCert{
			tunnelID:   mt.spec.ID,
			serverName: serverName,
			cert:       nil,
		}, nil
	}

	certHost := mt.spec.TLSServerName
	if certHost == "" {
		certHost = mt.endpoint.host
	}
	cert, err := generateSelfSignedCert(certHost)
	if err != nil {
		return quicRouteCert{}, fmt.Errorf("tunnel %s generate self-signed QUIC TLS cert: %w", mt.spec.ID, err)
	}
	ensureCertLeaf(&cert)
	return quicRouteCert{
		tunnelID:   mt.spec.ID,
		serverName: serverName,
		cert:       &cert,
	}, nil
}

func (srv *sharedQUICServer) rebuildSortedCertsLocked() {
	list := make([]quicRouteCert, 0, len(srv.certs))
	for _, rc := range srv.certs {
		list = append(list, rc)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].tunnelID < list[j].tunnelID
	})
	srv.sortedCerts = list
}

func (srv *sharedQUICServer) getCertificate(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	srv.routesMu.RLock()
	defer srv.routesMu.RUnlock()

	sni := ""
	if chi != nil {
		sni = strings.TrimSuffix(strings.TrimSpace(chi.ServerName), ".")
	}
	if sni != "" {
		for _, entry := range srv.sortedCerts {
			if entry.cert != nil && entry.serverName != "" && strings.EqualFold(entry.serverName, sni) {
				return entry.cert, nil
			}
		}
		for _, entry := range srv.sortedCerts {
			if entry.cert != nil && entry.cert.Leaf != nil && entry.cert.Leaf.VerifyHostname(sni) == nil {
				return entry.cert, nil
			}
		}
	}
	for _, entry := range srv.sortedCerts {
		if entry.cert != nil {
			return entry.cert, nil
		}
	}
	return nil, nil
}

func (srv *sharedQUICServer) lookupRoute(tunnelID string) *quicManagedTunnel {
	tid := strings.TrimSpace(tunnelID)
	if tid == "" {
		return nil
	}
	srv.routesMu.RLock()
	mt := srv.routes[tid]
	srv.routesMu.RUnlock()
	return mt
}

func (m *QUICMuxManager) buildSharedServerTLSConfig(srv *sharedQUICServer) *tls.Config {
	var tlsCfg *tls.Config
	if m.serverTLSProto != nil {
		tlsCfg = m.serverTLSProto.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.GetCertificate == nil {
		var fallbackProtoCert *tls.Certificate
		if len(tlsCfg.Certificates) > 0 {
			c := tlsCfg.Certificates[0]
			ensureCertLeaf(&c)
			fallbackProtoCert = &c
		}
		tlsCfg.Certificates = nil
		tlsCfg.GetCertificate = func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if cert, err := srv.getCertificate(chi); cert != nil || err != nil {
				return cert, err
			}
			if fallbackProtoCert != nil {
				return fallbackProtoCert, nil
			}
			return nil, errors.New("no matching QUIC TLS certificate")
		}
	}
	tlsCfg.MinVersion = tls.VersionTLS13
	tlsCfg.NextProtos = []string{"h3"}
	return tlsCfg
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
		EnableDatagrams:                true,
		MaxIncomingStreams:             quicMaxInStreams,
		HandshakeIdleTimeout:           defaultDialTimeout,
		MaxIdleTimeout:                 quicMaxIdleTimeout,
		KeepAlivePeriod:                keepAlive,
		InitialStreamReceiveWindow:     8 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		InitialConnectionReceiveWindow: 20 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
	}
}

func applyQUICCongestionControl(qConn *quic.Conn, role, ccMode string, upMbps, downMbps int, poolSize int) string {
	mode := strings.ToLower(strings.TrimSpace(ccMode))
	if mode == "" {
		mode = "bbr"
	}
	if mode == "reno" {
		return "reno"
	}

	dirMbps := 0
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "client":
		dirMbps = upMbps
	case "server":
		dirMbps = downMbps
	}
	if dirMbps > 0 {
		div := uint64(maxInt(1, poolSize))
		bps := uint64(dirMbps) * 1_000_000 / 8 / div
		if bps < minQUICBrutalBytesPerSec {
			bps = minQUICBrutalBytesPerSec
		}
		if qConn != nil {
			qConn.SetCongestionControl(hyCC.NewBrutalSender(bps, qConn.InitialPacketSize(), false, singLogger.NOP()))
		}
		return "brutal"
	}

	if qConn != nil {
		qConn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(qConn.InitialPacketSize(), congestion_meta2.ProfileStandard))
	}
	return "bbr"
}

type nonSyscallPacketConn struct {
	net.PacketConn
}

func wrapQUICPacketConnObfs(conn net.PacketConn, obfsType, obfsPassword string) (net.PacketConn, error) {
	if conn == nil {
		return nil, fmt.Errorf("%w: packet conn must not be nil", domain.ErrInvalidInput)
	}
	t := strings.ToLower(strings.TrimSpace(obfsType))
	switch t {
	case "":
		if obfsPassword != "" {
			return nil, fmt.Errorf("%w: obfs_password must be empty when obfs_type is empty", domain.ErrInvalidInput)
		}
		return conn, nil
	case hysteria2.ObfsTypeSalamander:
		if strings.TrimSpace(obfsPassword) == "" {
			return nil, fmt.Errorf("%w: salamander obfs requires non-empty obfs_password", domain.ErrInvalidInput)
		}
		// Always hide syscall.Conn/RawConn so sing-quic selects SalamanderPacketConn
		// instead of VectorisedSalamanderPacketConn:
		// - On Linux/Unix, SyscallVectorisedPacketWriter passes 16-byte IPv4-mapped
		//   net.UDPAddr (::ffff:x.x.x.x) to AddrPortToRawSockaddr without unmapping,
		//   emitting AF_INET6 on udp4 (AF_INET) sockets and failing SYS_SENDMSG with EAFNOSUPPORT.
		// - VectorisedSalamanderPacketConn.WriteTo also mutates p in place (unsafe on quic-go retries).
		// - On Windows, SyscallVectorisedPacketWriter WSASendTo RawSockaddrAny pointer cast
		//   panics under Go -race/-d=checkptr.
		return hysteria2.NewSalamanderConn(nonSyscallPacketConn{PacketConn: conn}, []byte(obfsPassword)), nil
	default:
		return nil, fmt.Errorf("%w: unsupported obfs_type %q", domain.ErrInvalidInput, obfsType)
	}
}

func quicObfsConfigEqual(aType, aPass, bType, bPass string) bool {
	at := strings.ToLower(strings.TrimSpace(aType))
	bt := strings.ToLower(strings.TrimSpace(bType))
	if at != bt {
		return false
	}
	if at == "" {
		aEmpty := subtle.ConstantTimeCompare([]byte(aPass), nil) == 1
		bEmpty := subtle.ConstantTimeCompare([]byte(bPass), nil) == 1
		return aEmpty && bEmpty
	}
	return subtle.ConstantTimeCompare([]byte(aPass), []byte(bPass)) == 1
}

func (m *QUICMuxManager) advertisedCaps() []string {
	var caps []string
	if !m.disableUDPFrag {
		caps = append(caps, quicCapUDPFrag)
	}
	if m.connPoolSize > 1 {
		caps = append(caps, quicCapConnPool)
	}
	return caps
}

func intersectCaps(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(b))
	for _, c := range b {
		set[c] = struct{}{}
	}
	var out []string
	seen := make(map[string]struct{}, len(a))
	for _, c := range a {
		if _, ok := set[c]; !ok {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	return out
}

func hasCap(caps []string, target string) bool {
	for _, c := range caps {
		if c == target {
			return true
		}
	}
	return false
}

func (m *QUICMuxManager) registerServerQUICRoute(mt *quicManagedTunnel) (func(), error) {
	routeCert, err := m.loadServerTunnelCert(mt)
	if err != nil {
		return nil, err
	}

	listenAddr := mt.endpoint.listenAddr
	allowHostnameWildcardFallback := true
	if mt.bindAddr != "" {
		listenAddr = mt.bindAddr
		allowHostnameWildcardFallback = false
	}
	if host, port, splitErr := net.SplitHostPort(listenAddr); splitErr == nil {
		if ip := net.ParseIP(host); ip != nil {
			listenAddr = net.JoinHostPort(ip.String(), port)
		}
	}
	_, listenPort, _ := net.SplitHostPort(listenAddr)
	useShared := listenPort != "0"

	m.quicServersMu.Lock()

	var srv *sharedQUICServer
	if useShared {
		srv = m.quicServers[listenAddr]
		if srv == nil && allowHostnameWildcardFallback && net.ParseIP(mt.endpoint.host) == nil {
			wildcardAddr := net.JoinHostPort("0.0.0.0", mt.endpoint.port)
			srv = m.quicServers[wildcardAddr]
		}
	}

	if srv != nil {
		srv.routesMu.Lock()
		if !quicObfsConfigEqual(srv.obfsType, srv.obfsPassword, mt.spec.ObfsType, mt.spec.ObfsPassword) {
			srv.routesMu.Unlock()
			m.quicServersMu.Unlock()
			return nil, fmt.Errorf("%w: tunnel %s obfs config conflicts with existing quic_mux listener on %s", domain.ErrConflict, mt.spec.ID, srv.key)
		}
		if prev, conflict := srv.routes[mt.spec.ID]; conflict && prev != mt && !prev.isStopped() {
			srv.routesMu.Unlock()
			m.quicServersMu.Unlock()
			return nil, fmt.Errorf("%w: tunnel %s already registered on %s", domain.ErrConflict, mt.spec.ID, srv.key)
		}
		srv.routes[mt.spec.ID] = mt
		srv.certs[mt.spec.ID] = routeCert
		srv.rebuildSortedCertsLocked()
		srv.routesMu.Unlock()
		m.quicServersMu.Unlock()

		return func() {
			m.unregisterServerQUICRoute(srv, mt.spec.ID, mt)
		}, nil
	}

	effectiveKey := listenAddr
	quicUDPConn, err := m.listenPacket(context.Background(), "udp", listenAddr)
	if err != nil && allowHostnameWildcardFallback && net.ParseIP(mt.endpoint.host) == nil {
		wildcardAddr := net.JoinHostPort("0.0.0.0", mt.endpoint.port)
		quicUDPConn, err = m.listenPacket(context.Background(), "udp", wildcardAddr)
		if err == nil {
			effectiveKey = wildcardAddr
		}
	}
	if err != nil {
		m.quicServersMu.Unlock()
		return nil, fmt.Errorf("tunnel %s listen quic %s: %w", mt.spec.ID, listenAddr, err)
	}
	// Tune OS socket buffers on the raw UDP conn BEFORE wrapping with SalamanderPacketConn
	// (SalamanderPacketConn exposes Upstream() rather than Unwrap()/SetReadBuffer).
	setUDPSocketBuffers(quicUDPConn, tunnelUDPSocketBufSize)
	obfsUDPConn, obfsErr := wrapQUICPacketConnObfs(quicUDPConn, mt.spec.ObfsType, mt.spec.ObfsPassword)
	if obfsErr != nil {
		_ = quicUDPConn.Close()
		m.quicServersMu.Unlock()
		return nil, fmt.Errorf("tunnel %s wrap quic obfs %s: %w", mt.spec.ID, listenAddr, obfsErr)
	}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	srv = &sharedQUICServer{
		key:          effectiveKey,
		udpConn:      obfsUDPConn,
		cancel:       srvCancel,
		obfsType:     mt.spec.ObfsType,
		obfsPassword: mt.spec.ObfsPassword,
		routes: map[string]*quicManagedTunnel{
			mt.spec.ID: mt,
		},
		certs: map[string]quicRouteCert{
			mt.spec.ID: routeCert,
		},
	}
	srv.rebuildSortedCertsLocked()

	tlsCfg := m.buildSharedServerTLSConfig(srv)
	tr := &quic.Transport{
		Conn:                             obfsUDPConn,
		DisableVersionNegotiationPackets: mt.spec.ObfsType == hysteria2.ObfsTypeSalamander,
	}
	quicLn, lErr := tr.Listen(tlsCfg, m.newQUICConfig())
	if lErr != nil {
		srvCancel()
		_ = tr.Close()
		_ = obfsUDPConn.Close()
		m.quicServersMu.Unlock()
		return nil, fmt.Errorf("tunnel %s listen quic %s: %w", mt.spec.ID, listenAddr, lErr)
	}
	srv.tr = tr
	srv.ln = quicLn

	if useShared {
		m.quicServers[effectiveKey] = srv
	}

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		m.acceptSharedQUICLoop(srvCtx, srv)
	}()
	m.quicServersMu.Unlock()

	return func() {
		m.unregisterServerQUICRoute(srv, mt.spec.ID, mt)
	}, nil
}

func (m *QUICMuxManager) unregisterServerQUICRoute(srv *sharedQUICServer, tunnelID string, mt *quicManagedTunnel) {
	if srv == nil {
		return
	}
	m.quicServersMu.Lock()
	srv.routesMu.Lock()
	if cur, ok := srv.routes[tunnelID]; ok && cur == mt {
		delete(srv.routes, tunnelID)
		delete(srv.certs, tunnelID)
		srv.rebuildSortedCertsLocked()
	}
	empty := len(srv.routes) == 0
	srv.routesMu.Unlock()

	if empty {
		if curSrv, ok := m.quicServers[srv.key]; ok && curSrv == srv {
			delete(m.quicServers, srv.key)
		}
	}
	m.quicServersMu.Unlock()

	if empty {
		srv.cancel()
		if srv.ln != nil {
			_ = srv.ln.Close()
		}
		if srv.tr != nil {
			_ = srv.tr.Close()
		}
		if srv.udpConn != nil {
			_ = srv.udpConn.Close()
		}
		srv.wg.Wait()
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
		setUDPSocketBuffers(localUDP, tunnelUDPSocketBufSize)
		mt.localUDPConn = localUDP
	}

	if mt.localUDPConn != nil {
		mt.udpEntry = newQUICUDPEntryRelay(runCtx, mt.localUDPConn, mt, m.udpIdleTimeout, maxUDPSessions)
	}

	unreg, err := m.registerServerQUICRoute(mt)
	if err != nil {
		mt.closeLocalListeners()
		return err
	}
	mt.quicUnregister = unreg

	if mt.localLn != nil {
		localLn := mt.localLn
		mt.wg.Add(1)
		go func() {
			defer mt.wg.Done()
			m.acceptLocalTCPForwardLoop(runCtx, mt, localLn)
		}()
	}

	return nil
}

func (m *QUICMuxManager) acceptSharedQUICLoop(srvCtx context.Context, srv *sharedQUICServer) {
	for {
		qConn, err := srv.ln.Accept(srvCtx)
		if err != nil {
			if srvCtx.Err() != nil || errors.Is(err, quic.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
				return
			}
			srv.routesMu.RLock()
			for _, mt := range srv.routes {
				mt.setStatus("error", 0, err.Error())
			}
			srv.routesMu.RUnlock()
			return
		}

		srv.wg.Add(1)
		go func(qc *quic.Conn) {
			defer srv.wg.Done()
			m.dispatchSharedQUICConn(srvCtx, srv, qc)
		}(qConn)
	}
}

func (m *QUICMuxManager) dispatchSharedQUICConn(srvCtx context.Context, srv *sharedQUICServer, qConn *quic.Conn) {
	authCtx, authCancel := context.WithTimeout(srvCtx, quicAuthTimeout)
	ctrlStream, err := qConn.AcceptStream(authCtx)
	authCancel()
	if err != nil {
		_ = qConn.CloseWithError(0x401, "missing control stream")
		return
	}

	_ = ctrlStream.SetReadDeadline(time.Now().Add(quicAuthTimeout))
	raw, err := readBoundedControlFrame(ctrlStream, quicControlMaxFrame)
	_ = ctrlStream.SetReadDeadline(time.Time{})
	if err != nil {
		_ = qConn.CloseWithError(0x401, "invalid auth frame")
		return
	}
	var authMsg quicControlMessage
	if err := json.Unmarshal(raw, &authMsg); err != nil || authMsg.Type != "auth" {
		_ = qConn.CloseWithError(0x401, "invalid auth payload")
		return
	}

	mt := srv.lookupRoute(authMsg.TunnelID)
	if mt == nil || !m.verifyQUICAuth(mt, authMsg) {
		errBytes, _ := json.Marshal(quicControlMessage{Type: "auth_err", Error: "unauthorized"})
		_ = writeFramedDatagram(ctrlStream, errBytes)
		_ = ctrlStream.Close()
		_ = qConn.CloseWithError(0x401, "unauthorized")
		return
	}

	if !mt.tryEnterServe() {
		_ = qConn.CloseWithError(0, "tunnel stopped")
		return
	}
	defer mt.wg.Done()

	m.serveAuthenticatedQUICConn(mt.runCtx, mt, qConn, ctrlStream, authMsg)
}

func (m *QUICMuxManager) serveAuthenticatedQUICConn(
	ctx context.Context,
	mt *quicManagedTunnel,
	qConn *quic.Conn,
	ctrlStream *quic.Stream,
	authMsg quicControlMessage,
) {
	negotiatedCaps := intersectCaps(authMsg.Caps, m.advertisedCaps())
	supportsUDPFrag := hasCap(negotiatedCaps, quicCapUDPFrag)
	supportsConnPool := hasCap(negotiatedCaps, quicCapConnPool)

	effectivePoolSize := 1
	poolID := strings.TrimSpace(authMsg.PoolID)
	if supportsConnPool && poolID != "" {
		req := authMsg.PoolSize
		if req < 1 {
			req = 1
		}
		if req > m.connPoolSize {
			req = m.connPoolSize
		}
		effectivePoolSize = req
	}

	pc := &quicPoolConn{
		qConn:           qConn,
		poolID:          poolID,
		poolIndex:       authMsg.PoolIndex,
		supportsUDPFrag: supportsUDPFrag,
	}

	// Register pool connection BEFORE writing auth_ok so workers arriving immediately
	// after primary auth_ok never race against activePoolID assignment.
	attached, rejectReason := mt.tryAttachPoolConn(pc, effectivePoolSize)
	if !attached {
		if rejectReason == "tunnel stopped" {
			_ = qConn.CloseWithError(0, "tunnel stopped")
			return
		}
		errBytes, _ := json.Marshal(quicControlMessage{Type: "auth_err", Error: rejectReason})
		_ = writeFramedDatagram(ctrlStream, errBytes)
		_ = ctrlStream.Close()
		_ = qConn.CloseWithError(0x409, rejectReason)
		return
	}

	okBytes, _ := json.Marshal(quicControlMessage{
		Type:     "auth_ok",
		Caps:     negotiatedCaps,
		PoolSize: effectivePoolSize,
	})
	if err := writeFramedDatagram(ctrlStream, okBytes); err != nil {
		if mt.clearPoolConn(pc) {
			mt.setStatus("disconnected", 0, "write auth_ok failed")
		}
		_ = qConn.CloseWithError(0x500, "write auth_ok failed")
		return
	}

	applyQUICCongestionControl(qConn, mt.spec.Role, mt.spec.CongestionControl, mt.spec.UpMbps, mt.spec.DownMbps, effectivePoolSize)

	if pc.poolIndex == 0 {
		mt.setStatus("connected", 0, "")
	} else {
		mt.ensureConnectedStatus()
	}

	connCtx, connCancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(connCtx, func() {
		_ = qConn.CloseWithError(0, "session closed")
	})
	defer func() {
		connCancel()
		stopAfter()
		_ = qConn.CloseWithError(0, "session closed")
		if mt.clearPoolConn(pc) {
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

	udpEntry := mt.udpEntry

	// Incoming RFC 9221 datagrams from Target (UDP replies, single 0x02 or fragmented 0x03).
	if udpEntry != nil {
		connWG.Add(1)
		go func() {
			defer connWG.Done()
			for {
				dgram, dErr := qConn.ReceiveDatagram(connCtx)
				if dErr != nil {
					return
				}
				if len(dgram) == 0 {
					continue
				}
				switch dgram[0] {
				case StreamProtoUDP:
					if len(dgram) < 5 {
						continue
					}
					sid := binary.BigEndian.Uint32(dgram[1:5])
					udpEntry.writeReplyToClient(sid, dgram[5:])
				case StreamProtoUDPFrag:
					if sid, pkt, ok := udpEntry.reassembler.Add(dgram); ok {
						udpEntry.writeReplyToClient(sid, pkt)
					}
				}
			}
		}()
	}

	// Incoming fallback streams from Target (e.g. legacy peers or unfragmentable UDP).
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
				if _, rErr := io.ReadFull(stream, hdr[:]); rErr != nil || hdr[0] != StreamProtoUDP || udpEntry == nil {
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
					udpEntry.writeReplyToClient(sid, pkt)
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

		qConn := mt.nextPoolConn()
		if qConn == nil {
			_ = localConn.Close()
			continue
		}
		setTCPNoDelay(localConn)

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

func (m *QUICMuxManager) dialClientQUICConn(ctx context.Context, mt *quicManagedTunnel) (*quic.Conn, func(), error) {
	tlsCfg := m.buildClientTLSConfig(mt)
	quicCfg := m.newQUICConfig()

	raddr, err := net.ResolveUDPAddr("udp", mt.endpoint.listenAddr)
	if err == nil && raddr != nil {
		network := "udp"
		if raddr.IP != nil {
			if ip4 := raddr.IP.To4(); ip4 != nil {
				raddr.IP = ip4
				network = "udp4"
			} else {
				network = "udp6"
			}
		}
		udpConn, lErr := net.ListenUDP(network, nil)
		if lErr == nil {
			// Tune OS socket buffers on the raw UDP conn BEFORE wrapping with SalamanderPacketConn.
			setUDPSocketBuffers(udpConn, tunnelUDPSocketBufSize)
			pktConn, obfsErr := wrapQUICPacketConnObfs(udpConn, mt.spec.ObfsType, mt.spec.ObfsPassword)
			if obfsErr != nil {
				_ = udpConn.Close()
				return nil, nil, obfsErr
			}
			tr := &quic.Transport{Conn: pktConn}
			qConn, dErr := tr.Dial(ctx, raddr, tlsCfg, quicCfg)
			if dErr != nil {
				_ = tr.Close()
				_ = pktConn.Close()
				return nil, nil, dErr
			}
			cleanup := func() {
				_ = tr.Close()
				_ = pktConn.Close()
			}
			return qConn, cleanup, nil
		}
		if mt.spec.ObfsType != "" {
			return nil, nil, fmt.Errorf("tunnel %s dial quic %s with obfs %q: listen udp: %w", mt.spec.ID, mt.endpoint.listenAddr, mt.spec.ObfsType, lErr)
		}
	} else if mt.spec.ObfsType != "" {
		if err == nil {
			err = errors.New("resolved nil UDP address")
		}
		return nil, nil, fmt.Errorf("tunnel %s dial quic %s with obfs %q: resolve udp: %w", mt.spec.ID, mt.endpoint.listenAddr, mt.spec.ObfsType, err)
	}

	qConn, err := quic.DialAddr(ctx, mt.endpoint.listenAddr, tlsCfg, quicCfg)
	if err != nil {
		return nil, nil, err
	}
	return qConn, func() {}, nil
}

func (m *QUICMuxManager) runClientSession(ctx context.Context, mt *quicManagedTunnel) (bool, error) {
	var poolID string
	if m.connPoolSize > 1 {
		tok, tErr := crypto.RandomToken(16)
		if tErr != nil {
			return false, fmt.Errorf("generate quic pool id: %w", tErr)
		}
		poolID = tok
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, defaultDialTimeout)
	qConn, cleanup, err := m.dialClientQUICConn(dialCtx, mt)
	dialCancel()
	if err != nil {
		return false, fmt.Errorf("quic dial %s: %w", mt.endpoint.listenAddr, err)
	}
	defer cleanup()

	sessCtx, sessCancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(sessCtx, func() {
		_ = qConn.CloseWithError(0, "session closed")
	})

	var workersWG sync.WaitGroup
	var sessWG sync.WaitGroup
	var udpTargetHub *quicUDPTargetHub
	defer func() {
		sessCancel()
		stopAfter()
		_ = qConn.CloseWithError(0, "session closed")
		workersWG.Wait()
		sessWG.Wait()
		if udpTargetHub != nil {
			mt.setActiveTargetHub(nil)
			udpTargetHub.closeAll()
		}
	}()

	// Stream 0 control handshake.
	authCtx, authCancel := context.WithTimeout(sessCtx, quicAuthTimeout)
	deadline, _ := authCtx.Deadline()
	ctrlStream, err := qConn.OpenStreamSync(authCtx)
	authCancel()
	if err != nil {
		return false, fmt.Errorf("quic open control stream: %w", err)
	}
	if err := ctrlStream.SetDeadline(deadline); err != nil {
		return false, fmt.Errorf("quic set control handshake deadline: %w", err)
	}

	authMsg, err := buildQUICAuthMessage(mt.spec.ID, mt.spec.Secret)
	if err != nil {
		return false, err
	}
	caps := m.advertisedCaps()
	authMsg.Caps = caps
	if poolID != "" {
		authMsg.PoolID = poolID
		authMsg.PoolIndex = 0
		authMsg.PoolSize = m.connPoolSize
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

	negotiatedCaps := intersectCaps(caps, respMsg.Caps)
	supportsUDPFrag := hasCap(negotiatedCaps, quicCapUDPFrag)
	supportsConnPool := hasCap(negotiatedCaps, quicCapConnPool)
	effectivePoolSize := 1
	if supportsConnPool && poolID != "" && respMsg.PoolSize > 1 {
		effectivePoolSize = respMsg.PoolSize
		if effectivePoolSize > m.connPoolSize {
			effectivePoolSize = m.connPoolSize
		}
		if effectivePoolSize < 1 {
			effectivePoolSize = 1
		}
	}

	applyQUICCongestionControl(qConn, mt.spec.Role, mt.spec.CongestionControl, mt.spec.UpMbps, mt.spec.DownMbps, effectivePoolSize)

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
	if err := ctrlStream.SetDeadline(time.Time{}); err != nil {
		return false, fmt.Errorf("quic clear control handshake deadline: %w", err)
	}
	rtt := time.Since(time.Unix(0, pongMsg.TS))
	mt.setStatus("connected", maxInt(0, int(rtt.Milliseconds())), "")

	primaryPC := &quicPoolConn{
		qConn:           qConn,
		poolID:          poolID,
		poolIndex:       0,
		supportsUDPFrag: supportsUDPFrag,
	}
	udpTargetHub = newQUICUDPTargetHub(sessCtx, primaryPC, mt, m.dialTarget, m.udpIdleTimeout, maxUDPSessions)
	mt.setActiveTargetHub(udpTargetHub)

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

	// Spawn secondary worker connections when conn_pool_v1 is negotiated.
	for idx := 1; idx < effectivePoolSize; idx++ {
		workerIdx := idx
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			m.runClientWorkerLoop(sessCtx, mt, poolID, workerIdx, effectivePoolSize, udpTargetHub)
		}()
	}

	aErr := m.serveClientQUICData(sessCtx, sessCancel, mt, qConn, udpTargetHub, &sessWG)
	sessCancel()
	workersWG.Wait()
	sessWG.Wait()
	return true, aErr
}

func (m *QUICMuxManager) runClientWorkerLoop(
	sessCtx context.Context,
	mt *quicManagedTunnel,
	poolID string,
	poolIndex int,
	poolSize int,
	hub *quicUDPTargetHub,
) {
	backoff := m.reconnectMin
	for {
		if sessCtx.Err() != nil {
			return
		}
		established := m.runClientWorkerConn(sessCtx, mt, poolID, poolIndex, poolSize, hub)
		if sessCtx.Err() != nil {
			return
		}
		if established {
			backoff = m.reconnectMin
		} else {
			backoff = nextBackoff(backoff, m.reconnectMax)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-sessCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (m *QUICMuxManager) runClientWorkerConn(
	sessCtx context.Context,
	mt *quicManagedTunnel,
	poolID string,
	poolIndex int,
	poolSize int,
	hub *quicUDPTargetHub,
) bool {
	dialCtx, dialCancel := context.WithTimeout(sessCtx, defaultDialTimeout)
	wConn, wCleanup, err := m.dialClientQUICConn(dialCtx, mt)
	dialCancel()
	if err != nil {
		return false
	}
	defer wCleanup()

	wCtx, wCancel := context.WithCancel(sessCtx)
	stopAfter := context.AfterFunc(wCtx, func() {
		_ = wConn.CloseWithError(0, "worker closed")
	})
	defer func() {
		wCancel()
		stopAfter()
		_ = wConn.CloseWithError(0, "worker closed")
	}()

	authCtx, authCancel := context.WithTimeout(wCtx, quicAuthTimeout)
	deadline, _ := authCtx.Deadline()
	wCtrl, err := wConn.OpenStreamSync(authCtx)
	authCancel()
	if err != nil {
		return false
	}
	if err := wCtrl.SetDeadline(deadline); err != nil {
		return false
	}

	authMsg, err := buildQUICAuthMessage(mt.spec.ID, mt.spec.Secret)
	if err != nil {
		return false
	}
	caps := m.advertisedCaps()
	authMsg.Caps = caps
	authMsg.PoolID = poolID
	authMsg.PoolIndex = poolIndex
	authMsg.PoolSize = poolSize

	authBytes, _ := json.Marshal(authMsg)
	if err := writeFramedDatagram(wCtrl, authBytes); err != nil {
		return false
	}
	respBytes, err := readBoundedControlFrame(wCtrl, quicControlMaxFrame)
	if err != nil {
		return false
	}
	var respMsg quicControlMessage
	if err := json.Unmarshal(respBytes, &respMsg); err != nil || respMsg.Type != "auth_ok" {
		return false
	}
	if err := wCtrl.SetDeadline(time.Time{}); err != nil {
		return false
	}

	workerPoolSize := poolSize
	if respMsg.PoolSize > 0 && respMsg.PoolSize < workerPoolSize {
		workerPoolSize = respMsg.PoolSize
	}
	applyQUICCongestionControl(wConn, mt.spec.Role, mt.spec.CongestionControl, mt.spec.UpMbps, mt.spec.DownMbps, workerPoolSize)

	negotiatedCaps := intersectCaps(caps, respMsg.Caps)
	wPC := &quicPoolConn{
		qConn:           wConn,
		poolID:          poolID,
		poolIndex:       poolIndex,
		supportsUDPFrag: hasCap(negotiatedCaps, quicCapUDPFrag),
	}
	hub.addConn(wPC)
	defer hub.removeConn(wPC)

	var wWG sync.WaitGroup
	// Keep worker ctrlStream open until connection teardown; reading detects server-side close.
	wWG.Add(1)
	go func() {
		defer wWG.Done()
		defer wCancel()
		for {
			if _, rErr := readBoundedControlFrame(wCtrl, quicControlMaxFrame); rErr != nil {
				return
			}
		}
	}()

	_ = m.serveClientQUICData(wCtx, wCancel, mt, wConn, hub, &wWG)
	wCancel()
	wWG.Wait()
	return true
}

func (m *QUICMuxManager) serveClientQUICData(
	connCtx context.Context,
	connCancel context.CancelFunc,
	mt *quicManagedTunnel,
	qConn *quic.Conn,
	udpTargetHub *quicUDPTargetHub,
	wg *sync.WaitGroup,
) error {
	// Receive RFC 9221 datagrams from Entry (0x02 single or 0x03 fragmented).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			dgram, dErr := qConn.ReceiveDatagram(connCtx)
			if dErr != nil {
				return
			}
			if len(dgram) == 0 {
				continue
			}
			switch dgram[0] {
			case StreamProtoUDP:
				if len(dgram) < 5 {
					continue
				}
				sid := binary.BigEndian.Uint32(dgram[1:5])
				udpTargetHub.handleDatagram(sid, dgram[5:], nil)
			case StreamProtoUDPFrag:
				if sid, pkt, ok := udpTargetHub.reassembler.Add(dgram); ok {
					udpTargetHub.handleDatagram(sid, pkt, nil)
				}
			}
		}
	}()

	// Accept data streams (0x01 TCP or 0x02 oversized UDP fallback stream).
	for {
		stream, aErr := qConn.AcceptStream(connCtx)
		if aErr != nil {
			connCancel()
			return aErr
		}

		wg.Add(1)
		go func(st *quic.Stream) {
			defer wg.Done()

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
				dCtx, dCancel := context.WithTimeout(connCtx, defaultTargetDialWait)
				targetConn, dErr := m.dialTarget(dCtx, "tcp", mt.spec.TargetAddr)
				dCancel()
				if dErr != nil {
					m.logger.Warn("quic client dial tcp target failed", "tunnel_id", mt.spec.ID, "err", dErr)
					st.CancelRead(0)
					_ = st.Close()
					return
				}
				setTCPNoDelay(targetConn)
				relayQUICStreamTCP(connCtx, targetConn, st, qConn)

			case StreamProtoUDP:
				var sidBuf [4]byte
				if _, rErr := io.ReadFull(st, sidBuf[:]); rErr != nil {
					st.CancelRead(0)
					_ = st.Close()
					return
				}
				sid := binary.BigEndian.Uint32(sidBuf[:])
				udpTargetHub.handleFallbackStream(sid, st, qConn)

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

func (mt *quicManagedTunnel) tryEnterServe() bool {
	mt.connMu.Lock()
	defer mt.connMu.Unlock()
	if mt.stopped {
		return false
	}
	mt.wg.Add(1)
	return true
}

func (mt *quicManagedTunnel) isStopped() bool {
	mt.connMu.Lock()
	s := mt.stopped
	mt.connMu.Unlock()
	return s
}

func (mt *quicManagedTunnel) tryAttachPoolConn(pc *quicPoolConn, maxPoolSize int) (bool, string) {
	mt.connMu.Lock()
	if mt.stopped {
		mt.connMu.Unlock()
		return false, "tunnel stopped"
	}

	var toClose []*quicPoolConn
	if pc.poolID == "" {
		mt.poolEpoch++
		mt.activePoolID = ""
		toClose = mt.activeConns
		mt.activeConns = []*quicPoolConn{pc}
	} else if pc.poolIndex == 0 {
		if pc.poolID != mt.activePoolID {
			mt.poolEpoch++
			mt.activePoolID = pc.poolID
			toClose = mt.activeConns
			mt.activeConns = []*quicPoolConn{pc}
		} else {
			next := make([]*quicPoolConn, 0, len(mt.activeConns)+1)
			for _, existing := range mt.activeConns {
				if existing.poolIndex == 0 {
					toClose = append(toClose, existing)
					continue
				}
				next = append(next, existing)
			}
			next = append(next, pc)
			sort.Slice(next, func(i, j int) bool {
				return next[i].poolIndex < next[j].poolIndex
			})
			mt.activeConns = next
		}
	} else {
		if pc.poolID != mt.activePoolID || pc.poolIndex < 0 || pc.poolIndex >= maxPoolSize {
			mt.connMu.Unlock()
			return false, "stale pool epoch"
		}
		next := make([]*quicPoolConn, 0, len(mt.activeConns)+1)
		for _, existing := range mt.activeConns {
			if existing.poolIndex == pc.poolIndex {
				toClose = append(toClose, existing)
				continue
			}
			next = append(next, existing)
		}
		next = append(next, pc)
		sort.Slice(next, func(i, j int) bool {
			return next[i].poolIndex < next[j].poolIndex
		})
		mt.activeConns = next
	}
	mt.connMu.Unlock()

	for _, old := range toClose {
		if old != nil && old.qConn != nil && old.qConn != pc.qConn {
			_ = old.qConn.CloseWithError(0, "superseded")
		}
	}
	return true, ""
}

func (mt *quicManagedTunnel) getActiveConn() *quic.Conn {
	mt.connMu.Lock()
	var c *quic.Conn
	if len(mt.activeConns) > 0 {
		c = mt.activeConns[0].qConn
	}
	mt.connMu.Unlock()
	return c
}

func (mt *quicManagedTunnel) nextPoolConn() *quic.Conn {
	mt.connMu.Lock()
	n := len(mt.activeConns)
	if n == 0 {
		mt.connMu.Unlock()
		return nil
	}
	idx := int((mt.tcpRR.Add(1) - 1) % uint64(n))
	c := mt.activeConns[idx].qConn
	mt.connMu.Unlock()
	return c
}

func (mt *quicManagedTunnel) getActivePoolSnapshot() ([]*quicPoolConn, uint64) {
	mt.connMu.Lock()
	conns := mt.activeConns
	epoch := mt.poolEpoch
	mt.connMu.Unlock()
	return conns, epoch
}

func (mt *quicManagedTunnel) setActiveTargetHub(hub *quicUDPTargetHub) {
	mt.connMu.Lock()
	mt.activeTargetHub = hub
	mt.connMu.Unlock()
}

func (mt *quicManagedTunnel) getActiveTargetHub() *quicUDPTargetHub {
	mt.connMu.Lock()
	hub := mt.activeTargetHub
	mt.connMu.Unlock()
	return hub
}

func (mt *quicManagedTunnel) poolSnapshot() (poolID string, epoch uint64, conns []*quic.Conn) {
	mt.connMu.Lock()
	poolID = mt.activePoolID
	epoch = mt.poolEpoch
	if len(mt.activeConns) > 0 {
		conns = make([]*quic.Conn, len(mt.activeConns))
		for i, pc := range mt.activeConns {
			conns[i] = pc.qConn
		}
	}
	mt.connMu.Unlock()
	return poolID, epoch, conns
}

func (mt *quicManagedTunnel) clearPoolConn(pc *quicPoolConn) bool {
	if pc == nil {
		return false
	}
	mt.connMu.Lock()
	found := false
	for _, cur := range mt.activeConns {
		if cur == pc {
			found = true
			break
		}
	}
	if !found {
		mt.connMu.Unlock()
		return false
	}

	var toClose []*quicPoolConn
	if pc.poolIndex == 0 && pc.poolID != "" && mt.activePoolID == pc.poolID {
		for _, cur := range mt.activeConns {
			if cur != pc {
				toClose = append(toClose, cur)
			}
		}
		mt.activeConns = nil
		mt.activePoolID = ""
		mt.connMu.Unlock()
		for _, old := range toClose {
			if old != nil && old.qConn != nil {
				_ = old.qConn.CloseWithError(0, "primary closed")
			}
		}
		return true
	}

	next := make([]*quicPoolConn, 0, len(mt.activeConns)-1)
	for _, cur := range mt.activeConns {
		if cur == pc {
			continue
		}
		next = append(next, cur)
	}
	mt.activeConns = next
	empty := len(next) == 0
	if empty {
		mt.activePoolID = ""
	}
	mt.connMu.Unlock()
	return empty
}

func (mt *quicManagedTunnel) setStatus(status string, latencyMS int, lastErr string) {
	mt.statusMu.Lock()
	mt.status = status
	mt.latencyMS = latencyMS
	mt.lastError = lastErr
	mt.statusMu.Unlock()
}

func (mt *quicManagedTunnel) ensureConnectedStatus() {
	mt.statusMu.Lock()
	if mt.status != "connected" {
		mt.status = "connected"
		mt.lastError = ""
	}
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
	mt.connMu.Lock()
	mt.stopped = true
	conns := mt.activeConns
	mt.activeConns = nil
	mt.activePoolID = ""
	mt.connMu.Unlock()
	for _, pc := range conns {
		if pc != nil && pc.qConn != nil {
			_ = pc.qConn.CloseWithError(0, "tunnel stopped")
		}
	}
	if mt.quicUnregister != nil {
		unreg := mt.quicUnregister
		mt.quicUnregister = nil
		unreg()
	}
	// Unblock acceptLocalTCPForwardLoop before waiting on mt.wg; keep udpEntry and
	// localUDPConn alive until all serveAuthenticatedQUICConn goroutines have exited.
	if mt.localLn != nil {
		_ = mt.localLn.Close()
		mt.localLn = nil
	}
	mt.wg.Wait()
	if mt.udpEntry != nil {
		mt.udpEntry.close()
		mt.udpEntry = nil
	}
	if mt.localUDPConn != nil {
		_ = mt.localUDPConn.Close()
		mt.localUDPConn = nil
	}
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

	setTCPNoDelay(tcpConn)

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
		bufPtr := tunnelCopyBufPool.Get().(*[]byte)
		defer tunnelCopyBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(stream, struct{ io.Reader }{tcpConn}, *bufPtr)
		_ = stream.Close()
	}()

	go func() {
		defer wg.Done()
		bufPtr := tunnelCopyBufPool.Get().(*[]byte)
		defer tunnelCopyBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(struct{ io.Writer }{tcpConn}, stream, *bufPtr)
		if cw, ok := tcpConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = tcpConn.Close()
		}
	}()

	wg.Wait()
}

func sendQUICUDPPacket(
	pool []*quicPoolConn,
	sid uint32,
	pkt []byte,
	nextPktID func() uint32,
	sendFallback func(qConn *quic.Conn, pkt []byte) error,
) error {
	return sendQUICUDPPacketWithSender(pool, sid, pkt, nextPktID, nil, sendFallback)
}

func sendQUICUDPPacketWithSender(
	pool []*quicPoolConn,
	sid uint32,
	pkt []byte,
	nextPktID func() uint32,
	sendDgram func(pc *quicPoolConn, data []byte) error,
	sendFallback func(qConn *quic.Conn, pkt []byte) error,
) error {
	if len(pool) == 0 {
		return net.ErrClosed
	}
	if sendDgram == nil {
		sendDgram = func(pc *quicPoolConn, data []byte) error {
			return pc.qConn.SendDatagram(data)
		}
	}

	pktID := nextPktID()
	startIdx := int(sid % uint32(len(pool)))
	pc := pool[startIdx]

	// Always try a single RFC 9221 datagram (0x02) first (no latch, no re-probe timer).
	dgram := make([]byte, 5+len(pkt))
	dgram[0] = StreamProtoUDP
	binary.BigEndian.PutUint32(dgram[1:5], sid)
	copy(dgram[5:], pkt)

	err := sendDgram(pc, dgram)
	if err == nil {
		return nil
	}

	var dtl *quic.DatagramTooLargeError
	if !errors.As(err, &dtl) {
		// Retry on another live conn in the current pool epoch if this worker closed mid-flight.
		if len(pool) > 1 {
			for off := 1; off < len(pool); off++ {
				alt := pool[(startIdx+off)%len(pool)]
				if alt.qConn != nil && alt.qConn.Context().Err() != nil {
					continue
				}
				pc = alt
				err = sendDgram(pc, dgram)
				if err == nil {
					return nil
				}
				if errors.As(err, &dtl) {
					break
				}
			}
		}
		if !errors.As(err, &dtl) {
			return err
		}
	}

	// DatagramTooLargeError -> immediately fragment via StreamProtoUDPFrag (0x03) if supported.
	if pc.supportsUDPFrag && dtl != nil && dtl.MaxDatagramPayloadSize > 0 {
		curPktID := pktID
		frags, ok := splitUDPFragments(sid, curPktID, pkt, int(dtl.MaxDatagramPayloadSize))
		if ok {
			refragmented := false
			fragFailedToFallback := false
			for i := 0; i < len(frags); i++ {
				fErr := sendDgram(pc, frags[i])
				if fErr == nil {
					continue
				}
				var dtl2 *quic.DatagramTooLargeError
				if errors.As(fErr, &dtl2) && !refragmented && dtl2.MaxDatagramPayloadSize > 0 {
					refragmented = true
					if i > 0 {
						// Fresh pktID avoids conflicting fragCount collisions in peer reassembler.
						curPktID = nextPktID()
					}
					frags2, ok2 := splitUDPFragments(sid, curPktID, pkt, int(dtl2.MaxDatagramPayloadSize))
					if ok2 {
						frags = frags2
						i = -1
						continue
					}
					fragFailedToFallback = true
					break
				}
				if !errors.As(fErr, &dtl2) {
					return fErr
				}
				fragFailedToFallback = true
				break
			}
			if !fragFailedToFallback {
				return nil
			}
		}
	}

	return sendFallback(pc.qConn, pkt)
}

// quicUDPEntryRelay multiplexes local UDP clients over QUIC RFC 9221 datagrams, unordered
// 0x03 fragments when supported, and 0x02 stream fallback for legacy peers or unfragmentable paths.
type quicUDPEntryRelay struct {
	pktConn     net.PacketConn
	mt          *quicManagedTunnel
	idleTimeout time.Duration
	maxSessions int
	reassembler *udpFragReassembler

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	nextID        atomic.Uint32
	pktSeq        atomic.Uint32
	fallbackOpens atomic.Int64

	mu     sync.Mutex
	closed bool
	byAddr map[string]*quicUDPEntrySession
	byID   map[uint32]*quicUDPEntrySession
}

type quicUDPEntrySession struct {
	relay      *quicUDPEntryRelay
	id         uint32
	key        string
	clientAddr net.Addr
	poolEpoch  uint64
	sendCh     chan []byte
	stopCh     chan struct{}
	lastActive atomic.Int64
	closeOnce  sync.Once

	streamMu       sync.Mutex
	fallbackConn   *quic.Conn
	fallbackStream *quic.Stream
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
		reassembler: newUDPFragReassembler(defaultUDPFragTTL, maxPendingFragPackets, maxPendingFragBytes, nil),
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
	pool, epoch := r.mt.getActivePoolSnapshot()
	if len(pool) == 0 {
		return
	}
	key := clientAddr.String()

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	sess := r.byAddr[key]
	if sess != nil && sess.poolEpoch == epoch {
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
		poolEpoch:  epoch,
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
			r.reassembler.SweepExpired()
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
		s.fallbackConn = nil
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
	pool, epoch := s.relay.mt.getActivePoolSnapshot()
	if len(pool) == 0 || epoch != s.poolEpoch {
		return net.ErrClosed
	}

	return sendQUICUDPPacket(pool, s.id, pkt, func() uint32 {
		return s.relay.pktSeq.Add(1)
	}, func(qConn *quic.Conn, payload []byte) error {
		st, err := s.ensureFallbackStream(qConn)
		if err != nil {
			return err
		}
		if wErr := writeFramedDatagram(st, payload); wErr != nil {
			if s.resetFallbackStreamIfConnClosed(st) {
				if livePool, liveEpoch := s.relay.mt.getActivePoolSnapshot(); liveEpoch == s.poolEpoch && len(livePool) > 0 {
					for _, alt := range livePool {
						if alt.qConn.Context().Err() == nil {
							if st2, err2 := s.ensureFallbackStream(alt.qConn); err2 == nil {
								return writeFramedDatagram(st2, payload)
							}
						}
					}
				}
			}
			return wErr
		}
		return nil
	})
}

func (s *quicUDPEntrySession) resetFallbackStreamIfConnClosed(st *quic.Stream) bool {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.fallbackStream == st && s.fallbackConn != nil && s.fallbackConn.Context().Err() != nil {
		s.fallbackStream = nil
		s.fallbackConn = nil
		st.CancelRead(0)
		st.CancelWrite(0)
		_ = st.Close()
		return true
	}
	return false
}

func (s *quicUDPEntrySession) ensureFallbackStream(qConn *quic.Conn) (*quic.Stream, error) {
	s.streamMu.Lock()
	if s.fallbackStream != nil {
		if s.fallbackConn == nil || s.fallbackConn.Context().Err() == nil {
			st := s.fallbackStream
			s.streamMu.Unlock()
			return st, nil
		}
		stale := s.fallbackStream
		s.fallbackStream = nil
		s.fallbackConn = nil
		s.streamMu.Unlock()
		stale.CancelRead(0)
		stale.CancelWrite(0)
		_ = stale.Close()
	} else {
		s.streamMu.Unlock()
	}

	openCtx, cancel := context.WithTimeout(s.relay.ctx, defaultDialTimeout)
	st, err := qConn.OpenStreamSync(openCtx)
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
	if s.fallbackStream != nil && (s.fallbackConn == nil || s.fallbackConn.Context().Err() == nil) {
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
	s.fallbackConn = qConn
	s.relay.fallbackOpens.Add(1)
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

// quicUDPTargetHub manages Target-side UDP sockets per sessionID across a QUIC pool epoch.
type quicUDPTargetHub struct {
	ctx         context.Context
	mt          *quicManagedTunnel
	dialTarget  func(ctx context.Context, network, addr string) (net.Conn, error)
	idleTimeout time.Duration
	maxSessions int
	reassembler *udpFragReassembler

	poolMu sync.RWMutex
	pool   []*quicPoolConn

	pktSeq        atomic.Uint32
	fallbackOpens atomic.Int64

	wg       sync.WaitGroup
	stopOnce sync.Once
	stopCh   chan struct{}
	mu       sync.Mutex
	closed   bool
	sessions map[uint32]*quicUDPTargetSession
}

type quicUDPTargetSession struct {
	hub        *quicUDPTargetHub
	id         uint32
	udpConn    net.Conn
	lastActive atomic.Int64
	closeOnce  sync.Once

	streamMu       sync.Mutex
	streamWriteMu  sync.Mutex
	fallbackConn   *quic.Conn
	fallbackStream *quic.Stream
}

func newQUICUDPTargetHub(
	ctx context.Context,
	primaryPC *quicPoolConn,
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
	var initialPool []*quicPoolConn
	if primaryPC != nil {
		initialPool = []*quicPoolConn{primaryPC}
	}
	h := &quicUDPTargetHub{
		ctx:         ctx,
		mt:          mt,
		dialTarget:  dialTarget,
		idleTimeout: idleTimeout,
		maxSessions: maxSessions,
		reassembler: newUDPFragReassembler(defaultUDPFragTTL, maxPendingFragPackets, maxPendingFragBytes, nil),
		pool:        initialPool,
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

func (h *quicUDPTargetHub) addConn(pc *quicPoolConn) {
	if pc == nil {
		return
	}
	h.poolMu.Lock()
	next := make([]*quicPoolConn, 0, len(h.pool)+1)
	for _, cur := range h.pool {
		if cur.poolIndex == pc.poolIndex {
			continue
		}
		next = append(next, cur)
	}
	next = append(next, pc)
	sort.Slice(next, func(i, j int) bool {
		return next[i].poolIndex < next[j].poolIndex
	})
	h.pool = next
	h.poolMu.Unlock()
}

func (h *quicUDPTargetHub) removeConn(pc *quicPoolConn) {
	if pc == nil {
		return
	}
	h.poolMu.Lock()
	next := make([]*quicPoolConn, 0, len(h.pool))
	for _, cur := range h.pool {
		if cur == pc {
			continue
		}
		next = append(next, cur)
	}
	h.pool = next
	h.poolMu.Unlock()
}

func (h *quicUDPTargetHub) getPoolSnapshot() []*quicPoolConn {
	h.poolMu.RLock()
	p := h.pool
	h.poolMu.RUnlock()
	return p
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

func (h *quicUDPTargetHub) getOrCreateSession(sid uint32, initialStream *quic.Stream, initialConn ...*quic.Conn) (*quicUDPTargetSession, error) {
	var streamConn *quic.Conn
	if len(initialConn) > 0 {
		streamConn = initialConn[0]
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, net.ErrClosed
	}
	if s, ok := h.sessions[sid]; ok {
		h.mu.Unlock()
		s.touch()
		if initialStream != nil {
			s.attachFallbackStream(initialStream, streamConn)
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
	setUDPSocketBuffers(udpConn, tunnelUDPSocketBufSize)

	newSess := &quicUDPTargetSession{
		hub:            h,
		id:             sid,
		udpConn:        udpConn,
		fallbackConn:   streamConn,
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
			cur.attachFallbackStream(initialStream, streamConn)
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

func (h *quicUDPTargetHub) handleFallbackStream(sid uint32, st *quic.Stream, qConn ...*quic.Conn) {
	sess, err := h.getOrCreateSession(sid, st, qConn...)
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
			h.reassembler.SweepExpired()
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

func (s *quicUDPTargetSession) attachFallbackStream(st *quic.Stream, qConn *quic.Conn) {
	s.streamMu.Lock()
	if s.fallbackStream == nil || (s.fallbackConn != nil && s.fallbackConn.Context().Err() != nil) {
		s.fallbackStream = st
		s.fallbackConn = qConn
	}
	s.streamMu.Unlock()
}

func (s *quicUDPTargetSession) detachFallbackStream(st *quic.Stream) bool {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.fallbackStream == st {
		s.fallbackStream = nil
		s.fallbackConn = nil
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
		s.fallbackConn = nil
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
	pool := s.hub.getPoolSnapshot()
	if len(pool) == 0 {
		return net.ErrClosed
	}

	return sendQUICUDPPacket(pool, s.id, pkt, func() uint32 {
		return s.hub.pktSeq.Add(1)
	}, func(qConn *quic.Conn, payload []byte) error {
		st, err := s.ensureFallbackStream(qConn)
		if err != nil {
			return err
		}
		s.streamWriteMu.Lock()
		wErr := writeFramedDatagram(st, payload)
		s.streamWriteMu.Unlock()
		if wErr != nil {
			if s.resetFallbackStreamIfConnClosed(st) {
				if livePool := s.hub.getPoolSnapshot(); len(livePool) > 0 {
					for _, alt := range livePool {
						if alt.qConn.Context().Err() == nil {
							if st2, err2 := s.ensureFallbackStream(alt.qConn); err2 == nil {
								s.streamWriteMu.Lock()
								errWrite2 := writeFramedDatagram(st2, payload)
								s.streamWriteMu.Unlock()
								return errWrite2
							}
						}
					}
				}
			}
			return wErr
		}
		return nil
	})
}

func (s *quicUDPTargetSession) resetFallbackStreamIfConnClosed(st *quic.Stream) bool {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.fallbackStream == st && s.fallbackConn != nil && s.fallbackConn.Context().Err() != nil {
		s.fallbackStream = nil
		s.fallbackConn = nil
		st.CancelRead(0)
		st.CancelWrite(0)
		_ = st.Close()
		return true
	}
	return false
}

func (s *quicUDPTargetSession) ensureFallbackStream(qConn *quic.Conn) (*quic.Stream, error) {
	s.streamMu.Lock()
	if s.fallbackStream != nil {
		if s.fallbackConn == nil || s.fallbackConn.Context().Err() == nil {
			st := s.fallbackStream
			s.streamMu.Unlock()
			return st, nil
		}
		stale := s.fallbackStream
		s.fallbackStream = nil
		s.fallbackConn = nil
		s.streamMu.Unlock()
		stale.CancelRead(0)
		stale.CancelWrite(0)
		_ = stale.Close()
	} else {
		s.streamMu.Unlock()
	}

	openCtx, cancel := context.WithTimeout(s.hub.ctx, defaultDialTimeout)
	st, err := qConn.OpenStreamSync(openCtx)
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
	if s.fallbackStream != nil && (s.fallbackConn == nil || s.fallbackConn.Context().Err() == nil) {
		existing := s.fallbackStream
		s.streamMu.Unlock()
		st.CancelRead(0)
		st.CancelWrite(0)
		_ = st.Close()
		return existing, nil
	}
	s.fallbackStream = st
	s.fallbackConn = qConn
	s.hub.fallbackOpens.Add(1)
	s.streamMu.Unlock()
	return st, nil
}
