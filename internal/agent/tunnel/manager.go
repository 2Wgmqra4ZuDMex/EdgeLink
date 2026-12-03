package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
)

const (
	TransportWSSYamux = "wss_yamux"

	HeaderTunnelID        = "X-Tunnel-ID"
	HeaderTunnelTimestamp = "X-Tunnel-Timestamp"
	HeaderTunnelNonce     = "X-Tunnel-Nonce"
	HeaderTunnelSignature = "X-Tunnel-Signature"

	defaultLocalBindHost  = "127.0.0.1"
	defaultPingInterval   = 10 * time.Second
	defaultReconnectMin   = 200 * time.Millisecond
	defaultReconnectMax   = 5 * time.Second
	defaultAuthWindow     = 60 * time.Second
	defaultDialTimeout    = 10 * time.Second
	defaultTargetDialWait = 5 * time.Second
	maxNonceCacheEntries  = 4096

	tunnelYamuxStreamWindow uint32 = 8 << 20
	tunnelWSBufferSize             = 128 << 10
	tunnelCopyBufferSize           = 128 << 10
)

var (
	wsWriteBufferPool = &sync.Pool{}
	tunnelCopyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, tunnelCopyBufferSize)
			return &b
		},
	}
)

// Manager reconciles peer-to-peer reverse tunnels on an edge agent and reports runtime telemetry.
type Manager interface {
	Reconcile(ctx context.Context, desired []protocol.DesiredTunnel) error
	Telemetry() []protocol.TunnelTelemetry
	Close() error
}

// Config configures a WSSYamuxManager.
type Config struct {
	Logger             *slog.Logger
	LocalBindHost      string
	CertDir            string
	PingInterval       time.Duration
	ReconnectMin       time.Duration
	ReconnectMax       time.Duration
	AuthWindow         time.Duration
	UDPIdleTimeout     time.Duration
	Dialer             *websocket.Dialer
	TLSConfig          *tls.Config
	InsecureSkipVerify *bool
	ServerTLSConfig    *tls.Config
	ListenTCP          func(ctx context.Context, network, addr string) (net.Listener, error)
	ListenPacket       func(ctx context.Context, network, addr string) (net.PacketConn, error)
	DialTarget         func(ctx context.Context, network, addr string) (net.Conn, error)
}

// WSSYamuxManager manages Entry ("server") and Target ("client") wss_yamux peer-to-peer tunnels.
type WSSYamuxManager struct {
	cfg            Config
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
	baseDialer     *websocket.Dialer
	serverTLSProto *tls.Config

	applyMu     sync.Mutex
	stateMu     sync.RWMutex
	closed      bool
	tunnels     map[string]*managedTunnel
	wsServersMu sync.Mutex
	wsServers   map[string]*sharedWSServer
}

type sharedWSServer struct {
	key     string
	httpSrv *http.Server
	ln      net.Listener
	wg      sync.WaitGroup

	routesMu sync.RWMutex
	routes   map[string]*managedTunnel
}

type parsedEndpoint struct {
	scheme     string
	host       string
	port       string
	listenAddr string
	wsPath     string
	dialURL    string
}

type validatedTunnel struct {
	spec     protocol.DesiredTunnel
	endpoint parsedEndpoint
	bindAddr string
	hasTCP   bool
	hasUDP   bool
}

type managedTunnel struct {
	spec      protocol.DesiredTunnel
	endpoint  parsedEndpoint
	bindAddr  string
	hasTCP    bool
	hasUDP    bool
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	statusMu  sync.RWMutex
	status    string
	latencyMS int
	lastError string

	// Entry server fields
	wsUnregister func()
	localLn      net.Listener
	localUDPConn net.PacketConn
	udpRelay     *udpListenerRelay
	sessMu       sync.Mutex
	stopped      bool
	activeSess   *yamux.Session
	activeProtoV2 bool
	nonceMu      sync.Mutex
	seenNonces   map[string]int64

	// Target client fields
	activeTargetUDPSessions atomic.Int32
}

// NewWSSYamuxManager constructs a peer-to-peer wss_yamux reverse tunnel manager.
func NewWSSYamuxManager(cfg Config) *WSSYamuxManager {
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

	var baseDialer *websocket.Dialer
	if cfg.Dialer != nil {
		cp := *cfg.Dialer
		baseDialer = &cp
	} else {
		d := *websocket.DefaultDialer
		d.HandshakeTimeout = defaultDialTimeout
		baseDialer = &d
	}

	var serverTLS *tls.Config
	if cfg.ServerTLSConfig != nil {
		serverTLS = cfg.ServerTLSConfig.Clone()
	}

	return &WSSYamuxManager{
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
		baseDialer:     baseDialer,
		serverTLSProto: serverTLS,
		tunnels:        make(map[string]*managedTunnel),
		wsServers:      make(map[string]*sharedWSServer),
	}
}

// Prune validates desired wss_yamux tunnels and stops any running tunnel that was
// removed or modified before new listeners are bound across engines.
func (m *WSSYamuxManager) Prune(ctx context.Context, desired []protocol.DesiredTunnel) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	validated, err := validateDesiredTunnels(desired)
	if err != nil {
		return err
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	return m.pruneLocked(validated)
}

func (m *WSSYamuxManager) pruneLocked(validated []validatedTunnel) error {
	m.stateMu.RLock()
	if m.closed {
		m.stateMu.RUnlock()
		return net.ErrClosed
	}
	existingSnapshot := make(map[string]*managedTunnel, len(m.tunnels))
	for id, t := range m.tunnels {
		existingSnapshot[id] = t
	}
	m.stateMu.RUnlock()

	wantByID := make(map[string]validatedTunnel, len(validated))
	for _, vt := range validated {
		wantByID[vt.spec.ID] = vt
	}

	toStop := make([]*managedTunnel, 0)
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

// Reconcile converges running wss_yamux tunnels to match desired.
func (m *WSSYamuxManager) Reconcile(ctx context.Context, desired []protocol.DesiredTunnel) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	validated, err := validateDesiredTunnels(desired)
	if err != nil {
		return err
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	// 1. Stop removed or modified tunnels first so ports are freed cleanly.
	if err := m.pruneLocked(validated); err != nil {
		return err
	}

	// 2. Start newly added or modified tunnels.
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

// Telemetry returns a snapshot of current runtime status and RTT latency for all managed tunnels.
func (m *WSSYamuxManager) Telemetry() []protocol.TunnelTelemetry {
	m.stateMu.RLock()
	list := make([]*managedTunnel, 0, len(m.tunnels))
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

// Close stops all active tunnels and listeners cleanly.
func (m *WSSYamuxManager) Close() error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.stateMu.Lock()
	if m.closed {
		m.stateMu.Unlock()
		return nil
	}
	m.closed = true
	active := make([]*managedTunnel, 0, len(m.tunnels))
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

func validateDesiredTunnels(desired []protocol.DesiredTunnel) ([]validatedTunnel, error) {
	out := make([]validatedTunnel, 0, len(desired))
	seen := make(map[string]struct{}, len(desired))

	for _, raw := range desired {
		transport := strings.TrimSpace(raw.Transport)
		if transport == "" {
			return nil, fmt.Errorf("%w: tunnel %q transport must not be empty", domain.ErrInvalidInput, raw.ID)
		}
		if transport != TransportWSSYamux {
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
			return nil, fmt.Errorf("%w: wss_yamux tunnel id must not be empty", domain.ErrInvalidInput)
		}
		if _, dup := seen[tun.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate wss_yamux tunnel id %q", domain.ErrInvalidInput, tun.ID)
		}
		seen[tun.ID] = struct{}{}

		if tun.Secret == "" {
			return nil, fmt.Errorf("%w: wss_yamux tunnel %q secret must not be empty", domain.ErrInvalidInput, tun.ID)
		}

		ep, err := parseTunnelEndpoint(tun.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("%w: wss_yamux tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
		}

		protocols, hasTCP, hasUDP, err := normalizeTunnelProtocols(tun.Protocols)
		if err != nil {
			return nil, fmt.Errorf("%w: wss_yamux tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
		}
		tun.Protocols = protocols

		bindAddr, err := normalizeBindAddr(tun.BindAddr, true)
		if err != nil {
			return nil, fmt.Errorf("%w: wss_yamux tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
		}

		switch tun.Role {
		case "server":
			if tun.LocalPort < 1 || tun.LocalPort > 65535 {
				return nil, fmt.Errorf("%w: wss_yamux server tunnel %q local_port %d out of range [1, 65535]", domain.ErrInvalidInput, tun.ID, tun.LocalPort)
			}
		case "client":
			if err := ValidateLoopbackTargetAddr(tun.TargetAddr); err != nil {
				return nil, fmt.Errorf("%w: wss_yamux client tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
			}
		default:
			return nil, fmt.Errorf("%w: wss_yamux tunnel %q unsupported role %q", domain.ErrInvalidInput, tun.ID, tun.Role)
		}

		out = append(out, validatedTunnel{
			spec:     tun,
			endpoint: ep,
			bindAddr: bindAddr,
			hasTCP:   hasTCP,
			hasUDP:   hasUDP,
		})
	}
	return out, nil
}

func normalizeTunnelProtocols(raw []string) ([]string, bool, bool, error) {
	if len(raw) == 0 {
		return []string{"tcp"}, true, false, nil
	}
	var hasTCP, hasUDP bool
	for _, item := range raw {
		switch strings.ToLower(strings.TrimSpace(item)) {
		case "tcp":
			hasTCP = true
		case "udp":
			hasUDP = true
		case "":
			return nil, false, false, errors.New("protocol entry must not be empty")
		default:
			return nil, false, false, fmt.Errorf("unsupported protocol %q", item)
		}
	}
	if !hasTCP && !hasUDP {
		return []string{"tcp"}, true, false, nil
	}
	out := make([]string, 0, 2)
	if hasTCP {
		out = append(out, "tcp")
	}
	if hasUDP {
		out = append(out, "udp")
	}
	return out, hasTCP, hasUDP, nil
}

func normalizeBindAddr(raw string, allowScheme bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if idx := strings.Index(trimmed, "://"); idx >= 0 {
		if !allowScheme {
			return "", fmt.Errorf("bind_addr %q scheme is not supported", raw)
		}
		scheme := strings.ToLower(trimmed[:idx])
		if scheme != "http" && scheme != "ws" {
			return "", fmt.Errorf("bind_addr %q unsupported scheme %q", raw, scheme)
		}
		trimmed = trimmed[idx+3:]
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("invalid bind_addr %q (expected host:port)", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("bind_addr %q port %q out of range [1, 65535]", raw, portStr)
	}
	return net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(port)), nil
}

func isLoopbackHostPort(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func resolveTunnelCertPath(rawPath, certDir string) string {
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

// ValidateLoopbackTargetAddr enforces the strict SSRF allowlist requiring literal 127.0.0.1:<port>.
func ValidateLoopbackTargetAddr(targetAddr string) error {
	trimmed := strings.TrimSpace(targetAddr)
	if trimmed == "" {
		return errors.New("target_addr must not be empty")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("invalid target_addr %q: %v", targetAddr, err)
	}
	if host != "127.0.0.1" {
		return fmt.Errorf("forbidden target_addr host %q: only literal 127.0.0.1 is allowed", host)
	}
	if portStr == "" {
		return fmt.Errorf("target_addr %q missing port", targetAddr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return fmt.Errorf("target_addr %q has invalid port %q", targetAddr, portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("target_addr %q port %q out of range [1, 65535]", targetAddr, portStr)
	}
	return nil
}

func parseTunnelEndpoint(raw string) (parsedEndpoint, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return parsedEndpoint{}, fmt.Errorf("parse endpoint: %v", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "ws" && scheme != "wss" {
		return parsedEndpoint{}, fmt.Errorf("unsupported endpoint scheme %q (expected ws or wss)", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return parsedEndpoint{}, errors.New("endpoint missing host")
	}
	port := strings.TrimSpace(u.Port())
	if port == "" {
		if scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	} else {
		pNum, pErr := strconv.Atoi(port)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return parsedEndpoint{}, fmt.Errorf("invalid endpoint port %q", port)
		}
	}
	wsPath := u.Path
	if wsPath == "" {
		wsPath = "/"
	}
	uCopy := *u
	uCopy.Scheme = scheme
	uCopy.Path = wsPath
	uCopy.RawPath = ""

	return parsedEndpoint{
		scheme:     scheme,
		host:       host,
		port:       port,
		listenAddr: net.JoinHostPort(host, port),
		wsPath:     wsPath,
		dialURL:    uCopy.String(),
	}, nil
}

func desiredTunnelEqual(a, b protocol.DesiredTunnel) bool {
	return a.ID == b.ID &&
		a.Role == b.Role &&
		a.Transport == b.Transport &&
		a.Endpoint == b.Endpoint &&
		a.BindAddr == b.BindAddr &&
		a.LocalPort == b.LocalPort &&
		a.TargetAddr == b.TargetAddr &&
		a.Secret == b.Secret &&
		stringSliceEqual(a.Protocols, b.Protocols) &&
		a.TLSServerName == b.TLSServerName &&
		a.TLSFingerprint == b.TLSFingerprint &&
		a.CertPath == b.CertPath &&
		a.KeyPath == b.KeyPath &&
		boolPtrEqual(a.TLSInsecure, b.TLSInsecure) &&
		a.CongestionControl == b.CongestionControl &&
		a.UpMbps == b.UpMbps &&
		a.DownMbps == b.DownMbps &&
		a.ObfsType == b.ObfsType &&
		a.ObfsPassword == b.ObfsPassword
}

func stringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func boolPtrEqual(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (m *WSSYamuxManager) startTunnel(vt validatedTunnel) (*managedTunnel, error) {
	runCtx, cancel := context.WithCancel(context.Background())
	mt := &managedTunnel{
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

func (m *WSSYamuxManager) startServerTunnel(runCtx context.Context, mt *managedTunnel) error {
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

	unregister, err := m.registerServerWSRoute(runCtx, mt)
	if err != nil {
		if mt.localLn != nil {
			_ = mt.localLn.Close()
			mt.localLn = nil
		}
		if mt.localUDPConn != nil {
			_ = mt.localUDPConn.Close()
			mt.localUDPConn = nil
		}
		return err
	}
	mt.wsUnregister = unregister

	if mt.localLn != nil {
		mt.wg.Add(1)
		go func() {
			defer mt.wg.Done()
			m.acceptLocalForwardLoop(runCtx, mt, mt.localLn)
		}()
	}

	if mt.localUDPConn != nil {
		mt.udpRelay = newUDPListenerRelay(runCtx, mt.localUDPConn, m.udpIdleTimeout, maxUDPSessions, func(ctx context.Context) (io.ReadWriteCloser, any, error) {
			sess, protoV2 := mt.getActiveSessionWithProto()
			if sess == nil || sess.IsClosed() {
				return nil, nil, errors.New("no active peer session")
			}
			if !protoV2 {
				return nil, nil, errors.New("peer does not support v2 udp streams")
			}
			stream, oErr := sess.OpenStream()
			if oErr != nil {
				return nil, nil, oErr
			}
			if wErr := writeFull(stream, []byte{StreamProtoUDP}); wErr != nil {
				_ = stream.Close()
				return nil, nil, wErr
			}
			return stream, sess, nil
		})
	}

	return nil
}

func (m *WSSYamuxManager) registerServerWSRoute(runCtx context.Context, mt *managedTunnel) (func(), error) {
	listenAddr := mt.endpoint.listenAddr
	useTLS := mt.endpoint.scheme == "wss"
	allowHostnameWildcardFallback := true
	if mt.bindAddr != "" {
		listenAddr = mt.bindAddr
		allowHostnameWildcardFallback = false
		if isLoopbackHostPort(mt.bindAddr) {
			// Terminated upstream by Nginx 443 reverse proxy; bind plain HTTP/WS on loopback.
			useTLS = false
		}
	}

	schemeKey := "ws"
	if useTLS {
		schemeKey = "wss|" + mt.spec.CertPath + "|" + mt.spec.KeyPath
	}
	serverKey := schemeKey + "|" + listenAddr
	_, listenPort, _ := net.SplitHostPort(listenAddr)
	useShared := listenPort != "0"

	m.wsServersMu.Lock()
	defer m.wsServersMu.Unlock()

	if useShared {
		if existing, ok := m.wsServers[serverKey]; ok {
			existing.routesMu.Lock()
			if prev, conflict := existing.routes[mt.endpoint.wsPath]; conflict && prev.spec.ID != mt.spec.ID {
				existing.routesMu.Unlock()
				return nil, fmt.Errorf("%w: tunnel %s ws path %q on %s already registered by %s",
					domain.ErrConflict, mt.spec.ID, mt.endpoint.wsPath, listenAddr, prev.spec.ID)
			}
			existing.routes[mt.endpoint.wsPath] = mt
			existing.routesMu.Unlock()

			return func() {
				m.unregisterServerWSRoute(existing, mt.endpoint.wsPath, mt)
			}, nil
		}
	}

	wsTCPLn, err := m.listenTCP(runCtx, "tcp", listenAddr)
	if err != nil && allowHostnameWildcardFallback && net.ParseIP(mt.endpoint.host) == nil {
		// If Entry endpoint specifies a public hostname that isn't bound locally (e.g. behind NAT/CDN),
		// fall back to listening on all interfaces for that port.
		wsTCPLn, err = m.listenTCP(runCtx, "tcp", net.JoinHostPort("0.0.0.0", mt.endpoint.port))
	}
	if err != nil {
		return nil, fmt.Errorf("tunnel %s listen ws %s: %w", mt.spec.ID, listenAddr, err)
	}

	wsLn := wsTCPLn
	if useTLS {
		var tlsCfg *tls.Config
		if m.serverTLSProto != nil {
			tlsCfg = m.serverTLSProto.Clone()
		} else if mt.spec.CertPath != "" && mt.spec.KeyPath != "" {
			certPath := resolveTunnelCertPath(mt.spec.CertPath, m.certDir)
			keyPath := resolveTunnelCertPath(mt.spec.KeyPath, m.certDir)
			cert, cErr := tls.LoadX509KeyPair(certPath, keyPath)
			if cErr != nil {
				_ = wsTCPLn.Close()
				return nil, fmt.Errorf("tunnel %s load TLS cert (%s, %s): %w", mt.spec.ID, certPath, keyPath, cErr)
			}
			tlsCfg = &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{cert},
			}
		} else {
			certHost := mt.spec.TLSServerName
			if certHost == "" {
				certHost = mt.endpoint.host
			}
			cert, cErr := generateSelfSignedCert(certHost)
			if cErr != nil {
				_ = wsTCPLn.Close()
				return nil, fmt.Errorf("tunnel %s generate self-signed TLS cert: %w", mt.spec.ID, cErr)
			}
			tlsCfg = &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{cert},
			}
		}
		wsLn = tls.NewListener(wsTCPLn, tlsCfg)
	}

	srv := &sharedWSServer{
		key:    serverKey,
		ln:     wsLn,
		routes: map[string]*managedTunnel{mt.endpoint.wsPath: mt},
	}

	upgrader := newServerWSUpgrader()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		srv.routesMu.RLock()
		targetMT := srv.routes[r.URL.Path]
		srv.routesMu.RUnlock()
		if targetMT == nil {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !m.verifyTunnelAuth(targetMT, r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		protoV2 := strings.EqualFold(strings.TrimSpace(r.Header.Get(HeaderTunnelProto)), TunnelProtoV2)
		var respHeader http.Header
		if protoV2 {
			respHeader = http.Header{HeaderTunnelProto: []string{TunnelProtoV2}}
		}

		ws, uErr := upgrader.Upgrade(w, r, respHeader)
		if uErr != nil {
			m.logger.Warn("tunnel ws upgrade failed", "tunnel_id", targetMT.spec.ID, "err", uErr)
			return
		}

		yCfg := newYamuxConfig()
		sess, yErr := yamux.Server(newWSNetConn(ws), yCfg)
		if yErr != nil {
			_ = ws.Close()
			m.logger.Warn("tunnel yamux server init failed", "tunnel_id", targetMT.spec.ID, "err", yErr)
			return
		}

		if !targetMT.tryAttachSession(sess, protoV2) {
			_ = sess.Close()
			return
		}
		targetMT.setStatus("connected", 0, "")
	})

	srv.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	if useShared {
		m.wsServers[serverKey] = srv
	}

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		if sErr := srv.httpSrv.Serve(wsLn); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) && !errors.Is(sErr, net.ErrClosed) {
			srv.routesMu.RLock()
			for _, tun := range srv.routes {
				tun.setStatus("error", 0, sErr.Error())
			}
			srv.routesMu.RUnlock()
		}
	}()

	return func() {
		m.unregisterServerWSRoute(srv, mt.endpoint.wsPath, mt)
	}, nil
}

func (m *WSSYamuxManager) unregisterServerWSRoute(srv *sharedWSServer, wsPath string, mt *managedTunnel) {
	m.wsServersMu.Lock()
	srv.routesMu.Lock()
	if cur, ok := srv.routes[wsPath]; ok && cur == mt {
		delete(srv.routes, wsPath)
	}
	empty := len(srv.routes) == 0
	srv.routesMu.Unlock()

	if empty {
		if curSrv, ok := m.wsServers[srv.key]; ok && curSrv == srv {
			delete(m.wsServers, srv.key)
		}
	}
	m.wsServersMu.Unlock()

	if empty {
		_ = srv.httpSrv.Close()
		_ = srv.ln.Close()
		srv.wg.Wait()
	}
}

func (m *WSSYamuxManager) acceptLocalForwardLoop(ctx context.Context, mt *managedTunnel, localLn net.Listener) {
	for {
		localConn, err := localLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			mt.setStatus("error", 0, err.Error())
			return
		}

		sess, protoV2 := mt.getActiveSessionWithProto()
		if sess == nil || sess.IsClosed() {
			_ = localConn.Close()
			continue
		}
		setTCPNoDelay(localConn)

		mt.wg.Add(1)
		go func(lc net.Conn, s *yamux.Session, v2 bool) {
			defer mt.wg.Done()
			stream, oErr := s.OpenStream()
			if oErr != nil {
				_ = lc.Close()
				return
			}
			if v2 {
				if wErr := writeFull(stream, []byte{StreamProtoTCP}); wErr != nil {
					_ = lc.Close()
					_ = stream.Close()
					return
				}
			}
			relayBidirectional(ctx, lc, stream)
		}(localConn, sess, protoV2)
	}
}

func (m *WSSYamuxManager) runClientLoop(ctx context.Context, mt *managedTunnel) {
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

func (m *WSSYamuxManager) runClientSession(ctx context.Context, mt *managedTunnel) (bool, error) {
	headers, err := buildTunnelAuthHeaders(mt.spec.ID, mt.spec.Secret)
	if err != nil {
		return false, err
	}
	headers.Set(HeaderTunnelProto, TunnelProtoV2)

	dialer := m.clientDialer(mt)
	ws, resp, err := dialer.DialContext(ctx, mt.endpoint.dialURL, headers)
	protoV2 := resp != nil && strings.EqualFold(strings.TrimSpace(resp.Header.Get(HeaderTunnelProto)), TunnelProtoV2)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		if resp != nil {
			return false, fmt.Errorf("dial %s (status %d): %w", mt.endpoint.dialURL, resp.StatusCode, err)
		}
		return false, fmt.Errorf("dial %s: %w", mt.endpoint.dialURL, err)
	}

	sess, err := yamux.Client(newWSNetConn(ws), newYamuxConfig())
	if err != nil {
		_ = ws.Close()
		return false, fmt.Errorf("yamux client init: %w", err)
	}

	sessCtx, sessCancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(sessCtx, func() {
		_ = sess.Close()
	})
	defer func() {
		sessCancel()
		stopAfter()
		_ = sess.Close()
	}()

	rtt, pingErr := sess.Ping()
	if pingErr != nil {
		return false, fmt.Errorf("initial yamux ping: %w", pingErr)
	}
	mt.setStatus("connected", maxInt(0, int(rtt.Milliseconds())), "")

	var sessWG sync.WaitGroup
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
				d, pErr := sess.Ping()
				if pErr != nil {
					if sessCtx.Err() == nil {
						mt.setStatus("disconnected", 0, pErr.Error())
					}
					_ = sess.Close()
					return
				}
				mt.setStatus("connected", maxInt(0, int(d.Milliseconds())), "")
			}
		}
	}()

	for {
		stream, aErr := sess.AcceptStream()
		if aErr != nil {
			sessCancel()
			sessWG.Wait()
			return true, aErr
		}

		mt.wg.Add(1)
		go func(st *yamux.Stream) {
			defer mt.wg.Done()

			streamKind := StreamProtoTCP
			if protoV2 {
				var hdr [1]byte
				if _, rErr := io.ReadFull(st, hdr[:]); rErr != nil {
					_ = st.Close()
					return
				}
				streamKind = hdr[0]
			}

			switch streamKind {
			case StreamProtoTCP:
				// Defense-in-depth: re-verify literal 127.0.0.1:<port> before dialing target.
				if vErr := ValidateLoopbackTargetAddr(mt.spec.TargetAddr); vErr != nil {
					mt.setStatus("error", 0, vErr.Error())
					_ = st.Close()
					return
				}
				dialCtx, dialCancel := context.WithTimeout(sessCtx, defaultTargetDialWait)
				targetConn, dErr := m.dialTarget(dialCtx, "tcp", mt.spec.TargetAddr)
				dialCancel()
				if dErr != nil {
					_ = st.Close()
					return
				}
				setTCPNoDelay(targetConn)
				relayBidirectional(sessCtx, targetConn, st)

			case StreamProtoUDP:
				// Defense-in-depth: re-verify literal 127.0.0.1:<port> before dialing target UDP.
				if vErr := ValidateLoopbackTargetAddr(mt.spec.TargetAddr); vErr != nil {
					mt.setStatus("error", 0, vErr.Error())
					_ = st.Close()
					return
				}
				if mt.activeTargetUDPSessions.Add(1) > maxUDPSessions {
					mt.activeTargetUDPSessions.Add(-1)
					_ = st.Close()
					return
				}
				defer mt.activeTargetUDPSessions.Add(-1)

				dialCtx, dialCancel := context.WithTimeout(sessCtx, defaultTargetDialWait)
				targetConn, dErr := m.dialTarget(dialCtx, "udp", mt.spec.TargetAddr)
				dialCancel()
				if dErr != nil {
					_ = st.Close()
					return
				}
				relayTargetUDPStream(sessCtx, targetConn, st, m.udpIdleTimeout)

			default:
				_ = st.Close()
			}
		}(stream)
	}
}

func (m *WSSYamuxManager) clientDialer(mt *managedTunnel) *websocket.Dialer {
	cp := *m.baseDialer
	if cp.HandshakeTimeout <= 0 {
		cp.HandshakeTimeout = defaultDialTimeout
	}
	if cp.ReadBufferSize < tunnelWSBufferSize {
		cp.ReadBufferSize = tunnelWSBufferSize
	}
	if cp.WriteBufferSize < tunnelWSBufferSize {
		cp.WriteBufferSize = tunnelWSBufferSize
		cp.WriteBufferPool = wsWriteBufferPool
	} else if cp.WriteBufferSize == tunnelWSBufferSize && cp.WriteBufferPool == nil {
		cp.WriteBufferPool = wsWriteBufferPool
	}
	if m.cfg.TLSConfig != nil {
		cp.TLSClientConfig = m.cfg.TLSConfig.Clone()
	} else if cp.TLSClientConfig != nil {
		cp.TLSClientConfig = cp.TLSClientConfig.Clone()
	}

	insecure := m.skipTLSVerify
	if m.cfg.InsecureSkipVerify != nil {
		insecure = *m.cfg.InsecureSkipVerify
	}
	if mt.spec.TLSInsecure != nil {
		insecure = *mt.spec.TLSInsecure
	}

	sni := strings.TrimSpace(mt.spec.TLSServerName)
	if sni == "" {
		sni = mt.endpoint.host
	}

	if mt.endpoint.scheme == "wss" {
		if cp.TLSClientConfig == nil {
			cp.TLSClientConfig = &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: insecure,
			}
		} else {
			cp.TLSClientConfig.InsecureSkipVerify = insecure
		}
		if sni != "" && (strings.TrimSpace(mt.spec.TLSServerName) != "" || cp.TLSClientConfig.ServerName == "") {
			cp.TLSClientConfig.ServerName = sni
		}
		if strings.EqualFold(strings.TrimSpace(mt.spec.TLSFingerprint), "chrome") {
			cp.NetDialTLSContext = newChromeUTLSNetDialTLSContext(sni, insecure, cp.TLSClientConfig, cp.NetDialContext)
		}
	}
	return &cp
}

func buildTunnelAuthHeaders(tunnelID, secret string) (http.Header, error) {
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	nonce, err := crypto.RandomToken(16)
	if err != nil {
		return nil, fmt.Errorf("generate tunnel nonce: %w", err)
	}
	msg := tunnelID + "\n" + ts + "\n" + nonce
	sig := crypto.ComputeHMACSHA256Hex(secret, msg)

	h := http.Header{}
	h.Set(HeaderTunnelID, tunnelID)
	h.Set(HeaderTunnelTimestamp, ts)
	h.Set(HeaderTunnelNonce, nonce)
	h.Set(HeaderTunnelSignature, sig)
	return h, nil
}

func (m *WSSYamuxManager) verifyTunnelAuth(mt *managedTunnel, r *http.Request) bool {
	tid := strings.TrimSpace(r.Header.Get(HeaderTunnelID))
	tsStr := strings.TrimSpace(r.Header.Get(HeaderTunnelTimestamp))
	nonce := strings.TrimSpace(r.Header.Get(HeaderTunnelNonce))
	sigHex := strings.TrimSpace(r.Header.Get(HeaderTunnelSignature))

	if tid == "" || tsStr == "" || nonce == "" || sigHex == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(tid), []byte(mt.spec.ID)) != 1 {
		return false
	}

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false
	}
	nowUnix := time.Now().UTC().Unix()
	windowSec := int64(m.authWindow.Seconds())
	if windowSec <= 0 {
		windowSec = 60
	}
	diff := nowUnix - ts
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
	expectedHex := crypto.ComputeHMACSHA256Hex(mt.spec.Secret, tid+"\n"+tsStr+"\n"+nonce)
	expectedBytes, err := hex.DecodeString(expectedHex)
	if err != nil || !hmac.Equal(sigBytes, expectedBytes) {
		return false
	}

	return mt.recordNonce(nonce, nowUnix, windowSec)
}

func (mt *managedTunnel) recordNonce(nonce string, nowUnix, windowSec int64) bool {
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

func (mt *managedTunnel) tryAttachSession(sess *yamux.Session, protoV2 bool) bool {
	mt.sessMu.Lock()
	if mt.stopped {
		mt.sessMu.Unlock()
		return false
	}
	prev := mt.activeSess
	mt.activeSess = sess
	mt.activeProtoV2 = protoV2
	mt.wg.Add(1)
	mt.sessMu.Unlock()

	if prev != nil && prev != sess {
		_ = prev.Close()
	}

	go func(s *yamux.Session) {
		defer mt.wg.Done()
		<-s.CloseChan()
		if mt.clearActiveSession(s) {
			mt.setStatus("disconnected", 0, "peer disconnected")
		}
	}(sess)
	return true
}

func (mt *managedTunnel) getActiveSessionWithProto() (*yamux.Session, bool) {
	mt.sessMu.Lock()
	s := mt.activeSess
	v2 := mt.activeProtoV2
	mt.sessMu.Unlock()
	return s, v2
}

func (mt *managedTunnel) clearActiveSession(sess *yamux.Session) bool {
	mt.sessMu.Lock()
	defer mt.sessMu.Unlock()
	if mt.activeSess == sess {
		mt.activeSess = nil
		mt.activeProtoV2 = false
		return true
	}
	return false
}

func (mt *managedTunnel) setStatus(status string, latencyMS int, lastErr string) {
	mt.statusMu.Lock()
	mt.status = status
	mt.latencyMS = latencyMS
	mt.lastError = lastErr
	mt.statusMu.Unlock()
}

func (mt *managedTunnel) telemetry() protocol.TunnelTelemetry {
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

func (mt *managedTunnel) stop() {
	if mt.cancel != nil {
		mt.cancel()
	}
	if mt.wsUnregister != nil {
		mt.wsUnregister()
		mt.wsUnregister = nil
	}
	if mt.udpRelay != nil {
		mt.udpRelay.close()
		mt.udpRelay = nil
	}
	if mt.localUDPConn != nil {
		_ = mt.localUDPConn.Close()
		mt.localUDPConn = nil
	}
	if mt.localLn != nil {
		_ = mt.localLn.Close()
		mt.localLn = nil
	}
	mt.sessMu.Lock()
	mt.stopped = true
	sess := mt.activeSess
	mt.activeSess = nil
	mt.activeProtoV2 = false
	mt.sessMu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
	mt.wg.Wait()
}

func relayBidirectional(ctx context.Context, tcpConn net.Conn, stream net.Conn) {
	if tcpConn == nil || stream == nil {
		if tcpConn != nil {
			_ = tcpConn.Close()
		}
		if stream != nil {
			_ = stream.Close()
		}
		return
	}

	relayCtx, cancel := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(relayCtx, func() {
		_ = tcpConn.Close()
		_ = stream.Close()
	})
	defer func() {
		cancel()
		stopAfter()
		_ = tcpConn.Close()
		_ = stream.Close()
	}()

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

func newServerWSUpgrader() websocket.Upgrader {
	return websocket.Upgrader{
		HandshakeTimeout: defaultDialTimeout,
		ReadBufferSize:   tunnelWSBufferSize,
		WriteBufferSize:  tunnelWSBufferSize,
		WriteBufferPool:  wsWriteBufferPool,
		CheckOrigin:      func(*http.Request) bool { return true },
	}
}

func setTCPNoDelay(conn net.Conn) {
	for i := 0; i < 8 && conn != nil; i++ {
		if v := reflect.ValueOf(conn); v.Kind() == reflect.Ptr && v.IsNil() {
			return
		}
		if tc, ok := conn.(interface{ SetNoDelay(bool) error }); ok {
			_ = tc.SetNoDelay(true)
			return
		}
		switch w := conn.(type) {
		case interface{ NetConn() net.Conn }:
			conn = w.NetConn()
		case interface{ Unwrap() net.Conn }:
			conn = w.Unwrap()
		default:
			return
		}
	}
}

func newYamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.MaxStreamWindowSize = tunnelYamuxStreamWindow
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.ConnectionWriteTimeout = 10 * time.Second
	cfg.LogOutput = io.Discard
	return cfg
}

func generateSelfSignedCert(host string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "edgelink-wss-yamux",
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	if trimmed := strings.TrimSpace(host); trimmed != "" {
		if ip := net.ParseIP(trimmed); ip != nil {
			if !ip.Equal(net.ParseIP("127.0.0.1")) {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			}
		} else if trimmed != "localhost" {
			tmpl.DNSNames = append(tmpl.DNSNames, trimmed)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// wsNetConn adapts *websocket.Conn to net.Conn for yamux multiplexing.
type wsNetConn struct {
	ws      *websocket.Conn
	readMu  sync.Mutex
	reader  io.Reader
	writeMu sync.Mutex
	closed  atomic.Bool
}

func newWSNetConn(ws *websocket.Conn) net.Conn {
	return &wsNetConn{ws: ws}
}

func (c *wsNetConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		if c.reader == nil {
			msgType, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			if msgType != websocket.BinaryMessage && msgType != websocket.TextMessage {
				continue
			}
			c.reader = r
		}
		n, err := c.reader.Read(p)
		if errors.Is(err, io.EOF) {
			c.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *wsNetConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsNetConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = c.ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(100*time.Millisecond))
	return c.ws.Close()
}

func (c *wsNetConn) LocalAddr() net.Addr {
	if addr := c.ws.LocalAddr(); addr != nil {
		return addr
	}
	return dummyAddr("ws-local")
}

func (c *wsNetConn) RemoteAddr() net.Addr {
	if addr := c.ws.RemoteAddr(); addr != nil {
		return addr
	}
	return dummyAddr("ws-remote")
}

func (c *wsNetConn) SetDeadline(t time.Time) error {
	rErr := c.ws.SetReadDeadline(t)
	wErr := c.ws.SetWriteDeadline(t)
	if rErr != nil {
		return rErr
	}
	return wErr
}

func (c *wsNetConn) SetReadDeadline(t time.Time) error {
	return c.ws.SetReadDeadline(t)
}

func (c *wsNetConn) SetWriteDeadline(t time.Time) error {
	return c.ws.SetWriteDeadline(t)
}

type dummyAddr string

func (a dummyAddr) Network() string { return "ws" }
func (a dummyAddr) String() string  { return string(a) }

func nextBackoff(cur, max time.Duration) time.Duration {
	next := cur * 2
	if next > max {
		return max
	}
	return next
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
