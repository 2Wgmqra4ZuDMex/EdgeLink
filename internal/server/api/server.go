package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"math"
	"mime"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/alert"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/entitlement"
	"edgelink/internal/server/lifecycle"
	"edgelink/internal/server/sub"
)

const (
	defaultAdminPath          = "/admin"
	defaultSessionTTL         = 24 * time.Hour
	defaultSubProfileTitle    = "EdgeLink"
	sessionCookieName         = "edgelink_session"
	minAdminPasswordLen       = 6
	maxAdminPasswordLen       = 72
	defaultMaxLoginFailures   = 5
	defaultLoginLockout       = 60 * time.Second
	defaultLoginAttemptWin    = 5 * time.Minute
	rateLimiterSweepThreshold = 4096
	rateLimiterSweepInterval  = 5 * time.Second
	maxTrackedIPs             = 16384
)

// Config configures the single-port EdgeLink HTTP/WS Server.
type Config struct {
	AdminPath            string
	MasterKey            []byte
	WebFS                fs.FS
	CertService          *cert.Service
	AlertService         *alert.Service
	HookBus              *entitlement.HookBus
	ReleaseConfig        ReleaseConfig
	SessionTTL           time.Duration
	SubProfileTitle      string
	CookieSecure         bool
	MaxLoginFailures     int
	LoginLockoutDuration time.Duration
	// Version is the Center Node build version (main.version). Only a stable
	// release tag lets the install command download from GitHub Releases.
	Version string
}

type loginAttemptState struct {
	failures    int
	firstFailAt time.Time
	lockedUntil time.Time
}

// Server serves /healthz, /agent/ws, /sub/{token}, stealth {ADMIN_PATH}/api/*,
// and {ADMIN_PATH} SPA on a single HTTP port.
type Server struct {
	store     domain.Store
	hub       *cluster.Hub
	certSvc   *cert.Service
	alertSvc  *alert.Service
	hookBus   *entitlement.HookBus
	comp      *compiler.Compiler
	cfg       Config
	adminPath string

	setupMu sync.Mutex
	leaseMu sync.Mutex

	revokedMu   sync.Mutex
	revokedJTIs map[string]int64

	loginMu        sync.Mutex
	loginAttempts  map[string]*loginAttemptState
	loginLastSweep time.Time

	chainMu    sync.Mutex
	chainLocks map[string]*sync.Mutex

	releaseMu                  sync.Mutex
	releaseFetchMu             sync.Mutex
	releaseCache               *ReleaseInfo
	releaseCacheExp            time.Time
	releaseHTTPClient          *http.Client
	hasCustomReleaseHTTPClient bool
	releaseRepo                string
	releaseAPIBaseURL          string
	releaseCacheTTL            time.Duration
	artifactTokenTTL           time.Duration
	maxArtifactBytes           int64

	artifactMu     sync.Mutex
	artifactTokens map[string]*artifactProxyEntry

	portalMu           sync.RWMutex
	portalCache        *domain.PortalSettings
	portalCacheGen     uint64
	portalRegMu        sync.Mutex
	portalRegRateMu    sync.Mutex
	portalRegAttempts  map[string][]time.Time
	portalRegLastSweep time.Time
}

// NormalizeAdminPath ensures a leading "/" and strips any trailing "/" (unless root).
func NormalizeAdminPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return defaultAdminPath
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	if p == "/" {
		return defaultAdminPath
	}
	return p
}

// NewServer constructs an api.Server bound to store and optional cluster.Hub.
func NewServer(store domain.Store, hub *cluster.Hub, cfg Config) (*Server, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store must not be nil", domain.ErrInvalidInput)
	}
	if len(cfg.MasterKey) != 32 {
		return nil, fmt.Errorf("%w: master key must be 32 bytes", domain.ErrInvalidInput)
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = defaultSessionTTL
	}
	if strings.TrimSpace(cfg.SubProfileTitle) == "" {
		cfg.SubProfileTitle = defaultSubProfileTitle
	}
	if cfg.MaxLoginFailures <= 0 {
		cfg.MaxLoginFailures = defaultMaxLoginFailures
	}
	if cfg.LoginLockoutDuration <= 0 {
		cfg.LoginLockoutDuration = defaultLoginLockout
	}
	keyCopy := make([]byte, len(cfg.MasterKey))
	copy(keyCopy, cfg.MasterKey)
	cfg.MasterKey = keyCopy

	adminPath := NormalizeAdminPath(cfg.AdminPath)
	cfg.AdminPath = adminPath

	certSvc := cfg.CertService
	if certSvc == nil {
		certSvc = cert.NewService(store, cfg.MasterKey)
		if hub != nil {
			certSvc.SetNotifier(hub.NotifyMachineStrict)
		}
	}

	alertSvc := cfg.AlertService
	if alertSvc == nil {
		alertSvc = alert.NewService(store, cfg.MasterKey, nil)
	}
	hookBus := cfg.HookBus
	if hookBus == nil && alertSvc != nil {
		hookBus = alertSvc.HookBus()
	}

	srv := &Server{
		store:             store,
		hub:               hub,
		certSvc:           certSvc,
		alertSvc:          alertSvc,
		hookBus:           hookBus,
		comp:              compiler.NewCompiler(compiler.WithDecryptKey(cfg.MasterKey)),
		cfg:               cfg,
		adminPath:         adminPath,
		revokedJTIs:       make(map[string]int64),
		loginAttempts:     make(map[string]*loginAttemptState),
		chainLocks:        make(map[string]*sync.Mutex),
		portalRegAttempts: make(map[string][]time.Time),
	}
	srv.initUpgradeState(cfg.ReleaseConfig)
	return srv, nil
}

// AdminPath returns the normalized stealth admin path prefix.
func (s *Server) AdminPath() string {
	return s.adminPath
}

// ServeHTTP enforces strict stealth routing without http.ServeMux canonicalization
// redirects or 405 leaks outside recognized routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if hasDotSegment(p) || hasDotSegment(r.URL.EscapedPath()) {
		writeStealth404(w)
		return
	}

	if p == "/healthz" {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.handleHealthz(w, r)
			return
		}
		writeStealth404(w)
		return
	}

	if p == "/agent/ws" {
		if s.hub == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "cluster hub unavailable")
			return
		}
		s.hub.HandleWS(w, r)
		return
	}

	if strings.HasPrefix(p, "/agent/ops/") {
		sessionID := strings.TrimPrefix(p, "/agent/ops/")
		if sessionID != "" && !strings.Contains(sessionID, "/") && r.Method == http.MethodGet {
			if s.hub == nil {
				writeJSONError(w, http.StatusServiceUnavailable, "cluster hub unavailable")
				return
			}
			s.hub.HandleAgentOpsWS(w, r, sessionID)
			return
		}
		writeStealth404(w)
		return
	}

	if strings.HasPrefix(p, "/agent/artifacts/") {
		token := strings.TrimPrefix(p, "/agent/artifacts/")
		if token != "" && !strings.Contains(token, "/") && r.Method == http.MethodGet {
			s.handleFetchUpgradeArtifact(w, r, token)
			return
		}
		writeStealth404(w)
		return
	}

	if strings.HasPrefix(p, "/sub/") {
		token := strings.TrimPrefix(p, "/sub/")
		if token != "" && !strings.Contains(token, "/") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			s.handleSubscription(w, r, token)
			return
		}
		writeStealth404(w)
		return
	}

	if p == s.adminPath || strings.HasPrefix(p, s.adminPath+"/") {
		subPath := strings.TrimPrefix(p, s.adminPath)
		if subPath == "/api" || strings.HasPrefix(subPath, "/api/") {
			s.handleAdminAPI(w, r, subPath)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.handleSPA(w, r, subPath)
			return
		}
		writeStealth404(w)
		return
	}

	if portalCfg, err := s.getPortalSettings(r.Context()); err == nil && portalCfg != nil && portalCfg.Enabled {
		portalPath := NormalizePortalPath(portalCfg.PortalPath)
		if p == portalPath || strings.HasPrefix(p, portalPath+"/") {
			subPath := strings.TrimPrefix(p, portalPath)
			if subPath == "/api" || strings.HasPrefix(subPath, "/api/") {
				s.handlePortalAPI(w, r, subPath, portalCfg)
				return
			}
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				s.handlePortalSPA(w, r, subPath, portalCfg)
				return
			}
			writeStealth404(w)
			return
		}
	}

	writeStealth404(w)
}

func hasDotSegment(p string) bool {
	if strings.Contains(p, "\\") {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		switch strings.ToLower(seg) {
		case ".", "..", "%2e", "%2e%2e", ".%2e", "%2e.":
			return true
		}
	}
	return false
}

func writeStealth404(w http.ResponseWriter) {
	w.Header().Del("Location")
	w.Header().Del("WWW-Authenticate")
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}
}

func (s *Server) serveSPAStaticAsset(w http.ResponseWriter, r *http.Request, subPath string) bool {
	if s.cfg.WebFS == nil {
		return false
	}
	rel := strings.TrimPrefix(subPath, "/")
	if rel == "" || rel == "index.html" {
		return false
	}
	cleanRel := strings.TrimPrefix(path.Clean("/"+rel), "/")
	if cleanRel == "" || cleanRel == "." {
		return false
	}
	info, err := fs.Stat(s.cfg.WebFS, cleanRel)
	if err != nil || info.IsDir() {
		return false
	}
	data, readErr := fs.ReadFile(s.cfg.WebFS, cleanRel)
	if readErr != nil {
		return false
	}
	if ct := spaContentType(cleanRel, data); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if cleanRel == "assets" || strings.HasPrefix(cleanRel, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
	return true
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request, subPath string) {
	if s.cfg.WebFS == nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			fallbackHTML := injectAdminBootstrapHTML("<!doctype html><html><head><title>EdgeLink</title></head><body><div id=\"root\">EdgeLink</div></body></html>", s.adminPath)
			_, _ = w.Write([]byte(fallbackHTML))
		}
		return
	}

	if s.serveSPAStaticAsset(w, r, subPath) {
		return
	}

	indexBytes, err := fs.ReadFile(s.cfg.WebFS, "index.html")
	if err != nil {
		writeStealth404(w)
		return
	}
	rendered := injectAdminBootstrapHTML(string(indexBytes), s.adminPath)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(rendered))
	}
}

func spaContentType(cleanRel string, data []byte) string {
	switch strings.ToLower(path.Ext(cleanRel)) {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json; charset=utf-8"
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	}
	if ct := mime.TypeByExtension(path.Ext(cleanRel)); ct != "" {
		return ct
	}
	return http.DetectContentType(data)
}

func injectAdminBootstrapHTML(rawHTML, adminPath string) string {
	escapedPath := html.EscapeString(adminPath)
	adminJSON, _ := json.Marshal(adminPath)
	snippet := fmt.Sprintf(
		`<base href="%s/" /><meta name="edgelink-admin-path" content="%s" /><script>window.__EDGELINK_ADMIN_PATH__=%s;</script>`,
		escapedPath,
		escapedPath,
		string(adminJSON),
	)

	lower := strings.ToLower(rawHTML)
	if idx := strings.Index(lower, "<head>"); idx >= 0 {
		pos := idx + len("<head>")
		return rawHTML[:pos] + snippet + rawHTML[pos:]
	}
	if idx := strings.Index(lower, "<head "); idx >= 0 {
		if end := strings.IndexByte(lower[idx:], '>'); end >= 0 {
			pos := idx + end + 1
			return rawHTML[:pos] + snippet + rawHTML[pos:]
		}
	}
	return snippet + rawHTML
}

func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request, token string) {
	ctx := r.Context()
	user, err := s.store.GetUserBySubToken(ctx, token)
	var secondaryTok *domain.SubscriptionToken

	if errors.Is(err, domain.ErrNotFound) {
		tok, tokErr := s.store.GetSubscriptionTokenByHash(ctx, crypto.HashToken(token))
		if tokErr == nil && tok != nil && tok.RevokedAt != nil {
			writeJSONError(w, http.StatusForbidden, "subscription token revoked")
			return
		}
		writeJSONError(w, http.StatusNotFound, "subscription not found")
		return
	}
	if err != nil {
		writeDomainError(w, err)
		return
	}

	if user.SubToken != token {
		tok, tokErr := s.store.GetSubscriptionTokenByHash(ctx, crypto.HashToken(token))
		if tokErr == nil && tok != nil {
			secondaryTok = tok
			_ = s.store.TouchSubscriptionToken(ctx, tok.ID, time.Now().UTC())
		}
	}

	nodes, err := s.store.ListNodesForUser(ctx, user.ID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	inbounds, err := s.store.ListInbounds(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	inbMap := make(map[string]domain.Inbound, len(inbounds))
	for _, inb := range inbounds {
		inbMap[inb.ID] = inb
	}
	machMap := make(map[string]domain.Machine, len(machines))
	for _, m := range machines {
		machMap[m.ID] = m
	}

	entries := make([]sub.NodeEntry, 0, len(nodes))
	for _, n := range nodes {
		inb, ok := inbMap[n.InboundID]
		if !ok {
			continue
		}
		regionMachineID := inb.MachineID
		if n.EntryMachineID != nil && *n.EntryMachineID != "" {
			regionMachineID = *n.EntryMachineID
		}
		region := ""
		if mach, ok := machMap[regionMachineID]; ok {
			region = mach.Region
		}
		entries = append(entries, sub.NodeEntry{
			Node:    n,
			Inbound: inb,
			Region:  region,
		})
	}

	q := r.URL.Query()
	formatRaw := firstNonEmpty(q.Get("format"), q.Get("target"), q.Get("flag"))
	res, err := sub.Render(sub.RenderRequest{
		User:                *user,
		MasterKey:           s.cfg.MasterKey,
		Token:               secondaryTok,
		Entries:             entries,
		Format:              sub.Format(formatRaw),
		UserAgent:           r.UserAgent(),
		ProfileTitle:        s.cfg.SubProfileTitle,
		UpdateIntervalHours: 12,
		Now:                 time.Now().UTC(),
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	for k, vals := range res.Headers {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Type", res.ContentType)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(res.Body)
	}
}

func (s *Server) handleAdminAPI(w http.ResponseWriter, r *http.Request, subPath string) {
	// Public auth endpoints
	switch {
	case subPath == "/api/auth/status" && r.Method == http.MethodGet:
		s.handleAuthStatus(w, r)
		return
	case subPath == "/api/auth/setup" && r.Method == http.MethodPost:
		s.handleAuthSetup(w, r)
		return
	case subPath == "/api/auth/login" && r.Method == http.MethodPost:
		s.handleAuthLogin(w, r)
		return
	}

	trimmed := strings.TrimPrefix(subPath, "/api")
	segs := splitPathSegments(trimmed)
	if len(segs) == 4 && segs[0] == "ops" && segs[1] == "sessions" && (segs[3] == "ws" || segs[3] == "tcp-ws") {
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleAdminOpsSessionWS(w, r, segs[2], segs[3])
		return
	}

	// All remaining {ADMIN_PATH}/api/* endpoints require valid admin session.
	claims, ok := s.authenticateAdminRequest(r)
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if subPath == "/api/auth/logout" && r.Method == http.MethodPost {
		s.handleAuthLogout(w, r, claims)
		return
	}

	// Route protected resources.
	if len(segs) == 0 {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}

	switch segs[0] {
	case "machines":
		s.routeMachines(w, r, segs[1:], claims)
	case "inbounds":
		s.routeInbounds(w, r, segs[1:])
	case "reality-keypair":
		if len(segs) == 1 && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
			s.handleRealityKeypair(w, r)
			return
		}
		writeJSONError(w, http.StatusNotFound, "not found")
	case "nodes":
		s.routeNodes(w, r, segs[1:])
	case "groups", "user-groups":
		s.routeGroups(w, r, segs[1:])
	case "users":
		s.routeUsers(w, r, segs[1:])
	case "plans":
		s.routePlans(w, r, segs[1:])
	case "portal":
		s.routePortalAdmin(w, r, segs[1:])
	case "cloudflare":
		s.routeCloudflare(w, r, segs[1:])
	case "credentials":
		s.routeCredentials(w, r, segs[1:])
	case "certificates":
		s.routeCertificates(w, r, segs[1:])
	case "cert-deployments":
		s.routeCertDeployments(w, r, segs[1:])
	case "nginx-configs":
		s.routeNginxConfigs(w, r, segs[1:], claims)
	case "outbounds":
		s.routeOutbounds(w, r, segs[1:])
	case "route-rules":
		s.routeRouteRules(w, r, segs[1:])
	case "reverse-tunnels":
		s.routeReverseTunnels(w, r, segs[1:])
	case "wizard":
		s.routeWizard(w, r, segs[1:])
	case "chains":
		s.routeChains(w, r, segs[1:])
	case "alerts":
		s.routeAlerts(w, r, segs[1:])
	case "releases":
		s.routeReleases(w, r, segs[1:])
	case "traffic":
		if len(segs) == 2 && segs[1] == "summary" && r.Method == http.MethodGet {
			s.handleTrafficSummary(w, r)
			return
		}
		if len(segs) == 2 && segs[1] == "logs" {
			switch r.Method {
			case http.MethodGet:
				s.handleListTrafficLogs(w, r)
				return
			case http.MethodDelete:
				s.handlePruneTrafficLogs(w, r)
				return
			default:
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
		}
		writeJSONError(w, http.StatusNotFound, "not found")
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func splitPathSegments(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// ============================================================================
// Admin Auth & Session Token (HMAC-SHA256 + Cookie / Bearer)
// ============================================================================

type sessionClaims struct {
	Sub string `json:"sub"`
	JTI string `json:"jti"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	init, err := s.store.IsInitialized(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized": init,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	init, err := s.store.IsInitialized(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if init {
		writeJSONError(w, http.StatusConflict, "admin already initialized")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	username := strings.TrimSpace(req.Username)
	if username == "" {
		writeJSONError(w, http.StatusBadRequest, "username is required")
		return
	}
	if len(req.Password) < minAdminPasswordLen || len([]byte(req.Password)) > maxAdminPasswordLen {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("password must be between %d and %d bytes", minAdminPasswordLen, maxAdminPasswordLen))
		return
	}

	pwHash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	totpSecret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate TOTP secret")
		return
	}
	totpEnc, err := crypto.EncryptAESGCM(s.cfg.MasterKey, []byte(totpSecret))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to encrypt TOTP secret")
		return
	}
	sessSecret, err := crypto.RandomToken(32)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate session secret")
		return
	}
	sessEnc, err := crypto.EncryptAESGCM(s.cfg.MasterKey, []byte(sessSecret))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to encrypt session secret")
		return
	}

	cfg := &domain.AdminConfig{
		AdminPath:        s.adminPath,
		Username:         username,
		PasswordHash:     pwHash,
		TOTPSecretEnc:    totpEnc,
		TOTPEnabled:      true,
		LastTOTPStep:     -1,
		SessionSecretEnc: sessEnc,
	}
	if err := s.store.SaveAdminConfig(r.Context(), cfg); err != nil {
		writeDomainError(w, err)
		return
	}

	otpauthURL := crypto.BuildOTPAuthURI("EdgeLink", username, totpSecret)
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized": true,
		"username":    username,
		"totp_secret": totpSecret,
		"otpauth_url": otpauthURL,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	clientIP := clientIPFromRequest(r)
	if retryAfterSec, locked := s.checkLoginLockout(clientIP, time.Now().UTC()); locked {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
		writeJSONError(w, http.StatusTooManyRequests, "too many failed login attempts, please try again later")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
		Code     string `json:"code"`
		TOTP     string `json:"totp"`
		OTP      string `json:"otp"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	cfg, err := s.store.GetAdminConfig(r.Context())
	if err != nil || cfg == nil {
		s.recordLoginFailure(clientIP, time.Now().UTC())
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if strings.TrimSpace(req.Username) != cfg.Username || !crypto.VerifyPassword(req.Password, cfg.PasswordHash) {
		s.recordLoginFailure(clientIP, time.Now().UTC())
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if cfg.TOTPEnabled {
		code := firstNonEmpty(req.TOTPCode, req.Code, req.TOTP, req.OTP)
		secretBytes, err := crypto.DecryptAESGCM(s.cfg.MasterKey, cfg.TOTPSecretEnc)
		now := time.Now().UTC()
		matchedStep, ok := int64(0), false
		if err == nil {
			matchedStep, ok = crypto.ValidateTOTPCodeAfter(string(secretBytes), code, now, cfg.LastTOTPStep)
		}
		if !ok {
			s.recordLoginFailure(clientIP, now)
			writeJSONError(w, http.StatusUnauthorized, "invalid TOTP code")
			return
		}
		advanced, err := s.store.TryAdvanceTOTPStep(r.Context(), matchedStep)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if !advanced {
			s.recordLoginFailure(clientIP, now)
			writeJSONError(w, http.StatusUnauthorized, "TOTP code already used")
			return
		}
	}

	s.clearLoginFailures(clientIP)

	sessSecret, err := crypto.DecryptAESGCM(s.cfg.MasterKey, cfg.SessionSecretEnc)
	if err != nil || len(sessSecret) == 0 {
		writeJSONError(w, http.StatusInternalServerError, "session configuration error")
		return
	}

	now := time.Now().UTC()
	claims := sessionClaims{
		Sub: cfg.Username,
		JTI: uuid.NewString(),
		Iat: now.Unix(),
		Exp: now.Add(s.cfg.SessionTTL).Unix(),
	}
	token, err := signSessionToken(sessSecret, claims)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to issue session token")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     s.adminPath,
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cfg.CookieSecure,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"token":        token,
		"access_token": token,
		"username":     cfg.Username,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request, claims *sessionClaims) {
	if claims != nil && claims.JTI != "" {
		s.revokeJTI(r.Context(), claims.JTI, claims.Exp)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     s.adminPath,
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cfg.CookieSecure,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) authenticateAdminRequest(r *http.Request) (*sessionClaims, bool) {
	var rawTok string
	if authz := r.Header.Get("Authorization"); authz != "" {
		// Strict: if Authorization header is present, never fall back to cookies.
		if len(authz) <= 7 || !strings.EqualFold(authz[:7], "Bearer ") {
			return nil, false
		}
		rawTok = strings.TrimSpace(authz[7:])
		if rawTok == "" {
			return nil, false
		}
	} else {
		c, err := r.Cookie(sessionCookieName)
		if err != nil || strings.TrimSpace(c.Value) == "" {
			return nil, false
		}
		rawTok = strings.TrimSpace(c.Value)
	}
	return s.authenticateAdminJWT(r.Context(), rawTok)
}

func (s *Server) authenticateAdminJWT(ctx context.Context, rawTok string) (*sessionClaims, bool) {
	rawTok = strings.TrimSpace(rawTok)
	if rawTok == "" {
		return nil, false
	}
	cfg, err := s.store.GetAdminConfig(ctx)
	if err != nil || cfg == nil {
		return nil, false
	}
	sessSecret, err := crypto.DecryptAESGCM(s.cfg.MasterKey, cfg.SessionSecretEnc)
	if err != nil || len(sessSecret) == 0 {
		return nil, false
	}

	claims, err := verifySessionToken(sessSecret, rawTok, time.Now().UTC())
	if err != nil {
		return nil, false
	}
	if s.isJTIRevoked(ctx, claims.JTI) {
		return nil, false
	}
	return claims, true
}

func (s *Server) revokeJTI(ctx context.Context, jti string, exp int64) {
	now := time.Now().UTC().Unix()
	s.revokedMu.Lock()
	for k, e := range s.revokedJTIs {
		if e < now {
			delete(s.revokedJTIs, k)
		}
	}
	s.revokedJTIs[jti] = exp
	s.revokedMu.Unlock()
	_ = s.store.RevokeJWT(ctx, jti, exp)
}

func (s *Server) isJTIRevoked(ctx context.Context, jti string) bool {
	if jti == "" {
		return false
	}
	now := time.Now().UTC().Unix()
	s.revokedMu.Lock()
	exp, exists := s.revokedJTIs[jti]
	if exists && exp < now {
		delete(s.revokedJTIs, jti)
		exists = false
	}
	s.revokedMu.Unlock()
	if exists {
		return true
	}
	revoked, err := s.store.IsJWTRevoked(ctx, jti, now)
	return err == nil && revoked
}

func clientIPFromRequest(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if trimmed := strings.TrimSpace(r.RemoteAddr); trimmed != "" {
		return trimmed
	}
	return "unknown"
}

func (s *Server) checkLoginLockout(clientIP string, now time.Time) (int, bool) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()

	st, ok := s.loginAttempts[clientIP]
	if !ok {
		return 0, false
	}
	if !st.lockedUntil.IsZero() {
		if now.Before(st.lockedUntil) {
			secs := int(math.Ceil(st.lockedUntil.Sub(now).Seconds()))
			if secs < 1 {
				secs = 1
			}
			return secs, true
		}
		delete(s.loginAttempts, clientIP)
		return 0, false
	}
	if now.Sub(st.firstFailAt) > defaultLoginAttemptWin {
		delete(s.loginAttempts, clientIP)
	}
	return 0, false
}

func (s *Server) recordLoginFailure(clientIP string, now time.Time) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()

	if s.loginAttempts == nil {
		s.loginAttempts = make(map[string]*loginAttemptState)
	}

	if len(s.loginAttempts) > rateLimiterSweepThreshold &&
		(s.loginLastSweep.IsZero() || now.Sub(s.loginLastSweep) >= rateLimiterSweepInterval || now.Before(s.loginLastSweep)) {
		for ip, st := range s.loginAttempts {
			if (!st.lockedUntil.IsZero() && !now.Before(st.lockedUntil)) ||
				(st.lockedUntil.IsZero() && now.Sub(st.firstFailAt) > defaultLoginAttemptWin) {
				delete(s.loginAttempts, ip)
			}
		}
		s.loginLastSweep = now
	}

	st, ok := s.loginAttempts[clientIP]
	if !ok {
		if len(s.loginAttempts) >= maxTrackedIPs {
			var fallback string
			checked := 0
			evicted := false
			for ip, existing := range s.loginAttempts {
				if fallback == "" {
					fallback = ip
				}
				if (!existing.lockedUntil.IsZero() && !now.Before(existing.lockedUntil)) ||
					(existing.lockedUntil.IsZero() && now.Sub(existing.firstFailAt) > defaultLoginAttemptWin) {
					delete(s.loginAttempts, ip)
					evicted = true
					break
				}
				checked++
				if checked >= 16 {
					break
				}
			}
			if !evicted && fallback != "" {
				delete(s.loginAttempts, fallback)
			}
		}
		st = &loginAttemptState{
			failures:    0,
			firstFailAt: now,
		}
		s.loginAttempts[clientIP] = st
	} else if now.Sub(st.firstFailAt) > defaultLoginAttemptWin || (!st.lockedUntil.IsZero() && !now.Before(st.lockedUntil)) {
		st = &loginAttemptState{
			failures:    0,
			firstFailAt: now,
		}
		s.loginAttempts[clientIP] = st
	}
	st.failures++
	if st.failures >= s.cfg.MaxLoginFailures {
		st.lockedUntil = now.Add(s.cfg.LoginLockoutDuration)
	}
}

func (s *Server) clearLoginFailures(clientIP string) {
	s.loginMu.Lock()
	delete(s.loginAttempts, clientIP)
	s.loginMu.Unlock()
}

func signSessionToken(secret []byte, claims sessionClaims) (string, error) {
	hdrBytes := []byte(`{"alg":"HS256","typ":"JWT"}`)
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrBytes)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsBytes)
	signingInput := hdrB64 + "." + claimsB64

	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sigB64, nil
}

func verifySessionToken(secret []byte, token string, now time.Time) (*sessionClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token")
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid token signature encoding")
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(signingInput))
	expected := mac.Sum(nil)
	if !hmac.Equal(sig, expected) {
		return nil, errors.New("invalid token signature")
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid token claims encoding")
	}
	var claims sessionClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, errors.New("invalid token claims JSON")
	}
	if claims.Exp <= now.Unix() {
		return nil, errors.New("token expired")
	}
	return &claims, nil
}

// ============================================================================
// Machines CRUD
// ============================================================================

func (s *Server) routeMachines(w http.ResponseWriter, r *http.Request, rest []string, claims *sessionClaims) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			s.handleListMachines(w, r)
		case http.MethodPost:
			s.handleCreateMachine(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			s.handleGetMachine(w, r, id)
		case http.MethodPut, http.MethodPatch:
			s.handleUpdateMachine(w, r, id)
		case http.MethodDelete:
			s.handleDeleteMachine(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 2:
		switch rest[1] {
		case "sync":
			if r.Method == http.MethodPost {
				s.handleSyncMachine(w, r, rest[0])
				return
			}
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		case "control":
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleMachineControl(w, r, rest[0])
			return
		case "upgrade":
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleUpgradeMachine(w, r, rest[0])
			return
		}
		writeJSONError(w, http.StatusNotFound, "not found")
	case 3:
		if rest[1] == "dns" && rest[2] == "preview" {
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handlePreviewMachineDNS(w, r, rest[0])
			return
		}
		if rest[1] == "ops" && rest[2] == "sessions" {
			switch r.Method {
			case http.MethodGet:
				s.handleListMachineOpsSessions(w, r, rest[0])
			case http.MethodPost:
				s.handleOpenMachineOpsSession(w, r, rest[0], claims)
			default:
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			}
			return
		}
		if rest[1] == "ops" && rest[2] == "audit" {
			if r.Method != http.MethodGet {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleListMachineOpsAudit(w, r, rest[0])
			return
		}
		writeJSONError(w, http.StatusNotFound, "not found")
	case 4:
		if rest[1] == "ops" && rest[2] == "sessions" {
			if r.Method != http.MethodDelete {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleCloseMachineOpsSession(w, r, rest[0], rest[3])
			return
		}
		if rest[1] == "nginx" && rest[2] == "logs" && rest[3] == "summary" {
			if r.Method != http.MethodGet {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleGetMachineNginxLogSummary(w, r, rest[0])
			return
		}
		writeJSONError(w, http.StatusNotFound, "not found")
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleListMachines(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListMachines(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []domain.Machine{}
	}
	if s.hub != nil {
		connected := make(map[string]bool)
		for _, id := range s.hub.ConnectedMachineIDs() {
			connected[id] = true
		}
		for i := range items {
			if !connected[items[i].ID] {
				items[i].Status = domain.MachineStatusOffline
			}
		}
	}
	out := make([]machineResponse, len(items))
	for i := range items {
		out[i] = s.machineView(items[i])
	}
	writeJSON(w, http.StatusOK, out)
}

// machineResponse is the admin view of a Machine plus the DNS check of its
// current connection. The embedded fields keep the previous JSON contract.
type machineResponse struct {
	domain.Machine
	DNSCheck *cluster.DNSCheckView `json:"dns_check,omitempty"`
}

func (s *Server) machineView(m domain.Machine) machineResponse {
	resp := machineResponse{Machine: m}
	if s.hub != nil {
		v := s.hub.MachineDNSCheck(m.ID, m.DesiredVersion)
		resp.DNSCheck = &v
	}
	return resp
}

func (s *Server) handleGetMachine(w http.ResponseWriter, r *http.Request, id string) {
	m, err := s.store.GetMachine(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if s.hub != nil && !s.hub.IsMachineConnected(id) {
		m.Status = domain.MachineStatusOffline
	}
	writeJSON(w, http.StatusOK, s.machineView(*m))
}

func (s *Server) handleCreateMachine(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name            string                `json:"name"`
		Region          string                `json:"region"`
		PublicIP        string                `json:"public_ip"`
		NetworkMode     domain.NetworkMode    `json:"network_mode"`
		Edge443Mode     domain.Edge443Mode    `json:"edge_443_mode"`
		DNSMode         domain.DNSMode        `json:"dns_mode"`
		DNSSettingsJSON string                `json:"dns_settings_json"`
		NetTuneProfile  domain.NetTuneProfile `json:"net_tune_profile"`
		OpsSSHEnabled   bool                  `json:"ops_ssh_enabled"`
		ServerOrigin    string                `json:"server_origin"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "machine name is required")
		return
	}
	if req.NetworkMode == "" {
		req.NetworkMode = domain.NetworkModePublic
	}
	if !req.NetworkMode.Valid() {
		writeJSONError(w, http.StatusBadRequest, "invalid network_mode")
		return
	}
	if req.Edge443Mode == "" {
		req.Edge443Mode = domain.Edge443ModeNginxStreamSNI
	}
	if !req.Edge443Mode.Valid() {
		writeJSONError(w, http.StatusBadRequest, "invalid edge_443_mode")
		return
	}
	if req.DNSMode == "" {
		req.DNSMode = domain.DNSModeSystem
	}
	if !req.DNSMode.Valid() {
		writeJSONError(w, http.StatusBadRequest, "invalid dns_mode")
		return
	}
	if req.NetTuneProfile == "" {
		req.NetTuneProfile = domain.NetTuneProfileOff
	}
	if !req.NetTuneProfile.Valid() {
		writeJSONError(w, http.StatusBadRequest, "invalid net_tune_profile")
		return
	}
	dnsSettingsJSON, err := normalizeJSONObjectString(req.DNSSettingsJSON)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if _, err := compiler.ParseDNSSettings(dnsSettingsJSON); err != nil {
		writeDomainError(w, err)
		return
	}

	plainTok, err := crypto.RandomToken(32)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate machine token")
		return
	}

	m := &domain.Machine{
		Name:             name,
		Region:           strings.TrimSpace(req.Region),
		PublicIP:         strings.TrimSpace(req.PublicIP),
		NetworkMode:      req.NetworkMode,
		Edge443Mode:      req.Edge443Mode,
		DNSMode:          req.DNSMode,
		DNSSettingsJSON:  dnsSettingsJSON,
		NetTuneProfile:   req.NetTuneProfile,
		OpsSSHEnabled:    req.OpsSSHEnabled,
		TokenHash:        crypto.HashToken(plainTok),
		Status:           domain.MachineStatusOffline,
		CapabilitiesJSON: "{}",
		TelemetryJSON:    "{}",
	}
	if _, err := compiler.CompileDNS(r.Context(), *m); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := s.store.CreateMachine(r.Context(), m); err != nil {
		writeDomainError(w, err)
		return
	}

	type machineCreateResp struct {
		*domain.Machine
		Token          string           `json:"token"`
		MachineToken   string           `json:"machine_token"`
		InstallCommand string           `json:"install_command"`
		AgentInstall   agentInstallInfo `json:"agent_install"`
	}
	installInfo := s.agentInstallInfo()
	writeJSON(w, http.StatusCreated, machineCreateResp{
		Machine:        m,
		Token:          plainTok,
		MachineToken:   plainTok,
		InstallCommand: buildAgentInstallCommand(resolveInstallServerOrigin(r, req.ServerOrigin), plainTok, installInfo),
		AgentInstall:   installInfo,
	})
}

func (s *Server) handleUpdateMachine(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetMachine(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var req struct {
		Name            *string                `json:"name"`
		Region          *string                `json:"region"`
		PublicIP        *string                `json:"public_ip"`
		NetworkMode     *domain.NetworkMode    `json:"network_mode"`
		Edge443Mode     *domain.Edge443Mode    `json:"edge_443_mode"`
		DNSMode         *domain.DNSMode        `json:"dns_mode"`
		DNSSettingsJSON *string                `json:"dns_settings_json"`
		NetTuneProfile  *domain.NetTuneProfile `json:"net_tune_profile"`
		OpsSSHEnabled   *bool                  `json:"ops_ssh_enabled"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeJSONError(w, http.StatusBadRequest, "machine name must not be empty")
			return
		}
		cur.Name = name
	}
	if req.Region != nil {
		cur.Region = strings.TrimSpace(*req.Region)
	}
	if req.PublicIP != nil {
		cur.PublicIP = strings.TrimSpace(*req.PublicIP)
	}
	if req.NetworkMode != nil {
		if !req.NetworkMode.Valid() {
			writeJSONError(w, http.StatusBadRequest, "invalid network_mode")
			return
		}
		cur.NetworkMode = *req.NetworkMode
	}
	if req.Edge443Mode != nil {
		if !req.Edge443Mode.Valid() {
			writeJSONError(w, http.StatusBadRequest, "invalid edge_443_mode")
			return
		}
		cur.Edge443Mode = *req.Edge443Mode
	}
	if req.DNSMode != nil {
		if !req.DNSMode.Valid() {
			writeJSONError(w, http.StatusBadRequest, "invalid dns_mode")
			return
		}
		cur.DNSMode = *req.DNSMode
	}
	if req.DNSSettingsJSON != nil {
		dnsSettingsJSON, err := normalizeJSONObjectString(*req.DNSSettingsJSON)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if _, err := compiler.ParseDNSSettings(dnsSettingsJSON); err != nil {
			writeDomainError(w, err)
			return
		}
		cur.DNSSettingsJSON = dnsSettingsJSON
	} else if strings.TrimSpace(cur.DNSSettingsJSON) == "" {
		cur.DNSSettingsJSON = "{}"
	}
	if req.NetTuneProfile != nil {
		if !req.NetTuneProfile.Valid() {
			writeJSONError(w, http.StatusBadRequest, "invalid net_tune_profile")
			return
		}
		cur.NetTuneProfile = *req.NetTuneProfile
	} else if cur.NetTuneProfile == "" {
		cur.NetTuneProfile = domain.NetTuneProfileOff
	}
	if req.OpsSSHEnabled != nil {
		cur.OpsSSHEnabled = *req.OpsSSHEnabled
	}

	if _, err := compiler.CompileDNS(ctx, *cur); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := s.store.UpdateMachineConfiguration(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}
	s.notifyMachines(ctx, cur.ID)
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handlePreviewMachineDNS(w http.ResponseWriter, r *http.Request, machineID string) {
	ctx := r.Context()
	machine, err := s.store.GetMachine(ctx, machineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var req struct {
		DNSMode         *domain.DNSMode `json:"dns_mode"`
		DNSSettingsJSON *string         `json:"dns_settings_json"`
	}
	if r.Body != nil {
		defer r.Body.Close()
		rawBody, rerr := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if rerr != nil {
			writeJSONError(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		if trimmed := strings.TrimSpace(string(rawBody)); trimmed != "" {
			dec := json.NewDecoder(strings.NewReader(trimmed))
			if err := dec.Decode(&req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			var extra any
			if err := dec.Decode(&extra); err != io.EOF {
				writeJSONError(w, http.StatusBadRequest, "unexpected trailing JSON data")
				return
			}
		}
	}

	preview := *machine
	if req.DNSMode != nil {
		if !req.DNSMode.Valid() {
			writeJSONError(w, http.StatusBadRequest, "invalid dns_mode")
			return
		}
		preview.DNSMode = *req.DNSMode
	}
	if req.DNSSettingsJSON != nil {
		normalized, err := normalizeJSONObjectString(*req.DNSSettingsJSON)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		preview.DNSSettingsJSON = normalized
	}

	desired, err := compiler.CompileDNS(ctx, preview)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":        desired.Mode,
		"listen_addr": desired.ListenAddr,
		"config_text": desired.ConfigText,
		"sha256":      desired.SHA256,
	})
}

func (s *Server) handleDeleteMachine(w http.ResponseWriter, r *http.Request, id string) {
	if err := s.store.DeleteMachine(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}
	if s.hub != nil {
		s.hub.DisconnectMachine(id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleSyncMachine(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	if _, err := s.store.GetMachine(ctx, id); err != nil {
		writeDomainError(w, err)
		return
	}
	ver, err := s.store.BumpMachineDesiredVersion(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if s.hub != nil {
		_ = s.hub.NotifyMachine(ctx, id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"desired_version": ver})
}

// ============================================================================
// Inbounds CRUD & Reality Keygen
// ============================================================================

func (s *Server) routeInbounds(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			s.handleListInbounds(w, r)
		case http.MethodPost:
			s.handleCreateInbound(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		if rest[0] == "reality-keypair" {
			if r.Method == http.MethodGet || r.Method == http.MethodPost {
				s.handleRealityKeypair(w, r)
				return
			}
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			s.handleGetInbound(w, r, id)
		case http.MethodPut, http.MethodPatch:
			s.handleUpdateInbound(w, r, id)
		case http.MethodDelete:
			s.handleDeleteInbound(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleRealityKeypair(w http.ResponseWriter, r *http.Request) {
	priv, pub, err := crypto.GenerateRealityKeypair()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate reality keypair")
		return
	}
	sid, err := crypto.GenerateShortID()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate short id")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"private_key": priv,
		"public_key":  pub,
		"short_id":    sid,
		"short_ids":   []string{sid},
	})
}

func (s *Server) handleListInbounds(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	machineID := strings.TrimSpace(r.URL.Query().Get("machine_id"))
	var (
		items []domain.Inbound
		err   error
	)
	if machineID != "" {
		items, err = s.store.ListInboundsByMachine(ctx, machineID)
	} else {
		items, err = s.store.ListInbounds(ctx)
	}
	if err != nil {
		writeDomainError(w, err)
		return
	}
	out := make([]domain.Inbound, 0, len(items))
	for _, in := range items {
		out = append(out, redactInbound(in))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetInbound(w http.ResponseWriter, r *http.Request, id string) {
	in, err := s.store.GetInbound(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, redactInbound(*in))
}

type inboundCreateResponse struct {
	domain.Inbound
	RouteRule *domain.RouteRule `json:"route_rule,omitempty"`
}

func (s *Server) handleCreateInbound(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		MachineID        string                 `json:"machine_id"`
		Tag              string                 `json:"tag"`
		Protocol         domain.InboundProtocol `json:"protocol"`
		Listen           string                 `json:"listen"`
		ListenPort       int                    `json:"listen_port"`
		TLSMode          domain.TLSMode         `json:"tls_mode"`
		CertificateID    *string                `json:"certificate_id"`
		TransportJSON    string                 `json:"transport_json"`
		SettingsJSON     string                 `json:"settings_json"`
		Enabled          *bool                  `json:"enabled"`
		RouteOutboundTag string                 `json:"route_outbound_tag"`
		RoutePriority    *int                   `json:"route_priority"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	machineID := strings.TrimSpace(req.MachineID)
	if machineID == "" {
		writeJSONError(w, http.StatusBadRequest, "machine_id is required")
		return
	}
	if _, err := s.store.GetMachine(ctx, machineID); err != nil {
		writeDomainError(w, err)
		return
	}

	unlock := s.lockChainKeys("machine:" + machineID)
	defer unlock()

	routeOutboundTag := strings.TrimSpace(req.RouteOutboundTag)
	routePrio := 100
	if routeOutboundTag != "" {
		if req.RoutePriority != nil {
			if *req.RoutePriority < 0 {
				writeJSONError(w, http.StatusBadRequest, "route_priority must be >= 0")
				return
			}
			routePrio = *req.RoutePriority
		}
	}

	tag := strings.TrimSpace(req.Tag)
	if tag == "" {
		writeJSONError(w, http.StatusBadRequest, "tag is required")
		return
	}
	if !req.Protocol.Valid() {
		writeJSONError(w, http.StatusBadRequest, "unsupported protocol")
		return
	}
	if req.ListenPort < 1 || req.ListenPort > 65535 {
		writeJSONError(w, http.StatusBadRequest, "listen_port must be between 1 and 65535")
		return
	}
	listen := strings.TrimSpace(req.Listen)
	if listen == "" {
		listen = "0.0.0.0"
	}
	tlsMode := req.TLSMode
	if tlsMode == "" {
		tlsMode = domain.TLSModeNone
	}
	if !tlsMode.Valid() {
		writeJSONError(w, http.StatusBadRequest, "invalid tls_mode")
		return
	}

	if err := s.checkInboundUniqueness(ctx, domain.Inbound{MachineID: machineID, Tag: tag, Listen: listen, ListenPort: req.ListenPort, Protocol: req.Protocol}); err != nil {
		writeDomainError(w, err)
		return
	}

	transportJSON, err := normalizeJSONObjectString(req.TransportJSON)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid transport_json")
		return
	}
	settingsJSON, err := prepareInboundSettings(tlsMode, req.SettingsJSON, "", s.cfg.MasterKey)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if err := compiler.ValidateInboundRelayUsers(req.Protocol, settingsJSON, tag); err != nil {
		writeDomainError(w, err)
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	var certID *string
	if req.CertificateID != nil {
		if trimmed := strings.TrimSpace(*req.CertificateID); trimmed != "" {
			if _, err := s.store.GetCertificate(ctx, trimmed); err != nil {
				writeJSONError(w, http.StatusBadRequest, "certificate_id not found")
				return
			}
			certID = &trimmed
		}
	}

	in := &domain.Inbound{
		ID:            uuid.NewString(),
		MachineID:     machineID,
		Tag:           tag,
		Protocol:      req.Protocol,
		Listen:        listen,
		ListenPort:    req.ListenPort,
		TLSMode:       tlsMode,
		CertificateID: certID,
		TransportJSON: transportJSON,
		SettingsJSON:  settingsJSON,
		Enabled:       enabled,
	}
	if err := s.validateHY2Inbound(ctx, *in); err != nil {
		writeDomainError(w, err)
		return
	}

	machineTunnels, err := s.store.ListReverseTunnelsByMachine(ctx, machineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if err := checkInboundPortConflictsWithTunnels(machineTunnels, *in); err != nil {
		writeDomainError(w, err)
		return
	}

	if routeOutboundTag == "" {
		if err := s.store.CreateInbound(ctx, in); err != nil {
			writeDomainError(w, err)
			return
		}
		_, _ = s.store.BumpMachineDesiredVersion(ctx, in.MachineID)
		s.notifyMachines(ctx, in.MachineID)
		writeJSON(w, http.StatusCreated, redactInbound(*in))
		return
	}

	matchBytes, err := json.Marshal(map[string]any{"inbound": []string{tag}})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	candidateRule := &domain.RouteRule{
		ID:          uuid.NewString(),
		MachineID:   machineID,
		Priority:    routePrio,
		MatchJSON:   string(matchBytes),
		OutboundTag: routeOutboundTag,
		Enabled:     true,
	}
	if err := s.validateRouteRuleCandidate(ctx, candidateRule); err != nil {
		writeDomainError(w, err)
		return
	}

	existingInbounds, err := s.store.ListInboundsByMachine(ctx, machineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	existingRules, err := s.store.ListRouteRulesByMachine(ctx, machineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	mergedInbounds := make([]domain.Inbound, 0, len(existingInbounds)+1)
	mergedInbounds = append(mergedInbounds, existingInbounds...)
	mergedInbounds = append(mergedInbounds, *in)
	mergedRules := make([]domain.RouteRule, 0, len(existingRules)+1)
	mergedRules = append(mergedRules, existingRules...)
	mergedRules = append(mergedRules, *candidateRule)

	if err := s.dryRunCompileMachine(ctx, machineID, machineCompileOverrides{
		inbounds:   mergedInbounds,
		routeRules: mergedRules,
	}); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := s.store.CreateInbound(ctx, in); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := s.store.CreateRouteRule(ctx, candidateRule); err != nil {
		rbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.store.DeleteInbound(rbCtx, in.ID)
		cancel()
		writeDomainError(w, err)
		return
	}
	_, _ = s.store.BumpMachineDesiredVersion(ctx, in.MachineID)
	s.notifyMachines(ctx, in.MachineID)
	writeJSON(w, http.StatusCreated, inboundCreateResponse{
		Inbound:   redactInbound(*in),
		RouteRule: candidateRule,
	})
}

func (s *Server) handleUpdateInbound(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	peek, err := s.store.GetInbound(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var req struct {
		MachineID     *string                 `json:"machine_id"`
		Tag           *string                 `json:"tag"`
		Protocol      *domain.InboundProtocol `json:"protocol"`
		Listen        *string                 `json:"listen"`
		ListenPort    *int                    `json:"listen_port"`
		TLSMode       *domain.TLSMode         `json:"tls_mode"`
		CertificateID *string                 `json:"certificate_id"`
		TransportJSON *string                 `json:"transport_json"`
		SettingsJSON  *string                 `json:"settings_json"`
		Enabled       *bool                   `json:"enabled"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	var nextMachineID string
	if req.MachineID != nil {
		mid := strings.TrimSpace(*req.MachineID)
		if mid == "" {
			writeJSONError(w, http.StatusBadRequest, "machine_id must not be empty")
			return
		}
		if _, err := s.store.GetMachine(ctx, mid); err != nil {
			writeDomainError(w, err)
			return
		}
		nextMachineID = mid
	}

	lockMachineID := peek.MachineID
	entryLocks := make(map[string]bool)
	var (
		cur    *domain.Inbound
		unlock func()
	)
	for {
		keys := make([]string, 0, 2)
		if trimmed := strings.TrimSpace(lockMachineID); trimmed != "" {
			keys = append(keys, "machine:"+trimmed)
		}
		if nextMachineID != "" {
			keys = append(keys, "machine:"+nextMachineID)
		}
		for entryID := range entryLocks {
			keys = append(keys, "machine:"+entryID)
		}
		unlock = s.lockChainKeys(keys...)
		cur, err = s.store.GetInbound(ctx, id)
		if err != nil {
			unlock()
			writeDomainError(w, err)
			return
		}
		if cur.MachineID == lockMachineID {
			missingEntryLock := false
			if req.Protocol != nil && *req.Protocol != cur.Protocol {
				tunnels, err := s.store.ListReverseTunnelsByMachine(ctx, cur.MachineID)
				if err != nil {
					unlock()
					writeDomainError(w, err)
					return
				}
				for _, tun := range tunnels {
					if tun.Enabled && tun.TargetInboundID == id && !entryLocks[tun.EntryMachineID] {
						entryLocks[tun.EntryMachineID] = true
						missingEntryLock = true
					}
				}
			}
			if !missingEntryLock {
				break
			}
		}
		unlock()
		lockMachineID = cur.MachineID
	}
	defer unlock()

	oldMachineID := cur.MachineID
	oldProtocol := cur.Protocol
	if nextMachineID != "" {
		if nextMachineID != oldMachineID {
			tunnels, err := s.store.ListReverseTunnels(ctx)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			for _, tun := range tunnels {
				if tun.TargetInboundID == cur.ID {
					writeDomainError(w, fmt.Errorf("%w: inbound %q is referenced by reverse tunnel %q (%s) and cannot be moved to another machine", domain.ErrConflict, cur.Tag, tun.Name, tun.ID))
					return
				}
			}
		}
		cur.MachineID = nextMachineID
	}
	if req.Tag != nil {
		tag := strings.TrimSpace(*req.Tag)
		if tag == "" {
			writeJSONError(w, http.StatusBadRequest, "tag must not be empty")
			return
		}
		cur.Tag = tag
	}
	if req.Protocol != nil {
		if !req.Protocol.Valid() {
			writeJSONError(w, http.StatusBadRequest, "unsupported protocol")
			return
		}
		cur.Protocol = *req.Protocol
	}
	if req.Listen != nil {
		listen := strings.TrimSpace(*req.Listen)
		if listen == "" {
			listen = "0.0.0.0"
		}
		cur.Listen = listen
	}
	if req.ListenPort != nil {
		if *req.ListenPort < 1 || *req.ListenPort > 65535 {
			writeJSONError(w, http.StatusBadRequest, "listen_port must be between 1 and 65535")
			return
		}
		cur.ListenPort = *req.ListenPort
	}
	if req.TLSMode != nil {
		if !req.TLSMode.Valid() {
			writeJSONError(w, http.StatusBadRequest, "invalid tls_mode")
			return
		}
		cur.TLSMode = *req.TLSMode
	}
	if req.CertificateID != nil {
		if strings.TrimSpace(*req.CertificateID) == "" {
			cur.CertificateID = nil
		} else {
			trimmed := strings.TrimSpace(*req.CertificateID)
			if _, err := s.store.GetCertificate(ctx, trimmed); err != nil {
				writeJSONError(w, http.StatusBadRequest, "certificate_id not found")
				return
			}
			cur.CertificateID = &trimmed
		}
	}
	if req.TransportJSON != nil {
		tj, err := normalizeJSONObjectString(*req.TransportJSON)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid transport_json")
			return
		}
		cur.TransportJSON = tj
	}
	if req.SettingsJSON != nil {
		sj, err := prepareInboundSettings(cur.TLSMode, *req.SettingsJSON, cur.SettingsJSON, s.cfg.MasterKey)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		cur.SettingsJSON = sj
	} else if cur.TLSMode == domain.TLSModeReality {
		sj, err := prepareInboundSettings(cur.TLSMode, cur.SettingsJSON, cur.SettingsJSON, s.cfg.MasterKey)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		cur.SettingsJSON = sj
	}
	if err := compiler.ValidateInboundRelayUsers(cur.Protocol, cur.SettingsJSON, cur.Tag); err != nil {
		writeDomainError(w, err)
		return
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}

	if err := s.checkInboundUniqueness(ctx, *cur); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := s.validateHY2Inbound(ctx, *cur); err != nil {
		writeDomainError(w, err)
		return
	}

	allTunnels, err := s.store.ListReverseTunnels(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	affectedEntries := make([]string, 0, len(entryLocks))
	for _, tun := range allTunnels {
		if tun.TargetInboundID != cur.ID {
			continue
		}
		if !inboundCoversLoopback(cur.Listen) {
			writeDomainError(w, fmt.Errorf("%w: inbound %q is referenced by reverse tunnel %q (%s) and must keep a loopback-covering listen address", domain.ErrConflict, cur.Tag, tun.Name, tun.ID))
			return
		}
		if !cur.Enabled && tun.Enabled {
			writeDomainError(w, fmt.Errorf("%w: inbound %q is referenced by active reverse tunnel %q (%s) and cannot be disabled", domain.ErrConflict, cur.Tag, tun.Name, tun.ID))
			return
		}
		if tun.Enabled && oldProtocol != cur.Protocol {
			before, after := tun, tun
			before.Protocols = resolvedTunnelProtocolMode(tun.Protocols, oldProtocol)
			after.Protocols = resolvedTunnelProtocolMode(tun.Protocols, cur.Protocol)
			if !tunnelHasUDPForward(before) && tunnelHasUDPForward(after) {
				if err := checkTunnelLoopbackUDPConflicts(allTunnels, after, tun.ID); err != nil {
					writeDomainError(w, err)
					return
				}
			}
			if before.Protocols != after.Protocols {
				affectedEntries = append(affectedEntries, tun.EntryMachineID)
			}
		}
	}

	machineTunnels, err := s.store.ListReverseTunnelsByMachine(ctx, cur.MachineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if err := checkInboundPortConflictsWithTunnels(machineTunnels, *cur); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := s.store.UpdateInbound(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}

	_, _ = s.store.BumpMachineDesiredVersion(ctx, cur.MachineID)
	if oldMachineID != cur.MachineID {
		_, _ = s.store.BumpMachineDesiredVersion(ctx, oldMachineID)
		s.notifyMachines(ctx, oldMachineID, cur.MachineID)
	} else {
		s.notifyMachines(ctx, cur.MachineID)
	}
	s.bumpAndNotifyMachines(ctx, affectedEntries...)
	writeJSON(w, http.StatusOK, redactInbound(*cur))
}

func (s *Server) handleDeleteInbound(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	peek, err := s.store.GetInbound(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	lockMachineID := peek.MachineID
	var (
		cur    *domain.Inbound
		unlock func()
	)
	for {
		unlock = s.lockChainKeys("machine:" + strings.TrimSpace(lockMachineID))
		cur, err = s.store.GetInbound(ctx, id)
		if err != nil {
			unlock()
			writeDomainError(w, err)
			return
		}
		if cur.MachineID == lockMachineID {
			break
		}
		unlock()
		lockMachineID = cur.MachineID
	}
	defer unlock()

	tunnels, err := s.store.ListReverseTunnels(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	for _, tun := range tunnels {
		if tun.TargetInboundID == cur.ID {
			writeDomainError(w, fmt.Errorf("%w: inbound %q is referenced by reverse tunnel %q (%s)", domain.ErrConflict, cur.Tag, tun.Name, tun.ID))
			return
		}
	}
	sites, err := s.store.ListNginxConfigsByMachine(ctx, cur.MachineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	for _, site := range sites {
		referenced, err := compiler.NginxConfigReferencesInbound(site, cur.ID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if referenced {
			writeDomainError(w, fmt.Errorf("%w: 入站 %q 正被 %q 使用。请到「Nginx 反代与 SNI」编辑该配置，将引用此入站的转发目标换成其他入站或显式后端，再删除入站", domain.ErrConflict, cur.Tag, site.Name))
			return
		}
	}
	if err := s.store.DeleteInbound(ctx, id); err != nil {
		writeDomainError(w, err)
		return
	}
	_, _ = s.store.BumpMachineDesiredVersion(ctx, cur.MachineID)
	s.notifyMachines(ctx, cur.MachineID)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) checkInboundUniqueness(ctx context.Context, candidate domain.Inbound) error {
	existing, err := s.store.ListInboundsByMachine(ctx, candidate.MachineID)
	if err != nil {
		return err
	}
	return s.checkInboundConflicts(ctx, existing, candidate)
}

func (s *Server) checkInboundConflicts(ctx context.Context, existing []domain.Inbound, candidate domain.Inbound) error {
	for _, in := range existing {
		if candidate.ID != "" && in.ID == candidate.ID {
			continue
		}
		if in.Tag == candidate.Tag {
			return fmt.Errorf("%w: inbound tag %q already exists on machine %s", domain.ErrConflict, candidate.Tag, candidate.MachineID)
		}
		if in.Listen == candidate.Listen && in.ListenPort == candidate.ListenPort {
			return fmt.Errorf("%w: inbound %s:%d already bound on machine %s", domain.ErrConflict, candidate.Listen, candidate.ListenPort, candidate.MachineID)
		}
	}
	return s.checkHY2StatsTagConflicts(ctx, existing, candidate, "")
}

func normalizeJSONObjectString(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}", nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return "", fmt.Errorf("%w: expected JSON object", domain.ErrInvalidInput)
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func prepareInboundSettings(tlsMode domain.TLSMode, rawJSON string, existingJSON string, masterKey []byte) (string, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		trimmed = "{}"
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(trimmed), &settings); err != nil || settings == nil {
		return "", fmt.Errorf("%w: invalid settings_json", domain.ErrInvalidInput)
	}
	if siteID, ok := settings["masquerade_site_id"].(string); ok {
		settings["masquerade_site_id"] = strings.TrimSpace(siteID)
	}

	if tlsMode != domain.TLSModeReality {
		b, err := json.Marshal(settings)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}

	realityMap, hasRealityMap := settings["reality"].(map[string]any)

	plainKey := firstNonEmpty(
		stringMapVal(realityMap, "private_key"),
		stringMapVal(settings, "private_key"),
	)
	encKey := firstNonEmpty(
		stringMapVal(realityMap, "private_key_enc"),
		stringMapVal(settings, "private_key_enc"),
	)

	if plainKey == "" && encKey == "" && strings.TrimSpace(existingJSON) != "" {
		var prev map[string]any
		if json.Unmarshal([]byte(existingJSON), &prev) == nil && prev != nil {
			prevReality, _ := prev["reality"].(map[string]any)
			encKey = firstNonEmpty(
				stringMapVal(prevReality, "private_key_enc"),
				stringMapVal(prev, "private_key_enc"),
			)
			if encKey != "" {
				if hasRealityMap {
					realityMap["private_key_enc"] = encKey
				} else {
					settings["private_key_enc"] = encKey
				}
			}
		}
	}

	if plainKey == "" && encKey == "" {
		return "", fmt.Errorf("%w: reality inbound requires private_key", domain.ErrInvalidInput)
	}

	serverName := firstNonEmpty(
		stringMapVal(realityMap, "server_name"),
		stringMapVal(settings, "server_name"),
		stringMapVal(realityMap, "handshake_server"),
		stringMapVal(settings, "handshake_server"),
	)
	if serverName == "" {
		if hs, ok := realityMap["handshake"].(map[string]any); ok {
			serverName = stringMapVal(hs, "server")
		}
	}
	if serverName == "" {
		if hs, ok := settings["handshake"].(map[string]any); ok {
			serverName = stringMapVal(hs, "server")
		}
	}
	if serverName == "" {
		return "", fmt.Errorf("%w: reality inbound requires server_name or handshake.server", domain.ErrInvalidInput)
	}

	if !hasAnyShortID(realityMap) && !hasAnyShortID(settings) {
		return "", fmt.Errorf("%w: reality inbound requires short_id or short_ids", domain.ErrInvalidInput)
	}

	if plainKey != "" {
		enc, err := crypto.EncryptAESGCM(masterKey, []byte(plainKey))
		if err != nil {
			return "", fmt.Errorf("encrypt reality private key: %w", err)
		}
		if hasRealityMap && stringMapVal(realityMap, "private_key") != "" {
			realityMap["private_key_enc"] = enc
		} else {
			settings["private_key_enc"] = enc
		}
		delete(settings, "private_key")
		if hasRealityMap {
			delete(realityMap, "private_key")
		}
	}

	b, err := json.Marshal(settings)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func redactInbound(in domain.Inbound) domain.Inbound {
	if strings.TrimSpace(in.SettingsJSON) == "" {
		return in
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(in.SettingsJSON), &settings); err != nil || settings == nil {
		return in
	}
	changed := false
	if _, ok := settings["private_key"]; ok {
		delete(settings, "private_key")
		changed = true
	}
	if realityMap, ok := settings["reality"].(map[string]any); ok {
		if _, has := realityMap["private_key"]; has {
			delete(realityMap, "private_key")
			changed = true
		}
	}
	if changed {
		if b, err := json.Marshal(settings); err == nil {
			in.SettingsJSON = string(b)
		}
	}
	return in
}

func stringMapVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func hasAnyShortID(m map[string]any) bool {
	if m == nil {
		return false
	}
	if s := stringMapVal(m, "short_id"); s != "" {
		return true
	}
	if s := stringMapVal(m, "sid"); s != "" {
		return true
	}
	if arr, ok := m["short_ids"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				return true
			}
		}
	}
	return false
}

// ============================================================================
// Nodes CRUD
// ============================================================================

func (s *Server) routeNodes(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			s.handleListNodes(w, r)
		case http.MethodPost:
			s.handleCreateNode(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			s.handleGetNode(w, r, id)
		case http.MethodPut, http.MethodPatch:
			s.handleUpdateNode(w, r, id)
		case http.MethodDelete:
			s.handleDeleteNode(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []domain.Node{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request, id string) {
	n, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, n)
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Name            string   `json:"name"`
		InboundID       string   `json:"inbound_id"`
		OutboundTag     string   `json:"outbound_tag"`
		EntryMachineID  *string  `json:"entry_machine_id"`
		ServerAddr      string   `json:"server_addr"`
		ServerPort      int      `json:"server_port"`
		SNI             string   `json:"sni"`
		HostHeader      string   `json:"host_header"`
		TLSEnabled      bool     `json:"tls_enabled"`
		Rate            *float64 `json:"rate"`
		SortOrder       int      `json:"sort_order"`
		Tags            []string `json:"tags"`
		ExtraParamsJSON string   `json:"extra_params_json"`
		Visible         *bool    `json:"visible"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "node name is required")
		return
	}
	inb, err := s.store.GetInbound(ctx, strings.TrimSpace(req.InboundID))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	var entryMachineID *string
	if req.EntryMachineID != nil {
		emid := strings.TrimSpace(*req.EntryMachineID)
		if emid != "" {
			if _, err := s.store.GetMachine(ctx, emid); err != nil {
				writeDomainError(w, err)
				return
			}
			entryMachineID = &emid
		}
	}
	serverAddr := strings.TrimSpace(req.ServerAddr)
	if serverAddr == "" {
		writeJSONError(w, http.StatusBadRequest, "server_addr is required")
		return
	}
	if req.ServerPort < 1 || req.ServerPort > 65535 {
		writeJSONError(w, http.StatusBadRequest, "server_port must be between 1 and 65535")
		return
	}

	rate := 1.0
	if req.Rate != nil {
		if *req.Rate <= 0 || math.IsNaN(*req.Rate) || math.IsInf(*req.Rate, 0) {
			writeJSONError(w, http.StatusBadRequest, "rate must be greater than 0")
			return
		}
		rate = *req.Rate
	}
	visible := true
	if req.Visible != nil {
		visible = *req.Visible
	}
	extraJSON, err := normalizeJSONObjectString(req.ExtraParamsJSON)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid extra_params_json")
		return
	}

	n := &domain.Node{
		ID:              uuid.NewString(),
		Name:            name,
		InboundID:       inb.ID,
		OutboundTag:     req.OutboundTag,
		EntryMachineID:  entryMachineID,
		ServerAddr:      serverAddr,
		ServerPort:      req.ServerPort,
		SNI:             strings.TrimSpace(req.SNI),
		HostHeader:      strings.TrimSpace(req.HostHeader),
		TLSEnabled:      req.TLSEnabled,
		Rate:            rate,
		SortOrder:       req.SortOrder,
		Tags:            req.Tags,
		ExtraParamsJSON: extraJSON,
		Visible:         visible,
	}
	unlock, err := s.lockHY2NodeStatsTag(ctx, inb, n)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	err = s.store.CreateNode(ctx, n)
	unlock()
	if err != nil {
		writeDomainError(w, err)
		return
	}
	_, _ = s.store.BumpMachineDesiredVersion(ctx, inb.MachineID)
	s.notifyMachines(ctx, inb.MachineID)
	writeJSON(w, http.StatusCreated, n)
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetNode(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	oldInb, _ := s.store.GetInbound(ctx, cur.InboundID)

	var req struct {
		Name            *string   `json:"name"`
		InboundID       *string   `json:"inbound_id"`
		OutboundTag     *string   `json:"outbound_tag"`
		EntryMachineID  *string   `json:"entry_machine_id"`
		ServerAddr      *string   `json:"server_addr"`
		ServerPort      *int      `json:"server_port"`
		SNI             *string   `json:"sni"`
		HostHeader      *string   `json:"host_header"`
		TLSEnabled      *bool     `json:"tls_enabled"`
		Rate            *float64  `json:"rate"`
		SortOrder       *int      `json:"sort_order"`
		Tags            *[]string `json:"tags"`
		ExtraParamsJSON *string   `json:"extra_params_json"`
		Visible         *bool     `json:"visible"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeJSONError(w, http.StatusBadRequest, "node name must not be empty")
			return
		}
		cur.Name = name
	}
	newInb := oldInb
	if req.InboundID != nil {
		iid := strings.TrimSpace(*req.InboundID)
		inb, err := s.store.GetInbound(ctx, iid)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		cur.InboundID = iid
		newInb = inb
	}
	if req.EntryMachineID != nil {
		emid := strings.TrimSpace(*req.EntryMachineID)
		if emid == "" {
			cur.EntryMachineID = nil
		} else {
			if _, err := s.store.GetMachine(ctx, emid); err != nil {
				writeDomainError(w, err)
				return
			}
			cur.EntryMachineID = &emid
		}
	}
	if req.OutboundTag != nil {
		cur.OutboundTag = *req.OutboundTag
	}
	if req.ServerAddr != nil {
		addr := strings.TrimSpace(*req.ServerAddr)
		if addr == "" {
			writeJSONError(w, http.StatusBadRequest, "server_addr must not be empty")
			return
		}
		cur.ServerAddr = addr
	}
	if req.ServerPort != nil {
		if *req.ServerPort < 1 || *req.ServerPort > 65535 {
			writeJSONError(w, http.StatusBadRequest, "server_port must be between 1 and 65535")
			return
		}
		cur.ServerPort = *req.ServerPort
	}
	if req.SNI != nil {
		cur.SNI = strings.TrimSpace(*req.SNI)
	}
	if req.HostHeader != nil {
		cur.HostHeader = strings.TrimSpace(*req.HostHeader)
	}
	if req.TLSEnabled != nil {
		cur.TLSEnabled = *req.TLSEnabled
	}
	if req.Rate != nil {
		if *req.Rate <= 0 || math.IsNaN(*req.Rate) || math.IsInf(*req.Rate, 0) {
			writeJSONError(w, http.StatusBadRequest, "rate must be greater than 0")
			return
		}
		cur.Rate = *req.Rate
	}
	if req.SortOrder != nil {
		cur.SortOrder = *req.SortOrder
	}
	if req.Tags != nil {
		cur.Tags = *req.Tags
	}
	if req.ExtraParamsJSON != nil {
		ej, err := normalizeJSONObjectString(*req.ExtraParamsJSON)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid extra_params_json")
			return
		}
		cur.ExtraParamsJSON = ej
	}
	if req.Visible != nil {
		cur.Visible = *req.Visible
	}

	unlock, err := s.lockHY2NodeStatsTag(ctx, newInb, cur)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	err = s.store.UpdateNode(ctx, cur)
	unlock()
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var affected []string
	if oldInb != nil {
		affected = append(affected, oldInb.MachineID)
	}
	if newInb != nil && (oldInb == nil || newInb.MachineID != oldInb.MachineID) {
		affected = append(affected, newInb.MachineID)
	}
	for _, mid := range affected {
		_, _ = s.store.BumpMachineDesiredVersion(ctx, mid)
	}
	s.notifyMachines(ctx, affected...)
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetNode(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	inb, _ := s.store.GetInbound(ctx, cur.InboundID)
	if err := s.store.DeleteNode(ctx, id); err != nil {
		writeDomainError(w, err)
		return
	}
	if inb != nil {
		_, _ = s.store.BumpMachineDesiredVersion(ctx, inb.MachineID)
		s.notifyMachines(ctx, inb.MachineID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// ============================================================================
// User Groups CRUD & Node Bindings
// ============================================================================

func (s *Server) routeGroups(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			s.handleListGroups(w, r)
		case http.MethodPost:
			s.handleCreateGroup(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			s.handleGetGroup(w, r, id)
		case http.MethodPut, http.MethodPatch:
			s.handleUpdateGroup(w, r, id)
		case http.MethodDelete:
			s.handleDeleteGroup(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 2:
		if rest[1] == "nodes" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
			s.handleBindGroupNodes(w, r, rest[0])
			return
		}
		if rest[1] == "nodes" && r.Method == http.MethodGet {
			s.handleListGroupNodes(w, r, rest[0])
			return
		}
		writeJSONError(w, http.StatusNotFound, "not found")
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListUserGroups(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []domain.UserGroup{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleGetGroup(w http.ResponseWriter, r *http.Request, id string) {
	g, err := s.store.GetUserGroup(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name                     string               `json:"name"`
		DefaultTrafficLimitBytes int64                `json:"default_traffic_limit_bytes"`
		ResetStrategy            domain.ResetStrategy `json:"reset_strategy"`
		SpeedLimitMbps           int                  `json:"speed_limit_mbps"`
		DeviceLimit              int                  `json:"device_limit"`
		Remark                   string               `json:"remark"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "group name is required")
		return
	}
	if req.DefaultTrafficLimitBytes < 0 {
		writeJSONError(w, http.StatusBadRequest, "default_traffic_limit_bytes must be non-negative")
		return
	}
	if req.ResetStrategy == "" {
		req.ResetStrategy = domain.ResetStrategyNone
	} else if !req.ResetStrategy.Valid() {
		writeJSONError(w, http.StatusBadRequest, "invalid reset_strategy")
		return
	}
	if req.SpeedLimitMbps < 0 {
		writeJSONError(w, http.StatusBadRequest, "speed_limit_mbps must be non-negative")
		return
	}
	if req.DeviceLimit < 0 {
		writeJSONError(w, http.StatusBadRequest, "device_limit must be non-negative")
		return
	}

	g := &domain.UserGroup{
		Name:                     name,
		DefaultTrafficLimitBytes: req.DefaultTrafficLimitBytes,
		ResetStrategy:            req.ResetStrategy,
		SpeedLimitMbps:           req.SpeedLimitMbps,
		DeviceLimit:              req.DeviceLimit,
		Remark:                   req.Remark,
	}
	if err := s.store.CreateUserGroup(r.Context(), g); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, g)
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetUserGroup(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var req struct {
		Name                     *string               `json:"name"`
		DefaultTrafficLimitBytes *int64                `json:"default_traffic_limit_bytes"`
		ResetStrategy            *domain.ResetStrategy `json:"reset_strategy"`
		SpeedLimitMbps           *int                  `json:"speed_limit_mbps"`
		DeviceLimit              *int                  `json:"device_limit"`
		Remark                   *string               `json:"remark"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeJSONError(w, http.StatusBadRequest, "group name must not be empty")
			return
		}
		cur.Name = name
	}
	if req.DefaultTrafficLimitBytes != nil {
		if *req.DefaultTrafficLimitBytes < 0 {
			writeJSONError(w, http.StatusBadRequest, "default_traffic_limit_bytes must be non-negative")
			return
		}
		cur.DefaultTrafficLimitBytes = *req.DefaultTrafficLimitBytes
	}
	if req.ResetStrategy != nil {
		if !req.ResetStrategy.Valid() {
			writeJSONError(w, http.StatusBadRequest, "invalid reset_strategy")
			return
		}
		cur.ResetStrategy = *req.ResetStrategy
	}
	if req.SpeedLimitMbps != nil {
		if *req.SpeedLimitMbps < 0 {
			writeJSONError(w, http.StatusBadRequest, "speed_limit_mbps must be non-negative")
			return
		}
		cur.SpeedLimitMbps = *req.SpeedLimitMbps
	}
	if req.DeviceLimit != nil {
		if *req.DeviceLimit < 0 {
			writeJSONError(w, http.StatusBadRequest, "device_limit must be non-negative")
			return
		}
		cur.DeviceLimit = *req.DeviceLimit
	}
	if req.Remark != nil {
		cur.Remark = *req.Remark
	}

	if err := s.store.UpdateUserGroup(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request, id string) {
	if err := s.store.DeleteUserGroup(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleListGroupNodes(w http.ResponseWriter, r *http.Request, groupID string) {
	nodes, err := s.store.ListNodesForGroup(r.Context(), groupID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if nodes == nil {
		nodes = []domain.Node{}
	}
	writeJSON(w, http.StatusOK, nodes)
}

func (s *Server) handleBindGroupNodes(w http.ResponseWriter, r *http.Request, groupID string) {
	ctx := r.Context()
	var req struct {
		NodeIDs []string `json:"node_ids"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	oldNodes, err := s.store.ListNodesForGroup(ctx, groupID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	affected := make(map[string]struct{})
	s.collectMachinesFromNodes(ctx, oldNodes, affected)

	if err := s.store.SetGroupNodes(ctx, groupID, req.NodeIDs); err != nil {
		writeDomainError(w, err)
		return
	}

	newNodes, err := s.store.ListNodesForGroup(ctx, groupID)
	if err == nil {
		s.collectMachinesFromNodes(ctx, newNodes, affected)
	}

	machineIDs := make([]string, 0, len(affected))
	for mid := range affected {
		_, _ = s.store.BumpMachineDesiredVersion(ctx, mid)
		machineIDs = append(machineIDs, mid)
	}
	s.notifyMachines(ctx, machineIDs...)

	nodeIDs := req.NodeIDs
	if nodeIDs == nil {
		nodeIDs = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"group_id": groupID,
		"node_ids": nodeIDs,
	})
}

// ============================================================================
// Users CRUD & Sub Token Reset
// ============================================================================

type userResponse struct {
	ID                 string               `json:"id"`
	Username           string               `json:"username"`
	Email              string               `json:"email"`
	Role               domain.UserRole      `json:"role"`
	GroupID            string               `json:"group_id"`
	PlanID             *string              `json:"plan_id,omitempty"`
	UUID               string               `json:"uuid"`
	SubToken           string               `json:"sub_token"`
	TrafficUsedUp      int64                `json:"traffic_used_up"`
	TrafficUsedDown    int64                `json:"traffic_used_down"`
	TrafficLimitBytes  int64                `json:"traffic_limit_bytes"`
	ResetStrategy      domain.ResetStrategy `json:"reset_strategy"`
	ResetDay           int                  `json:"reset_day"`
	NextTrafficResetAt *time.Time           `json:"next_traffic_reset_at,omitempty"`
	LastTrafficResetAt *time.Time           `json:"last_traffic_reset_at,omitempty"`
	ExpiredAt          int64                `json:"expired_at"`
	Banned             bool                 `json:"banned"`
	PendingPlan        bool                 `json:"pending_plan"`
	CreatedAt          time.Time            `json:"created_at"`
	UpdatedAt          time.Time            `json:"updated_at"`
}

func toUserResponse(u domain.User) userResponse {
	var exp int64
	if u.ExpiredAt != nil {
		exp = u.ExpiredAt.Unix()
	}
	strategy := u.ResetStrategy
	if strategy == "" {
		strategy = domain.ResetStrategyNone
	}
	return userResponse{
		ID:                 u.ID,
		Username:           u.Username,
		Email:              u.Email,
		Role:               u.Role,
		GroupID:            u.GroupID,
		PlanID:             u.PlanID,
		UUID:               u.UUID,
		SubToken:           u.SubToken,
		TrafficUsedUp:      u.TrafficUsedUp,
		TrafficUsedDown:    u.TrafficUsedDown,
		TrafficLimitBytes:  u.TrafficLimitBytes,
		ResetStrategy:      strategy,
		ResetDay:           u.ResetDay,
		NextTrafficResetAt: u.NextTrafficResetAt,
		LastTrafficResetAt: u.LastTrafficResetAt,
		ExpiredAt:          exp,
		Banned:             u.Banned,
		PendingPlan:        u.IsPendingPlan(),
		CreatedAt:          u.CreatedAt,
		UpdatedAt:          u.UpdatedAt,
	}
}

func (s *Server) routeUsers(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			s.handleListUsers(w, r)
		case http.MethodPost:
			s.handleCreateUser(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			s.handleGetUser(w, r, id)
		case http.MethodPut, http.MethodPatch:
			s.handleUpdateUser(w, r, id)
		case http.MethodDelete:
			s.handleDeleteUser(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 2:
		switch rest[1] {
		case "reset-sub-token":
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleResetSubToken(w, r, rest[0])
		case "assign-plan":
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleAssignUserPlan(w, r, rest[0])
		case "reset-traffic":
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleResetUserTraffic(w, r, rest[0])
		case "reset-logs":
			if r.Method != http.MethodGet {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleListUserResetLogs(w, r, rest[0])
		default:
			writeJSONError(w, http.StatusNotFound, "not found")
		}
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	out := make([]userResponse, 0, len(users))
	for _, u := range users {
		out = append(out, toUserResponse(u))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request, id string) {
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserResponse(*u))
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Username          string          `json:"username"`
		Email             string          `json:"email"`
		Password          string          `json:"password"`
		Role              domain.UserRole `json:"role"`
		GroupID           string          `json:"group_id"`
		TrafficLimitBytes *int64          `json:"traffic_limit_bytes"`
		ExpiredAt         *int64          `json:"expired_at"`
		Banned            bool            `json:"banned"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	username := strings.TrimSpace(req.Username)
	if username == "" {
		writeJSONError(w, http.StatusBadRequest, "username is required")
		return
	}
	groupID := strings.TrimSpace(req.GroupID)
	if groupID == "" {
		writeJSONError(w, http.StatusBadRequest, "group_id is required")
		return
	}
	grp, err := s.store.GetUserGroup(ctx, groupID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	limit := grp.DefaultTrafficLimitBytes
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes < 0 {
			writeJSONError(w, http.StatusBadRequest, "traffic_limit_bytes must be non-negative")
			return
		}
		limit = *req.TrafficLimitBytes
	}

	var pwHash string
	if req.Password != "" {
		pwHash, err = crypto.HashPassword(req.Password)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	role := req.Role
	if role == "" {
		role = domain.UserRoleMember
	} else if !role.Valid() {
		writeJSONError(w, http.StatusBadRequest, "invalid role")
		return
	}

	var expiredAt *time.Time
	if req.ExpiredAt != nil && *req.ExpiredAt > 0 {
		t := time.Unix(*req.ExpiredAt, 0).UTC()
		expiredAt = &t
	}

	u := &domain.User{
		Username:          username,
		Email:             strings.TrimSpace(req.Email),
		PasswordHash:      pwHash,
		Role:              role,
		GroupID:           groupID,
		TrafficLimitBytes: limit,
		ExpiredAt:         expiredAt,
		Banned:            req.Banned,
	}
	if err := s.store.CreateUser(ctx, u); err != nil {
		writeDomainError(w, err)
		return
	}

	s.bumpAndNotifyGroups(ctx, u.GroupID)
	writeJSON(w, http.StatusCreated, toUserResponse(*u))
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetUser(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	oldGroupID := cur.GroupID
	prevStrategy := cur.ResetStrategy
	if prevStrategy == "" {
		prevStrategy = domain.ResetStrategyNone
	}
	prevResetDay := cur.ResetDay

	var req struct {
		Username          *string               `json:"username"`
		Email             *string               `json:"email"`
		Password          *string               `json:"password"`
		Role              *domain.UserRole      `json:"role"`
		GroupID           *string               `json:"group_id"`
		PlanID            nullableString        `json:"plan_id"`
		TrafficLimitBytes *int64                `json:"traffic_limit_bytes"`
		ResetStrategy     *domain.ResetStrategy `json:"reset_strategy"`
		ResetDay          *int                  `json:"reset_day"`
		ExpiredAt         *int64                `json:"expired_at"`
		Banned            *bool                 `json:"banned"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.Username != nil {
		uname := strings.TrimSpace(*req.Username)
		if uname == "" {
			writeJSONError(w, http.StatusBadRequest, "username must not be empty")
			return
		}
		cur.Username = uname
	}
	if req.Email != nil {
		cur.Email = strings.TrimSpace(*req.Email)
	}
	if req.Password != nil && *req.Password != "" {
		pwHash, err := crypto.HashPassword(*req.Password)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		cur.PasswordHash = pwHash
	}
	if req.Role != nil {
		if !req.Role.Valid() {
			writeJSONError(w, http.StatusBadRequest, "invalid role")
			return
		}
		cur.Role = *req.Role
	}
	if req.GroupID != nil {
		gid := strings.TrimSpace(*req.GroupID)
		if gid == "" {
			writeJSONError(w, http.StatusBadRequest, "group_id must not be empty")
			return
		}
		if _, err := s.store.GetUserGroup(ctx, gid); err != nil {
			writeDomainError(w, err)
			return
		}
		cur.GroupID = gid
	}
	if req.PlanID.Set {
		if req.PlanID.Value == nil || strings.TrimSpace(*req.PlanID.Value) == "" {
			cur.PlanID = nil
		} else {
			pid := strings.TrimSpace(*req.PlanID.Value)
			if _, err := s.store.GetPlan(ctx, pid); err != nil {
				writeDomainError(w, err)
				return
			}
			cur.PlanID = &pid
		}
	}
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes < 0 {
			writeJSONError(w, http.StatusBadRequest, "traffic_limit_bytes must be non-negative")
			return
		}
		cur.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.ResetStrategy != nil {
		strategy := *req.ResetStrategy
		if strategy == "" {
			strategy = domain.ResetStrategyNone
		}
		if !strategy.Valid() {
			writeJSONError(w, http.StatusBadRequest, "invalid reset_strategy")
			return
		}
		cur.ResetStrategy = strategy
	}
	if req.ResetDay != nil {
		if *req.ResetDay < 0 || *req.ResetDay > 31 {
			writeJSONError(w, http.StatusBadRequest, "reset_day must be between 0 and 31")
			return
		}
		cur.ResetDay = *req.ResetDay
	}

	now := time.Now().UTC()
	if cur.ResetStrategy == "" {
		cur.ResetStrategy = domain.ResetStrategyNone
	}
	if cur.ResetStrategy == domain.ResetStrategyNone {
		cur.ResetDay = 0
		cur.NextTrafficResetAt = nil
	} else {
		loc := s.portalLocation(ctx)
		if cur.ResetStrategy == domain.ResetStrategyFixedDay && (cur.ResetDay < 1 || cur.ResetDay > 31) {
			writeJSONError(w, http.StatusBadRequest, "fixed_day reset_strategy requires reset_day between 1 and 31")
			return
		}
		if cur.ResetStrategy == domain.ResetStrategyMonthly && cur.ResetDay == 0 {
			cur.ResetDay = now.In(loc).Day()
		}
		if (req.ResetStrategy != nil || req.ResetDay != nil) &&
			(cur.ResetStrategy != prevStrategy || cur.ResetDay != prevResetDay || cur.NextTrafficResetAt == nil) {
			cur.NextTrafficResetAt = lifecycle.ComputeInitialNextResetAt(cur.ResetStrategy, cur.ResetDay, now, loc)
		}
	}

	if req.ExpiredAt != nil {
		if *req.ExpiredAt <= 0 {
			cur.ExpiredAt = nil
			cur.ExpirySyncedAt = nil
		} else {
			t := time.Unix(*req.ExpiredAt, 0).UTC()
			cur.ExpiredAt = &t
			if t.After(now) {
				cur.ExpirySyncedAt = nil
			}
		}
	}
	if req.Banned != nil {
		cur.Banned = *req.Banned
	}

	if err := s.store.UpdateUser(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}

	if oldGroupID != cur.GroupID {
		s.bumpAndNotifyGroups(ctx, oldGroupID, cur.GroupID)
	} else {
		s.bumpAndNotifyGroups(ctx, cur.GroupID)
	}
	writeJSON(w, http.StatusOK, toUserResponse(*cur))
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetUser(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if err := s.store.DeleteUser(ctx, id); err != nil {
		writeDomainError(w, err)
		return
	}
	s.bumpAndNotifyGroups(ctx, cur.GroupID)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleResetSubToken(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetUser(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	tok, err := crypto.RandomToken(16)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate subscription token")
		return
	}
	cur.SubToken = tok
	if err := s.store.UpdateUser(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserResponse(*cur))
}

// ============================================================================
// Traffic Logs
// ============================================================================

func (s *Server) handleListTrafficLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	userID := strings.TrimSpace(q.Get("user_id"))
	limit := 100
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = v
	}
	logs, err := s.store.ListTrafficLogs(r.Context(), userID, limit)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if logs == nil {
		logs = []domain.TrafficLog{}
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleTrafficSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rangeParam := strings.ToLower(strings.TrimSpace(q.Get("range")))
	if rangeParam == "" {
		rangeParam = "24h"
	}

	now := time.Now().UTC()
	var (
		since         *time.Time
		defaultBucket string
	)
	switch rangeParam {
	case "24h":
		t := now.Add(-24 * time.Hour)
		since = &t
		defaultBucket = "hour"
	case "7d":
		t := now.Add(-7 * 24 * time.Hour)
		since = &t
		defaultBucket = "day"
	case "30d":
		t := now.Add(-30 * 24 * time.Hour)
		since = &t
		defaultBucket = "day"
	case "all":
		since = nil
		defaultBucket = "day"
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid range (expected 24h, 7d, 30d, or all)")
		return
	}

	bucketParam := strings.ToLower(strings.TrimSpace(q.Get("bucket")))
	if bucketParam == "" {
		bucketParam = defaultBucket
	}
	var bucketSeconds int64
	switch bucketParam {
	case "hour":
		bucketSeconds = 3600
	case "day":
		bucketSeconds = 86400
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid bucket (expected hour or day)")
		return
	}

	summary, err := s.store.SummarizeTraffic(r.Context(), domain.TrafficSummaryQuery{
		UserID:        strings.TrimSpace(q.Get("user_id")),
		MachineID:     strings.TrimSpace(q.Get("machine_id")),
		Since:         since,
		BucketSeconds: bucketSeconds,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handlePruneTrafficLogs(w http.ResponseWriter, r *http.Request) {
	beforeDays := 30
	if rawDays := strings.TrimSpace(r.URL.Query().Get("before_days")); rawDays != "" {
		v, err := strconv.Atoi(rawDays)
		if err != nil || v < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid before_days")
			return
		}
		beforeDays = v
	}

	var cutoff time.Time
	if beforeDays == 0 {
		cutoff = time.Now().UTC().Add(time.Second)
	} else {
		cutoff = time.Now().UTC().AddDate(0, 0, -beforeDays)
	}

	deleted, err := s.store.PruneTrafficLogs(r.Context(), cutoff)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

// ============================================================================
// Sync Propagation & JSON Helpers
// ============================================================================

func (s *Server) collectMachinesFromNodes(ctx context.Context, nodes []domain.Node, out map[string]struct{}) {
	for _, n := range nodes {
		inb, err := s.store.GetInbound(ctx, n.InboundID)
		if err != nil || inb == nil {
			continue
		}
		out[inb.MachineID] = struct{}{}
	}
}

func (s *Server) bumpAndNotifyGroups(ctx context.Context, groupIDs ...string) {
	affected := make(map[string]struct{})
	seenGroup := make(map[string]struct{})
	for _, gid := range groupIDs {
		if gid == "" {
			continue
		}
		if _, done := seenGroup[gid]; done {
			continue
		}
		seenGroup[gid] = struct{}{}
		nodes, err := s.store.ListNodesForGroup(ctx, gid)
		if err != nil {
			continue
		}
		s.collectMachinesFromNodes(ctx, nodes, affected)
	}
	machineIDs := make([]string, 0, len(affected))
	for mid := range affected {
		_, _ = s.store.BumpMachineDesiredVersion(ctx, mid)
		machineIDs = append(machineIDs, mid)
	}
	s.notifyMachines(ctx, machineIDs...)
}

func (s *Server) notifyMachines(ctx context.Context, machineIDs ...string) {
	if s.hub == nil {
		return
	}
	seen := make(map[string]struct{}, len(machineIDs))
	for _, mid := range machineIDs {
		if mid == "" {
			continue
		}
		if _, ok := seen[mid]; ok {
			continue
		}
		seen[mid] = struct{}{}
		_ = s.hub.NotifyMachine(ctx, mid)
	}
}

func decodeJSONBody(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("empty body")
	}
	defer r.Body.Close()
	limited := io.LimitReader(r.Body, 4<<20)
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"json encoding failed"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func sanitizeErrorMessage(err error, fallback string) string {
	if err == nil {
		return fallback
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "sqlite") ||
		strings.Contains(lower, "constraint failed") ||
		strings.Contains(lower, "sql:") {
		return fallback
	}
	return msg
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, sanitizeErrorMessage(err, "resource not found"))
	case errors.Is(err, domain.ErrConflict), errors.Is(err, domain.ErrAlreadyInitialized):
		writeJSONError(w, http.StatusConflict, sanitizeErrorMessage(err, "resource conflict"))
	case errors.Is(err, domain.ErrInvalidInput):
		writeJSONError(w, http.StatusBadRequest, sanitizeErrorMessage(err, "invalid request data"))
	case errors.Is(err, domain.ErrForbidden):
		writeJSONError(w, http.StatusForbidden, sanitizeErrorMessage(err, "forbidden"))
	case errors.Is(err, domain.ErrUnauthorized):
		writeJSONError(w, http.StatusUnauthorized, sanitizeErrorMessage(err, "unauthorized"))
	default:
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
