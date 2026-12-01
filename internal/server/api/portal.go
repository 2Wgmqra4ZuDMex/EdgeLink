package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/lifecycle"
)

const (
	defaultPortalPath           = "/portal"
	portalSessionCookieName     = "edgelink_portal_session"
	portalJWTDomainLabel        = "edgelink:portal:jwt:v1"
	portalJWTAudience           = "edgelink_portal"
	defaultPortalRegMaxAttempts = 10
	defaultPortalRegWindow      = 60 * time.Second
)

var portalUsernameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,31}$`)

// NormalizePortalPath ensures a leading "/" and strips any trailing "/" (defaulting root/empty to "/portal").
func NormalizePortalPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return defaultPortalPath
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	if p == "/" {
		return defaultPortalPath
	}
	return p
}

func validatePortalPath(portalPath, adminPath string) error {
	if portalPath == "" || portalPath == "/" {
		return fmt.Errorf("portal_path must not be empty or root")
	}
	if !strings.HasPrefix(portalPath, "/") {
		return fmt.Errorf("portal_path must start with /")
	}
	if strings.Contains(portalPath, "//") || strings.ContainsAny(portalPath, "?#\\") || hasDotSegment(portalPath) {
		return fmt.Errorf("portal_path contains forbidden characters or dot segments")
	}
	for _, r := range portalPath {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("portal_path must not contain whitespace or control characters")
		}
	}

	reserved := []string{"/healthz", "/api", "/sub", "/agent", "/assets"}
	for _, prefix := range reserved {
		if portalPath == prefix || strings.HasPrefix(portalPath, prefix+"/") {
			return fmt.Errorf("portal_path conflicts with reserved route %s", prefix)
		}
	}

	normAdmin := NormalizeAdminPath(adminPath)
	if portalPath == normAdmin || strings.HasPrefix(portalPath, normAdmin+"/") || strings.HasPrefix(normAdmin, portalPath+"/") {
		return fmt.Errorf("portal_path conflicts with admin_path")
	}
	return nil
}

func (s *Server) getPortalSettings(ctx context.Context) (*domain.PortalSettings, error) {
	s.portalMu.RLock()
	if s.portalCache != nil {
		cp := *s.portalCache
		s.portalMu.RUnlock()
		return &cp, nil
	}
	gen := s.portalCacheGen
	s.portalMu.RUnlock()

	cfg, err := s.store.GetPortalSettings(ctx)
	if err != nil {
		return nil, err
	}
	cp := *cfg
	s.portalMu.Lock()
	if s.portalCache == nil && s.portalCacheGen == gen {
		s.portalCache = &cp
	}
	s.portalMu.Unlock()

	out := *cfg
	return &out, nil
}

func (s *Server) invalidatePortalCache() {
	s.portalMu.Lock()
	s.portalCacheGen++
	s.portalCache = nil
	s.portalMu.Unlock()
}

func (s *Server) portalLocation(ctx context.Context) *time.Location {
	cfg, err := s.getPortalSettings(ctx)
	if err == nil && cfg != nil {
		return lifecycle.ResolveTimezone(cfg.Timezone)
	}
	return lifecycle.ResolveTimezone("")
}

type portalSettingsView struct {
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

func toPortalSettingsView(cfg domain.PortalSettings) portalSettingsView {
	hasInvite := cfg.InviteCodeEnc != ""
	return portalSettingsView{
		ID:                  cfg.ID,
		Enabled:             cfg.Enabled,
		PortalPath:          NormalizePortalPath(cfg.PortalPath),
		SiteTitle:           cfg.SiteTitle,
		Announcement:        cfg.Announcement,
		RegistrationEnabled: cfg.RegistrationEnabled,
		InviteCodeSet:       hasInvite,
		InviteCodeRequired:  hasInvite,
		Timezone:            cfg.Timezone,
		CreatedAt:           cfg.CreatedAt,
		UpdatedAt:           cfg.UpdatedAt,
	}
}

func (s *Server) routePortalAdmin(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) != 1 || rest[0] != "settings" {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.handleGetPortalSettings(w, r)
	case http.MethodPut, http.MethodPatch:
		s.handleUpdatePortalSettings(w, r)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleGetPortalSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.getPortalSettings(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toPortalSettingsView(*cfg))
}

func (s *Server) handleUpdatePortalSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cur, err := s.store.GetPortalSettings(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var req struct {
		Enabled             *bool   `json:"enabled"`
		PortalPath          *string `json:"portal_path"`
		SiteTitle           *string `json:"site_title"`
		Announcement        *string `json:"announcement"`
		RegistrationEnabled *bool   `json:"registration_enabled"`
		InviteCode          *string `json:"invite_code"`
		ClearInviteCode     bool    `json:"clear_invite_code"`
		Timezone            *string `json:"timezone"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}
	if req.PortalPath != nil {
		raw := strings.TrimSpace(*req.PortalPath)
		if raw == "" || raw == "/" {
			writeJSONError(w, http.StatusBadRequest, "portal_path must not be empty or root")
			return
		}
		if strings.Contains(raw, "//") || strings.ContainsAny(raw, "?#\\") || hasDotSegment(raw) {
			writeJSONError(w, http.StatusBadRequest, "portal_path contains forbidden characters or dot segments")
			return
		}
		for _, ch := range raw {
			if unicode.IsSpace(ch) || unicode.IsControl(ch) {
				writeJSONError(w, http.StatusBadRequest, "portal_path must not contain whitespace or control characters")
				return
			}
		}
		cur.PortalPath = NormalizePortalPath(raw)
	}
	if cur.Enabled || req.PortalPath != nil {
		normalized := NormalizePortalPath(cur.PortalPath)
		if err := validatePortalPath(normalized, s.adminPath); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		cur.PortalPath = normalized
	}
	if req.SiteTitle != nil {
		title := strings.TrimSpace(*req.SiteTitle)
		if title == "" {
			title = "EdgeLink"
		}
		cur.SiteTitle = title
	}
	if req.Announcement != nil {
		cur.Announcement = *req.Announcement
	}
	if req.RegistrationEnabled != nil {
		cur.RegistrationEnabled = *req.RegistrationEnabled
	}
	if req.Timezone != nil {
		tz := strings.TrimSpace(*req.Timezone)
		if err := lifecycle.ValidateTimezone(tz); err != nil {
			writeDomainError(w, err)
			return
		}
		cur.Timezone = tz
	}
	if req.ClearInviteCode {
		cur.InviteCodeEnc = ""
	} else if req.InviteCode != nil {
		code := strings.TrimSpace(*req.InviteCode)
		if code != "" {
			enc, err := crypto.EncryptAESGCM(s.cfg.MasterKey, []byte(code))
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "failed to encrypt invite code")
				return
			}
			cur.InviteCodeEnc = enc
		}
	}

	if err := s.store.SavePortalSettings(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}
	s.invalidatePortalCache()
	writeJSON(w, http.StatusOK, toPortalSettingsView(*cur))
}

func (s *Server) handlePortalSPA(w http.ResponseWriter, r *http.Request, subPath string, portalCfg *domain.PortalSettings) {
	portalPath := NormalizePortalPath(portalCfg.PortalPath)
	if s.cfg.WebFS == nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			fallbackHTML := injectPortalBootstrapHTML("<!doctype html><html><head><title>EdgeLink</title></head><body><div id=\"root\">EdgeLink</div></body></html>", portalPath)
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
	rendered := injectPortalBootstrapHTML(string(indexBytes), portalPath)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(rendered))
	}
}

func injectPortalBootstrapHTML(rawHTML, portalPath string) string {
	escapedPath := html.EscapeString(portalPath)
	portalJSON, _ := json.Marshal(portalPath)
	snippet := fmt.Sprintf(
		`<base href="%s/" /><meta name="edgelink-app-mode" content="portal" /><meta name="edgelink-portal-path" content="%s" /><script>window.__EDGELINK_APP_MODE__="portal";window.__EDGELINK_PORTAL_PATH__=%s;</script>`,
		escapedPath,
		escapedPath,
		string(portalJSON),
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

// ============================================================================
// Isolated Portal Auth (Domain-Separated HMAC-SHA256 JWT + Cookie)
// ============================================================================

type portalClaims struct {
	Sub   string `json:"sub"`
	Uname string `json:"uname"`
	Aud   string `json:"aud"`
	PwdFP string `json:"pwd_fp"`
	JTI   string `json:"jti"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
}

func (s *Server) portalJWTSecret() []byte {
	mac := hmac.New(sha256.New, s.cfg.MasterKey)
	_, _ = mac.Write([]byte(portalJWTDomainLabel))
	return mac.Sum(nil)
}

func passwordFingerprint(pwHash string) string {
	if pwHash == "" {
		return ""
	}
	sum := crypto.HashToken(pwHash)
	if len(sum) < 16 {
		return sum
	}
	return sum[:16]
}

func signPortalToken(secret []byte, claims portalClaims) (string, error) {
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

func verifyPortalToken(secret []byte, token string, now time.Time) (*portalClaims, error) {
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
	var claims portalClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, errors.New("invalid token claims JSON")
	}
	if claims.Aud != portalJWTAudience {
		return nil, errors.New("invalid token audience")
	}
	if claims.Sub == "" || claims.JTI == "" || claims.PwdFP == "" {
		return nil, errors.New("incomplete portal token claims")
	}
	if claims.Exp <= now.Unix() {
		return nil, errors.New("token expired")
	}
	return &claims, nil
}

func (s *Server) issuePortalSession(w http.ResponseWriter, u domain.User, portalPath string) (string, error) {
	now := time.Now().UTC()
	claims := portalClaims{
		Sub:   u.ID,
		Uname: u.Username,
		Aud:   portalJWTAudience,
		PwdFP: passwordFingerprint(u.PasswordHash),
		JTI:   uuid.NewString(),
		Iat:   now.Unix(),
		Exp:   now.Add(s.cfg.SessionTTL).Unix(),
	}
	token, err := signPortalToken(s.portalJWTSecret(), claims)
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     portalSessionCookieName,
		Value:    token,
		Path:     NormalizePortalPath(portalPath),
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cfg.CookieSecure,
	})
	return token, nil
}

func clearPortalSessionCookie(w http.ResponseWriter, portalPath string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     portalSessionCookieName,
		Value:    "",
		Path:     NormalizePortalPath(portalPath),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
}

func (s *Server) authenticatePortalRequest(r *http.Request) (*domain.User, *portalClaims, bool) {
	var rawTok string
	if authz := r.Header.Get("Authorization"); authz != "" {
		// Strict: if Authorization header is present, never fall back to cookies.
		if len(authz) <= 7 || !strings.EqualFold(authz[:7], "Bearer ") {
			return nil, nil, false
		}
		rawTok = strings.TrimSpace(authz[7:])
		if rawTok == "" {
			return nil, nil, false
		}
	} else {
		c, err := r.Cookie(portalSessionCookieName)
		if err != nil || strings.TrimSpace(c.Value) == "" {
			return nil, nil, false
		}
		rawTok = strings.TrimSpace(c.Value)
	}
	return s.authenticatePortalJWT(r.Context(), rawTok)
}

func (s *Server) authenticatePortalJWT(ctx context.Context, rawTok string) (*domain.User, *portalClaims, bool) {
	rawTok = strings.TrimSpace(rawTok)
	if rawTok == "" {
		return nil, nil, false
	}
	claims, err := verifyPortalToken(s.portalJWTSecret(), rawTok, time.Now().UTC())
	if err != nil {
		return nil, nil, false
	}
	if s.isJTIRevoked(ctx, claims.JTI) {
		return nil, nil, false
	}
	u, err := s.store.GetUser(ctx, claims.Sub)
	if err != nil || u == nil || u.PasswordHash == "" {
		return nil, nil, false
	}
	expectedFP := passwordFingerprint(u.PasswordHash)
	if len(claims.PwdFP) != len(expectedFP) || subtle.ConstantTimeCompare([]byte(claims.PwdFP), []byte(expectedFP)) != 1 {
		return nil, nil, false
	}
	return u, claims, true
}

// ============================================================================
// Portal Public & Member HTTP APIs
// ============================================================================

func (s *Server) handlePortalAPI(w http.ResponseWriter, r *http.Request, subPath string, portalCfg *domain.PortalSettings) {
	switch subPath {
	case "/api/status":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handlePortalStatus(w, r, portalCfg)
		return
	case "/api/auth/register":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handlePortalRegister(w, r, portalCfg)
		return
	case "/api/auth/login":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handlePortalLogin(w, r, portalCfg)
		return
	}

	user, claims, ok := s.authenticatePortalRequest(r)
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	switch subPath {
	case "/api/auth/logout":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handlePortalLogout(w, r, claims, portalCfg)
	case "/api/me":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handlePortalMe(w, r, user, portalCfg)
	case "/api/nodes":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handlePortalNodes(w, r, user)
	case "/api/me/reset-sub-token":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handlePortalResetSubToken(w, r, user, portalCfg)
	case "/api/me/change-password":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handlePortalChangePassword(w, r, user, claims, portalCfg)
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handlePortalStatus(w http.ResponseWriter, r *http.Request, portalCfg *domain.PortalSettings) {
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":              portalCfg.Enabled,
		"site_title":           portalCfg.SiteTitle,
		"announcement":         portalCfg.Announcement,
		"registration_enabled": portalCfg.RegistrationEnabled,
		"invite_code_required": portalCfg.InviteCodeEnc != "",
	})
}

func constantTimeStringEqualSHA256(a, b string) bool {
	sumA := sha256.Sum256([]byte(a))
	sumB := sha256.Sum256([]byte(b))
	return hmac.Equal(sumA[:], sumB[:])
}

func (s *Server) allowPortalRegisterAttempt(clientIP string, now time.Time) (int, bool) {
	s.portalRegRateMu.Lock()
	defer s.portalRegRateMu.Unlock()

	if s.portalRegAttempts == nil {
		s.portalRegAttempts = make(map[string][]time.Time)
	}

	cutoff := now.Add(-defaultPortalRegWindow)
	if len(s.portalRegAttempts) > rateLimiterSweepThreshold &&
		(s.portalRegLastSweep.IsZero() || now.Sub(s.portalRegLastSweep) >= rateLimiterSweepInterval || now.Before(s.portalRegLastSweep)) {
		for ip, timestamps := range s.portalRegAttempts {
			kept := timestamps[:0]
			for _, ts := range timestamps {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(s.portalRegAttempts, ip)
			} else {
				s.portalRegAttempts[ip] = kept
			}
		}
		s.portalRegLastSweep = now
	}

	raw, tracked := s.portalRegAttempts[clientIP]
	if !tracked && len(s.portalRegAttempts) >= maxTrackedIPs {
		return int(defaultPortalRegWindow.Seconds()), false
	}

	active := make([]time.Time, 0, len(raw)+1)
	var oldest time.Time
	for _, ts := range raw {
		if ts.After(cutoff) {
			active = append(active, ts)
			if oldest.IsZero() || ts.Before(oldest) {
				oldest = ts
			}
		}
	}

	if len(active) >= defaultPortalRegMaxAttempts {
		s.portalRegAttempts[clientIP] = active
		secs := int(math.Ceil(oldest.Add(defaultPortalRegWindow).Sub(now).Seconds()))
		if secs < 1 {
			secs = 1
		}
		return secs, false
	}

	s.portalRegAttempts[clientIP] = append(active, now)
	return 0, true
}

func (s *Server) handlePortalRegister(w http.ResponseWriter, r *http.Request, portalCfg *domain.PortalSettings) {
	ctx := r.Context()
	if !portalCfg.RegistrationEnabled {
		writeJSONError(w, http.StatusForbidden, "registration is disabled")
		return
	}

	clientIP := clientIPFromRequest(r)
	regKey := "portal-register:" + clientIP
	now := time.Now().UTC()
	if retryAfterSec, locked := s.checkLoginLockout(regKey, now); locked {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
		writeJSONError(w, http.StatusTooManyRequests, "too many failed registration attempts, please try again later")
		return
	}
	if retryAfterSec, allowed := s.allowPortalRegisterAttempt(clientIP, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
		writeJSONError(w, http.StatusTooManyRequests, "too many registration attempts, please try again later")
		return
	}

	var req struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		Email      string `json:"email"`
		InviteCode string `json:"invite_code"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if portalCfg.InviteCodeEnc != "" {
		plainInvite, err := crypto.DecryptAESGCM(s.cfg.MasterKey, portalCfg.InviteCodeEnc)
		provided := strings.TrimSpace(req.InviteCode)
		if err != nil || provided == "" || !constantTimeStringEqualSHA256(string(plainInvite), provided) {
			s.recordLoginFailure(regKey, now)
			writeJSONError(w, http.StatusForbidden, "invalid invite code")
			return
		}
	}

	username := strings.TrimSpace(req.Username)
	if !portalUsernameRegex.MatchString(username) {
		writeJSONError(w, http.StatusBadRequest, "username must be 3-32 characters starting with alphanumeric and containing only letters, digits, '.', '_', or '-'")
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

	u := &domain.User{
		Username:      username,
		Email:         strings.TrimSpace(req.Email),
		PasswordHash:  pwHash,
		Role:          domain.UserRoleMember,
		GroupID:       domain.PendingPlanGroupID,
		ResetStrategy: domain.ResetStrategyNone,
	}
	if conflict, regErr := s.createPortalUserIfUnique(ctx, u); conflict {
		writeJSONError(w, http.StatusConflict, "username already exists")
		return
	} else if regErr != nil {
		writeDomainError(w, regErr)
		return
	}

	s.clearLoginFailures(regKey)

	token, err := s.issuePortalSession(w, *u, portalCfg.PortalPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to issue session token")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"token":        token,
		"access_token": token,
		"user":         s.buildPortalMeResponse(ctx, *u, portalCfg),
	})
}

func (s *Server) createPortalUserIfUnique(ctx context.Context, u *domain.User) (bool, error) {
	s.portalRegMu.Lock()
	defer s.portalRegMu.Unlock()

	existingUsers, err := s.store.ListUsers(ctx)
	if err != nil {
		return false, err
	}
	for _, existing := range existingUsers {
		if strings.EqualFold(existing.Username, u.Username) {
			return true, nil
		}
	}

	if _, err := s.store.EnsurePendingPlanGroup(ctx); err != nil {
		return false, err
	}
	if err := s.store.CreateUser(ctx, u); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

func (s *Server) findUserByUsernameFold(ctx context.Context, username string) (*domain.User, error) {
	u, err := s.store.GetUserByUsername(ctx, username)
	if err == nil {
		return u, nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	users, listErr := s.store.ListUsers(ctx)
	if listErr != nil {
		return nil, listErr
	}
	for i := range users {
		if strings.EqualFold(users[i].Username, username) {
			cp := users[i]
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *Server) handlePortalLogin(w http.ResponseWriter, r *http.Request, portalCfg *domain.PortalSettings) {
	ctx := r.Context()
	loginKey := "portal-login:" + clientIPFromRequest(r)
	now := time.Now().UTC()
	if retryAfterSec, locked := s.checkLoginLockout(loginKey, now); locked {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
		writeJSONError(w, http.StatusTooManyRequests, "too many failed login attempts, please try again later")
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
	if username == "" || req.Password == "" {
		s.recordLoginFailure(loginKey, now)
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	u, err := s.findUserByUsernameFold(ctx, username)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			s.recordLoginFailure(loginKey, now)
			writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		writeDomainError(w, err)
		return
	}

	if u.PasswordHash == "" || !crypto.VerifyPassword(req.Password, u.PasswordHash) {
		s.recordLoginFailure(loginKey, now)
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if u.Banned {
		writeJSONError(w, http.StatusForbidden, "account is banned")
		return
	}

	s.clearLoginFailures(loginKey)

	token, err := s.issuePortalSession(w, *u, portalCfg.PortalPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to issue session token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token":        token,
		"access_token": token,
		"user":         s.buildPortalMeResponse(ctx, *u, portalCfg),
	})
}

func (s *Server) handlePortalLogout(w http.ResponseWriter, r *http.Request, claims *portalClaims, portalCfg *domain.PortalSettings) {
	if claims != nil && claims.JTI != "" {
		s.revokeJTI(r.Context(), claims.JTI, claims.Exp)
	}
	clearPortalSessionCookie(w, portalCfg.PortalPath, s.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type portalPlanSummary struct {
	ID                string               `json:"id"`
	Name              string               `json:"name"`
	Description       string               `json:"description"`
	TrafficLimitBytes int64                `json:"traffic_limit_bytes"`
	ResetStrategy     domain.ResetStrategy `json:"reset_strategy"`
	ResetDay          int                  `json:"reset_day"`
	DurationDays      int                  `json:"duration_days"`
	PriceCents        int64                `json:"price_cents"`
	Currency          string               `json:"currency"`
}

type portalGroupSummary struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	SpeedLimitMbps int    `json:"speed_limit_mbps"`
	DeviceLimit    int    `json:"device_limit"`
}

type portalMeResponse struct {
	ID                 string               `json:"id"`
	Username           string               `json:"username"`
	Email              string               `json:"email"`
	Role               domain.UserRole      `json:"role"`
	GroupID            string               `json:"group_id"`
	PlanID             *string              `json:"plan_id,omitempty"`
	SubToken           string               `json:"sub_token,omitempty"`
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
	Status             string               `json:"status"`
	Plan               *portalPlanSummary   `json:"plan,omitempty"`
	Group              *portalGroupSummary  `json:"group,omitempty"`
	SiteTitle          string               `json:"site_title"`
	Announcement       string               `json:"announcement"`
	Timezone           string               `json:"timezone"`
	CreatedAt          time.Time            `json:"created_at"`
	UpdatedAt          time.Time            `json:"updated_at"`
}

func computePortalUserStatus(u domain.User, now time.Time) string {
	if u.Banned {
		return "banned"
	}
	if u.IsPendingPlan() {
		return "pending_plan"
	}
	if u.ExpiredAt != nil && !u.ExpiredAt.After(now) {
		return "expired"
	}
	if u.TrafficLimitBytes > 0 {
		up := u.TrafficUsedUp
		if up < 0 {
			up = 0
		}
		down := u.TrafficUsedDown
		if down < 0 {
			down = 0
		}
		if up >= u.TrafficLimitBytes || down >= u.TrafficLimitBytes || up >= u.TrafficLimitBytes-down {
			return "quota_exceeded"
		}
	}
	return "active"
}

func (s *Server) buildPortalMeResponse(ctx context.Context, u domain.User, portalCfg *domain.PortalSettings) portalMeResponse {
	now := time.Now().UTC()
	var exp int64
	if u.ExpiredAt != nil {
		exp = u.ExpiredAt.Unix()
	}
	strategy := u.ResetStrategy
	if strategy == "" {
		strategy = domain.ResetStrategyNone
	}
	pending := u.IsPendingPlan()
	subToken := u.SubToken
	if pending || u.Banned {
		subToken = ""
	}

	resp := portalMeResponse{
		ID:                 u.ID,
		Username:           u.Username,
		Email:              u.Email,
		Role:               u.Role,
		GroupID:            u.GroupID,
		PlanID:             u.PlanID,
		SubToken:           subToken,
		TrafficUsedUp:      u.TrafficUsedUp,
		TrafficUsedDown:    u.TrafficUsedDown,
		TrafficLimitBytes:  u.TrafficLimitBytes,
		ResetStrategy:      strategy,
		ResetDay:           u.ResetDay,
		NextTrafficResetAt: u.NextTrafficResetAt,
		LastTrafficResetAt: u.LastTrafficResetAt,
		ExpiredAt:          exp,
		Banned:             u.Banned,
		PendingPlan:        pending,
		Status:             computePortalUserStatus(u, now),
		SiteTitle:          portalCfg.SiteTitle,
		Announcement:       portalCfg.Announcement,
		Timezone:           portalCfg.Timezone,
		CreatedAt:          u.CreatedAt,
		UpdatedAt:          u.UpdatedAt,
	}

	if u.PlanID != nil && *u.PlanID != "" {
		if p, err := s.store.GetPlan(ctx, *u.PlanID); err == nil && p != nil {
			resp.Plan = &portalPlanSummary{
				ID:                p.ID,
				Name:              p.Name,
				Description:       p.Description,
				TrafficLimitBytes: p.TrafficLimitBytes,
				ResetStrategy:     p.ResetStrategy,
				ResetDay:          p.ResetDay,
				DurationDays:      p.DurationDays,
				PriceCents:        p.PriceCents,
				Currency:          p.Currency,
			}
		}
	}

	if u.GroupID != "" {
		if g, err := s.store.GetUserGroup(ctx, u.GroupID); err == nil && g != nil {
			resp.Group = &portalGroupSummary{
				ID:             g.ID,
				Name:           g.Name,
				SpeedLimitMbps: g.SpeedLimitMbps,
				DeviceLimit:    g.DeviceLimit,
			}
		}
	}

	return resp
}

func (s *Server) handlePortalMe(w http.ResponseWriter, r *http.Request, user *domain.User, portalCfg *domain.PortalSettings) {
	writeJSON(w, http.StatusOK, s.buildPortalMeResponse(r.Context(), *user, portalCfg))
}

type portalNodeStatus struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Region     string     `json:"region"`
	Protocol   string     `json:"protocol"`
	Rate       float64    `json:"rate"`
	Tags       []string   `json:"tags"`
	Online     bool       `json:"online"`
	Status     string     `json:"status"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
}

func (s *Server) handlePortalNodes(w http.ResponseWriter, r *http.Request, user *domain.User) {
	ctx := r.Context()
	if user.IsPendingPlan() || user.Banned {
		writeJSON(w, http.StatusOK, []portalNodeStatus{})
		return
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

	out := make([]portalNodeStatus, 0, len(nodes))
	for _, n := range nodes {
		if !n.Visible {
			continue
		}
		inb, inbOK := inbMap[n.InboundID]
		if !inbOK {
			continue
		}

		targetMachine, targetOK := machMap[inb.MachineID]
		targetOnline := targetOK && targetMachine.Status == domain.MachineStatusOnline

		entryOnline := true
		displayRegion := targetMachine.Region
		displayLastSeen := targetMachine.LastSeenAt

		if n.EntryMachineID != nil && *n.EntryMachineID != "" {
			entryMachine, entryOK := machMap[*n.EntryMachineID]
			entryOnline = entryOK && entryMachine.Status == domain.MachineStatusOnline
			if entryOK {
				if entryMachine.Region != "" {
					displayRegion = entryMachine.Region
				}
				if entryMachine.LastSeenAt != nil {
					displayLastSeen = entryMachine.LastSeenAt
				}
			}
		}

		online := inb.Enabled && targetOnline && entryOnline
		status := "offline"
		if online {
			status = "online"
		}

		tags := n.Tags
		if tags == nil {
			tags = []string{}
		}

		out = append(out, portalNodeStatus{
			ID:         n.ID,
			Name:       n.Name,
			Region:     displayRegion,
			Protocol:   string(inb.Protocol),
			Rate:       n.Rate,
			Tags:       tags,
			Online:     online,
			Status:     status,
			LastSeenAt: displayLastSeen,
		})
	}

	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePortalResetSubToken(w http.ResponseWriter, r *http.Request, user *domain.User, portalCfg *domain.PortalSettings) {
	ctx := r.Context()
	if user.IsPendingPlan() || user.Banned {
		writeJSONError(w, http.StatusForbidden, "subscription token reset is not permitted")
		return
	}

	tok, err := crypto.RandomToken(16)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate subscription token")
		return
	}
	user.SubToken = tok
	if err := s.store.UpdateUser(ctx, user); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sub_token": user.SubToken,
		"user":      s.buildPortalMeResponse(ctx, *user, portalCfg),
	})
}

func (s *Server) handlePortalChangePassword(w http.ResponseWriter, r *http.Request, user *domain.User, claims *portalClaims, portalCfg *domain.PortalSettings) {
	ctx := r.Context()
	if user.Banned {
		writeJSONError(w, http.StatusForbidden, "account is banned")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if user.PasswordHash == "" || !crypto.VerifyPassword(req.CurrentPassword, user.PasswordHash) {
		writeJSONError(w, http.StatusUnauthorized, "invalid current password")
		return
	}
	if len(req.NewPassword) < minAdminPasswordLen || len([]byte(req.NewPassword)) > maxAdminPasswordLen {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("new_password must be between %d and %d bytes", minAdminPasswordLen, maxAdminPasswordLen))
		return
	}

	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	user.PasswordHash = newHash
	if err := s.store.UpdateUser(ctx, user); err != nil {
		writeDomainError(w, err)
		return
	}

	if claims != nil && claims.JTI != "" {
		s.revokeJTI(ctx, claims.JTI, claims.Exp)
	}

	token, err := s.issuePortalSession(w, *user, portalCfg.PortalPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to issue session token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":        token,
		"access_token": token,
	})
}
