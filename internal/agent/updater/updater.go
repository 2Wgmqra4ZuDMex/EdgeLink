package updater

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxBytes caps downloaded agent binaries at 128 MiB.
	DefaultMaxBytes int64 = 128 * 1024 * 1024
	// DefaultDownloadTimeout bounds the artifact HTTP download.
	DefaultDownloadTimeout = 5 * time.Minute
	// DefaultSmokeTestTimeout bounds the `<tmp> -version` smoke check.
	DefaultSmokeTestTimeout = 5 * time.Second
	// DefaultRestartDelay delays OnRestart so control.ack flushes over WebSocket first.
	DefaultRestartDelay = 300 * time.Millisecond

	maxRedirects = 10
)

// Updater performs fail-closed agent self-updates and schedules process restart after ack.
type Updater interface {
	Upgrade(ctx context.Context, req UpgradeRequest) (UpgradeResult, error)
	ScheduleRestart()
}

// UpgradeRequest describes a Center-initiated agent binary upgrade.
type UpgradeRequest struct {
	TargetVersion string `json:"target_version"`
	DownloadURL   string `json:"download_url"`
	SHA256        string `json:"sha256"`
	AuthToken     string `json:"auth_token,omitempty"`
}

// UpgradeResult captures verification and swap metadata returned in control.ack.
type UpgradeResult struct {
	TargetVersion  string `json:"target_version"`
	PreviousPath   string `json:"previous_path"`
	BackupPath     string `json:"backup_path"`
	SHA256         string `json:"sha256"`
	Bytes          int64  `json:"bytes"`
	SmokeOutput    string `json:"smoke_output"`
	RestartPending bool   `json:"restart_pending"`
}

// HostConfig configures HostUpdater behavior.
type HostConfig struct {
	TargetPath            string        // empty -> resolve os.Executable()
	ServerURL             string        // Center ServerURL whose origin is permitted even over http://
	AllowInsecureLoopback bool          // permits http://127.0.0.1, http://[::1], http://localhost
	MaxBytes              int64         // <= 0 -> DefaultMaxBytes
	DownloadTimeout       time.Duration // <= 0 -> DefaultDownloadTimeout
	SmokeTestTimeout      time.Duration // <= 0 -> DefaultSmokeTestTimeout
	RestartDelay          time.Duration // <= 0 -> DefaultRestartDelay
	HTTPClient            *http.Client  // optional base HTTP client (never mutated)
	OnRestart             func()        // invoked asynchronously after RestartDelay via ScheduleRestart
}

type normalizedOrigin struct {
	scheme string
	host   string
	port   string
}

// HostUpdater implements fail-closed self-update on the host filesystem.
type HostUpdater struct {
	targetPath            string
	serverOrigin          normalizedOrigin
	hasServerOrigin       bool
	allowInsecureLoopback bool
	maxBytes              int64
	downloadTimeout       time.Duration
	smokeTestTimeout      time.Duration
	restartDelay          time.Duration
	httpClient            *http.Client
	onRestart             func()

	mu          sync.Mutex
	restartOnce sync.Once
	renameFn    func(src, dst string) error
	lookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// NewHostUpdater validates cfg and returns a HostUpdater ready for fail-closed upgrades.
func NewHostUpdater(cfg HostConfig) (*HostUpdater, error) {
	targetPath := strings.TrimSpace(cfg.TargetPath)
	if targetPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("updater: resolve current executable: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil && strings.TrimSpace(resolved) != "" {
			exe = resolved
		}
		targetPath = exe
	}
	targetPath = filepath.Clean(targetPath)
	if targetPath == "" || targetPath == "." {
		return nil, errors.New("updater: target executable path must not be empty")
	}

	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	downloadTimeout := cfg.DownloadTimeout
	if downloadTimeout <= 0 {
		downloadTimeout = DefaultDownloadTimeout
	}
	smokeTimeout := cfg.SmokeTestTimeout
	if smokeTimeout <= 0 {
		smokeTimeout = DefaultSmokeTestTimeout
	}
	restartDelay := cfg.RestartDelay
	if restartDelay <= 0 {
		restartDelay = DefaultRestartDelay
	}

	var serverOrigin normalizedOrigin
	var hasServerOrigin bool
	if strings.TrimSpace(cfg.ServerURL) != "" {
		if orig, ok := parseOrigin(cfg.ServerURL); ok {
			serverOrigin = orig
			hasServerOrigin = true
		}
	}

	u := &HostUpdater{
		targetPath:            targetPath,
		serverOrigin:          serverOrigin,
		hasServerOrigin:       hasServerOrigin,
		allowInsecureLoopback: cfg.AllowInsecureLoopback,
		maxBytes:              maxBytes,
		downloadTimeout:       downloadTimeout,
		smokeTestTimeout:      smokeTimeout,
		restartDelay:          restartDelay,
		onRestart:             cfg.OnRestart,
		renameFn:              renameAtomic,
		lookupNetIP:           net.DefaultResolver.LookupNetIP,
	}

	var clientCopy http.Client
	if cfg.HTTPClient != nil {
		clientCopy = *cfg.HTTPClient
	} else {
		var tr *http.Transport
		if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
			tr = base.Clone()
		} else {
			tr = &http.Transport{}
		}
		tr.DialContext = u.ssrfSafeDialContext()
		clientCopy.Transport = tr
	}
	if clientCopy.Timeout <= 0 {
		clientCopy.Timeout = downloadTimeout
	}
	clientCopy.CheckRedirect = u.checkRedirect
	u.httpClient = &clientCopy

	return u, nil
}

// Upgrade downloads, SHA-256 verifies, smoke-tests, backs up, and atomically replaces the target binary.
func (u *HostUpdater) Upgrade(ctx context.Context, req UpgradeRequest) (UpgradeResult, error) {
	if u == nil {
		return UpgradeResult{}, errors.New("updater: nil updater")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	wantSHA, err := normalizeAndValidateSHA256(req.SHA256)
	if err != nil {
		return UpgradeResult{}, err
	}

	dlURL, err := u.validateDownloadURL(req.DownloadURL)
	if err != nil {
		return UpgradeResult{}, err
	}

	dlCtx, dlCancel := context.WithTimeout(ctx, u.downloadTimeout)
	defer dlCancel()

	httpReq, err := http.NewRequestWithContext(dlCtx, http.MethodGet, dlURL.String(), nil)
	if err != nil {
		return UpgradeResult{}, fmt.Errorf("updater: build request: %w", err)
	}
	if auth := strings.TrimSpace(req.AuthToken); auth != "" {
		httpReq.Header.Set("Authorization", "Bearer "+auth)
	}

	resp, err := u.httpClient.Do(httpReq)
	if err != nil {
		return UpgradeResult{}, fmt.Errorf("updater: download artifact: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return UpgradeResult{}, fmt.Errorf("updater: artifact server returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > u.maxBytes {
		return UpgradeResult{}, fmt.Errorf("updater: artifact content-length %d exceeds max %d bytes", resp.ContentLength, u.maxBytes)
	}

	targetDir := filepath.Dir(u.targetPath)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return UpgradeResult{}, fmt.Errorf("updater: ensure target directory: %w", err)
	}

	tmpPattern := ".edgelink-upgrade-*"
	if runtime.GOOS == "windows" {
		tmpPattern = ".edgelink-upgrade-*.exe"
	}
	tmpFile, err := os.CreateTemp(targetDir, tmpPattern)
	if err != nil {
		return UpgradeResult{}, fmt.Errorf("updater: create temp artifact: %w", err)
	}
	tmpPath := tmpFile.Name()
	swapped := false
	defer func() {
		if !swapped {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, u.maxBytes+1))
	if err != nil {
		return UpgradeResult{}, fmt.Errorf("updater: stream artifact: %w", err)
	}
	if written <= 0 {
		return UpgradeResult{}, errors.New("updater: downloaded artifact is empty")
	}
	if written > u.maxBytes {
		return UpgradeResult{}, fmt.Errorf("updater: downloaded artifact exceeds max %d bytes", u.maxBytes)
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(wantSHA)) != 1 {
		return UpgradeResult{}, fmt.Errorf("updater: sha256 mismatch (got %s, want %s)", actualSHA, wantSHA)
	}

	if err := tmpFile.Chmod(0o755); err != nil {
		return UpgradeResult{}, fmt.Errorf("updater: chmod temp artifact: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		return UpgradeResult{}, fmt.Errorf("updater: sync temp artifact: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return UpgradeResult{}, fmt.Errorf("updater: close temp artifact: %w", err)
	}

	smokeCtx, smokeCancel := context.WithTimeout(ctx, u.smokeTestTimeout)
	defer smokeCancel()

	smokeCmd := exec.CommandContext(smokeCtx, tmpPath, "-version")
	out, err := smokeCmd.CombinedOutput()
	smokeOutput := strings.TrimSpace(string(out))
	if err != nil {
		return UpgradeResult{}, fmt.Errorf("updater: smoke test (-version) failed: %w (%s)", err, smokeOutput)
	}
	if !strings.Contains(smokeOutput, "edgelink-agent") {
		return UpgradeResult{}, fmt.Errorf("updater: smoke test output %q missing \"edgelink-agent\"", smokeOutput)
	}

	bakPath := u.targetPath + ".bak"
	hadOriginal := false
	if _, statErr := os.Stat(u.targetPath); statErr == nil {
		hadOriginal = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return UpgradeResult{}, fmt.Errorf("updater: stat current executable: %w", statErr)
	}

	if hadOriginal {
		if rmErr := os.Remove(bakPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return UpgradeResult{}, fmt.Errorf("updater: remove stale backup: %w", rmErr)
		}
		if err := u.renameFn(u.targetPath, bakPath); err != nil {
			return UpgradeResult{}, fmt.Errorf("updater: backup current executable: %w", err)
		}
	}

	if err := u.renameFn(tmpPath, u.targetPath); err != nil {
		if hadOriginal {
			if rbErr := u.renameFn(bakPath, u.targetPath); rbErr != nil {
				return UpgradeResult{}, fmt.Errorf("updater: install new binary: %w (rollback also failed: %v)", err, rbErr)
			}
		}
		return UpgradeResult{}, fmt.Errorf("updater: install new binary (rolled back): %w", err)
	}
	swapped = true

	resultBakPath := ""
	if hadOriginal {
		resultBakPath = bakPath
	}

	return UpgradeResult{
		TargetVersion:  strings.TrimSpace(req.TargetVersion),
		PreviousPath:   u.targetPath,
		BackupPath:     resultBakPath,
		SHA256:         actualSHA,
		Bytes:          written,
		SmokeOutput:    smokeOutput,
		RestartPending: u.onRestart != nil,
	}, nil
}

// ScheduleRestart invokes OnRestart asynchronously once after RestartDelay.
// Callers must only invoke ScheduleRestart after control.ack has been enqueued.
func (u *HostUpdater) ScheduleRestart() {
	if u == nil || u.onRestart == nil {
		return
	}
	u.restartOnce.Do(func() {
		time.AfterFunc(u.restartDelay, u.onRestart)
	})
}

func (u *HostUpdater) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("updater: stopped after %d redirects", maxRedirects)
	}
	if err := u.validateParsedURL(req.URL); err != nil {
		return fmt.Errorf("updater: redirect blocked: %w", err)
	}
	if len(via) > 0 {
		if !isLoopbackHost(via[0].URL.Hostname()) && isLoopbackHost(req.URL.Hostname()) {
			return fmt.Errorf("updater: redirect blocked: external URL cannot redirect to loopback host %q", req.URL.Hostname())
		}
		if !u.matchesServerOrigin(via[0].URL) && u.matchesServerOrigin(req.URL) {
			return fmt.Errorf("updater: redirect blocked: external URL cannot redirect to server origin host %q", req.URL.Hostname())
		}
		origInitial, okInit := originFromParsedURL(via[0].URL)
		origNext, okNext := originFromParsedURL(req.URL)
		if !okInit || !okNext || origInitial != origNext {
			req.Header.Del("Authorization")
		}
	}
	return nil
}

func (u *HostUpdater) validateDownloadURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("updater: download_url is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("updater: invalid download_url: %w", err)
	}
	if err := u.validateParsedURL(parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

var (
	linkLocalV4Prefix = netip.MustParsePrefix("169.254.0.0/16")
	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10") // CGNAT (RFC 6598)
)

var forbiddenUpgradePrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("198.18.0.0/15"), // Benchmarking / fake-IP TUN (RFC 2544)
	netip.MustParsePrefix("240.0.0.0/4"),   // Reserved / Class E (RFC 1112)
	netip.MustParsePrefix("100::/64"),      // IPv6 discard-only (RFC 6666)
}

func (u *HostUpdater) validateParsedURL(parsed *url.URL) error {
	if parsed == nil {
		return errors.New("updater: download_url must not be nil")
	}
	if parsed.User != nil {
		return errors.New("updater: download_url must not contain embedded credentials")
	}
	hostname := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if hostname == "" {
		return errors.New("updater: download_url missing host")
	}
	isOrigin := u.matchesServerOrigin(parsed)
	allowLoopback := u.allowInsecureLoopback || isOrigin
	if err := validateUpgradeHostWithOrigin(hostname, allowLoopback, isOrigin); err != nil {
		return err
	}

	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	switch scheme {
	case "https":
		return nil
	case "http":
		if (u.allowInsecureLoopback && isLoopbackHost(hostname)) || isOrigin {
			return nil
		}
		return fmt.Errorf("updater: insecure http download_url %q is forbidden (https required)", parsed.Redacted())
	default:
		return fmt.Errorf("updater: unsupported download_url scheme %q", parsed.Scheme)
	}
}

func (u *HostUpdater) matchesServerOrigin(parsed *url.URL) bool {
	if !u.hasServerOrigin || parsed == nil {
		return false
	}
	orig, ok := originFromParsedURL(parsed)
	return ok && orig == u.serverOrigin
}

func (u *HostUpdater) matchesServerOriginHostPort(host, port string) bool {
	if !u.hasServerOrigin {
		return false
	}
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if clean == "" || clean != strings.TrimSuffix(u.serverOrigin.host, ".") {
		return false
	}
	cleanPort := strings.TrimSpace(port)
	if cleanPort == "" {
		if u.serverOrigin.scheme == "https" {
			cleanPort = "443"
		} else {
			cleanPort = "80"
		}
	}
	return cleanPort == u.serverOrigin.port
}

func (u *HostUpdater) ssrfSafeDialContext() func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	lookupFn := u.lookupNetIP
	if lookupFn == nil {
		lookupFn = net.DefaultResolver.LookupNetIP
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		isOriginHostPort := u.matchesServerOriginHostPort(host, port)
		allowLoopback := isLoopbackHost(host) && (u.allowInsecureLoopback || isOriginHostPort)
		allowPrivateOrigin := isOriginHostPort
		trimmedHost := strings.TrimSuffix(strings.TrimSpace(host), ".")
		if trimmedHost == "" || strings.HasSuffix(trimmedHost, ".") {
			return nil, fmt.Errorf("updater: host %q is forbidden", host)
		}
		if ip, perr := netip.ParseAddr(trimmedHost); perr == nil {
			if isForbiddenUpgradeIP(ip, allowLoopback, allowPrivateOrigin) {
				return nil, fmt.Errorf("updater: IP %s for %q is forbidden", ip.Unmap().String(), host)
			}
			target := net.JoinHostPort(ip.Unmap().String(), port)
			return dialer.DialContext(ctx, network, target)
		}
		ips, err := lookupFn(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("updater: no IP addresses resolved for %q", host)
		}
		for _, ip := range ips {
			if isForbiddenUpgradeIP(ip, allowLoopback, allowPrivateOrigin) {
				return nil, fmt.Errorf("updater: resolved IP %s for %q is forbidden", ip.Unmap().String(), host)
			}
		}
		var lastErr error
		for _, ip := range ips {
			target := net.JoinHostPort(ip.Unmap().String(), port)
			conn, derr := dialer.DialContext(ctx, network, target)
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

func validateUpgradeHost(hostname string, allowLoopback bool) error {
	return validateUpgradeHostWithOrigin(hostname, allowLoopback, false)
}

func validateUpgradeHostWithOrigin(hostname string, allowLoopback, allowPrivateOrigin bool) error {
	trimmed := strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	if trimmed == "" || strings.HasSuffix(trimmed, ".") {
		return fmt.Errorf("updater: download_url host %q is forbidden", hostname)
	}
	if isLoopbackHost(trimmed) && !allowLoopback {
		return fmt.Errorf("updater: download_url host %q is forbidden", hostname)
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return nil
	}
	if isForbiddenUpgradeIP(addr, allowLoopback, allowPrivateOrigin) {
		return fmt.Errorf("updater: download_url host %q is forbidden", hostname)
	}
	return nil
}

func isForbiddenUpgradeIP(addr netip.Addr, allowLoopback, allowPrivateOrigin bool) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return !allowLoopback
	}
	if !addr.IsGlobalUnicast() ||
		addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		linkLocalV4Prefix.Contains(addr) {
		return true
	}
	for _, prefix := range forbiddenUpgradePrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	if addr.IsPrivate() || cgnatPrefix.Contains(addr) {
		return !allowPrivateOrigin
	}
	return false
}

func normalizeAndValidateSHA256(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if len(clean) != 64 {
		return "", errors.New("updater: valid 64-hex sha256 is required")
	}
	decoded, err := hex.DecodeString(clean)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("updater: invalid sha256 hex digest")
	}
	return clean, nil
}

func parseOrigin(raw string) (normalizedOrigin, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return normalizedOrigin{}, false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return normalizedOrigin{}, false
	}
	return originFromParsedURL(u)
}

func originFromParsedURL(u *url.URL) (normalizedOrigin, bool) {
	if u == nil {
		return normalizedOrigin{}, false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "ws":
		scheme = "http"
	case "wss":
		scheme = "https"
	case "http", "https":
	default:
		return normalizedOrigin{}, false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return normalizedOrigin{}, false
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return normalizedOrigin{
		scheme: scheme,
		host:   host,
		port:   port,
	}, true
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.Zone() == "" && addr.Unmap().IsLoopback()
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
