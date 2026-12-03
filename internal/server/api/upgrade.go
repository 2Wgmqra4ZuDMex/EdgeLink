package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/mod/semver"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/cluster"
)

const (
	defaultReleaseRepo        = "2Wgmqra4ZuDMex/EdgeLink"
	defaultReleaseAPIBaseURL  = "https://api.github.com"
	defaultReleaseCacheTTL    = 5 * time.Minute
	defaultArtifactTokenTTL   = 10 * time.Minute
	releaseMetadataTimeout    = 15 * time.Second
	artifactProxyFetchTimeout = 5 * time.Minute
	upgradeActionTimeout      = 2 * time.Minute
	maxUpgradeArtifactBytes   = int64(128 << 20)
	maxReleaseMetadataBytes   = int64(4 << 20)
	maxReleaseChecksumsBytes  = int64(1 << 20)
	maxArtifactRedirects      = 10
)

// ReleaseConfig configures release resolution and Center-proxied artifact downloads.
type ReleaseConfig struct {
	Repo              string
	ReleaseAPIBaseURL string
	HTTPClient        *http.Client
	CacheTTL          time.Duration
	ArtifactTokenTTL  time.Duration
}

// ReleaseAsset describes a single downloadable edgelink-agent release artifact.
type ReleaseAsset struct {
	Name        string `json:"name"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	DownloadURL string `json:"download_url"`
	SHA256      string `json:"sha256"`
}

// ReleaseInfo represents normalized release metadata returned by GET /api/releases/latest.
type ReleaseInfo struct {
	TagName     string         `json:"tag_name"`
	PublishedAt string         `json:"published_at"`
	HTMLURL     string         `json:"html_url"`
	Assets      []ReleaseAsset `json:"assets"`
}

type artifactProxyEntry struct {
	UpstreamURL    string
	ExpectedSHA256 string
	AuthToken      string
	AllowLoopback  bool
	ExpiresAt      time.Time
}

func (s *Server) initUpgradeState(rc ReleaseConfig) {
	repo := strings.Trim(strings.TrimSpace(rc.Repo), "/")
	if repo == "" {
		repo = defaultReleaseRepo
	}
	baseURL := strings.TrimRight(strings.TrimSpace(rc.ReleaseAPIBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultReleaseAPIBaseURL
	}
	cacheTTL := rc.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultReleaseCacheTTL
	}
	tokenTTL := rc.ArtifactTokenTTL
	if tokenTTL <= 0 {
		tokenTTL = defaultArtifactTokenTTL
	}

	var client http.Client
	hasCustomClient := rc.HTTPClient != nil
	if hasCustomClient {
		client = *rc.HTTPClient
	} else {
		tr := cloneDefaultTransport()
		tr.DialContext = ssrfSafeDialContext(baseURL != defaultReleaseAPIBaseURL)
		client.Transport = tr
	}
	if client.Timeout <= 0 {
		client.Timeout = artifactProxyFetchTimeout
	}

	s.releaseRepo = repo
	s.releaseAPIBaseURL = baseURL
	s.releaseCacheTTL = cacheTTL
	s.artifactTokenTTL = tokenTTL
	s.releaseHTTPClient = &client
	s.hasCustomReleaseHTTPClient = hasCustomClient
	s.maxArtifactBytes = maxUpgradeArtifactBytes
	s.artifactTokens = make(map[string]*artifactProxyEntry)
}

func (s *Server) routeReleases(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) == 1 && rest[0] == "latest" {
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleGetLatestRelease(w, r)
		return
	}
	writeJSONError(w, http.StatusNotFound, "not found")
}

func (s *Server) handleGetLatestRelease(w http.ResponseWriter, r *http.Request) {
	info, err := s.getLatestRelease(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, sanitizeErrorMessage(err, "failed to fetch latest release"))
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) getLatestRelease(ctx context.Context) (*ReleaseInfo, error) {
	now := time.Now().UTC()
	s.releaseMu.Lock()
	if s.releaseCache != nil && now.Before(s.releaseCacheExp) {
		cloned := cloneReleaseInfo(s.releaseCache)
		s.releaseMu.Unlock()
		return cloned, nil
	}
	s.releaseMu.Unlock()

	s.releaseFetchMu.Lock()
	defer s.releaseFetchMu.Unlock()

	now = time.Now().UTC()
	s.releaseMu.Lock()
	if s.releaseCache != nil && now.Before(s.releaseCacheExp) {
		cloned := cloneReleaseInfo(s.releaseCache)
		s.releaseMu.Unlock()
		return cloned, nil
	}
	s.releaseMu.Unlock()

	fetched, err := s.fetchLatestReleaseFromUpstream(ctx)
	if err != nil {
		return nil, err
	}

	s.releaseMu.Lock()
	s.releaseCache = cloneReleaseInfo(fetched)
	s.releaseCacheExp = time.Now().UTC().Add(s.releaseCacheTTL)
	s.releaseMu.Unlock()

	return fetched, nil
}

func cloneReleaseInfo(in *ReleaseInfo) *ReleaseInfo {
	if in == nil {
		return nil
	}
	cp := *in
	if in.Assets != nil {
		cp.Assets = make([]ReleaseAsset, len(in.Assets))
		copy(cp.Assets, in.Assets)
	}
	return &cp
}

type ghReleasePayload struct {
	TagName     string `json:"tag_name"`
	PublishedAt string `json:"published_at"`
	HTMLURL     string `json:"html_url"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func (s *Server) fetchLatestReleaseFromUpstream(ctx context.Context) (*ReleaseInfo, error) {
	metaCtx, cancel := context.WithTimeout(ctx, releaseMetadataTimeout)
	defer cancel()

	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", s.releaseAPIBaseURL, s.releaseRepo)
	req, err := http.NewRequestWithContext(metaCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build release request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "EdgeLink-Server")

	resp, err := s.releaseHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query release API: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release API returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseMetadataBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read release metadata: %w", err)
	}
	if int64(len(body)) > maxReleaseMetadataBytes {
		return nil, errors.New("release metadata exceeds size limit")
	}

	var gh ghReleasePayload
	if err := json.Unmarshal(body, &gh); err != nil {
		return nil, fmt.Errorf("decode release metadata: %w", err)
	}
	if strings.TrimSpace(gh.TagName) == "" {
		return nil, errors.New("release metadata missing tag_name")
	}

	var sumsURL string
	for _, a := range gh.Assets {
		if strings.EqualFold(strings.TrimSpace(a.Name), "SHA256SUMS.txt") {
			sumsURL = strings.TrimSpace(a.BrowserDownloadURL)
			break
		}
	}

	checksums := make(map[string]string)
	if sumsURL != "" {
		parsedSums, err := s.fetchSHA256Sums(metaCtx, sumsURL)
		if err != nil {
			return nil, err
		}
		checksums = parsedSums
	}

	assets := make([]ReleaseAsset, 0, len(gh.Assets))
	for _, a := range gh.Assets {
		name := strings.TrimSpace(a.Name)
		dlURL := strings.TrimSpace(a.BrowserDownloadURL)
		if !isAgentReleaseBinaryAsset(name) || dlURL == "" {
			continue
		}
		osName, archName := parseAgentAssetPlatform(name)
		assets = append(assets, ReleaseAsset{
			Name:        name,
			OS:          osName,
			Arch:        archName,
			DownloadURL: dlURL,
			SHA256:      checksums[name],
		})
	}

	return &ReleaseInfo{
		TagName:     strings.TrimSpace(gh.TagName),
		PublishedAt: strings.TrimSpace(gh.PublishedAt),
		HTMLURL:     strings.TrimSpace(gh.HTMLURL),
		Assets:      assets,
	}, nil
}

func (s *Server) fetchSHA256Sums(ctx context.Context, rawURL string) (map[string]string, error) {
	allowLoopback := s.releaseAPIBaseURL != defaultReleaseAPIBaseURL
	if _, err := validateUpgradeSourceURL(rawURL, allowLoopback); err != nil {
		return nil, fmt.Errorf("invalid SHA256SUMS URL: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build SHA256SUMS request: %w", err)
	}
	req.Header.Set("User-Agent", "EdgeLink-Server")

	clientCopy := *s.releaseHTTPClient
	clientCopy.CheckRedirect = func(nextReq *http.Request, via []*http.Request) error {
		if len(via) >= maxArtifactRedirects {
			return fmt.Errorf("stopped after %d redirects", maxArtifactRedirects)
		}
		if _, err := validateUpgradeSourceURL(nextReq.URL.String(), allowLoopback); err != nil {
			return fmt.Errorf("SHA256SUMS redirect blocked: %w", err)
		}
		nextReq.Header.Del("Authorization")
		return nil
	}

	resp, err := clientCopy.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch SHA256SUMS.txt: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SHA256SUMS.txt returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseChecksumsBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read SHA256SUMS.txt: %w", err)
	}
	if int64(len(data)) > maxReleaseChecksumsBytes {
		return nil, errors.New("SHA256SUMS.txt exceeds size limit")
	}

	return parseSHA256Sums(string(data)), nil
}

func parseSHA256Sums(content string) map[string]string {
	out := make(map[string]string)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hexSum, err := normalizeUpgradeSHA256(fields[0])
		if err != nil {
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(fields[1], "*"), "./")
		name = path.Base(strings.ReplaceAll(name, "\\", "/"))
		if name != "" && name != "." && name != "/" {
			out[name] = hexSum
		}
	}
	return out
}

func isAgentReleaseBinaryAsset(name string) bool {
	if !strings.HasPrefix(name, "edgelink-agent-") {
		return false
	}
	lower := strings.ToLower(name)
	for _, ignoreSuffix := range []string{".sha256", ".sig", ".asc", ".txt"} {
		if strings.HasSuffix(lower, ignoreSuffix) {
			return false
		}
	}
	return true
}

func parseAgentAssetPlatform(name string) (string, string) {
	trimmed := strings.TrimPrefix(name, "edgelink-agent-")
	trimmed = strings.TrimSuffix(trimmed, ".exe")
	parts := strings.Split(trimmed, "-")
	if len(parts) >= 2 {
		return strings.ToLower(parts[0]), normalizePlatformArch(parts[1])
	}
	if len(parts) == 1 && parts[0] != "" {
		return "linux", normalizePlatformArch(parts[0])
	}
	return "", ""
}

func normalizePlatformArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "x86_64", "x64":
		return "amd64"
	case "aarch64":
		return "arm64"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

type machineCapabilitiesSummary struct {
	AgentVersion string `json:"agent_version"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
}

func parseMachineCapabilitiesSummary(raw string) machineCapabilitiesSummary {
	var out machineCapabilitiesSummary
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	out.OS = strings.ToLower(strings.TrimSpace(out.OS))
	if out.OS == "" {
		out.OS = "linux"
	}
	out.Arch = normalizePlatformArch(out.Arch)
	out.AgentVersion = strings.TrimSpace(out.AgentVersion)
	return out
}

func agentSupportsSalamander(capabilitiesJSON string) bool {
	version := parseMachineCapabilitiesSummary(capabilitiesJSON).AgentVersion
	version = strings.TrimPrefix(version, "edgelink-agent/")
	if strings.HasPrefix(version, "V") {
		version = "v" + version[1:]
	} else if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	// The semver package accepts shortened versions. Require an actual release version.
	core := strings.SplitN(strings.SplitN(version, "+", 2)[0], "-", 2)[0]
	return strings.Count(core, ".") == 2 && semver.IsValid(version) &&
		semver.Prerelease(version) == "" && semver.Compare(version, "v0.6.3") >= 0
}

type machineUpgradeRequest struct {
	TargetVersion  string `json:"target_version"`
	DownloadURL    string `json:"download_url"`
	SHA256         string `json:"sha256"`
	ProxyViaCenter bool   `json:"proxy_via_center"`
}

func (s *Server) handleUpgradeMachine(w http.ResponseWriter, r *http.Request, machineID string) {
	ctx := r.Context()
	var req machineUpgradeRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	machine, err := s.store.GetMachine(ctx, machineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if s.hub == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "cluster hub unavailable")
		return
	}

	caps := parseMachineCapabilitiesSummary(machine.CapabilitiesJSON)
	targetVersion := strings.TrimSpace(req.TargetVersion)
	sourceURL := strings.TrimSpace(req.DownloadURL)
	wantSHA := strings.TrimSpace(req.SHA256)
	allowLoopback := req.ProxyViaCenter && (s.releaseAPIBaseURL != defaultReleaseAPIBaseURL || isLoopbackUpgradeRequest(r))

	var parsedSource *url.URL
	if sourceURL != "" {
		normSHA, err := normalizeUpgradeSHA256(wantSHA)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		wantSHA = normSHA

		u, err := validateUpgradeSourceURL(sourceURL, allowLoopback)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		parsedSource = u
		sourceURL = u.String()
		if !s.isMachineOnline(machineID) {
			writeJSONError(w, http.StatusServiceUnavailable, "machine is offline")
			return
		}
	} else {
		if !s.isMachineOnline(machineID) {
			writeJSONError(w, http.StatusServiceUnavailable, "machine is offline")
			return
		}
		rel, err := s.getLatestRelease(ctx)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, sanitizeErrorMessage(err, "failed to resolve latest release"))
			return
		}
		asset, ok := matchReleaseAsset(rel.Assets, caps.OS, caps.Arch)
		if !ok {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("no release asset found for %s/%s", caps.OS, caps.Arch))
			return
		}
		normSHA, err := normalizeUpgradeSHA256(asset.SHA256)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "resolved release asset is missing valid sha256 digest")
			return
		}
		wantSHA = normSHA
		u, err := validateUpgradeSourceURL(asset.DownloadURL, allowLoopback)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		parsedSource = u
		sourceURL = u.String()
		if targetVersion == "" {
			targetVersion = rel.TagName
		}
	}

	if targetVersion == "" {
		targetVersion = "custom"
	}

	dispatchURL := sourceURL
	var dispatchAuthToken string
	var mintedToken string
	keepToken := false

	if req.ProxyViaCenter {
		token, err := crypto.RandomToken(24)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to allocate artifact proxy token")
			return
		}
		authToken, err := crypto.RandomToken(24)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to allocate artifact auth token")
			return
		}
		proxyURL, err := buildArtifactProxyURL(r, token)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}

		mintedToken = token
		s.storeArtifactToken(token, &artifactProxyEntry{
			UpstreamURL:    sourceURL,
			ExpectedSHA256: wantSHA,
			AuthToken:      authToken,
			AllowLoopback:  allowLoopback && isLoopbackHost(parsedSource.Hostname()),
			ExpiresAt:      time.Now().UTC().Add(s.artifactTokenTTL),
		})
		defer func() {
			if !keepToken && mintedToken != "" {
				s.deleteArtifactToken(mintedToken)
			}
		}()

		dispatchURL = proxyURL
		dispatchAuthToken = authToken
	}

	params := map[string]string{
		"target_version": targetVersion,
		"download_url":   dispatchURL,
		"sha256":         wantSHA,
	}
	if dispatchAuthToken != "" {
		params["auth_token"] = dispatchAuthToken
	}

	ctrlCtx, cancel := context.WithTimeout(ctx, upgradeActionTimeout)
	defer cancel()

	ack, err := s.hub.SendControlAction(ctrlCtx, machineID, "upgrade_agent", params)
	if err != nil {
		switch {
		case errors.Is(err, cluster.ErrMachineOffline):
			writeJSONError(w, http.StatusServiceUnavailable, "machine is offline")
		case errors.Is(err, context.DeadlineExceeded):
			writeJSONError(w, http.StatusGatewayTimeout, "upgrade control action timed out")
		default:
			writeJSONError(w, http.StatusServiceUnavailable, sanitizeErrorMessage(err, "upgrade control action failed"))
		}
		return
	}

	if ack != nil && ack.Success {
		keepToken = true
		if s.hookBus != nil {
			s.hookBus.Publish(domain.Event{
				ID:        uuid.NewString(),
				Type:      domain.EventAgentUpgraded,
				Timestamp: time.Now().UTC(),
				Payload: map[string]any{
					"machine_id":       machine.ID,
					"machine_name":     machine.Name,
					"target_version":   targetVersion,
					"previous_version": caps.AgentVersion,
					"sha256":           wantSHA,
					"proxy_via_center": req.ProxyViaCenter,
				},
			})
		}
	}

	writeJSON(w, http.StatusOK, ack)
}

func (s *Server) handleFetchUpgradeArtifact(w http.ResponseWriter, r *http.Request, token string) {
	now := time.Now().UTC()

	s.artifactMu.Lock()
	for k, v := range s.artifactTokens {
		if now.After(v.ExpiresAt) {
			delete(s.artifactTokens, k)
		}
	}
	entry, ok := s.artifactTokens[token]
	if !ok || now.After(entry.ExpiresAt) {
		delete(s.artifactTokens, token)
		s.artifactMu.Unlock()
		writeJSONError(w, http.StatusNotFound, "artifact token not found or expired")
		return
	}

	providedAuth, hasBearer := parseBearerToken(r.Header.Get("Authorization"))
	if !hasBearer || !hmac.Equal([]byte(providedAuth), []byte(entry.AuthToken)) {
		s.artifactMu.Unlock()
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Atomically consume single-use token only after authenticating the caller.
	delete(s.artifactTokens, token)
	s.artifactMu.Unlock()

	fetchCtx, cancel := context.WithTimeout(r.Context(), artifactProxyFetchTimeout)
	defer cancel()

	upstreamReq, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, entry.UpstreamURL, nil)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "invalid upstream artifact URL")
		return
	}
	upstreamReq.Header.Set("User-Agent", "EdgeLink-Server")

	clientCopy := *s.releaseHTTPClient
	if !s.hasCustomReleaseHTTPClient {
		tr := cloneDefaultTransport()
		tr.DialContext = ssrfSafeDialContext(entry.AllowLoopback)
		clientCopy.Transport = tr
		defer tr.CloseIdleConnections()
	}
	clientCopy.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxArtifactRedirects {
			return fmt.Errorf("stopped after %d redirects", maxArtifactRedirects)
		}
		if _, err := validateUpgradeSourceURL(req.URL.String(), entry.AllowLoopback); err != nil {
			return fmt.Errorf("upstream redirect blocked: %w", err)
		}
		req.Header.Del("Authorization")
		return nil
	}

	resp, err := clientCopy.Do(upstreamReq)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, sanitizeErrorMessage(err, "upstream artifact fetch failed"))
		return
	}
	defer resp.Body.Close()

	maxBytes := s.maxArtifactProxyBytes()
	if resp.StatusCode != http.StatusOK {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("upstream artifact returned HTTP %d", resp.StatusCode))
		return
	}
	if resp.ContentLength == 0 {
		writeJSONError(w, http.StatusBadGateway, "upstream artifact is empty")
		return
	}
	if resp.ContentLength > maxBytes {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("upstream artifact exceeds %d bytes limit", maxBytes))
		return
	}

	tmpFile, err := os.CreateTemp("", "edgelink-proxy-*")
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "failed to stage upstream artifact")
		return
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}()

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, sanitizeErrorMessage(err, "failed to read upstream artifact"))
		return
	}
	if written <= 0 {
		writeJSONError(w, http.StatusBadGateway, "upstream artifact is empty")
		return
	}
	if written > maxBytes {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("upstream artifact exceeds %d bytes limit", maxBytes))
		return
	}
	if entry.ExpectedSHA256 != "" {
		actualSHA := hex.EncodeToString(hasher.Sum(nil))
		if !hmac.Equal([]byte(actualSHA), []byte(entry.ExpectedSHA256)) {
			writeJSONError(w, http.StatusBadGateway, "upstream artifact sha256 mismatch")
			return
		}
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		writeJSONError(w, http.StatusBadGateway, "failed to rewind staged artifact")
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(written, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, tmpFile)
}

func (s *Server) maxArtifactProxyBytes() int64 {
	if s.maxArtifactBytes > 0 {
		return s.maxArtifactBytes
	}
	return maxUpgradeArtifactBytes
}

func (s *Server) storeArtifactToken(token string, entry *artifactProxyEntry) {
	now := time.Now().UTC()
	s.artifactMu.Lock()
	for k, v := range s.artifactTokens {
		if now.After(v.ExpiresAt) {
			delete(s.artifactTokens, k)
		}
	}
	s.artifactTokens[token] = entry
	s.artifactMu.Unlock()
}

func (s *Server) deleteArtifactToken(token string) {
	s.artifactMu.Lock()
	delete(s.artifactTokens, token)
	s.artifactMu.Unlock()
}

func (s *Server) isMachineOnline(machineID string) bool {
	if s.hub == nil {
		return false
	}
	for _, id := range s.hub.ConnectedMachineIDs() {
		if id == machineID {
			return true
		}
	}
	return false
}

func matchReleaseAsset(assets []ReleaseAsset, osName, archName string) (ReleaseAsset, bool) {
	if osName == "" {
		osName = "linux"
	}
	archName = normalizePlatformArch(archName)
	for _, a := range assets {
		if strings.EqualFold(a.OS, osName) && strings.EqualFold(a.Arch, archName) {
			return a, true
		}
	}
	return ReleaseAsset{}, false
}

func normalizeUpgradeSHA256(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if len(clean) != 64 {
		return "", errors.New("sha256 must be a valid 64-character hex digest")
	}
	decoded, err := hex.DecodeString(clean)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("sha256 must be a valid 64-character hex digest")
	}
	return clean, nil
}

var forbiddenUpgradePrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("198.18.0.0/15"), // Benchmarking / fake-IP TUN (RFC 2544)
	netip.MustParsePrefix("240.0.0.0/4"),   // Reserved / Class E (RFC 1112)
	netip.MustParsePrefix("100::/64"),      // IPv6 discard-only (RFC 6666)
}

func cloneDefaultTransport() *http.Transport {
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		return base.Clone()
	}
	return &http.Transport{}
}

func ssrfSafeDialContext(allowLoopback bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		hostAllowedLoopback := allowLoopback && isLoopbackHost(host)
		trimmedHost := strings.TrimSuffix(strings.TrimSpace(host), ".")
		if trimmedHost == "" || strings.HasSuffix(trimmedHost, ".") {
			return nil, fmt.Errorf("host %q is forbidden", host)
		}
		if ip, perr := netip.ParseAddr(trimmedHost); perr == nil {
			if isForbiddenUpgradeIP(ip, hostAllowedLoopback) {
				return nil, fmt.Errorf("IP %s for %q is forbidden", ip.Unmap().String(), host)
			}
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		for _, ip := range ips {
			if isForbiddenUpgradeIP(ip, hostAllowedLoopback) {
				return nil, fmt.Errorf("resolved IP %s for %q is forbidden", ip.Unmap().String(), host)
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

func validateUpgradeSourceURL(rawURL string, allowLoopback bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("download_url is required")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return nil, errors.New("download_url contains control characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid download_url: %w", err)
	}
	if u.User != nil {
		return nil, errors.New("download_url must not contain embedded credentials")
	}
	hostname := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if hostname == "" {
		return nil, errors.New("download_url missing host")
	}
	if err := validateUpgradeHostname(hostname, allowLoopback); err != nil {
		return nil, err
	}

	switch strings.ToLower(strings.TrimSpace(u.Scheme)) {
	case "https":
		return u, nil
	case "http":
		if allowLoopback && isLoopbackHost(hostname) {
			return u, nil
		}
		return nil, errors.New("download_url must use https")
	default:
		return nil, fmt.Errorf("unsupported download_url scheme %q", u.Scheme)
	}
}

func validateUpgradeHostname(hostname string, allowLoopback bool) error {
	trimmed := strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	if trimmed == "" || strings.HasSuffix(trimmed, ".") {
		return fmt.Errorf("download_url host %q is forbidden", hostname)
	}
	if isLoopbackHost(trimmed) && !allowLoopback {
		return fmt.Errorf("download_url host %q is forbidden", hostname)
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return nil
	}
	if isForbiddenUpgradeIP(addr, allowLoopback) {
		return fmt.Errorf("download_url host %q is forbidden", hostname)
	}
	return nil
}

func isForbiddenUpgradeIP(addr netip.Addr, allowLoopback bool) bool {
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
		addr.IsPrivate() {
		return true
	}
	for _, prefix := range forbiddenUpgradePrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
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

func isLoopbackUpgradeRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if strings.TrimSpace(r.Header.Get("X-Forwarded-For")) != "" {
		return false
	}
	if strings.EqualFold(firstCommaToken(r.Header.Get("X-Forwarded-Proto")), "https") {
		return false
	}
	if fwdHost := firstCommaToken(r.Header.Get("X-Forwarded-Host")); fwdHost != "" {
		clean := sanitizeAuthorityHost(fwdHost)
		if clean == "" || !isLoopbackHost(extractHostOnly(clean)) {
			return false
		}
	}
	reqHost := extractRequestHost(r)
	if reqHost == "" || !isLoopbackHost(extractHostOnly(reqHost)) {
		return false
	}
	if ra := strings.TrimSpace(r.RemoteAddr); ra != "" {
		raHost := extractHostOnly(ra)
		if raHost != "" && !isLoopbackHost(raHost) {
			return false
		}
	}
	return true
}

func buildArtifactProxyURL(r *http.Request, token string) (string, error) {
	host := extractRequestHost(r)
	if host == "" {
		return "", errors.New("request Host header is missing")
	}

	scheme := "https"
	if r != nil && r.TLS == nil {
		fwdProto := firstCommaToken(r.Header.Get("X-Forwarded-Proto"))
		if strings.EqualFold(fwdProto, "https") {
			scheme = "https"
		} else if isLoopbackHost(extractHostOnly(host)) {
			scheme = "http"
		}
	}

	return fmt.Sprintf("%s://%s/agent/artifacts/%s", scheme, host, token), nil
}

func extractRequestHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	for _, raw := range []string{firstCommaToken(r.Header.Get("X-Forwarded-Host")), strings.TrimSpace(r.Host)} {
		if clean := sanitizeAuthorityHost(raw); clean != "" {
			return clean
		}
	}
	return ""
}

func sanitizeAuthorityHost(raw string) string {
	candidate := strings.TrimSpace(raw)
	if candidate == "" || strings.HasSuffix(candidate, ":") {
		return ""
	}
	for i := 0; i < len(candidate); i++ {
		b := candidate[i]
		if b <= 0x20 || b == 0x7f {
			return ""
		}
	}
	if strings.ContainsAny(candidate, "?#/\\@") {
		return ""
	}
	u, err := url.Parse("http://" + candidate)
	if err != nil {
		return ""
	}
	if u.Host != candidate || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Hostname() == "" {
		return ""
	}
	if portStr := u.Port(); portStr != "" {
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return ""
		}
	}
	return candidate
}

func extractHostOnly(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return strings.Trim(hostport, "[]")
}

func firstCommaToken(raw string) string {
	if idx := strings.IndexByte(raw, ','); idx >= 0 {
		raw = raw[:idx]
	}
	return strings.TrimSpace(raw)
}

func parseBearerToken(authHeader string) (string, bool) {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) <= len("bearer ") {
		return "", false
	}
	if !strings.EqualFold(trimmed[:len("bearer ")], "bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(trimmed[len("bearer "):])
	if tok == "" {
		return "", false
	}
	return tok, true
}
