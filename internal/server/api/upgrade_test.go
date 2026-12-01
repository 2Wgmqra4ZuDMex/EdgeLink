package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/entitlement"
	"edgelink/internal/server/store/sqlite"
	"edgelink/web"
)

func newTestUpgradeServer(t *testing.T, adminPath string, rc ReleaseConfig) (*Server, *sqlite.Store, *cluster.Hub, *entitlement.HookBus) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "upgrade_test.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	masterKey, err := crypto.DeriveKey("test-upgrade-master-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	hookBus := entitlement.NewHookBus(64)
	t.Cleanup(hookBus.Close)

	comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	hub := cluster.NewHub(st, comp, cluster.WithMasterKey(masterKey), cluster.WithHookBus(hookBus))
	t.Cleanup(func() { _ = hub.Close() })

	webFS, err := web.DistFS()
	if err != nil {
		t.Fatalf("web.DistFS: %v", err)
	}

	srv, err := NewServer(st, hub, Config{
		AdminPath:     adminPath,
		MasterKey:     masterKey,
		WebFS:         webFS,
		HookBus:       hookBus,
		ReleaseConfig: rc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, st, hub, hookBus
}

type fakeUpgradeAgent struct {
	conn *websocket.Conn
	mu   sync.Mutex
	done chan struct{}
}

func connectFakeAgentForUpgrade(t *testing.T, wsBaseURL, machineToken, osName, archName string, handler func(act protocol.ControlActionPayload) protocol.ControlAckPayload) *fakeUpgradeAgent {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(wsBaseURL, "http") + "/agent/ws"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{
		"Authorization": []string{"Bearer " + machineToken},
	})
	if err != nil {
		t.Fatalf("agent dial ws: %v", err)
	}

	helloEnv, err := protocol.NewEnvelope(protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken: machineToken,
		AgentVersion: "edgelink-agent/0.3.1",
		Hostname:     "edge-arm64-test",
		OS:           osName,
		Arch:         archName,
	})
	if err != nil {
		t.Fatalf("NewEnvelope auth.hello: %v", err)
	}
	helloBytes, _ := protocol.EncodeEnvelope(helloEnv)
	if err := conn.WriteMessage(websocket.TextMessage, helloBytes); err != nil {
		t.Fatalf("write auth.hello: %v", err)
	}

	// Read auth.welcome.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, wRaw, err := conn.ReadMessage()
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatalf("read auth.welcome: %v", err)
	}
	wEnv, err := protocol.DecodeEnvelope(wRaw)
	if err != nil || wEnv.Type != protocol.TypeAuthWelcome {
		t.Fatalf("expected auth.welcome, got %v (err=%v)", wEnv, err)
	}

	fa := &fakeUpgradeAgent{conn: conn, done: make(chan struct{})}
	go func() {
		defer close(fa.done)
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			env, err := protocol.DecodeEnvelope(raw)
			if err != nil {
				continue
			}
			if env.Type != protocol.TypeControlAction {
				continue
			}
			act, err := protocol.DecodePayload[protocol.ControlActionPayload](env)
			if err != nil {
				continue
			}
			ack := handler(act)
			ackEnv, _ := protocol.NewEnvelope(protocol.TypeControlAck, env.MachineID, ack)
			ackBytes, _ := protocol.EncodeEnvelope(ackEnv)
			fa.mu.Lock()
			_ = conn.WriteMessage(websocket.TextMessage, ackBytes)
			fa.mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-fa.done
	})
	return fa
}

func TestUpgradeAPI_ReleaseResolveAndCenterProxy(t *testing.T) {
	amd64Payload := []byte("mock-edgelink-agent-linux-amd64-v0.4.0")
	amd64Sum := sha256.Sum256(amd64Payload)
	amd64Hex := hex.EncodeToString(amd64Sum[:])

	arm64Payload := []byte("mock-edgelink-agent-linux-arm64-v0.4.0-binary-content")
	arm64Sum := sha256.Sum256(arm64Payload)
	arm64Hex := hex.EncodeToString(arm64Sum[:])

	var releaseHits atomic.Int32
	var returnBadRelease atomic.Bool
	var artSrv *httptest.Server

	artSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/2Wgmqra4ZuDMex/EdgeLink/releases/latest":
			releaseHits.Add(1)
			if returnBadRelease.Load() {
				http.Error(w, "upstream rate limited", http.StatusBadGateway)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":     "v0.4.0",
				"published_at": "2026-12-01T00:00:00Z",
				"html_url":     "https://github.com/2Wgmqra4ZuDMex/EdgeLink/releases/tag/v0.4.0",
				"assets": []map[string]any{
					{"name": "edgelink-agent-linux-amd64", "browser_download_url": artSrv.URL + "/dl/edgelink-agent-linux-amd64"},
					{"name": "edgelink-agent-linux-arm64", "browser_download_url": artSrv.URL + "/dl/edgelink-agent-linux-arm64"},
					{"name": "edgelink-server-linux-amd64", "browser_download_url": artSrv.URL + "/dl/edgelink-server-linux-amd64"},
					{"name": "sing-box-linux-amd64", "browser_download_url": artSrv.URL + "/dl/sing-box-linux-amd64"},
					{"name": "install-agent.sh", "browser_download_url": artSrv.URL + "/dl/install-agent.sh"},
					{"name": "SHA256SUMS.txt", "browser_download_url": artSrv.URL + "/dl/SHA256SUMS.txt"},
				},
			})
		case "/dl/SHA256SUMS.txt":
			_, _ = fmt.Fprintf(w, "%s  edgelink-agent-linux-amd64\n%s  *./edgelink-agent-linux-arm64\n%s  edgelink-server-linux-amd64\n",
				amd64Hex, arm64Hex, strings.Repeat("f", 64))
		case "/dl/edgelink-agent-linux-amd64":
			_, _ = w.Write(amd64Payload)
		case "/dl/edgelink-agent-linux-arm64":
			_, _ = w.Write(arm64Payload)
		case "/dl/oversized":
			w.Header().Set("Content-Length", strconv.FormatInt(130<<20, 10))
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer artSrv.Close()

	srv, _, _, hookBus := newTestUpgradeServer(t, "/ops_upg", ReleaseConfig{
		ReleaseAPIBaseURL: artSrv.URL,
		CacheTTL:          5 * time.Minute,
		ArtifactTokenTTL:  10 * time.Minute,
	})
	httpSrv := httptest.NewServer(srv)
	defer httpSrv.Close()

	// Subscribe to HookBus to capture EventAgentUpgraded.
	var (
		eventsMu sync.Mutex
		events   []domain.Event
	)
	unsub := hookBus.Subscribe(func(evt domain.Event) {
		eventsMu.Lock()
		events = append(events, evt)
		eventsMu.Unlock()
	})
	defer unsub()

	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// 1. Stealth 404 & 401 auth checks.
	if rec := doReq(t, srv, http.MethodGet, "/api/releases/latest", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("stealth /api/releases/latest = %d, want 404", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodGet, "/ops_upg/api/releases/latest", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/releases/latest = %d, want 401", rec.Code)
	}

	// 2. GET /api/releases/latest returns 502 on upstream failure, then 200 and caches on success.
	returnBadRelease.Store(true)
	if rec := doReq(t, srv, http.MethodGet, "/ops_upg/api/releases/latest", nil, authHdr); rec.Code != http.StatusBadGateway {
		t.Fatalf("upstream failure GET /api/releases/latest = %d, want 502", rec.Code)
	}
	returnBadRelease.Store(false)

	relRec1 := doReq(t, srv, http.MethodGet, "/ops_upg/api/releases/latest", nil, authHdr)
	if relRec1.Code != http.StatusOK {
		t.Fatalf("GET /api/releases/latest = %d: %s", relRec1.Code, relRec1.Body.String())
	}
	var rel ReleaseInfo
	if err := json.Unmarshal(relRec1.Body.Bytes(), &rel); err != nil {
		t.Fatalf("unmarshal ReleaseInfo: %v", err)
	}
	if rel.TagName != "v0.4.0" || len(rel.Assets) != 2 {
		t.Fatalf("unexpected ReleaseInfo: %+v", rel)
	}
	for _, a := range rel.Assets {
		switch a.Arch {
		case "amd64":
			if a.SHA256 != amd64Hex || a.OS != "linux" {
				t.Fatalf("unexpected amd64 asset: %+v", a)
			}
		case "arm64":
			if a.SHA256 != arm64Hex || a.OS != "linux" {
				t.Fatalf("unexpected arm64 asset: %+v", a)
			}
		default:
			t.Fatalf("unexpected asset: %+v", a)
		}
	}
	hitsAfterFirst := releaseHits.Load()
	relRec2 := doReq(t, srv, http.MethodGet, "/ops_upg/api/releases/latest", nil, authHdr)
	if relRec2.Code != http.StatusOK {
		t.Fatalf("cached GET /api/releases/latest = %d", relRec2.Code)
	}
	if releaseHits.Load() != hitsAfterFirst {
		t.Fatalf("expected cached release lookup without upstream call; hits %d -> %d", hitsAfterFirst, releaseHits.Load())
	}

	// 3. Create machine & verify offline 503 + invalid URL/SHA256 400.
	createMachine := func(name string) (id string, machTok string) {
		rec := doReq(t, srv, http.MethodPost, "/ops_upg/api/machines", map[string]any{
			"name":   name,
			"region": "SG",
		}, authHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /machines %s = %d: %s", name, rec.Code, rec.Body.String())
		}
		var mResp struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &mResp); err != nil {
			t.Fatalf("unmarshal machine: %v", err)
		}
		return mResp.ID, mResp.Token
	}

	mOfflineID, _ := createMachine("offline-edge")
	if rec := doReq(t, srv, http.MethodPost, "/ops_upg/api/machines/"+mOfflineID+"/upgrade", map[string]any{
		"target_version": "v0.4.0",
		"download_url":   "https://github.com/2Wgmqra4ZuDMex/EdgeLink/releases/download/v0.4.0/edgelink-agent-linux-amd64",
		"sha256":         amd64Hex,
	}, authHdr); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("offline upgrade = %d, want 503: %s", rec.Code, rec.Body.String())
	}

	mOnlineID, mOnlineTok := createMachine("online-arm64-edge")

	// Bad inputs rejected fail-closed with 400.
	for _, badBody := range []map[string]any{
		{"download_url": "http://evil.example.com/agent", "sha256": arm64Hex, "proxy_via_center": false},
		{"download_url": "http://evil.example.com/agent", "sha256": arm64Hex, "proxy_via_center": true},
		{"download_url": "https://169.254.169.254/latest", "sha256": arm64Hex, "proxy_via_center": true},
		{"download_url": "https://user:pass@example.com/agent", "sha256": arm64Hex},
		{"download_url": "https://example.com/agent", "sha256": "not-64-hex"},
	} {
		rec := doReq(t, srv, http.MethodPost, "/ops_upg/api/machines/"+mOnlineID+"/upgrade", badBody, authHdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad upgrade payload %v = %d, want 400: %s", badBody, rec.Code, rec.Body.String())
		}
	}

	// 4. Connect fake arm64 agent and test Center artifact proxy + concurrent single-use + EventAgentUpgraded.
	var (
		capturedParamsMu sync.Mutex
		capturedParams   map[string]string
		ackShouldFail    atomic.Bool
	)
	connectFakeAgentForUpgrade(t, httpSrv.URL, mOnlineTok, "linux", "arm64", func(act protocol.ControlActionPayload) protocol.ControlAckPayload {
		capturedParamsMu.Lock()
		capturedParams = act.Params
		capturedParamsMu.Unlock()

		if ackShouldFail.Load() {
			return protocol.ControlAckPayload{
				RequestID: act.RequestID,
				Action:    act.Action,
				Success:   false,
				Message:   "simulated agent smoke test failure",
			}
		}

		dlURL := act.Params["download_url"]
		authTok := act.Params["auth_token"]

		// Probe with wrong Bearer token -> must return 401 and NOT consume the token.
		badReq, _ := http.NewRequest(http.MethodGet, dlURL, nil)
		badReq.Header.Set("Authorization", "Bearer wrong-token")
		badResp, err := http.DefaultClient.Do(badReq)
		if err != nil {
			return protocol.ControlAckPayload{RequestID: act.RequestID, Action: act.Action, Success: false, Message: err.Error()}
		}
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusUnauthorized {
			return protocol.ControlAckPayload{RequestID: act.RequestID, Action: act.Action, Success: false, Message: fmt.Sprintf("expected 401 on wrong auth, got %d", badResp.StatusCode)}
		}

		// Launch 8 concurrent requests with valid Bearer token: exactly 1 must get 200 with exact bytes, 7 must get 404.
		var (
			wg        sync.WaitGroup
			okCount   atomic.Int32
			missCount atomic.Int32
			gotBytes  []byte
			gotMu     sync.Mutex
		)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req, _ := http.NewRequest(http.MethodGet, dlURL, nil)
				req.Header.Set("Authorization", "Bearer "+authTok)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					return
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				switch resp.StatusCode {
				case http.StatusOK:
					okCount.Add(1)
					gotMu.Lock()
					gotBytes = body
					gotMu.Unlock()
				case http.StatusNotFound:
					missCount.Add(1)
				}
			}()
		}
		wg.Wait()

		if okCount.Load() != 1 || missCount.Load() != 7 {
			return protocol.ControlAckPayload{
				RequestID: act.RequestID,
				Action:    act.Action,
				Success:   false,
				Message:   fmt.Sprintf("concurrent single-use mismatch: ok=%d miss=%d", okCount.Load(), missCount.Load()),
			}
		}
		if string(gotBytes) != string(arm64Payload) {
			return protocol.ControlAckPayload{
				RequestID: act.RequestID,
				Action:    act.Action,
				Success:   false,
				Message:   "proxied bytes mismatch",
			}
		}
		return protocol.ControlAckPayload{
			RequestID: act.RequestID,
			Action:    act.Action,
			Success:   true,
			Message:   "upgraded",
		}
	})

	// Wait until machine is registered in hub.
	deadline := time.Now().Add(3 * time.Second)
	for !srv.isMachineOnline(mOnlineID) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for fake agent to register online")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Execute POST /api/machines/{id}/upgrade with proxy_via_center=true via live httpSrv (real Host header).
	upgBody := `{"target_version":"v0.4.0","proxy_via_center":true}`
	upgReq, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/ops_upg/api/machines/"+mOnlineID+"/upgrade", strings.NewReader(upgBody))
	upgReq.Header.Set("Authorization", "Bearer "+token)
	upgReq.Header.Set("Content-Type", "application/json")
	upgResp, err := http.DefaultClient.Do(upgReq)
	if err != nil {
		t.Fatalf("POST /upgrade: %v", err)
	}
	upgRaw, _ := io.ReadAll(upgResp.Body)
	_ = upgResp.Body.Close()
	if upgResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /upgrade = %d: %s", upgResp.StatusCode, string(upgRaw))
	}

	var ack protocol.ControlAckPayload
	if err := json.Unmarshal(upgRaw, &ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if !ack.Success {
		t.Fatalf("expected ack.Success=true, got %+v", ack)
	}

	capturedParamsMu.Lock()
	paramsCopy := capturedParams
	capturedParamsMu.Unlock()
	if !strings.Contains(paramsCopy["download_url"], "/agent/artifacts/") || paramsCopy["sha256"] != arm64Hex || paramsCopy["auth_token"] == "" {
		t.Fatalf("unexpected dispatched params: %+v", paramsCopy)
	}

	// Verify EventAgentUpgraded was published.
	deadline = time.Now().Add(2 * time.Second)
	var foundEvent bool
	for time.Now().Before(deadline) {
		eventsMu.Lock()
		for _, evt := range events {
			if evt.Type == domain.EventAgentUpgraded && evt.Payload["machine_id"] == mOnlineID && evt.Payload["target_version"] == "v0.4.0" {
				foundEvent = true
			}
		}
		eventsMu.Unlock()
		if foundEvent {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !foundEvent {
		t.Fatalf("expected EventAgentUpgraded published on HookBus")
	}

	// 5. Verify failed ack cleans up unused proxy token, and /control allows upgrade_agent.
	ackShouldFail.Store(true)
	failBody := fmt.Sprintf(`{"target_version":"v0.4.0","download_url":%q,"sha256":%q,"proxy_via_center":true}`,
		artSrv.URL+"/dl/edgelink-agent-linux-arm64", arm64Hex)
	failReq, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/ops_upg/api/machines/"+mOnlineID+"/upgrade", strings.NewReader(failBody))
	failReq.Header.Set("Authorization", "Bearer "+token)
	failReq.Header.Set("Content-Type", "application/json")
	failResp, err := http.DefaultClient.Do(failReq)
	if err != nil {
		t.Fatalf("POST /upgrade (fail ack): %v", err)
	}
	_ = failResp.Body.Close()
	if failResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /upgrade (fail ack) status = %d, want 200", failResp.StatusCode)
	}
	capturedParamsMu.Lock()
	unusedProxyURL := capturedParams["download_url"]
	unusedAuthTok := capturedParams["auth_token"]
	capturedParamsMu.Unlock()
	cleanCheckReq, _ := http.NewRequest(http.MethodGet, unusedProxyURL, nil)
	cleanCheckReq.Header.Set("Authorization", "Bearer "+unusedAuthTok)
	cleanCheckResp, err := http.DefaultClient.Do(cleanCheckReq)
	if err != nil {
		t.Fatalf("GET cleaned token: %v", err)
	}
	_ = cleanCheckResp.Body.Close()
	if cleanCheckResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected unused token cleaned up (404), got %d", cleanCheckResp.StatusCode)
	}

	// Verify /control accepts "upgrade_agent".
	ctrlRec := doReq(t, srv, http.MethodPost, "/ops_upg/api/machines/"+mOnlineID+"/control", map[string]any{
		"action": "upgrade_agent",
		"params": map[string]string{"target_version": "v0.4.0"},
	}, authHdr)
	if ctrlRec.Code != http.StatusOK {
		t.Fatalf("POST /control upgrade_agent = %d: %s", ctrlRec.Code, ctrlRec.Body.String())
	}

	// 6. Verify oversized (> 128 MiB) upstream artifact is rejected with 502 before 200 OK.
	srv.storeArtifactToken("oversized-tok", &artifactProxyEntry{
		UpstreamURL:    artSrv.URL + "/dl/oversized",
		ExpectedSHA256: arm64Hex,
		AuthToken:      "oversized-auth",
		AllowLoopback:  true,
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
	})
	overReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/agent/artifacts/oversized-tok", nil)
	overReq.Header.Set("Authorization", "Bearer oversized-auth")
	overResp, err := http.DefaultClient.Do(overReq)
	if err != nil {
		t.Fatalf("GET oversized artifact: %v", err)
	}
	_ = overResp.Body.Close()
	if overResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("oversized artifact status = %d, want 502", overResp.StatusCode)
	}
}

func TestUpgradeAPI_ArtifactProxySecurityAndEdgeCases(t *testing.T) {
	srv, _, _, _ := newTestUpgradeServer(t, "/ops_upg2", ReleaseConfig{})
	httpSrv := httptest.NewServer(srv)
	defer httpSrv.Close()

	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// 1. Method checks on /api/releases/latest and /api/machines/{id}/upgrade and /agent/artifacts/{token}.
	if rec := doReq(t, srv, http.MethodPost, "/ops_upg2/api/releases/latest", nil, authHdr); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /releases/latest = %d, want 405", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodGet, "/ops_upg2/api/machines/m1/upgrade", nil, authHdr); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /machines/m1/upgrade = %d, want 405", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodPost, "/agent/artifacts/tok123", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("POST /agent/artifacts/tok123 = %d, want 404", rec.Code)
	}

	// 2. Expired artifact token returns 404 even with valid Bearer token.
	srv.storeArtifactToken("expired-tok", &artifactProxyEntry{
		UpstreamURL:   "https://example.com/bin",
		AuthToken:     "expired-auth",
		AllowLoopback: false,
		ExpiresAt:     time.Now().UTC().Add(-time.Minute),
	})
	expReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/agent/artifacts/expired-tok", nil)
	expReq.Header.Set("Authorization", "Bearer expired-auth")
	expResp, err := http.DefaultClient.Do(expReq)
	if err != nil {
		t.Fatalf("GET expired token: %v", err)
	}
	_ = expResp.Body.Close()
	if expResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expired token status = %d, want 404", expResp.StatusCode)
	}

	// 3. Upstream redirect to metadata IP or remote plaintext HTTP is blocked with 502.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-metadata":
			http.Redirect(w, r, "https://169.254.169.254/latest/meta-data", http.StatusFound)
		case "/to-http":
			http.Redirect(w, r, "http://evil.example.com/bin", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer redirSrv.Close()

	for _, p := range []string{"/to-metadata", "/to-http"} {
		tokName := "redir-" + strings.TrimPrefix(p, "/")
		srv.storeArtifactToken(tokName, &artifactProxyEntry{
			UpstreamURL:   redirSrv.URL + p,
			AuthToken:     "redir-auth",
			AllowLoopback: true,
			ExpiresAt:     time.Now().UTC().Add(time.Minute),
		})
		req, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/agent/artifacts/"+tokName, nil)
		req.Header.Set("Authorization", "Bearer redir-auth")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("redirect %s status = %d, want 502", p, resp.StatusCode)
		}
	}

	// 4. Verify buildArtifactProxyURL scheme selection (loopback vs reverse-proxied public host).
	rLoop := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/admin/api/machines/m1/upgrade", nil)
	rLoop.Host = "127.0.0.1:8080"
	uLoop, err := buildArtifactProxyURL(rLoop, "tok-a")
	if err != nil || uLoop != "http://127.0.0.1:8080/agent/artifacts/tok-a" {
		t.Fatalf("loopback proxy URL = %q (err=%v)", uLoop, err)
	}

	rProd := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/admin/api/machines/m1/upgrade", nil)
	rProd.Host = "edgelink.example.com"
	rProd.Header.Set("X-Forwarded-Proto", "https")
	uProd, err := buildArtifactProxyURL(rProd, "tok-b")
	if err != nil || uProd != "https://edgelink.example.com/agent/artifacts/tok-b" {
		t.Fatalf("prod proxy URL = %q (err=%v)", uProd, err)
	}

	// 5. Strict X-Forwarded-Host validation rejects query/fragment/path/credential/port spoofing.
	for _, badXFHost := range []string{
		"evil.attacker.com?leak=1",
		"evil.attacker.com#frag",
		"evil.attacker.com/path",
		"evil.attacker.com\\path",
		"user@evil.attacker.com",
		"evil.attacker.com:99999",
		"evil.attacker.com:",
		"evil.attacker.com?",
	} {
		rSpoof := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/admin/api/machines/m1/upgrade", nil)
		rSpoof.Host = "edgelink.example.com"
		rSpoof.Header.Set("X-Forwarded-Proto", "https")
		rSpoof.Header.Set("X-Forwarded-Host", badXFHost)
		gotURL, err := buildArtifactProxyURL(rSpoof, "tok-spoof")
		if err != nil {
			t.Fatalf("buildArtifactProxyURL fallback failed for %q: %v", badXFHost, err)
		}
		if gotURL != "https://edgelink.example.com/agent/artifacts/tok-spoof" || strings.Contains(gotURL, "?leak=1") {
			t.Fatalf("spoofed X-Forwarded-Host %q leaked into %q", badXFHost, gotURL)
		}
	}

	// 6. Verify releaseHTTPClient.Timeout >= artifactProxyFetchTimeout.
	if srv.releaseHTTPClient.Timeout < artifactProxyFetchTimeout {
		t.Fatalf("releaseHTTPClient.Timeout = %v, want >= %v", srv.releaseHTTPClient.Timeout, artifactProxyFetchTimeout)
	}

	// 7. Private, ULA, CGNAT, metadata, and non-loopback-request loopback SSRF rejection on POST /upgrade and redirects.
	srvProd, _, _, _ := newTestUpgradeServer(t, "/ops_upg_ssrf", ReleaseConfig{})
	httpSrvProd := httptest.NewServer(srvProd)
	defer httpSrvProd.Close()

	prodTok, _ := bootstrapAndLogin(t, srvProd)
	prodAuthHdr := map[string]string{"Authorization": "Bearer " + prodTok}

	machRec := doReq(t, srvProd, http.MethodPost, "/ops_upg_ssrf/api/machines", map[string]any{
		"name":   "ssrf-edge",
		"region": "US",
	}, prodAuthHdr)
	if machRec.Code != http.StatusCreated {
		t.Fatalf("create machine = %d: %s", machRec.Code, machRec.Body.String())
	}
	var ssrfMach struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	_ = json.Unmarshal(machRec.Body.Bytes(), &ssrfMach)

	validSHA := strings.Repeat("a", 64)
	for _, badSSRF := range []string{
		"https://10.0.0.1/internal",
		"https://10.0.0.1./internal",
		"https://10.0.0.1../internal",
		"https://172.16.0.1/internal",
		"https://192.168.1.1/internal",
		"https://[fc00::1]/internal",
		"https://[fd12:3456::1]/internal",
		"https://100.64.0.1/internal",
		"https://192.0.0.1/internal",
		"https://198.18.0.1/internal",
		"https://240.0.0.1/internal",
		"https://255.255.255.255/internal",
		"https://224.0.0.1/internal",
		"https://[100::1]/internal",
		"https://169.254.169.254/latest/meta-data",
		"https://169.254.169.254./latest",
		"https://[fe80::1]/internal",
		"https://[::ffff:10.0.0.1]/internal",
		"https://0.0.0.0/internal",
		"https://[::]/internal",
		"https://127.0.0.1/internal",
		"https://127.0.0.1./internal",
		"https://localhost/internal",
		"https://[::1]/internal",
		"http://127.0.0.1/internal",
	} {
		// doReq sends Host: example.com with defaultReleaseAPIBaseURL (non-loopback production request).
		rec := doReq(t, srvProd, http.MethodPost, "/ops_upg_ssrf/api/machines/"+ssrfMach.ID+"/upgrade", map[string]any{
			"download_url":     badSSRF,
			"sha256":           validSHA,
			"proxy_via_center": true,
		}, prodAuthHdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("SSRF download_url %q returned status %d, want 400: %s", badSSRF, rec.Code, rec.Body.String())
		}
	}

	// Even on a local listener, proxy_via_center=false or X-Forwarded-Proto=https + public Host must reject loopback.
	connectFakeAgentForUpgrade(t, httpSrvProd.URL, ssrfMach.Token, "linux", "amd64", func(act protocol.ControlActionPayload) protocol.ControlAckPayload {
		return protocol.ControlAckPayload{RequestID: act.RequestID, Action: act.Action, Success: true}
	})
	waitOnlineDeadline := time.Now().Add(3 * time.Second)
	for !srvProd.isMachineOnline(ssrfMach.ID) {
		if time.Now().After(waitOnlineDeadline) {
			t.Fatal("timed out waiting for ssrf-edge online")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Verify X-Forwarded-Host spoofing on live POST /upgrade never leaks ?leak=1 into dispatched download_url.
	var capturedDispatchedURL string
	machSpoofRec := doReq(t, srvProd, http.MethodPost, "/ops_upg_ssrf/api/machines", map[string]any{
		"name":   "spoof-edge",
		"region": "US",
	}, prodAuthHdr)
	var spoofMach struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	_ = json.Unmarshal(machSpoofRec.Body.Bytes(), &spoofMach)
	connectFakeAgentForUpgrade(t, httpSrvProd.URL, spoofMach.Token, "linux", "amd64", func(act protocol.ControlActionPayload) protocol.ControlAckPayload {
		capturedDispatchedURL = act.Params["download_url"]
		return protocol.ControlAckPayload{RequestID: act.RequestID, Action: act.Action, Success: true}
	})
	waitSpoofDeadline := time.Now().Add(3 * time.Second)
	for !srvProd.isMachineOnline(spoofMach.ID) {
		if time.Now().After(waitSpoofDeadline) {
			t.Fatal("timed out waiting for spoof-edge online")
		}
		time.Sleep(10 * time.Millisecond)
	}
	spoofReq, _ := http.NewRequest(http.MethodPost, httpSrvProd.URL+"/ops_upg_ssrf/api/machines/"+spoofMach.ID+"/upgrade", strings.NewReader(
		fmt.Sprintf(`{"download_url":"https://github.com/2Wgmqra4ZuDMex/EdgeLink/releases/download/v0.4.0/edgelink-agent-linux-amd64","sha256":%q,"proxy_via_center":true}`, validSHA),
	))
	spoofReq.Header.Set("Authorization", "Bearer "+prodTok)
	spoofReq.Header.Set("Content-Type", "application/json")
	spoofReq.Header.Set("X-Forwarded-Host", "evil.attacker.com?leak=1")
	spoofResp, err := http.DefaultClient.Do(spoofReq)
	if err != nil {
		t.Fatalf("POST /upgrade with spoofed X-Forwarded-Host: %v", err)
	}
	_ = spoofResp.Body.Close()
	if spoofResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /upgrade with spoofed X-Forwarded-Host = %d, want 200", spoofResp.StatusCode)
	}
	parsedDispatched, perr := url.Parse(capturedDispatchedURL)
	if perr != nil || strings.Contains(capturedDispatchedURL, "evil.attacker.com") || parsedDispatched.RawQuery != "" {
		t.Fatalf("spoofed X-Forwarded-Host corrupted download_url: %q (err=%v)", capturedDispatchedURL, perr)
	}

	// Reject loopback when X-Forwarded-Proto=https + public Host even on local listener.
	pubLoopReq, _ := http.NewRequest(http.MethodPost, httpSrvProd.URL+"/ops_upg_ssrf/api/machines/"+ssrfMach.ID+"/upgrade", strings.NewReader(
		fmt.Sprintf(`{"download_url":"https://127.0.0.1/internal","sha256":%q,"proxy_via_center":true}`, validSHA),
	))
	pubLoopReq.Host = "edgelink.example.com"
	pubLoopReq.Header.Set("Authorization", "Bearer "+prodTok)
	pubLoopReq.Header.Set("Content-Type", "application/json")
	pubLoopReq.Header.Set("X-Forwarded-Proto", "https")
	pubLoopResp, err := http.DefaultClient.Do(pubLoopReq)
	if err != nil {
		t.Fatalf("POST public-host loopback SSRF: %v", err)
	}
	_ = pubLoopResp.Body.Close()
	if pubLoopResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("public-host loopback SSRF = %d, want 400", pubLoopResp.StatusCode)
	}

	// Upstream redirects to RFC1918, trailing-dot IPs, ULA, CGNAT, benchmarking/reserved/broadcast, and non-permitted loopback must return 502 before dialing.
	redirSSRF := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-rfc1918":
			http.Redirect(w, r, "https://10.0.0.1/secret", http.StatusFound)
		case "/to-trailing-dot":
			http.Redirect(w, r, "https://10.0.0.1./secret", http.StatusFound)
		case "/to-trailing-metadata":
			http.Redirect(w, r, "https://169.254.169.254./latest", http.StatusFound)
		case "/to-172":
			http.Redirect(w, r, "https://172.16.0.1/secret", http.StatusFound)
		case "/to-192":
			http.Redirect(w, r, "https://192.168.1.1/secret", http.StatusFound)
		case "/to-ula":
			http.Redirect(w, r, "https://[fc00::1]/secret", http.StatusFound)
		case "/to-cgnat":
			http.Redirect(w, r, "https://100.64.0.1/secret", http.StatusFound)
		case "/to-bench":
			http.Redirect(w, r, "https://198.18.0.1/secret", http.StatusFound)
		case "/to-reserved":
			http.Redirect(w, r, "https://240.0.0.1/secret", http.StatusFound)
		case "/to-broadcast":
			http.Redirect(w, r, "https://255.255.255.255/secret", http.StatusFound)
		case "/to-loopback":
			http.Redirect(w, r, "https://127.0.0.1:1/secret", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer redirSSRF.Close()

	for _, p := range []string{"/to-rfc1918", "/to-trailing-dot", "/to-trailing-metadata", "/to-172", "/to-192", "/to-ula", "/to-cgnat", "/to-bench", "/to-reserved", "/to-broadcast"} {
		tokName := "ssrf-redir-" + strings.TrimPrefix(p, "/")
		srv.storeArtifactToken(tokName, &artifactProxyEntry{
			UpstreamURL:   redirSSRF.URL + p,
			AuthToken:     "redir-ssrf-auth",
			AllowLoopback: true,
			ExpiresAt:     time.Now().UTC().Add(time.Minute),
		})
		req, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/agent/artifacts/"+tokName, nil)
		req.Header.Set("Authorization", "Bearer redir-ssrf-auth")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "redirect blocked") {
			t.Fatalf("redirect %s status=%d body=%q, want 502 with redirect blocked", p, resp.StatusCode, string(body))
		}
	}

	// Default DialContext also blocks loopback when AllowLoopback=false.
	srv.storeArtifactToken("ssrf-dial-loopback", &artifactProxyEntry{
		UpstreamURL:   redirSSRF.URL + "/to-loopback",
		AuthToken:     "redir-ssrf-auth",
		AllowLoopback: false,
		ExpiresAt:     time.Now().UTC().Add(time.Minute),
	})
	dialLoopReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/agent/artifacts/ssrf-dial-loopback", nil)
	dialLoopReq.Header.Set("Authorization", "Bearer redir-ssrf-auth")
	dialLoopResp, err := http.DefaultClient.Do(dialLoopReq)
	if err != nil {
		t.Fatalf("GET ssrf-dial-loopback: %v", err)
	}
	dialLoopBody, _ := io.ReadAll(dialLoopResp.Body)
	_ = dialLoopResp.Body.Close()
	if dialLoopResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(dialLoopBody), "forbidden") {
		t.Fatalf("dial loopback status=%d body=%q, want 502 with forbidden", dialLoopResp.StatusCode, string(dialLoopBody))
	}

	// Redirect from external HTTPS URL to loopback must be blocked in CheckRedirect when AllowLoopback=false.
	srvExtRedir, _, _, _ := newTestUpgradeServer(t, "/ops_upg_redir", ReleaseConfig{
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "releases.example.com" {
					return &http.Response{
						StatusCode: http.StatusFound,
						Header:     http.Header{"Location": []string{"https://127.0.0.1:1/secret"}},
						Body:       http.NoBody,
						Request:    req,
					}, nil
				}
				return nil, fmt.Errorf("unexpected dial to %s", req.URL.String())
			}),
		},
	})
	httpSrvExtRedir := httptest.NewServer(srvExtRedir)
	defer httpSrvExtRedir.Close()
	srvExtRedir.storeArtifactToken("ext-to-loopback", &artifactProxyEntry{
		UpstreamURL:   "https://releases.example.com/agent",
		AuthToken:     "ext-redir-auth",
		AllowLoopback: false,
		ExpiresAt:     time.Now().UTC().Add(time.Minute),
	})
	extRedirReq, _ := http.NewRequest(http.MethodGet, httpSrvExtRedir.URL+"/agent/artifacts/ext-to-loopback", nil)
	extRedirReq.Header.Set("Authorization", "Bearer ext-redir-auth")
	extRedirResp, err := http.DefaultClient.Do(extRedirReq)
	if err != nil {
		t.Fatalf("GET ext-to-loopback: %v", err)
	}
	extRedirBody, _ := io.ReadAll(extRedirResp.Body)
	_ = extRedirResp.Body.Close()
	if extRedirResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(extRedirBody), "redirect blocked") {
		t.Fatalf("external->loopback redirect status=%d body=%q, want 502 with redirect blocked", extRedirResp.StatusCode, string(extRedirBody))
	}

	// 8. Chunked 0-byte and chunked >128 MiB upstreams (without Content-Length) must return 502, never 200.
	chunkedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		switch r.URL.Path {
		case "/chunked-empty":
			w.WriteHeader(http.StatusOK)
			if flusher != nil {
				flusher.Flush()
			}
		case "/chunked-overflow":
			w.WriteHeader(http.StatusOK)
			if flusher != nil {
				flusher.Flush()
			}
			chunk := make([]byte, 1<<20) // 1 MiB
			for i := 0; i < 128; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			_, _ = w.Write(make([]byte, 4096))
		default:
			http.NotFound(w, r)
		}
	}))
	defer chunkedSrv.Close()

	srv.storeArtifactToken("chunked-zero-tok", &artifactProxyEntry{
		UpstreamURL:   chunkedSrv.URL + "/chunked-empty",
		AuthToken:     "chunked-auth",
		AllowLoopback: true,
		ExpiresAt:     time.Now().UTC().Add(time.Minute),
	})
	zeroReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/agent/artifacts/chunked-zero-tok", nil)
	zeroReq.Header.Set("Authorization", "Bearer chunked-auth")
	zeroResp, err := http.DefaultClient.Do(zeroReq)
	if err != nil {
		t.Fatalf("GET chunked-empty: %v", err)
	}
	_ = zeroResp.Body.Close()
	if zeroResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("chunked 0-byte upstream status = %d, want 502", zeroResp.StatusCode)
	}

	srv.storeArtifactToken("chunked-over-tok", &artifactProxyEntry{
		UpstreamURL:   chunkedSrv.URL + "/chunked-overflow",
		AuthToken:     "chunked-auth",
		AllowLoopback: true,
		ExpiresAt:     time.Now().UTC().Add(time.Minute),
	})
	overChunkReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/agent/artifacts/chunked-over-tok", nil)
	overChunkReq.Header.Set("Authorization", "Bearer chunked-auth")
	overChunkResp, err := http.DefaultClient.Do(overChunkReq)
	if err != nil {
		t.Fatalf("GET chunked-overflow: %v", err)
	}
	_ = overChunkResp.Body.Close()
	if overChunkResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("chunked >128MiB upstream status = %d, want 502", overChunkResp.StatusCode)
	}

	// 9. Proxy SHA-256 mismatch returns 502 before streaming 200 OK.
	mismatchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tampered-binary-bytes"))
	}))
	defer mismatchSrv.Close()
	srv.storeArtifactToken("sha-mismatch-tok", &artifactProxyEntry{
		UpstreamURL:    mismatchSrv.URL + "/bin",
		ExpectedSHA256: strings.Repeat("e", 64),
		AuthToken:      "sha-mismatch-auth",
		AllowLoopback:  true,
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
	})
	shaBadReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/agent/artifacts/sha-mismatch-tok", nil)
	shaBadReq.Header.Set("Authorization", "Bearer sha-mismatch-auth")
	shaBadResp, err := http.DefaultClient.Do(shaBadReq)
	if err != nil {
		t.Fatalf("GET sha-mismatch-tok: %v", err)
	}
	shaBadBody, _ := io.ReadAll(shaBadResp.Body)
	_ = shaBadResp.Body.Close()
	if shaBadResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(shaBadBody), "sha256 mismatch") {
		t.Fatalf("proxy sha256 mismatch status=%d body=%q, want 502", shaBadResp.StatusCode, string(shaBadBody))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
