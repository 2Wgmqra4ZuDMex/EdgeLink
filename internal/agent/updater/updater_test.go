package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testBinaries struct {
	goodBytes []byte
	goodSHA   string
	badBytes  []byte
	badSHA    string
	wrongOut  []byte
	wrongSHA  string
}

var (
	builtBinsOnce sync.Once
	builtBinsDir  string
	builtBins     testBinaries
	builtBinsErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if builtBinsDir != "" {
		_ = os.RemoveAll(builtBinsDir)
	}
	os.Exit(code)
}

func buildTestBinaries(t *testing.T) testBinaries {
	t.Helper()
	builtBinsOnce.Do(func() {
		tmpDir, err := os.MkdirTemp("", "edgelink-updater-testbins-*")
		if err != nil {
			builtBinsErr = err
			return
		}
		builtBinsDir = tmpDir
		// Compile standalone mini Go binaries so tests execute natively on both Windows and Linux.
		exeSuffix := ""
		if runtime.GOOS == "windows" {
			exeSuffix = ".exe"
		}

		compile := func(name, src string) ([]byte, string, error) {
			srcPath := filepath.Join(tmpDir, name+".go")
			binPath := filepath.Join(tmpDir, name+exeSuffix)
			if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
				return nil, "", err
			}
			cmd := exec.Command("go", "build", "-o", binPath, srcPath)
			if out, err := cmd.CombinedOutput(); err != nil {
				return nil, "", fmt.Errorf("compile %s: %w (%s)", name, err, string(out))
			}
			b, err := os.ReadFile(binPath)
			if err != nil {
				return nil, "", err
			}
			sum := sha256.Sum256(b)
			return b, hex.EncodeToString(sum[:]), nil
		}

		builtBins.goodBytes, builtBins.goodSHA, builtBinsErr = compile("good_agent", `package main
import (
	"flag"
	"fmt"
)
func main() {
	v := flag.Bool("version", false, "")
	flag.Parse()
	if *v {
		fmt.Println("edgelink-agent v0.4.0-test")
	}
}
`)
		if builtBinsErr != nil {
			return
		}

		builtBins.badBytes, builtBins.badSHA, builtBinsErr = compile("bad_agent", `package main
import (
	"fmt"
	"os"
)
func main() {
	fmt.Fprintln(os.Stderr, "corrupt binary")
	os.Exit(1)
}
`)
		if builtBinsErr != nil {
			return
		}

		builtBins.wrongOut, builtBins.wrongSHA, builtBinsErr = compile("wrong_out_agent", `package main
import "fmt"
func main() {
	fmt.Println("unrelated-binary v1.0")
}
`)
	})
	if builtBinsErr != nil {
		t.Fatalf("buildTestBinaries: %v", builtBinsErr)
	}
	return builtBins
}

func seedTargetBinary(t *testing.T) (targetPath string, oldBytes []byte) {
	t.Helper()
	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	targetPath = filepath.Join(t.TempDir(), "edgelink-agent"+exeSuffix)
	oldBytes = []byte("old-binary-bytes-v0.3.0")
	if err := os.WriteFile(targetPath, oldBytes, 0o755); err != nil {
		t.Fatalf("seedTargetBinary: %v", err)
	}
	return targetPath, oldBytes
}

func TestUpdater_EnforcesSHA256SmokeCheckAndRollback(t *testing.T) {
	bins := buildTestBinaries(t)

	t.Run("rejects empty or invalid sha256 before network IO", func(t *testing.T) {
		targetPath, oldBytes := seedTargetBinary(t)
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write(bins.goodBytes)
		}))
		defer srv.Close()

		var restarts atomic.Int32
		u, err := NewHostUpdater(HostConfig{
			TargetPath:            targetPath,
			AllowInsecureLoopback: true,
			OnRestart:             func() { restarts.Add(1) },
		})
		if err != nil {
			t.Fatalf("NewHostUpdater: %v", err)
		}

		for _, badSHA := range []string{"", "abc123", strings.Repeat("z", 64)} {
			if _, err := u.Upgrade(context.Background(), UpgradeRequest{
				TargetVersion: "v0.4.0",
				DownloadURL:   srv.URL + "/agent",
				SHA256:        badSHA,
			}); err == nil {
				t.Fatalf("expected error for invalid sha256 %q", badSHA)
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("expected zero network requests for invalid sha256, got %d", hits.Load())
		}
		if restarts.Load() != 0 {
			t.Fatalf("OnRestart must not run on invalid sha256")
		}
		got, _ := os.ReadFile(targetPath)
		if string(got) != string(oldBytes) {
			t.Fatalf("target binary mutated on rejected sha256")
		}
	})

	t.Run("rejects sha256 mismatch and leaves target untouched", func(t *testing.T) {
		targetPath, oldBytes := seedTargetBinary(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(bins.goodBytes)
		}))
		defer srv.Close()

		u, err := NewHostUpdater(HostConfig{
			TargetPath:            targetPath,
			AllowInsecureLoopback: true,
		})
		if err != nil {
			t.Fatalf("NewHostUpdater: %v", err)
		}

		wrongDigest := strings.Repeat("0", 64)
		_, err = u.Upgrade(context.Background(), UpgradeRequest{
			TargetVersion: "v0.4.0",
			DownloadURL:   srv.URL + "/agent",
			SHA256:        wrongDigest,
		})
		if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Fatalf("expected sha256 mismatch error, got %v", err)
		}
		got, _ := os.ReadFile(targetPath)
		if string(got) != string(oldBytes) {
			t.Fatalf("target binary modified on sha256 mismatch")
		}
		if _, err := os.Stat(targetPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no .bak file on sha256 mismatch, stat err = %v", err)
		}
	})

	t.Run("rejects failed -version smoke check", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body []byte
			sha  string
		}{
			{name: "exit non-zero", body: bins.badBytes, sha: bins.badSHA},
			{name: "missing edgelink-agent token", body: bins.wrongOut, sha: bins.wrongSHA},
		} {
			t.Run(tc.name, func(t *testing.T) {
				targetPath, oldBytes := seedTargetBinary(t)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = w.Write(tc.body)
				}))
				defer srv.Close()

				u, err := NewHostUpdater(HostConfig{
					TargetPath:            targetPath,
					AllowInsecureLoopback: true,
				})
				if err != nil {
					t.Fatalf("NewHostUpdater: %v", err)
				}
				if _, err := u.Upgrade(context.Background(), UpgradeRequest{
					TargetVersion: "v0.4.0",
					DownloadURL:   srv.URL + "/agent",
					SHA256:        tc.sha,
				}); err == nil {
					t.Fatalf("expected smoke test failure for %s", tc.name)
				}
				got, _ := os.ReadFile(targetPath)
				if string(got) != string(oldBytes) {
					t.Fatalf("target binary modified after failed smoke check")
				}
				if _, err := os.Stat(targetPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected no .bak file after failed smoke check")
				}
			})
		}
	})

	t.Run("rolls back from .bak when final rename fails", func(t *testing.T) {
		targetPath, oldBytes := seedTargetBinary(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(bins.goodBytes)
		}))
		defer srv.Close()

		u, err := NewHostUpdater(HostConfig{
			TargetPath:            targetPath,
			AllowInsecureLoopback: true,
		})
		if err != nil {
			t.Fatalf("NewHostUpdater: %v", err)
		}

		var renameCalls int
		u.renameFn = func(src, dst string) error {
			renameCalls++
			if renameCalls == 2 {
				return errors.New("simulated swap failure")
			}
			return renameAtomic(src, dst)
		}

		_, err = u.Upgrade(context.Background(), UpgradeRequest{
			TargetVersion: "v0.4.0",
			DownloadURL:   srv.URL + "/agent",
			SHA256:        bins.goodSHA,
		})
		if err == nil || !strings.Contains(err.Error(), "rolled back") {
			t.Fatalf("expected rolled back error, got %v", err)
		}
		got, err := os.ReadFile(targetPath)
		if err != nil {
			t.Fatalf("ReadFile after rollback: %v", err)
		}
		if string(got) != string(oldBytes) {
			t.Fatalf("target binary not restored after rollback: got %q, want %q", string(got), string(oldBytes))
		}
	})

	t.Run("happy path swaps binary, creates .bak, and schedules single restart", func(t *testing.T) {
		targetPath, oldBytes := seedTargetBinary(t)
		var gotAuth string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			_, _ = w.Write(bins.goodBytes)
		}))
		defer srv.Close()

		var restarts atomic.Int32
		restartedCh := make(chan struct{}, 2)
		u, err := NewHostUpdater(HostConfig{
			TargetPath:            targetPath,
			AllowInsecureLoopback: true,
			HTTPClient:            srv.Client(),
			RestartDelay:          25 * time.Millisecond,
			OnRestart: func() {
				restarts.Add(1)
				restartedCh <- struct{}{}
			},
		})
		if err != nil {
			t.Fatalf("NewHostUpdater: %v", err)
		}

		res, err := u.Upgrade(context.Background(), UpgradeRequest{
			TargetVersion: "v0.4.0-test",
			DownloadURL:   srv.URL + "/agent/artifacts/tok-1",
			SHA256:        strings.ToUpper(bins.goodSHA),
			AuthToken:     "secret-artifact-token",
		})
		if err != nil {
			t.Fatalf("Upgrade: %v", err)
		}
		if gotAuth != "Bearer secret-artifact-token" {
			t.Fatalf("Authorization = %q, want Bearer secret-artifact-token", gotAuth)
		}
		if res.SHA256 != bins.goodSHA || res.Bytes != int64(len(bins.goodBytes)) {
			t.Fatalf("unexpected UpgradeResult: %+v", res)
		}
		if !strings.Contains(res.SmokeOutput, "edgelink-agent") {
			t.Fatalf("SmokeOutput = %q, expected edgelink-agent", res.SmokeOutput)
		}
		if !res.RestartPending {
			t.Fatalf("expected RestartPending=true")
		}
		if restarts.Load() != 0 {
			t.Fatalf("OnRestart must NOT run before ScheduleRestart()")
		}

		installed, err := os.ReadFile(targetPath)
		if err != nil {
			t.Fatalf("ReadFile target: %v", err)
		}
		if string(installed) != string(bins.goodBytes) {
			t.Fatalf("target binary bytes mismatch")
		}
		bak, err := os.ReadFile(targetPath + ".bak")
		if err != nil {
			t.Fatalf("ReadFile .bak: %v", err)
		}
		if string(bak) != string(oldBytes) {
			t.Fatalf(".bak bytes = %q, want %q", string(bak), string(oldBytes))
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(targetPath)
			if err != nil {
				t.Fatalf("Stat target: %v", err)
			}
			if info.Mode().Perm()&0o111 == 0 {
				t.Fatalf("expected executable permissions on target, got %o", info.Mode().Perm())
			}
		}

		u.ScheduleRestart()
		u.ScheduleRestart()
		select {
		case <-restartedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for OnRestart callback")
		}
		time.Sleep(50 * time.Millisecond)
		if restarts.Load() != 1 {
			t.Fatalf("expected OnRestart called exactly once, got %d", restarts.Load())
		}
	})
}

func TestUpdater_URLRedirectAndSizeBounds(t *testing.T) {
	bins := buildTestBinaries(t)

	t.Run("URL policy and ServerURL origin allowance", func(t *testing.T) {
		targetPath, _ := seedTargetBinary(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(bins.goodBytes)
		}))
		defer srv.Close()

		uStrict, err := NewHostUpdater(HostConfig{
			TargetPath: targetPath,
			ServerURL:  "https://center.example.com",
		})
		if err != nil {
			t.Fatalf("NewHostUpdater strict: %v", err)
		}
		for _, badURL := range []string{
			"",
			"http://evil.example.com/edgelink-agent",
			"file:///etc/passwd",
			"ftp://example.com/agent",
			"https://user:pass@example.com/agent",
			srv.URL + "/agent", // loopback rejected when AllowInsecureLoopback=false and ServerURL differs
		} {
			if _, err := uStrict.Upgrade(context.Background(), UpgradeRequest{
				TargetVersion: "v0.4.0",
				DownloadURL:   badURL,
				SHA256:        bins.goodSHA,
			}); err == nil {
				t.Fatalf("expected URL %q to be rejected by strict updater", badURL)
			}
		}

		// Loopback allowed by AllowInsecureLoopback still rejects external http://.
		uLoop, err := NewHostUpdater(HostConfig{
			TargetPath:            targetPath,
			AllowInsecureLoopback: true,
		})
		if err != nil {
			t.Fatalf("NewHostUpdater loopback: %v", err)
		}
		if _, err := uLoop.Upgrade(context.Background(), UpgradeRequest{
			TargetVersion: "v0.4.0",
			DownloadURL:   "http://evil.example.com/edgelink-agent",
			SHA256:        bins.goodSHA,
		}); err == nil {
			t.Fatal("expected external http:// to be rejected even when AllowInsecureLoopback=true")
		}

		// ServerURL matching ws://127.0.0.1:<port>/agent/ws allows http://127.0.0.1:<port>/agent/artifacts/...
		wsServerURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/agent/ws"
		uOrigin, err := NewHostUpdater(HostConfig{
			TargetPath: targetPath,
			ServerURL:  wsServerURL,
		})
		if err != nil {
			t.Fatalf("NewHostUpdater origin: %v", err)
		}
		if _, err := uOrigin.Upgrade(context.Background(), UpgradeRequest{
			TargetVersion: "v0.4.0",
			DownloadURL:   srv.URL + "/agent/artifacts/tok",
			SHA256:        bins.goodSHA,
		}); err != nil {
			t.Fatalf("expected matching ServerURL origin download to succeed, got %v", err)
		}
	})

	t.Run("CheckRedirect blocks HTTPS downgrade and strips cross-origin auth", func(t *testing.T) {
		targetPath, oldBytes := seedTargetBinary(t)

		insecureTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(bins.goodBytes)
		}))
		defer insecureTarget.Close()

		downgradeTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, insecureTarget.URL+"/bin", http.StatusFound)
		}))
		defer downgradeTLS.Close()

		u, err := NewHostUpdater(HostConfig{
			TargetPath: targetPath,
			ServerURL:  downgradeTLS.URL,
			HTTPClient: downgradeTLS.Client(),
		})
		if err != nil {
			t.Fatalf("NewHostUpdater: %v", err)
		}
		if _, err := u.Upgrade(context.Background(), UpgradeRequest{
			TargetVersion: "v0.4.0",
			DownloadURL:   downgradeTLS.URL + "/start",
			SHA256:        bins.goodSHA,
		}); err == nil || !strings.Contains(err.Error(), "redirect blocked") {
			t.Fatalf("expected redirect downgrade rejection, got %v", err)
		}
		got, _ := os.ReadFile(targetPath)
		if string(got) != string(oldBytes) {
			t.Fatalf("target binary modified on blocked redirect")
		}

		// Cross-origin HTTPS redirect must strip Authorization header.
		var authOnDest string
		destTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authOnDest = r.Header.Get("Authorization")
			_, _ = w.Write(bins.goodBytes)
		}))
		defer destTLS.Close()

		srcTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, destTLS.URL+"/bin", http.StatusFound)
		}))
		defer srcTLS.Close()

		// Both httptest TLS servers trust their own cert; route via custom transport trusting both or same server with diff port.
		// Verify directly via u2.checkRedirect unit invocation as well as transport-agnostic check:
		u2, err := NewHostUpdater(HostConfig{
			TargetPath:            targetPath,
			AllowInsecureLoopback: true,
			HTTPClient:            destTLS.Client(),
		})
		if err != nil {
			t.Fatalf("NewHostUpdater u2: %v", err)
		}
		reqNext, _ := http.NewRequest(http.MethodGet, destTLS.URL+"/bin", nil)
		reqNext.Header.Set("Authorization", "Bearer top-secret")
		reqInit, _ := http.NewRequest(http.MethodGet, srcTLS.URL+"/start", nil)
		if err := u2.checkRedirect(reqNext, []*http.Request{reqInit}); err != nil {
			t.Fatalf("checkRedirect cross-origin HTTPS unexpected err: %v", err)
		}
		if reqNext.Header.Get("Authorization") != "" {
			t.Fatalf("expected Authorization stripped on cross-origin redirect, got %q", reqNext.Header.Get("Authorization"))
		}
		_ = authOnDest
	})

	t.Run("rejects oversized Content-Length and oversized chunked body", func(t *testing.T) {
		targetPath, oldBytes := seedTargetBinary(t)

		srvContentLen := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(2048))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(make([]byte, 2048))
		}))
		defer srvContentLen.Close()

		srvChunked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			chunk := make([]byte, 600)
			for i := 0; i < 3; i++ {
				_, _ = w.Write(chunk)
				if flusher != nil {
					flusher.Flush()
				}
			}
		}))
		defer srvChunked.Close()

		u, err := NewHostUpdater(HostConfig{
			TargetPath:            targetPath,
			AllowInsecureLoopback: true,
			MaxBytes:              1024,
		})
		if err != nil {
			t.Fatalf("NewHostUpdater: %v", err)
		}

		for _, uStr := range []string{srvContentLen.URL + "/a", srvChunked.URL + "/b"} {
			if _, err := u.Upgrade(context.Background(), UpgradeRequest{
				TargetVersion: "v0.4.0",
				DownloadURL:   uStr,
				SHA256:        bins.goodSHA,
			}); err == nil || !strings.Contains(err.Error(), "exceeds max") {
				t.Fatalf("expected size limit error for %s, got %v", uStr, err)
			}
		}
		got, _ := os.ReadFile(targetPath)
		if string(got) != string(oldBytes) {
			t.Fatalf("target binary modified on oversized download")
		}
	})

	t.Run("blocks metadata, private, ULA, CGNAT, and unexpected loopback SSRF before dialing", func(t *testing.T) {
		targetPath, oldBytes := seedTargetBinary(t)

		uStrict, err := NewHostUpdater(HostConfig{
			TargetPath: targetPath,
			ServerURL:  "https://center.example.com",
		})
		if err != nil {
			t.Fatalf("NewHostUpdater strict: %v", err)
		}

		// Even with AllowInsecureLoopback=true, private/CGNAT/ULA/metadata/unspecified IPs must be rejected before dialing.
		uLoop, err := NewHostUpdater(HostConfig{
			TargetPath:            targetPath,
			AllowInsecureLoopback: true,
		})
		if err != nil {
			t.Fatalf("NewHostUpdater loop: %v", err)
		}

		alwaysBlocked := []string{
			"https://169.254.169.254/latest/meta-data",
			"https://169.254.169.254./latest",
			"https://10.0.0.1/internal",
			"https://10.0.0.1./internal",
			"https://10.0.0.1../internal",
			"https://172.16.0.1/internal",
			"https://192.168.1.1/internal",
			"https://100.64.0.1/internal",
			"https://192.0.0.1/internal",
			"https://198.18.0.1/internal",
			"https://240.0.0.1/internal",
			"https://255.255.255.255/internal",
			"https://224.0.0.1/internal",
			"https://[fc00::1]/internal",
			"https://[fd00::1]/internal",
			"https://[fe80::1]/internal",
			"https://[100::1]/internal",
			"https://[::ffff:10.0.0.1]/internal",
			"https://[::ffff:169.254.169.254]/internal",
			"https://0.0.0.0/internal",
			"https://[::]/internal",
		}
		for _, rawURL := range alwaysBlocked {
			for _, u := range []*HostUpdater{uStrict, uLoop} {
				_, err := u.Upgrade(context.Background(), UpgradeRequest{
					TargetVersion: "v0.4.0",
					DownloadURL:   rawURL,
					SHA256:        bins.goodSHA,
				})
				if err == nil || !strings.Contains(err.Error(), "forbidden") {
					t.Fatalf("expected forbidden URL error for %q, got %v", rawURL, err)
				}
			}
		}

		// Loopback over https:// or http:// must be blocked when AllowInsecureLoopback=false and origin differs.
		for _, loopURL := range []string{
			"https://127.0.0.1/agent",
			"https://localhost/agent",
			"https://[::1]/agent",
			"http://127.0.0.1/agent",
		} {
			_, err := uStrict.Upgrade(context.Background(), UpgradeRequest{
				TargetVersion: "v0.4.0",
				DownloadURL:   loopURL,
				SHA256:        bins.goodSHA,
			})
			if err == nil || !strings.Contains(err.Error(), "forbidden") {
				t.Fatalf("expected loopback %q to be forbidden on strict updater, got %v", loopURL, err)
			}
		}

		// Redirects to private/metadata/CGNAT/ULA/trailing-dot/benchmarking/reserved IPs must be blocked in CheckRedirect before dialing.
		for _, redirTarget := range []string{
			"https://169.254.169.254/latest/meta-data",
			"https://169.254.169.254./latest",
			"https://10.0.0.1/internal",
			"https://10.0.0.1./secret",
			"https://100.64.0.1/internal",
			"https://198.18.0.1/internal",
			"https://240.0.0.1/internal",
			"https://255.255.255.255/internal",
			"https://[fc00::1]/internal",
		} {
			redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, redirTarget, http.StatusFound)
			}))
			uRedir, err := NewHostUpdater(HostConfig{
				TargetPath: targetPath,
				ServerURL:  redirSrv.URL,
				HTTPClient: redirSrv.Client(),
			})
			if err != nil {
				redirSrv.Close()
				t.Fatalf("NewHostUpdater redir: %v", err)
			}
			_, err = uRedir.Upgrade(context.Background(), UpgradeRequest{
				TargetVersion: "v0.4.0",
				DownloadURL:   redirSrv.URL + "/start",
				SHA256:        bins.goodSHA,
			})
			redirSrv.Close()
			if err == nil || !strings.Contains(err.Error(), "redirect blocked") {
				t.Fatalf("expected redirect to %q blocked, got %v", redirTarget, err)
			}
		}

		// External HTTPS URL cannot redirect to loopback even if ServerURL is loopback.
		extReq, _ := http.NewRequest(http.MethodGet, "https://releases.example.com/agent", nil)
		loopNext, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:8080/agent", nil)
		uWithLoopServer, err := NewHostUpdater(HostConfig{
			TargetPath: targetPath,
			ServerURL:  "http://127.0.0.1:8080",
		})
		if err != nil {
			t.Fatalf("NewHostUpdater uWithLoopServer: %v", err)
		}
		if err := uWithLoopServer.checkRedirect(loopNext, []*http.Request{extReq}); err == nil || !strings.Contains(err.Error(), "redirect blocked") {
			t.Fatalf("expected external->loopback redirect blocked, got %v", err)
		}

		// Default DialContext (HTTPClient == nil) must block dialing loopback/private/trailing-dot/non-global resolved IPs.
		dialFn := uStrict.ssrfSafeDialContext()
		for _, badDialAddr := range []string{
			"127.0.0.1:443",
			"169.254.169.254:443",
			"169.254.169.254.:443",
			"10.0.0.1.:443",
			"198.18.0.1:443",
			"240.0.0.1:443",
			"255.255.255.255:443",
		} {
			if _, err := dialFn(context.Background(), "tcp", badDialAddr); err == nil || !strings.Contains(err.Error(), "forbidden") {
				t.Fatalf("expected DialContext to block %s on strict updater, got %v", badDialAddr, err)
			}
		}

		// Public IPs must remain permitted by validateUpgradeHost.
		for _, pubHost := range []string{"1.1.1.1", "140.82.112.3", "2606:4700::1"} {
			if err := validateUpgradeHost(pubHost, false); err != nil {
				t.Fatalf("expected public host %q to be allowed, got %v", pubHost, err)
			}
		}

		got, _ := os.ReadFile(targetPath)
		if string(got) != string(oldBytes) {
			t.Fatalf("target binary modified during SSRF rejection tests")
		}
	})
}

func TestUpdater_PrivateAndCGNATOriginAllowance(t *testing.T) {
	targetPath, _ := seedTargetBinary(t)

	for _, tc := range []struct {
		name         string
		serverURL    string
		goodURL      string
		badSameHost  string
		badOtherHost string
		badMeta      string
	}{
		{
			name:         "rfc1918_10_http",
			serverURL:    "http://10.20.30.40:8080",
			goodURL:      "http://10.20.30.40:8080/agent/artifacts/tok-1",
			badSameHost:  "http://10.20.30.40:9090/agent/artifacts/tok-1",
			badOtherHost: "http://10.20.30.41:8080/agent/artifacts/tok-1",
			badMeta:      "http://169.254.169.254/latest/meta-data",
		},
		{
			name:         "rfc1918_192_168_http",
			serverURL:    "ws://192.168.1.201:65092/agent/ws",
			goodURL:      "http://192.168.1.201:65092/agent/artifacts/tok-2",
			badSameHost:  "https://192.168.1.201:65092/agent/artifacts/tok-2",
			badOtherHost: "http://192.168.1.202:65092/agent/artifacts/tok-2",
			badMeta:      "https://169.254.169.254/latest/meta-data",
		},
		{
			name:         "cgnat_100_64_https",
			serverURL:    "https://100.64.0.10:8443",
			goodURL:      "https://100.64.0.10:8443/agent/artifacts/tok-3",
			badSameHost:  "http://100.64.0.10:8443/agent/artifacts/tok-3",
			badOtherHost: "https://100.64.0.11:8443/agent/artifacts/tok-3",
			badMeta:      "https://169.254.169.254/latest/meta-data",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := NewHostUpdater(HostConfig{
				TargetPath: targetPath,
				ServerURL:  tc.serverURL,
			})
			if err != nil {
				t.Fatalf("NewHostUpdater: %v", err)
			}
			if _, err := u.validateDownloadURL(tc.goodURL); err != nil {
				t.Fatalf("expected same-origin private/CGNAT URL %q to be allowed, got %v", tc.goodURL, err)
			}
			for _, bad := range []string{tc.badSameHost, tc.badOtherHost, tc.badMeta} {
				if _, err := u.validateDownloadURL(bad); err == nil {
					t.Fatalf("expected non-origin/metadata URL %q to be rejected", bad)
				}
			}
		})
	}

	// Hostname ServerURL resolving to RFC1918/CGNAT IP passes ssrfSafeDialContext ONLY for matching origin host+port,
	// and NEVER for 169.254.169.254 or non-origin hosts.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())

	uHost, err := NewHostUpdater(HostConfig{
		TargetPath: targetPath,
		ServerURL:  "http://center.internal:" + portStr,
	})
	if err != nil {
		t.Fatalf("NewHostUpdater: %v", err)
	}

	// 1. Metadata 169.254.169.254 must remain blocked even if ServerURL itself is link-local.
	uMeta, err := NewHostUpdater(HostConfig{
		TargetPath: targetPath,
		ServerURL:  "http://169.254.169.254:80",
	})
	if err != nil {
		t.Fatalf("NewHostUpdater meta: %v", err)
	}
	if _, err := uMeta.validateDownloadURL("http://169.254.169.254:80/agent/artifacts/tok"); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected 169.254.169.254 always forbidden even when matching ServerURL, got %v", err)
	}
	if _, err := uMeta.ssrfSafeDialContext()(context.Background(), "tcp", "169.254.169.254:80"); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected DialContext to forbid 169.254.169.254 even when matching ServerURL, got %v", err)
	}

	// 2. Hostname resolving to 10.20.30.40 vs 169.254.169.254 in ssrfSafeDialContext.
	uHost.lookupNetIP = func(_ context.Context, _ string, host string) ([]netip.Addr, error) {
		switch host {
		case "center.internal":
			return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
		case "evil-meta.internal":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		default:
			return []netip.Addr{netip.MustParseAddr("10.20.30.41")}, nil
		}
	}
	dialFn := uHost.ssrfSafeDialContext()

	if _, err := dialFn(context.Background(), "tcp", "evil-meta.internal:"+portStr); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected resolved 169.254.169.254 forbidden, got %v", err)
	}
	if _, err := dialFn(context.Background(), "tcp", "other.internal:"+portStr); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected non-origin resolved 10.20.30.41 forbidden, got %v", err)
	}
	if _, err := dialFn(context.Background(), "tcp", "center.internal:9999"); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected wrong-port 10.20.30.40:9999 forbidden, got %v", err)
	}
	// Matching origin host+port passes SSRF IP check (may fail TCP connect in test since 10.20.30.40 is unroutable,
	// but must NOT fail with "forbidden").
	ctxDial, cancelDial := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelDial()
	if _, err := dialFn(ctxDial, "tcp", "center.internal:"+portStr); err != nil && strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected origin host+port center.internal:%s (10.20.30.40) not to be rejected as forbidden, got %v", portStr, err)
	}

	// 3. External HTTPS URL cannot redirect to private ServerURL origin.
	extReq, _ := http.NewRequest(http.MethodGet, "https://releases.example.com/agent", nil)
	privNext, _ := http.NewRequest(http.MethodGet, "http://center.internal:"+portStr+"/agent", nil)
	if err := uHost.checkRedirect(privNext, []*http.Request{extReq}); err == nil || !strings.Contains(err.Error(), "redirect blocked") {
		t.Fatalf("expected external->private-origin redirect blocked, got %v", err)
	}
}
