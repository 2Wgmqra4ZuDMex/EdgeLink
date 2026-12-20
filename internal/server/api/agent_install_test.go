package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	testInstallOrigin = "https://panel.example.com"
	testInstallToken  = "0123456789abcdef0123456789abcdef"
	testInstallRepo   = "2Wgmqra4ZuDMex/EdgeLink"
)

func TestAgentInstallInfoOnlyStableReleaseTags(t *testing.T) {
	cases := []struct {
		version string
		want    string
	}{
		{"v0.6.11", "v0.6.11"},
		{" v1.0.0 ", "v1.0.0"},
		{"v10.20.30", "v10.20.30"},
		{"dev", ""},
		{"", ""},
		{"0.6.11", ""},
		{"v0.6", ""},
		{"v0.6.11-rc.1", ""},
		{"v0.6.11+dirty", ""},
		{"v0.6.11-dirty", ""},
		{"v01.6.11", ""},
		{"v0.6.11 ; id", ""},
	}
	for _, tc := range cases {
		info := newAgentInstallInfo(tc.version, testInstallRepo)
		if info.ReleaseVersion != tc.want {
			t.Errorf("newAgentInstallInfo(%q).ReleaseVersion = %q, want %q", tc.version, info.ReleaseVersion, tc.want)
		}
		if info.CenterVersion != strings.TrimSpace(tc.version) {
			t.Errorf("newAgentInstallInfo(%q).CenterVersion = %q", tc.version, info.CenterVersion)
		}
		if info.GitHubRepo != testInstallRepo {
			t.Errorf("newAgentInstallInfo(%q).GitHubRepo = %q", tc.version, info.GitHubRepo)
		}
	}
}

func TestAgentInstallInfoRejectsUnsafeRepo(t *testing.T) {
	for _, repo := range []string{"", "owner", "owner/repo/extra", "owner/re po", "owner/repo;id", "-owner/repo", "owner/$(id)", "acme/.", "acme/..", "https://github.com/acme/EdgeLink"} {
		info := newAgentInstallInfo("v0.6.11", repo)
		if info.ReleaseVersion != "" || info.GitHubRepo != "" {
			t.Errorf("repo %q must disable the one-line command, got %+v", repo, info)
		}
		if info.ManualReason != manualReasonInvalidReleaseRepo {
			t.Errorf("repo %q: manual_reason = %q, want %q", repo, info.ManualReason, manualReasonInvalidReleaseRepo)
		}
		if got := buildAgentInstallCommand(testInstallOrigin, testInstallToken, info); strings.Contains(got, "github.com") {
			t.Errorf("repo %q must not produce a release download: %s", repo, got)
		}
	}
	for _, repo := range []string{"acme-labs/Edge.Link_2", "acme/.github", "acme/..x"} {
		info := newAgentInstallInfo("v0.6.11", repo)
		if info.ReleaseVersion != "v0.6.11" || info.GitHubRepo != repo || info.ManualReason != "" {
			t.Fatalf("valid repo %q rejected: %+v", repo, info)
		}
	}
}

func TestAgentInstallInfoManualReason(t *testing.T) {
	cases := []struct {
		name, version, repo, want string
	}{
		{"stable release", "v0.6.11", testInstallRepo, ""},
		{"dev build", "dev", testInstallRepo, manualReasonVersionNotRelease},
		{"prerelease", "v0.6.11-rc.1", testInstallRepo, manualReasonVersionNotRelease},
		{"unknown version", "", testInstallRepo, manualReasonVersionUnknown},
		{"blank version", "   ", testInstallRepo, manualReasonVersionUnknown},
		{"stable release, repo is a URL", "v0.6.11", "https://github.com/acme/EdgeLink", manualReasonInvalidReleaseRepo},
		{"stable release, dot segment repo", "v0.6.11", "acme/..", manualReasonInvalidReleaseRepo},
		// A version that can never be downloaded is reported first; fixing the
		// repo alone would not give a working command.
		{"dev build and bad repo", "dev", "acme", manualReasonVersionNotRelease},
		{"unknown version and bad repo", "", "acme", manualReasonVersionUnknown},
	}
	for _, tc := range cases {
		info := newAgentInstallInfo(tc.version, tc.repo)
		if info.ManualReason != tc.want {
			t.Errorf("%s: manual_reason = %q, want %q (%+v)", tc.name, info.ManualReason, tc.want, info)
		}
		if (tc.want == "") != (info.ReleaseVersion != "") {
			t.Errorf("%s: release_version %q must be set only without a manual reason", tc.name, info.ReleaseVersion)
		}
	}
}

func TestBuildAgentInstallCommandStableRelease(t *testing.T) {
	info := newAgentInstallInfo("v0.6.11", testInstallRepo)
	got := buildAgentInstallCommand(testInstallOrigin, testInstallToken, info)
	want := "curl -fsSL -o install-agent.sh https://github.com/2Wgmqra4ZuDMex/EdgeLink/releases/download/v0.6.11/install-agent.sh" +
		" || wget -O install-agent.sh https://github.com/2Wgmqra4ZuDMex/EdgeLink/releases/download/v0.6.11/install-agent.sh" +
		" && sh install-agent.sh --server https://panel.example.com --token " + testInstallToken +
		" --github-repo 2Wgmqra4ZuDMex/EdgeLink --version v0.6.11 --install-singbox"
	if got != want {
		t.Fatalf("command mismatch\n got: %s\nwant: %s", got, want)
	}
	if strings.Contains(got, "| sh") || strings.Contains(got, "|sh") || strings.Contains(got, "sudo") || strings.Contains(got, "\n") {
		t.Fatalf("command must download to a file, avoid sudo and stay on one line: %s", got)
	}
}

func TestBuildAgentInstallCommandNonReleaseIsManual(t *testing.T) {
	for _, version := range []string{"dev", "", "v0.6.11-rc.1"} {
		info := newAgentInstallInfo(version, testInstallRepo)
		got := buildAgentInstallCommand(testInstallOrigin, testInstallToken, info)
		want := "sh install-agent.sh --server https://panel.example.com --token " + testInstallToken
		if got != want {
			t.Fatalf("version %q: got %q, want %q", version, got, want)
		}
	}
}

func TestNormalizeInstallOrigin(t *testing.T) {
	cases := map[string]string{
		"https://panel.example.com":       "https://panel.example.com",
		"https://panel.example.com/":      "https://panel.example.com",
		" http://1.2.3.4:8080 ":           "http://1.2.3.4:8080",
		"https://[2001:db8::1]:8443":      "https://[2001:db8::1]:8443",
		"HTTPS://Panel.Example.com":       "https://Panel.Example.com",
		"":                                "",
		"ftp://panel.example.com":         "",
		"https://panel.example.com/admin": "",
		"https://panel.example.com?x=1":   "",
		"https://u:p@panel.example.com":   "",
		"https://panel.example.com;id":    "",
		"https://panel.example.com$(id)":  "",
		"https://panel.example.com:0":     "",
		"https://panel.example.com:99999": "",
		"https://pa nel.example.com":      "",
		"https://":                        "",
		"panel.example.com":               "",
	}
	for in, want := range cases {
		if got := normalizeInstallOrigin(in); got != want {
			t.Errorf("normalizeInstallOrigin(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveInstallServerOrigin(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/x", nil)
	r.Host = "center.example.com"
	r.Header.Set("X-Forwarded-Proto", "https")
	if got := resolveInstallServerOrigin(r, "https://panel.example.com/"); got != "https://panel.example.com" {
		t.Fatalf("override: got %q", got)
	}
	if got := resolveInstallServerOrigin(r, "https://evil.example.com;id"); got != "https://center.example.com" {
		t.Fatalf("unsafe override must fall back to request host: got %q", got)
	}
	r.Header.Set("X-Forwarded-Host", "front.example.com, inner.example.com")
	if got := resolveInstallServerOrigin(r, ""); got != "https://front.example.com" {
		t.Fatalf("forwarded host: got %q", got)
	}
	bad := httptest.NewRequest(http.MethodPost, "/x", nil)
	bad.Host = "bad host$(id)"
	if got := resolveInstallServerOrigin(bad, ""); got != "https://your-center-server" {
		t.Fatalf("unsafe host must use placeholder: got %q", got)
	}
}

// TestAgentInstallCommandShellBehavior runs the generated command in a real
// POSIX shell with stubbed curl/wget to prove a failed or partial download
// never executes install-agent.sh.
func TestAgentInstallCommandShellBehavior(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not found")
	}
	cmd := buildAgentInstallCommand(testInstallOrigin, testInstallToken, newAgentInstallInfo("v0.6.11", testInstallRepo))
	const releaseURL = "https://github.com/2Wgmqra4ZuDMex/EdgeLink/releases/download/v0.6.11/install-agent.sh"

	// The fake downloaded installer records its arguments. Stubs copy it with
	// shell built-ins only, because PATH holds nothing but the stubs.
	const fakeInstaller = `printf '%s\n' "$@" > ran.txt`
	const copyFake = `while IFS= read -r l; do printf '%s\n' "$l"; done < "$FAKE_INSTALLER" > "$out"`
	writeFetcher := func(name, outFlag string) string {
		return "#!" + shPath + "\n" +
			`printf '%s\n' "$@" > ` + name + "-args.txt\n" +
			`out=""; while [ $# -gt 0 ]; do if [ "$1" = "` + outFlag + `" ]; then out="$2"; fi; shift; done` + "\n" +
			copyFake + "\n" +
			"exit 0\n"
	}
	const failing = "exit 22\n"
	// A partial curl transfer leaves a runnable file behind and exits 18.
	const partial = `out=""; while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done` + "\n" +
		copyFake + "\n" + "exit 18\n"

	type stubs struct{ curl, wget string }
	run := func(t *testing.T, s stubs, staleInstaller bool) (string, error) {
		t.Helper()
		work := t.TempDir()
		bin := t.TempDir()
		if err := os.Symlink(shPath, filepath.Join(bin, "sh")); err != nil {
			t.Fatalf("symlink sh: %v", err)
		}
		for name, body := range map[string]string{"curl": s.curl, "wget": s.wget} {
			if body == "" {
				continue
			}
			if !strings.HasPrefix(body, "#!") {
				body = "#!" + shPath + "\n" + body
			}
			if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
				t.Fatalf("write stub %s: %v", name, err)
			}
		}
		if staleInstaller {
			if err := os.WriteFile(filepath.Join(work, "install-agent.sh"), []byte(fakeInstaller+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		fake := filepath.Join(t.TempDir(), "fake-installer.sh")
		if err := os.WriteFile(fake, []byte(fakeInstaller+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		c := exec.Command(shPath, "-c", cmd)
		c.Dir = work
		c.Env = []string{"PATH=" + bin, "HOME=" + work, "FAKE_INSTALLER=" + fake}
		out, runErr := c.CombinedOutput()
		ran, readErr := os.ReadFile(filepath.Join(work, "ran.txt"))
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			t.Fatal(readErr)
		}
		if runErr != nil && len(ran) > 0 {
			t.Fatalf("installer ran although the command failed: %s / %s", ran, out)
		}
		curlArgs, _ := os.ReadFile(filepath.Join(work, "curl-args.txt"))
		wgetArgs, _ := os.ReadFile(filepath.Join(work, "wget-args.txt"))
		if len(curlArgs) > 0 && !strings.Contains(string(curlArgs), releaseURL) {
			t.Fatalf("curl fetched the wrong URL: %s", curlArgs)
		}
		if len(wgetArgs) > 0 && !strings.Contains(string(wgetArgs), releaseURL) {
			t.Fatalf("wget fetched the wrong URL: %s", wgetArgs)
		}
		return string(ran), runErr
	}
	wantArgs := strings.Join([]string{
		"--server", testInstallOrigin,
		"--token", testInstallToken,
		"--github-repo", testInstallRepo,
		"--version", "v0.6.11",
		"--install-singbox",
	}, "\n") + "\n"

	t.Run("curl succeeds", func(t *testing.T) {
		ran, err := run(t, stubs{curl: writeFetcher("curl", "-o")}, false)
		if err != nil || ran != wantArgs {
			t.Fatalf("err=%v ran=%q want %q", err, ran, wantArgs)
		}
	})
	t.Run("wget fallback without curl", func(t *testing.T) {
		ran, err := run(t, stubs{wget: writeFetcher("wget", "-O")}, false)
		if err != nil || ran != wantArgs {
			t.Fatalf("err=%v ran=%q want %q", err, ran, wantArgs)
		}
	})
	t.Run("both downloads fail with a stale installer present", func(t *testing.T) {
		ran, err := run(t, stubs{curl: failing, wget: failing}, true)
		if err == nil || ran != "" {
			t.Fatalf("expected failure without running, err=%v ran=%q", err, ran)
		}
	})
	t.Run("partial curl download and no wget", func(t *testing.T) {
		ran, err := run(t, stubs{curl: partial}, false)
		if err == nil || ran != "" {
			t.Fatalf("expected failure without running, err=%v ran=%q", err, ran)
		}
	})
	t.Run("neither curl nor wget", func(t *testing.T) {
		ran, err := run(t, stubs{}, true)
		if err == nil || ran != "" {
			t.Fatalf("expected failure without running, err=%v ran=%q", err, ran)
		}
	})
}

type createMachineInstallResp struct {
	MachineToken   string           `json:"machine_token"`
	InstallCommand string           `json:"install_command"`
	AgentInstall   agentInstallInfo `json:"agent_install"`
}

func newInstallTestServer(t *testing.T, version, repo string) (*Server, string) {
	t.Helper()
	srv, _, _, _ := newTestAPIServer(t, "/ops_install")
	srv.cfg.Version = version
	srv.releaseRepo = repo
	token, _ := bootstrapAndLogin(t, srv)
	return srv, token
}

func TestCreateMachineReturnsOneLineInstallCommand(t *testing.T) {
	srv, adminTok := newInstallTestServer(t, "v0.6.11", testInstallRepo)
	rec := doReq(t, srv, http.MethodPost, "/ops_install/api/machines", map[string]any{
		"name":          "edge-1",
		"server_origin": "https://panel.example.com/",
	}, map[string]string{"Authorization": "Bearer " + adminTok})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create machine = %d: %s", rec.Code, rec.Body.String())
	}
	var resp createMachineInstallResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.MachineToken == "" {
		t.Fatal("missing machine_token")
	}
	want := buildAgentInstallCommand("https://panel.example.com", resp.MachineToken, newAgentInstallInfo("v0.6.11", testInstallRepo))
	if resp.InstallCommand != want {
		t.Fatalf("install_command = %q, want %q", resp.InstallCommand, want)
	}
	if !strings.Contains(resp.InstallCommand, "/releases/download/v0.6.11/install-agent.sh") {
		t.Fatalf("install_command must download the same-version installer: %s", resp.InstallCommand)
	}
	if resp.AgentInstall.ReleaseVersion != "v0.6.11" || resp.AgentInstall.GitHubRepo != testInstallRepo || resp.AgentInstall.CenterVersion != "v0.6.11" {
		t.Fatalf("agent_install = %+v", resp.AgentInstall)
	}
}

func TestCreateMachineDevBuildReturnsManualInstallCommand(t *testing.T) {
	srv, adminTok := newInstallTestServer(t, "dev", testInstallRepo)
	rec := doReq(t, srv, http.MethodPost, "/ops_install/api/machines", map[string]any{
		"name":          "edge-dev",
		"server_origin": "https://panel.example.com",
	}, map[string]string{"Authorization": "Bearer " + adminTok})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create machine = %d: %s", rec.Code, rec.Body.String())
	}
	var resp createMachineInstallResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	want := "sh install-agent.sh --server https://panel.example.com --token " + resp.MachineToken
	if resp.InstallCommand != want {
		t.Fatalf("install_command = %q, want %q", resp.InstallCommand, want)
	}
	if strings.Contains(resp.InstallCommand, "github.com") || resp.AgentInstall.ReleaseVersion != "" || resp.AgentInstall.CenterVersion != "dev" {
		t.Fatalf("dev build must not point at a release: cmd=%q info=%+v", resp.InstallCommand, resp.AgentInstall)
	}
}

func TestCreateMachineInvalidReleaseRepoReportsReason(t *testing.T) {
	srv, adminTok := newInstallTestServer(t, "v0.6.11", "https://github.com/acme/EdgeLink")
	rec := doReq(t, srv, http.MethodPost, "/ops_install/api/machines", map[string]any{
		"name":          "edge-bad-repo",
		"server_origin": "https://panel.example.com",
	}, map[string]string{"Authorization": "Bearer " + adminTok})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create machine = %d: %s", rec.Code, rec.Body.String())
	}
	var raw struct {
		InstallCommand string         `json:"install_command"`
		MachineToken   string         `json:"machine_token"`
		AgentInstall   map[string]any `json:"agent_install"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if want := "sh install-agent.sh --server https://panel.example.com --token " + raw.MachineToken; raw.InstallCommand != want {
		t.Fatalf("install_command = %q, want %q", raw.InstallCommand, want)
	}
	if raw.AgentInstall["manual_reason"] != "invalid_release_repo" || raw.AgentInstall["center_version"] != "v0.6.11" {
		t.Fatalf("agent_install = %v", raw.AgentInstall)
	}
	if _, ok := raw.AgentInstall["release_version"]; ok {
		t.Fatalf("release_version must be omitted: %v", raw.AgentInstall)
	}
}

func TestNewServerPassesVersionAndRepoToInstallInfo(t *testing.T) {
	srv, _, _, _ := newTestUpgradeServer(t, "/ops_install_cfg", ReleaseConfig{Repo: "/acme/EdgeLink/"})
	if got := srv.agentInstallInfo(); got.ReleaseVersion != "" || got.CenterVersion != "" {
		t.Fatalf("empty Config.Version must be treated as unknown: %+v", got)
	}
	srv.cfg.Version = "v0.7.0"
	got := srv.agentInstallInfo()
	if got.GitHubRepo != "acme/EdgeLink" || got.ReleaseVersion != "v0.7.0" {
		t.Fatalf("agentInstallInfo = %+v", got)
	}
}
