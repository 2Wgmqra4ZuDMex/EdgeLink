package nginx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edgelink/internal/pkg/protocol"
)

type cmdCall struct {
	env  []string
	bin  string
	args []string
}

func makeNginxFile(name, content string) protocol.DesiredNginxFile {
	sum := sha256.Sum256([]byte(content))
	return protocol.DesiredNginxFile{
		Name:    name,
		Content: content,
		SHA256:  hex.EncodeToString(sum[:]),
	}
}

func newTestConfig(t *testing.T) (Config, string, string, string) {
	t.Helper()
	root := t.TempDir()
	mainConf := filepath.Join(root, "etc", "nginx", "nginx.conf")
	confD := filepath.Join(root, "etc", "nginx", "conf.d")
	managed := filepath.Join(root, "etc", "edgelink", "nginx")
	if err := os.MkdirAll(confD, 0o755); err != nil {
		t.Fatalf("mkdir conf.d: %v", err)
	}
	confContent := fmt.Sprintf("events {\n    worker_connections 1024;\n}\nhttp {\n    include %s/*.conf;\n}\n", filepath.ToSlash(confD))
	if err := os.WriteFile(mainConf, []byte(confContent), 0o644); err != nil {
		t.Fatalf("write nginx.conf: %v", err)
	}
	return Config{
		NginxBin:       "nginx",
		MainConfigPath: mainConf,
		ConfDDir:       confD,
		ManagedDir:     managed,
	}, mainConf, confD, managed
}

func TestHostManager_ApplySuccessAndIdempotentSkip(t *testing.T) {
	cfg, mainConf, confD, managed := newTestConfig(t)
	var calls []cmdCall
	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
		calls = append(calls, cmdCall{env: env, bin: bin, args: append([]string(nil), args...)})
		if len(args) > 0 && args[0] == "-V" {
			return "nginx version: nginx/1.26.2\nconfigure arguments: --with-stream", nil
		}
		return "", nil
	}
	mgr.aliveProbe = func(context.Context) bool { return true }

	desired := &protocol.DesiredNginx{
		Sites:        []protocol.DesiredNginxFile{makeNginxFile("site.conf", "server { listen 80; }\n")},
		Streams:      []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "server { listen 443; }\n")},
		Snippets:     []protocol.DesiredNginxFile{makeNginxFile("sec.conf", "add_header X-Edge 1;\n")},
		ReloadPolicy: "reload",
	}

	out1, err := mgr.Apply(context.Background(), desired, false)
	if err != nil {
		t.Fatalf("Apply 1 failed: %v", err)
	}
	if !out1.Changed || !out1.Reloaded || out1.Skipped || out1.SHA256 == "" {
		t.Fatalf("unexpected outcome 1: %+v", out1)
	}

	// Verify isolated managed files and hooks.
	for _, p := range []string{
		filepath.Join(managed, "http", "site.conf"),
		filepath.Join(managed, "stream", "sni.conf"),
		filepath.Join(managed, "snippets", "sec.conf"),
		filepath.Join(confD, "zz-edgelink-http.conf"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected file %s: %v", p, err)
		}
	}
	bridgeBytes, _ := os.ReadFile(filepath.Join(confD, "zz-edgelink-http.conf"))
	wantHTTPInc := filepath.ToSlash(filepath.Join(managed, "http", "*.conf"))
	if !strings.Contains(string(bridgeBytes), wantHTTPInc) {
		t.Fatalf("bridge file missing include %s: %s", wantHTTPInc, string(bridgeBytes))
	}
	mainBytes, _ := os.ReadFile(mainConf)
	wantStreamInc := filepath.ToSlash(filepath.Join(managed, "stream", "*.conf"))
	if !strings.Contains(string(mainBytes), "stream {") || !strings.Contains(string(mainBytes), wantStreamInc) {
		t.Fatalf("nginx.conf missing stream hook: %s", string(mainBytes))
	}

	callsBeforeSkip := len(calls)
	testCount, reloadCount := 0, 0
	for _, c := range calls {
		joined := strings.Join(c.args, " ")
		if strings.Contains(joined, " -t") || joined == "-t" || strings.HasSuffix(joined, " -t") {
			testCount++
		}
		if strings.Contains(joined, "-s reload") {
			reloadCount++
		}
	}
	if testCount != 1 || reloadCount != 1 {
		t.Fatalf("expected 1 test & 1 reload call, got test=%d reload=%d calls=%+v", testCount, reloadCount, calls)
	}

	// Second identical apply with forceReload=false and alive=true must skip.
	out2, err := mgr.Apply(context.Background(), desired, false)
	if err != nil {
		t.Fatalf("Apply 2 failed: %v", err)
	}
	if !out2.Skipped || out2.Changed || out2.Reloaded || out2.SHA256 != out1.SHA256 {
		t.Fatalf("unexpected outcome 2: %+v", out2)
	}
	if len(calls) != callsBeforeSkip {
		t.Fatalf("expected zero extra nginx calls on idempotent skip, got %d", len(calls)-callsBeforeSkip)
	}
}

func TestHostManager_ColdApplyChecksManagedInclude(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*testing.T, string, string)
		skip bool
	}{
		{name: "Matching", skip: true},
		{name: "DetachedBridge", edit: func(t *testing.T, main, _ string) {
			if err := os.WriteFile(main, []byte("events {}\nhttp {}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "CommentedBridge", edit: func(t *testing.T, _, bridge string) {
			data, err := os.ReadFile(bridge)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(bridge, []byte("# "+strings.ReplaceAll(string(data), "\n", "\n# ")+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, main, confD, _ := newTestConfig(t)
			newManager := func() *HostManager {
				mgr := NewHostManager(cfg)
				mgr.aliveProbe = func(context.Context) bool { return true }
				mgr.lookPath = func(name string) (string, error) { return name, nil }
				return mgr
			}
			initial := newManager()
			initial.runCmd = func(context.Context, []string, string, ...string) (string, error) { return "", nil }
			desired := &protocol.DesiredNginx{Sites: []protocol.DesiredNginxFile{makeNginxFile("site.conf", "server {}\n")}}
			if _, err := initial.Apply(t.Context(), desired, false); err != nil {
				t.Fatal(err)
			}
			if tc.edit != nil {
				tc.edit(t, main, filepath.Join(confD, httpBridgeFilename))
			}
			cold := newManager()
			var calls int
			cold.runCmd = func(context.Context, []string, string, ...string) (string, error) {
				calls++
				return "", nil
			}
			out, err := cold.Apply(t.Context(), desired, false)
			if err != nil || out.Skipped != tc.skip || (calls == 0) != tc.skip || out.SHA256 != HashDesiredNginx(desired) {
				t.Fatalf("cold apply: %+v, nginx commands=%d (err=%v)", out, calls, err)
			}
		})
	}
}

func TestHostManager_ApplyForceReloadOnCertChange(t *testing.T) {
	cfg, _, _, _ := newTestConfig(t)
	var argsLog []string
	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
		argsLog = append(argsLog, strings.Join(args, " "))
		return "", nil
	}
	mgr.aliveProbe = func(context.Context) bool { return true }

	desired := &protocol.DesiredNginx{
		Sites: []protocol.DesiredNginxFile{makeNginxFile("site.conf", "server { listen 443 ssl; }\n")},
	}
	if _, err := mgr.Apply(context.Background(), desired, false); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	argsLog = nil

	out, err := mgr.Apply(context.Background(), desired, true)
	if err != nil {
		t.Fatalf("forceReload apply: %v", err)
	}
	if out.Changed || !out.Reloaded || out.Skipped {
		t.Fatalf("expected Changed=false Reloaded=true Skipped=false, got %+v", out)
	}
	if len(argsLog) < 2 {
		t.Fatalf("expected nginx -t and nginx -s reload on forceReload, got %v", argsLog)
	}
}

func TestHostManager_NginxTestFailureRollsBackManagedAndMainConf(t *testing.T) {
	cfg, mainConf, confD, managed := newTestConfig(t)
	failTest := false

	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "-V") {
			return "configure arguments: --with-stream", nil
		}
		if failTest && (joined == "-t" || strings.HasSuffix(joined, " -t")) {
			return "nginx: [emerg] unexpected '}' in /etc/edgelink/nginx/http/a.conf:1", errors.New("exit status 1")
		}
		return "", nil
	}
	mgr.aliveProbe = func(context.Context) bool { return true }

	v1 := &protocol.DesiredNginx{
		Sites:   []protocol.DesiredNginxFile{makeNginxFile("a.conf", "good")},
		Streams: []protocol.DesiredNginxFile{makeNginxFile("s.conf", "good-stream")},
	}
	if _, err := mgr.Apply(context.Background(), v1, false); err != nil {
		t.Fatalf("apply v1: %v", err)
	}
	mainSnap, _ := os.ReadFile(mainConf)
	bridgeSnap, _ := os.ReadFile(filepath.Join(confD, "zz-edgelink-http.conf"))

	failTest = true
	v2 := &protocol.DesiredNginx{
		Sites: []protocol.DesiredNginxFile{
			makeNginxFile("a.conf", "broken"),
			makeNginxFile("b.conf", "broken2"),
		},
	}
	out, err := mgr.Apply(context.Background(), v2, false)
	if err == nil {
		t.Fatal("expected error on nginx -t failure")
	}
	var rbErr *RollbackError
	if !errors.As(err, &rbErr) {
		t.Fatalf("expected *RollbackError, got %T (%v)", err, err)
	}
	if !strings.Contains(err.Error(), "unexpected '}'") {
		t.Fatalf("expected stderr preserved in error, got %q", err.Error())
	}
	if !out.RolledBack {
		t.Fatalf("expected RolledBack=true, got %+v", out)
	}

	gotA, err := os.ReadFile(filepath.Join(managed, "http", "a.conf"))
	if err != nil || string(gotA) != "good" {
		t.Fatalf("expected a.conf restored to 'good', got %q (err=%v)", string(gotA), err)
	}
	if _, err := os.Stat(filepath.Join(managed, "http", "b.conf")); !os.IsNotExist(err) {
		t.Fatalf("expected new b.conf removed on rollback, stat err=%v", err)
	}
	gotStream, err := os.ReadFile(filepath.Join(managed, "stream", "s.conf"))
	if err != nil || string(gotStream) != "good-stream" {
		t.Fatalf("expected s.conf restored to 'good-stream', got %q (err=%v)", string(gotStream), err)
	}
	gotMain, _ := os.ReadFile(mainConf)
	if string(gotMain) != string(mainSnap) {
		t.Fatalf("nginx.conf not restored byte-for-byte:\ngot:\n%s\nwant:\n%s", string(gotMain), string(mainSnap))
	}
	gotBridge, _ := os.ReadFile(filepath.Join(confD, "zz-edgelink-http.conf"))
	if string(gotBridge) != string(bridgeSnap) {
		t.Fatalf("bridge conf not restored byte-for-byte")
	}
}

func TestHostManager_ReloadFailureRollsBackAndRestoresRunningConfig(t *testing.T) {
	cfg, _, _, managed := newTestConfig(t)
	failNextReload := false
	reloadCalls := 0

	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "-s reload") {
			reloadCalls++
			if failNextReload {
				failNextReload = false
				return "nginx: [emerg] bind() failed", errors.New("exit status 1")
			}
		}
		return "", nil
	}
	mgr.aliveProbe = func(context.Context) bool { return true }

	v1 := &protocol.DesiredNginx{
		Sites: []protocol.DesiredNginxFile{makeNginxFile("a.conf", "good-v1")},
	}
	if _, err := mgr.Apply(context.Background(), v1, false); err != nil {
		t.Fatalf("apply v1: %v", err)
	}
	reloadCalls = 0
	failNextReload = true

	v2 := &protocol.DesiredNginx{
		Sites: []protocol.DesiredNginxFile{makeNginxFile("a.conf", "bad-v2")},
	}
	out, err := mgr.Apply(context.Background(), v2, false)
	if err == nil {
		t.Fatal("expected error on reload failure")
	}
	var rbErr *RollbackError
	if !errors.As(err, &rbErr) || rbErr.RollbackErr != nil {
		t.Fatalf("expected clean *RollbackError, got %v", err)
	}
	if !out.RolledBack {
		t.Fatalf("expected RolledBack=true, got %+v", out)
	}
	if reloadCalls != 2 {
		t.Fatalf("expected 2 reload attempts (failing v2 reload + rollback reload), got %d", reloadCalls)
	}
	got, _ := os.ReadFile(filepath.Join(managed, "http", "a.conf"))
	if string(got) != "good-v1" {
		t.Fatalf("expected v1 restored on disk, got %q", string(got))
	}
}

func TestHostManager_RejectsPathTraversalFilenameBeforeDiskWrite(t *testing.T) {
	cfg, mainConf, _, managed := newTestConfig(t)
	origMain, _ := os.ReadFile(mainConf)
	lookups := 0
	runs := 0

	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(string) (string, error) {
		lookups++
		return "", errors.New("should not be called")
	}
	mgr.runCmd = func(context.Context, []string, string, ...string) (string, error) {
		runs++
		return "", errors.New("should not be called")
	}

	badNames := []string{"../evil.conf", "sub/a.conf", `a\b.conf`, "noext", "", "bad\x00.conf"}
	for _, name := range badNames {
		out, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Sites: []protocol.DesiredNginxFile{makeNginxFile(name, "server {}")},
		}, false)
		if err == nil {
			t.Fatalf("expected error for invalid filename %q", name)
		}
		if out.RolledBack {
			t.Fatalf("expected RolledBack=false on pre-flight rejection for %q", name)
		}
	}
	if lookups != 0 || runs != 0 {
		t.Fatalf("expected 0 lookPath/runCmd calls before validation, got lookups=%d runs=%d", lookups, runs)
	}
	if _, err := os.Stat(managed); !os.IsNotExist(err) {
		t.Fatalf("expected ManagedDir not created on pre-flight rejection, stat err=%v", err)
	}
	afterMain, _ := os.ReadFile(mainConf)
	if string(afterMain) != string(origMain) {
		t.Fatalf("nginx.conf modified on pre-flight rejection")
	}
}

func TestHostManager_AutoInstallNginxAndStreamModule_SkipsWhenEmpty(t *testing.T) {
	t.Run("pure-proxy skips with zero installs even with forceReload=true", func(t *testing.T) {
		cfg, _, _, managed := newTestConfig(t)
		var cmds []string
		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(string) (string, error) { return "", errors.New("missing") }
		mgr.runCmd = func(_ context.Context, _ []string, bin string, args ...string) (string, error) {
			cmds = append(cmds, bin+" "+strings.Join(args, " "))
			return "", nil
		}

		for _, desired := range []*protocol.DesiredNginx{nil, {}} {
			out, err := mgr.Apply(context.Background(), desired, true)
			if err != nil {
				t.Fatalf("empty apply with forceReload=true failed: %v", err)
			}
			if !out.Skipped || out.AutoInstalled {
				t.Fatalf("expected Skipped=true AutoInstalled=false, got %+v", out)
			}
		}
		if len(cmds) != 0 {
			t.Fatalf("expected zero command calls for pure-proxy machine, got %v", cmds)
		}
		if _, err := os.Stat(managed); !os.IsNotExist(err) {
			t.Fatalf("expected ManagedDir not created on pure-proxy skip")
		}
	})

	t.Run("missing nginx auto-installs nginx and libnginx-mod-stream on linux", func(t *testing.T) {
		cfg, _, _, _ := newTestConfig(t)
		nginxInstalled := false
		var calls []cmdCall

		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			switch file {
			case "nginx":
				if nginxInstalled {
					return "/usr/sbin/nginx", nil
				}
				return "", errors.New("not found")
			case "apt-get":
				return "/usr/bin/apt-get", nil
			case "systemctl":
				return "/bin/systemctl", nil
			default:
				return "", errors.New("not found")
			}
		}
		mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
			calls = append(calls, cmdCall{env: env, bin: bin, args: append([]string(nil), args...)})
			if filepath.Base(bin) == "apt-get" && len(args) > 0 && args[0] == "install" {
				nginxInstalled = true
				return "Setting up nginx...\nSetting up libnginx-mod-stream...\n", nil
			}
			if filepath.Base(bin) == "nginx" && len(args) > 0 && args[0] == "-V" {
				return "configure arguments: --with-stream", nil
			}
			return "", nil
		}

		desired := &protocol.DesiredNginx{
			Sites:   []protocol.DesiredNginxFile{makeNginxFile("site.conf", "server { listen 80; }")},
			Streams: []protocol.DesiredNginxFile{makeNginxFile("stream.conf", "server { listen 443; }")},
		}
		out, err := mgr.Apply(context.Background(), desired, false)
		if err != nil {
			t.Fatalf("Apply with auto-install failed: %v", err)
		}
		if !out.AutoInstalled || !out.Changed || !out.Reloaded {
			t.Fatalf("unexpected outcome: %+v", out)
		}

		sawUpdate, sawInstall := false, false
		for _, c := range calls {
			if filepath.Base(c.bin) == "apt-get" {
				joined := strings.Join(c.args, " ")
				hasNonInteractive := false
				for _, e := range c.env {
					if e == "DEBIAN_FRONTEND=noninteractive" {
						hasNonInteractive = true
					}
				}
				if !hasNonInteractive {
					t.Fatalf("apt-get missing DEBIAN_FRONTEND=noninteractive: %+v", c)
				}
				if joined == "update -qq" {
					sawUpdate = true
				}
				if joined == "install -y --no-install-recommends nginx libnginx-mod-stream" {
					sawInstall = true
				}
			}
		}
		if !sawUpdate || !sawInstall {
			t.Fatalf("expected apt-get update & install nginx+stream, got calls=%+v", calls)
		}
	})

	t.Run("existing nginx with dynamic stream installs missing stream package", func(t *testing.T) {
		cfg, mainConf, _, _ := newTestConfig(t)
		modDir := filepath.Join(filepath.Dir(mainConf), "modules-enabled")
		if err := os.MkdirAll(modDir, 0o755); err != nil {
			t.Fatalf("mkdir modules-enabled: %v", err)
		}

		var calls []cmdCall
		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			switch file {
			case "nginx":
				return "/usr/sbin/nginx", nil
			case "apt-get":
				return "/usr/bin/apt-get", nil
			default:
				return "", errors.New("not found")
			}
		}
		mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
			calls = append(calls, cmdCall{env: env, bin: bin, args: append([]string(nil), args...)})
			if filepath.Base(bin) == "nginx" && len(args) > 0 && args[0] == "-V" {
				return "configure arguments: --with-stream=dynamic", nil
			}
			if filepath.Base(bin) == "apt-get" && len(args) > 0 && args[0] == "install" {
				_ = os.WriteFile(filepath.Join(modDir, "50-mod-stream.conf"), []byte("load_module modules/ngx_stream_module.so;\n"), 0o644)
				return "", nil
			}
			return "", nil
		}
		mgr.aliveProbe = func(context.Context) bool { return true }

		desired := &protocol.DesiredNginx{
			Streams: []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "server { listen 443; }")},
		}
		out, err := mgr.Apply(context.Background(), desired, false)
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if !out.AutoInstalled {
			t.Fatalf("expected AutoInstalled=true when dynamic stream module was installed")
		}
		sawStreamInstall := false
		for _, c := range calls {
			if filepath.Base(c.bin) == "apt-get" && strings.Join(c.args, " ") == "install -y --no-install-recommends libnginx-mod-stream" {
				sawStreamInstall = true
			}
		}
		if !sawStreamInstall {
			t.Fatalf("expected libnginx-mod-stream install, got %+v", calls)
		}
	})

	t.Run("apt-get failure returns actionable error without writing managed files", func(t *testing.T) {
		cfg, _, _, managed := newTestConfig(t)
		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			if file == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		}
		mgr.runCmd = func(_ context.Context, _ []string, _ string, _ ...string) (string, error) {
			return "E: Unable to locate package nginx", errors.New("exit status 100")
		}

		_, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Sites: []protocol.DesiredNginxFile{makeNginxFile("site.conf", "server {}")},
		}, false)
		if err == nil || !strings.Contains(err.Error(), "Unable to locate package nginx") {
			t.Fatalf("expected actionable apt-get stderr error, got %v", err)
		}
		if _, statErr := os.Stat(managed); !os.IsNotExist(statErr) {
			t.Fatalf("expected zero managed files written on install failure")
		}
	})

	t.Run("non-linux missing nginx returns clear error with zero pkg-mgr calls", func(t *testing.T) {
		cfg, _, _, _ := newTestConfig(t)
		runs := 0
		mgr := NewHostManager(cfg)
		mgr.goos = "windows"
		mgr.lookPath = func(string) (string, error) { return "", errors.New("not found") }
		mgr.runCmd = func(context.Context, []string, string, ...string) (string, error) {
			runs++
			return "", nil
		}

		_, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Sites: []protocol.DesiredNginxFile{makeNginxFile("site.conf", "server {}")},
		}, false)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "linux") {
			t.Fatalf("expected linux-only install error, got %v", err)
		}
		if runs != 0 {
			t.Fatalf("expected 0 command runs on windows, got %d", runs)
		}
	})

	t.Run("auto-install disabled returns actionable error without pkg-mgr calls", func(t *testing.T) {
		cfg, _, _, _ := newTestConfig(t)
		disabled := false
		cfg.AutoInstall = &disabled
		runs := 0
		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			if file == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		}
		mgr.runCmd = func(context.Context, []string, string, ...string) (string, error) {
			runs++
			return "", nil
		}

		_, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Sites: []protocol.DesiredNginxFile{makeNginxFile("site.conf", "server {}")},
		}, false)
		if err == nil || !strings.Contains(err.Error(), "disabled") {
			t.Fatalf("expected disabled auto-install error, got %v", err)
		}
		if runs != 0 {
			t.Fatalf("expected 0 command runs when auto-install disabled, got %d", runs)
		}
	})

	t.Run("dnf fallback installs nginx and nginx-mod-stream", func(t *testing.T) {
		cfg, _, _, _ := newTestConfig(t)
		nginxInstalled := false
		var calls []cmdCall

		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			switch file {
			case "nginx":
				if nginxInstalled {
					return "/usr/sbin/nginx", nil
				}
				return "", errors.New("not found")
			case "dnf":
				return "/usr/bin/dnf", nil
			default:
				return "", errors.New("not found")
			}
		}
		mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
			calls = append(calls, cmdCall{env: env, bin: bin, args: append([]string(nil), args...)})
			if filepath.Base(bin) == "dnf" {
				nginxInstalled = true
				return "", nil
			}
			if filepath.Base(bin) == "nginx" && len(args) > 0 && args[0] == "-V" {
				return "configure arguments: --with-stream", nil
			}
			return "", nil
		}

		out, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Streams: []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "server { listen 443; }")},
		}, false)
		if err != nil {
			t.Fatalf("Apply with dnf failed: %v", err)
		}
		if !out.AutoInstalled {
			t.Fatalf("expected AutoInstalled=true")
		}
		sawDNF := false
		for _, c := range calls {
			if filepath.Base(c.bin) == "dnf" && strings.Join(c.args, " ") == "install -y nginx nginx-mod-stream" {
				sawDNF = true
			}
		}
		if !sawDNF {
			t.Fatalf("expected dnf install -y nginx nginx-mod-stream, got %+v", calls)
		}
	})
}

func TestHostManager_StreamHookRespectsExistingStreamBlockWithoutDuplication(t *testing.T) {
	cfg, mainConf, confD, managed := newTestConfig(t)
	origConf := fmt.Sprintf(`events {
    worker_connections 1024;
}
http {
    include %s/*.conf;
}
# stream { commented out should be ignored
stream {
    # custom host stream config
    server { listen 9000; proxy_pass 127.0.0.1:9001; }
}
`, filepath.ToSlash(confD))
	if err := os.WriteFile(mainConf, []byte(origConf), 0o644); err != nil {
		t.Fatalf("write nginx.conf: %v", err)
	}

	failTest := false
	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "-V") {
			return "configure arguments: --with-stream", nil
		}
		if failTest && (joined == "-t" || strings.HasSuffix(joined, " -t")) {
			return "nginx: [emerg] bad directive", errors.New("exit status 1")
		}
		return "", nil
	}
	mgr.aliveProbe = func(context.Context) bool { return true }

	if _, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
		Streams: []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "server { listen 443; }")},
	}, false); err != nil {
		t.Fatalf("apply stream: %v", err)
	}

	updatedConf, _ := os.ReadFile(mainConf)
	updatedStr := string(updatedConf)
	if count := strings.Count(updatedStr, "\nstream {"); count != 1 {
		t.Fatalf("expected exactly 1 top-level stream { block, got %d in:\n%s", count, updatedStr)
	}
	wantStreamInc := filepath.ToSlash(filepath.Join(managed, "stream", "*.conf"))
	if !strings.Contains(updatedStr, wantStreamInc) || !strings.Contains(updatedStr, "# custom host stream config") {
		t.Fatalf("expected stream include inside existing block preserving comments:\n%s", updatedStr)
	}

	failTest = true
	if _, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
		Streams: []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "invalid")},
	}, false); err == nil {
		t.Fatal("expected rollback error")
	}
	restoredConf, _ := os.ReadFile(mainConf)
	if string(restoredConf) != updatedStr {
		t.Fatalf("expected nginx.conf restored byte-for-byte on rollback")
	}
}

func TestHostManager_DeleteLastConfigCleansManagedFilesAndReloads(t *testing.T) {
	cfg, mainConf, confD, managed := newTestConfig(t)
	origConfBytes, _ := os.ReadFile(mainConf)
	var argsLog []string

	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
		argsLog = append(argsLog, strings.Join(args, " "))
		if len(args) > 0 && args[0] == "-V" {
			return "configure arguments: --with-stream", nil
		}
		return "", nil
	}
	mgr.aliveProbe = func(context.Context) bool { return true }

	if _, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
		Sites:   []protocol.DesiredNginxFile{makeNginxFile("site.conf", "server { listen 80; }")},
		Streams: []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "server { listen 443; }")},
	}, false); err != nil {
		t.Fatalf("apply v1: %v", err)
	}
	argsLog = nil

	out, err := mgr.Apply(context.Background(), nil, false)
	if err != nil {
		t.Fatalf("delete last config failed: %v", err)
	}
	if !out.Changed || !out.Reloaded || out.Skipped || out.SHA256 != "" {
		t.Fatalf("unexpected delete outcome: %+v", out)
	}
	if _, err := os.Stat(filepath.Join(managed, "http", "site.conf")); !os.IsNotExist(err) {
		t.Fatalf("expected managed site deleted")
	}
	if _, err := os.Stat(filepath.Join(confD, "zz-edgelink-http.conf")); !os.IsNotExist(err) {
		t.Fatalf("expected bridge file deleted")
	}
	afterConfBytes, _ := os.ReadFile(mainConf)
	if string(afterConfBytes) != string(origConfBytes) {
		t.Fatalf("expected nginx.conf hooks cleaned up:\ngot:\n%s\nwant:\n%s", string(afterConfBytes), string(origConfBytes))
	}
	if len(argsLog) < 2 {
		t.Fatalf("expected nginx -t and nginx -s reload on delete, got %v", argsLog)
	}
}

func TestHostManager_ConcurrentApplySerializedByApplyLock(t *testing.T) {
	cfg, _, _, _ := newTestConfig(t)
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(_ context.Context, _ []string, _ string, _ ...string) (string, error) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
		inFlight.Add(-1)
		return "", nil
	}
	mgr.aliveProbe = func(context.Context) bool { return true }

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
				Sites: []protocol.DesiredNginxFile{makeNginxFile(fmt.Sprintf("s%d.conf", idx), fmt.Sprintf("server { listen %d; }", 8000+idx))},
			}, false)
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Apply error: %v", err)
		}
	}
	if max := maxInFlight.Load(); max != 1 {
		t.Fatalf("expected maxInFlight == 1 due to ApplyLock, got %d", max)
	}
}

func TestHostManager_VersionParsesStderr(t *testing.T) {
	cfg, _, _, _ := newTestConfig(t)
	outStr := "nginx version: nginx/1.26.2\n"
	mgr := NewHostManager(cfg)
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(context.Context, []string, string, ...string) (string, error) {
		return outStr, nil
	}

	if got := mgr.Version(context.Background()); got != "1.26.2" {
		t.Fatalf("Version = %q, want 1.26.2", got)
	}
	outStr = "nginx version: openresty/1.25.3.1\n"
	if got := mgr.Version(context.Background()); got != "1.25.3.1" {
		t.Fatalf("Version = %q, want 1.25.3.1", got)
	}
}

func TestHostManager_ReloadPolicyNoneAndReloadMethod(t *testing.T) {
	cfg, _, _, _ := newTestConfig(t)
	var cmds []string
	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
		cmds = append(cmds, strings.Join(args, " "))
		return "", nil
	}
	mgr.aliveProbe = func(context.Context) bool { return true }

	out, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
		Sites:        []protocol.DesiredNginxFile{makeNginxFile("site.conf", "server { listen 80; }")},
		ReloadPolicy: "none",
	}, false)
	if err != nil {
		t.Fatalf("Apply with ReloadPolicy=none failed: %v", err)
	}
	if !out.Changed || out.Reloaded {
		t.Fatalf("expected Changed=true Reloaded=false, got %+v", out)
	}
	for _, c := range cmds {
		if strings.Contains(c, "-s reload") {
			t.Fatalf("unexpected reload when ReloadPolicy=none: %v", cmds)
		}
	}

	cmds = nil
	if err := mgr.Reload(context.Background()); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if len(cmds) != 2 || !strings.Contains(cmds[0], "-t") || !strings.Contains(cmds[1], "-s reload") {
		t.Fatalf("expected nginx -t then nginx -s reload in Reload(), got %v", cmds)
	}
}

func braceDepthBeforeSubstring(conf, needle string) (int, bool) {
	idx := strings.Index(conf, needle)
	if idx < 0 {
		return 0, false
	}
	inSingle := false
	inDouble := false
	escaped := false
	inComment := false
	atTokenStart := true
	depth := 0
	for i := 0; i < idx; i++ {
		ch := conf[i]
		if inComment {
			if ch == '\n' {
				inComment = false
				atTokenStart = true
			}
			continue
		}
		if inSingle {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '#':
			if atTokenStart {
				inComment = true
				continue
			}
			atTokenStart = false
		case '\'':
			inSingle = true
			atTokenStart = false
		case '"':
			inDouble = true
			atTokenStart = false
		case '{':
			depth++
			atTokenStart = true
		case '}':
			if depth > 0 {
				depth--
			}
			atTokenStart = true
		case ' ', '\t', '\r', '\n', ';':
			atTokenStart = true
		default:
			atTokenStart = false
		}
	}
	return depth, true
}

func finalBraceDepth(conf string) int {
	depth, _ := braceDepthBeforeSubstring(conf+"\x00", "\x00")
	return depth
}

func TestHostManager_SingleLineBlocksInjectAtBraceDepthOneAndCleanup(t *testing.T) {
	t.Run("single-line stream block", func(t *testing.T) {
		cfg, mainConf, confD, managed := newTestConfig(t)
		origConf := fmt.Sprintf("events {}\nhttp {\n    include %s/*.conf;\n}\nstream { server { listen 9000; proxy_pass 127.0.0.1:9001; } }\n", filepath.ToSlash(confD))
		if err := os.WriteFile(mainConf, []byte(origConf), 0o644); err != nil {
			t.Fatalf("write nginx.conf: %v", err)
		}

		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			if file == "nginx" {
				return "/usr/sbin/nginx", nil
			}
			return "", errors.New("not found")
		}
		mgr.runCmd = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
			if len(args) > 0 && args[0] == "-V" {
				return "configure arguments: --with-stream", nil
			}
			return "", nil
		}
		mgr.aliveProbe = func(context.Context) bool { return true }

		if _, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Streams: []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "server { listen 443; }")},
		}, false); err != nil {
			t.Fatalf("apply stream: %v", err)
		}

		updatedBytes, _ := os.ReadFile(mainConf)
		updated := string(updatedBytes)
		wantStreamInc := filepath.ToSlash(filepath.Join(managed, "stream", "*.conf"))
		depth, found := braceDepthBeforeSubstring(updated, "include "+wantStreamInc+";")
		if !found {
			t.Fatalf("expected stream include in nginx.conf:\n%s", updated)
		}
		if depth != 1 {
			t.Fatalf("expected stream include at brace depth 1 inside stream {}, got depth=%d in:\n%s", depth, updated)
		}
		if !strings.Contains(updated, "server { listen 9000; proxy_pass 127.0.0.1:9001; }") {
			t.Fatalf("host stream server lost:\n%s", updated)
		}
		if final := finalBraceDepth(updated); final != 0 {
			t.Fatalf("unbalanced braces after injection (depth=%d):\n%s", final, updated)
		}

		if _, err := mgr.Apply(context.Background(), nil, false); err != nil {
			t.Fatalf("cleanup apply failed: %v", err)
		}
		cleanedBytes, _ := os.ReadFile(mainConf)
		cleaned := string(cleanedBytes)
		if strings.Contains(cleaned, wantStreamInc) || strings.Contains(cleaned, inlineStreamComment) {
			t.Fatalf("expected stream hook removed on cleanup:\n%s", cleaned)
		}
		if !strings.Contains(cleaned, "server { listen 9000; proxy_pass 127.0.0.1:9001; }") {
			t.Fatalf("host stream server lost after cleanup:\n%s", cleaned)
		}
		if final := finalBraceDepth(cleaned); final != 0 {
			t.Fatalf("unbalanced braces after cleanup (depth=%d):\n%s", final, cleaned)
		}
	})

	t.Run("single-line http block without conf.d", func(t *testing.T) {
		root := t.TempDir()
		mainConf := filepath.Join(root, "etc", "nginx", "nginx.conf")
		confD := filepath.Join(root, "etc", "nginx", "conf.d")
		managed := filepath.Join(root, "etc", "edgelink", "nginx")
		if err := os.MkdirAll(filepath.Dir(mainConf), 0o755); err != nil {
			t.Fatalf("mkdir nginx dir: %v", err)
		}
		origConf := "events {}\nhttp { server { listen 80; } }\n"
		if err := os.WriteFile(mainConf, []byte(origConf), 0o644); err != nil {
			t.Fatalf("write nginx.conf: %v", err)
		}

		mgr := NewHostManager(Config{
			NginxBin:       "nginx",
			MainConfigPath: mainConf,
			ConfDDir:       confD,
			ManagedDir:     managed,
		})
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			if file == "nginx" {
				return "/usr/sbin/nginx", nil
			}
			return "", errors.New("not found")
		}
		mgr.runCmd = func(context.Context, []string, string, ...string) (string, error) { return "", nil }
		mgr.aliveProbe = func(context.Context) bool { return true }

		if _, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Sites: []protocol.DesiredNginxFile{makeNginxFile("site.conf", "server { listen 443 ssl; }")},
		}, false); err != nil {
			t.Fatalf("apply http: %v", err)
		}

		updatedBytes, _ := os.ReadFile(mainConf)
		updated := string(updatedBytes)
		wantHTTPInc := filepath.ToSlash(filepath.Join(managed, "http", "*.conf"))
		depth, found := braceDepthBeforeSubstring(updated, "include "+wantHTTPInc+";")
		if !found {
			t.Fatalf("expected http include in nginx.conf:\n%s", updated)
		}
		if depth != 1 {
			t.Fatalf("expected http include at brace depth 1 inside http {}, got depth=%d in:\n%s", depth, updated)
		}
		if !strings.Contains(updated, "server { listen 80; }") {
			t.Fatalf("host http server lost:\n%s", updated)
		}
		if final := finalBraceDepth(updated); final != 0 {
			t.Fatalf("unbalanced braces after injection (depth=%d):\n%s", final, updated)
		}

		if _, err := mgr.Apply(context.Background(), nil, false); err != nil {
			t.Fatalf("cleanup apply failed: %v", err)
		}
		cleanedBytes, _ := os.ReadFile(mainConf)
		cleaned := string(cleanedBytes)
		if strings.Contains(cleaned, wantHTTPInc) || strings.Contains(cleaned, beginHTTPMarker) {
			t.Fatalf("expected http marker removed on cleanup:\n%s", cleaned)
		}
		if !strings.Contains(cleaned, "server { listen 80; }") {
			t.Fatalf("host http server lost after cleanup:\n%s", cleaned)
		}
		if final := finalBraceDepth(cleaned); final != 0 {
			t.Fatalf("unbalanced braces after cleanup (depth=%d):\n%s", final, cleaned)
		}
	})
}

func TestHostManager_CommentedStreamConfTriggersInstallAndModulesDirDetected(t *testing.T) {
	t.Run("commented 50-mod-stream.conf triggers libnginx-mod-stream install", func(t *testing.T) {
		cfg, mainConf, _, _ := newTestConfig(t)
		modDir := filepath.Join(filepath.Dir(mainConf), "modules-enabled")
		if err := os.MkdirAll(modDir, 0o755); err != nil {
			t.Fatalf("mkdir modules-enabled: %v", err)
		}
		modFile := filepath.Join(modDir, "50-mod-stream.conf")
		if err := os.WriteFile(modFile, []byte("# load_module modules/ngx_stream_module.so;\n"), 0o644); err != nil {
			t.Fatalf("write commented mod-stream.conf: %v", err)
		}

		var calls []cmdCall
		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			switch file {
			case "nginx":
				return "/usr/sbin/nginx", nil
			case "apt-get":
				return "/usr/bin/apt-get", nil
			default:
				return "", errors.New("not found")
			}
		}
		mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
			calls = append(calls, cmdCall{env: env, bin: bin, args: append([]string(nil), args...)})
			if filepath.Base(bin) == "nginx" && len(args) > 0 && args[0] == "-V" {
				return "configure arguments: --with-stream=dynamic", nil
			}
			if filepath.Base(bin) == "apt-get" && len(args) > 0 && args[0] == "install" {
				_ = os.WriteFile(modFile, []byte("load_module modules/ngx_stream_module.so;\n"), 0o644)
				return "", nil
			}
			return "", nil
		}
		mgr.aliveProbe = func(context.Context) bool { return true }

		out, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Streams: []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "server { listen 443; }")},
		}, false)
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if !out.AutoInstalled {
			t.Fatalf("expected AutoInstalled=true when 50-mod-stream.conf was commented out")
		}
		sawInstall := false
		for _, c := range calls {
			if filepath.Base(c.bin) == "apt-get" && strings.Join(c.args, " ") == "install -y --no-install-recommends libnginx-mod-stream" {
				sawInstall = true
			}
		}
		if !sawInstall {
			t.Fatalf("expected libnginx-mod-stream install, got %+v", calls)
		}
	})

	t.Run("active load_module in nginx/modules dir skips install", func(t *testing.T) {
		cfg, mainConf, _, _ := newTestConfig(t)
		alpineModDir := filepath.Join(filepath.Dir(mainConf), "modules")
		if err := os.MkdirAll(alpineModDir, 0o755); err != nil {
			t.Fatalf("mkdir modules: %v", err)
		}
		if err := os.WriteFile(filepath.Join(alpineModDir, "10_stream.conf"), []byte("load_module /usr/lib/nginx/modules/ngx_stream_module.so;\n"), 0o644); err != nil {
			t.Fatalf("write 10_stream.conf: %v", err)
		}

		var pkgCalled bool
		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			switch file {
			case "nginx":
				return "/usr/sbin/nginx", nil
			case "apk":
				return "/sbin/apk", nil
			default:
				return "", errors.New("not found")
			}
		}
		mgr.runCmd = func(_ context.Context, _ []string, bin string, args ...string) (string, error) {
			if filepath.Base(bin) == "apk" {
				pkgCalled = true
			}
			if filepath.Base(bin) == "nginx" && len(args) > 0 && args[0] == "-V" {
				return "configure arguments: --with-stream=dynamic", nil
			}
			return "", nil
		}
		mgr.aliveProbe = func(context.Context) bool { return true }

		out, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Streams: []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "server { listen 443; }")},
		}, false)
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if pkgCalled || out.AutoInstalled {
			t.Fatalf("expected active modules/10_stream.conf to be detected without install, got AutoInstalled=%v pkgCalled=%v", out.AutoInstalled, pkgCalled)
		}
	})

	t.Run("active load_module in shareModulesDir skips dnf install", func(t *testing.T) {
		cfg, _, _, _ := newTestConfig(t)
		shareModDir := filepath.Join(t.TempDir(), "usr", "share", "nginx", "modules")
		if err := os.MkdirAll(shareModDir, 0o755); err != nil {
			t.Fatalf("mkdir shareModulesDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(shareModDir, "mod-stream.conf"), []byte("load_module \"/usr/lib64/nginx/modules/ngx_stream_module.so\";\n"), 0o644); err != nil {
			t.Fatalf("write mod-stream.conf: %v", err)
		}

		var pkgCalled bool
		mgr := NewHostManager(cfg)
		mgr.shareModulesDir = shareModDir
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			switch file {
			case "nginx":
				return "/usr/sbin/nginx", nil
			case "dnf":
				return "/usr/bin/dnf", nil
			default:
				return "", errors.New("not found")
			}
		}
		mgr.runCmd = func(_ context.Context, _ []string, bin string, args ...string) (string, error) {
			if filepath.Base(bin) == "dnf" {
				pkgCalled = true
			}
			if filepath.Base(bin) == "nginx" && len(args) > 0 && args[0] == "-V" {
				return "configure arguments: --with-stream=dynamic", nil
			}
			return "", nil
		}
		mgr.aliveProbe = func(context.Context) bool { return true }

		out, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Streams: []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "server { listen 443; }")},
		}, false)
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if pkgCalled || out.AutoInstalled {
			t.Fatalf("expected active shareModulesDir/mod-stream.conf to be detected without install, got AutoInstalled=%v pkgCalled=%v", out.AutoInstalled, pkgCalled)
		}
	})

	t.Run("default MainConfigPath sets shareModulesDir without leaking non-default configs", func(t *testing.T) {
		defMgr := NewHostManager(Config{})
		if defMgr.shareModulesDir != "/usr/share/nginx/modules" {
			t.Fatalf("expected default shareModulesDir=/usr/share/nginx/modules, got %q", defMgr.shareModulesDir)
		}
		cfg, _, _, _ := newTestConfig(t)
		customMgr := NewHostManager(cfg)
		if customMgr.shareModulesDir != "" {
			t.Fatalf("expected non-default MainConfigPath to leave shareModulesDir empty, got %q", customMgr.shareModulesDir)
		}
	})
}

func TestHostManager_QuotedIncludeStringDoesNotSkipHook(t *testing.T) {
	cfg, mainConf, confD, managed := newTestConfig(t)
	streamTarget := filepath.ToSlash(filepath.Join(managed, "stream", "*.conf"))
	origConf := fmt.Sprintf(`events {}
http {
    add_header X-Debug "include %s";
    include %s/*.conf;
}
`, streamTarget, filepath.ToSlash(confD))
	if err := os.WriteFile(mainConf, []byte(origConf), 0o644); err != nil {
		t.Fatalf("write nginx.conf: %v", err)
	}

	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "-V" {
			return "configure arguments: --with-stream", nil
		}
		return "", nil
	}
	mgr.aliveProbe = func(context.Context) bool { return true }

	if _, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
		Streams: []protocol.DesiredNginxFile{makeNginxFile("sni.conf", "server { listen 443; }")},
	}, false); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	updatedBytes, _ := os.ReadFile(mainConf)
	updated := string(updatedBytes)
	if !strings.Contains(updated, beginStreamMarker) || !strings.Contains(updated, "stream {\n    include "+streamTarget+";") {
		t.Fatalf("expected stream hook injected despite quoted debug header:\n%s", updated)
	}

	if !hasActiveInclude(fmt.Sprintf("stream {\n    include %q;\n}\n", streamTarget), streamTarget) {
		t.Fatalf("expected genuine quoted include target %q to be recognized as active", streamTarget)
	}
	if hasActiveInclude(fmt.Sprintf("stream {\n    \"include\" %s;\n}\n", streamTarget), streamTarget) {
		t.Fatalf("expected quoted \"include\" keyword not to be treated as active directive")
	}
}

func TestHostManager_TempFilesNotSnapshottedAndCleanedUp(t *testing.T) {
	cfg, _, _, managed := newTestConfig(t)
	failTest := false
	mgr := NewHostManager(cfg)
	mgr.goos = "linux"
	mgr.lookPath = func(file string) (string, error) {
		if file == "nginx" {
			return "/usr/sbin/nginx", nil
		}
		return "", errors.New("not found")
	}
	mgr.runCmd = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		if failTest && (joined == "-t" || strings.HasSuffix(joined, " -t")) {
			return "nginx: [emerg] bad directive", errors.New("exit status 1")
		}
		return "", nil
	}
	mgr.aliveProbe = func(context.Context) bool { return true }

	// Seed an orphaned temp file inside ManagedDir/http before Apply.
	httpDir := filepath.Join(managed, "http")
	if err := os.MkdirAll(httpDir, 0o755); err != nil {
		t.Fatalf("mkdir httpDir: %v", err)
	}
	orphanTmp := filepath.Join(httpDir, ".edgelink-nginx-orphan.tmp")
	if err := os.WriteFile(orphanTmp, []byte("stale"), 0o644); err != nil {
		t.Fatalf("write orphan tmp: %v", err)
	}

	// Failing apply must NOT snapshot or restore the orphan temp file on rollback.
	failTest = true
	_, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
		Sites: []protocol.DesiredNginxFile{makeNginxFile("bad.conf", "bad")},
	}, false)
	if err == nil {
		t.Fatal("expected rollback error")
	}
	if _, statErr := os.Stat(orphanTmp); !os.IsNotExist(statErr) {
		t.Fatalf("expected orphan temp file removed and NOT restored on rollback, stat err=%v", statErr)
	}
}

func TestHostManager_EnsureLogDir(t *testing.T) {
	t.Run("creates LogDir before nginx -t when access_log is enabled", func(t *testing.T) {
		cfg, _, _, _ := newTestConfig(t)
		logDir := filepath.Join(t.TempDir(), "logs", "nginx")
		cfg.LogDir = logDir

		sawLogDirDuringTest := false
		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			if file == "nginx" {
				return "/usr/sbin/nginx", nil
			}
			return "", errors.New("not found")
		}
		mgr.runCmd = func(_ context.Context, _ []string, _ string, args ...string) (string, error) {
			if len(args) > 0 && args[len(args)-1] == "-t" {
				info, err := os.Stat(logDir)
				if err == nil && info.IsDir() {
					sawLogDirDuringTest = true
				}
			}
			return "", nil
		}
		mgr.aliveProbe = func(context.Context) bool { return true }

		_, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Sites: []protocol.DesiredNginxFile{
				makeNginxFile("site.conf", "server {\n    listen 80;\n    access_log /var/log/edgelink/nginx/site.access.log;\n}\n"),
			},
		}, false)
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if !sawLogDirDuringTest {
			t.Fatalf("expected LogDir %q to exist before nginx -t", logDir)
		}
	})

	t.Run("skips creating LogDir when access_log is absent or off", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			content string
		}{
			{name: "no access_log", content: "server {\n    listen 80;\n}\n"},
			{name: "access_log off", content: "server {\n    listen 80;\n    access_log off;\n}\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg, _, _, _ := newTestConfig(t)
				logDir := filepath.Join(t.TempDir(), "logs", "nginx")
				cfg.LogDir = logDir

				mgr := NewHostManager(cfg)
				mgr.goos = "linux"
				mgr.lookPath = func(file string) (string, error) {
					if file == "nginx" {
						return "/usr/sbin/nginx", nil
					}
					return "", errors.New("not found")
				}
				mgr.runCmd = func(context.Context, []string, string, ...string) (string, error) { return "", nil }
				mgr.aliveProbe = func(context.Context) bool { return true }

				if _, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
					Sites: []protocol.DesiredNginxFile{makeNginxFile("site.conf", tc.content)},
				}, false); err != nil {
					t.Fatalf("Apply failed: %v", err)
				}
				if _, err := os.Stat(logDir); !os.IsNotExist(err) {
					t.Fatalf("expected LogDir %q NOT to be created, stat err=%v", logDir, err)
				}
			})
		}
	})

	t.Run("rolls back if LogDir creation fails", func(t *testing.T) {
		cfg, _, _, managed := newTestConfig(t)
		blockingFile := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blockingFile, []byte("file"), 0o644); err != nil {
			t.Fatalf("write blockingFile: %v", err)
		}
		cfg.LogDir = blockingFile

		mgr := NewHostManager(cfg)
		mgr.goos = "linux"
		mgr.lookPath = func(file string) (string, error) {
			if file == "nginx" {
				return "/usr/sbin/nginx", nil
			}
			return "", errors.New("not found")
		}
		mgr.runCmd = func(context.Context, []string, string, ...string) (string, error) { return "", nil }
		mgr.aliveProbe = func(context.Context) bool { return true }

		out, err := mgr.Apply(context.Background(), &protocol.DesiredNginx{
			Sites: []protocol.DesiredNginxFile{
				makeNginxFile("rollback.conf", "server {\n    listen 80;\n    access_log /var/log/edgelink/nginx/rollback.access.log;\n}\n"),
			},
		}, false)
		if err == nil || !out.RolledBack {
			t.Fatalf("expected rollback error, got out=%+v err=%v", out, err)
		}
		if _, statErr := os.Stat(filepath.Join(managed, "http", "rollback.conf")); !os.IsNotExist(statErr) {
			t.Fatalf("expected managed site rolled back, stat err=%v", statErr)
		}
	})
}
