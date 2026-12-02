package nettune

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"edgelink/internal/pkg/protocol"
)

func TestRenderProfileMemoryTiers(t *testing.T) {
	cases := []struct {
		name        string
		memBytes    uint64
		profile     string
		qdisc       string
		wantRmemMax string
	}{
		{
			name:        "sub_768MiB_tier_8MiB",
			memBytes:    512 * 1024 * 1024,
			profile:     "bbr_fq",
			qdisc:       "fq",
			wantRmemMax: "8388608",
		},
		{
			name:        "mid_1024MiB_tier_16MiB",
			memBytes:    1024 * 1024 * 1024,
			profile:     "bbr_fq",
			qdisc:       "fq",
			wantRmemMax: "16777216",
		},
		{
			name:        "high_4096MiB_tier_32MiB_cake",
			memBytes:    4096 * 1024 * 1024,
			profile:     "bbr_cake",
			qdisc:       "cake",
			wantRmemMax: "33554432",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			content := renderSysctlProfile(tc.profile, tc.qdisc, tc.memBytes)

			for _, mustContain := range []string{
				"net.core.rmem_max = " + tc.wantRmemMax,
				"net.core.wmem_max = " + tc.wantRmemMax,
				"net.ipv4.tcp_rmem = 4096 87380 " + tc.wantRmemMax,
				"net.ipv4.tcp_wmem = 4096 65536 " + tc.wantRmemMax,
				"net.core.default_qdisc = " + tc.qdisc,
				"net.ipv4.tcp_congestion_control = bbr",
				"net.ipv4.tcp_slow_start_after_idle = 0",
				"net.ipv4.tcp_mtu_probing = 1",
				"net.ipv4.tcp_notsent_lowat = 16384",
				"net.ipv4.tcp_fastopen = 3",
				"net.ipv4.tcp_window_scaling = 1",
			} {
				if !strings.Contains(content, mustContain) {
					t.Fatalf("expected rendered sysctl to contain %q, got:\n%s", mustContain, content)
				}
			}

			for _, forbidden := range []string{"disable_ipv6", "tcp_ecn"} {
				if strings.Contains(content, forbidden) {
					t.Fatalf("rendered sysctl must NEVER contain %q, got:\n%s", forbidden, content)
				}
			}
		})
	}
}

func TestCakeUnavailableFallsBackToFQ(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "99-edgelink-net-tune.conf")
	modPath := filepath.Join(dir, "edgelink-bbr.conf")

	var execCalls []string
	liveQdisc := "pfifo_fast"
	liveCC := "bbr"
	liveRmem := "16777216"

	mgr := NewHostManager(Config{
		GOOS:            "linux",
		ConfPath:        confPath,
		ModulesConfPath: modPath,
		StateDir:        dir,
		MemTotalReader: func() (uint64, error) {
			return 1024 * 1024 * 1024, nil
		},
		SysctlReader: func(key string) (string, error) {
			switch key {
			case "net.ipv4.tcp_available_congestion_control":
				return "cubic reno bbr", nil
			case "net.ipv4.tcp_congestion_control":
				return liveCC, nil
			case "net.core.default_qdisc":
				return liveQdisc, nil
			case "net.core.rmem_max":
				return liveRmem, nil
			default:
				return "0", nil
			}
		},
		ExecRunner: func(_ context.Context, bin string, args ...string) (string, error) {
			execCalls = append(execCalls, bin+" "+strings.Join(args, " "))
			if bin == "modprobe" && slices.Contains(args, "sch_cake") {
				return "modprobe: FATAL: Module sch_cake not found", errors.New("exit status 1")
			}
			if bin == "sysctl" && len(args) >= 2 && args[0] == "-p" {
				liveQdisc = "fq"
				return "", nil
			}
			return "", nil
		},
	})

	outcome, err := mgr.Apply(context.Background(), &protocol.DesiredNetTune{
		Profile: "bbr_cake",
		SHA256:  "sha-cake",
	})
	if err != nil {
		t.Fatalf("Apply bbr_cake fallback expected nil err, got %v", err)
	}
	if !outcome.Changed || outcome.RolledBack || outcome.Skipped {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	if !strings.Contains(strings.ToLower(outcome.Note), "fq") {
		t.Fatalf("expected fallback note mentioning fq, got %q", outcome.Note)
	}

	raw, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read confPath: %v", err)
	}
	if !strings.Contains(string(raw), "net.core.default_qdisc = fq") {
		t.Fatalf("expected fallback fq in confPath, got:\n%s", string(raw))
	}

	st := mgr.LiveStatus(context.Background())
	if st.Qdisc != "fq" || st.CC != "bbr" || st.RmemMax != 16777216 {
		t.Fatalf("unexpected LiveStatus: %+v", st)
	}
	if !strings.Contains(strings.ToLower(st.Note), "fq") {
		t.Fatalf("expected LiveStatus.Note explaining fq fallback, got %q", st.Note)
	}
	_ = execCalls
}

func TestSysctlApplyFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "99-edgelink-net-tune.conf")
	modPath := filepath.Join(dir, "edgelink-bbr.conf")

	const prevConf = "# previous config\nnet.core.default_qdisc = fq\n"
	if err := os.WriteFile(confPath, []byte(prevConf), 0o644); err != nil {
		t.Fatalf("seed prevConf: %v", err)
	}

	mgr := NewHostManager(Config{
		GOOS:            "linux",
		ConfPath:        confPath,
		ModulesConfPath: modPath,
		StateDir:        dir,
		MemTotalReader: func() (uint64, error) {
			return 2048 * 1024 * 1024, nil
		},
		SysctlReader: func(key string) (string, error) {
			if key == "net.ipv4.tcp_available_congestion_control" {
				return "cubic bbr", nil
			}
			return "1", nil
		},
		ExecRunner: func(_ context.Context, bin string, args ...string) (string, error) {
			if bin == "sysctl" && len(args) >= 2 && args[0] == "-p" {
				return "sysctl: permission denied on key", errors.New("exit status 255")
			}
			return "", nil
		},
	})

	outcome, err := mgr.Apply(context.Background(), &protocol.DesiredNetTune{
		Profile: "bbr_fq",
		SHA256:  "sha-fail",
	})
	if err == nil {
		t.Fatal("expected Apply error when sysctl -p fails")
	}
	if !outcome.RolledBack {
		t.Fatalf("expected outcome.RolledBack=true, got %+v", outcome)
	}

	gotConf, readErr := os.ReadFile(confPath)
	if readErr != nil {
		t.Fatalf("read restored confPath: %v", readErr)
	}
	if string(gotConf) != prevConf {
		t.Fatalf("confPath not restored byte-for-byte: got %q, want %q", string(gotConf), prevConf)
	}
	if _, statErr := os.Stat(modPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected newly created modPath removed on rollback, statErr=%v", statErr)
	}
}

func TestDisableProfileRemovesManagedFilesAndReverts(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "99-edgelink-net-tune.conf")
	modPath := filepath.Join(dir, "edgelink-bbr.conf")

	var cmds []string
	mgr := NewHostManager(Config{
		GOOS:            "linux",
		ConfPath:        confPath,
		ModulesConfPath: modPath,
		StateDir:        dir,
		MemTotalReader: func() (uint64, error) {
			return 1024 * 1024 * 1024, nil
		},
		SysctlReader: func(key string) (string, error) {
			switch key {
			case "net.ipv4.tcp_available_congestion_control":
				return "cubic bbr", nil
			case "net.ipv4.tcp_congestion_control":
				return "cubic", nil
			case "net.core.default_qdisc":
				return "pfifo_fast", nil
			case "net.core.rmem_max":
				return "212992", nil
			default:
				return "0", nil
			}
		},
		ExecRunner: func(_ context.Context, bin string, args ...string) (string, error) {
			cmds = append(cmds, bin+" "+strings.Join(args, " "))
			return "", nil
		},
	})

	if _, err := mgr.Apply(context.Background(), &protocol.DesiredNetTune{
		Profile: "bbr_fq",
		SHA256:  "sha-on",
	}); err != nil {
		t.Fatalf("Apply bbr_fq: %v", err)
	}
	if _, err := os.Stat(confPath); err != nil {
		t.Fatalf("expected confPath created: %v", err)
	}
	if _, err := os.Stat(modPath); err != nil {
		t.Fatalf("expected modPath created: %v", err)
	}

	outcome, err := mgr.Apply(context.Background(), &protocol.DesiredNetTune{
		Profile: "off",
		SHA256:  "sha-off",
	})
	if err != nil {
		t.Fatalf("Apply off: %v", err)
	}
	if !outcome.Changed {
		t.Fatalf("expected Changed=true when disabling active profile, got %+v", outcome)
	}
	if _, err := os.Stat(confPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected confPath removed, err=%v", err)
	}
	if _, err := os.Stat(modPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected modPath removed, err=%v", err)
	}
	hasSystemReload := false
	for _, c := range cmds {
		if strings.Contains(c, "sysctl --system") || strings.Contains(c, "sysctl -w") {
			hasSystemReload = true
			break
		}
	}
	if !hasSystemReload {
		t.Fatalf("expected sysctl revert command on off, got cmds=%v", cmds)
	}
}

func TestNonLinuxSkipsCleanly(t *testing.T) {
	mgr := NewHostManager(Config{
		GOOS: "windows",
	})
	outcome, err := mgr.Apply(context.Background(), &protocol.DesiredNetTune{
		Profile: "bbr_fq",
		SHA256:  "sha-win",
	})
	if err != nil {
		t.Fatalf("expected nil err on non-linux, got %v", err)
	}
	if !outcome.Skipped {
		t.Fatalf("expected outcome.Skipped=true on non-linux, got %+v", outcome)
	}
}

func TestHostManagerHydratesProfileAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "99-edgelink-net-tune.conf")
	modPath := filepath.Join(dir, "edgelink-bbr.conf")

	liveQdisc := "pfifo_fast"
	sysReader := func(key string) (string, error) {
		switch key {
		case "net.ipv4.tcp_available_congestion_control":
			return "cubic bbr", nil
		case "net.ipv4.tcp_congestion_control":
			return "bbr", nil
		case "net.core.default_qdisc":
			return liveQdisc, nil
		case "net.core.rmem_max":
			return "16777216", nil
		default:
			return "0", nil
		}
	}

	mgr1 := NewHostManager(Config{
		GOOS:            "linux",
		ConfPath:        confPath,
		ModulesConfPath: modPath,
		StateDir:        dir,
		MemTotalReader:  func() (uint64, error) { return 1024 * 1024 * 1024, nil },
		SysctlReader:    sysReader,
		ExecRunner: func(_ context.Context, bin string, args ...string) (string, error) {
			if bin == "modprobe" && slices.Contains(args, "sch_cake") {
				return "not found", errors.New("exit status 1")
			}
			if bin == "sysctl" && len(args) >= 2 && args[0] == "-p" {
				liveQdisc = "fq"
			}
			return "", nil
		},
	})

	if _, err := mgr1.Apply(context.Background(), &protocol.DesiredNetTune{
		Profile: "bbr_cake",
		SHA256:  "sha-cake-fallback",
	}); err != nil {
		t.Fatalf("mgr1.Apply: %v", err)
	}

	// Simulate edgelink-agent restart: construct a brand-new HostManager pointing to the same ConfPath
	// WITHOUT calling Apply again. LiveStatus must hydrate Profile and fallback Note from disk.
	mgr2 := NewHostManager(Config{
		GOOS:            "linux",
		ConfPath:        confPath,
		ModulesConfPath: modPath,
		StateDir:        dir,
		SysctlReader:    sysReader,
	})

	st := mgr2.LiveStatus(context.Background())
	if st.Profile != "bbr_cake" {
		t.Fatalf("expected hydrated Profile='bbr_cake', got %q (status=%+v)", st.Profile, st)
	}
	if !strings.Contains(strings.ToLower(st.Note), "fq") {
		t.Fatalf("expected hydrated fallback Note mentioning fq, got %q (status=%+v)", st.Note, st)
	}
	if st.CC != "bbr" || st.Qdisc != "fq" || st.RmemMax != 16777216 {
		t.Fatalf("unexpected live sysctl metrics: %+v", st)
	}
}
