package client

import (
	"bytes"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"edgelink/internal/agent/dnsmgr"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, l := range strings.Split(s.b.String(), "\n") {
		if strings.Contains(l, "dns auto-select") {
			out = append(out, l)
		}
	}
	return out
}

// aptOutput mimics apt-get on a Debian 11 box whose security mirror dropped the
// package files: long progress output with the 404 lines near the end.
func aptOutput() string {
	var b strings.Builder
	b.WriteString("Reading package lists...\nBuilding dependency tree...\nReading state information...\n")
	for i := 0; i < 80; i++ {
		b.WriteString("Get:1 http://deb.debian.org/debian bullseye/main amd64 libevent-2.1-7 amd64 2.1.12-stable-1 [188 kB]\n")
	}
	b.WriteString("Err:3 http://security.debian.org/debian-security bullseye-security/main amd64 unbound amd64 1.13.1-1+deb11u5\n  404  Not Found [IP: 151.101.2.132 80]\n")
	b.WriteString("E: Failed to fetch http://security.debian.org/debian-security/pool/updates/main/u/unbound/unbound_1.13.1-1+deb11u5_amd64.deb  404  Not Found [IP: 151.101.2.132 80]\n")
	b.WriteString("E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?")
	return b.String()
}

func TestClient_DNSAutoFailureLoggedLocally(t *testing.T) {
	const fetchURL = "http://security.debian.org/debian-security/pool/updates/main/u/unbound/unbound_1.13.1-1+deb11u5_amd64.deb"
	cause := errors.New("apt-get install -y --no-install-recommends unbound dns-root-data failed: exit status 100 (" + aptOutput() + ")")

	newClient := func(t *testing.T) (*Client, *autoDNSMock, *syncBuffer) {
		t.Helper()
		mock := newAutoDNSMock(dnsmgr.MethodStandard)
		cl := newDNSTestClient(t, filepath.Join(t.TempDir(), "state.json"), mock, &mockDriver{})
		buf := &syncBuffer{}
		cl.logger = log.New(buf, "", log.LstdFlags)
		cl.dnsInitialDelay = time.Hour
		cl.dnsInterval = time.Hour
		cl.beginDNSSession(true)
		return cl, mock, buf
	}

	t.Run("cause_logged_once_bounded_and_never_sent", func(t *testing.T) {
		cl, mock, buf := newClient(t)
		mock.failReason = dnsmgr.ReasonInstallFailed
		mock.failCause = cause
		res := applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))

		// The Center Node still gets only the short reason code.
		if res.ErrorMessage != "dns auto-select failed: install_failed" || res.Steps["dns"].Error != res.ErrorMessage {
			t.Fatalf("apply.result must carry only the reason code: %q / %q", res.ErrorMessage, res.Steps["dns"].Error)
		}
		rep := cl.dnsCheckSnapshot()
		for _, v := range []string{res.ErrorMessage, rep.Detail, rep.Reason, rep.Standard, rep.TCPOnly} {
			if strings.Contains(v, "404") || strings.Contains(v, "http") || strings.Contains(v, "apt-get") {
				t.Fatalf("command output must not reach the Center Node: %q", v)
			}
		}

		lines := buf.lines()
		if len(lines) != 1 {
			t.Fatalf("expected one log line, got %d: %q", len(lines), lines)
		}
		l := lines[0]
		for _, want := range []string{"apply", "v1", "reason=install_failed", "apt-get install", fetchURL, "404  Not Found"} {
			if !strings.Contains(l, want) {
				t.Fatalf("log line must contain %q: %s", want, l)
			}
		}
		if len(l) > 2400 {
			t.Fatalf("log line must be bounded, got %d bytes", len(l))
		}
		if !strings.Contains(l, "bytes omitted") {
			t.Fatalf("a long cause must be shortened visibly: %s", l)
		}

		// A later target that fails the same way logs a short line, not the output again.
		applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate), "a"))
		lines = buf.lines()
		if len(lines) != 2 {
			t.Fatalf("expected a second, short line: %q", lines)
		}
		if strings.Contains(lines[1], "404") || len(lines[1]) > 300 || !strings.Contains(lines[1], "reason=install_failed") ||
			!strings.Contains(lines[1], "same cause") {
			t.Fatalf("a repeated failure must be one short line: %s", lines[1])
		}
		// A different cause is logged in full again.
		mock.amu.Lock()
		mock.failCause = errors.New("unbound-checkconf: /etc/unbound/unbound.conf:3: error: syntax error")
		mock.failReason = dnsmgr.ReasonCheckconfFailed
		mock.amu.Unlock()
		applyDNSFrame(t, cl, singboxFrame(3, dnsTestDesired(dnsTestTemplate), "a"))
		lines = buf.lines()
		if len(lines) != 3 || !strings.Contains(lines[2], "reason=checkconf_failed") || !strings.Contains(lines[2], "syntax error") {
			t.Fatalf("a new cause must be logged in full: %q", lines)
		}
	})

	t.Run("rollback_error_logged", func(t *testing.T) {
		cl, mock, buf := newClient(t)
		mock.failReason = dnsmgr.ReasonReloadFailed
		mock.failCause = errors.New("systemctl reload unbound failed: exit status 1 (job failed)")
		mock.rollbackErr = errors.New("restore /etc/unbound/unbound.conf.d/zz-edgelink.conf: read-only file system")
		res := applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		if strings.Contains(res.ErrorMessage, "read-only") || strings.Contains(res.ErrorMessage, "systemctl") {
			t.Fatalf("apply.result leaked details: %q", res.ErrorMessage)
		}
		lines := buf.lines()
		if len(lines) != 1 || !strings.Contains(lines[0], "job failed") || !strings.Contains(lines[0], "rollback: restore") ||
			!strings.Contains(lines[0], "read-only file system") {
			t.Fatalf("cause and rollback error must both be logged: %q", lines)
		}
	})

	t.Run("reapply_failure_and_failed_restore_logged", func(t *testing.T) {
		cl, mock, buf := newClient(t)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		mock.amu.Lock()
		mock.failReason = dnsmgr.ReasonLocalFailed
		mock.failCause = errors.New("local samples 0/2")
		mock.amu.Unlock()
		cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindReapply, expectedVersion: 1})
		lines := buf.lines()
		if len(lines) != 1 || !strings.Contains(lines[0], "reapply v1") || !strings.Contains(lines[0], "local samples 0/2") {
			t.Fatalf("a failed reapply must be logged: %q", lines)
		}

		// A later step fails and restoring DNS fails too: the restore error is logged.
		cl2, mock2, buf2 := newClient(t)
		mock2.restoreErr = errors.New("systemctl reload unbound failed: exit status 1")
		drv := &mockDriver{applyErr: errors.New("sing-box check failed")}
		cl2.driver = drv
		applyDNSFrame(t, cl2, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		lines = buf2.lines()
		if len(lines) != 1 || !strings.Contains(lines[0], "reason=rollback_failed") || !strings.Contains(lines[0], "exit status 1") {
			t.Fatalf("a failed DNS restore must be logged: %q", lines)
		}
	})

	t.Run("repeat_window_follows_the_clock", func(t *testing.T) {
		cl, mock, buf := newClient(t)
		now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		cl.now = func() time.Time { return now }
		mock.failReason = dnsmgr.ReasonInstallFailed
		mock.failCause = cause
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		now = now.Add(59 * time.Minute)
		applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate), "a"))
		now = now.Add(2 * time.Minute) // 61 minutes after the full line
		applyDNSFrame(t, cl, singboxFrame(3, dnsTestDesired(dnsTestTemplate), "a"))
		lines := buf.lines()
		if len(lines) != 3 {
			t.Fatalf("lines = %q", lines)
		}
		if !strings.Contains(lines[0], fetchURL) || !strings.Contains(lines[1], "same cause as logged at 2026-12-19T10:00:00Z") ||
			strings.Contains(lines[1], "404") || !strings.Contains(lines[2], fetchURL) {
			t.Fatalf("within an hour a short line, after an hour the full cause again: %q", lines)
		}
	})

	t.Run("apt_404_from_another_mirror_address_is_the_same_failure", func(t *testing.T) {
		// Real apt-get output (Debian 12 apt, local flat mirror whose index lists
		// unbound but which serves only dns-root-data), captured from two rounds
		// whose mirror answered from different addresses; the second also shows
		// a different transfer rate.
		real404 := func(ip, rate string) error {
			out := strings.Join([]string{
				"Reading package lists...", "Building dependency tree...", "Reading state information...",
				"The following additional packages will be installed:", "  libunbound8 unbound-anchor",
				"The following NEW packages will be installed:", "  dns-root-data libunbound8 unbound unbound-anchor",
				"0 upgraded, 4 newly installed, 0 to remove and 0 not upgraded.", "Need to get 1566 kB of archives.",
				"After this operation, 0 B of additional disk space will be used.",
				"Get:1 http://security.debian.org/debian-security bullseye-security/main amd64 dns-root-data all 2024071801~deb11u1 [7312 B]",
				"Err:2 http://security.debian.org/debian-security bullseye-security/main amd64 libunbound8 amd64 1.13.1-1+deb11u7",
				"  404  Not Found [IP: " + ip + " 80]",
				"Err:3 http://security.debian.org/debian-security bullseye-security/main amd64 unbound amd64 1.13.1-1+deb11u7",
				"  404  Not Found [IP: " + ip + " 80]",
				"Fetched 7312 B in 0s (" + rate + ")",
				"E: Failed to fetch http://security.debian.org/debian-security/pool/updates/main/u/unbound/libunbound8_1.13.1-1%2bdeb11u7_amd64.deb  404  Not Found [IP: " + ip + " 80]",
				"E: Failed to fetch http://security.debian.org/debian-security/pool/updates/main/u/unbound/unbound_1.13.1-1%2bdeb11u7_amd64.deb  404  Not Found [IP: " + ip + " 80]",
				"E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?",
			}, "\n")
			return errors.New("apt-get install -y --no-install-recommends unbound dns-root-data failed: exit status 100 (" + out + ")")
		}
		cl, mock, buf := newClient(t)
		mock.failReason = dnsmgr.ReasonInstallFailed
		mock.failCause = real404("151.101.2.132", "0 B/s")
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		mock.amu.Lock()
		mock.failCause = real404("2a04:4e42:8e::644", "36.5 kB/s")
		mock.amu.Unlock()
		applyDNSFrame(t, cl, singboxFrame(2, dnsTestDesired(dnsTestTemplate), "a"))
		lines := buf.lines()
		if len(lines) != 2 || !strings.Contains(lines[0], "151.101.2.132") || strings.Contains(lines[1], "404") ||
			!strings.Contains(lines[1], "same cause") {
			t.Fatalf("an apt 404 that differs only in mirror address and rate must log one full line: %q", lines)
		}
		// A different apt failure with the same reason code is logged in full.
		mock.amu.Lock()
		mock.failCause = errors.New("apt-get install -y --no-install-recommends unbound dns-root-data failed: exit status 100 (Reading package lists...\nE: Unable to locate package unbound)")
		mock.amu.Unlock()
		applyDNSFrame(t, cl, singboxFrame(3, dnsTestDesired(dnsTestTemplate), "a"))
		lines = buf.lines()
		if len(lines) != 3 || !strings.Contains(lines[2], "Unable to locate package unbound") {
			t.Fatalf("a different cause must be logged in full: %q", lines)
		}
	})

	t.Run("control_and_separator_characters_become_spaces", func(t *testing.T) {
		got := oneLineLog("a\u0085b\u2028c\u2029d\u009be\tf\x00g\x7fh\r\ni")
		if got != "a b c d e f g h | i" {
			t.Fatalf("oneLineLog = %q", got)
		}
		cl, mock, buf := newClient(t)
		mock.failReason = dnsmgr.ReasonReloadFailed
		mock.failCause = errors.New("x\u2028y\u0085z")
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		lines := buf.lines()
		if len(lines) != 1 || !strings.Contains(lines[0], "x y z") || strings.ContainsAny(lines[0], "\u2028\u2029\u0085") {
			t.Fatalf("log line = %q", lines)
		}
	})

	t.Run("reapply_unreadable_base_logged", func(t *testing.T) {
		cl, mock, buf := newClient(t)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		mock.amu.Lock()
		mock.fileSHA = "drifted"
		mock.amu.Unlock()
		cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindReapply, expectedVersion: 1})
		lines := buf.lines()
		if len(lines) != 1 || !strings.Contains(lines[0], "reapply v1 failed: reason=config_conflict") || !strings.Contains(lines[0], "cause: no base") {
			t.Fatalf("an unreadable base on reapply must be logged: %q", lines)
		}
	})

	t.Run("reapply_undone_after_cancel_restore_failure_logged", func(t *testing.T) {
		cl, mock, buf := newClient(t)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		release, started := make(chan struct{}), make(chan struct{})
		defer close(release)
		mock.amu.Lock()
		mock.method = dnsmgr.MethodTCPOnly
		mock.blockNext, mock.started, mock.successOnCancel = release, started, true
		mock.restoreErr = errors.New("restore after cancel: unbound reload failed")
		mock.amu.Unlock()
		done := make(chan struct{})
		go func() { defer close(done); cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindReapply, expectedVersion: 1}) }()
		<-started
		cl.invalidateDNSChecks()
		<-done
		lines := buf.lines()
		if len(lines) != 1 || !strings.Contains(lines[0], "reapply v1 failed: reason=rollback_failed") ||
			!strings.Contains(lines[0], "rollback: restore after cancel: unbound reload failed") {
			t.Fatalf("a failed restore of a cancelled reapply must be logged: %q", lines)
		}
	})

	t.Run("reapply_unsaved_restore_failure_logged", func(t *testing.T) {
		cl, mock, buf := newClient(t)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		mock.amu.Lock()
		mock.method = dnsmgr.MethodTCPOnly
		mock.restoreErr = errors.New("restore after unsaved reapply: read-only file system")
		mock.amu.Unlock()
		blocker := filepath.Join(filepath.Dir(cl.statePath), "blocker")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		cl.statePath = filepath.Join(blocker, "state.json")
		cl.runDNSJob(t.Context(), dnsJob{kind: dnsKindReapply, expectedVersion: 1})
		lines := buf.lines()
		if len(lines) != 1 || !strings.Contains(lines[0], "reapply v1 failed: reason=rollback_failed") ||
			!strings.Contains(lines[0], "rollback: restore after unsaved reapply: read-only file system") {
			t.Fatalf("a failed restore after an unsaved reapply must be logged: %q", lines)
		}
	})

	t.Run("preempted_reapply_is_not_a_failure_log", func(t *testing.T) {
		cl, _, buf := newClient(t)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		cl.logDNSAutoFailure(dnsKindReapply, 1, &dnsmgr.AutoError{Reason: dnsmgr.ReasonCanceled, Cause: errors.New("context canceled")})
		if lines := buf.lines(); len(lines) != 0 {
			t.Fatalf("a cancellation is not logged as a failure: %q", lines)
		}
	})
}
