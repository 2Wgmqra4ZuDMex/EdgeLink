package client

import (
	"bytes"
	"errors"
	"log"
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

	t.Run("preempted_reapply_is_not_a_failure_log", func(t *testing.T) {
		cl, _, buf := newClient(t)
		applyDNSFrame(t, cl, singboxFrame(1, dnsTestDesired(dnsTestTemplate), "a"))
		cl.logDNSAutoFailure(dnsKindReapply, 1, &dnsmgr.AutoError{Reason: dnsmgr.ReasonCanceled, Cause: errors.New("context canceled")})
		if lines := buf.lines(); len(lines) != 0 {
			t.Fatalf("a cancellation is not logged as a failure: %q", lines)
		}
	})
}
