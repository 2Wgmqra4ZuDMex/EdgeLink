package dnsmgr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"edgelink/internal/pkg/protocol"
)

// fakeUnbound models a host with Unbound, unbound-checkconf, unbound-control,
// systemctl and apt-get. It never touches real services: every command is
// answered in memory and the "running" config is whatever was loaded last.
type fakeUnbound struct {
	t       *testing.T
	root    string
	main    string
	managed string

	mu                 sync.Mutex
	installed          bool
	installCalls       int
	installErr         error
	installBlock       bool
	alive              bool
	running            string
	reloads            []string // method of each loaded config: standard / tcp_only
	reloadFailAt       map[int]bool
	verbs              []string // systemctl reload/restart/start in order
	pid                int      // systemd MainPID; a restart/start makes a new process
	noShow             bool     // systemctl show unsupported
	writesSeen         int
	checkTargets       []string
	unknown            map[string]bool
	badValue           map[string]bool
	controlCerts       bool
	controlForward     bool
	controlTCPUpstream string
	syntaxError        bool
	// fileForward: the loaded config has a forward-zone for ".".
	fileForward bool
	// runtimeForward: added with "unbound-control forward"; a reload or
	// restart drops it.
	runtimeForward bool
	// link models openresolv / Debian resolvconf; nil means neither.
	link *fakeLink

	udpPath bool
	tcpPath bool
	// local resolution behaviour per loaded method, keyed by sample name.
	localStd  func(name string, qtype uint16) string
	localTCP  func(name string, qtype uint16) string
	localHook func(ctx context.Context) error
	exchanges int
}

const fakeTemplate = "# Managed by EdgeLink - do not edit manually\nserver:\n  interface: 127.0.0.1\n  port: 53\n  access-control: 127.0.0.0/8 allow\n  access-control: 0.0.0.0/0 refuse\n  do-ip4: yes\n  do-ip6: no\n  hide-identity: yes\n"

func newFakeUnbound(t *testing.T) *fakeUnbound {
	t.Helper()
	root := t.TempDir()
	f := &fakeUnbound{
		t:         t,
		root:      root,
		main:      filepath.Join(root, "etc", "unbound", "unbound.conf"),
		managed:   filepath.Join(root, "etc", "unbound", "unbound.conf.d", "zz-edgelink.conf"),
		installed: true,
		unknown:   map[string]bool{},
		udpPath:   true,
		tcpPath:   true,
		localStd:  func(string, uint16) string { return ResultOK },
		localTCP:  func(string, uint16) string { return ResultOK },
		pid:       100,
	}
	f.writeMain("server:\n  verbosity: 1\nremote-control:\n  control-enable: no\ninclude: \"" + filepath.Join(filepath.Dir(f.managed), "*.conf") + "\"\n")
	return f
}

func (f *fakeUnbound) writeMain(content string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(f.main), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.main, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeUnbound) writeManaged(content string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(f.managed), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.managed, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeUnbound) readManaged() ([]byte, bool) {
	b, err := os.ReadFile(f.managed)
	if err != nil {
		return nil, false
	}
	return b, true
}

type confLine struct {
	file string
	no   int
	key  string
	val  string
}

// merged expands include: lines (globs) the way unbound does.
func (f *fakeUnbound) merged(path string) ([]confLine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []confLine
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			out = append(out, confLine{file: path, no: i + 1, key: line})
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.Trim(strings.TrimSpace(line[idx+1:]), "\"")
		if key == "include" || key == "include-toplevel" {
			matches, _ := filepath.Glob(val)
			for _, m := range matches {
				sub, err := f.merged(m)
				if err != nil {
					return nil, err
				}
				out = append(out, sub...)
			}
			continue
		}
		out = append(out, confLine{file: path, no: i + 1, key: key, val: val})
	}
	return out, nil
}

var fakeDefaults = map[string]string{
	"interface-automatic": "no",
	"port":                "53",
	"do-udp":              "yes",
	"do-tcp":              "yes",
	"tcp-upstream":        "no",
	"tls-upstream":        "no",
	"ssl-upstream":        "no",
	"outgoing-num-tcp":    "10",
	"discard-timeout":     "1900",
	"control-enable":      "yes",
}

func (f *fakeUnbound) checkconf(args []string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(args) >= 3 && args[0] == "-o" {
		opt, target := args[1], args[2]
		if f.unknown[opt] {
			return fmt.Sprintf("[1] unbound-checkconf[1:0] fatal error: cannot print option '%s'\n", opt), errors.New("exit status 1")
		}
		lines, err := f.merged(target)
		if err != nil {
			return "could not read " + target, errors.New("exit status 1")
		}
		var vals []string
		for _, l := range lines {
			if l.key == opt {
				vals = append(vals, l.val)
			}
		}
		if opt == "interface" || opt == "access-control" {
			if len(vals) == 0 {
				return "", nil
			}
			return strings.Join(vals, "\n") + "\n", nil
		}
		if len(vals) == 0 {
			return fakeDefaults[opt] + "\n", nil
		}
		return vals[len(vals)-1] + "\n", nil
	}
	if len(args) != 1 {
		return "usage", errors.New("exit status 1")
	}
	target := args[0]
	f.checkTargets = append(f.checkTargets, target)
	if f.syntaxError && target == f.main {
		return target + ":2: error: syntax error\nread " + target + " failed: 1 errors in configuration file\n", errors.New("exit status 1")
	}
	lines, err := f.merged(target)
	if err != nil {
		return "could not open " + target, errors.New("exit status 1")
	}
	var errs []string
	control := fakeDefaults["control-enable"]
	for _, l := range lines {
		if f.unknown[l.key] {
			errs = append(errs,
				fmt.Sprintf("%s:%d: error: unknown keyword '%s'", l.file, l.no, l.key),
				fmt.Sprintf("%s:%d: error: stray ':'", l.file, l.no),
				fmt.Sprintf("%s:%d: error: unknown keyword '%s'", l.file, l.no, l.val))
		}
		if f.badValue[l.key] {
			errs = append(errs, fmt.Sprintf("%s:%d: error: syntax error", l.file, l.no))
		}
		if l.key == "control-enable" {
			control = l.val
		}
	}
	if len(errs) > 0 {
		return strings.Join(errs, "\n") + fmt.Sprintf("\nread %s failed: %d errors in configuration file\n", target, len(errs)), errors.New("exit status 1")
	}
	if control == "yes" && !f.controlCerts {
		return "[1] unbound-checkconf[1:0] error: Error for server-key-file: /etc/unbound/unbound_server.key\n", errors.New("exit status 1")
	}
	return "unbound-checkconf: no errors in " + target + "\n", nil
}

func (f *fakeUnbound) load() error {
	lines, err := f.merged(f.main)
	if err != nil {
		return err
	}
	var b strings.Builder
	inForward := false
	f.fileForward = false
	for _, l := range lines {
		b.WriteString(l.key + ": " + l.val + "\n")
		switch {
		case l.val == "" && l.key != "name":
			inForward = l.key == "forward-zone"
		case inForward && l.key == "name" && l.val == ".":
			f.fileForward = true
		}
	}
	f.runtimeForward = false
	f.running = b.String()
	method := MethodStandard
	if strings.Contains(f.running, "tcp-upstream: yes") {
		method = MethodTCPOnly
	}
	f.reloads = append(f.reloads, method)
	f.alive = true
	return nil
}

func (f *fakeUnbound) runCmd(ctx context.Context, env []string, bin string, args ...string) (string, error) {
	switch filepath.Base(bin) {
	case "unbound-checkconf":
		return f.checkconf(args)
	case "systemctl":
		f.mu.Lock()
		defer f.mu.Unlock()
		switch args[0] {
		case "is-active":
			if f.alive {
				return "", nil
			}
			return "", errors.New("inactive")
		case "show":
			if f.noShow {
				return "", errors.New("unknown option")
			}
			if !f.alive {
				return "0\n", nil
			}
			return fmt.Sprintf("%d\n", f.pid), nil
		case "reload", "restart", "start":
			f.verbs = append(f.verbs, args[0])
			n := len(f.reloads)
			if f.reloadFailAt[n] {
				f.reloads = append(f.reloads, "failed")
				return "job failed", errors.New("exit status 1")
			}
			if args[0] == "reload" && !f.alive {
				return "not active", errors.New("exit status 1")
			}
			if args[0] != "reload" {
				f.pid++
			}
			if err := f.load(); err != nil {
				return "", err
			}
			if args[0] != "reload" && f.link != nil {
				f.link.unboundStartedLocked()
			}
			return "", nil
		case "enable":
			return "", nil
		}
	case "unbound-control":
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(args) >= 3 && args[0] == "-c" {
			args = args[2:]
		}
		if len(args) > 0 && args[0] == "get_option" {
			if f.controlTCPUpstream != "" {
				return f.controlTCPUpstream + "\n", nil
			}
			if strings.Contains(f.running, "tcp-upstream: yes") {
				return "yes\n", nil
			}
			return "no\n", nil
		}
		if len(args) > 0 && args[0] == "list_forwards" {
			if f.controlForward || f.fileForward || f.runtimeForward {
				return ". IN forward 192.0.2.53\n", nil
			}
			return "", nil
		}
		return "", errors.New("unsupported")
	case "resolvconf", "unbound-helper":
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.link == nil {
			return "", fmt.Errorf("unexpected command %s %v", bin, args)
		}
		return f.link.runLocked(filepath.Base(bin), args)
	case "apt-get":
		f.mu.Lock()
		defer f.mu.Unlock()
		if args[0] == "install" {
			f.installCalls++
			if f.installBlock {
				f.mu.Unlock()
				<-ctx.Done()
				f.mu.Lock()
				return "", ctx.Err()
			}
			if f.installErr != nil {
				return "E: failed", f.installErr
			}
			f.installed = true
		}
		return "", nil
	case "unbound":
		return "Version 1.17.1\n", nil
	}
	return "", fmt.Errorf("unexpected command %s %v", bin, args)
}

func (f *fakeUnbound) lookPath(file string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch file {
	case "unbound", "unbound-checkconf", "unbound-control":
		if !f.installed {
			return "", errors.New("not found")
		}
		return "/usr/sbin/" + file, nil
	case "systemctl":
		return "/bin/systemctl", nil
	case "apt-get":
		return "/usr/bin/apt-get", nil
	}
	return "", errors.New("not found")
}

func (f *fakeUnbound) isAuth(addr string) bool {
	for _, a := range append(append([]string(nil), rootServerAddrs...), comServerAddrs...) {
		if a == addr {
			return true
		}
	}
	return false
}

func (f *fakeUnbound) exchange(ctx context.Context, network, addr string, q *dns.Msg) (*dns.Msg, error) {
	f.mu.Lock()
	f.exchanges++
	hook := f.localHook
	f.mu.Unlock()
	if f.isAuth(addr) {
		ok := (network == "udp" && f.udpPath) || (network == "tcp" && f.tcpPath)
		if !ok {
			return nil, os.ErrDeadlineExceeded
		}
		return authoritativeOK(f.t, q), nil
	}
	if addr != defaultListenAddr {
		return nil, fmt.Errorf("unexpected exchange target %s", addr)
	}
	if hook != nil {
		if err := hook(ctx); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	alive := f.alive
	tcpOnly := strings.Contains(f.running, "tcp-upstream: yes")
	behave := f.localStd
	if tcpOnly {
		behave = f.localTCP
	}
	f.mu.Unlock()
	if !alive {
		return nil, errors.New("connection refused")
	}
	name, qtype := q.Question[0].Name, q.Question[0].Qtype
	switch behave(name, qtype) {
	case ResultOK:
		return localOK(f.t, q), nil
	case ResultServfail:
		return dnsReply(q, dns.RcodeServerFailure, false, true), nil
	case ResultTimeout:
		<-ctx.Done()
		return nil, ctx.Err()
	default:
		return dnsReply(q, dns.RcodeSuccess, false, true), nil
	}
}

func (f *fakeUnbound) manager() *UnboundHostManager {
	m := NewUnboundHostManager(Config{
		UnboundBin:      "unbound",
		MainConfigPath:  f.main,
		ManagedConfPath: f.managed,
		Exchange:        f.exchange,
		ResolverLink:    f.linkConfig(),
		Logf:            f.t.Logf,
	})
	m.goos = "linux"
	m.lookPath = f.lookPath
	m.runCmd = f.runCmd
	m.stat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	return m
}

func (f *fakeUnbound) state() (reloads []string, installCalls, exchanges int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.reloads...), f.installCalls, f.exchanges
}

func desiredTemplate(conf string) *protocol.DesiredDNS {
	sum := sha256.Sum256([]byte(conf))
	return &protocol.DesiredDNS{
		Mode:       "unbound_local",
		ListenAddr: "127.0.0.1:53",
		ConfigText: conf,
		SHA256:     hex.EncodeToString(sum[:]),
	}
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func autoReason(err error) string {
	var ae *AutoError
	if errors.As(err, &ae) {
		return ae.Reason
	}
	return ""
}

func TestAutoSelection(t *testing.T) {
	ctx := context.Background()

	t.Run("both_paths_standard", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.installed = false
		m := f.manager()
		out, err := m.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil {
			t.Fatalf("ApplyAuto: %v", err)
		}
		reloads, installs, _ := f.state()
		if out.Selected == nil || out.Selected.Method != MethodStandard || out.Selected.ChoiceReason != ChoiceUDPOK {
			t.Fatalf("selected = %+v, want standard/udp_ok", out.Selected)
		}
		if installs != 1 || !out.AutoInstalled {
			t.Fatalf("expected one install, got %d (out=%+v)", installs, out)
		}
		if len(reloads) != 1 || reloads[0] != MethodStandard {
			t.Fatalf("attempts = %v, want [standard]", reloads)
		}
		got, _ := f.readManaged()
		if string(got) != fakeTemplate {
			t.Fatalf("standard candidate must keep template bytes, got %q", got)
		}
		if out.Selected.BaseSHA != out.Selected.EffectiveSHA || out.SHA256 != out.Selected.EffectiveSHA {
			t.Fatalf("standard base/effective SHA must match: %+v sha=%s", out.Selected, out.SHA256)
		}
		if len(out.Selected.AppliedOptions) != 0 || len(out.Selected.OmittedOptions) != 0 {
			t.Fatalf("standard must carry no tuning options: %+v", out.Selected)
		}
		if out.Check == nil || out.Check.Standard != ResultOK || out.Check.TCPOnly != "" || out.Check.Local.Passed != 2 {
			t.Fatalf("check = %+v", out.Check)
		}
		if out.Restore == nil {
			t.Fatal("expected Restore for the applied change")
		}
	})

	t.Run("udp_only_standard_tcp_limited", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.tcpPath = false
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil || out.Selected.Method != MethodStandard {
			t.Fatalf("ApplyAuto = %+v, %v; want standard", out.Selected, err)
		}
		if out.Check.Paths.TCP == ResultOK {
			t.Fatalf("expected TCP path to be reported as limited, got %+v", out.Check.Paths)
		}
	})

	t.Run("tcp_only_direct", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.udpPath = false
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil {
			t.Fatalf("ApplyAuto: %v", err)
		}
		reloads, _, _ := f.state()
		if out.Selected.Method != MethodTCPOnly || out.Selected.ChoiceReason != ChoiceUDPFailed {
			t.Fatalf("selected = %+v, want tcp_only/udp_failed", out.Selected)
		}
		if len(reloads) != 1 || reloads[0] != MethodTCPOnly {
			t.Fatalf("attempts = %v, want [tcp_only]", reloads)
		}
		got, _ := f.readManaged()
		want := fakeTemplate + "  tcp-upstream: yes\n  discard-timeout: 9500\n"
		if string(got) != want {
			t.Fatalf("tcp_only candidate = %q, want %q", got, want)
		}
		if out.Selected.BaseSHA == out.Selected.EffectiveSHA || out.Selected.EffectiveSHA != shaHex(got) {
			t.Fatalf("tcp_only SHAs wrong: %+v", out.Selected)
		}
		if strings.Join(out.Selected.AppliedOptions, ",") != OptionDiscardTimeout || len(out.Selected.OmittedOptions) != 0 {
			t.Fatalf("options = %+v", out.Selected)
		}
		if out.Check.Standard != "" || out.Check.TCPOnly != ResultOK {
			t.Fatalf("check = %+v", out.Check)
		}
	})

	t.Run("standard_servfail_then_tcp_only", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.installed = false
		f.localStd = func(string, uint16) string { return ResultServfail }
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil {
			t.Fatalf("ApplyAuto: %v", err)
		}
		reloads, installs, _ := f.state()
		if strings.Join(reloads, ",") != "standard,tcp_only" || installs != 1 {
			t.Fatalf("attempts = %v installCalls = %d, want [standard,tcp_only] and 1", reloads, installs)
		}
		if out.Selected.Method != MethodTCPOnly || out.Selected.ChoiceReason != ChoiceStandardFailed {
			t.Fatalf("selected = %+v", out.Selected)
		}
		if out.Check.Standard != ReasonLocalFailed || out.Check.TCPOnly != ResultOK {
			t.Fatalf("check = %+v", out.Check)
		}
	})

	t.Run("paths_failed_no_install_no_write", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.installed = false
		f.udpPath, f.tcpPath = false, false
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonPathsFailed {
			t.Fatalf("err = %v, want paths_failed", err)
		}
		_, installs, _ := f.state()
		if _, exists := f.readManaged(); exists || installs != 0 {
			t.Fatalf("writes/installs must be zero: exists=%v installs=%d", exists, installs)
		}
		if out.Selected != nil || out.Check == nil || out.Check.Reason != ReasonPathsFailed {
			t.Fatalf("outcome = %+v", out)
		}
	})

	t.Run("system_mode_zero_probes", func(t *testing.T) {
		f := newFakeUnbound(t)
		out, err := f.manager().ApplyAuto(ctx, &protocol.DesiredDNS{Mode: "system"}, Selection{})
		if err != nil {
			t.Fatalf("system: %v", err)
		}
		_, _, ex := f.state()
		if ex != 0 {
			t.Fatalf("system mode must not probe, got %d exchanges", ex)
		}
		if out.Selected == nil || out.Selected.Method != MethodSystem {
			t.Fatalf("selected = %+v", out.Selected)
		}
	})

	t.Run("half_pass_keeps_standard", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.localStd = func(name string, _ uint16) string {
			if name == localSampleSets[0][0] {
				return ResultServfail
			}
			return ResultOK
		}
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		reloads, _, _ := f.state()
		if err != nil || out.Selected.Method != MethodStandard || len(reloads) != 1 {
			t.Fatalf("1/2 must keep standard without retry: sel=%+v reloads=%v err=%v", out.Selected, reloads, err)
		}
		if out.Check.Local.Passed != 1 || out.Check.Local.Total != 2 {
			t.Fatalf("local = %+v", out.Check.Local)
		}
	})

	t.Run("standard_fails_and_tcp_path_down_stops", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.tcpPath = false
		f.localStd = func(string, uint16) string { return ResultServfail }
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		reloads, _, _ := f.state()
		if autoReason(err) != ReasonLocalFailed || out.Selected != nil {
			t.Fatalf("err=%v sel=%+v", err, out.Selected)
		}
		if strings.Join(reloads, ",") != "standard" {
			t.Fatalf("must not try tcp_only without TCP path: %v", reloads)
		}
		if !out.RolledBack {
			t.Fatalf("expected rollback, got %+v", out)
		}
	})

	t.Run("replay_reuses_without_probe_or_reload", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.udpPath = false
		m := f.manager()
		desired := desiredTemplate(fakeTemplate)
		first, err := m.ApplyAuto(ctx, desired, Selection{})
		if err != nil {
			t.Fatal(err)
		}
		reloadsBefore, _, exBefore := f.state()
		second, err := m.ApplyAuto(ctx, desired, *first.Selected)
		if err != nil {
			t.Fatal(err)
		}
		reloads, _, ex := f.state()
		if !second.Skipped || len(reloads) != len(reloadsBefore) || ex != exBefore {
			t.Fatalf("replay must skip: out=%+v reloads %d->%d exchanges %d->%d", second, len(reloadsBefore), len(reloads), exBefore, ex)
		}
		if second.Selected == nil || second.Selected.EffectiveSHA != first.Selected.EffectiveSHA || second.SHA256 != first.SHA256 {
			t.Fatalf("replay selection = %+v", second.Selected)
		}
	})

	t.Run("drifted_file_repaired_with_selected_method", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.udpPath = false
		m := f.manager()
		desired := desiredTemplate(fakeTemplate)
		first, err := m.ApplyAuto(ctx, desired, Selection{})
		if err != nil {
			t.Fatal(err)
		}
		f.writeManaged(fakeTemplate)
		_, _, exBefore := f.state()
		out, err := m.ApplyAuto(ctx, desired, *first.Selected)
		if err != nil {
			t.Fatalf("repair: %v", err)
		}
		got, _ := f.readManaged()
		if out.Skipped || out.Selected.Method != MethodTCPOnly || shaHex(got) != first.Selected.EffectiveSHA {
			t.Fatalf("repair outcome %+v file %q", out, got)
		}
		reloads, _, ex := f.state()
		if reloads[len(reloads)-1] != MethodTCPOnly {
			t.Fatalf("repair must reload tcp_only, reloads=%v", reloads)
		}
		if ex-exBefore > 4 {
			t.Fatalf("repair must not re-run path selection, extra exchanges=%d", ex-exBefore)
		}
	})

	t.Run("reapply_with_unchanged_result_does_not_reload", func(t *testing.T) {
		f := newFakeUnbound(t)
		m := f.manager()
		desired := desiredTemplate(fakeTemplate)
		if _, err := m.ApplyAuto(ctx, desired, Selection{}); err != nil {
			t.Fatal(err)
		}
		before, _, _ := f.state()
		// Explicit reapply passes no previous selection: selection runs again,
		// picks the same method and bytes, and must not reload.
		out, err := m.ApplyAuto(ctx, desired, Selection{})
		if err != nil || out.Selected == nil || out.Selected.Method != MethodStandard {
			t.Fatalf("reapply = %+v %v", out.Selected, err)
		}
		after, _, _ := f.state()
		if len(after) != len(before) || out.Reloaded || out.Changed {
			t.Fatalf("unchanged reapply must not reload: reloads %v -> %v out=%+v", before, after, out)
		}
	})

	t.Run("legacy_record_migrates_only_when_file_matches", func(t *testing.T) {
		f := newFakeUnbound(t)
		desired := desiredTemplate(fakeTemplate)
		legacy := Selection{BaseSHA: desired.SHA256, EffectiveSHA: desired.SHA256, Method: MethodStandard, ChoiceReason: ChoiceLegacy}
		f.writeManaged(fakeTemplate)
		f.alive = true
		out, err := f.manager().ApplyAuto(ctx, desired, legacy)
		if err != nil || !out.Skipped {
			t.Fatalf("matching legacy file must be reused as standard: %+v %v", out, err)
		}
		f2 := newFakeUnbound(t)
		f2.udpPath = false
		f2.writeManaged("# drifted\nserver:\n  interface: 127.0.0.1\n")
		f2.alive = true
		out, err = f2.manager().ApplyAuto(ctx, desired, legacy)
		if err != nil || out.Selected.Method != MethodTCPOnly || out.Selected.ChoiceReason != ChoiceUDPFailed {
			t.Fatalf("drifted legacy record must run a full selection: %+v %v", out.Selected, err)
		}
	})

	t.Run("rollback_hides_failed_candidate_options", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.writeManaged(fakeTemplate)
		f.alive = true
		f.localStd = func(string, uint16) string { return ResultServfail }
		f.localTCP = func(string, uint16) string { return ResultServfail }
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonLocalFailed {
			t.Fatalf("err = %v", err)
		}
		if out.Selected != nil {
			t.Fatalf("failed apply must not report a selection: %+v", out.Selected)
		}
		got, _ := f.readManaged()
		if string(got) != fakeTemplate {
			t.Fatalf("original bytes not restored: %q", got)
		}
	})
}

func TestSelectionRollback(t *testing.T) {
	ctx := context.Background()
	const prior = "# prior host-applied EdgeLink file\nserver:\n  interface: 127.0.0.1\n"

	t.Run("two_failures_restore_original_bytes", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.writeManaged(prior)
		_ = os.Chmod(f.managed, 0o640)
		f.alive = true
		f.localStd = func(string, uint16) string { return ResultServfail }
		f.localTCP = func(string, uint16) string { return ResultTimeout }
		shrinkLocal(t)
		before, _ := f.readManaged()
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		var ae *AutoError
		if !errors.As(err, &ae) || ae.RollbackErr != nil || !out.RolledBack {
			t.Fatalf("err=%v out=%+v", err, out)
		}
		after, _ := f.readManaged()
		if !bytes.Equal(before, after) {
			t.Fatalf("bytes not restored: %q", after)
		}
		reloads, _, _ := f.state()
		if strings.Join(reloads, ",") != "standard,tcp_only,standard" {
			t.Fatalf("expected candidates then reload of original, got %v", reloads)
		}
		if strings.Contains(err.Error(), "tcp-upstream") || strings.Contains(err.Error(), "server:") {
			t.Fatalf("error must be a short safe reason, got %q", err.Error())
		}
	})

	t.Run("first_time_no_file", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.localStd = func(string, uint16) string { return ResultServfail }
		f.localTCP = func(string, uint16) string { return ResultServfail }
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonLocalFailed {
			t.Fatalf("err = %v", err)
		}
		if _, exists := f.readManaged(); exists {
			t.Fatal("newly created managed file must be removed")
		}
	})

	t.Run("cancel_restores_and_stops", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.writeManaged(prior)
		f.alive = true
		cctx, cancel := context.WithCancel(ctx)
		f.localHook = func(context.Context) error {
			cancel()
			return context.Canceled
		}
		out, err := f.manager().ApplyAuto(cctx, desiredTemplate(fakeTemplate), Selection{})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want canceled", err)
		}
		reloads, _, _ := f.state()
		if strings.Join(reloads, ",") != "standard,standard" {
			t.Fatalf("cancel must not try the next candidate, reloads=%v", reloads)
		}
		got, _ := f.readManaged()
		if string(got) != prior || out.Selected != nil {
			t.Fatalf("cancel must restore original: %q %+v", got, out.Selected)
		}
	})

	t.Run("install_failure", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.installed = false
		f.installErr = errors.New("exit status 100")
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonInstallFailed {
			t.Fatalf("err = %v", err)
		}
		if _, exists := f.readManaged(); exists {
			t.Fatal("install failure must not write")
		}
	})

	t.Run("install_timeout_honours_cancel", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.installed = false
		f.installBlock = true
		cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		_, err := f.manager().ApplyAuto(cctx, desiredTemplate(fakeTemplate), Selection{})
		if err == nil {
			t.Fatal("expected install timeout error")
		}
		if _, exists := f.readManaged(); exists {
			t.Fatal("install timeout must not write")
		}
	})

	t.Run("restore_failure_reported", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.writeManaged(prior)
		f.alive = true
		f.localStd = func(string, uint16) string { return ResultServfail }
		f.tcpPath = false
		f.reloadFailAt = map[int]bool{1: true, 2: true}
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		var ae *AutoError
		if !errors.As(err, &ae) || ae.RollbackErr == nil {
			t.Fatalf("expected rollback failure, got %v", err)
		}
	})

	t.Run("restore_func_after_success", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.writeManaged(prior)
		f.alive = true
		f.udpPath = false
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil {
			t.Fatal(err)
		}
		if err := out.Restore(ctx); err != nil {
			t.Fatalf("Restore: %v", err)
		}
		got, _ := f.readManaged()
		if string(got) != prior {
			t.Fatalf("Restore must bring back original bytes, got %q", got)
		}
		reloads, _, _ := f.state()
		if reloads[len(reloads)-1] != MethodStandard {
			t.Fatalf("Restore must reload the original config: %v", reloads)
		}
	})
}

func TestEffectiveDNSConfig(t *testing.T) {
	ctx := context.Background()

	t.Run("managed_path_not_included", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.writeMain("server:\n  verbosity: 1\nremote-control:\n  control-enable: no\n")
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonConfigConflict {
			t.Fatalf("err = %v, want config_conflict", err)
		}
		reloads, _, _ := f.state()
		if len(reloads) != 0 || !out.RolledBack {
			t.Fatalf("must stop before reload: %v %+v", reloads, out)
		}
	})

	t.Run("host_option_overrides_candidate", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.writeMain("server:\n  verbosity: 1\nremote-control:\n  control-enable: no\ninclude: \"" + filepath.Join(filepath.Dir(f.managed), "*.conf") + "\"\nserver:\n  tcp-upstream: yes\n")
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonConfigConflict {
			t.Fatalf("err = %v, want config_conflict", err)
		}
		reloads, _, _ := f.state()
		if len(reloads) != 0 {
			t.Fatalf("conflict must not reload or try another candidate: %v", reloads)
		}
	})

	t.Run("non_loopback_effective_interface_rejected", func(t *testing.T) {
		for _, iface := range []string{"0.0.0.0", "192.0.2.10", "::"} {
			f := newFakeUnbound(t)
			f.writeMain("server:\n  verbosity: 1\nremote-control:\n  control-enable: no\ninclude: \"" + filepath.Join(filepath.Dir(f.managed), "*.conf") + "\"\nserver:\n  interface: " + iface + "\n")
			out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
			if autoReason(err) != ReasonConfigConflict {
				t.Fatalf("effective interface %s must be refused, got %v", iface, err)
			}
			if reloads, _, _ := f.state(); len(reloads) != 0 || out.Selected != nil {
				t.Fatalf("interface %s: must stop before loading: reloads=%v", iface, reloads)
			}
		}
	})

	t.Run("non_loopback_allow_rejected", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.writeMain("server:\n  verbosity: 1\nremote-control:\n  control-enable: no\ninclude: \"" + filepath.Join(filepath.Dir(f.managed), "*.conf") + "\"\nserver:\n  access-control: 10.0.0.0/8 allow\n")
		if _, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); autoReason(err) != ReasonConfigConflict {
			t.Fatalf("non-loopback allow must be refused, got %v", err)
		}
	})

	t.Run("unbound_1_13_prints_ssl_upstream_only", func(t *testing.T) {
		// Debian 11 (1.13.1) cannot print "tls-upstream" with -o; its alias
		// "ssl-upstream" carries the same value.
		f := newFakeUnbound(t)
		f.unknown["tls-upstream"] = true
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil || out.Selected == nil {
			t.Fatalf("ApplyAuto on 1.13-style checkconf: %v", err)
		}
		f2 := newFakeUnbound(t)
		f2.unknown["tls-upstream"] = true
		f2.writeMain("server:\n  verbosity: 1\nremote-control:\n  control-enable: no\ninclude: \"" + filepath.Join(filepath.Dir(f2.managed), "*.conf") + "\"\nserver:\n  ssl-upstream: yes\n")
		if _, err := f2.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); autoReason(err) != ReasonConfigConflict {
			t.Fatalf("encrypted upstream via the alias must be refused, got %v", err)
		}
	})

	t.Run("global_forward_rejected", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.controlCerts = true
		f.writeMain("server:\n  verbosity: 1\nremote-control:\n  control-enable: yes\ninclude: \"" + filepath.Join(filepath.Dir(f.managed), "*.conf") + "\"\n")
		f.controlForward = true
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonConfigConflict {
			t.Fatalf("err = %v, want config_conflict for global forward", err)
		}
	})

	t.Run("template_with_reserved_directive_rejected", func(t *testing.T) {
		for _, line := range []string{"  tcp-upstream: yes\n", "  discard-timeout: 9500\n", "  tcp-auth-query-timeout: 1500\n", "  do-udp: no\n", "forward-zone:\n  name: .\n"} {
			f := newFakeUnbound(t)
			_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate+line), Selection{})
			if autoReason(err) != ReasonConfigConflict {
				t.Fatalf("template with %q: err = %v", line, err)
			}
			if _, exists := f.readManaged(); exists {
				t.Fatalf("template with %q must be rejected before writing", line)
			}
			_, _, ex := f.state()
			if ex != 0 {
				t.Fatalf("template with %q must be rejected before probing", line)
			}
		}
	})

	t.Run("sha_mismatch_rejected", func(t *testing.T) {
		f := newFakeUnbound(t)
		d := desiredTemplate(fakeTemplate)
		d.SHA256 = strings.Repeat("0", 64)
		if _, err := f.manager().ApplyAuto(ctx, d, Selection{}); autoReason(err) != ReasonConfigConflict {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("non_loopback_listen_rejected", func(t *testing.T) {
		f := newFakeUnbound(t)
		d := desiredTemplate(fakeTemplate)
		d.ListenAddr = "0.0.0.0:53"
		if _, err := f.manager().ApplyAuto(ctx, d, Selection{}); err == nil {
			t.Fatal("expected rejection")
		}
	})

	t.Run("local_udp_not_answering", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.tcpPath = false
		f.localStd = func(string, uint16) string { return ResultTimeout }
		shrinkLocal(t)
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonLocalFailed {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("process_active_is_not_a_pass", func(t *testing.T) {
		f := newFakeUnbound(t)
		m := f.manager()
		out, err := m.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil {
			t.Fatal(err)
		}
		f.localStd = func(string, uint16) string { return ResultServfail }
		if !m.IsAlive(ctx) {
			t.Fatal("fake service should be active")
		}
		check := m.CheckDNS(ctx, *out.Selected)
		if check.Local.Status != SampleFailed || check.Local.Passed != 0 {
			t.Fatalf("active process must not count as pass: %+v", check)
		}
		reloads, _, _ := f.state()
		if len(reloads) != 1 {
			t.Fatalf("read-only check must not reload: %v", reloads)
		}
	})

	t.Run("check_alternates_samples_and_detects_drift", func(t *testing.T) {
		f := newFakeUnbound(t)
		m := f.manager()
		out, err := m.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil {
			t.Fatal(err)
		}
		before, _ := f.readManaged()
		c1 := m.CheckDNS(ctx, *out.Selected)
		c2 := m.CheckDNS(ctx, *out.Selected)
		if c1.Local.Status != SampleOK || c2.Local.Status != SampleOK || c1.Paths.UDP != ResultOK {
			t.Fatalf("checks = %+v / %+v", c1, c2)
		}
		after, _ := f.readManaged()
		if !bytes.Equal(before, after) {
			t.Fatal("read-only check must not write")
		}
		f.writeManaged("server:\n  verbosity: 2\n")
		c3 := m.CheckDNS(ctx, *out.Selected)
		if c3.Reason != ReasonConfigConflict {
			t.Fatalf("drifted file must be reported, got %+v", c3)
		}
	})

	t.Run("read_base_strips_exact_suffix", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.udpPath = false
		m := f.manager()
		out, err := m.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil {
			t.Fatal(err)
		}
		base, err := m.ReadBase(*out.Selected)
		if err != nil || base.ConfigText != fakeTemplate || base.SHA256 != out.Selected.BaseSHA {
			t.Fatalf("ReadBase = %+v, %v", base, err)
		}
		wrongBase := out.Selected.Clone()
		wrongBase.BaseSHA = strings.Repeat("a", 64)
		if _, err := m.ReadBase(wrongBase); err == nil {
			t.Fatal("ReadBase must verify the recorded template digest")
		}
		f.writeManaged(fakeTemplate + "  tcp-upstream: yes\n")
		if _, err := m.ReadBase(*out.Selected); err == nil {
			t.Fatal("ReadBase must reject a file that does not match the recorded SHA")
		}
	})
}

func shrinkLocal(t *testing.T) {
	t.Helper()
	prev := localCheckTimeout
	localCheckTimeout = 200 * time.Millisecond
	t.Cleanup(func() { localCheckTimeout = prev })
}

func TestMergedMainConfig(t *testing.T) {
	ctx := context.Background()
	include := func(f *fakeUnbound) string {
		return "include: \"" + filepath.Join(filepath.Dir(f.managed), "*.conf") + "\"\n"
	}

	t.Run("checks_main_not_bare_fragment", func(t *testing.T) {
		f := newFakeUnbound(t)
		if _, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); err != nil {
			t.Fatal(err)
		}
		for _, target := range f.checkTargets {
			if target != f.main {
				t.Fatalf("unbound-checkconf must validate the main config only, saw %s", target)
			}
		}
	})

	t.Run("default_remote_control_without_certs_fails", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.writeMain("server:\n  verbosity: 1\n" + include(f))
		f.writeManaged("# prior\nserver:\n  interface: 127.0.0.1\n")
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonCheckconfFailed {
			t.Fatalf("err = %v", err)
		}
		got, _ := f.readManaged()
		if string(got) != "# prior\nserver:\n  interface: 127.0.0.1\n" {
			t.Fatalf("must restore after main config failure: %q", got)
		}
		main, _ := os.ReadFile(f.main)
		if strings.Contains(string(main), "control-enable: no") {
			t.Fatal("must never disable remote control on the host")
		}
	})

	t.Run("explicitly_disabled_remote_control_passes", func(t *testing.T) {
		f := newFakeUnbound(t)
		if _, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); err != nil {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("enabled_remote_control_with_certs_passes", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.controlCerts = true
		f.writeMain("server:\n  verbosity: 1\nremote-control:\n  control-enable: yes\n" + include(f))
		if _, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); err != nil {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("missing_main_config", func(t *testing.T) {
		f := newFakeUnbound(t)
		_ = os.Remove(f.main)
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err == nil {
			t.Fatal("expected failure without main config")
		}
		if _, exists := f.readManaged(); exists {
			t.Fatal("must restore (remove) the candidate")
		}
	})

	t.Run("main_syntax_error", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.syntaxError = true
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonCheckconfFailed {
			t.Fatalf("err = %v", err)
		}
	})
}

// A freshly installed package starts Unbound with its default listeners (for
// example [::1]:53); a reload keeps those sockets. The first takeover restarts
// once so only 127.0.0.1:53 remains; later applies, replays and reconnects do not.
func TestFirstTakeoverRestarts(t *testing.T) {
	ctx := context.Background()
	verbs := func(f *fakeUnbound) []string {
		f.mu.Lock()
		defer f.mu.Unlock()
		return append([]string(nil), f.verbs...)
	}

	t.Run("auto_fresh_install", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.installed = false
		// The package's own start after installation leaves the service active.
		inner := f.runCmd
		m := f.manager()
		m.runCmd = func(ctx context.Context, env []string, bin string, args ...string) (string, error) {
			out, err := inner(ctx, env, bin, args...)
			if filepath.Base(bin) == "systemctl" && len(args) > 0 && args[0] == "enable" {
				f.mu.Lock()
				f.alive = true
				f.mu.Unlock()
			}
			return out, err
		}
		desired := desiredTemplate(fakeTemplate)
		first, err := m.ApplyAuto(ctx, desired, Selection{})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(verbs(f), ","); got != "restart" {
			t.Fatalf("first takeover of a running package must restart once, got %q", got)
		}
		if _, err := m.ApplyAuto(ctx, desired, *first.Selected); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(verbs(f), ","); got != "restart" {
			t.Fatalf("a replay must not reload or restart, got %q", got)
		}
		if _, err := m.ApplyAuto(ctx, desiredTemplate(fakeTemplate+"  verbosity: 2\n"), *first.Selected); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(verbs(f), ","); got != "restart,reload" {
			t.Fatalf("later applies keep reloading, got %q", got)
		}
	})

	t.Run("auto_previous_failed_attempt", func(t *testing.T) {
		// Package installed and running by default config, no managed file
		// (an earlier attempt was rolled back): still the first takeover.
		f := newFakeUnbound(t)
		f.alive = true
		if _, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(verbs(f), ","); got != "restart" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("second_candidate_reloads", func(t *testing.T) {
		// Standard fails after the first-takeover restart; tcp_only must be
		// loaded with a plain reload, not a second restart, also when the
		// service PID cannot be read.
		for _, noShow := range []bool{false, true} {
			f := newFakeUnbound(t)
			f.alive = true
			f.noShow = noShow
			f.localStd = func(string, uint16) string { return ResultServfail }
			out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
			if err != nil {
				t.Fatal(err)
			}
			if out.Selected.Method != MethodTCPOnly {
				t.Fatalf("selected = %+v", out.Selected)
			}
			if got := strings.Join(verbs(f), ","); got != "restart,reload" {
				t.Fatalf("noShow=%v: only the first load of a takeover restarts, got %q", noShow, got)
			}
		}
	})

	t.Run("failed_takeover_retries_restart_only_once", func(t *testing.T) {
		// A new machine whose first enable keeps failing: the rollback removes
		// the managed file, so every retry looks like a first takeover. Only
		// the first one restarts; the retries reload the process restarted then.
		f := newFakeUnbound(t)
		f.alive = true
		fail := func(string, uint16) string { return ResultServfail }
		f.localStd, f.localTCP = fail, fail
		m := f.manager()
		restarts := func() int { return strings.Count(strings.Join(verbs(f), ","), "restart") }
		for i := 0; i < 3; i++ {
			if _, err := m.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); err == nil {
				t.Fatal("expected failure")
			}
			if _, ok := f.readManaged(); ok {
				t.Fatal("rollback must remove the managed file")
			}
		}
		if restarts() != 1 {
			t.Fatalf("failed retries must not restart again: %v", verbs(f))
		}
		// It finally works: still no further restart, the running process
		// was started from the managed config.
		f.localStd = func(string, uint16) string { return ResultOK }
		if _, err := m.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); err != nil {
			t.Fatal(err)
		}
		if restarts() != 1 {
			t.Fatalf("success after retries must not restart: %v", verbs(f))
		}
	})

	t.Run("takeover_restarts_again_for_another_process", func(t *testing.T) {
		// Unbound was restarted by someone else (back on its default
		// listeners) or this Edge Node restarted: the next takeover restarts.
		f := newFakeUnbound(t)
		f.alive = true
		fail := func(string, uint16) string { return ResultServfail }
		f.localStd, f.localTCP = fail, fail
		m := f.manager()
		_, _ = m.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		f.mu.Lock()
		f.pid += 10
		f.mu.Unlock()
		_, _ = m.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if got := strings.Count(strings.Join(verbs(f), ","), "restart"); got != 2 {
			t.Fatalf("a different Unbound process must be restarted on takeover: %v", verbs(f))
		}
		fresh := f.manager()
		_, _ = fresh.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if got := strings.Count(strings.Join(verbs(f), ","), "restart"); got != 3 {
			t.Fatalf("after the Edge Node restarts, the first takeover restarts once more: %v", verbs(f))
		}
	})

	t.Run("failed_takeover_that_started_unbound_retries_with_reload", func(t *testing.T) {
		// Unbound was stopped: the first takeover starts it from the managed
		// config. After that attempt fails, retries reload that process.
		f := newFakeUnbound(t)
		fail := func(string, uint16) string { return ResultServfail }
		f.localStd, f.localTCP = fail, fail
		m := f.manager()
		for i := 0; i < 2; i++ {
			if _, err := m.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); err == nil {
				t.Fatal("expected failure")
			}
		}
		got := strings.Join(verbs(f), ",")
		if !strings.HasPrefix(got, "start,") || strings.Contains(got, "restart") {
			t.Fatalf("a process this Edge Node started for the takeover must not be restarted on retry: %q", got)
		}
	})

	t.Run("auto_not_running_starts", func(t *testing.T) {
		f := newFakeUnbound(t)
		if _, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(verbs(f), ","); got != "start" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("auto_existing_managed_file_reloads", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.writeManaged("# prior\nserver:\n  interface: 127.0.0.1\n")
		f.alive = true
		if _, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(verbs(f), ","); got != "reload" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("legacy_apply_first_takeover", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.alive = true
		m := f.manager()
		m.probeFunc = func(context.Context) error { return nil }
		d := desiredTemplate(fakeTemplate)
		if _, err := m.Apply(ctx, d); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(verbs(f), ","); got != "restart" {
			t.Fatalf("legacy first takeover: got %q", got)
		}
		if _, err := m.Apply(ctx, desiredTemplate(fakeTemplate+"  verbosity: 2\n")); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(verbs(f), ","); got != "restart,reload" {
			t.Fatalf("legacy later apply: got %q", got)
		}
	})
}

func TestTCPOptionalSettings(t *testing.T) {
	ctx := context.Background()

	t.Run("supported", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.udpPath = false
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil {
			t.Fatal(err)
		}
		reloads, _, _ := f.state()
		if len(reloads) != 1 || strings.Join(out.Selected.AppliedOptions, ",") != OptionDiscardTimeout {
			t.Fatalf("reloads=%v sel=%+v", reloads, out.Selected)
		}
	})

	t.Run("unknown_optional_omitted", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.udpPath = false
		f.unknown[OptionDiscardTimeout] = true
		out, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		got, _ := f.readManaged()
		if string(got) != fakeTemplate+"  tcp-upstream: yes\n" {
			t.Fatalf("file = %q", got)
		}
		if out.Selected.Method != MethodTCPOnly || len(out.Selected.AppliedOptions) != 0 || strings.Join(out.Selected.OmittedOptions, ",") != OptionDiscardTimeout {
			t.Fatalf("sel = %+v", out.Selected)
		}
		reloads, _, _ := f.state()
		if len(reloads) != 1 {
			t.Fatalf("final config must be reloaded exactly once, got %v", reloads)
		}
		base, err := f.manager().ReadBase(*out.Selected)
		if err != nil || base.ConfigText != fakeTemplate {
			t.Fatalf("ReadBase with omitted option = %+v %v", base, err)
		}
	})

	t.Run("required_unknown_fails", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.udpPath = false
		f.unknown["tcp-upstream"] = true
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonCheckconfFailed {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("exit1_not_naming_added_line_fails", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.udpPath = false
		f.unknown["verbosity"] = true // error elsewhere in the main config
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonCheckconfFailed {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("other_error_on_optional_line_is_not_omitted", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.udpPath = false
		f.badValue = map[string]bool{OptionDiscardTimeout: true}
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonCheckconfFailed {
			t.Fatalf("a non-'unknown keyword' error on the added line must fail, got %v", err)
		}
	})

	t.Run("effective_value_overridden", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.udpPath = false
		f.writeMain("server:\n  verbosity: 1\nremote-control:\n  control-enable: no\ninclude: \"" + filepath.Join(filepath.Dir(f.managed), "*.conf") + "\"\nserver:\n  discard-timeout: 1900\n")
		_, err := f.manager().ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{})
		if autoReason(err) != ReasonConfigConflict {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("standard_has_no_tuning_and_no_candidate_has_auth_timeout", func(t *testing.T) {
		f := newFakeUnbound(t)
		f.localStd = func(string, uint16) string { return ResultServfail }
		var seen []string
		m := f.manager()
		inner := m.runCmd
		m.runCmd = func(ctx context.Context, env []string, bin string, args ...string) (string, error) {
			if filepath.Base(bin) == "unbound-checkconf" && len(args) == 1 {
				b, _ := os.ReadFile(f.managed)
				seen = append(seen, string(b))
			}
			return inner(ctx, env, bin, args...)
		}
		if _, err := m.ApplyAuto(ctx, desiredTemplate(fakeTemplate), Selection{}); err != nil {
			t.Fatal(err)
		}
		if len(seen) == 0 || seen[0] != fakeTemplate {
			t.Fatalf("standard candidate must be the template only: %q", seen)
		}
		for _, s := range seen {
			if strings.Contains(s, "tcp-auth-query-timeout") {
				t.Fatalf("no candidate may contain tcp-auth-query-timeout: %q", s)
			}
		}
	})
}
