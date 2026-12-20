package dnsmgr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"edgelink/internal/pkg/protocol"
)

const (
	defaultMainConfigPath  = "/etc/unbound/unbound.conf"
	defaultManagedConfPath = "/etc/unbound/unbound.conf.d/zz-edgelink.conf"
	defaultListenAddr      = "127.0.0.1:53"
	probeFuncTimeout       = 3 * time.Second
	aliveDialTimeout       = 800 * time.Millisecond
)

// ApplyOutcome reports the actions taken during Manager.Apply or ApplyAuto.
type ApplyOutcome struct {
	Changed       bool
	Reloaded      bool
	Skipped       bool
	RolledBack    bool
	AutoInstalled bool
	// SHA256 is the digest of the file actually written (the effective config).
	SHA256 string
	// Check carries path and local sample results of an automatic selection.
	Check *Check
	// Selected is set only when an automatic selection is in effect.
	Selected *Selection
	// Restore undoes this apply once (original bytes and running config) when a
	// later Desired State step fails. Nil when nothing was changed.
	Restore func(context.Context) error
}

// RollbackError wraps an apply/reload failure along with any secondary error
// encountered while restoring the previous disk/running snapshot.
type RollbackError struct {
	Cause       error
	RollbackErr error
}

func (e *RollbackError) Error() string {
	if e == nil {
		return ""
	}
	if e.RollbackErr != nil {
		return fmt.Sprintf("dns apply failed (%v); rollback failed: %v", e.Cause, e.RollbackErr)
	}
	return fmt.Sprintf("dns apply failed (rolled back): %v", e.Cause)
}

func (e *RollbackError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Manager manages local recursive DNS daemon configuration on an edge machine.
type Manager interface {
	Apply(ctx context.Context, desired *protocol.DesiredDNS) (ApplyOutcome, error)
	Reload(ctx context.Context) error
	Version(ctx context.Context) string
	IsAlive(ctx context.Context) bool
}

// ResolverDriver defines the driver abstraction for host DNS resolver backends.
type ResolverDriver interface {
	Name() string
	CheckConf(ctx context.Context) error
	Reload(ctx context.Context) error
	Version(ctx context.Context) string
	IsAlive(ctx context.Context) bool
}

// KnotDriverStub is a placeholder driver seam for future knot_local support.
type KnotDriverStub struct{}

var _ ResolverDriver = KnotDriverStub{}

func (KnotDriverStub) Name() string { return "knot_local" }

func (KnotDriverStub) CheckConf(context.Context) error {
	return errors.New("knot_local DNS driver is not implemented yet")
}

func (KnotDriverStub) Reload(context.Context) error {
	return errors.New("knot_local DNS driver is not implemented yet")
}

func (KnotDriverStub) Version(context.Context) string { return "" }

func (KnotDriverStub) IsAlive(context.Context) bool { return false }

// Apply rejects knot_local requests with a clear unsupported driver error.
func (KnotDriverStub) Apply(context.Context, *protocol.DesiredDNS) (ApplyOutcome, error) {
	return ApplyOutcome{}, errors.New("knot_local DNS driver is not implemented yet")
}

// Config configures an UnboundHostManager.
type Config struct {
	UnboundBin      string
	MainConfigPath  string
	ManagedConfPath string
	AutoInstall     *bool
	// ProbeFunc replaces process liveness and legacy readiness checks in tests.
	ProbeFunc func(context.Context) error
	// Exchange replaces real DNS exchanges (path and local sample checks) in tests.
	Exchange ExchangeFunc
	// ResolverLink enables turning off the host resolver's forwarding link
	// while this node runs local recursion. Off when BackupDir is empty.
	ResolverLink ResolverLinkConfig
	// Logf writes one line to this Edge Node's own log. Nil discards.
	Logf func(format string, args ...any)
}

type cmdRunner func(ctx context.Context, env []string, bin string, args ...string) (string, error)
type pathLookup func(file string) (string, error)
type fileStat func(name string) (os.FileInfo, error)

// UnboundHostManager atomically reconciles /etc/unbound/unbound.conf.d/zz-edgelink.conf
// with on-demand installation, unbound-checkconf verification, 127.0.0.1:53 readiness
// probing, and byte-exact rollback.
type UnboundHostManager struct {
	cfg         Config
	autoInstall bool
	goos        string
	lookPath    pathLookup
	runCmd      cmdRunner
	stat        fileStat
	aliveProbe  func(context.Context) bool
	probeFunc   func(context.Context) error
	exchange    ExchangeFunc
	link        ResolverLinkConfig

	applyMu sync.Mutex
	// checkForward remembers whether the last read-only check saw a running
	// global forward, so the local log gets one line per change.
	checkForward atomic.Bool
	lastSHA      string
	checkRound   atomic.Uint64
	// takeoverPID is the Unbound MainPID this process restarted (or started)
	// for a first takeover. Its sockets came from the managed config, so a
	// retry after a rolled-back takeover reloads instead of restarting again.
	// Guarded by applyMu; empty after the Edge Node itself restarts.
	takeoverPID string
}

var (
	_ Manager        = (*UnboundHostManager)(nil)
	_ ResolverDriver = (*UnboundHostManager)(nil)
)

// NewUnboundHostManager constructs an UnboundHostManager with Linux defaults.
func NewUnboundHostManager(cfg Config) *UnboundHostManager {
	if strings.TrimSpace(cfg.UnboundBin) == "" {
		cfg.UnboundBin = "unbound"
	}
	if strings.TrimSpace(cfg.MainConfigPath) == "" {
		cfg.MainConfigPath = defaultMainConfigPath
	}
	if strings.TrimSpace(cfg.ManagedConfPath) == "" {
		cfg.ManagedConfPath = defaultManagedConfPath
	}
	autoInstall := cfg.AutoInstall == nil || *cfg.AutoInstall
	exchange := cfg.Exchange
	if exchange == nil {
		exchange = defaultExchange
	}

	return &UnboundHostManager{
		cfg:         cfg,
		autoInstall: autoInstall,
		goos:        runtime.GOOS,
		lookPath:    exec.LookPath,
		runCmd:      execCmdRunner,
		stat:        os.Stat,
		probeFunc:   cfg.ProbeFunc,
		exchange:    exchange,
		link:        cfg.ResolverLink.withDefaults(),
	}
}

func (m *UnboundHostManager) statPath(path string) (os.FileInfo, error) {
	if m.stat != nil {
		return m.stat(path)
	}
	return os.Stat(path)
}

func execCmdRunner(ctx context.Context, env []string, bin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// Name returns the resolver driver name.
func (m *UnboundHostManager) Name() string {
	return "unbound"
}

// Apply atomically reconciles desired DNS configuration onto the host under applyMu.
func (m *UnboundHostManager) Apply(ctx context.Context, desired *protocol.DesiredDNS) (ApplyOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ApplyOutcome{}, err
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	mode := ""
	if desired != nil {
		mode = strings.TrimSpace(desired.Mode)
	}

	// System mode: skip cleanly without invoking unbound or package managers when no managed file exists.
	if mode == "" || mode == "system" {
		return m.applySystemMode(ctx)
	}

	if mode == "knot_local" {
		return KnotDriverStub{}.Apply(ctx, desired)
	}
	if mode != "unbound_local" {
		return ApplyOutcome{}, fmt.Errorf("unsupported dns mode %q", mode)
	}

	// Pre-flight validation before any installation or disk mutation.
	if strings.TrimSpace(desired.ConfigText) == "" {
		return ApplyOutcome{}, errors.New("unbound desired config_text must not be empty")
	}
	listenAddr := strings.TrimSpace(desired.ListenAddr)
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}
	if err := validateLoopbackListenAddr(listenAddr); err != nil {
		return ApplyOutcome{}, err
	}

	desiredSHA := HashDesiredDNS(desired)
	diskMatches := m.managedFileMatches(desired.ConfigText)
	if m.lastSHA == desiredSHA && desiredSHA != "" && diskMatches && m.IsAlive(ctx) {
		return ApplyOutcome{Skipped: true, SHA256: desiredSHA}, nil
	}

	wasAlive := m.IsAlive(ctx)

	autoInstalled, err := m.ensureInstalled(ctx)
	if err != nil {
		return ApplyOutcome{}, err
	}

	snap, err := takeFileSnapshot(m.cfg.ManagedConfPath)
	if err != nil {
		return ApplyOutcome{}, fmt.Errorf("dns snapshot: %w", err)
	}

	if err := writeAtomicFile(m.cfg.ManagedConfPath, []byte(desired.ConfigText), 0o644, 0o755); err != nil {
		rbErr := snap.restore()
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}

	if err := m.checkConfLocked(ctx); err != nil {
		rbErr := snap.restore()
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}

	if err := m.loadConfigLocked(ctx, !snap.existed); err != nil {
		rbErr := snap.restore()
		if wasAlive {
			if rrErr := m.reloadOrStartLocked(ctx); rrErr != nil {
				rbErr = errors.Join(rbErr, rrErr)
			}
		}
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}

	if err := m.waitReady(ctx, listenAddr); err != nil {
		rbErr := snap.restore()
		if wasAlive {
			if rrErr := m.reloadOrStartLocked(ctx); rrErr != nil {
				rbErr = errors.Join(rbErr, rrErr)
			}
		}
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}

	m.lastSHA = desiredSHA
	return ApplyOutcome{
		Changed:       !diskMatches,
		Reloaded:      true,
		AutoInstalled: autoInstalled,
		SHA256:        desiredSHA,
	}, nil
}

// applySystemMode removes the managed file and, when this node turned off the
// host resolver link, restores it to what it was before the takeover. With
// neither present it skips without invoking any tool.
func (m *UnboundHostManager) applySystemMode(ctx context.Context) (ApplyOutcome, error) {
	backup, err := m.loadLinkBackup()
	if err != nil {
		return ApplyOutcome{}, &AutoError{Reason: ReasonRollbackFailed, Cause: fmt.Errorf("read resolver link backup: %w", err)}
	}
	_, statErr := os.Stat(m.cfg.ManagedConfPath)
	managedExists := statErr == nil
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return ApplyOutcome{}, fmt.Errorf("stat managed dns config %s: %w", m.cfg.ManagedConfPath, statErr)
	}
	if !managedExists && backup == nil {
		m.lastSHA = ""
		return ApplyOutcome{Skipped: true, SHA256: ""}, nil
	}

	wasAlive := m.IsAlive(ctx)
	var undoLink func() error
	if backup != nil && !backup.FilesRestored {
		undo, err := m.restoreLinkFiles(backup)
		if err != nil {
			return ApplyOutcome{}, &AutoError{Reason: ReasonRollbackFailed, Cause: fmt.Errorf("restore resolver link files: %w", err)}
		}
		undoLink = undo
	}
	var snap *fileSnapshot
	rollback := func(cause error, reload bool) (ApplyOutcome, error) {
		var rbErr error
		if snap != nil {
			rbErr = snap.restore()
		}
		if undoLink != nil {
			rbErr = errors.Join(rbErr, undoLink())
		}
		if reload {
			if rrErr := m.reloadOrStartLocked(ctx); rrErr != nil {
				rbErr = errors.Join(rbErr, rrErr)
			}
		}
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: cause, RollbackErr: rbErr}
	}

	if managedExists {
		if snap, err = takeFileSnapshot(m.cfg.ManagedConfPath); err != nil {
			if undoLink != nil {
				err = errors.Join(err, undoLink())
			}
			return ApplyOutcome{}, fmt.Errorf("dns snapshot: %w", err)
		}
		if err := os.Remove(m.cfg.ManagedConfPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return rollback(err, false)
		}
	}

	reloaded := false
	if wasAlive && (managedExists || undoLink != nil) {
		if err := m.checkConfLocked(ctx); err != nil {
			return rollback(err, false)
		}
		if err := m.reloadOrStartLocked(ctx); err != nil {
			return rollback(err, true)
		}
		reloaded = true
	}

	m.lastSHA = ""
	out := ApplyOutcome{
		Changed:  managedExists || undoLink != nil,
		Reloaded: reloaded,
		SHA256:   "",
	}
	if backup != nil {
		if err := m.finishLinkRestore(ctx, backup); err != nil {
			return out, &AutoError{Reason: ReasonRollbackFailed, Cause: fmt.Errorf("restore resolver link: %w", err)}
		}
	}
	return out, nil
}

// CheckConf validates the Unbound configuration using unbound-checkconf.
func (m *UnboundHostManager) CheckConf(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	return m.checkConfLocked(ctx)
}

// Reload validates configuration with unbound-checkconf and reloads/starts Unbound under applyMu.
func (m *UnboundHostManager) Reload(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if _, err := m.lookupTool(m.cfg.UnboundBin); err != nil {
		return fmt.Errorf("unbound binary %q not found", m.cfg.UnboundBin)
	}
	if err := m.checkConfLocked(ctx); err != nil {
		return err
	}
	return m.reloadOrStartLocked(ctx)
}

// Version queries unbound -V without acquiring applyMu.
func (m *UnboundHostManager) Version(ctx context.Context) string {
	if ctx == nil {
		ctx = context.Background()
	}
	bin, err := m.lookupTool(m.cfg.UnboundBin)
	if err != nil || strings.TrimSpace(bin) == "" {
		return ""
	}
	out, err := m.runCmd(ctx, nil, bin, "-V")
	if ver := parseUnboundVersion(out); ver != "" {
		return ver
	}
	if err != nil && strings.TrimSpace(out) == "" {
		if hOut, _ := m.runCmd(ctx, nil, bin, "-h"); strings.TrimSpace(hOut) != "" {
			return parseUnboundVersion(hOut)
		}
	}
	return ""
}

// IsAlive is a process hint only: the Unbound service is active or something
// accepts connections on the loopback DNS port. It never proves resolution
// works; use CheckDNS for that. It does not acquire applyMu.
func (m *UnboundHostManager) IsAlive(ctx context.Context) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.aliveProbe != nil {
		return m.aliveProbe(ctx)
	}
	if m.probeFunc != nil {
		return m.probeFunc(ctx) == nil
	}
	if _, err := m.lookupTool(m.cfg.UnboundBin); err != nil {
		return false
	}
	if m.goos == "linux" {
		if sysBin, err := m.lookPath("systemctl"); err == nil && strings.TrimSpace(sysBin) != "" {
			if _, serr := m.runCmd(ctx, nil, sysBin, "is-active", "--quiet", "unbound"); serr == nil {
				return true
			}
		}
	}
	d := net.Dialer{Timeout: aliveDialTimeout}
	conn, err := d.DialContext(ctx, "tcp", defaultListenAddr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (m *UnboundHostManager) checkConfLocked(ctx context.Context) error {
	_, err := m.checkMainConf(ctx)
	return err
}

// checkMainConf validates the main configuration the service actually loads,
// which includes the managed file. The bare managed fragment is never checked
// on its own: package defaults such as remote control make it fail or pass
// for reasons that do not apply to the merged config.
func (m *UnboundHostManager) checkMainConf(ctx context.Context) (string, error) {
	checkBin, err := m.lookupTool("unbound-checkconf")
	if err != nil || strings.TrimSpace(checkBin) == "" {
		return "", fmt.Errorf("unbound-checkconf binary not found")
	}
	if !fileExists(m.cfg.MainConfigPath) {
		return "", fmt.Errorf("unbound main config %s not found", m.cfg.MainConfigPath)
	}
	out, cerr := m.runCmd(ctx, nil, checkBin, m.cfg.MainConfigPath)
	if cerr != nil {
		msg := strings.TrimSpace(out)
		if msg == "" {
			msg = cerr.Error()
		}
		return out, fmt.Errorf("unbound-checkconf %s failed: %s", m.cfg.MainConfigPath, msg)
	}
	return out, nil
}

func (m *UnboundHostManager) reloadOrStartLocked(ctx context.Context) error {
	return m.loadConfigLocked(ctx, false)
}

// loadConfigLocked reloads (or starts) Unbound. firstTakeover restarts a
// running service instead: a package-started Unbound keeps its default
// listeners (such as [::1]:53) across a reload, so the first load of the
// managed file restarts once to leave only the configured 127.0.0.1:53.
func (m *UnboundHostManager) loadConfigLocked(ctx context.Context, firstTakeover bool) error {
	var errs []string

	if m.goos == "linux" {
		if sysBin, err := m.lookPath("systemctl"); err == nil && strings.TrimSpace(sysBin) != "" {
			_, activeErr := m.runCmd(ctx, nil, sysBin, "is-active", "--quiet", "unbound")
			if activeErr == nil && firstTakeover && !m.sameTakeoverProcess(ctx, sysBin) {
				out, rerr := m.runCmd(ctx, nil, sysBin, "restart", "unbound")
				if rerr == nil {
					m.takeoverPID = m.unboundMainPID(ctx, sysBin)
					return nil
				}
				errs = append(errs, fmt.Sprintf("systemctl restart unbound failed: %v (%s)", rerr, strings.TrimSpace(out)))
			} else if activeErr == nil {
				out, rerr := m.runCmd(ctx, nil, sysBin, "reload", "unbound")
				if rerr == nil {
					return nil
				}
				// Fallback to restart if reload is unsupported or daemon exited concurrently.
				out2, rerr2 := m.runCmd(ctx, nil, sysBin, "restart", "unbound")
				if rerr2 == nil {
					return nil
				}
				errs = append(errs, fmt.Sprintf("systemctl reload/restart unbound failed: %v (%s / %s)", rerr2, strings.TrimSpace(out), strings.TrimSpace(out2)))
			} else {
				out, serr := m.runCmd(ctx, nil, sysBin, "start", "unbound")
				if serr == nil {
					if firstTakeover {
						m.takeoverPID = m.unboundMainPID(ctx, sysBin)
					}
					return nil
				}
				errs = append(errs, fmt.Sprintf("systemctl start unbound failed: %v (%s)", serr, strings.TrimSpace(out)))
			}
		}
	}

	if ctrlBin, err := m.lookupTool("unbound-control"); err == nil && strings.TrimSpace(ctrlBin) != "" {
		out, cerr := m.runCmd(ctx, nil, ctrlBin, "reload")
		if cerr == nil {
			return nil
		}
		errs = append(errs, fmt.Sprintf("unbound-control reload failed: %v (%s)", cerr, strings.TrimSpace(out)))
	}

	if len(errs) == 0 {
		return errors.New("unable to reload unbound: neither systemctl nor unbound-control is available")
	}
	return errors.New(strings.Join(errs, "; "))
}

// unboundMainPID returns systemd's MainPID for unbound, or "" if unknown.
func (m *UnboundHostManager) unboundMainPID(ctx context.Context, sysBin string) string {
	out, err := m.runCmd(ctx, nil, sysBin, "show", "--property=MainPID", "--value", "unbound")
	pid := strings.TrimSpace(out)
	if err != nil || pid == "" || pid == "0" {
		return ""
	}
	return pid
}

// sameTakeoverProcess reports whether the running Unbound is the process this
// Edge Node already (re)started for a takeover, so its listeners are only the
// configured ones. Unknown PIDs never match: the takeover restarts again.
func (m *UnboundHostManager) sameTakeoverProcess(ctx context.Context, sysBin string) bool {
	if m.takeoverPID == "" {
		return false
	}
	return m.unboundMainPID(ctx, sysBin) == m.takeoverPID
}

// waitReady runs one round of real first-ask samples against the local
// resolver (ProbeFunc replaces it in tests). A process or header check is not
// enough to call the resolver ready.
func (m *UnboundHostManager) waitReady(ctx context.Context, listenAddr string) error {
	if m.probeFunc != nil {
		probeCtx, cancel := context.WithTimeout(ctx, probeFuncTimeout)
		defer cancel()
		if err := m.probeFunc(probeCtx); err != nil {
			return fmt.Errorf("dns readiness check on %s failed: %w", listenAddr, err)
		}
		return nil
	}
	res := checkLocalWith(ctx, m.exchange, listenAddr, localSampleSets[0], localProbeOptions{total: localCheckTimeout, slow: defaultLocalSlow, now: time.Now})
	if res.Status == SampleOK {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fmt.Errorf("dns readiness check on %s failed: samples %d/%d (%s)", listenAddr, res.Passed, res.Total, res.Detail)
}

func (m *UnboundHostManager) lookupTool(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", errors.New("empty binary name")
	}
	// If UnboundBin specifies a directory path, check sibling tools (unbound-checkconf / unbound-control) there first.
	if filepath.Base(m.cfg.UnboundBin) != m.cfg.UnboundBin && filepath.Base(trimmed) == trimmed {
		binDir := filepath.Dir(m.cfg.UnboundBin)
		candidates := []string{filepath.Join(binDir, trimmed)}
		if m.goos == "windows" && filepath.Ext(trimmed) == "" {
			candidates = append(candidates, filepath.Join(binDir, trimmed+".exe"))
		}
		for _, cand := range candidates {
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand, nil
			}
		}
	}
	return m.lookPath(trimmed)
}

func (m *UnboundHostManager) managedFileMatches(expected string) bool {
	b, err := os.ReadFile(m.cfg.ManagedConfPath)
	if err != nil {
		return false
	}
	return string(b) == expected
}

// HashDesiredDNS returns a canonical lowercase SHA-256 hex digest for desired, or "" for system/empty mode.
func HashDesiredDNS(desired *protocol.DesiredDNS) string {
	if desired == nil {
		return ""
	}
	mode := strings.TrimSpace(desired.Mode)
	if mode == "" || mode == "system" {
		return ""
	}
	if sha := strings.ToLower(strings.TrimSpace(desired.SHA256)); sha != "" {
		return sha
	}
	sum := sha256.Sum256([]byte(mode + "\x00" + strings.TrimSpace(desired.ListenAddr) + "\x00" + desired.ConfigText))
	return hex.EncodeToString(sum[:])
}

func validateLoopbackListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid dns listen_addr %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("dns listen_addr %q must be a loopback address", addr)
	}
	if port != "53" {
		return fmt.Errorf("dns listen_addr %q must bind port 53", addr)
	}
	return nil
}

func parseUnboundVersion(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "version ") {
			fields := strings.Fields(trimmed[len("version "):])
			if len(fields) > 0 {
				return strings.TrimRight(fields[0], ",;)")
			}
		}
		if idx := strings.Index(lower, "unbound "); idx >= 0 {
			rest := strings.TrimSpace(trimmed[idx+len("unbound "):])
			if fields := strings.Fields(rest); len(fields) > 0 && fields[0][0] >= '0' && fields[0][0] <= '9' {
				return strings.TrimRight(fields[0], ",;)")
			}
		}
	}
	return ""
}

func fileExists(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

type fileSnapshot struct {
	path    string
	existed bool
	content []byte
	mode    os.FileMode
}

func takeFileSnapshot(path string) (*fileSnapshot, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return &fileSnapshot{path: path, existed: false}, nil
	}
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return &fileSnapshot{
		path:    path,
		existed: true,
		content: data,
		mode:    info.Mode().Perm(),
	}, nil
}

func (s *fileSnapshot) restore() error {
	if s == nil {
		return nil
	}
	if !s.existed {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	mode := s.mode
	if mode == 0 {
		mode = 0o644
	}
	return writeAtomicFile(s.path, s.content, mode, 0o755)
}

func writeAtomicFile(targetPath string, data []byte, filePerm, dirPerm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".edgelink-dns-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return err
	}
	if len(data) > 0 {
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := renameAtomic(tmpName, targetPath); err != nil {
		return err
	}
	keep = true
	return nil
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
