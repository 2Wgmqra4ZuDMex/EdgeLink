package dnsmgr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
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
	"time"

	"edgelink/internal/pkg/protocol"
)

const (
	defaultMainConfigPath  = "/etc/unbound/unbound.conf"
	defaultManagedConfPath = "/etc/unbound/unbound.conf.d/zz-edgelink.conf"
	defaultListenAddr      = "127.0.0.1:53"
	defaultReadyTimeout    = 3 * time.Second
	defaultReadyInterval   = 150 * time.Millisecond
)

// ApplyOutcome reports the actions taken during Manager.Apply.
type ApplyOutcome struct {
	Changed       bool
	Reloaded      bool
	Skipped       bool
	RolledBack    bool
	AutoInstalled bool
	SHA256        string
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
	ProbeFunc       func(context.Context) error
}

type cmdRunner func(ctx context.Context, env []string, bin string, args ...string) (string, error)
type pathLookup func(file string) (string, error)
type fileStat func(name string) (os.FileInfo, error)

// UnboundHostManager atomically reconciles /etc/unbound/unbound.conf.d/zz-edgelink.conf
// with on-demand installation, unbound-checkconf verification, 127.0.0.1:53 readiness
// probing, and byte-exact rollback.
type UnboundHostManager struct {
	cfg               Config
	autoInstall       bool
	goos              string
	lookPath          pathLookup
	runCmd            cmdRunner
	stat              fileStat
	aliveProbe        func(context.Context) bool
	probeFunc         func(context.Context) error
	readinessTimeout  time.Duration
	readinessInterval time.Duration

	applyMu sync.Mutex
	lastSHA string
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

	return &UnboundHostManager{
		cfg:               cfg,
		autoInstall:       autoInstall,
		goos:              runtime.GOOS,
		lookPath:          exec.LookPath,
		runCmd:            execCmdRunner,
		stat:              os.Stat,
		probeFunc:         cfg.ProbeFunc,
		readinessTimeout:  defaultReadyTimeout,
		readinessInterval: defaultReadyInterval,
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

	if err := m.reloadOrStartLocked(ctx); err != nil {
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

func (m *UnboundHostManager) applySystemMode(ctx context.Context) (ApplyOutcome, error) {
	_, statErr := os.Stat(m.cfg.ManagedConfPath)
	if errors.Is(statErr, os.ErrNotExist) {
		m.lastSHA = ""
		return ApplyOutcome{Skipped: true, SHA256: ""}, nil
	}
	if statErr != nil {
		return ApplyOutcome{}, fmt.Errorf("stat managed dns config %s: %w", m.cfg.ManagedConfPath, statErr)
	}

	wasAlive := m.IsAlive(ctx)
	snap, err := takeFileSnapshot(m.cfg.ManagedConfPath)
	if err != nil {
		return ApplyOutcome{}, fmt.Errorf("dns snapshot: %w", err)
	}

	if err := os.Remove(m.cfg.ManagedConfPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		rbErr := snap.restore()
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}

	reloaded := false
	if wasAlive {
		if err := m.checkConfLocked(ctx); err != nil {
			rbErr := snap.restore()
			return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
		}
		if err := m.reloadOrStartLocked(ctx); err != nil {
			rbErr := snap.restore()
			if rrErr := m.reloadOrStartLocked(ctx); rrErr != nil {
				rbErr = errors.Join(rbErr, rrErr)
			}
			return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
		}
		reloaded = true
	}

	m.lastSHA = ""
	return ApplyOutcome{
		Changed:  true,
		Reloaded: reloaded,
		SHA256:   "",
	}, nil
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

// IsAlive checks whether Unbound is currently running and serving DNS without acquiring applyMu.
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
	probeCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	defer cancel()
	return probeLocalDNS(probeCtx, defaultListenAddr) == nil
}

func (m *UnboundHostManager) checkConfLocked(ctx context.Context) error {
	checkBin, err := m.lookupTool("unbound-checkconf")
	if err != nil || strings.TrimSpace(checkBin) == "" {
		return fmt.Errorf("unbound-checkconf binary not found")
	}

	var targets []string
	if fileExists(m.cfg.ManagedConfPath) {
		targets = append(targets, m.cfg.ManagedConfPath)
	}
	if fileExists(m.cfg.MainConfigPath) {
		targets = append(targets, m.cfg.MainConfigPath)
	}
	if len(targets) == 0 {
		targets = append(targets, m.cfg.ManagedConfPath)
	}

	for _, target := range targets {
		out, cerr := m.runCmd(ctx, nil, checkBin, target)
		if cerr != nil {
			msg := strings.TrimSpace(out)
			if msg == "" {
				msg = cerr.Error()
			}
			return fmt.Errorf("unbound-checkconf %s failed: %s", target, msg)
		}
	}
	return nil
}

func (m *UnboundHostManager) reloadOrStartLocked(ctx context.Context) error {
	var errs []string

	if m.goos == "linux" {
		if sysBin, err := m.lookPath("systemctl"); err == nil && strings.TrimSpace(sysBin) != "" {
			_, activeErr := m.runCmd(ctx, nil, sysBin, "is-active", "--quiet", "unbound")
			if activeErr == nil {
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

func (m *UnboundHostManager) waitReady(ctx context.Context, listenAddr string) error {
	timeout := m.readinessTimeout
	if timeout <= 0 {
		timeout = defaultReadyTimeout
	}
	interval := m.readinessInterval
	if interval <= 0 {
		interval = defaultReadyInterval
	}

	deadline := time.Now().Add(timeout)
	var lastErr error
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		if m.probeFunc != nil {
			lastErr = m.probeFunc(probeCtx)
		} else {
			lastErr = probeLocalDNS(probeCtx, listenAddr)
		}
		cancel()
		if lastErr == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return fmt.Errorf("dns readiness check on %s failed: %w", listenAddr, lastErr)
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

func probeLocalDNS(ctx context.Context, listenAddr string) error {
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = defaultListenAddr
	}
	// 17-byte minimal DNS standard query for "." (root) IN NS, RD=1.
	query := []byte{
		0x45, 0x4C, // ID = "EL"
		0x01, 0x00, // Flags: Standard query, RD=1
		0x00, 0x01, // QDCOUNT = 1
		0x00, 0x00, // ANCOUNT = 0
		0x00, 0x00, // NSCOUNT = 0
		0x00, 0x00, // ARCOUNT = 0
		0x00,       // QNAME = "." (root)
		0x00, 0x02, // QTYPE = NS
		0x00, 0x01, // QCLASS = IN
	}

	udpBudget := 250 * time.Millisecond
	if d, ok := ctx.Deadline(); ok {
		if half := time.Until(d) / 2; half > 0 && half < udpBudget {
			udpBudget = half
		}
	}
	udpCtx, cancelUDP := context.WithTimeout(ctx, udpBudget)
	udpErr := probeDNSUDP(udpCtx, listenAddr, query)
	cancelUDP()
	if udpErr == nil {
		return nil
	}
	if tcpErr := probeDNSTCP(ctx, listenAddr, query); tcpErr == nil {
		return nil
	}
	return udpErr
}

func probeDNSUDP(ctx context.Context, addr string, query []byte) error {
	dialer := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	deadline := time.Now().Add(400 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(query); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 || buf[0] != query[0] || buf[1] != query[1] || (buf[2]&0x80) == 0 {
		return errors.New("invalid DNS UDP response header")
	}
	return nil
}

func probeDNSTCP(ctx context.Context, addr string, query []byte) error {
	dialer := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	deadline := time.Now().Add(400 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	pkt := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(pkt[:2], uint16(len(query)))
	copy(pkt[2:], query)
	if _, err := conn.Write(pkt); err != nil {
		return err
	}
	hdr := make([]byte, 2)
	if _, err := conn.Read(hdr); err != nil {
		return err
	}
	msgLen := int(binary.BigEndian.Uint16(hdr))
	if msgLen < 12 || msgLen > 4096 {
		return errors.New("invalid DNS TCP response length")
	}
	resp := make([]byte, msgLen)
	if _, err := conn.Read(resp); err != nil {
		return err
	}
	if resp[0] != query[0] || resp[1] != query[1] || (resp[2]&0x80) == 0 {
		return errors.New("invalid DNS TCP response header")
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
