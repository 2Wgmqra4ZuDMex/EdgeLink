package nginx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	"edgelink/internal/pkg/protocol"
)

const (
	defaultMainConfigPath = "/etc/nginx/nginx.conf"
	defaultEdgeLogDir     = "/var/log/edgelink/nginx"
)

// ApplyOutcome reports the actions taken during HostManager.Apply.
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
		return fmt.Sprintf("nginx apply failed (%v); rollback failed: %v", e.Cause, e.RollbackErr)
	}
	return fmt.Sprintf("nginx apply failed (rolled back): %v", e.Cause)
}

func (e *RollbackError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Manager manages Nginx configuration on an edge machine.
type Manager interface {
	Apply(ctx context.Context, desired *protocol.DesiredNginx, forceReload bool) (ApplyOutcome, error)
	Reload(ctx context.Context) error
	Version(ctx context.Context) string
	IsAlive(ctx context.Context) bool
}

// Config configures a HostManager.
type Config struct {
	NginxBin       string
	MainConfigPath string
	ConfDDir       string
	ManagedDir     string
	LogDir         string
	AutoInstall    *bool
}

type cmdRunner func(ctx context.Context, env []string, bin string, args ...string) (string, error)
type pathLookup func(file string) (string, error)

// HostManager atomically reconciles isolated EdgeLink Nginx configs and host include hooks.
type HostManager struct {
	cfg               Config
	autoInstall       bool
	goos              string
	lookPath          pathLookup
	runCmd            cmdRunner
	aliveProbe        func(context.Context) bool
	modulesEnabledDir string
	shareModulesDir   string
	logDir            string

	applyMu sync.Mutex
	lastSHA *string // Nil until the first reconciliation; an empty digest also represents no managed config.
}

var _ Manager = (*HostManager)(nil)

// NewHostManager constructs a HostManager with sane Linux defaults.
func NewHostManager(cfg Config) *HostManager {
	if strings.TrimSpace(cfg.NginxBin) == "" {
		cfg.NginxBin = "nginx"
	}
	if strings.TrimSpace(cfg.MainConfigPath) == "" {
		cfg.MainConfigPath = defaultMainConfigPath
	}
	if strings.TrimSpace(cfg.ConfDDir) == "" {
		cfg.ConfDDir = filepath.Join(filepath.Dir(cfg.MainConfigPath), "conf.d")
	}
	if strings.TrimSpace(cfg.ManagedDir) == "" {
		cfg.ManagedDir = "/etc/edgelink/nginx"
	}
	autoInstall := cfg.AutoInstall == nil || *cfg.AutoInstall
	shareModulesDir := ""
	if filepath.Clean(cfg.MainConfigPath) == filepath.Clean(defaultMainConfigPath) {
		shareModulesDir = "/usr/share/nginx/modules"
	}
	logDir := ""
	if strings.TrimSpace(cfg.LogDir) != "" {
		logDir = filepath.Clean(cfg.LogDir)
	} else if filepath.Clean(cfg.MainConfigPath) == filepath.Clean(defaultMainConfigPath) {
		logDir = defaultEdgeLogDir
	}

	return &HostManager{
		cfg:               cfg,
		autoInstall:       autoInstall,
		goos:              runtime.GOOS,
		lookPath:          exec.LookPath,
		runCmd:            execCmdRunner,
		modulesEnabledDir: filepath.Join(filepath.Dir(cfg.MainConfigPath), "modules-enabled"),
		shareModulesDir:   shareModulesDir,
		logDir:            logDir,
	}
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

// HashDesiredNginx returns a canonical SHA-256 hex digest for desired, or "" if empty.
func HashDesiredNginx(desired *protocol.DesiredNginx) string {
	if isDesiredEmpty(desired) {
		return ""
	}
	type entry struct {
		section string
		name    string
		content string
	}
	entries := make([]entry, 0, len(desired.Sites)+len(desired.Streams)+len(desired.Snippets))
	for _, f := range desired.Sites {
		entries = append(entries, entry{"sites", f.Name, f.Content})
	}
	for _, f := range desired.Streams {
		entries = append(entries, entry{"streams", f.Name, f.Content})
	}
	for _, f := range desired.Snippets {
		entries = append(entries, entry{"snippets", f.Name, f.Content})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].section != entries[j].section {
			return entries[i].section < entries[j].section
		}
		if entries[i].name != entries[j].name {
			return entries[i].name < entries[j].name
		}
		return entries[i].content < entries[j].content
	})

	h := sha256.New()
	for _, e := range entries {
		h.Write([]byte(e.section))
		h.Write([]byte{0})
		h.Write([]byte(e.name))
		h.Write([]byte{0})
		h.Write([]byte(e.content))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Apply atomically reconciles desired Nginx configs onto the host under ApplyLock.
func (m *HostManager) Apply(ctx context.Context, desired *protocol.DesiredNginx, forceReload bool) (_ ApplyOutcome, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ApplyOutcome{}, err
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	// Pre-flight filename traversal guard MUST run before any install, disk write, or deletion.
	if err := validateDesiredNginx(desired); err != nil {
		return ApplyOutcome{}, err
	}
	firstApply := m.lastSHA == nil
	if firstApply {
		m.lastSHA = new(string)
	}
	defer func() {
		var rollbackErr *RollbackError
		if errors.As(err, &rollbackErr) && rollbackErr.RollbackErr != nil {
			*m.lastSHA = ""
		}
	}()

	// Pure-proxy skip or delete-last-config cleanup when desired has zero configs.
	if isDesiredEmpty(desired) {
		if !m.hasManagedArtifacts() {
			*m.lastSHA = ""
			return ApplyOutcome{Skipped: true, SHA256: ""}, nil
		}
		return m.applyDeleteAll(ctx, desired)
	}

	desiredSHA := HashDesiredNginx(desired)
	wasAlive := m.IsAlive(ctx)
	if !forceReload && (firstApply || *m.lastSHA == desiredSHA) && wasAlive && m.managedFilesMatchDisk(desired) {
		*m.lastSHA = desiredSHA
		return ApplyOutcome{Skipped: true, SHA256: desiredSHA}, nil
	}

	autoInstalled, err := m.ensureInstalled(ctx, len(desired.Streams) > 0)
	if err != nil {
		return ApplyOutcome{}, err
	}

	snap, err := m.takeSnapshot()
	if err != nil {
		return ApplyOutcome{}, fmt.Errorf("nginx snapshot: %w", err)
	}

	filesChanged, err := m.syncManagedFiles(desired)
	if err != nil {
		rbErr := snap.restore()
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}

	hooksChanged, err := m.ensureIncludeHooks(desired)
	if err != nil {
		rbErr := snap.restore()
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}
	changed := filesChanged || hooksChanged

	nginxBin, err := m.lookPath(m.cfg.NginxBin)
	if err != nil || strings.TrimSpace(nginxBin) == "" {
		rbErr := snap.restore()
		return ApplyOutcome{RolledBack: true}, &RollbackError{
			Cause:       fmt.Errorf("nginx binary %q not found", m.cfg.NginxBin),
			RollbackErr: rbErr,
		}
	}

	if err := m.ensureLogDir(desired); err != nil {
		rbErr := snap.restore()
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}

	if err := m.testConfig(ctx, nginxBin); err != nil {
		rbErr := snap.restore()
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}

	if desired != nil && strings.EqualFold(strings.TrimSpace(desired.ReloadPolicy), "none") {
		*m.lastSHA = desiredSHA
		return ApplyOutcome{
			Changed:       changed,
			Reloaded:      false,
			AutoInstalled: autoInstalled,
			SHA256:        desiredSHA,
		}, nil
	}

	if err := m.reloadOrStart(ctx, nginxBin); err != nil {
		rbErr := snap.restore()
		if wasAlive {
			if rrErr := m.reloadOnly(ctx, nginxBin); rrErr != nil {
				rbErr = errors.Join(rbErr, rrErr)
			}
		}
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}

	*m.lastSHA = desiredSHA
	return ApplyOutcome{
		Changed:       changed,
		Reloaded:      true,
		AutoInstalled: autoInstalled,
		SHA256:        desiredSHA,
	}, nil
}

func (m *HostManager) applyDeleteAll(ctx context.Context, desired *protocol.DesiredNginx) (ApplyOutcome, error) {
	wasAlive := m.IsAlive(ctx)
	snap, err := m.takeSnapshot()
	if err != nil {
		return ApplyOutcome{}, fmt.Errorf("nginx snapshot: %w", err)
	}

	if _, err := m.syncManagedFiles(nil); err != nil {
		rbErr := snap.restore()
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}
	if _, err := m.ensureIncludeHooks(nil); err != nil {
		rbErr := snap.restore()
		return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
	}

	reloaded := false
	if nginxBin, lerr := m.lookPath(m.cfg.NginxBin); lerr == nil && strings.TrimSpace(nginxBin) != "" {
		if err := m.testConfig(ctx, nginxBin); err != nil {
			rbErr := snap.restore()
			return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
		}
		skipReload := desired != nil && strings.EqualFold(strings.TrimSpace(desired.ReloadPolicy), "none")
		if !skipReload && wasAlive {
			if err := m.reloadOnly(ctx, nginxBin); err != nil {
				rbErr := snap.restore()
				if rrErr := m.reloadOnly(ctx, nginxBin); rrErr != nil {
					rbErr = errors.Join(rbErr, rrErr)
				}
				return ApplyOutcome{RolledBack: true}, &RollbackError{Cause: err, RollbackErr: rbErr}
			}
			reloaded = true
		}
	}

	*m.lastSHA = ""
	return ApplyOutcome{
		Changed:  true,
		Reloaded: reloaded,
		SHA256:   "",
	}, nil
}

// Reload validates configuration with nginx -t and reloads/starts Nginx under ApplyLock.
func (m *HostManager) Reload(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	nginxBin, err := m.lookPath(m.cfg.NginxBin)
	if err != nil || strings.TrimSpace(nginxBin) == "" {
		return fmt.Errorf("nginx binary %q not found", m.cfg.NginxBin)
	}
	if err := m.testConfig(ctx, nginxBin); err != nil {
		return err
	}
	return m.reloadOrStart(ctx, nginxBin)
}

// Version queries nginx -v without acquiring ApplyLock.
func (m *HostManager) Version(ctx context.Context) string {
	if ctx == nil {
		ctx = context.Background()
	}
	nginxBin, err := m.lookPath(m.cfg.NginxBin)
	if err != nil || strings.TrimSpace(nginxBin) == "" {
		return ""
	}
	out, err := m.runCmd(ctx, nil, nginxBin, "-v")
	if err != nil && strings.TrimSpace(out) == "" {
		return ""
	}
	return parseNginxVersion(out)
}

// IsAlive checks whether Nginx is currently running without acquiring ApplyLock.
func (m *HostManager) IsAlive(ctx context.Context) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.aliveProbe != nil {
		return m.aliveProbe(ctx)
	}
	if m.goos == "linux" {
		if sysBin, err := m.lookPath("systemctl"); err == nil && strings.TrimSpace(sysBin) != "" {
			if _, serr := m.runCmd(ctx, nil, sysBin, "is-active", "--quiet", "nginx"); serr == nil {
				return true
			}
		}
		for _, pidPath := range []string{"/run/nginx.pid", "/var/run/nginx.pid"} {
			b, err := os.ReadFile(pidPath)
			if err != nil {
				continue
			}
			pidStr := strings.TrimSpace(string(b))
			if pid, perr := strconv.Atoi(pidStr); perr == nil && pid > 0 {
				return true
			}
		}
	}
	return false
}

func (m *HostManager) nginxArgs(extra ...string) []string {
	var args []string
	if m.cfg.MainConfigPath != "" && filepath.Clean(m.cfg.MainConfigPath) != filepath.Clean(defaultMainConfigPath) {
		args = append(args, "-c", m.cfg.MainConfigPath)
	}
	args = append(args, extra...)
	return args
}

func (m *HostManager) testConfig(ctx context.Context, nginxBin string) error {
	args := m.nginxArgs("-t")
	out, err := m.runCmd(ctx, nil, nginxBin, args...)
	if err != nil {
		msg := strings.TrimSpace(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nginx -t failed: %s", msg)
	}
	return nil
}

func (m *HostManager) reloadOnly(ctx context.Context, nginxBin string) error {
	args := m.nginxArgs("-s", "reload")
	out, err := m.runCmd(ctx, nil, nginxBin, args...)
	if err != nil {
		msg := strings.TrimSpace(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nginx -s reload failed: %s", msg)
	}
	return nil
}

func (m *HostManager) reloadOrStart(ctx context.Context, nginxBin string) error {
	args := m.nginxArgs("-s", "reload")
	out, err := m.runCmd(ctx, nil, nginxBin, args...)
	if err == nil {
		return nil
	}
	if isNotRunningReloadErr(out, err) && m.goos == "linux" {
		if sysBin, lerr := m.lookPath("systemctl"); lerr == nil && strings.TrimSpace(sysBin) != "" {
			sout, serr := m.runCmd(ctx, nil, sysBin, "start", "nginx")
			if serr == nil {
				return nil
			}
			return fmt.Errorf("systemctl start nginx failed after reload (%s): %w (%s)", strings.TrimSpace(out), serr, strings.TrimSpace(sout))
		}
	}
	msg := strings.TrimSpace(out)
	if msg == "" {
		msg = err.Error()
	}
	return fmt.Errorf("nginx -s reload failed: %s", msg)
}

func isNotRunningReloadErr(out string, err error) bool {
	lower := strings.ToLower(out + " " + err.Error())
	return strings.Contains(lower, "invalid pid") ||
		strings.Contains(lower, "nginx.pid") ||
		strings.Contains(lower, "no such file or directory")
}

func parseNginxVersion(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if idx := strings.Index(trimmed, "/"); idx >= 0 {
			ver := strings.TrimSpace(trimmed[idx+1:])
			if fields := strings.Fields(ver); len(fields) > 0 {
				return fields[0]
			}
		}
	}
	return ""
}

func (m *HostManager) ensureLogDir(desired *protocol.DesiredNginx) error {
	if !desiredUsesAccessLog(desired) {
		return nil
	}
	if strings.TrimSpace(m.cfg.LogDir) != "" {
		if err := os.MkdirAll(m.logDir, 0o755); err != nil {
			return fmt.Errorf("create nginx log directory %q: %w", m.logDir, err)
		}
		return nil
	}
	if m.goos != "linux" {
		return nil
	}
	if m.logDir != "" {
		if err := os.MkdirAll(m.logDir, 0o755); err != nil {
			return fmt.Errorf("create nginx log directory %q: %w", m.logDir, err)
		}
		return nil
	}
	if err := os.MkdirAll(defaultEdgeLogDir, 0o755); err != nil {
		lower := strings.ToLower(err.Error())
		if errors.Is(err, os.ErrPermission) || strings.Contains(lower, "read-only") {
			return nil
		}
		return fmt.Errorf("create nginx log directory %q: %w", defaultEdgeLogDir, err)
	}
	return nil
}

func desiredUsesAccessLog(desired *protocol.DesiredNginx) bool {
	if desired == nil {
		return false
	}
	checkFiles := func(files []protocol.DesiredNginxFile) bool {
		for _, f := range files {
			found := false
			forEachNginxStatement(f.Content, func(tokens []nginxToken) bool {
				if len(tokens) >= 2 && !tokens[0].quoted && strings.EqualFold(tokens[0].val, "access_log") && !strings.EqualFold(tokens[1].val, "off") {
					found = true
					return true
				}
				return false
			})
			if found {
				return true
			}
		}
		return false
	}
	return checkFiles(desired.Sites) || checkFiles(desired.Streams) || checkFiles(desired.Snippets)
}
