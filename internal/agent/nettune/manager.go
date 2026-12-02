package nettune

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	defaultConfPath        = "/etc/sysctl.d/99-edgelink-net-tune.conf"
	defaultModulesConfPath = "/etc/modules-load.d/edgelink-bbr.conf"
	defaultSnapshotFile    = "net-tune-baseline.json"

	tierLowBytes  = 768 * 1024 * 1024
	tierHighBytes = 2048 * 1024 * 1024

	rmemTierLow  int64 = 8388608  // 8 MiB (< 768 MiB RAM)
	rmemTierMid  int64 = 16777216 // 16 MiB (768 MiB .. 2048 MiB RAM)
	rmemTierHigh int64 = 33554432 // 32 MiB (> 2048 MiB RAM)
)

var baselineKeys = []string{
	"net.core.rmem_max",
	"net.core.wmem_max",
	"net.ipv4.tcp_rmem",
	"net.ipv4.tcp_wmem",
	"net.core.default_qdisc",
	"net.ipv4.tcp_congestion_control",
	"net.ipv4.tcp_slow_start_after_idle",
	"net.ipv4.tcp_mtu_probing",
	"net.ipv4.tcp_notsent_lowat",
	"net.ipv4.tcp_fastopen",
	"net.ipv4.tcp_window_scaling",
}

// ApplyOutcome describes the result of reconciling a DesiredNetTune profile.
type ApplyOutcome struct {
	Changed    bool
	Skipped    bool
	RolledBack bool
	SHA256     string
	Note       string
}

// LiveStatus reports live kernel congestion control, qdisc, socket buffer ceiling, and any fallback note.
type LiveStatus struct {
	Profile string
	CC      string
	Qdisc   string
	RmemMax int64
	Note    string
}

// Manager reconciles edge host sysctl network tuning safely without kernel replacement or reboots.
type Manager interface {
	Apply(ctx context.Context, desired *protocol.DesiredNetTune) (ApplyOutcome, error)
	LiveStatus(ctx context.Context) LiveStatus
}

// Config configures a HostManager.
type Config struct {
	ConfPath        string
	ModulesConfPath string
	StateDir        string
	SnapshotPath    string
	MemTotalReader  func() (uint64, error)
	SysctlReader    func(key string) (string, error)
	ExecRunner      func(ctx context.Context, bin string, args ...string) (string, error)
	GOOS            string
}

// HostManager manages EdgeLink's isolated sysctl drop-in and BBR module configuration on Linux.
type HostManager struct {
	confPath        string
	modulesConfPath string
	snapshotPath    string
	memTotalReader  func() (uint64, error)
	sysctlReader    func(key string) (string, error)
	execRunner      func(ctx context.Context, bin string, args ...string) (string, error)
	goos            string

	applyMu     sync.Mutex
	statusMu    sync.RWMutex
	lastProfile string
	lastNote    string
}

var _ Manager = (*HostManager)(nil)

// NewHostManager constructs a HostManager with Linux defaults and overridable paths/probes for testing.
func NewHostManager(cfg Config) *HostManager {
	confPath := strings.TrimSpace(cfg.ConfPath)
	if confPath == "" {
		confPath = defaultConfPath
	}
	modulesConfPath := strings.TrimSpace(cfg.ModulesConfPath)
	if modulesConfPath == "" {
		modulesConfPath = defaultModulesConfPath
	}
	snapshotPath := strings.TrimSpace(cfg.SnapshotPath)
	if snapshotPath == "" {
		if sd := strings.TrimSpace(cfg.StateDir); sd != "" {
			snapshotPath = filepath.Join(sd, defaultSnapshotFile)
		} else {
			snapshotPath = filepath.Join(filepath.Dir(confPath), "."+defaultSnapshotFile)
		}
	}

	memReader := cfg.MemTotalReader
	if memReader == nil {
		memReader = readLinuxMemTotalBytes
	}
	sysctlReader := cfg.SysctlReader
	if sysctlReader == nil {
		sysctlReader = readProcSysctl
	}
	execRunner := cfg.ExecRunner
	if execRunner == nil {
		execRunner = defaultExecRunner
	}
	goos := strings.TrimSpace(cfg.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}

	m := &HostManager{
		confPath:        confPath,
		modulesConfPath: modulesConfPath,
		snapshotPath:    snapshotPath,
		memTotalReader:  memReader,
		sysctlReader:    sysctlReader,
		execRunner:      execRunner,
		goos:            goos,
		lastProfile:     "off",
	}
	if goos == "linux" {
		m.hydrateFromDisk()
	}
	return m
}

// HashDesiredNetTune returns a stable lowercase hex digest for desired network tuning state.
func HashDesiredNetTune(desired *protocol.DesiredNetTune) string {
	if desired == nil {
		return ""
	}
	if sha := strings.ToLower(strings.TrimSpace(desired.SHA256)); sha != "" {
		return sha
	}
	profile := normalizeProfile(desired.Profile)
	sum := sha256.Sum256([]byte("nettune:" + profile))
	return hex.EncodeToString(sum[:])
}

// Apply atomically reconciles the EdgeLink sysctl drop-in and kernel module files without touching /etc/sysctl.conf.
func (m *HostManager) Apply(ctx context.Context, desired *protocol.DesiredNetTune) (ApplyOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ApplyOutcome{}, err
	}

	desiredSHA := HashDesiredNetTune(desired)
	profile := "off"
	if desired != nil {
		profile = normalizeProfile(desired.Profile)
	}
	switch profile {
	case "off", "bbr_fq", "bbr_cake":
	default:
		return ApplyOutcome{}, fmt.Errorf("nettune: unsupported profile %q", profile)
	}

	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if m.goos != "linux" {
		note := fmt.Sprintf("skipped on %s (linux only)", m.goos)
		m.setStatus(profile, note)
		return ApplyOutcome{
			Skipped: true,
			SHA256:  desiredSHA,
			Note:    note,
		}, nil
	}

	if profile == "off" {
		changed, err := m.revertToOff(ctx)
		if err != nil {
			return ApplyOutcome{}, err
		}
		m.setStatus("off", "")
		return ApplyOutcome{
			Changed: changed,
			SHA256:  desiredSHA,
		}, nil
	}

	if err := m.ensureBBRAvailable(ctx); err != nil {
		return ApplyOutcome{}, err
	}

	qdisc := "fq"
	note := ""
	if profile == "bbr_cake" {
		if m.isCakeAvailable(ctx) {
			qdisc = "cake"
		} else {
			qdisc = "fq"
			note = "sch_cake unavailable on kernel; fell back to fq"
		}
	}

	memBytes, err := m.memTotalReader()
	if err != nil {
		return ApplyOutcome{}, fmt.Errorf("nettune: read host memory total: %w", err)
	}

	m.captureBaselineIfAbsent()

	confContent := renderSysctlProfileWithNote(profile, qdisc, note, memBytes)
	modContent := renderModulesConf(qdisc)

	prevConf, confExisted, err := readOptionalFile(m.confPath)
	if err != nil {
		return ApplyOutcome{}, fmt.Errorf("nettune: backup %s: %w", m.confPath, err)
	}
	prevMod, modExisted, err := readOptionalFile(m.modulesConfPath)
	if err != nil {
		return ApplyOutcome{}, fmt.Errorf("nettune: backup %s: %w", m.modulesConfPath, err)
	}

	changed := !confExisted || string(prevConf) != confContent || !modExisted || string(prevMod) != modContent

	if err := writeAtomicFile(m.modulesConfPath, []byte(modContent), 0o644, 0o755); err != nil {
		return ApplyOutcome{}, fmt.Errorf("nettune: write %s: %w", m.modulesConfPath, err)
	}
	if err := writeAtomicFile(m.confPath, []byte(confContent), 0o644, 0o755); err != nil {
		_ = restoreOptionalFile(m.modulesConfPath, prevMod, modExisted, 0o644, 0o755)
		return ApplyOutcome{RolledBack: true, Note: note}, fmt.Errorf("nettune: write %s: %w", m.confPath, err)
	}

	if out, err := m.execRunner(ctx, "sysctl", "-p", m.confPath); err != nil {
		rbConfErr := restoreOptionalFile(m.confPath, prevConf, confExisted, 0o644, 0o755)
		rbModErr := restoreOptionalFile(m.modulesConfPath, prevMod, modExisted, 0o644, 0o755)
		rbErr := errors.Join(rbConfErr, rbModErr)
		if rbErr != nil {
			return ApplyOutcome{RolledBack: false, Note: note}, fmt.Errorf("nettune: sysctl -p %s failed (%v: %s); rollback error: %w", m.confPath, err, strings.TrimSpace(out), rbErr)
		}
		return ApplyOutcome{RolledBack: true, Note: note}, fmt.Errorf("nettune: sysctl -p %s failed (%v: %s)", m.confPath, err, strings.TrimSpace(out))
	}

	m.setStatus(profile, note)
	return ApplyOutcome{
		Changed: changed,
		SHA256:  desiredSHA,
		Note:    note,
	}, nil
}

// LiveStatus returns current runtime sysctl values and active EdgeLink profile state.
func (m *HostManager) LiveStatus(_ context.Context) LiveStatus {
	m.statusMu.RLock()
	profile := m.lastProfile
	note := m.lastNote
	m.statusMu.RUnlock()
	if profile == "" {
		profile = "off"
	}

	if m.goos != "linux" {
		if note == "" {
			note = fmt.Sprintf("skipped on %s (linux only)", m.goos)
		}
		return LiveStatus{
			Profile: profile,
			Note:    note,
		}
	}

	cc, _ := m.sysctlReader("net.ipv4.tcp_congestion_control")
	qdisc, _ := m.sysctlReader("net.core.default_qdisc")
	rmemStr, _ := m.sysctlReader("net.core.rmem_max")
	rmemMax, _ := strconv.ParseInt(strings.TrimSpace(rmemStr), 10, 64)

	return LiveStatus{
		Profile: profile,
		CC:      strings.TrimSpace(cc),
		Qdisc:   strings.TrimSpace(qdisc),
		RmemMax: rmemMax,
		Note:    note,
	}
}

func (m *HostManager) setStatus(profile, note string) {
	m.statusMu.Lock()
	m.lastProfile = profile
	m.lastNote = note
	m.statusMu.Unlock()
}

func (m *HostManager) hydrateFromDisk() {
	raw, err := os.ReadFile(m.confPath)
	if err != nil {
		return
	}
	profile, qdisc, note, ok := parseManagedConfHeader(string(raw))
	if !ok {
		return
	}
	_ = qdisc
	m.setStatus(profile, note)
}

func parseManagedConfHeader(content string) (profile, qdisc, note string, ok bool) {
	lines := strings.Split(content, "\n")
	limit := len(lines)
	if limit > 8 {
		limit = 8
	}
	for _, line := range lines[:limit] {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "# Managed by EdgeLink (") {
			start := strings.Index(trimmed, "(")
			end := strings.Index(trimmed, ")")
			if start >= 0 && end > start {
				inner := trimmed[start+1 : end]
				for _, part := range strings.Split(inner, ",") {
					kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
					if len(kv) != 2 {
						continue
					}
					switch strings.TrimSpace(kv[0]) {
					case "profile":
						profile = normalizeProfile(kv[1])
					case "qdisc":
						qdisc = strings.ToLower(strings.TrimSpace(kv[1]))
					}
				}
			}
		} else if strings.HasPrefix(trimmed, "# Note:") {
			note = strings.TrimSpace(strings.TrimPrefix(trimmed, "# Note:"))
		}
	}
	if profile != "bbr_fq" && profile != "bbr_cake" {
		return "", "", "", false
	}
	if note == "" {
		note = defaultFallbackNote(profile, qdisc)
	}
	return profile, qdisc, note, true
}

func defaultFallbackNote(profile, qdisc string) string {
	if profile == "bbr_cake" && qdisc == "fq" {
		return "sch_cake unavailable on kernel; fell back to fq"
	}
	return ""
}

func (m *HostManager) ensureBBRAvailable(ctx context.Context) error {
	if avail, err := m.sysctlReader("net.ipv4.tcp_available_congestion_control"); err == nil && containsWord(avail, "bbr") {
		return nil
	}
	if _, err := m.execRunner(ctx, "modprobe", "tcp_bbr"); err != nil {
		if avail, rErr := m.sysctlReader("net.ipv4.tcp_available_congestion_control"); rErr == nil && containsWord(avail, "bbr") {
			return nil
		}
		return fmt.Errorf("nettune: tcp_bbr unavailable (modprobe tcp_bbr: %w)", err)
	}
	if avail, err := m.sysctlReader("net.ipv4.tcp_available_congestion_control"); err == nil && !containsWord(avail, "bbr") {
		return fmt.Errorf("nettune: tcp_bbr not listed in tcp_available_congestion_control (%q)", strings.TrimSpace(avail))
	}
	return nil
}

func (m *HostManager) isCakeAvailable(ctx context.Context) bool {
	if cur, err := m.sysctlReader("net.core.default_qdisc"); err == nil && strings.TrimSpace(cur) == "cake" {
		return true
	}
	if _, err := m.execRunner(ctx, "modprobe", "sch_cake"); err == nil {
		return true
	}
	return false
}

func (m *HostManager) captureBaselineIfAbsent() {
	if _, err := os.Stat(m.snapshotPath); err == nil {
		return
	}
	snap := make(map[string]string, len(baselineKeys))
	for _, key := range baselineKeys {
		val, err := m.sysctlReader(key)
		if err != nil {
			continue
		}
		val = strings.Join(strings.Fields(strings.TrimSpace(val)), " ")
		if val != "" {
			snap[key] = val
		}
	}
	if len(snap) == 0 {
		return
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return
	}
	_ = writeAtomicFile(m.snapshotPath, append(raw, '\n'), 0o600, 0o700)
}

func (m *HostManager) revertToOff(ctx context.Context) (bool, error) {
	changed := false
	for _, p := range []string{m.confPath, m.modulesConfPath} {
		if err := os.Remove(p); err == nil {
			changed = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("nettune: remove %s: %w", p, err)
		}
	}

	hasSnapshot := false
	if raw, err := os.ReadFile(m.snapshotPath); err == nil {
		var snap map[string]string
		if json.Unmarshal(raw, &snap) == nil && len(snap) > 0 {
			hasSnapshot = true
			keys := make([]string, 0, len(snap))
			for k := range snap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if v := strings.TrimSpace(snap[k]); v != "" {
					_, _ = m.execRunner(ctx, "sysctl", "-w", k+"="+v)
				}
			}
		}
		_ = os.Remove(m.snapshotPath)
	}

	if changed || hasSnapshot {
		_, _ = m.execRunner(ctx, "sysctl", "--system")
		changed = true
	}
	return changed, nil
}

func normalizeProfile(raw string) string {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "off"
	}
	return trimmed
}

func computeSocketBufferMaxBytes(memTotalBytes uint64) int64 {
	if memTotalBytes < tierLowBytes {
		return rmemTierLow
	}
	if memTotalBytes <= tierHighBytes {
		return rmemTierMid
	}
	return rmemTierHigh
}

func renderSysctlProfile(profile, qdisc string, memTotalBytes uint64) string {
	return renderSysctlProfileWithNote(profile, qdisc, defaultFallbackNote(profile, qdisc), memTotalBytes)
}

func renderSysctlProfileWithNote(profile, qdisc, note string, memTotalBytes uint64) string {
	rmax := computeSocketBufferMaxBytes(memTotalBytes)
	maxStr := strconv.FormatInt(rmax, 10)
	var b strings.Builder
	b.WriteString("# Managed by EdgeLink (profile=")
	b.WriteString(profile)
	b.WriteString(", qdisc=")
	b.WriteString(qdisc)
	b.WriteString("). Do not edit manually.\n")
	if strings.TrimSpace(note) != "" {
		b.WriteString("# Note: ")
		b.WriteString(strings.ReplaceAll(strings.TrimSpace(note), "\n", " "))
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "net.core.rmem_max = %s\n", maxStr)
	fmt.Fprintf(&b, "net.core.wmem_max = %s\n", maxStr)
	fmt.Fprintf(&b, "net.ipv4.tcp_rmem = 4096 87380 %s\n", maxStr)
	fmt.Fprintf(&b, "net.ipv4.tcp_wmem = 4096 65536 %s\n", maxStr)
	fmt.Fprintf(&b, "net.core.default_qdisc = %s\n", qdisc)
	b.WriteString("net.ipv4.tcp_congestion_control = bbr\n")
	b.WriteString("net.ipv4.tcp_slow_start_after_idle = 0\n")
	b.WriteString("net.ipv4.tcp_mtu_probing = 1\n")
	b.WriteString("net.ipv4.tcp_notsent_lowat = 16384\n")
	b.WriteString("net.ipv4.tcp_fastopen = 3\n")
	b.WriteString("net.ipv4.tcp_window_scaling = 1\n")
	return b.String()
}

func renderModulesConf(qdisc string) string {
	var b strings.Builder
	b.WriteString("# Managed by EdgeLink. Do not edit manually.\n")
	b.WriteString("tcp_bbr\n")
	if qdisc == "cake" {
		b.WriteString("sch_cake\n")
	}
	return b.String()
}

func containsWord(s, target string) bool {
	for _, f := range strings.Fields(s) {
		if f == target {
			return true
		}
	}
	return false
}

func readLinuxMemTotalBytes() (uint64, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			break
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, err
		}
		return kb * 1024, nil
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("MemTotal not found in /proc/meminfo")
}

func readProcSysctl(key string) (string, error) {
	rel := strings.ReplaceAll(strings.TrimSpace(key), ".", "/")
	raw, err := os.ReadFile(filepath.Join("/proc/sys", filepath.FromSlash(rel)))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func defaultExecRunner(ctx context.Context, bin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func readOptionalFile(path string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

func restoreOptionalFile(path string, content []byte, existed bool, filePerm, dirPerm os.FileMode) error {
	if !existed {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeAtomicFile(path, content, filePerm, dirPerm)
}

func writeAtomicFile(targetPath string, data []byte, filePerm, dirPerm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".edgelink-nt-*.tmp")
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
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	keep = true
	return nil
}
