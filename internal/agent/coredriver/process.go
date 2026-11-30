package coredriver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"edgelink/internal/domain"
)

const (
	defaultBinaryPath        = "sing-box"
	defaultStatsAddr         = "127.0.0.1:10085"
	defaultCheckTimeout      = 10 * time.Second
	defaultStopTimeout       = 5 * time.Second
	defaultDebounceInterval  = 150 * time.Millisecond
	defaultRestartBackoffMin = 500 * time.Millisecond
	defaultRestartBackoffMax = 30 * time.Second
	uptimeResetThreshold     = 30 * time.Second
	v2rayQueryStatsPath      = "/v2ray.core.app.stats.command.StatsService/QueryStats"
)

var _ domain.CoreDriver = (*ProcessDriver)(nil)

// Config configures a ProcessDriver instance managing a sing-box child process.
type Config struct {
	BinaryPath        string
	ConfigPath        string
	WorkDir           string
	StatsAddr         string
	CheckTimeout      time.Duration
	StopTimeout       time.Duration
	DebounceInterval  time.Duration // 0 uses default 150ms; < 0 disables debounce for synchronous restart
	RestartBackoffMin time.Duration
	RestartBackoffMax time.Duration
	ExtraEnv          []string
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ProcessDriver implements domain.CoreDriver by hosting sing-box as an OS child process.
type ProcessDriver struct {
	cfg        Config
	httpClient *http.Client
	httpTrans  *http.Transport

	opMu sync.Mutex // serializes ApplyConfig preflight/rename, Reload, and Stop

	stateMu            sync.Mutex
	stopping           bool
	stopCh             chan struct{}
	watchWG            *sync.WaitGroup
	running            bool
	cmd                *exec.Cmd
	pid                int
	waitDone           chan struct{}
	generation         uint64
	startedAt          *time.Time
	crashBackoff       time.Duration
	appliedSHA256      string
	desiredSHA256      string
	lastError          string
	version            string
	statsAddr          string
	configuredInbounds []string
	pendingRecords     []domain.TrafficUsageRecord

	debounceMu    sync.Mutex
	debounceTimer *time.Timer
	debounceBatch *restartBatch
	debounceEpoch uint64
}

type restartBatch struct {
	done chan struct{}
	once sync.Once
	err  error
}

func (b *restartBatch) resolve(err error) {
	b.once.Do(func() {
		b.err = err
		close(b.done)
	})
}

// NewProcessDriver constructs a ProcessDriver with sensible defaults.
func NewProcessDriver(cfg Config) *ProcessDriver {
	if strings.TrimSpace(cfg.BinaryPath) == "" {
		cfg.BinaryPath = defaultBinaryPath
	}
	if strings.TrimSpace(cfg.WorkDir) == "" {
		if strings.TrimSpace(cfg.ConfigPath) != "" {
			cfg.WorkDir = filepath.Dir(cfg.ConfigPath)
		} else {
			cfg.WorkDir = "."
		}
	}
	if strings.TrimSpace(cfg.ConfigPath) == "" {
		cfg.ConfigPath = filepath.Join(cfg.WorkDir, "sing-box.json")
	}
	if cfg.CheckTimeout <= 0 {
		cfg.CheckTimeout = defaultCheckTimeout
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = defaultStopTimeout
	}
	if cfg.DebounceInterval == 0 {
		cfg.DebounceInterval = defaultDebounceInterval
	} else if cfg.DebounceInterval < 0 {
		cfg.DebounceInterval = 0
	}
	if cfg.RestartBackoffMin <= 0 {
		cfg.RestartBackoffMin = defaultRestartBackoffMin
	}
	if cfg.RestartBackoffMax <= 0 {
		cfg.RestartBackoffMax = defaultRestartBackoffMax
	}
	if cfg.RestartBackoffMax < cfg.RestartBackoffMin {
		cfg.RestartBackoffMax = cfg.RestartBackoffMin
	}

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true) // HTTP/1 disabled -> prior-knowledge h2c for http://
	tr := &http.Transport{
		Protocols:   &protos,
		DialContext: cfg.DialContext,
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
	}

	return &ProcessDriver{
		cfg:          cfg,
		httpClient:   client,
		httpTrans:    tr,
		stopCh:       make(chan struct{}),
		watchWG:      &sync.WaitGroup{},
		crashBackoff: cfg.RestartBackoffMin,
		statsAddr:    strings.TrimSpace(cfg.StatsAddr),
	}
}

// Version invokes `<BinaryPath> version` and returns trimmed output (or "" on error).
func (d *ProcessDriver) Version(ctx context.Context) string {
	d.stateMu.Lock()
	cached := d.version
	d.stateMu.Unlock()
	if cached != "" {
		return cached
	}

	if ctx == nil {
		ctx = context.Background()
	}
	vCtx, cancel := context.WithTimeout(ctx, d.cfg.CheckTimeout)
	defer cancel()

	cmd := exec.CommandContext(vCtx, d.cfg.BinaryPath, "version")
	cmd.Env = d.cmdEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}
	ver := strings.TrimSpace(string(out))
	if idx := strings.IndexByte(ver, '\n'); idx >= 0 {
		ver = strings.TrimSpace(ver[:idx])
	}
	if ver != "" {
		d.stateMu.Lock()
		d.version = ver
		d.stateMu.Unlock()
	}
	return ver
}

// ApplyConfig validates configJSON via `<BinaryPath> check -c`, atomically persists ConfigPath,
// drains any pre-restart stats, and starts/restarts the sing-box child process.
func (d *ProcessDriver) ApplyConfig(ctx context.Context, configJSON []byte, sha256Hex string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(bytes.TrimSpace(configJSON)) == 0 {
		return fmt.Errorf("%w: empty sing-box config", domain.ErrInvalidInput)
	}

	sum := sha256.Sum256(configJSON)
	actualSHA := hex.EncodeToString(sum[:])
	if sha256Hex != "" {
		norm := strings.ToLower(strings.TrimSpace(sha256Hex))
		if norm != actualSHA {
			return fmt.Errorf("%w: sing-box config sha256 mismatch (want %s, got %s)", domain.ErrInvalidInput, norm, actualSHA)
		}
		sha256Hex = norm
	} else {
		sha256Hex = actualSHA
	}

	parsedStatsAddr, parsedInbounds := extractConfigMetadata(configJSON)

	d.opMu.Lock()
	d.debounceMu.Lock()
	hasPendingDebounce := d.debounceBatch != nil
	d.debounceMu.Unlock()

	d.stateMu.Lock()
	if d.stopping {
		d.stopping = false
		d.stopCh = make(chan struct{})
		d.watchWG = &sync.WaitGroup{}
		d.crashBackoff = d.cfg.RestartBackoffMin
	}
	if !hasPendingDebounce && d.appliedSHA256 == sha256Hex && (d.desiredSHA256 == "" || d.desiredSHA256 == sha256Hex) && d.running && d.cmd != nil {
		d.stateMu.Unlock()
		d.opMu.Unlock()
		return nil
	}
	d.stateMu.Unlock()

	configDir := filepath.Dir(d.cfg.ConfigPath)
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		d.opMu.Unlock()
		return fmt.Errorf("coredriver: create config dir: %w", err)
	}

	tmpFile, err := os.CreateTemp(configDir, ".sing-box-*.json.tmp")
	if err != nil {
		d.opMu.Unlock()
		return fmt.Errorf("coredriver: create temp config: %w", err)
	}
	tmpPath := tmpFile.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	_ = tmpFile.Chmod(0o600)
	if _, err := tmpFile.Write(configJSON); err != nil {
		_ = tmpFile.Close()
		d.opMu.Unlock()
		return fmt.Errorf("coredriver: write temp config: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		d.opMu.Unlock()
		return fmt.Errorf("coredriver: sync temp config: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		d.opMu.Unlock()
		return fmt.Errorf("coredriver: close temp config: %w", err)
	}

	// Preflight check before touching active ConfigPath or running child process.
	if err := d.runCheck(ctx, tmpPath); err != nil {
		d.setLastError(err.Error())
		d.opMu.Unlock()
		return err
	}

	if err := renameAtomic(tmpPath, d.cfg.ConfigPath); err != nil {
		d.setLastError(err.Error())
		d.opMu.Unlock()
		return fmt.Errorf("coredriver: activate config: %w", err)
	}
	keepTmp = true

	d.stateMu.Lock()
	d.desiredSHA256 = sha256Hex
	if d.cfg.StatsAddr == "" {
		if parsedStatsAddr != "" {
			d.statsAddr = parsedStatsAddr
		} else {
			d.statsAddr = defaultStatsAddr
		}
	}
	d.configuredInbounds = parsedInbounds
	d.stateMu.Unlock()

	if d.cfg.DebounceInterval <= 0 {
		err := d.restartChildLocked(ctx)
		d.opMu.Unlock()
		return err
	}

	batch := d.scheduleDebouncedRestart()
	d.opMu.Unlock()

	select {
	case <-batch.done:
		return batch.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Reload re-checks the active config file, drains stats, and restarts the child process.
func (d *ProcessDriver) Reload(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	d.opMu.Lock()
	defer d.opMu.Unlock()

	raw, err := os.ReadFile(d.cfg.ConfigPath)
	if err != nil {
		d.setLastError(err.Error())
		return fmt.Errorf("coredriver: read active config for reload: %w", err)
	}
	sum := sha256.Sum256(raw)
	shaHex := hex.EncodeToString(sum[:])

	if err := d.runCheck(ctx, d.cfg.ConfigPath); err != nil {
		d.setLastError(err.Error())
		return err
	}

	d.stateMu.Lock()
	if d.stopping {
		d.stopping = false
		d.stopCh = make(chan struct{})
		d.watchWG = &sync.WaitGroup{}
		d.crashBackoff = d.cfg.RestartBackoffMin
	}
	d.desiredSHA256 = shaHex
	d.stateMu.Unlock()

	d.debounceMu.Lock()
	if d.debounceTimer != nil {
		d.debounceTimer.Stop()
		d.debounceTimer = nil
	}
	d.debounceEpoch++
	pendingBatch := d.debounceBatch
	d.debounceBatch = nil
	d.debounceMu.Unlock()

	err = d.restartChildLocked(ctx)
	if pendingBatch != nil {
		pendingBatch.resolve(err)
	}
	return err
}

// Stats queries sing-box experimental.v2ray_api (with reset=true) and merges any
// pre-restart drained records so traffic across restarts is preserved.
func (d *ProcessDriver) Stats(ctx context.Context) ([]domain.TrafficUsageRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	d.stateMu.Lock()
	running := d.running
	addr := d.effectiveStatsAddrLocked()
	configuredInbounds := append([]string(nil), d.configuredInbounds...)
	explicitStatsAddr := d.cfg.StatsAddr != ""
	d.stateMu.Unlock()

	var live []domain.TrafficUsageRecord
	if running || explicitStatsAddr {
		if addr == "" {
			addr = defaultStatsAddr
		}
		queried, err := d.queryStats(ctx, addr, configuredInbounds)
		if err != nil {
			if isDialOrUnavailableErr(err) {
				if d.httpTrans != nil {
					d.httpTrans.CloseIdleConnections()
				}
				// Graceful empty/pending fallback when core is stopped or stats listener is unreachable.
				return d.takePendingRecords(), nil
			}
			return nil, err
		}
		live = queried
	}

	pending := d.takePendingRecords()
	return mergeTrafficRecords(pending, live), nil
}

// Status returns a snapshot of the hosted sing-box runtime state.
func (d *ProcessDriver) Status(_ context.Context) (domain.CoreStatus, error) {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()

	var startedCopy *time.Time
	if d.startedAt != nil {
		t := *d.startedAt
		startedCopy = &t
	}
	return domain.CoreStatus{
		Running:      d.running,
		PID:          d.pid,
		Version:      d.version,
		ConfigSHA256: d.appliedSHA256,
		StartedAt:    startedCopy,
		LastError:    d.lastError,
	}, nil
}

// Stop cleanly terminates any running sing-box child process and watchdog goroutines.
func (d *ProcessDriver) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	d.opMu.Lock()
	d.cancelDebounce()

	d.stateMu.Lock()
	wasStopping := d.stopping
	d.stopping = true
	if !wasStopping {
		close(d.stopCh)
		d.generation++
	}
	wg := d.watchWG
	running := d.running
	addr := d.effectiveStatsAddrLocked()
	configuredInbounds := append([]string(nil), d.configuredInbounds...)
	d.stateMu.Unlock()

	if running && addr != "" {
		drainCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		if recs, err := d.queryStats(drainCtx, addr, configuredInbounds); err == nil && len(recs) > 0 {
			d.appendPendingRecords(recs)
		}
		cancel()
	}

	stopErr := d.stopChildLocked(ctx)
	// Release opMu before awaiting watchWG so a watchChild woken from backoff and
	// contending on opMu can observe stopping/stopCh and exit without AB-BA deadlock.
	d.opMu.Unlock()

	if wg != nil {
		waitDone := make(chan struct{})
		go func() {
			wg.Wait()
			close(waitDone)
		}()

		select {
		case <-waitDone:
		case <-ctx.Done():
			if stopErr == nil {
				stopErr = ctx.Err()
			}
		}
	}

	if d.httpTrans != nil {
		d.httpTrans.CloseIdleConnections()
	}
	return stopErr
}

func (d *ProcessDriver) scheduleDebouncedRestart() *restartBatch {
	d.debounceMu.Lock()
	defer d.debounceMu.Unlock()

	if d.debounceTimer != nil {
		d.debounceTimer.Stop()
	}
	if d.debounceBatch == nil {
		d.debounceBatch = &restartBatch{
			done: make(chan struct{}),
		}
	}
	d.debounceEpoch++
	batch := d.debounceBatch
	epoch := d.debounceEpoch
	d.debounceTimer = time.AfterFunc(d.cfg.DebounceInterval, func() {
		d.opMu.Lock()
		d.debounceMu.Lock()
		if d.debounceBatch != batch || d.debounceEpoch != epoch {
			d.debounceMu.Unlock()
			d.opMu.Unlock()
			return
		}
		// Clear active batch reference so subsequent ApplyConfig schedules a fresh batch.
		d.debounceBatch = nil
		d.debounceTimer = nil
		d.debounceMu.Unlock()

		d.stateMu.Lock()
		stopping := d.stopping
		d.stateMu.Unlock()
		if stopping {
			d.opMu.Unlock()
			batch.resolve(fmt.Errorf("coredriver: stopped before debounced restart: %w", context.Canceled))
			return
		}

		err := d.restartChildLocked(context.Background())
		d.opMu.Unlock()
		batch.resolve(err)
	})
	return batch
}

func (d *ProcessDriver) cancelDebounce() {
	d.debounceMu.Lock()
	if d.debounceTimer != nil {
		d.debounceTimer.Stop()
		d.debounceTimer = nil
	}
	d.debounceEpoch++
	batch := d.debounceBatch
	d.debounceBatch = nil
	d.debounceMu.Unlock()

	if batch != nil {
		batch.resolve(fmt.Errorf("coredriver: stopped: %w", context.Canceled))
	}
}

func (d *ProcessDriver) runCheck(ctx context.Context, cfgPath string) error {
	checkCtx, cancel := context.WithTimeout(ctx, d.cfg.CheckTimeout)
	defer cancel()

	cmd := exec.CommandContext(checkCtx, d.cfg.BinaryPath, "check", "-c", cfgPath)
	cmd.Env = d.cmdEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return fmt.Errorf("coredriver: sing-box check failed: %w", err)
		}
		return fmt.Errorf("coredriver: sing-box check failed: %w: %s", err, msg)
	}
	return nil
}

func (d *ProcessDriver) restartChildLocked(ctx context.Context) error {
	d.stateMu.Lock()
	d.crashBackoff = d.cfg.RestartBackoffMin
	running := d.running
	addr := d.effectiveStatsAddrLocked()
	configuredInbounds := append([]string(nil), d.configuredInbounds...)
	d.stateMu.Unlock()

	if running && addr != "" {
		drainCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		if recs, err := d.queryStats(drainCtx, addr, configuredInbounds); err == nil && len(recs) > 0 {
			d.appendPendingRecords(recs)
		}
		cancel()
	}

	if err := d.stopChildLocked(ctx); err != nil {
		return err
	}

	return d.startChildLocked()
}

func (d *ProcessDriver) stopChildLocked(ctx context.Context) error {
	d.stateMu.Lock()
	cmd := d.cmd
	waitDone := d.waitDone
	if cmd == nil || cmd.Process == nil {
		d.running = false
		d.pid = 0
		d.cmd = nil
		d.waitDone = nil
		d.stateMu.Unlock()
		return nil
	}
	// Bump generation so watchdog knows this exit is intentional.
	d.generation++
	proc := cmd.Process
	d.stateMu.Unlock()

	if runtime.GOOS == "windows" {
		_ = proc.Kill()
	} else {
		if err := proc.Signal(syscall.SIGTERM); err != nil {
			_ = proc.Kill()
		} else {
			timer := time.NewTimer(d.cfg.StopTimeout)
			select {
			case <-waitDone:
				timer.Stop()
			case <-timer.C:
				_ = proc.Kill()
			case <-ctx.Done():
				timer.Stop()
				_ = proc.Kill()
			}
		}
	}

	if waitDone != nil {
		<-waitDone
	}

	d.stateMu.Lock()
	if d.cmd == cmd {
		d.running = false
		d.pid = 0
		d.cmd = nil
		d.waitDone = nil
	}
	d.stateMu.Unlock()
	return nil
}

func (d *ProcessDriver) startChildLocked() error {
	d.stateMu.Lock()
	if d.stopping {
		d.stateMu.Unlock()
		return errors.New("coredriver: driver is stopped")
	}
	sha := d.desiredSHA256
	stopCh := d.stopCh
	d.stateMu.Unlock()

	cmd := exec.Command(d.cfg.BinaryPath, "run", "-c", d.cfg.ConfigPath)
	cmd.Env = d.cmdEnv()
	if err := cmd.Start(); err != nil {
		d.setLastError(err.Error())
		return fmt.Errorf("coredriver: start sing-box: %w", err)
	}

	now := time.Now().UTC()
	waitDone := make(chan struct{})

	d.stateMu.Lock()
	d.generation++
	gen := d.generation
	d.cmd = cmd
	d.pid = cmd.Process.Pid
	d.running = true
	d.waitDone = waitDone
	d.startedAt = &now
	d.appliedSHA256 = sha
	d.lastError = ""
	wg := d.watchWG
	if wg == nil {
		wg = &sync.WaitGroup{}
		d.watchWG = wg
	}
	wg.Add(1)
	d.stateMu.Unlock()

	go d.watchChild(wg, cmd, waitDone, gen, now, stopCh)
	return nil
}

func (d *ProcessDriver) watchChild(wg *sync.WaitGroup, cmd *exec.Cmd, waitDone chan struct{}, gen uint64, startedAt time.Time, stopCh chan struct{}) {
	defer wg.Done()

	waitErr := cmd.Wait()
	close(waitDone)

	d.stateMu.Lock()
	if d.stopping || d.generation != gen {
		if d.cmd == cmd {
			d.running = false
			d.pid = 0
			d.cmd = nil
		}
		d.stateMu.Unlock()
		return
	}

	if d.cmd == cmd {
		d.running = false
		d.pid = 0
		d.cmd = nil
	}
	if waitErr != nil {
		d.lastError = fmt.Sprintf("sing-box exited unexpectedly: %v", waitErr)
	} else {
		d.lastError = "sing-box exited unexpectedly"
	}

	if time.Since(startedAt) > uptimeResetThreshold || d.crashBackoff <= 0 {
		d.crashBackoff = d.cfg.RestartBackoffMin
	}
	backoff := d.crashBackoff
	nextBackoff := backoff * 2
	if nextBackoff > d.cfg.RestartBackoffMax {
		nextBackoff = d.cfg.RestartBackoffMax
	}
	d.crashBackoff = nextBackoff
	d.stateMu.Unlock()

	for {
		timer := time.NewTimer(backoff)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
		select {
		case <-stopCh:
			return
		default:
		}

		d.opMu.Lock()
		select {
		case <-stopCh:
			d.opMu.Unlock()
			return
		default:
		}
		d.stateMu.Lock()
		if d.stopping || d.generation != gen {
			d.stateMu.Unlock()
			d.opMu.Unlock()
			return
		}
		d.stateMu.Unlock()

		err := d.startChildLocked()
		d.opMu.Unlock()
		if err == nil {
			return
		}

		backoff *= 2
		if backoff > d.cfg.RestartBackoffMax {
			backoff = d.cfg.RestartBackoffMax
		}
		d.stateMu.Lock()
		next := backoff * 2
		if next > d.cfg.RestartBackoffMax {
			next = d.cfg.RestartBackoffMax
		}
		d.crashBackoff = next
		d.stateMu.Unlock()
	}
}

func (d *ProcessDriver) cmdEnv() []string {
	if len(d.cfg.ExtraEnv) == 0 {
		return nil
	}
	env := os.Environ()
	env = append(env, d.cfg.ExtraEnv...)
	return env
}

func (d *ProcessDriver) setLastError(msg string) {
	d.stateMu.Lock()
	d.lastError = msg
	d.stateMu.Unlock()
}

func (d *ProcessDriver) effectiveStatsAddrLocked() string {
	if d.cfg.StatsAddr != "" {
		return d.cfg.StatsAddr
	}
	if d.statsAddr != "" {
		return d.statsAddr
	}
	return defaultStatsAddr
}

func (d *ProcessDriver) appendPendingRecords(recs []domain.TrafficUsageRecord) {
	if len(recs) == 0 {
		return
	}
	d.stateMu.Lock()
	d.pendingRecords = mergeTrafficRecords(d.pendingRecords, recs)
	d.stateMu.Unlock()
}

func (d *ProcessDriver) takePendingRecords() []domain.TrafficUsageRecord {
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if len(d.pendingRecords) == 0 {
		return nil
	}
	out := d.pendingRecords
	d.pendingRecords = nil
	return out
}

func (d *ProcessDriver) queryStats(ctx context.Context, addr string, configuredInbounds []string) ([]domain.TrafficUsageRecord, error) {
	base := strings.TrimSpace(addr)
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	endpoint := strings.TrimRight(base, "/") + v2rayQueryStatsPath

	frame := encodeGRPCFrame(encodeQueryStatsRequest(true))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(frame))
	if err != nil {
		return nil, fmt.Errorf("coredriver: build stats request: %w", err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("coredriver: read stats response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("coredriver: stats http status %d", resp.StatusCode)
	}

	grpcStatus := resp.Trailer.Get("Grpc-Status")
	if grpcStatus == "" {
		grpcStatus = resp.Header.Get("Grpc-Status")
	}
	if grpcStatus != "" && grpcStatus != "0" {
		grpcMsg := resp.Trailer.Get("Grpc-Message")
		if grpcMsg == "" {
			grpcMsg = resp.Header.Get("Grpc-Message")
		}
		return nil, fmt.Errorf("coredriver: stats grpc error status=%s message=%s", grpcStatus, grpcMsg)
	}

	if len(body) == 0 {
		return nil, nil
	}

	msgBytes, err := decodeGRPCFrame(body)
	if err != nil {
		return nil, fmt.Errorf("coredriver: decode grpc frame: %w", err)
	}

	stats, err := decodeQueryStatsResponse(msgBytes)
	if err != nil {
		return nil, fmt.Errorf("coredriver: decode stats proto: %w", err)
	}

	return mapStatsToTrafficRecords(stats, configuredInbounds), nil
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

func isDialOrUnavailableErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) {
		return true
	}
	var netErr *net.OpError
	if errors.As(err, &netErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "actively refused") ||
		strings.Contains(msg, "dial tcp") ||
		strings.Contains(msg, "unexpected eof")
}

// --- Minimal zero-dep gRPC & proto3 codec for StatsService/QueryStats ---

type v2rayStat struct {
	Name  string
	Value int64
}

func encodeQueryStatsRequest(reset bool) []byte {
	// QueryStatsRequest:
	// field 1: pattern (string, deprecated - omitted)
	// field 2: reset (bool, wire type 0 -> tag 0x10)
	// field 3: patterns (repeated string - omitted so sing-box returns all counters)
	if !reset {
		return nil
	}
	return []byte{0x10, 0x01}
}

func encodeGRPCFrame(payload []byte) []byte {
	frame := make([]byte, 5+len(payload))
	frame[0] = 0
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[5:], payload)
	return frame
}

func decodeGRPCFrame(data []byte) ([]byte, error) {
	if len(data) < 5 {
		return nil, fmt.Errorf("truncated grpc frame header (%d bytes)", len(data))
	}
	if data[0] != 0 {
		return nil, fmt.Errorf("unsupported compressed grpc frame flag %d", data[0])
	}
	length := binary.BigEndian.Uint32(data[1:5])
	if int(length) > len(data)-5 {
		return nil, fmt.Errorf("truncated grpc frame body (want %d, have %d)", length, len(data)-5)
	}
	return data[5 : 5+int(length)], nil
}

func decodeQueryStatsResponse(b []byte) ([]v2rayStat, error) {
	var out []v2rayStat
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, errors.New("invalid proto tag varint")
		}
		b = b[n:]
		fieldNum := tag >> 3
		wireType := tag & 0x07

		if fieldNum == 1 && wireType == 2 {
			sub, rest, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			b = rest
			st, err := decodeStat(sub)
			if err != nil {
				return nil, err
			}
			out = append(out, st)
			continue
		}

		rest, err := skipProtoField(b, wireType)
		if err != nil {
			return nil, err
		}
		b = rest
	}
	return out, nil
}

func decodeStat(b []byte) (v2rayStat, error) {
	var st v2rayStat
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return st, errors.New("invalid stat tag varint")
		}
		b = b[n:]
		fieldNum := tag >> 3
		wireType := tag & 0x07

		switch {
		case fieldNum == 1 && wireType == 2:
			val, rest, err := consumeBytes(b)
			if err != nil {
				return st, err
			}
			st.Name = string(val)
			b = rest
		case fieldNum == 2 && wireType == 0:
			val, m := binary.Uvarint(b)
			if m <= 0 {
				return st, errors.New("invalid stat value varint")
			}
			st.Value = int64(val)
			b = b[m:]
		default:
			rest, err := skipProtoField(b, wireType)
			if err != nil {
				return st, err
			}
			b = rest
		}
	}
	return st, nil
}

func consumeBytes(b []byte) ([]byte, []byte, error) {
	length, n := binary.Uvarint(b)
	if n <= 0 {
		return nil, nil, errors.New("invalid length varint")
	}
	b = b[n:]
	if length > uint64(len(b)) {
		return nil, nil, errors.New("truncated length-delimited field")
	}
	return b[:int(length)], b[int(length):], nil
}

func skipProtoField(b []byte, wireType uint64) ([]byte, error) {
	switch wireType {
	case 0:
		_, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, errors.New("invalid varint while skipping")
		}
		return b[n:], nil
	case 1:
		if len(b) < 8 {
			return nil, errors.New("truncated 64-bit field")
		}
		return b[8:], nil
	case 2:
		_, rest, err := consumeBytes(b)
		return rest, err
	case 5:
		if len(b) < 4 {
			return nil, errors.New("truncated 32-bit field")
		}
		return b[4:], nil
	default:
		return nil, fmt.Errorf("unsupported wire type %d", wireType)
	}
}

func parseScopedStatsUser(raw string) (inboundTag, uuid string) {
	if idx := strings.LastIndex(raw, "::"); idx > 0 && idx+2 < len(raw) {
		return raw[:idx], raw[idx+2:]
	}
	return "", raw
}

func mapStatsToTrafficRecords(stats []v2rayStat, configuredInbounds []string) []domain.TrafficUsageRecord {
	type statKey struct {
		uuid       string
		inboundTag string
	}
	type counts struct {
		up   int64
		down int64
	}
	scopedUsers := make(map[statKey]*counts)
	activeInbounds := make(map[string]struct{})

	for _, st := range stats {
		parts := strings.Split(st.Name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		switch parts[0] {
		case "user":
			inTag, uuid := parseScopedStatsUser(parts[1])
			if uuid == "" {
				continue
			}
			k := statKey{uuid: uuid, inboundTag: inTag}
			c := scopedUsers[k]
			if c == nil {
				c = &counts{}
				scopedUsers[k] = c
			}
			switch parts[3] {
			case "uplink":
				if st.Value > 0 {
					c.up += st.Value
				}
			case "downlink":
				if st.Value > 0 {
					c.down += st.Value
				}
			}
		case "inbound":
			if st.Value > 0 && parts[1] != "" {
				activeInbounds[parts[1]] = struct{}{}
			}
		}
	}

	fallbackInboundTag := ""
	if len(activeInbounds) == 1 {
		for tag := range activeInbounds {
			fallbackInboundTag = tag
		}
	} else if len(activeInbounds) == 0 && len(configuredInbounds) == 1 {
		fallbackInboundTag = configuredInbounds[0]
	}

	merged := make(map[statKey]*counts, len(scopedUsers))
	for k, c := range scopedUsers {
		if c.up == 0 && c.down == 0 {
			continue
		}
		tag := k.inboundTag
		if tag == "" {
			tag = fallbackInboundTag
		}
		mk := statKey{uuid: k.uuid, inboundTag: tag}
		dst := merged[mk]
		if dst == nil {
			dst = &counts{}
			merged[mk] = dst
		}
		dst.up += c.up
		dst.down += c.down
	}

	records := make([]domain.TrafficUsageRecord, 0, len(merged))
	for k, c := range merged {
		records = append(records, domain.TrafficUsageRecord{
			UserUUID:   k.uuid,
			InboundTag: k.inboundTag,
			UpBytes:    c.up,
			DownBytes:  c.down,
		})
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].UserUUID != records[j].UserUUID {
			return records[i].UserUUID < records[j].UserUUID
		}
		return records[i].InboundTag < records[j].InboundTag
	})
	return records
}

func mergeTrafficRecords(a, b []domain.TrafficUsageRecord) []domain.TrafficUsageRecord {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	type key struct {
		uuid       string
		inboundTag string
	}
	agg := make(map[key]*domain.TrafficUsageRecord, len(a)+len(b))
	add := func(recs []domain.TrafficUsageRecord) {
		for _, r := range recs {
			if r.UpBytes <= 0 && r.DownBytes <= 0 {
				continue
			}
			k := key{uuid: r.UserUUID, inboundTag: r.InboundTag}
			cur := agg[k]
			if cur == nil {
				cp := r
				agg[k] = &cp
			} else {
				cur.UpBytes += r.UpBytes
				cur.DownBytes += r.DownBytes
			}
		}
	}
	add(a)
	add(b)
	if len(agg) == 0 {
		return nil
	}
	out := make([]domain.TrafficUsageRecord, 0, len(agg))
	for _, r := range agg {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UserUUID != out[j].UserUUID {
			return out[i].UserUUID < out[j].UserUUID
		}
		return out[i].InboundTag < out[j].InboundTag
	})
	return out
}

func extractConfigMetadata(configJSON []byte) (statsAddr string, inboundTags []string) {
	var doc struct {
		Inbounds []struct {
			Tag string `json:"tag"`
		} `json:"inbounds"`
		Experimental *struct {
			V2RayAPI *struct {
				Listen string `json:"listen"`
			} `json:"v2ray_api"`
		} `json:"experimental"`
	}
	if err := json.Unmarshal(configJSON, &doc); err != nil {
		return "", nil
	}
	if doc.Experimental != nil && doc.Experimental.V2RayAPI != nil {
		statsAddr = strings.TrimSpace(doc.Experimental.V2RayAPI.Listen)
	}
	if len(doc.Inbounds) > 0 {
		seen := make(map[string]struct{}, len(doc.Inbounds))
		for _, in := range doc.Inbounds {
			tag := strings.TrimSpace(in.Tag)
			if tag == "" {
				continue
			}
			if _, ok := seen[tag]; ok {
				continue
			}
			seen[tag] = struct{}{}
			inboundTags = append(inboundTags, tag)
		}
		sort.Strings(inboundTags)
	}
	return statsAddr, inboundTags
}

// ParseDurationFlexible parses either Go duration syntax (e.g. "500ms") or integer seconds (e.g. "15").
func ParseDurationFlexible(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	secs, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	return time.Duration(secs) * time.Second, nil
}
