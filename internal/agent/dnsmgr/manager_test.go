package dnsmgr

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"edgelink/internal/pkg/protocol"
)

type cmdCall struct {
	env  []string
	bin  string
	args []string
}

func makeDesiredUnbound(conf string) *protocol.DesiredDNS {
	sum := sha256.Sum256([]byte(conf))
	return &protocol.DesiredDNS{
		Mode:       "unbound_local",
		ListenAddr: "127.0.0.1:53",
		ConfigText: conf,
		SHA256:     hex.EncodeToString(sum[:]),
	}
}

func newTestManager(t *testing.T) (*UnboundHostManager, string, string) {
	t.Helper()
	root := t.TempDir()
	mainConf := filepath.Join(root, "etc", "unbound", "unbound.conf")
	managedConf := filepath.Join(root, "etc", "unbound", "unbound.conf.d", "zz-edgelink.conf")
	mgr := NewUnboundHostManager(Config{
		UnboundBin:      "unbound",
		MainConfigPath:  mainConf,
		ManagedConfPath: managedConf,
	})
	mgr.goos = "linux"
	mgr.stat = func(string) (os.FileInfo, error) {
		return nil, os.ErrNotExist
	}
	mgr.readinessTimeout = 80 * time.Millisecond
	mgr.readinessInterval = 10 * time.Millisecond
	return mgr, mainConf, managedConf
}

func TestUnboundHostManager_SystemModeSkipsWithoutInvokingTools(t *testing.T) {
	mgr, _, _ := newTestManager(t)
	var calls []cmdCall
	mgr.lookPath = func(file string) (string, error) {
		t.Fatalf("unexpected lookPath(%q) in system skip mode", file)
		return "", errors.New("unexpected")
	}
	mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
		calls = append(calls, cmdCall{env: env, bin: bin, args: args})
		return "", nil
	}

	out, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{Mode: "system"})
	if err != nil {
		t.Fatalf("Apply(system) error = %v", err)
	}
	if !out.Skipped || out.Changed || out.Reloaded || out.AutoInstalled {
		t.Fatalf("unexpected outcome: %+v", out)
	}
	if len(calls) != 0 {
		t.Fatalf("expected zero commands in system skip mode, got %+v", calls)
	}

	outNil, err := mgr.Apply(context.Background(), nil)
	if err != nil || !outNil.Skipped {
		t.Fatalf("Apply(nil) = (%+v, %v), want skipped", outNil, err)
	}
}

func TestUnboundHostManager_KnotStubUnsupported(t *testing.T) {
	mgr, _, _ := newTestManager(t)
	mgr.lookPath = func(file string) (string, error) {
		t.Fatalf("unexpected lookPath(%q) for knot_local stub", file)
		return "", errors.New("unexpected")
	}

	_, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{
		Mode:       "knot_local",
		ListenAddr: "127.0.0.1:53",
		ConfigText: "net.listen('127.0.0.1', 53)",
	})
	if err == nil || !strings.Contains(err.Error(), "knot_local") {
		t.Fatalf("expected knot_local unsupported error, got %v", err)
	}
}

func TestUnboundHostManager_AutoInstallApplyProbeAndIdempotentSkip(t *testing.T) {
	mgr, _, managedConf := newTestManager(t)
	installed := false
	alive := false
	var calls []cmdCall

	mgr.lookPath = func(file string) (string, error) {
		switch file {
		case "apt-get":
			return "/usr/bin/apt-get", nil
		case "systemctl":
			return "/bin/systemctl", nil
		case "unbound":
			if installed {
				return "/usr/sbin/unbound", nil
			}
			return "", errors.New("not installed")
		case "unbound-checkconf":
			if installed {
				return "/usr/sbin/unbound-checkconf", nil
			}
			return "", errors.New("not installed")
		default:
			return "", errors.New("not found")
		}
	}
	mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
		calls = append(calls, cmdCall{env: env, bin: bin, args: append([]string(nil), args...)})
		if bin == "/usr/bin/apt-get" && len(args) > 0 && args[0] == "install" {
			installed = true
		}
		if bin == "/bin/systemctl" && len(args) >= 2 && args[0] == "is-active" {
			if alive {
				return "", nil
			}
			return "", errors.New("inactive")
		}
		if bin == "/bin/systemctl" && len(args) >= 2 && (args[0] == "start" || args[0] == "reload" || args[0] == "enable") {
			alive = true
		}
		return "", nil
	}
	probeCalls := 0
	mgr.probeFunc = func(context.Context) error {
		probeCalls++
		if !alive {
			return errors.New("not listening yet")
		}
		return nil
	}

	desired := makeDesiredUnbound("server:\n  interface: 127.0.0.1\n  port: 53\n")
	out, err := mgr.Apply(context.Background(), desired)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !out.Changed || !out.Reloaded || !out.AutoInstalled || out.Skipped || out.SHA256 != desired.SHA256 {
		t.Fatalf("unexpected outcome: %+v", out)
	}

	diskBytes, err := os.ReadFile(managedConf)
	if err != nil || string(diskBytes) != desired.ConfigText {
		t.Fatalf("managed conf mismatch: %q (err=%v)", string(diskBytes), err)
	}

	sawAptNonInteractive := false
	sawCheckConf := false
	for _, c := range calls {
		if c.bin == "/usr/bin/apt-get" && len(c.args) > 0 && c.args[0] == "install" {
			for _, e := range c.env {
				if e == "DEBIAN_FRONTEND=noninteractive" {
					sawAptNonInteractive = true
				}
			}
		}
		if c.bin == "/usr/sbin/unbound-checkconf" && len(c.args) == 1 && c.args[0] == managedConf {
			sawCheckConf = true
		}
	}
	if !sawAptNonInteractive {
		t.Fatalf("expected DEBIAN_FRONTEND=noninteractive in apt-get install, calls=%+v", calls)
	}
	if !sawCheckConf {
		t.Fatalf("expected unbound-checkconf on %s, calls=%+v", managedConf, calls)
	}
	if probeCalls == 0 {
		t.Fatal("expected readiness probe to be called")
	}

	// Second identical Apply must idempotently skip with zero command calls.
	callsBefore := len(calls)
	out2, err := mgr.Apply(context.Background(), desired)
	if err != nil {
		t.Fatalf("second Apply failed: %v", err)
	}
	if !out2.Skipped || out2.Changed || out2.Reloaded {
		t.Fatalf("expected idempotent skip, got %+v", out2)
	}
	if len(calls) != callsBefore {
		t.Fatalf("expected zero extra calls on idempotent skip, got %d", len(calls)-callsBefore)
	}
}

func TestUnboundHostManager_CheckConfAndProbeFailuresRollBack(t *testing.T) {
	t.Run("checkconf failure removes newly created file", func(t *testing.T) {
		mgr, _, managedConf := newTestManager(t)
		mgr.lookPath = func(file string) (string, error) {
			switch file {
			case "unbound":
				return "/usr/sbin/unbound", nil
			case "unbound-checkconf":
				return "/usr/sbin/unbound-checkconf", nil
			default:
				return "", errors.New("not found")
			}
		}
		mgr.runCmd = func(_ context.Context, _ []string, bin string, _ ...string) (string, error) {
			if bin == "/usr/sbin/unbound-checkconf" {
				return "error: unknown keyword 'edgelink-invalid-directive'", errors.New("exit status 1")
			}
			return "", nil
		}
		mgr.aliveProbe = func(context.Context) bool { return false }

		out, err := mgr.Apply(context.Background(), makeDesiredUnbound("server:\n  edgelink-invalid-directive: yes\n"))
		if err == nil || !out.RolledBack {
			t.Fatalf("expected rollback on checkconf failure, got out=%+v err=%v", out, err)
		}
		var rbErr *RollbackError
		if !errors.As(err, &rbErr) {
			t.Fatalf("expected *RollbackError, got %T", err)
		}
		if _, statErr := os.Stat(managedConf); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected newly created %s removed on rollback, statErr=%v", managedConf, statErr)
		}
	})

	t.Run("probe failure restores previous config and reloads prior config", func(t *testing.T) {
		mgr, _, managedConf := newTestManager(t)
		probeOK := true
		reloadCalls := 0
		failNextReloadProbe := false
		mgr.lookPath = func(file string) (string, error) {
			switch file {
			case "unbound":
				return "/usr/sbin/unbound", nil
			case "unbound-checkconf":
				return "/usr/sbin/unbound-checkconf", nil
			case "systemctl":
				return "/bin/systemctl", nil
			default:
				return "", errors.New("not found")
			}
		}
		mgr.runCmd = func(_ context.Context, _ []string, bin string, args ...string) (string, error) {
			if bin == "/bin/systemctl" && len(args) > 0 && args[0] == "reload" {
				reloadCalls++
				if failNextReloadProbe {
					failNextReloadProbe = false
					probeOK = false
				} else {
					probeOK = true
				}
			}
			return "", nil
		}
		mgr.probeFunc = func(context.Context) error {
			if !probeOK {
				return errors.New("connection refused")
			}
			return nil
		}

		v1 := makeDesiredUnbound("server:\n  interface: 127.0.0.1\n  # v1\n")
		if _, err := mgr.Apply(context.Background(), v1); err != nil {
			t.Fatalf("apply v1: %v", err)
		}
		reloadCalls = 0
		failNextReloadProbe = true

		v2 := makeDesiredUnbound("server:\n  interface: 127.0.0.1\n  # v2\n")
		out, err := mgr.Apply(context.Background(), v2)
		if err == nil || !out.RolledBack {
			t.Fatalf("expected rollback on probe failure, got out=%+v err=%v", out, err)
		}
		var rbErr *RollbackError
		if !errors.As(err, &rbErr) || rbErr.RollbackErr != nil {
			t.Fatalf("expected clean *RollbackError, got %v", err)
		}
		got, err := os.ReadFile(managedConf)
		if err != nil || string(got) != v1.ConfigText {
			t.Fatalf("expected byte-exact restore to v1, got %q (err=%v)", string(got), err)
		}
		if reloadCalls < 2 {
			t.Fatalf("expected reload for v2 attempt and rollback restore, got %d", reloadCalls)
		}
	})
}

func TestUnboundHostManager_SwitchBackToSystemRemovesManagedFileOnly(t *testing.T) {
	mgr, mainConf, managedConf := newTestManager(t)
	if err := os.MkdirAll(filepath.Dir(mainConf), 0o755); err != nil {
		t.Fatal(err)
	}
	hostMain := "# host owned unbound.conf\nserver:\n  verbosity: 1\n"
	if err := os.WriteFile(mainConf, []byte(hostMain), 0o644); err != nil {
		t.Fatal(err)
	}

	reloaded := 0
	mgr.lookPath = func(file string) (string, error) {
		switch file {
		case "unbound":
			return "/usr/sbin/unbound", nil
		case "unbound-checkconf":
			return "/usr/sbin/unbound-checkconf", nil
		case "systemctl":
			return "/bin/systemctl", nil
		default:
			return "", errors.New("not found")
		}
	}
	mgr.runCmd = func(_ context.Context, _ []string, bin string, args ...string) (string, error) {
		if bin == "/bin/systemctl" && len(args) > 0 && args[0] == "reload" {
			reloaded++
		}
		return "", nil
	}
	mgr.probeFunc = func(context.Context) error { return nil }

	v1 := makeDesiredUnbound("server:\n  interface: 127.0.0.1\n")
	if _, err := mgr.Apply(context.Background(), v1); err != nil {
		t.Fatalf("apply v1: %v", err)
	}
	if _, err := os.Stat(managedConf); err != nil {
		t.Fatalf("expected managed conf to exist: %v", err)
	}

	reloaded = 0
	out, err := mgr.Apply(context.Background(), &protocol.DesiredDNS{Mode: "system"})
	if err != nil {
		t.Fatalf("switch back to system: %v", err)
	}
	if !out.Changed || !out.Reloaded || out.Skipped {
		t.Fatalf("unexpected system switch outcome: %+v", out)
	}
	if _, err := os.Stat(managedConf); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected managed conf deleted, stat err=%v", err)
	}
	gotMain, err := os.ReadFile(mainConf)
	if err != nil || string(gotMain) != hostMain {
		t.Fatalf("host-owned unbound.conf must remain untouched, got %q", string(gotMain))
	}
	if reloaded != 1 {
		t.Fatalf("expected 1 reload after removing managed conf, got %d", reloaded)
	}
}

func TestUnboundHostManager_VersionReloadAndConcurrency(t *testing.T) {
	mgr, _, managedConf := newTestManager(t)
	mgr.lookPath = func(file string) (string, error) {
		switch file {
		case "unbound":
			return "/usr/sbin/unbound", nil
		case "unbound-checkconf":
			return "/usr/sbin/unbound-checkconf", nil
		case "unbound-control":
			return "/usr/sbin/unbound-control", nil
		default:
			return "", errors.New("not found")
		}
	}
	mgr.runCmd = func(_ context.Context, _ []string, bin string, args ...string) (string, error) {
		if bin == "/usr/sbin/unbound" && len(args) > 0 && args[0] == "-V" {
			return "Version 1.17.1\n\nConfigure line: --with-libevent\n", nil
		}
		return "", nil
	}
	mgr.probeFunc = func(context.Context) error { return nil }

	if ver := mgr.Version(context.Background()); ver != "1.17.1" {
		t.Fatalf("Version() = %q, want 1.17.1", ver)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			conf := "server:\n  interface: 127.0.0.1\n  port: 53\n"
			if _, err := mgr.Apply(context.Background(), makeDesiredUnbound(conf)); err != nil {
				t.Errorf("concurrent Apply %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	if _, err := os.Stat(managedConf); err != nil {
		t.Fatalf("expected managed conf after concurrent applies: %v", err)
	}
	if err := mgr.Reload(context.Background()); err != nil {
		t.Fatalf("Reload() failed: %v", err)
	}
}

func TestProbeLocalDNS_RealLoopbackUDPPacket(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 512)
		n, addr, rerr := pc.ReadFrom(buf)
		if rerr != nil || n < 12 {
			return
		}
		resp := make([]byte, n)
		copy(resp, buf[:n])
		resp[2] |= 0x80 // QR=1 response bit
		_, _ = pc.WriteTo(resp, addr)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := probeLocalDNS(ctx, pc.LocalAddr().String()); err != nil {
		t.Fatalf("probeLocalDNS against loopback UDP responder failed: %v", err)
	}
}

func listenMatchingLoopbackTCPAndUDP(t *testing.T) (net.Listener, net.PacketConn) {
	t.Helper()

	var (
		held    []io.Closer
		lastErr error
	)
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	// Phase 1: fast-path OS-assigned ephemeral TCP port (respects TCP exclusions),
	// holding failed TCP listeners open so sequential allocators advance.
	for i := 0; i < 8; i++ {
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			lastErr = err
			continue
		}
		udpPC, err := net.ListenPacket("udp", tcpLn.Addr().String())
		if err == nil {
			return tcpLn, udpPC
		}
		lastErr = err
		held = append(held, tcpLn)
	}

	// Phase 2: stride across the dynamic port range (gcd(1021, 16384) == 1) so
	// wide (100-500 port) single-protocol Windows Hyper-V/WinNAT exclusion blocks
	// are exited in a single step.
	const (
		basePort = 49152
		span     = 16384 // 49152..65535
		stride   = 1021  // prime, > 500-port contiguous exclusion spans
	)
	for i := 0; i < 64; i++ {
		port := basePort + ((i * stride) % span)
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		tcpLn, err := net.Listen("tcp", addr)
		if err != nil {
			lastErr = err
			continue
		}
		udpPC, err := net.ListenPacket("udp", tcpLn.Addr().String())
		if err == nil {
			return tcpLn, udpPC
		}
		lastErr = err
		_ = tcpLn.Close()
	}

	t.Fatalf("failed to bind matching loopback TCP+UDP ports: %v", lastErr)
	return nil, nil
}

func TestProbeLocalDNS_TCPFallbackWhenUDPSilentlyDrops(t *testing.T) {
	tcpLn, udpPC := listenMatchingLoopbackTCPAndUDP(t)
	defer tcpLn.Close()
	defer udpPC.Close()

	// Drain UDP packets without ever sending a response (simulating silent UDP drop).
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, rerr := udpPC.ReadFrom(buf); rerr != nil {
				return
			}
		}
	}()

	// Respond to TCP DNS query with a valid DNS header (QR=1).
	go func() {
		conn, aerr := tcpLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		hdr := make([]byte, 2)
		if _, rerr := io.ReadFull(conn, hdr); rerr != nil {
			return
		}
		qLen := int(binary.BigEndian.Uint16(hdr))
		if qLen < 12 || qLen > 4096 {
			return
		}
		q := make([]byte, qLen)
		if _, rerr := io.ReadFull(conn, q); rerr != nil {
			return
		}
		q[2] |= 0x80
		resp := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(resp[:2], uint16(len(q)))
		copy(resp[2:], q)
		_, _ = conn.Write(resp)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	if err := probeLocalDNS(ctx, tcpLn.Addr().String()); err != nil {
		t.Fatalf("probeLocalDNS TCP fallback failed under 400ms budget when UDP dropped packets: %v", err)
	}
}

func TestInstallUnboundPackage_IncludesDNSRootDataOnApt(t *testing.T) {
	dir := t.TempDir()
	dummyFile := filepath.Join(dir, "dummy-file")
	if err := os.WriteFile(dummyFile, []byte("ok"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fileInfo, err := os.Stat(dummyFile)
	if err != nil {
		t.Fatalf("Stat(dummyFile): %v", err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat(dir): %v", err)
	}

	containsArgSet := func(args, want []string) bool {
		if len(args) != len(want) {
			return false
		}
		for i := range args {
			if args[i] != want[i] {
				return false
			}
		}
		return true
	}

	hasNonInteractiveEnv := func(env []string) bool {
		for _, e := range env {
			if e == "DEBIAN_FRONTEND=noninteractive" {
				return true
			}
		}
		return false
	}

	t.Run("root.key missing and helper exists runs root_trust_anchor_update", func(t *testing.T) {
		mgr, _, _ := newTestManager(t)
		var calls []cmdCall
		mgr.lookPath = func(file string) (string, error) {
			if file == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		}
		mgr.stat = func(path string) (os.FileInfo, error) {
			switch path {
			case "/var/lib/unbound/root.key":
				return nil, os.ErrNotExist
			case "/usr/libexec/unbound-helper":
				return fileInfo, nil
			default:
				return nil, os.ErrNotExist
			}
		}
		mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
			calls = append(calls, cmdCall{env: env, bin: bin, args: append([]string(nil), args...)})
			return "", nil
		}

		if err := mgr.installUnboundPackage(context.Background()); err != nil {
			t.Fatalf("installUnboundPackage failed: %v", err)
		}

		wantInstallArgs := []string{"install", "-y", "--no-install-recommends", "unbound", "dns-root-data"}
		sawInstall := false
		sawHelper := false
		for _, c := range calls {
			if c.bin == "/usr/bin/apt-get" && len(c.args) > 0 && c.args[0] == "install" {
				if !hasNonInteractiveEnv(c.env) {
					t.Fatalf("apt-get install missing DEBIAN_FRONTEND=noninteractive: env=%v", c.env)
				}
				if !containsArgSet(c.args, wantInstallArgs) {
					t.Fatalf("apt-get install args = %v, want %v", c.args, wantInstallArgs)
				}
				sawInstall = true
			}
			if c.bin == "/usr/libexec/unbound-helper" && containsArgSet(c.args, []string{"root_trust_anchor_update"}) {
				sawHelper = true
			}
		}
		if !sawInstall {
			t.Fatalf("expected apt-get install call, got %+v", calls)
		}
		if !sawHelper {
			t.Fatalf("expected /usr/libexec/unbound-helper root_trust_anchor_update call, got %+v", calls)
		}
	})

	t.Run("root.key already exists skips unbound-helper", func(t *testing.T) {
		mgr, _, _ := newTestManager(t)
		var calls []cmdCall
		mgr.lookPath = func(file string) (string, error) {
			if file == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		}
		mgr.stat = func(path string) (os.FileInfo, error) {
			switch path {
			case "/var/lib/unbound/root.key", "/usr/libexec/unbound-helper":
				return fileInfo, nil
			default:
				return nil, os.ErrNotExist
			}
		}
		mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
			calls = append(calls, cmdCall{env: env, bin: bin, args: append([]string(nil), args...)})
			return "", nil
		}

		if err := mgr.installUnboundPackage(context.Background()); err != nil {
			t.Fatalf("installUnboundPackage failed: %v", err)
		}
		for _, c := range calls {
			if c.bin == "/usr/libexec/unbound-helper" {
				t.Fatalf("unexpected unbound-helper invocation when root.key exists: %+v", calls)
			}
		}
	})

	t.Run("unbound-helper missing skips non-fatally", func(t *testing.T) {
		mgr, _, _ := newTestManager(t)
		var calls []cmdCall
		mgr.lookPath = func(file string) (string, error) {
			if file == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		}
		mgr.stat = func(string) (os.FileInfo, error) {
			return nil, os.ErrNotExist
		}
		mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
			calls = append(calls, cmdCall{env: env, bin: bin, args: append([]string(nil), args...)})
			return "", nil
		}

		if err := mgr.installUnboundPackage(context.Background()); err != nil {
			t.Fatalf("expected non-fatal nil error when helper missing, got %v", err)
		}
		for _, c := range calls {
			if c.bin == "/usr/libexec/unbound-helper" {
				t.Fatalf("unexpected unbound-helper invocation when helper missing: %+v", calls)
			}
		}
	})

	t.Run("unbound-helper is directory skips non-fatally", func(t *testing.T) {
		mgr, _, _ := newTestManager(t)
		var calls []cmdCall
		mgr.lookPath = func(file string) (string, error) {
			if file == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		}
		mgr.stat = func(path string) (os.FileInfo, error) {
			if path == "/usr/libexec/unbound-helper" {
				return dirInfo, nil
			}
			return nil, os.ErrNotExist
		}
		mgr.runCmd = func(_ context.Context, env []string, bin string, args ...string) (string, error) {
			calls = append(calls, cmdCall{env: env, bin: bin, args: append([]string(nil), args...)})
			return "", nil
		}

		if err := mgr.installUnboundPackage(context.Background()); err != nil {
			t.Fatalf("expected non-fatal nil error when helper is dir, got %v", err)
		}
		for _, c := range calls {
			if c.bin == "/usr/libexec/unbound-helper" {
				t.Fatalf("unexpected unbound-helper invocation when helper is directory: %+v", calls)
			}
		}
	})

	t.Run("unbound-helper error is non-fatal", func(t *testing.T) {
		mgr, _, _ := newTestManager(t)
		sawHelper := false
		mgr.lookPath = func(file string) (string, error) {
			if file == "apt-get" {
				return "/usr/bin/apt-get", nil
			}
			return "", errors.New("not found")
		}
		mgr.stat = func(path string) (os.FileInfo, error) {
			if path == "/usr/libexec/unbound-helper" {
				return fileInfo, nil
			}
			return nil, os.ErrNotExist
		}
		mgr.runCmd = func(_ context.Context, _ []string, bin string, _ ...string) (string, error) {
			if bin == "/usr/libexec/unbound-helper" {
				sawHelper = true
				return "helper error", errors.New("exit status 1")
			}
			return "", nil
		}

		if err := mgr.installUnboundPackage(context.Background()); err != nil {
			t.Fatalf("expected non-fatal nil error when helper fails, got %v", err)
		}
		if !sawHelper {
			t.Fatal("expected unbound-helper to be invoked")
		}
	})
}
