package tunnel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"

	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
)

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(127.0.0.1:0): %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startTCPEchoServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start echo server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	cleanup := func() {
		cancel()
		_ = ln.Close()
	}
	t.Cleanup(cleanup)
	return ln.Addr().String(), cleanup
}

func waitTunnelCond(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func assertTCPEcho(t *testing.T, addr string, payload []byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout(%s): %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", string(got), string(payload))
	}
}

func TestWSSYamux_EnforcesHMACAndTargetAllowlist(t *testing.T) {
	echoAddr, _ := startTCPEchoServer(t)
	entryWSPort := freeLoopbackPort(t)
	entryLocalPort := freeLoopbackPort(t)
	endpoint := fmt.Sprintf("wss://127.0.0.1:%d/tunnel/test-1", entryWSPort)
	const secret = "super-secret-tunnel-token-123"

	entryMgr := NewWSSYamuxManager(Config{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 250 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	entryDesired := []protocol.DesiredTunnel{
		{
			ID:        "tun-1",
			Role:      "server",
			Transport: "wss_yamux",
			Endpoint:  endpoint,
			LocalPort: entryLocalPort,
			Secret:    secret,
		},
	}
	if err := entryMgr.Reconcile(context.Background(), entryDesired); err != nil {
		t.Fatalf("entry Reconcile: %v", err)
	}

	// 1. Missing or invalid HMAC headers must be rejected with HTTP 401.
	badDialer := *websocket.DefaultDialer
	badDialer.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	// 1a. Missing auth headers.
	_, respNoAuth, err := badDialer.Dial(endpoint, nil)
	if err == nil || respNoAuth == nil || respNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing auth headers, got resp=%v err=%v", respNoAuth, err)
	}

	// 1b. Wrong HMAC signature.
	tsNow := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	_, respWrongSig, err := badDialer.Dial(endpoint, http.Header{
		"X-Tunnel-ID":        []string{"tun-1"},
		"X-Tunnel-Timestamp": []string{tsNow},
		"X-Tunnel-Nonce":     []string{"nonce-wrong-1"},
		"X-Tunnel-Signature": []string{crypto.ComputeHMACSHA256Hex("wrong-secret", "tun-1\n"+tsNow+"\nnonce-wrong-1")},
	})
	if err == nil || respWrongSig == nil || respWrongSig.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong HMAC, got resp=%v err=%v", respWrongSig, err)
	}

	// 1c. Expired timestamp (outside ±60s window).
	tsExpired := strconv.FormatInt(time.Now().UTC().Add(-120*time.Second).Unix(), 10)
	_, respExpired, err := badDialer.Dial(endpoint, http.Header{
		"X-Tunnel-ID":        []string{"tun-1"},
		"X-Tunnel-Timestamp": []string{tsExpired},
		"X-Tunnel-Nonce":     []string{"nonce-expired-1"},
		"X-Tunnel-Signature": []string{crypto.ComputeHMACSHA256Hex(secret, "tun-1\n"+tsExpired+"\nnonce-expired-1")},
	})
	if err == nil || respExpired == nil || respExpired.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired timestamp, got resp=%v err=%v", respExpired, err)
	}

	// 1d. Replaying the exact same valid HMAC nonce must be rejected with 401.
	replayHeaders := http.Header{
		"X-Tunnel-ID":        []string{"tun-1"},
		"X-Tunnel-Timestamp": []string{tsNow},
		"X-Tunnel-Nonce":     []string{"nonce-replay-once"},
		"X-Tunnel-Signature": []string{crypto.ComputeHMACSHA256Hex(secret, "tun-1\n"+tsNow+"\nnonce-replay-once")},
	}
	wsReplay1, _, err := badDialer.Dial(endpoint, replayHeaders)
	if err != nil {
		t.Fatalf("expected first valid HMAC dial to succeed, got %v", err)
	}
	_ = wsReplay1.Close()
	_, respReplay2, err := badDialer.Dial(endpoint, replayHeaders)
	if err == nil || respReplay2 == nil || respReplay2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on nonce replay, got resp=%v err=%v", respReplay2, err)
	}

	// 2. Target manager MUST refuse to configure or dial any non-127.0.0.1 TargetAddr.
	var dialCalls atomic.Int32
	targetMgr := NewWSSYamuxManager(Config{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 250 * time.Millisecond,
		DialTarget: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalls.Add(1)
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
		},
	})
	defer func() { _ = targetMgr.Close() }()

	for _, badTarget := range []string{
		"10.0.0.5:80",
		"192.168.1.1:22",
		"localhost:80",
		"0.0.0.0:80",
		"[::1]:80",
		"127.0.0.2:80",
		"127.0.0.1:0",
		"127.0.0.1:70000",
		"127.0.0.1",
	} {
		err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:         "tun-bad",
				Role:       "client",
				Transport:  "wss_yamux",
				Endpoint:   endpoint,
				TargetAddr: badTarget,
				Secret:     secret,
			},
		})
		if err == nil {
			t.Fatalf("expected Target Reconcile to reject non-allowlisted TargetAddr %q", badTarget)
		}
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("expected DialTarget never called on rejected addresses, got %d", dialCalls.Load())
	}

	// 3. Configure valid Target manager -> connects over wss://, reports connected + LatencyMS >= 0, relays TCP echo.
	targetDesired := []protocol.DesiredTunnel{
		{
			ID:         "tun-1",
			Role:       "client",
			Transport:  "wss_yamux",
			Endpoint:   endpoint,
			TargetAddr: echoAddr,
			Secret:     secret,
		},
	}
	if err := targetMgr.Reconcile(context.Background(), targetDesired); err != nil {
		t.Fatalf("target Reconcile: %v", err)
	}

	waitTunnelCond(t, 5*time.Second, func() bool {
		tTel := targetMgr.Telemetry()
		eTel := entryMgr.Telemetry()
		return len(tTel) == 1 && tTel[0].ID == "tun-1" && tTel[0].Status == "connected" && tTel[0].LatencyMS >= 0 &&
			len(eTel) == 1 && eTel[0].ID == "tun-1" && eTel[0].Status == "connected"
	}, "target and entry tunnel telemetry connected")

	entryLocalAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
	assertTCPEcho(t, entryLocalAddr, []byte("hello-p2p-wss-yamux-direct-1"))
	if dialCalls.Load() < 1 {
		t.Fatalf("expected DialTarget invoked at least once, got %d", dialCalls.Load())
	}

	// Idempotent Reconcile with identical spec keeps active tunnel running without dropping.
	if err := targetMgr.Reconcile(context.Background(), targetDesired); err != nil {
		t.Fatalf("idempotent target Reconcile: %v", err)
	}
	assertTCPEcho(t, entryLocalAddr, []byte("hello-after-idempotent-reconcile"))

	// 4. Simulate connection drop / Entry restart -> Target auto-reconnects and traffic flows again.
	if err := entryMgr.Reconcile(context.Background(), nil); err != nil {
		t.Fatalf("entry Reconcile(nil) to simulate drop: %v", err)
	}
	waitTunnelCond(t, 3*time.Second, func() bool {
		tTel := targetMgr.Telemetry()
		return len(tTel) == 1 && tTel[0].Status != "connected"
	}, "target observes tunnel drop")

	if err := entryMgr.Reconcile(context.Background(), entryDesired); err != nil {
		t.Fatalf("entry Reconcile(restore): %v", err)
	}
	waitTunnelCond(t, 5*time.Second, func() bool {
		tTel := targetMgr.Telemetry()
		eTel := entryMgr.Telemetry()
		return len(tTel) == 1 && tTel[0].Status == "connected" &&
			len(eTel) == 1 && eTel[0].Status == "connected"
	}, "target auto-reconnects after entry restart")

	assertTCPEcho(t, entryLocalAddr, []byte("hello-after-auto-reconnect"))
}

func TestWSSYamux_PlainWSBehindProxyAndRemoveTunnel(t *testing.T) {
	echoAddr, _ := startTCPEchoServer(t)
	entryWSPort := freeLoopbackPort(t)
	entryLocalPort := freeLoopbackPort(t)
	endpoint := fmt.Sprintf("ws://127.0.0.1:%d", entryWSPort)
	const secret = "plain-ws-secret"

	entryMgr := NewWSSYamuxManager(Config{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	targetMgr := NewWSSYamuxManager(Config{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = targetMgr.Close() }()

	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:        "tun-ws",
			Role:      "server",
			Transport: "wss_yamux",
			Endpoint:  endpoint,
			LocalPort: entryLocalPort,
			Secret:    secret,
		},
	}); err != nil {
		t.Fatalf("entry Reconcile: %v", err)
	}

	if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:         "tun-ws",
			Role:       "client",
			Transport:  "wss_yamux",
			Endpoint:   endpoint,
			TargetAddr: echoAddr,
			Secret:     secret,
		},
	}); err != nil {
		t.Fatalf("target Reconcile: %v", err)
	}

	waitTunnelCond(t, 5*time.Second, func() bool {
		tTel := targetMgr.Telemetry()
		return len(tTel) == 1 && tTel[0].Status == "connected"
	}, "ws tunnel connected")

	assertTCPEcho(t, fmt.Sprintf("127.0.0.1:%d", entryLocalPort), []byte("ws-plain-payload"))

	// Removing tunnel stops listener cleanly and clears telemetry.
	if err := entryMgr.Reconcile(context.Background(), nil); err != nil {
		t.Fatalf("entry Reconcile(nil): %v", err)
	}
	if err := targetMgr.Reconcile(context.Background(), nil); err != nil {
		t.Fatalf("target Reconcile(nil): %v", err)
	}
	if len(entryMgr.Telemetry()) != 0 || len(targetMgr.Telemetry()) != 0 {
		t.Fatalf("expected empty telemetry after removing tunnels, got entry=%+v target=%+v", entryMgr.Telemetry(), targetMgr.Telemetry())
	}
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entryLocalPort), 250*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("expected entry local port %d closed after tunnel removal", entryLocalPort)
	}
}

func freeLoopbackUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket(127.0.0.1:0): %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

var pairedLoopbackPortCursor atomic.Uint32

func freeLoopbackTCPUDPPort(t *testing.T) int {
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

	// Phase 1: UDP-first OS ephemeral port (respects Windows UDP exclusions),
	// holding failed UDP sockets open so sequential allocators advance.
	for i := 0; i < 16; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			lastErr = err
			continue
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		ln, tErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if tErr == nil {
			_ = ln.Close()
			_ = pc.Close()
			return port
		}
		lastErr = tErr
		held = append(held, pc)
	}

	// Phase 2: Atomic-cursor prime-stride across 49152..65535 (gcd(1021, 16384) == 1)
	// exits wide single-protocol Windows Hyper-V/WinNAT exclusion blocks in one step
	// and avoids returning duplicate ports across consecutive calls.
	const (
		basePort = 49152
		span     = 16384
		stride   = 1021
	)
	for i := 0; i < 128; i++ {
		idx := int(pairedLoopbackPortCursor.Add(1) - 1)
		port := basePort + ((idx * stride) % span)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		pc, uErr := net.ListenPacket("udp", addr)
		if uErr != nil {
			lastErr = uErr
			continue
		}
		ln, tErr := net.Listen("tcp", addr)
		if tErr == nil {
			_ = ln.Close()
			_ = pc.Close()
			return port
		}
		lastErr = tErr
		_ = pc.Close()
	}

	t.Fatalf("failed to allocate paired TCP+UDP loopback port: %v", lastErr)
	return 0
}

func startUDPEchoServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start udp echo server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, remote, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], remote)
		}
	}()
	cleanup := func() {
		cancel()
		_ = pc.Close()
	}
	t.Cleanup(cleanup)
	return pc.LocalAddr().String(), cleanup
}

func assertUDPEcho(t *testing.T, addr string, payload []byte) {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout(udp, %s): %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write udp payload: %v", err)
	}
	buf := make([]byte, len(payload)+1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp echo: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("udp echo mismatch: got %d bytes, want %d bytes", n, len(payload))
	}
}

func boolPtr(v bool) *bool { return &v }

func TestWSSYamuxSplitBindBehindHTTPReverseProxy(t *testing.T) {
	echoAddr, _ := startTCPEchoServer(t)
	entryBindPort := freeLoopbackPort(t)
	entryLocalPort := freeLoopbackPort(t)
	bindAddr := fmt.Sprintf("127.0.0.1:%d", entryBindPort)
	const wsPath = "/el-tun-test"
	const secret = "split-bind-secret-123"

	backendURL, _ := url.Parse("http://" + bindAddr)
	rp := httputil.NewSingleHostReverseProxy(backendURL)
	proxySrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wsPath {
			http.NotFound(w, r)
			return
		}
		rp.ServeHTTP(w, r)
	}))
	proxySrv.EnableHTTP2 = true
	proxySrv.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	proxySrv.StartTLS()
	defer proxySrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(proxySrv.Certificate())

	proxyParsed, _ := url.Parse(proxySrv.URL)
	endpoint := fmt.Sprintf("wss://%s%s", proxyParsed.Host, wsPath)

	entryMgr := NewWSSYamuxManager(Config{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:            "tun-split",
			Role:          "server",
			Transport:     "wss_yamux",
			Endpoint:      endpoint,
			BindAddr:      bindAddr,
			LocalPort:     entryLocalPort,
			Secret:        secret,
			Protocols:     []string{"tcp"},
			TLSServerName: "example.com",
			TLSInsecure:   boolPtr(false),
		},
	}); err != nil {
		t.Fatalf("entry Reconcile: %v", err)
	}

	targetMgr := NewWSSYamuxManager(Config{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
		TLSConfig:    &tls.Config{RootCAs: pool},
	})
	defer func() { _ = targetMgr.Close() }()

	if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:             "tun-split",
			Role:           "client",
			Transport:      "wss_yamux",
			Endpoint:       endpoint,
			TargetAddr:     echoAddr,
			Secret:         secret,
			Protocols:      []string{"tcp"},
			TLSServerName:  "example.com",
			TLSFingerprint: "chrome",
			TLSInsecure:    boolPtr(false),
		},
	}); err != nil {
		t.Fatalf("target Reconcile: %v", err)
	}

	waitTunnelCond(t, 5*time.Second, func() bool {
		tTel := targetMgr.Telemetry()
		eTel := entryMgr.Telemetry()
		return len(tTel) == 1 && tTel[0].Status == "connected" &&
			len(eTel) == 1 && eTel[0].Status == "connected"
	}, "split-bind chrome uTLS tunnel connected")

	assertTCPEcho(t, fmt.Sprintf("127.0.0.1:%d", entryLocalPort), []byte("hello-behind-nginx-443-utls"))
}

func TestWSSYamuxUDPForwarding(t *testing.T) {
	t.Run("udp_only_concurrent_clients_and_idle_eviction", func(t *testing.T) {
		udpEchoAddr, _ := startUDPEchoServer(t)
		entryWSPort := freeLoopbackPort(t)
		entryLocalPort := freeLoopbackUDPPort(t)
		endpoint := fmt.Sprintf("wss://127.0.0.1:%d/el-udp", entryWSPort)
		const secret = "udp-secret-1"

		entryMgr := NewWSSYamuxManager(Config{
			PingInterval:   50 * time.Millisecond,
			ReconnectMin:   50 * time.Millisecond,
			ReconnectMax:   200 * time.Millisecond,
			UDPIdleTimeout: 120 * time.Millisecond,
		})
		defer func() { _ = entryMgr.Close() }()

		targetMgr := NewWSSYamuxManager(Config{
			PingInterval:   50 * time.Millisecond,
			ReconnectMin:   50 * time.Millisecond,
			ReconnectMax:   200 * time.Millisecond,
			UDPIdleTimeout: 120 * time.Millisecond,
		})
		defer func() { _ = targetMgr.Close() }()

		if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:        "tun-udp",
				Role:      "server",
				Transport: "wss_yamux",
				Endpoint:  endpoint,
				LocalPort: entryLocalPort,
				Secret:    secret,
				Protocols: []string{"udp"},
			},
		}); err != nil {
			t.Fatalf("entry Reconcile: %v", err)
		}

		if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:         "tun-udp",
				Role:       "client",
				Transport:  "wss_yamux",
				Endpoint:   endpoint,
				TargetAddr: udpEchoAddr,
				Secret:     secret,
				Protocols:  []string{"udp"},
			},
		}); err != nil {
			t.Fatalf("target Reconcile: %v", err)
		}

		waitTunnelCond(t, 5*time.Second, func() bool {
			tTel := targetMgr.Telemetry()
			return len(tTel) == 1 && tTel[0].Status == "connected"
		}, "udp tunnel connected")

		localUDPAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				for j := 0; j < 5; j++ {
					payload := []byte(fmt.Sprintf("udp-client-%d-msg-%d", idx, j))
					assertUDPEcho(t, localUDPAddr, payload)
				}
			}(i)
		}
		wg.Wait()

		// Wait past idle timeout and confirm sessions are evicted cleanly, then send again.
		waitTunnelCond(t, 2*time.Second, func() bool {
			entryMgr.stateMu.RLock()
			mt := entryMgr.tunnels["tun-udp"]
			entryMgr.stateMu.RUnlock()
			if mt == nil || mt.udpRelay == nil {
				return false
			}
			return mt.udpRelay.sessionCount() == 0
		}, "idle UDP sessions evicted")

		assertUDPEcho(t, localUDPAddr, []byte("udp-after-idle-eviction"))
	})

	t.Run("dual_tcp_and_udp_paired_port", func(t *testing.T) {
		tcpEchoAddr, _ := startTCPEchoServer(t)
		udpEchoAddr, _ := startUDPEchoServer(t)
		entryWSPort := freeLoopbackPort(t)
		entryLocalPort := freeLoopbackTCPUDPPort(t)
		endpoint := fmt.Sprintf("ws://127.0.0.1:%d/el-dual", entryWSPort)
		const secret = "dual-secret-2"

		var tcpDials, udpDials atomic.Int32
		entryMgr := NewWSSYamuxManager(Config{
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		})
		defer func() { _ = entryMgr.Close() }()

		targetMgr := NewWSSYamuxManager(Config{
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
			DialTarget: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if network == "udp" {
					udpDials.Add(1)
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, udpEchoAddr)
				}
				tcpDials.Add(1)
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, tcpEchoAddr)
			},
		})
		defer func() { _ = targetMgr.Close() }()

		if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:        "tun-dual",
				Role:      "server",
				Transport: "wss_yamux",
				Endpoint:  endpoint,
				LocalPort: entryLocalPort,
				Secret:    secret,
				Protocols: []string{"tcp", "udp"},
			},
		}); err != nil {
			t.Fatalf("entry Reconcile: %v", err)
		}

		if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:         "tun-dual",
				Role:       "client",
				Transport:  "wss_yamux",
				Endpoint:   endpoint,
				TargetAddr: tcpEchoAddr,
				Secret:     secret,
				Protocols:  []string{"tcp", "udp"},
			},
		}); err != nil {
			t.Fatalf("target Reconcile: %v", err)
		}

		waitTunnelCond(t, 5*time.Second, func() bool {
			tTel := targetMgr.Telemetry()
			return len(tTel) == 1 && tTel[0].Status == "connected"
		}, "dual tcp+udp tunnel connected")

		localAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
		assertTCPEcho(t, localAddr, []byte("dual-tcp-payload"))
		assertUDPEcho(t, localAddr, []byte("dual-udp-payload"))
		if tcpDials.Load() < 1 || udpDials.Load() < 1 {
			t.Fatalf("expected both tcp (%d) and udp (%d) target dials", tcpDials.Load(), udpDials.Load())
		}
	})
}

func TestWSSYamuxLegacyV1Compat(t *testing.T) {
	echoAddr, _ := startTCPEchoServer(t)
	entryWSPort := freeLoopbackPort(t)
	entryLocalPort := freeLoopbackPort(t)
	endpoint := fmt.Sprintf("ws://127.0.0.1:%d/v1-compat", entryWSPort)
	const secret = "legacy-v1-secret"

	entryMgr := NewWSSYamuxManager(Config{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:        "tun-v1",
			Role:      "server",
			Transport: "wss_yamux",
			Endpoint:  endpoint,
			LocalPort: entryLocalPort,
			Secret:    secret,
		},
	}); err != nil {
		t.Fatalf("entry Reconcile: %v", err)
	}

	// Connect a legacy v1 client WITHOUT X-Tunnel-Proto: v2 header.
	headers, err := buildTunnelAuthHeaders("tun-v1", secret)
	if err != nil {
		t.Fatalf("buildTunnelAuthHeaders: %v", err)
	}
	ws, resp, err := websocket.DefaultDialer.Dial(endpoint, headers)
	if err != nil {
		t.Fatalf("legacy v1 ws dial: %v", err)
	}
	if resp.Header.Get("X-Tunnel-Proto") != "" {
		t.Fatalf("expected empty X-Tunnel-Proto for legacy v1 peer, got %q", resp.Header.Get("X-Tunnel-Proto"))
	}
	sess, err := yamux.Client(newWSNetConn(ws), newYamuxConfig())
	if err != nil {
		_ = ws.Close()
		t.Fatalf("yamux.Client: %v", err)
	}
	defer sess.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			st, aErr := sess.AcceptStream()
			if aErr != nil {
				return
			}
			go func(s net.Conn) {
				defer s.Close()
				c, dErr := net.DialTimeout("tcp", echoAddr, 2*time.Second)
				if dErr != nil {
					return
				}
				relayBidirectional(context.Background(), c, s)
			}(st)
		}
	}()

	assertTCPEcho(t, fmt.Sprintf("127.0.0.1:%d", entryLocalPort), []byte("legacy-v1-raw-tcp-payload"))
	_ = sess.Close()
	<-done
}

func TestWSSYamuxUDPRejectsNonLoopbackTarget(t *testing.T) {
	entryWSPort := freeLoopbackPort(t)
	endpoint := fmt.Sprintf("ws://127.0.0.1:%d/bad-udp", entryWSPort)

	var dialCalls atomic.Int32
	targetMgr := NewWSSYamuxManager(Config{
		DialTarget: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalls.Add(1)
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
		},
	})
	defer func() { _ = targetMgr.Close() }()

	for _, badTarget := range []string{"10.0.0.5:51820", "192.168.1.10:443", "localhost:443", "[::1]:443"} {
		err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:         "tun-bad-udp",
				Role:       "client",
				Transport:  "wss_yamux",
				Endpoint:   endpoint,
				TargetAddr: badTarget,
				Secret:     "sec",
				Protocols:  []string{"udp"},
			},
		})
		if err == nil {
			t.Fatalf("expected UDP tunnel Reconcile to reject non-loopback TargetAddr %q", badTarget)
		}
	}
	if dialCalls.Load() != 0 {
		t.Fatalf("expected zero DialTarget calls, got %d", dialCalls.Load())
	}
}

type noDelaySpyConn struct {
	net.Conn
	calls *atomic.Int32
}

func (c *noDelaySpyConn) SetNoDelay(noDelay bool) error {
	if noDelay {
		c.calls.Add(1)
	}
	if tc, ok := c.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return tc.SetNoDelay(noDelay)
	}
	return nil
}

func (c *noDelaySpyConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

type noDelaySpyListener struct {
	net.Listener
	calls *atomic.Int32
}

func (l *noDelaySpyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &noDelaySpyConn{Conn: c, calls: l.calls}, nil
}

func TestWSSYamux_HighBDPTuningAndLargeStreamTransfer(t *testing.T) {
	// 1. Verify BDP tuning constants & configs.
	yCfg := newYamuxConfig()
	if yCfg.MaxStreamWindowSize != 8<<20 {
		t.Fatalf("expected yamux MaxStreamWindowSize == %d (8 MiB), got %d", 8<<20, yCfg.MaxStreamWindowSize)
	}
	if err := yamux.VerifyConfig(yCfg); err != nil {
		t.Fatalf("yamux.VerifyConfig: %v", err)
	}
	if udpSessionSendQueue != 1024 {
		t.Fatalf("expected udpSessionSendQueue == 1024, got %d", udpSessionSendQueue)
	}
	if tunnelCopyBufferSize != 128<<10 {
		t.Fatalf("expected tunnelCopyBufferSize == %d, got %d", 128<<10, tunnelCopyBufferSize)
	}
	bufPtr := tunnelCopyBufPool.Get().(*[]byte)
	if len(*bufPtr) != tunnelCopyBufferSize {
		t.Fatalf("expected pooled copy buffer len == %d, got %d", tunnelCopyBufferSize, len(*bufPtr))
	}
	tunnelCopyBufPool.Put(bufPtr)

	upgrader := newServerWSUpgrader()
	if upgrader.ReadBufferSize != 128<<10 || upgrader.WriteBufferSize != 128<<10 || upgrader.WriteBufferPool != wsWriteBufferPool {
		t.Fatalf("unexpected server WS upgrader config: read=%d write=%d pool=%v",
			upgrader.ReadBufferSize, upgrader.WriteBufferSize, upgrader.WriteBufferPool)
	}

	defaultMgr := NewWSSYamuxManager(Config{})
	dDefault := defaultMgr.clientDialer(&managedTunnel{endpoint: parsedEndpoint{scheme: "wss", host: "127.0.0.1"}})
	if dDefault.ReadBufferSize != 128<<10 || dDefault.WriteBufferSize != 128<<10 || dDefault.WriteBufferPool != wsWriteBufferPool {
		t.Fatalf("unexpected clientDialer defaults: read=%d write=%d pool=%v",
			dDefault.ReadBufferSize, dDefault.WriteBufferSize, dDefault.WriteBufferPool)
	}
	customMgr := NewWSSYamuxManager(Config{
		Dialer: &websocket.Dialer{
			ReadBufferSize:  256 << 10,
			WriteBufferSize: 256 << 10,
		},
	})
	dCustom := customMgr.clientDialer(&managedTunnel{endpoint: parsedEndpoint{scheme: "wss", host: "127.0.0.1"}})
	if dCustom.ReadBufferSize != 256<<10 || dCustom.WriteBufferSize != 256<<10 {
		t.Fatalf("expected custom larger dialer buffers preserved, got read=%d write=%d",
			dCustom.ReadBufferSize, dCustom.WriteBufferSize)
	}

	smallPool := &sync.Pool{}
	smallDialerMgr := NewWSSYamuxManager(Config{
		Dialer: &websocket.Dialer{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			WriteBufferPool: smallPool,
		},
	})
	dSmall := smallDialerMgr.clientDialer(&managedTunnel{endpoint: parsedEndpoint{scheme: "wss", host: "127.0.0.1"}})
	if dSmall.ReadBufferSize != tunnelWSBufferSize || dSmall.WriteBufferSize != tunnelWSBufferSize {
		t.Fatalf("expected small dialer buffers raised to %d, got read=%d write=%d",
			tunnelWSBufferSize, dSmall.ReadBufferSize, dSmall.WriteBufferSize)
	}
	if dSmall.WriteBufferPool != wsWriteBufferPool {
		t.Fatalf("expected small WriteBufferPool replaced with wsWriteBufferPool when WriteBufferSize raised, got %p want %p",
			dSmall.WriteBufferPool, wsWriteBufferPool)
	}

	exactCustomPool := &sync.Pool{}
	exactCustomMgr := NewWSSYamuxManager(Config{
		Dialer: &websocket.Dialer{
			ReadBufferSize:  tunnelWSBufferSize,
			WriteBufferSize: tunnelWSBufferSize,
			WriteBufferPool: exactCustomPool,
		},
	})
	dExact := exactCustomMgr.clientDialer(&managedTunnel{endpoint: parsedEndpoint{scheme: "wss", host: "127.0.0.1"}})
	if dExact.WriteBufferPool != exactCustomPool {
		t.Fatalf("expected custom WriteBufferPool preserved when WriteBufferSize == %d", tunnelWSBufferSize)
	}

	largeCustomPool := &sync.Pool{}
	largeCustomMgr := NewWSSYamuxManager(Config{
		Dialer: &websocket.Dialer{
			ReadBufferSize:  256 << 10,
			WriteBufferSize: 256 << 10,
			WriteBufferPool: largeCustomPool,
		},
	})
	dLarge := largeCustomMgr.clientDialer(&managedTunnel{endpoint: parsedEndpoint{scheme: "wss", host: "127.0.0.1"}})
	if dLarge.WriteBufferSize != 256<<10 || dLarge.WriteBufferPool != largeCustomPool {
		t.Fatalf("expected custom >128KiB WriteBufferSize and WriteBufferPool preserved, got size=%d pool=%p",
			dLarge.WriteBufferSize, dLarge.WriteBufferPool)
	}

	// Verify setTCPNoDelay safely ignores nil and typed-nil net.Conn values.
	setTCPNoDelay(nil)
	setTCPNoDelay((*net.TCPConn)(nil))
	setTCPNoDelay(&unwrapTypedNilConn{})

	// 2. End-to-end 10 MiB (> 8 MiB yamux window) stream transfer with SHA-256 & TCP_NODELAY verification.
	echoAddr, _ := startTCPEchoServer(t)
	entryWSPort := freeLoopbackPort(t)
	entryLocalPort := freeLoopbackPort(t)
	endpoint := fmt.Sprintf("wss://127.0.0.1:%d/tunnel/bdp-large", entryWSPort)
	const secret = "bdp-large-stream-secret"

	var entryNoDelayCalls atomic.Int32
	var targetNoDelayCalls atomic.Int32

	entryMgr := NewWSSYamuxManager(Config{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 250 * time.Millisecond,
		ListenTCP: func(ctx context.Context, network, addr string) (net.Listener, error) {
			ln, err := (&net.ListenConfig{}).Listen(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if addr == fmt.Sprintf("127.0.0.1:%d", entryLocalPort) {
				return &noDelaySpyListener{Listener: ln, calls: &entryNoDelayCalls}, nil
			}
			return ln, nil
		},
	})
	defer func() { _ = entryMgr.Close() }()

	targetMgr := NewWSSYamuxManager(Config{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 250 * time.Millisecond,
		DialTarget: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &noDelaySpyConn{Conn: c, calls: &targetNoDelayCalls}, nil
		},
	})
	defer func() { _ = targetMgr.Close() }()

	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:        "tun-bdp",
			Role:      "server",
			Transport: "wss_yamux",
			Endpoint:  endpoint,
			LocalPort: entryLocalPort,
			Secret:    secret,
		},
	}); err != nil {
		t.Fatalf("entry Reconcile: %v", err)
	}

	if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:         "tun-bdp",
			Role:       "client",
			Transport:  "wss_yamux",
			Endpoint:   endpoint,
			TargetAddr: echoAddr,
			Secret:     secret,
		},
	}); err != nil {
		t.Fatalf("target Reconcile: %v", err)
	}

	waitTunnelCond(t, 5*time.Second, func() bool {
		tTel := targetMgr.Telemetry()
		eTel := entryMgr.Telemetry()
		return len(tTel) == 1 && tTel[0].Status == "connected" &&
			len(eTel) == 1 && eTel[0].Status == "connected"
	}, "bdp tunnel connected")

	const payloadSize = 10 << 20 // 10 MiB (> 8 MiB stream window)
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte(i*31 + i>>8)
	}
	wantSum := sha256.Sum256(payload)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", entryLocalPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial entry local port: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	writeErrCh := make(chan error, 1)
	go func() {
		if _, wErr := io.Copy(conn, bytes.NewReader(payload)); wErr != nil {
			writeErrCh <- wErr
			return
		}
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			writeErrCh <- tcpConn.CloseWrite()
			return
		}
		writeErrCh <- nil
	}()

	hasher := sha256.New()
	nRead, readErr := io.Copy(hasher, conn)
	if readErr != nil {
		t.Fatalf("read echoed large stream: %v", readErr)
	}
	if wErr := <-writeErrCh; wErr != nil {
		t.Fatalf("write large stream: %v", wErr)
	}
	if nRead != payloadSize {
		t.Fatalf("large stream byte count mismatch: got %d, want %d", nRead, payloadSize)
	}
	var gotSum [32]byte
	copy(gotSum[:], hasher.Sum(nil))
	if gotSum != wantSum {
		t.Fatalf("large stream SHA-256 mismatch: got %x, want %x", gotSum, wantSum)
	}
	if entryNoDelayCalls.Load() < 1 {
		t.Fatalf("expected setTCPNoDelay called on accepted Entry local conn, got %d", entryNoDelayCalls.Load())
	}
	if targetNoDelayCalls.Load() < 1 {
		t.Fatalf("expected setTCPNoDelay called on dialed Target conn, got %d", targetNoDelayCalls.Load())
	}
}

type unwrapTypedNilConn struct {
	net.Conn
}

func (c *unwrapTypedNilConn) Unwrap() net.Conn {
	return (*net.TCPConn)(nil)
}

type writerToReaderFromSpyConn struct {
	sendReader      *bytes.Reader
	recvMu          sync.Mutex
	recvBuf         bytes.Buffer
	closeWriteOnce  sync.Once
	closeWriteCh    chan struct{}
	closeOnce       sync.Once
	closedCh        chan struct{}
	maxReadBufLen   atomic.Int64
	maxWriteLen     atomic.Int64
	writeToCalls    atomic.Int32
	readFromCalls   atomic.Int32
	closeWriteCalls atomic.Int32
}

func newWriterToReaderFromSpyConn(sendPayload []byte) *writerToReaderFromSpyConn {
	return &writerToReaderFromSpyConn{
		sendReader:   bytes.NewReader(sendPayload),
		closeWriteCh: make(chan struct{}),
		closedCh:     make(chan struct{}),
	}
}

func recordMaxAtomic(dst *atomic.Int64, n int64) {
	for {
		cur := dst.Load()
		if n <= cur {
			return
		}
		if dst.CompareAndSwap(cur, n) {
			return
		}
	}
}

func (c *writerToReaderFromSpyConn) Read(p []byte) (int, error) {
	recordMaxAtomic(&c.maxReadBufLen, int64(len(p)))
	n, err := c.sendReader.Read(p)
	if n > 0 || (err != nil && err != io.EOF) {
		return n, err
	}
	select {
	case <-c.closeWriteCh:
		return 0, io.EOF
	case <-c.closedCh:
		return 0, io.EOF
	}
}

func (c *writerToReaderFromSpyConn) Write(p []byte) (int, error) {
	recordMaxAtomic(&c.maxWriteLen, int64(len(p)))
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	return c.recvBuf.Write(p)
}

func (c *writerToReaderFromSpyConn) WriteTo(w io.Writer) (int64, error) {
	c.writeToCalls.Add(1)
	return io.Copy(w, struct{ io.Reader }{c})
}

func (c *writerToReaderFromSpyConn) ReadFrom(r io.Reader) (int64, error) {
	c.readFromCalls.Add(1)
	return io.Copy(struct{ io.Writer }{c}, r)
}

func (c *writerToReaderFromSpyConn) CloseWrite() error {
	c.closeWriteCalls.Add(1)
	c.closeWriteOnce.Do(func() { close(c.closeWriteCh) })
	return nil
}

func (c *writerToReaderFromSpyConn) Close() error {
	c.closeOnce.Do(func() { close(c.closedCh) })
	return nil
}

func (c *writerToReaderFromSpyConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001}
}

func (c *writerToReaderFromSpyConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10002}
}

func (c *writerToReaderFromSpyConn) SetDeadline(time.Time) error      { return nil }
func (c *writerToReaderFromSpyConn) SetReadDeadline(time.Time) error  { return nil }
func (c *writerToReaderFromSpyConn) SetWriteDeadline(time.Time) error { return nil }

func (c *writerToReaderFromSpyConn) recvBytes() []byte {
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	out := make([]byte, c.recvBuf.Len())
	copy(out, c.recvBuf.Bytes())
	return out
}

func TestRelayBidirectional_UsesPooled128KiBBufferWithoutWriterToOrReaderFrom(t *testing.T) {
	const payloadSize = 300 << 10 // > 2 * 128 KiB
	sendPayload := make([]byte, payloadSize)
	recvPayload := make([]byte, payloadSize)
	for i := 0; i < payloadSize; i++ {
		sendPayload[i] = byte(i*13 + 7)
		recvPayload[i] = byte(i*29 + 3)
	}

	spyTCP := newWriterToReaderFromSpyConn(sendPayload)
	streamSide, peerSide := net.Pipe()
	defer func() { _ = peerSide.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		relayBidirectional(ctx, spyTCP, streamSide)
	}()

	gotFromSpy := make([]byte, payloadSize)
	var readErr, writeErr error
	var peerWG sync.WaitGroup
	peerWG.Add(2)
	go func() {
		defer peerWG.Done()
		_, readErr = io.ReadFull(peerSide, gotFromSpy)
	}()
	go func() {
		defer peerWG.Done()
		_, writeErr = peerSide.Write(recvPayload)
	}()
	peerWG.Wait()
	_ = peerSide.Close()

	select {
	case <-relayDone:
	case <-ctx.Done():
		t.Fatalf("relayBidirectional timed out: %v", ctx.Err())
	}

	if readErr != nil {
		t.Fatalf("read from peerSide: %v", readErr)
	}
	if writeErr != nil {
		t.Fatalf("write to peerSide: %v", writeErr)
	}
	if !bytes.Equal(gotFromSpy, sendPayload) {
		t.Fatalf("stream <- tcpConn payload mismatch")
	}
	if !bytes.Equal(spyTCP.recvBytes(), recvPayload) {
		t.Fatalf("tcpConn <- stream payload mismatch")
	}
	if spyTCP.writeToCalls.Load() != 0 {
		t.Fatalf("expected WriteTo not to be called (bypassed io.CopyBuffer), got %d calls", spyTCP.writeToCalls.Load())
	}
	if spyTCP.readFromCalls.Load() != 0 {
		t.Fatalf("expected ReadFrom not to be called (bypassed io.CopyBuffer), got %d calls", spyTCP.readFromCalls.Load())
	}
	if spyTCP.closeWriteCalls.Load() != 1 {
		t.Fatalf("expected CloseWrite called once, got %d", spyTCP.closeWriteCalls.Load())
	}
	if spyTCP.maxReadBufLen.Load() != tunnelCopyBufferSize {
		t.Fatalf("expected Read buffer size == %d (128 KiB), got %d", tunnelCopyBufferSize, spyTCP.maxReadBufLen.Load())
	}
	if spyTCP.maxWriteLen.Load() != tunnelCopyBufferSize {
		t.Fatalf("expected Write chunk size == %d (128 KiB), got %d", tunnelCopyBufferSize, spyTCP.maxWriteLen.Load())
	}
}
