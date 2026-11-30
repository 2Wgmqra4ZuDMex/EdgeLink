package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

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
	if !errors.Is(nil, nil) {
		t.Fatal("unreachable")
	}
}
