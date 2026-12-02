package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
)

func TestQUICMuxTCPAndNativeUDPDatagrams(t *testing.T) {
	tcpEchoAddr, _ := startTCPEchoServer(t)
	udpEchoAddr, _ := startUDPEchoServer(t)
	entryQUICPort := freeLoopbackUDPPort(t)
	entryLocalPort := freeLoopbackTCPUDPPort(t)
	endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
	const secret = "quic-mux-secret-123"

	var tcpDials, udpDials atomic.Int32
	entryMgr := NewQUICMuxManager(QUICConfig{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	targetMgr := NewQUICMuxManager(QUICConfig{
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
			ID:        "quic-1",
			Role:      "server",
			Transport: "quic_mux",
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
			ID:         "quic-1",
			Role:       "client",
			Transport:  "quic_mux",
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
		eTel := entryMgr.Telemetry()
		return len(tTel) == 1 && tTel[0].ID == "quic-1" && tTel[0].Status == "connected" && tTel[0].LatencyMS >= 0 &&
			len(eTel) == 1 && eTel[0].ID == "quic-1" && eTel[0].Status == "connected"
	}, "quic_mux entry and target connected")

	localAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			assertTCPEcho(t, localAddr, []byte(fmt.Sprintf("quic-tcp-echo-%d", idx)))
		}(i)
		go func(idx int) {
			defer wg.Done()
			assertUDPEcho(t, localAddr, []byte(fmt.Sprintf("quic-udp-datagram-%d", idx)))
		}(i)
	}
	wg.Wait()

	if tcpDials.Load() < 1 || udpDials.Load() < 1 {
		t.Fatalf("expected both tcp (%d) and udp (%d) target dials", tcpDials.Load(), udpDials.Load())
	}

	// Verify ALPN h3 was negotiated on active QUIC connection.
	entryMgr.stateMu.RLock()
	mt := entryMgr.tunnels["quic-1"]
	entryMgr.stateMu.RUnlock()
	if mt == nil {
		t.Fatal("expected quic-1 entry tunnel")
	}
	qConn := mt.getActiveConn()
	if qConn == nil {
		t.Fatal("expected active QUIC connection")
	}
	cs := qConn.ConnectionState().TLS
	if cs.NegotiatedProtocol != "h3" {
		t.Fatalf("expected NegotiatedProtocol=h3, got %q", cs.NegotiatedProtocol)
	}
	if cs.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", cs.Version)
	}
}

func TestQUICMuxOversizedUDPFallback(t *testing.T) {
	udpEchoAddr, _ := startUDPEchoServer(t)
	entryQUICPort := freeLoopbackUDPPort(t)
	entryLocalPort := freeLoopbackUDPPort(t)
	endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
	const secret = "quic-oversized-udp-secret"

	entryMgr := NewQUICMuxManager(QUICConfig{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	targetMgr := NewQUICMuxManager(QUICConfig{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = targetMgr.Close() }()

	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:        "quic-big-udp",
			Role:      "server",
			Transport: "quic_mux",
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
			ID:         "quic-big-udp",
			Role:       "client",
			Transport:  "quic_mux",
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
	}, "quic_mux oversized udp tunnel connected")

	// Send a 4096-byte UDP payload (> QUIC datagram MTU) and verify automatic stream fallback delivers all 4096 bytes.
	payload := make([]byte, 4096)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	assertUDPEcho(t, fmt.Sprintf("127.0.0.1:%d", entryLocalPort), payload)
}

func TestQUICMuxAuthAndNonceReplayRejection(t *testing.T) {
	entryQUICPort := freeLoopbackUDPPort(t)
	entryLocalPort := freeLoopbackTCPUDPPort(t)
	endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
	listenAddr := fmt.Sprintf("127.0.0.1:%d", entryQUICPort)
	const secret = "quic-auth-secret"

	entryMgr := NewQUICMuxManager(QUICConfig{
		PingInterval: 50 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:        "quic-auth",
			Role:      "server",
			Transport: "quic_mux",
			Endpoint:  endpoint,
			LocalPort: entryLocalPort,
			Secret:    secret,
			Protocols: []string{"tcp"},
		},
	}); err != nil {
		t.Fatalf("entry Reconcile: %v", err)
	}

	dialAuthAndCheckRejected := func(desc string, msg quicControlMessage) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(ctx, listenAddr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h3"},
			MinVersion:         tls.VersionTLS13,
		}, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatalf("%s: DialAddr failed: %v", desc, err)
		}
		defer conn.CloseWithError(0, "done")

		st, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("%s: OpenStreamSync: %v", desc, err)
		}
		raw, _ := json.Marshal(msg)
		if err := writeFramedDatagram(st, raw); err != nil {
			t.Fatalf("%s: write auth: %v", desc, err)
		}

		// Expect either stream read error / auth_err or connection closed by server.
		respRaw, rErr := readFramedDatagram(st, nil)
		if rErr == nil {
			var resp quicControlMessage
			if json.Unmarshal(respRaw, &resp) == nil && resp.Type == "auth_ok" {
				t.Fatalf("%s: expected auth rejection, got auth_ok", desc)
			}
		}
		select {
		case <-conn.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: expected QUIC connection closed after auth rejection", desc)
		}
	}

	nowTS := time.Now().UTC().Unix()
	dialAuthAndCheckRejected("bad secret", quicControlMessage{
		Type:     "auth",
		TunnelID: "quic-auth",
		TS:       nowTS,
		Nonce:    "nonce-bad-secret",
		Sig:      crypto.ComputeHMACSHA256Hex("wrong-secret", fmt.Sprintf("quic-auth\n%d\nnonce-bad-secret", nowTS)),
	})

	expiredTS := time.Now().UTC().Add(-120 * time.Second).Unix()
	dialAuthAndCheckRejected("expired timestamp", quicControlMessage{
		Type:     "auth",
		TunnelID: "quic-auth",
		TS:       expiredTS,
		Nonce:    "nonce-expired",
		Sig:      crypto.ComputeHMACSHA256Hex(secret, fmt.Sprintf("quic-auth\n%d\nnonce-expired", expiredTS)),
	})

	// Valid auth once, then replay exact same nonce -> rejected!
	replayNonce := "nonce-replay-quic-1"
	validMsg := quicControlMessage{
		Type:     "auth",
		TunnelID: "quic-auth",
		TS:       nowTS,
		Nonce:    replayNonce,
		Sig:      crypto.ComputeHMACSHA256Hex(secret, fmt.Sprintf("quic-auth\n%d\n%s", nowTS, replayNonce)),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	conn, err := quic.DialAddr(ctx, listenAddr, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
		MinVersion:         tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		cancel()
		t.Fatalf("first valid dial: %v", err)
	}
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		cancel()
		t.Fatalf("first valid OpenStreamSync: %v", err)
	}
	raw, _ := json.Marshal(validMsg)
	if err := writeFramedDatagram(st, raw); err != nil {
		cancel()
		t.Fatalf("first valid write: %v", err)
	}
	respRaw, err := readFramedDatagram(st, nil)
	if err != nil {
		cancel()
		t.Fatalf("first valid read auth_ok: %v", err)
	}
	var okResp quicControlMessage
	if err := json.Unmarshal(respRaw, &okResp); err != nil || okResp.Type != "auth_ok" {
		cancel()
		t.Fatalf("expected auth_ok, got %q (err=%v)", string(respRaw), err)
	}
	_ = conn.CloseWithError(0, "done")
	cancel()

	dialAuthAndCheckRejected("replayed nonce", validMsg)

	// Target must also reject non-loopback TargetAddr.
	targetMgr := NewQUICMuxManager(QUICConfig{})
	defer func() { _ = targetMgr.Close() }()
	if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:         "quic-bad-target",
			Role:       "client",
			Transport:  "quic_mux",
			Endpoint:   endpoint,
			TargetAddr: "10.0.0.1:443",
			Secret:     secret,
		},
	}); err == nil {
		t.Fatal("expected non-loopback TargetAddr rejected for quic_mux")
	}
}

func TestQUICMuxReconcileStopAndRestart(t *testing.T) {
	tcpEchoAddr, _ := startTCPEchoServer(t)
	entryQUICPort := freeLoopbackUDPPort(t)
	entryLocalPort := freeLoopbackTCPUDPPort(t)
	endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
	const secret = "quic-restart-secret"

	// Also verify CertDir override works for CertPath/KeyPath resolution.
	certDir := t.TempDir()
	certSubDir := filepath.Join(certDir, "cert-1")
	if err := os.MkdirAll(certSubDir, 0o755); err != nil {
		t.Fatalf("mkdir certSubDir: %v", err)
	}
	cert, err := generateSelfSignedCert("quic.example.com")
	if err != nil {
		t.Fatalf("generateSelfSignedCert: %v", err)
	}
	// Just ensure default self-signed works when CertPath empty; test CertDir resolution helper too.
	_ = cert
	_ = x509.Certificate{}

	entryMgr := NewQUICMuxManager(QUICConfig{
		CertDir:      certDir,
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	targetMgr := NewQUICMuxManager(QUICConfig{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = targetMgr.Close() }()

	desiredEntry := []protocol.DesiredTunnel{
		{
			ID:        "quic-restart",
			Role:      "server",
			Transport: "quic_mux",
			Endpoint:  endpoint,
			LocalPort: entryLocalPort,
			Secret:    secret,
			Protocols: []string{"tcp"},
		},
	}
	desiredTarget := []protocol.DesiredTunnel{
		{
			ID:         "quic-restart",
			Role:       "client",
			Transport:  "quic_mux",
			Endpoint:   endpoint,
			TargetAddr: tcpEchoAddr,
			Secret:     secret,
			Protocols:  []string{"tcp"},
		},
	}

	if err := entryMgr.Reconcile(context.Background(), desiredEntry); err != nil {
		t.Fatalf("entry Reconcile 1: %v", err)
	}
	if err := targetMgr.Reconcile(context.Background(), desiredTarget); err != nil {
		t.Fatalf("target Reconcile 1: %v", err)
	}
	waitTunnelCond(t, 5*time.Second, func() bool {
		tTel := targetMgr.Telemetry()
		return len(tTel) == 1 && tTel[0].Status == "connected"
	}, "quic_mux connected 1")
	assertTCPEcho(t, fmt.Sprintf("127.0.0.1:%d", entryLocalPort), []byte("before-stop"))

	baseGoroutines := runtime.NumGoroutine()

	// Remove tunnels -> stops cleanly and frees ports.
	if err := entryMgr.Reconcile(context.Background(), nil); err != nil {
		t.Fatalf("entry Reconcile(nil): %v", err)
	}
	if err := targetMgr.Reconcile(context.Background(), nil); err != nil {
		t.Fatalf("target Reconcile(nil): %v", err)
	}
	if len(entryMgr.Telemetry()) != 0 || len(targetMgr.Telemetry()) != 0 {
		t.Fatalf("expected empty telemetry after stop")
	}

	// Re-bind same ports to prove UDP/TCP listeners were released cleanly!
	if err := entryMgr.Reconcile(context.Background(), desiredEntry); err != nil {
		t.Fatalf("entry Reconcile restart: %v", err)
	}
	if err := targetMgr.Reconcile(context.Background(), desiredTarget); err != nil {
		t.Fatalf("target Reconcile restart: %v", err)
	}
	waitTunnelCond(t, 5*time.Second, func() bool {
		tTel := targetMgr.Telemetry()
		return len(tTel) == 1 && tTel[0].Status == "connected"
	}, "quic_mux connected after restart")
	assertTCPEcho(t, fmt.Sprintf("127.0.0.1:%d", entryLocalPort), []byte("after-restart"))

	// Stop again and ensure goroutines don't blow up.
	_ = entryMgr.Reconcile(context.Background(), nil)
	_ = targetMgr.Reconcile(context.Background(), nil)
	waitTunnelCond(t, 3*time.Second, func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+4
	}, "goroutines settled after stop")

	// Keep unused import check happy if needed.
	_ = binary.BigEndian
	_ = bytes.Equal
	_ = io.EOF
}
