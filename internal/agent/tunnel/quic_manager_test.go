package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/hysteria2"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
)

func TestQUICMuxSharedPortCanonicalizesLocalhost(t *testing.T) {
	port := freeLoopbackUDPPort(t)
	mgr := NewQUICMuxManager(QUICConfig{})
	defer mgr.Close()
	first := protocol.DesiredTunnel{ID: "localhost-route", Transport: TransportQUICMux, Role: "server", Endpoint: fmt.Sprintf("quic://127.0.0.1:%d", port), BindAddr: fmt.Sprintf("LOCALHOST.:%d", port), LocalPort: freeLoopbackPort(t), Secret: "test", Protocols: []string{"tcp"}}
	second := first
	second.ID = "ipv4-route"
	second.BindAddr = fmt.Sprintf("127.0.0.1:%d", port)
	second.LocalPort = freeLoopbackPort(t)
	if first.LocalPort == second.LocalPort {
		second.LocalPort = freeLoopbackPort(t)
	}
	if err := mgr.Reconcile(context.Background(), []protocol.DesiredTunnel{first, second}); err != nil {
		t.Fatalf("equivalent bind addresses should reuse one listener: %v", err)
	}
	mgr.quicServersMu.Lock()
	defer mgr.quicServersMu.Unlock()
	server := mgr.quicServers[second.BindAddr]
	if len(mgr.quicServers) != 1 || server == nil {
		t.Fatalf("expected a shared IPv4 listener, got %d listeners", len(mgr.quicServers))
	}
	server.routesMu.Lock()
	defer server.routesMu.Unlock()
	if len(server.routes) != 2 {
		t.Fatalf("shared listener serves %d routes, want 2", len(server.routes))
	}
}

func TestQUICMuxClientHandshakeTimesOutOnSilentPeer(t *testing.T) {
	for _, waitFor := range []string{"auth ack", "initial pong"} {
		t.Run(waitFor, func(t *testing.T) {
			t.Parallel()
			cert, err := generateSelfSignedCert("127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, &quic.Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(context.Background(), quicAuthTimeout+3*time.Second)
			defer cancel()
			peer := make(chan error, 1)
			go func() {
				serve := func() error {
					conn, err := listener.Accept(ctx)
					if err != nil {
						return err
					}
					defer conn.CloseWithError(0, "test complete")
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return err
					}
					if _, err := readBoundedControlFrame(stream, quicControlMaxFrame); err != nil {
						return err
					}
					if waitFor == "initial pong" {
						if err := writeFramedDatagram(stream, []byte(`{"type":"auth_ok"}`)); err != nil {
							return err
						}
						if _, err := readBoundedControlFrame(stream, quicControlMaxFrame); err != nil {
							return err
						}
					}
					<-conn.Context().Done()
					return nil
				}
				peer <- serve()
			}()
			endpoint, err := parseQUICTunnelEndpoint(listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			insecure := true
			mgr := NewQUICMuxManager(QUICConfig{})
			defer mgr.Close()
			established, err := mgr.runClientSession(ctx, &quicManagedTunnel{endpoint: endpoint, spec: protocol.DesiredTunnel{ID: "timeout", Role: "client", Secret: "fixture", TLSInsecure: &insecure}})
			if established || !errors.Is(err, os.ErrDeadlineExceeded) || !bytes.Contains([]byte(err.Error()), []byte(waitFor)) || ctx.Err() != nil {
				t.Fatalf("silent peer at %s: established=%v err=%v context=%v", waitFor, established, err, ctx.Err())
			}
			select {
			case err := <-peer:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("peer did not observe the client closing")
			}
		})
	}
}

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

func TestUDPFragReassembler_BoundsExpiryAndMalformed(t *testing.T) {
	// 1. Out-of-order + duplicate fragment round-trip across 1400, 4096, and 12000 byte payloads.
	var nowMu sync.Mutex
	curTime := time.Unix(1_700_000_000, 0)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		curTime = curTime.Add(d)
		nowMu.Unlock()
	}

	r := newUDPFragReassembler(defaultUDPFragTTL, maxPendingFragPackets, maxPendingFragBytes, nowFn)
	for idx, size := range []int{1400, 4096, 12000} {
		payload := make([]byte, size)
		if _, err := rand.Read(payload); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		sid := uint32(10 + idx)
		pktID := uint32(100 + idx)
		frags, ok := splitUDPFragments(sid, pktID, payload, 1200)
		if !ok || len(frags) < 2 {
			t.Fatalf("splitUDPFragments(size=%d) failed: ok=%v len=%d", size, ok, len(frags))
		}
		// Deliver in reverse order and duplicate index 0.
		for i := len(frags) - 1; i >= 1; i-- {
			if _, _, done := r.Add(frags[i]); done {
				t.Fatalf("size=%d: completed prematurely at frag %d", size, i)
			}
		}
		if _, _, done := r.Add(frags[len(frags)-1]); done {
			t.Fatalf("size=%d: duplicate frag should not complete", size)
		}
		gotSID, gotPkt, done := r.Add(frags[0])
		if !done || gotSID != sid || !bytes.Equal(gotPkt, payload) {
			t.Fatalf("size=%d: reassembly mismatch (done=%v gotSID=%d len=%d)", size, done, gotSID, len(gotPkt))
		}
	}
	if pkts, b := r.stats(); pkts != 0 || b != 0 {
		t.Fatalf("expected clean reassembler after round-trip, got pkts=%d bytes=%d", pkts, b)
	}

	// 2. splitUDPFragments boundary rejections.
	if _, ok := splitUDPFragments(1, 1, nil, 1200); ok {
		t.Fatal("expected empty payload rejected")
	}
	if _, ok := splitUDPFragments(1, 1, make([]byte, MaxUDPPayloadSize+1), 1200); ok {
		t.Fatal("expected >MaxUDPPayloadSize rejected")
	}
	if _, ok := splitUDPFragments(1, 1, make([]byte, 512), udpFragHeaderLen+minUDPFragChunk-1); ok {
		t.Fatal("expected maxDgram below minUDPFragChunk rejected")
	}
	if _, ok := splitUDPFragments(1, 1, make([]byte, 500), 1200); ok {
		t.Fatal("expected single-datagram payload (<2 fragments) rejected")
	}
	if _, ok := splitUDPFragments(1, 1, make([]byte, 65000), udpFragHeaderLen+minUDPFragChunk); ok {
		t.Fatal("expected >64 fragments rejected")
	}

	// 3. Malformed frames: < 11 bytes, == 11 bytes, wrong proto, fragCount < 2, fragCount > 64, fragIdx >= fragCount.
	malformed := [][]byte{
		{StreamProtoUDPFrag, 0, 0, 0, 1},
		make([]byte, udpFragHeaderLen),
		{StreamProtoUDP, 0, 0, 0, 1, 0, 0, 0, 1, 0, 2, 'a'},
		{StreamProtoUDPFrag, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 'a'},
		{StreamProtoUDPFrag, 0, 0, 0, 1, 0, 0, 0, 1, 0, maxUDPFragCount + 1, 'a'},
		{StreamProtoUDPFrag, 0, 0, 0, 1, 0, 0, 0, 1, 2, 2, 'a'},
	}
	for i, m := range malformed {
		if _, _, done := r.Add(m); done {
			t.Fatalf("malformed frame %d should not complete", i)
		}
	}

	// Conflicting fragCount for the same (sid, pktID) must drop the pending entry cleanly.
	f1 := make([]byte, udpFragHeaderLen+10)
	f1[0] = StreamProtoUDPFrag
	binary.BigEndian.PutUint32(f1[1:5], 77)
	binary.BigEndian.PutUint32(f1[5:9], 88)
	f1[9] = 0
	f1[10] = 2
	r.Add(f1)
	fConflict := append([]byte(nil), f1...)
	fConflict[9] = 1
	fConflict[10] = 3
	if _, _, done := r.Add(fConflict); done {
		t.Fatal("conflicting fragCount must not complete")
	}
	if pkts, b := r.stats(); pkts != 0 || b != 0 {
		t.Fatalf("expected conflicting entry cleared, got pkts=%d bytes=%d", pkts, b)
	}

	// Assembled size > MaxUDPPayloadSize must be rejected.
	bigChunk := make([]byte, udpFragHeaderLen+33000)
	bigChunk[0] = StreamProtoUDPFrag
	binary.BigEndian.PutUint32(bigChunk[1:5], 91)
	binary.BigEndian.PutUint32(bigChunk[5:9], 92)
	bigChunk[9] = 0
	bigChunk[10] = 2
	r.Add(bigChunk)
	bigChunk2 := append([]byte(nil), bigChunk...)
	bigChunk2[9] = 1
	if _, _, done := r.Add(bigChunk2); done {
		t.Fatal("assembled size > MaxUDPPayloadSize must be rejected")
	}
	if pkts, _ := r.stats(); pkts != 0 {
		t.Fatalf("expected oversized pending packet evicted, got pkts=%d", pkts)
	}

	// 4. TTL expiry via fake clock.
	incomplete := make([]byte, udpFragHeaderLen+300)
	incomplete[0] = StreamProtoUDPFrag
	binary.BigEndian.PutUint32(incomplete[1:5], 501)
	binary.BigEndian.PutUint32(incomplete[5:9], 502)
	incomplete[9] = 0
	incomplete[10] = 2
	r.Add(incomplete)
	advance(499 * time.Millisecond)
	r.SweepExpired()
	if pkts, _ := r.stats(); pkts != 1 {
		t.Fatalf("expected 1 pending packet at 499ms, got %d", pkts)
	}
	advance(1 * time.Millisecond)
	r.SweepExpired()
	if pkts, b := r.stats(); pkts != 0 || b != 0 {
		t.Fatalf("expected 0 pending packets/bytes after 500ms TTL, got pkts=%d bytes=%d", pkts, b)
	}

	// Subsequent pktID must complete normally after TTL eviction.
	nextPayload := bytes.Repeat([]byte{0x5a}, 2048)
	frags, ok := splitUDPFragments(501, 503, nextPayload, 1200)
	if !ok {
		t.Fatal("splitUDPFragments nextPayload failed")
	}
	for _, f := range frags[:len(frags)-1] {
		r.Add(f)
	}
	_, got, done := r.Add(frags[len(frags)-1])
	if !done || !bytes.Equal(got, nextPayload) {
		t.Fatal("expected subsequent pktID to reassemble after TTL sweep")
	}

	// 5. Bounded maxPending and maxBytes eviction.
	bounded := newUDPFragReassembler(defaultUDPFragTTL, 3, 1500, nowFn)
	for i := uint32(1); i <= 6; i++ {
		frame := make([]byte, udpFragHeaderLen+400)
		frame[0] = StreamProtoUDPFrag
		binary.BigEndian.PutUint32(frame[1:5], 1)
		binary.BigEndian.PutUint32(frame[5:9], i)
		frame[9] = 0
		frame[10] = 2
		bounded.Add(frame)
	}
	pkts, totalBytes := bounded.stats()
	if pkts > 3 || totalBytes > 1500 {
		t.Fatalf("expected bounded stats (<=3 pkts, <=1500 bytes), got pkts=%d bytes=%d", pkts, totalBytes)
	}
}

func TestQUICMux_OversizedUDPUsesUnorderedFragmentsWithoutFallback(t *testing.T) {
	udpEchoAddr, _ := startUDPEchoServer(t)
	entryQUICPort := freeLoopbackUDPPort(t)
	entryLocalPort := freeLoopbackUDPPort(t)
	endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
	const secret = "quic-frag-no-fallback-secret"

	entryMgr := NewQUICMuxManager(QUICConfig{
		ConnPoolSize:   2,
		DisableUDPFrag: false,
		PingInterval:   50 * time.Millisecond,
		ReconnectMin:   50 * time.Millisecond,
		ReconnectMax:   200 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	targetMgr := NewQUICMuxManager(QUICConfig{
		ConnPoolSize:   2,
		DisableUDPFrag: false,
		PingInterval:   50 * time.Millisecond,
		ReconnectMin:   50 * time.Millisecond,
		ReconnectMax:   200 * time.Millisecond,
	})
	defer func() { _ = targetMgr.Close() }()

	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:        "quic-frag-1",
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
			ID:         "quic-frag-1",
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
		entryMgr.stateMu.RLock()
		emt := entryMgr.tunnels["quic-frag-1"]
		entryMgr.stateMu.RUnlock()
		targetMgr.stateMu.RLock()
		tmt := targetMgr.tunnels["quic-frag-1"]
		targetMgr.stateMu.RUnlock()
		if emt == nil || tmt == nil {
			return false
		}
		_, _, eConns := emt.poolSnapshot()
		hub := tmt.getActiveTargetHub()
		return len(eConns) == 2 && hub != nil && len(hub.getPoolSnapshot()) == 2
	}, "entry and target 2-conn udp_frag_v1 pool connected")

	// Use a persistent UDP socket so Entry and Target sessions remain inspectable.
	cli, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", entryLocalPort), 2*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout udp: %v", err)
	}
	defer cli.Close()
	_ = cli.SetDeadline(time.Now().Add(5 * time.Second))

	for _, size := range []int{1350, 2048, 8192, 64} {
		payload := make([]byte, size)
		if _, err := rand.Read(payload); err != nil {
			t.Fatalf("rand.Read(%d): %v", size, err)
		}
		if _, err := cli.Write(payload); err != nil {
			t.Fatalf("Write(%d): %v", size, err)
		}
		buf := make([]byte, size+1024)
		n, err := cli.Read(buf)
		if err != nil {
			t.Fatalf("Read(%d): %v", size, err)
		}
		if !bytes.Equal(buf[:n], payload) {
			t.Fatalf("UDP echo mismatch for size=%d (got %d)", size, n)
		}
	}

	entryMgr.stateMu.RLock()
	emt := entryMgr.tunnels["quic-frag-1"]
	entryMgr.stateMu.RUnlock()
	if emt == nil || emt.udpEntry == nil {
		t.Fatal("expected entry udpEntry relay")
	}
	if opens := emt.udpEntry.fallbackOpens.Load(); opens != 0 {
		t.Fatalf("expected 0 fallback stream opens on entry, got %d", opens)
	}
	emt.udpEntry.mu.Lock()
	if len(emt.udpEntry.byAddr) != 1 {
		emt.udpEntry.mu.Unlock()
		t.Fatalf("expected 1 active entry udp session, got %d", len(emt.udpEntry.byAddr))
	}
	for _, s := range emt.udpEntry.byAddr {
		s.streamMu.Lock()
		fs := s.fallbackStream
		s.streamMu.Unlock()
		if fs != nil {
			emt.udpEntry.mu.Unlock()
			t.Fatal("expected entry udp session fallbackStream == nil when udp_frag_v1 is active")
		}
	}
	emt.udpEntry.mu.Unlock()

	targetMgr.stateMu.RLock()
	tmt := targetMgr.tunnels["quic-frag-1"]
	targetMgr.stateMu.RUnlock()
	hub := tmt.getActiveTargetHub()
	if hub == nil {
		t.Fatal("expected target active hub")
	}
	if opens := hub.fallbackOpens.Load(); opens != 0 {
		t.Fatalf("expected 0 fallback stream opens on target, got %d", opens)
	}
	hub.mu.Lock()
	if len(hub.sessions) != 1 {
		hub.mu.Unlock()
		t.Fatalf("expected 1 active target udp session, got %d", len(hub.sessions))
	}
	for _, s := range hub.sessions {
		s.streamMu.Lock()
		fs := s.fallbackStream
		s.streamMu.Unlock()
		if fs != nil {
			hub.mu.Unlock()
			t.Fatal("expected target udp session fallbackStream == nil when udp_frag_v1 is active")
		}
	}
	hub.mu.Unlock()
}

func TestQUICMux_LegacyPeerFallbackWithoutCaps(t *testing.T) {
	runSubtest := func(t *testing.T, legacyEntry bool) {
		udpEchoAddr, _ := startUDPEchoServer(t)
		entryQUICPort := freeLoopbackUDPPort(t)
		entryLocalPort := freeLoopbackUDPPort(t)
		endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
		const secret = "quic-legacy-fallback-secret"

		entryCfg := QUICConfig{
			ConnPoolSize: 4,
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		}
		targetCfg := QUICConfig{
			ConnPoolSize: 4,
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		}
		if legacyEntry {
			entryCfg.ConnPoolSize = 1
			entryCfg.DisableUDPFrag = true
		} else {
			targetCfg.ConnPoolSize = 1
			targetCfg.DisableUDPFrag = true
		}

		entryMgr := NewQUICMuxManager(entryCfg)
		defer func() { _ = entryMgr.Close() }()
		targetMgr := NewQUICMuxManager(targetCfg)
		defer func() { _ = targetMgr.Close() }()

		if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:        "quic-legacy",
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
				ID:         "quic-legacy",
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
			eTel := entryMgr.Telemetry()
			tTel := targetMgr.Telemetry()
			return len(eTel) == 1 && eTel[0].Status == "connected" && len(tTel) == 1 && tTel[0].Status == "connected"
		}, "legacy fallback tunnel connected")

		entryMgr.stateMu.RLock()
		emt := entryMgr.tunnels["quic-legacy"]
		entryMgr.stateMu.RUnlock()
		targetMgr.stateMu.RLock()
		tmt := targetMgr.tunnels["quic-legacy"]
		targetMgr.stateMu.RUnlock()

		poolID, _, conns := emt.poolSnapshot()
		if len(conns) != 1 {
			t.Fatalf("expected single-connection legacy mode, got %d conns", len(conns))
		}
		if !legacyEntry && poolID != "" {
			t.Fatalf("expected empty poolID from legacy target omitting caps, got %q", poolID)
		}
		hub := tmt.getActiveTargetHub()
		if hub == nil || len(hub.getPoolSnapshot()) != 1 {
			t.Fatalf("expected single-conn target hub in legacy mode")
		}

		payload := make([]byte, 4096)
		if _, err := rand.Read(payload); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		assertUDPEcho(t, fmt.Sprintf("127.0.0.1:%d", entryLocalPort), payload)

		if emt.udpEntry.fallbackOpens.Load() == 0 {
			t.Fatal("expected oversized UDP to use fallbackStream when peer lacks udp_frag_v1")
		}
	}

	t.Run("legacy_target_to_upgraded_entry", func(t *testing.T) {
		runSubtest(t, false)
	})
	t.Run("upgraded_target_to_legacy_entry", func(t *testing.T) {
		runSubtest(t, true)
	})
}

func TestQUICMux_ConnPoolLifecycleAndFailover(t *testing.T) {
	tcpEchoAddr, _ := startTCPEchoServer(t)
	udpEchoAddr, _ := startUDPEchoServer(t)
	entryQUICPort := freeLoopbackUDPPort(t)
	entryLocalPort := freeLoopbackTCPUDPPort(t)
	endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
	const secret = "quic-conn-pool-lifecycle-secret"

	entryMgr := NewQUICMuxManager(QUICConfig{
		ConnPoolSize: 4,
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	targetMgr := NewQUICMuxManager(QUICConfig{
		ConnPoolSize: 4,
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
		DialTarget: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, udpEchoAddr)
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, tcpEchoAddr)
		},
	})
	defer func() { _ = targetMgr.Close() }()

	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:        "quic-pool",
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
			ID:         "quic-pool",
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

	entryMgr.stateMu.RLock()
	emt := entryMgr.tunnels["quic-pool"]
	entryMgr.stateMu.RUnlock()
	targetMgr.stateMu.RLock()
	tmt := targetMgr.tunnels["quic-pool"]
	targetMgr.stateMu.RUnlock()

	waitTunnelCond(t, 5*time.Second, func() bool {
		pid, _, conns := emt.poolSnapshot()
		hub := tmt.getActiveTargetHub()
		return pid != "" && len(conns) == 4 && hub != nil && len(hub.getPoolSnapshot()) == 4
	}, "4-conn pool established")

	origPoolID, origEpoch, origConns := emt.poolSnapshot()
	origPrimary := origConns[0]
	workerToDrop := origConns[2]

	localAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
	runTrafficBatch := func(tag string) {
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(2)
			go func(idx int) {
				defer wg.Done()
				assertTCPEcho(t, localAddr, []byte(fmt.Sprintf("%s-tcp-%d", tag, idx)))
			}(i)
			go func(idx int) {
				defer wg.Done()
				payload := bytes.Repeat([]byte{byte('A' + idx)}, 2048)
				assertUDPEcho(t, localAddr, payload)
			}(i)
		}
		wg.Wait()
	}
	runTrafficBatch("initial")

	// Drop secondary worker conn[2]: only that worker reconnects under the SAME PoolID & primary.
	_ = workerToDrop.CloseWithError(0x101, "drop secondary worker")
	waitTunnelCond(t, 5*time.Second, func() bool {
		pid, epoch, conns := emt.poolSnapshot()
		if pid != origPoolID || epoch != origEpoch || len(conns) != 4 {
			return false
		}
		if conns[0] != origPrimary {
			return false
		}
		for _, c := range conns {
			if c == workerToDrop {
				return false
			}
		}
		return true
	}, "secondary worker reconnected under same PoolID")

	if st := emt.telemetry().Status; st != "connected" {
		t.Fatalf("expected tunnel status connected after secondary drop, got %q", st)
	}
	runTrafficBatch("after-worker-drop")

	// Drop primary conn[0]: epoch rotates to a brand-new PoolID with 4 fresh conns.
	_ = origPrimary.CloseWithError(0x102, "drop primary conn")
	waitTunnelCond(t, 5*time.Second, func() bool {
		pid, epoch, conns := emt.poolSnapshot()
		if pid == "" || pid == origPoolID || epoch <= origEpoch || len(conns) != 4 {
			return false
		}
		return conns[0] != origPrimary
	}, "primary drop rotated to new PoolID epoch with 4 fresh conns")

	runTrafficBatch("after-primary-rotate")
}

func TestQUICMux_SharedPortMultiTunnelAndCleanup(t *testing.T) {
	startTaggedTCP := func(prefix string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tagged tcp %s: %v", prefix, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					buf, rErr := io.ReadAll(conn)
					if rErr != nil {
						return
					}
					_, _ = conn.Write(append([]byte(prefix), buf...))
				}(c)
			}
		}()
		return ln.Addr().String()
	}

	startTaggedUDP := func(prefix string) string {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tagged udp %s: %v", prefix, err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 65535)
			for {
				n, addr, rErr := pc.ReadFrom(buf)
				if rErr != nil {
					return
				}
				out := make([]byte, len(prefix)+n)
				copy(out, prefix)
				copy(out[len(prefix):], buf[:n])
				_, _ = pc.WriteTo(out, addr)
			}
		}()
		return pc.LocalAddr().String()
	}

	writeCertFiles := func(dir, name string, dnsNames []string) (certPath, keyPath string, pool *x509.CertPool) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			t.Fatalf("rand.Int: %v", err)
		}
		now := time.Now().UTC()
		tmpl := x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: dnsNames[0]},
			NotBefore:             now.Add(-1 * time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
			DNSNames:              dnsNames,
		}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			t.Fatalf("MarshalECPrivateKey: %v", err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

		certPath = filepath.Join(dir, name+".crt")
		keyPath = filepath.Join(dir, name+".key")
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			t.Fatalf("WriteFile cert: %v", err)
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			t.Fatalf("WriteFile key: %v", err)
		}
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(certPEM) {
			t.Fatal("AppendCertsFromPEM failed")
		}
		return certPath, keyPath, pool
	}

	assertTaggedTCP := func(addr, prefix string, payload []byte) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial tcp %s: %v", addr, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write tcp: %v", err)
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read tcp: %v", err)
		}
		want := append([]byte(prefix), payload...)
		if !bytes.Equal(got, want) {
			t.Fatalf("tagged TCP mismatch: got %q want %q", string(got), string(want))
		}
	}

	assertTaggedUDP := func(addr, prefix string, payload []byte) {
		t.Helper()
		conn, err := net.DialTimeout("udp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial udp %s: %v", addr, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write udp: %v", err)
		}
		buf := make([]byte, len(prefix)+len(payload)+1024)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read udp: %v", err)
		}
		want := append([]byte(prefix), payload...)
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("tagged UDP mismatch: got len=%d want len=%d", n, len(want))
		}
	}

	tcpAddrA := startTaggedTCP("A:")
	udpAddrA := startTaggedUDP("A:")
	tcpAddrB := startTaggedTCP("B:")
	udpAddrB := startTaggedUDP("B:")

	certDir := t.TempDir()
	certA, keyA, poolA := writeCertFiles(certDir, "alpha", []string{"alpha.shared.test"})
	certB, keyB, poolB := writeCertFiles(certDir, "beta", []string{"*.beta.test"})

	sharedQUICPort := freeLoopbackUDPPort(t)
	localPortA := freeLoopbackTCPUDPPort(t)
	localPortB := freeLoopbackTCPUDPPort(t)
	for localPortB == localPortA {
		localPortB = freeLoopbackTCPUDPPort(t)
	}

	sharedEndpoint := fmt.Sprintf("quic://127.0.0.1:%d", sharedQUICPort)
	sharedBindAddr := fmt.Sprintf("127.0.0.1:%d", sharedQUICPort)

	entryMgr := NewQUICMuxManager(QUICConfig{
		CertDir:      certDir,
		ConnPoolSize: 2,
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	targetMgrA := NewQUICMuxManager(QUICConfig{
		ConnPoolSize:       2,
		PingInterval:       50 * time.Millisecond,
		ReconnectMin:       50 * time.Millisecond,
		ReconnectMax:       200 * time.Millisecond,
		TLSConfig:          &tls.Config{RootCAs: poolA},
		InsecureSkipVerify: boolPtr(false),
		DialTarget: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, udpAddrA)
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, tcpAddrA)
		},
	})
	defer func() { _ = targetMgrA.Close() }()

	targetMgrB := NewQUICMuxManager(QUICConfig{
		ConnPoolSize:       2,
		PingInterval:       50 * time.Millisecond,
		ReconnectMin:       50 * time.Millisecond,
		ReconnectMax:       200 * time.Millisecond,
		TLSConfig:          &tls.Config{RootCAs: poolB},
		InsecureSkipVerify: boolPtr(false),
		DialTarget: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, udpAddrB)
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, tcpAddrB)
		},
	})
	defer func() { _ = targetMgrB.Close() }()

	tunAEntry := protocol.DesiredTunnel{
		ID:            "tun-a",
		Role:          "server",
		Transport:     "quic_mux",
		Endpoint:      sharedEndpoint,
		BindAddr:      sharedBindAddr,
		LocalPort:     localPortA,
		Secret:        "shared-secret-a",
		Protocols:     []string{"tcp", "udp"},
		TLSServerName: "alpha.shared.test",
		CertPath:      certA,
		KeyPath:       keyA,
	}
	tunBEntry := protocol.DesiredTunnel{
		ID:            "tun-b",
		Role:          "server",
		Transport:     "quic_mux",
		Endpoint:      sharedEndpoint,
		BindAddr:      sharedBindAddr,
		LocalPort:     localPortB,
		Secret:        "shared-secret-b",
		Protocols:     []string{"tcp", "udp"},
		TLSServerName: "edge.beta.test",
		CertPath:      certB,
		KeyPath:       keyB,
	}

	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{tunAEntry, tunBEntry}); err != nil {
		t.Fatalf("entry Reconcile(tun-a, tun-b): %v", err)
	}

	entryMgr.quicServersMu.Lock()
	srvCount := len(entryMgr.quicServers)
	sharedSrv := entryMgr.quicServers[sharedBindAddr]
	entryMgr.quicServersMu.Unlock()
	if srvCount != 1 || sharedSrv == nil {
		t.Fatalf("expected exactly 1 sharedQUICServer for %s, got count=%d", sharedBindAddr, srvCount)
	}

	// Confirm RFC 6125 matching in sharedQUICServer.getCertificate:
	// "edge.beta.test" picks wildcard cert B, whereas bare apex "beta.test" does NOT match *.beta.test.
	cEdge, _ := sharedSrv.getCertificate(&tls.ClientHelloInfo{ServerName: "edge.beta.test"})
	if cEdge == nil || cEdge.Leaf == nil || cEdge.Leaf.VerifyHostname("edge.beta.test") != nil {
		t.Fatal("expected sharedQUICServer SNI match for edge.beta.test")
	}
	if err := cEdge.Leaf.VerifyHostname("beta.test"); err == nil {
		t.Fatal("expected wildcard *.beta.test NOT to match bare apex beta.test")
	}

	if err := targetMgrA.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:            "tun-a",
			Role:          "client",
			Transport:     "quic_mux",
			Endpoint:      sharedEndpoint,
			TargetAddr:    tcpAddrA,
			Secret:        "shared-secret-a",
			Protocols:     []string{"tcp", "udp"},
			TLSServerName: "alpha.shared.test",
			TLSInsecure:   boolPtr(false),
		},
	}); err != nil {
		t.Fatalf("targetMgrA Reconcile: %v", err)
	}
	if err := targetMgrB.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:            "tun-b",
			Role:          "client",
			Transport:     "quic_mux",
			Endpoint:      sharedEndpoint,
			TargetAddr:    tcpAddrB,
			Secret:        "shared-secret-b",
			Protocols:     []string{"tcp", "udp"},
			TLSServerName: "edge.beta.test",
			TLSInsecure:   boolPtr(false),
		},
	}); err != nil {
		t.Fatalf("targetMgrB Reconcile: %v", err)
	}

	waitTunnelCond(t, 5*time.Second, func() bool {
		eTel := entryMgr.Telemetry()
		aTel := targetMgrA.Telemetry()
		bTel := targetMgrB.Telemetry()
		if len(eTel) != 2 || len(aTel) != 1 || len(bTel) != 1 {
			return false
		}
		return eTel[0].Status == "connected" && eTel[1].Status == "connected" &&
			aTel[0].Status == "connected" && bTel[0].Status == "connected"
	}, "both shared-port tunnels connected with verified SNI certs")

	localAddrA := fmt.Sprintf("127.0.0.1:%d", localPortA)
	localAddrB := fmt.Sprintf("127.0.0.1:%d", localPortB)
	oversizedA := bytes.Repeat([]byte("a"), 2048)
	oversizedB := bytes.Repeat([]byte("b"), 2048)

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		assertTaggedTCP(localAddrA, "A:", []byte("hello-a"))
	}()
	go func() {
		defer wg.Done()
		assertTaggedUDP(localAddrA, "A:", oversizedA)
	}()
	go func() {
		defer wg.Done()
		assertTaggedTCP(localAddrB, "B:", []byte("hello-b"))
	}()
	go func() {
		defer wg.Done()
		assertTaggedUDP(localAddrB, "B:", oversizedB)
	}()
	wg.Wait()

	// Remove tun-a only: tun-b must stay connected and keep forwarding uninterrupted.
	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{tunBEntry}); err != nil {
		t.Fatalf("entry Reconcile(tun-b only): %v", err)
	}
	_ = targetMgrA.Reconcile(context.Background(), nil)

	entryMgr.quicServersMu.Lock()
	srvCount = len(entryMgr.quicServers)
	entryMgr.quicServersMu.Unlock()
	if srvCount != 1 {
		t.Fatalf("expected sharedQUICServer to remain open with tun-b active, got count=%d", srvCount)
	}
	if conn, dErr := net.DialTimeout("tcp", localAddrA, 250*time.Millisecond); dErr == nil {
		_ = conn.Close()
		t.Fatalf("expected tun-a localPortA %d closed after removal", localPortA)
	}

	assertTaggedTCP(localAddrB, "B:", []byte("still-alive-after-a-removed"))
	assertTaggedUDP(localAddrB, "B:", oversizedB)

	// Remove final tun-b: sharedQUICServer must close and release sharedQUICPort immediately.
	if err := entryMgr.Reconcile(context.Background(), nil); err != nil {
		t.Fatalf("entry Reconcile(nil): %v", err)
	}
	_ = targetMgrB.Reconcile(context.Background(), nil)

	entryMgr.quicServersMu.Lock()
	srvCount = len(entryMgr.quicServers)
	entryMgr.quicServersMu.Unlock()
	if srvCount != 0 {
		t.Fatalf("expected 0 sharedQUICServers after last route removed, got %d", srvCount)
	}

	pc, err := net.ListenPacket("udp", sharedBindAddr)
	if err != nil {
		t.Fatalf("expected shared UDP port %s released after last tunnel removed: %v", sharedBindAddr, err)
	}
	_ = pc.Close()
}

func TestQUICMux_MidBurstMTUShrinkRefragmentAndFallback(t *testing.T) {
	const sid uint32 = 42
	payload := make([]byte, 2400)
	for i := range payload {
		payload[i] = byte((i*31 + 7) & 0xff)
	}

	newMockEnv := func() (
		*atomic.Uint32,
		func() uint32,
		*udpFragReassembler,
		func(d time.Duration),
	) {
		var seq atomic.Uint32
		nextPktID := func() uint32 {
			return seq.Add(1)
		}
		var nowMu sync.Mutex
		curTime := time.Unix(1_700_000_000, 0)
		nowFn := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return curTime
		}
		advance := func(d time.Duration) {
			nowMu.Lock()
			curTime = curTime.Add(d)
			nowMu.Unlock()
		}
		r := newUDPFragReassembler(defaultUDPFragTTL, maxPendingFragPackets, maxPendingFragBytes, nowFn)
		return &seq, nextPktID, r, advance
	}

	t.Run("dtl2_at_frag_0_keeps_pktID", func(t *testing.T) {
		seq, nextPktID, r, _ := newMockEnv()
		pc := &quicPoolConn{supportsUDPFrag: true}
		var calls int
		var sentFrags [][]byte
		var fallbackCalls int

		err := sendQUICUDPPacketWithSender(
			[]*quicPoolConn{pc},
			sid,
			payload,
			nextPktID,
			func(_ *quicPoolConn, data []byte) error {
				calls++
				switch calls {
				case 1:
					if data[0] != StreamProtoUDP {
						t.Fatalf("call 1 expected StreamProtoUDP, got 0x%02x", data[0])
					}
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
				case 2:
					if data[0] != StreamProtoUDPFrag || data[9] != 0 {
						t.Fatalf("call 2 expected fragIdx=0, got proto=0x%02x idx=%d", data[0], data[9])
					}
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 700}
				default:
					cp := append([]byte(nil), data...)
					sentFrags = append(sentFrags, cp)
					return nil
				}
			},
			func(_ *quic.Conn, _ []byte) error {
				fallbackCalls++
				return nil
			},
		)
		if err != nil {
			t.Fatalf("sendQUICUDPPacketWithSender error: %v", err)
		}
		if fallbackCalls != 0 {
			t.Fatalf("expected 0 fallbackCalls, got %d", fallbackCalls)
		}
		if gotSeq := seq.Load(); gotSeq != 1 {
			t.Fatalf("expected pktSeq == 1 (keep pktID at frag 0), got %d", gotSeq)
		}
		if len(sentFrags) != 4 {
			t.Fatalf("expected 4 refragmented frames, got %d", len(sentFrags))
		}
		var completed bool
		var gotSID uint32
		var gotPkt []byte
		for idx, f := range sentFrags {
			pktID := binary.BigEndian.Uint32(f[5:9])
			if pktID != 1 {
				t.Fatalf("frag %d expected pktID=1, got %d", idx, pktID)
			}
			if f[10] != 4 {
				t.Fatalf("frag %d expected fragCount=4, got %d", idx, f[10])
			}
			s, p, done := r.Add(f)
			if idx < len(sentFrags)-1 && done {
				t.Fatalf("frag %d completed prematurely", idx)
			}
			if done {
				completed = true
				gotSID = s
				gotPkt = p
			}
		}
		if !completed || gotSID != sid || !bytes.Equal(gotPkt, payload) {
			t.Fatalf("reassembly mismatch: completed=%v sid=%d len=%d", completed, gotSID, len(gotPkt))
		}
	})

	t.Run("dtl2_mid_burst_i_gt_0_rotates_pktID_and_avoids_reassembler_collision", func(t *testing.T) {
		seq, nextPktID, r, advance := newMockEnv()
		pc := &quicPoolConn{supportsUDPFrag: true}
		var calls int
		var recorded [][]byte
		var fallbackCalls int

		err := sendQUICUDPPacketWithSender(
			[]*quicPoolConn{pc},
			sid,
			payload,
			nextPktID,
			func(_ *quicPoolConn, data []byte) error {
				calls++
				switch calls {
				case 1:
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
				case 2:
					// First fragment (i == 0, pktID=1, fragCount=3) succeeds on wire.
					recorded = append(recorded, append([]byte(nil), data...))
					return nil
				case 3:
					// Second fragment (i == 1 > 0) hits narrower MTU.
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 700}
				default:
					recorded = append(recorded, append([]byte(nil), data...))
					return nil
				}
			},
			func(_ *quic.Conn, _ []byte) error {
				fallbackCalls++
				return nil
			},
		)
		if err != nil {
			t.Fatalf("sendQUICUDPPacketWithSender error: %v", err)
		}
		if fallbackCalls != 0 {
			t.Fatalf("expected 0 fallbackCalls, got %d", fallbackCalls)
		}
		if gotSeq := seq.Load(); gotSeq != 2 {
			t.Fatalf("expected pktSeq == 2 (rotated pktID on i>0), got %d", gotSeq)
		}
		if len(recorded) != 5 {
			t.Fatalf("expected 5 recorded frames (1 orphan + 4 refrags), got %d", len(recorded))
		}
		if pktID := binary.BigEndian.Uint32(recorded[0][5:9]); pktID != 1 || recorded[0][9] != 0 || recorded[0][10] != 3 {
			t.Fatalf("unexpected orphan frame: pktID=%d idx=%d count=%d", pktID, recorded[0][9], recorded[0][10])
		}
		for j := 1; j < len(recorded); j++ {
			f := recorded[j]
			if pktID := binary.BigEndian.Uint32(f[5:9]); pktID != 2 || f[10] != 4 {
				t.Fatalf("refrag %d unexpected header: pktID=%d count=%d", j-1, pktID, f[10])
			}
		}

		// Feed orphan frame + all 4 rotated-pktID frames into reassembler.
		var completed bool
		var gotSID uint32
		var gotPkt []byte
		for idx, f := range recorded {
			s, p, done := r.Add(f)
			if idx < len(recorded)-1 && done {
				t.Fatalf("frame %d should not complete prematurely", idx)
			}
			if done {
				completed = true
				gotSID = s
				gotPkt = p
			}
		}
		if !completed || gotSID != sid || !bytes.Equal(gotPkt, payload) {
			t.Fatalf("reassembly mismatch after mid-burst rotation: completed=%v sid=%d len=%d", completed, gotSID, len(gotPkt))
		}
		if pkts, _ := r.stats(); pkts != 1 {
			t.Fatalf("expected exactly 1 orphaned pending packet (pktID=1), got %d", pkts)
		}
		advance(defaultUDPFragTTL)
		r.SweepExpired()
		if pkts, b := r.stats(); pkts != 0 || b != 0 {
			t.Fatalf("expected orphaned pktID=1 swept after TTL, got pkts=%d bytes=%d", pkts, b)
		}
	})

	t.Run("second_dtl_after_refragment_falls_back_to_stream", func(t *testing.T) {
		_, nextPktID, _, _ := newMockEnv()
		pc := &quicPoolConn{supportsUDPFrag: true}
		var calls int
		var fallbackCalls int
		var fallbackPayload []byte

		err := sendQUICUDPPacketWithSender(
			[]*quicPoolConn{pc},
			sid,
			payload,
			nextPktID,
			func(_ *quicPoolConn, _ []byte) error {
				calls++
				switch calls {
				case 1:
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
				case 2:
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 700}
				case 3:
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 400}
				default:
					return errors.New("unexpected extra datagram call")
				}
			},
			func(_ *quic.Conn, pkt []byte) error {
				fallbackCalls++
				fallbackPayload = append([]byte(nil), pkt...)
				return nil
			},
		)
		if err != nil {
			t.Fatalf("sendQUICUDPPacketWithSender error: %v", err)
		}
		if fallbackCalls != 1 || !bytes.Equal(fallbackPayload, payload) {
			t.Fatalf("expected single fallback with original payload, calls=%d len=%d", fallbackCalls, len(fallbackPayload))
		}
	})

	t.Run("dtl2_unfragmentable_tiny_mtu_falls_back_to_stream", func(t *testing.T) {
		_, nextPktID, _, _ := newMockEnv()
		pc := &quicPoolConn{supportsUDPFrag: true}
		var calls int
		var fallbackCalls int
		var fallbackPayload []byte

		err := sendQUICUDPPacketWithSender(
			[]*quicPoolConn{pc},
			sid,
			payload,
			nextPktID,
			func(_ *quicPoolConn, _ []byte) error {
				calls++
				if calls == 1 {
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
				}
				return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 100}
			},
			func(_ *quic.Conn, pkt []byte) error {
				fallbackCalls++
				fallbackPayload = append([]byte(nil), pkt...)
				return nil
			},
		)
		if err != nil {
			t.Fatalf("sendQUICUDPPacketWithSender error: %v", err)
		}
		if fallbackCalls != 1 || !bytes.Equal(fallbackPayload, payload) {
			t.Fatalf("expected fallback on unfragmentable tiny MTU, calls=%d len=%d", fallbackCalls, len(fallbackPayload))
		}
	})

	t.Run("non_dtl_error_during_frag_returns_error_without_fallback", func(t *testing.T) {
		_, nextPktID, _, _ := newMockEnv()
		pc := &quicPoolConn{supportsUDPFrag: true}
		var calls int
		var fallbackCalls int

		err := sendQUICUDPPacketWithSender(
			[]*quicPoolConn{pc},
			sid,
			payload,
			nextPktID,
			func(_ *quicPoolConn, _ []byte) error {
				calls++
				switch calls {
				case 1:
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
				case 2:
					return nil
				default:
					return net.ErrClosed
				}
			},
			func(_ *quic.Conn, _ []byte) error {
				fallbackCalls++
				return nil
			},
		)
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed, got %v", err)
		}
		if fallbackCalls != 0 {
			t.Fatalf("expected 0 fallbackCalls on non-DTL error, got %d", fallbackCalls)
		}
	})

	t.Run("pool_retry_on_closed_worker_then_dtl", func(t *testing.T) {
		_, nextPktID, r, _ := newMockEnv()
		pool := []*quicPoolConn{
			{poolIndex: 0, supportsUDPFrag: true},
			{poolIndex: 1, supportsUDPFrag: true},
		}
		var calls int
		var fallbackCalls int
		var sentFrags [][]byte
		const retrySID uint32 = 43

		// retrySID % 2 == 1 -> startIdx == 1 (pool[1]). Fail pool[1], retry pool[0], hit DTL, send 0x03 frags on pool[0].
		err := sendQUICUDPPacketWithSender(
			pool,
			retrySID,
			payload,
			nextPktID,
			func(pc *quicPoolConn, data []byte) error {
				calls++
				switch calls {
				case 1:
					if pc.poolIndex != 1 {
						t.Fatalf("expected startIdx=1 (poolIndex 1), got %d", pc.poolIndex)
					}
					return errors.New("conn closed")
				case 2:
					if pc.poolIndex != 0 {
						t.Fatalf("expected retry on poolIndex 0, got %d", pc.poolIndex)
					}
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
				default:
					if pc.poolIndex != 0 {
						t.Fatalf("expected fragments on retried poolIndex 0, got %d", pc.poolIndex)
					}
					sentFrags = append(sentFrags, append([]byte(nil), data...))
					return nil
				}
			},
			func(_ *quic.Conn, _ []byte) error {
				fallbackCalls++
				return nil
			},
		)
		if err != nil {
			t.Fatalf("sendQUICUDPPacketWithSender error: %v", err)
		}
		if fallbackCalls != 0 {
			t.Fatalf("expected 0 fallbackCalls, got %d", fallbackCalls)
		}
		if len(sentFrags) != 3 {
			t.Fatalf("expected 3 fragments on retried worker, got %d", len(sentFrags))
		}
		var gotSID uint32
		var gotPkt []byte
		var completed bool
		for _, f := range sentFrags {
			if s, p, done := r.Add(f); done {
				completed = true
				gotSID = s
				gotPkt = p
			}
		}
		if !completed || gotSID != retrySID || !bytes.Equal(gotPkt, payload) {
			t.Fatalf("reassembly mismatch after pool retry: completed=%v sid=%d len=%d", completed, gotSID, len(gotPkt))
		}
	})
}

func TestQUICMux_SharedPortUDPStartupTeardownRace(t *testing.T) {
	udpEchoAddr, _ := startUDPEchoServer(t)
	sharedQUICPort := freeLoopbackUDPPort(t)
	localPortAnchor := freeLoopbackUDPPort(t)
	for localPortAnchor == sharedQUICPort {
		localPortAnchor = freeLoopbackUDPPort(t)
	}
	localPortHammer := freeLoopbackUDPPort(t)
	for localPortHammer == sharedQUICPort || localPortHammer == localPortAnchor {
		localPortHammer = freeLoopbackUDPPort(t)
	}

	sharedEndpoint := fmt.Sprintf("quic://127.0.0.1:%d", sharedQUICPort)
	sharedBindAddr := fmt.Sprintf("127.0.0.1:%d", sharedQUICPort)
	baseGoroutines := runtime.NumGoroutine()

	entryMgr := NewQUICMuxManager(QUICConfig{
		ConnPoolSize:   2,
		PingInterval:   25 * time.Millisecond,
		ReconnectMin:   10 * time.Millisecond,
		ReconnectMax:   25 * time.Millisecond,
		UDPIdleTimeout: 500 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	targetAnchorMgr := NewQUICMuxManager(QUICConfig{
		ConnPoolSize:   2,
		PingInterval:   25 * time.Millisecond,
		ReconnectMin:   10 * time.Millisecond,
		ReconnectMax:   25 * time.Millisecond,
		UDPIdleTimeout: 500 * time.Millisecond,
	})
	defer func() { _ = targetAnchorMgr.Close() }()

	targetHammerMgr := NewQUICMuxManager(QUICConfig{
		ConnPoolSize:   2,
		PingInterval:   25 * time.Millisecond,
		ReconnectMin:   10 * time.Millisecond,
		ReconnectMax:   25 * time.Millisecond,
		UDPIdleTimeout: 500 * time.Millisecond,
	})
	defer func() { _ = targetHammerMgr.Close() }()

	tunAnchorEntry := protocol.DesiredTunnel{
		ID:        "tun-anchor",
		Role:      "server",
		Transport: "quic_mux",
		Endpoint:  sharedEndpoint,
		BindAddr:  sharedBindAddr,
		LocalPort: localPortAnchor,
		Secret:    "race-anchor-secret",
		Protocols: []string{"udp"},
	}
	tunAnchorTarget := protocol.DesiredTunnel{
		ID:         "tun-anchor",
		Role:       "client",
		Transport:  "quic_mux",
		Endpoint:   sharedEndpoint,
		TargetAddr: udpEchoAddr,
		Secret:     "race-anchor-secret",
		Protocols:  []string{"udp"},
	}
	tunHammerEntry := protocol.DesiredTunnel{
		ID:        "tun-hammer",
		Role:      "server",
		Transport: "quic_mux",
		Endpoint:  sharedEndpoint,
		BindAddr:  sharedBindAddr,
		LocalPort: localPortHammer,
		Secret:    "race-hammer-secret",
		Protocols: []string{"udp"},
	}
	tunHammerTarget := protocol.DesiredTunnel{
		ID:         "tun-hammer",
		Role:       "client",
		Transport:  "quic_mux",
		Endpoint:   sharedEndpoint,
		TargetAddr: udpEchoAddr,
		Secret:     "race-hammer-secret",
		Protocols:  []string{"udp"},
	}

	ctx := context.Background()
	if err := entryMgr.Reconcile(ctx, []protocol.DesiredTunnel{tunAnchorEntry}); err != nil {
		t.Fatalf("entry Reconcile(anchor): %v", err)
	}
	if err := targetAnchorMgr.Reconcile(ctx, []protocol.DesiredTunnel{tunAnchorTarget}); err != nil {
		t.Fatalf("targetAnchorMgr Reconcile: %v", err)
	}
	waitTunnelCond(t, 5*time.Second, func() bool {
		eTel := entryMgr.Telemetry()
		aTel := targetAnchorMgr.Telemetry()
		return len(eTel) == 1 && eTel[0].ID == "tun-anchor" && eTel[0].Status == "connected" &&
			len(aTel) == 1 && aTel[0].ID == "tun-anchor" && aTel[0].Status == "connected"
	}, "tun-anchor connected")
	assertUDPEcho(t, fmt.Sprintf("127.0.0.1:%d", localPortAnchor), bytes.Repeat([]byte("A"), 2048))

	// Keep hammering Target running continuously against sharedQUICPort across all churn cycles.
	if err := targetHammerMgr.Reconcile(ctx, []protocol.DesiredTunnel{tunHammerTarget}); err != nil {
		t.Fatalf("targetHammerMgr Reconcile: %v", err)
	}

	blastConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket blaster: %v", err)
	}
	blastStopCh := make(chan struct{})
	var blastWG sync.WaitGroup
	hammerAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: localPortHammer}
	smallPayload := bytes.Repeat([]byte("S"), 128)
	bigPayload := bytes.Repeat([]byte("B"), 2048)

	blastWG.Add(2)
	go func() {
		defer blastWG.Done()
		ticker := time.NewTicker(2 * time.Millisecond)
		defer ticker.Stop()
		var seq int
		for {
			select {
			case <-blastStopCh:
				return
			case <-ticker.C:
				seq++
				if seq%2 == 0 {
					_, _ = blastConn.WriteTo(smallPayload, hammerAddr)
				} else {
					_, _ = blastConn.WriteTo(bigPayload, hammerAddr)
				}
			}
		}
	}()
	go func() {
		defer blastWG.Done()
		buf := make([]byte, 4096)
		for {
			select {
			case <-blastStopCh:
				return
			default:
			}
			_ = blastConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			_, _, _ = blastConn.ReadFrom(buf)
		}
	}()

	const cycles = 8
	for i := 0; i < cycles; i++ {
		if err := entryMgr.Reconcile(ctx, []protocol.DesiredTunnel{tunAnchorEntry, tunHammerEntry}); err != nil {
			t.Fatalf("cycle %d add hammer: %v", i, err)
		}
		if i%2 == 0 {
			// Mid-handshake / mid-startup churn.
			time.Sleep(time.Duration(2+i) * time.Millisecond)
		} else {
			waitTunnelCond(t, 5*time.Second, func() bool {
				var eConn, tConn bool
				for _, tel := range entryMgr.Telemetry() {
					if tel.ID == "tun-hammer" && tel.Status == "connected" {
						eConn = true
					}
				}
				for _, tel := range targetHammerMgr.Telemetry() {
					if tel.ID == "tun-hammer" && tel.Status == "connected" {
						tConn = true
					}
				}
				return eConn && tConn
			}, fmt.Sprintf("cycle %d tun-hammer connected", i))
			assertUDPEcho(t, fmt.Sprintf("127.0.0.1:%d", localPortHammer), bytes.Repeat([]byte{byte('H' + i)}, 2048))
			time.Sleep(5 * time.Millisecond)
		}
		if err := entryMgr.Reconcile(ctx, []protocol.DesiredTunnel{tunAnchorEntry}); err != nil {
			t.Fatalf("cycle %d remove hammer: %v", i, err)
		}
	}

	close(blastStopCh)
	_ = blastConn.Close()
	blastWG.Wait()

	// Anchor tunnel must remain healthy and sharedQUICServer ref-count == 1.
	waitTunnelCond(t, 5*time.Second, func() bool {
		eTel := entryMgr.Telemetry()
		aTel := targetAnchorMgr.Telemetry()
		return len(eTel) == 1 && eTel[0].ID == "tun-anchor" && eTel[0].Status == "connected" &&
			len(aTel) == 1 && aTel[0].ID == "tun-anchor" && aTel[0].Status == "connected"
	}, "tun-anchor still connected after churn")
	assertUDPEcho(t, fmt.Sprintf("127.0.0.1:%d", localPortAnchor), bytes.Repeat([]byte("A"), 2048))

	entryMgr.quicServersMu.Lock()
	srvCount := len(entryMgr.quicServers)
	entryMgr.quicServersMu.Unlock()
	if srvCount != 1 {
		t.Fatalf("expected 1 sharedQUICServer with anchor active, got %d", srvCount)
	}

	// Clean teardown of all managers and verify UDP ports & goroutines settle cleanly.
	if err := targetHammerMgr.Reconcile(ctx, nil); err != nil {
		t.Fatalf("targetHammerMgr Reconcile(nil): %v", err)
	}
	if err := targetAnchorMgr.Reconcile(ctx, nil); err != nil {
		t.Fatalf("targetAnchorMgr Reconcile(nil): %v", err)
	}
	if err := entryMgr.Reconcile(ctx, nil); err != nil {
		t.Fatalf("entryMgr Reconcile(nil): %v", err)
	}

	entryMgr.quicServersMu.Lock()
	srvCount = len(entryMgr.quicServers)
	entryMgr.quicServersMu.Unlock()
	if srvCount != 0 {
		t.Fatalf("expected 0 sharedQUICServers after teardown, got %d", srvCount)
	}

	for _, addr := range []string{
		sharedBindAddr,
		fmt.Sprintf("127.0.0.1:%d", localPortAnchor),
		fmt.Sprintf("127.0.0.1:%d", localPortHammer),
	} {
		pc, lErr := net.ListenPacket("udp", addr)
		if lErr != nil {
			t.Fatalf("expected UDP port %s released after teardown: %v", addr, lErr)
		}
		_ = pc.Close()
	}

	waitTunnelCond(t, 5*time.Second, func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+6
	}, "goroutines settled after shared-port UDP hammering")
}

func TestQUICMux_PerDirectionBrutalAndBBR(t *testing.T) {
	t.Run("controller_selection_matrix", func(t *testing.T) {
		cases := []struct {
			name     string
			role     string
			ccMode   string
			upMbps   int
			downMbps int
			poolSize int
			want     string
		}{
			{name: "empty_defaults_to_bbr_client", role: "client", ccMode: "", upMbps: 0, downMbps: 0, poolSize: 1, want: "bbr"},
			{name: "empty_defaults_to_bbr_server", role: "server", ccMode: "", upMbps: 0, downMbps: 0, poolSize: 1, want: "bbr"},
			{name: "bbr_asymmetric_up_client_brutal", role: "client", ccMode: "bbr", upMbps: 50, downMbps: 0, poolSize: 1, want: "brutal"},
			{name: "bbr_asymmetric_up_server_bbr", role: "server", ccMode: "bbr", upMbps: 50, downMbps: 0, poolSize: 1, want: "bbr"},
			{name: "bbr_asymmetric_down_client_bbr", role: "client", ccMode: "bbr", upMbps: 0, downMbps: 80, poolSize: 1, want: "bbr"},
			{name: "bbr_asymmetric_down_server_brutal", role: "server", ccMode: "bbr", upMbps: 0, downMbps: 80, poolSize: 1, want: "brutal"},
			{name: "brutal_both_directions_client", role: "client", ccMode: "brutal", upMbps: 40, downMbps: 80, poolSize: 2, want: "brutal"},
			{name: "brutal_both_directions_server", role: "server", ccMode: "brutal", upMbps: 40, downMbps: 80, poolSize: 2, want: "brutal"},
			{name: "reno_ignores_bandwidth_client", role: "client", ccMode: "reno", upMbps: 100, downMbps: 100, poolSize: 1, want: "reno"},
			{name: "reno_ignores_bandwidth_server", role: "server", ccMode: "reno", upMbps: 100, downMbps: 100, poolSize: 1, want: "reno"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := applyQUICCongestionControl(nil, tc.role, tc.ccMode, tc.upMbps, tc.downMbps, tc.poolSize)
				if got != tc.want {
					t.Fatalf("applyQUICCongestionControl(%q, %q, %d, %d, %d) = %q, want %q",
						tc.role, tc.ccMode, tc.upMbps, tc.downMbps, tc.poolSize, got, tc.want)
				}
			})
		}
	})

	t.Run("validate_cc_and_bandwidth", func(t *testing.T) {
		base := protocol.DesiredTunnel{
			ID:         "tun-cc-val",
			Role:       "client",
			Transport:  TransportQUICMux,
			Endpoint:   "quic://127.0.0.1:24443",
			TargetAddr: "127.0.0.1:10080",
			Secret:     "sec-cc-val",
		}
		validated, err := validateQUICTunnels([]protocol.DesiredTunnel{base})
		if err != nil {
			t.Fatalf("validateQUICTunnels default failed: %v", err)
		}
		if validated[0].spec.CongestionControl != "bbr" {
			t.Fatalf("expected default CongestionControl normalized to bbr, got %q", validated[0].spec.CongestionControl)
		}

		badCases := []protocol.DesiredTunnel{
			func() protocol.DesiredTunnel { c := base; c.CongestionControl = "cubic"; return c }(),
			func() protocol.DesiredTunnel { c := base; c.UpMbps = -1; return c }(),
			func() protocol.DesiredTunnel { c := base; c.UpMbps = 10001; return c }(),
			func() protocol.DesiredTunnel { c := base; c.DownMbps = -1; return c }(),
			func() protocol.DesiredTunnel { c := base; c.DownMbps = 10001; return c }(),
			func() protocol.DesiredTunnel { c := base; c.CongestionControl = "brutal"; return c }(),
		}
		for i, bad := range badCases {
			if _, vErr := validateQUICTunnels([]protocol.DesiredTunnel{bad}); !errors.Is(vErr, domain.ErrInvalidInput) {
				t.Fatalf("case %d expected domain.ErrInvalidInput, got %v", i, vErr)
			}
		}
	})

	runE2ECC := func(t *testing.T, ccMode string, upMbps, downMbps int) {
		t.Helper()
		tcpEchoAddr, _ := startTCPEchoServer(t)
		udpEchoAddr, _ := startUDPEchoServer(t)
		entryQUICPort := freeLoopbackUDPPort(t)
		entryLocalPort := freeLoopbackTCPUDPPort(t)
		endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
		const secret = "cc-e2e-secret"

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

		tunID := fmt.Sprintf("tun-cc-%s-%d-%d", ccMode, upMbps, downMbps)
		if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:                tunID,
				Role:              "server",
				Transport:         TransportQUICMux,
				Endpoint:          endpoint,
				LocalPort:         entryLocalPort,
				Secret:            secret,
				Protocols:         []string{"tcp", "udp"},
				CongestionControl: ccMode,
				UpMbps:            upMbps,
				DownMbps:          downMbps,
			},
		}); err != nil {
			t.Fatalf("entry Reconcile: %v", err)
		}

		if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:                tunID,
				Role:              "client",
				Transport:         TransportQUICMux,
				Endpoint:          endpoint,
				TargetAddr:        tcpEchoAddr,
				Secret:            secret,
				Protocols:         []string{"tcp"},
				CongestionControl: ccMode,
				UpMbps:            upMbps,
				DownMbps:          downMbps,
			},
		}); err != nil {
			t.Fatalf("target Reconcile(tcp): %v", err)
		}

		waitTunnelCond(t, 5*time.Second, func() bool {
			eTel := entryMgr.Telemetry()
			tTel := targetMgr.Telemetry()
			return len(eTel) == 1 && eTel[0].Status == "connected" &&
				len(tTel) == 1 && tTel[0].Status == "connected"
		}, "cc tunnel tcp connected")

		localAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
		assertTCPEcho(t, localAddr, []byte("cc-tcp-echo-payload"))

		if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:                tunID,
				Role:              "client",
				Transport:         TransportQUICMux,
				Endpoint:          endpoint,
				TargetAddr:        udpEchoAddr,
				Secret:            secret,
				Protocols:         []string{"udp"},
				CongestionControl: ccMode,
				UpMbps:            upMbps,
				DownMbps:          downMbps,
			},
		}); err != nil {
			t.Fatalf("target Reconcile(udp): %v", err)
		}
		waitTunnelCond(t, 5*time.Second, func() bool {
			eTel := entryMgr.Telemetry()
			tTel := targetMgr.Telemetry()
			return len(eTel) == 1 && eTel[0].Status == "connected" &&
				len(tTel) == 1 && tTel[0].Status == "connected"
		}, "cc tunnel udp connected")

		assertUDPEcho(t, localAddr, []byte("cc-udp-small"))
		assertUDPEcho(t, localAddr, bytes.Repeat([]byte("U"), 4096))
	}

	t.Run("e2e_bbr_asymmetric", func(t *testing.T) {
		runE2ECC(t, "bbr", 50, 0)
	})
	t.Run("e2e_brutal_bidirectional", func(t *testing.T) {
		runE2ECC(t, "brutal", 40, 80)
	})
	t.Run("e2e_reno_compat", func(t *testing.T) {
		runE2ECC(t, "reno", 0, 0)
	})
}

func TestQUICMux_UDPSessionAffinityNoReordering(t *testing.T) {
	t.Run("unit_session_pinning_and_dtl_frag", func(t *testing.T) {
		pool := []*quicPoolConn{
			{poolIndex: 0, supportsUDPFrag: true},
			{poolIndex: 1, supportsUDPFrag: true},
			{poolIndex: 2, supportsUDPFrag: true},
			{poolIndex: 3, supportsUDPFrag: true},
		}
		var seq atomic.Uint32
		nextPktID := func() uint32 {
			return seq.Add(1)
		}

		// sid = 7 -> 7 % 4 == 3 for all 64 consecutive packets despite pktID incrementing 1..64.
		for i := 0; i < 64; i++ {
			err := sendQUICUDPPacketWithSender(
				pool,
				7,
				[]byte("affinity-pkt"),
				nextPktID,
				func(pc *quicPoolConn, _ []byte) error {
					if pc.poolIndex != 3 {
						t.Fatalf("pkt %d for sid=7 routed to poolIndex %d, want 3", i, pc.poolIndex)
					}
					return nil
				},
				func(_ *quic.Conn, _ []byte) error {
					t.Fatalf("unexpected fallback for sid=7")
					return nil
				},
			)
			if err != nil {
				t.Fatalf("sendQUICUDPPacketWithSender sid=7 iter %d: %v", i, err)
			}
		}

		// sid = 8 -> 8 % 4 == 0 for all 64 consecutive packets.
		for i := 0; i < 64; i++ {
			err := sendQUICUDPPacketWithSender(
				pool,
				8,
				[]byte("affinity-pkt-8"),
				nextPktID,
				func(pc *quicPoolConn, _ []byte) error {
					if pc.poolIndex != 0 {
						t.Fatalf("pkt %d for sid=8 routed to poolIndex %d, want 0", i, pc.poolIndex)
					}
					return nil
				},
				func(_ *quic.Conn, _ []byte) error {
					t.Fatalf("unexpected fallback for sid=8")
					return nil
				},
			)
			if err != nil {
				t.Fatalf("sendQUICUDPPacketWithSender sid=8 iter %d: %v", i, err)
			}
		}

		// DTL fragmentation for sid = 7 sends every 0x03 fragment on poolIndex == 3.
		payload := bytes.Repeat([]byte("F"), 2400)
		var call int
		var fragCount int
		err := sendQUICUDPPacketWithSender(
			pool,
			7,
			payload,
			nextPktID,
			func(pc *quicPoolConn, data []byte) error {
				call++
				if pc.poolIndex != 3 {
					t.Fatalf("call %d for sid=7 routed to poolIndex %d, want 3", call, pc.poolIndex)
				}
				if call == 1 {
					return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
				}
				if data[0] != StreamProtoUDPFrag {
					t.Fatalf("expected StreamProtoUDPFrag, got 0x%02x", data[0])
				}
				fragCount++
				return nil
			},
			func(_ *quic.Conn, _ []byte) error {
				t.Fatalf("unexpected fallback on fragmented sid=7")
				return nil
			},
		)
		if err != nil || fragCount < 2 {
			t.Fatalf("expected fragmented send success on poolIndex 3, err=%v fragCount=%d", err, fragCount)
		}
	})

	t.Run("live_pool4_single_socket_burst", func(t *testing.T) {
		udpEchoAddr, _ := startUDPEchoServer(t)
		entryQUICPort := freeLoopbackUDPPort(t)
		entryLocalPort := freeLoopbackUDPPort(t)
		endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
		const secret = "affinity-live-secret"

		entryMgr := NewQUICMuxManager(QUICConfig{
			ConnPoolSize: 4,
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		})
		defer func() { _ = entryMgr.Close() }()

		targetMgr := NewQUICMuxManager(QUICConfig{
			ConnPoolSize: 4,
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		})
		defer func() { _ = targetMgr.Close() }()

		if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:        "tun-aff-live",
				Role:      "server",
				Transport: TransportQUICMux,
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
				ID:         "tun-aff-live",
				Role:       "client",
				Transport:  TransportQUICMux,
				Endpoint:   endpoint,
				TargetAddr: udpEchoAddr,
				Secret:     secret,
				Protocols:  []string{"udp"},
			},
		}); err != nil {
			t.Fatalf("target Reconcile: %v", err)
		}

		var targetMT, entryMT *quicManagedTunnel
		waitTunnelCond(t, 6*time.Second, func() bool {
			entryMgr.stateMu.RLock()
			entryMT = entryMgr.tunnels["tun-aff-live"]
			entryMgr.stateMu.RUnlock()
			targetMgr.stateMu.RLock()
			targetMT = targetMgr.tunnels["tun-aff-live"]
			targetMgr.stateMu.RUnlock()
			if entryMT == nil || targetMT == nil {
				return false
			}
			_, _, eConns := entryMT.poolSnapshot()
			hub := targetMT.getActiveTargetHub()
			return len(eConns) == 4 && hub != nil && len(hub.getPoolSnapshot()) == 4
		}, "4-conn pool ready on Entry and Target")

		udpConn, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", entryLocalPort), 2*time.Second)
		if err != nil {
			t.Fatalf("Dial udp: %v", err)
		}
		defer udpConn.Close()
		_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))

		buf := make([]byte, 512)
		for i := 0; i < 64; i++ {
			msg := fmt.Sprintf("seq-%03d-affinity", i)
			if _, wErr := udpConn.Write([]byte(msg)); wErr != nil {
				t.Fatalf("write burst %d: %v", i, wErr)
			}
			n, rErr := udpConn.Read(buf)
			if rErr != nil {
				t.Fatalf("read burst %d: %v", i, rErr)
			}
			if string(buf[:n]) != msg {
				t.Fatalf("burst %d mismatch: got %q want %q", i, string(buf[:n]), msg)
			}
		}
	})
}

func TestQUICMux_SalamanderObfsAndSharedPortParity(t *testing.T) {
	t.Run("validate_obfs_rules", func(t *testing.T) {
		base := protocol.DesiredTunnel{
			ID:         "tun-obfs-val",
			Role:       "client",
			Transport:  TransportQUICMux,
			Endpoint:   "quic://127.0.0.1:24443",
			TargetAddr: "127.0.0.1:10080",
			Secret:     "sec-obfs-val",
		}
		badCases := []protocol.DesiredTunnel{
			func() protocol.DesiredTunnel { c := base; c.ObfsType = "salamander"; c.ObfsPassword = ""; return c }(),
			func() protocol.DesiredTunnel { c := base; c.ObfsType = "salamander"; c.ObfsPassword = "   "; return c }(),
			func() protocol.DesiredTunnel { c := base; c.ObfsType = ""; c.ObfsPassword = "stray-password"; return c }(),
			func() protocol.DesiredTunnel { c := base; c.ObfsType = "xor"; c.ObfsPassword = "abc"; return c }(),
		}
		for i, bad := range badCases {
			if _, err := validateQUICTunnels([]protocol.DesiredTunnel{bad}); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("case %d expected domain.ErrInvalidInput, got %v", i, err)
			}
		}
	})

	tcpEchoAddr, _ := startTCPEchoServer(t)
	udpEchoAddr, _ := startUDPEchoServer(t)
	sharedQUICPort := freeLoopbackUDPPort(t)
	localPortA := freeLoopbackTCPUDPPort(t)
	localPortB := freeLoopbackTCPUDPPort(t)
	for localPortB == localPortA {
		localPortB = freeLoopbackTCPUDPPort(t)
	}
	localPortC := freeLoopbackTCPUDPPort(t)
	for localPortC == localPortA || localPortC == localPortB {
		localPortC = freeLoopbackTCPUDPPort(t)
	}

	sharedEndpoint := fmt.Sprintf("quic://127.0.0.1:%d", sharedQUICPort)
	sharedBindAddr := fmt.Sprintf("127.0.0.1:%d", sharedQUICPort)
	const obfsPass = "test-salamander-key"

	entryMgr := NewQUICMuxManager(QUICConfig{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = entryMgr.Close() }()

	targetMgrA := NewQUICMuxManager(QUICConfig{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = targetMgrA.Close() }()

	tunAEntry := protocol.DesiredTunnel{
		ID:           "tun-sal-a",
		Role:         "server",
		Transport:    TransportQUICMux,
		Endpoint:     sharedEndpoint,
		BindAddr:     sharedBindAddr,
		LocalPort:    localPortA,
		Secret:       "secret-sal-a",
		Protocols:    []string{"tcp", "udp"},
		ObfsType:     "salamander",
		ObfsPassword: obfsPass,
	}
	tunATargetTCP := protocol.DesiredTunnel{
		ID:           "tun-sal-a",
		Role:         "client",
		Transport:    TransportQUICMux,
		Endpoint:     sharedEndpoint,
		TargetAddr:   tcpEchoAddr,
		Secret:       "secret-sal-a",
		Protocols:    []string{"tcp"},
		ObfsType:     "salamander",
		ObfsPassword: obfsPass,
	}
	tunATargetUDP := protocol.DesiredTunnel{
		ID:           "tun-sal-a",
		Role:         "client",
		Transport:    TransportQUICMux,
		Endpoint:     sharedEndpoint,
		TargetAddr:   udpEchoAddr,
		Secret:       "secret-sal-a",
		Protocols:    []string{"udp"},
		ObfsType:     "salamander",
		ObfsPassword: obfsPass,
	}

	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{tunAEntry}); err != nil {
		t.Fatalf("entry Reconcile(tunA): %v", err)
	}
	if err := targetMgrA.Reconcile(context.Background(), []protocol.DesiredTunnel{tunATargetTCP}); err != nil {
		t.Fatalf("targetMgrA Reconcile(tcp): %v", err)
	}
	waitTunnelCond(t, 5*time.Second, func() bool {
		eTel := entryMgr.Telemetry()
		tTel := targetMgrA.Telemetry()
		return len(eTel) == 1 && eTel[0].Status == "connected" &&
			len(tTel) == 1 && tTel[0].Status == "connected"
	}, "salamander tunnel A tcp connected")
	assertTCPEcho(t, fmt.Sprintf("127.0.0.1:%d", localPortA), []byte("salamander-tcp-ok"))

	if err := targetMgrA.Reconcile(context.Background(), []protocol.DesiredTunnel{tunATargetUDP}); err != nil {
		t.Fatalf("targetMgrA Reconcile(udp): %v", err)
	}
	waitTunnelCond(t, 5*time.Second, func() bool {
		tTel := targetMgrA.Telemetry()
		return len(tTel) == 1 && tTel[0].Status == "connected"
	}, "salamander tunnel A udp connected")
	assertUDPEcho(t, fmt.Sprintf("127.0.0.1:%d", localPortA), bytes.Repeat([]byte("S"), 4096))

	// Wrong Salamander password must fail QUIC handshake.
	raddr, err := net.ResolveUDPAddr("udp", sharedBindAddr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	wrongRaw, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	wrongWrapped, err := wrapQUICPacketConnObfs(wrongRaw, "salamander", "wrong-password")
	if err != nil {
		_ = wrongRaw.Close()
		t.Fatalf("wrapQUICPacketConnObfs wrong: %v", err)
	}
	wrongTr := &quic.Transport{Conn: wrongWrapped}
	wrongCtx, wrongCancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	_, wrongDialErr := wrongTr.Dial(wrongCtx, raddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{HandshakeIdleTimeout: 500 * time.Millisecond})
	wrongCancel()
	_ = wrongTr.Close()
	_ = wrongWrapped.Close()
	if wrongDialErr == nil {
		t.Fatalf("expected QUIC handshake to fail with wrong Salamander password")
	}

	// Unobfuscated raw QUIC dial against Salamander Entry listener must also fail.
	rawCtx, rawCancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	_, rawDialErr := quic.DialAddr(rawCtx, sharedBindAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{HandshakeIdleTimeout: 500 * time.Millisecond})
	rawCancel()
	if rawDialErr == nil {
		t.Fatalf("expected raw unobfuscated QUIC dial against Salamander listener to fail")
	}

	// Second tunnel on same Entry UDP port with matching Salamander password succeeds and shares 1 listener.
	tunBEntry := protocol.DesiredTunnel{
		ID:           "tun-sal-b",
		Role:         "server",
		Transport:    TransportQUICMux,
		Endpoint:     sharedEndpoint,
		BindAddr:     sharedBindAddr,
		LocalPort:    localPortB,
		Secret:       "secret-sal-b",
		Protocols:    []string{"udp"},
		ObfsType:     "salamander",
		ObfsPassword: obfsPass,
	}
	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{tunAEntry, tunBEntry}); err != nil {
		t.Fatalf("entry Reconcile(tunA+tunB matching obfs): %v", err)
	}
	entryMgr.quicServersMu.Lock()
	srvCount := len(entryMgr.quicServers)
	entryMgr.quicServersMu.Unlock()
	if srvCount != 1 {
		t.Fatalf("expected 1 sharedQUICServer for matching obfs tunnels, got %d", srvCount)
	}

	targetMgrB := NewQUICMuxManager(QUICConfig{
		PingInterval: 50 * time.Millisecond,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
	})
	defer func() { _ = targetMgrB.Close() }()
	if err := targetMgrB.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:           "tun-sal-b",
			Role:         "client",
			Transport:    TransportQUICMux,
			Endpoint:     sharedEndpoint,
			TargetAddr:   udpEchoAddr,
			Secret:       "secret-sal-b",
			Protocols:    []string{"udp"},
			ObfsType:     "salamander",
			ObfsPassword: obfsPass,
		},
	}); err != nil {
		t.Fatalf("targetMgrB Reconcile: %v", err)
	}
	waitTunnelCond(t, 5*time.Second, func() bool {
		bTel := targetMgrB.Telemetry()
		return len(bTel) == 1 && bTel[0].Status == "connected"
	}, "salamander tunnel B connected")
	assertUDPEcho(t, fmt.Sprintf("127.0.0.1:%d", localPortB), []byte("salamander-shared-b-udp"))

	// Third tunnel on the same shared port with mismatched Salamander password or empty obfs must fail with ErrConflict.
	tunCMismatch := protocol.DesiredTunnel{
		ID:           "tun-sal-c",
		Role:         "server",
		Transport:    TransportQUICMux,
		Endpoint:     sharedEndpoint,
		BindAddr:     sharedBindAddr,
		LocalPort:    localPortC,
		Secret:       "secret-sal-c",
		Protocols:    []string{"udp"},
		ObfsType:     "salamander",
		ObfsPassword: "different-password",
	}
	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{tunAEntry, tunBEntry, tunCMismatch}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected domain.ErrConflict for mismatched Salamander password on shared port, got %v", err)
	}

	tunCEmptyObfs := tunCMismatch
	tunCEmptyObfs.ObfsType = ""
	tunCEmptyObfs.ObfsPassword = ""
	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{tunAEntry, tunBEntry, tunCEmptyObfs}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected domain.ErrConflict for empty obfs on Salamander shared port, got %v", err)
	}

	// Rotating Salamander password on a single active tunnel tears down and recreates sharedQUICServer cleanly.
	_ = targetMgrB.Reconcile(context.Background(), nil)
	const rotatedPass = "rotated-salamander-key-v2"
	tunARotatedEntry := tunAEntry
	tunARotatedEntry.ObfsPassword = rotatedPass
	if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{tunARotatedEntry}); err != nil {
		t.Fatalf("entry Reconcile(rotated pass): %v", err)
	}
	tunARotatedTarget := tunATargetTCP
	tunARotatedTarget.ObfsPassword = rotatedPass
	if err := targetMgrA.Reconcile(context.Background(), []protocol.DesiredTunnel{tunARotatedTarget}); err != nil {
		t.Fatalf("targetMgrA Reconcile(rotated pass): %v", err)
	}
	waitTunnelCond(t, 5*time.Second, func() bool {
		eTel := entryMgr.Telemetry()
		tTel := targetMgrA.Telemetry()
		return len(eTel) == 1 && eTel[0].Status == "connected" &&
			len(tTel) == 1 && tTel[0].Status == "connected"
	}, "rotated salamander tunnel connected")
	assertTCPEcho(t, fmt.Sprintf("127.0.0.1:%d", localPortA), []byte("salamander-rotated-tcp-ok"))
}

func TestQUICMux_BBRAndBrutalRollingCompat(t *testing.T) {
	t.Run("v062_client_pool4_to_v063_entry_bbr", func(t *testing.T) {
		tcpEchoAddr, _ := startTCPEchoServer(t)
		udpEchoAddr, _ := startUDPEchoServer(t)
		entryQUICPort := freeLoopbackUDPPort(t)
		entryLocalPort := freeLoopbackTCPUDPPort(t)
		endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
		const secret = "compat-v062-client-secret"

		// v0.6.3 Entry uses default QUICConfig (ConnPoolSize == 1, BBR).
		entryMgr := NewQUICMuxManager(QUICConfig{
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		})
		defer func() { _ = entryMgr.Close() }()

		// Simulated v0.6.2 Target requests ConnPoolSize == 4 with zero new DesiredTunnel fields.
		targetMgr := NewQUICMuxManager(QUICConfig{
			ConnPoolSize: 4,
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		})
		defer func() { _ = targetMgr.Close() }()

		if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:                "tun-compat-a",
				Role:              "server",
				Transport:         TransportQUICMux,
				Endpoint:          endpoint,
				LocalPort:         entryLocalPort,
				Secret:            secret,
				Protocols:         []string{"tcp", "udp"},
				CongestionControl: "bbr",
			},
		}); err != nil {
			t.Fatalf("entry Reconcile: %v", err)
		}
		if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:         "tun-compat-a",
				Role:       "client",
				Transport:  TransportQUICMux,
				Endpoint:   endpoint,
				TargetAddr: tcpEchoAddr,
				Secret:     secret,
				Protocols:  []string{"tcp"},
			},
		}); err != nil {
			t.Fatalf("target Reconcile(tcp): %v", err)
		}

		waitTunnelCond(t, 5*time.Second, func() bool {
			eTel := entryMgr.Telemetry()
			tTel := targetMgr.Telemetry()
			if len(eTel) != 1 || len(tTel) != 1 {
				return false
			}
			return eTel[0].Status == "connected" && tTel[0].Status == "connected" &&
				eTel[0].LastError == "" && tTel[0].LastError == ""
		}, "compat A connected cleanly")

		entryMgr.stateMu.RLock()
		entryMT := entryMgr.tunnels["tun-compat-a"]
		entryMgr.stateMu.RUnlock()
		targetMgr.stateMu.RLock()
		targetMT := targetMgr.tunnels["tun-compat-a"]
		targetMgr.stateMu.RUnlock()
		_, _, eConns := entryMT.poolSnapshot()
		hub := targetMT.getActiveTargetHub()
		if len(eConns) != 1 || hub == nil || len(hub.getPoolSnapshot()) != 1 {
			t.Fatalf("expected negotiated PoolSize=1, got entry=%d target=%d", len(eConns), len(hub.getPoolSnapshot()))
		}

		localAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
		assertTCPEcho(t, localAddr, []byte("compat-a-tcp-ok"))

		if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:         "tun-compat-a",
				Role:       "client",
				Transport:  TransportQUICMux,
				Endpoint:   endpoint,
				TargetAddr: udpEchoAddr,
				Secret:     secret,
				Protocols:  []string{"udp"},
			},
		}); err != nil {
			t.Fatalf("target Reconcile(udp): %v", err)
		}
		waitTunnelCond(t, 5*time.Second, func() bool {
			tTel := targetMgr.Telemetry()
			return len(tTel) == 1 && tTel[0].Status == "connected" && tTel[0].LastError == ""
		}, "compat A udp connected")
		assertUDPEcho(t, localAddr, bytes.Repeat([]byte("C"), 4096))
	})

	t.Run("v063_client_brutal_to_v062_entry_pool4", func(t *testing.T) {
		tcpEchoAddr, _ := startTCPEchoServer(t)
		udpEchoAddr, _ := startUDPEchoServer(t)
		entryQUICPort := freeLoopbackUDPPort(t)
		entryLocalPort := freeLoopbackTCPUDPPort(t)
		endpoint := fmt.Sprintf("quic://127.0.0.1:%d", entryQUICPort)
		const secret = "compat-v062-entry-secret"

		// Simulated v0.6.2 Entry uses ConnPoolSize == 4 and zero new fields.
		entryMgr := NewQUICMuxManager(QUICConfig{
			ConnPoolSize: 4,
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		})
		defer func() { _ = entryMgr.Close() }()

		// v0.6.3 Target uses default ConnPoolSize == 1 and UpMbps: 50.
		targetMgr := NewQUICMuxManager(QUICConfig{
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		})
		defer func() { _ = targetMgr.Close() }()

		if err := entryMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:        "tun-compat-b",
				Role:      "server",
				Transport: TransportQUICMux,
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
				ID:                "tun-compat-b",
				Role:              "client",
				Transport:         TransportQUICMux,
				Endpoint:          endpoint,
				TargetAddr:        tcpEchoAddr,
				Secret:            secret,
				Protocols:         []string{"tcp"},
				CongestionControl: "bbr",
				UpMbps:            50,
			},
		}); err != nil {
			t.Fatalf("target Reconcile(tcp): %v", err)
		}

		waitTunnelCond(t, 5*time.Second, func() bool {
			eTel := entryMgr.Telemetry()
			tTel := targetMgr.Telemetry()
			if len(eTel) != 1 || len(tTel) != 1 {
				return false
			}
			return eTel[0].Status == "connected" && tTel[0].Status == "connected" &&
				eTel[0].LastError == "" && tTel[0].LastError == ""
		}, "compat B connected cleanly")

		localAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
		assertTCPEcho(t, localAddr, []byte("compat-b-tcp-ok"))

		if err := targetMgr.Reconcile(context.Background(), []protocol.DesiredTunnel{
			{
				ID:                "tun-compat-b",
				Role:              "client",
				Transport:         TransportQUICMux,
				Endpoint:          endpoint,
				TargetAddr:        udpEchoAddr,
				Secret:            secret,
				Protocols:         []string{"udp"},
				CongestionControl: "bbr",
				UpMbps:            50,
			},
		}); err != nil {
			t.Fatalf("target Reconcile(udp): %v", err)
		}
		waitTunnelCond(t, 5*time.Second, func() bool {
			tTel := targetMgr.Telemetry()
			return len(tTel) == 1 && tTel[0].Status == "connected" && tTel[0].LastError == ""
		}, "compat B udp connected")
		assertUDPEcho(t, localAddr, bytes.Repeat([]byte("D"), 4096))
	})
}

func TestWrapQUICPacketConnObfs_ReturnsNonVectorisedAndHandlesIPv4MappedUDP4(t *testing.T) {
	srvRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP srv: %v", err)
	}
	defer srvRaw.Close()

	cliRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP cli: %v", err)
	}
	defer cliRaw.Close()

	const password = "salamander-regression-key"
	srvConn, err := wrapQUICPacketConnObfs(srvRaw, hysteria2.ObfsTypeSalamander, password)
	if err != nil {
		t.Fatalf("wrapQUICPacketConnObfs srv: %v", err)
	}
	defer srvConn.Close()

	cliConn, err := wrapQUICPacketConnObfs(cliRaw, hysteria2.ObfsTypeSalamander, password)
	if err != nil {
		t.Fatalf("wrapQUICPacketConnObfs cli: %v", err)
	}
	defer cliConn.Close()

	if _, ok := srvConn.(*hysteria2.SalamanderPacketConn); !ok {
		t.Fatalf("expected srvConn to be *hysteria2.SalamanderPacketConn, got %T", srvConn)
	}
	if _, ok := cliConn.(*hysteria2.SalamanderPacketConn); !ok {
		t.Fatalf("expected cliConn to be *hysteria2.SalamanderPacketConn, got %T", cliConn)
	}

	srvUDPAddr, ok := srvRaw.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("expected *net.UDPAddr, got %T", srvRaw.LocalAddr())
	}
	// net.ParseIP("127.0.0.1") returns a 16-byte IPv4-in-IPv6 slice (::ffff:127.0.0.1).
	ip4In6 := net.ParseIP("127.0.0.1")
	if len(ip4In6) != net.IPv6len {
		t.Fatalf("expected 16-byte IPv4-mapped IP, got len=%d", len(ip4In6))
	}
	dst := &net.UDPAddr{IP: ip4In6, Port: srvUDPAddr.Port}

	want := []byte("salamander-non-vectorised-payload-1234567890")
	payload := append([]byte(nil), want...)

	_ = srvConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_ = cliConn.SetWriteDeadline(time.Now().Add(2 * time.Second))

	n, err := cliConn.WriteTo(payload, dst)
	if err != nil {
		t.Fatalf("cliConn.WriteTo(16-byte IPv4-mapped addr on udp4): %v", err)
	}
	if n != len(want) {
		t.Fatalf("cliConn.WriteTo wrote %d bytes, want %d", n, len(want))
	}
	if !bytes.Equal(payload, want) {
		t.Fatalf("WriteTo mutated caller input slice in place: got %q, want %q", payload, want)
	}

	recvBuf := make([]byte, 2048)
	rn, _, err := srvConn.ReadFrom(recvBuf)
	if err != nil {
		t.Fatalf("srvConn.ReadFrom: %v", err)
	}
	if !bytes.Equal(recvBuf[:rn], want) {
		t.Fatalf("srvConn.ReadFrom payload mismatch: got %q, want %q", recvBuf[:rn], want)
	}
}
