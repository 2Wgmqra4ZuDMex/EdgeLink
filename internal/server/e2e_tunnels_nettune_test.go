//go:build e2e_phase3

package server_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sagernet/quic-go"

	"edgelink/internal/agent/client"
	"edgelink/internal/agent/coredriver"
	"edgelink/internal/agent/dnsmgr"
	"edgelink/internal/agent/nettune"
	"edgelink/internal/agent/nginx"
	"edgelink/internal/agent/tunnel"
	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/cert"
)

type e2eCustomAgentOpts struct {
	wssConfig  tunnel.Config
	quicConfig tunnel.QUICConfig
	netTune    nettune.Manager
}

type e2eCustomAgent struct {
	dir            string
	statePath      string
	singboxCfgPath string
	nginxManaged   string
	certDir        string
	stop           func()
}

func (a *e2eCustomAgent) readRawState() (map[string]any, error) {
	raw, err := os.ReadFile(a.statePath)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func (a *e2eCustomAgent) readSingboxDoc() (map[string]any, error) {
	raw, err := os.ReadFile(a.singboxCfgPath)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func e2eStartCustomEdgeAgent(
	t *testing.T,
	bins opaqueBinaries,
	serverURL, machineToken string,
	opts e2eCustomAgentOpts,
) *e2eCustomAgent {
	t.Helper()

	dir := opaqueSpaceFreeTempDir(t)
	statePath := filepath.Join(dir, "state.json")
	singboxCfgPath := filepath.Join(dir, "sing-box.json")
	certDir := filepath.Join(dir, "certs")

	nginxRoot := filepath.Join(dir, "nginx-host")
	nginxConfD := filepath.Join(nginxRoot, "conf.d")
	nginxManaged := filepath.Join(nginxRoot, "managed")
	nginxLogDir := filepath.Join(nginxRoot, "logs")
	nginxConf := filepath.Join(nginxRoot, "nginx.conf")
	if err := os.MkdirAll(nginxConfD, 0o755); err != nil {
		t.Fatalf("mkdir nginx conf.d: %v", err)
	}
	if err := os.MkdirAll(nginxLogDir, 0o755); err != nil {
		t.Fatalf("mkdir nginx logs: %v", err)
	}
	initNginx := fmt.Sprintf("events {\n    worker_connections 1024;\n}\nhttp {\n    include %s/*.conf;\n}\n", filepath.ToSlash(nginxConfD))
	if err := os.WriteFile(nginxConf, []byte(initNginx), 0o644); err != nil {
		t.Fatalf("write nginx.conf: %v", err)
	}

	unboundRoot := filepath.Join(dir, "unbound-host")
	unboundConfD := filepath.Join(unboundRoot, "unbound.conf.d")
	unboundManaged := filepath.Join(unboundConfD, "zz-edgelink.conf")
	unboundConf := filepath.Join(unboundRoot, "unbound.conf")
	if err := os.MkdirAll(unboundConfD, 0o755); err != nil {
		t.Fatalf("mkdir unbound.conf.d: %v", err)
	}

	statsSrv := opaqueStartTCPStatsServer(t)
	watchLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen singbox watchdog: %v", err)
	}

	var watchMu sync.Mutex
	var watchConns []net.Conn
	go func(ln net.Listener) {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			watchMu.Lock()
			watchConns = append(watchConns, c)
			watchMu.Unlock()
		}
	}(watchLn)

	autoInstall := false
	nginxMgr := nginx.NewHostManager(nginx.Config{
		NginxBin:       bins.legacyNginxBin,
		MainConfigPath: nginxConf,
		ConfDDir:       nginxConfD,
		ManagedDir:     nginxManaged,
		LogDir:         nginxLogDir,
		AutoInstall:    &autoInstall,
	})
	writeE2EUnboundMain(t, unboundConf, unboundConfD)
	dnsMgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
		UnboundBin:      bins.legacyNginxBin,
		MainConfigPath:  unboundConf,
		ManagedConfPath: unboundManaged,
		AutoInstall:     &autoInstall,
		ProbeFunc:       func(context.Context) error { return nil },
		Exchange:        e2eFakeDNSExchange,
	})

	wssCfg := opts.wssConfig
	if wssCfg.CertDir == "" {
		wssCfg.CertDir = certDir
	}
	if wssCfg.PingInterval <= 0 {
		wssCfg.PingInterval = 50 * time.Millisecond
	}
	if wssCfg.ReconnectMin <= 0 {
		wssCfg.ReconnectMin = 50 * time.Millisecond
	}
	if wssCfg.ReconnectMax <= 0 {
		wssCfg.ReconnectMax = 200 * time.Millisecond
	}

	quicCfg := opts.quicConfig
	if quicCfg.CertDir == "" {
		quicCfg.CertDir = certDir
	}
	if quicCfg.PingInterval <= 0 {
		quicCfg.PingInterval = 50 * time.Millisecond
	}
	if quicCfg.ReconnectMin <= 0 {
		quicCfg.ReconnectMin = 50 * time.Millisecond
	}
	if quicCfg.ReconnectMax <= 0 {
		quicCfg.ReconnectMax = 200 * time.Millisecond
	}

	tunMgr := tunnel.NewCompositeManager(
		tunnel.NewWSSYamuxManager(wssCfg),
		tunnel.NewQUICMuxManager(quicCfg),
	)

	drv := coredriver.NewProcessDriver(coredriver.Config{
		BinaryPath:       bins.singboxBin,
		ConfigPath:       singboxCfgPath,
		WorkDir:          dir,
		StatsAddr:        statsSrv.addr,
		CheckTimeout:     15 * time.Second,
		StopTimeout:      15 * time.Second,
		DebounceInterval: -1,
		ExtraEnv:         []string{"OPAQUE_SINGBOX_WATCH_ADDR=" + watchLn.Addr().String()},
	})

	cl, err := client.NewClient(client.Config{
		ServerURL:         serverURL,
		MachineToken:      machineToken,
		StatePath:         statePath,
		DataDir:           dir,
		HeartbeatInterval: 80 * time.Millisecond,
		TrafficInterval:   60 * time.Millisecond,
		ReconnectMin:      50 * time.Millisecond,
		ReconnectMax:      200 * time.Millisecond,
		Nginx:             nginxMgr,
		CertDir:           certDir,
		DNS:               dnsMgr,
		NetTune:           opts.netTune,
		Tunnel:            tunMgr,
	}, drv)
	if err != nil {
		_ = watchLn.Close()
		_ = tunMgr.Close()
		_ = drv.Stop(context.Background())
		t.Fatalf("client.NewClient: %v", err)
	}

	agentCtx, cancelAgent := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- cl.Run(agentCtx)
	}()

	var stopOnce sync.Once
	stopFn := func() {
		stopOnce.Do(func() {
			cancelAgent()
			_ = cl.Close()
			select {
			case <-runDone:
			case <-time.After(5 * time.Second):
				t.Errorf("custom edge agent Run did not exit in time")
			}
			_ = watchLn.Close()
			watchMu.Lock()
			conns := append([]net.Conn(nil), watchConns...)
			watchConns = nil
			watchMu.Unlock()
			for _, c := range conns {
				_ = c.Close()
			}
			_ = tunMgr.Close()
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if serr := drv.Stop(stopCtx); serr != nil {
				t.Errorf("custom edge agent ProcessDriver.Stop: %v", serr)
			}
		})
	}
	t.Cleanup(stopFn)

	return &e2eCustomAgent{
		dir:            dir,
		statePath:      statePath,
		singboxCfgPath: singboxCfgPath,
		nginxManaged:   nginxManaged,
		certDir:        certDir,
		stop:           stopFn,
	}
}

var e2ePairedPortCursor atomic.Uint32

func e2eBindPairedLoopbackTCPUDP(t *testing.T) (net.Listener, net.PacketConn, int) {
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
			return ln, pc, port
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
		idx := int(e2ePairedPortCursor.Add(1) - 1)
		port := basePort + ((idx * stride) % span)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		pc, uErr := net.ListenPacket("udp", addr)
		if uErr != nil {
			lastErr = uErr
			continue
		}
		ln, tErr := net.Listen("tcp", addr)
		if tErr == nil {
			return ln, pc, port
		}
		lastErr = tErr
		_ = pc.Close()
	}

	t.Fatalf("failed to allocate paired TCP+UDP loopback port: %v", lastErr)
	return nil, nil, 0
}

func e2eFreeTCPUDPPort(t *testing.T) int {
	t.Helper()
	ln, pc, port := e2eBindPairedLoopbackTCPUDP(t)
	_ = ln.Close()
	_ = pc.Close()
	return port
}

func e2eStartPairedTCPUDPEchoServer(t *testing.T) (addr string, port int) {
	t.Helper()
	ln, pc, p := e2eBindPairedLoopbackTCPUDP(t)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = pc.Close()
	}()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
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

	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		_ = pc.Close()
	})
	return fmt.Sprintf("127.0.0.1:%d", p), p
}

func e2eTryTCPEcho(addr string, payload []byte) error {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write(payload); err != nil {
		return err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("tcp echo mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
	return nil
}

func e2eAssertTCPEcho(t *testing.T, addr string, payload []byte) {
	t.Helper()
	if err := e2eTryTCPEcho(addr, payload); err != nil {
		t.Fatalf("tcp echo %s: %v", addr, err)
	}
}

func e2eAssertUDPEcho(t *testing.T, addr string, payload []byte) {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout(udp, %s): %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, len(payload)+1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("udp echo mismatch: got %d bytes, want %d bytes", n, len(payload))
	}
}

func e2eWriteFramedControl(w io.Writer, payload []byte) error {
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[2:], payload)
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return err
		}
		frame = frame[n:]
	}
	return nil
}

func e2eReadFramedControl(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	buf := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

type e2eMockLinuxSysctl struct {
	mu     sync.RWMutex
	values map[string]string
}

func newE2EMockLinuxSysctl() *e2eMockLinuxSysctl {
	return &e2eMockLinuxSysctl{
		values: map[string]string{
			"net.ipv4.tcp_available_congestion_control": "cubic reno bbr",
			"net.ipv4.tcp_congestion_control":           "cubic",
			"net.core.default_qdisc":                    "pfifo_fast",
			"net.core.rmem_max":                         "212992",
			"net.core.wmem_max":                         "212992",
			"net.ipv4.tcp_rmem":                         "4096 131072 6291456",
			"net.ipv4.tcp_wmem":                         "4096 16384 4194304",
			"net.ipv4.tcp_slow_start_after_idle":        "1",
			"net.ipv4.tcp_mtu_probing":                  "0",
			"net.ipv4.tcp_notsent_lowat":                "4294967295",
			"net.ipv4.tcp_fastopen":                     "1",
			"net.ipv4.tcp_window_scaling":               "1",
		},
	}
}

func (m *e2eMockLinuxSysctl) read(key string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.values[key]
	if !ok {
		return "", fmt.Errorf("sysctl key %q not found", key)
	}
	return v, nil
}

func (m *e2eMockLinuxSysctl) exec(_ context.Context, bin string, args ...string) (string, error) {
	switch bin {
	case "modprobe":
		return "", nil
	case "sysctl":
		if len(args) == 2 && args[0] == "-p" {
			raw, err := os.ReadFile(args[1])
			if err != nil {
				return "", err
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			sc := bufio.NewScanner(bytes.NewReader(raw))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				parts := strings.SplitN(line, "=", 2)
				if len(parts) != 2 {
					continue
				}
				m.values[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
			}
			return "", nil
		}
		if len(args) == 2 && args[0] == "-w" {
			parts := strings.SplitN(args[1], "=", 2)
			if len(parts) == 2 {
				m.mu.Lock()
				m.values[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
				m.mu.Unlock()
			}
			return "", nil
		}
		if len(args) == 1 && args[0] == "--system" {
			return "", nil
		}
	}
	return "", fmt.Errorf("unexpected command %s %v", bin, args)
}

func TestOpaqueE2ETunnelsAndNetTune(t *testing.T) {
	bins := opaqueBuildBinaries(t)

	t.Run("Subtest1_WSSYamux_BehindNginx443_ChromeUTLS_TCPAndUDP", func(t *testing.T) {
		const proxyDomain = "tun-proxy.example.com"
		const wsPath = "/el-tun-nginx443"

		issuedCert, err := cert.GenerateSelfSigned([]string{proxyDomain, "127.0.0.1"}, 30)
		if err != nil {
			t.Fatalf("GenerateSelfSigned: %v", err)
		}
		tlsCert, err := tls.X509KeyPair([]byte(issuedCert.CertPEM), []byte(issuedCert.KeyPEM))
		if err != nil {
			t.Fatalf("X509KeyPair: %v", err)
		}
		certPool := x509.NewCertPool()
		if !certPool.AppendCertsFromPEM([]byte(issuedCert.CertPEM)) {
			t.Fatal("AppendCertsFromPEM failed")
		}

		entryBindPort := opaqueFreeTCPPort(t)
		entryBindAddr := fmt.Sprintf("127.0.0.1:%d", entryBindPort)
		backendURL, _ := url.Parse("http://" + entryBindAddr)
		rp := httputil.NewSingleHostReverseProxy(backendURL)

		var proxyHits atomic.Int32
		proxySrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != wsPath {
				http.NotFound(w, r)
				return
			}
			proxyHits.Add(1)
			rp.ServeHTTP(w, r)
		}))
		proxySrv.EnableHTTP2 = true
		proxySrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			NextProtos:   []string{"h2", "http/1.1"},
		}
		proxySrv.StartTLS()
		defer proxySrv.Close()

		proxyAddr := proxySrv.Listener.Addr().String()
		_, proxyPortStr, err := net.SplitHostPort(proxyAddr)
		if err != nil {
			t.Fatalf("SplitHostPort(proxyAddr): %v", err)
		}

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		entryMach, entryTok := srv.createMachine("e2e-wss-entry", "US", "203.0.113.10", "public", "nginx_stream_sni", "system", false)
		targetMach, targetTok := srv.createMachine("e2e-wss-target", "CN", "", "nat_reverse", "singbox_direct", "system", false)

		var createdCert map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates"), map[string]any{
			"domains":       []string{proxyDomain},
			"acme_provider": "manual",
			"cert_pem":      issuedCert.CertPEM,
			"key_pem":       issuedCert.KeyPEM,
		}, true, http.StatusCreated, &createdCert)
		certID, _ := createdCert["id"].(string)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/nginx-configs"), map[string]any{
			"machine_id":    entryMach.ID,
			"kind":          "http_site",
			"name":          "tun-decoy.conf",
			"domains":       []string{proxyDomain},
			"listen_ports":  []int{443},
			"certificate_id": certID,
			"template_id":   "http_decoy",
			"template_vars": map[string]any{"upstream_url": "https://example.org"},
			"enabled":       true,
		}, true, http.StatusCreated, nil)

		targetDialer := *websocket.DefaultDialer
		targetDialer.HandshakeTimeout = 5 * time.Second
		targetDialer.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.EqualFold(addr, net.JoinHostPort(proxyDomain, proxyPortStr)) {
				addr = proxyAddr
			}
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		}

		entryAg := e2eStartCustomEdgeAgent(t, bins, srv.baseURL, entryTok, e2eCustomAgentOpts{})
		_ = e2eStartCustomEdgeAgent(t, bins, srv.baseURL, targetTok, e2eCustomAgentOpts{
			wssConfig: tunnel.Config{
				Dialer:    &targetDialer,
				TLSConfig: &tls.Config{RootCAs: certPool},
			},
		})
		srv.waitMachineOnline(entryMach.ID)
		srv.waitMachineOnline(targetMach.ID)

		_, targetEchoPort := e2eStartPairedTCPUDPEchoServer(t)
		targetInb := srv.createVLESSInbound(targetMach.ID, "nat-vless-hy2-style", targetEchoPort, "none", nil)

		entryLocalPort := e2eFreeTCPUDPPort(t)
		var tun domain.ReverseTunnel
		srv.doJSON(http.MethodPost, srv.apiPath("/api/reverse-tunnels"), map[string]any{
			"name":                  "wss-behind-nginx443",
			"entry_machine_id":      entryMach.ID,
			"target_machine_id":     targetMach.ID,
			"transport":             "wss_yamux",
			"entry_listen_endpoint": fmt.Sprintf("wss://%s:%s%s", proxyDomain, proxyPortStr, wsPath),
			"entry_bind_addr":       entryBindAddr,
			"entry_local_port":      entryLocalPort,
			"target_inbound_id":     targetInb.ID,
			"protocols":             "tcp_udp",
			"tls_fingerprint":       "chrome",
			"enabled":               true,
		}, true, http.StatusCreated, &tun)

		srv.waitMachineConverged(entryMach.ID)
		srv.waitMachineConverged(targetMach.ID)

		// Verify compiled Nginx HTTP site contains auto-injected tunnel location block.
		confBytes, err := os.ReadFile(filepath.Join(entryAg.nginxManaged, "http", "tun-decoy.conf"))
		if err != nil {
			t.Fatalf("read compiled nginx config: %v", err)
		}
		confText := string(confBytes)
		if !strings.Contains(confText, "location = "+wsPath) || !strings.Contains(confText, "proxy_pass http://"+entryBindAddr+";") {
			t.Fatalf("expected auto-injected location = %s and proxy_pass http://%s; in compiled Nginx site:\n%s", wsPath, entryBindAddr, confText)
		}

		opaqueWaitUntil(t, 15*time.Second, func() bool {
			var cur domain.ReverseTunnel
			st, _, body := srv.doReq(http.MethodGet, srv.apiPath("/api/reverse-tunnels/"+tun.ID), nil, true)
			if st != http.StatusOK || json.Unmarshal(body, &cur) != nil {
				return false
			}
			return cur.Status == "connected" && cur.LatencyMS >= 0
		}, "wss_yamux behind Nginx-443 connected with latency_ms >= 0")

		if proxyHits.Load() < 1 {
			t.Fatalf("expected simulated Nginx-443 TLS reverse proxy to receive WebSocket upgrade, got %d hits", proxyHits.Load())
		}

		localAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
		e2eAssertTCPEcho(t, localAddr, []byte("vless-style-tcp-over-wss-nginx443"))
		e2eAssertUDPEcho(t, localAddr, []byte("hysteria2-style-udp-over-wss-nginx443"))
	})

	t.Run("Subtest2_QUICMux_ALPN_TCP_UDPDatagram_OversizedFallback_ReplayNonce", func(t *testing.T) {
		issuedCert, err := cert.GenerateSelfSigned([]string{"127.0.0.1"}, 30)
		if err != nil {
			t.Fatalf("GenerateSelfSigned: %v", err)
		}
		certPool := x509.NewCertPool()
		if !certPool.AppendCertsFromPEM([]byte(issuedCert.CertPEM)) {
			t.Fatal("AppendCertsFromPEM failed")
		}

		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		entryMach, entryTok := srv.createMachine("e2e-quic-entry", "US", "203.0.113.20", "public", "singbox_direct", "system", false)
		targetMach, targetTok := srv.createMachine("e2e-quic-target", "CN", "", "nat_reverse", "singbox_direct", "system", false)

		var createdCert map[string]any
		srv.doJSON(http.MethodPost, srv.apiPath("/api/certificates"), map[string]any{
			"domains":       []string{"127.0.0.1"},
			"acme_provider": "manual",
			"cert_pem":      issuedCert.CertPEM,
			"key_pem":       issuedCert.KeyPEM,
		}, true, http.StatusCreated, &createdCert)
		certID, _ := createdCert["id"].(string)

		entryAg := e2eStartCustomEdgeAgent(t, bins, srv.baseURL, entryTok, e2eCustomAgentOpts{})
		_ = e2eStartCustomEdgeAgent(t, bins, srv.baseURL, targetTok, e2eCustomAgentOpts{
			quicConfig: tunnel.QUICConfig{
				TLSConfig: &tls.Config{RootCAs: certPool},
			},
		})
		srv.waitMachineOnline(entryMach.ID)
		srv.waitMachineOnline(targetMach.ID)

		_, targetEchoPort := e2eStartPairedTCPUDPEchoServer(t)
		targetInb := srv.createVLESSInbound(targetMach.ID, "nat-quic-target-in", targetEchoPort, "none", nil)

		quicPort := opaqueFreeUDPPort(t)
		entryLocalPort := e2eFreeTCPUDPPort(t)
		quicListenAddr := fmt.Sprintf("127.0.0.1:%d", quicPort)

		var tun domain.ReverseTunnel
		srv.doJSON(http.MethodPost, srv.apiPath("/api/reverse-tunnels"), map[string]any{
			"name":                  "e2e-quic-mux",
			"entry_machine_id":      entryMach.ID,
			"target_machine_id":     targetMach.ID,
			"transport":             "quic_mux",
			"entry_listen_endpoint": "quic://" + quicListenAddr,
			"entry_bind_addr":       quicListenAddr,
			"entry_local_port":      entryLocalPort,
			"target_inbound_id":     targetInb.ID,
			"certificate_id":        certID,
			"protocols":             "tcp_udp",
			"enabled":               true,
		}, true, http.StatusCreated, &tun)

		srv.waitMachineConverged(entryMach.ID)
		srv.waitMachineConverged(targetMach.ID)

		opaqueWaitUntil(t, 15*time.Second, func() bool {
			var cur domain.ReverseTunnel
			st, _, body := srv.doReq(http.MethodGet, srv.apiPath("/api/reverse-tunnels/"+tun.ID), nil, true)
			if st != http.StatusOK || json.Unmarshal(body, &cur) != nil {
				return false
			}
			return cur.Status == "connected" && cur.LatencyMS >= 0
		}, "quic_mux connected with latency_ms >= 0")

		localAddr := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)
		// 1. TCP stream over quic_mux.
		e2eAssertTCPEcho(t, localAddr, []byte("quic-mux-tcp-stream-echo"))
		// 2. Small RFC 9221 UDP datagram over quic_mux.
		e2eAssertUDPEcho(t, localAddr, []byte("quic-mux-rfc9221-udp-datagram"))
		// 3. Oversized 4096-byte UDP payload (> QUIC datagram MTU) -> automatic QUIC-stream fallback.
		oversized := make([]byte, 4096)
		if _, err := rand.Read(oversized); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		e2eAssertUDPEcho(t, localAddr, oversized)

		// 4. Verify native TLS 1.3 + ALPN "h3" + RFC 9221 datagram support + replay-nonce rejection.
		rawState, err := entryAg.readRawState()
		if err != nil {
			t.Fatalf("read entry state.json: %v", err)
		}
		tuns, _ := rawState["tunnels"].([]any)
		if len(tuns) != 1 {
			t.Fatalf("expected 1 persisted tunnel in entry state.json, got %#v", rawState["tunnels"])
		}
		tunMap, _ := tuns[0].(map[string]any)
		secret, _ := tunMap["secret"].(string)
		if secret == "" {
			t.Fatal("missing tunnel secret in persisted state.json")
		}

		// Wrong ALPN must fail TLS handshake.
		badALPNDialCtx, badALPNCancel := context.WithTimeout(context.Background(), 2*time.Second)
		if _, bErr := quic.DialAddr(badALPNDialCtx, quicListenAddr, &tls.Config{
			ServerName: "127.0.0.1",
			RootCAs:    certPool,
			NextProtos: []string{"http/1.1"},
			MinVersion: tls.VersionTLS13,
		}, &quic.Config{EnableDatagrams: true}); bErr == nil {
			badALPNCancel()
			t.Fatal("expected QUIC dial with non-h3 ALPN to fail")
		}
		badALPNCancel()

		nowTS := time.Now().UTC().Unix()
		replayNonce := "e2e-quic-replay-nonce-1"
		authPayload := map[string]any{
			"type":      "auth",
			"tunnel_id": tun.ID,
			"ts":        nowTS,
			"nonce":     replayNonce,
			"sig":       crypto.ComputeHMACSHA256Hex(secret, fmt.Sprintf("%s\n%d\n%s", tun.ID, nowTS, replayNonce)),
		}
		authRaw, _ := json.Marshal(authPayload)

		// First auth succeeds over TLS 1.3 ALPN "h3" with datagrams enabled.
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 4*time.Second)
		qConn, err := quic.DialAddr(probeCtx, quicListenAddr, &tls.Config{
			ServerName: "127.0.0.1",
			RootCAs:    certPool,
			NextProtos: []string{"h3"},
			MinVersion: tls.VersionTLS13,
		}, &quic.Config{EnableDatagrams: true})
		if err != nil {
			probeCancel()
			t.Fatalf("probe quic.DialAddr: %v", err)
		}
		cs := qConn.ConnectionState()
		if cs.TLS.Version != tls.VersionTLS13 || cs.TLS.NegotiatedProtocol != "h3" || !cs.SupportsDatagrams.Remote || !cs.SupportsDatagrams.Local {
			_ = qConn.CloseWithError(0, "bad-tls")
			probeCancel()
			t.Fatalf("unexpected QUIC TLS/datagram state: version=0x%x alpn=%q datagrams=%+v",
				cs.TLS.Version, cs.TLS.NegotiatedProtocol, cs.SupportsDatagrams)
		}
		st, err := qConn.OpenStreamSync(probeCtx)
		if err != nil {
			_ = qConn.CloseWithError(0, "stream-err")
			probeCancel()
			t.Fatalf("OpenStreamSync: %v", err)
		}
		if err := e2eWriteFramedControl(st, authRaw); err != nil {
			_ = qConn.CloseWithError(0, "write-err")
			probeCancel()
			t.Fatalf("write auth frame: %v", err)
		}
		respBytes, err := e2eReadFramedControl(st)
		if err != nil {
			_ = qConn.CloseWithError(0, "read-err")
			probeCancel()
			t.Fatalf("read auth_ok: %v", err)
		}
		var authResp map[string]any
		if err := json.Unmarshal(respBytes, &authResp); err != nil || authResp["type"] != "auth_ok" {
			_ = qConn.CloseWithError(0, "bad-resp")
			probeCancel()
			t.Fatalf("expected auth_ok, got %s (err=%v)", string(respBytes), err)
		}
		_ = qConn.CloseWithError(0, "probe-done")
		probeCancel()

		// Replay exact same nonce -> Entry MUST reject!
		replayCtx, replayCancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer replayCancel()
		rConn, err := quic.DialAddr(replayCtx, quicListenAddr, &tls.Config{
			ServerName: "127.0.0.1",
			RootCAs:    certPool,
			NextProtos: []string{"h3"},
			MinVersion: tls.VersionTLS13,
		}, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatalf("replay DialAddr: %v", err)
		}
		defer rConn.CloseWithError(0, "replay-done")
		rStream, err := rConn.OpenStreamSync(replayCtx)
		if err != nil {
			t.Fatalf("replay OpenStreamSync: %v", err)
		}
		if err := e2eWriteFramedControl(rStream, authRaw); err != nil {
			t.Fatalf("replay write auth: %v", err)
		}
		if respRaw, rErr := e2eReadFramedControl(rStream); rErr == nil {
			var rMsg map[string]any
			if json.Unmarshal(respRaw, &rMsg) == nil && rMsg["type"] == "auth_ok" {
				t.Fatal("expected replayed QUIC nonce to be rejected, got auth_ok")
			}
		}
		select {
		case <-rConn.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("expected Entry to close replayed QUIC connection")
		}

		// Target agent reconnects automatically and resumes forwarding.
		opaqueWaitUntil(t, 10*time.Second, func() bool {
			var cur domain.ReverseTunnel
			st, _, body := srv.doReq(http.MethodGet, srv.apiPath("/api/reverse-tunnels/"+tun.ID), nil, true)
			if st != http.StatusOK || json.Unmarshal(body, &cur) != nil || cur.Status != "connected" {
				return false
			}
			return e2eTryTCPEcho(localAddr, []byte("quic-mux-post-probe-tcp")) == nil
		}, "quic_mux reconnected and forwarded post-probe TCP echo")
	})

	t.Run("Subtest3_MachineNetTuneTransitions_And_LiveTelemetry", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		mach, tok := srv.createMachine("e2e-nettune-node", "US", "203.0.113.30", "public", "singbox_direct", "system", false)
		ntDir := opaqueSpaceFreeTempDir(t)
		confPath := filepath.Join(ntDir, "99-edgelink-net-tune.conf")
		modPath := filepath.Join(ntDir, "edgelink-bbr.conf")
		mockSysctl := newE2EMockLinuxSysctl()

		ntMgr := nettune.NewHostManager(nettune.Config{
			GOOS:            "linux",
			ConfPath:        confPath,
			ModulesConfPath: modPath,
			StateDir:        ntDir,
			MemTotalReader: func() (uint64, error) {
				return 1024 * 1024 * 1024, nil // 1 GiB -> 16 MiB tier (16777216)
			},
			SysctlReader: mockSysctl.read,
			ExecRunner:   mockSysctl.exec,
		})

		_ = e2eStartCustomEdgeAgent(t, bins, srv.baseURL, tok, e2eCustomAgentOpts{
			netTune: ntMgr,
		})
		srv.waitMachineOnline(mach.ID)
		srv.waitMachineConverged(mach.ID)

		waitTelemetry := func(wantProfile, wantCC, wantQdisc string, wantRmem int64) {
			t.Helper()
			opaqueWaitUntil(t, 12*time.Second, func() bool {
				st, _, body := srv.doReq(http.MethodGet, srv.apiPath("/api/machines/"+mach.ID), nil, true)
				if st != http.StatusOK {
					return false
				}
				var m domain.Machine
				if json.Unmarshal(body, &m) != nil || strings.TrimSpace(m.TelemetryJSON) == "" {
					return false
				}
				var tel protocol.HeartbeatTelemetryPayload
				if json.Unmarshal([]byte(m.TelemetryJSON), &tel) != nil {
					return false
				}
				return tel.NetTuneProfile == wantProfile &&
					tel.NetTuneCC == wantCC &&
					tel.NetTuneQdisc == wantQdisc &&
					tel.NetTuneRmemMax == wantRmem
			}, fmt.Sprintf("telemetry net_tune_profile=%s cc=%s qdisc=%s rmem_max=%d", wantProfile, wantCC, wantQdisc, wantRmem))
		}

		// 1. Initial state: off
		waitTelemetry("off", "cubic", "pfifo_fast", 212992)

		// 2. off -> bbr_fq
		srv.doJSON(http.MethodPut, srv.apiPath("/api/machines/"+mach.ID), map[string]any{
			"net_tune_profile": "bbr_fq",
		}, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)
		waitTelemetry("bbr_fq", "bbr", "fq", 16777216)
		rawFQ, err := os.ReadFile(confPath)
		if err != nil || !strings.Contains(string(rawFQ), "net.core.default_qdisc = fq") {
			t.Fatalf("expected fq sysctl drop-in on disk, err=%v content=%s", err, string(rawFQ))
		}

		// 3. bbr_fq -> bbr_cake
		srv.doJSON(http.MethodPut, srv.apiPath("/api/machines/"+mach.ID), map[string]any{
			"net_tune_profile": "bbr_cake",
		}, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)
		waitTelemetry("bbr_cake", "bbr", "cake", 16777216)
		rawCake, err := os.ReadFile(confPath)
		if err != nil || !strings.Contains(string(rawCake), "net.core.default_qdisc = cake") {
			t.Fatalf("expected cake sysctl drop-in on disk, err=%v content=%s", err, string(rawCake))
		}

		// 4. bbr_cake -> off (restores pre-EdgeLink baseline and removes managed drop-in files)
		srv.doJSON(http.MethodPut, srv.apiPath("/api/machines/"+mach.ID), map[string]any{
			"net_tune_profile": "off",
		}, true, http.StatusOK, nil)
		srv.waitMachineConverged(mach.ID)
		waitTelemetry("off", "cubic", "pfifo_fast", 212992)
		if _, err := os.Stat(confPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed after reverting to off, stat err=%v", confPath, err)
		}
		if _, err := os.Stat(modPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed after reverting to off, stat err=%v", modPath, err)
		}
	})

	t.Run("Subtest4_ReverseTunnelRelayChain_NATHysteria2NilCert_TLSInsecureAndNonBilledRelayUser", func(t *testing.T) {
		srv := opaqueStartServer(t, bins)
		srv.bootstrapAdmin()

		entryMach, entryTok := srv.createMachine("e2e-hy2-entry", "US", "203.0.113.40", "public", "singbox_direct", "system", false)
		targetMach, targetTok := srv.createMachine("e2e-hy2-target", "CN", "", "nat_reverse", "singbox_direct", "system", false)

		entryAg := e2eStartCustomEdgeAgent(t, bins, srv.baseURL, entryTok, e2eCustomAgentOpts{})
		targetAg := e2eStartCustomEdgeAgent(t, bins, srv.baseURL, targetTok, e2eCustomAgentOpts{})
		srv.waitMachineOnline(entryMach.ID)
		srv.waitMachineOnline(targetMach.ID)

		var hy2Inb domain.Inbound
		srv.doJSON(http.MethodPost, srv.apiPath("/api/inbounds"), map[string]any{
			"machine_id":    targetMach.ID,
			"tag":           "nat-hy2-nilcert",
			"protocol":      "hysteria2",
			"listen":        "127.0.0.1",
			"listen_port":   24843,
			"tls_mode":      "acme_cert",
			"settings_json": `{}`,
			"enabled":       true,
		}, true, http.StatusCreated, &hy2Inb)

		quicPort := opaqueFreeUDPPort(t)
		entryLocalPort := e2eFreeTCPUDPPort(t)
		quicAddr := fmt.Sprintf("127.0.0.1:%d", quicPort)

		var tun domain.ReverseTunnel
		srv.doJSON(http.MethodPost, srv.apiPath("/api/reverse-tunnels"), map[string]any{
			"name":                  "hy2-nat-quic-tun",
			"entry_machine_id":      entryMach.ID,
			"target_machine_id":     targetMach.ID,
			"transport":             "quic_mux",
			"entry_listen_endpoint": "quic://" + quicAddr,
			"entry_bind_addr":       quicAddr,
			"entry_local_port":      entryLocalPort,
			"target_inbound_id":     hy2Inb.ID,
			"enabled":               true,
		}, true, http.StatusCreated, &tun)

		srv.doJSON(http.MethodPost, srv.apiPath("/api/chains/provision"), map[string]any{
			"mode":              "reverse_tunnel",
			"entry_machine_id":  entryMach.ID,
			"reverse_tunnel_id": tun.ID,
			"outbound_type":     "hysteria2",
			"rule_set":          []string{"geosite-cn"},
		}, true, http.StatusCreated, nil)

		srv.waitMachineConverged(entryMach.ID)
		srv.waitMachineConverged(targetMach.ID)

		// 1. Verify Entry's compiled sing-box.json has hysteria2 outbound pointing to 127.0.0.1:entryLocalPort with tls.insecure=true.
		entrySB, err := entryAg.readSingboxDoc()
		if err != nil {
			t.Fatalf("read entry sing-box.json: %v", err)
		}
		outbounds, _ := entrySB["outbounds"].([]any)
		var foundHy2Out map[string]any
		for _, item := range outbounds {
			ob, _ := item.(map[string]any)
			if ob != nil && ob["type"] == "hysteria2" {
				foundHy2Out = ob
				break
			}
		}
		if foundHy2Out == nil {
			t.Fatalf("expected hysteria2 outbound in entry sing-box.json, got %#v", outbounds)
		}
		if foundHy2Out["server"] != "127.0.0.1" {
			t.Fatalf("expected hysteria2 outbound server=127.0.0.1, got %v", foundHy2Out["server"])
		}
		if pNum, ok := foundHy2Out["server_port"].(float64); !ok || int(pNum) != entryLocalPort {
			t.Fatalf("expected hysteria2 outbound server_port=%d, got %v", entryLocalPort, foundHy2Out["server_port"])
		}
		tlsObj, _ := foundHy2Out["tls"].(map[string]any)
		if tlsObj == nil || tlsObj["enabled"] != true || tlsObj["insecure"] != true {
			t.Fatalf("expected tls.enabled=true and tls.insecure=true for nil-cert NAT hysteria2 relay, got %#v", tlsObj)
		}

		// 2. Verify Target's compiled sing-box.json includes the injected relay user on the hysteria2 inbound
		//    and excludes it from experimental.v2ray_api.stats.users (preventing double traffic billing).
		targetSB, err := targetAg.readSingboxDoc()
		if err != nil {
			t.Fatalf("read target sing-box.json: %v", err)
		}
		inbounds, _ := targetSB["inbounds"].([]any)
		var hy2Users []any
		for _, item := range inbounds {
			inb, _ := item.(map[string]any)
			if inb != nil && inb["tag"] == "nat-hy2-nilcert" {
				hy2Users, _ = inb["users"].([]any)
				break
			}
		}
		if len(hy2Users) != 1 {
			t.Fatalf("expected 1 injected relay user on nat-hy2-nilcert inbound, got %#v", inbounds)
		}
		relayUser, _ := hy2Users[0].(map[string]any)
		relayName, _ := relayUser["name"].(string)
		if relayName == "" {
			t.Fatalf("expected non-empty relay user name, got %#v", relayUser)
		}

		expMap, _ := targetSB["experimental"].(map[string]any)
		v2Map, _ := expMap["v2ray_api"].(map[string]any)
		statsMap, _ := v2Map["stats"].(map[string]any)
		var statsUsers []string
		if rawStatsUsers, ok := statsMap["users"].([]any); ok {
			for _, u := range rawStatsUsers {
				if s, ok := u.(string); ok {
					statsUsers = append(statsUsers, s)
				}
			}
		}
		if slices.Contains(statsUsers, "nat-hy2-nilcert::"+relayName) || slices.Contains(statsUsers, relayName) {
			t.Fatalf("relay user %q must NOT be billed in v2ray_api.stats.users: %#v", relayName, statsUsers)
		}

		// Ensure unused import check stays satisfied if strconv is not otherwise referenced.
		_ = strconv.Itoa
	})
}
