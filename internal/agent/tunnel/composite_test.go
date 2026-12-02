package tunnel

import (
	"context"
	"fmt"
	"testing"
	"time"

	"edgelink/internal/pkg/protocol"
)

func TestCompositeManagerSimultaneousWSSAndQUIC(t *testing.T) {
	tcpEchoAddr, _ := startTCPEchoServer(t)
	udpEchoAddr, _ := startUDPEchoServer(t)

	wssPort := freeLoopbackPort(t)
	wssLocalPort := freeLoopbackPort(t)
	quicPort := freeLoopbackUDPPort(t)
	quicLocalPort := freeLoopbackUDPPort(t)

	entryComposite := NewCompositeManager(
		NewWSSYamuxManager(Config{
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		}),
		NewQUICMuxManager(QUICConfig{
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		}),
	)
	defer func() { _ = entryComposite.Close() }()

	targetComposite := NewCompositeManager(
		NewWSSYamuxManager(Config{
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		}),
		NewQUICMuxManager(QUICConfig{
			PingInterval: 50 * time.Millisecond,
			ReconnectMin: 50 * time.Millisecond,
			ReconnectMax: 200 * time.Millisecond,
		}),
	)
	defer func() { _ = targetComposite.Close() }()

	wssEndpoint := fmt.Sprintf("ws://127.0.0.1:%d/comp-ws", wssPort)
	quicEndpoint := fmt.Sprintf("quic://127.0.0.1:%d", quicPort)

	if err := entryComposite.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:        "tun-z-wss",
			Role:      "server",
			Transport: "wss_yamux",
			Endpoint:  wssEndpoint,
			LocalPort: wssLocalPort,
			Secret:    "comp-ws-sec",
			Protocols: []string{"tcp"},
		},
		{
			ID:        "tun-a-quic",
			Role:      "server",
			Transport: "quic_mux",
			Endpoint:  quicEndpoint,
			LocalPort: quicLocalPort,
			Secret:    "comp-quic-sec",
			Protocols: []string{"udp"},
		},
	}); err != nil {
		t.Fatalf("entryComposite.Reconcile: %v", err)
	}

	if err := targetComposite.Reconcile(context.Background(), []protocol.DesiredTunnel{
		{
			ID:         "tun-z-wss",
			Role:       "client",
			Transport:  "wss_yamux",
			Endpoint:   wssEndpoint,
			TargetAddr: tcpEchoAddr,
			Secret:     "comp-ws-sec",
			Protocols:  []string{"tcp"},
		},
		{
			ID:         "tun-a-quic",
			Role:       "client",
			Transport:  "quic_mux",
			Endpoint:   quicEndpoint,
			TargetAddr: udpEchoAddr,
			Secret:     "comp-quic-sec",
			Protocols:  []string{"udp"},
		},
	}); err != nil {
		t.Fatalf("targetComposite.Reconcile: %v", err)
	}

	waitTunnelCond(t, 5*time.Second, func() bool {
		tel := targetComposite.Telemetry()
		if len(tel) != 2 {
			return false
		}
		return tel[0].ID == "tun-a-quic" && tel[0].Status == "connected" &&
			tel[1].ID == "tun-z-wss" && tel[1].Status == "connected"
	}, "composite telemetry sorted and connected")

	assertTCPEcho(t, fmt.Sprintf("127.0.0.1:%d", wssLocalPort), []byte("composite-wss-tcp"))
	assertUDPEcho(t, fmt.Sprintf("127.0.0.1:%d", quicLocalPort), []byte("composite-quic-udp"))
}
