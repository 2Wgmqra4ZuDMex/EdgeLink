package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/porthop"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/store/sqlite"
)

func reportAgentVersion(t *testing.T, st *sqlite.Store, machine domain.Machine, version string) {
	t.Helper()
	if err := st.UpdateMachineCapabilitiesAndStatus(context.Background(), machine.ID, fmt.Sprintf(`{"agent_version":%q}`, version), domain.MachineStatusOnline, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func connectSalamanderTestAgent(t *testing.T, tsURL string, st *sqlite.Store, machine domain.Machine, version string) *websocket.Conn {
	t.Helper()
	ctx := context.Background()
	stored, err := st.GetMachine(ctx, machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	credential := "test-salamander-" + machine.ID
	stored.TokenHash = crypto.HashToken(credential)
	if err := st.UpdateMachine(ctx, stored); err != nil {
		t.Fatal(err)
	}
	return connectTestAgentVersion(t, tsURL, machine.ID, credential, version)
}

func reportSalamanderReady(t *testing.T, srv *Server, st *sqlite.Store, machines ...domain.Machine) {
	t.Helper()
	server := httptest.NewServer(srv)
	t.Cleanup(server.Close)
	for _, machine := range machines {
		ws := connectSalamanderTestAgent(t, server.URL, st, machine, "edgelink-agent/v0.6.3")
		_ = ws.SetReadDeadline(time.Time{})
		go func() {
			for {
				if _, _, err := ws.ReadMessage(); err != nil {
					return
				}
			}
		}()
	}
}

func TestReverseTunnelAPI_SalamanderRequiresBothAgents(t *testing.T) {
	srv, st, _, token := newNATTestEnv(t, nil)
	auth := map[string]string{"Authorization": "Bearer " + token}
	path := srv.AdminPath() + "/api/reverse-tunnels"
	entry := createNATTestMachine(t, srv, auth, "Entry-Version", "203.0.113.30", "public")
	target := createNATTestMachine(t, srv, auth, "Target-Version", "", "nat_reverse")
	payload := map[string]any{
		"name": "version-gate", "entry_machine_id": entry.ID, "target_machine_id": target.ID,
		"transport": "quic_mux", "entry_listen_endpoint": "quic://203.0.113.30:24443",
		"auto_create_target_inbound": true, "obfs_type": "salamander", "obfs_password": "fixture",
	}
	for _, versions := range [][2]string{{"", "dev"}, {"v0.6.2", "v0.6.3"}, {"edgelink-agent/v0.6.4", "v0.6.2"}} {
		reportAgentVersion(t, st, entry, versions[0])
		reportAgentVersion(t, st, target, versions[1])
		if rec := doReq(t, srv, http.MethodPost, path, payload, auth); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Salamander requires both") {
			t.Fatalf("mixed versions %v: status %d, want clear 400", versions, rec.Code)
		}
	}
	payload["enabled"] = false
	rec := doReq(t, srv, http.MethodPost, path, payload, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("disabled draft status = %d", rec.Code)
	}
	var result reverseTunnelCreateResponse
	mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &result)
	update := path + "/" + result.ID
	if rec := doReq(t, srv, http.MethodPut, update, map[string]any{"enabled": true}, auth); rec.Code != http.StatusBadRequest {
		t.Fatalf("enabled with an older agent: status %d", rec.Code)
	}
	reportSalamanderReady(t, srv, st, entry, target)
	if rec := doReq(t, srv, http.MethodPut, update, map[string]any{"enabled": true}, auth); rec.Code != http.StatusOK {
		t.Fatalf("enabled with both supported agents: status %d", rec.Code)
	}
}

func TestReverseTunnelAPI_SalamanderOfflineAndDowngradedReconnect(t *testing.T) {
	srv, st, hub, token := newNATTestEnv(t, nil)
	auth := map[string]string{"Authorization": "Bearer " + token}
	path := srv.AdminPath() + "/api/reverse-tunnels"
	entry := createNATTestMachine(t, srv, auth, "Entry-Live-Gate", "203.0.113.30", "public")
	target := createNATTestMachine(t, srv, auth, "Target-Live-Gate", "", "nat_reverse")
	server := httptest.NewServer(srv)
	t.Cleanup(server.Close)
	entryWS := connectSalamanderTestAgent(t, server.URL, st, entry, "v0.6.3")
	targetWS := connectSalamanderTestAgent(t, server.URL, st, target, "v0.6.4")
	payload := map[string]any{
		"name": "live-salamander", "entry_machine_id": entry.ID, "target_machine_id": target.ID,
		"transport": "quic_mux", "entry_listen_endpoint": "quic://203.0.113.30:24443",
		"auto_create_target_inbound": true, "obfs_type": "salamander", "obfs_password": "fixture",
	}
	rec := doReq(t, srv, http.MethodPost, path, payload, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create while both supported agents are online: status %d", rec.Code)
	}
	var created reverseTunnelCreateResponse
	mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &created)
	awaitState := func(ws *websocket.Conn, wantTunnel bool) {
		t.Helper()
		_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
		for {
			_, frame, err := ws.ReadMessage()
			if err != nil {
				t.Fatalf("waiting for desired state, tunnel present=%v: %v", wantTunnel, err)
			}
			env, err := protocol.DecodeEnvelope(frame)
			if err != nil || env.Type != protocol.TypeSyncDesiredState {
				continue
			}
			state, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, tun := range state.Tunnels {
				if tun.ID == created.ID {
					found = true
					if tun.ObfsType != "salamander" {
						t.Fatal("the tunnel was silently downgraded")
					}
				}
			}
			if found == wantTunnel && state.DesiredVersion > 1 {
				return
			}
		}
	}
	awaitState(entryWS, true)
	awaitState(targetWS, true)
	update := path + "/" + created.ID
	assertBlocked := func(wantReason string) {
		t.Helper()
		detail := doReq(t, srv, http.MethodGet, update, nil, auth)
		if detail.Code != http.StatusOK {
			t.Fatalf("get tunnel: status %d", detail.Code)
		}
		var blocked domain.ReverseTunnel
		mustUnmarshalPortConflictJSON(t, detail.Body.Bytes(), &blocked)
		if blocked.Status != "error" || !blocked.Enabled || blocked.ObfsType != domain.TunnelObfsSalamander {
			t.Fatal("expected a visible error while preserving saved obfuscation settings")
		}
		if blocked.StatusReason != wantReason {
			t.Errorf("tunnel reason = %q, want %q", blocked.StatusReason, wantReason)
		}
		list := doReq(t, srv, http.MethodGet, path, nil, auth)
		if list.Code != http.StatusOK {
			t.Fatalf("list tunnels: status %d", list.Code)
		}
		var items []domain.ReverseTunnel
		mustUnmarshalPortConflictJSON(t, list.Body.Bytes(), &items)
		if len(items) != 1 || items[0].ID != created.ID || items[0].StatusReason != wantReason {
			t.Error("expected the tunnel list to report the same reason as the detail")
		}
	}
	_ = targetWS.Close()
	deadline := time.Now().Add(10 * time.Second)
	for hub.IsMachineConnected(target.ID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	// A stale, persisted supported version must never authorize enabling the tunnel.
	reportAgentVersion(t, st, target, "v0.6.4")
	assertBlocked("有边缘节点离线，中心暂不下发此隧道。边缘可能仍在使用旧配置，应用不含此隧道的配置后才会撤下。")
	if rec := doReq(t, srv, http.MethodPut, update, map[string]any{"enabled": true}, auth); rec.Code != http.StatusBadRequest {
		t.Fatalf("offline agent with cached supported version: status %d", rec.Code)
	}
	oldWS := connectSalamanderTestAgent(t, server.URL, st, target, "v0.6.2")
	awaitState(oldWS, false)
	awaitState(entryWS, false)
	assertBlocked("边缘版本不符合要求（两端均须为 v0.6.3 或更新的正式版），中心暂不下发此隧道。边缘可能仍在使用旧配置，应用不含此隧道的配置后才会撤下。")
	newWS := connectSalamanderTestAgent(t, server.URL, st, target, "edgelink-agent/v0.6.4")
	awaitState(newWS, true)
	awaitState(entryWS, true)
}

func TestPortConflicts_QUICSocketVsLoopbackForwarding(t *testing.T) {
	public := domain.ReverseTunnel{ID: "public", EntryMachineID: "entry", Enabled: true, Transport: domain.TunnelTransportQUICMux, Protocols: domain.TunnelProtocolUDP, EntryBindAddr: "0.0.0.0:29443", EntryLocalPort: 18443}
	forward := domain.ReverseTunnel{ID: "forward", EntryMachineID: "entry", Enabled: true, Transport: domain.TunnelTransportWSSYamux, Protocols: domain.TunnelProtocolUDP, EntryLocalPort: 29443}
	self := public
	self.EntryLocalPort = 29443
	if err := checkTunnelPortConflicts(nil, nil, &self, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("same tunnel = %v, want conflict", err)
	}
	for _, pair := range [][2]domain.ReverseTunnel{{public, forward}, {forward, public}} {
		if err := checkTunnelPortConflicts(nil, pair[1:], &pair[0], ""); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("%s versus %s = %v, want conflict", pair[0].ID, pair[1].ID, err)
		}
	}
	forward.Protocols = domain.TunnelProtocolTCP
	if err := checkTunnelPortConflicts(nil, []domain.ReverseTunnel{forward}, &public, ""); err != nil {
		t.Fatalf("TCP forwarding can coexist with UDP public listener: %v", err)
	}
	independent := public
	independent.ID = "other"
	independent.EntryLocalPort++
	independent.ObfsType = domain.TunnelObfsSalamander
	independent.EntryBindAddr = "203.0.113.20:29443"
	public.EntryBindAddr = "203.0.113.21:29443"
	if err := checkTunnelPortConflicts(nil, []domain.ReverseTunnel{independent}, &public, ""); err != nil {
		t.Fatalf("distinct listener IPs should allow distinct obfuscation: %v", err)
	}
	public.EntryBindAddr = independent.EntryBindAddr
	if err := checkTunnelPortConflicts(nil, []domain.ReverseTunnel{independent}, &public, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("shared socket parity = %v, want conflict", err)
	}
	public.EntryBindAddr = "LOCALHOST.:29443"
	independent.EntryBindAddr = "127.0.0.1:29443"
	if err := checkTunnelPortConflicts(nil, []domain.ReverseTunnel{independent}, &public, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("localhost and IPv4 loopback must share obfuscation parity: %v", err)
	}
	public.EntryBindAddr = "0.0.0.0:29443"
	independent.EntryBindAddr = "[::1]:29443"
	if err := checkTunnelPortConflicts(nil, []domain.ReverseTunnel{independent}, &public, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("dual-stack wildcard overlap = %v, want conflict", err)
	}
}

func TestPortConflicts_QUICAutoForwardPortAndInboundProtocolUpdate(t *testing.T) {
	srv, st, _, token := newNATTestEnv(t, nil)
	auth := map[string]string{"Authorization": "Bearer " + token}
	api := srv.AdminPath() + "/api"
	entry := createNATTestMachine(t, srv, auth, "Entry-Auto-UDP", "203.0.113.30", "public")
	target := createNATTestMachine(t, srv, auth, "Target-Auto-UDP", "", "nat_reverse")
	rec := doReq(t, srv, http.MethodPost, api+"/reverse-tunnels", map[string]any{
		"name": "auto-allocator", "entry_machine_id": entry.ID, "target_machine_id": target.ID,
		"transport": "quic_mux", "entry_listen_endpoint": "quic://entry.example.com:18443", "protocols": "udp",
		"auto_create_target_inbound": true,
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected auto-allocation to skip public UDP :18443, got %d", rec.Code)
	}
	var result reverseTunnelCreateResponse
	mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &result)
	if result.EntryLocalPort != 18444 {
		t.Fatalf("forward port = %d, want 18444", result.EntryLocalPort)
	}

	inbound := &domain.Inbound{MachineID: target.ID, Tag: "mutable-landing", Protocol: domain.ProtocolVLESS, Listen: "127.0.0.1", ListenPort: 22443, TLSMode: domain.TLSModeNone, Enabled: true}
	if err := st.CreateInbound(context.Background(), inbound); err != nil {
		t.Fatal(err)
	}
	rec = doReq(t, srv, http.MethodPost, api+"/reverse-tunnels", map[string]any{
		"name": "auto-protocol", "entry_machine_id": entry.ID, "target_machine_id": target.ID,
		"transport": "quic_mux", "entry_listen_endpoint": "quic://entry.example.com:25443", "entry_local_port": 18443,
		"target_inbound_id": inbound.ID,
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("separate TCP-only forward should coexist: status %d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodPut, api+"/inbounds/"+inbound.ID, map[string]any{"protocol": "shadowsocks"}, auth)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "loopback UDP forwarding port") {
		t.Fatalf("protocol change should reject UDP overlap: status %d", rec.Code)
	}
	stored, err := st.GetInbound(context.Background(), inbound.ID)
	if err != nil || stored.Protocol != domain.ProtocolVLESS {
		t.Fatalf("failed update should preserve the existing protocol: %v", err)
	}
}

func TestWizardUDPPortCanShareNumberWithTCPOnlyForward(t *testing.T) {
	srv, st, _, token := newNATTestEnv(t, nil)
	auth := map[string]string{"Authorization": "Bearer " + token}
	api := srv.AdminPath() + "/api"
	entry := createNATTestMachine(t, srv, auth, "Entry-TCP-Forward", "203.0.113.71", "public")
	target := createNATTestMachine(t, srv, auth, "Target-TCP-Forward", "", "nat_reverse")
	inbound := &domain.Inbound{MachineID: target.ID, Tag: "tcp-landing", Protocol: domain.ProtocolVLESS, Listen: "127.0.0.1", ListenPort: 22443, TLSMode: domain.TLSModeNone, Enabled: true}
	if err := st.CreateInbound(context.Background(), inbound); err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, srv, http.MethodPost, api+"/reverse-tunnels", map[string]any{
		"name": "tcp-only-wss", "entry_machine_id": entry.ID, "target_machine_id": target.ID,
		"transport": "wss_yamux", "entry_listen_endpoint": "wss://entry.example.com:9443/tunnel", "entry_local_port": 51820,
		"target_inbound_id": inbound.ID,
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("TCP-only tunnel: status %d", rec.Code)
	}
	rec = doReq(t, srv, http.MethodPost, api+"/wizard/preview", map[string]any{
		"template": "nat_reverse_landing", "entry_machine_id": entry.ID, "machine": map[string]any{"name": "second-landing"},
		"tunnel":        map[string]any{"transport": "wireguard", "entry_listen_endpoint": "203.0.113.71:51820"},
		"entry_forward": map[string]any{"mode": "direct_port", "public_port": 25443},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected UDP :51820 to coexist with TCP-only forwarding: status %d", rec.Code)
	}
}

func mustUnmarshalPortConflictJSON(t *testing.T, data []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(data, dst); err != nil {
		t.Fatalf("json.Unmarshal: %v (body=%s)", err, string(data))
	}
}

func TestPortConflicts_ExtractorsAndNormalization(t *testing.T) {
	t.Run("extractInboundHysteria2UDPRanges", func(t *testing.T) {
		vlessRanges, err := extractInboundHysteria2UDPRanges(domain.Inbound{
			Tag:          "vless-1",
			Protocol:     domain.ProtocolVLESS,
			ListenPort:   443,
			SettingsJSON: `{"port_hopping":"20000-30000"}`,
		})
		if err != nil || len(vlessRanges) != 0 {
			t.Fatalf("expected nil ranges for non-hysteria2, got %v, err=%v", vlessRanges, err)
		}

		hy2Plain, err := extractInboundHysteria2UDPRanges(domain.Inbound{
			Tag:          "hy2-plain",
			Protocol:     domain.ProtocolHysteria2,
			ListenPort:   8443,
			SettingsJSON: "{}",
		})
		if err != nil {
			t.Fatalf("plain hy2 unexpected err: %v", err)
		}
		if len(hy2Plain) != 1 || hy2Plain[0] != (porthop.Range{Start: 8443, End: 8443}) {
			t.Fatalf("plain hy2 ranges = %+v, want [8443-8443]", hy2Plain)
		}

		hy2Multi, err := extractInboundHysteria2UDPRanges(domain.Inbound{
			Tag:        "hy2-multi",
			Protocol:   domain.ProtocolHysteria2,
			ListenPort: 8443,
			SettingsJSON: `{
				"port_hopping": "20000-20010",
				"ports": "30000:30010",
				"mport": "40000"
			}`,
		})
		if err != nil {
			t.Fatalf("multi hy2 unexpected err: %v", err)
		}
		want := []porthop.Range{
			{Start: 8443, End: 8443},
			{Start: 20000, End: 20010},
			{Start: 30000, End: 30010},
			{Start: 40000, End: 40000},
		}
		if len(hy2Multi) != len(want) {
			t.Fatalf("len(hy2Multi) = %d, want %d (%+v)", len(hy2Multi), len(want), hy2Multi)
		}
		for i := range want {
			if hy2Multi[i] != want[i] {
				t.Fatalf("hy2Multi[%d] = %+v, want %+v", i, hy2Multi[i], want[i])
			}
		}

		if _, err := extractInboundHysteria2UDPRanges(domain.Inbound{
			Tag:          "hy2-bad-json",
			Protocol:     domain.ProtocolHysteria2,
			ListenPort:   8443,
			SettingsJSON: `{bad`,
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for bad JSON, got %v", err)
		}

		if _, err := extractInboundHysteria2UDPRanges(domain.Inbound{
			Tag:          "hy2-bad-range",
			Protocol:     domain.ProtocolHysteria2,
			ListenPort:   8443,
			SettingsJSON: `{"port_hopping":"40000-20000"}`,
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for invalid port_hopping, got %v", err)
		}
	})

	t.Run("extractReverseTunnelEntryPublicUDPPort", func(t *testing.T) {
		p, ok := extractReverseTunnelEntryPublicUDPPort(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportQUICMux,
			EntryListenEndpoint: "quic://cdn.example.com:443",
			EntryBindAddr:       "0.0.0.0:39443",
		})
		if !ok || p != 39443 {
			t.Fatalf("quic_mux EntryBindAddr override = (%d, %v), want (39443, true)", p, ok)
		}

		p, ok = extractReverseTunnelEntryPublicUDPPort(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportQUICMux,
			EntryListenEndpoint: "quic://edge.example.com:29443",
		})
		if !ok || p != 29443 {
			t.Fatalf("quic_mux endpoint = (%d, %v), want (29443, true)", p, ok)
		}

		p, ok = extractReverseTunnelEntryPublicUDPPort(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportQUICMux,
			EntryListenEndpoint: "edge.example.com:29444",
		})
		if !ok || p != 29444 {
			t.Fatalf("quic_mux host:port = (%d, %v), want (29444, true)", p, ok)
		}

		for _, ep := range []string{"edge.example.com:51820", "wg://edge.example.com:51820", "udp://edge.example.com:51820"} {
			p, ok = extractReverseTunnelEntryPublicUDPPort(domain.ReverseTunnel{
				Transport:           domain.TunnelTransportWireGuard,
				EntryListenEndpoint: ep,
			})
			if !ok || p != 51820 {
				t.Fatalf("wireguard %q = (%d, %v), want (51820, true)", ep, p, ok)
			}
		}

		p, ok = extractReverseTunnelEntryPublicUDPPort(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://edge.example.com:443/tun",
		})
		if ok || p != 0 {
			t.Fatalf("wss_yamux = (%d, %v), want (0, false)", p, ok)
		}
	})

	t.Run("normalizeWSSTunnelListenerAndPath", func(t *testing.T) {
		l1, p1, ok := normalizeWSSTunnelListenerAndPath(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "https://EDGE.Example.COM./",
		})
		l2, p2, ok2 := normalizeWSSTunnelListenerAndPath(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://edge.example.com:443",
		})
		if !ok || !ok2 || l1 != l2 || p1 != "/" || p2 != "/" {
			t.Fatalf("expected equal normalized listener/path: (%q,%q,%v) vs (%q,%q,%v)", l1, p1, ok, l2, p2, ok2)
		}

		l3, p3, ok3 := normalizeWSSTunnelListenerAndPath(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://edge.example.com/SharedPath",
		})
		if !ok3 || l3 != l1 || p3 != "/SharedPath" {
			t.Fatalf("expected case-sensitive path /SharedPath, got (%q,%q,%v)", l3, p3, ok3)
		}

		b1, bp1, bok1 := normalizeWSSTunnelListenerAndPath(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://a.example.com/p1",
			EntryBindAddr:       "ws://127.0.0.1:28443",
		})
		b2, bp2, bok2 := normalizeWSSTunnelListenerAndPath(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://b.example.com/p1",
			EntryBindAddr:       "127.0.0.1:28443",
		})
		b3, u3, bp3, bok3 := normalizeWSSTunnelListener(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "ws://127.0.0.1:28443/p1",
		})
		if !bok1 || !bok2 || !bok3 || b1 != b2 || b1 != b3 || u3 || bp1 != "/p1" || bp2 != "/p1" || bp3 != "/p1" {
			t.Fatalf("expected matching EntryBindAddr and endpoint keys: (%q,%q,%v) vs (%q,%q,%v) vs (%q,%v,%q,%v)",
				b1, bp1, bok1, b2, bp2, bok2, b3, u3, bp3, bok3)
		}

		pubBind, pubBindTLS, _, okPubBind := normalizeWSSTunnelListener(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://a.example.com/tun",
			EntryBindAddr:       "0.0.0.0:28444",
		})
		pubBindWS, pubBindWSTLS, _, okPubBindWS := normalizeWSSTunnelListener(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://b.example.com/p3",
			EntryBindAddr:       "ws://0.0.0.0:28444",
		})
		pubEP, pubEPTLS, _, okPubEP := normalizeWSSTunnelListener(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://0.0.0.0:28444/tun",
		})
		if !okPubBind || !okPubBindWS || !okPubEP || pubBind != pubEP || pubBind != pubBindWS || !pubBindTLS || !pubBindWSTLS || !pubEPTLS {
			t.Fatalf("expected matching public 0.0.0.0 TLS listeners: (%q,%v,%v) vs (%q,%v,%v) vs (%q,%v,%v)",
				pubBind, pubBindTLS, okPubBind, pubBindWS, pubBindWSTLS, okPubBindWS, pubEP, pubEPTLS, okPubEP)
		}

		for _, tc := range []struct {
			raw  string
			want string
		}{
			{"localhost", "127.0.0.1"},
			{"LOCALHOST.", "127.0.0.1"},
			{"::ffff:127.0.0.1", "127.0.0.1"},
			{"[::ffff:127.0.0.1]", "127.0.0.1"},
			{"[::1]", "::1"},
		} {
			if got := normalizeListenerHost(tc.raw); got != tc.want {
				t.Fatalf("normalizeListenerHost(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		}

		if p, ok := extractWSSLoopbackListenerPort(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "ws://127.0.0.1:28477/p1",
		}); !ok || p != 28477 {
			t.Fatalf("extractWSSLoopbackListenerPort(ws://127.0.0.1:28477/p1) = (%d, %v), want (28477, true)", p, ok)
		}
		if p, ok := extractWSSLoopbackListenerPort(domain.ReverseTunnel{
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "ws://127.0.0.1:28477/p1",
			EntryBindAddr:       "203.0.113.10:28477",
		}); ok || p != 0 {
			t.Fatalf("extractWSSLoopbackListenerPort(non-loopback bindAddr) = (%d, %v), want (0, false)", p, ok)
		}
	})

	t.Run("inboundCoversLoopback", func(t *testing.T) {
		for _, addr := range []string{"", "0.0.0.0", "::", "[::]", "127.0.0.1", "127.0.0.2", "localhost", "LOCALHOST", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]"} {
			if !inboundCoversLoopback(addr) {
				t.Fatalf("expected inboundCoversLoopback(%q) = true", addr)
			}
		}
		for _, addr := range []string{"::1", "[::1]", "10.0.0.5", "203.0.113.10"} {
			if inboundCoversLoopback(addr) {
				t.Fatalf("expected inboundCoversLoopback(%q) = false", addr)
			}
		}
	})

	t.Run("checkTunnelPortConflicts_skipsMalformedStoredInbound", func(t *testing.T) {
		inbounds := []domain.Inbound{
			{
				ID:           "bad-stored",
				MachineID:    "entry-1",
				Tag:          "hy2-bad-stored",
				Protocol:     domain.ProtocolHysteria2,
				Listen:       "0.0.0.0",
				ListenPort:   8443,
				SettingsJSON: "{malformed",
				Enabled:      true,
			},
			{
				ID:           "good-stored",
				MachineID:    "entry-1",
				Tag:          "hy2-good-stored",
				Protocol:     domain.ProtocolHysteria2,
				Listen:       "0.0.0.0",
				ListenPort:   9443,
				SettingsJSON: `{"port_hopping":"20000-21000"}`,
				Enabled:      true,
			},
		}
		err := checkTunnelPortConflicts(inbounds, nil, &domain.ReverseTunnel{
			ID:                  "tun-clean",
			Name:                "tun-clean",
			EntryMachineID:      "entry-1",
			Transport:           domain.TunnelTransportQUICMux,
			EntryListenEndpoint: "quic://entry.example.com:52443",
			EntryLocalPort:      18443,
			Enabled:             true,
		}, "")
		if err != nil {
			t.Fatalf("expected malformed stored inbound to be skipped, got %v", err)
		}

		err = checkTunnelPortConflicts(inbounds, nil, &domain.ReverseTunnel{
			ID:                  "tun-hit",
			Name:                "tun-hit",
			EntryMachineID:      "entry-1",
			Transport:           domain.TunnelTransportQUICMux,
			EntryListenEndpoint: "quic://entry.example.com:20500",
			EntryLocalPort:      18443,
			Enabled:             true,
		}, "")
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("expected ErrConflict against valid stored inbound, got %v", err)
		}
	})
}

func TestPortConflicts_Hysteria2PortHoppingAndTunnels(t *testing.T) {
	srv, _, _, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ap := srv.AdminPath()

	// Case 1: Seed Entry, Target, Third machine, Target inbound, Entry HY2 (with port_hopping) & Entry VLESS.
	entryMach := createNATTestMachine(t, srv, authHdr, "Dallas-Entry", "203.0.113.10", "public")
	targetMach := createNATTestMachine(t, srv, authHdr, "CMCC-Target", "", "nat_reverse")
	thirdMach := createNATTestMachine(t, srv, authHdr, "Third-NAT", "", "nat_reverse")

	createInbound := func(payload map[string]any, wantCode int) domain.Inbound {
		t.Helper()
		rec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", payload, authHdr)
		if rec.Code != wantCode {
			t.Fatalf("POST /api/inbounds = %d, want %d: %s", rec.Code, wantCode, rec.Body.String())
		}
		var inb domain.Inbound
		if wantCode == http.StatusCreated {
			mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &inb)
		}
		return inb
	}

	targetVLESS := createInbound(map[string]any{
		"machine_id":  targetMach.ID,
		"tag":         "target-vless",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 20443,
		"tls_mode":    "none",
	}, http.StatusCreated)

	thirdVLESS := createInbound(map[string]any{
		"machine_id":  thirdMach.ID,
		"tag":         "third-vless",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 20444,
		"tls_mode":    "none",
	}, http.StatusCreated)

	hy2Main := createInbound(map[string]any{
		"machine_id":    entryMach.ID,
		"tag":           "hy2-main",
		"protocol":      "hysteria2",
		"listen":        "0.0.0.0",
		"listen_port":   8443,
		"tls_mode":      "acme_cert",
		"settings_json": `{"port_hopping":"20000-40000,40001-41000"}`,
	}, http.StatusCreated)

	createInbound(map[string]any{
		"machine_id":  entryMach.ID,
		"tag":         "vless-main",
		"protocol":    "vless",
		"listen":      "0.0.0.0",
		"listen_port": 10443,
		"tls_mode":    "none",
	}, http.StatusCreated)

	assertConflictSubstr := func(t *testing.T, method, path string, payload map[string]any, substrs ...string) {
		t.Helper()
		rec := doReq(t, srv, method, path, payload, authHdr)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s %s = %d, want 409 Conflict: %s", method, path, rec.Code, rec.Body.String())
		}
		var errBody map[string]string
		mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &errBody)
		msg := errBody["error"]
		for _, sub := range substrs {
			if !strings.Contains(msg, sub) {
				t.Fatalf("%s %s error %q missing substring %q", method, path, msg, sub)
			}
		}
	}

	// Case 2: quic_mux inside HY2 port_hopping -> 409 Conflict (both via endpoint and EntryBindAddr override).
	assertConflictSubstr(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-in-hopping",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:29443",
		"entry_local_port":      18443,
		"target_inbound_id":     targetVLESS.ID,
	}, "hy2-main", "20000-40000")
	assertConflictSubstr(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-bind-override-in-hopping",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:53443",
		"entry_bind_addr":       "0.0.0.0:29443",
		"entry_local_port":      18443,
		"target_inbound_id":     targetVLESS.ID,
	}, "hy2-main", "20000-40000")

	// Case 3: quic_mux on HY2 primary listen_port -> 409 Conflict.
	assertConflictSubstr(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-on-listen-port",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:8443",
		"entry_local_port":      18443,
		"target_inbound_id":     targetVLESS.ID,
	}, "hy2-main", "8443")

	// Case 4: wireguard inside second HY2 range -> 409 Conflict.
	assertConflictSubstr(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wg-in-second-range",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wireguard",
		"entry_listen_endpoint": "entry.example.com:40500",
		"entry_local_port":      18443,
		"target_inbound_id":     targetVLESS.ID,
	}, "hy2-main", "40001-41000")

	// Case 5: quic_mux outside HY2 ranges -> 201 Created.
	rec := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-clean-1",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52443",
		"entry_local_port":      18443,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("case 5 POST reverse-tunnels = %d: %s", rec.Code, rec.Body.String())
	}
	var quicTun1 domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &quicTun1)

	// Case 6: Second quic_mux shares :52443 -> 201 Created.
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-clean-shared",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52443",
		"entry_local_port":      18444,
		"target_inbound_id":     thirdVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("case 6 shared quic_mux = %d: %s", rec.Code, rec.Body.String())
	}

	// Case 7: wireguard on shared quic_mux :52443 -> 409 Conflict.
	assertConflictSubstr(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wg-on-shared-quic",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wireguard",
		"entry_listen_endpoint": "entry.example.com:52443",
		"entry_local_port":      18445,
		"target_inbound_id":     targetVLESS.ID,
	}, "52443")

	// Case 8: wireguard exclusive vs wireguard & quic_mux.
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wg-51820",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wireguard",
		"entry_listen_endpoint": "entry.example.com:51820",
		"entry_local_port":      18445,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("case 8 wg-51820 = %d: %s", rec.Code, rec.Body.String())
	}
	assertConflictSubstr(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wg-51820-dup",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "wireguard",
		"entry_listen_endpoint": "entry.example.com:51820",
		"entry_local_port":      18446,
		"target_inbound_id":     thirdVLESS.ID,
	}, "51820")
	assertConflictSubstr(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-on-wg-51820",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:51820",
		"entry_local_port":      18446,
		"target_inbound_id":     thirdVLESS.ID,
	}, "51820")

	// Case 9: PUT reverse tunnel self-non-conflict & move-into-conflict.
	rec = doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+quicTun1.ID, map[string]any{
		"name": "quic-clean-1-renamed",
	}, authHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("case 9 self-PUT = %d: %s", rec.Code, rec.Body.String())
	}
	assertConflictSubstr(t, http.MethodPut, ap+"/api/reverse-tunnels/"+quicTun1.ID, map[string]any{
		"entry_listen_endpoint": "quic://entry.example.com:25000",
	}, "hy2-main", "20000-40000")

	// Case 10: POST /api/inbounds HY2 port_hopping overlaps quic_mux :52443 (both plain & atomic route_outbound_tag).
	assertConflictSubstr(t, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":    entryMach.ID,
		"tag":           "hy2-overlap",
		"protocol":      "hysteria2",
		"listen":        "0.0.0.0",
		"listen_port":   9443,
		"tls_mode":      "acme_cert",
		"settings_json": `{"port_hopping":"52000-53000"}`,
	}, "quic-clean-1-renamed", "52443")

	assertConflictSubstr(t, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":         entryMach.ID,
		"tag":                "hy2-overlap-atomic",
		"protocol":           "hysteria2",
		"listen":             "0.0.0.0",
		"listen_port":        9444,
		"tls_mode":           "acme_cert",
		"settings_json":      `{"port_hopping":"52000-53000"}`,
		"route_outbound_tag": "direct",
	}, "52443")

	// Case 11: POST /api/inbounds HY2 ports / mport alias keys -> 409 Conflict.
	assertConflictSubstr(t, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":    entryMach.ID,
		"tag":           "hy2-ports-alias",
		"protocol":      "hysteria2",
		"listen":        "0.0.0.0",
		"listen_port":   9445,
		"tls_mode":      "acme_cert",
		"settings_json": `{"ports":"52400:52500"}`,
	}, "52443")
	assertConflictSubstr(t, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":    entryMach.ID,
		"tag":           "hy2-mport-alias",
		"protocol":      "hysteria2",
		"listen":        "0.0.0.0",
		"listen_port":   9446,
		"tls_mode":      "acme_cert",
		"settings_json": `{"mport":"52443"}`,
	}, "52443")

	// Case 12: PUT /api/inbounds/{id} expands range into :52443, and PATCH enabled: false -> true.
	hy2Clean := createInbound(map[string]any{
		"machine_id":    entryMach.ID,
		"tag":           "hy2-clean-edit",
		"protocol":      "hysteria2",
		"listen":        "0.0.0.0",
		"listen_port":   9447,
		"tls_mode":      "acme_cert",
		"settings_json": `{"port_hopping":"45000-46000"}`,
	}, http.StatusCreated)
	assertConflictSubstr(t, http.MethodPut, ap+"/api/inbounds/"+hy2Clean.ID, map[string]any{
		"settings_json": `{"port_hopping":"52000-53000"}`,
	}, "52443")

	hy2DisabledOverlap := createInbound(map[string]any{
		"machine_id":    entryMach.ID,
		"tag":           "hy2-disabled-overlap",
		"protocol":      "hysteria2",
		"listen":        "0.0.0.0",
		"listen_port":   9448,
		"tls_mode":      "acme_cert",
		"settings_json": `{"port_hopping":"52000-53000"}`,
		"enabled":       false,
	}, http.StatusCreated)
	assertConflictSubstr(t, http.MethodPatch, ap+"/api/inbounds/"+hy2DisabledOverlap.ID, map[string]any{
		"enabled": true,
	}, "52443")

	// Case 13: entry_local_port vs Entry inbound (POST tunnel & POST/PUT inbound).
	assertConflictSubstr(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "local-port-vs-vless",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://entry.example.com:443/unique-10443",
		"entry_local_port":      10443,
		"target_inbound_id":     targetVLESS.ID,
	}, "vless-main", "10443")

	assertConflictSubstr(t, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":  entryMach.ID,
		"tag":         "inb-vs-local-port",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 18443,
		"tls_mode":    "none",
	}, "18443")

	disabledLocalInb := createInbound(map[string]any{
		"machine_id":  entryMach.ID,
		"tag":         "inb-disabled-local-port",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 18443,
		"tls_mode":    "none",
		"enabled":     false,
	}, http.StatusCreated)
	assertConflictSubstr(t, http.MethodPut, ap+"/api/inbounds/"+disabledLocalInb.ID, map[string]any{
		"enabled": true,
	}, "18443")

	// Case 14: wss_yamux (listener, path) uniqueness & normalization.
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-shared-1",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://ENTRY.example.com/shared-path",
		"entry_local_port":      18450,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("case 14 wss-shared-1 = %d: %s", rec.Code, rec.Body.String())
	}

	assertConflictSubstr(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-shared-dup",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://entry.example.com:443/shared-path",
		"entry_local_port":      18451,
		"target_inbound_id":     thirdVLESS.ID,
	}, "/shared-path")

	for i, tc := range []struct {
		name string
		ep   string
		bind string
		port int
	}{
		{"wss-p2", "wss://entry.example.com:443/p2", "", 18451},
		{"wss-case-path", "wss://entry.example.com:443/Shared-Path", "", 18452},
		{"wss-bind-p1", "wss://entry.example.com/p1", "ws://127.0.0.1:28443", 18453},
	} {
		rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
			"name":                  tc.name,
			"entry_machine_id":      entryMach.ID,
			"target_machine_id":     targetMach.ID,
			"transport":             "wss_yamux",
			"entry_listen_endpoint": tc.ep,
			"entry_bind_addr":       tc.bind,
			"entry_local_port":      tc.port,
			"target_inbound_id":     targetVLESS.ID,
		}, authHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("case 14[%d] %s = %d: %s", i, tc.name, rec.Code, rec.Body.String())
		}
	}

	assertConflictSubstr(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-bind-p1-dup",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://other.example.com/p1",
		"entry_bind_addr":       "127.0.0.1:28443",
		"entry_local_port":      18454,
		"target_inbound_id":     thirdVLESS.ID,
	}, "/p1")

	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-bind-p2",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://other.example.com/p2",
		"entry_bind_addr":       "127.0.0.1:28443",
		"entry_local_port":      18454,
		"target_inbound_id":     thirdVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("case 14 wss-bind-p2 = %d: %s", rec.Code, rec.Body.String())
	}

	// Case 15: Disabled inbound / disabled tunnel non-blocking.
	rec = doReq(t, srv, http.MethodPatch, ap+"/api/inbounds/"+hy2Main.ID, map[string]any{
		"enabled": false,
	}, authHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable hy2-main = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-while-hy2-disabled",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:29443",
		"entry_local_port":      18455,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("case 15 quic while hy2 disabled = %d: %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-disabled-55443",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:55443",
		"entry_local_port":      18456,
		"target_inbound_id":     targetVLESS.ID,
		"enabled":               false,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("case 15 disabled quic = %d: %s", rec.Code, rec.Body.String())
	}
	var disabledQUIC domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &disabledQUIC)

	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wg-disabled-55443",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "wireguard",
		"entry_listen_endpoint": "entry.example.com:55443",
		"entry_local_port":      18457,
		"target_inbound_id":     thirdVLESS.ID,
		"enabled":               false,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("case 15 disabled wg = %d: %s", rec.Code, rec.Body.String())
	}

	createInbound(map[string]any{
		"machine_id":  entryMach.ID,
		"tag":         "hy2-on-55443",
		"protocol":    "hysteria2",
		"listen":      "0.0.0.0",
		"listen_port": 55443,
		"tls_mode":    "acme_cert",
	}, http.StatusCreated)

	assertConflictSubstr(t, http.MethodPatch, ap+"/api/reverse-tunnels/"+disabledQUIC.ID, map[string]any{
		"enabled": true,
	}, "hy2-on-55443", "55443")

	// Case 16: Target-role tunnel non-interference (targetMach is Target of quicTun1 on :52443 / local 18443).
	createInbound(map[string]any{
		"machine_id":    targetMach.ID,
		"tag":           "target-hy2-52443",
		"protocol":      "hysteria2",
		"listen":        "0.0.0.0",
		"listen_port":   52443,
		"tls_mode":      "acme_cert",
		"settings_json": `{"port_hopping":"52000-53000"}`,
	}, http.StatusCreated)

	// Also verify targetMach can act as Entry for a tunnel on 18443/52443 without false self-collision from its Target role.
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "target-as-entry-nonconflict",
		"entry_machine_id":      targetMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "wireguard",
		"entry_listen_endpoint": "target.example.com:54443",
		"entry_local_port":      18443,
		"target_inbound_id":     thirdVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("case 16 target as entry = %d: %s", rec.Code, rec.Body.String())
	}

	// Case 17: Specific non-loopback Entry inbound IP vs entry_local_port -> 201 Created.
	createInbound(map[string]any{
		"machine_id":  entryMach.ID,
		"tag":         "vless-dedicated-ip",
		"protocol":    "vless",
		"listen":      "10.0.0.5",
		"listen_port": 19443,
		"tls_mode":    "none",
	}, http.StatusCreated)

	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "tun-local-19443",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://entry.example.com:443/p-19443",
		"entry_local_port":      19443,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("case 17 non-loopback inbound vs entry_local_port = %d: %s", rec.Code, rec.Body.String())
	}

	// Case 18: Invalid port_hopping returns 400 Bad Request, not 500.
	rec = doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":    entryMach.ID,
		"tag":           "hy2-bad-hopping",
		"protocol":      "hysteria2",
		"listen":        "0.0.0.0",
		"listen_port":   9449,
		"tls_mode":      "acme_cert",
		"settings_json": `{"port_hopping":"invalid-range"}`,
	}, authHdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("case 18 invalid port_hopping = %d, want 400 Bad Request: %s", rec.Code, rec.Body.String())
	}
}

func TestPortConflicts_ChallengerRegressions(t *testing.T) {
	srv, _, _, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ap := srv.AdminPath()

	entryMach := createNATTestMachine(t, srv, authHdr, "Entry-Reg", "203.0.113.20", "public")
	dualMach := createNATTestMachine(t, srv, authHdr, "Dual-Reg", "203.0.113.21", "public")
	targetMach := createNATTestMachine(t, srv, authHdr, "Target-Reg", "", "nat_reverse")

	createInbound := func(payload map[string]any, wantCode int) domain.Inbound {
		t.Helper()
		rec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", payload, authHdr)
		if rec.Code != wantCode {
			t.Fatalf("POST /api/inbounds = %d, want %d: %s", rec.Code, wantCode, rec.Body.String())
		}
		var inb domain.Inbound
		if wantCode == http.StatusCreated {
			mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &inb)
		}
		return inb
	}

	targetVLESS := createInbound(map[string]any{
		"machine_id":  targetMach.ID,
		"tag":         "target-vless-reg",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 20443,
		"tls_mode":    "none",
	}, http.StatusCreated)

	dualPeerVLESS := createInbound(map[string]any{
		"machine_id":  targetMach.ID,
		"tag":         "target-vless-reg-2",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 20444,
		"tls_mode":    "none",
	}, http.StatusCreated)

	assertConflict := func(t *testing.T, method, path string, payload map[string]any) {
		t.Helper()
		rec := doReq(t, srv, method, path, payload, authHdr)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s %s = %d, want 409 Conflict: %s", method, path, rec.Code, rec.Body.String())
		}
	}

	// Regression 1a: EntryBindAddr (127.0.0.1:28443) vs ws://127.0.0.1:28443/tun -> 409 Conflict.
	rec := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-bind-lo",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://a.example.com/tun",
		"entry_bind_addr":       "127.0.0.1:28443",
		"entry_local_port":      18501,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create wss-bind-lo = %d: %s", rec.Code, rec.Body.String())
	}

	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-endpoint-lo",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "ws://127.0.0.1:28443/tun",
		"entry_local_port":      18502,
		"target_inbound_id":     dualPeerVLESS.ID,
	})

	// Regression 1b: EntryBindAddr (0.0.0.0:28444) vs wss://0.0.0.0:28444/tun -> 409 Conflict.
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-bind-pub",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://a.example.com/tun",
		"entry_bind_addr":       "0.0.0.0:28444",
		"entry_local_port":      18503,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create wss-bind-pub = %d: %s", rec.Code, rec.Body.String())
	}

	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-ep-pub",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://0.0.0.0:28444/tun",
		"entry_local_port":      18504,
		"target_inbound_id":     dualPeerVLESS.ID,
	})

	// Regression 1c: wss://edge.example.com:28445/tun vs ws://edge.example.com:28445/tun (mixed TLS schemes) -> 409 Conflict.
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-tls-28445",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://edge.example.com:28445/tun",
		"entry_local_port":      18505,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create wss-tls-28445 = %d: %s", rec.Code, rec.Body.String())
	}

	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "ws-plain-28445",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "ws://edge.example.com:28445/tun",
		"entry_local_port":      18506,
		"target_inbound_id":     dualPeerVLESS.ID,
	})
	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "ws-plain-28445-other-path",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "ws://edge.example.com:28445/other",
		"entry_local_port":      18506,
		"target_inbound_id":     dualPeerVLESS.ID,
	})

	// Regression 3: wss_yamux EntryBindAddr 127.0.0.1:28443 vs manual entry_local_port 28443 -> 409,
	// vs loopback inbound :28443 -> 409, and reverse direction (wss_yamux EntryBindAddr onto occupied local port / inbound -> 409),
	// while two wss_yamux tunnels sharing 127.0.0.1:28443 with /p1 and /p2 -> 201 Created.
	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-local-vs-wss-bind",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52444",
		"entry_local_port":      28443,
		"target_inbound_id":     targetVLESS.ID,
	})
	assertConflict(t, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":  entryMach.ID,
		"tag":         "inb-vs-wss-bind-28443",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 28443,
		"tls_mode":    "none",
	})
	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-bind-onto-existing-local-port",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://a.example.com/onto-local",
		"entry_bind_addr":       "127.0.0.1:18501",
		"entry_local_port":      18507,
		"target_inbound_id":     targetVLESS.ID,
	})
	createInbound(map[string]any{
		"machine_id":  entryMach.ID,
		"tag":         "inb-loopback-28446",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 28446,
		"tls_mode":    "none",
	}, http.StatusCreated)
	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-bind-onto-existing-inb",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://a.example.com/onto-inb",
		"entry_bind_addr":       "127.0.0.1:28446",
		"entry_local_port":      18508,
		"target_inbound_id":     targetVLESS.ID,
	})

	for _, tc := range []struct {
		name string
		ep   string
		lp   int
	}{
		{"wss-share-p1", "wss://a.example.com/p1", 18509},
		{"wss-share-p2", "wss://b.example.com/p2", 18510},
	} {
		rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
			"name":                  tc.name,
			"entry_machine_id":      entryMach.ID,
			"target_machine_id":     targetMach.ID,
			"transport":             "wss_yamux",
			"entry_listen_endpoint": tc.ep,
			"entry_bind_addr":       "127.0.0.1:28443",
			"entry_local_port":      tc.lp,
			"target_inbound_id":     targetVLESS.ID,
		}, authHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s sharing 127.0.0.1:28443 = %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Regression 2: auto_create_target_inbound: true, inner_protocol: "hysteria2" on dual-role Target machine
	// with active Entry quic_mux on :10443 skips :10443 cleanly, while conflicting HY2 on :10443 returns 409.
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "dual-entry-quic-10443",
		"entry_machine_id":      dualMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://dual.example.com:10443",
		"entry_local_port":      19001,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create dual-entry-quic-10443 = %d: %s", rec.Code, rec.Body.String())
	}
	var dualEntryQUIC domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &dualEntryQUIC)

	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                       "to-dual-auto-hy2",
		"entry_machine_id":           entryMach.ID,
		"target_machine_id":          dualMach.ID,
		"transport":                  "wss_yamux",
		"entry_listen_endpoint":      "wss://entry.example.com:443/to-dual-hy2",
		"entry_local_port":           18511,
		"auto_create_target_inbound": true,
		"inner_protocol":             "hysteria2",
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("auto_create_target_inbound hy2 on dual-role machine = %d: %s", rec.Code, rec.Body.String())
	}
	var autoResp reverseTunnelCreateResponse
	mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &autoResp)
	if autoResp.TargetInbound == nil || autoResp.TargetInbound.ListenPort == 10443 {
		t.Fatalf("expected auto-created hy2 target inbound to skip Entry quic_mux port 10443, got %+v", autoResp.TargetInbound)
	}

	assertConflict(t, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":  dualMach.ID,
		"tag":         "dual-hy2-explicit-10443",
		"protocol":    "hysteria2",
		"listen":      "127.0.0.1",
		"listen_port": 10443,
		"tls_mode":    "acme_cert",
	})
	if err := checkInboundPortConflictsWithTunnels([]domain.ReverseTunnel{dualEntryQUIC}, domain.Inbound{
		MachineID:  dualMach.ID,
		Tag:        "planned-hy2-10443",
		Protocol:   domain.ProtocolHysteria2,
		Listen:     "127.0.0.1",
		ListenPort: 10443,
		Enabled:    true,
	}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for planned HY2 inbound on 10443, got %v", err)
	}

	// Regression 4: inboundCoversLoopback covers ::ffff:127.0.0.1 (409) while keeping [::1] non-colliding with 127.0.0.1 (201).
	createInbound(map[string]any{
		"machine_id":  entryMach.ID,
		"tag":         "inb-v4mapped-18520",
		"protocol":    "vless",
		"listen":      "::ffff:127.0.0.1",
		"listen_port": 18520,
		"tls_mode":    "none",
	}, http.StatusCreated)
	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "tun-vs-v4mapped",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://entry.example.com:443/v4mapped",
		"entry_local_port":      18520,
		"target_inbound_id":     targetVLESS.ID,
	})

	createInbound(map[string]any{
		"machine_id":  entryMach.ID,
		"tag":         "inb-v6lo-18521",
		"protocol":    "vless",
		"listen":      "::1",
		"listen_port": 18521,
		"tls_mode":    "none",
	}, http.StatusCreated)
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "tun-vs-v6lo",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://entry.example.com:443/v6lo",
		"entry_local_port":      18521,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("::1 inbound vs 127.0.0.1 entry_local_port = %d, want 201 Created: %s", rec.Code, rec.Body.String())
	}

	// Regression 5 (Iteration 2 Challenge 1): ws://0.0.0.0:28444 + wss://b.example.com/p3 compiles to wss TLS on
	// 0.0.0.0:28444, so it shares cleanly with 0.0.0.0:28444 + wss://a.example.com/p1 (201 Created), while
	// ws://0.0.0.0:28470 + wss://a.example.com/p1 conflicts with plain ws://0.0.0.0:28470/p2 (409 Conflict).
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-bind-pub-p1",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://a.example.com/p1",
		"entry_bind_addr":       "0.0.0.0:28444",
		"entry_local_port":      18522,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create wss-bind-pub-p1 = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-ws-prefix-bind-pub-p3",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://b.example.com/p3",
		"entry_bind_addr":       "ws://0.0.0.0:28444",
		"entry_local_port":      18523,
		"target_inbound_id":     dualPeerVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("sharing 0.0.0.0:28444 with ws:// prefix and wss:// endpoint = %d, want 201 Created: %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-ws-prefix-bind-28470",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://a.example.com/p1",
		"entry_bind_addr":       "ws://0.0.0.0:28470",
		"entry_local_port":      18524,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create wss-ws-prefix-bind-28470 = %d: %s", rec.Code, rec.Body.String())
	}
	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "ws-plain-ep-28470",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "ws://0.0.0.0:28470/p2",
		"entry_local_port":      18525,
		"target_inbound_id":     dualPeerVLESS.ID,
	})

	// Regression 6 (Iteration 2 Challenge 2): localhost vs 127.0.0.1 canonicalization & empty EntryBindAddr loopback endpoint vs entry_local_port/inbounds.
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-127-28476",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://a.example.com/same",
		"entry_bind_addr":       "127.0.0.1:28476",
		"entry_local_port":      18526,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create wss-127-28476 = %d: %s", rec.Code, rec.Body.String())
	}
	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-localhost-28476-dup",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://b.example.com/same",
		"entry_bind_addr":       "localhost:28476",
		"entry_local_port":      18527,
		"target_inbound_id":     dualPeerVLESS.ID,
	})

	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-ep-lo-28477",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "ws://127.0.0.1:28477/p1",
		"entry_local_port":      18528,
		"target_inbound_id":     targetVLESS.ID,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create wss-ep-lo-28477 = %d: %s", rec.Code, rec.Body.String())
	}
	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-local-vs-wss-ep-lo-28477",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52477",
		"entry_local_port":      28477,
		"target_inbound_id":     dualPeerVLESS.ID,
	})
	assertConflict(t, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":  entryMach.ID,
		"tag":         "inb-vs-wss-ep-lo-28477",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 28477,
		"tls_mode":    "none",
	})
	assertConflict(t, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "wss-ep-lo-onto-existing-local",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "ws://127.0.0.1:18528/onto-local",
		"entry_local_port":      18529,
		"target_inbound_id":     dualPeerVLESS.ID,
	})
}

func TestReverseTunnelAPI_QUICCongestionAndObfsLifecycle(t *testing.T) {
	srv, st, _, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ap := srv.AdminPath()
	ctx := context.Background()

	entryMach := createNATTestMachine(t, srv, authHdr, "Entry-QUIC-API", "203.0.113.30", "public")
	targetMach := createNATTestMachine(t, srv, authHdr, "Target-QUIC-API", "", "nat_reverse")
	reportSalamanderReady(t, srv, st, entryMach, targetMach)

	rec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":  targetMach.ID,
		"tag":         "target-vless-quic-api",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 21443,
		"tls_mode":    "none",
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/inbounds = %d: %s", rec.Code, rec.Body.String())
	}
	var targetVLESS domain.Inbound
	mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &targetVLESS)

	assertRedactedBody := func(t *testing.T, rawBody string, forbiddenSecrets ...string) {
		t.Helper()
		assertNoSecretLeak(t, rawBody)
		if strings.Contains(rawBody, "\"obfs_password\"") {
			t.Fatalf("response JSON leaked \"obfs_password\" key: %s", rawBody)
		}
		for _, sec := range forbiddenSecrets {
			if sec != "" && strings.Contains(rawBody, sec) {
				t.Fatalf("response JSON leaked secret value %q: %s", sec, rawBody)
			}
		}
	}

	// 1. Validation rejections (400 Bad Request).
	invalidCreatePayloads := []struct {
		name    string
		payload map[string]any
	}{
		{
			name: "brutal_zero_bandwidth",
			payload: map[string]any{
				"name":                  "bad-brutal-zero",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": "quic://entry.example.com:52101",
				"entry_local_port":      19101,
				"target_inbound_id":     targetVLESS.ID,
				"congestion_control":    "brutal",
				"up_mbps":               0,
				"down_mbps":             0,
			},
		},
		{
			name: "up_mbps_too_high",
			payload: map[string]any{
				"name":                  "bad-up-high",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": "quic://entry.example.com:52102",
				"entry_local_port":      19102,
				"target_inbound_id":     targetVLESS.ID,
				"up_mbps":               10001,
			},
		},
		{
			name: "up_mbps_negative",
			payload: map[string]any{
				"name":                  "bad-up-neg",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": "quic://entry.example.com:52103",
				"entry_local_port":      19103,
				"target_inbound_id":     targetVLESS.ID,
				"up_mbps":               -1,
			},
		},
		{
			name: "down_mbps_too_high",
			payload: map[string]any{
				"name":                  "bad-down-high",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": "quic://entry.example.com:52104",
				"entry_local_port":      19104,
				"target_inbound_id":     targetVLESS.ID,
				"down_mbps":             10001,
			},
		},
		{
			name: "invalid_congestion_control",
			payload: map[string]any{
				"name":                  "bad-cc",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": "quic://entry.example.com:52105",
				"entry_local_port":      19105,
				"target_inbound_id":     targetVLESS.ID,
				"congestion_control":    "cubic",
			},
		},
		{
			name: "invalid_obfs_type",
			payload: map[string]any{
				"name":                  "bad-obfs-type",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": "quic://entry.example.com:52106",
				"entry_local_port":      19106,
				"target_inbound_id":     targetVLESS.ID,
				"obfs_type":             "xor",
			},
		},
		{
			name: "salamander_empty_password",
			payload: map[string]any{
				"name":                  "bad-salamander-empty",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": "quic://entry.example.com:52107",
				"entry_local_port":      19107,
				"target_inbound_id":     targetVLESS.ID,
				"obfs_type":             "salamander",
				"obfs_password":         "",
			},
		},
		{
			name: "salamander_whitespace_password",
			payload: map[string]any{
				"name":                  "bad-salamander-ws",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": "quic://entry.example.com:52108",
				"entry_local_port":      19108,
				"target_inbound_id":     targetVLESS.ID,
				"obfs_type":             "salamander",
				"obfs_password":         "   \t ",
			},
		},
		{
			name: "non_quic_brutal",
			payload: map[string]any{
				"name":                  "bad-wss-brutal",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "wss_yamux",
				"entry_listen_endpoint": "wss://entry.example.com:443/bad-brutal",
				"entry_local_port":      19109,
				"target_inbound_id":     targetVLESS.ID,
				"congestion_control":    "brutal",
				"up_mbps":               50,
			},
		},
		{
			name: "non_quic_salamander",
			payload: map[string]any{
				"name":                  "bad-wg-salamander",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "wireguard",
				"entry_listen_endpoint": "entry.example.com:51901",
				"entry_local_port":      19110,
				"target_inbound_id":     targetVLESS.ID,
				"obfs_type":             "salamander",
				"obfs_password":         "secret",
			},
		},
		{
			name: "non_quic_password_only",
			payload: map[string]any{
				"name":                  "bad-wss-pass",
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "wss_yamux",
				"entry_listen_endpoint": "wss://entry.example.com:443/bad-pass",
				"entry_local_port":      19111,
				"target_inbound_id":     targetVLESS.ID,
				"obfs_password":         "secret",
			},
		},
	}

	for _, tc := range invalidCreatePayloads {
		t.Run("create_reject_"+tc.name, func(t *testing.T) {
			r := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", tc.payload, authHdr)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("POST %s = %d, want 400 Bad Request: %s", tc.name, r.Code, r.Body.String())
			}
		})
	}

	// 2. Create quic_mux with BBR, up_mbps=50, Salamander -> 201 Created + secret redacted + encrypted in DB.
	rec = doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "quic-hy2-grade",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52200",
		"entry_local_port":      19200,
		"target_inbound_id":     targetVLESS.ID,
		"congestion_control":    "bbr",
		"up_mbps":               50,
		"down_mbps":             0,
		"obfs_type":             "salamander",
		"obfs_password":         "secret-obfs-123",
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST quic-hy2-grade = %d: %s", rec.Code, rec.Body.String())
	}
	assertRedactedBody(t, rec.Body.String(), "secret-obfs-123")
	var created domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &created)
	if created.CongestionControl != domain.TunnelCCBBR || created.UpMbps != 50 || created.DownMbps != 0 ||
		created.ObfsType != domain.TunnelObfsSalamander || !created.HasObfsPassword {
		t.Fatalf("unexpected created view: %+v", created)
	}

	// Verify GET /{id} and GET /api/reverse-tunnels redact obfs_password and preserve HasObfsPassword=true.
	getRec := doReq(t, srv, http.MethodGet, ap+"/api/reverse-tunnels/"+created.ID, nil, authHdr)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /reverse-tunnels/{id} = %d: %s", getRec.Code, getRec.Body.String())
	}
	assertRedactedBody(t, getRec.Body.String(), "secret-obfs-123")
	var gotView domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, getRec.Body.Bytes(), &gotView)
	if !gotView.HasObfsPassword || gotView.ObfsType != domain.TunnelObfsSalamander {
		t.Fatalf("unexpected GET view: %+v", gotView)
	}

	listRec := doReq(t, srv, http.MethodGet, ap+"/api/reverse-tunnels?machine_id="+entryMach.ID, nil, authHdr)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /reverse-tunnels = %d: %s", listRec.Code, listRec.Body.String())
	}
	assertRedactedBody(t, listRec.Body.String(), "secret-obfs-123")
	var listViews []domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, listRec.Body.Bytes(), &listViews)
	if len(listViews) != 1 || !listViews[0].HasObfsPassword {
		t.Fatalf("unexpected list views: %+v", listViews)
	}

	stored0, err := st.GetReverseTunnel(ctx, created.ID)
	if err != nil {
		t.Fatalf("st.GetReverseTunnel: %v", err)
	}
	bundle0, err := compiler.DecryptTunnelSecrets(srv.cfg.MasterKey, stored0.SecretEnc)
	if err != nil {
		t.Fatalf("DecryptTunnelSecrets: %v", err)
	}
	if bundle0.ObfsPassword != "secret-obfs-123" {
		t.Fatalf("bundle0.ObfsPassword = %q, want secret-obfs-123", bundle0.ObfsPassword)
	}

	// Also verify auto-setting obfs_type="salamander" when obfs_password is provided without obfs_type,
	// with auto_create_target_inbound=true (reverseTunnelCreateResponse path).
	autoRec := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                       "quic-auto-salamander",
		"entry_machine_id":           entryMach.ID,
		"target_machine_id":          targetMach.ID,
		"transport":                  "quic_mux",
		"entry_listen_endpoint":      "quic://entry.example.com:52201",
		"auto_create_target_inbound": true,
		"inner_protocol":             "vless",
		"obfs_password":              "auto-sal-pw-999",
	}, authHdr)
	if autoRec.Code != http.StatusCreated {
		t.Fatalf("POST auto_create salamander = %d: %s", autoRec.Code, autoRec.Body.String())
	}
	assertRedactedBody(t, autoRec.Body.String(), "auto-sal-pw-999")
	var autoCreated reverseTunnelCreateResponse
	mustUnmarshalPortConflictJSON(t, autoRec.Body.Bytes(), &autoCreated)
	if autoCreated.ObfsType != domain.TunnelObfsSalamander || !autoCreated.HasObfsPassword {
		t.Fatalf("expected auto-set salamander + HasObfsPassword=true, got %+v", autoCreated.ReverseTunnel)
	}

	// 3. Partial PUT updates preserve existing encrypted ObfsPassword & WG/token material.
	updUp := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"up_mbps": 80,
	}, authHdr)
	if updUp.Code != http.StatusOK {
		t.Fatalf("PUT up_mbps=80 = %d: %s", updUp.Code, updUp.Body.String())
	}
	assertRedactedBody(t, updUp.Body.String(), "secret-obfs-123")
	var updView domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, updUp.Body.Bytes(), &updView)
	if updView.UpMbps != 80 || updView.ObfsType != domain.TunnelObfsSalamander || !updView.HasObfsPassword {
		t.Fatalf("unexpected PUT up_mbps view: %+v", updView)
	}
	storedAfterUp, err := st.GetReverseTunnel(ctx, created.ID)
	if err != nil {
		t.Fatalf("st.GetReverseTunnel after PUT: %v", err)
	}
	if storedAfterUp.SecretEnc != stored0.SecretEnc {
		t.Fatalf("expected SecretEnc preserved unchanged on up_mbps update")
	}
	bundleAfterUp, err := compiler.DecryptTunnelSecrets(srv.cfg.MasterKey, storedAfterUp.SecretEnc)
	if err != nil {
		t.Fatalf("DecryptTunnelSecrets after PUT: %v", err)
	}
	if bundleAfterUp.ObfsPassword != "secret-obfs-123" ||
		bundleAfterUp.SharedToken != bundle0.SharedToken ||
		bundleAfterUp.EntryPrivateKey != bundle0.EntryPrivateKey ||
		bundleAfterUp.TargetPrivateKey != bundle0.TargetPrivateKey {
		t.Fatalf("expected ObfsPassword, SharedToken, and WG keys preserved, got %+v vs %+v", bundleAfterUp, bundle0)
	}

	// Partial PUT { enabled: false } and { enabled: true, obfs_password: "" } preserve ObfsPassword & up_mbps.
	updDis := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"enabled": false,
	}, authHdr)
	if updDis.Code != http.StatusOK {
		t.Fatalf("PUT enabled=false = %d: %s", updDis.Code, updDis.Body.String())
	}
	updEn := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"enabled":       true,
		"obfs_password": "",
	}, authHdr)
	if updEn.Code != http.StatusOK {
		t.Fatalf("PUT enabled=true empty obfs_password = %d: %s", updEn.Code, updEn.Body.String())
	}
	var enView domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, updEn.Body.Bytes(), &enView)
	if enView.UpMbps != 80 || !enView.HasObfsPassword || enView.ObfsType != domain.TunnelObfsSalamander {
		t.Fatalf("expected preserved up_mbps=80 and HasObfsPassword=true, got %+v", enView)
	}

	// 4. Contradictory clear_obfs_password: true + salamander / obfs_password -> 400 Bad Request.
	for _, bad := range []map[string]any{
		{"clear_obfs_password": true, "obfs_type": "salamander"},
		{"clear_obfs_password": true, "obfs_password": "new-password"},
	} {
		badRec := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, bad, authHdr)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("contradictory PUT %+v = %d, want 400: %s", bad, badRec.Code, badRec.Body.String())
		}
	}

	// 5. PUT clear_obfs_password: true clears obfs_type & encrypted ObfsPassword while preserving WG/token.
	clearRec := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"clear_obfs_password": true,
	}, authHdr)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("PUT clear_obfs_password = %d: %s", clearRec.Code, clearRec.Body.String())
	}
	assertRedactedBody(t, clearRec.Body.String(), "secret-obfs-123")
	var clearedView domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, clearRec.Body.Bytes(), &clearedView)
	if clearedView.ObfsType != domain.TunnelObfsNone || clearedView.HasObfsPassword {
		t.Fatalf("expected cleared obfs_type and HasObfsPassword=false, got %+v", clearedView)
	}
	storedAfterClear, err := st.GetReverseTunnel(ctx, created.ID)
	if err != nil {
		t.Fatalf("st.GetReverseTunnel after clear: %v", err)
	}
	bundleAfterClear, err := compiler.DecryptTunnelSecrets(srv.cfg.MasterKey, storedAfterClear.SecretEnc)
	if err != nil {
		t.Fatalf("DecryptTunnelSecrets after clear: %v", err)
	}
	if bundleAfterClear.ObfsPassword != "" ||
		bundleAfterClear.SharedToken != bundle0.SharedToken ||
		bundleAfterClear.EntryPrivateKey != bundle0.EntryPrivateKey {
		t.Fatalf("expected ObfsPassword cleared and WG/SharedToken preserved, got %+v", bundleAfterClear)
	}

	// Enabling salamander on PUT without existing or new obfs_password, or with whitespace-only password -> 400.
	if r := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"obfs_type": "salamander",
	}, authHdr); r.Code != http.StatusBadRequest {
		t.Fatalf("PUT salamander without password = %d, want 400: %s", r.Code, r.Body.String())
	}
	if r := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"obfs_type":     "salamander",
		"obfs_password": "   ",
	}, authHdr); r.Code != http.StatusBadRequest {
		t.Fatalf("PUT salamander with whitespace password = %d, want 400: %s", r.Code, r.Body.String())
	}

	// Setting obfs_password via PUT then clearing via explicit obfs_type: "" also clears encrypted ObfsPassword.
	if r := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"obfs_password": "pw-explicit-clear",
	}, authHdr); r.Code != http.StatusOK {
		t.Fatalf("PUT obfs_password auto-salamander = %d: %s", r.Code, r.Body.String())
	}
	explicitClear := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"obfs_type": "",
	}, authHdr)
	if explicitClear.Code != http.StatusOK {
		t.Fatalf("PUT explicit obfs_type empty = %d: %s", explicitClear.Code, explicitClear.Body.String())
	}
	var explicitClearView domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, explicitClear.Body.Bytes(), &explicitClearView)
	if explicitClearView.ObfsType != domain.TunnelObfsNone || explicitClearView.HasObfsPassword {
		t.Fatalf("expected explicit obfs_type='' to clear HasObfsPassword, got %+v", explicitClearView)
	}

	// 6. Transport switch away from quic_mux resets CC/bandwidth/obfs & clears ObfsPassword; explicit QUIC params on non-QUIC PUT -> 400.
	setBrutalSal := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"congestion_control": "brutal",
		"up_mbps":            100,
		"down_mbps":          200,
		"obfs_type":          "salamander",
		"obfs_password":      "pw-switch-reset",
	}, authHdr)
	if setBrutalSal.Code != http.StatusOK {
		t.Fatalf("PUT brutal+salamander = %d: %s", setBrutalSal.Code, setBrutalSal.Body.String())
	}

	badSwitch := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://entry.example.com:8443/bad-switch",
		"congestion_control":    "brutal",
	}, authHdr)
	if badSwitch.Code != http.StatusBadRequest {
		t.Fatalf("transport switch with explicit brutal = %d, want 400: %s", badSwitch.Code, badSwitch.Body.String())
	}

	switchRec := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, map[string]any{
		"transport":             "wss_yamux",
		"entry_listen_endpoint": "wss://entry.example.com:8443/switched",
	}, authHdr)
	if switchRec.Code != http.StatusOK {
		t.Fatalf("transport switch to wss_yamux = %d: %s", switchRec.Code, switchRec.Body.String())
	}
	assertRedactedBody(t, switchRec.Body.String(), "pw-switch-reset")
	var switchedView domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, switchRec.Body.Bytes(), &switchedView)
	if switchedView.Transport != domain.TunnelTransportWSSYamux ||
		switchedView.CongestionControl != domain.TunnelCCBBR ||
		switchedView.UpMbps != 0 || switchedView.DownMbps != 0 ||
		switchedView.ObfsType != domain.TunnelObfsNone || switchedView.HasObfsPassword {
		t.Fatalf("expected QUIC fields reset on transport switch, got %+v", switchedView)
	}
	storedAfterSwitch, err := st.GetReverseTunnel(ctx, created.ID)
	if err != nil {
		t.Fatalf("st.GetReverseTunnel after switch: %v", err)
	}
	bundleAfterSwitch, err := compiler.DecryptTunnelSecrets(srv.cfg.MasterKey, storedAfterSwitch.SecretEnc)
	if err != nil {
		t.Fatalf("DecryptTunnelSecrets after switch: %v", err)
	}
	if bundleAfterSwitch.ObfsPassword != "" {
		t.Fatalf("expected ObfsPassword cleared on transport switch, got %q", bundleAfterSwitch.ObfsPassword)
	}

	// Non-QUIC PUT rejecting invalid explicit QUIC settings -> 400.
	for _, badNonQUIC := range []map[string]any{
		{"congestion_control": "reno"},
		{"up_mbps": 10},
		{"down_mbps": -1},
		{"obfs_type": "salamander"},
		{"obfs_password": "nope"},
	} {
		r := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+created.ID, badNonQUIC, authHdr)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("non-QUIC PUT %+v = %d, want 400: %s", badNonQUIC, r.Code, r.Body.String())
		}
	}
}

func TestPortConflicts_SharedQUICSalamanderParity(t *testing.T) {
	srv, st, _, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ap := srv.AdminPath()
	ctx := context.Background()

	entryMach := createNATTestMachine(t, srv, authHdr, "Entry-Parity", "203.0.113.40", "public")
	otherEntry := createNATTestMachine(t, srv, authHdr, "Other-Entry-Parity", "203.0.113.41", "public")
	targetMach := createNATTestMachine(t, srv, authHdr, "Target-Parity", "", "nat_reverse")
	thirdMach := createNATTestMachine(t, srv, authHdr, "Third-Parity", "", "nat_reverse")
	reportSalamanderReady(t, srv, st, entryMach, otherEntry, targetMach, thirdMach)

	createTargetInbound := func(machID, tag string, port int) domain.Inbound {
		t.Helper()
		rec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
			"machine_id":  machID,
			"tag":         tag,
			"protocol":    "vless",
			"listen":      "127.0.0.1",
			"listen_port": port,
			"tls_mode":    "none",
		}, authHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /api/inbounds %s = %d: %s", tag, rec.Code, rec.Body.String())
		}
		var inb domain.Inbound
		mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &inb)
		return inb
	}

	targetVLESS1 := createTargetInbound(targetMach.ID, "target-vless-1", 22443)
	targetVLESS2 := createTargetInbound(thirdMach.ID, "target-vless-2", 22444)

	// 1. Tunnel A: enabled quic_mux on :52443 with Salamander "pw-alpha" -> 201 Created.
	recA := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "sal-alpha-1",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52443",
		"entry_local_port":      19401,
		"target_inbound_id":     targetVLESS1.ID,
		"obfs_type":             "salamander",
		"obfs_password":         "pw-alpha",
	}, authHdr)
	if recA.Code != http.StatusCreated {
		t.Fatalf("create tunnel A = %d: %s", recA.Code, recA.Body.String())
	}
	var tunA domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, recA.Body.Bytes(), &tunA)

	// 2. Tunnel B: enabled quic_mux on :52443 with NO Salamander -> 409 Conflict.
	recB := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "sal-none-conflict",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52443",
		"entry_local_port":      19402,
		"target_inbound_id":     targetVLESS2.ID,
	}, authHdr)
	if recB.Code != http.StatusConflict {
		t.Fatalf("create tunnel B (no obfs vs salamander) = %d, want 409: %s", recB.Code, recB.Body.String())
	}

	// 3. Tunnel C: enabled quic_mux on :52443 with DIFFERENT password "pw-beta" -> 409 Conflict (no password leak in error).
	recC := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "sal-beta-conflict",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52443",
		"entry_local_port":      19403,
		"target_inbound_id":     targetVLESS2.ID,
		"obfs_type":             "salamander",
		"obfs_password":         "pw-beta",
	}, authHdr)
	if recC.Code != http.StatusConflict {
		t.Fatalf("create tunnel C (pw-beta vs pw-alpha) = %d, want 409: %s", recC.Code, recC.Body.String())
	}
	if strings.Contains(recC.Body.String(), "pw-alpha") || strings.Contains(recC.Body.String(), "pw-beta") {
		t.Fatalf("409 error response leaked salamander password: %s", recC.Body.String())
	}

	// 4. Tunnel D: enabled quic_mux on :52443 with MATCHING password "pw-alpha" -> 201 Created.
	recD := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "sal-alpha-2",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52443",
		"entry_local_port":      19404,
		"target_inbound_id":     targetVLESS2.ID,
		"obfs_type":             "salamander",
		"obfs_password":         "pw-alpha",
	}, authHdr)
	if recD.Code != http.StatusCreated {
		t.Fatalf("create tunnel D (matching pw-alpha) = %d: %s", recD.Code, recD.Body.String())
	}
	var tunD domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, recD.Body.Bytes(), &tunD)

	// 5. Partial PUT { up_mbps: 120 } on shared tunnel D -> 200 OK (validates stored "pw-alpha" parity).
	recDUp := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+tunD.ID, map[string]any{
		"up_mbps": 120,
	}, authHdr)
	if recDUp.Code != http.StatusOK {
		t.Fatalf("partial PUT up_mbps on shared tunnel D = %d: %s", recDUp.Code, recDUp.Body.String())
	}

	// 6. PUT D to mismatched password "pw-beta" or clear_obfs_password -> 409 Conflict.
	recDBadPw := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+tunD.ID, map[string]any{
		"obfs_password": "pw-beta",
	}, authHdr)
	if recDBadPw.Code != http.StatusConflict {
		t.Fatalf("PUT D mismatched obfs_password = %d, want 409: %s", recDBadPw.Code, recDBadPw.Body.String())
	}
	recDClear := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+tunD.ID, map[string]any{
		"clear_obfs_password": true,
	}, authHdr)
	if recDClear.Code != http.StatusConflict {
		t.Fatalf("PUT D clear_obfs_password while A enabled = %d, want 409: %s", recDClear.Code, recDClear.Body.String())
	}

	// 7. Disabled exemption: disabled tunnel E on :52443 with "pw-gamma" -> 201; enabling E via PUT -> 409 Conflict.
	recE := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "sal-gamma-disabled",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52443",
		"entry_local_port":      19405,
		"target_inbound_id":     targetVLESS2.ID,
		"obfs_type":             "salamander",
		"obfs_password":         "pw-gamma",
		"enabled":               false,
	}, authHdr)
	if recE.Code != http.StatusCreated {
		t.Fatalf("create disabled tunnel E = %d: %s", recE.Code, recE.Body.String())
	}
	var tunE domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, recE.Body.Bytes(), &tunE)

	recEEnable := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+tunE.ID, map[string]any{
		"enabled": true,
	}, authHdr)
	if recEEnable.Code != http.StatusConflict {
		t.Fatalf("enable tunnel E with mismatched password = %d, want 409: %s", recEEnable.Code, recEEnable.Body.String())
	}

	// 8. Different UDP port :52444 and different Entry machine :52443 with "pw-gamma" -> 201 Created.
	recF := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "sal-other-port",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52444",
		"entry_local_port":      19406,
		"target_inbound_id":     targetVLESS2.ID,
		"obfs_type":             "salamander",
		"obfs_password":         "pw-gamma",
	}, authHdr)
	if recF.Code != http.StatusCreated {
		t.Fatalf("create tunnel F on :52444 = %d: %s", recF.Code, recF.Body.String())
	}

	recG := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "sal-other-entry",
		"entry_machine_id":      otherEntry.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://other-entry.example.com:52443",
		"entry_local_port":      19407,
		"target_inbound_id":     targetVLESS2.ID,
		"obfs_type":             "salamander",
		"obfs_password":         "pw-gamma",
	}, authHdr)
	if recG.Code != http.StatusCreated {
		t.Fatalf("create tunnel G on other entry = %d: %s", recG.Code, recG.Body.String())
	}

	// 9. EntryBindAddr override onto :52443 with mismatched password -> 409 Conflict.
	recBindConflict := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "sal-bind-override-conflict",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:53443",
		"entry_bind_addr":       "0.0.0.0:52443",
		"entry_local_port":      19408,
		"target_inbound_id":     targetVLESS2.ID,
		"obfs_type":             "salamander",
		"obfs_password":         "pw-beta",
	}, authHdr)
	if recBindConflict.Code != http.StatusConflict {
		t.Fatalf("create bind_addr override conflict = %d, want 409: %s", recBindConflict.Code, recBindConflict.Body.String())
	}

	// 10. Auto-create mode failing shared-port Salamander parity (409) must NOT persist any inbound/outbound.
	beforeTargetInbs, err := st.ListInboundsByMachine(ctx, thirdMach.ID)
	if err != nil {
		t.Fatalf("ListInboundsByMachine(third): %v", err)
	}
	beforeEntryOuts, err := st.ListOutboundsByMachine(ctx, entryMach.ID)
	if err != nil {
		t.Fatalf("ListOutboundsByMachine(entry): %v", err)
	}
	recAutoConflict := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                       "sal-auto-conflict",
		"entry_machine_id":           entryMach.ID,
		"target_machine_id":          thirdMach.ID,
		"transport":                  "quic_mux",
		"entry_listen_endpoint":      "quic://entry.example.com:52443",
		"auto_create_target_inbound": true,
		"inner_protocol":             "vless",
		"auto_create_entry_outbound": true,
		"obfs_type":                  "salamander",
		"obfs_password":              "pw-beta",
	}, authHdr)
	if recAutoConflict.Code != http.StatusConflict {
		t.Fatalf("auto_create conflict = %d, want 409: %s", recAutoConflict.Code, recAutoConflict.Body.String())
	}
	afterTargetInbs, _ := st.ListInboundsByMachine(ctx, thirdMach.ID)
	afterEntryOuts, _ := st.ListOutboundsByMachine(ctx, entryMach.ID)
	if len(afterTargetInbs) != len(beforeTargetInbs) || len(afterEntryOuts) != len(beforeEntryOuts) {
		t.Fatalf("expected zero orphaned inbounds/outbounds on 409 parity failure: inb %d->%d, out %d->%d",
			len(beforeTargetInbs), len(afterTargetInbs), len(beforeEntryOuts), len(afterEntryOuts))
	}

	// 11. Fail-closed on corrupted existing SecretEnc -> 500 Internal Server Error (on both sibling POST and self PUT).
	corruptA, err := st.GetReverseTunnel(ctx, tunA.ID)
	if err != nil {
		t.Fatalf("st.GetReverseTunnel(A): %v", err)
	}
	corruptA.SecretEnc = "not-valid-aes-gcm-ciphertext"
	if err := st.UpdateReverseTunnel(ctx, corruptA); err != nil {
		t.Fatalf("st.UpdateReverseTunnel(corruptA): %v", err)
	}
	recH := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "sal-corrupt-existing",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     thirdMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:52443",
		"entry_local_port":      19409,
		"target_inbound_id":     targetVLESS2.ID,
		"obfs_type":             "salamander",
		"obfs_password":         "pw-alpha",
	}, authHdr)
	if recH.Code != http.StatusInternalServerError {
		t.Fatalf("create tunnel H with corrupted sibling SecretEnc = %d, want 500: %s", recH.Code, recH.Body.String())
	}
	recPutCorrupt := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+tunA.ID, map[string]any{
		"up_mbps": 50,
	}, authHdr)
	if recPutCorrupt.Code != http.StatusInternalServerError {
		t.Fatalf("PUT tunnel A with corrupted SecretEnc = %d, want 500: %s", recPutCorrupt.Code, recPutCorrupt.Body.String())
	}
}

func TestPortConflicts_ConcurrentSharedQUICSalamanderParity(t *testing.T) {
	doHTTPJSON := func(client *http.Client, method, fullURL, token string, payload any) (int, string, error) {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, "", err
		}
		req, err := http.NewRequest(method, fullURL, bytes.NewReader(raw))
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return resp.StatusCode, "", readErr
		}
		return resp.StatusCode, string(body), nil
	}

	t.Run("ConcurrentPostManualSharedPort", func(t *testing.T) {
		srv, st, _, token := newNATTestEnv(t, nil)
		ts := httptest.NewServer(srv)
		defer ts.Close()
		authHdr := map[string]string{"Authorization": "Bearer " + token}
		ap := srv.AdminPath()
		ctx := context.Background()

		entryMach := createNATTestMachine(t, srv, authHdr, "Entry-ConcPost", "203.0.113.50", "public")
		targetMach := createNATTestMachine(t, srv, authHdr, "Target-ConcPost", "", "nat_reverse")
		reportSalamanderReady(t, srv, st, entryMach, targetMach)

		inbRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
			"machine_id":  targetMach.ID,
			"tag":         "target-vless-conc-post",
			"protocol":    "vless",
			"listen":      "127.0.0.1",
			"listen_port": 22510,
			"tls_mode":    "none",
		}, authHdr)
		if inbRec.Code != http.StatusCreated {
			t.Fatalf("POST /api/inbounds = %d: %s", inbRec.Code, inbRec.Body.String())
		}
		var targetVLESS domain.Inbound
		mustUnmarshalPortConflictJSON(t, inbRec.Body.Bytes(), &targetVLESS)

		const totalReqs = 16
		type postResult struct {
			idx      int
			password string
			status   int
			body     string
			err      error
		}
		results := make([]postResult, totalReqs)
		client := ts.Client()
		startCh := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(totalReqs)

		for i := 0; i < totalReqs; i++ {
			pw := "pass-A"
			if i%2 == 1 {
				pw = "pass-B"
			}
			go func(idx int, obfsPass string) {
				defer wg.Done()
				<-startCh
				status, body, err := doHTTPJSON(client, http.MethodPost, ts.URL+ap+"/api/reverse-tunnels", token, map[string]any{
					"name":                       fmt.Sprintf("conc-post-%02d", idx),
					"entry_machine_id":           entryMach.ID,
					"target_machine_id":          targetMach.ID,
					"transport":                  "quic_mux",
					"entry_listen_endpoint":      "quic://127.0.0.1:39443",
					"entry_local_port":           19500 + idx,
					"target_inbound_id":          targetVLESS.ID,
					"auto_create_target_inbound": false,
					"obfs_type":                  "salamander",
					"obfs_password":              obfsPass,
				})
				results[idx] = postResult{
					idx:      idx,
					password: obfsPass,
					status:   status,
					body:     body,
					err:      err,
				}
			}(i, pw)
		}

		close(startCh)
		wg.Wait()

		var createdPassA, createdPassB, conflict int
		for _, res := range results {
			if res.err != nil {
				t.Fatalf("POST #%d (%s) transport error: %v", res.idx, res.password, res.err)
			}
			switch res.status {
			case http.StatusCreated:
				if res.password == "pass-A" {
					createdPassA++
				} else {
					createdPassB++
				}
			case http.StatusConflict:
				conflict++
			default:
				t.Fatalf("POST #%d (%s) unexpected status %d: %s", res.idx, res.password, res.status, res.body)
			}
		}
		if createdPassA != 0 && createdPassB != 0 {
			t.Fatalf("shared-port parity race: createdPassA=%d, createdPassB=%d, conflict=%d", createdPassA, createdPassB, conflict)
		}
		created := createdPassA + createdPassB
		if created+conflict != totalReqs || created != 8 || conflict != 8 {
			t.Fatalf("unexpected counts: createdPassA=%d createdPassB=%d conflict=%d (want 8 created and 8 conflict)",
				createdPassA, createdPassB, conflict)
		}

		tunnels, err := st.ListReverseTunnelsByMachine(ctx, entryMach.ID)
		if err != nil {
			t.Fatalf("ListReverseTunnelsByMachine: %v", err)
		}
		if len(tunnels) != created {
			t.Fatalf("DB tunnel count = %d, want %d", len(tunnels), created)
		}

		compiled, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      entryMach,
			Tunnels:      tunnels,
			InboundsByID: map[string]domain.Inbound{targetVLESS.ID: targetVLESS},
			DecryptKey:   srv.cfg.MasterKey,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels: %v", err)
		}
		if len(compiled.DesiredTunnels) != created {
			t.Fatalf("len(DesiredTunnels) = %d, want %d", len(compiled.DesiredTunnels), created)
		}
		wantPass := "pass-A"
		if createdPassB > 0 {
			wantPass = "pass-B"
		}
		for i, dt := range compiled.DesiredTunnels {
			if dt.ObfsType != string(domain.TunnelObfsSalamander) || dt.ObfsPassword != wantPass {
				t.Fatalf("DesiredTunnels[%d] obfs = (%q, %q), want (%q, %q)", i, dt.ObfsType, dt.ObfsPassword, domain.TunnelObfsSalamander, wantPass)
			}
		}
	})

	t.Run("ConcurrentPutSharedPort", func(t *testing.T) {
		srv, st, _, token := newNATTestEnv(t, nil)
		ts := httptest.NewServer(srv)
		defer ts.Close()
		authHdr := map[string]string{"Authorization": "Bearer " + token}
		ap := srv.AdminPath()
		ctx := context.Background()

		entryMach := createNATTestMachine(t, srv, authHdr, "Entry-ConcPut", "203.0.113.51", "public")
		targetMach1 := createNATTestMachine(t, srv, authHdr, "Target-ConcPut-1", "", "nat_reverse")
		targetMach2 := createNATTestMachine(t, srv, authHdr, "Target-ConcPut-2", "", "nat_reverse")
		reportSalamanderReady(t, srv, st, entryMach, targetMach1, targetMach2)

		createTargetInbound := func(machID, tag string, port int) domain.Inbound {
			t.Helper()
			r := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
				"machine_id":  machID,
				"tag":         tag,
				"protocol":    "vless",
				"listen":      "127.0.0.1",
				"listen_port": port,
				"tls_mode":    "none",
			}, authHdr)
			if r.Code != http.StatusCreated {
				t.Fatalf("POST /api/inbounds %s = %d: %s", tag, r.Code, r.Body.String())
			}
			var inb domain.Inbound
			mustUnmarshalPortConflictJSON(t, r.Body.Bytes(), &inb)
			return inb
		}
		inb1 := createTargetInbound(targetMach1.ID, "target-vless-put-1", 22521)
		inb2 := createTargetInbound(targetMach2.ID, "target-vless-put-2", 22522)

		createInitialTunnel := func(name, targetID, inbID string, epPort, localPort int, pass string) domain.ReverseTunnel {
			t.Helper()
			r := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
				"name":                  name,
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": fmt.Sprintf("quic://127.0.0.1:%d", epPort),
				"entry_local_port":      localPort,
				"target_inbound_id":     inbID,
				"obfs_type":             "salamander",
				"obfs_password":         pass,
			}, authHdr)
			if r.Code != http.StatusCreated {
				t.Fatalf("create %s = %d: %s", name, r.Code, r.Body.String())
			}
			var tun domain.ReverseTunnel
			mustUnmarshalPortConflictJSON(t, r.Body.Bytes(), &tun)
			return tun
		}

		tun1 := createInitialTunnel("put-race-1", targetMach1.ID, inb1.ID, 39501, 19601, "init-1")
		tun2 := createInitialTunnel("put-race-2", targetMach2.ID, inb2.ID, 39502, 19602, "init-2")

		client := ts.Client()
		const rounds = 12
		for round := 0; round < rounds; round++ {
			sharedPort := 39600 + round
			endpoint := fmt.Sprintf("quic://127.0.0.1:%d", sharedPort)

			type putResult struct {
				status int
				body   string
				err    error
			}
			results := make([]putResult, 2)
			startCh := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)

			jobs := []struct {
				idx  int
				id   string
				pass string
			}{
				{0, tun1.ID, fmt.Sprintf("alpha-%d", round)},
				{1, tun2.ID, fmt.Sprintf("beta-%d", round)},
			}
			for _, job := range jobs {
				go func(idx int, id, pass string) {
					defer wg.Done()
					<-startCh
					status, body, err := doHTTPJSON(client, http.MethodPut, ts.URL+ap+"/api/reverse-tunnels/"+id, token, map[string]any{
						"entry_listen_endpoint": endpoint,
						"obfs_type":             "salamander",
						"obfs_password":         pass,
					})
					results[idx] = putResult{status: status, body: body, err: err}
				}(job.idx, job.id, job.pass)
			}

			close(startCh)
			wg.Wait()

			var okCount, conflictCount int
			for idx, res := range results {
				if res.err != nil {
					t.Fatalf("round %d PUT #%d transport error: %v", round, idx, res.err)
				}
				switch res.status {
				case http.StatusOK:
					okCount++
				case http.StatusConflict:
					conflictCount++
				default:
					t.Fatalf("round %d PUT #%d unexpected status %d: %s", round, idx, res.status, res.body)
				}
			}
			if okCount != 1 || conflictCount != 1 {
				t.Fatalf("round %d shared port %d: got ok=%d conflict=%d, want ok=1 conflict=1 (res0=%d res1=%d)",
					round, sharedPort, okCount, conflictCount, results[0].status, results[1].status)
			}
		}

		// Verify compiled config for entryMach remains valid and consistent after all rounds.
		tunnels, err := st.ListReverseTunnelsByMachine(ctx, entryMach.ID)
		if err != nil {
			t.Fatalf("ListReverseTunnelsByMachine: %v", err)
		}
		if _, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      entryMach,
			Tunnels:      tunnels,
			InboundsByID: map[string]domain.Inbound{inb1.ID: inb1, inb2.ID: inb2},
			DecryptKey:   srv.cfg.MasterKey,
		}); err != nil {
			t.Fatalf("CompileMachineTunnels after rounds: %v", err)
		}
	})

	t.Run("ConcurrentPutMovingEntryMachine", func(t *testing.T) {
		srv, st, _, token := newNATTestEnv(t, nil)
		ts := httptest.NewServer(srv)
		defer ts.Close()
		authHdr := map[string]string{"Authorization": "Bearer " + token}
		ap := srv.AdminPath()
		ctx := context.Background()

		entry1 := createNATTestMachine(t, srv, authHdr, "Entry-Move-1", "203.0.113.52", "public")
		entry2 := createNATTestMachine(t, srv, authHdr, "Entry-Move-2", "203.0.113.53", "public")
		target1 := createNATTestMachine(t, srv, authHdr, "Target-Move-1", "", "nat_reverse")
		target2 := createNATTestMachine(t, srv, authHdr, "Target-Move-2", "", "nat_reverse")
		reportSalamanderReady(t, srv, st, entry1, entry2, target1, target2)

		createTargetInbound := func(machID, tag string, port int) domain.Inbound {
			t.Helper()
			r := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
				"machine_id":  machID,
				"tag":         tag,
				"protocol":    "vless",
				"listen":      "127.0.0.1",
				"listen_port": port,
				"tls_mode":    "none",
			}, authHdr)
			if r.Code != http.StatusCreated {
				t.Fatalf("POST /api/inbounds %s = %d: %s", tag, r.Code, r.Body.String())
			}
			var inb domain.Inbound
			mustUnmarshalPortConflictJSON(t, r.Body.Bytes(), &inb)
			return inb
		}
		inb1 := createTargetInbound(target1.ID, "target-move-1", 22531)
		inb2 := createTargetInbound(target2.ID, "target-move-2", 22532)

		// Existing tunnel on entry2:39702 with "pass-M2".
		rExist := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
			"name":                  "entry2-anchor",
			"entry_machine_id":      entry2.ID,
			"target_machine_id":     target2.ID,
			"transport":             "quic_mux",
			"entry_listen_endpoint": "quic://127.0.0.1:39702",
			"entry_local_port":      19702,
			"target_inbound_id":     inb2.ID,
			"obfs_type":             "salamander",
			"obfs_password":         "pass-M2",
		}, authHdr)
		if rExist.Code != http.StatusCreated {
			t.Fatalf("create anchor = %d: %s", rExist.Code, rExist.Body.String())
		}

		// Tunnel initially on entry1:39701.
		rMov := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
			"name":                  "movable-tun",
			"entry_machine_id":      entry1.ID,
			"target_machine_id":     target1.ID,
			"transport":             "quic_mux",
			"entry_listen_endpoint": "quic://127.0.0.1:39701",
			"entry_local_port":      19701,
			"target_inbound_id":     inb1.ID,
			"obfs_type":             "salamander",
			"obfs_password":         "pass-M1",
		}, authHdr)
		if rMov.Code != http.StatusCreated {
			t.Fatalf("create movable = %d: %s", rMov.Code, rMov.Body.String())
		}
		var movable domain.ReverseTunnel
		mustUnmarshalPortConflictJSON(t, rMov.Body.Bytes(), &movable)

		client := ts.Client()
		type putRes struct {
			status int
			body   string
			err    error
		}
		results := make([]putRes, 2)
		startCh := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		// Goroutine 0 moves movable to entry2:39702 with matching "pass-M2".
		go func() {
			defer wg.Done()
			<-startCh
			stCode, body, err := doHTTPJSON(client, http.MethodPut, ts.URL+ap+"/api/reverse-tunnels/"+movable.ID, token, map[string]any{
				"entry_machine_id":      entry2.ID,
				"entry_listen_endpoint": "quic://127.0.0.1:39702",
				"obfs_type":             "salamander",
				"obfs_password":         "pass-M2",
			})
			results[0] = putRes{status: stCode, body: body, err: err}
		}()

		// Goroutine 1 concurrently updates endpoint to :39702 with mismatched "wrong-pass" (peeking entry1 before move).
		go func() {
			defer wg.Done()
			<-startCh
			stCode, body, err := doHTTPJSON(client, http.MethodPut, ts.URL+ap+"/api/reverse-tunnels/"+movable.ID, token, map[string]any{
				"entry_listen_endpoint": "quic://127.0.0.1:39702",
				"obfs_type":             "salamander",
				"obfs_password":         "wrong-pass",
			})
			results[1] = putRes{status: stCode, body: body, err: err}
		}()

		close(startCh)
		wg.Wait()

		for i, res := range results {
			if res.err != nil {
				t.Fatalf("PUT #%d transport error: %v", i, res.err)
			}
			if res.status != http.StatusOK && res.status != http.StatusConflict {
				t.Fatalf("PUT #%d unexpected status %d: %s", i, res.status, res.body)
			}
		}

		// Regardless of lock order, entry2 must never end up with mismatched passwords on :39702.
		entry2Tunnels, err := st.ListReverseTunnelsByMachine(ctx, entry2.ID)
		if err != nil {
			t.Fatalf("ListReverseTunnelsByMachine(entry2): %v", err)
		}
		compiled, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      entry2,
			Tunnels:      entry2Tunnels,
			InboundsByID: map[string]domain.Inbound{inb1.ID: inb1, inb2.ID: inb2},
			DecryptKey:   srv.cfg.MasterKey,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels(entry2): %v", err)
		}
		for _, dt := range compiled.DesiredTunnels {
			if dt.ObfsPassword != "pass-M2" {
				t.Fatalf("entry2 DesiredTunnel leaked mismatched obfs password %q", dt.ObfsPassword)
			}
		}
	})
}

func TestPortConflicts_ConcurrentDeleteAndWizardSerialization(t *testing.T) {
	doHTTPJSON := func(client *http.Client, method, fullURL, token string, payload any) (int, string, error) {
		var bodyReader io.Reader
		if payload != nil {
			raw, err := json.Marshal(payload)
			if err != nil {
				return 0, "", err
			}
			bodyReader = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, fullURL, bodyReader)
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return resp.StatusCode, "", readErr
		}
		return resp.StatusCode, string(body), nil
	}

	t.Run("ConcurrentDeleteVsPut", func(t *testing.T) {
		srv, st, _, token := newNATTestEnv(t, nil)
		ts := httptest.NewServer(srv)
		defer ts.Close()
		authHdr := map[string]string{"Authorization": "Bearer " + token}
		ap := srv.AdminPath()
		ctx := context.Background()

		entry1 := createNATTestMachine(t, srv, authHdr, "Entry-DelPut-1", "203.0.113.61", "public")
		entry2 := createNATTestMachine(t, srv, authHdr, "Entry-DelPut-2", "203.0.113.62", "public")
		target := createNATTestMachine(t, srv, authHdr, "Target-DelPut", "", "nat_reverse")

		inbRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
			"machine_id":  target.ID,
			"tag":         "target-delput",
			"protocol":    "vless",
			"listen":      "127.0.0.1",
			"listen_port": 22610,
			"tls_mode":    "none",
		}, authHdr)
		if inbRec.Code != http.StatusCreated {
			t.Fatalf("POST /api/inbounds = %d: %s", inbRec.Code, inbRec.Body.String())
		}
		var inb domain.Inbound
		mustUnmarshalPortConflictJSON(t, inbRec.Body.Bytes(), &inb)

		client := ts.Client()
		const rounds = 8
		for round := 0; round < rounds; round++ {
			createRec := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
				"name":                  fmt.Sprintf("delput-%d", round),
				"entry_machine_id":      entry1.ID,
				"target_machine_id":     target.ID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": fmt.Sprintf("quic://127.0.0.1:%d", 39800+round),
				"entry_local_port":      19800 + round,
				"target_inbound_id":     inb.ID,
			}, authHdr)
			if createRec.Code != http.StatusCreated {
				t.Fatalf("round %d create = %d: %s", round, createRec.Code, createRec.Body.String())
			}
			var tun domain.ReverseTunnel
			mustUnmarshalPortConflictJSON(t, createRec.Body.Bytes(), &tun)

			entry2Before, err := st.GetMachine(ctx, entry2.ID)
			if err != nil {
				t.Fatalf("GetMachine(entry2) before: %v", err)
			}

			type callRes struct {
				status int
				body   string
				err    error
			}
			var delRes, putRes callRes
			startCh := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)

			go func() {
				defer wg.Done()
				<-startCh
				stCode, body, err := doHTTPJSON(client, http.MethodDelete, ts.URL+ap+"/api/reverse-tunnels/"+tun.ID, token, nil)
				delRes = callRes{status: stCode, body: body, err: err}
			}()

			go func() {
				defer wg.Done()
				<-startCh
				stCode, body, err := doHTTPJSON(client, http.MethodPut, ts.URL+ap+"/api/reverse-tunnels/"+tun.ID, token, map[string]any{
					"entry_machine_id":      entry2.ID,
					"entry_listen_endpoint": fmt.Sprintf("quic://127.0.0.1:%d", 39850+round),
				})
				putRes = callRes{status: stCode, body: body, err: err}
			}()

			close(startCh)
			wg.Wait()

			if delRes.err != nil {
				t.Fatalf("round %d DELETE error: %v", round, delRes.err)
			}
			if putRes.err != nil {
				t.Fatalf("round %d PUT error: %v", round, putRes.err)
			}
			if delRes.status != http.StatusOK {
				t.Fatalf("round %d DELETE status = %d, want 200: %s", round, delRes.status, delRes.body)
			}
			if putRes.status != http.StatusOK && putRes.status != http.StatusNotFound {
				t.Fatalf("round %d PUT status = %d, want 200 or 404: %s", round, putRes.status, putRes.body)
			}

			if putRes.status == http.StatusOK {
				entry2After, err := st.GetMachine(ctx, entry2.ID)
				if err != nil {
					t.Fatalf("GetMachine(entry2) after: %v", err)
				}
				// PUT bumps entry2 once and DELETE (after re-reading moved entry_machine_id) bumps entry2 again.
				if entry2After.DesiredVersion < entry2Before.DesiredVersion+2 {
					t.Fatalf("round %d entry2 DesiredVersion = %d, want >= %d (PUT+DELETE bumps)",
						round, entry2After.DesiredVersion, entry2Before.DesiredVersion+2)
				}
			}

			if _, err := st.GetReverseTunnel(ctx, tun.ID); !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("round %d GetReverseTunnel after DELETE = %v, want ErrNotFound", round, err)
			}
			for _, mid := range []string{entry1.ID, entry2.ID} {
				rem, err := st.ListReverseTunnelsByMachine(ctx, mid)
				if err != nil {
					t.Fatalf("ListReverseTunnelsByMachine(%s): %v", mid, err)
				}
				if len(rem) != 0 {
					t.Fatalf("round %d machine %s still has %d reverse tunnels", round, mid, len(rem))
				}
			}
		}
	})

	t.Run("ConcurrentWizardNatReverseVsReverseTunnel", func(t *testing.T) {
		srv, st, _, token := newNATTestEnv(t, nil)
		ts := httptest.NewServer(srv)
		defer ts.Close()
		authHdr := map[string]string{"Authorization": "Bearer " + token}
		ap := srv.AdminPath()
		ctx := context.Background()

		entryMach := createNATTestMachine(t, srv, authHdr, "Entry-WizConc", "203.0.113.63", "public")
		targetMach := createNATTestMachine(t, srv, authHdr, "Target-WizConc", "", "nat_reverse")

		inbRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
			"machine_id":  targetMach.ID,
			"tag":         "target-wizconc",
			"protocol":    "vless",
			"listen":      "127.0.0.1",
			"listen_port": 22620,
			"tls_mode":    "none",
		}, authHdr)
		if inbRec.Code != http.StatusCreated {
			t.Fatalf("POST /api/inbounds = %d: %s", inbRec.Code, inbRec.Body.String())
		}
		var inb domain.Inbound
		mustUnmarshalPortConflictJSON(t, inbRec.Body.Bytes(), &inb)

		grpRec := doReq(t, srv, http.MethodPost, ap+"/api/user-groups", map[string]any{
			"name": "wiz-conc-group",
		}, authHdr)
		if grpRec.Code != http.StatusCreated {
			t.Fatalf("POST /api/user-groups = %d: %s", grpRec.Code, grpRec.Body.String())
		}
		var grp domain.UserGroup
		mustUnmarshalPortConflictJSON(t, grpRec.Body.Bytes(), &grp)

		client := ts.Client()

		// Part A: Concurrent wizard provision (nat_reverse_landing) vs POST /api/reverse-tunnels
		// racing on the same entry_machine_id and entry_local_port.
		const rounds = 6
		for round := 0; round < rounds; round++ {
			sharedLocalPort := 19900 + round
			type resT struct {
				status int
				body   string
				err    error
			}
			var wizRes, tunRes resT
			startCh := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)

			go func() {
				defer wg.Done()
				<-startCh
				stCode, body, err := doHTTPJSON(client, http.MethodPost, ts.URL+ap+"/api/wizard/provision", token, map[string]any{
					"template":         "nat_reverse_landing",
					"entry_machine_id": entryMach.ID,
					"machine": map[string]any{
						"name": fmt.Sprintf("wiz-race-%d", round),
					},
					"landing_inbound": map[string]any{
						"protocol":    "vless",
						"listen_port": 20500 + round,
						"tls_mode":    "none",
					},
					"tunnel": map[string]any{
						"name":                  fmt.Sprintf("wiz-tun-%d", round),
						"transport":             "wss_yamux",
						"entry_listen_endpoint": fmt.Sprintf("wss://203.0.113.63:9443/wiz-race-%d", round),
						"entry_local_port":      sharedLocalPort,
					},
					"entry_forward": map[string]any{
						"mode":        "direct_port",
						"public_port": 29900 + round,
					},
					"group_ids": []string{grp.ID},
				})
				wizRes = resT{status: stCode, body: body, err: err}
			}()

			go func() {
				defer wg.Done()
				<-startCh
				stCode, body, err := doHTTPJSON(client, http.MethodPost, ts.URL+ap+"/api/reverse-tunnels", token, map[string]any{
					"name":                  fmt.Sprintf("rt-race-%d", round),
					"entry_machine_id":      entryMach.ID,
					"target_machine_id":     targetMach.ID,
					"transport":             "wss_yamux",
					"entry_listen_endpoint": fmt.Sprintf("wss://203.0.113.63:9443/rt-race-%d", round),
					"entry_local_port":      sharedLocalPort,
					"target_inbound_id":     inb.ID,
				})
				tunRes = resT{status: stCode, body: body, err: err}
			}()

			close(startCh)
			wg.Wait()

			if wizRes.err != nil {
				t.Fatalf("round %d wizard error: %v", round, wizRes.err)
			}
			if tunRes.err != nil {
				t.Fatalf("round %d reverse-tunnel error: %v", round, tunRes.err)
			}
			var createdCount, conflictCount int
			for _, r := range []resT{wizRes, tunRes} {
				switch r.status {
				case http.StatusCreated:
					createdCount++
				case http.StatusConflict:
					conflictCount++
				default:
					t.Fatalf("round %d unexpected status %d: %s", round, r.status, r.body)
				}
			}
			if createdCount != 1 || conflictCount != 1 {
				t.Fatalf("round %d shared entry_local_port %d: created=%d conflict=%d (wiz=%d tun=%d)",
					round, sharedLocalPort, createdCount, conflictCount, wizRes.status, tunRes.status)
			}
		}

		tunnelsAfterA, err := st.ListReverseTunnelsByMachine(ctx, entryMach.ID)
		if err != nil {
			t.Fatalf("ListReverseTunnelsByMachine after Part A: %v", err)
		}
		if len(tunnelsAfterA) != rounds {
			t.Fatalf("Part A tunnel count = %d, want %d", len(tunnelsAfterA), rounds)
		}

		// Part B: 4 concurrent POST /api/wizard/provision sharing entryMach + grp.ID with auto-allocated direct_port.
		const multiWorkers = 4
		type multiRes struct {
			status int
			body   string
			err    error
		}
		mResults := make([]multiRes, multiWorkers)
		startB := make(chan struct{})
		var wgB sync.WaitGroup
		wgB.Add(multiWorkers)
		for i := 0; i < multiWorkers; i++ {
			go func(idx int) {
				defer wgB.Done()
				<-startB
				stCode, body, err := doHTTPJSON(client, http.MethodPost, ts.URL+ap+"/api/wizard/provision", token, map[string]any{
					"template":         "nat_reverse_landing",
					"entry_machine_id": entryMach.ID,
					"machine": map[string]any{
						"name": fmt.Sprintf("wiz-multi-%d", idx),
					},
					"tunnel": map[string]any{
						"name":                  fmt.Sprintf("wiz-multi-tun-%d", idx),
						"transport":             "wss_yamux",
						"entry_listen_endpoint": fmt.Sprintf("wss://203.0.113.63:9443/wiz-multi-%d", idx),
						"entry_local_port":      19920 + idx,
					},
					"entry_forward": map[string]any{
						"mode": "direct_port",
					},
					"group_ids": []string{grp.ID},
				})
				mResults[idx] = multiRes{status: stCode, body: body, err: err}
			}(i)
		}
		close(startB)
		wgB.Wait()

		allocatedPorts := make(map[int]bool, multiWorkers)
		expectedNodeIDs := make([]string, 0, multiWorkers)
		for i, res := range mResults {
			if res.err != nil {
				t.Fatalf("Part B #%d error: %v", i, res.err)
			}
			if res.status != http.StatusCreated {
				t.Fatalf("Part B #%d status = %d, want 201: %s", i, res.status, res.body)
			}
			var prov wizardProvisionResponse
			mustUnmarshalPortConflictJSON(t, []byte(res.body), &prov)
			if len(prov.Nodes) != 1 {
				t.Fatalf("Part B #%d nodes = %d, want 1", i, len(prov.Nodes))
			}
			port := prov.Nodes[0].ServerPort
			if allocatedPorts[port] {
				t.Fatalf("Part B duplicate auto-allocated direct_port %d", port)
			}
			allocatedPorts[port] = true
			expectedNodeIDs = append(expectedNodeIDs, prov.Nodes[0].ID)
		}

		grpNodes, err := st.ListNodesForGroup(ctx, grp.ID)
		if err != nil {
			t.Fatalf("ListNodesForGroup: %v", err)
		}
		grpNodeSet := make(map[string]bool, len(grpNodes))
		for _, n := range grpNodes {
			grpNodeSet[n.ID] = true
		}
		for _, nid := range expectedNodeIDs {
			if !grpNodeSet[nid] {
				t.Fatalf("group %s lost wizard node %s under concurrent SetGroupNodes", grp.ID, nid)
			}
		}
	})
}

func TestPortConflicts_WizardNatReverseQUICAndWireGuardParity(t *testing.T) {
	srv, st, _, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ap := srv.AdminPath()
	ctx := context.Background()

	entryMach := createNATTestMachine(t, srv, authHdr, "Entry-WizParity", "1.1.1.1", "public")
	targetMach := createNATTestMachine(t, srv, authHdr, "Target-WizParity", "", "nat_reverse")
	reportSalamanderReady(t, srv, st, entryMach, targetMach)

	inbRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":  targetMach.ID,
		"tag":         "target-wiz-parity",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 22701,
		"tls_mode":    "none",
	}, authHdr)
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/inbounds = %d: %s", inbRec.Code, inbRec.Body.String())
	}
	var targetInb domain.Inbound
	mustUnmarshalPortConflictJSON(t, inbRec.Body.Bytes(), &targetInb)

	// Existing Salamander quic_mux tunnel occupying Entry UDP :51820.
	salRec := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "existing-sal-quic",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://1.1.1.1:51820",
		"entry_local_port":      18701,
		"target_inbound_id":     targetInb.ID,
		"obfs_type":             "salamander",
		"obfs_password":         "wiz-sal-pass",
	}, authHdr)
	if salRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/reverse-tunnels (salamander) = %d: %s", salRec.Code, salRec.Body.String())
	}

	// 1. Wizard quic_mux on :51820 (no obfs) vs existing Salamander quic_mux -> 409 Conflict (preview & provision).
	quicParityPayload := map[string]any{
		"template":         "nat_reverse_landing",
		"entry_machine_id": entryMach.ID,
		"machine": map[string]any{
			"name": "wiz-nat-quic-conflict",
		},
		"tunnel": map[string]any{
			"name":                  "wiz-quic-col",
			"transport":             "quic_mux",
			"entry_listen_endpoint": "quic://1.1.1.1:51820",
			"entry_local_port":      18702,
		},
		"entry_forward": map[string]any{
			"mode":        "direct_port",
			"public_port": 25701,
		},
	}
	if prevRec := doReq(t, srv, http.MethodPost, ap+"/api/wizard/preview", quicParityPayload, authHdr); prevRec.Code != http.StatusConflict {
		t.Fatalf("preview wizard quic_mux vs salamander = %d, want 409: %s", prevRec.Code, prevRec.Body.String())
	}
	if provRec := doReq(t, srv, http.MethodPost, ap+"/api/wizard/provision", quicParityPayload, authHdr); provRec.Code != http.StatusConflict {
		t.Fatalf("provision wizard quic_mux vs salamander = %d, want 409: %s", provRec.Code, provRec.Body.String())
	}

	// 2. Wizard wireguard explicitly targeting :51820 occupied by quic_mux -> 409 Conflict.
	wgExplicitCol := doReq(t, srv, http.MethodPost, ap+"/api/wizard/provision", map[string]any{
		"template":         "nat_reverse_landing",
		"entry_machine_id": entryMach.ID,
		"machine": map[string]any{
			"name": "wiz-nat-wg-conflict",
		},
		"tunnel": map[string]any{
			"name":                  "wiz-wg-col",
			"transport":             "wireguard",
			"entry_listen_endpoint": "1.1.1.1:51820",
			"entry_local_port":      18703,
		},
		"entry_forward": map[string]any{
			"mode":        "direct_port",
			"public_port": 25702,
		},
	}, authHdr)
	if wgExplicitCol.Code != http.StatusConflict {
		t.Fatalf("provision wizard wireguard vs quic_mux = %d, want 409: %s", wgExplicitCol.Code, wgExplicitCol.Body.String())
	}

	// 3. Wizard wireguard with omitted endpoint -> auto-allocates :51821 (skipping :51820 occupied by quic_mux).
	wgAutoRec := doReq(t, srv, http.MethodPost, ap+"/api/wizard/provision", map[string]any{
		"template":         "nat_reverse_landing",
		"entry_machine_id": entryMach.ID,
		"machine": map[string]any{
			"name": "wiz-nat-wg-auto",
		},
		"tunnel": map[string]any{
			"name":             "wiz-wg-auto",
			"transport":        "wireguard",
			"entry_local_port": 18704,
		},
		"entry_forward": map[string]any{
			"mode":        "direct_port",
			"public_port": 25703,
		},
	}, authHdr)
	if wgAutoRec.Code != http.StatusCreated {
		t.Fatalf("provision wizard wireguard auto-alloc = %d, want 201: %s", wgAutoRec.Code, wgAutoRec.Body.String())
	}
	var wgAutoResp wizardProvisionResponse
	mustUnmarshalPortConflictJSON(t, wgAutoRec.Body.Bytes(), &wgAutoResp)
	if wgAutoResp.ReverseTunnel == nil || wgAutoResp.ReverseTunnel.EntryListenEndpoint != "1.1.1.1:51821" {
		t.Fatalf("auto-allocated wireguard endpoint = %+v, want 1.1.1.1:51821", wgAutoResp.ReverseTunnel)
	}

	// 4. Add Hysteria2 inbound with port_hopping 29443-29445 on Entry, then test quic_mux vs port_hopping (409) & auto-alloc (skips to 29446).
	certRec := doReq(t, srv, http.MethodPost, ap+"/api/certificates", map[string]any{
		"domains":       []string{"*.example.com"},
		"acme_provider": "self_signed",
		"issue_now":     true,
	}, authHdr)
	if certRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/certificates = %d: %s", certRec.Code, certRec.Body.String())
	}
	var certResp struct {
		ID string `json:"id"`
	}
	mustUnmarshalPortConflictJSON(t, certRec.Body.Bytes(), &certResp)

	hy2Rec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
		"machine_id":     entryMach.ID,
		"tag":            "entry-hy2-hop",
		"protocol":       "hysteria2",
		"listen":         "0.0.0.0",
		"listen_port":    8443,
		"tls_mode":       "acme_cert",
		"certificate_id": certResp.ID,
		"settings_json":  `{"server_name":"hy2.example.com","port_hopping":"29443-29445"}`,
	}, authHdr)
	if hy2Rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/inbounds (hy2) = %d: %s", hy2Rec.Code, hy2Rec.Body.String())
	}

	quicHopCol := doReq(t, srv, http.MethodPost, ap+"/api/wizard/provision", map[string]any{
		"template":         "nat_reverse_landing",
		"entry_machine_id": entryMach.ID,
		"machine": map[string]any{
			"name": "wiz-nat-quic-hop-col",
		},
		"tunnel": map[string]any{
			"name":                  "wiz-quic-hop-col",
			"transport":             "quic_mux",
			"entry_listen_endpoint": "quic://1.1.1.1:29444",
			"entry_local_port":      18705,
		},
		"entry_forward": map[string]any{
			"mode":        "direct_port",
			"public_port": 25704,
		},
	}, authHdr)
	if quicHopCol.Code != http.StatusConflict {
		t.Fatalf("provision wizard quic_mux inside hy2 port_hopping = %d, want 409: %s", quicHopCol.Code, quicHopCol.Body.String())
	}

	quicAutoRec := doReq(t, srv, http.MethodPost, ap+"/api/wizard/provision", map[string]any{
		"template":         "nat_reverse_landing",
		"entry_machine_id": entryMach.ID,
		"machine": map[string]any{
			"name": "wiz-nat-quic-auto",
		},
		"tunnel": map[string]any{
			"name":             "wiz-quic-auto",
			"transport":        "quic_mux",
			"entry_local_port": 18706,
		},
		"entry_forward": map[string]any{
			"mode":        "direct_port",
			"public_port": 25705,
		},
	}, authHdr)
	if quicAutoRec.Code != http.StatusCreated {
		t.Fatalf("provision wizard quic_mux auto-alloc = %d, want 201: %s", quicAutoRec.Code, quicAutoRec.Body.String())
	}
	var quicAutoResp wizardProvisionResponse
	mustUnmarshalPortConflictJSON(t, quicAutoRec.Body.Bytes(), &quicAutoResp)
	if quicAutoResp.ReverseTunnel == nil || quicAutoResp.ReverseTunnel.EntryListenEndpoint != "quic://1.1.1.1:29446" {
		t.Fatalf("auto-allocated quic_mux endpoint = %+v, want quic://1.1.1.1:29446", quicAutoResp.ReverseTunnel)
	}

	entryTunnels, err := st.ListReverseTunnelsByMachine(ctx, entryMach.ID)
	if err != nil {
		t.Fatalf("ListReverseTunnelsByMachine: %v", err)
	}
	if len(entryTunnels) != 3 {
		t.Fatalf("entry tunnel count = %d, want 3", len(entryTunnels))
	}
}

func TestPortConflicts_ConcurrentInboundVsReverseTunnelSerialization(t *testing.T) {
	doHTTPJSON := func(client *http.Client, method, fullURL, token string, payload any) (int, string, error) {
		var bodyReader io.Reader
		if payload != nil {
			raw, err := json.Marshal(payload)
			if err != nil {
				return 0, "", err
			}
			bodyReader = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, fullURL, bodyReader)
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return resp.StatusCode, "", readErr
		}
		return resp.StatusCode, string(body), nil
	}

	t.Run("ConcurrentPostHysteria2NoRouteVsQUICMux", func(t *testing.T) {
		srv, st, _, token := newNATTestEnv(t, nil)
		ts := httptest.NewServer(srv)
		defer ts.Close()
		authHdr := map[string]string{"Authorization": "Bearer " + token}
		ap := srv.AdminPath()
		ctx := context.Background()

		entryMach := createNATTestMachine(t, srv, authHdr, "Entry-InbRace", "203.0.113.72", "public")
		targetMach := createNATTestMachine(t, srv, authHdr, "Target-InbRace", "", "nat_reverse")

		certRec := doReq(t, srv, http.MethodPost, ap+"/api/certificates", map[string]any{
			"domains":       []string{"*.example.com"},
			"acme_provider": "self_signed",
			"issue_now":     true,
		}, authHdr)
		if certRec.Code != http.StatusCreated {
			t.Fatalf("POST /api/certificates = %d: %s", certRec.Code, certRec.Body.String())
		}
		var certResp struct {
			ID string `json:"id"`
		}
		mustUnmarshalPortConflictJSON(t, certRec.Body.Bytes(), &certResp)

		inbRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
			"machine_id":  targetMach.ID,
			"tag":         "target-inbrace",
			"protocol":    "vless",
			"listen":      "127.0.0.1",
			"listen_port": 22801,
			"tls_mode":    "none",
		}, authHdr)
		if inbRec.Code != http.StatusCreated {
			t.Fatalf("POST /api/inbounds = %d: %s", inbRec.Code, inbRec.Body.String())
		}
		var targetInb domain.Inbound
		mustUnmarshalPortConflictJSON(t, inbRec.Body.Bytes(), &targetInb)

		client := ts.Client()
		const rounds = 16
		for round := 0; round < rounds; round++ {
			sharedPort := 41000 + round
			type resT struct {
				status int
				body   string
				err    error
			}
			var inbRes, tunRes resT
			startCh := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)

			go func() {
				defer wg.Done()
				<-startCh
				stCode, body, err := doHTTPJSON(client, http.MethodPost, ts.URL+ap+"/api/inbounds", token, map[string]any{
					"machine_id":     entryMach.ID,
					"tag":            fmt.Sprintf("hy2-noroute-%d", round),
					"protocol":       "hysteria2",
					"listen":         "0.0.0.0",
					"listen_port":    sharedPort,
					"tls_mode":       "acme_cert",
					"certificate_id": certResp.ID,
					"settings_json":  `{"server_name":"hy2.example.com"}`,
				})
				inbRes = resT{status: stCode, body: body, err: err}
			}()

			go func() {
				defer wg.Done()
				<-startCh
				stCode, body, err := doHTTPJSON(client, http.MethodPost, ts.URL+ap+"/api/reverse-tunnels", token, map[string]any{
					"name":                  fmt.Sprintf("quic-inbrace-%d", round),
					"entry_machine_id":      entryMach.ID,
					"target_machine_id":     targetMach.ID,
					"transport":             "quic_mux",
					"entry_listen_endpoint": fmt.Sprintf("quic://127.0.0.1:%d", sharedPort),
					"entry_local_port":      19600 + round,
					"target_inbound_id":     targetInb.ID,
				})
				tunRes = resT{status: stCode, body: body, err: err}
			}()

			close(startCh)
			wg.Wait()

			if inbRes.err != nil {
				t.Fatalf("round %d POST /api/inbounds error: %v", round, inbRes.err)
			}
			if tunRes.err != nil {
				t.Fatalf("round %d POST /api/reverse-tunnels error: %v", round, tunRes.err)
			}

			var createdCount, conflictCount int
			for _, r := range []resT{inbRes, tunRes} {
				switch r.status {
				case http.StatusCreated:
					createdCount++
				case http.StatusConflict:
					conflictCount++
				default:
					t.Fatalf("round %d unexpected status %d: %s", round, r.status, r.body)
				}
			}
			if createdCount != 1 || conflictCount != 1 {
				t.Fatalf("round %d shared port %d: created=%d conflict=%d (inb=%d tun=%d)",
					round, sharedPort, createdCount, conflictCount, inbRes.status, tunRes.status)
			}
		}

		entryInbs, err := st.ListInboundsByMachine(ctx, entryMach.ID)
		if err != nil {
			t.Fatalf("ListInboundsByMachine: %v", err)
		}
		entryTuns, err := st.ListReverseTunnelsByMachine(ctx, entryMach.ID)
		if err != nil {
			t.Fatalf("ListReverseTunnelsByMachine: %v", err)
		}
		if len(entryInbs)+len(entryTuns) != rounds {
			t.Fatalf("entry inbounds(%d) + tunnels(%d) = %d, want %d", len(entryInbs), len(entryTuns), len(entryInbs)+len(entryTuns), rounds)
		}
		occupiedPorts := make(map[int]string)
		for _, in := range entryInbs {
			occupiedPorts[in.ListenPort] = "inbound:" + in.Tag
		}
		for _, tun := range entryTuns {
			if p, ok := extractReverseTunnelEntryPublicUDPPort(tun); ok {
				if prev, exists := occupiedPorts[p]; exists {
					t.Fatalf("port %d double-occupied by %s and tunnel %s", p, prev, tun.Name)
				}
			}
		}
	})

	t.Run("ConcurrentPutInboundOntoQUICMuxPort", func(t *testing.T) {
		srv, st, _, token := newNATTestEnv(t, nil)
		ts := httptest.NewServer(srv)
		defer ts.Close()
		authHdr := map[string]string{"Authorization": "Bearer " + token}
		ap := srv.AdminPath()
		ctx := context.Background()

		entryMach := createNATTestMachine(t, srv, authHdr, "Entry-PutInb", "203.0.113.73", "public")
		targetMach := createNATTestMachine(t, srv, authHdr, "Target-PutInb", "", "nat_reverse")

		certRec := doReq(t, srv, http.MethodPost, ap+"/api/certificates", map[string]any{
			"domains":       []string{"*.example.com"},
			"acme_provider": "self_signed",
			"issue_now":     true,
		}, authHdr)
		if certRec.Code != http.StatusCreated {
			t.Fatalf("POST /api/certificates = %d: %s", certRec.Code, certRec.Body.String())
		}
		var certResp struct {
			ID string `json:"id"`
		}
		mustUnmarshalPortConflictJSON(t, certRec.Body.Bytes(), &certResp)

		targetInbRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
			"machine_id":  targetMach.ID,
			"tag":         "target-putinb",
			"protocol":    "vless",
			"listen":      "127.0.0.1",
			"listen_port": 22810,
			"tls_mode":    "none",
		}, authHdr)
		if targetInbRec.Code != http.StatusCreated {
			t.Fatalf("POST /api/inbounds = %d: %s", targetInbRec.Code, targetInbRec.Body.String())
		}
		var targetInb domain.Inbound
		mustUnmarshalPortConflictJSON(t, targetInbRec.Body.Bytes(), &targetInb)

		client := ts.Client()
		const rounds = 10
		for round := 0; round < rounds; round++ {
			initialPort := 42100 + round
			targetPort := 42000 + round

			hy2Rec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
				"machine_id":     entryMach.ID,
				"tag":            fmt.Sprintf("hy2-move-%d", round),
				"protocol":       "hysteria2",
				"listen":         "0.0.0.0",
				"listen_port":    initialPort,
				"tls_mode":       "acme_cert",
				"certificate_id": certResp.ID,
				"settings_json":  `{"server_name":"hy2.example.com"}`,
			}, authHdr)
			if hy2Rec.Code != http.StatusCreated {
				t.Fatalf("round %d create hy2 = %d: %s", round, hy2Rec.Code, hy2Rec.Body.String())
			}
			var hy2Inb domain.Inbound
			mustUnmarshalPortConflictJSON(t, hy2Rec.Body.Bytes(), &hy2Inb)

			type resT struct {
				status int
				body   string
				err    error
			}
			var putRes, tunRes resT
			startCh := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)

			go func() {
				defer wg.Done()
				<-startCh
				stCode, body, err := doHTTPJSON(client, http.MethodPut, ts.URL+ap+"/api/inbounds/"+hy2Inb.ID, token, map[string]any{
					"listen_port": targetPort,
				})
				putRes = resT{status: stCode, body: body, err: err}
			}()

			go func() {
				defer wg.Done()
				<-startCh
				stCode, body, err := doHTTPJSON(client, http.MethodPost, ts.URL+ap+"/api/reverse-tunnels", token, map[string]any{
					"name":                  fmt.Sprintf("quic-putrace-%d", round),
					"entry_machine_id":      entryMach.ID,
					"target_machine_id":     targetMach.ID,
					"transport":             "quic_mux",
					"entry_listen_endpoint": fmt.Sprintf("quic://127.0.0.1:%d", targetPort),
					"entry_local_port":      19700 + round,
					"target_inbound_id":     targetInb.ID,
				})
				tunRes = resT{status: stCode, body: body, err: err}
			}()

			close(startCh)
			wg.Wait()

			if putRes.err != nil {
				t.Fatalf("round %d PUT error: %v", round, putRes.err)
			}
			if tunRes.err != nil {
				t.Fatalf("round %d POST tunnel error: %v", round, tunRes.err)
			}

			var okCount, conflictCount int
			if putRes.status == http.StatusOK {
				okCount++
			} else if putRes.status == http.StatusConflict {
				conflictCount++
			} else {
				t.Fatalf("round %d PUT unexpected status %d: %s", round, putRes.status, putRes.body)
			}
			if tunRes.status == http.StatusCreated {
				okCount++
			} else if tunRes.status == http.StatusConflict {
				conflictCount++
			} else {
				t.Fatalf("round %d POST tunnel unexpected status %d: %s", round, tunRes.status, tunRes.body)
			}
			if okCount != 1 || conflictCount != 1 {
				t.Fatalf("round %d targetPort %d: ok=%d conflict=%d (put=%d tun=%d)",
					round, targetPort, okCount, conflictCount, putRes.status, tunRes.status)
			}

			curInb, err := st.GetInbound(ctx, hy2Inb.ID)
			if err != nil {
				t.Fatalf("GetInbound: %v", err)
			}
			if putRes.status == http.StatusConflict && curInb.ListenPort != initialPort {
				t.Fatalf("round %d conflict PUT mutated port to %d", round, curInb.ListenPort)
			}
		}
	})

	t.Run("ConcurrentDeleteInboundVsCreateReverseTunnel", func(t *testing.T) {
		srv, st, _, token := newNATTestEnv(t, nil)
		ts := httptest.NewServer(srv)
		defer ts.Close()
		authHdr := map[string]string{"Authorization": "Bearer " + token}
		ap := srv.AdminPath()
		ctx := context.Background()

		entryMach := createNATTestMachine(t, srv, authHdr, "Entry-DelInb", "203.0.113.74", "public")
		targetMach := createNATTestMachine(t, srv, authHdr, "Target-DelInb", "", "nat_reverse")

		client := ts.Client()
		const rounds = 12
		for round := 0; round < rounds; round++ {
			inbRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
				"machine_id":  targetMach.ID,
				"tag":         fmt.Sprintf("target-del-%d", round),
				"protocol":    "vless",
				"listen":      "127.0.0.1",
				"listen_port": 23000 + round,
				"tls_mode":    "none",
			}, authHdr)
			if inbRec.Code != http.StatusCreated {
				t.Fatalf("round %d POST /api/inbounds = %d: %s", round, inbRec.Code, inbRec.Body.String())
			}
			var targetInb domain.Inbound
			mustUnmarshalPortConflictJSON(t, inbRec.Body.Bytes(), &targetInb)

			type resT struct {
				status int
				body   string
				err    error
			}
			var delRes, tunRes resT
			startCh := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)

			go func() {
				defer wg.Done()
				<-startCh
				stCode, body, err := doHTTPJSON(client, http.MethodDelete, ts.URL+ap+"/api/inbounds/"+targetInb.ID, token, nil)
				delRes = resT{status: stCode, body: body, err: err}
			}()

			go func() {
				defer wg.Done()
				<-startCh
				stCode, body, err := doHTTPJSON(client, http.MethodPost, ts.URL+ap+"/api/reverse-tunnels", token, map[string]any{
					"name":                  fmt.Sprintf("quic-delrace-%d", round),
					"entry_machine_id":      entryMach.ID,
					"target_machine_id":     targetMach.ID,
					"transport":             "quic_mux",
					"entry_listen_endpoint": fmt.Sprintf("quic://127.0.0.1:%d", 43000+round),
					"entry_local_port":      19800 + round,
					"target_inbound_id":     targetInb.ID,
				})
				tunRes = resT{status: stCode, body: body, err: err}
			}()

			close(startCh)
			wg.Wait()

			if delRes.err != nil {
				t.Fatalf("round %d DELETE error: %v", round, delRes.err)
			}
			if tunRes.err != nil {
				t.Fatalf("round %d POST tunnel error: %v", round, tunRes.err)
			}

			switch {
			case delRes.status == http.StatusOK && tunRes.status == http.StatusBadRequest:
				// DELETE won lock first: inbound removed, tunnel creation rejected with 400 target_inbound_id not found.
				if _, err := st.GetInbound(ctx, targetInb.ID); !errors.Is(err, domain.ErrNotFound) {
					t.Fatalf("round %d inbound still exists after 200 DELETE: err=%v", round, err)
				}
			case delRes.status == http.StatusConflict && tunRes.status == http.StatusCreated:
				// POST tunnel won lock first: tunnel created, DELETE rejected with 409 Conflict.
				if _, err := st.GetInbound(ctx, targetInb.ID); err != nil {
					t.Fatalf("round %d inbound missing after 409 DELETE: %v", round, err)
				}
			default:
				t.Fatalf("round %d invalid race outcome: DELETE=%d (%s) vs POST tunnel=%d (%s)",
					round, delRes.status, delRes.body, tunRes.status, tunRes.body)
			}
		}
	})
}

func TestPortConflicts_ReverseTunnelTargetInboundGuards(t *testing.T) {
	srv, st, hub, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ap := srv.AdminPath()
	ctx := context.Background()

	entryMach := createNATTestMachine(t, srv, authHdr, "Entry-TargetGuard", "203.0.113.81", "public")
	targetMach := createNATTestMachine(t, srv, authHdr, "Target-TargetGuard", "", "nat_reverse")

	createInbound := func(tag, listen string, port int, enabled bool) domain.Inbound {
		t.Helper()
		rec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
			"machine_id":  targetMach.ID,
			"tag":         tag,
			"protocol":    "vless",
			"listen":      listen,
			"listen_port": port,
			"tls_mode":    "none",
			"enabled":     enabled,
		}, authHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /api/inbounds %s = %d: %s", tag, rec.Code, rec.Body.String())
		}
		var inb domain.Inbound
		mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &inb)
		return inb
	}

	targetInb := createInbound("target-loopback", "127.0.0.1", 24401, true)
	nonLoopInb := createInbound("target-nonloopback", "10.0.0.1", 24402, true)
	disabledInb := createInbound("target-disabled", "127.0.0.1", 24403, false)

	// 1. Binding a new reverse tunnel to a non-loopback (10.0.0.1) target_inbound_id is rejected.
	nonLoopRec := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "bind-nonloop-tun",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:29501",
		"entry_local_port":      19501,
		"target_inbound_id":     nonLoopInb.ID,
	}, authHdr)
	if nonLoopRec.Code != http.StatusConflict {
		t.Fatalf("POST /api/reverse-tunnels with non-loopback target_inbound_id = %d, want 409: %s", nonLoopRec.Code, nonLoopRec.Body.String())
	}

	// Binding an enabled reverse tunnel to a disabled target_inbound_id is rejected.
	disabledRec := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "bind-disabled-tun",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:29502",
		"entry_local_port":      19502,
		"target_inbound_id":     disabledInb.ID,
	}, authHdr)
	if disabledRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/reverse-tunnels with disabled target_inbound_id = %d, want 400: %s", disabledRec.Code, disabledRec.Body.String())
	}

	// Create valid active reverse tunnel referencing targetInb.
	tunRec := doReq(t, srv, http.MethodPost, ap+"/api/reverse-tunnels", map[string]any{
		"name":                  "active-guard-tun",
		"entry_machine_id":      entryMach.ID,
		"target_machine_id":     targetMach.ID,
		"transport":             "quic_mux",
		"entry_listen_endpoint": "quic://entry.example.com:29503",
		"entry_local_port":      19503,
		"target_inbound_id":     targetInb.ID,
	}, authHdr)
	if tunRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/reverse-tunnels valid = %d: %s", tunRec.Code, tunRec.Body.String())
	}
	var tun domain.ReverseTunnel
	mustUnmarshalPortConflictJSON(t, tunRec.Body.Bytes(), &tun)

	// Reassigning an existing tunnel to a non-loopback target_inbound_id is also rejected.
	reassignNonLoop := doReq(t, srv, http.MethodPut, ap+"/api/reverse-tunnels/"+tun.ID, map[string]any{
		"target_inbound_id": nonLoopInb.ID,
	}, authHdr)
	if reassignNonLoop.Code != http.StatusConflict {
		t.Fatalf("PUT /api/reverse-tunnels to non-loopback target_inbound_id = %d, want 409: %s", reassignNonLoop.Code, reassignNonLoop.Body.String())
	}

	// 2. PUT/PATCH /api/inbounds/{id} stripping loopback (10.0.0.1, ::1) -> 409 Conflict, DB unchanged.
	for _, method := range []string{http.MethodPut, http.MethodPatch} {
		for _, badListen := range []string{"10.0.0.1", "::1"} {
			rec := doReq(t, srv, method, ap+"/api/inbounds/"+targetInb.ID, map[string]any{
				"listen": badListen,
			}, authHdr)
			if rec.Code != http.StatusConflict {
				t.Fatalf("%s /api/inbounds/%s listen=%q = %d, want 409: %s", method, targetInb.ID, badListen, rec.Code, rec.Body.String())
			}
			cur, err := st.GetInbound(ctx, targetInb.ID)
			if err != nil {
				t.Fatalf("GetInbound: %v", err)
			}
			if cur.Listen == badListen {
				t.Fatalf("%s listen=%q mutated DB despite 409", method, badListen)
			}
		}
	}

	// Loopback-covering addresses (0.0.0.0, 127.0.0.1, localhost, [::]) succeed (200 OK).
	for _, method := range []string{http.MethodPut, http.MethodPatch} {
		for _, goodListen := range []string{"0.0.0.0", "127.0.0.1", "localhost", "[::]"} {
			rec := doReq(t, srv, method, ap+"/api/inbounds/"+targetInb.ID, map[string]any{
				"listen": goodListen,
			}, authHdr)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s /api/inbounds/%s listen=%q = %d, want 200: %s", method, targetInb.ID, goodListen, rec.Code, rec.Body.String())
			}
		}
	}
	if _, err := hub.CompileDesiredState(ctx, targetMach.ID); err != nil {
		t.Fatalf("CompileDesiredState(target) after loopback updates: %v", err)
	}

	// 3. PUT/PATCH /api/inbounds/{id} with enabled=false -> 409 Conflict while tunnel is active.
	for _, method := range []string{http.MethodPut, http.MethodPatch} {
		rec := doReq(t, srv, method, ap+"/api/inbounds/"+targetInb.ID, map[string]any{
			"enabled": false,
		}, authHdr)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s /api/inbounds/%s enabled=false while tunnel active = %d, want 409: %s", method, targetInb.ID, rec.Code, rec.Body.String())
		}
		cur, err := st.GetInbound(ctx, targetInb.ID)
		if err != nil {
			t.Fatalf("GetInbound: %v", err)
		}
		if !cur.Enabled {
			t.Fatalf("%s enabled=false mutated DB despite 409", method)
		}
	}

	// Disable the tunnel -> disabling targetInb succeeds (200 OK).
	if rec := doReq(t, srv, http.MethodPatch, ap+"/api/reverse-tunnels/"+tun.ID, map[string]any{
		"enabled": false,
	}, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("disable tunnel = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, srv, http.MethodPut, ap+"/api/inbounds/"+targetInb.ID, map[string]any{
		"enabled": false,
	}, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/inbounds/%s enabled=false after disabling tunnel = %d, want 200: %s", targetInb.ID, rec.Code, rec.Body.String())
	}

	// Re-enabling the tunnel while targetInb is disabled -> 400 Bad Request.
	if rec := doReq(t, srv, http.MethodPatch, ap+"/api/reverse-tunnels/"+tun.ID, map[string]any{
		"enabled": true,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("re-enable tunnel while target inbound disabled = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// Re-enable targetInb, then re-enable tunnel -> 200 OK.
	if rec := doReq(t, srv, http.MethodPatch, ap+"/api/inbounds/"+targetInb.ID, map[string]any{
		"enabled": true,
	}, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("re-enable target inbound = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, srv, http.MethodPatch, ap+"/api/reverse-tunnels/"+tun.ID, map[string]any{
		"enabled": true,
	}, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("re-enable tunnel after enabling target inbound = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestPortConflicts_ConcurrentStripLoopbackVsCreateReverseTunnel(t *testing.T) {
	srv, st, _, token := newNATTestEnv(t, nil)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ap := srv.AdminPath()
	ctx := context.Background()

	entryMach := createNATTestMachine(t, srv, authHdr, "Entry-LoopRace", "203.0.113.82", "public")
	targetMach := createNATTestMachine(t, srv, authHdr, "Target-LoopRace", "", "nat_reverse")

	doHTTPJSON := func(client *http.Client, method, fullURL string, payload any) (int, string, error) {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, "", err
		}
		req, err := http.NewRequest(method, fullURL, bytes.NewReader(raw))
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return resp.StatusCode, "", readErr
		}
		return resp.StatusCode, string(body), nil
	}

	client := ts.Client()
	const rounds = 10
	for round := 0; round < rounds; round++ {
		inbRec := doReq(t, srv, http.MethodPost, ap+"/api/inbounds", map[string]any{
			"machine_id":  targetMach.ID,
			"tag":         fmt.Sprintf("target-looprace-%d", round),
			"protocol":    "vless",
			"listen":      "127.0.0.1",
			"listen_port": 24600 + round,
			"tls_mode":    "none",
		}, authHdr)
		if inbRec.Code != http.StatusCreated {
			t.Fatalf("round %d POST /api/inbounds = %d: %s", round, inbRec.Code, inbRec.Body.String())
		}
		var targetInb domain.Inbound
		mustUnmarshalPortConflictJSON(t, inbRec.Body.Bytes(), &targetInb)

		type resT struct {
			status int
			body   string
			err    error
		}
		var putRes, tunRes resT
		startCh := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			<-startCh
			stCode, body, err := doHTTPJSON(client, http.MethodPut, ts.URL+ap+"/api/inbounds/"+targetInb.ID, map[string]any{
				"listen": "10.0.0.1",
			})
			putRes = resT{status: stCode, body: body, err: err}
		}()

		go func() {
			defer wg.Done()
			<-startCh
			stCode, body, err := doHTTPJSON(client, http.MethodPost, ts.URL+ap+"/api/reverse-tunnels", map[string]any{
				"name":                  fmt.Sprintf("quic-looprace-%d", round),
				"entry_machine_id":      entryMach.ID,
				"target_machine_id":     targetMach.ID,
				"transport":             "quic_mux",
				"entry_listen_endpoint": fmt.Sprintf("quic://127.0.0.1:%d", 44000+round),
				"entry_local_port":      19900 + round,
				"target_inbound_id":     targetInb.ID,
			})
			tunRes = resT{status: stCode, body: body, err: err}
		}()

		close(startCh)
		wg.Wait()

		if putRes.err != nil {
			t.Fatalf("round %d PUT error: %v", round, putRes.err)
		}
		if tunRes.err != nil {
			t.Fatalf("round %d POST tunnel error: %v", round, tunRes.err)
		}

		switch {
		case putRes.status == http.StatusOK && tunRes.status == http.StatusConflict:
			cur, err := st.GetInbound(ctx, targetInb.ID)
			if err != nil || cur.Listen != "10.0.0.1" {
				t.Fatalf("round %d inbound unexpected state after 200 PUT: cur=%+v err=%v", round, cur, err)
			}
		case putRes.status == http.StatusConflict && tunRes.status == http.StatusCreated:
			cur, err := st.GetInbound(ctx, targetInb.ID)
			if err != nil || cur.Listen != "127.0.0.1" {
				t.Fatalf("round %d inbound unexpected state after 409 PUT: cur=%+v err=%v", round, cur, err)
			}
		default:
			t.Fatalf("round %d invalid race outcome: PUT=%d (%s) vs POST tunnel=%d (%s)",
				round, putRes.status, putRes.body, tunRes.status, tunRes.body)
		}
	}
}
