package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/porthop"
)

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
