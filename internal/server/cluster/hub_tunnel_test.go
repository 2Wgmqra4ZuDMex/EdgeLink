package cluster

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/compiler"
)

func TestHub_TunnelSalamanderAvailability(t *testing.T) {
	closed := make(chan struct{})
	close(closed)
	ready := &agentConn{done: make(chan struct{}), supportsSalamander: true}
	old := &agentConn{done: make(chan struct{})}
	closedReady := &agentConn{done: closed, supportsSalamander: true}
	closedOld := &agentConn{done: closed}
	for _, tc := range []struct {
		name               string
		entry, target      *agentConn
		online, compatible bool
	}{
		{"both compatible", ready, ready, true, true},
		{"old version online", ready, old, true, false},
		{"no connection", ready, nil, false, false},
		{"closed compatible connection still registered", ready, closedReady, false, false},
		{"closed old connection still registered", closedOld, ready, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := &Hub{conns: map[string]*agentConn{"entry": tc.entry, "target": tc.target}}
			online, compatible := hub.TunnelSalamanderAvailability("entry", "target")
			if online != tc.online || compatible != tc.compatible {
				t.Errorf("got online=%v compatible=%v, want online=%v compatible=%v", online, compatible, tc.online, tc.compatible)
			}
		})
	}
}

func TestHub_CompileDesiredState_ReverseTunnels(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	masterKey, err := crypto.DeriveKey("hub-tunnel-master-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	entryMachine := &domain.Machine{
		Name:      "entry-edge",
		Region:    "US",
		TokenHash: crypto.HashToken("tok-entry"),
		DNSMode:   domain.DNSModeSystem,
	}
	targetMachine := &domain.Machine{
		Name:      "nat-target",
		Region:    "CN",
		TokenHash: crypto.HashToken("tok-target"),
		DNSMode:   domain.DNSModeSystem,
	}
	for _, m := range []*domain.Machine{entryMachine, targetMachine} {
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine(%s): %v", m.Name, err)
		}
	}

	targetInbound := &domain.Inbound{
		MachineID:    targetMachine.ID,
		Tag:          "nat-vless",
		Protocol:     domain.ProtocolVLESS,
		Listen:       "127.0.0.1",
		ListenPort:   24443,
		TLSMode:      domain.TLSModeNone,
		SettingsJSON: `{}`,
		Enabled:      true,
	}
	if err := st.CreateInbound(ctx, targetInbound); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	yamuxEnc, err := compiler.EncryptTunnelSecrets(masterKey, compiler.TunnelSecretBundle{
		SharedToken: "yamux-shared-token-1",
	})
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets(yamux): %v", err)
	}
	yamuxTun := &domain.ReverseTunnel{
		Name:                "nat-yamux-link",
		EntryMachineID:      entryMachine.ID,
		TargetMachineID:     targetMachine.ID,
		Transport:           domain.TunnelTransportWSSYamux,
		EntryListenEndpoint: "wss://entry.example.com:8443/tunnel",
		EntryLocalPort:      18443,
		TargetInboundID:     targetInbound.ID,
		SecretEnc:           yamuxEnc,
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, yamuxTun); err != nil {
		t.Fatalf("CreateReverseTunnel(yamux): %v", err)
	}

	ePriv, ePub, _ := crypto.GenerateWireGuardKeypair()
	tPriv, tPub, _ := crypto.GenerateWireGuardKeypair()
	eIP, tIP := compiler.AllocateTunnelSubnet("hub-wg-tun", nil)
	wgEnc, err := compiler.EncryptTunnelSecrets(masterKey, compiler.TunnelSecretBundle{
		EntryPrivateKey:  ePriv,
		EntryPublicKey:   ePub,
		TargetPrivateKey: tPriv,
		TargetPublicKey:  tPub,
		EntryTunnelIP:    eIP,
		TargetTunnelIP:   tIP,
	})
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets(wg): %v", err)
	}
	wgTun := &domain.ReverseTunnel{
		Name:                "nat-wg-link",
		EntryMachineID:      entryMachine.ID,
		TargetMachineID:     targetMachine.ID,
		Transport:           domain.TunnelTransportWireGuard,
		EntryListenEndpoint: "203.0.113.88:51820",
		EntryLocalPort:      19001,
		TargetInboundID:     targetInbound.ID,
		SecretEnc:           wgEnc,
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, wgTun); err != nil {
		t.Fatalf("CreateReverseTunnel(wg): %v", err)
	}

	// Test both explicit WithMasterKey and fallback to compiler.DecryptKey().
	compWithKey := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	hubFallback := NewHub(st, compWithKey)
	defer func() { _ = hubFallback.Close() }()

	hubExplicit := NewHub(st, compiler.NewCompiler(), WithMasterKey(masterKey))
	defer func() { _ = hubExplicit.Close() }()

	for _, tc := range []struct {
		name string
		hub  *Hub
	}{
		{name: "fallback_to_compiler_decrypt_key", hub: hubFallback},
		{name: "explicit_with_master_key", hub: hubExplicit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entryPayload, err := tc.hub.CompileDesiredState(ctx, entryMachine.ID)
			if err != nil {
				t.Fatalf("CompileDesiredState(entry): %v", err)
			}
			if len(entryPayload.Tunnels) != 1 {
				t.Fatalf("expected 1 DesiredTunnel (wss_yamux) on entry, got %+v", entryPayload.Tunnels)
			}
			et := entryPayload.Tunnels[0]
			if et.ID != yamuxTun.ID || et.Role != "server" || et.LocalPort != 18443 || et.Secret != "yamux-shared-token-1" {
				t.Fatalf("unexpected entry DesiredTunnel: %+v", et)
			}

			var entrySB map[string]any
			if err := json.Unmarshal(entryPayload.Singbox.ConfigJSON, &entrySB); err != nil {
				t.Fatalf("unmarshal entry singbox config: %v", err)
			}
			entryEPs, _ := entrySB["endpoints"].([]any)
			if len(entryEPs) != 1 || entryEPs[0].(map[string]any)["type"] != "wireguard" {
				t.Fatalf("expected entry singbox wireguard endpoint, got %#v", entrySB["endpoints"])
			}
			entryRules := entrySB["route"].(map[string]any)["rules"].([]any)
			if len(entryRules) < 2 || entryRules[0].(map[string]any)["action"] != "sniff" {
				t.Fatalf("expected sniff + synthetic route rule on entry, got %#v", entryRules)
			}
			if !strings.HasPrefix(entryRules[1].(map[string]any)["outbound"].(string), "wg-tun-") {
				t.Fatalf("expected synthetic wg-tun-* outbound rule at rules[1], got %#v", entryRules[1])
			}

			targetPayload, err := tc.hub.CompileDesiredState(ctx, targetMachine.ID)
			if err != nil {
				t.Fatalf("CompileDesiredState(target): %v", err)
			}
			if len(targetPayload.Tunnels) != 1 {
				t.Fatalf("expected 1 DesiredTunnel (wss_yamux) on target, got %+v", targetPayload.Tunnels)
			}
			tt := targetPayload.Tunnels[0]
			if tt.ID != yamuxTun.ID || tt.Role != "client" || tt.TargetAddr != "127.0.0.1:24443" || tt.Secret != "yamux-shared-token-1" {
				t.Fatalf("unexpected target DesiredTunnel: %+v", tt)
			}

			var targetSB map[string]any
			if err := json.Unmarshal(targetPayload.Singbox.ConfigJSON, &targetSB); err != nil {
				t.Fatalf("unmarshal target singbox config: %v", err)
			}
			targetEPs, _ := targetSB["endpoints"].([]any)
			if len(targetEPs) != 1 || targetEPs[0].(map[string]any)["type"] != "wireguard" {
				t.Fatalf("expected target singbox wireguard endpoint, got %#v", targetSB["endpoints"])
			}
			targetOutbounds := targetSB["outbounds"].([]any)
			hasWGOut := false
			for _, raw := range targetOutbounds {
				if m, ok := raw.(map[string]any); ok && strings.HasPrefix(m["tag"].(string), "wg-out-") {
					hasWGOut = true
				}
			}
			if !hasWGOut {
				t.Fatalf("expected synthetic wg-out-* direct outbound on target, got %#v", targetOutbounds)
			}
		})
	}
}

func TestHub_HeartbeatTelemetry_PersistsOwnedTunnelStatusOnly(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	masterKey, _ := crypto.DeriveKey("hub-telemetry-secret")
	const targetTok = "target-telemetry-token"

	mEntry := &domain.Machine{Name: "m-entry", Region: "US", TokenHash: crypto.HashToken("tok-e")}
	mTarget := &domain.Machine{Name: "m-target", Region: "CN", TokenHash: crypto.HashToken(targetTok)}
	mOther1 := &domain.Machine{Name: "m-other1", Region: "JP", TokenHash: crypto.HashToken("tok-o1")}
	mOther2 := &domain.Machine{Name: "m-other2", Region: "SG", TokenHash: crypto.HashToken("tok-o2")}
	for _, m := range []*domain.Machine{mEntry, mTarget, mOther1, mOther2} {
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine(%s): %v", m.Name, err)
		}
	}

	inTarget := &domain.Inbound{
		MachineID: mTarget.ID, Tag: "in-target", Protocol: domain.ProtocolVLESS,
		ListenPort: 20001, TLSMode: domain.TLSModeNone, SettingsJSON: `{}`, Enabled: true,
	}
	inOther := &domain.Inbound{
		MachineID: mOther2.ID, Tag: "in-other", Protocol: domain.ProtocolVLESS,
		ListenPort: 20002, TLSMode: domain.TLSModeNone, SettingsJSON: `{}`, Enabled: true,
	}
	if err := st.CreateInbound(ctx, inTarget); err != nil {
		t.Fatalf("CreateInbound(target): %v", err)
	}
	if err := st.CreateInbound(ctx, inOther); err != nil {
		t.Fatalf("CreateInbound(other): %v", err)
	}

	secEnc, _ := compiler.EncryptTunnelSecrets(masterKey, compiler.TunnelSecretBundle{SharedToken: "s1"})
	tunOwned := &domain.ReverseTunnel{
		Name:                "owned-tunnel",
		EntryMachineID:      mEntry.ID,
		TargetMachineID:     mTarget.ID,
		Transport:           domain.TunnelTransportWSSYamux,
		EntryListenEndpoint: "wss://entry.example.com:443/t",
		EntryLocalPort:      15001,
		TargetInboundID:     inTarget.ID,
		SecretEnc:           secEnc,
		Enabled:             true,
	}
	tunForeign := &domain.ReverseTunnel{
		Name:                "foreign-tunnel",
		EntryMachineID:      mOther1.ID,
		TargetMachineID:     mOther2.ID,
		Transport:           domain.TunnelTransportWSSYamux,
		EntryListenEndpoint: "wss://other.example.com:443/t",
		EntryLocalPort:      15002,
		TargetInboundID:     inOther.ID,
		SecretEnc:           secEnc,
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, tunOwned); err != nil {
		t.Fatalf("CreateReverseTunnel(owned): %v", err)
	}
	if err := st.CreateReverseTunnel(ctx, tunForeign); err != nil {
		t.Fatalf("CreateReverseTunnel(foreign): %v", err)
	}

	hub := NewHub(st, compiler.NewCompiler(compiler.WithDecryptKey(masterKey)))
	defer func() { _ = hub.Close() }()

	srv := startInMemoryHubServer(t, hub)
	ws := srv.dial(t, nil)
	defer ws.Close()

	sendEnvelope(t, ws, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   targetTok,
		AgentVersion:   "0.3.0",
		AppliedVersion: 0,
	})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("auth.welcome failed: err=%v env=%v", err, env)
	}

	// Send telemetry with one owned tunnel (connected) and one foreign tunnel (must be ignored).
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, mTarget.ID, protocol.HeartbeatTelemetryPayload{
		AppliedVersion: 0,
		Tunnels: []protocol.TunnelTelemetry{
			{ID: tunOwned.ID, Status: "connected", LatencyMS: 42},
			{ID: tunForeign.ID, Status: "connected", LatencyMS: 99},
		},
	})

	var firstConnAt time.Time
	deadline := time.Now().Add(2 * time.Second)
	for {
		got, err := st.GetReverseTunnel(ctx, tunOwned.ID)
		if err == nil && got.Status == "connected" && got.LatencyMS == 42 && got.LastConnectedAt != nil {
			firstConnAt = *got.LastConnectedAt
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for owned tunnel telemetry update: got=%+v err=%v", got, err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Foreign tunnel must NOT have been modified.
	foreignGot, err := st.GetReverseTunnel(ctx, tunForeign.ID)
	if err != nil {
		t.Fatalf("GetReverseTunnel(foreign): %v", err)
	}
	if foreignGot.Status != "pending" || foreignGot.LatencyMS != 0 || foreignGot.LastConnectedAt != nil {
		t.Fatalf("foreign tunnel status was spoofed: %+v", foreignGot)
	}

	// Subsequent disconnected status must preserve prior LastConnectedAt.
	sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, mTarget.ID, protocol.HeartbeatTelemetryPayload{
		AppliedVersion: 0,
		Tunnels: []protocol.TunnelTelemetry{
			{ID: tunOwned.ID, Status: "disconnected", LatencyMS: 0, LastError: "dial timeout"},
		},
	})

	deadline = time.Now().Add(2 * time.Second)
	for {
		got, err := st.GetReverseTunnel(ctx, tunOwned.ID)
		if err == nil && got.Status == "disconnected" {
			if got.LastConnectedAt == nil || !got.LastConnectedAt.Equal(firstConnAt) {
				t.Fatalf("disconnected status clobbered LastConnectedAt: got=%v want=%v", got.LastConnectedAt, firstConnAt)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for disconnected tunnel telemetry update: got=%+v err=%v", got, err)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestHub_ServeConn_ForcesFullSyncForEnabledWSSYamux(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	masterKey, err := crypto.DeriveKey("hub-reconnect-tunnel-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	const entryTok = "tok-reconnect-entry"
	entryMachine := &domain.Machine{
		Name:      "reconnect-entry",
		Region:    "US",
		TokenHash: crypto.HashToken(entryTok),
		DNSMode:   domain.DNSModeSystem,
	}
	targetMachine := &domain.Machine{
		Name:      "reconnect-target",
		Region:    "CN",
		TokenHash: crypto.HashToken("tok-reconnect-target"),
		DNSMode:   domain.DNSModeSystem,
	}
	for _, m := range []*domain.Machine{entryMachine, targetMachine} {
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine(%s): %v", m.Name, err)
		}
	}

	targetInbound := &domain.Inbound{
		MachineID:    targetMachine.ID,
		Tag:          "nat-vless-in",
		Protocol:     domain.ProtocolVLESS,
		Listen:       "127.0.0.1",
		ListenPort:   24443,
		TLSMode:      domain.TLSModeNone,
		SettingsJSON: `{}`,
		Enabled:      true,
	}
	if err := st.CreateInbound(ctx, targetInbound); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	yamuxEnc, err := compiler.EncryptTunnelSecrets(masterKey, compiler.TunnelSecretBundle{
		SharedToken: "yamux-reconnect-secret",
	})
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets: %v", err)
	}
	yamuxTun := &domain.ReverseTunnel{
		Name:                "reconnect-yamux",
		EntryMachineID:      entryMachine.ID,
		TargetMachineID:     targetMachine.ID,
		Transport:           domain.TunnelTransportWSSYamux,
		EntryListenEndpoint: "wss://entry.example.com:8443/tunnel",
		EntryLocalPort:      18443,
		TargetInboundID:     targetInbound.ID,
		SecretEnc:           yamuxEnc,
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, yamuxTun); err != nil {
		t.Fatalf("CreateReverseTunnel: %v", err)
	}

	hub := NewHub(st, compiler.NewCompiler(), WithMasterKey(masterKey))
	defer func() { _ = hub.Close() }()
	srv := startInMemoryHubServer(t, hub)

	// 1. Enabled wss_yamux tunnel with AppliedVersion == DesiredVersion forces NeedFullSync = true and pushes sync.desired_state.
	ws1 := srv.dial(t, nil)
	sendEnvelope(t, ws1, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   entryTok,
		AgentVersion:   "0.3.1",
		AppliedVersion: entryMachine.DesiredVersion,
	})
	welcomeEnv1, err := readEnvelopeTimeout(t, ws1, 2*time.Second)
	if err != nil || welcomeEnv1.Type != protocol.TypeAuthWelcome {
		_ = ws1.Close()
		t.Fatalf("expected auth.welcome, got env=%v err=%v", welcomeEnv1, err)
	}
	welcome1, err := protocol.DecodePayload[protocol.AuthWelcomePayload](welcomeEnv1)
	if err != nil {
		_ = ws1.Close()
		t.Fatalf("DecodePayload(auth.welcome): %v", err)
	}
	if !welcome1.NeedFullSync {
		_ = ws1.Close()
		t.Fatalf("expected NeedFullSync=true for enabled wss_yamux machine when AppliedVersion==DesiredVersion (%d)", entryMachine.DesiredVersion)
	}

	syncEnv1, err := readEnvelopeTimeout(t, ws1, 2*time.Second)
	_ = ws1.Close()
	if err != nil || syncEnv1.Type != protocol.TypeSyncDesiredState {
		t.Fatalf("expected sync.desired_state push on reconnect, got env=%v err=%v", syncEnv1, err)
	}
	syncPayload1, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](syncEnv1)
	if err != nil {
		t.Fatalf("DecodePayload(sync.desired_state): %v", err)
	}
	if len(syncPayload1.Tunnels) != 1 || syncPayload1.Tunnels[0].ID != yamuxTun.ID || syncPayload1.Tunnels[0].Secret != "yamux-reconnect-secret" {
		t.Fatalf("unexpected pushed tunnels on reconnect: %+v", syncPayload1.Tunnels)
	}

	// 2. Disabled wss_yamux tunnel with AppliedVersion == DesiredVersion leaves NeedFullSync = false and pushes nothing.
	yamuxTun.Enabled = false
	if err := st.UpdateReverseTunnel(ctx, yamuxTun); err != nil {
		t.Fatalf("UpdateReverseTunnel(disable): %v", err)
	}

	ws2 := srv.dial(t, nil)
	defer ws2.Close()
	sendEnvelope(t, ws2, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{
		MachineToken:   entryTok,
		AgentVersion:   "0.3.1",
		AppliedVersion: entryMachine.DesiredVersion,
	})
	welcomeEnv2, err := readEnvelopeTimeout(t, ws2, 2*time.Second)
	if err != nil || welcomeEnv2.Type != protocol.TypeAuthWelcome {
		t.Fatalf("expected auth.welcome on second connect, got env=%v err=%v", welcomeEnv2, err)
	}
	welcome2, err := protocol.DecodePayload[protocol.AuthWelcomePayload](welcomeEnv2)
	if err != nil {
		t.Fatalf("DecodePayload(auth.welcome 2): %v", err)
	}
	if welcome2.NeedFullSync {
		t.Fatalf("expected NeedFullSync=false when wss_yamux tunnel is disabled")
	}
	if unexpectedEnv, rerr := readEnvelopeTimeout(t, ws2, 150*time.Millisecond); rerr == nil {
		t.Fatalf("expected no sync push when NeedFullSync=false, got %+v", unexpectedEnv)
	}
}
