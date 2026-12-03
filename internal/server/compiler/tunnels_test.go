package compiler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/compiler"
)

func TestTunnelSecretsEncryptDecryptAndSubnetAllocation(t *testing.T) {
	key, err := crypto.DeriveKey("tunnel-master-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	wrongKey, _ := crypto.DeriveKey("wrong-secret")

	entryPriv, entryPub, err := crypto.GenerateWireGuardKeypair()
	if err != nil {
		t.Fatalf("GenerateWireGuardKeypair entry: %v", err)
	}
	targetPriv, targetPub, err := crypto.GenerateWireGuardKeypair()
	if err != nil {
		t.Fatalf("GenerateWireGuardKeypair target: %v", err)
	}

	used := make(map[string]struct{})
	entryIP1, targetIP1 := compiler.AllocateTunnelSubnet("tun-alpha-001", used)
	entryIP2, targetIP2 := compiler.AllocateTunnelSubnet("tun-alpha-002", used)

	// Deterministic when fresh/nil usedSubnets is passed.
	detEntry, detTarget := compiler.AllocateTunnelSubnet("tun-alpha-001", nil)
	if detEntry != entryIP1 || detTarget != targetIP1 {
		t.Fatalf("AllocateTunnelSubnet not deterministic: (%s,%s) vs (%s,%s)", detEntry, detTarget, entryIP1, targetIP1)
	}

	for _, pair := range [][2]string{{entryIP1, targetIP1}, {entryIP2, targetIP2}} {
		eIP := net.ParseIP(pair[0]).To4()
		tIP := net.ParseIP(pair[1]).To4()
		if eIP == nil || tIP == nil {
			t.Fatalf("invalid IPv4 tunnel IPs: %v", pair)
		}
		if eIP[0] != 10 || eIP[1] != 201 || tIP[0] != 10 || tIP[1] != 201 {
			t.Fatalf("tunnel IPs outside 10.201.0.0/16: %v", pair)
		}
		if eIP[3]%4 != 1 || tIP[3]%4 != 2 {
			t.Fatalf("expected .1 and .2 host octets in /30, got %s and %s", pair[0], pair[1])
		}
		if eIP[2] != tIP[2] || tIP[3] != eIP[3]+1 {
			t.Fatalf("entry and target IPs not in same /30 block: %s vs %s", pair[0], pair[1])
		}
	}
	if entryIP1 == entryIP2 || targetIP1 == targetIP2 {
		t.Fatalf("expected distinct subnets for distinct tunnels, got %s and %s", entryIP1, entryIP2)
	}

	// Pre-populated collision avoidance (both CIDR and IP forms).
	forcedUsed := map[string]struct{}{
		entryIP1: struct{}{},
	}
	avoidedEntry, avoidedTarget := compiler.AllocateTunnelSubnet("tun-alpha-001", forcedUsed)
	if avoidedEntry == entryIP1 || avoidedTarget == targetIP1 {
		t.Fatalf("AllocateTunnelSubnet failed to avoid pre-populated IP %s", entryIP1)
	}

	bundle := compiler.TunnelSecretBundle{
		EntryPrivateKey:  entryPriv,
		EntryPublicKey:   entryPub,
		TargetPrivateKey: targetPriv,
		TargetPublicKey:  targetPub,
		EntryTunnelIP:    entryIP1,
		TargetTunnelIP:   targetIP1,
		SharedToken:      "shared-yamux-secret-123",
		ObfsPassword:     "salamander-secret-xyz",
	}
	enc, err := compiler.EncryptTunnelSecrets(key, bundle)
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets: %v", err)
	}
	if strings.Contains(enc, entryPriv) || strings.Contains(enc, "shared-yamux-secret-123") || strings.Contains(enc, "salamander-secret-xyz") {
		t.Fatal("encrypted secret bundle must not contain plaintext secrets")
	}
	dec, err := compiler.DecryptTunnelSecrets(key, enc)
	if err != nil {
		t.Fatalf("DecryptTunnelSecrets: %v", err)
	}
	if dec != bundle {
		t.Fatalf("decrypted bundle mismatch: got %+v want %+v", dec, bundle)
	}

	// Legacy secret JSON without "obfs_password" must decrypt cleanly with ObfsPassword == "".
	legacyRaw := []byte(`{"shared_token":"legacy-shared-token"}`)
	legacyEnc, err := crypto.EncryptAESGCM(key, legacyRaw)
	if err != nil {
		t.Fatalf("EncryptAESGCM legacy: %v", err)
	}
	legacyDec, err := compiler.DecryptTunnelSecrets(key, legacyEnc)
	if err != nil {
		t.Fatalf("DecryptTunnelSecrets(legacy): %v", err)
	}
	if legacyDec.SharedToken != "legacy-shared-token" || legacyDec.ObfsPassword != "" {
		t.Fatalf("unexpected legacy decrypted bundle: %+v", legacyDec)
	}
	if _, err := compiler.DecryptTunnelSecrets(wrongKey, enc); err == nil {
		t.Fatal("expected DecryptTunnelSecrets with wrong key to fail")
	}
	if _, err := compiler.EncryptTunnelSecrets([]byte("short"), bundle); err == nil {
		t.Fatal("expected EncryptTunnelSecrets with invalid key to fail")
	}
}

func TestCompileMachineTunnels(t *testing.T) {
	ctx := context.Background()
	key, err := crypto.DeriveKey("compile-tunnels-master")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	entryPriv, entryPub, _ := crypto.GenerateWireGuardKeypair()
	targetPriv, targetPub, _ := crypto.GenerateWireGuardKeypair()
	entryIP, targetIP := compiler.AllocateTunnelSubnet("tun-wg-1", nil)

	wgBundle := compiler.TunnelSecretBundle{
		EntryPrivateKey:  entryPriv,
		EntryPublicKey:   entryPub,
		TargetPrivateKey: targetPriv,
		TargetPublicKey:  targetPub,
		EntryTunnelIP:    entryIP,
		TargetTunnelIP:   targetIP,
		SharedToken:      "wg-unused-token",
	}
	wgSecretEnc, err := compiler.EncryptTunnelSecrets(key, wgBundle)
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets(wg): %v", err)
	}

	yamuxBundle := compiler.TunnelSecretBundle{
		SharedToken: "yamux-hmac-secret-xyz",
	}
	yamuxSecretEnc, err := compiler.EncryptTunnelSecrets(key, yamuxBundle)
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets(yamux): %v", err)
	}

	entryMachine := domain.Machine{ID: "m-entry", Name: "entry-vps", DNSMode: domain.DNSModeSystem}
	targetMachine := domain.Machine{ID: "m-target", Name: "nat-home", DNSMode: domain.DNSModeSystem}
	otherMachine := domain.Machine{ID: "m-other", Name: "other-vps", DNSMode: domain.DNSModeSystem}

	targetInbound := domain.Inbound{
		ID:         "inb-target-1",
		MachineID:  targetMachine.ID,
		Tag:        "vless-nat-in",
		Protocol:   domain.ProtocolVLESS,
		Listen:     "127.0.0.1",
		ListenPort: 20443,
		TLSMode:    domain.TLSModeNone,
		Enabled:    true,
	}
	inboundsByID := map[string]domain.Inbound{
		targetInbound.ID: targetInbound,
	}

	t.Run("wss_yamux_entry_target_and_disabled", func(t *testing.T) {
		yamuxTun := domain.ReverseTunnel{
			ID:                  "tun-yamux-1",
			Name:                "nat-yamux",
			EntryMachineID:      entryMachine.ID,
			TargetMachineID:     targetMachine.ID,
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://entry.example.com:8443/tunnel",
			EntryLocalPort:      18443,
			TargetInboundID:     targetInbound.ID,
			SecretEnc:           yamuxSecretEnc,
			Enabled:             true,
		}
		disabledTun := domain.ReverseTunnel{
			ID:                  "tun-disabled",
			Name:                "disabled",
			EntryMachineID:      entryMachine.ID,
			TargetMachineID:     targetMachine.ID,
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://entry.example.com:9443/tunnel",
			EntryLocalPort:      19443,
			TargetInboundID:     "missing-inbound-ignored-when-disabled",
			Enabled:             false,
		}

		entryOut, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      entryMachine,
			Tunnels:      []domain.ReverseTunnel{yamuxTun, disabledTun},
			InboundsByID: inboundsByID,
			DecryptKey:   key,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels(entry yamux): %v", err)
		}
		if len(entryOut.DesiredTunnels) != 1 {
			t.Fatalf("expected 1 desired tunnel on entry, got %d", len(entryOut.DesiredTunnels))
		}
		dtEntry := entryOut.DesiredTunnels[0]
		if dtEntry.ID != yamuxTun.ID || dtEntry.Role != "server" || dtEntry.Transport != "wss_yamux" ||
			dtEntry.Endpoint != "wss://entry.example.com:8443/tunnel" || dtEntry.LocalPort != 18443 ||
			dtEntry.Secret != "yamux-hmac-secret-xyz" {
			t.Fatalf("unexpected entry DesiredTunnel: %+v", dtEntry)
		}
		if len(entryOut.SyntheticInbounds) != 0 || len(entryOut.SyntheticOutbounds) != 0 ||
			len(entryOut.SyntheticEndpoints) != 0 || len(entryOut.SyntheticRouteRules) != 0 {
			t.Fatalf("wss_yamux must not inject sing-box synthetic entries on entry: %+v", entryOut)
		}

		targetOut, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      targetMachine,
			Tunnels:      []domain.ReverseTunnel{yamuxTun, disabledTun},
			InboundsByID: inboundsByID,
			DecryptKey:   key,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels(target yamux): %v", err)
		}
		if len(targetOut.DesiredTunnels) != 1 {
			t.Fatalf("expected 1 desired tunnel on target, got %d", len(targetOut.DesiredTunnels))
		}
		dtTarget := targetOut.DesiredTunnels[0]
		if dtTarget.ID != yamuxTun.ID || dtTarget.Role != "client" || dtTarget.Transport != "wss_yamux" ||
			dtTarget.Endpoint != "wss://entry.example.com:8443/tunnel" || dtTarget.TargetAddr != "127.0.0.1:20443" ||
			dtTarget.Secret != "yamux-hmac-secret-xyz" {
			t.Fatalf("unexpected target DesiredTunnel: %+v", dtTarget)
		}
		if len(targetOut.SyntheticInbounds) != 0 || len(targetOut.SyntheticOutbounds) != 0 ||
			len(targetOut.SyntheticEndpoints) != 0 || len(targetOut.SyntheticRouteRules) != 0 {
			t.Fatalf("wss_yamux must not inject sing-box synthetic entries on target: %+v", targetOut)
		}
	})

	t.Run("validation_rejections", func(t *testing.T) {
		wrongOwnerInbound := domain.Inbound{
			ID:         "inb-other",
			MachineID:  otherMachine.ID,
			Tag:        "other-in",
			ListenPort: 20444,
			Enabled:    true,
		}
		cases := []struct {
			name string
			tun  domain.ReverseTunnel
			inbs map[string]domain.Inbound
		}{
			{
				name: "wrong target inbound ownership",
				tun: domain.ReverseTunnel{
					ID:                  "tun-bad-owner",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     targetMachine.ID,
					Transport:           domain.TunnelTransportWSSYamux,
					EntryListenEndpoint: "wss://entry.example.com:8443/tunnel",
					EntryLocalPort:      18443,
					TargetInboundID:     wrongOwnerInbound.ID,
					SecretEnc:           yamuxSecretEnc,
					Enabled:             true,
				},
				inbs: map[string]domain.Inbound{wrongOwnerInbound.ID: wrongOwnerInbound},
			},
			{
				name: "missing target inbound",
				tun: domain.ReverseTunnel{
					ID:                  "tun-missing-inb",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     targetMachine.ID,
					Transport:           domain.TunnelTransportWSSYamux,
					EntryListenEndpoint: "wss://entry.example.com:8443/tunnel",
					EntryLocalPort:      18443,
					TargetInboundID:     "does-not-exist",
					SecretEnc:           yamuxSecretEnc,
					Enabled:             true,
				},
				inbs: inboundsByID,
			},
			{
				name: "same entry and target machine",
				tun: domain.ReverseTunnel{
					ID:                  "tun-same-machine",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     entryMachine.ID,
					Transport:           domain.TunnelTransportWSSYamux,
					EntryListenEndpoint: "wss://entry.example.com:8443/tunnel",
					EntryLocalPort:      18443,
					TargetInboundID:     targetInbound.ID,
					SecretEnc:           yamuxSecretEnc,
					Enabled:             true,
				},
				inbs: inboundsByID,
			},
			{
				name: "invalid entry local port",
				tun: domain.ReverseTunnel{
					ID:                  "tun-bad-port",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     targetMachine.ID,
					Transport:           domain.TunnelTransportWSSYamux,
					EntryListenEndpoint: "wss://entry.example.com:8443/tunnel",
					EntryLocalPort:      0,
					TargetInboundID:     targetInbound.ID,
					SecretEnc:           yamuxSecretEnc,
					Enabled:             true,
				},
				inbs: inboundsByID,
			},
			{
				name: "invalid wireguard endpoint missing port",
				tun: domain.ReverseTunnel{
					ID:                  "tun-bad-wg-ep",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     targetMachine.ID,
					Transport:           domain.TunnelTransportWireGuard,
					EntryListenEndpoint: "203.0.113.10",
					EntryLocalPort:      18443,
					TargetInboundID:     targetInbound.ID,
					SecretEnc:           wgSecretEnc,
					Enabled:             true,
				},
				inbs: inboundsByID,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
					Machine:      entryMachine,
					Tunnels:      []domain.ReverseTunnel{tc.tun},
					InboundsByID: tc.inbs,
					DecryptKey:   key,
				})
				if !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("expected ErrInvalidInput for %s, got %v", tc.name, err)
				}
			})
		}
	})

	t.Run("wireguard_endpoints_and_full_compile_integration", func(t *testing.T) {
		wgTun := domain.ReverseTunnel{
			ID:                  "tun-wg-1",
			Name:                "nat-wg",
			EntryMachineID:      entryMachine.ID,
			TargetMachineID:     targetMachine.ID,
			Transport:           domain.TunnelTransportWireGuard,
			EntryListenEndpoint: "wg://203.0.113.50:51820",
			EntryLocalPort:      19001,
			TargetInboundID:     targetInbound.ID,
			SecretEnc:           wgSecretEnc,
			Enabled:             true,
		}

		entryTuns, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      entryMachine,
			Tunnels:      []domain.ReverseTunnel{wgTun},
			InboundsByID: inboundsByID,
			DecryptKey:   key,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels(entry wg): %v", err)
		}
		if len(entryTuns.DesiredTunnels) != 0 {
			t.Fatalf("wireguard must not emit DesiredTunnels, got %+v", entryTuns.DesiredTunnels)
		}
		if len(entryTuns.SyntheticInbounds) != 1 || len(entryTuns.SyntheticEndpoints) != 1 ||
			len(entryTuns.SyntheticRouteRules) != 1 || len(entryTuns.SyntheticOutbounds) != 0 {
			t.Fatalf("unexpected entry synthetic counts: %+v", entryTuns)
		}

		targetTuns, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      targetMachine,
			Tunnels:      []domain.ReverseTunnel{wgTun},
			InboundsByID: inboundsByID,
			DecryptKey:   key,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels(target wg): %v", err)
		}
		if len(targetTuns.DesiredTunnels) != 0 {
			t.Fatalf("wireguard must not emit DesiredTunnels on target, got %+v", targetTuns.DesiredTunnels)
		}
		if len(targetTuns.SyntheticOutbounds) != 1 || len(targetTuns.SyntheticEndpoints) != 1 ||
			len(targetTuns.SyntheticRouteRules) != 1 || len(targetTuns.SyntheticInbounds) != 0 {
			t.Fatalf("unexpected target synthetic counts: %+v", targetTuns)
		}

		comp := compiler.NewCompiler(compiler.WithDecryptKey(key))
		dk := comp.DecryptKey()
		if !bytes.Equal(dk, key) {
			t.Fatalf("DecryptKey mismatch")
		}
		dk[0] ^= 0xff
		if bytes.Equal(comp.DecryptKey(), dk) {
			t.Fatal("DecryptKey must return a defensive copy")
		}

		now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

		// Full compile on Entry with user inbound + user route rule.
		entryCompiled, err := comp.Compile(ctx, compiler.CompileInput{
			Machine: entryMachine,
			Inbounds: []compiler.InboundInput{
				{
					Inbound: domain.Inbound{
						ID:         "inb-entry-public",
						MachineID:  entryMachine.ID,
						Tag:        "public-vless",
						Protocol:   domain.ProtocolVLESS,
						ListenPort: 443,
						TLSMode:    domain.TLSModeNone,
						Enabled:    true,
					},
					Users: []domain.User{{ID: "u1", UUID: "uuid-1"}},
				},
			},
			RouteRules: []domain.RouteRule{
				{ID: "r-user", Priority: 1, MatchJSON: `{"domain":["example.org"]}`, OutboundTag: "direct", Enabled: true},
			},
			SyntheticInbounds:   entryTuns.SyntheticInbounds,
			SyntheticOutbounds:  entryTuns.SyntheticOutbounds,
			SyntheticEndpoints:  entryTuns.SyntheticEndpoints,
			SyntheticRouteRules: entryTuns.SyntheticRouteRules,
			Now:                 now,
		})
		if err != nil {
			t.Fatalf("Compile(entry): %v", err)
		}
		entryRaw := string(entryCompiled.ConfigJSON)
		if strings.Contains(entryRaw, `"action":"resolve"`) {
			t.Fatalf("entry config must never emit action=resolve: %s", entryRaw)
		}

		entryDoc := decodeJSONMap(t, entryCompiled.ConfigJSON)
		entryInbounds := entryDoc["inbounds"].([]any)
		if len(entryInbounds) != 2 {
			t.Fatalf("expected 2 inbounds on entry (user + synthetic direct), got %d", len(entryInbounds))
		}
		synIn := entryInbounds[1].(map[string]any)
		synInTag := synIn["tag"].(string)
		if !strings.HasPrefix(synInTag, "wg-in-") || synIn["type"] != "direct" ||
			synIn["listen"] != "127.0.0.1" || synIn["listen_port"].(json.Number).String() != "19001" ||
			synIn["override_address"] != targetIP || synIn["override_port"].(json.Number).String() != "20443" {
			t.Fatalf("unexpected entry synthetic inbound: %#v", synIn)
		}

		// Synthetic inbound must NOT be in v2ray_api.stats.inbounds.
		statsInbounds := entryDoc["experimental"].(map[string]any)["v2ray_api"].(map[string]any)["stats"].(map[string]any)["inbounds"].([]any)
		if len(statsInbounds) != 1 || statsInbounds[0] != "public-vless" {
			t.Fatalf("synthetic inbound leaked into v2ray_api.stats.inbounds: %#v", statsInbounds)
		}

		entryEndpoints := entryDoc["endpoints"].([]any)
		if len(entryEndpoints) != 1 {
			t.Fatalf("expected 1 endpoint on entry, got %d", len(entryEndpoints))
		}
		entryEP := entryEndpoints[0].(map[string]any)
		entryEPTag := entryEP["tag"].(string)
		if !strings.HasPrefix(entryEPTag, "wg-tun-") || entryEP["type"] != "wireguard" ||
			entryEP["listen_port"].(json.Number).String() != "51820" || entryEP["private_key"] != entryPriv {
			t.Fatalf("unexpected entry wireguard endpoint: %#v", entryEP)
		}
		if entryEP["address"].([]any)[0] != entryIP+"/30" {
			t.Fatalf("unexpected entry wireguard address: %#v", entryEP["address"])
		}
		entryPeer := entryEP["peers"].([]any)[0].(map[string]any)
		if entryPeer["public_key"] != targetPub || entryPeer["allowed_ips"].([]any)[0] != targetIP+"/32" {
			t.Fatalf("unexpected entry wireguard peer: %#v", entryPeer)
		}
		if _, hasAddr := entryPeer["address"]; hasAddr {
			t.Fatalf("entry wireguard peer must not pre-specify NAT target address: %#v", entryPeer)
		}

		entryRules := entryDoc["route"].(map[string]any)["rules"].([]any)
		if len(entryRules) != 3 {
			t.Fatalf("expected 3 route rules (sniff + synthetic + user), got %d: %#v", len(entryRules), entryRules)
		}
		if entryRules[0].(map[string]any)["action"] != "sniff" {
			t.Fatalf("rules[0] must be sniff, got %#v", entryRules[0])
		}
		if entryRules[1].(map[string]any)["outbound"] != entryEPTag ||
			entryRules[1].(map[string]any)["inbound"].([]any)[0] != synInTag {
			t.Fatalf("rules[1] must be synthetic tunnel route before user rules, got %#v", entryRules[1])
		}

		// Full compile on Target with user inbound + user route rule.
		targetCompiled, err := comp.Compile(ctx, compiler.CompileInput{
			Machine: targetMachine,
			Inbounds: []compiler.InboundInput{
				{
					Inbound: targetInbound,
					Users:   []domain.User{{ID: "u1", UUID: "uuid-1"}},
				},
			},
			RouteRules: []domain.RouteRule{
				{ID: "r-user", Priority: 1, MatchJSON: `{"domain":["example.org"]}`, OutboundTag: "direct", Enabled: true},
			},
			SyntheticInbounds:   targetTuns.SyntheticInbounds,
			SyntheticOutbounds:  targetTuns.SyntheticOutbounds,
			SyntheticEndpoints:  targetTuns.SyntheticEndpoints,
			SyntheticRouteRules: targetTuns.SyntheticRouteRules,
			Now:                 now,
		})
		if err != nil {
			t.Fatalf("Compile(target): %v", err)
		}
		targetRaw := string(targetCompiled.ConfigJSON)
		if strings.Contains(targetRaw, `"action":"resolve"`) {
			t.Fatalf("target config must never emit action=resolve: %s", targetRaw)
		}

		targetDoc := decodeJSONMap(t, targetCompiled.ConfigJSON)
		targetEndpoints := targetDoc["endpoints"].([]any)
		if len(targetEndpoints) != 1 {
			t.Fatalf("expected 1 endpoint on target, got %d", len(targetEndpoints))
		}
		targetEP := targetEndpoints[0].(map[string]any)
		targetEPTag := targetEP["tag"].(string)
		if targetEP["type"] != "wireguard" || targetEP["private_key"] != targetPriv ||
			targetEP["address"].([]any)[0] != targetIP+"/30" {
			t.Fatalf("unexpected target wireguard endpoint: %#v", targetEP)
		}
		targetPeer := targetEP["peers"].([]any)[0].(map[string]any)
		if targetPeer["address"] != "203.0.113.50" || targetPeer["port"].(json.Number).String() != "51820" ||
			targetPeer["public_key"] != entryPub || targetPeer["persistent_keepalive_interval"].(json.Number).String() != "25" {
			t.Fatalf("unexpected target wireguard peer: %#v", targetPeer)
		}
		allowedIPs := targetPeer["allowed_ips"].([]any)
		if len(allowedIPs) != 2 || allowedIPs[0] != entryIP+"/32" {
			t.Fatalf("expected [entryIP/32, subnetCIDR] in target allowed_ips, got %#v", allowedIPs)
		}
		_, cidrNet, err := net.ParseCIDR(allowedIPs[1].(string))
		if err != nil || !cidrNet.Contains(net.ParseIP(entryIP)) || !cidrNet.Contains(net.ParseIP(targetIP)) {
			t.Fatalf("invalid subnetCIDR in target allowed_ips: %#v", allowedIPs)
		}

		targetOutbounds := targetDoc["outbounds"].([]any)
		var synOut map[string]any
		for _, item := range targetOutbounds {
			m := item.(map[string]any)
			if strings.HasPrefix(m["tag"].(string), "wg-out-") {
				synOut = m
			}
		}
		if synOut == nil || synOut["type"] != "direct" ||
			synOut["override_address"] != "127.0.0.1" || synOut["override_port"].(json.Number).String() != "20443" {
			t.Fatalf("unexpected target synthetic direct outbound: %#v", synOut)
		}

		targetRules := targetDoc["route"].(map[string]any)["rules"].([]any)
		if len(targetRules) != 3 {
			t.Fatalf("expected 3 route rules on target, got %d", len(targetRules))
		}
		if targetRules[0].(map[string]any)["action"] != "sniff" {
			t.Fatalf("target rules[0] must be sniff, got %#v", targetRules[0])
		}
		if targetRules[1].(map[string]any)["inbound"].([]any)[0] != targetEPTag ||
			targetRules[1].(map[string]any)["outbound"] != synOut["tag"] {
			t.Fatalf("target rules[1] mismatch: %#v", targetRules[1])
		}

		// Tag collision checks -> ErrConflict.
		if _, err := comp.Compile(ctx, compiler.CompileInput{
			Machine:           entryMachine,
			Inbounds:          []compiler.InboundInput{{Inbound: domain.Inbound{ID: "i1", Tag: synInTag, Protocol: domain.ProtocolVLESS, ListenPort: 443, TLSMode: domain.TLSModeNone, Enabled: true}}},
			SyntheticInbounds: entryTuns.SyntheticInbounds,
		}); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("expected ErrConflict for synthetic inbound collision, got %v", err)
		}
		if _, err := comp.Compile(ctx, compiler.CompileInput{
			Machine:            targetMachine,
			Outbounds:          []domain.Outbound{{ID: "o1", Tag: synOut["tag"].(string), Type: domain.OutboundTypeDirect, Enabled: true}},
			SyntheticOutbounds: targetTuns.SyntheticOutbounds,
		}); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("expected ErrConflict for synthetic outbound collision, got %v", err)
		}
		if _, err := comp.Compile(ctx, compiler.CompileInput{
			Machine:            targetMachine,
			Outbounds:          []domain.Outbound{{ID: "o1", Tag: targetEPTag, Type: domain.OutboundTypeDirect, Enabled: true}},
			SyntheticEndpoints: targetTuns.SyntheticEndpoints,
		}); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("expected ErrConflict for synthetic endpoint collision, got %v", err)
		}
	})
}

func TestCompileMachineTunnels_DualEngineAndNetTune(t *testing.T) {
	ctx := context.Background()
	key, err := crypto.DeriveKey("dual-engine-master")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	secretEnc, err := compiler.EncryptTunnelSecrets(key, compiler.TunnelSecretBundle{
		SharedToken: "shared-dual-secret-abc",
	})
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets: %v", err)
	}

	entryMachine := domain.Machine{ID: "m-entry", Name: "entry-vps", DNSMode: domain.DNSModeSystem, NetTuneProfile: domain.NetTuneProfileBBRFQ}
	targetMachine := domain.Machine{ID: "m-target", Name: "nat-box", DNSMode: domain.DNSModeSystem, NetTuneProfile: domain.NetTuneProfileBBRCake}

	hy2Inb := domain.Inbound{
		ID:         "inb-hy2",
		MachineID:  targetMachine.ID,
		Tag:        "nat-hy2",
		Protocol:   domain.ProtocolHysteria2,
		Listen:     "127.0.0.1",
		ListenPort: 20843,
		TLSMode:    domain.TLSModeACMECert,
		Enabled:    true,
	}
	vlessInb := domain.Inbound{
		ID:         "inb-vless",
		MachineID:  targetMachine.ID,
		Tag:        "nat-vless",
		Protocol:   domain.ProtocolVLESS,
		Listen:     "127.0.0.1",
		ListenPort: 20443,
		TLSMode:    domain.TLSModeNone,
		Enabled:    true,
	}
	ssInb := domain.Inbound{
		ID:         "inb-ss",
		MachineID:  targetMachine.ID,
		Tag:        "nat-ss",
		Protocol:   domain.ProtocolShadowsocks,
		Listen:     "127.0.0.1",
		ListenPort: 20388,
		TLSMode:    domain.TLSModeNone,
		Enabled:    true,
	}
	inboundsByID := map[string]domain.Inbound{
		hy2Inb.ID:   hy2Inb,
		vlessInb.ID: vlessInb,
		ssInb.ID:    ssInb,
	}

	if got := compiler.ResolveTunnelProtocols(domain.TunnelProtocolAuto, domain.ProtocolHysteria2); len(got) != 1 || got[0] != "udp" {
		t.Fatalf("ResolveTunnelProtocols(auto, hysteria2) = %v, want [udp]", got)
	}
	if got := compiler.ResolveTunnelProtocols(domain.TunnelProtocolAuto, domain.ProtocolVLESS); len(got) != 1 || got[0] != "tcp" {
		t.Fatalf("ResolveTunnelProtocols(auto, vless) = %v, want [tcp]", got)
	}
	if got := compiler.ResolveTunnelProtocols(domain.TunnelProtocolAuto, domain.ProtocolShadowsocks); len(got) != 2 || got[0] != "tcp" || got[1] != "udp" {
		t.Fatalf("ResolveTunnelProtocols(auto, shadowsocks) = %v, want [tcp udp]", got)
	}
	if got := compiler.ResolveTunnelProtocols(domain.TunnelProtocolTCPUDP, domain.ProtocolVLESS); len(got) != 2 || got[0] != "tcp" || got[1] != "udp" {
		t.Fatalf("ResolveTunnelProtocols(tcp_udp, vless) = %v, want [tcp udp]", got)
	}

	t.Run("wss_yamux_behind_nginx_443_with_chrome_utls_and_hy2_udp", func(t *testing.T) {
		tun := domain.ReverseTunnel{
			ID:                  "tun-wss-nginx",
			Name:                "wss-nginx",
			EntryMachineID:      entryMachine.ID,
			TargetMachineID:     targetMachine.ID,
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://dls.mozheyu.top/el-tun-abc",
			EntryBindAddr:       "127.0.0.1:28443",
			EntryLocalPort:      18443,
			TargetInboundID:     hy2Inb.ID,
			Protocols:           domain.TunnelProtocolAuto,
			TLSFingerprint:      "chrome",
			SecretEnc:           secretEnc,
			Enabled:             true,
		}

		entryOut, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      entryMachine,
			Tunnels:      []domain.ReverseTunnel{tun},
			InboundsByID: inboundsByID,
			DecryptKey:   key,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels(entry): %v", err)
		}
		if len(entryOut.DesiredTunnels) != 1 {
			t.Fatalf("expected 1 DesiredTunnel on entry, got %d", len(entryOut.DesiredTunnels))
		}
		et := entryOut.DesiredTunnels[0]
		if et.BindAddr != "127.0.0.1:28443" || et.TLSServerName != "dls.mozheyu.top" ||
			len(et.Protocols) != 1 || et.Protocols[0] != "udp" ||
			et.TLSInsecure == nil || *et.TLSInsecure != false ||
			et.CertPath != "" || et.KeyPath != "" {
			t.Fatalf("unexpected entry DesiredTunnel: %+v", et)
		}

		targetOut, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      targetMachine,
			Tunnels:      []domain.ReverseTunnel{tun},
			InboundsByID: inboundsByID,
			DecryptKey:   key,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels(target): %v", err)
		}
		if len(targetOut.DesiredTunnels) != 1 {
			t.Fatalf("expected 1 DesiredTunnel on target, got %d", len(targetOut.DesiredTunnels))
		}
		tt := targetOut.DesiredTunnels[0]
		if tt.TLSServerName != "dls.mozheyu.top" || tt.TLSFingerprint != "chrome" ||
			len(tt.Protocols) != 1 || tt.Protocols[0] != "udp" ||
			tt.TLSInsecure == nil || *tt.TLSInsecure != false ||
			tt.TargetAddr != "127.0.0.1:20843" {
			t.Fatalf("unexpected target DesiredTunnel: %+v", tt)
		}
	})

	t.Run("quic_mux_with_cert_and_without_cert", func(t *testing.T) {
		certID := "cert-quic-1"
		tunWithCert := domain.ReverseTunnel{
			ID:                  "tun-quic-cert",
			Name:                "quic-cert",
			EntryMachineID:      entryMachine.ID,
			TargetMachineID:     targetMachine.ID,
			Transport:           domain.TunnelTransportQUICMux,
			EntryListenEndpoint: "quic://quic.mozheyu.top:29443",
			EntryBindAddr:       "0.0.0.0:29443",
			EntryLocalPort:      18444,
			TargetInboundID:     vlessInb.ID,
			CertificateID:       &certID,
			Protocols:           domain.TunnelProtocolTCPUDP,
			SecretEnc:           secretEnc,
			Enabled:             true,
		}
		certPaths := map[string]compiler.CertPaths{
			certID: {
				CertPath: "/etc/edgelink/certs/" + certID + "/fullchain.pem",
				KeyPath:  "/etc/edgelink/certs/" + certID + "/privkey.pem",
			},
		}

		entryOut, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      entryMachine,
			Tunnels:      []domain.ReverseTunnel{tunWithCert},
			InboundsByID: inboundsByID,
			CertPaths:    certPaths,
			DecryptKey:   key,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels(quic entry): %v", err)
		}
		et := entryOut.DesiredTunnels[0]
		if et.Transport != "quic_mux" || et.BindAddr != "0.0.0.0:29443" ||
			et.CertPath != certPaths[certID].CertPath || et.KeyPath != certPaths[certID].KeyPath ||
			et.TLSServerName != "quic.mozheyu.top" ||
			et.TLSInsecure == nil || *et.TLSInsecure != false ||
			len(et.Protocols) != 2 || et.Protocols[0] != "tcp" || et.Protocols[1] != "udp" {
			t.Fatalf("unexpected quic entry DesiredTunnel: %+v", et)
		}

		targetOut, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      targetMachine,
			Tunnels:      []domain.ReverseTunnel{tunWithCert},
			InboundsByID: inboundsByID,
			CertPaths:    certPaths,
			DecryptKey:   key,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels(quic target): %v", err)
		}
		tt := targetOut.DesiredTunnels[0]
		if tt.Transport != "quic_mux" || tt.TLSServerName != "quic.mozheyu.top" ||
			tt.TLSInsecure == nil || *tt.TLSInsecure != false ||
			tt.TargetAddr != "127.0.0.1:20443" {
			t.Fatalf("unexpected quic target DesiredTunnel: %+v", tt)
		}

		// Without CertificateID -> TLSInsecure = true.
		tunNoCert := domain.ReverseTunnel{
			ID:                  "tun-quic-nocert",
			Name:                "quic-nocert",
			EntryMachineID:      entryMachine.ID,
			TargetMachineID:     targetMachine.ID,
			Transport:           domain.TunnelTransportQUICMux,
			EntryListenEndpoint: "203.0.113.10:29444",
			EntryLocalPort:      18445,
			TargetInboundID:     hy2Inb.ID,
			Protocols:           domain.TunnelProtocolAuto,
			SecretEnc:           secretEnc,
			Enabled:             true,
		}
		noCertOut, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      targetMachine,
			Tunnels:      []domain.ReverseTunnel{tunNoCert},
			InboundsByID: inboundsByID,
			DecryptKey:   key,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels(quic nocert): %v", err)
		}
		nc := noCertOut.DesiredTunnels[0]
		if nc.TLSInsecure == nil || *nc.TLSInsecure != true || len(nc.Protocols) != 1 || nc.Protocols[0] != "udp" {
			t.Fatalf("expected TLSInsecure=true and Protocols=[udp], got %+v", nc)
		}
	})

	t.Run("compile_net_tune", func(t *testing.T) {
		off := compiler.CompileNetTune(domain.Machine{ID: "m0"})
		fq := compiler.CompileNetTune(entryMachine)
		cake := compiler.CompileNetTune(targetMachine)
		if off == nil || off.Profile != "off" || off.SHA256 == "" {
			t.Fatalf("unexpected CompileNetTune(off): %+v", off)
		}
		if fq == nil || fq.Profile != "bbr_fq" || fq.SHA256 == "" || fq.SHA256 == off.SHA256 {
			t.Fatalf("unexpected CompileNetTune(bbr_fq): %+v", fq)
		}
		if cake == nil || cake.Profile != "bbr_cake" || cake.SHA256 == "" || cake.SHA256 == fq.SHA256 {
			t.Fatalf("unexpected CompileNetTune(bbr_cake): %+v", cake)
		}
	})

	t.Run("wss_yamux_loopback_rejects_invalid_paths", func(t *testing.T) {
		for _, badEP := range []string{
			"wss://dls.mozheyu.top",
			"wss://dls.mozheyu.top/",
			"wss://dls.mozheyu.top/el-tun?x=1",
			"wss://dls.mozheyu.top/el-tun#frag",
			"wss://dls.mozheyu.top/bad;dir",
			"wss://dls.mozheyu.top/bad/../path",
		} {
			tun := domain.ReverseTunnel{
				ID:                  "tun-bad-loopback",
				Name:                "bad-loopback",
				EntryMachineID:      entryMachine.ID,
				TargetMachineID:     targetMachine.ID,
				Transport:           domain.TunnelTransportWSSYamux,
				EntryListenEndpoint: badEP,
				EntryBindAddr:       "127.0.0.1:28443",
				EntryLocalPort:      18443,
				TargetInboundID:     vlessInb.ID,
				SecretEnc:           secretEnc,
				Enabled:             true,
			}
			_, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
				Machine:      entryMachine,
				Tunnels:      []domain.ReverseTunnel{tun},
				InboundsByID: inboundsByID,
				DecryptKey:   key,
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("endpoint %q: expected ErrInvalidInput, got %v", badEP, err)
			}
		}
	})
}

func TestCompileMachineTunnels_QUICCongestionAndSalamander(t *testing.T) {
	ctx := context.Background()
	key, err := crypto.DeriveKey("compile-quic-cc-obfs-master")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	entryMachine := domain.Machine{ID: "m-entry", Name: "entry-vps"}
	targetMachine := domain.Machine{ID: "m-target", Name: "nat-box"}
	vlessInb := domain.Inbound{
		ID:         "inb-vless",
		MachineID:  targetMachine.ID,
		Tag:        "nat-vless",
		Protocol:   domain.ProtocolVLESS,
		Listen:     "127.0.0.1",
		ListenPort: 20443,
		TLSMode:    domain.TLSModeNone,
		Enabled:    true,
	}
	inboundsByID := map[string]domain.Inbound{vlessInb.ID: vlessInb}

	secretNoObfs, err := compiler.EncryptTunnelSecrets(key, compiler.TunnelSecretBundle{
		SharedToken:  "shared-quic-token",
		ObfsPassword: "stale-leftover-password",
	})
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets(noObfs): %v", err)
	}
	secretWithObfs, err := compiler.EncryptTunnelSecrets(key, compiler.TunnelSecretBundle{
		SharedToken:  "shared-quic-token",
		ObfsPassword: "salamander-pass-42",
	})
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets(withObfs): %v", err)
	}
	secretBlankObfs, err := compiler.EncryptTunnelSecrets(key, compiler.TunnelSecretBundle{
		SharedToken:  "shared-quic-token",
		ObfsPassword: "   ",
	})
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets(blankObfs): %v", err)
	}

	t.Run("legacy_empty_cc_defaults_to_bbr_and_omits_stale_obfs_password", func(t *testing.T) {
		tun := domain.ReverseTunnel{
			ID:                  "tun-quic-default",
			Name:                "quic-default",
			EntryMachineID:      entryMachine.ID,
			TargetMachineID:     targetMachine.ID,
			Transport:           domain.TunnelTransportQUICMux,
			EntryListenEndpoint: "quic://quic.example.com:29443",
			EntryBindAddr:       "0.0.0.0:29443",
			EntryLocalPort:      18443,
			TargetInboundID:     vlessInb.ID,
			Protocols:           domain.TunnelProtocolTCPUDP,
			SecretEnc:           secretNoObfs,
			Enabled:             true,
		}
		for _, m := range []domain.Machine{entryMachine, targetMachine} {
			out, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
				Machine:      m,
				Tunnels:      []domain.ReverseTunnel{tun},
				InboundsByID: inboundsByID,
				DecryptKey:   key,
			})
			if err != nil {
				t.Fatalf("CompileMachineTunnels(%s): %v", m.ID, err)
			}
			if len(out.DesiredTunnels) != 1 {
				t.Fatalf("expected 1 DesiredTunnel for %s, got %d", m.ID, len(out.DesiredTunnels))
			}
			dt := out.DesiredTunnels[0]
			if dt.CongestionControl != "bbr" || dt.UpMbps != 0 || dt.DownMbps != 0 || dt.ObfsType != "" || dt.ObfsPassword != "" {
				t.Fatalf("unexpected default QUIC fields for %s: %+v", m.ID, dt)
			}
		}
	})

	t.Run("brutal_and_salamander_emitted_to_entry_and_target", func(t *testing.T) {
		tun := domain.ReverseTunnel{
			ID:                  "tun-quic-brutal-obfs",
			Name:                "quic-brutal-obfs",
			EntryMachineID:      entryMachine.ID,
			TargetMachineID:     targetMachine.ID,
			Transport:           domain.TunnelTransportQUICMux,
			EntryListenEndpoint: "quic://quic.example.com:29444",
			EntryBindAddr:       "0.0.0.0:29444",
			EntryLocalPort:      18444,
			TargetInboundID:     vlessInb.ID,
			Protocols:           domain.TunnelProtocolTCPUDP,
			CongestionControl:   domain.TunnelCCBrutal,
			UpMbps:              50,
			DownMbps:            100,
			ObfsType:            domain.TunnelObfsSalamander,
			SecretEnc:           secretWithObfs,
			Enabled:             true,
		}
		for _, m := range []domain.Machine{entryMachine, targetMachine} {
			out, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
				Machine:      m,
				Tunnels:      []domain.ReverseTunnel{tun},
				InboundsByID: inboundsByID,
				DecryptKey:   key,
			})
			if err != nil {
				t.Fatalf("CompileMachineTunnels(%s): %v", m.ID, err)
			}
			if len(out.DesiredTunnels) != 1 {
				t.Fatalf("expected 1 DesiredTunnel for %s, got %d", m.ID, len(out.DesiredTunnels))
			}
			dt := out.DesiredTunnels[0]
			if dt.CongestionControl != "brutal" ||
				dt.UpMbps != 50 ||
				dt.DownMbps != 100 ||
				dt.ObfsType != "salamander" ||
				dt.ObfsPassword != "salamander-pass-42" {
				t.Fatalf("unexpected Brutal+Salamander fields for %s: %+v", m.ID, dt)
			}
		}
	})

	t.Run("invalid_quic_cc_bandwidth_and_salamander_rejected", func(t *testing.T) {
		cases := []struct {
			name string
			tun  domain.ReverseTunnel
		}{
			{
				name: "salamander_missing_password",
				tun: domain.ReverseTunnel{
					ID:                  "tun-bad-1",
					Name:                "bad-1",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     targetMachine.ID,
					Transport:           domain.TunnelTransportQUICMux,
					EntryListenEndpoint: "quic://quic.example.com:29445",
					EntryLocalPort:      18445,
					TargetInboundID:     vlessInb.ID,
					CongestionControl:   domain.TunnelCCBBR,
					ObfsType:            domain.TunnelObfsSalamander,
					SecretEnc:           secretBlankObfs,
					Enabled:             true,
				},
			},
			{
				name: "brutal_zero_bandwidth",
				tun: domain.ReverseTunnel{
					ID:                  "tun-bad-2",
					Name:                "bad-2",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     targetMachine.ID,
					Transport:           domain.TunnelTransportQUICMux,
					EntryListenEndpoint: "quic://quic.example.com:29445",
					EntryLocalPort:      18445,
					TargetInboundID:     vlessInb.ID,
					CongestionControl:   domain.TunnelCCBrutal,
					SecretEnc:           secretNoObfs,
					Enabled:             true,
				},
			},
			{
				name: "negative_up_mbps",
				tun: domain.ReverseTunnel{
					ID:                  "tun-bad-3",
					Name:                "bad-3",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     targetMachine.ID,
					Transport:           domain.TunnelTransportQUICMux,
					EntryListenEndpoint: "quic://quic.example.com:29445",
					EntryLocalPort:      18445,
					TargetInboundID:     vlessInb.ID,
					CongestionControl:   domain.TunnelCCBBR,
					UpMbps:              -1,
					SecretEnc:           secretNoObfs,
					Enabled:             true,
				},
			},
			{
				name: "excessive_down_mbps",
				tun: domain.ReverseTunnel{
					ID:                  "tun-bad-4",
					Name:                "bad-4",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     targetMachine.ID,
					Transport:           domain.TunnelTransportQUICMux,
					EntryListenEndpoint: "quic://quic.example.com:29445",
					EntryLocalPort:      18445,
					TargetInboundID:     vlessInb.ID,
					CongestionControl:   domain.TunnelCCBBR,
					DownMbps:            10001,
					SecretEnc:           secretNoObfs,
					Enabled:             true,
				},
			},
			{
				name: "invalid_cc",
				tun: domain.ReverseTunnel{
					ID:                  "tun-bad-5",
					Name:                "bad-5",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     targetMachine.ID,
					Transport:           domain.TunnelTransportQUICMux,
					EntryListenEndpoint: "quic://quic.example.com:29445",
					EntryLocalPort:      18445,
					TargetInboundID:     vlessInb.ID,
					CongestionControl:   "cubic",
					SecretEnc:           secretNoObfs,
					Enabled:             true,
				},
			},
			{
				name: "invalid_obfs_type",
				tun: domain.ReverseTunnel{
					ID:                  "tun-bad-6",
					Name:                "bad-6",
					EntryMachineID:      entryMachine.ID,
					TargetMachineID:     targetMachine.ID,
					Transport:           domain.TunnelTransportQUICMux,
					EntryListenEndpoint: "quic://quic.example.com:29445",
					EntryLocalPort:      18445,
					TargetInboundID:     vlessInb.ID,
					CongestionControl:   domain.TunnelCCBBR,
					ObfsType:            "xor",
					SecretEnc:           secretNoObfs,
					Enabled:             true,
				},
			},
		}
		for _, tc := range cases {
			_, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
				Machine:      entryMachine,
				Tunnels:      []domain.ReverseTunnel{tc.tun},
				InboundsByID: inboundsByID,
				DecryptKey:   key,
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("%s: expected ErrInvalidInput, got %v", tc.name, err)
			}
		}
	})

	t.Run("wss_yamux_does_not_emit_quic_cc_or_obfs_fields", func(t *testing.T) {
		tun := domain.ReverseTunnel{
			ID:                  "tun-wss-no-quic-fields",
			Name:                "wss-clean",
			EntryMachineID:      entryMachine.ID,
			TargetMachineID:     targetMachine.ID,
			Transport:           domain.TunnelTransportWSSYamux,
			EntryListenEndpoint: "wss://wss.example.com/el-tun",
			EntryBindAddr:       "127.0.0.1:28443",
			EntryLocalPort:      18446,
			TargetInboundID:     vlessInb.ID,
			CongestionControl:   domain.TunnelCCBrutal,
			UpMbps:              50,
			DownMbps:            100,
			ObfsType:            domain.TunnelObfsSalamander,
			SecretEnc:           secretWithObfs,
			Enabled:             true,
		}
		for _, m := range []domain.Machine{entryMachine, targetMachine} {
			out, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
				Machine:      m,
				Tunnels:      []domain.ReverseTunnel{tun},
				InboundsByID: inboundsByID,
				DecryptKey:   key,
			})
			if err != nil {
				t.Fatalf("CompileMachineTunnels(%s): %v", m.ID, err)
			}
			if len(out.DesiredTunnels) != 1 {
				t.Fatalf("expected 1 DesiredTunnel for %s, got %d", m.ID, len(out.DesiredTunnels))
			}
			dt := out.DesiredTunnels[0]
			if dt.CongestionControl != "" || dt.UpMbps != 0 || dt.DownMbps != 0 || dt.ObfsType != "" || dt.ObfsPassword != "" {
				t.Fatalf("wss_yamux should not emit QUIC fields for %s: %+v", m.ID, dt)
			}
		}
	})
}
