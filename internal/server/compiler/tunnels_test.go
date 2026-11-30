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
	}
	enc, err := compiler.EncryptTunnelSecrets(key, bundle)
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets: %v", err)
	}
	if strings.Contains(enc, entryPriv) || strings.Contains(enc, "shared-yamux-secret-123") {
		t.Fatal("encrypted secret bundle must not contain plaintext secrets")
	}
	dec, err := compiler.DecryptTunnelSecrets(key, enc)
	if err != nil {
		t.Fatalf("DecryptTunnelSecrets: %v", err)
	}
	if dec != bundle {
		t.Fatalf("decrypted bundle mismatch: got %+v want %+v", dec, bundle)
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
