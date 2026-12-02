package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/store/sqlite"
	"edgelink/web"
)

type failingChainStore struct {
	domain.Store
	failCreateRouteRule bool
	failCreateNode      bool
	failSetGroupNodes   bool
	failNodeNamePrefix  string
}

func (f *failingChainStore) CreateRouteRule(ctx context.Context, r *domain.RouteRule) error {
	if f.failCreateRouteRule {
		return errors.New("simulated CreateRouteRule failure")
	}
	return f.Store.CreateRouteRule(ctx, r)
}

func (f *failingChainStore) CreateNode(ctx context.Context, n *domain.Node) error {
	if f.failCreateNode {
		return errors.New("simulated CreateNode failure")
	}
	if f.failNodeNamePrefix != "" && n != nil && strings.HasPrefix(n.Name, f.failNodeNamePrefix) {
		return fmt.Errorf("simulated CreateNode failure for %s", n.Name)
	}
	return f.Store.CreateNode(ctx, n)
}

func (f *failingChainStore) SetGroupNodes(ctx context.Context, groupID string, nodeIDs []string) error {
	if f.failSetGroupNodes {
		return errors.New("simulated SetGroupNodes failure")
	}
	return f.Store.SetGroupNodes(ctx, groupID, nodeIDs)
}

func newChainTestEnv(t *testing.T, storeWrap func(domain.Store) domain.Store) (*Server, *sqlite.Store, []byte, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "chains_test.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})

	var activeStore domain.Store = st
	if storeWrap != nil {
		activeStore = storeWrap(st)
	}

	masterKey, err := crypto.DeriveKey("test-chains-master-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	hub := cluster.NewHub(activeStore, comp)
	t.Cleanup(func() {
		_ = hub.Close()
	})

	certSvc := cert.NewService(activeStore, masterKey)
	certSvc.SetNotifier(hub.NotifyMachineStrict)

	webFS, err := web.DistFS()
	if err != nil {
		t.Fatalf("web.DistFS: %v", err)
	}

	srv, err := NewServer(activeStore, hub, Config{
		AdminPath:   "/el-chainx",
		MasterKey:   masterKey,
		WebFS:       webFS,
		CertService: certSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	token, _ := bootstrapAndLogin(t, srv)
	return srv, st, masterKey, token
}

func createTestMachineAPI(t *testing.T, srv *Server, authHdr map[string]string, name, region, ip, netMode, dnsMode string) domain.Machine {
	t.Helper()
	rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/machines", map[string]any{
		"name":          name,
		"region":        region,
		"public_ip":     ip,
		"network_mode":  netMode,
		"edge_443_mode": "singbox_direct",
		"dns_mode":      dnsMode,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create machine %s = %d: %s", name, rec.Code, rec.Body.String())
	}
	var m domain.Machine
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("unmarshal machine: %v", err)
	}
	return m
}

func createTestVLESSRealityInboundAPI(t *testing.T, srv *Server, authHdr map[string]string, machineID, tag string, port int) domain.Inbound {
	t.Helper()
	priv, pub, err := crypto.GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair: %v", err)
	}
	sid, err := crypto.GenerateShortID()
	if err != nil {
		t.Fatalf("GenerateShortID: %v", err)
	}
	settingsBytes, _ := json.Marshal(map[string]any{
		"flow": "xtls-rprx-vision",
		"reality": map[string]any{
			"server_name":    "www.microsoft.com",
			"handshake_port": 443,
			"private_key":    priv,
			"public_key":     pub,
			"short_id":       sid,
			"short_ids":      []string{sid},
		},
	})
	rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":    machineID,
		"tag":           tag,
		"protocol":      "vless",
		"listen":        "0.0.0.0",
		"listen_port":   port,
		"tls_mode":      "reality",
		"settings_json": string(settingsBytes),
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create inbound %s = %d: %s", tag, rec.Code, rec.Body.String())
	}
	var inb domain.Inbound
	if err := json.Unmarshal(rec.Body.Bytes(), &inb); err != nil {
		t.Fatalf("unmarshal inbound: %v", err)
	}
	return inb
}

func TestChainsProvision_DualEndValidationAndRollback(t *testing.T) {
	ctx := context.Background()

	t.Run("auth_stealth_method_and_presets", func(t *testing.T) {
		srv, _, _, token := newChainTestEnv(t, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		// Stealth 404 without admin path.
		for _, ep := range []string{"/api/chains", "/api/chains/presets", "/api/chains/preview", "/api/chains/provision"} {
			if rec := doReq(t, srv, http.MethodGet, ep, nil, authHdr); rec.Code != http.StatusNotFound {
				t.Fatalf("stealth %s = %d, want 404", ep, rec.Code)
			}
		}

		// 401 without auth.
		for _, tc := range []struct{ m, p string }{
			{http.MethodGet, "/api/chains"},
			{http.MethodGet, "/api/chains/presets"},
			{http.MethodPost, "/api/chains/preview"},
			{http.MethodPost, "/api/chains/provision"},
		} {
			if rec := doReq(t, srv, tc.m, srv.AdminPath()+tc.p, nil, nil); rec.Code != http.StatusUnauthorized {
				t.Fatalf("unauth %s %s = %d, want 401", tc.m, tc.p, rec.Code)
			}
		}

		// 405 wrong method.
		if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains", map[string]any{}, authHdr); rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST /api/chains = %d, want 405", rec.Code)
		}
		if rec := doReq(t, srv, http.MethodGet, srv.AdminPath()+"/api/chains/preview", nil, authHdr); rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET /api/chains/preview = %d, want 405", rec.Code)
		}

		// GET /api/chains empty returns [].
		listRec := doReq(t, srv, http.MethodGet, srv.AdminPath()+"/api/chains", nil, authHdr)
		if listRec.Code != http.StatusOK || strings.TrimSpace(listRec.Body.String()) != "[]" {
			t.Fatalf("initial GET /api/chains = %d %s, want 200 []", listRec.Code, listRec.Body.String())
		}

		// GET /api/chains/presets returns outbound_templates, route_presets, rule_sets.
		preRec := doReq(t, srv, http.MethodGet, srv.AdminPath()+"/api/chains/presets", nil, authHdr)
		if preRec.Code != http.StatusOK {
			t.Fatalf("GET /api/chains/presets = %d: %s", preRec.Code, preRec.Body.String())
		}
		rawPre := preRec.Body.String()
		for _, kw := range []string{"outbound_templates", "route_presets", "rule_sets", "warp", "residential_socks", "geosite-openai", "geoip-cn"} {
			if !strings.Contains(rawPre, kw) {
				t.Fatalf("presets missing %q: %s", kw, rawPre)
			}
		}
	})

	t.Run("edgelink_machine_dual_end_additive_groups_and_billing_isolation", func(t *testing.T) {
		srv, st, masterKey, token := newChainTestEnv(t, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		entry := createTestMachineAPI(t, srv, authHdr, "us-entry", "US", "203.0.113.10", "public", "system")
		land := createTestMachineAPI(t, srv, authHdr, "jp-land", "JP", "198.51.100.10", "public", "unbound_local")

		entryInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, entry.ID, "entry-vless", 443)
		landInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, land.ID, "land-vless", 1443)

		// Pre-create an existing node and bind it to a group so we verify additive binding.
		existingNodeRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/nodes", map[string]any{
			"name":        "Existing-Node",
			"inbound_id":  entryInb.ID,
			"server_addr": entry.PublicIP,
			"server_port": 443,
		}, authHdr)
		if existingNodeRec.Code != http.StatusCreated {
			t.Fatalf("create existing node: %d %s", existingNodeRec.Code, existingNodeRec.Body.String())
		}
		var existingNode domain.Node
		_ = json.Unmarshal(existingNodeRec.Body.Bytes(), &existingNode)

		grpRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/groups", map[string]any{"name": "VIP-Chain"}, authHdr)
		if grpRec.Code != http.StatusCreated {
			t.Fatalf("create group: %d %s", grpRec.Code, grpRec.Body.String())
		}
		var grp domain.UserGroup
		_ = json.Unmarshal(grpRec.Body.Bytes(), &grp)
		if rec := doReq(t, srv, http.MethodPut, srv.AdminPath()+"/api/groups/"+grp.ID+"/nodes", map[string]any{"node_ids": []string{existingNode.ID}}, authHdr); rec.Code != http.StatusOK {
			t.Fatalf("bind existing node: %d %s", rec.Code, rec.Body.String())
		}

		// Preview first and assert zero mutations.
		prevRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"node_name":          "US-JP-AI-Chain",
			"group_ids":          []string{grp.ID},
			"rule_set":           []string{"geosite-openai", "geosite-anthropic"},
		}, authHdr)
		if prevRec.Code != http.StatusOK {
			t.Fatalf("preview failed: %d %s", prevRec.Code, prevRec.Body.String())
		}
		var prevResp chainPreviewResponse
		_ = json.Unmarshal(prevRec.Body.Bytes(), &prevResp)
		if !prevResp.Valid || prevResp.SingboxDiffSummary.EntrySingboxSHA256 == "" || prevResp.SingboxDiffSummary.LandingSingboxSHA256 == "" || !prevResp.SingboxDiffSummary.RelayUserInjected {
			t.Fatalf("unexpected preview response: %+v", prevResp)
		}
		assertWizardNoSecrets(t, prevRec.Body.String())

		if outs, _ := st.ListOutboundsByMachine(ctx, entry.ID); len(outs) != 0 {
			t.Fatalf("preview mutated entry outbounds: %d", len(outs))
		}

		vEntryBefore := getMachineDesiredVersion(t, srv, authHdr, entry.ID)
		vLandBefore := getMachineDesiredVersion(t, srv, authHdr, land.ID)

		// Provision dual-end chain.
		provRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"node_name":          "US-JP-AI-Chain",
			"rate":               1.5,
			"group_ids":          []string{grp.ID},
			"rule_set":           []string{"geosite-openai", "geosite-anthropic"},
		}, authHdr)
		if provRec.Code != http.StatusCreated {
			t.Fatalf("provision failed: %d %s", provRec.Code, provRec.Body.String())
		}
		assertWizardNoSecrets(t, provRec.Body.String())

		// Both Entry and Landing desired_version bumped.
		if vEntryAfter := getMachineDesiredVersion(t, srv, authHdr, entry.ID); vEntryAfter <= vEntryBefore {
			t.Fatalf("expected entry desired_version bump: %d -> %d", vEntryBefore, vEntryAfter)
		}
		if vLandAfter := getMachineDesiredVersion(t, srv, authHdr, land.ID); vLandAfter <= vLandBefore {
			t.Fatalf("expected landing desired_version bump: %d -> %d", vLandBefore, vLandAfter)
		}

		// Additive group_nodes preserved Existing-Node and added new Chain node.
		groupNodes, err := st.ListNodesForGroup(ctx, grp.ID)
		if err != nil || len(groupNodes) != 2 {
			t.Fatalf("expected 2 nodes in group (additive), got %d err=%v", len(groupNodes), err)
		}

		// Landing inbound has relay_users, and compiling Landing excludes relay_users from stats.users!
		updatedLandInb, err := st.GetInbound(ctx, landInb.ID)
		if err != nil || !strings.Contains(updatedLandInb.SettingsJSON, "relay_users") {
			t.Fatalf("expected relay_users on landing inbound, err=%v settings=%v", err, updatedLandInb)
		}
		comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
		landCompiled, err := comp.Compile(ctx, compiler.CompileInput{
			Machine:  land,
			Inbounds: []compiler.InboundInput{{Inbound: *updatedLandInb}},
		})
		if err != nil {
			t.Fatalf("compile landing: %v", err)
		}
		var landDoc map[string]any
		_ = json.Unmarshal(landCompiled.ConfigJSON, &landDoc)
		statsUsers := landDoc["experimental"].(map[string]any)["v2ray_api"].(map[string]any)["stats"].(map[string]any)["users"].([]any)
		if len(statsUsers) != 0 {
			t.Fatalf("relay_users leaked into landing stats.users: %#v", statsUsers)
		}
		landInbUsers := landDoc["inbounds"].([]any)[0].(map[string]any)["users"].([]any)
		if len(landInbUsers) != 1 {
			t.Fatalf("expected 1 relay user in landing inbound users[], got %#v", landInbUsers)
		}

		// Compiling Entry preserves sniff at rule 0, synthesizes rule_set, and has no resolve.
		entryOutbounds, _ := st.ListOutboundsByMachine(ctx, entry.ID)
		entryRules, _ := st.ListRouteRulesByMachine(ctx, entry.ID)
		entryCompiled, err := comp.Compile(ctx, compiler.CompileInput{
			Machine:    entry,
			Inbounds:   []compiler.InboundInput{{Inbound: entryInb}},
			Outbounds:  entryOutbounds,
			RouteRules: entryRules,
		})
		if err != nil {
			t.Fatalf("compile entry: %v", err)
		}
		var entryDoc map[string]any
		_ = json.Unmarshal(entryCompiled.ConfigJSON, &entryDoc)
		rules := entryDoc["route"].(map[string]any)["rules"].([]any)
		if rules[0].(map[string]any)["action"] != "sniff" {
			t.Fatalf("expected route.rules[0]=sniff, got %#v", rules[0])
		}
		if strings.Contains(string(entryCompiled.ConfigJSON), `"resolve"`) {
			t.Fatalf("entry sing-box must not contain resolve action: %s", string(entryCompiled.ConfigJSON))
		}

		// GET /api/chains returns enriched item.
		chainsRec := doReq(t, srv, http.MethodGet, srv.AdminPath()+"/api/chains", nil, authHdr)
		if chainsRec.Code != http.StatusOK {
			t.Fatalf("GET /api/chains = %d", chainsRec.Code)
		}
		var listed []chainListItem
		_ = json.Unmarshal(chainsRec.Body.Bytes(), &listed)
		if len(listed) != 1 || listed[0].EntryMachineName != "us-entry" || listed[0].LandingMachineName != "jp-land" || listed[0].Mode != "edgelink_machine" {
			t.Fatalf("unexpected GET /api/chains output: %+v", listed)
		}
	})

	t.Run("reverse_tunnel_warp_and_residential_socks_with_detour_hops", func(t *testing.T) {
		srv, st, masterKey, token := newChainTestEnv(t, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		entry := createTestMachineAPI(t, srv, authHdr, "rt-entry", "US", "203.0.113.20", "public", "system")
		target := createTestMachineAPI(t, srv, authHdr, "rt-target", "CN", "", "nat_reverse", "system")
		_ = createTestVLESSRealityInboundAPI(t, srv, authHdr, entry.ID, "e-in", 443)
		targetInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, target.ID, "t-in", 20443)

		// Create reverse tunnel.
		tunRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
			"name":                  "nat-tun-1",
			"entry_machine_id":      entry.ID,
			"target_machine_id":     target.ID,
			"transport":             "wss_yamux",
			"entry_listen_endpoint": "wss://203.0.113.20:9443/tun/c1",
			"entry_local_port":      18443,
			"target_inbound_id":     targetInb.ID,
		}, authHdr)
		if tunRec.Code != http.StatusCreated {
			t.Fatalf("create reverse tunnel: %d %s", tunRec.Code, tunRec.Body.String())
		}
		var tun domain.ReverseTunnel
		_ = json.Unmarshal(tunRec.Body.Bytes(), &tun)

		// 1. Reverse Tunnel chain mode.
		vTargetBefore := getMachineDesiredVersion(t, srv, authHdr, target.ID)
		rtProv := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":              "reverse_tunnel",
			"entry_machine_id":  entry.ID,
			"reverse_tunnel_id": tun.ID,
			"node_name":         "NAT-Chain",
			"rule_set":          []string{"geosite-openai"},
		}, authHdr)
		if rtProv.Code != http.StatusCreated {
			t.Fatalf("reverse_tunnel provision = %d: %s", rtProv.Code, rtProv.Body.String())
		}
		if getMachineDesiredVersion(t, srv, authHdr, target.ID) <= vTargetBefore {
			t.Fatalf("expected target machine desired_version bumped after relay_users injection")
		}

		// 2. WARP with AI split.
		warpProv := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":             "warp",
			"entry_machine_id": entry.ID,
			"node_name":        "WARP-AI",
			"route_mode":       "ai_split",
			"warp": map[string]any{
				"private_key": "d2FycC1wcml2LWtleS0wMDAwMDAwMDAwMDAwMDAwMDA=",
				"public_key":  "d2FycC1wdWIta2V5LTAwMDAwMDAwMDAwMDAwMDAwMDA=",
				"endpoint":    "engage.cloudflareclient.com:2408",
				"addresses":   []string{"172.16.0.2/32"},
			},
		}, authHdr)
		if warpProv.Code != http.StatusCreated {
			t.Fatalf("warp provision = %d: %s", warpProv.Code, warpProv.Body.String())
		}

		// 3. Residential Socks5 with pre-existing detour_outbound_id + inline hop + selector group.
		hopRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/outbounds", map[string]any{
			"machine_id":    entry.ID,
			"tag":           "pre-hop",
			"type":          "socks",
			"settings_json": `{"server":"198.51.100.70","server_port":1080}`,
		}, authHdr)
		if hopRec.Code != http.StatusCreated {
			t.Fatalf("create pre-hop: %d %s", hopRec.Code, hopRec.Body.String())
		}
		var preHop domain.Outbound
		_ = json.Unmarshal(hopRec.Body.Bytes(), &preHop)

		socksProv := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":                "residential_socks",
			"entry_machine_id":    entry.ID,
			"detour_outbound_id":  preHop.ID,
			"group_outbound_type": "selector",
			"node_name":           "Res-Socks-MultiHop",
			"rule_set":            []string{"geosite-netflix"},
			"hops": []map[string]any{
				{
					"tag":      "mid-http-hop",
					"type":     "http",
					"settings": map[string]any{"server": "198.51.100.71", "server_port": 8080},
				},
			},
			"socks": map[string]any{
				"server":      "198.51.100.72",
				"server_port": 1080,
				"username":    "u",
				"password":    "p",
			},
		}, authHdr)
		if socksProv.Code != http.StatusCreated {
			t.Fatalf("residential_socks multi-hop provision = %d: %s", socksProv.Code, socksProv.Body.String())
		}

		// Compile Entry to verify endpoints[] (WARP), detour chain, selector, and rule_sets.
		comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
		inbs, _ := st.ListInboundsByMachine(ctx, entry.ID)
		outs, _ := st.ListOutboundsByMachine(ctx, entry.ID)
		rules, _ := st.ListRouteRulesByMachine(ctx, entry.ID)
		tuns, _ := st.ListReverseTunnelsByMachine(ctx, entry.ID)
		cTuns, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
			Machine:      entry,
			Tunnels:      tuns,
			InboundsByID: map[string]domain.Inbound{targetInb.ID: targetInb},
			DecryptKey:   masterKey,
		})
		if err != nil {
			t.Fatalf("CompileMachineTunnels: %v", err)
		}
		compiled, err := comp.Compile(ctx, compiler.CompileInput{
			Machine:             entry,
			Inbounds:            []compiler.InboundInput{{Inbound: inbs[0]}},
			Outbounds:           outs,
			RouteRules:          rules,
			SyntheticInbounds:   cTuns.SyntheticInbounds,
			SyntheticOutbounds:  cTuns.SyntheticOutbounds,
			SyntheticEndpoints:  cTuns.SyntheticEndpoints,
			SyntheticRouteRules: cTuns.SyntheticRouteRules,
		})
		if err != nil {
			t.Fatalf("compile entry multi-chain: %v", err)
		}
		var doc map[string]any
		_ = json.Unmarshal(compiled.ConfigJSON, &doc)
		if eps, ok := doc["endpoints"].([]any); !ok || len(eps) != 1 {
			t.Fatalf("expected 1 wireguard endpoint from warp, got %#v", doc["endpoints"])
		}
	})

	t.Run("validation_errors_and_concurrent_zero_inbounds_preview", func(t *testing.T) {
		srv, st, _, token := newChainTestEnv(t, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		entryNoInb := createTestMachineAPI(t, srv, authHdr, "no-inb-entry", "US", "203.0.113.30", "public", "system")
		land := createTestMachineAPI(t, srv, authHdr, "land-m", "JP", "198.51.100.30", "public", "system")
		landInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, land.ID, "l-in", 1443)

		// Concurrent previews on entry with 0 inbounds must succeed and leave 0 DB rows.
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
					"mode":               "edgelink_machine",
					"entry_machine_id":   entryNoInb.ID,
					"landing_machine_id": land.ID,
					"landing_inbound_id": landInb.ID,
					"outbound_type":      "vless",
					"node_name":          fmt.Sprintf("Prev-%d", idx),
				}, authHdr)
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent preview %d = %d: %s", idx, rec.Code, rec.Body.String())
				}
			}(i)
		}
		wg.Wait()
		if outs, _ := st.ListOutboundsByMachine(ctx, entryNoInb.ID); len(outs) != 0 {
			t.Fatalf("concurrent previews mutated outbounds: %d", len(outs))
		}
		if nodes, _ := st.ListNodes(ctx); len(nodes) != 0 {
			t.Fatalf("concurrent previews mutated nodes: %d", len(nodes))
		}

		// Negative cases -> 400 / 404.
		badCases := []struct {
			name string
			body any
			want int
		}{
			{"invalid_json", "{not-json", http.StatusBadRequest},
			{"unsupported_mode", map[string]any{"mode": "magic", "entry_machine_id": entryNoInb.ID}, http.StatusBadRequest},
			{"self_loop", map[string]any{"mode": "edgelink_machine", "entry_machine_id": land.ID, "landing_machine_id": land.ID, "landing_inbound_id": landInb.ID}, http.StatusBadRequest},
			{"empty_warp_key", map[string]any{"mode": "warp", "entry_machine_id": entryNoInb.ID, "warp": map[string]any{"private_key": ""}}, http.StatusBadRequest},
			{"bad_socks_port", map[string]any{"mode": "residential_socks", "entry_machine_id": entryNoInb.ID, "socks": map[string]any{"server": "1.2.3.4", "server_port": 70000}}, http.StatusBadRequest},
			{"missing_entry", map[string]any{"mode": "warp", "entry_machine_id": "missing-m", "warp": map[string]any{"private_key": "k"}}, http.StatusNotFound},
			{"missing_tunnel", map[string]any{"mode": "reverse_tunnel", "entry_machine_id": entryNoInb.ID, "reverse_tunnel_id": "missing-t"}, http.StatusNotFound},
			{"resolve_action_rejected", map[string]any{
				"mode":               "edgelink_machine",
				"entry_machine_id":   entryNoInb.ID,
				"landing_machine_id": land.ID,
				"landing_inbound_id": landInb.ID,
				"route_match_json":   `{"action":"resolve","domain":["a.com"]}`,
			}, http.StatusBadRequest},
			{"unknown_rule_set_rejected", map[string]any{
				"mode":               "edgelink_machine",
				"entry_machine_id":   entryNoInb.ID,
				"landing_machine_id": land.ID,
				"landing_inbound_id": landInb.ID,
				"rule_set":           []string{"totally-unknown-set"},
			}, http.StatusBadRequest},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", tc.body, authHdr)
				if rec.Code != tc.want {
					t.Fatalf("%s status = %d, want %d: %s", tc.name, rec.Code, tc.want, rec.Body.String())
				}
			})
		}
	})

	t.Run("lifo_rollback_on_midflight_store_failures", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			wrap func(*failingChainStore)
		}{
			{
				name: "fail_create_node_rolls_back_outbounds_rules_and_relay_users",
				wrap: func(f *failingChainStore) { f.failCreateNode = true },
			},
			{
				name: "fail_set_group_nodes_rolls_back_node_rules_outbounds_and_relay_users",
				wrap: func(f *failingChainStore) { f.failSetGroupNodes = true },
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var fs *failingChainStore
				srv, st, _, token := newChainTestEnv(t, func(base domain.Store) domain.Store {
					fs = &failingChainStore{Store: base}
					return fs
				})
				authHdr := map[string]string{"Authorization": "Bearer " + token}

				entry := createTestMachineAPI(t, srv, authHdr, "rb-entry", "US", "203.0.113.40", "public", "system")
				land := createTestMachineAPI(t, srv, authHdr, "rb-land", "JP", "198.51.100.40", "public", "unbound_local")
				entryInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, entry.ID, "rb-e-in", 443)
				landInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, land.ID, "rb-l-in", 1443)
				origLandSettings := landInb.SettingsJSON

				// Pre-existing node & group binding that must survive SetGroupNodes rollback.
				existingNodeRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/nodes", map[string]any{
					"name": "Keep-Node", "inbound_id": entryInb.ID, "server_addr": entry.PublicIP, "server_port": 443,
				}, authHdr)
				var keepNode domain.Node
				_ = json.Unmarshal(existingNodeRec.Body.Bytes(), &keepNode)
				grpRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/groups", map[string]any{"name": "Keep-Grp"}, authHdr)
				var grp domain.UserGroup
				_ = json.Unmarshal(grpRec.Body.Bytes(), &grp)
				_ = doReq(t, srv, http.MethodPut, srv.AdminPath()+"/api/groups/"+grp.ID+"/nodes", map[string]any{"node_ids": []string{keepNode.ID}}, authHdr)

				// Activate simulated mid-flight failure.
				tc.wrap(fs)

				rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
					"mode":               "edgelink_machine",
					"entry_machine_id":   entry.ID,
					"landing_machine_id": land.ID,
					"landing_inbound_id": landInb.ID,
					"outbound_type":      "vless",
					"node_name":          "Should-Rollback",
					"group_ids":          []string{grp.ID},
					"hops": []map[string]any{
						{"tag": "hop-1", "type": "socks", "settings": map[string]any{"server": "198.51.100.99", "server_port": 1080}},
					},
				}, authHdr)
				if rec.Code == http.StatusOK || rec.Code == http.StatusCreated {
					t.Fatalf("expected failure on injected store error, got %d", rec.Code)
				}

				if outs, _ := st.ListOutboundsByMachine(ctx, entry.ID); len(outs) != 0 {
					t.Fatalf("outbounds not rolled back: %+v", outs)
				}
				if rules, _ := st.ListRouteRulesByMachine(ctx, entry.ID); len(rules) != 0 {
					t.Fatalf("route rules not rolled back: %+v", rules)
				}
				if nodes, _ := st.ListNodes(ctx); len(nodes) != 1 || nodes[0].ID != keepNode.ID {
					t.Fatalf("nodes not rolled back cleanly: %+v", nodes)
				}
				if gNodes, _ := st.ListNodesForGroup(ctx, grp.ID); len(gNodes) != 1 || gNodes[0].ID != keepNode.ID {
					t.Fatalf("group nodes not restored: %+v", gNodes)
				}
				restoredLand, err := st.GetInbound(ctx, landInb.ID)
				if err != nil {
					t.Fatalf("GetInbound: %v", err)
				}
				if restoredLand.SettingsJSON != origLandSettings || strings.Contains(restoredLand.SettingsJSON, "relay_users") {
					t.Fatalf("landing inbound settings_json not restored!\nwant: %s\ngot:  %s", origLandSettings, restoredLand.SettingsJSON)
				}
			})
		}
	})

	t.Run("trojan_hysteria2_urltest_autocreate_landing_and_missing_group_rollback", func(t *testing.T) {
		srv, st, masterKey, token := newChainTestEnv(t, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		entry := createTestMachineAPI(t, srv, authHdr, "ext-entry", "US", "203.0.113.50", "public", "system")
		land := createTestMachineAPI(t, srv, authHdr, "ext-land", "JP", "198.51.100.50", "public", "unbound_local")
		_ = createTestVLESSRealityInboundAPI(t, srv, authHdr, entry.ID, "ext-e-in", 443)

		// Create self-signed cert for Trojan / Hy2 landing inbounds.
		certRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/certificates", map[string]any{
			"acme_provider": "self_signed",
			"domains":       []string{"land-tr.example.com"},
		}, authHdr)
		if certRec.Code != http.StatusCreated {
			t.Fatalf("create self_signed cert: %d %s", certRec.Code, certRec.Body.String())
		}
		var certView struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(certRec.Body.Bytes(), &certView)

		// Trojan landing inbound + urltest group outbound.
		trInbRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
			"machine_id":     land.ID,
			"tag":            "land-trojan",
			"protocol":       "trojan",
			"listen":         "0.0.0.0",
			"listen_port":    8443,
			"tls_mode":       "acme_cert",
			"certificate_id": certView.ID,
			"settings_json":  `{"server_name":"land-tr.example.com"}`,
		}, authHdr)
		if trInbRec.Code != http.StatusCreated {
			t.Fatalf("create trojan inbound: %d %s", trInbRec.Code, trInbRec.Body.String())
		}
		var trInb domain.Inbound
		_ = json.Unmarshal(trInbRec.Body.Bytes(), &trInb)

		trProv := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":                "edgelink_machine",
			"entry_machine_id":    entry.ID,
			"landing_machine_id":  land.ID,
			"landing_inbound_id":  trInb.ID,
			"outbound_type":       "trojan",
			"group_outbound_type": "urltest",
			"node_name":           "Trojan-URLTest-Chain",
			"rule_set":            []string{"geosite-google"},
		}, authHdr)
		if trProv.Code != http.StatusCreated {
			t.Fatalf("trojan+urltest provision = %d: %s", trProv.Code, trProv.Body.String())
		}

		// Hysteria2 landing inbound.
		hy2InbRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
			"machine_id":     land.ID,
			"tag":            "land-hy2",
			"protocol":       "hysteria2",
			"listen":         "0.0.0.0",
			"listen_port":    9443,
			"tls_mode":       "acme_cert",
			"certificate_id": certView.ID,
			"settings_json":  `{"server_name":"land-tr.example.com"}`,
		}, authHdr)
		if hy2InbRec.Code != http.StatusCreated {
			t.Fatalf("create hy2 inbound: %d %s", hy2InbRec.Code, hy2InbRec.Body.String())
		}
		var hy2Inb domain.Inbound
		_ = json.Unmarshal(hy2InbRec.Body.Bytes(), &hy2Inb)

		hy2Prov := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": hy2Inb.ID,
			"outbound_type":      "hysteria2",
			"node_name":          "Hy2-Chain",
			"rule_set":           []string{"geosite-openai"},
		}, authHdr)
		if hy2Prov.Code != http.StatusCreated {
			t.Fatalf("hy2 provision = %d: %s", hy2Prov.Code, hy2Prov.Body.String())
		}

		// Auto-created Reality landing inbound.
		autoProv := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"node_name":          "AutoLand-Chain",
			"landing_inbound": map[string]any{
				"protocol":    "vless",
				"listen_port": 10443,
				"tls_mode":    "reality",
				"server_name": "www.apple.com",
			},
		}, authHdr)
		if autoProv.Code != http.StatusCreated {
			t.Fatalf("auto landing_inbound provision = %d: %s", autoProv.Code, autoProv.Body.String())
		}
		assertWizardNoSecrets(t, autoProv.Body.String())

		// Missing group_ids leaves 0 extra outbounds and does not inject relay_users on hy2Inb.
		outsBefore, _ := st.ListOutboundsByMachine(ctx, entry.ID)
		badGrp := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": hy2Inb.ID,
			"outbound_type":      "hysteria2",
			"node_name":          "Missing-Grp",
			"group_ids":          []string{"missing-group-id"},
		}, authHdr)
		if badGrp.Code != http.StatusNotFound && badGrp.Code != http.StatusBadRequest {
			t.Fatalf("missing group_id = %d, want 404 or 400", badGrp.Code)
		}
		outsAfter, _ := st.ListOutboundsByMachine(ctx, entry.ID)
		if len(outsAfter) != len(outsBefore) {
			t.Fatalf("expected outbounds unchanged (%d -> %d)", len(outsBefore), len(outsAfter))
		}

		// Verify expanded OutboundType creation via /api/outbounds works.
		for _, typ := range []string{"http", "shadowsocks", "trojan", "hysteria2", "urltest"} {
			settings := `{"server":"198.51.100.80","server_port":8080}`
			switch typ {
			case "shadowsocks":
				settings = `{"server":"198.51.100.80","server_port":8388,"method":"2022-blake3-aes-128-gcm","password":"pw"}`
			case "trojan", "hysteria2":
				settings = `{"server":"198.51.100.80","server_port":443,"password":"pw"}`
			case "urltest":
				settings = `{"outbounds":["direct"]}`
			}
			rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/outbounds", map[string]any{
				"machine_id":    entry.ID,
				"tag":           "direct-api-" + typ,
				"type":          typ,
				"settings_json": settings,
			}, authHdr)
			if rec.Code != http.StatusCreated {
				t.Fatalf("POST /api/outbounds type=%s = %d: %s", typ, rec.Code, rec.Body.String())
			}
		}
		_ = masterKey
	})

	t.Run("remediation_probes_and_concurrent_provision_safety", func(t *testing.T) {
		srv, st, masterKey, token := newChainTestEnv(t, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		entry := createTestMachineAPI(t, srv, authHdr, "rem-entry", "US", "203.0.113.60", "public", "system")
		land := createTestMachineAPI(t, srv, authHdr, "rem-land", "JP", "198.51.100.60", "public", "unbound_local")
		target := createTestMachineAPI(t, srv, authHdr, "rem-target", "CN", "", "nat_reverse", "system")
		entryInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, entry.ID, "rem-e-in", 443)
		landInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, land.ID, "rem-l-in", 1443)

		// Probe 4: 5-goroutine concurrent POST /api/chains/provision sharing LandingInbound + Group.
		grpRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/groups", map[string]any{"name": "Conc-Grp"}, authHdr)
		if grpRec.Code != http.StatusCreated {
			t.Fatalf("create group: %d %s", grpRec.Code, grpRec.Body.String())
		}
		var grp domain.UserGroup
		_ = json.Unmarshal(grpRec.Body.Bytes(), &grp)

		var wg sync.WaitGroup
		errs := make(chan error, 5)
		for i := 0; i < 5; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
					"mode":               "edgelink_machine",
					"entry_machine_id":   entry.ID,
					"entry_inbound_id":   entryInb.ID,
					"landing_machine_id": land.ID,
					"landing_inbound_id": landInb.ID,
					"outbound_type":      "vless",
					"node_name":          fmt.Sprintf("Conc-%d", idx),
					"group_ids":          []string{grp.ID},
				}, authHdr)
				if rec.Code != http.StatusCreated {
					errs <- fmt.Errorf("goroutine %d status=%d body=%s", idx, rec.Code, rec.Body.String())
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for e := range errs {
			t.Fatal(e)
		}

		afterConcInb, err := st.GetInbound(ctx, landInb.ID)
		if err != nil {
			t.Fatalf("GetInbound: %v", err)
		}
		var landSettings map[string]any
		_ = json.Unmarshal([]byte(afterConcInb.SettingsJSON), &landSettings)
		relayUsers, _ := landSettings["relay_users"].([]any)
		if len(relayUsers) != 5 {
			t.Fatalf("probe_4 lost update: expected 5 relay_users, got %d (%v)", len(relayUsers), relayUsers)
		}
		concGroupNodes, err := st.ListNodesForGroup(ctx, grp.ID)
		if err != nil || len(concGroupNodes) != 5 {
			t.Fatalf("probe_4 group lost update: expected 5 nodes, got %d err=%v", len(concGroupNodes), err)
		}

		// Failed provision on same landing inbound & group must preserve all 5 existing relay_users and group nodes.
		dupTagRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"entry_inbound_id":   entryInb.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"outbound_tag":       "fixed-dup-tag",
			"node_name":          "DupTag-1",
		}, authHdr)
		if dupTagRec.Code != http.StatusCreated {
			t.Fatalf("seed fixed-dup-tag: %d %s", dupTagRec.Code, dupTagRec.Body.String())
		}
		// Trigger mid-flight failure after Step 1 (CreateOutbound conflict or bad hop / duplicate tag).
		failAfterStep1 := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"entry_inbound_id":   entryInb.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"outbound_type":      "vless",
			"outbound_tag":       "fixed-dup-tag",
			"node_name":          "DupTag-Fail",
		}, authHdr)
		if failAfterStep1.Code == http.StatusCreated {
			t.Fatalf("expected conflict on duplicate outbound_tag")
		}
		afterFailInb, _ := st.GetInbound(ctx, landInb.ID)
		var afterFailSettings map[string]any
		_ = json.Unmarshal([]byte(afterFailInb.SettingsJSON), &afterFailSettings)
		if ruAfter, _ := afterFailSettings["relay_users"].([]any); len(ruAfter) != 6 {
			t.Fatalf("expected 6 existing relay_users preserved on rollback, got %d", len(ruAfter))
		}

		// Probe 1: reverse_tunnel rejects disabled target_inbound_id.
		disabledTargetInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, target.ID, "dis-t-in", 21443)
		tunRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
			"name":                  "dis-inb-tun",
			"entry_machine_id":      entry.ID,
			"target_machine_id":     target.ID,
			"transport":             "wss_yamux",
			"entry_listen_endpoint": "wss://203.0.113.60:9444/tun/c1",
			"entry_local_port":      19443,
			"target_inbound_id":     disabledTargetInb.ID,
		}, authHdr)
		if tunRec.Code != http.StatusCreated {
			t.Fatalf("create reverse tunnel: %d %s", tunRec.Code, tunRec.Body.String())
		}
		var disTun domain.ReverseTunnel
		_ = json.Unmarshal(tunRec.Body.Bytes(), &disTun)
		// Disable target inbound directly in store.
		disabledTargetInb.Enabled = false
		if err := st.UpdateInbound(ctx, &disabledTargetInb); err != nil {
			t.Fatalf("disable target inbound: %v", err)
		}
		if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":              "reverse_tunnel",
			"entry_machine_id":  entry.ID,
			"reverse_tunnel_id": disTun.ID,
		}, authHdr); rec.Code != http.StatusBadRequest {
			t.Fatalf("probe_1: expected 400 on disabled target_inbound_id, got %d: %s", rec.Code, rec.Body.String())
		}
		// Re-enable target inbound, then test GET /api/chains degraded when tunnel is disabled.
		disabledTargetInb.Enabled = true
		_ = st.UpdateInbound(ctx, &disabledTargetInb)
		okTunProv := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":              "reverse_tunnel",
			"entry_machine_id":  entry.ID,
			"reverse_tunnel_id": disTun.ID,
			"node_name":         "RT-Status-Check",
		}, authHdr)
		if okTunProv.Code != http.StatusCreated {
			t.Fatalf("re-enabled reverse_tunnel provision = %d: %s", okTunProv.Code, okTunProv.Body.String())
		}
		disTun.Enabled = false
		_ = st.UpdateReverseTunnel(ctx, &disTun)
		listRec := doReq(t, srv, http.MethodGet, srv.AdminPath()+"/api/chains", nil, authHdr)
		var listItems []chainListItem
		_ = json.Unmarshal(listRec.Body.Bytes(), &listItems)
		foundDegraded := false
		for _, item := range listItems {
			if item.NodeName == "RT-Status-Check" {
				if item.Status != "degraded" {
					t.Fatalf("expected disabled reverse_tunnel chain status=degraded, got %q", item.Status)
				}
				foundDegraded = true
			}
		}
		if !foundDegraded {
			t.Fatalf("RT-Status-Check missing from GET /api/chains")
		}

		// Self-signed cert for Probe 2 (Hysteria2 obfs) and Probe 3 (VLESS+ACME+TCP flow).
		certRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/certificates", map[string]any{
			"acme_provider": "self_signed",
			"domains":       []string{"probe.example.com"},
		}, authHdr)
		if certRec.Code != http.StatusCreated {
			t.Fatalf("create self_signed cert: %d %s", certRec.Code, certRec.Body.String())
		}
		var certView struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(certRec.Body.Bytes(), &certView)

		// Probe 2: Hysteria2 salamander obfs propagated to Entry outbound.
		hy2InbRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
			"machine_id":     land.ID,
			"tag":            "hy2-obfs-in",
			"protocol":       "hysteria2",
			"listen":         "0.0.0.0",
			"listen_port":    19500,
			"tls_mode":       "acme_cert",
			"certificate_id": certView.ID,
			"settings_json":  `{"server_name":"probe.example.com","obfs":{"type":"salamander","password":"salamander-secret"}}`,
		}, authHdr)
		if hy2InbRec.Code != http.StatusCreated {
			t.Fatalf("create hy2 obfs inbound: %d %s", hy2InbRec.Code, hy2InbRec.Body.String())
		}
		var hy2ObfsInb domain.Inbound
		_ = json.Unmarshal(hy2InbRec.Body.Bytes(), &hy2ObfsInb)
		hy2Prov := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": hy2ObfsInb.ID,
			"outbound_type":      "hysteria2",
			"node_name":          "Hy2-Obfs-Chain",
		}, authHdr)
		if hy2Prov.Code != http.StatusCreated {
			t.Fatalf("probe_2 hy2 provision = %d: %s", hy2Prov.Code, hy2Prov.Body.String())
		}
		var hy2Resp chainProvisionResponse
		_ = json.Unmarshal(hy2Prov.Body.Bytes(), &hy2Resp)
		var hy2OutSettings map[string]any
		_ = json.Unmarshal([]byte(hy2Resp.Outbounds[0].SettingsJSON), &hy2OutSettings)
		obfsMap, _ := hy2OutSettings["obfs"].(map[string]any)
		if obfsMap == nil || obfsMap["type"] != "salamander" || obfsMap["password"] != "salamander-secret" {
			t.Fatalf("probe_2: expected salamander obfs in Entry outbound, got %s", hy2Resp.Outbounds[0].SettingsJSON)
		}

		// Probe 3: VLESS + acme_cert + TCP flow propagated, and omitted on WS.
		vlessACMEInbRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
			"machine_id":     land.ID,
			"tag":            "vless-acme-tcp",
			"protocol":       "vless",
			"listen":         "0.0.0.0",
			"listen_port":    19501,
			"tls_mode":       "acme_cert",
			"certificate_id": certView.ID,
			"settings_json":  `{"server_name":"probe.example.com","flow":"xtls-rprx-vision"}`,
		}, authHdr)
		if vlessACMEInbRec.Code != http.StatusCreated {
			t.Fatalf("create vless acme tcp inbound: %d %s", vlessACMEInbRec.Code, vlessACMEInbRec.Body.String())
		}
		var vlessACMEInb domain.Inbound
		_ = json.Unmarshal(vlessACMEInbRec.Body.Bytes(), &vlessACMEInb)
		vlessACMEProv := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": vlessACMEInb.ID,
			"outbound_type":      "vless",
			"node_name":          "VLESS-ACME-TCP",
		}, authHdr)
		if vlessACMEProv.Code != http.StatusCreated {
			t.Fatalf("probe_3 provision = %d: %s", vlessACMEProv.Code, vlessACMEProv.Body.String())
		}
		var vlessACMEResp chainProvisionResponse
		_ = json.Unmarshal(vlessACMEProv.Body.Bytes(), &vlessACMEResp)
		var vlessOutSettings map[string]any
		_ = json.Unmarshal([]byte(vlessACMEResp.Outbounds[0].SettingsJSON), &vlessOutSettings)
		if vlessOutSettings["flow"] != "xtls-rprx-vision" {
			t.Fatalf("probe_3: expected flow=xtls-rprx-vision on VLESS+ACME+TCP outbound, got %s", vlessACMEResp.Outbounds[0].SettingsJSON)
		}

		vlessWSInbRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
			"machine_id":     land.ID,
			"tag":            "vless-acme-ws",
			"protocol":       "vless",
			"listen":         "0.0.0.0",
			"listen_port":    19502,
			"tls_mode":       "acme_cert",
			"certificate_id": certView.ID,
			"transport_json": `{"type":"ws","path":"/ws"}`,
			"settings_json":  `{"server_name":"probe.example.com","flow":"xtls-rprx-vision"}`,
		}, authHdr)
		if vlessWSInbRec.Code != http.StatusCreated {
			t.Fatalf("create vless acme ws inbound: %d %s", vlessWSInbRec.Code, vlessWSInbRec.Body.String())
		}
		var vlessWSInb domain.Inbound
		_ = json.Unmarshal(vlessWSInbRec.Body.Bytes(), &vlessWSInb)
		vlessWSProv := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": vlessWSInb.ID,
			"outbound_type":      "vless",
			"node_name":          "VLESS-ACME-WS",
		}, authHdr)
		if vlessWSProv.Code != http.StatusCreated {
			t.Fatalf("probe_3 ws provision = %d: %s", vlessWSProv.Code, vlessWSProv.Body.String())
		}
		var vlessWSResp chainProvisionResponse
		_ = json.Unmarshal(vlessWSProv.Body.Bytes(), &vlessWSResp)
		var vlessWSOutSettings map[string]any
		_ = json.Unmarshal([]byte(vlessWSResp.Outbounds[0].SettingsJSON), &vlessWSOutSettings)
		if _, hasFlow := vlessWSOutSettings["flow"]; hasFlow {
			t.Fatalf("probe_3: expected flow omitted on VLESS+WS outbound, got %s", vlessWSResp.Outbounds[0].SettingsJSON)
		}

		// Probe 6: route_mode="ai_split" combined with domain_suffix preserves AI rule_sets.
		aiComboRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
			"mode":               "edgelink_machine",
			"entry_machine_id":   entry.ID,
			"landing_machine_id": land.ID,
			"landing_inbound_id": landInb.ID,
			"route_mode":         "ai_split",
			"domain_suffix":      []string{"perplexity.ai"},
		}, authHdr)
		if aiComboRec.Code != http.StatusOK {
			t.Fatalf("probe_6 preview = %d: %s", aiComboRec.Code, aiComboRec.Body.String())
		}
		var aiPreview chainPreviewResponse
		_ = json.Unmarshal(aiComboRec.Body.Bytes(), &aiPreview)
		var matchCheck map[string]any
		_ = json.Unmarshal([]byte(aiPreview.PlannedResources.RouteRules[0].MatchJSON), &matchCheck)
		rsSlice := parseStringSliceAny(matchCheck["rule_set"])
		dsSlice := parseStringSliceAny(matchCheck["domain_suffix"])
		if len(rsSlice) < 2 || len(dsSlice) != 1 || dsSlice[0] != "perplexity.ai" {
			t.Fatalf("probe_6: expected AI rule_set + domain_suffix merged, got match_json=%s", aiPreview.PlannedResources.RouteRules[0].MatchJSON)
		}

		// Probe 7: Reserved outbound tags rejected across outbound_tag, hops[].tag, group_outbound_tag.
		for _, tc := range []struct {
			name string
			body map[string]any
		}{
			{"reserved_outbound_tag_direct", map[string]any{
				"mode": "residential_socks", "entry_machine_id": entry.ID, "outbound_tag": "direct",
				"socks": map[string]any{"server": "198.51.100.1", "server_port": 1080},
			}},
			{"reserved_outbound_tag_DIRECT_upper", map[string]any{
				"mode": "residential_socks", "entry_machine_id": entry.ID, "outbound_tag": "DIRECT",
				"socks": map[string]any{"server": "198.51.100.1", "server_port": 1080},
			}},
			{"reserved_hop_tag_block", map[string]any{
				"mode": "residential_socks", "entry_machine_id": entry.ID,
				"hops":  []map[string]any{{"tag": "block", "type": "socks", "settings": map[string]any{"server": "198.51.100.2", "server_port": 1080}}},
				"socks": map[string]any{"server": "198.51.100.1", "server_port": 1080},
			}},
			{"reserved_group_tag_reject", map[string]any{
				"mode": "residential_socks", "entry_machine_id": entry.ID,
				"group_outbound_type": "selector", "group_outbound_tag": "reject",
				"socks": map[string]any{"server": "198.51.100.1", "server_port": 1080},
			}},
		} {
			rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", tc.body, authHdr)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("probe_7 %s = %d, want 400: %s", tc.name, rec.Code, rec.Body.String())
			}
		}

		// Probe 8: Reject hops[i].outbound_id after detour_outbound_id or earlier hop.
		exHopRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/outbounds", map[string]any{
			"machine_id":    entry.ID,
			"tag":           "probe8-ex-hop",
			"type":          "socks",
			"settings_json": `{"server":"198.51.100.88","server_port":1080}`,
		}, authHdr)
		if exHopRec.Code != http.StatusCreated {
			t.Fatalf("create probe8-ex-hop: %d %s", exHopRec.Code, exHopRec.Body.String())
		}
		var exHop domain.Outbound
		_ = json.Unmarshal(exHopRec.Body.Bytes(), &exHop)

		if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
			"mode":               "residential_socks",
			"entry_machine_id":   entry.ID,
			"detour_outbound_id": exHop.ID,
			"hops":               []map[string]any{{"outbound_id": exHop.ID}},
			"socks":              map[string]any{"server": "198.51.100.1", "server_port": 1080},
		}, authHdr); rec.Code != http.StatusBadRequest {
			t.Fatalf("probe_8 after detour_outbound_id = %d, want 400: %s", rec.Code, rec.Body.String())
		}
		if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
			"mode":             "residential_socks",
			"entry_machine_id": entry.ID,
			"hops": []map[string]any{
				{"tag": "inline-1", "type": "socks", "settings": map[string]any{"server": "198.51.100.89", "server_port": 1080}},
				{"outbound_id": exHop.ID},
			},
			"socks": map[string]any{"server": "198.51.100.1", "server_port": 1080},
		}, authHdr); rec.Code != http.StatusBadRequest {
			t.Fatalf("probe_8 after inline hop = %d, want 400: %s", rec.Code, rec.Body.String())
		}

		// Inline hop settings validation: empty/malformed inline hops rejected at preview and provision.
		for _, ep := range []string{"/api/chains/preview", "/api/chains/provision"} {
			if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+ep, map[string]any{
				"mode":             "residential_socks",
				"entry_machine_id": entry.ID,
				"hops":             []map[string]any{{"tag": "empty-socks", "type": "socks", "settings": map[string]any{}}},
				"socks":            map[string]any{"server": "198.51.100.1", "server_port": 1080},
			}, authHdr); rec.Code != http.StatusBadRequest {
				t.Fatalf("inline hop validation %s = %d, want 400: %s", ep, rec.Code, rec.Body.String())
			}
		}
		_ = masterKey
	})

	t.Run("r3_remediation_regressions", func(t *testing.T) {
		// 1. reprobe_4_torn_read: 8 concurrent provisions (4 Ok-* + 4 Fail-* failing at Step 4 CreateNode after Step 2/3 writes)
		// sharing the exact same entry_machine_id, landing_machine_id, landing_inbound_id, and user group.
		t.Run("concurrent_provision_no_torn_read", func(t *testing.T) {
			var fs *failingChainStore
			srv, st, _, token := newChainTestEnv(t, func(base domain.Store) domain.Store {
				fs = &failingChainStore{Store: base, failNodeNamePrefix: "Fail-"}
				return fs
			})
			_ = fs
			authHdr := map[string]string{"Authorization": "Bearer " + token}

			entry := createTestMachineAPI(t, srv, authHdr, "torn-entry", "US", "203.0.113.70", "public", "system")
			land := createTestMachineAPI(t, srv, authHdr, "torn-land", "JP", "198.51.100.70", "public", "unbound_local")
			entryInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, entry.ID, "torn-e-in", 443)
			landInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, land.ID, "torn-l-in", 1443)

			grpRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/groups", map[string]any{"name": "Torn-Grp"}, authHdr)
			if grpRec.Code != http.StatusCreated {
				t.Fatalf("create group: %d %s", grpRec.Code, grpRec.Body.String())
			}
			var grp domain.UserGroup
			_ = json.Unmarshal(grpRec.Body.Bytes(), &grp)

			const total = 8
			var wg sync.WaitGroup
			results := make(chan string, total)
			for i := 0; i < total; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					isFail := idx%2 == 1
					name := fmt.Sprintf("Ok-%d", idx/2)
					if isFail {
						name = fmt.Sprintf("Fail-%d", idx/2)
					}
					rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
						"mode":               "edgelink_machine",
						"entry_machine_id":   entry.ID,
						"entry_inbound_id":   entryInb.ID,
						"landing_machine_id": land.ID,
						"landing_inbound_id": landInb.ID,
						"outbound_type":      "vless",
						"node_name":          name,
						"group_ids":          []string{grp.ID},
					}, authHdr)
					if !isFail && rec.Code != http.StatusCreated {
						results <- fmt.Sprintf("%s expected 201, got %d: %s", name, rec.Code, rec.Body.String())
					} else if isFail && rec.Code == http.StatusCreated {
						results <- fmt.Sprintf("%s expected failure, got 201", name)
					}
				}(i)
			}
			wg.Wait()
			close(results)
			for msg := range results {
				t.Fatal(msg)
			}

			afterInb, err := st.GetInbound(ctx, landInb.ID)
			if err != nil {
				t.Fatalf("GetInbound: %v", err)
			}
			var landSettings map[string]any
			_ = json.Unmarshal([]byte(afterInb.SettingsJSON), &landSettings)
			if ru, _ := landSettings["relay_users"].([]any); len(ru) != 4 {
				t.Fatalf("expected 4 surviving relay_users, got %d (%v)", len(ru), ru)
			}
			if gNodes, err := st.ListNodesForGroup(ctx, grp.ID); err != nil || len(gNodes) != 4 {
				t.Fatalf("expected 4 surviving group_nodes, got %d err=%v", len(gNodes), err)
			}
			if outs, _ := st.ListOutboundsByMachine(ctx, entry.ID); len(outs) != 4 {
				t.Fatalf("expected 4 surviving outbounds, got %d", len(outs))
			}
			if rules, _ := st.ListRouteRulesByMachine(ctx, entry.ID); len(rules) != 4 {
				t.Fatalf("expected 4 surviving route rules, got %d", len(rules))
			}
		})

		srv, st, _, token := newChainTestEnv(t, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		entry := createTestMachineAPI(t, srv, authHdr, "r3-entry", "US", "203.0.113.80", "public", "system")
		land := createTestMachineAPI(t, srv, authHdr, "r3-land", "JP", "198.51.100.80", "public", "unbound_local")
		target := createTestMachineAPI(t, srv, authHdr, "r3-target", "CN", "", "nat_reverse", "system")
		_ = createTestVLESSRealityInboundAPI(t, srv, authHdr, entry.ID, "r3-e-in", 443)
		landInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, land.ID, "r3-l-in", 1443)
		targetInb := createTestVLESSRealityInboundAPI(t, srv, authHdr, target.ID, "r3-t-in", 22443)

		// 2. edge_1a & edge_1d: Persist normalized BuildOutboundTemplate settings for inline hops.
		normPrev := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
			"mode":             "residential_socks",
			"entry_machine_id": entry.ID,
			"hops": []map[string]any{
				{
					"tag":  "hop-vless-flat",
					"type": "vless",
					"settings": map[string]any{
						"server":      "198.51.100.90",
						"server_port": 443,
						"uuid":        "11111111-1111-1111-1111-111111111111",
						"tls_enabled": true,
						"server_name": "hop.example.com",
					},
				},
				{
					"tag":  "hop-hy2-flat",
					"type": "hysteria2",
					"settings": map[string]any{
						"server":        "198.51.100.91",
						"server_port":   443,
						"password":      "hy2-pw",
						"obfs_type":     "salamander",
						"obfs_password": "obfs-pw",
					},
				},
				{
					"tag":  "hop-vless-nested",
					"type": "vless",
					"settings": map[string]any{
						"server":      "198.51.100.92",
						"server_port": 443,
						"uuid":        "22222222-2222-2222-2222-222222222222",
						"tls":         map[string]any{"enabled": true, "server_name": "nested.example.com"},
						"transport":   map[string]any{"type": "ws", "path": "/ws"},
					},
				},
			},
			"socks": map[string]any{"server": "198.51.100.99", "server_port": 1080},
		}, authHdr)
		if normPrev.Code != http.StatusOK {
			t.Fatalf("edge_1a/1d preview = %d: %s", normPrev.Code, normPrev.Body.String())
		}
		var normResp chainPreviewResponse
		_ = json.Unmarshal(normPrev.Body.Bytes(), &normResp)

		var vlessFlatMap map[string]any
		_ = json.Unmarshal([]byte(normResp.PlannedResources.Outbounds[0].SettingsJSON), &vlessFlatMap)
		if _, leaked := vlessFlatMap["tls_enabled"]; leaked {
			t.Fatalf("edge_1a leaked raw tls_enabled: %s", normResp.PlannedResources.Outbounds[0].SettingsJSON)
		}
		if _, leaked := vlessFlatMap["server_name"]; leaked {
			t.Fatalf("edge_1a leaked top-level server_name: %s", normResp.PlannedResources.Outbounds[0].SettingsJSON)
		}
		if tlsObj, _ := vlessFlatMap["tls"].(map[string]any); tlsObj == nil || tlsObj["enabled"] != true || tlsObj["server_name"] != "hop.example.com" {
			t.Fatalf("edge_1a missing canonical tls object: %s", normResp.PlannedResources.Outbounds[0].SettingsJSON)
		}

		var hy2FlatMap map[string]any
		_ = json.Unmarshal([]byte(normResp.PlannedResources.Outbounds[1].SettingsJSON), &hy2FlatMap)
		if _, leaked := hy2FlatMap["obfs_type"]; leaked {
			t.Fatalf("edge_1d leaked raw obfs_type: %s", normResp.PlannedResources.Outbounds[1].SettingsJSON)
		}
		if obfsObj, _ := hy2FlatMap["obfs"].(map[string]any); obfsObj == nil || obfsObj["type"] != "salamander" || obfsObj["password"] != "obfs-pw" {
			t.Fatalf("edge_1d missing canonical obfs object: %s", normResp.PlannedResources.Outbounds[1].SettingsJSON)
		}
		if tlsObj, _ := hy2FlatMap["tls"].(map[string]any); tlsObj == nil || tlsObj["enabled"] != true {
			t.Fatalf("edge_1d missing canonical tls object: %s", normResp.PlannedResources.Outbounds[1].SettingsJSON)
		}

		var vlessNestedMap map[string]any
		_ = json.Unmarshal([]byte(normResp.PlannedResources.Outbounds[2].SettingsJSON), &vlessNestedMap)
		if tlsObj, _ := vlessNestedMap["tls"].(map[string]any); tlsObj == nil || tlsObj["server_name"] != "nested.example.com" {
			t.Fatalf("nested tls lost: %s", normResp.PlannedResources.Outbounds[2].SettingsJSON)
		}
		if trObj, _ := vlessNestedMap["transport"].(map[string]any); trObj == nil || trObj["type"] != "ws" || trObj["path"] != "/ws" {
			t.Fatalf("nested transport lost: %s", normResp.PlannedResources.Outbounds[2].SettingsJSON)
		}

		// 3. edge_2a: reverse_tunnel with outbound_type=direct & direct outbound with override_address reject resolve/domain_strategy.
		tunRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
			"name":                  "e2a-tun",
			"entry_machine_id":      entry.ID,
			"target_machine_id":     target.ID,
			"transport":             "wss_yamux",
			"entry_listen_endpoint": "wss://203.0.113.80:9445/tun/e2a",
			"entry_local_port":      18543,
			"target_inbound_id":     targetInb.ID,
		}, authHdr)
		if tunRec.Code != http.StatusCreated {
			t.Fatalf("create tunnel: %d %s", tunRec.Code, tunRec.Body.String())
		}
		var e2aTun domain.ReverseTunnel
		_ = json.Unmarshal(tunRec.Body.Bytes(), &e2aTun)

		for _, matchJSON := range []string{
			`{"action":"resolve","domain":["example.com"]}`,
			`{"action":" ReSoLvE ","domain":["example.com"]}`,
			`{"domain_strategy":"ipv4_only","domain":["example.com"]}`,
		} {
			if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
				"mode":              "reverse_tunnel",
				"entry_machine_id":  entry.ID,
				"reverse_tunnel_id": e2aTun.ID,
				"outbound_type":     "direct",
				"route_match_json":  matchJSON,
			}, authHdr); rec.Code != http.StatusBadRequest {
				t.Fatalf("edge_2a preview (%s) = %d, want 400: %s", matchJSON, rec.Code, rec.Body.String())
			}
		}

		// Also verify /api/route-rules rejects resolve/domain_strategy targeting direct outbound with override_address.
		ovDirRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/outbounds", map[string]any{
			"machine_id":    entry.ID,
			"tag":           "ov-direct",
			"type":          "direct",
			"settings_json": `{"override_address":"127.0.0.1","override_port":18543}`,
		}, authHdr)
		if ovDirRec.Code != http.StatusCreated {
			t.Fatalf("create ov-direct: %d %s", ovDirRec.Code, ovDirRec.Body.String())
		}
		for _, matchJSON := range []string{
			`{"action":"resolve","domain":["example.com"]}`,
			`{"domain_strategy":"ipv4_only","domain":["example.com"]}`,
		} {
			if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/route-rules", map[string]any{
				"machine_id":   entry.ID,
				"priority":     50,
				"outbound_tag": "ov-direct",
				"match_json":   matchJSON,
			}, authHdr); rec.Code != http.StatusBadRequest {
				t.Fatalf("edge_2a /api/route-rules (%s) = %d, want 400: %s", matchJSON, rec.Code, rec.Body.String())
			}
		}

		// 4. edge_1b & edge_1c: WireGuard peers[] validation and forbid selector/urltest as detour hops.
		for _, badPeer := range []map[string]any{
			{},
			{"address": "198.51.100.5", "port": 51820},
			{"address": "198.51.100.5", "port": 0, "public_key": "pub"},
			{"address": "", "port": 51820, "public_key": "pub"},
		} {
			if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
				"mode":             "residential_socks",
				"entry_machine_id": entry.ID,
				"hops": []map[string]any{{
					"tag":  "bad-wg",
					"type": "wireguard",
					"settings": map[string]any{
						"private_key": "priv-key",
						"address":     []string{"10.0.0.2/32"},
						"peers":       []map[string]any{badPeer},
					},
				}},
				"socks": map[string]any{"server": "198.51.100.99", "server_port": 1080},
			}, authHdr); rec.Code != http.StatusBadRequest {
				t.Fatalf("edge_1b bad peer %+v = %d, want 400: %s", badPeer, rec.Code, rec.Body.String())
			}
		}
		if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
			"mode":             "residential_socks",
			"entry_machine_id": entry.ID,
			"hops": []map[string]any{{
				"tag":  "good-wg",
				"type": "wireguard",
				"settings": map[string]any{
					"private_key": "priv-key",
					"address":     []string{"10.0.0.2/32"},
					"peers":       []map[string]any{{"address": "198.51.100.5", "port": 51820, "public_key": "pub-key"}},
				},
			}},
			"socks": map[string]any{"server": "198.51.100.99", "server_port": 1080},
		}, authHdr); rec.Code != http.StatusOK {
			t.Fatalf("valid wireguard hop preview = %d, want 200: %s", rec.Code, rec.Body.String())
		}

		// edge_1c: inline selector / urltest hop rejected.
		for _, grpType := range []string{"selector", "urltest"} {
			if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
				"mode":             "residential_socks",
				"entry_machine_id": entry.ID,
				"hops": []map[string]any{{
					"tag":      "bad-" + grpType,
					"type":     grpType,
					"settings": map[string]any{"outbounds": []string{"direct"}},
				}},
				"socks": map[string]any{"server": "198.51.100.99", "server_port": 1080},
			}, authHdr); rec.Code != http.StatusBadRequest {
				t.Fatalf("edge_1c inline %s hop = %d, want 400: %s", grpType, rec.Code, rec.Body.String())
			}

			// Also reject existing selector/urltest outbound in detour_outbound_id or hops[0].outbound_id.
			exGrpRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/outbounds", map[string]any{
				"machine_id":    entry.ID,
				"tag":           "ex-detour-" + grpType,
				"type":          grpType,
				"settings_json": `{"outbounds":["direct"]}`,
			}, authHdr)
			if exGrpRec.Code != http.StatusCreated {
				t.Fatalf("create ex-detour-%s: %d %s", grpType, exGrpRec.Code, exGrpRec.Body.String())
			}
			var exGrp domain.Outbound
			_ = json.Unmarshal(exGrpRec.Body.Bytes(), &exGrp)

			if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
				"mode":               "residential_socks",
				"entry_machine_id":   entry.ID,
				"detour_outbound_id": exGrp.ID,
				"socks":              map[string]any{"server": "198.51.100.99", "server_port": 1080},
			}, authHdr); rec.Code != http.StatusBadRequest {
				t.Fatalf("edge_1c detour_outbound_id=%s = %d, want 400: %s", grpType, rec.Code, rec.Body.String())
			}
			if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
				"mode":             "residential_socks",
				"entry_machine_id": entry.ID,
				"hops":             []map[string]any{{"outbound_id": exGrp.ID}},
				"socks":            map[string]any{"server": "198.51.100.99", "server_port": 1080},
			}, authHdr); rec.Code != http.StatusBadRequest {
				t.Fatalf("edge_1c hops[0].outbound_id=%s = %d, want 400: %s", grpType, rec.Code, rec.Body.String())
			}
		}

		// 5. edge_3: Group-wrapped landing outbound disabled or route rule disabled -> GET /api/chains status="degraded".
		_ = st.UpdateMachineStatusAndTelemetry(ctx, entry.ID, domain.MachineStatusOnline, `{}`, time.Now().UTC(), "")
		_ = st.UpdateMachineStatusAndTelemetry(ctx, land.ID, domain.MachineStatusOnline, `{}`, time.Now().UTC(), "")
		e3Prov := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":                "edgelink_machine",
			"entry_machine_id":    entry.ID,
			"landing_machine_id":  land.ID,
			"landing_inbound_id":  landInb.ID,
			"outbound_type":       "vless",
			"outbound_tag":        "land-out-e3",
			"group_outbound_type": "selector",
			"group_outbound_tag":  "grp-out-e3",
			"node_name":           "Edge3-Group-Chain",
		}, authHdr)
		if e3Prov.Code != http.StatusCreated {
			t.Fatalf("edge_3 provision = %d: %s", e3Prov.Code, e3Prov.Body.String())
		}
		var e3Resp chainProvisionResponse
		_ = json.Unmarshal(e3Prov.Body.Bytes(), &e3Resp)
		// Find land-out-e3 outbound and route rule.
		var landOutE3 domain.Outbound
		for _, o := range e3Resp.Outbounds {
			if o.Tag == "land-out-e3" {
				landOutE3 = o
			}
		}
		ruleE3 := e3Resp.RouteRules[0]

		checkE3Status := func(want string) {
			t.Helper()
			rec := doReq(t, srv, http.MethodGet, srv.AdminPath()+"/api/chains", nil, authHdr)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /api/chains = %d", rec.Code)
			}
			var items []chainListItem
			_ = json.Unmarshal(rec.Body.Bytes(), &items)
			for _, it := range items {
				if it.ChainID == e3Resp.ChainID {
					if it.Status != want {
						t.Fatalf("edge_3 chain status = %q, want %q", it.Status, want)
					}
					return
				}
			}
			t.Fatalf("edge_3 chain %s not found in GET /api/chains", e3Resp.ChainID)
		}
		checkE3Status("active")

		landOutE3.Enabled = false
		if err := st.UpdateOutbound(ctx, &landOutE3); err != nil {
			t.Fatalf("disable land-out-e3: %v", err)
		}
		checkE3Status("degraded")

		landOutE3.Enabled = true
		_ = st.UpdateOutbound(ctx, &landOutE3)
		checkE3Status("active")

		ruleE3.Enabled = false
		if err := st.UpdateRouteRule(ctx, &ruleE3); err != nil {
			t.Fatalf("disable ruleE3: %v", err)
		}
		checkE3Status("degraded")

		// 6. edge_4_port: server_port outside [1,65535] rejected.
		for _, badPort := range []int{-1, 65536, 70000} {
			if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/preview", map[string]any{
				"mode":             "residential_socks",
				"entry_machine_id": entry.ID,
				"server_port":      badPort,
				"socks":            map[string]any{"server": "198.51.100.99", "server_port": 1080},
			}, authHdr); rec.Code != http.StatusBadRequest {
				t.Fatalf("edge_4_port (%d) = %d, want 400: %s", badPort, rec.Code, rec.Body.String())
			}
		}

		// 7. R4 regressions: inline vless hop with {"tls": true} persists tls.enabled=true,
		// and WireGuard inline hop with single-string address/local_address + peers[] succeeds.
		r4Prov := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
			"mode":             "residential_socks",
			"entry_machine_id": entry.ID,
			"node_name":        "R4-Hop-Regressions",
			"hops": []map[string]any{
				{
					"tag":  "r4-hop-vless-tls-bool",
					"type": "vless",
					"settings": map[string]any{
						"server":      "198.51.100.94",
						"server_port": 443,
						"uuid":        "33333333-3333-3333-3333-333333333333",
						"tls":         true,
					},
				},
				{
					"tag":  "r4-hop-wg-string-addr",
					"type": "wireguard",
					"settings": map[string]any{
						"private_key": "priv-key",
						"address":     "10.0.0.2/32",
						"peers":       []map[string]any{{"address": "198.51.100.5", "port": 51820, "public_key": "pub-key"}},
					},
				},
				{
					"tag":  "r4-hop-wg-local-addr",
					"type": "wireguard",
					"settings": map[string]any{
						"private_key":   "priv-key-2",
						"local_address": "10.0.0.3/32",
						"peers":         []map[string]any{{"address": "198.51.100.6", "port": 51820, "public_key": "pub-key-2"}},
					},
				},
			},
			"socks": map[string]any{"server": "198.51.100.99", "server_port": 1080},
		}, authHdr)
		if r4Prov.Code != http.StatusCreated {
			t.Fatalf("r4 regression provision = %d, want 201: %s", r4Prov.Code, r4Prov.Body.String())
		}
		var r4Resp chainProvisionResponse
		_ = json.Unmarshal(r4Prov.Body.Bytes(), &r4Resp)

		var persistedVLESS, persistedWG1, persistedWG2 *domain.Outbound
		for i := range r4Resp.Outbounds {
			o := &r4Resp.Outbounds[i]
			switch o.Tag {
			case "r4-hop-vless-tls-bool":
				persistedVLESS = o
			case "r4-hop-wg-string-addr":
				persistedWG1 = o
			case "r4-hop-wg-local-addr":
				persistedWG2 = o
			}
		}
		if persistedVLESS == nil || persistedWG1 == nil || persistedWG2 == nil {
			t.Fatalf("missing expected persisted hop outbounds: %+v", r4Resp.Outbounds)
		}

		// Re-fetch from store to assert persisted settings_json.
		storedVLESS, err := st.GetOutbound(ctx, persistedVLESS.ID)
		if err != nil {
			t.Fatalf("GetOutbound(vless): %v", err)
		}
		var vlessPersistedMap map[string]any
		_ = json.Unmarshal([]byte(storedVLESS.SettingsJSON), &vlessPersistedMap)
		if tlsObj, _ := vlessPersistedMap["tls"].(map[string]any); tlsObj == nil || tlsObj["enabled"] != true {
			t.Fatalf("inline vless hop with tls=true dropped tls in persisted settings_json: %s", storedVLESS.SettingsJSON)
		}

		storedWG1, err := st.GetOutbound(ctx, persistedWG1.ID)
		if err != nil {
			t.Fatalf("GetOutbound(wg1): %v", err)
		}
		var wg1Map map[string]any
		_ = json.Unmarshal([]byte(storedWG1.SettingsJSON), &wg1Map)
		if addrs := parseStringSliceAny(wg1Map["address"]); len(addrs) != 1 || addrs[0] != "10.0.0.2/32" {
			t.Fatalf("wireguard single-string address not normalized: %s", storedWG1.SettingsJSON)
		}

		storedWG2, err := st.GetOutbound(ctx, persistedWG2.ID)
		if err != nil {
			t.Fatalf("GetOutbound(wg2): %v", err)
		}
		var wg2Map map[string]any
		_ = json.Unmarshal([]byte(storedWG2.SettingsJSON), &wg2Map)
		if addrs := parseStringSliceAny(wg2Map["address"]); len(addrs) != 1 || addrs[0] != "10.0.0.3/32" {
			t.Fatalf("wireguard single-string local_address not normalized: %s", storedWG2.SettingsJSON)
		}
	})
}

func TestChains_IdleTimeCompileBaseline(t *testing.T) {
	// Ensures ChainRequest/Preview structs preserve exact JSON tags without accidental changes.
	raw, err := json.Marshal(chainRequest{
		Mode:           chainModeWARP,
		EntryMachineID: "m1",
		RuleSet:        []string{"geosite-openai"},
	})
	if err != nil || !strings.Contains(string(raw), `"entry_machine_id":"m1"`) {
		t.Fatalf("unexpected marshal: %v %s", err, string(raw))
	}
	_ = time.Second
}

func TestChains_ReverseTunnelHysteria2NilCertSetsInsecure(t *testing.T) {
	srv, st, masterKey, token := newChainTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()

	entry := &domain.Machine{
		Name:        "entry-hy2-relay",
		Region:      "US",
		PublicIP:    "203.0.113.91",
		NetworkMode: domain.NetworkModePublic,
		TokenHash:   crypto.HashToken("tok-entry-hy2-relay"),
	}
	target := &domain.Machine{
		Name:        "nat-hy2-target",
		Region:      "CN",
		NetworkMode: domain.NetworkModeNatReverse,
		TokenHash:   crypto.HashToken("tok-nat-hy2-target"),
	}
	if err := st.CreateMachine(ctx, entry); err != nil {
		t.Fatalf("CreateMachine(entry): %v", err)
	}
	if err := st.CreateMachine(ctx, target); err != nil {
		t.Fatalf("CreateMachine(target): %v", err)
	}

	targetInb := &domain.Inbound{
		MachineID:     target.ID,
		Tag:           "nat-hy2-in",
		Protocol:      domain.ProtocolHysteria2,
		Listen:        "127.0.0.1",
		ListenPort:    24843,
		TLSMode:       domain.TLSModeACMECert,
		CertificateID: nil, // NAT mini-host has no ACME cert -> relies on fallback self-signed cert
		SettingsJSON:  `{}`,
		Enabled:       true,
	}
	if err := st.CreateInbound(ctx, targetInb); err != nil {
		t.Fatalf("CreateInbound(target hy2): %v", err)
	}

	secEnc, err := compiler.EncryptTunnelSecrets(masterKey, compiler.TunnelSecretBundle{
		SharedToken: "hy2-relay-secret",
	})
	if err != nil {
		t.Fatalf("EncryptTunnelSecrets: %v", err)
	}
	tun := &domain.ReverseTunnel{
		Name:                "hy2-nat-tun",
		EntryMachineID:      entry.ID,
		TargetMachineID:     target.ID,
		Transport:           domain.TunnelTransportWSSYamux,
		EntryListenEndpoint: "wss://203.0.113.91:8443/el-hy2-tun",
		EntryLocalPort:      18843,
		TargetInboundID:     targetInb.ID,
		SecretEnc:           secEnc,
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, tun); err != nil {
		t.Fatalf("CreateReverseTunnel: %v", err)
	}

	provRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/chains/provision", map[string]any{
		"mode":              "reverse_tunnel",
		"entry_machine_id":  entry.ID,
		"reverse_tunnel_id": tun.ID,
		"outbound_type":     "hysteria2",
		"rule_set":          []string{"geosite-cn"},
	}, authHdr)
	if provRec.Code != http.StatusCreated {
		t.Fatalf("chains/provision reverse_tunnel hysteria2 = %d: %s", provRec.Code, provRec.Body.String())
	}

	var resp chainProvisionResponse
	if err := json.Unmarshal(provRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal chainProvisionResponse: %v", err)
	}
	if len(resp.Outbounds) != 1 {
		t.Fatalf("expected 1 entry outbound, got %+v", resp.Outbounds)
	}
	var outSettings map[string]any
	if err := json.Unmarshal([]byte(resp.Outbounds[0].SettingsJSON), &outSettings); err != nil {
		t.Fatalf("unmarshal outbound settings_json: %v", err)
	}
	if outSettings["server"] != "127.0.0.1" {
		t.Fatalf("expected server=127.0.0.1, got %v", outSettings["server"])
	}
	if portNum, ok := outSettings["server_port"].(float64); !ok || int(portNum) != 18843 {
		t.Fatalf("expected server_port=18843, got %v", outSettings["server_port"])
	}
	tlsObj, _ := outSettings["tls"].(map[string]any)
	if tlsObj == nil || tlsObj["enabled"] != true || tlsObj["insecure"] != true {
		t.Fatalf("expected tls.enabled=true and tls.insecure=true for nil-cert NAT hysteria2 relay, got %#v", tlsObj)
	}

	updatedInb, err := st.GetInbound(ctx, targetInb.ID)
	if err != nil {
		t.Fatalf("GetInbound(target hy2): %v", err)
	}
	var inbSettings map[string]any
	if err := json.Unmarshal([]byte(updatedInb.SettingsJSON), &inbSettings); err != nil {
		t.Fatalf("unmarshal target inbound settings_json: %v", err)
	}
	relayUsers, _ := inbSettings["relay_users"].([]any)
	if len(relayUsers) != 1 {
		t.Fatalf("expected 1 relay_users entry injected on target hysteria2 inbound, got %#v", inbSettings)
	}
}
