package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/store/sqlite"
	"edgelink/web"
)

type stubWizardIssuer struct {
	err error
}

func (s *stubWizardIssuer) Obtain(_ context.Context, req cert.ObtainRequest) (*cert.IssuedCert, error) {
	if s.err != nil {
		return nil, s.err
	}
	return cert.GenerateSelfSigned(req.Domains, 90)
}

type failingWizardStore struct {
	domain.Store
	failCreateNodeAt   int
	createNodeCalls    int
	failSetGroupNodes  bool
	setGroupNodesCalls int
}

func (f *failingWizardStore) CreateNode(ctx context.Context, n *domain.Node) error {
	f.createNodeCalls++
	if f.failCreateNodeAt > 0 && f.createNodeCalls == f.failCreateNodeAt {
		return errors.New("simulated CreateNode failure")
	}
	return f.Store.CreateNode(ctx, n)
}

func (f *failingWizardStore) SetGroupNodes(ctx context.Context, groupID string, nodeIDs []string) error {
	f.setGroupNodesCalls++
	if f.failSetGroupNodes && f.setGroupNodesCalls == 1 {
		return errors.New("simulated SetGroupNodes failure")
	}
	return f.Store.SetGroupNodes(ctx, groupID, nodeIDs)
}

func newWizardTestEnv(t *testing.T, storeWrap func(domain.Store) domain.Store, issuer cert.Issuer) (*Server, *sqlite.Store, *cluster.Hub, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "wizard_test.db")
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

	masterKey, err := crypto.DeriveKey("test-wizard-master-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	hub := cluster.NewHub(activeStore, comp)
	t.Cleanup(func() {
		_ = hub.Close()
	})

	var certOpts []cert.ServiceOption
	if issuer != nil {
		certOpts = append(certOpts, cert.WithIssuer(issuer))
	}
	certSvc := cert.NewService(activeStore, masterKey, certOpts...)
	certSvc.SetNotifier(hub.NotifyMachine)

	webFS, err := web.DistFS()
	if err != nil {
		t.Fatalf("web.DistFS: %v", err)
	}

	srv, err := NewServer(activeStore, hub, Config{
		AdminPath:   "/el-wiz",
		MasterKey:   masterKey,
		WebFS:       webFS,
		CertService: certSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	token, _ := bootstrapAndLogin(t, srv)
	return srv, st, hub, token
}

func assertWizardNoSecrets(t *testing.T, rawBody string, forbiddenValues ...string) {
	t.Helper()
	lower := strings.ToLower(rawBody)
	for _, key := range []string{
		`"token_hash"`,
		`"secret_enc"`,
		`"wireguard_private_key"`,
		`"shared_token"`,
		`"entry_private_key"`,
		`"target_private_key"`,
		`"private_key":`,
		`private key-----`,
	} {
		if strings.Contains(lower, key) {
			t.Fatalf("wizard response leaked forbidden field/material %s: %s", key, rawBody)
		}
	}
	for _, val := range forbiddenValues {
		if val != "" && strings.Contains(rawBody, val) {
			t.Fatalf("wizard response leaked secret value %q: %s", val, rawBody)
		}
	}
}

func TestWizardProvision_TemplatesValidationRollbackAndAdditiveGroups(t *testing.T) {
	ctx := context.Background()

	t.Run("routing_auth_and_method_guards", func(t *testing.T) {
		srv, _, _, token := newWizardTestEnv(t, nil, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		// Stealth 404 without admin path.
		if rec := doReq(t, srv, http.MethodPost, "/api/wizard/preview", map[string]any{}, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("stealth /api/wizard/preview = %d, want 404", rec.Code)
		}
		// 401 without session.
		if rec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/preview", map[string]any{}, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth /api/wizard/preview = %d, want 401", rec.Code)
		}
		// 405 on GET.
		if rec := doReq(t, srv, http.MethodGet, "/el-wiz/api/wizard/preview", nil, authHdr); rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET /api/wizard/preview = %d, want 405", rec.Code)
		}
		if rec := doReq(t, srv, http.MethodGet, "/el-wiz/api/wizard/provision", nil, authHdr); rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET /api/wizard/provision = %d, want 405", rec.Code)
		}
		// 404 on unknown wizard subpath.
		if rec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/unknown", map[string]any{}, authHdr); rec.Code != http.StatusNotFound {
			t.Fatalf("POST /api/wizard/unknown = %d, want 404", rec.Code)
		}
	})

	t.Run("rfc6125_wildcard_cert_validation", func(t *testing.T) {
		srv, _, _, token := newWizardTestEnv(t, nil, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		// Create a wildcard-only certificate (*.example.com).
		certRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/certificates", map[string]any{
			"domains":       []string{"*.example.com"},
			"acme_provider": "self_signed",
			"issue_now":     true,
		}, authHdr)
		if certRec.Code != http.StatusCreated {
			t.Fatalf("create wildcard cert = %d: %s", certRec.Code, certRec.Body.String())
		}
		var certResp struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(certRec.Body.Bytes(), &certResp)

		// Bare apex example.com must be rejected with 400.
		for _, endpoint := range []string{"/el-wiz/api/wizard/preview", "/el-wiz/api/wizard/provision"} {
			rec := doReq(t, srv, http.MethodPost, endpoint, map[string]any{
				"template":       "public_nginx_stream_sni",
				"machine":        map[string]any{"name": "wc-apex", "region": "US", "public_ip": "198.51.100.10"},
				"domain":         "example.com",
				"certificate_id": certResp.ID,
			}, authHdr)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s bare apex with *.example.com = %d, want 400: %s", endpoint, rec.Code, rec.Body.String())
			}

			// Multi-level subdomain a.b.example.com must also be rejected with 400.
			recMulti := doReq(t, srv, http.MethodPost, endpoint, map[string]any{
				"template":       "public_nginx_stream_sni",
				"machine":        map[string]any{"name": "wc-multi", "region": "US", "public_ip": "198.51.100.10"},
				"domain":         "a.b.example.com",
				"certificate_id": certResp.ID,
			}, authHdr)
			if recMulti.Code != http.StatusBadRequest {
				t.Fatalf("%s multi-level subdomain with *.example.com = %d, want 400: %s", endpoint, recMulti.Code, recMulti.Body.String())
			}
		}

		// Inline new cert with wildcard SAN vs bare apex must also be rejected with 400.
		recInline := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/preview", map[string]any{
			"template": "public_nginx_stream_sni",
			"machine":  map[string]any{"name": "wc-inline", "region": "US", "public_ip": "198.51.100.11"},
			"domain":   "example.com",
			"cert": map[string]any{
				"acme_provider": "self_signed",
				"domains":       []string{"*.example.com"},
			},
		}, authHdr)
		if recInline.Code != http.StatusBadRequest {
			t.Fatalf("preview inline wildcard vs bare apex = %d, want 400: %s", recInline.Code, recInline.Body.String())
		}

		// Valid single-level subdomain node.example.com passes preview.
		recOK := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/preview", map[string]any{
			"template":       "public_nginx_stream_sni",
			"machine":        map[string]any{"name": "wc-ok", "region": "US", "public_ip": "198.51.100.12"},
			"domain":         "node.example.com",
			"certificate_id": certResp.ID,
		}, authHdr)
		if recOK.Code != http.StatusOK {
			t.Fatalf("preview single-level subdomain with *.example.com = %d, want 200: %s", recOK.Code, recOK.Body.String())
		}
	})

	t.Run("public_nginx_stream_sni_preview_zero_mutation_provision_hub_compile_and_additive_groups", func(t *testing.T) {
		srv, st, hub, token := newWizardTestEnv(t, nil, &stubWizardIssuer{})
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		// Pre-create a UserGroup with a pre-existing Node on another machine.
		grp := &domain.UserGroup{Name: "VIP", ResetStrategy: domain.ResetStrategyNone}
		if err := st.CreateUserGroup(ctx, grp); err != nil {
			t.Fatalf("CreateUserGroup: %v", err)
		}
		preMachine := &domain.Machine{
			Name:        "pre-existing",
			Region:      "JP",
			PublicIP:    "192.0.2.50",
			NetworkMode: domain.NetworkModePublic,
			Edge443Mode: domain.Edge443ModeSingboxDirect,
			DNSMode:     domain.DNSModeSystem,
			TokenHash:   crypto.HashToken("pre-tok"),
			Status:      domain.MachineStatusOffline,
		}
		if err := st.CreateMachine(ctx, preMachine); err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		preInb := &domain.Inbound{
			MachineID:  preMachine.ID,
			Tag:        "pre-in",
			Protocol:   domain.ProtocolVLESS,
			Listen:     "0.0.0.0",
			ListenPort: 443,
			TLSMode:    domain.TLSModeNone,
			Enabled:    true,
		}
		if err := st.CreateInbound(ctx, preInb); err != nil {
			t.Fatalf("CreateInbound: %v", err)
		}
		preNode := &domain.Node{
			Name:       "Existing Tokyo",
			InboundID:  preInb.ID,
			ServerAddr: "jp.example.com",
			ServerPort: 443,
			Rate:       1.0,
			Visible:    true,
		}
		if err := st.CreateNode(ctx, preNode); err != nil {
			t.Fatalf("CreateNode: %v", err)
		}
		if err := st.SetGroupNodes(ctx, grp.ID, []string{preNode.ID}); err != nil {
			t.Fatalf("SetGroupNodes: %v", err)
		}

		// Create an active user in VIP group so Hub.CompileDesiredState compiles real users.
		usr := &domain.User{
			Username: "alice",
			GroupID:  grp.ID,
		}
		if err := st.CreateUser(ctx, usr); err != nil {
			t.Fatalf("CreateUser: %v", err)
		}

		explicitRealityPriv, explicitRealityPub, err := crypto.GenerateRealityKeypair()
		if err != nil {
			t.Fatalf("GenerateRealityKeypair: %v", err)
		}

		payload := map[string]any{
			"template": "public_nginx_stream_sni",
			"machine": map[string]any{
				"name":            "dallas-new",
				"region":          "US",
				"public_ip":       "198.51.100.25",
				"ops_ssh_enabled": false,
			},
			"domain": "edge1.example.com",
			"cert": map[string]any{
				"acme_provider": "self_signed",
				"domains":       []string{"*.example.com"},
				"issue_now":     true,
			},
			"protocols": map[string]any{
				"vless_ws": map[string]any{
					"enabled":     true,
					"listen_port": 10080,
					"ws_path":     "/ray",
				},
				"vless_reality": map[string]any{
					"enabled":          true,
					"listen_port":      10443,
					"server_name":      "www.apple.com",
					"handshake_server": "www.apple.com",
					"handshake_port":   443,
					"private_key":      explicitRealityPriv,
					"public_key":       explicitRealityPub,
					"short_id":         "a1b2c3d4",
				},
				"hysteria2": map[string]any{
					"enabled":       true,
					"listen_port":   8443,
					"obfs_password": "salamander-pass",
					"port_hopping":  "20000-20010",
					"up_mbps":       100,
					"down_mbps":     200,
				},
			},
			"node_prefix": "Dallas",
			"rate":        1.5,
			"group_ids":   []string{grp.ID},
		}

		// 1. Preview MUST NOT mutate SQLite.
		prevRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/preview", payload, authHdr)
		if prevRec.Code != http.StatusOK {
			t.Fatalf("preview public_nginx_stream_sni = %d: %s", prevRec.Code, prevRec.Body.String())
		}
		assertWizardNoSecrets(t, prevRec.Body.String(), explicitRealityPriv)

		var prevResp wizardPreviewResponse
		if err := json.Unmarshal(prevRec.Body.Bytes(), &prevResp); err != nil {
			t.Fatalf("unmarshal preview: %v", err)
		}
		if !prevResp.Valid || prevResp.CompiledPreview.TargetSingboxSHA256 == "" || len(prevResp.CompiledPreview.TargetNginxFiles) != 2 {
			t.Fatalf("unexpected preview compiled summary: %+v", prevResp.CompiledPreview)
		}
		machinesAfterPrev, _ := st.ListMachines(ctx)
		certsAfterPrev, _ := st.ListCertificates(ctx)
		nodesAfterPrev, _ := st.ListNodes(ctx)
		if len(machinesAfterPrev) != 1 || len(certsAfterPrev) != 0 || len(nodesAfterPrev) != 1 {
			t.Fatalf("preview mutated DB: machines=%d certs=%d nodes=%d", len(machinesAfterPrev), len(certsAfterPrev), len(nodesAfterPrev))
		}

		// 2. Provision creates all resources, returns 201 + install_command + machine_token, preserves existing group nodes.
		provRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", payload, authHdr)
		if provRec.Code != http.StatusCreated {
			t.Fatalf("provision public_nginx_stream_sni = %d: %s", provRec.Code, provRec.Body.String())
		}
		assertWizardNoSecrets(t, provRec.Body.String(), explicitRealityPriv)

		var provResp wizardProvisionResponse
		if err := json.Unmarshal(provRec.Body.Bytes(), &provResp); err != nil {
			t.Fatalf("unmarshal provision: %v", err)
		}
		if !provResp.MachineIsNew || provResp.MachineToken == "" || !strings.Contains(provResp.InstallCommand, provResp.MachineToken) {
			t.Fatalf("expected machine_token and install_command, got token=%q cmd=%q", provResp.MachineToken, provResp.InstallCommand)
		}
		if provResp.Certificate == nil || provResp.Certificate.Status != "valid" {
			t.Fatalf("expected valid certificate, got %+v", provResp.Certificate)
		}
		if len(provResp.Inbounds) != 3 || len(provResp.NginxConfigs) != 2 || len(provResp.Nodes) != 3 {
			t.Fatalf("unexpected counts: inbounds=%d nginx=%d nodes=%d", len(provResp.Inbounds), len(provResp.NginxConfigs), len(provResp.Nodes))
		}

		// Verify Hub.CompileDesiredState passes cleanly and stream_sni_router does NOT enable proxy_protocol.
		desired, err := hub.CompileDesiredState(ctx, provResp.Machine.ID)
		if err != nil {
			t.Fatalf("Hub.CompileDesiredState failed: %v", err)
		}
		if desired.Nginx == nil || len(desired.Nginx.Sites) != 1 || len(desired.Nginx.Streams) != 1 {
			t.Fatalf("unexpected DesiredNginx: %+v", desired.Nginx)
		}
		if strings.Contains(desired.Nginx.Streams[0].Content, "proxy_protocol on;") {
			t.Fatalf("stream_sni_router must keep proxy_protocol false when multiplexing Reality/HTTP:\n%s", desired.Nginx.Streams[0].Content)
		}
		if !strings.Contains(desired.Nginx.Streams[0].Content, "www.apple.com 127.0.0.1:10443;") {
			t.Fatalf("expected Reality SNI route in stream_sni_router:\n%s", desired.Nginx.Streams[0].Content)
		}
		if !strings.Contains(string(desired.Singbox.ConfigJSON), `"type":"vless"`) || !strings.Contains(string(desired.Singbox.ConfigJSON), `"type":"hysteria2"`) {
			t.Fatalf("missing expected protocols in compiled sing-box JSON: %s", string(desired.Singbox.ConfigJSON))
		}

		// Verify additive group_nodes preservation.
		groupNodes, err := st.ListNodesForGroup(ctx, grp.ID)
		if err != nil {
			t.Fatalf("ListNodesForGroup: %v", err)
		}
		if len(groupNodes) != 4 {
			t.Fatalf("expected 4 nodes in group (1 existing + 3 new), got %d", len(groupNodes))
		}
		seenIDs := map[string]bool{}
		for _, n := range groupNodes {
			seenIDs[n.ID] = true
		}
		if !seenIDs[preNode.ID] {
			t.Fatalf("pre-existing node %s was clobbered from group", preNode.ID)
		}
		for _, n := range provResp.Nodes {
			if !seenIDs[n.ID] {
				t.Fatalf("new node %s missing from group", n.ID)
			}
		}
	})

	t.Run("public_singbox_direct_creates_zero_nginx_configs", func(t *testing.T) {
		srv, st, hub, token := newWizardTestEnv(t, nil, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		payload := map[string]any{
			"template": "public_singbox_direct",
			"machine": map[string]any{
				"name":      "direct-reality-box",
				"region":    "SG",
				"public_ip": "198.51.100.30",
			},
			"protocols": map[string]any{
				"vless_reality": map[string]any{
					"enabled":          true,
					"listen_port":      443,
					"server_name":      "learn.microsoft.com",
					"handshake_server": "learn.microsoft.com",
					"handshake_port":   443,
				},
			},
		}

		prevRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/preview", payload, authHdr)
		if prevRec.Code != http.StatusOK {
			t.Fatalf("preview public_singbox_direct = %d: %s", prevRec.Code, prevRec.Body.String())
		}
		var prevResp wizardPreviewResponse
		_ = json.Unmarshal(prevRec.Body.Bytes(), &prevResp)
		if len(prevResp.NginxConfigs) != 0 || len(prevResp.CompiledPreview.TargetNginxFiles) != 0 {
			t.Fatalf("expected 0 nginx configs in preview, got %d / %d", len(prevResp.NginxConfigs), len(prevResp.CompiledPreview.TargetNginxFiles))
		}

		provRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", payload, authHdr)
		if provRec.Code != http.StatusCreated {
			t.Fatalf("provision public_singbox_direct = %d: %s", provRec.Code, provRec.Body.String())
		}
		assertWizardNoSecrets(t, provRec.Body.String())

		var provResp wizardProvisionResponse
		_ = json.Unmarshal(provRec.Body.Bytes(), &provResp)
		if provResp.Machine.Edge443Mode != domain.Edge443ModeSingboxDirect {
			t.Fatalf("edge_443_mode = %q, want singbox_direct", provResp.Machine.Edge443Mode)
		}
		if len(provResp.NginxConfigs) != 0 {
			t.Fatalf("expected 0 nginx configs in response, got %d", len(provResp.NginxConfigs))
		}
		ncList, err := st.ListNginxConfigsByMachine(ctx, provResp.Machine.ID)
		if err != nil || len(ncList) != 0 {
			t.Fatalf("expected 0 nginx configs in store, got %d (err=%v)", len(ncList), err)
		}
		desired, err := hub.CompileDesiredState(ctx, provResp.Machine.ID)
		if err != nil {
			t.Fatalf("Hub.CompileDesiredState failed: %v", err)
		}
		if desired.Nginx != nil {
			t.Fatalf("expected nil DesiredNginx for public_singbox_direct, got %+v", desired.Nginx)
		}
	})

	t.Run("nat_reverse_landing_and_collision_guards", func(t *testing.T) {
		srv, st, hub, token := newWizardTestEnv(t, nil, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		// Create Entry machine (public) with an inbound on port 19001.
		entryRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/machines", map[string]any{
			"name":          "entry-pub",
			"region":        "US",
			"public_ip":     "203.0.113.50",
			"network_mode":  "public",
			"edge_443_mode": "nginx_stream_sni",
		}, authHdr)
		if entryRec.Code != http.StatusCreated {
			t.Fatalf("create entry machine = %d: %s", entryRec.Code, entryRec.Body.String())
		}
		var entryMach domain.Machine
		_ = json.Unmarshal(entryRec.Body.Bytes(), &entryMach)

		entryInbRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/inbounds", map[string]any{
			"machine_id":  entryMach.ID,
			"tag":         "entry-occupied",
			"protocol":    "vless",
			"listen":      "127.0.0.1",
			"listen_port": 19001,
			"tls_mode":    "none",
		}, authHdr)
		if entryInbRec.Code != http.StatusCreated {
			t.Fatalf("create entry inbound = %d: %s", entryInbRec.Code, entryInbRec.Body.String())
		}

		// 1. entry_local_port colliding with Entry inbound port 19001 -> 409 Conflict.
		portColRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine": map[string]any{
				"name":   "nat-box-collision",
				"region": "CN",
			},
			"domain": "nat1.example.com",
			"tunnel": map[string]any{
				"transport":             "wss_yamux",
				"entry_listen_endpoint": "wss://203.0.113.50:9443/tun-a",
				"entry_local_port":      19001,
			},
			"entry_forward": map[string]any{
				"mode":        "stream_sni",
				"public_port": 443,
				"sni":         "nat1.example.com",
			},
		}, authHdr)
		if portColRec.Code != http.StatusConflict {
			t.Fatalf("entry_local_port vs entry inbound collision = %d, want 409: %s", portColRec.Code, portColRec.Body.String())
		}

		// 2. Valid nat_reverse_landing provision (wss_yamux + stream_sni).
		vEntryBefore := getMachineDesiredVersion(t, srv, authHdr, entryMach.ID)
		natPayload := map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine": map[string]any{
				"name":   "nat-box-1",
				"region": "HK",
			},
			"domain": "nat1.example.com",
			"landing_inbound": map[string]any{
				"protocol":    "vless",
				"listen_port": 20443,
				"tls_mode":    "none",
				"transport":   "ws",
				"ws_path":     "/natws",
			},
			"tunnel": map[string]any{
				"name":                  "hk-nat-tun",
				"transport":             "wss_yamux",
				"entry_listen_endpoint": "wss://203.0.113.50:9443/tun-a",
				"entry_local_port":      18443,
			},
			"entry_forward": map[string]any{
				"mode":        "stream_sni",
				"public_port": 443,
				"sni":         "nat1.example.com",
			},
		}

		// Preview first (must not mutate).
		prevRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/preview", natPayload, authHdr)
		if prevRec.Code != http.StatusOK {
			t.Fatalf("preview nat_reverse_landing = %d: %s", prevRec.Code, prevRec.Body.String())
		}
		tunnelsBefore, _ := st.ListReverseTunnels(ctx)
		if len(tunnelsBefore) != 0 {
			t.Fatalf("preview mutated reverse_tunnels: %d", len(tunnelsBefore))
		}

		provRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", natPayload, authHdr)
		if provRec.Code != http.StatusCreated {
			t.Fatalf("provision nat_reverse_landing = %d: %s", provRec.Code, provRec.Body.String())
		}
		assertWizardNoSecrets(t, provRec.Body.String())

		var provResp wizardProvisionResponse
		_ = json.Unmarshal(provRec.Body.Bytes(), &provResp)
		if provResp.Machine.NetworkMode != domain.NetworkModeNatReverse {
			t.Fatalf("target network_mode = %q, want nat_reverse", provResp.Machine.NetworkMode)
		}
		if provResp.ReverseTunnel == nil || provResp.ReverseTunnel.EntryMachineID != entryMach.ID || provResp.ReverseTunnel.TargetMachineID != provResp.Machine.ID {
			t.Fatalf("unexpected reverse tunnel: %+v", provResp.ReverseTunnel)
		}
		if len(provResp.Nodes) != 1 || provResp.Nodes[0].EntryMachineID == nil || *provResp.Nodes[0].EntryMachineID != entryMach.ID {
			t.Fatalf("logical node missing entry_machine_id: %+v", provResp.Nodes)
		}

		// Both Entry and Target machines must have desired_version >= 1 / bumped.
		vEntryAfter := getMachineDesiredVersion(t, srv, authHdr, entryMach.ID)
		if vEntryAfter <= vEntryBefore {
			t.Fatalf("expected entry desired_version bump (%d -> %d)", vEntryBefore, vEntryAfter)
		}
		if provResp.Machine.DesiredVersion < 1 {
			t.Fatalf("expected target desired_version >= 1, got %d", provResp.Machine.DesiredVersion)
		}

		// Hub.CompileDesiredState must succeed for BOTH Entry and Target.
		entryDesired, err := hub.CompileDesiredState(ctx, entryMach.ID)
		if err != nil {
			t.Fatalf("Hub.CompileDesiredState(entry) failed: %v", err)
		}
		if len(entryDesired.Tunnels) != 1 || entryDesired.Tunnels[0].Role != "server" {
			t.Fatalf("unexpected entry desired tunnels: %+v", entryDesired.Tunnels)
		}
		if entryDesired.Nginx == nil || len(entryDesired.Nginx.Streams) == 0 {
			t.Fatalf("expected entry stream_sni nginx config")
		}
		targetDesired, err := hub.CompileDesiredState(ctx, provResp.Machine.ID)
		if err != nil {
			t.Fatalf("Hub.CompileDesiredState(target) failed: %v", err)
		}
		if len(targetDesired.Tunnels) != 1 || targetDesired.Tunnels[0].Role != "client" {
			t.Fatalf("unexpected target desired tunnels: %+v", targetDesired.Tunnels)
		}

		// 3. Duplicate wss_yamux (scheme, host, port, wsPath) on same Entry machine -> 409 Conflict.
		dupWSRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine": map[string]any{
				"name":   "nat-box-dup-ws",
				"region": "HK",
			},
			"domain": "nat2.example.com",
			"tunnel": map[string]any{
				"name":                  "hk-nat-tun-2",
				"transport":             "wss_yamux",
				"entry_listen_endpoint": "wss://203.0.113.50:9443/tun-a",
				"entry_local_port":      18444,
			},
			"entry_forward": map[string]any{
				"mode":        "direct_port",
				"public_port": 20444,
			},
		}, authHdr)
		if dupWSRec.Code != http.StatusConflict {
			t.Fatalf("duplicate wss_yamux path = %d, want 409: %s", dupWSRec.Code, dupWSRec.Body.String())
		}
	})

	t.Run("mid_provision_failure_triggers_lifo_rollback", func(t *testing.T) {
		// Case A: ACME issuer fails mid-provision -> 502 and zero orphaned cert/machine.
		srvA, stA, _, tokenA := newWizardTestEnv(t, nil, &stubWizardIssuer{err: errors.New("acme upstream timeout")})
		authA := map[string]string{"Authorization": "Bearer " + tokenA}

		credRec := doReq(t, srvA, http.MethodPost, "/el-wiz/api/credentials", map[string]any{
			"name":          "CF",
			"provider_type": "cloudflare",
			"secret":        map[string]string{"api_token": "cf-tok"},
		}, authA)
		var credResp struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(credRec.Body.Bytes(), &credResp)

		failCertRec := doReq(t, srvA, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template": "public_nginx_stream_sni",
			"machine": map[string]any{
				"name":      "rollback-acme",
				"region":    "DE",
				"public_ip": "198.51.100.77",
			},
			"domain": "de.example.com",
			"cert": map[string]any{
				"acme_provider": "letsencrypt",
				"access_id":     credResp.ID,
				"domains":       []string{"de.example.com"},
				"issue_now":     true,
			},
		}, authA)
		if failCertRec.Code != http.StatusBadGateway {
			t.Fatalf("ACME failure status = %d, want 502: %s", failCertRec.Code, failCertRec.Body.String())
		}
		machinesA, _ := stA.ListMachines(ctx)
		certsA, _ := stA.ListCertificates(ctx)
		if len(machinesA) != 0 || len(certsA) != 0 {
			t.Fatalf("expected full rollback on ACME failure, got machines=%d certs=%d", len(machinesA), len(certsA))
		}

		// Case B: Store fails at SetGroupNodes (after Machine, Cert, Inbounds, NginxConfigs, Nodes are created) -> full LIFO rollback.
		var wrapped *failingWizardStore
		srvB, stB, _, tokenB := newWizardTestEnv(t, func(base domain.Store) domain.Store {
			wrapped = &failingWizardStore{Store: base, failSetGroupNodes: true}
			return wrapped
		}, nil)
		authB := map[string]string{"Authorization": "Bearer " + tokenB}

		grpB := &domain.UserGroup{Name: "RB-Group", ResetStrategy: domain.ResetStrategyNone}
		if err := stB.CreateUserGroup(ctx, grpB); err != nil {
			t.Fatalf("CreateUserGroup: %v", err)
		}

		failGroupRec := doReq(t, srvB, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template": "public_nginx_stream_sni",
			"machine": map[string]any{
				"name":      "rollback-late",
				"region":    "FR",
				"public_ip": "198.51.100.88",
			},
			"domain": "fr.example.com",
			"cert": map[string]any{
				"acme_provider": "self_signed",
				"domains":       []string{"fr.example.com"},
				"issue_now":     true,
			},
			"group_ids": []string{grpB.ID},
		}, authB)
		if failGroupRec.Code != http.StatusInternalServerError {
			t.Fatalf("SetGroupNodes failure status = %d, want 500: %s", failGroupRec.Code, failGroupRec.Body.String())
		}

		machinesB, _ := stB.ListMachines(ctx)
		certsB, _ := stB.ListCertificates(ctx)
		inbsB, _ := stB.ListInbounds(ctx)
		nginxsB, _ := stB.ListNginxConfigs(ctx)
		nodesB, _ := stB.ListNodes(ctx)
		if len(machinesB) != 0 || len(certsB) != 0 || len(inbsB) != 0 || len(nginxsB) != 0 || len(nodesB) != 0 {
			t.Fatalf("incomplete rollback: machines=%d certs=%d inbounds=%d nginx=%d nodes=%d",
				len(machinesB), len(certsB), len(inbsB), len(nginxsB), len(nodesB))
		}
	})

	t.Run("nat_reverse_landing_wireguard_outbound_route_and_existing_machine_no_token", func(t *testing.T) {
		srv, st, hub, token := newWizardTestEnv(t, nil, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		// Create Entry (public) and pre-existing Target (nat_reverse).
		entryRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/machines", map[string]any{
			"name":          "entry-wg",
			"region":        "JP",
			"public_ip":     "203.0.113.90",
			"network_mode":  "public",
			"edge_443_mode": "singbox_direct",
		}, authHdr)
		if entryRec.Code != http.StatusCreated {
			t.Fatalf("create entry = %d: %s", entryRec.Code, entryRec.Body.String())
		}
		var entryMach domain.Machine
		_ = json.Unmarshal(entryRec.Body.Bytes(), &entryMach)

		entryInbRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/inbounds", map[string]any{
			"machine_id":  entryMach.ID,
			"tag":         "entry-front",
			"protocol":    "vless",
			"listen":      "0.0.0.0",
			"listen_port": 443,
			"tls_mode":    "none",
		}, authHdr)
		if entryInbRec.Code != http.StatusCreated {
			t.Fatalf("create entry inbound = %d: %s", entryInbRec.Code, entryInbRec.Body.String())
		}
		var entryInb domain.Inbound
		_ = json.Unmarshal(entryInbRec.Body.Bytes(), &entryInb)

		targetRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/machines", map[string]any{
			"name":         "nat-existing",
			"region":       "CN",
			"network_mode": "nat_reverse",
		}, authHdr)
		if targetRec.Code != http.StatusCreated {
			t.Fatalf("create target = %d: %s", targetRec.Code, targetRec.Body.String())
		}
		var targetMach domain.Machine
		_ = json.Unmarshal(targetRec.Body.Bytes(), &targetMach)

		// Also verify DNS IPv4/IPv6 mismatch rejection in preview.
		credRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/credentials", map[string]any{
			"name":          "CF-DNS",
			"provider_type": "cloudflare",
			"secret":        map[string]string{"api_token": "cf-secret-tok"},
		}, authHdr)
		var credResp struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(credRec.Body.Bytes(), &credResp)

		badDNSRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/preview", map[string]any{
			"template":  "public_singbox_direct",
			"machine":   map[string]any{"name": "dns-bad", "public_ip": "198.51.100.1"},
			"domain":    "bad.example.com",
			"dns":       map[string]any{"enabled": true, "access_id": credResp.ID, "record_type": "AAAA", "value": "198.51.100.1"},
			"protocols": map[string]any{"vless_reality": map[string]any{"enabled": true}},
		}, authHdr)
		if badDNSRec.Code != http.StatusBadRequest {
			t.Fatalf("AAAA with IPv4 = %d, want 400: %s", badDNSRec.Code, badDNSRec.Body.String())
		}

		// Provision reusing existing targetMach via WireGuard + outbound_route.
		vEntryBefore := getMachineDesiredVersion(t, srv, authHdr, entryMach.ID)
		vTargetBefore := getMachineDesiredVersion(t, srv, authHdr, targetMach.ID)

		provRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"machine_id":       targetMach.ID,
			"entry_machine_id": entryMach.ID,
			"tunnel": map[string]any{
				"name":                  "wg-nat-1",
				"transport":             "wireguard",
				"entry_listen_endpoint": "wg://203.0.113.90:51820",
				"entry_local_port":      18555,
			},
			"entry_forward": map[string]any{
				"mode":             "outbound_route",
				"public_port":      443,
				"outbound_tag":     "to-nat-1",
				"entry_inbound_id": entryInb.ID,
			},
		}, authHdr)
		if provRec.Code != http.StatusCreated {
			t.Fatalf("provision wg outbound_route = %d: %s", provRec.Code, provRec.Body.String())
		}
		assertWizardNoSecrets(t, provRec.Body.String(), "cf-secret-tok")

		var provResp wizardProvisionResponse
		_ = json.Unmarshal(provRec.Body.Bytes(), &provResp)
		if provResp.MachineIsNew || provResp.MachineToken != "" || provResp.InstallCommand != "" {
			t.Fatalf("reused machine must not return machine_token/install_command: %+v", provResp)
		}
		if len(provResp.Outbounds) != 1 || len(provResp.RouteRules) != 1 {
			t.Fatalf("expected 1 outbound and 1 route rule, got outbounds=%d rules=%d", len(provResp.Outbounds), len(provResp.RouteRules))
		}
		if getMachineDesiredVersion(t, srv, authHdr, entryMach.ID) <= vEntryBefore {
			t.Fatalf("expected entry desired_version bump")
		}
		if getMachineDesiredVersion(t, srv, authHdr, targetMach.ID) <= vTargetBefore {
			t.Fatalf("expected target desired_version bump")
		}

		if _, err := hub.CompileDesiredState(ctx, entryMach.ID); err != nil {
			t.Fatalf("Hub.CompileDesiredState(entry wg) failed: %v", err)
		}
		if _, err := hub.CompileDesiredState(ctx, targetMach.ID); err != nil {
			t.Fatalf("Hub.CompileDesiredState(target wg) failed: %v", err)
		}
		outs, _ := st.ListOutboundsByMachine(ctx, entryMach.ID)
		if len(outs) != 1 || outs[0].Tag != "to-nat-1" {
			t.Fatalf("unexpected entry outbounds: %+v", outs)
		}
	})
}
