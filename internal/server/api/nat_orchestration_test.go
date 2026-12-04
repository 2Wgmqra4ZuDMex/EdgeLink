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

type failingNATStore struct {
	domain.Store
	failCreateInbound       bool
	failUpdateInbound       bool
	failCreateReverseTunnel bool
	failCreateOutbound      bool
	failCreateRouteRule     bool
}

func (f *failingNATStore) CreateInbound(ctx context.Context, in *domain.Inbound) error {
	if f.failCreateInbound {
		return errors.New("simulated CreateInbound failure")
	}
	return f.Store.CreateInbound(ctx, in)
}

func (f *failingNATStore) UpdateInbound(ctx context.Context, in *domain.Inbound) error {
	if f.failUpdateInbound {
		return errors.New("simulated UpdateInbound failure")
	}
	return f.Store.UpdateInbound(ctx, in)
}

func (f *failingNATStore) CreateReverseTunnel(ctx context.Context, tun *domain.ReverseTunnel) error {
	if f.failCreateReverseTunnel {
		return errors.New("simulated CreateReverseTunnel failure")
	}
	return f.Store.CreateReverseTunnel(ctx, tun)
}

func (f *failingNATStore) CreateOutbound(ctx context.Context, out *domain.Outbound) error {
	if f.failCreateOutbound {
		return errors.New("simulated CreateOutbound failure")
	}
	return f.Store.CreateOutbound(ctx, out)
}

func (f *failingNATStore) CreateRouteRule(ctx context.Context, r *domain.RouteRule) error {
	if f.failCreateRouteRule {
		return errors.New("simulated CreateRouteRule failure")
	}
	return f.Store.CreateRouteRule(ctx, r)
}

func newNATTestEnv(t *testing.T, storeWrap func(domain.Store) domain.Store) (*Server, *sqlite.Store, *cluster.Hub, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "nat_orchestration_test.db")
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

	masterKey, err := crypto.DeriveKey("test-nat-orchestration-secret")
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
		AdminPath:   "/el-natx",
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

func createNATTestMachine(t *testing.T, srv *Server, authHdr map[string]string, name, publicIP, netMode string) domain.Machine {
	t.Helper()
	rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/machines", map[string]any{
		"name":         name,
		"region":       "US",
		"public_ip":    publicIP,
		"network_mode": netMode,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create machine %s = %d: %s", name, rec.Code, rec.Body.String())
	}
	var m domain.Machine
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("unmarshal machine %s: %v", name, err)
	}
	return m
}

func createNATTestCert(t *testing.T, st *sqlite.Store, domains []string, acmeProvider string) string {
	t.Helper()
	c := &domain.Certificate{
		Domains:      domains,
		ACMEProvider: acmeProvider,
		Status:       "active",
	}
	if err := st.CreateCertificate(context.Background(), c); err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return c.ID
}

func TestNATOrchestration_AutoProvisionAllProtocols(t *testing.T) {
	srv, st, hub, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()

	entry := createNATTestMachine(t, srv, authHdr, "Dallas-Edge", "203.0.113.11", "public")
	target := createNATTestMachine(t, srv, authHdr, "Home-NAT", "", "nat_reverse")
	certID := createNATTestCert(t, st, []string{"edge.example.com"}, "cloudflare")

	// Create an active user + group + node so stats.users is populated and we can prove relay_users stays excluded.
	grpRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/user-groups", map[string]any{
		"name": "nat-users",
	}, authHdr)
	if grpRec.Code != http.StatusCreated {
		t.Fatalf("create group = %d: %s", grpRec.Code, grpRec.Body.String())
	}
	var grp domain.UserGroup
	_ = json.Unmarshal(grpRec.Body.Bytes(), &grp)

	userRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/users", map[string]any{
		"username": "alice",
		"group_id": grp.ID,
		"status":   "active",
	}, authHdr)
	if userRec.Code != http.StatusCreated {
		t.Fatalf("create user = %d: %s", userRec.Code, userRec.Body.String())
	}

	type tc struct {
		name              string
		innerProtocol     string // empty tests default -> vless
		expectedProto     domain.InboundProtocol
		expectedOutType   domain.OutboundType
		expectedTLSMode   domain.TLSMode
		transport         domain.TunnelTransport
		endpoint          string
		certID            *string
		expectedProtocols []string
	}

	cases := []tc{
		{
			name:              "default-vless",
			innerProtocol:     "",
			expectedProto:     domain.ProtocolVLESS,
			expectedOutType:   domain.OutboundTypeVLESS,
			expectedTLSMode:   domain.TLSModeNone,
			transport:         domain.TunnelTransportWireGuard,
			endpoint:          "203.0.113.11:51820",
			expectedProtocols: []string{"tcp"},
		},
		{
			name:              "hysteria2-quic",
			innerProtocol:     "hysteria2",
			expectedProto:     domain.ProtocolHysteria2,
			expectedOutType:   domain.OutboundTypeHysteria2,
			expectedTLSMode:   domain.TLSModeACMECert,
			transport:         domain.TunnelTransportQUICMux,
			endpoint:          "quic://edge.example.com:29443",
			certID:            &certID,
			expectedProtocols: []string{"udp"},
		},
		{
			name:              "trojan-wss",
			innerProtocol:     "trojan",
			expectedProto:     domain.ProtocolTrojan,
			expectedOutType:   domain.OutboundTypeTrojan,
			expectedTLSMode:   domain.TLSModeNone,
			transport:         domain.TunnelTransportWSSYamux,
			endpoint:          "wss://edge.example.com:28443/trojan-tun",
			certID:            &certID,
			expectedProtocols: []string{"tcp"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			payload := map[string]any{
				"name":                       "tun-" + c.name,
				"entry_machine_id":           entry.ID,
				"target_machine_id":          target.ID,
				"transport":                  c.transport,
				"entry_listen_endpoint":      c.endpoint,
				"entry_local_port":           0,
				"auto_create_target_inbound": true,
				"auto_create_entry_outbound": true,
			}
			if c.innerProtocol != "" {
				payload["inner_protocol"] = c.innerProtocol
			}
			if c.certID != nil {
				payload["certificate_id"] = *c.certID
			}

			rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", payload, authHdr)
			if rec.Code != http.StatusCreated {
				t.Fatalf("POST reverse-tunnels (%s) = %d: %s", c.name, rec.Code, rec.Body.String())
			}
			assertNoSecretLeak(t, rec.Body.String())

			var resp reverseTunnelCreateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			if resp.EntryLocalPort == 0 {
				t.Fatalf("expected auto-allocated entry_local_port, got 0")
			}
			if resp.TargetInbound == nil {
				t.Fatalf("expected target_inbound in response")
			}
			if resp.TargetInbound.Listen != "127.0.0.1" {
				t.Fatalf("target_inbound listen = %q, want 127.0.0.1", resp.TargetInbound.Listen)
			}
			if resp.TargetInbound.Protocol != c.expectedProto {
				t.Fatalf("target_inbound protocol = %q, want %q", resp.TargetInbound.Protocol, c.expectedProto)
			}
			if resp.TargetInbound.TLSMode != c.expectedTLSMode {
				t.Fatalf("target_inbound tls_mode = %q, want %q", resp.TargetInbound.TLSMode, c.expectedTLSMode)
			}
			if resp.TargetInbound.CertificateID != nil {
				t.Fatalf("target_inbound certificate_id = %v, want nil", *resp.TargetInbound.CertificateID)
			}
			if resp.EntryOutbound == nil {
				t.Fatalf("expected entry_outbound in response")
			}
			if resp.EntryOutbound.Type != c.expectedOutType {
				t.Fatalf("entry_outbound type = %q, want %q", resp.EntryOutbound.Type, c.expectedOutType)
			}

			var outSettings map[string]any
			if err := json.Unmarshal([]byte(resp.EntryOutbound.SettingsJSON), &outSettings); err != nil {
				t.Fatalf("unmarshal entry_outbound settings: %v", err)
			}
			if outSettings["server"] != "127.0.0.1" {
				t.Fatalf("entry_outbound server = %v, want 127.0.0.1", outSettings["server"])
			}
			if int(outSettings["server_port"].(float64)) != resp.EntryLocalPort {
				t.Fatalf("entry_outbound server_port = %v, want %d", outSettings["server_port"], resp.EntryLocalPort)
			}
			if c.expectedProto == domain.ProtocolHysteria2 {
				tlsCfg, _ := outSettings["tls"].(map[string]any)
				if tlsCfg == nil || tlsCfg["enabled"] != true || tlsCfg["insecure"] != true {
					t.Fatalf("hysteria2 entry_outbound tls = %#v, want enabled+insecure", tlsCfg)
				}
				alpn, _ := tlsCfg["alpn"].([]any)
				if len(alpn) != 1 || alpn[0] != "h3" {
					t.Fatalf("hysteria2 entry_outbound alpn = %#v, want [h3]", alpn)
				}
			} else if _, hasTLS := outSettings["tls"]; hasTLS {
				t.Fatalf("%s loopback entry_outbound should omit tls block, got %#v", c.expectedProto, outSettings["tls"])
			}

			// Bind target inbound to group so Alice is active on it; relay_users must still NOT appear in stats.users.
			bindRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/nodes", map[string]any{
				"name":             "node-" + c.name,
				"inbound_id":       resp.TargetInbound.ID,
				"entry_machine_id": entry.ID,
				"server_addr":      "203.0.113.11",
				"server_port":      443,
			}, authHdr)
			if bindRec.Code != http.StatusCreated {
				t.Fatalf("create node = %d: %s", bindRec.Code, bindRec.Body.String())
			}
			var node domain.Node
			_ = json.Unmarshal(bindRec.Body.Bytes(), &node)
			existingNodes, _ := st.ListNodesForGroup(ctx, grp.ID)
			nodeIDs := make([]string, 0, len(existingNodes)+1)
			for _, n := range existingNodes {
				nodeIDs = append(nodeIDs, n.ID)
			}
			nodeIDs = append(nodeIDs, node.ID)
			if err := st.SetGroupNodes(ctx, grp.ID, nodeIDs); err != nil {
				t.Fatalf("SetGroupNodes: %v", err)
			}

			entryDesired, err := hub.CompileDesiredState(ctx, entry.ID)
			if err != nil {
				t.Fatalf("CompileDesiredState(entry): %v", err)
			}
			targetDesired, err := hub.CompileDesiredState(ctx, target.ID)
			if err != nil {
				t.Fatalf("CompileDesiredState(target): %v", err)
			}

			if c.transport != domain.TunnelTransportWireGuard {
				var foundTun bool
				for _, dt := range targetDesired.Tunnels {
					if dt.ID == resp.ID {
						foundTun = true
						if strings.Join(dt.Protocols, ",") != strings.Join(c.expectedProtocols, ",") {
							t.Fatalf("compiled tunnel protocols = %v, want %v", dt.Protocols, c.expectedProtocols)
						}
					}
				}
				if !foundTun {
					t.Fatalf("tunnel %s missing from target DesiredTunnels", resp.ID)
				}
			}
			if entryDesired.Singbox == nil || targetDesired.Singbox == nil {
				t.Fatalf("expected non-nil sing-box desired state")
			}
			if c.transport == domain.TunnelTransportWireGuard && !strings.Contains(string(targetDesired.Singbox.ConfigJSON), `"wireguard"`) {
				t.Fatalf("expected wireguard endpoint in target sing-box config: %s", string(targetDesired.Singbox.ConfigJSON))
			}

			var sbDoc struct {
				Inbounds     []map[string]any `json:"inbounds"`
				Experimental struct {
					V2RayAPI struct {
						Stats struct {
							Users []string `json:"users"`
						} `json:"stats"`
					} `json:"v2ray_api"`
				} `json:"experimental"`
			}
			if err := json.Unmarshal([]byte(targetDesired.Singbox.ConfigJSON), &sbDoc); err != nil {
				t.Fatalf("unmarshal target sing-box config: %v", err)
			}
			for _, statsUser := range sbDoc.Experimental.V2RayAPI.Stats.Users {
				if strings.Contains(statsUser, "relay-") {
					t.Fatalf("relay user %q leaked into experimental.v2ray_api.stats.users", statsUser)
				}
			}
			var foundRelayInInbound bool
			for _, inb := range sbDoc.Inbounds {
				if inb["tag"] != resp.TargetInbound.Tag {
					continue
				}
				users, _ := inb["users"].([]any)
				for _, u := range users {
					um, _ := u.(map[string]any)
					if name, _ := um["name"].(string); strings.HasPrefix(name, "relay-") {
						foundRelayInInbound = true
					}
				}
			}
			if !foundRelayInInbound {
				t.Fatalf("expected relay-* user in compiled target inbound %q", resp.TargetInbound.Tag)
			}
		})
	}

	// Test reusing an existing target_inbound_id with auto_create_entry_outbound=true.
	existingInbRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":  target.ID,
		"tag":         "reused-vless-rx",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 24443,
		"tls_mode":    "none",
	}, authHdr)
	if existingInbRec.Code != http.StatusCreated {
		t.Fatalf("create existing target inbound = %d: %s", existingInbRec.Code, existingInbRec.Body.String())
	}
	var existingInb domain.Inbound
	_ = json.Unmarshal(existingInbRec.Body.Bytes(), &existingInb)

	reuseRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "tun-reused",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "203.0.113.11:51821",
		"entry_local_port":           0,
		"target_inbound_id":          existingInb.ID,
		"auto_create_target_inbound": false,
		"auto_create_entry_outbound": true,
		"entry_outbound_tag":         "reused-nat-vless",
	}, authHdr)
	if reuseRec.Code != http.StatusCreated {
		t.Fatalf("POST reverse-tunnels reuse = %d: %s", reuseRec.Code, reuseRec.Body.String())
	}
	assertNoSecretLeak(t, reuseRec.Body.String())
	var reuseResp reverseTunnelCreateResponse
	_ = json.Unmarshal(reuseRec.Body.Bytes(), &reuseResp)
	if reuseResp.EntryOutbound == nil || reuseResp.EntryOutbound.Tag != "reused-nat-vless" {
		t.Fatalf("unexpected reuse entry_outbound: %#v", reuseResp.EntryOutbound)
	}
	if _, err := hub.CompileDesiredState(ctx, target.ID); err != nil {
		t.Fatalf("CompileDesiredState(target after reuse): %v", err)
	}
	if _, err := hub.CompileDesiredState(ctx, entry.ID); err != nil {
		t.Fatalf("CompileDesiredState(entry after reuse): %v", err)
	}
}

func TestNATOrchestration_ReservedMachineNameUsesDefaultOutboundTag(t *testing.T) {
	srv, _, _, token := newNATTestEnv(t, nil)
	auth := map[string]string{"Authorization": "Bearer " + token}
	entry := createNATTestMachine(t, srv, auth, "Entry", "198.51.100.20", "public")
	target := createNATTestMachine(t, srv, auth, "@builtin/landing", "", "nat_reverse")
	path := srv.AdminPath() + "/api/reverse-tunnels"
	req := map[string]any{
		"name": "reserved-machine", "entry_machine_id": entry.ID, "target_machine_id": target.ID,
		"transport": "wireguard", "entry_listen_endpoint": "198.51.100.20:51820", "inner_protocol": "vless",
		"auto_create_target_inbound": true, "auto_create_entry_outbound": true,
	}
	t.Run("explicit_reserved_tag", func(t *testing.T) {
		req["entry_outbound_tag"] = "@builtin/x"
		defer delete(req, "entry_outbound_tag")
		r := doReq(t, srv, http.MethodPost, path, req, auth)
		if r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "这是系统保留名") {
			t.Fatalf("explicit reserved tag = %d %s, want 400 with a reserved-name error", r.Code, r.Body.String())
		}
	})
	t.Run("automatic_tag", func(t *testing.T) {
		r := doReq(t, srv, http.MethodPost, path, req, auth)
		if r.Code != http.StatusCreated {
			t.Fatalf("automatic tag = %d %s, want 201", r.Code, r.Body.String())
		}
		var created reverseTunnelCreateResponse
		if err := json.Unmarshal(r.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		if created.EntryOutbound == nil || created.EntryOutbound.Tag != "nat-vless" {
			t.Fatalf("entry outbound = %+v, want the default tag nat-vless", created.EntryOutbound)
		}
	})
}

func TestNATOrchestration_MultiTunnelCoexistence(t *testing.T) {
	srv, st, hub, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()

	entry := createNATTestMachine(t, srv, authHdr, "Tokyo-Entry", "198.51.100.20", "public")
	target := createNATTestMachine(t, srv, authHdr, "China-Mobile", "", "nat_reverse")
	certID := createNATTestCert(t, st, []string{"edge.example.com"}, "cloudflare")

	// Seed Nginx 443 site on Entry + occupy 18443 on Entry and 10443 on Target.
	nginxRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/nginx-configs", map[string]any{
		"machine_id":     entry.ID,
		"name":           "main-https",
		"kind":           "http_site",
		"domains":        []string{"edge.example.com"},
		"listen_ports":   []int{443},
		"certificate_id": certID,
		"template_id":    "http_proxy_transport",
		"template_vars": map[string]any{
			"routes": []map[string]any{
				{"transport": "ws", "path": "/existing-ws", "backend": "127.0.0.1:19999"},
			},
		},
	}, authHdr)
	if nginxRec.Code != http.StatusCreated {
		t.Fatalf("create nginx config = %d: %s", nginxRec.Code, nginxRec.Body.String())
	}

	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":  entry.ID,
		"tag":         "entry-occupied-18443",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 18443,
		"tls_mode":    "none",
	}, authHdr); rec.Code != http.StatusCreated {
		t.Fatalf("occupy 18443 on entry = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":  target.ID,
		"tag":         "target-occupied-10443",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 10443,
		"tls_mode":    "none",
	}, authHdr); rec.Code != http.StatusCreated {
		t.Fatalf("occupy 10443 on target = %d: %s", rec.Code, rec.Body.String())
	}

	// Tunnel 1: wss_yamux behind Nginx 443 + vless (use 127.0.0.1:18445 for entry_bind_addr to verify skip).
	rec1 := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "wss-vless",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wss_yamux",
		"entry_listen_endpoint":      "wss://edge.example.com/tun-vless",
		"entry_bind_addr":            "127.0.0.1:18445",
		"entry_local_port":           0,
		"certificate_id":             certID,
		"inner_protocol":             "vless",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("tunnel 1 = %d: %s", rec1.Code, rec1.Body.String())
	}
	var resp1 reverseTunnelCreateResponse
	_ = json.Unmarshal(rec1.Body.Bytes(), &resp1)

	// Tunnel 2: quic_mux + hysteria2.
	rec2 := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "quic-hy2",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "quic_mux",
		"entry_listen_endpoint":      "quic://edge.example.com:29443",
		"entry_local_port":           0,
		"certificate_id":             certID,
		"inner_protocol":             "hysteria2",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("tunnel 2 = %d: %s", rec2.Code, rec2.Body.String())
	}
	var resp2 reverseTunnelCreateResponse
	_ = json.Unmarshal(rec2.Body.Bytes(), &resp2)

	// Tunnel 3: second vless tunnel to verify outbound tag deduplication.
	rec3 := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "wss-vless-2",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wss_yamux",
		"entry_listen_endpoint":      "wss://edge.example.com/tun-vless-2",
		"entry_bind_addr":            "127.0.0.1:28444",
		"entry_local_port":           0,
		"certificate_id":             certID,
		"inner_protocol":             "vless",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr)
	if rec3.Code != http.StatusCreated {
		t.Fatalf("tunnel 3 = %d: %s", rec3.Code, rec3.Body.String())
	}
	var resp3 reverseTunnelCreateResponse
	_ = json.Unmarshal(rec3.Body.Bytes(), &resp3)

	if resp1.EntryOutbound.Tag != "China-Mobile-vless" {
		t.Fatalf("tunnel 1 outbound tag = %q, want China-Mobile-vless", resp1.EntryOutbound.Tag)
	}
	if resp2.EntryOutbound.Tag != "China-Mobile-hy2" {
		t.Fatalf("tunnel 2 outbound tag = %q, want China-Mobile-hy2", resp2.EntryOutbound.Tag)
	}
	if resp3.EntryOutbound.Tag != "China-Mobile-vless-2" {
		t.Fatalf("tunnel 3 outbound tag = %q, want China-Mobile-vless-2", resp3.EntryOutbound.Tag)
	}

	entryPorts := map[int]bool{
		resp1.EntryLocalPort: true,
		resp2.EntryLocalPort: true,
		resp3.EntryLocalPort: true,
	}
	if len(entryPorts) != 3 {
		t.Fatalf("expected 3 distinct entry_local_ports, got %d, %d, %d", resp1.EntryLocalPort, resp2.EntryLocalPort, resp3.EntryLocalPort)
	}
	for p := range entryPorts {
		if p == 10085 || p == 18443 || p == 18445 || p == 28444 {
			t.Fatalf("entry_local_port collided with forbidden/occupied port %d", p)
		}
	}

	targetPorts := map[int]bool{
		resp1.TargetInbound.ListenPort: true,
		resp2.TargetInbound.ListenPort: true,
		resp3.TargetInbound.ListenPort: true,
	}
	if len(targetPorts) != 3 {
		t.Fatalf("expected 3 distinct target listen ports, got %d, %d, %d",
			resp1.TargetInbound.ListenPort, resp2.TargetInbound.ListenPort, resp3.TargetInbound.ListenPort)
	}
	for p := range targetPorts {
		if p == 10085 || p == 10443 {
			t.Fatalf("target listen_port collided with forbidden/occupied port %d", p)
		}
	}

	if _, err := hub.CompileDesiredState(ctx, entry.ID); err != nil {
		t.Fatalf("CompileDesiredState(entry): %v", err)
	}
	if _, err := hub.CompileDesiredState(ctx, target.ID); err != nil {
		t.Fatalf("CompileDesiredState(target): %v", err)
	}
}

func TestNATOrchestration_ValidationAndAtomicRollback(t *testing.T) {
	var fs *failingNATStore
	srv, st, _, token := newNATTestEnv(t, func(base domain.Store) domain.Store {
		fs = &failingNATStore{Store: base}
		return fs
	})
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()

	entry := createNATTestMachine(t, srv, authHdr, "Entry-Guard", "198.51.100.30", "public")
	target := createNATTestMachine(t, srv, authHdr, "NAT-Guard", "", "nat_reverse")
	certID := createNATTestCert(t, st, []string{"guard.example.com"}, "cloudflare")

	// Seed Nginx site + an existing outbound + a disabled inbound + an enabled inbound.
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/nginx-configs", map[string]any{
		"machine_id":     entry.ID,
		"name":           "guard-https",
		"kind":           "http_site",
		"domains":        []string{"guard.example.com"},
		"listen_ports":   []int{443},
		"certificate_id": certID,
		"template_id":    "http_proxy_transport",
		"template_vars": map[string]any{
			"routes": []map[string]any{
				{"transport": "ws", "path": "/existing-ws", "backend": "127.0.0.1:19999"},
			},
		},
	}, authHdr); rec.Code != http.StatusCreated {
		t.Fatalf("seed nginx = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/outbounds", map[string]any{
		"machine_id":    entry.ID,
		"tag":           "taken-out",
		"type":          "socks",
		"settings_json": `{"server":"127.0.0.1","server_port":1080}`,
	}, authHdr); rec.Code != http.StatusCreated {
		t.Fatalf("seed outbound = %d: %s", rec.Code, rec.Body.String())
	}

	disabledRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":  target.ID,
		"tag":         "disabled-rx",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 15443,
		"tls_mode":    "none",
		"enabled":     false,
	}, authHdr)
	if disabledRec.Code != http.StatusCreated {
		t.Fatalf("seed disabled inbound = %d: %s", disabledRec.Code, disabledRec.Body.String())
	}
	var disabledInb domain.Inbound
	_ = json.Unmarshal(disabledRec.Body.Bytes(), &disabledInb)

	reusedRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":  target.ID,
		"tag":         "enabled-rx",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 15444,
		"tls_mode":    "none",
	}, authHdr)
	if reusedRec.Code != http.StatusCreated {
		t.Fatalf("seed enabled inbound = %d: %s", reusedRec.Code, reusedRec.Body.String())
	}
	var reusedInb domain.Inbound
	_ = json.Unmarshal(reusedRec.Body.Bytes(), &reusedInb)

	// 1. Duplicate explicit entry_outbound_tag -> 409.
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "dup-tag",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "198.51.100.30:51820",
		"entry_local_port":           0,
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
		"entry_outbound_tag":         "taken-out",
	}, authHdr); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate entry_outbound_tag = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// 2. Reserved entry_outbound_tag -> 400.
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "reserved-tag",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "198.51.100.30:51820",
		"entry_local_port":           0,
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
		"entry_outbound_tag":         "direct",
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("reserved entry_outbound_tag = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// 3. auto_create_target_inbound=true with non-empty target_inbound_id -> 400.
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "both-target",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "198.51.100.30:51820",
		"target_inbound_id":          reusedInb.ID,
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("auto_create_target_inbound + target_inbound_id = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// 4. Invalid inner_protocol -> 400.
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "bad-proto",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "198.51.100.30:51820",
		"auto_create_target_inbound": true,
		"inner_protocol":             "shadowsocks",
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid inner_protocol = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// 5. Reusing disabled target_inbound_id with auto_create_entry_outbound=true -> 400.
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "disabled-rx-tun",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "198.51.100.30:51820",
		"target_inbound_id":          disabledInb.ID,
		"auto_create_entry_outbound": true,
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("disabled target_inbound_id + auto_create_entry_outbound = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// 6. Dry-run failure (Nginx path /existing-ws collision) -> 409, zero orphaned rows.
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "nginx-conflict",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wss_yamux",
		"entry_listen_endpoint":      "wss://guard.example.com/existing-ws",
		"entry_bind_addr":            "127.0.0.1:28443",
		"certificate_id":             certID,
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr); rec.Code != http.StatusConflict {
		t.Fatalf("nginx collision dry-run = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// 7. Mid-flight CreateReverseTunnel failure rolls back auto-created target inbound.
	fs.failCreateReverseTunnel = true
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "fail-create-tun",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "198.51.100.30:51820",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr); rec.Code < 400 {
		t.Fatalf("failCreateReverseTunnel = %d, want error", rec.Code)
	}
	fs.failCreateReverseTunnel = false

	// 8. Mid-flight CreateOutbound failure rolls back both reverse tunnel AND auto-created target inbound.
	fs.failCreateOutbound = true
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "fail-create-out",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "198.51.100.30:51820",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr); rec.Code < 400 {
		t.Fatalf("failCreateOutbound (auto) = %d, want error", rec.Code)
	}

	// 9. Mid-flight CreateOutbound failure while reusing existing inbound restores relay_users cleanly.
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "fail-create-out-reuse",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "198.51.100.30:51820",
		"target_inbound_id":          reusedInb.ID,
		"auto_create_entry_outbound": true,
	}, authHdr); rec.Code < 400 {
		t.Fatalf("failCreateOutbound (reuse) = %d, want error", rec.Code)
	}
	fs.failCreateOutbound = false

	targetInbs, _ := st.ListInboundsByMachine(ctx, target.ID)
	if len(targetInbs) != 2 {
		t.Fatalf("target inbounds count = %d, want 2 (no orphans)", len(targetInbs))
	}
	reloadedReused, err := st.GetInbound(ctx, reusedInb.ID)
	if err != nil {
		t.Fatalf("GetInbound(reusedInb): %v", err)
	}
	if strings.Contains(reloadedReused.SettingsJSON, "relay_users") {
		t.Fatalf("expected reused inbound relay_users to be rolled back, got %s", reloadedReused.SettingsJSON)
	}
	tunnels, _ := st.ListReverseTunnels(ctx)
	if len(tunnels) != 0 {
		t.Fatalf("tunnels count = %d, want 0", len(tunnels))
	}
	outs, _ := st.ListOutboundsByMachine(ctx, entry.ID)
	if len(outs) != 1 || outs[0].Tag != "taken-out" {
		t.Fatalf("entry outbounds = %#v, want only seeded taken-out", outs)
	}
}

func TestNATOrchestration_AtomicInboundWithRoute(t *testing.T) {
	var fs *failingNATStore
	srv, st, hub, token := newNATTestEnv(t, func(base domain.Store) domain.Store {
		fs = &failingNATStore{Store: base}
		return fs
	})
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()

	entry := createNATTestMachine(t, srv, authHdr, "Entry-Inb", "203.0.113.50", "public")
	target := createNATTestMachine(t, srv, authHdr, "NAT-Inb", "", "nat_reverse")

	// Provision a NAT tunnel + Entry outbound first.
	tunRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "tun-for-inb",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "203.0.113.50:51820",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr)
	if tunRec.Code != http.StatusCreated {
		t.Fatalf("create tunnel = %d: %s", tunRec.Code, tunRec.Body.String())
	}
	var tunResp reverseTunnelCreateResponse
	_ = json.Unmarshal(tunRec.Body.Bytes(), &tunResp)

	// Seed a disabled outbound to verify rejection.
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/outbounds", map[string]any{
		"machine_id":    entry.ID,
		"tag":           "disabled-out",
		"type":          "socks",
		"settings_json": `{"server":"127.0.0.1","server_port":1080}`,
		"enabled":       false,
	}, authHdr); rec.Code != http.StatusCreated {
		t.Fatalf("seed disabled outbound = %d: %s", rec.Code, rec.Body.String())
	}

	// 1. Atomic inbound + "direct" outbound (default priority 100).
	vBefore := getMachineDesiredVersion(t, srv, authHdr, entry.ID)
	directRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":         entry.ID,
		"tag":                "in-direct",
		"protocol":           "vless",
		"listen":             "0.0.0.0",
		"listen_port":        1443,
		"tls_mode":           "none",
		"route_outbound_tag": "direct",
	}, authHdr)
	if directRec.Code != http.StatusCreated {
		t.Fatalf("POST inbound+direct = %d: %s", directRec.Code, directRec.Body.String())
	}
	assertNoSecretLeak(t, directRec.Body.String())
	var directResp inboundCreateResponse
	_ = json.Unmarshal(directRec.Body.Bytes(), &directResp)
	if directResp.RouteRule == nil || directResp.RouteRule.OutboundTag != "direct" || directResp.RouteRule.Priority != 100 {
		t.Fatalf("unexpected direct route_rule: %#v", directResp.RouteRule)
	}
	if directResp.RouteRule.MatchJSON != `{"inbound":["in-direct"]}` {
		t.Fatalf("match_json = %s, want {\"inbound\":[\"in-direct\"]}", directResp.RouteRule.MatchJSON)
	}
	vAfter := getMachineDesiredVersion(t, srv, authHdr, entry.ID)
	if vAfter != vBefore+1 {
		t.Fatalf("desired_version = %d, want %d (single bump)", vAfter, vBefore+1)
	}

	// 2. Atomic inbound + tunnel outbound with explicit priority.
	tunInbRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":         entry.ID,
		"tag":                "in-nat-exit",
		"protocol":           "trojan",
		"listen":             "0.0.0.0",
		"listen_port":        2443,
		"tls_mode":           "none",
		"route_outbound_tag": tunResp.EntryOutbound.Tag,
		"route_priority":     10,
	}, authHdr)
	if tunInbRec.Code != http.StatusCreated {
		t.Fatalf("POST inbound+tunnel = %d: %s", tunInbRec.Code, tunInbRec.Body.String())
	}
	var tunInbResp inboundCreateResponse
	_ = json.Unmarshal(tunInbRec.Body.Bytes(), &tunInbResp)
	if tunInbResp.RouteRule == nil || tunInbResp.RouteRule.OutboundTag != tunResp.EntryOutbound.Tag || tunInbResp.RouteRule.Priority != 10 {
		t.Fatalf("unexpected tunnel route_rule: %#v", tunInbResp.RouteRule)
	}

	desired, err := hub.CompileDesiredState(ctx, entry.ID)
	if err != nil {
		t.Fatalf("CompileDesiredState(entry): %v", err)
	}
	if !strings.Contains(string(desired.Singbox.ConfigJSON), `"in-nat-exit"`) || !strings.Contains(string(desired.Singbox.ConfigJSON), tunResp.EntryOutbound.Tag) {
		t.Fatalf("compiled config missing atomic route rule: %s", desired.Singbox.ConfigJSON)
	}

	// 3. Invalid route_priority, unknown route_outbound_tag, disabled route_outbound_tag -> 400 + 0 new rows.
	inbBeforeCount := func() int {
		list, _ := st.ListInboundsByMachine(ctx, entry.ID)
		return len(list)
	}()
	rulesBeforeCount := func() int {
		list, _ := st.ListRouteRulesByMachine(ctx, entry.ID)
		return len(list)
	}()

	for _, bad := range []map[string]any{
		{
			"machine_id":         entry.ID,
			"tag":                "bad-prio",
			"protocol":           "vless",
			"listen_port":        3443,
			"tls_mode":           "none",
			"route_outbound_tag": "direct",
			"route_priority":     -1,
		},
		{
			"machine_id":         entry.ID,
			"tag":                "bad-unknown-out",
			"protocol":           "vless",
			"listen_port":        3444,
			"tls_mode":           "none",
			"route_outbound_tag": "does-not-exist",
		},
		{
			"machine_id":         entry.ID,
			"tag":                "bad-disabled-out",
			"protocol":           "vless",
			"listen_port":        3445,
			"tls_mode":           "none",
			"route_outbound_tag": "disabled-out",
		},
	} {
		rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", bad, authHdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid inbound+route %v = %d, want 400: %s", bad["tag"], rec.Code, rec.Body.String())
		}
	}

	// 4. Simulated CreateRouteRule DB failure rolls back inbound cleanly.
	fs.failCreateRouteRule = true
	failRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":         entry.ID,
		"tag":                "rollback-inb",
		"protocol":           "vless",
		"listen_port":        3446,
		"tls_mode":           "none",
		"route_outbound_tag": "direct",
	}, authHdr)
	fs.failCreateRouteRule = false
	if failRec.Code < 400 {
		t.Fatalf("failCreateRouteRule = %d, want error", failRec.Code)
	}

	if list, _ := st.ListInboundsByMachine(ctx, entry.ID); len(list) != inbBeforeCount {
		t.Fatalf("inbounds count after invalid/failed creates = %d, want %d", len(list), inbBeforeCount)
	}
	if list, _ := st.ListRouteRulesByMachine(ctx, entry.ID); len(list) != rulesBeforeCount {
		t.Fatalf("rules count after invalid/failed creates = %d, want %d", len(list), rulesBeforeCount)
	}

	// 5. Backwards compatibility when route_outbound_tag is omitted.
	plainRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":  entry.ID,
		"tag":         "plain-inb",
		"protocol":    "vless",
		"listen_port": 4443,
		"tls_mode":    "none",
	}, authHdr)
	if plainRec.Code != http.StatusCreated {
		t.Fatalf("plain inbound = %d: %s", plainRec.Code, plainRec.Body.String())
	}
	var plainRaw map[string]any
	_ = json.Unmarshal(plainRec.Body.Bytes(), &plainRaw)
	if _, hasRouteRule := plainRaw["route_rule"]; hasRouteRule {
		t.Fatalf("omitting route_outbound_tag should omit route_rule, got %v", plainRaw["route_rule"])
	}
	if list, _ := st.ListRouteRulesByMachine(ctx, entry.ID); len(list) != rulesBeforeCount {
		t.Fatalf("omitting route_outbound_tag created unexpected route rules: %d != %d", len(list), rulesBeforeCount)
	}
}

func TestNATOrchestration_DeleteInboundTunnelGuard(t *testing.T) {
	srv, st, _, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()

	entry := createNATTestMachine(t, srv, authHdr, "Entry-Del", "203.0.113.60", "public")
	target := createNATTestMachine(t, srv, authHdr, "NAT-Del", "", "nat_reverse")
	other := createNATTestMachine(t, srv, authHdr, "Other-Del", "203.0.113.61", "public")

	tunRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "guard-tun",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "203.0.113.60:51820",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr)
	if tunRec.Code != http.StatusCreated {
		t.Fatalf("create tunnel = %d: %s", tunRec.Code, tunRec.Body.String())
	}
	var tunResp reverseTunnelCreateResponse
	_ = json.Unmarshal(tunRec.Body.Bytes(), &tunResp)

	// Moving a referenced inbound to another machine via PATCH must be rejected with 409 Conflict.
	moveConflict := doReq(t, srv, http.MethodPatch, srv.AdminPath()+"/api/inbounds/"+tunResp.TargetInbound.ID, map[string]any{
		"machine_id": other.ID,
	}, authHdr)
	if moveConflict.Code != http.StatusConflict {
		t.Fatalf("PATCH machine_id on referenced inbound = %d, want 409: %s", moveConflict.Code, moveConflict.Body.String())
	}
	if !strings.Contains(moveConflict.Body.String(), "guard-tun") {
		t.Fatalf("409 move response should name referencing tunnel, got: %s", moveConflict.Body.String())
	}
	if unchanged, err := st.GetInbound(ctx, tunResp.TargetInbound.ID); err != nil {
		t.Fatalf("GetInbound after rejected move: %v", err)
	} else if unchanged.MachineID != target.ID {
		t.Fatalf("inbound machine_id changed to %q, want %q", unchanged.MachineID, target.ID)
	}

	// Same-machine PATCH update (without moving machine_id) still succeeds.
	sameMachinePatch := doReq(t, srv, http.MethodPatch, srv.AdminPath()+"/api/inbounds/"+tunResp.TargetInbound.ID, map[string]any{
		"machine_id": target.ID,
	}, authHdr)
	if sameMachinePatch.Code != http.StatusOK {
		t.Fatalf("PATCH same machine_id = %d, want 200: %s", sameMachinePatch.Code, sameMachinePatch.Body.String())
	}

	// Deleting referenced inbound while tunnel is enabled -> 409 naming tunnel.
	delConflict := doReq(t, srv, http.MethodDelete, srv.AdminPath()+"/api/inbounds/"+tunResp.TargetInbound.ID, nil, authHdr)
	if delConflict.Code != http.StatusConflict {
		t.Fatalf("DELETE referenced inbound (enabled tunnel) = %d, want 409: %s", delConflict.Code, delConflict.Body.String())
	}
	if !strings.Contains(delConflict.Body.String(), "guard-tun") {
		t.Fatalf("409 response should name referencing tunnel, got: %s", delConflict.Body.String())
	}

	// Disabling the tunnel still protects the target inbound from cascade deletion.
	if disableRec := doReq(t, srv, http.MethodPatch, srv.AdminPath()+"/api/reverse-tunnels/"+tunResp.ID, map[string]any{
		"enabled": false,
	}, authHdr); disableRec.Code != http.StatusOK {
		t.Fatalf("disable tunnel = %d: %s", disableRec.Code, disableRec.Body.String())
	}
	delDisabledConflict := doReq(t, srv, http.MethodDelete, srv.AdminPath()+"/api/inbounds/"+tunResp.TargetInbound.ID, nil, authHdr)
	if delDisabledConflict.Code != http.StatusConflict {
		t.Fatalf("DELETE referenced inbound (disabled tunnel) = %d, want 409: %s", delDisabledConflict.Code, delDisabledConflict.Body.String())
	}

	if _, err := st.GetInbound(ctx, tunResp.TargetInbound.ID); err != nil {
		t.Fatalf("target inbound unexpectedly deleted: %v", err)
	}
	if _, err := st.GetReverseTunnel(ctx, tunResp.ID); err != nil {
		t.Fatalf("reverse tunnel unexpectedly deleted: %v", err)
	}

	// Once the referencing tunnel is deleted, deleting the target inbound succeeds cleanly.
	if delTun := doReq(t, srv, http.MethodDelete, srv.AdminPath()+"/api/reverse-tunnels/"+tunResp.ID, nil, authHdr); delTun.Code != http.StatusOK {
		t.Fatalf("DELETE tunnel = %d: %s", delTun.Code, delTun.Body.String())
	}
	delOK := doReq(t, srv, http.MethodDelete, srv.AdminPath()+"/api/inbounds/"+tunResp.TargetInbound.ID, nil, authHdr)
	if delOK.Code != http.StatusOK {
		t.Fatalf("DELETE unreferenced inbound = %d, want 200: %s", delOK.Code, delOK.Body.String())
	}
	if _, err := st.GetInbound(ctx, tunResp.TargetInbound.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestNATOrchestration_BindAddrPortCollisionAvoidance(t *testing.T) {
	srv, st, hub, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()

	// Verify extractBindAddrPort extracts ports from both loopback and wildcard/non-loopback bind addresses.
	for _, want := range []struct {
		addr string
		port int
	}{
		{"0.0.0.0:18443", 18443},
		{"[::]:18443", 18443},
		{"ws://127.0.0.1:18443", 18443},
		{"[::1]:28443", 28443},
		{"localhost:18444", 18444},
	} {
		gotPort, ok := extractBindAddrPort(want.addr)
		if !ok || gotPort != want.port {
			t.Fatalf("extractBindAddrPort(%q) = (%d, %v), want (%d, true)", want.addr, gotPort, ok, want.port)
		}
	}

	certID := createNATTestCert(t, st, []string{"bind.example.com"}, "cloudflare")

	// Case 1: Candidate tunnel itself uses non-loopback 0.0.0.0:18443 with entry_local_port=0 -> must skip 18443.
	entry1 := createNATTestMachine(t, srv, authHdr, "Entry-NonLoop", "203.0.113.71", "public")
	target1 := createNATTestMachine(t, srv, authHdr, "NAT-NonLoop", "", "nat_reverse")
	rec1 := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "nonloop-18443",
		"entry_machine_id":           entry1.ID,
		"target_machine_id":          target1.ID,
		"transport":                  "wss_yamux",
		"entry_listen_endpoint":      "wss://bind.example.com:28443/ws0",
		"entry_bind_addr":            "0.0.0.0:18443",
		"entry_local_port":           0,
		"certificate_id":             certID,
		"inner_protocol":             "vless",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("create 0.0.0.0:18443 tunnel = %d: %s", rec1.Code, rec1.Body.String())
	}
	var resp1 reverseTunnelCreateResponse
	_ = json.Unmarshal(rec1.Body.Bytes(), &resp1)
	if resp1.EntryLocalPort == 18443 || resp1.EntryLocalPort == 0 {
		t.Fatalf("entry_local_port = %d, must not collide with 0.0.0.0:18443", resp1.EntryLocalPort)
	}
	if _, err := hub.CompileDesiredState(ctx, entry1.ID); err != nil {
		t.Fatalf("CompileDesiredState(entry1): %v", err)
	}

	// Case 2: Existing + candidate bind addresses across ws://127.0.0.1:18443, localhost:18444, [::1]:28443, [::]:18445.
	entry2 := createNATTestMachine(t, srv, authHdr, "Entry-MultiBind", "203.0.113.72", "public")
	target2 := createNATTestMachine(t, srv, authHdr, "NAT-MultiBind", "", "nat_reverse")
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/nginx-configs", map[string]any{
		"machine_id":     entry2.ID,
		"name":           "bind-https",
		"kind":           "http_site",
		"domains":        []string{"bind.example.com"},
		"listen_ports":   []int{443},
		"certificate_id": certID,
		"template_id":    "http_proxy_transport",
		"template_vars": map[string]any{
			"routes": []map[string]any{
				{"transport": "ws", "path": "/existing-ws", "backend": "127.0.0.1:19999"},
			},
		},
	}, authHdr); rec.Code != http.StatusCreated {
		t.Fatalf("seed nginx = %d: %s", rec.Code, rec.Body.String())
	}

	subCases := []struct {
		name     string
		endpoint string
		bindAddr string
		forbidden map[int]bool
	}{
		{
			name:      "ws-loopback-18443",
			endpoint:  "wss://bind.example.com/wsa",
			bindAddr:  "ws://127.0.0.1:18443",
			forbidden: map[int]bool{18443: true},
		},
		{
			name:      "localhost-28444",
			endpoint:  "wss://bind.example.com/wsb",
			bindAddr:  "localhost:28444",
			forbidden: map[int]bool{18443: true, 18444: true, 28444: true},
		},
		{
			name:      "ipv6-loopback-28443",
			endpoint:  "wss://bind.example.com/wsc",
			bindAddr:  "[::1]:28443",
			forbidden: map[int]bool{18443: true, 18444: true, 28443: true, 28444: true},
		},
		{
			name:      "ipv6-wildcard-28446",
			endpoint:  "wss://bind.example.com:28444/wsd",
			bindAddr:  "[::]:28446",
			forbidden: map[int]bool{18443: true, 18444: true, 28443: true, 28444: true, 28446: true},
		},
	}

	seenPorts := map[int]bool{}
	for _, sc := range subCases {
		rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
			"name":                       sc.name,
			"entry_machine_id":           entry2.ID,
			"target_machine_id":          target2.ID,
			"transport":                  "wss_yamux",
			"entry_listen_endpoint":      sc.endpoint,
			"entry_bind_addr":            sc.bindAddr,
			"entry_local_port":           0,
			"certificate_id":             certID,
			"inner_protocol":             "vless",
			"auto_create_target_inbound": true,
			"auto_create_entry_outbound": true,
		}, authHdr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s = %d: %s", sc.name, rec.Code, rec.Body.String())
		}
		var resp reverseTunnelCreateResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if sc.forbidden[resp.EntryLocalPort] || seenPorts[resp.EntryLocalPort] {
			t.Fatalf("%s allocated colliding entry_local_port %d (seen=%v)", sc.name, resp.EntryLocalPort, seenPorts)
		}
		seenPorts[resp.EntryLocalPort] = true
	}
	if _, err := hub.CompileDesiredState(ctx, entry2.ID); err != nil {
		t.Fatalf("CompileDesiredState(entry2): %v", err)
	}

	// Case 3: Fresh machine proving existing localhost:18444 and candidate [::]:18445 bind addresses are both skipped.
	entry3 := createNATTestMachine(t, srv, authHdr, "Entry-ExactBindSkip", "203.0.113.73", "public")
	target3 := createNATTestMachine(t, srv, authHdr, "NAT-ExactBindSkip", "", "nat_reverse")
	if rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/nginx-configs", map[string]any{
		"machine_id":     entry3.ID,
		"name":           "bind3-https",
		"kind":           "http_site",
		"domains":        []string{"bind.example.com"},
		"listen_ports":   []int{443},
		"certificate_id": certID,
		"template_id":    "http_proxy_transport",
		"template_vars": map[string]any{
			"routes": []map[string]any{
				{"transport": "ws", "path": "/existing-ws", "backend": "127.0.0.1:19999"},
			},
		},
	}, authHdr); rec.Code != http.StatusCreated {
		t.Fatalf("seed nginx3 = %d: %s", rec.Code, rec.Body.String())
	}

	// Tunnel A occupies entry_local_port=18443 and existing entry_bind_addr="localhost:18444".
	recA := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "bind3-existing-localhost",
		"entry_machine_id":           entry3.ID,
		"target_machine_id":          target3.ID,
		"transport":                  "wss_yamux",
		"entry_listen_endpoint":      "wss://bind.example.com/ws-a",
		"entry_bind_addr":            "localhost:18444",
		"entry_local_port":           18443,
		"certificate_id":             certID,
		"inner_protocol":             "vless",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr)
	if recA.Code != http.StatusCreated {
		t.Fatalf("create bind3 tunnel A = %d: %s", recA.Code, recA.Body.String())
	}

	// Tunnel B has candidate entry_bind_addr="[::]:18445" and entry_local_port=0 -> must skip 18443, 18444, 18445 and get 18446.
	recB := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "bind3-candidate-wildcard",
		"entry_machine_id":           entry3.ID,
		"target_machine_id":          target3.ID,
		"transport":                  "wss_yamux",
		"entry_listen_endpoint":      "wss://bind.example.com:28445/ws-b",
		"entry_bind_addr":            "[::]:18445",
		"entry_local_port":           0,
		"certificate_id":             certID,
		"inner_protocol":             "vless",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": true,
	}, authHdr)
	if recB.Code != http.StatusCreated {
		t.Fatalf("create bind3 tunnel B = %d: %s", recB.Code, recB.Body.String())
	}
	var respB reverseTunnelCreateResponse
	_ = json.Unmarshal(recB.Body.Bytes(), &respB)
	if respB.EntryLocalPort != 18446 {
		t.Fatalf("bind3 tunnel B entry_local_port = %d, want 18446 (skipping 18443, 18444, 18445)", respB.EntryLocalPort)
	}
	if _, err := hub.CompileDesiredState(ctx, entry3.ID); err != nil {
		t.Fatalf("CompileDesiredState(entry3): %v", err)
	}
}

func TestNATOrchestration_ReusedInboundPreservesExistingRelayUsersOnRollback(t *testing.T) {
	var fs *failingNATStore
	srv, st, hub, token := newNATTestEnv(t, func(base domain.Store) domain.Store {
		fs = &failingNATStore{Store: base}
		return fs
	})
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()

	entry := createNATTestMachine(t, srv, authHdr, "Entry-RelayKeep", "203.0.113.80", "public")
	target := createNATTestMachine(t, srv, authHdr, "NAT-RelayKeep", "", "nat_reverse")

	inbRec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/inbounds", map[string]any{
		"machine_id":  target.ID,
		"tag":         "shared-rx-vless",
		"protocol":    "vless",
		"listen":      "127.0.0.1",
		"listen_port": 24444,
		"tls_mode":    "none",
	}, authHdr)
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("create shared inbound = %d: %s", inbRec.Code, inbRec.Body.String())
	}
	var sharedInb domain.Inbound
	_ = json.Unmarshal(inbRec.Body.Bytes(), &sharedInb)

	// Tunnel 1 succeeds and injects a pre-existing relay_users entry.
	rec1 := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "tun-keep-1",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "203.0.113.80:51820",
		"entry_local_port":           0,
		"target_inbound_id":          sharedInb.ID,
		"auto_create_entry_outbound": true,
	}, authHdr)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("tunnel 1 = %d: %s", rec1.Code, rec1.Body.String())
	}

	afterFirst, err := st.GetInbound(ctx, sharedInb.ID)
	if err != nil {
		t.Fatalf("GetInbound after tunnel 1: %v", err)
	}
	parseRelayUsers := func(settingsJSON string) []map[string]any {
		var settings map[string]any
		if err := json.Unmarshal([]byte(settingsJSON), &settings); err != nil {
			t.Fatalf("unmarshal SettingsJSON: %v", err)
		}
		raw, _ := settings["relay_users"].([]any)
		out := make([]map[string]any, 0, len(raw))
		for _, item := range raw {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	firstUsers := parseRelayUsers(afterFirst.SettingsJSON)
	if len(firstUsers) != 1 {
		t.Fatalf("expected 1 relay_user after tunnel 1, got %d (%s)", len(firstUsers), afterFirst.SettingsJSON)
	}
	origUUID, _ := firstUsers[0]["uuid"].(string)
	origName, _ := firstUsers[0]["name"].(string)
	if origUUID == "" || origName == "" {
		t.Fatalf("unexpected pre-existing relay_user entry: %#v", firstUsers[0])
	}

	// Tunnel 2 reuses the same inbound and fails mid-flight at CreateOutbound.
	fs.failCreateOutbound = true
	rec2 := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "tun-fail-2",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "203.0.113.80:51821",
		"entry_local_port":           0,
		"target_inbound_id":          sharedInb.ID,
		"auto_create_entry_outbound": true,
	}, authHdr)
	fs.failCreateOutbound = false
	if rec2.Code < 400 {
		t.Fatalf("tunnel 2 expected failure, got %d", rec2.Code)
	}

	afterRollback, err := st.GetInbound(ctx, sharedInb.ID)
	if err != nil {
		t.Fatalf("GetInbound after rollback: %v", err)
	}
	rolledBackUsers := parseRelayUsers(afterRollback.SettingsJSON)
	if len(rolledBackUsers) != 1 {
		t.Fatalf("expected exactly 1 preserved relay_user after rollback, got %d (%s)", len(rolledBackUsers), afterRollback.SettingsJSON)
	}
	if rolledBackUsers[0]["uuid"] != origUUID || rolledBackUsers[0]["name"] != origName {
		t.Fatalf("pre-existing relay_user mutated on rollback: got %#v, want uuid=%q name=%q", rolledBackUsers[0], origUUID, origName)
	}

	tunnels, _ := st.ListReverseTunnels(ctx)
	if len(tunnels) != 1 || tunnels[0].Name != "tun-keep-1" {
		t.Fatalf("unexpected tunnels after rollback: %#v", tunnels)
	}
	outs, _ := st.ListOutboundsByMachine(ctx, entry.ID)
	if len(outs) != 1 {
		t.Fatalf("expected 1 outbound after rollback, got %d", len(outs))
	}
	if _, err := hub.CompileDesiredState(ctx, entry.ID); err != nil {
		t.Fatalf("CompileDesiredState(entry): %v", err)
	}
	if _, err := hub.CompileDesiredState(ctx, target.ID); err != nil {
		t.Fatalf("CompileDesiredState(target): %v", err)
	}
}

func TestNATOrchestration_AutoTargetInboundWithoutEntryOutbound(t *testing.T) {
	srv, st, hub, token := newNATTestEnv(t, nil)
	authHdr := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()

	entry := createNATTestMachine(t, srv, authHdr, "Entry-OnlyTarget", "203.0.113.90", "public")
	target := createNATTestMachine(t, srv, authHdr, "NAT-OnlyTarget", "", "nat_reverse")

	rec := doReq(t, srv, http.MethodPost, srv.AdminPath()+"/api/reverse-tunnels", map[string]any{
		"name":                       "only-target-tun",
		"entry_machine_id":           entry.ID,
		"target_machine_id":          target.ID,
		"transport":                  "wireguard",
		"entry_listen_endpoint":      "203.0.113.90:51820",
		"entry_local_port":           0,
		"inner_protocol":             "vless",
		"auto_create_target_inbound": true,
		"auto_create_entry_outbound": false,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST reverse-tunnels (target only) = %d: %s", rec.Code, rec.Body.String())
	}
	assertNoSecretLeak(t, rec.Body.String())

	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal raw response: %v", err)
	}
	if _, hasTarget := raw["target_inbound"]; !hasTarget {
		t.Fatalf("expected target_inbound in JSON response: %s", rec.Body.String())
	}
	if _, hasOutbound := raw["entry_outbound"]; hasOutbound {
		t.Fatalf("expected entry_outbound to be omitted in JSON response when auto_create_entry_outbound=false, got: %s", rec.Body.String())
	}

	var resp reverseTunnelCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response struct: %v", err)
	}
	if resp.TargetInbound == nil || resp.EntryOutbound != nil {
		t.Fatalf("unexpected pointers: target_inbound=%v entry_outbound=%v", resp.TargetInbound, resp.EntryOutbound)
	}
	if resp.EntryLocalPort == 0 {
		t.Fatalf("expected auto-allocated entry_local_port, got 0")
	}
	if outs, _ := st.ListOutboundsByMachine(ctx, entry.ID); len(outs) != 0 {
		t.Fatalf("expected 0 outbounds on entry, got %d", len(outs))
	}

	if _, err := hub.CompileDesiredState(ctx, entry.ID); err != nil {
		t.Fatalf("CompileDesiredState(entry): %v", err)
	}
	if _, err := hub.CompileDesiredState(ctx, target.ID); err != nil {
		t.Fatalf("CompileDesiredState(target): %v", err)
	}
}
