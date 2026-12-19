package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"path/filepath"
	"strings"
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

func TestWizardCloudflareOutcomes(t *testing.T) {
	for _, tc := range []struct {
		mode, outcome, stage string
		code, writes         int
	}{{"normal", "created", "", 201, 1}, {"duplicate", "", "", 409, 0}, {"malformed", "unknown", "写入 DNS", 502, 1}, {"local", "created", "创建订阅线路", 500, 1}} {
		t.Run(tc.mode, func(t *testing.T) {
			s, st, _, token := newWizardTestEnv(t, func(store domain.Store) domain.Store {
				if tc.mode == "local" {
					return &failingWizardStore{Store: store, failCreateNodeAt: 1}
				}
				return store
			}, &stubWizardIssuer{})
			const zone = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			c, err := s.certSvc.CreateCredential(t.Context(), "cf", "cf", map[string]string{"api_token": "fake", "zone_id": zone})
			if err != nil {
				t.Fatal(err)
			}
			writes := 0
			cert.WithCloudflareTransport(cfTransport(func(r *http.Request) (*http.Response, error) {
				const record = `{"id":"one","name":"edge.example.test","content":"192.0.2.2","type":"A","ttl":120,"proxied":false,"modified_on":"now"}`
				body := `{"success":true,"result":{"id":"` + zone + `","name":"example.test"}}`
				if strings.Contains(r.URL.Path, "dns_records") {
					switch {
					case r.Method == "POST":
						writes++
						body = `{"success":true,"result":{"id":"one"}}`
						if tc.mode == "malformed" {
							body = `{}`
						}
					case r.Method != "GET":
						t.Fatal(r.Method)
					case strings.HasSuffix(r.URL.Path, "/one"):
						body = `{"success":true,"result":` + record + `}`
					case tc.mode == "duplicate":
						body = `{"success":true,"result":[` + strings.Replace(record, "192.0.2.2", "192.0.2.3", 1) + `],"result_info":{"count":1,"page":1,"total_pages":1}}`
					default:
						body = `{"success":true,"result":[],"result_info":{"count":0,"page":1,"total_pages":0}}`
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			}))(s.certSvc)
			payload := map[string]any{"template": "public_nginx_stream_sni", "machine": map[string]any{"name": "test", "public_ip": "192.0.2.2"}, "domain": "edge.example.test", "dns": map[string]any{"enabled": true, "access_id": c.ID, "record_type": "A", "value": "192.0.2.2"}, "cert": map[string]any{"acme_provider": "self_signed", "issue_now": true, "domains": []string{"edge.example.test"}}}
			rec := doReq(t, s, "POST", "/el-wiz/api/wizard/provision", payload, map[string]string{"Authorization": "Bearer " + token})
			var out struct {
				Outcome string `json:"dns_outcome"`
				Stage   string `json:"failed_step"`
				Error   string `json:"error"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			if rec.Code != tc.code || out.Outcome != tc.outcome || out.Stage != tc.stage || writes != tc.writes || strings.Contains(out.Error, "simulated") {
				t.Fatalf("status=%d outcome=%s step=%s writes=%d", rec.Code, out.Outcome, out.Stage, writes)
			}
			if tc.code != 201 {
				machines, _ := st.ListMachines(t.Context())
				if len(machines) != 0 {
					t.Fatal("missing local rollback")
				}
			}
		})
	}
}

func TestWizardCloudflarePartialFailure(t *testing.T) {
	for _, already := range []bool{false, true} {
		s, st, _, token := newWizardTestEnv(t, nil, &stubWizardIssuer{err: errors.New("fake issue failed")})
		auth := map[string]string{"Authorization": "Bearer " + token}
		c, err := s.certSvc.CreateCredential(t.Context(), "test", "cf", map[string]string{"api_token": "mock", "zone_id": "0123456789abcdef0123456789abcdef"})
		if err != nil {
			t.Fatal(err)
		}
		calls, writes := 0, 0
		cert.WithCloudflareTransport(cfTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			body := `{"success":true,"result":{"id":"0123456789abcdef0123456789abcdef","name":"example.com"}}`
			const r = `{"id":"r1","name":"de.example.com","content":"198.51.100.77","type":"A","ttl":120,"modified_on":"old","proxied":false}`
			if strings.Contains(req.URL.Path, "/dns_records") {
				switch {
				case req.Method == "POST":
					writes++
					body = `{"success":true,"result":{"id":"r1"}}`
				case req.Method != "GET":
					t.Fatal(req.Method)
				case strings.HasSuffix(req.URL.Path, "/r1"):
					body = `{"success":true,"result":` + r + `}`
				case already:
					body = `{"success":true,"result":[` + r + `],"result_info":{"page":1,"count":1,"total_pages":1}}`
				default:
					body = `{"success":true,"result":[],"result_info":{"page":1,"count":0,"total_pages":0}}`
				}
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		}))(s.certSvc)
		payload := map[string]any{"template": "public_nginx_stream_sni", "machine": map[string]string{"name": "edge", "public_ip": "198.51.100.77"}, "domain": "de.example.com", "dns": map[string]any{"enabled": true, "access_id": c.ID, "record_type": "A", "value": "198.51.100.77"}, "cert": map[string]any{"acme_provider": "letsencrypt", "access_id": c.ID, "domains": []string{"de.example.com"}, "issue_now": true}}
		if rec := doReq(t, s, "POST", "/el-wiz/api/wizard/preview", payload, auth); rec.Code != 200 || calls != 0 {
			t.Fatal(rec.Code, calls)
		}
		rec := doReq(t, s, "POST", "/el-wiz/api/wizard/provision", payload, auth)
		machines, _ := st.ListMachines(t.Context())
		if !strings.Contains(rec.Body.String(), `"failed_step":"签发证书"`) || !strings.Contains(rec.Body.String(), `"dns_outcome":`) {
			t.Error("missing structured outcome")
		}
		if rec.Code != 502 || len(machines) != 0 || already && (writes != 0 || !strings.Contains(rec.Body.String(), "复用")) || !already && (writes != 1 || !strings.Contains(rec.Body.String(), "已写入 DNS，未自动撤销")) {
			t.Fatal(rec.Code, writes, rec.Body.String())
		}
	}
}

func TestWizardQUICReservesForwardPortAndWarnsWithoutTrustedCertificate(t *testing.T) {
	srv, _, _, token := newNATTestEnv(t, nil)
	auth := map[string]string{"Authorization": "Bearer " + token}
	path := srv.AdminPath() + "/api/wizard/"
	entry := createNATTestMachine(t, srv, auth, "Entry-Wizard-QUIC", "1.1.1.1", "public")
	ctx := context.Background()
	issued, err := cert.GenerateSelfSigned([]string{"*.example.com"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	_, err = srv.certSvc.CreateCertificate(ctx, cert.CertificateInput{Domains: []string{"*.example.com"}, ACMEProvider: "manual", CertPEM: issued.CertPEM, KeyPEM: issued.KeyPEM})
	if err != nil {
		t.Fatal(err)
	}
	request := map[string]any{
		"template": "nat_reverse_landing", "entry_machine_id": entry.ID,
		"machine":       map[string]any{"name": "quic-wizard-target"},
		"entry_forward": map[string]any{"mode": "direct_port", "public_port": 25443},
	}
	preview := func(t *testing.T) wizardPreviewResponse {
		t.Helper()
		rec := doReq(t, srv, http.MethodPost, path+"preview", request, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("preview status %d: %s", rec.Code, rec.Body.String())
		}
		var out wizardPreviewResponse
		mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &out)
		return out
	}
	request["tunnel"] = map[string]any{"transport": "quic_mux", "entry_local_port": 29443}
	out := preview(t)
	if out.ReverseTunnel.EntryListenEndpoint != "quic://1.1.1.1:29444" || len(out.Warnings) == 0 || out.ReverseTunnel.CertificateID != nil {
		t.Fatalf("expected reserved port and self-signed warning, got endpoint %s and %d warnings", out.ReverseTunnel.EntryListenEndpoint, len(out.Warnings))
	}
	for _, endpoint := range []string{"quic://example.com:29444", "quic://a.b.example.com:29444"} {
		request["tunnel"] = map[string]any{"transport": "quic_mux", "entry_local_port": 29443, "entry_listen_endpoint": endpoint}
		out = preview(t)
		if out.ReverseTunnel.CertificateID != nil || len(out.Warnings) == 0 {
			t.Fatalf("wildcard must not match %s", endpoint)
		}
	}
	request["tunnel"] = map[string]any{"transport": "quic_mux", "entry_local_port": 29443, "entry_listen_endpoint": "quic://entry.example.com:29444"}
	out = preview(t)
	if out.ReverseTunnel.CertificateID != nil || len(out.Warnings) == 0 {
		t.Fatal("an imported self-signed certificate must not be auto-selected")
	}
	rec := doReq(t, srv, http.MethodPost, path+"provision", request, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("provision status %d: %s", rec.Code, rec.Body.String())
	}
	var result wizardProvisionResponse
	mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &result)
	if result.ReverseTunnel.CertificateID != nil || len(result.Warnings) == 0 {
		t.Fatal("expected the provision response to retain the fallback warning")
	}
}

func TestWizardQUICUsesDirectEntryAddress(t *testing.T) {
	srv, _, _, token := newNATTestEnv(t, nil)
	auth := map[string]string{"Authorization": "Bearer " + token}
	endpoint := srv.AdminPath() + "/api/wizard/preview"
	entry := createNATTestMachine(t, srv, auth, "Direct-Entry", "8.8.8.8", "public")
	noIP := createNATTestMachine(t, srv, auth, "Entry-Without-IP", "", "public")
	for _, tc := range []struct {
		name, machine, input, want string
		code                       int
	}{
		{"separate subscription hostname", entry.ID, "", "quic://8.8.8.8:29443", http.StatusOK},
		{"explicit direct hostname", entry.ID, "entry.example.com", "quic://entry.example.com:29443", http.StatusOK},
		{"explicit endpoint without public IP", noIP.ID, "quic://entry.example.com:52443", "quic://entry.example.com:52443", http.StatusOK},
		{"reject subscription fallback", noIP.ID, "", "", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := map[string]any{
				"template": "nat_reverse_landing", "entry_machine_id": tc.machine, "domain": "subscription.example.com",
				"machine":       map[string]any{"name": "quic-landing"},
				"tunnel":        map[string]any{"transport": "quic_mux", "entry_listen_endpoint": tc.input},
				"entry_forward": map[string]any{"mode": "direct_port", "public_port": 25443},
			}
			rec := doReq(t, srv, http.MethodPost, endpoint, request, auth)
			if rec.Code != tc.code {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.code, rec.Body.String())
			}
			if tc.code == http.StatusOK {
				var out wizardPreviewResponse
				mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &out)
				if out.ReverseTunnel.EntryListenEndpoint != tc.want {
					t.Fatalf("entry endpoint %q, want %q", out.ReverseTunnel.EntryListenEndpoint, tc.want)
				}
			}
		})
	}
}

func TestWizardQUICValidatesAutomaticallySelectedPublicIP(t *testing.T) {
	srv, _, _, token := newNATTestEnv(t, nil)
	auth := map[string]string{"Authorization": "Bearer " + token}
	preview := srv.AdminPath() + "/api/wizard/preview"
	for _, tc := range []struct {
		name, publicIP, input, want string
	}{
		{name: "private IPv4", publicIP: "192.168.11.23"},
		{name: "private IPv6", publicIP: "fc00::1"},
		{name: "IPv4-mapped private address", publicIP: "::ffff:10.1.1.2"},
		{name: "loopback", publicIP: "127.0.0.1"},
		{name: "link local", publicIP: "fe80::1"},
		{name: "unspecified", publicIP: "0.0.0.0"},
		{name: "CGNAT", publicIP: "100.127.255.254"},
		{name: "this network IPv4", publicIP: "0.0.0.1"},
		{name: "IPv4 protocol assignments", publicIP: "192.0.0.8"},
		{name: "TEST-NET-1", publicIP: "192.0.2.1"},
		{name: "TEST-NET-2", publicIP: "198.51.100.1"},
		{name: "TEST-NET-3", publicIP: "203.0.113.71"},
		{name: "IPv4-mapped TEST-NET-3", publicIP: "::ffff:203.0.113.71"},
		{name: "IPv4 benchmarking", publicIP: "198.19.255.254"},
		{name: "IPv4 reserved", publicIP: "240.0.0.1"},
		{name: "IPv6 documentation", publicIP: "2001:db8::1"},
		{name: "additional IPv6 documentation", publicIP: "3fff::1"},
		{name: "IPv6 discard only", publicIP: "100::1"},
		{name: "IPv6 benchmarking", publicIP: "2001:2::1"},
		{name: "deprecated ORCHID", publicIP: "2001:10::1"},
		{name: "unassigned IPv6 protocol space", publicIP: "2001:1ff::1"},
		{name: "local IPv6 translation", publicIP: "64:ff9b:1::1"},
		{name: "multicast", publicIP: "ff02::1"},
		{name: "broadcast", publicIP: "255.255.255.255"},
		{name: "hostname in machine address", publicIP: "entry.example.com"},
		{name: "public IPv4", publicIP: "8.8.8.8", want: "quic://8.8.8.8:29443"},
		{name: "public IPv6", publicIP: "2606:4700:4700::1111", want: "quic://[2606:4700:4700::1111]:29443"},
		{name: "global exception within IPv6 protocol space", publicIP: "2001:3::1", want: "quic://[2001:3::1]:29443"},
		{name: "manual hostname", publicIP: "192.168.11.23", input: "entry.example.com", want: "quic://entry.example.com:29443"},
		{name: "manual private endpoint", publicIP: "192.168.11.23", input: "quic://192.168.11.24:52443", want: "quic://192.168.11.24:52443"},
		{name: "manual reserved endpoint", publicIP: "203.0.113.71", input: "quic://192.0.2.1:52443", want: "quic://192.0.2.1:52443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := createNATTestMachine(t, srv, auth, tc.name, tc.publicIP, "public")
			rec := doReq(t, srv, http.MethodPost, preview, map[string]any{
				"template": "nat_reverse_landing", "entry_machine_id": entry.ID, "domain": "subscription.example.com",
				"machine":       map[string]any{"name": "quic-landing"},
				"tunnel":        map[string]any{"transport": "quic_mux", "entry_listen_endpoint": tc.input},
				"entry_forward": map[string]any{"mode": "direct_port", "public_port": 25443},
			}, auth)
			if tc.want == "" {
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "直连域名或完整端点") {
					t.Fatalf("expected an actionable 400, got %d: %s", rec.Code, rec.Body.String())
				}
				return
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("preview returned %d: %s", rec.Code, rec.Body.String())
			}
			var out wizardPreviewResponse
			mustUnmarshalPortConflictJSON(t, rec.Body.Bytes(), &out)
			if out.ReverseTunnel.EntryListenEndpoint != tc.want {
				t.Fatalf("entry endpoint %q, want %q", out.ReverseTunnel.EntryListenEndpoint, tc.want)
			}
		})
	}
}

func TestWizardTunnelCertificateChecksActualSANAndTrust(t *testing.T) {
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caBytes, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(caBytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	issue := func(serial int64, domainName string) domain.Certificate {
		t.Helper()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{domainName}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		certBytes, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return domain.Certificate{ID: leaf.SerialNumber.String(), Domains: []string{"entry.example.com"}, CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certBytes})), PrivateKeyEnc: "fixture"}
	}
	mismatch, wildcard, exact := issue(2, "different.example.com"), issue(3, "*.example.com"), issue(4, "entry.example.com")
	certificates := []domain.Certificate{mismatch, wildcard, exact}
	if got := matchingWizardTunnelCertificate("entry.example.com", certificates, roots, now); got == nil || got.ID != exact.ID {
		t.Fatal("expected trusted exact SAN over wildcard or misleading metadata")
	}
	if got := matchingWizardTunnelCertificate("other.example.com", certificates, roots, now); got == nil || got.ID != wildcard.ID {
		t.Fatal("expected trusted single-level wildcard")
	}
	for _, host := range []string{"example.com", "a.b.example.com"} {
		if got := matchingWizardTunnelCertificate(host, certificates, roots, now); got != nil {
			t.Fatalf("unexpected wildcard match for %s", host)
		}
	}
	if got := matchingWizardTunnelCertificate("entry.example.com", certificates, x509.NewCertPool(), now); got != nil {
		t.Fatal("untrusted issuer must not match")
	}
}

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
	certSvc.SetNotifier(hub.NotifyMachineStrict)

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
		srv.cfg.Version = "v0.6.11"
		payload["server_origin"] = "https://panel.example.com/"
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
		wantInstall := buildAgentInstallCommand("https://panel.example.com", provResp.MachineToken, newAgentInstallInfo("v0.6.11", defaultReleaseRepo))
		if provResp.InstallCommand != wantInstall {
			t.Fatalf("wizard install_command must match the machine dialog one-liner:\n got: %s\nwant: %s", provResp.InstallCommand, wantInstall)
		}
		if provResp.AgentInstall == nil || provResp.AgentInstall.ReleaseVersion != "v0.6.11" {
			t.Fatalf("wizard agent_install = %+v", provResp.AgentInstall)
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
		if provResp.MachineIsNew || provResp.MachineToken != "" || provResp.InstallCommand != "" || provResp.AgentInstall != nil {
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

	t.Run("multi_tunnel_wireguard_udp_port_auto_alloc_and_409_collision", func(t *testing.T) {
		srv, _, hub, token := newWizardTestEnv(t, nil, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		// Create a public Entry machine with a Hysteria2 UDP inbound on 51821.
		entryRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/machines", map[string]any{
			"name":          "entry-wg-multi",
			"region":        "US",
			"public_ip":     "203.0.113.70",
			"network_mode":  "public",
			"edge_443_mode": "nginx_stream_sni",
		}, authHdr)
		if entryRec.Code != http.StatusCreated {
			t.Fatalf("create entry = %d: %s", entryRec.Code, entryRec.Body.String())
		}
		var entryMach domain.Machine
		_ = json.Unmarshal(entryRec.Body.Bytes(), &entryMach)

		certRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/certificates", map[string]any{
			"domains":       []string{"*.example.com"},
			"acme_provider": "self_signed",
			"issue_now":     true,
		}, authHdr)
		if certRec.Code != http.StatusCreated {
			t.Fatalf("create cert = %d: %s", certRec.Code, certRec.Body.String())
		}
		var certResp struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(certRec.Body.Bytes(), &certResp)

		hy2Rec := doReq(t, srv, http.MethodPost, "/el-wiz/api/inbounds", map[string]any{
			"machine_id":     entryMach.ID,
			"tag":            "entry-hy2",
			"protocol":       "hysteria2",
			"listen":         "0.0.0.0",
			"listen_port":    51821,
			"tls_mode":       "acme_cert",
			"certificate_id": certResp.ID,
			"settings_json":  `{"server_name":"hy2.example.com"}`,
		}, authHdr)
		if hy2Rec.Code != http.StatusCreated {
			t.Fatalf("create entry hy2 = %d: %s", hy2Rec.Code, hy2Rec.Body.String())
		}

		// 1st WireGuard tunnel (omitted entry_listen_endpoint) -> auto-allocates 51820.
		prov1 := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine":          map[string]any{"name": "nat-wg-1"},
			"tunnel": map[string]any{
				"transport":        "wireguard",
				"entry_local_port": 18443,
			},
			"entry_forward": map[string]any{"mode": "stream_sni", "sni": "wg1.example.com"},
		}, authHdr)
		if prov1.Code != http.StatusCreated {
			t.Fatalf("1st wg provision = %d: %s", prov1.Code, prov1.Body.String())
		}
		var resp1 wizardProvisionResponse
		_ = json.Unmarshal(prov1.Body.Bytes(), &resp1)
		if resp1.ReverseTunnel == nil || resp1.ReverseTunnel.EntryListenEndpoint != "203.0.113.70:51820" {
			t.Fatalf("expected 1st wg endpoint 203.0.113.70:51820, got %+v", resp1.ReverseTunnel)
		}

		// 2nd WireGuard tunnel (omitted entry_listen_endpoint) -> skips 51820 (tunnel) and 51821 (hy2), allocates 51822.
		prov2 := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine":          map[string]any{"name": "nat-wg-2"},
			"tunnel": map[string]any{
				"transport":        "wireguard",
				"entry_local_port": 18444,
			},
			"entry_forward": map[string]any{"mode": "stream_sni", "sni": "wg2.example.com"},
		}, authHdr)
		if prov2.Code != http.StatusCreated {
			t.Fatalf("2nd wg provision = %d: %s", prov2.Code, prov2.Body.String())
		}
		var resp2 wizardProvisionResponse
		_ = json.Unmarshal(prov2.Body.Bytes(), &resp2)
		if resp2.ReverseTunnel == nil || resp2.ReverseTunnel.EntryListenEndpoint != "203.0.113.70:51822" {
			t.Fatalf("expected 2nd wg endpoint 203.0.113.70:51822, got %+v", resp2.ReverseTunnel)
		}

		// Explicit UDP port collision against existing WireGuard tunnel (:51820) -> 409 Conflict.
		colTun := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine":          map[string]any{"name": "nat-wg-col-1"},
			"domain":           "wg3.example.com",
			"tunnel": map[string]any{
				"transport":             "wireguard",
				"entry_listen_endpoint": "203.0.113.70:51820",
				"entry_local_port":      18445,
			},
			"entry_forward": map[string]any{"mode": "stream_sni", "sni": "wg3.example.com"},
		}, authHdr)
		if colTun.Code != http.StatusConflict {
			t.Fatalf("explicit wg port collision with tunnel = %d, want 409: %s", colTun.Code, colTun.Body.String())
		}

		// Explicit UDP port collision against Entry Hysteria2 UDP inbound (:51821) -> 409 Conflict.
		colHy2 := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine":          map[string]any{"name": "nat-wg-col-2"},
			"domain":           "wg4.example.com",
			"tunnel": map[string]any{
				"transport":             "wireguard",
				"entry_listen_endpoint": "wg://203.0.113.70:51821",
				"entry_local_port":      18446,
			},
			"entry_forward": map[string]any{"mode": "stream_sni", "sni": "wg4.example.com"},
		}, authHdr)
		if colHy2.Code != http.StatusConflict {
			t.Fatalf("explicit wg port collision with hy2 inbound = %d, want 409: %s", colHy2.Code, colHy2.Body.String())
		}

		// Verify compiled Entry sing-box config has distinct WireGuard listen_ports (51820 and 51822).
		desired, err := hub.CompileDesiredState(ctx, entryMach.ID)
		if err != nil {
			t.Fatalf("Hub.CompileDesiredState(entry) failed: %v", err)
		}
		var sbCfg struct {
			Endpoints []struct {
				Type       string `json:"type"`
				ListenPort int    `json:"listen_port"`
			} `json:"endpoints"`
		}
		if err := json.Unmarshal(desired.Singbox.ConfigJSON, &sbCfg); err != nil {
			t.Fatalf("unmarshal sing-box config: %v", err)
		}
		seenPorts := map[int]int{}
		for _, ep := range sbCfg.Endpoints {
			if ep.Type == "wireguard" {
				seenPorts[ep.ListenPort]++
			}
		}
		if len(seenPorts) != 2 || seenPorts[51820] != 1 || seenPorts[51822] != 1 {
			t.Fatalf("expected distinct WireGuard listen_ports {51820, 51822}, got %+v", seenPorts)
		}
	})

	t.Run("multi_tunnel_direct_port_auto_alloc_and_409_collisions", func(t *testing.T) {
		srv, _, hub, token := newWizardTestEnv(t, nil, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		entryRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/machines", map[string]any{
			"name":          "entry-direct-multi",
			"region":        "US",
			"public_ip":     "203.0.113.80",
			"network_mode":  "public",
			"edge_443_mode": "singbox_direct",
		}, authHdr)
		if entryRec.Code != http.StatusCreated {
			t.Fatalf("create entry = %d: %s", entryRec.Code, entryRec.Body.String())
		}
		var entryMach domain.Machine
		_ = json.Unmarshal(entryRec.Body.Bytes(), &entryMach)

		// Occupy 20444 with an Entry inbound and 20445 with a raw Nginx config.
		inbRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/inbounds", map[string]any{
			"machine_id":  entryMach.ID,
			"tag":         "entry-inb-20444",
			"protocol":    "vless",
			"listen":      "127.0.0.1",
			"listen_port": 20444,
			"tls_mode":    "none",
		}, authHdr)
		if inbRec.Code != http.StatusCreated {
			t.Fatalf("create entry inbound = %d: %s", inbRec.Code, inbRec.Body.String())
		}

		nginxRawRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/nginx-configs", map[string]any{
			"machine_id":  entryMach.ID,
			"kind":        "stream_sni",
			"name":        "manual-raw-20445",
			"template_id": "raw",
			"raw_content": "server {\n    listen 0.0.0.0:20445;\n    proxy_pass 127.0.0.1:19999;\n}\n",
		}, authHdr)
		if nginxRawRec.Code != http.StatusCreated {
			t.Fatalf("create raw nginx = %d: %s", nginxRawRec.Code, nginxRawRec.Body.String())
		}

		// 1st direct_port (omitted public_port) -> allocates 20443.
		prov1 := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine":          map[string]any{"name": "nat-dp-1"},
			"tunnel": map[string]any{
				"transport":        "wireguard",
				"entry_local_port": 18443,
			},
			"entry_forward": map[string]any{"mode": "direct_port"},
		}, authHdr)
		if prov1.Code != http.StatusCreated {
			t.Fatalf("1st direct_port provision = %d: %s", prov1.Code, prov1.Body.String())
		}
		var resp1 wizardProvisionResponse
		_ = json.Unmarshal(prov1.Body.Bytes(), &resp1)
		if len(resp1.Nodes) != 1 || resp1.Nodes[0].ServerPort != 20443 {
			t.Fatalf("expected 1st direct_port node ServerPort=20443, got %+v", resp1.Nodes)
		}

		// 2nd direct_port (omitted public_port) -> skips 20443 (prior direct_port), 20444 (inbound), 20445 (raw nginx), allocates 20446.
		prov2 := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine":          map[string]any{"name": "nat-dp-2"},
			"tunnel": map[string]any{
				"transport":        "wireguard",
				"entry_local_port": 18444,
			},
			"entry_forward": map[string]any{"mode": "direct_port"},
		}, authHdr)
		if prov2.Code != http.StatusCreated {
			t.Fatalf("2nd direct_port provision = %d: %s", prov2.Code, prov2.Body.String())
		}
		var resp2 wizardProvisionResponse
		_ = json.Unmarshal(prov2.Body.Bytes(), &resp2)
		if len(resp2.Nodes) != 1 || resp2.Nodes[0].ServerPort != 20446 {
			t.Fatalf("expected 2nd direct_port node ServerPort=20446, got %+v", resp2.Nodes)
		}

		// Explicit collision vs existing direct_port Nginx (20443) -> 409.
		colNginx := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine":          map[string]any{"name": "nat-dp-col-nginx"},
			"tunnel": map[string]any{
				"transport":        "wireguard",
				"entry_local_port": 18445,
			},
			"entry_forward": map[string]any{"mode": "direct_port", "public_port": 20443},
		}, authHdr)
		if colNginx.Code != http.StatusConflict {
			t.Fatalf("direct_port vs nginx collision = %d, want 409: %s", colNginx.Code, colNginx.Body.String())
		}

		// Explicit collision vs raw Nginx listen directive without ListenPorts (20445) -> 409.
		colRaw := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine":          map[string]any{"name": "nat-dp-col-raw"},
			"tunnel": map[string]any{
				"transport":        "wireguard",
				"entry_local_port": 18446,
			},
			"entry_forward": map[string]any{"mode": "direct_port", "public_port": 20445},
		}, authHdr)
		if colRaw.Code != http.StatusConflict {
			t.Fatalf("direct_port vs raw nginx collision = %d, want 409: %s", colRaw.Code, colRaw.Body.String())
		}

		// Explicit collision vs existing tunnel entry_local_port (18443) -> 409.
		colTun := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine":          map[string]any{"name": "nat-dp-col-tun"},
			"tunnel": map[string]any{
				"transport":        "wireguard",
				"entry_local_port": 18447,
			},
			"entry_forward": map[string]any{"mode": "direct_port", "public_port": 18443},
		}, authHdr)
		if colTun.Code != http.StatusConflict {
			t.Fatalf("direct_port vs tunnel entry_local_port collision = %d, want 409: %s", colTun.Code, colTun.Body.String())
		}

		// Explicit collision vs existing Entry inbound (20444) -> 409.
		colInb := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":         "nat_reverse_landing",
			"entry_machine_id": entryMach.ID,
			"machine":          map[string]any{"name": "nat-dp-col-inb"},
			"tunnel": map[string]any{
				"transport":        "wireguard",
				"entry_local_port": 18448,
			},
			"entry_forward": map[string]any{"mode": "direct_port", "public_port": 20444},
		}, authHdr)
		if colInb.Code != http.StatusConflict {
			t.Fatalf("direct_port vs inbound collision = %d, want 409: %s", colInb.Code, colInb.Body.String())
		}

		desired, err := hub.CompileDesiredState(ctx, entryMach.ID)
		if err != nil {
			t.Fatalf("Hub.CompileDesiredState(entry direct_port) failed: %v", err)
		}
		if desired.Nginx == nil || len(desired.Nginx.Streams) != 3 {
			t.Fatalf("expected 3 stream configs (manual 20445 + 20443 + 20446), got %+v", desired.Nginx)
		}
	})

	t.Run("reuse_public_nginx_stream_sni_merges_443_router_and_guards_collisions", func(t *testing.T) {
		srv, st, hub, token := newWizardTestEnv(t, nil, nil)
		authHdr := map[string]string{"Authorization": "Bearer " + token}

		certRec := doReq(t, srv, http.MethodPost, "/el-wiz/api/certificates", map[string]any{
			"domains":       []string{"*.example.com"},
			"acme_provider": "self_signed",
			"issue_now":     true,
		}, authHdr)
		if certRec.Code != http.StatusCreated {
			t.Fatalf("create cert = %d: %s", certRec.Code, certRec.Body.String())
		}
		var certResp struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(certRec.Body.Bytes(), &certResp)

		// 1st public_nginx_stream_sni site on a new machine.
		prov1 := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":       "public_nginx_stream_sni",
			"machine":        map[string]any{"name": "shared-edge", "region": "US", "public_ip": "198.51.100.60"},
			"domain":         "site1.example.com",
			"certificate_id": certResp.ID,
			"protocols": map[string]any{
				"http_port": 7443,
				"vless_ws": map[string]any{
					"enabled":     true,
					"tag":         "vless-ws-1",
					"listen_port": 10080,
					"ws_path":     "/ws1",
				},
				"vless_reality": map[string]any{
					"enabled":          true,
					"tag":              "vless-reality-1",
					"listen_port":      10443,
					"server_name":      "www.apple.com",
					"handshake_server": "www.apple.com",
					"handshake_port":   443,
				},
			},
		}, authHdr)
		if prov1.Code != http.StatusCreated {
			t.Fatalf("1st site provision = %d: %s", prov1.Code, prov1.Body.String())
		}
		var resp1 wizardProvisionResponse
		_ = json.Unmarshal(prov1.Body.Bytes(), &resp1)

		// Duplicate domain SNI on reused machine -> 409.
		colSNI := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":       "public_nginx_stream_sni",
			"machine_id":     resp1.Machine.ID,
			"domain":         "site1.example.com",
			"certificate_id": certResp.ID,
			"protocols": map[string]any{
				"http_port": 7444,
				"vless_ws": map[string]any{
					"enabled":     true,
					"tag":         "vless-ws-dup-sni",
					"listen_port": 10081,
					"ws_path":     "/ws2",
				},
			},
		}, authHdr)
		if colSNI.Code != http.StatusConflict {
			t.Fatalf("duplicate domain SNI = %d, want 409: %s", colSNI.Code, colSNI.Body.String())
		}

		// Explicit http_port 7443 collision -> 409.
		colHTTP := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":       "public_nginx_stream_sni",
			"machine_id":     resp1.Machine.ID,
			"domain":         "site2.example.com",
			"certificate_id": certResp.ID,
			"protocols": map[string]any{
				"http_port": 7443,
				"vless_ws": map[string]any{
					"enabled":     true,
					"tag":         "vless-ws-dup-http",
					"listen_port": 10081,
					"ws_path":     "/ws2",
				},
			},
		}, authHdr)
		if colHTTP.Code != http.StatusConflict {
			t.Fatalf("explicit http_port 7443 collision = %d, want 409: %s", colHTTP.Code, colHTTP.Body.String())
		}

		// Duplicate Reality SNI on reused machine -> 409.
		colRealitySNI := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":       "public_nginx_stream_sni",
			"machine_id":     resp1.Machine.ID,
			"domain":         "site2.example.com",
			"certificate_id": certResp.ID,
			"protocols": map[string]any{
				"http_port": 7444,
				"vless_reality": map[string]any{
					"enabled":          true,
					"tag":              "vless-reality-2",
					"listen_port":      10444,
					"server_name":      "www.apple.com",
					"handshake_server": "www.apple.com",
					"handshake_port":   443,
				},
			},
		}, authHdr)
		if colRealitySNI.Code != http.StatusConflict {
			t.Fatalf("duplicate reality SNI = %d, want 409: %s", colRealitySNI.Code, colRealitySNI.Body.String())
		}

		// Valid 2nd site on reused machine (omitted http_port -> auto-allocates 7444), with distinct Reality SNI.
		prov2 := doReq(t, srv, http.MethodPost, "/el-wiz/api/wizard/provision", map[string]any{
			"template":       "public_nginx_stream_sni",
			"machine_id":     resp1.Machine.ID,
			"domain":         "site2.example.com",
			"certificate_id": certResp.ID,
			"protocols": map[string]any{
				"vless_ws": map[string]any{
					"enabled":     true,
					"tag":         "vless-ws-2",
					"listen_port": 10081,
					"ws_path":     "/ws2",
				},
				"vless_reality": map[string]any{
					"enabled":          true,
					"tag":              "vless-reality-2",
					"listen_port":      10444,
					"server_name":      "learn.microsoft.com",
					"handshake_server": "learn.microsoft.com",
					"handshake_port":   443,
				},
			},
		}, authHdr)
		if prov2.Code != http.StatusCreated {
			t.Fatalf("2nd site provision = %d: %s", prov2.Code, prov2.Body.String())
		}
		var resp2 wizardProvisionResponse
		_ = json.Unmarshal(prov2.Body.Bytes(), &resp2)
		if resp2.MachineIsNew || resp2.MachineToken != "" {
			t.Fatalf("reused machine must not return machine_token")
		}

		// Store must have exactly ONE stream_sni_router and TWO http_site configs.
		ncs, err := st.ListNginxConfigsByMachine(ctx, resp1.Machine.ID)
		if err != nil {
			t.Fatalf("ListNginxConfigsByMachine: %v", err)
		}
		streamCount := 0
		httpCount := 0
		for _, nc := range ncs {
			if nc.Kind == domain.NginxKindStreamSNI {
				streamCount++
			} else if nc.Kind == domain.NginxKindHTTPSite {
				httpCount++
			}
		}
		if streamCount != 1 || httpCount != 2 {
			t.Fatalf("expected 1 stream_sni_router and 2 http_site configs, got stream=%d http=%d", streamCount, httpCount)
		}

		// Hub.CompileDesiredState must produce a single :443 stream router containing all 4 SNI routes.
		desired, err := hub.CompileDesiredState(ctx, resp1.Machine.ID)
		if err != nil {
			t.Fatalf("Hub.CompileDesiredState(reused nginx) failed: %v", err)
		}
		if desired.Nginx == nil || len(desired.Nginx.Streams) != 1 || len(desired.Nginx.Sites) != 2 {
			t.Fatalf("unexpected DesiredNginx counts: %+v", desired.Nginx)
		}
		streamContent := desired.Nginx.Streams[0].Content
		for _, expectedRoute := range []string{
			"site1.example.com 127.0.0.1:7443;",
			"www.apple.com 127.0.0.1:10443;",
			"site2.example.com 127.0.0.1:7444;",
			"learn.microsoft.com 127.0.0.1:10444;",
		} {
			if !strings.Contains(streamContent, expectedRoute) {
				t.Fatalf("merged stream_sni_router missing route %q:\n%s", expectedRoute, streamContent)
			}
		}
	})
}
