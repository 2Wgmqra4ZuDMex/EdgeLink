package cert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/challenge"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/entitlement"
	"edgelink/internal/server/store/sqlite"
)

type cfRenewIssuer struct{ t *testing.T }

func (i cfRenewIssuer) Obtain(_ context.Context, req ObtainRequest) (*IssuedCert, error) {
	p, ok := req.DNSProvider.(*cloudflareProvider)
	if !ok || p.zoneID != "original" {
		i.t.Fatal("renewal did not use original credential")
	}
	return GenerateSelfSigned(req.Domains, 90)
}
func TestCloudflareRenewOnlyOriginalConsumers(t *testing.T) {
	st, svc, _ := newCertTestEnv(t)
	ctx := t.Context()
	var seen []string
	WithIssuer(cfRenewIssuer{t})(svc)
	WithNotifier(func(_ context.Context, id string) error { seen = append(seen, id); return nil })(svc)
	original, other := cfCredential(t, svc, "original"), cfCredential(t, svc, "other")
	c, err := svc.CreateCertificate(ctx, CertificateInput{Domains: []string{"edge.example.test"}, ACMEProvider: "letsencrypt", AccessID: &original})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"used", "linked"} {
		if err := st.CreateMachine(ctx, &domain.Machine{ID: id, Name: id, TokenHash: id}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateInbound(ctx, &domain.Inbound{MachineID: "used", Tag: "hy", Protocol: domain.ProtocolHysteria2, ListenPort: 8443, CertificateID: &c.ID, TLSMode: domain.TLSModeACMECert, TransportJSON: "{}", SettingsJSON: "{}", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCloudflareLink(ctx, domain.CloudflareLink{ZoneID: "other", RecordID: "r1", Name: "edge.example.test", AccessID: other, OriginalID: "linked", MachineName: "linked"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueOrRenew(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != "used" {
		t.Fatal(seen)
	}
}

type stubIssuer struct {
	calls atomic.Int32
}

func TestCloudflareCredentialProtection(t *testing.T) {
	st, s, _ := newCertTestEnv(t)
	ctx := t.Context()
	c, err := s.CreateCredential(ctx, "fixed", "cf", map[string]string{"zone_id": testFixedID, "api_token": "dummy"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.UpdateCredential(ctx, c.ID, "", "cf", map[string]string{"zone_id": "", "api_token": "rotated"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := st.GetAccessCredential(ctx, c.ID)
	sec, err := s.decryptSecretMap(raw.SecretEnc)
	if err != nil || sec["zone_id"] != testFixedID || sec["api_token"] != "rotated" {
		t.Fatal("rotation lost scope")
	}
	if _, err = s.UpdateCredential(ctx, c.ID, "", "", map[string]string{"zone_id": "z2", "api_token": "dummy"}); !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	if _, err = s.UpdateCredential(ctx, c.ID, "", "webhook", map[string]string{"webhook_url": "https://invalid.example"}); !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
}

func (i *stubIssuer) Obtain(_ context.Context, req ObtainRequest) (*IssuedCert, error) {
	i.calls.Add(1)
	if req.DNSProvider == nil {
		return nil, domain.ErrInvalidInput
	}
	if err := req.DNSProvider.Present(req.Domains[0], "tok", "keyauth"); err != nil {
		return nil, err
	}
	defer func() { _ = req.DNSProvider.CleanUp(req.Domains[0], "tok", "keyauth") }()
	return GenerateSelfSigned(req.Domains, 90)
}

func newCertTestEnv(t *testing.T) (*sqlite.Store, *Service, *stubIssuer) {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "cert.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key, err := crypto.DeriveKey("cert-test-master-key")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	iss := &stubIssuer{}
	svc := NewService(st, key, WithIssuer(iss))
	return st, svc, iss
}

func TestService_SelfSignedManualACMEAndLeastPrivilege(t *testing.T) {
	ctx := context.Background()
	st, svc, iss := newCertTestEnv(t)

	// Create 3 machines: mA uses certA, mB uses certB, mC uses nothing.
	mA := &domain.Machine{Name: "edge-a", Region: "SG", TokenHash: "ha"}
	mB := &domain.Machine{Name: "edge-b", Region: "JP", TokenHash: "hb"}
	mC := &domain.Machine{Name: "edge-c", Region: "US", TokenHash: "hc"}
	for _, m := range []*domain.Machine{mA, mB, mC} {
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
	}

	// 1. Self-signed cert bound to mA inbound.
	certA, err := svc.CreateCertificate(ctx, CertificateInput{
		Domains:      []string{"*.a.example.com", "a.example.com"},
		ACMEProvider: "self_signed",
		IssueNow:     true,
	})
	if err != nil || certA.Status != "valid" || certA.CertPEM == "" || certA.PrivateKeyEnc == "" {
		t.Fatalf("CreateCertificate self_signed = (%+v, %v)", certA, err)
	}
	inbA := &domain.Inbound{
		MachineID:     mA.ID,
		Tag:           "hy2-a",
		Protocol:      domain.ProtocolHysteria2,
		ListenPort:    8443,
		TLSMode:       domain.TLSModeACMECert,
		CertificateID: &certA.ID,
		TransportJSON: "{}",
		SettingsJSON:  `{"server_name":"sg.a.example.com"}`,
		Enabled:       true,
	}
	if err := st.CreateInbound(ctx, inbA); err != nil {
		t.Fatalf("CreateInbound mA: %v", err)
	}

	// 2. Manual PEM cert bound to mB inbound.
	manPair, err := GenerateSelfSigned([]string{"b.example.org"}, 180)
	if err != nil {
		t.Fatalf("GenerateSelfSigned manual fixture: %v", err)
	}
	certB, err := svc.CreateCertificate(ctx, CertificateInput{
		ACMEProvider: "manual",
		CertPEM:      manPair.CertPEM,
		KeyPEM:       manPair.KeyPEM,
	})
	if err != nil || len(certB.Domains) != 1 || certB.Domains[0] != "b.example.org" {
		t.Fatalf("CreateCertificate manual = (%+v, %v)", certB, err)
	}
	inbB := &domain.Inbound{
		MachineID:     mB.ID,
		Tag:           "trojan-b",
		Protocol:      domain.ProtocolTrojan,
		ListenPort:    443,
		TLSMode:       domain.TLSModeACMECert,
		CertificateID: &certB.ID,
		TransportJSON: "{}",
		SettingsJSON:  `{"server_name":"b.example.org"}`,
		Enabled:       true,
	}
	if err := st.CreateInbound(ctx, inbB); err != nil {
		t.Fatalf("CreateInbound mB: %v", err)
	}

	// Verify least-privilege BuildMachineCerts: mA gets ONLY certA, mB ONLY certB, mC empty.
	pathsA, desiredA, err := svc.BuildMachineCerts(ctx, mA.ID)
	if err != nil || len(desiredA) != 1 || desiredA[0].ID != certA.ID || pathsA[certA.ID].CertPath == "" {
		t.Fatalf("BuildMachineCerts(mA) = (%+v, %+v, %v)", pathsA, desiredA, err)
	}
	_, desiredB, err := svc.BuildMachineCerts(ctx, mB.ID)
	if err != nil || len(desiredB) != 1 || desiredB[0].ID != certB.ID {
		t.Fatalf("BuildMachineCerts(mB) = (%+v, %v)", desiredB, err)
	}
	_, desiredC, err := svc.BuildMachineCerts(ctx, mC.ID)
	if err != nil || len(desiredC) != 0 {
		t.Fatalf("BuildMachineCerts(mC) expected empty, got (%+v, %v)", desiredC, err)
	}

	// 3. ACME DNS-01 cert backed by webhook credential + in-memory handler + external webhook & local_file deployers.
	var dnsMu sync.Mutex
	var dnsActions []string
	var deployRecv atomic.Int32

	origNewClient := newHTTPClient
	newHTTPClient = func() *http.Client {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				switch req.URL.Host {
				case "dns.mock.local":
					var body map[string]string
					raw, _ := io.ReadAll(req.Body)
					_ = json.Unmarshal(raw, &body)
					dnsMu.Lock()
					dnsActions = append(dnsActions, body["action"])
					dnsMu.Unlock()
					rec.WriteHeader(http.StatusOK)
				case "deploy.mock.local":
					if req.Header.Get("Authorization") != "Bearer ext-tok" {
						rec.WriteHeader(http.StatusUnauthorized)
					} else {
						deployRecv.Add(1)
						rec.WriteHeader(http.StatusOK)
					}
				default:
					rec.WriteHeader(http.StatusNotFound)
				}
				return rec.Result(), nil
			}),
		}
	}
	t.Cleanup(func() { newHTTPClient = origNewClient })

	var notified []string
	svc.SetNotifier(func(_ context.Context, machineID string) error {
		notified = append(notified, machineID)
		return nil
	})

	cred, err := svc.CreateCredential(ctx, "HookDNS", "webhook", map[string]string{
		"webhook_url":  "https://dns.mock.local/challenge",
		"bearer_token": "dns-tok",
	})
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	certC, err := svc.CreateCertificate(ctx, CertificateInput{
		Domains:      []string{"*.c.example.net"},
		ACMEProvider: "letsencrypt_staging",
		AccessID:     &cred.ID,
		IssueNow:     true,
	})
	if err != nil || certC.Status != "valid" || iss.calls.Load() != 1 {
		t.Fatalf("CreateCertificate ACME = (%+v, %v), calls=%d", certC, err, iss.calls.Load())
	}
	if len(dnsActions) != 2 || dnsActions[0] != "present" || dnsActions[1] != "cleanup" {
		t.Fatalf("expected DNS present+cleanup, got %v", dnsActions)
	}

	// Add webhook deployer + local_file deployer + edge_machine deployer to certC.
	localCert := filepath.Join(t.TempDir(), "out", "fullchain.pem")
	localKey := filepath.Join(t.TempDir(), "out", "privkey.pem")
	depCfg, _ := json.Marshal(map[string]string{"url": "https://deploy.mock.local/hook", "bearer_token": "ext-tok"})
	if err := svc.CreateDeployment(ctx, &domain.CertDeployment{
		CertificateID: certC.ID,
		DeployerType:  "webhook",
		ConfigJSON:    string(depCfg),
	}); err != nil {
		t.Fatalf("CreateDeployment webhook: %v", err)
	}
	if err := svc.CreateDeployment(ctx, &domain.CertDeployment{
		CertificateID:  certC.ID,
		DeployerType:   "local_file",
		TargetPathCert: localCert,
		TargetPathKey:  localKey,
	}); err != nil {
		t.Fatalf("CreateDeployment local_file: %v", err)
	}
	if err := svc.CreateDeployment(ctx, &domain.CertDeployment{
		CertificateID:   certC.ID,
		DeployerType:    "edge_machine",
		TargetMachineID: &mC.ID,
	}); err != nil {
		t.Fatalf("CreateDeployment edge_machine: %v", err)
	}

	// Expire certC soon and test CheckAndRenewDue.
	nearExp := time.Now().UTC().Add(5 * 24 * time.Hour)
	certC.NotAfter = &nearExp
	if err := st.UpdateCertificate(ctx, certC); err != nil {
		t.Fatalf("UpdateCertificate expire soon: %v", err)
	}

	renewed, err := svc.CheckAndRenewDue(ctx, time.Now().UTC())
	if err != nil || renewed != 1 || iss.calls.Load() != 2 {
		t.Fatalf("CheckAndRenewDue = (%d, %v), calls=%d", renewed, err, iss.calls.Load())
	}
	if deployRecv.Load() != 1 {
		t.Fatalf("expected webhook deployment triggered once, got %d", deployRecv.Load())
	}
	rawDiskCert, err := os.ReadFile(localCert)
	if err != nil || !strings.Contains(string(rawDiskCert), "BEGIN CERTIFICATE") {
		t.Fatalf("expected local_file cert written, got err=%v", err)
	}
	if len(notified) == 0 || notified[len(notified)-1] != mC.ID {
		t.Fatalf("expected edge_machine %s notified on renewal, got %v", mC.ID, notified)
	}

	// Confirm mC now receives certC via edge_machine deployment!
	_, desiredC, err = svc.BuildMachineCerts(ctx, mC.ID)
	if err != nil || len(desiredC) != 1 || desiredC[0].ID != certC.ID {
		t.Fatalf("BuildMachineCerts(mC) after deployment = (%+v, %v)", desiredC, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body == nil {
		r.Body = io.NopCloser(bytes.NewReader(nil))
	}
	return f(r)
}

func TestDNS01Providers_ImplementPropagationTimeout(t *testing.T) {
	cases := []struct {
		providerType string
		secret       map[string]string
	}{
		{"cloudflare", map[string]string{"api_token": "tok"}},
		{"alidns", map[string]string{"access_key_id": "id", "access_key_secret": "sec"}},
		{"dnspod", map[string]string{"secret_id": "id", "secret_key": "sec"}},
		{"webhook", map[string]string{"webhook_url": "https://dns.example.com/hook"}},
	}
	for _, tc := range cases {
		prov, err := NewDNS01Provider(tc.providerType, tc.secret)
		if err != nil {
			t.Fatalf("NewDNS01Provider(%s): %v", tc.providerType, err)
		}
		pt, ok := prov.(challenge.ProviderTimeout)
		if !ok {
			t.Fatalf("%s provider does not implement challenge.ProviderTimeout", tc.providerType)
		}
		timeout, interval := pt.Timeout()
		if timeout != 180*time.Second || interval != 3*time.Second {
			t.Fatalf("%s Timeout() = (%v, %v), want (180s, 3s)", tc.providerType, timeout, interval)
		}
	}
}

func TestBuildMachineCerts_IncludesNginxOnlyCertificates(t *testing.T) {
	ctx := context.Background()
	st, svc, _ := newCertTestEnv(t)

	m1 := &domain.Machine{Name: "edge-nginx-cert", Region: "US", TokenHash: "h-nginx-1"}
	if err := st.CreateMachine(ctx, m1); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	c1, err := svc.CreateCertificate(ctx, CertificateInput{
		Domains:      []string{"decoy.example.com"},
		ACMEProvider: "self_signed",
		IssueNow:     true,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	ncfg := &domain.NginxConfig{
		MachineID:        m1.ID,
		Kind:             domain.NginxKindHTTPSite,
		Name:             "decoy-site",
		Domains:          []string{"decoy.example.com"},
		ListenPorts:      []int{443},
		CertificateID:    &c1.ID,
		TemplateID:       "http_decoy",
		TemplateVarsJSON: `{"upstream_url":"https://example.org"}`,
		Enabled:          true,
	}
	if err := st.CreateNginxConfig(ctx, ncfg); err != nil {
		t.Fatalf("CreateNginxConfig: %v", err)
	}

	// 1. Enabled nginx_config bundles cert with DefaultCertPaths even without inbounds/deployments.
	paths, desired, err := svc.BuildMachineCerts(ctx, m1.ID)
	if err != nil {
		t.Fatalf("BuildMachineCerts(enabled): %v", err)
	}
	wantCertPath, wantKeyPath := DefaultCertPaths(c1.ID)
	if len(desired) != 1 || desired[0].ID != c1.ID || desired[0].CertPEM != c1.CertPEM {
		t.Fatalf("desired = %+v, want 1 cert %s", desired, c1.ID)
	}
	if paths[c1.ID].CertPath != wantCertPath || paths[c1.ID].KeyPath != wantKeyPath {
		t.Fatalf("paths[%s] = %+v, want (%q, %q)", c1.ID, paths[c1.ID], wantCertPath, wantKeyPath)
	}

	// 2. Disabled nginx_config excludes cert from bundle.
	ncfg.Enabled = false
	if err := st.UpdateNginxConfig(ctx, ncfg); err != nil {
		t.Fatalf("UpdateNginxConfig(disable): %v", err)
	}
	paths, desired, err = svc.BuildMachineCerts(ctx, m1.ID)
	if err != nil {
		t.Fatalf("BuildMachineCerts(disabled): %v", err)
	}
	if len(desired) != 0 || len(paths) != 0 {
		t.Fatalf("expected empty certs for disabled nginx_config, got paths=%+v desired=%+v", paths, desired)
	}

	// 3. Re-enable + edge_machine deployment custom path overrides DefaultCertPaths.
	ncfg.Enabled = true
	if err := st.UpdateNginxConfig(ctx, ncfg); err != nil {
		t.Fatalf("UpdateNginxConfig(re-enable): %v", err)
	}
	customCert := "/custom/nginx/certs/decoy.crt"
	customKey := "/custom/nginx/certs/decoy.key"
	if err := svc.CreateDeployment(ctx, &domain.CertDeployment{
		CertificateID:   c1.ID,
		DeployerType:    "edge_machine",
		TargetMachineID: &m1.ID,
		TargetPathCert:  customCert,
		TargetPathKey:   customKey,
	}); err != nil {
		t.Fatalf("CreateDeployment: %v", err)
	}
	paths, desired, err = svc.BuildMachineCerts(ctx, m1.ID)
	if err != nil {
		t.Fatalf("BuildMachineCerts(custom override): %v", err)
	}
	if len(desired) != 1 || desired[0].PathCert != customCert || desired[0].PathKey != customKey {
		t.Fatalf("expected custom paths in desiredCert, got %+v", desired)
	}
	if paths[c1.ID].CertPath != customCert || paths[c1.ID].KeyPath != customKey {
		t.Fatalf("expected custom paths in compiler map, got %+v", paths[c1.ID])
	}

	// 3b. ReverseTunnel CertificateID bundles cert on Entry machine even when NginxConfig/Deployments don't reference it.
	tunPair, err := GenerateSelfSigned([]string{"quic-tun.example.com"}, 90)
	if err != nil {
		t.Fatalf("GenerateSelfSigned(cTun): %v", err)
	}
	cTun, err := svc.CreateCertificate(ctx, CertificateInput{
		Domains:       []string{"quic-tun.example.com"},
		ACMEProvider:  "manual",
		ChallengeType: "manual",
		CertPEM:       tunPair.CertPEM,
		KeyPEM:        tunPair.KeyPEM,
	})
	if err != nil {
		t.Fatalf("CreateCertificate(cTun): %v", err)
	}
	mNat := &domain.Machine{Name: "nat-cert-test", TokenHash: "h-nat-cert"}
	if err := st.CreateMachine(ctx, mNat); err != nil {
		t.Fatalf("CreateMachine(mNat): %v", err)
	}
	inbNat := &domain.Inbound{MachineID: mNat.ID, Tag: "nat-vless", Protocol: domain.ProtocolVLESS, ListenPort: 20443, Enabled: true}
	if err := st.CreateInbound(ctx, inbNat); err != nil {
		t.Fatalf("CreateInbound(inbNat): %v", err)
	}
	tun := &domain.ReverseTunnel{
		Name:                "quic-cert-bundle",
		EntryMachineID:      m1.ID,
		TargetMachineID:     mNat.ID,
		Transport:           domain.TunnelTransportQUICMux,
		EntryListenEndpoint: "quic://quic-tun.example.com:29443",
		EntryLocalPort:      18443,
		TargetInboundID:     inbNat.ID,
		CertificateID:       &cTun.ID,
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, tun); err != nil {
		t.Fatalf("CreateReverseTunnel: %v", err)
	}
	paths, desired, err = svc.BuildMachineCerts(ctx, m1.ID)
	if err != nil {
		t.Fatalf("BuildMachineCerts(tunnel): %v", err)
	}
	var foundTunCert bool
	for _, dc := range desired {
		if dc.ID == cTun.ID {
			foundTunCert = true
		}
	}
	if !foundTunCert {
		t.Fatalf("expected reverse tunnel cert %s bundled on entry, got %+v", cTun.ID, desired)
	}
	if _, ok := paths[cTun.ID]; !ok {
		t.Fatalf("expected reverse tunnel cert %s in compiler paths, got %+v", cTun.ID, paths)
	}

	// 4. IssueOrRenew notifies machine bound only via nginx_configs.
	var notified []string
	svc.SetNotifier(func(_ context.Context, machineID string) error {
		notified = append(notified, machineID)
		return nil
	})
	if _, err := svc.IssueOrRenew(ctx, c1.ID); err != nil {
		t.Fatalf("IssueOrRenew: %v", err)
	}
	if len(notified) != 1 || notified[0] != m1.ID {
		t.Fatalf("notified = %v, want [%s]", notified, m1.ID)
	}
}

type failingTestIssuer struct{}

func (failingTestIssuer) Obtain(_ context.Context, _ ObtainRequest) (*IssuedCert, error) {
	return nil, context.DeadlineExceeded
}

func TestService_HookBusEventsAndEmptyConfigFallback(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "hookbus.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key, _ := crypto.DeriveKey("hookbus-test-key")

	bus := entitlement.NewHookBus(16)
	defer bus.Close()

	var mu sync.Mutex
	var eventTypes []domain.EventType
	bus.Subscribe(func(e domain.Event) {
		mu.Lock()
		eventTypes = append(eventTypes, e.Type)
		mu.Unlock()
	})

	svc := NewService(st, key, WithIssuer(&stubIssuer{}), WithHookBus(bus))

	// 1. IssueOrRenew success emits EventCertRenewed.
	cOK, err := svc.CreateCertificate(ctx, CertificateInput{
		Domains:      []string{"ok.example.com"},
		ACMEProvider: "self_signed",
		IssueNow:     false,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	if _, err := svc.IssueOrRenew(ctx, cOK.ID); err != nil {
		t.Fatalf("IssueOrRenew success: %v", err)
	}

	// 2. Empty-string keys in config_json do not shadow credential values.
	sshCred, err := svc.CreateCredential(ctx, "ssh-cred", "ssh", map[string]string{
		"host":                 "198.51.100.20",
		"port":                 "22",
		"username":             "deploy",
		"password":             "secret-pass",
		"host_key_fingerprint": "SHA256:testfp",
	})
	if err != nil {
		t.Fatalf("CreateCredential ssh: %v", err)
	}
	err = svc.CreateDeployment(ctx, &domain.CertDeployment{
		CertificateID:  cOK.ID,
		DeployerType:   "ssh",
		TargetPathCert: "/etc/ssl/ok.crt",
		TargetPathKey:  "/etc/ssl/ok.key",
		AccessID:       &sshCred.ID,
		ConfigJSON:     `{"host_key_fingerprint":"","post_command":""}`,
	})
	if err != nil {
		t.Fatalf("CreateDeployment ssh with blank override should fall back to credential: %v", err)
	}

	// 3. TriggerDeployment failure emits EventCertRenewFailed.
	badWhCfg, _ := json.Marshal(map[string]any{"url": "http://127.0.0.1:1/unreachable"})
	badDep := &domain.CertDeployment{
		CertificateID: cOK.ID,
		DeployerType:  "webhook",
		ConfigJSON:    string(badWhCfg),
	}
	if err := svc.CreateDeployment(ctx, badDep); err != nil {
		t.Fatalf("CreateDeployment webhook: %v", err)
	}
	if _, err := svc.TriggerDeployment(ctx, badDep.ID); err == nil {
		t.Fatalf("expected TriggerDeployment failure")
	}

	// 4. ACME renew failure emits EventCertRenewFailed.
	failSvc := NewService(st, key, WithIssuer(failingTestIssuer{}), WithHookBus(bus))
	cFail, err := failSvc.CreateCertificate(ctx, CertificateInput{
		Domains:      []string{"fail.example.com"},
		ACMEProvider: "letsencrypt",
		IssueNow:     false,
	})
	if err != nil {
		t.Fatalf("CreateCertificate fail: %v", err)
	}
	if _, err := failSvc.IssueOrRenew(ctx, cFail.ID); err == nil {
		t.Fatalf("expected IssueOrRenew ACME failure")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(eventTypes)
		mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(eventTypes) != 3 ||
		eventTypes[0] != domain.EventCertRenewed ||
		eventTypes[1] != domain.EventCertRenewFailed ||
		eventTypes[2] != domain.EventCertRenewFailed {
		t.Fatalf("unexpected HookBus events: %v", eventTypes)
	}
}

func TestService_ConfigJSONNullAndInvalidHandling(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "nullcfg.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key, err := crypto.DeriveKey("nullcfg-test-key")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	bus := entitlement.NewHookBus(16)
	defer bus.Close()

	var mu sync.Mutex
	var failedEvents int
	bus.Subscribe(func(e domain.Event) {
		if e.Type == domain.EventCertRenewFailed {
			mu.Lock()
			failedEvents++
			mu.Unlock()
		}
	})

	svc := NewService(st, key, WithIssuer(&stubIssuer{}), WithHookBus(bus))
	c, err := svc.CreateCertificate(ctx, CertificateInput{
		Domains:      []string{"nullcfg.example.com"},
		ACMEProvider: "self_signed",
		IssueNow:     true,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	outDir := t.TempDir()
	certPath := filepath.Join(outDir, "fullchain.pem")
	keyPath := filepath.Join(outDir, "privkey.pem")

	// 1. CreateDeployment must reject config_json: "null" with ErrInvalidInput (no nil-map panic).
	err = svc.CreateDeployment(ctx, &domain.CertDeployment{
		CertificateID:  c.ID,
		DeployerType:   "local_file",
		TargetPathCert: certPath,
		TargetPathKey:  keyPath,
		ConfigJSON:     "null",
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("CreateDeployment(config_json=null) err = %v, want ErrInvalidInput", err)
	}

	// 2. Persisted config_json: "null" on local_file must not panic in TriggerDeployment.
	localDep := &domain.CertDeployment{
		CertificateID:  c.ID,
		DeployerType:   "local_file",
		TargetPathCert: certPath,
		TargetPathKey:  keyPath,
		ConfigJSON:     "null",
	}
	if err := st.CreateCertDeployment(ctx, localDep); err != nil {
		t.Fatalf("store.CreateCertDeployment local_file: %v", err)
	}
	res, err := svc.TriggerDeployment(ctx, localDep.ID)
	if err != nil || res.Status != "deployed" {
		t.Fatalf("TriggerDeployment(local_file, config_json=null) = (%+v, %v), want deployed", res, err)
	}

	// 3. Persisted config_json: "null" on webhook (missing url) must not panic and must mark error + emit event.
	whNullDep := &domain.CertDeployment{
		CertificateID: c.ID,
		DeployerType:  "webhook",
		ConfigJSON:    "null",
	}
	if err := st.CreateCertDeployment(ctx, whNullDep); err != nil {
		t.Fatalf("store.CreateCertDeployment webhook null: %v", err)
	}
	res, err = svc.TriggerDeployment(ctx, whNullDep.ID)
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("TriggerDeployment(webhook, config_json=null) err = %v, want ErrInvalidInput", err)
	}
	if res == nil || res.Status != "error" || res.LastError == "" {
		t.Fatalf("expected error status persisted for webhook null config, got %+v", res)
	}

	// 4. Persisted malformed config_json must return explicit ErrInvalidInput and mark error.
	badJSONDep := &domain.CertDeployment{
		CertificateID: c.ID,
		DeployerType:  "webhook",
		ConfigJSON:    "{not-valid-json",
	}
	if err := st.CreateCertDeployment(ctx, badJSONDep); err != nil {
		t.Fatalf("store.CreateCertDeployment bad json: %v", err)
	}
	res, err = svc.TriggerDeployment(ctx, badJSONDep.ID)
	if !errors.Is(err, domain.ErrInvalidInput) || !strings.Contains(err.Error(), "invalid config_json") {
		t.Fatalf("TriggerDeployment(malformed config_json) err = %v, want invalid config_json ErrInvalidInput", err)
	}
	if res == nil || res.Status != "error" || !strings.Contains(res.LastError, "invalid config_json") {
		t.Fatalf("expected invalid config_json persisted in LastError, got %+v", res)
	}

	// 5. DistributeCertificate (also called by StartRenewLoop) must not panic on persisted null/malformed configs.
	if err := svc.DistributeCertificate(ctx, c.ID); err == nil {
		t.Fatalf("expected DistributeCertificate to report errors for invalid persisted targets")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := failedEvents
		mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if failedEvents < 3 {
		t.Fatalf("expected at least 3 EventCertRenewFailed events, got %d", failedEvents)
	}
}

func TestService_EdgeMachineNotifyErrorAndOfflineHandling(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "cert-edge-status.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key, err := crypto.DeriveKey("cert-edge-status-key")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	bus := entitlement.NewHookBus(16)
	defer bus.Close()
	var evMu sync.Mutex
	var failedEvents []domain.Event
	bus.Subscribe(func(e domain.Event) {
		if e.Type == domain.EventCertRenewFailed {
			evMu.Lock()
			failedEvents = append(failedEvents, e)
			evMu.Unlock()
		}
	})

	var notifyErr error
	svc := NewService(st, key, WithIssuer(&stubIssuer{}), WithHookBus(bus), WithNotifier(func(_ context.Context, _ string) error {
		return notifyErr
	}))

	mBound := &domain.Machine{Name: "edge-bound", Region: "US", TokenHash: "h-bound"}
	mStandalone := &domain.Machine{Name: "edge-standalone", Region: "US", TokenHash: "h-standalone"}
	for _, m := range []*domain.Machine{mBound, mStandalone} {
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
	}

	c, err := svc.CreateCertificate(ctx, CertificateInput{
		Domains:      []string{"edge-status.example.com"},
		ACMEProvider: "self_signed",
		IssueNow:     true,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	if err := st.CreateInbound(ctx, &domain.Inbound{
		MachineID:     mBound.ID,
		Tag:           "tr-bound",
		Protocol:      domain.ProtocolTrojan,
		ListenPort:    443,
		TLSMode:       domain.TLSModeACMECert,
		CertificateID: &c.ID,
		Enabled:       true,
	}); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	depBound := &domain.CertDeployment{
		CertificateID:   c.ID,
		DeployerType:    "edge_machine",
		TargetMachineID: &mBound.ID,
	}
	depStandalone := &domain.CertDeployment{
		CertificateID:   c.ID,
		DeployerType:    "edge_machine",
		TargetMachineID: &mStandalone.ID,
	}
	if err := svc.CreateDeployment(ctx, depBound); err != nil {
		t.Fatalf("CreateDeployment bound: %v", err)
	}
	if err := svc.CreateDeployment(ctx, depStandalone); err != nil {
		t.Fatalf("CreateDeployment standalone: %v", err)
	}

	// 1. Offline target on DistributeCertificate -> status "pending" (never "deployed"), version stays 0.
	notifyErr = domain.ErrMachineOffline
	if err := svc.DistributeCertificate(ctx, c.ID); err != nil {
		t.Fatalf("DistributeCertificate when machine offline should queue cleanly without error, got %v", err)
	}
	gotBound, _ := st.GetCertDeployment(ctx, depBound.ID)
	gotStandalone, _ := st.GetCertDeployment(ctx, depStandalone.ID)
	if gotBound.Status != "pending" || gotBound.LastDeployedVersion != 0 || gotBound.LastError == "" {
		t.Fatalf("bound offline deployment = %+v, want pending v0 with last_error", gotBound)
	}
	if gotStandalone.Status != "pending" || gotStandalone.LastDeployedVersion != 0 || gotStandalone.LastError == "" {
		t.Fatalf("standalone offline deployment = %+v, want pending v0 with last_error", gotStandalone)
	}

	// 2. Offline target on TriggerDeployment -> returns ErrMachineOffline, status stays "pending", emits EventCertRenewFailed.
	resTrig, err := svc.TriggerDeployment(ctx, depStandalone.ID)
	if !errors.Is(err, domain.ErrMachineOffline) {
		t.Fatalf("TriggerDeployment offline err = %v, want ErrMachineOffline", err)
	}
	if resTrig == nil || resTrig.Status != "pending" || resTrig.LastDeployedVersion != 0 {
		t.Fatalf("TriggerDeployment offline result = %+v, want pending v0", resTrig)
	}

	// 3. Non-offline notify error during DistributeCertificate -> marks "error" (never "deployed") and emits EventCertRenewFailed.
	notifyErr = errors.New("cluster: connection send queue full")
	if err := svc.DistributeCertificate(ctx, c.ID); err == nil {
		t.Fatalf("expected DistributeCertificate error when notify fails")
	}
	gotBoundErr, _ := st.GetCertDeployment(ctx, depBound.ID)
	gotStandaloneErr, _ := st.GetCertDeployment(ctx, depStandalone.ID)
	if gotBoundErr.Status != "error" || !strings.Contains(gotBoundErr.LastError, "send queue full") || gotBoundErr.LastDeployedVersion != 0 {
		t.Fatalf("expected bound deployment error status, got %+v", gotBoundErr)
	}
	if gotStandaloneErr.Status != "error" || !strings.Contains(gotStandaloneErr.LastError, "send queue full") || gotStandaloneErr.LastDeployedVersion != 0 {
		t.Fatalf("expected standalone deployment error status, got %+v", gotStandaloneErr)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		evMu.Lock()
		n := len(failedEvents)
		evMu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	evMu.Lock()
	nFailed := len(failedEvents)
	evMu.Unlock()
	if nFailed < 2 {
		t.Fatalf("expected >= 2 EventCertRenewFailed events, got %d", nFailed)
	}

	// 4. Recovery: notify succeeds -> both deployments transition to "deployed" v1 with empty LastError.
	notifyErr = nil
	if err := svc.DistributeCertificate(ctx, c.ID); err != nil {
		t.Fatalf("DistributeCertificate recovery failed: %v", err)
	}
	gotBoundOK, _ := st.GetCertDeployment(ctx, depBound.ID)
	gotStandaloneOK, _ := st.GetCertDeployment(ctx, depStandalone.ID)
	if gotBoundOK.Status != "deployed" || gotBoundOK.LastDeployedVersion != 1 || gotBoundOK.LastError != "" {
		t.Fatalf("expected bound deployed v1, got %+v", gotBoundOK)
	}
	if gotStandaloneOK.Status != "deployed" || gotStandaloneOK.LastDeployedVersion != 1 || gotStandaloneOK.LastError != "" {
		t.Fatalf("expected standalone deployed v1, got %+v", gotStandaloneOK)
	}
}
