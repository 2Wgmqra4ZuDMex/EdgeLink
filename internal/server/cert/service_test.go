package cert

import (
	"bytes"
	"context"
	"encoding/json"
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
	"edgelink/internal/server/store/sqlite"
)

type stubIssuer struct {
	calls atomic.Int32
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
