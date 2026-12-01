package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"edgelink/internal/server/cert"
	"edgelink/web"
)

func TestAPI_CredentialsCertificatesDeploymentsAndInboundBinding(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/ops_cert")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// Stealth check: unmounted root paths return 404.
	if rec := doReq(t, srv, http.MethodGet, "/api/certificates", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("stealth /api/certificates = %d, want 404", rec.Code)
	}

	// 1. Create DNS Credential -> secret values MUST never be echoed in JSON responses.
	credRec := doReq(t, srv, http.MethodPost, "/ops_cert/api/credentials", map[string]any{
		"name":          "CF Main",
		"provider_type": "cloudflare",
		"secret": map[string]string{
			"api_token": "super-secret-cf-token-12345",
		},
	}, authHdr)
	if credRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/credentials = %d: %s", credRec.Code, credRec.Body.String())
	}
	if strings.Contains(credRec.Body.String(), "super-secret-cf-token-12345") {
		t.Fatalf("credential create leaked secret: %s", credRec.Body.String())
	}
	var credResp struct {
		ID         string   `json:"id"`
		SecretKeys []string `json:"secret_keys"`
	}
	_ = json.Unmarshal(credRec.Body.Bytes(), &credResp)
	if credResp.ID == "" || len(credResp.SecretKeys) != 1 || credResp.SecretKeys[0] != "api_token" {
		t.Fatalf("unexpected credential response: %+v", credResp)
	}

	// List credentials also redacted.
	listCredRec := doReq(t, srv, http.MethodGet, "/ops_cert/api/credentials", nil, authHdr)
	if listCredRec.Code != http.StatusOK || strings.Contains(listCredRec.Body.String(), "super-secret-cf-token-12345") {
		t.Fatalf("GET /api/credentials failed or leaked secret: %d %s", listCredRec.Code, listCredRec.Body.String())
	}

	// 2. Create self-signed wildcard cert.
	certRec := doReq(t, srv, http.MethodPost, "/ops_cert/api/certificates", map[string]any{
		"domains":       []string{"*.example.com", "example.com"},
		"acme_provider": "self_signed",
		"issue_now":     true,
	}, authHdr)
	if certRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/certificates = %d: %s", certRec.Code, certRec.Body.String())
	}
	if strings.Contains(certRec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("certificate response leaked private key PEM: %s", certRec.Body.String())
	}
	var certResp struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	_ = json.Unmarshal(certRec.Body.Bytes(), &certResp)
	if certResp.ID == "" || certResp.Status != "valid" {
		t.Fatalf("unexpected cert response: %+v", certResp)
	}

	// 3. Create Machine + Hysteria2 Inbound bound to certificate_id + port_hopping.
	machRec := doReq(t, srv, http.MethodPost, "/ops_cert/api/machines", map[string]any{
		"name":      "edge-cert-1",
		"region":    "SG",
		"public_ip": "198.51.100.1",
	}, authHdr)
	if machRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/machines = %d: %s", machRec.Code, machRec.Body.String())
	}
	var machResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(machRec.Body.Bytes(), &machResp)

	inbRec := doReq(t, srv, http.MethodPost, "/ops_cert/api/inbounds", map[string]any{
		"machine_id":     machResp.ID,
		"tag":            "hy2-443",
		"protocol":       "hysteria2",
		"listen_port":    8443,
		"tls_mode":       "acme_cert",
		"certificate_id": certResp.ID,
		"settings_json":  `{"server_name":"sg.example.com","port_hopping":"20000-40000","hop_interval":30}`,
	}, authHdr)
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/inbounds = %d: %s", inbRec.Code, inbRec.Body.String())
	}

	// Nonexistent certificate_id must be rejected cleanly with 400.
	badInbRec := doReq(t, srv, http.MethodPost, "/ops_cert/api/inbounds", map[string]any{
		"machine_id":     machResp.ID,
		"tag":            "hy2-bad-cert",
		"protocol":       "hysteria2",
		"listen_port":    8444,
		"tls_mode":       "acme_cert",
		"certificate_id": "nonexistent-cert-id",
	}, authHdr)
	if badInbRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for nonexistent certificate_id, got %d: %s", badInbRec.Code, badInbRec.Body.String())
	}

	// Verify certificate view reports inbounds_count = 1.
	getCertRec := doReq(t, srv, http.MethodGet, "/ops_cert/api/certificates/"+certResp.ID, nil, authHdr)
	var certView struct {
		InboundsCount int `json:"inbounds_count"`
		DaysRemaining int `json:"days_remaining"`
	}
	_ = json.Unmarshal(getCertRec.Body.Bytes(), &certView)
	if certView.InboundsCount != 1 || certView.DaysRemaining < 300 {
		t.Fatalf("unexpected cert view: %+v", certView)
	}

	// 4. Create & trigger local_file deployment.
	outDir := t.TempDir()
	depRec := doReq(t, srv, http.MethodPost, "/ops_cert/api/certificates/"+certResp.ID+"/deployments", map[string]any{
		"deployer_type":    "local_file",
		"target_path_cert": filepath.Join(outDir, "fullchain.pem"),
		"target_path_key":  filepath.Join(outDir, "privkey.pem"),
	}, authHdr)
	if depRec.Code != http.StatusCreated {
		t.Fatalf("POST deployment = %d: %s", depRec.Code, depRec.Body.String())
	}
	var depResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(depRec.Body.Bytes(), &depResp)

	trigRec := doReq(t, srv, http.MethodPost, "/ops_cert/api/cert-deployments/"+depResp.ID+"/trigger", nil, authHdr)
	if trigRec.Code != http.StatusOK {
		t.Fatalf("POST trigger = %d: %s", trigRec.Code, trigRec.Body.String())
	}

	// 5. Deleting certificate bumps affected machine DesiredVersion.
	beforeMach, _ := st.GetMachine(context.Background(), machResp.ID)
	delRec := doReq(t, srv, http.MethodDelete, "/ops_cert/api/certificates/"+certResp.ID, nil, authHdr)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE certificate = %d: %s", delRec.Code, delRec.Body.String())
	}
	afterMach, _ := st.GetMachine(context.Background(), machResp.ID)
	if afterMach.DesiredVersion <= beforeMach.DesiredVersion {
		t.Fatalf("expected machine desired_version bumped on cert delete: before=%d after=%d", beforeMach.DesiredVersion, afterMach.DesiredVersion)
	}
}

type failingACMEIssuer struct {
	err error
}

func (f failingACMEIssuer) Obtain(_ context.Context, _ cert.ObtainRequest) (*cert.IssuedCert, error) {
	return nil, f.err
}

func TestAPI_CertificateACMEErrorSurfacesDetail(t *testing.T) {
	srv, st, hub, masterKey := newTestAPIServer(t, "/ops_cert_err")
	webFS, err := web.DistFS()
	if err != nil {
		t.Fatalf("web.DistFS: %v", err)
	}
	customCertSvc := cert.NewService(
		st,
		masterKey,
		cert.WithIssuer(failingACMEIssuer{err: errors.New("acme: NXDOMAIN looking up TXT for _acme-challenge.example.com")}),
	)
	srv, err = NewServer(st, hub, Config{
		AdminPath:   srv.AdminPath(),
		MasterKey:   masterKey,
		WebFS:       webFS,
		CertService: customCertSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	credRec := doReq(t, srv, http.MethodPost, "/ops_cert_err/api/credentials", map[string]any{
		"name":          "CF Err Test",
		"provider_type": "cloudflare",
		"secret":        map[string]string{"api_token": "tok"},
	}, authHdr)
	if credRec.Code != http.StatusCreated {
		t.Fatalf("POST credential = %d: %s", credRec.Code, credRec.Body.String())
	}
	var credResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(credRec.Body.Bytes(), &credResp)

	// Issue now failure -> 502 with specific upstream detail instead of opaque 500.
	failCreateRec := doReq(t, srv, http.MethodPost, "/ops_cert_err/api/certificates", map[string]any{
		"domains":       []string{"*.example.com"},
		"acme_provider": "letsencrypt",
		"access_id":     credResp.ID,
		"issue_now":     true,
	}, authHdr)
	if failCreateRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on failing ACME issue_now, got %d: %s", failCreateRec.Code, failCreateRec.Body.String())
	}
	if !strings.Contains(failCreateRec.Body.String(), "NXDOMAIN looking up TXT") {
		t.Fatalf("expected detailed ACME error message, got: %s", failCreateRec.Body.String())
	}
	if strings.Contains(failCreateRec.Body.String(), "internal server error") {
		t.Fatalf("must not mask ACME failure as internal server error: %s", failCreateRec.Body.String())
	}
}

func TestCertDeployersProvidersAndSSHCredential(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/ops_m2a")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// 1. GET /api/cert-deployments/providers returns all 10 provider schemas.
	provRec := doReq(t, srv, http.MethodGet, "/ops_m2a/api/cert-deployments/providers", nil, authHdr)
	if provRec.Code != http.StatusOK {
		t.Fatalf("GET /api/cert-deployments/providers = %d: %s", provRec.Code, provRec.Body.String())
	}
	var deployProviders []cert.DeployProviderInfo
	if err := json.Unmarshal(provRec.Body.Bytes(), &deployProviders); err != nil {
		t.Fatalf("decode deploy providers: %v", err)
	}
	if len(deployProviders) != 10 {
		t.Fatalf("deployProviders len = %d, want 10", len(deployProviders))
	}
	seenDeployIDs := map[string]bool{}
	for _, p := range deployProviders {
		seenDeployIDs[p.ID] = true
		if p.ID == "tencent_clb" {
			for _, f := range p.Fields {
				if f.Key == "domain" {
					t.Fatalf("tencent_clb should not expose unused domain field: %+v", p.Fields)
				}
			}
		}
	}
	for _, wantID := range []string{
		"edge_machine", "cloudflare_ssl", "aliyun_cdn", "aliyun_slb", "aliyun_esa",
		"tencent_cdn", "tencent_clb", "ssh", "webhook", "local_file",
	} {
		if !seenDeployIDs[wantID] {
			t.Fatalf("missing deploy provider %q in /api/cert-deployments/providers", wantID)
		}
	}

	// Non-GET on /api/cert-deployments/providers returns 405.
	badMethRec := doReq(t, srv, http.MethodPost, "/ops_m2a/api/cert-deployments/providers", map[string]any{}, authHdr)
	if badMethRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/cert-deployments/providers = %d, want 405", badMethRec.Code)
	}

	// 2. GET /api/credentials/providers includes "ssh".
	credProvRec := doReq(t, srv, http.MethodGet, "/ops_m2a/api/credentials/providers", nil, authHdr)
	if credProvRec.Code != http.StatusOK || !strings.Contains(credProvRec.Body.String(), `"ssh"`) {
		t.Fatalf("GET /api/credentials/providers = %d: %s", credProvRec.Code, credProvRec.Body.String())
	}

	// 3. POST /api/credentials with provider_type="ssh" redacts secrets and returns 201.
	badSSHRec := doReq(t, srv, http.MethodPost, "/ops_m2a/api/credentials", map[string]any{
		"name":          "incomplete-ssh",
		"provider_type": "ssh",
		"secret":        map[string]string{"host": "198.51.100.1"},
	}, authHdr)
	if badSSHRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for incomplete ssh credential, got %d: %s", badSSHRec.Code, badSSHRec.Body.String())
	}

	sshCredRec := doReq(t, srv, http.MethodPost, "/ops_m2a/api/credentials", map[string]any{
		"name":          "edge-ssh",
		"provider_type": "ssh",
		"secret": map[string]string{
			"host":                 "198.51.100.10",
			"port":                 "2222",
			"username":             "deploy",
			"private_key":          "SUPER-SECRET-PRIVATE-KEY-VALUE",
			"host_key_fingerprint": "SHA256:mockfingerprint",
		},
	}, authHdr)
	if sshCredRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/credentials (ssh) = %d: %s", sshCredRec.Code, sshCredRec.Body.String())
	}
	if strings.Contains(sshCredRec.Body.String(), "SUPER-SECRET-PRIVATE-KEY-VALUE") || strings.Contains(sshCredRec.Body.String(), "198.51.100.10") {
		t.Fatalf("ssh credential response leaked secret values: %s", sshCredRec.Body.String())
	}
	var sshCredView cert.CredentialView
	if err := json.Unmarshal(sshCredRec.Body.Bytes(), &sshCredView); err != nil {
		t.Fatalf("decode ssh credential view: %v", err)
	}
	if sshCredView.ProviderType != "ssh" || len(sshCredView.SecretKeys) != 5 {
		t.Fatalf("unexpected ssh credential view: %+v", sshCredView)
	}

	// PUT /api/credentials/{id} with empty secret preserves existing secret.
	updRec := doReq(t, srv, http.MethodPut, "/ops_m2a/api/credentials/"+sshCredView.ID, map[string]any{
		"name": "edge-ssh-renamed",
	}, authHdr)
	if updRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/credentials/{id} = %d: %s", updRec.Code, updRec.Body.String())
	}

	// 4. Create self-signed cert & test SSH path/host-key validation + webhook 502 error surfacing.
	certRec := doReq(t, srv, http.MethodPost, "/ops_m2a/api/certificates", map[string]any{
		"domains":       []string{"ssh.example.com"},
		"acme_provider": "self_signed",
		"issue_now":     true,
	}, authHdr)
	if certRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/certificates = %d: %s", certRec.Code, certRec.Body.String())
	}
	var certResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(certRec.Body.Bytes(), &certResp)

	// Invalid SSH path rejected with 400.
	badDepRec := doReq(t, srv, http.MethodPost, "/ops_m2a/api/certificates/"+certResp.ID+"/deployments", map[string]any{
		"deployer_type":    "ssh",
		"access_id":        sshCredView.ID,
		"target_path_cert": "/etc/ssl/../evil.pem",
		"target_path_key":  "/etc/ssl/key.pem",
	}, authHdr)
	if badDepRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSH traversal path, got %d: %s", badDepRec.Code, badDepRec.Body.String())
	}

	// Valid SSH deployment creation succeeds.
	sshDepRec := doReq(t, srv, http.MethodPost, "/ops_m2a/api/certificates/"+certResp.ID+"/deployments", map[string]any{
		"deployer_type":    "ssh",
		"access_id":        sshCredView.ID,
		"target_path_cert": "/etc/nginx/ssl/fullchain.pem",
		"target_path_key":  "/etc/nginx/ssl/privkey.pem",
	}, authHdr)
	if sshDepRec.Code != http.StatusCreated {
		t.Fatalf("POST /deployments (ssh) = %d: %s", sshDepRec.Code, sshDepRec.Body.String())
	}

	// Upstream failing webhook surfaces 502 Bad Gateway (not 500) and updates status="error".
	failHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("upstream webhook rejected payload"))
	}))
	defer failHook.Close()

	whCfg, _ := json.Marshal(map[string]any{"url": failHook.URL})
	whDepRec := doReq(t, srv, http.MethodPost, "/ops_m2a/api/certificates/"+certResp.ID+"/deployments", map[string]any{
		"deployer_type": "webhook",
		"config_json":   string(whCfg),
	}, authHdr)
	if whDepRec.Code != http.StatusCreated {
		t.Fatalf("POST /deployments (webhook) = %d: %s", whDepRec.Code, whDepRec.Body.String())
	}
	var whDep struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(whDepRec.Body.Bytes(), &whDep)

	trigFailRec := doReq(t, srv, http.MethodPost, "/ops_m2a/api/cert-deployments/"+whDep.ID+"/trigger", nil, authHdr)
	if trigFailRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream deployment error, got %d: %s", trigFailRec.Code, trigFailRec.Body.String())
	}
	if !strings.Contains(trigFailRec.Body.String(), "webhook deploy HTTP 500") {
		t.Fatalf("expected upstream error detail, got: %s", trigFailRec.Body.String())
	}

	listDepsRec := doReq(t, srv, http.MethodGet, "/ops_m2a/api/cert-deployments?certificate_id="+certResp.ID, nil, authHdr)
	if listDepsRec.Code != http.StatusOK || !strings.Contains(listDepsRec.Body.String(), `"status":"error"`) {
		t.Fatalf("expected deployment status=error after failed trigger: %d %s", listDepsRec.Code, listDepsRec.Body.String())
	}
}

func TestAPI_CertDeploymentNullConfigJSONReturns400(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/ops_m2a_null")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	certRec := doReq(t, srv, http.MethodPost, "/ops_m2a_null/api/certificates", map[string]any{
		"domains":       []string{"nullcfg.example.com"},
		"acme_provider": "self_signed",
		"issue_now":     true,
	}, authHdr)
	if certRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/certificates = %d: %s", certRec.Code, certRec.Body.String())
	}
	var certResp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(certRec.Body.Bytes(), &certResp); err != nil {
		t.Fatalf("decode cert response: %v", err)
	}

	outDir := t.TempDir()
	localNullRec := doReq(t, srv, http.MethodPost, "/ops_m2a_null/api/certificates/"+certResp.ID+"/deployments", map[string]any{
		"deployer_type":    "local_file",
		"target_path_cert": filepath.Join(outDir, "fullchain.pem"),
		"target_path_key":  filepath.Join(outDir, "privkey.pem"),
		"config_json":      "null",
	}, authHdr)
	if localNullRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for local_file config_json=\"null\", got %d: %s", localNullRec.Code, localNullRec.Body.String())
	}
	if !strings.Contains(localNullRec.Body.String(), "config_json must be a JSON object") {
		t.Fatalf("unexpected error body for config_json=\"null\": %s", localNullRec.Body.String())
	}

	whNullRec := doReq(t, srv, http.MethodPost, "/ops_m2a_null/api/certificates/"+certResp.ID+"/deployments", map[string]any{
		"deployer_type": "webhook",
		"config_json":   "null",
	}, authHdr)
	if whNullRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for webhook config_json=\"null\", got %d: %s", whNullRec.Code, whNullRec.Body.String())
	}
}

func TestAPI_OfflineEdgeMachineTriggerNeverMarksDeployed(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/ops_m2_off")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	machRec := doReq(t, srv, http.MethodPost, "/ops_m2_off/api/machines", map[string]any{
		"name":      "m-off",
		"region":    "US",
		"public_ip": "198.51.100.55",
	}, authHdr)
	if machRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/machines = %d: %s", machRec.Code, machRec.Body.String())
	}
	var mach struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(machRec.Body.Bytes(), &mach)

	certRec := doReq(t, srv, http.MethodPost, "/ops_m2_off/api/certificates", map[string]any{
		"domains":       []string{"offline-edge.example.com"},
		"acme_provider": "self_signed",
		"issue_now":     true,
	}, authHdr)
	if certRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/certificates = %d: %s", certRec.Code, certRec.Body.String())
	}
	var certResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(certRec.Body.Bytes(), &certResp)

	depRec := doReq(t, srv, http.MethodPost, "/ops_m2_off/api/certificates/"+certResp.ID+"/deployments", map[string]any{
		"deployer_type":     "edge_machine",
		"target_machine_id": mach.ID,
	}, authHdr)
	if depRec.Code != http.StatusCreated {
		t.Fatalf("POST /deployments = %d: %s", depRec.Code, depRec.Body.String())
	}
	var dep struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(depRec.Body.Bytes(), &dep)

	trigRec := doReq(t, srv, http.MethodPost, "/ops_m2_off/api/cert-deployments/"+dep.ID+"/trigger", nil, authHdr)
	if trigRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /trigger while target offline = %d, want 503: %s", trigRec.Code, trigRec.Body.String())
	}

	listRec := doReq(t, srv, http.MethodGet, "/ops_m2_off/api/cert-deployments?certificate_id="+certResp.ID, nil, authHdr)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /cert-deployments = %d: %s", listRec.Code, listRec.Body.String())
	}
	var deps []struct {
		ID                  string `json:"id"`
		Status              string `json:"status"`
		LastDeployedVersion int    `json:"last_deployed_version"`
		LastError           string `json:"last_error"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &deps)
	if len(deps) != 1 || deps[0].Status == "deployed" || deps[0].Status != "pending" || deps[0].LastDeployedVersion != 0 {
		t.Fatalf("offline edge_machine deployment must be pending v0, got %+v", deps)
	}
}
