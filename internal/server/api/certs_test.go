package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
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
