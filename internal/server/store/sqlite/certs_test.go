package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"edgelink/internal/domain"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%s): %v", dbPath, err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st
}

func TestStoreAccessCredentialsCertsAndDeployments(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// 1. AccessCredential CRUD
	cred := &domain.AccessCredential{
		Name:         "CF Prod",
		ProviderType: "Cloudflare",
		SecretEnc:    "aesgcm:cf-secret",
	}
	if err := st.CreateAccessCredential(ctx, cred); err != nil {
		t.Fatalf("CreateAccessCredential: %v", err)
	}
	gotCred, err := st.GetAccessCredential(ctx, cred.ID)
	if err != nil || gotCred.ProviderType != "cloudflare" {
		t.Fatalf("GetAccessCredential = (%+v, %v)", gotCred, err)
	}
	cred.Name = "CF Updated"
	if err := st.UpdateAccessCredential(ctx, cred); err != nil {
		t.Fatalf("UpdateAccessCredential: %v", err)
	}
	creds, err := st.ListAccessCredentials(ctx)
	if err != nil || len(creds) != 1 || creds[0].Name != "CF Updated" {
		t.Fatalf("ListAccessCredentials = (%+v, %v)", creds, err)
	}

	// 2. Certificate CRUD
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(90 * 24 * time.Hour)
	cert := &domain.Certificate{
		Domains:       []string{"*.example.com", "example.com"},
		SANsHash:      "abc123",
		ACMEProvider:  "letsencrypt",
		ChallengeType: "dns-01",
		AccessID:      &cred.ID,
		CertPEM:       "CERT-PEM",
		PrivateKeyEnc: "aesgcm:key",
		Issuer:        "Let's Encrypt",
		NotBefore:     &now,
		NotAfter:      &exp,
		AutoRenew:     true,
		Status:        "valid",
	}
	if err := st.CreateCertificate(ctx, cert); err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	gotCert, err := st.GetCertificate(ctx, cert.ID)
	if err != nil || !reflect.DeepEqual(gotCert.Domains, []string{"*.example.com", "example.com"}) {
		t.Fatalf("GetCertificate = (%+v, %v)", gotCert, err)
	}
	cert.Status = "renewing"
	if err := st.UpdateCertificate(ctx, cert); err != nil {
		t.Fatalf("UpdateCertificate: %v", err)
	}

	// 3. Machine + Inbound + CertDeployment + ListMachinesUsingCertificate
	m1 := &domain.Machine{Name: "sg-1", Region: "SG", TokenHash: "h1"}
	m2 := &domain.Machine{Name: "jp-1", Region: "JP", TokenHash: "h2"}
	m3 := &domain.Machine{Name: "us-unused", Region: "US", TokenHash: "h3"}
	for _, m := range []*domain.Machine{m1, m2, m3} {
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine(%s): %v", m.Name, err)
		}
	}
	inb := &domain.Inbound{
		MachineID:     m1.ID,
		Tag:           "hy2-443",
		Protocol:      domain.ProtocolHysteria2,
		ListenPort:    8443,
		TLSMode:       domain.TLSModeACMECert,
		CertificateID: &cert.ID,
		TransportJSON: "{}",
		SettingsJSON:  "{}",
		Enabled:       true,
	}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	dep := &domain.CertDeployment{
		CertificateID:   cert.ID,
		DeployerType:    "edge_machine",
		TargetMachineID: &m2.ID,
		TargetPathCert:  "/etc/edgelink/certs/" + cert.ID + "/fullchain.pem",
		TargetPathKey:   "/etc/edgelink/certs/" + cert.ID + "/privkey.pem",
		Status:          "pending",
	}
	if err := st.CreateCertDeployment(ctx, dep); err != nil {
		t.Fatalf("CreateCertDeployment: %v", err)
	}

	machIDs, err := st.ListMachinesUsingCertificate(ctx, cert.ID)
	if err != nil {
		t.Fatalf("ListMachinesUsingCertificate: %v", err)
	}
	wantSet := map[string]bool{m1.ID: true, m2.ID: true}
	if len(machIDs) != 2 || !wantSet[machIDs[0]] || !wantSet[machIDs[1]] {
		t.Fatalf("ListMachinesUsingCertificate = %v, want {%s, %s}", machIDs, m1.ID, m2.ID)
	}

	inbs, err := st.ListInboundsByCertificate(ctx, cert.ID)
	if err != nil || len(inbs) != 1 || inbs[0].ID != inb.ID {
		t.Fatalf("ListInboundsByCertificate = (%+v, %v)", inbs, err)
	}

	byMach, err := st.ListCertDeploymentsByMachine(ctx, m2.ID)
	if err != nil || len(byMach) != 1 || byMach[0].ID != dep.ID {
		t.Fatalf("ListCertDeploymentsByMachine = (%+v, %v)", byMach, err)
	}

	dep.Status = "deployed"
	dep.LastDeployedVersion = 1
	if err := st.UpdateCertDeployment(ctx, dep); err != nil {
		t.Fatalf("UpdateCertDeployment: %v", err)
	}
	gotDep, err := st.GetCertDeployment(ctx, dep.ID)
	if err != nil || gotDep.Status != "deployed" {
		t.Fatalf("GetCertDeployment = (%+v, %v)", gotDep, err)
	}

	if err := st.DeleteAccessCredential(ctx, cred.ID); !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	other := &domain.AccessCredential{Name: "Other", ProviderType: "alidns", SecretEnc: "stub"}
	if err := st.CreateAccessCredential(ctx, other); err != nil {
		t.Fatal(err)
	}
	cert.AccessID = &other.ID
	if err := st.UpdateCertificate(ctx, cert); err != nil {
		t.Fatal(err)
	}
	dep.AccessID = &cred.ID
	if err := st.UpdateCertDeployment(ctx, dep); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAccessCredential(ctx, cred.ID); !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	dep.AccessID = nil
	if err := st.UpdateCertDeployment(ctx, dep); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAccessCredential(ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAccessCredential(ctx, cred.ID); err != nil {
		t.Fatalf("DeleteAccessCredential: %v", err)
	}
	afterCredDel, err := st.GetCertificate(ctx, cert.ID)
	if err != nil || afterCredDel.AccessID != nil {
		t.Fatalf("expected AccessID cleared on credential delete, got %+v, err=%v", afterCredDel, err)
	}

	// Deleting cert cascades cert_deployments and sets inbound.certificate_id = NULL.
	if err := st.DeleteCertificate(ctx, cert.ID); err != nil {
		t.Fatalf("DeleteCertificate: %v", err)
	}
	if _, err := st.GetCertDeployment(ctx, dep.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cascaded deployment, got %v", err)
	}
	gotInb, err := st.GetInbound(ctx, inb.ID)
	if err != nil || gotInb.CertificateID != nil {
		t.Fatalf("expected inbound certificate_id cleared on cert delete, got %+v, err=%v", gotInb, err)
	}
}
