package sqlite

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"edgelink/internal/domain"
)

func TestNginxConfigCRUDAndRelations(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	m1 := &domain.Machine{
		Name:      "edge-dallas",
		Region:    "US",
		PublicIP:  "45.58.52.188",
		TokenHash: "nginx-test-token-1",
	}
	if err := st.CreateMachine(ctx, m1); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	c1 := &domain.Certificate{
		Domains:       []string{"dls.example.com"},
		SANsHash:      "dls-hash-1",
		ACMEProvider:  "letsencrypt",
		ChallengeType: "dns-01",
		CertPEM:       "CERT-PEM",
		PrivateKeyEnc: "aesgcm:key",
		Status:        "valid",
	}
	if err := st.CreateCertificate(ctx, c1); err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	// 1. CreateNginxConfig with empty TemplateVarsJSON -> defaults to "{}" and Version == 1.
	cfg := &domain.NginxConfig{
		MachineID:     m1.ID,
		Kind:          domain.NginxKindHTTPSite,
		Name:          "dls-decoy",
		Domains:       []string{"dls.example.com"},
		ListenPorts:   []int{80, 443},
		CertificateID: &c1.ID,
		TemplateID:    "http_decoy",
		Enabled:       true,
	}
	if err := st.CreateNginxConfig(ctx, cfg); err != nil {
		t.Fatalf("CreateNginxConfig: %v", err)
	}
	if cfg.ID == "" {
		t.Fatal("expected generated NginxConfig ID")
	}
	if cfg.Version != 1 {
		t.Fatalf("Version = %d, want 1", cfg.Version)
	}
	if cfg.TemplateVarsJSON != "{}" {
		t.Fatalf("TemplateVarsJSON = %q, want {}", cfg.TemplateVarsJSON)
	}
	if cfg.CreatedAt.IsZero() || cfg.UpdatedAt.IsZero() {
		t.Fatalf("expected non-zero CreatedAt/UpdatedAt, got %v / %v", cfg.CreatedAt, cfg.UpdatedAt)
	}

	// 2. GetNginxConfig matches all fields.
	got, err := st.GetNginxConfig(ctx, cfg.ID)
	if err != nil {
		t.Fatalf("GetNginxConfig: %v", err)
	}
	if got.MachineID != m1.ID || got.Kind != domain.NginxKindHTTPSite || got.Name != "dls-decoy" {
		t.Fatalf("unexpected basic fields: %+v", got)
	}
	if !reflect.DeepEqual(got.Domains, []string{"dls.example.com"}) {
		t.Fatalf("Domains = %#v, want [dls.example.com]", got.Domains)
	}
	if !reflect.DeepEqual(got.ListenPorts, []int{80, 443}) {
		t.Fatalf("ListenPorts = %#v, want [80 443]", got.ListenPorts)
	}
	if got.CertificateID == nil || *got.CertificateID != c1.ID {
		t.Fatalf("CertificateID = %v, want %q", got.CertificateID, c1.ID)
	}
	if got.TemplateID != "http_decoy" || got.TemplateVarsJSON != "{}" || !got.Enabled || got.Version != 1 {
		t.Fatalf("unexpected template/state fields: %+v", got)
	}

	// 3. ListNginxConfigs, ByMachine, ByCertificate.
	all, err := st.ListNginxConfigs(ctx)
	if err != nil || len(all) != 1 || all[0].ID != cfg.ID {
		t.Fatalf("ListNginxConfigs = (%+v, %v)", all, err)
	}
	byMachine, err := st.ListNginxConfigsByMachine(ctx, m1.ID)
	if err != nil || len(byMachine) != 1 || byMachine[0].ID != cfg.ID {
		t.Fatalf("ListNginxConfigsByMachine = (%+v, %v)", byMachine, err)
	}
	byCert, err := st.ListNginxConfigsByCertificate(ctx, c1.ID)
	if err != nil || len(byCert) != 1 || byCert[0].ID != cfg.ID {
		t.Fatalf("ListNginxConfigsByCertificate = (%+v, %v)", byCert, err)
	}
	emptyByMachine, err := st.ListNginxConfigsByMachine(ctx, "   ")
	if err != nil || emptyByMachine == nil || len(emptyByMachine) != 0 {
		t.Fatalf("ListNginxConfigsByMachine(empty) = (%#v, %v), want non-nil empty", emptyByMachine, err)
	}
	emptyByCert, err := st.ListNginxConfigsByCertificate(ctx, "")
	if err != nil || emptyByCert == nil || len(emptyByCert) != 0 {
		t.Fatalf("ListNginxConfigsByCertificate(empty) = (%#v, %v), want non-nil empty", emptyByCert, err)
	}

	// 4. ListMachinesUsingCertificate contains m1.ID even with zero inbounds/deployments.
	machinesUsingCert, err := st.ListMachinesUsingCertificate(ctx, c1.ID)
	if err != nil {
		t.Fatalf("ListMachinesUsingCertificate: %v", err)
	}
	if !reflect.DeepEqual(machinesUsingCert, []string{m1.ID}) {
		t.Fatalf("ListMachinesUsingCertificate = %#v, want [%q]", machinesUsingCert, m1.ID)
	}

	// 5. UpdateNginxConfig increments Version to 2 and persists changes.
	prevUpdatedAt := got.UpdatedAt
	cfg.Domains = []string{"dls.example.com", "*.cdn.example.com"}
	cfg.ListenPorts = []int{443, 8443}
	cfg.TemplateVarsJSON = `{"upstream_url":"https://example.org"}`
	cfg.RawContent = "# custom"
	cfg.Enabled = false
	if err := st.UpdateNginxConfig(ctx, cfg); err != nil {
		t.Fatalf("UpdateNginxConfig: %v", err)
	}
	if cfg.Version != 2 {
		t.Fatalf("after UpdateNginxConfig Version = %d, want 2", cfg.Version)
	}
	if cfg.UpdatedAt.Before(prevUpdatedAt) {
		t.Fatalf("UpdatedAt regressed: %v < %v", cfg.UpdatedAt, prevUpdatedAt)
	}
	gotUpdated, err := st.GetNginxConfig(ctx, cfg.ID)
	if err != nil {
		t.Fatalf("GetNginxConfig after update: %v", err)
	}
	if gotUpdated.Version != 2 || gotUpdated.Enabled != false || gotUpdated.RawContent != "# custom" {
		t.Fatalf("unexpected updated record: %+v", gotUpdated)
	}
	if !reflect.DeepEqual(gotUpdated.Domains, []string{"dls.example.com", "*.cdn.example.com"}) {
		t.Fatalf("updated Domains = %#v", gotUpdated.Domains)
	}
	if !reflect.DeepEqual(gotUpdated.ListenPorts, []int{443, 8443}) {
		t.Fatalf("updated ListenPorts = %#v", gotUpdated.ListenPorts)
	}
	if gotUpdated.TemplateVarsJSON != `{"upstream_url":"https://example.org"}` {
		t.Fatalf("updated TemplateVarsJSON = %q", gotUpdated.TemplateVarsJSON)
	}

	// Missing ID update returns ErrNotFound.
	missingCfg := *cfg
	missingCfg.ID = "missing-nginx-id"
	if err := st.UpdateNginxConfig(ctx, &missingCfg); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("UpdateNginxConfig(missing) = %v, want ErrNotFound", err)
	}

	// 6. DeleteCertificate -> ON DELETE SET NULL preserves nginx_config with nil CertificateID.
	if err := st.DeleteCertificate(ctx, c1.ID); err != nil {
		t.Fatalf("DeleteCertificate: %v", err)
	}
	afterCertDelete, err := st.GetNginxConfig(ctx, cfg.ID)
	if err != nil {
		t.Fatalf("GetNginxConfig after DeleteCertificate: %v", err)
	}
	if afterCertDelete.CertificateID != nil {
		t.Fatalf("expected CertificateID == nil after DeleteCertificate, got %v", *afterCertDelete.CertificateID)
	}

	// 7. Invalid inputs & FK constraint errors -> ErrInvalidInput.
	badCertID := "nonexistent-cert"
	invalidCases := []struct {
		name string
		in   *domain.NginxConfig
	}{
		{name: "nil", in: nil},
		{name: "empty machine", in: &domain.NginxConfig{MachineID: "", Kind: domain.NginxKindHTTPSite, Name: "a"}},
		{name: "empty name", in: &domain.NginxConfig{MachineID: m1.ID, Kind: domain.NginxKindHTTPSite, Name: "  "}},
		{name: "invalid kind", in: &domain.NginxConfig{MachineID: m1.ID, Kind: "invalid", Name: "a"}},
		{name: "missing machine FK", in: &domain.NginxConfig{MachineID: "no-such-machine", Kind: domain.NginxKindHTTPSite, Name: "a"}},
		{name: "missing cert FK", in: &domain.NginxConfig{MachineID: m1.ID, Kind: domain.NginxKindHTTPSite, Name: "a", CertificateID: &badCertID}},
	}
	for _, tc := range invalidCases {
		if err := st.CreateNginxConfig(ctx, tc.in); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("CreateNginxConfig(%s) = %v, want ErrInvalidInput", tc.name, err)
		}
	}

	// 8. DeleteNginxConfig -> ErrNotFound on Get and second Delete; empty ID -> ErrInvalidInput.
	if err := st.DeleteNginxConfig(ctx, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("DeleteNginxConfig(empty) = %v, want ErrInvalidInput", err)
	}
	if err := st.DeleteNginxConfig(ctx, cfg.ID); err != nil {
		t.Fatalf("DeleteNginxConfig: %v", err)
	}
	if _, err := st.GetNginxConfig(ctx, cfg.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetNginxConfig after delete = %v, want ErrNotFound", err)
	}
	if err := st.DeleteNginxConfig(ctx, cfg.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("second DeleteNginxConfig = %v, want ErrNotFound", err)
	}

	// 9. Deterministic ordering (created_at ASC, id ASC), nil slice round-trip, and ON DELETE CASCADE.
	sameTime := time.Unix(1700000100, 0).UTC()
	blankCert := "   "
	cfgB := &domain.NginxConfig{
		ID:            "b-id",
		MachineID:     m1.ID,
		Kind:          domain.NginxKindStreamSNI,
		Name:          "stream-b",
		CertificateID: &blankCert,
		Enabled:       true,
		CreatedAt:     sameTime,
		UpdatedAt:     sameTime,
	}
	cfgA := &domain.NginxConfig{
		ID:        "a-id",
		MachineID: m1.ID,
		Kind:      domain.NginxKindSnippet,
		Name:      "snippet-a",
		Enabled:   true,
		CreatedAt: sameTime,
		UpdatedAt: sameTime,
	}
	if err := st.CreateNginxConfig(ctx, cfgB); err != nil {
		t.Fatalf("CreateNginxConfig(cfgB): %v", err)
	}
	if err := st.CreateNginxConfig(ctx, cfgA); err != nil {
		t.Fatalf("CreateNginxConfig(cfgA): %v", err)
	}
	if cfgB.CertificateID != nil {
		t.Fatalf("expected blank CertificateID normalized to nil, got %v", *cfgB.CertificateID)
	}
	if cfgB.Domains == nil || cfgB.ListenPorts == nil {
		t.Fatalf("expected non-nil empty slices on Create, got domains=%#v ports=%#v", cfgB.Domains, cfgB.ListenPorts)
	}

	ordered, err := st.ListNginxConfigsByMachine(ctx, m1.ID)
	if err != nil {
		t.Fatalf("ListNginxConfigsByMachine(ordered): %v", err)
	}
	if len(ordered) != 2 || ordered[0].ID != "a-id" || ordered[1].ID != "b-id" {
		t.Fatalf("expected deterministic order [a-id b-id], got %+v", ordered)
	}
	if ordered[0].Domains == nil || len(ordered[0].Domains) != 0 || ordered[0].ListenPorts == nil || len(ordered[0].ListenPorts) != 0 {
		t.Fatalf("expected non-nil empty slices on read, got %#v / %#v", ordered[0].Domains, ordered[0].ListenPorts)
	}

	// DeleteMachine cascades to nginx_configs.
	if err := st.DeleteMachine(ctx, m1.ID); err != nil {
		t.Fatalf("DeleteMachine: %v", err)
	}
	remaining, err := st.ListNginxConfigs(ctx)
	if err != nil {
		t.Fatalf("ListNginxConfigs after DeleteMachine: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected 0 nginx configs after DeleteMachine cascade, got %d", len(remaining))
	}
}
