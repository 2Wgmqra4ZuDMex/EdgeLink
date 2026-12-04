package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"edgelink/internal/domain"
)

func TestAPI_NginxBlacklistAddAndRemove(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/ops")
	token, _ := bootstrapAndLogin(t, srv)
	auth := map[string]string{"Authorization": "Bearer " + token}
	m := &domain.Machine{Name: "test edge", TokenHash: "edge-test"}
	if err := st.CreateMachine(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	cfg := &domain.NginxConfig{
		MachineID: m.ID, Name: "test site", Kind: domain.NginxKindHTTPSite, TemplateID: "http_decoy",
		Domains: []string{"site.invalid"}, ListenPorts: []int{80}, Enabled: true,
		TemplateVarsJSON: `{"root_dir":"/srv/decoy","security":{"ip_blacklist":["198.51.100.0/24"],"ip_whitelist":["192.0.2.0/24"]}}`,
	}
	if err := st.CreateNginxConfig(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	base := "/ops/api/nginx-configs/" + cfg.ID
	path := base + "/blacklist"
	if r := doReq(t, srv, http.MethodGet, path, nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated blacklist returned %d", r.Code)
	}
	addr := map[string]any{"address": "198.51.100.4", "note": "reviewed request", "expires_at": time.Now().UTC().Add(time.Hour)}
	if r := doReq(t, srv, http.MethodPost, path, map[string]any{"address": "2001:db8::1%eth0"}, auth); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid address response = %d", r.Code)
	}
	r := doReq(t, srv, http.MethodPost, path, addr, auth)
	if r.Code != http.StatusOK {
		t.Fatalf("add = %d: %s", r.Code, r.Body.String())
	}
	var view domain.NginxBlacklistView
	if err := json.Unmarshal(r.Body.Bytes(), &view); err != nil || len(view.Entries) != 2 {
		t.Fatalf("invalid response: %+v %v", view, err)
	}
	entry := view.Entries[1]
	if entry.Address != "198.51.100.4" || entry.Source != "manual" || entry.Actor == "" || entry.Note != "reviewed request" || entry.ExpiresAt == nil || !entry.OutsideAllowlist || len(entry.OtherDenies) != 1 || entry.State != "pending" {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	if r := doReq(t, srv, http.MethodPost, path, addr, auth); r.Code != http.StatusConflict {
		t.Fatalf("duplicate response = %d", r.Code)
	}
	if r := doReq(t, srv, http.MethodPut, base, map[string]any{"config_version": cfg.Version, "template_vars_json": `{}`}, auth); r.Code != http.StatusConflict {
		t.Fatalf("stale site editor response = %d", r.Code)
	}
	if r := doReq(t, srv, http.MethodDelete, path, map[string]string{"address": entry.Address}, auth); r.Code != http.StatusOK {
		t.Fatalf("remove = %d: %s", r.Code, r.Body.String())
	}
	if r := doReq(t, srv, http.MethodPut, base, map[string]string{"template_vars_json": `{"root_dir":"/srv/decoy","security":{"ip_blacklist":["203.0.113.8"]}}`}, auth); r.Code != http.StatusOK {
		t.Fatalf("legacy update = %d: %s", r.Code, r.Body.String())
	}
	r = doReq(t, srv, http.MethodGet, path, nil, auth)
	view = domain.NginxBlacklistView{}
	if err := json.Unmarshal(r.Body.Bytes(), &view); err != nil || len(view.Entries) != 2 || view.Entries[0].RemovedAt == nil || view.Entries[1].Address != "203.0.113.8" || view.Entries[1].Source != "historical" {
		t.Fatalf("unexpected legacy update response: %+v %v", view, err)
	}
}
