package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"edgelink/internal/domain"
)

func TestAPI_NginxBlacklistEditorRemovalAndRequiredConfirmation(t *testing.T) {
	for _, scenario := range []string{"editor_removal_waits_for_edge", "http_requires_confirmation"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			srv, st, _, _ := newTestAPIServer(t, "/ops")
			token, _ := bootstrapAndLogin(t, srv)
			auth := map[string]string{"Authorization": "Bearer " + token}
			machine := &domain.Machine{Name: "test edge", TokenHash: "review-edge"}
			if err := st.CreateMachine(ctx, machine); err != nil {
				t.Fatal(err)
			}
			site := &domain.NginxConfig{MachineID: machine.ID, Name: "test site", Kind: domain.NginxKindHTTPSite,
				TemplateID: "http_decoy", Domains: []string{"site.invalid"}, ListenPorts: []int{80}, Enabled: true,
				TemplateVarsJSON: `{"root_dir":"/srv/decoy"}`}
			if err := st.CreateNginxConfig(ctx, site); err != nil {
				t.Fatal(err)
			}
			base := "/ops/api/nginx-configs/" + site.ID
			address := "198.51.100.4"
			expiry := time.Now().Add(time.Hour)
			if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{
				Address: address, Actor: "operator", Note: "retained note", ExpiresAt: &expiry,
			}); err != nil {
				t.Fatal(err)
			}
			current, err := st.GetNginxConfig(ctx, site.ID)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "http_requires_confirmation" {
				for _, request := range []struct {
					method string
					body   map[string]any
				}{
					{http.MethodPost, map[string]any{"address": "198.51.100.5"}},
					{http.MethodDelete, map[string]any{"address": address, "site_version": current.Version}},
					{http.MethodDelete, map[string]any{"address": address, "machine_id": machine.ID}},
				} {
					r := doReq(t, srv, request.method, base+"/blacklist", request.body, auth)
					if r.Code != http.StatusBadRequest {
						t.Errorf("missing confirmation returned status %d, want 400", r.Code)
					}
				}
				return
			}
			r := doReq(t, srv, http.MethodPut, base, map[string]any{
				"config_version": current.Version, "template_vars_json": site.TemplateVarsJSON,
			}, auth)
			if r.Code != http.StatusOK {
				t.Fatalf("save site edit = %d, want 200", r.Code)
			}
			assertRemoval := func(want string, running int64) {
				t.Helper()
				view, err := st.ListNginxBlacklist(ctx, site.ID, func(string) domain.NginxBlacklistRuntime {
					return domain.NginxBlacklistRuntime{Online: running > 0, RunningVersion: running}
				})
				if err != nil || len(view.Entries) != 1 {
					t.Fatalf("expected removal receipt, got %+v, %v", view, err)
				}
				entry := view.Entries[0]
				if entry.State != want || entry.RemovedAt == nil || entry.Actor != "operator" || entry.ExpiresAt == nil || entry.Note != "retained note" {
					t.Fatalf("unexpected removal receipt: %+v", entry)
				}
			}
			assertRemoval("pending", 0)
			updated, err := st.GetMachine(ctx, machine.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.MarkMachineAppliedVersion(ctx, machine.ID, updated.DesiredVersion, ""); err != nil {
				t.Fatal(err)
			}
			assertRemoval("applied", updated.DesiredVersion)
		})
	}
}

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
	addr := map[string]any{"address": "198.51.100.4", "machine_id": m.ID, "note": "reviewed request", "expires_at": time.Now().UTC().Add(time.Hour)}
	if r := doReq(t, srv, http.MethodPost, path, map[string]any{"address": "2001:db8::1%eth0", "machine_id": m.ID}, auth); r.Code != http.StatusBadRequest {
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
	if r := doReq(t, srv, http.MethodDelete, path, map[string]any{"address": entry.Address, "machine_id": m.ID, "site_version": view.SiteVersion}, auth); r.Code != http.StatusOK {
		t.Fatalf("remove = %d: %s", r.Code, r.Body.String())
	}
	if r := doReq(t, srv, http.MethodPut, base, map[string]string{"template_vars_json": `{"root_dir":"/srv/decoy","security":{"ip_blacklist":["203.0.113.8"]}}`}, auth); r.Code != http.StatusOK {
		t.Fatalf("legacy update = %d: %s", r.Code, r.Body.String())
	}
	r = doReq(t, srv, http.MethodGet, path, nil, auth)
	view = domain.NginxBlacklistView{}
	if err := json.Unmarshal(r.Body.Bytes(), &view); err != nil || len(view.Entries) != 3 || view.Entries[0].RemovedAt == nil || view.Entries[1].RemovedAt == nil || view.Entries[2].Address != "203.0.113.8" || view.Entries[2].Source != "historical" {
		t.Fatalf("unexpected legacy update response: %+v %v", view, err)
	}
}

func TestAPI_NginxBlacklistReviewRegressions(t *testing.T) {
	for _, scenario := range []string{"MachineVersion", "StaleConfirmation", "LegacyForm", "OfflineAfterRestart", "CaseInsensitiveKeys", "LimitAndExpiry"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			srv, store, _, _ := newTestAPIServer(t, "/ops")
			token, _ := bootstrapAndLogin(t, srv)
			headers := map[string]string{"Authorization": "Bearer " + token}
			machine := &domain.Machine{Name: "edge A", TokenHash: "edge-a"}
			if err := store.CreateMachine(ctx, machine); err != nil {
				t.Fatal(err)
			}
			site := &domain.NginxConfig{MachineID: machine.ID, Name: "site", Kind: domain.NginxKindHTTPSite, TemplateID: "http_decoy", Domains: []string{"site.invalid"}, ListenPorts: []int{80}, Enabled: true, TemplateVarsJSON: `{"root_dir":"/srv/decoy"}`}
			if err := store.CreateNginxConfig(ctx, site); err != nil {
				t.Fatal(err)
			}
			base := "/ops/api/nginx-configs/" + site.ID
			blacklist := base + "/blacklist"
			request := func(method, path string, body any, status int) []byte {
				t.Helper()
				r := doReq(t, srv, method, path, body, headers)
				if r.Code != status {
					t.Fatalf("%s status %d, want %d: %s", method, r.Code, status, r.Body.String())
				}
				return r.Body.Bytes()
			}
			entry := map[string]any{"address": "192.0.2.1", "machine_id": machine.ID}
			removeEntry := func() {
				t.Helper()
				current, err := store.GetNginxConfig(ctx, site.ID)
				if err != nil {
					t.Fatal(err)
				}
				request(http.MethodDelete, blacklist, map[string]any{
					"address": entry["address"], "machine_id": entry["machine_id"], "site_version": current.Version,
				}, 200)
			}
			switch scenario {
			case "MachineVersion":
				stale, _ := store.GetMachine(ctx, machine.ID)
				request(http.MethodPost, blacklist, entry, 200)
				banned, _ := store.GetMachine(ctx, machine.ID)
				stale.Name = "edited before the ban"
				if err := store.UpdateMachine(ctx, stale); err != nil {
					t.Fatal(err)
				}
				removeEntry()
				released, _ := store.GetMachine(ctx, machine.ID)
				if released.DesiredVersion <= banned.DesiredVersion {
					t.Fatalf("reused version %d after ban %d", released.DesiredVersion, banned.DesiredVersion)
				}
			case "StaleConfirmation":
				other := &domain.Machine{Name: "edge B", TokenHash: "edge-b"}
				if err := store.CreateMachine(ctx, other); err != nil {
					t.Fatal(err)
				}
				request(http.MethodPut, base, map[string]any{"machine_id": other.ID}, 200)
				t.Run("moved site", func(t *testing.T) {
					r := doReq(t, srv, http.MethodPost, blacklist, map[string]any{"address": "192.0.2.2", "machine_id": machine.ID}, headers)
					if r.Code != http.StatusConflict {
						t.Errorf("expected conflict for moved site, got %d", r.Code)
					}
				})
				entry["machine_id"] = other.ID
				request(http.MethodPost, blacklist, entry, 200)
				old, _ := store.GetNginxConfig(ctx, site.ID)
				removeEntry()
				request(http.MethodPost, blacklist, entry, 200)
				request(http.MethodDelete, blacklist, map[string]any{"address": entry["address"], "machine_id": other.ID, "site_version": old.Version}, 409)
			case "LegacyForm":
				entry["expires_at"] = time.Now().Add(time.Hour).UTC()
				request(http.MethodPost, blacklist, entry, 200)
				request(http.MethodPut, base, map[string]any{"name": "renamed", "template_vars_json": site.TemplateVarsJSON}, 409)
				got := request(http.MethodGet, blacklist, nil, 200)
				if !strings.Contains(string(got), "expires_at") {
					t.Fatal("expiration metadata lost")
				}
				request(http.MethodPut, base, map[string]any{"name": "renamed"}, 200)
			case "OfflineAfterRestart":
				if err := store.UpdateMachineStatus(ctx, machine.ID, domain.MachineStatusOnline, time.Now()); err != nil {
					t.Fatal(err)
				}
				got := request(http.MethodGet, blacklist, nil, 200)
				if !strings.Contains(string(got), `"machine_online":false`) {
					t.Fatal("persisted online state shown without a connection")
				}
				got = request(http.MethodGet, "/ops/api/machines/"+machine.ID, nil, 200)
				if !strings.Contains(string(got), `"status":"offline"`) {
					t.Fatal("machine endpoint showed persisted online status without a connection")
				}
			case "CaseInsensitiveKeys":
				request(http.MethodPut, base, map[string]any{"template_vars_json": `{"root_dir":"/srv/decoy","SECURITY":{"IP_BLACKLIST":["198.51.100.7"],"IP_WHITELIST":["192.0.2.0/24"],"ACCESS_LOG_ENABLED":true}}`}, 200)
				for _, got := range [][]byte{request(http.MethodGet, blacklist, nil, 200), request(http.MethodPost, blacklist, entry, 200)} {
					if !strings.Contains(string(got), "198.51.100.7") || !strings.Contains(string(got), `"allow_only":true`) {
						t.Errorf("uppercase policy lost: %s", got)
					}
				}
				cfg, _ := store.GetNginxConfig(ctx, site.ID)
				if strings.Contains(cfg.TemplateVarsJSON, "IP_BLACKLIST") || !strings.Contains(cfg.TemplateVarsJSON, `"access_log_enabled":true`) {
					t.Fatalf("expected canonical security keys: %s", cfg.TemplateVarsJSON)
				}
			case "LimitAndExpiry":
				addresses := []string{"192.0.2.0/24"}
				for i := 1; i < 200; i++ {
					addresses = append(addresses, fmt.Sprintf("192.0.2.%d", i))
				}
				policy, _ := json.Marshal(map[string]any{"root_dir": "/srv/decoy", "security": map[string]any{"ip_blacklist": addresses}})
				request(http.MethodPut, base, map[string]string{"template_vars_json": string(policy)}, 200)
				request(http.MethodPost, blacklist, map[string]string{"address": "192.0.2.200", "machine_id": machine.ID}, 409)
				got := request(http.MethodGet, blacklist, nil, 200)
				var view domain.NginxBlacklistView
				if err := json.Unmarshal(got, &view); err != nil || len(view.Entries) != 200 || len(view.Entries[0].OtherDenies) != 1 {
					t.Fatal("expected one representative overlap for the /24")
				}
				removeEntry()
				request(http.MethodPost, blacklist, map[string]string{"address": "192.0.2.200", "machine_id": machine.ID}, 200)
			}
		})
	}
}
