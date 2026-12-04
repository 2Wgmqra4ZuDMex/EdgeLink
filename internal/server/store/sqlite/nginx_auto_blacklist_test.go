package sqlite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"edgelink/internal/domain"
)

func TestNginxAutoBlacklistDoesNotConsumeManualCapacity(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	edge := domain.Machine{Name: "fixture", TokenHash: "fixture"}
	check(st.CreateMachine(ctx, &edge))
	addresses := make([]string, 0, 199)
	for i := 1; i <= 199; i++ {
		addresses = append(addresses, fmt.Sprintf("192.0.2.%d", i))
	}
	vars, err := json.Marshal(map[string]any{"security": map[string]any{"ip_blacklist": addresses}})
	check(err)
	site := domain.NginxConfig{MachineID: edge.ID, Kind: domain.NginxKindHTTPSite, Name: "fixture", TemplateID: "http_decoy", Enabled: true, TemplateVarsJSON: string(vars)}
	check(st.CreateNginxConfig(ctx, &site))
	on, now := true, time.Now()
	_, err = st.SetNginxAutoBlacklist(ctx, site.ID, edge.ID, site.Version, &on, nil)
	check(err)
	sweep := func(address string) {
		t.Helper()
		cfg, err := st.GetNginxConfig(ctx, site.ID)
		check(err)
		changed, err := st.SweepNginxAutoBlacklist(ctx, edge.ID, now, []domain.NginxAutoBlacklistCandidates{{SiteID: site.ID, SiteVersion: cfg.Version, Addresses: []string{address}}})
		if err != nil || !changed {
			t.Fatalf("automatic entry %s was not added: %v", address, err)
		}
	}
	sweep("198.51.100.7")
	if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "198.51.100.8"}); err != nil {
		t.Fatalf("200th manual entry was rejected: %v", err)
	}
	if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "198.51.100.9"}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("201st manual entry should exceed the manual limit: %v", err)
	}
	sweep("198.51.100.9")
	view, err := st.ListNginxBlacklist(ctx, site.ID)
	check(err)
	if len(view.Entries) != 202 {
		t.Fatalf("want 200 manual addresses and two automatic addresses, got %d entries", len(view.Entries))
	}
}

func TestNginxSiteEditReplacesCoveredAutomaticBlacklistEntry(t *testing.T) {
	for _, manual := range []string{"198.51.100.78", "198.51.100.0/24"} {
		t.Run(manual, func(t *testing.T) {
			ctx := context.Background()
			st, err := Open(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			edge := domain.Machine{Name: "editor fixture", TokenHash: "editor-fixture"}
			check(st.CreateMachine(ctx, &edge))
			site := domain.NginxConfig{MachineID: edge.ID, Name: "editor fixture", Kind: domain.NginxKindHTTPSite,
				TemplateID: "http_decoy", Enabled: true, TemplateVarsJSON: `{"security":{"access_log_enabled":true,"block_sensitive_paths":true}}`}
			check(st.CreateNginxConfig(ctx, &site))
			now, on := time.Now().UTC(), true
			_, err = st.SetNginxAutoBlacklist(ctx, site.ID, edge.ID, site.Version, &on, nil)
			check(err)
			changed, err := st.SweepNginxAutoBlacklist(ctx, edge.ID, now, []domain.NginxAutoBlacklistCandidates{
				{SiteID: site.ID, SiteVersion: site.Version + 1, Addresses: []string{"198.51.100.78"}},
			})
			check(err)
			if !changed {
				t.Fatal("expected an automatic entry before the edit")
			}
			before, err := st.GetMachine(ctx, edge.ID)
			check(err)
			cfg, err := st.GetNginxConfig(ctx, site.ID)
			check(err)
			siteVersion := cfg.Version
			cfg.TemplateVarsJSON = fmt.Sprintf(`{"security":{"access_log_enabled":true,"block_sensitive_paths":true,"ip_blacklist":[%q]}}`, manual)
			check(st.UpdateNginxConfigIfVersion(ctx, cfg, false))
			view, err := st.ListNginxBlacklist(ctx, site.ID)
			check(err)
			if len(view.Entries) != 1 || view.Entries[0].Address != manual || view.Entries[0].Source != "historical" {
				t.Fatalf("editor save should leave only the configured manual rule, got %+v", view.Entries)
			}
			if view.SiteVersion != siteVersion+1 {
				t.Fatalf("site version = %d, want %d", view.SiteVersion, siteVersion+1)
			}
			changed, err = st.SweepNginxAutoBlacklist(ctx, edge.ID, now.Add(2*time.Minute), nil)
			check(err)
			if changed {
				t.Fatal("next sweep should have no redundant automatic entry to remove")
			}
			after, err := st.GetMachine(ctx, edge.ID)
			check(err)
			if after.DesiredVersion != before.DesiredVersion+1 {
				t.Fatalf("desired version = %d, want %d", after.DesiredVersion, before.DesiredVersion+1)
			}
		})
	}
}
