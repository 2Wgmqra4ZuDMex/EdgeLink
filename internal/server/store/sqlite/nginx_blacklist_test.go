package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/server/compiler"
)

func createBlacklistSite(t *testing.T, st *Store) (*domain.Machine, *domain.NginxConfig) {
	t.Helper()
	ctx := context.Background()
	machine := &domain.Machine{Name: "test edge", TokenHash: "test-edge-hash"}
	if err := st.CreateMachine(ctx, machine); err != nil {
		t.Fatal(err)
	}
	site := &domain.NginxConfig{
		MachineID: machine.ID, Kind: domain.NginxKindHTTPSite, TemplateID: "http_decoy", Name: "test site",
		Domains: []string{"site.invalid"}, ListenPorts: []int{80}, Enabled: true,
		TemplateVarsJSON: `{"root_dir":"/srv/decoy","security":{"ip_blacklist":["192.0.2.51","192.0.2.120/24"],"ip_whitelist":["198.51.100.0/24"],"access_log_enabled":true}}`,
	}
	if err := st.CreateNginxConfig(ctx, site); err != nil {
		t.Fatal(err)
	}
	return machine, site
}

func TestBlacklistSiteDisableSurvivesMachineVersions(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	machine, site := createBlacklistSite(t, st)
	if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "198.51.100.12"}); err != nil {
		t.Fatal(err)
	}
	site, err := st.GetNginxConfig(ctx, site.ID)
	if err != nil {
		t.Fatal(err)
	}
	site.Enabled = false
	if err := st.UpdateNginxConfigIfVersion(ctx, site, true); err != nil {
		t.Fatal(err)
	}
	version, err := st.GetMachine(ctx, machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	disabledVersion := version.DesiredVersion
	version.Name = "renamed"
	if err := st.UpdateMachineConfiguration(ctx, version); err != nil {
		t.Fatal(err)
	}
	for _, failure := range []*domain.NginxSyncFailure{nil, {Version: version.DesiredVersion, State: "rolled_back"}} {
		view, err := st.ListNginxBlacklist(ctx, site.ID, func(string) domain.NginxBlacklistRuntime {
			return domain.NginxBlacklistRuntime{Online: true, RunningVersion: disabledVersion, EdgeFailure: failure}
		})
		if err != nil || len(view.Entries) != 3 {
			t.Fatalf("list blacklist: %+v, %v", view, err)
		}
		for _, entry := range view.Entries {
			if entry.State != "site_disabled" {
				t.Errorf("%s (%s) at disabled version %d got state %q", entry.Address, entry.Source, disabledVersion, entry.State)
			}
		}
	}
}

func TestMigratedDisabledSiteWaitsForEdgeConfirmation(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy-disabled.db")
	db, err := sql.Open(driverName, buildDSN(path, false))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := migrateThrough(ctx, db, 9); err != nil {
		t.Fatal(err)
	}
	legacy := &Store{writeDB: db, readDB: db}
	machine, site := createBlacklistSite(t, legacy)
	if _, err := db.Exec(`UPDATE machines SET desired_version = 8 WHERE id = ?`, machine.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE nginx_configs SET enabled = 0 WHERE id = ?`, site.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO nginx_blacklist_entries (site_id, address, added_at, desired_version) VALUES (?, ?, 1, 4)`, site.ID, "192.0.2.51"); err != nil {
		t.Fatal(err)
	}
	// Upgrade through V10, then let the current migration handle its inferred boundary.
	if err := migrateThrough(ctx, db, 10); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	for _, running := range []int64{7, 8} {
		view, err := legacy.ListNginxBlacklist(ctx, site.ID, func(string) domain.NginxBlacklistRuntime {
			return domain.NginxBlacklistRuntime{Online: true, RunningVersion: running}
		})
		if err != nil || len(view.Entries) != 2 {
			t.Fatalf("list migrated blacklist: %+v, %v", view, err)
		}
		for _, entry := range view.Entries {
			if entry.State != "pending" {
				t.Errorf("version %d, %s entry state %q, want pending", running, entry.Source, entry.State)
			}
		}
	}
	confirmed, err := legacy.ListNginxBlacklist(ctx, site.ID, func(string) domain.NginxBlacklistRuntime {
		return domain.NginxBlacklistRuntime{Online: true, RunningVersion: 8, ConfirmedVersion: 8}
	})
	if err != nil || len(confirmed.Entries) != 2 {
		t.Fatalf("list confirmed blacklist: %+v, %v", confirmed, err)
	}
	for _, entry := range confirmed.Entries {
		if entry.State != "site_disabled" {
			t.Errorf("confirmed disabled site displayed %q", entry.State)
		}
	}
}

func TestMigrationV9PreservesV8NginxBytes(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v8.db")
	db, err := sql.Open(driverName, buildDSN(path, false))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := migrateThrough(ctx, db, 8); err != nil {
		t.Fatal(err)
	}
	machine, site := createBlacklistSite(t, &Store{writeDB: db, readDB: db})
	before, err := compiler.CompileSingleNginxConfig(ctx, *site, *machine, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		var count int
		if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 9`).Scan(&count); err != nil || count != 1 {
			t.Fatalf("v9 count=%d, err=%v", count, err)
		}
		stored, err := st.GetNginxConfig(ctx, site.ID)
		if err != nil || stored.TemplateVarsJSON != site.TemplateVarsJSON {
			t.Fatalf("site changed during migration: %+v, %v", stored, err)
		}
		after, err := compiler.CompileSingleNginxConfig(ctx, *stored, *machine, nil, nil, "")
		if err != nil || before != after {
			t.Fatalf("NGINX output changed after migration: %v", err)
		}
		view, err := st.ListNginxBlacklist(ctx, site.ID)
		if err != nil || len(view.Entries) != 2 || view.Entries[0].Source != "historical" || view.Entries[0].AddedAt != nil || view.Entries[0].Actor != "" {
			t.Fatalf("unexpected legacy data: %+v, %v", view, err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNginxBlacklistConcurrentEditsAndOfflineExpiration(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	machine, site := createBlacklistSite(t, st)
	view, err := st.ListNginxBlacklist(ctx, site.ID)
	if err != nil || !view.AllowOnly || !view.Entries[0].OutsideAllowlist || !reflect.DeepEqual(view.Entries[0].OtherDenies, []string{"192.0.2.0/24"}) {
		t.Fatalf("missing remaining-denial warning: %+v, %v", view, err)
	}
	expiresAt := time.Now().UTC().Add(time.Hour)
	result := make(chan error, 2)
	go func() {
		_, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "2001:DB8::1", Actor: "operator", Note: "reviewed", ExpiresAt: &expiresAt})
		result <- err
	}()
	go func() {
		_, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "198.51.100.2", Actor: "second"})
		result <- err
	}()
	for range 2 {
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	}
	if err := st.UpdateNginxConfigIfVersion(ctx, site, true); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("stale legacy edit should conflict, got %v", err)
	}
	view, err = st.ListNginxBlacklist(ctx, site.ID)
	if err != nil || len(view.Entries) != 4 || view.MachineUp {
		t.Fatalf("concurrent updates or offline status lost: %+v, %v", view, err)
	}
	idx := slices.IndexFunc(view.Entries, func(entry domain.NginxBlacklistEntry) bool { return entry.Address == "2001:db8::1" })
	if idx < 0 || view.Entries[idx].Actor != "operator" || view.Entries[idx].Note != "reviewed" || view.Entries[idx].State != "pending" {
		t.Fatalf("manual metadata missing: %+v", view)
	}
	if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "127.0.0.1; deny all"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("invalid IP accepted: %v", err)
	}
	if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "192.0.2.51", Remove: true}); err != nil {
		t.Fatal(err)
	}
	machines, err := st.ExpireNginxBlacklist(ctx, expiresAt)
	if err != nil || !reflect.DeepEqual(machines, []string{machine.ID}) {
		t.Fatalf("expire = %v, %v", machines, err)
	}
	if machines, err := st.ExpireNginxBlacklist(ctx, expiresAt); err != nil || len(machines) != 0 {
		t.Fatalf("repeated expiry: %v, %v", machines, err)
	}
	current, err := st.GetNginxConfig(ctx, site.ID)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := readNginxBlacklistPolicy(current)
	if err != nil || !reflect.DeepEqual(policy.deny, []string{"192.0.2.120/24", "198.51.100.2"}) || !reflect.DeepEqual(policy.allow, []string{"198.51.100.0/24"}) {
		t.Fatalf("wrong remaining policy: %+v, %v", policy, err)
	}
	latest, err := st.GetMachine(ctx, machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordMachineApplyFailure(ctx, machine.ID, latest.DesiredVersion-1, "older failure", false); err != nil {
		t.Fatal(err)
	}
	assertExpiredState := func(state string) {
		t.Helper()
		failure, err := st.LastMachineApplyFailure(ctx, machine.ID)
		if err != nil {
			t.Fatal(err)
		}
		current, err := st.GetMachine(ctx, machine.ID)
		if err != nil {
			t.Fatal(err)
		}
		view, err := st.ListNginxBlacklist(ctx, site.ID, func(string) domain.NginxBlacklistRuntime {
			return domain.NginxBlacklistRuntime{Online: true, RunningVersion: max(1, current.AppliedVersion), EdgeFailure: failure}
		})
		if err != nil || !slices.ContainsFunc(view.Entries, func(entry domain.NginxBlacklistEntry) bool {
			return entry.Address == "2001:db8::1" && entry.RemovedAt != nil && entry.State == state
		}) {
			t.Fatalf("expired entry should be %s: %+v, %v", state, view, err)
		}
	}
	assertExpiredState("pending")
	if err := st.RecordMachineApplyFailure(ctx, machine.ID, latest.DesiredVersion, "apply failed", false); err != nil {
		t.Fatal(err)
	}
	assertExpiredState("failed")
	if err := st.RecordMachineApplyFailure(ctx, machine.ID, latest.DesiredVersion, "nginx rolled back", true); err != nil {
		t.Fatal(err)
	}
	assertExpiredState("rolled_back")
	if err := st.MarkMachineAppliedVersion(ctx, machine.ID, latest.DesiredVersion, ""); err != nil {
		t.Fatal(err)
	}
	assertExpiredState("applied")
}
