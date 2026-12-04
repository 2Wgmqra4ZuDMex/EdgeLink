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

func TestNginxBlacklistMigrationPreservesV8NginxBytes(t *testing.T) {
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
		var version int
		if err := st.readDB.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 12 {
			t.Fatalf("schema version=%d, err=%v", version, err)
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

func TestNginxBlacklistReopensDevelopmentDatabases(t *testing.T) {
	for _, fixture := range []struct {
		name    string
		version int
	}{
		{name: "v10", version: 10},
		{name: "v11", version: 11},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "development.db")
			db, err := sql.Open(driverName, buildDSN(path, false))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := migrateThrough(ctx, db, fixture.version); err != nil {
				t.Fatal(err)
			}
			_, site := createBlacklistSite(t, &Store{writeDB: db, readDB: db})
			// Recreate the schema and metadata left behind by previous development versions.
			if _, err := db.Exec(`ALTER TABLE nginx_blacklist_entries ADD COLUMN added_version INTEGER NOT NULL DEFAULT 0;
				CREATE TABLE nginx_site_activation_versions (
					site_id TEXT NOT NULL REFERENCES nginx_configs(id) ON DELETE CASCADE,
					version INTEGER NOT NULL, enabled INTEGER NOT NULL, PRIMARY KEY (site_id, version));`); err != nil {
				t.Fatal(err)
			}
			if fixture.version == 11 {
				if _, err := db.Exec(`ALTER TABLE nginx_site_activation_versions ADD COLUMN needs_confirmation INTEGER NOT NULL DEFAULT 0;
					ALTER TABLE nginx_blacklist_apply_failures ADD COLUMN nginx_partial INTEGER NOT NULL DEFAULT 0;
					ALTER TABLE nginx_blacklist_apply_failures ADD COLUMN nginx_uncertain_version INTEGER NOT NULL DEFAULT 0;`); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := db.Exec(`INSERT INTO nginx_blacklist_entries (site_id, address, actor, note, added_at, removed_at, desired_version, added_version)
				VALUES (?, '192.0.2.51', 'operator', 'verified', 1, NULL, 4, 4), (?, '203.0.113.12', 'operator', 'old receipt', 2, 3, 5, 4)`, site.ID, site.ID); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			st, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			view, err := st.ListNginxBlacklist(ctx, site.ID)
			if err != nil || len(view.Entries) != 2 || !slices.ContainsFunc(view.Entries, func(entry domain.NginxBlacklistEntry) bool {
				return entry.Address == "192.0.2.51" && entry.Source == "manual" && entry.Note == "verified"
			}) {
				t.Fatalf("saved rules or provenance changed: %+v, %v", view, err)
			}
			if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "203.0.113.12", Actor: "new operator"}); err != nil {
				t.Fatal(err)
			}
			view, err = st.ListNginxBlacklist(ctx, site.ID)
			if err != nil || len(view.Entries) != 3 || !slices.ContainsFunc(view.Entries, func(entry domain.NginxBlacklistEntry) bool {
				return entry.Address == "203.0.113.12" && entry.Actor == "new operator" && entry.Note == ""
			}) {
				t.Fatalf("re-added rule inherited its receipt: %+v, %v", view, err)
			}
		})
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
	if err != nil || len(view.Entries) != 4 {
		t.Fatalf("concurrent updates lost: %+v, %v", view, err)
	}
	idx := slices.IndexFunc(view.Entries, func(entry domain.NginxBlacklistEntry) bool { return entry.Address == "2001:db8::1" })
	if idx < 0 || view.Entries[idx].Actor != "operator" || view.Entries[idx].Note != "reviewed" {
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
	view, err = st.ListNginxBlacklist(ctx, site.ID)
	if err != nil || len(view.Entries) != 2 || slices.ContainsFunc(view.Entries, func(entry domain.NginxBlacklistEntry) bool {
		return entry.Address == "2001:db8::1" || entry.Address == "192.0.2.51"
	}) {
		t.Fatalf("removed entries still listed: %+v, %v", view, err)
	}
}
