package sqlite

import (
	"database/sql"
	"edgelink/internal/domain"
	"errors"
	"path/filepath"
	"testing"
)

func TestCloudflareStorage(t *testing.T) {
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(t.TempDir(), "v13.db")
	raw, err := sql.Open(driverName, file)
	check(err)
	check(migrateThrough(ctx, raw, 13))
	m := domain.Machine{Name: "old", TokenHash: "mock", PublicIP: "192.0.2.1"}
	check((&Store{writeDB: raw}).CreateMachine(ctx, &m))
	check(raw.Close())
	s, err := Open(file)
	check(err)
	for _, id := range []string{"a", "b"} {
		check(s.CreateAccessCredential(ctx, &domain.AccessCredential{ID: id, Name: id, ProviderType: "cf", SecretEnc: "mock"}))
	}
	for _, date := range []string{"2027-01-01", "2027-01-02", "", "2027-01-03"} {
		check(s.SetMachineLeaseDate(ctx, m.ID, date))
		dates, e := s.ListMachineLeaseDates(ctx)
		check(e)
		if dates[m.ID] != date {
			t.Fatal(dates)
		}
	}
	l := domain.CloudflareLink{ZoneID: "zone", RecordID: "id", AccessID: "a", OriginalID: m.ID, MachineName: m.Name, MachineIP: m.PublicIP}
	check(s.SaveCloudflareLink(ctx, l))
	l.AccessID = "b"
	if !errors.Is(s.SaveCloudflareLink(ctx, l), domain.ErrConflict) {
		t.Fatal("stolen link")
	}
	if !errors.Is(s.DeleteAccessCredential(ctx, "a"), domain.ErrConflict) {
		t.Fatal("deleted in-use credential")
	}
	check(s.Close())
	s, err = Open(file)
	check(err)
	defer s.Close()
	got, err := s.GetMachine(ctx, m.ID)
	check(err)
	if got.DesiredVersion != m.DesiredVersion || got.PublicIP != m.PublicIP {
		t.Fatal(got.DesiredVersion, m.DesiredVersion)
	}
	beforeDelete, err := s.ListCloudflareLinks(ctx, m.ID)
	check(err)
	check(s.DeleteMachine(ctx, m.ID))
	if !errors.Is(s.DeleteCloudflareLink(ctx, "zone", "id", beforeDelete[0].Version), domain.ErrConflict) {
		t.Fatal("stale unlink after machine deletion")
	}
	dates, err := s.ListMachineLeaseDates(ctx)
	check(err)
	if len(dates) != 0 {
		t.Fatal(dates)
	}
	links, err := s.ListCloudflareLinks(ctx, m.ID)
	check(err)
	if len(links) != 1 || links[0].MachineID != nil || links[0].OriginalID != m.ID || links[0].AccessID != "a" {
		t.Fatal(links)
	}
	if !errors.Is(s.DeleteCloudflareLink(ctx, "zone", "id", "old"), domain.ErrConflict) {
		t.Fatal("stale delete")
	}
	check(s.DeleteCloudflareLink(ctx, "zone", "id", links[0].Version))
	check(s.DeleteAccessCredential(ctx, "a"))
}
