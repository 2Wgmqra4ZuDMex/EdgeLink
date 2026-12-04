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

func TestNginxBlacklistOversizedLegacyListAndDueBacklog(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	_, site := createBlacklistSite(t, st)
	addresses := make([]string, 201)
	for i := range addresses {
		addresses[i] = fmt.Sprintf("192.0.2.%d", i)
	}
	vars, err := json.Marshal(map[string]any{"security": map[string]any{"ip_blacklist": addresses}})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a list saved before the limit existed.
	site.TemplateVarsJSON = string(vars)
	if err := st.UpdateNginxConfig(ctx, site); err != nil {
		t.Fatal(err)
	}
	view, err := st.ListNginxBlacklist(ctx, site.ID)
	if err != nil || len(view.Entries) != 201 {
		t.Fatalf("legacy list count = %d, err = %v", len(view.Entries), err)
	}
	if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "192.0.2.201"}); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("oversized legacy list accepted another entry: %v", err)
	}
	if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: addresses[200], Remove: true}); err != nil {
		t.Fatal(err)
	}
	due := time.Now().Add(-time.Second)
	for _, address := range addresses[:101] {
		if _, err := st.writeDB.ExecContext(ctx, `INSERT INTO nginx_blacklist_entries (site_id, address, added_at, expires_at, desired_version)
			VALUES (?, ?, ?, ?, 1)`, site.ID, address, toUnixNano(due), toUnixNano(due)); err != nil {
			t.Fatal(err)
		}
	}
	assertPending := func(want int) {
		t.Helper()
		view, err := st.ListNginxBlacklist(ctx, site.ID)
		if err != nil {
			t.Fatal(err)
		}
		// Check the API contract without requiring the field in the baseline type.
		body, _ := json.Marshal(view)
		var result map[string]any
		if err := json.Unmarshal(body, &result); err != nil || result["expiration_pending"] != float64(want) {
			t.Errorf("pending expiration count = %v, want %d (err %v)", result["expiration_pending"], want, err)
		}
	}
	assertPending(101)
	for _, remaining := range []int{1, 0} {
		if _, err := st.ExpireNginxBlacklist(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		assertPending(remaining)
	}
}
