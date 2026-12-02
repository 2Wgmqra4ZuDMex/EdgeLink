package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
)

func TestMigrationV5ToV6ForwardCompat(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v5_upgrade.db")

	rawDB, err := sql.Open(driverName, buildDSN(dbPath, false))
	if err != nil {
		t.Fatalf("sql.Open v5 failed: %v", err)
	}
	if err := configureWriteConnection(rawDB); err != nil {
		_ = rawDB.Close()
		t.Fatalf("configureWriteConnection failed: %v", err)
	}

	nowNs := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).UnixNano()
	v5DDL := `
		CREATE TABLE schema_migrations (
			version    INTEGER PRIMARY KEY,
			name       TEXT NOT NULL,
			applied_at INTEGER NOT NULL
		);
		INSERT INTO schema_migrations (version, name, applied_at) VALUES
			(1, 'initial_schema', ` + formatInt64(nowNs) + `),
			(2, 'machines_forward_compat', ` + formatInt64(nowNs) + `),
			(3, 'auth_replay_and_revoked_jtis', ` + formatInt64(nowNs) + `),
			(4, 'machine_dns_settings_and_ops_audit', ` + formatInt64(nowNs) + `),
			(5, 'alerts_and_monitoring', ` + formatInt64(nowNs) + `);

		CREATE TABLE user_groups (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			default_traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
			reset_strategy TEXT NOT NULL DEFAULT 'none',
			speed_limit_mbps INTEGER NOT NULL DEFAULT 0,
			device_limit INTEGER NOT NULL DEFAULT 0,
			remark TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);
		CREATE TABLE users (
			id TEXT PRIMARY KEY,
			username TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL DEFAULT '',
			password_hash TEXT NOT NULL DEFAULT '',
			role TEXT NOT NULL DEFAULT 'member',
			group_id TEXT NOT NULL REFERENCES user_groups(id) ON DELETE RESTRICT,
			uuid TEXT NOT NULL UNIQUE,
			sub_token TEXT NOT NULL UNIQUE,
			traffic_used_up INTEGER NOT NULL DEFAULT 0,
			traffic_used_down INTEGER NOT NULL DEFAULT 0,
			traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
			expired_at INTEGER NULL,
			banned INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);
		CREATE TABLE plans (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			group_id TEXT NOT NULL REFERENCES user_groups(id) ON DELETE RESTRICT,
			traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
			reset_strategy TEXT NOT NULL DEFAULT 'none',
			duration_days INTEGER NOT NULL DEFAULT 0,
			price_cents INTEGER NOT NULL DEFAULT 0,
			currency TEXT NOT NULL DEFAULT 'USD',
			visible INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);
		CREATE TABLE payment_gateways (
			id TEXT PRIMARY KEY,
			driver TEXT NOT NULL,
			name TEXT NOT NULL,
			config_enc TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);
		CREATE TABLE orders (
			id TEXT PRIMARY KEY,
			trade_no TEXT NOT NULL UNIQUE,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			plan_id TEXT NOT NULL REFERENCES plans(id) ON DELETE RESTRICT,
			gateway_id TEXT NOT NULL REFERENCES payment_gateways(id) ON DELETE RESTRICT,
			amount_cents INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'pending',
			paid_at INTEGER NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);
		CREATE TABLE entitlement_grants (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			source_type TEXT NOT NULL,
			source_id TEXT NOT NULL,
			group_id TEXT NULL REFERENCES user_groups(id) ON DELETE SET NULL,
			delta_bytes INTEGER NOT NULL DEFAULT 0,
			extend_days INTEGER NOT NULL DEFAULT 0,
			applied_at INTEGER NOT NULL,
			UNIQUE(source_type, source_id)
		);

		INSERT INTO user_groups (id, name, created_at, updated_at) VALUES ('g-v5', 'Legacy Group', 1, 1);
		INSERT INTO plans (id, name, group_id, traffic_limit_bytes, reset_strategy, duration_days, created_at, updated_at)
		VALUES ('p-v5', 'Legacy Plan', 'g-v5', 1000, 'monthly', 30, 1, 1);
		INSERT INTO users (id, username, group_id, uuid, sub_token, created_at, updated_at)
		VALUES ('u-v5', 'legacy_user', 'g-v5', 'uuid-v5', 'sub-v5', 1, 1);
	`
	if _, err := rawDB.Exec(v5DDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v5 schema failed: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close raw v5 db failed: %v", err)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v5->v6 upgrade failed: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	})

	var migCount int
	if err := st.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&migCount); err != nil || migCount < 6 {
		t.Fatalf("expected at least 6 migrations after upgrade, got %d, err=%v", migCount, err)
	}

	// Ensure system-pending-plan was NOT pre-seeded during V6 migration.
	groups, err := st.ListUserGroups(ctx)
	if err != nil || len(groups) != 1 || groups[0].ID != "g-v5" {
		t.Fatalf("expected only g-v5 without pre-seeded pending group, got %+v, err=%v", groups, err)
	}

	// Legacy user and plan read cleanly with V6 defaults.
	u, err := st.GetUser(ctx, "u-v5")
	if err != nil || u.ResetStrategy != domain.ResetStrategyNone || u.PlanID != nil || u.ExpirySyncedAt != nil {
		t.Fatalf("unexpected upgraded legacy user: %+v, err=%v", u, err)
	}
	p, err := st.GetPlan(ctx, "p-v5")
	if err != nil || p.ResetStrategy != domain.ResetStrategyMonthly || p.SortOrder != 0 {
		t.Fatalf("unexpected upgraded legacy plan: %+v, err=%v", p, err)
	}

	// Verify FK ON DELETE SET NULL on users.plan_id and traffic_reset_logs.plan_id,
	// and ON DELETE CASCADE on traffic_reset_logs.user_id.
	now := time.Now().UTC()
	if _, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       p.ID,
		Mode:         domain.PlanAssignModeReplace,
		ResetTraffic: true,
		Now:          now,
	}); err != nil {
		t.Fatalf("AssignUserPlanTx failed on upgraded db: %v", err)
	}
	if err := st.DeletePlan(ctx, p.ID); err != nil {
		t.Fatalf("DeletePlan failed: %v", err)
	}
	uAfterPlanDel, err := st.GetUser(ctx, u.ID)
	if err != nil || uAfterPlanDel.PlanID != nil {
		t.Fatalf("expected users.plan_id SET NULL after plan delete, got %+v, err=%v", uAfterPlanDel, err)
	}
	logsAfterPlanDel, err := st.ListTrafficResetLogs(ctx, u.ID, 10)
	if err != nil || len(logsAfterPlanDel) != 1 || logsAfterPlanDel[0].PlanID != nil {
		t.Fatalf("expected traffic_reset_logs.plan_id SET NULL after plan delete, got %+v, err=%v", logsAfterPlanDel, err)
	}

	if err := st.DeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}
	logsAfterUserDel, err := st.ListTrafficResetLogs(ctx, u.ID, 10)
	if err != nil || len(logsAfterUserDel) != 0 {
		t.Fatalf("expected traffic_reset_logs cascaded on user delete, got %+v, err=%v", logsAfterUserDel, err)
	}
}

func formatInt64(v int64) string {
	return time.Unix(0, v).UTC().Format("1")[:0] + int64ToDecimal(v)
}

func int64ToDecimal(v int64) string {
	if v == 0 {
		return "0"
	}
	var buf [32]byte
	i := len(buf)
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestPlansPortalPendingGroupAndLifecycleTx(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	// 1. PortalSettings default & upsert preserving CreatedAt
	defCfg, err := st.GetPortalSettings(ctx)
	if err != nil {
		t.Fatalf("GetPortalSettings default failed: %v", err)
	}
	if defCfg.Enabled || defCfg.PortalPath != "/portal" || defCfg.Timezone != "Asia/Shanghai" {
		t.Fatalf("unexpected default portal settings: %+v", defCfg)
	}

	saveCfg := &domain.PortalSettings{
		Enabled:             true,
		PortalPath:          "/portal",
		SiteTitle:           "My Portal",
		Announcement:        "Welcome",
		RegistrationEnabled: true,
		InviteCodeEnc:       "enc-invite",
		Timezone:            "UTC",
	}
	if err := st.SavePortalSettings(ctx, saveCfg); err != nil {
		t.Fatalf("SavePortalSettings failed: %v", err)
	}
	firstCreated := saveCfg.CreatedAt
	time.Sleep(2 * time.Millisecond)
	saveCfg.Announcement = "Updated"
	if err := st.SavePortalSettings(ctx, saveCfg); err != nil {
		t.Fatalf("SavePortalSettings update failed: %v", err)
	}
	if !saveCfg.CreatedAt.Equal(firstCreated) {
		t.Fatalf("expected CreatedAt preserved (%v), got %v", firstCreated, saveCfg.CreatedAt)
	}
	gotCfg, err := st.GetPortalSettings(ctx)
	if err != nil || !gotCfg.Enabled || gotCfg.Announcement != "Updated" || gotCfg.InviteCodeEnc != "enc-invite" {
		t.Fatalf("unexpected saved portal settings: %+v, err=%v", gotCfg, err)
	}

	// 2. Infra + node + groups + guards on PendingPlanGroupID
	m := &domain.Machine{Name: "edge-1", Region: "US", TokenHash: crypto.HashToken("tok-m1")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine failed: %v", err)
	}
	inb := &domain.Inbound{MachineID: m.ID, Tag: "in-1", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound failed: %v", err)
	}
	node := &domain.Node{Name: "US-1", InboundID: inb.ID, ServerAddr: "us.example.com", ServerPort: 443, Visible: true}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode failed: %v", err)
	}

	// Guards work even before lazy creation
	if err := st.DeleteUserGroup(ctx, domain.PendingPlanGroupID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden deleting pending group, got %v", err)
	}
	if err := st.SetGroupNodes(ctx, domain.PendingPlanGroupID, []string{node.ID}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden binding nodes to pending group, got %v", err)
	}
	if err := st.CreatePlan(ctx, &domain.Plan{Name: "Bad", GroupID: domain.PendingPlanGroupID}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput creating plan for pending group, got %v", err)
	}

	// Concurrent lazy EnsurePendingPlanGroup
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g, gErr := st.EnsurePendingPlanGroup(ctx)
			if gErr != nil {
				errs <- gErr
				return
			}
			if g.ID != domain.PendingPlanGroupID {
				errs <- errors.New("unexpected group ID")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for gErr := range errs {
		t.Fatalf("concurrent EnsurePendingPlanGroup error: %v", gErr)
	}
	// Empty SetGroupNodes on pending group succeeds safely
	if err := st.SetGroupNodes(ctx, domain.PendingPlanGroupID, nil); err != nil {
		t.Fatalf("expected empty SetGroupNodes on pending group to succeed, got %v", err)
	}

	grp := &domain.UserGroup{Name: "vip"}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes failed: %v", err)
	}

	// 3. Plans CRUD + sort order + user count
	p2 := &domain.Plan{Name: "Plan B", GroupID: grp.ID, TrafficLimitBytes: 2000, ResetStrategy: domain.ResetStrategyFixedDay, ResetDay: 1, DurationDays: 60, SortOrder: 20, Visible: true}
	p1 := &domain.Plan{Name: "Plan A", GroupID: grp.ID, TrafficLimitBytes: 1000, ResetStrategy: domain.ResetStrategyMonthly, ResetDay: 15, DurationDays: 30, SortOrder: 10, Visible: true}
	if err := st.CreatePlan(ctx, p2); err != nil {
		t.Fatalf("CreatePlan p2 failed: %v", err)
	}
	if err := st.CreatePlan(ctx, p1); err != nil {
		t.Fatalf("CreatePlan p1 failed: %v", err)
	}
	p1.Description = "Starter"
	if err := st.UpdatePlan(ctx, p1); err != nil {
		t.Fatalf("UpdatePlan failed: %v", err)
	}
	plans, err := st.ListPlans(ctx)
	if err != nil || len(plans) != 2 || plans[0].ID != p1.ID || plans[1].ID != p2.ID {
		t.Fatalf("ListPlans ordering mismatch: %+v, err=%v", plans, err)
	}

	// 4. Pending user excluded from ListActiveUsersForInbound, then assigned plan
	now := time.Now().UTC().Truncate(time.Second)
	u1 := &domain.User{
		Username:        "alice",
		GroupID:         domain.PendingPlanGroupID,
		TrafficUsedUp:   123,
		TrafficUsedDown: 456,
	}
	u2 := &domain.User{
		Username:        "bob",
		GroupID:         domain.PendingPlanGroupID,
		TrafficUsedUp:   50,
		TrafficUsedDown: 50,
	}
	if err := st.CreateUser(ctx, u1); err != nil {
		t.Fatalf("CreateUser u1 failed: %v", err)
	}
	if err := st.CreateUser(ctx, u2); err != nil {
		t.Fatalf("CreateUser u2 failed: %v", err)
	}
	activeBefore, err := st.ListActiveUsersForInbound(ctx, inb.ID, now)
	if err != nil || len(activeBefore) != 0 {
		t.Fatalf("expected 0 active users while pending, got %+v, err=%v", activeBefore, err)
	}

	nextReset := now.Add(30 * 24 * time.Hour)
	assigned, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:             u1.ID,
		PlanID:             p1.ID,
		Mode:               domain.PlanAssignModeReplace,
		ResetTraffic:       true,
		NextTrafficResetAt: &nextReset,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx replace failed: %v", err)
	}
	if assigned.GroupID != grp.ID || assigned.PlanID == nil || *assigned.PlanID != p1.ID ||
		assigned.TrafficUsedUp != 0 || assigned.TrafficUsedDown != 0 ||
		assigned.TrafficLimitBytes != 1000 || assigned.ExpiredAt == nil ||
		!assigned.ExpiredAt.Equal(now.AddDate(0, 0, 30)) {
		t.Fatalf("unexpected assigned user state: %+v", assigned)
	}

	counts, err := st.CountUsersByPlan(ctx)
	if err != nil || counts[p1.ID] != 1 {
		t.Fatalf("expected CountUsersByPlan[%s]==1, got %+v, err=%v", p1.ID, counts, err)
	}

	activeAfter, err := st.ListActiveUsersForInbound(ctx, inb.ID, now)
	if err != nil || len(activeAfter) != 1 || activeAfter[0].ID != u1.ID {
		t.Fatalf("expected only alice active for inbound, got %+v, err=%v", activeAfter, err)
	}

	// Renew while unexpired -> extends from existing ExpiredAt & preserves NextTrafficResetAt
	renewed, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u1.ID,
		PlanID:       p1.ID,
		Mode:         domain.PlanAssignModeRenew,
		ResetTraffic: false,
		Now:          now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx renew failed: %v", err)
	}
	wantExtended := now.AddDate(0, 0, 60)
	if renewed.ExpiredAt == nil || !renewed.ExpiredAt.Equal(wantExtended) {
		t.Fatalf("expected renewed expiry %v, got %v", wantExtended, renewed.ExpiredAt)
	}
	if renewed.NextTrafficResetAt == nil || !renewed.NextTrafficResetAt.Equal(nextReset) {
		t.Fatalf("expected NextTrafficResetAt preserved on same-plan renew, got %v", renewed.NextTrafficResetAt)
	}

	// 5. Manual ResetUserTrafficTx + ListTrafficResetLogs
	renewed.TrafficUsedUp = 300
	renewed.TrafficUsedDown = 200
	if err := st.UpdateUser(ctx, renewed); err != nil {
		t.Fatalf("UpdateUser failed: %v", err)
	}
	resetRes, err := st.ResetUserTrafficTx(ctx, u1.ID, "manual", now.Add(48*time.Hour))
	if err != nil || resetRes.TrafficUsedUp != 0 || resetRes.TrafficUsedDown != 0 {
		t.Fatalf("ResetUserTrafficTx failed: %+v, err=%v", resetRes, err)
	}
	logs, err := st.ListTrafficResetLogs(ctx, u1.ID, 10)
	if err != nil || len(logs) != 2 || logs[0].Reason != "manual" || logs[0].PrevTrafficUp != 300 || logs[0].PrevTrafficDown != 200 || logs[1].Reason != "assign_plan" || logs[1].PrevTrafficUp != 123 {
		t.Fatalf("unexpected reset logs order/content: %+v, err=%v", logs, err)
	}

	// 6. Multiple due users in ProcessDueTrafficResetsTx (verifies rows.Close before UPDATE/INSERT)
	dueTime := now.Add(-time.Minute)
	if _, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:             u2.ID,
		PlanID:             p2.ID,
		Mode:               domain.PlanAssignModeReplace,
		ResetTraffic:       false,
		NextTrafficResetAt: &dueTime,
		Now:                now,
	}); err != nil {
		t.Fatalf("AssignUserPlanTx u2 failed: %v", err)
	}
	resetRes.NextTrafficResetAt = &dueTime
	resetRes.TrafficUsedUp = 99
	if err := st.UpdateUser(ctx, resetRes); err != nil {
		t.Fatalf("UpdateUser u1 failed: %v", err)
	}

	dueProcessed, err := st.ProcessDueTrafficResetsTx(ctx, now, func(u domain.User, t time.Time) *time.Time {
		nxt := t.Add(30 * 24 * time.Hour)
		return &nxt
	})
	if err != nil || len(dueProcessed) != 2 {
		t.Fatalf("expected 2 due users processed cleanly without SQLite lock, got %d, err=%v", len(dueProcessed), err)
	}

	// 7. MarkNewlyExpiredUsersTx + re-arm via ApplyEntitlementGrantTx and UpdateUser
	pastExp := now.Add(-time.Hour)
	u1Got, _ := st.GetUser(ctx, u1.ID)
	u1Got.ExpiredAt = &pastExp
	if err := st.UpdateUser(ctx, u1Got); err != nil {
		t.Fatalf("UpdateUser pastExp failed: %v", err)
	}
	u2Got, _ := st.GetUser(ctx, u2.ID)
	u2Got.ExpiredAt = &pastExp
	if err := st.UpdateUser(ctx, u2Got); err != nil {
		t.Fatalf("UpdateUser u2 pastExp failed: %v", err)
	}

	expBatch1, err := st.MarkNewlyExpiredUsersTx(ctx, now)
	if err != nil || len(expBatch1) != 2 {
		t.Fatalf("expected 2 newly expired users, got %d, err=%v", len(expBatch1), err)
	}
	expBatch2, err := st.MarkNewlyExpiredUsersTx(ctx, now.Add(time.Minute))
	if err != nil || len(expBatch2) != 0 {
		t.Fatalf("expected 0 newly expired users on repeat call, got %d, err=%v", len(expBatch2), err)
	}

	// Unrelated UpdateUser while still expired preserves ExpirySyncedAt
	u1Synced, _ := st.GetUser(ctx, u1.ID)
	u1Synced.Email = "alice@example.com"
	if err := st.UpdateUser(ctx, u1Synced); err != nil {
		t.Fatalf("UpdateUser email while expired failed: %v", err)
	}
	u1AfterEdit, _ := st.GetUser(ctx, u1.ID)
	if u1AfterEdit.ExpirySyncedAt == nil {
		t.Fatal("expected ExpirySyncedAt preserved when ExpiredAt remains in the past")
	}

	// Re-arm u1 via ApplyEntitlementGrantTx (ExtendDays -> future expiry)
	if _, _, err := st.ApplyEntitlementGrantTx(ctx, domain.GrantRequest{
		UserID:     u1.ID,
		SourceType: domain.GrantSourceManual,
		SourceID:   "grant-rearm-1",
		ExtendDays: 10,
	}); err != nil {
		t.Fatalf("ApplyEntitlementGrantTx failed: %v", err)
	}
	u1Rearmed, _ := st.GetUser(ctx, u1.ID)
	if u1Rearmed.ExpirySyncedAt != nil {
		t.Fatalf("expected ExpirySyncedAt cleared by ApplyEntitlementGrantTx, got %v", u1Rearmed.ExpirySyncedAt)
	}

	// Re-arm u2 via UpdateUser (ExpiredAt = nil)
	u2Synced, _ := st.GetUser(ctx, u2.ID)
	u2Synced.ExpiredAt = nil
	if err := st.UpdateUser(ctx, u2Synced); err != nil {
		t.Fatalf("UpdateUser never expire failed: %v", err)
	}
	u2Rearmed, _ := st.GetUser(ctx, u2.ID)
	if u2Rearmed.ExpirySyncedAt != nil {
		t.Fatalf("expected ExpirySyncedAt cleared by UpdateUser when ExpiredAt=nil, got %v", u2Rearmed.ExpirySyncedAt)
	}
}

func TestAssignUserPlanTx_MonthlyAnchorDayAndRenewPreservation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	if err := st.SavePortalSettings(ctx, &domain.PortalSettings{
		Enabled:    true,
		PortalPath: "/portal",
		SiteTitle:  "EdgeLink",
		Timezone:   "Asia/Shanghai",
	}); err != nil {
		t.Fatalf("SavePortalSettings failed: %v", err)
	}

	grp := &domain.UserGroup{Name: "monthly-auto-grp"}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	plan := &domain.Plan{
		Name:              "Monthly Auto Day",
		GroupID:           grp.ID,
		TrafficLimitBytes: 5000,
		ResetStrategy:     domain.ResetStrategyMonthly,
		ResetDay:          0,
		DurationDays:      90,
		Visible:           true,
	}
	if err := st.CreatePlan(ctx, plan); err != nil {
		t.Fatalf("CreatePlan failed: %v", err)
	}
	if _, err := st.EnsurePendingPlanGroup(ctx); err != nil {
		t.Fatalf("EnsurePendingPlanGroup failed: %v", err)
	}
	u := &domain.User{
		Username: "tz_anchor_user",
		GroupID:  domain.PendingPlanGroupID,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// 2025-01-30 17:00 UTC == 2025-01-31 01:00 Asia/Shanghai: ResetDay must resolve in portal timezone to 31.
	jan31CSTInUTC := time.Date(2025, 1, 30, 17, 0, 0, 0, time.UTC)
	feb28UTC := time.Date(2025, 2, 27, 17, 0, 0, 0, time.UTC)
	assigned, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:             u.ID,
		PlanID:             plan.ID,
		Mode:               domain.PlanAssignModeReplace,
		ResetTraffic:       true,
		NextTrafficResetAt: &feb28UTC,
		Now:                jan31CSTInUTC,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx failed: %v", err)
	}
	if assigned.ResetDay != 31 {
		t.Fatalf("expected ResetDay=31 in Asia/Shanghai timezone, got %d", assigned.ResetDay)
	}

	// Same-plan renew with ResetDay:nil, ResetTraffic:false, NextTrafficResetAt:nil when NextTrafficResetAt <= now
	// must preserve both ResetDay=31 and the due NextTrafficResetAt.
	afterDue := feb28UTC.Add(5 * time.Minute)
	renewedDue, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       plan.ID,
		Mode:         domain.PlanAssignModeRenew,
		ResetTraffic: false,
		Now:          afterDue,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx renew with due NextTrafficResetAt failed: %v", err)
	}
	if renewedDue.ResetDay != 31 {
		t.Fatalf("expected ResetDay=31 preserved on renew, got %d", renewedDue.ResetDay)
	}
	if renewedDue.NextTrafficResetAt == nil || !renewedDue.NextTrafficResetAt.Equal(feb28UTC) {
		t.Fatalf("expected due NextTrafficResetAt=%v preserved on renew, got %v", feb28UTC, renewedDue.NextTrafficResetAt)
	}

	// FixedDay strategy override: nil ResetDay defaults to 1; explicit 0 is rejected.
	fixedStrat := domain.ResetStrategyFixedDay
	fixedDefaulted, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:        u.ID,
		PlanID:        plan.ID,
		Mode:          domain.PlanAssignModeReplace,
		ResetStrategy: &fixedStrat,
		ResetTraffic:  true,
		Now:           afterDue,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx fixed_day default failed: %v", err)
	}
	if fixedDefaulted.ResetDay != 1 {
		t.Fatalf("expected fixed_day with nil ResetDay and plan.ResetDay=0 to default to 1, got %d", fixedDefaulted.ResetDay)
	}
	zero := 0
	if _, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:        u.ID,
		PlanID:        plan.ID,
		Mode:          domain.PlanAssignModeReplace,
		ResetStrategy: &fixedStrat,
		ResetDay:      &zero,
		Now:           afterDue,
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for explicit ResetDay=0 with fixed_day, got %v", err)
	}
}

func TestAssignUserPlanTx_CrossPlanRenewAndResetDayChangeClearsSchedule(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	if err := st.SavePortalSettings(ctx, &domain.PortalSettings{
		Enabled:    true,
		PortalPath: "/portal",
		SiteTitle:  "EdgeLink",
		Timezone:   "Asia/Shanghai",
	}); err != nil {
		t.Fatalf("SavePortalSettings failed: %v", err)
	}

	grp := &domain.UserGroup{Name: "cross-plan-renew-grp"}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	planA := &domain.Plan{
		Name:              "Plan A Monthly 31",
		GroupID:           grp.ID,
		TrafficLimitBytes: 1000,
		ResetStrategy:     domain.ResetStrategyMonthly,
		ResetDay:          31,
		DurationDays:      30,
		Visible:           true,
	}
	planB := &domain.Plan{
		Name:              "Plan B Monthly 15",
		GroupID:           grp.ID,
		TrafficLimitBytes: 2000,
		ResetStrategy:     domain.ResetStrategyMonthly,
		ResetDay:          15,
		DurationDays:      30,
		Visible:           true,
	}
	planC := &domain.Plan{
		Name:              "Plan C Monthly Auto",
		GroupID:           grp.ID,
		TrafficLimitBytes: 3000,
		ResetStrategy:     domain.ResetStrategyMonthly,
		ResetDay:          0,
		DurationDays:      30,
		Visible:           true,
	}
	for _, p := range []*domain.Plan{planA, planB, planC} {
		if err := st.CreatePlan(ctx, p); err != nil {
			t.Fatalf("CreatePlan %s failed: %v", p.Name, err)
		}
	}

	if _, err := st.EnsurePendingPlanGroup(ctx); err != nil {
		t.Fatalf("EnsurePendingPlanGroup failed: %v", err)
	}
	u := &domain.User{
		Username: "cross_renew_user",
		GroupID:  domain.PendingPlanGroupID,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	now := time.Date(2025, 1, 10, 10, 0, 0, 0, time.UTC)
	initialReset := time.Date(2025, 1, 31, 10, 0, 0, 0, time.UTC)
	assignedA, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:             u.ID,
		PlanID:             planA.ID,
		Mode:               domain.PlanAssignModeReplace,
		ResetTraffic:       true,
		NextTrafficResetAt: &initialReset,
		Now:                now,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx planA failed: %v", err)
	}
	if assignedA.ResetDay != 31 {
		t.Fatalf("expected ResetDay=31 from planA, got %d", assignedA.ResetDay)
	}

	// 1. Cross-plan renew (planA ResetDay=31 -> planB ResetDay=15, req.ResetDay=nil) must adopt planB.ResetDay=15 and clear NextTrafficResetAt.
	renewedB, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       planB.ID,
		Mode:         domain.PlanAssignModeRenew,
		ResetTraffic: false,
		Now:          now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("cross-plan renew planA->planB failed: %v", err)
	}
	if renewedB.PlanID == nil || *renewedB.PlanID != planB.ID {
		t.Fatalf("expected PlanID=%s, got %v", planB.ID, renewedB.PlanID)
	}
	if renewedB.ResetDay != 15 {
		t.Fatalf("expected cross-plan renew to adopt planB ResetDay=15, got %d", renewedB.ResetDay)
	}
	if renewedB.NextTrafficResetAt != nil {
		t.Fatalf("expected cross-plan renew to clear NextTrafficResetAt, got %v", renewedB.NextTrafficResetAt)
	}

	// 2. Same-plan renew with explicit req.ResetDay changing from user.ResetDay (15 -> 20) and req.NextTrafficResetAt=nil
	// must NOT retain the previous NextTrafficResetAt scheduled for day 15.
	schedDay15 := time.Date(2025, 2, 15, 10, 0, 0, 0, time.UTC)
	renewedB.NextTrafficResetAt = &schedDay15
	if err := st.UpdateUser(ctx, renewedB); err != nil {
		t.Fatalf("UpdateUser schedDay15 failed: %v", err)
	}
	overrideDay := 20
	samePlanChangedDay, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       planB.ID,
		Mode:         domain.PlanAssignModeRenew,
		ResetDay:     &overrideDay,
		ResetTraffic: false,
		Now:          now.Add(48 * time.Hour),
	})
	if err != nil {
		t.Fatalf("same-plan renew with changed ResetDay failed: %v", err)
	}
	if samePlanChangedDay.ResetDay != 20 {
		t.Fatalf("expected ResetDay=20 after explicit override, got %d", samePlanChangedDay.ResetDay)
	}
	if samePlanChangedDay.NextTrafficResetAt != nil {
		t.Fatalf("expected stale NextTrafficResetAt=%v cleared when ResetDay changed on same-plan renew, got %v", schedDay15, samePlanChangedDay.NextTrafficResetAt)
	}

	// 3. Cross-plan renew onto planC (Monthly, ResetDay=0) with req.ResetDay=nil must resolve now.In(loc).Day() in portal timezone.
	// 2025-01-30 17:00:00 UTC == 2025-01-31 01:00:00 Asia/Shanghai -> day 31 (not user's prior ResetDay=20).
	jan31CSTInUTC := time.Date(2025, 1, 30, 17, 0, 0, 0, time.UTC)
	renewedC, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       planC.ID,
		Mode:         domain.PlanAssignModeRenew,
		ResetTraffic: false,
		Now:          jan31CSTInUTC,
	})
	if err != nil {
		t.Fatalf("cross-plan renew onto planC (ResetDay=0) failed: %v", err)
	}
	if renewedC.ResetDay != 31 {
		t.Fatalf("expected cross-plan renew onto monthly ResetDay=0 to adopt now.In(loc).Day()=31, got %d", renewedC.ResetDay)
	}

	// 4. Renew when user.PlanID == nil (after deleting current plan) with req.ResetDay=nil must adopt target planB.ResetDay=15.
	if err := st.DeletePlan(ctx, planC.ID); err != nil {
		t.Fatalf("DeletePlan planC failed: %v", err)
	}
	renewedFromNilPlan, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       planB.ID,
		Mode:         domain.PlanAssignModeRenew,
		ResetTraffic: false,
		Now:          jan31CSTInUTC.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("renew with user.PlanID==nil onto planB failed: %v", err)
	}
	if renewedFromNilPlan.ResetDay != 15 {
		t.Fatalf("expected renew from deleted/nil PlanID to adopt planB ResetDay=15, got %d", renewedFromNilPlan.ResetDay)
	}
}

func TestAssignUserPlanTx_AtomicNextResetFnAndTrafficPreservation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	if err := st.SavePortalSettings(ctx, &domain.PortalSettings{
		Enabled:    true,
		PortalPath: "/portal",
		SiteTitle:  "EdgeLink",
		Timezone:   "Asia/Shanghai",
	}); err != nil {
		t.Fatalf("SavePortalSettings failed: %v", err)
	}

	m := &domain.Machine{Name: "edge-atomic", Region: "JP", TokenHash: crypto.HashToken("edge-atomic-tok"), Status: domain.MachineStatusOnline}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	inb := &domain.Inbound{MachineID: m.ID, Tag: "vless-atomic", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	node := &domain.Node{Name: "JP-Atomic", InboundID: inb.ID, ServerAddr: "jp.example.com", ServerPort: 443, Rate: 1.0, Visible: true}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	grp := &domain.UserGroup{Name: "atomic-grp"}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes: %v", err)
	}

	pMonthly := &domain.Plan{
		Name: "Monthly31", GroupID: grp.ID, TrafficLimitBytes: 1 << 30,
		ResetStrategy: domain.ResetStrategyMonthly, ResetDay: 31, DurationDays: 30, Visible: true,
	}
	pFixed := &domain.Plan{
		Name: "Fixed15", GroupID: grp.ID, TrafficLimitBytes: 2 << 30,
		ResetStrategy: domain.ResetStrategyFixedDay, ResetDay: 15, DurationDays: 30, Visible: true,
	}
	pNone := &domain.Plan{
		Name: "NonePlan", GroupID: grp.ID, TrafficLimitBytes: 3 << 30,
		ResetStrategy: domain.ResetStrategyNone, ResetDay: 0, DurationDays: 30, Visible: true,
	}
	for _, p := range []*domain.Plan{pMonthly, pFixed, pNone} {
		if err := st.CreatePlan(ctx, p); err != nil {
			t.Fatalf("CreatePlan %s: %v", p.Name, err)
		}
	}

	u := &domain.User{
		Username:        "atomic_user",
		GroupID:         grp.ID,
		TrafficUsedUp:   100,
		TrafficUsedDown: 200,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	stubNextResetFn := func(strategy domain.ResetStrategy, resetDay int, now time.Time, loc *time.Location) *time.Time {
		if loc == nil {
			loc = time.UTC
		}
		localNow := now.In(loc)
		switch strategy {
		case domain.ResetStrategyMonthly:
			nextMonth := time.Date(localNow.Year(), localNow.Month()+1, 1, localNow.Hour(), localNow.Minute(), localNow.Second(), 0, loc)
			lastDay := time.Date(nextMonth.Year(), nextMonth.Month()+1, 0, 0, 0, 0, 0, loc).Day()
			d := resetDay
			if d > lastDay {
				d = lastDay
			}
			res := time.Date(nextMonth.Year(), nextMonth.Month(), d, localNow.Hour(), localNow.Minute(), localNow.Second(), 0, loc).UTC()
			return &res
		case domain.ResetStrategyFixedDay:
			d := resetDay
			cand := time.Date(localNow.Year(), localNow.Month(), d, 0, 0, 0, 0, loc)
			if !cand.After(localNow) {
				cand = time.Date(localNow.Year(), localNow.Month()+1, d, 0, 0, 0, 0, loc)
			}
			res := cand.UTC()
			return &res
		default:
			return nil
		}
	}

	jan31 := time.Date(2025, 1, 31, 10, 0, 0, 0, time.FixedZone("CST", 8*3600))
	assignedMonthly, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       pMonthly.ID,
		Mode:         domain.PlanAssignModeReplace,
		ResetTraffic: false,
		NextResetFn:  stubNextResetFn,
		Now:          jan31,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx monthly: %v", err)
	}
	wantFeb28 := time.Date(2025, 2, 28, 10, 0, 0, 0, time.FixedZone("CST", 8*3600)).UTC()
	if assignedMonthly.NextTrafficResetAt == nil || !assignedMonthly.NextTrafficResetAt.Equal(wantFeb28) {
		t.Fatalf("expected atomic NextTrafficResetAt=%v, got %v", wantFeb28, assignedMonthly.NextTrafficResetAt)
	}
	if assignedMonthly.TrafficUsedUp != 100 || assignedMonthly.TrafficUsedDown != 200 {
		t.Fatalf("expected traffic preserved on replace(ResetTraffic:false), got up=%d down=%d", assignedMonthly.TrafficUsedUp, assignedMonthly.TrafficUsedDown)
	}

	// Same-plan renew with ResetTraffic:false preserves existing NextTrafficResetAt and traffic counters.
	renewedSame, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       pMonthly.ID,
		Mode:         domain.PlanAssignModeRenew,
		ResetTraffic: false,
		NextResetFn:  stubNextResetFn,
		Now:          jan31.Add(48 * time.Hour),
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx same-plan renew: %v", err)
	}
	if renewedSame.NextTrafficResetAt == nil || !renewedSame.NextTrafficResetAt.Equal(wantFeb28) {
		t.Fatalf("expected NextTrafficResetAt=%v preserved on same-plan renew, got %v", wantFeb28, renewedSame.NextTrafficResetAt)
	}

	// Cross-plan renew onto Fixed15 with ResetTraffic:false recomputes NextTrafficResetAt atomically and preserves traffic.
	feb2 := jan31.Add(48 * time.Hour)
	renewedFixed, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       pFixed.ID,
		Mode:         domain.PlanAssignModeRenew,
		ResetTraffic: false,
		NextResetFn:  stubNextResetFn,
		Now:          feb2,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx cross-plan fixed_day renew: %v", err)
	}
	wantFeb15 := time.Date(2025, 2, 15, 0, 0, 0, 0, time.FixedZone("CST", 8*3600)).UTC()
	if renewedFixed.NextTrafficResetAt == nil || !renewedFixed.NextTrafficResetAt.Equal(wantFeb15) {
		t.Fatalf("expected fixed_day NextTrafficResetAt=%v, got %v", wantFeb15, renewedFixed.NextTrafficResetAt)
	}
	if renewedFixed.TrafficUsedUp != 100 || renewedFixed.TrafficUsedDown != 200 {
		t.Fatalf("expected traffic preserved on cross-plan renew, got up=%d down=%d", renewedFixed.TrafficUsedUp, renewedFixed.TrafficUsedDown)
	}

	// Switch to none clears NextTrafficResetAt atomically.
	assignedNone, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       pNone.ID,
		Mode:         domain.PlanAssignModeReplace,
		ResetTraffic: false,
		NextResetFn:  stubNextResetFn,
		Now:          feb2,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx none: %v", err)
	}
	if assignedNone.NextTrafficResetAt != nil {
		t.Fatalf("expected NextTrafficResetAt=nil for none strategy, got %v", assignedNone.NextTrafficResetAt)
	}

	// Concurrent RecordTrafficBatch + AssignUserPlanTx(ResetTraffic:false) never loses traffic deltas.
	const batches = 10
	var wg sync.WaitGroup
	errCh := make(chan error, batches+1)
	for i := 0; i < batches; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errCh <- st.RecordTrafficBatch(ctx, m.ID, "rep-"+int64ToDecimal(int64(idx)), int64(idx*10), int64(idx*10+5), []domain.TrafficUsageRecord{
				{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 10, DownBytes: 20},
			})
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, aErr := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
			UserID:       u.ID,
			PlanID:       pFixed.ID,
			Mode:         domain.PlanAssignModeRenew,
			ResetTraffic: false,
			NextResetFn:  stubNextResetFn,
			Now:          feb2,
		})
		errCh <- aErr
	}()
	wg.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil {
			t.Fatalf("concurrent traffic/assign error: %v", e)
		}
	}

	finalUser, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser final: %v", err)
	}
	if finalUser.TrafficUsedUp != 100+batches*10 || finalUser.TrafficUsedDown != 200+batches*20 {
		t.Fatalf("lost concurrent traffic update: got up=%d down=%d, want up=%d down=%d",
			finalUser.TrafficUsedUp, finalUser.TrafficUsedDown, 100+batches*10, 200+batches*20)
	}
	if finalUser.NextTrafficResetAt == nil || !finalUser.NextTrafficResetAt.Equal(wantFeb15) {
		t.Fatalf("expected NextTrafficResetAt=%v after concurrent assign, got %v", wantFeb15, finalUser.NextTrafficResetAt)
	}
}
