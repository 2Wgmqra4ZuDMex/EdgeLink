package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"edgelink/internal/domain"
)

func TestStoreMigrationV5AndAlertsCRUD(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Verify Migration V5 recorded in schema_migrations.
	var migName string
	if err := st.readDB.QueryRowContext(ctx, `SELECT name FROM schema_migrations WHERE version = 5`).Scan(&migName); err != nil {
		t.Fatalf("query schema_migrations v5: %v", err)
	}
	if migName != "alerts_and_monitoring" {
		t.Fatalf("migration v5 name = %q, want %q", migName, "alerts_and_monitoring")
	}

	// Verify tables and index exist.
	for _, tbl := range []string{"alert_channels", "alert_rules", "alert_events"} {
		var found string
		if err := st.readDB.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, tbl).Scan(&found); err != nil {
			t.Fatalf("expected table %s: %v", tbl, err)
		}
	}
	var idxFound string
	if err := st.readDB.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_alert_events_created_at'`).Scan(&idxFound); err != nil {
		t.Fatalf("expected idx_alert_events_created_at: %v", err)
	}

	// Invalid AlertChannel rejected.
	if err := st.CreateAlertChannel(ctx, &domain.AlertChannel{
		Name: "bad",
		Type: domain.AlertChannelType("pagerduty"),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid channel type, got %v", err)
	}

	// AlertChannel CRUD.
	ch := &domain.AlertChannel{
		Name:      "Ops Telegram",
		Type:      domain.AlertChannelTelegram,
		ConfigEnc: "enc-payload",
		Enabled:   true,
	}
	if err := st.CreateAlertChannel(ctx, ch); err != nil {
		t.Fatalf("CreateAlertChannel: %v", err)
	}
	gotCh, err := st.GetAlertChannel(ctx, ch.ID)
	if err != nil || gotCh.Name != "Ops Telegram" || gotCh.ConfigEnc != "enc-payload" {
		t.Fatalf("GetAlertChannel = (%+v, %v)", gotCh, err)
	}
	ch.Name = "Ops Telegram V2"
	ch.Enabled = false
	if err := st.UpdateAlertChannel(ctx, ch); err != nil {
		t.Fatalf("UpdateAlertChannel: %v", err)
	}
	channels, err := st.ListAlertChannels(ctx)
	if err != nil || len(channels) != 1 || channels[0].Name != "Ops Telegram V2" || channels[0].Enabled {
		t.Fatalf("ListAlertChannels = (%+v, %v)", channels, err)
	}

	// Invalid AlertRule rejected.
	if err := st.CreateAlertRule(ctx, &domain.AlertRule{
		Name:      "bad-evt",
		EventType: domain.EventType("nonexistent.event"),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid rule event_type, got %v", err)
	}

	// AlertRule CRUD.
	rule := &domain.AlertRule{
		Name:          "Offline Alert",
		EventType:     domain.EventNodeOffline,
		ThresholdJSON: `{"cooldown_sec":120}`,
		ChannelIDs:    []string{ch.ID},
		Enabled:       true,
	}
	if err := st.CreateAlertRule(ctx, rule); err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}
	gotRule, err := st.GetAlertRule(ctx, rule.ID)
	if err != nil || len(gotRule.ChannelIDs) != 1 || gotRule.ChannelIDs[0] != ch.ID {
		t.Fatalf("GetAlertRule = (%+v, %v)", gotRule, err)
	}
	rule.Name = "Offline Alert V2"
	rule.EventType = domain.EventNodeOnline
	if err := st.UpdateAlertRule(ctx, rule); err != nil {
		t.Fatalf("UpdateAlertRule: %v", err)
	}
	rules, err := st.ListAlertRules(ctx)
	if err != nil || len(rules) != 1 || rules[0].EventType != domain.EventNodeOnline {
		t.Fatalf("ListAlertRules = (%+v, %v)", rules, err)
	}

	// AlertEvent CRUD + ordering + ON DELETE SET NULL.
	baseTime := time.Now().UTC().Add(-2 * time.Minute)
	machID := "mach-1"
	ev1 := &domain.AlertEvent{
		RuleID:         &rule.ID,
		EventType:      domain.EventNodeOffline,
		Severity:       "critical",
		MachineID:      &machID,
		Title:          "Older Event",
		Message:        "first",
		DeliveryStatus: "sent",
		CreatedAt:      baseTime,
	}
	ev2 := &domain.AlertEvent{
		RuleID:         &rule.ID,
		EventType:      domain.EventNodeOnline,
		Severity:       "info",
		MachineID:      &machID,
		Title:          "Newer Event",
		Message:        "second",
		DeliveryStatus: "failed",
		DeliveryError:  "timeout",
		CreatedAt:      baseTime.Add(time.Minute),
	}
	if err := st.CreateAlertEvent(ctx, ev1); err != nil {
		t.Fatalf("CreateAlertEvent ev1: %v", err)
	}
	if err := st.CreateAlertEvent(ctx, ev2); err != nil {
		t.Fatalf("CreateAlertEvent ev2: %v", err)
	}

	events, err := st.ListAlertEvents(ctx, 1)
	if err != nil || len(events) != 1 || events[0].ID != ev2.ID {
		t.Fatalf("ListAlertEvents(1) = (%+v, %v)", events, err)
	}

	// Deleting rule sets alert_events.rule_id = NULL without deleting events.
	if err := st.DeleteAlertRule(ctx, rule.ID); err != nil {
		t.Fatalf("DeleteAlertRule: %v", err)
	}
	events, err = st.ListAlertEvents(ctx, 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("ListAlertEvents(10) after rule delete = (%+v, %v)", events, err)
	}
	if events[0].RuleID != nil || events[1].RuleID != nil {
		t.Fatalf("expected RuleID set to nil after rule delete, got %+v", events)
	}

	if err := st.DeleteAlertChannel(ctx, ch.ID); err != nil {
		t.Fatalf("DeleteAlertChannel: %v", err)
	}
	if _, err := st.GetAlertChannel(ctx, ch.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after channel delete, got %v", err)
	}
}

func TestRecordTrafficBatchWithUsers_TransitionOnly(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	grp := &domain.UserGroup{Name: "std", DefaultTrafficLimitBytes: 1000}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	u := &domain.User{
		Username:          "quota-user",
		GroupID:           grp.ID,
		UUID:              "11111111-1111-1111-1111-111111111111",
		SubToken:          "sub-quota-user",
		TrafficLimitBytes: 1000,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	m := &domain.Machine{Name: "edge-q", TokenHash: "tok-q"}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	// First batch: 600 bytes (still under 1000).
	applied, groups, users, err := st.RecordTrafficBatchWithUsers(ctx, m.ID, "r1", 100, 200, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, UpBytes: 300, DownBytes: 300},
	})
	if err != nil || !applied || len(groups) != 0 || len(users) != 0 {
		t.Fatalf("batch 1 = (%v, %v, %v, %v)", applied, groups, users, err)
	}

	// Second batch: +500 bytes (crosses 1000 -> transition!).
	applied, groups, users, err = st.RecordTrafficBatchWithUsers(ctx, m.ID, "r2", 200, 300, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, UpBytes: 250, DownBytes: 250},
	})
	if err != nil || !applied || len(groups) != 1 || len(users) != 1 || users[0].ID != u.ID {
		t.Fatalf("batch 2 = (%v, %v, %v, %v)", applied, groups, users, err)
	}

	// Third batch: already exhausted, must NOT emit user again.
	applied, groups, users, err = st.RecordTrafficBatchWithUsers(ctx, m.ID, "r3", 300, 400, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, UpBytes: 50, DownBytes: 50},
	})
	if err != nil || !applied || len(groups) != 0 || len(users) != 0 {
		t.Fatalf("batch 3 = (%v, %v, %v, %v)", applied, groups, users, err)
	}
}
