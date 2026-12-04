package lifecycle_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/lifecycle"
	"edgelink/internal/server/store/sqlite"
)

type recordingNotifier struct {
	mu    sync.Mutex
	calls []string
}

func (n *recordingNotifier) NotifyMachine(_ context.Context, machineID string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, machineID)
	return nil
}

func (n *recordingNotifier) snapshot() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]string, len(n.calls))
	copy(out, n.calls)
	return out
}

type desiredVersionNotifier struct {
	store    *sqlite.Store
	versions []int64
}

func (n *desiredVersionNotifier) NotifyMachine(ctx context.Context, machineID string) error {
	machine, err := n.store.GetMachine(ctx, machineID)
	if err != nil {
		return err
	}
	n.versions = append(n.versions, machine.DesiredVersion)
	return nil
}

func TestSchedulerTick_BatchesBlacklistExpiryVersionsPerMachine(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		userExpiry bool
		want       []int64
	}{
		{name: "blacklist_only", want: []int64{4}},
		{name: "with_user_expiry", userExpiry: true, want: []int64{4, 5}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx := context.Background()
			st, err := sqlite.Open(filepath.Join(t.TempDir(), "blacklist-expiry.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			m := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken("expiry-test-token")}
			must(st.CreateMachine(ctx, m))
			expires := time.Now().UTC().Add(time.Hour)
			for index, addr := range []string{"192.0.2.1", "192.0.2.2"} {
				site := &domain.NginxConfig{MachineID: m.ID, Kind: domain.NginxKindHTTPSite, TemplateID: "http_decoy",
					Name: addr, Domains: []string{[]string{"a.invalid", "b.invalid"}[index]}, ListenPorts: []int{80}, Enabled: true,
					TemplateVarsJSON: `{"root_dir":"/srv/decoy"}`}
				must(st.CreateNginxConfig(ctx, site))
				_, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: addr, ExpiresAt: &expires})
				must(err)
			}
			if scenario.userExpiry {
				in := &domain.Inbound{MachineID: m.ID, Tag: "in", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
				must(st.CreateInbound(ctx, in))
				node := &domain.Node{Name: "node", InboundID: in.ID, ServerAddr: "example.com", ServerPort: 443, Visible: true}
				must(st.CreateNode(ctx, node))
				group := &domain.UserGroup{Name: "users"}
				must(st.CreateUserGroup(ctx, group))
				must(st.SetGroupNodes(ctx, group.ID, []string{node.ID}))
				must(st.CreateUser(ctx, &domain.User{Username: "expiring", GroupID: group.ID, ExpiredAt: &expires}))
			}
			notifier := &desiredVersionNotifier{store: st}
			scheduler := lifecycle.NewScheduler(st, notifier)
			_, _, err = scheduler.Tick(ctx, expires.Add(time.Second))
			must(err)
			if !slices.Equal(notifier.versions, scenario.want) {
				t.Errorf("notified versions = %v, want %v", notifier.versions, scenario.want)
			}
			stored, err := st.GetMachine(ctx, m.ID)
			must(err)
			if stored.DesiredVersion != scenario.want[len(scenario.want)-1] {
				t.Errorf("stored version = %d, want %d", stored.DesiredVersion, scenario.want[len(scenario.want)-1])
			}
			_, _, err = scheduler.Tick(ctx, expires.Add(2*time.Second))
			must(err)
			if len(notifier.versions) != len(scenario.want) {
				t.Errorf("repeat tick sent a notification: %v", notifier.versions)
			}
		})
	}
}

func TestResolveAndValidateTimezone(t *testing.T) {
	if loc := lifecycle.ResolveTimezone(""); loc == nil || loc.String() != lifecycle.DefaultTimezone {
		t.Fatalf("expected default timezone %q, got %v", lifecycle.DefaultTimezone, loc)
	}
	if loc := lifecycle.ResolveTimezone("Invalid/Zone"); loc == nil || loc.String() != lifecycle.DefaultTimezone {
		t.Fatalf("expected fallback to %q on invalid zone, got %v", lifecycle.DefaultTimezone, loc)
	}
	if loc := lifecycle.ResolveTimezone("America/New_York"); loc == nil || loc.String() != "America/New_York" {
		t.Fatalf("expected America/New_York, got %v", loc)
	}

	if err := lifecycle.ValidateTimezone("Asia/Shanghai"); err != nil {
		t.Fatalf("expected Asia/Shanghai valid, got %v", err)
	}
	if err := lifecycle.ValidateTimezone("UTC"); err != nil {
		t.Fatalf("expected UTC valid, got %v", err)
	}
	for _, bad := range []string{"", "   ", "Local", "local", "Mars/Olympus"} {
		if err := lifecycle.ValidateTimezone(bad); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for timezone %q, got %v", bad, err)
		}
	}
}

func TestComputeInitialAndNextReset_MonthEndClampingAndLeapYear(t *testing.T) {
	loc := lifecycle.ResolveTimezone("Asia/Shanghai")

	// Non-leap year 2027: Jan 31 -> Feb 28 -> Mar 31 (preserving anchor ResetDay = 31)
	jan31_2027 := time.Date(2027, 1, 31, 14, 30, 15, 0, loc)
	febNext := lifecycle.ComputeInitialNextResetAt(domain.ResetStrategyMonthly, 31, jan31_2027, loc)
	if febNext == nil {
		t.Fatal("expected non-nil next reset for monthly")
	}
	wantFeb := time.Date(2027, 2, 28, 14, 30, 15, 0, loc).UTC()
	if !febNext.Equal(wantFeb) {
		t.Fatalf("2027 Jan 31 -> Feb mismatch: got %v, want %v", febNext.In(loc), wantFeb.In(loc))
	}

	u2027 := domain.User{
		ResetStrategy:      domain.ResetStrategyMonthly,
		ResetDay:           31,
		NextTrafficResetAt: febNext,
	}
	marNext := lifecycle.ComputeNextResetAfterDue(u2027, *febNext, loc)
	wantMar := time.Date(2027, 3, 31, 14, 30, 15, 0, loc).UTC()
	if marNext == nil || !marNext.Equal(wantMar) {
		t.Fatalf("2027 Feb 28 -> Mar 31 anchor restore mismatch: got %v, want %v", marNext, wantMar)
	}

	// Leap year 2028: Jan 31 -> Feb 29 -> Mar 31
	jan31_2028 := time.Date(2028, 1, 31, 9, 5, 0, 0, loc)
	febLeap := lifecycle.ComputeInitialNextResetAt(domain.ResetStrategyMonthly, 0, jan31_2028, loc)
	wantFebLeap := time.Date(2028, 2, 29, 9, 5, 0, 0, loc).UTC()
	if febLeap == nil || !febLeap.Equal(wantFebLeap) {
		t.Fatalf("2028 Jan 31 -> Feb 29 mismatch: got %v, want %v", febLeap, wantFebLeap)
	}

	u2028 := domain.User{
		ResetStrategy:      domain.ResetStrategyMonthly,
		ResetDay:           31,
		NextTrafficResetAt: febLeap,
	}
	marLeap := lifecycle.ComputeNextResetAfterDue(u2028, *febLeap, loc)
	wantMarLeap := time.Date(2028, 3, 31, 9, 5, 0, 0, loc).UTC()
	if marLeap == nil || !marLeap.Equal(wantMarLeap) {
		t.Fatalf("2028 Feb 29 -> Mar 31 anchor restore mismatch: got %v, want %v", marLeap, wantMarLeap)
	}

	// Year boundary: Dec 31 -> Jan 31 next year
	dec31 := time.Date(2027, 12, 31, 23, 0, 0, 0, loc)
	janNext := lifecycle.ComputeInitialNextResetAt(domain.ResetStrategyMonthly, 31, dec31, loc)
	wantJan := time.Date(2028, 1, 31, 23, 0, 0, 0, loc).UTC()
	if janNext == nil || !janNext.Equal(wantJan) {
		t.Fatalf("Dec 31 -> Jan 31 rollover mismatch: got %v, want %v", janNext, wantJan)
	}
}

func TestComputeInitialAndNextReset_FixedDayAndDowntimeJump(t *testing.T) {
	shanghai := lifecycle.ResolveTimezone("Asia/Shanghai")
	ny := lifecycle.ResolveTimezone("America/New_York")

	if got := lifecycle.ComputeInitialNextResetAt(domain.ResetStrategyNone, 15, time.Now(), shanghai); got != nil {
		t.Fatalf("expected nil for ResetStrategyNone, got %v", got)
	}

	// Before target day in current month -> current month day at 00:00:00 local
	before := time.Date(2027, 3, 10, 18, 30, 0, 0, shanghai)
	gotBefore := lifecycle.ComputeInitialNextResetAt(domain.ResetStrategyFixedDay, 15, before, shanghai)
	wantBefore := time.Date(2027, 3, 15, 0, 0, 0, 0, shanghai).UTC()
	if gotBefore == nil || !gotBefore.Equal(wantBefore) {
		t.Fatalf("fixed_day before target mismatch: got %v, want %v", gotBefore, wantBefore)
	}

	// Exact midnight on target day -> advances to next month midnight
	exact := time.Date(2027, 3, 15, 0, 0, 0, 0, ny)
	gotExact := lifecycle.ComputeInitialNextResetAt(domain.ResetStrategyFixedDay, 15, exact, ny)
	wantExact := time.Date(2027, 4, 15, 0, 0, 0, 0, ny).UTC()
	if gotExact == nil || !gotExact.Equal(wantExact) {
		t.Fatalf("fixed_day exact midnight mismatch: got %v, want %v", gotExact, wantExact)
	}

	// Multi-month downtime catch-up (monthly): Jan 15 due processed on Apr 20 -> May 15
	jan15 := time.Date(2027, 1, 15, 11, 22, 33, 0, shanghai).UTC()
	apr20 := time.Date(2027, 4, 20, 8, 0, 0, 0, shanghai).UTC()
	uMonthly := domain.User{
		ResetStrategy:      domain.ResetStrategyMonthly,
		ResetDay:           15,
		NextTrafficResetAt: &jan15,
	}
	gotCatchup := lifecycle.ComputeNextResetAfterDue(uMonthly, apr20, shanghai)
	wantMay15 := time.Date(2027, 5, 15, 11, 22, 33, 0, shanghai).UTC()
	if gotCatchup == nil || !gotCatchup.Equal(wantMay15) {
		t.Fatalf("monthly downtime catchup mismatch: got %v, want %v", gotCatchup, wantMay15)
	}

	// Multi-month downtime catch-up (fixed_day): Jan 31 due processed on Apr 20 -> Apr 30 (clamped)
	jan31 := time.Date(2027, 1, 31, 0, 0, 0, 0, shanghai).UTC()
	uFixed31 := domain.User{
		ResetStrategy:      domain.ResetStrategyFixedDay,
		ResetDay:           31,
		NextTrafficResetAt: &jan31,
	}
	gotFixedCatchup := lifecycle.ComputeNextResetAfterDue(uFixed31, apr20, shanghai)
	wantApr30 := time.Date(2027, 4, 30, 0, 0, 0, 0, shanghai).UTC()
	if gotFixedCatchup == nil || !gotFixedCatchup.Equal(wantApr30) {
		t.Fatalf("fixed_day downtime catchup mismatch: got %v, want %v", gotFixedCatchup, wantApr30)
	}
}

func TestSchedulerTick_ProcessesDueResetsAndExpiryAndNotifiesMachines(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "scheduler.db"))
	if err != nil {
		t.Fatalf("sqlite.Open failed: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("st.Close failed: %v", err)
		}
	})

	if err := st.SavePortalSettings(ctx, &domain.PortalSettings{
		Enabled:    true,
		PortalPath: "/portal",
		SiteTitle:  "EdgeLink",
		Timezone:   "Asia/Shanghai",
	}); err != nil {
		t.Fatalf("SavePortalSettings failed: %v", err)
	}

	m := &domain.Machine{Name: "edge-1", Region: "JP", TokenHash: crypto.HashToken("tok-1")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine failed: %v", err)
	}
	inb := &domain.Inbound{MachineID: m.ID, Tag: "vless-in", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound failed: %v", err)
	}
	node := &domain.Node{Name: "JP-1", InboundID: inb.ID, ServerAddr: "jp.example.com", ServerPort: 443, Visible: true}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode failed: %v", err)
	}
	grp := &domain.UserGroup{Name: "pro"}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes failed: %v", err)
	}
	plan := &domain.Plan{
		Name:              "Monthly Pro",
		GroupID:           grp.ID,
		TrafficLimitBytes: 1000,
		ResetStrategy:     domain.ResetStrategyMonthly,
		ResetDay:          15,
		DurationDays:      30,
		Visible:           true,
	}
	if err := st.CreatePlan(ctx, plan); err != nil {
		t.Fatalf("CreatePlan failed: %v", err)
	}

	now := time.Date(2027, 3, 15, 10, 0, 0, 0, time.UTC)
	dueAt := now.Add(-10 * time.Minute)
	futureExp := now.Add(20 * 24 * time.Hour)
	pastExp := now.Add(-5 * time.Minute)
	oldSynced := now.Add(-2 * time.Hour)

	dueUser := &domain.User{
		Username:           "due_user",
		GroupID:            grp.ID,
		PlanID:             &plan.ID,
		TrafficUsedUp:      500,
		TrafficUsedDown:    600,
		TrafficLimitBytes:  1000,
		ResetStrategy:      domain.ResetStrategyMonthly,
		ResetDay:           15,
		NextTrafficResetAt: &dueAt,
		ExpiredAt:          &futureExp,
	}
	expiredUser := &domain.User{
		Username:          "expired_user",
		GroupID:           grp.ID,
		PlanID:            &plan.ID,
		TrafficLimitBytes: 1000,
		ExpiredAt:         &pastExp,
	}
	alreadySyncedExpired := &domain.User{
		Username:          "already_synced",
		GroupID:           grp.ID,
		PlanID:            &plan.ID,
		TrafficLimitBytes: 1000,
		ExpiredAt:         &pastExp,
		ExpirySyncedAt:    &oldSynced,
	}
	if _, err := st.EnsurePendingPlanGroup(ctx); err != nil {
		t.Fatalf("EnsurePendingPlanGroup failed: %v", err)
	}
	pendingUser := &domain.User{
		Username:           "pending_user",
		GroupID:            domain.PendingPlanGroupID,
		ResetStrategy:      domain.ResetStrategyMonthly,
		ResetDay:           15,
		NextTrafficResetAt: &dueAt,
		ExpiredAt:          &pastExp,
	}
	for _, u := range []*domain.User{dueUser, expiredUser, alreadySyncedExpired, pendingUser} {
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser %s failed: %v", u.Username, err)
		}
	}

	notifier := &recordingNotifier{}
	sched := lifecycle.NewScheduler(st, notifier)

	resetCount, expCount, err := sched.Tick(ctx, now)
	if err != nil {
		t.Fatalf("first Tick failed: %v", err)
	}
	if resetCount != 1 || expCount != 1 {
		t.Fatalf("expected (1, 1), got (%d, %d)", resetCount, expCount)
	}

	gotDue, err := st.GetUser(ctx, dueUser.ID)
	if err != nil {
		t.Fatalf("GetUser dueUser failed: %v", err)
	}
	if gotDue.TrafficUsedUp != 0 || gotDue.TrafficUsedDown != 0 || gotDue.LastTrafficResetAt == nil || !gotDue.LastTrafficResetAt.Equal(now) {
		t.Fatalf("expected dueUser traffic reset, got %+v", gotDue)
	}
	if gotDue.NextTrafficResetAt == nil || !gotDue.NextTrafficResetAt.After(now) {
		t.Fatalf("expected NextTrafficResetAt advanced strictly past now, got %v", gotDue.NextTrafficResetAt)
	}

	logs, err := st.ListTrafficResetLogs(ctx, dueUser.ID, 10)
	if err != nil || len(logs) != 1 || logs[0].Reason != "scheduled" || logs[0].PrevTrafficUp != 500 || logs[0].PrevTrafficDown != 600 {
		t.Fatalf("unexpected reset logs: %+v, err=%v", logs, err)
	}

	gotExp, err := st.GetUser(ctx, expiredUser.ID)
	if err != nil || gotExp.ExpirySyncedAt == nil || !gotExp.ExpirySyncedAt.Equal(now) {
		t.Fatalf("expected expiredUser ExpirySyncedAt set to %v, got %+v, err=%v", now, gotExp, err)
	}

	gotPending, err := st.GetUser(ctx, pendingUser.ID)
	if err != nil || gotPending.ExpirySyncedAt != nil || gotPending.LastTrafficResetAt != nil {
		t.Fatalf("pending-plan user must be ignored by scheduler, got %+v, err=%v", gotPending, err)
	}

	gotMachine, err := st.GetMachine(ctx, m.ID)
	if err != nil || gotMachine.DesiredVersion != 2 {
		t.Fatalf("expected machine DesiredVersion bumped from 1 to 2, got %+v, err=%v", gotMachine, err)
	}
	if calls := notifier.snapshot(); len(calls) != 1 || calls[0] != m.ID {
		t.Fatalf("expected 1 machine notification for %s, got %v", m.ID, calls)
	}

	// Second tick must be a complete no-op.
	resetCount2, expCount2, err := sched.Tick(ctx, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("second Tick failed: %v", err)
	}
	if resetCount2 != 0 || expCount2 != 0 {
		t.Fatalf("expected second Tick (0, 0), got (%d, %d)", resetCount2, expCount2)
	}
	if gotMachine2, _ := st.GetMachine(ctx, m.ID); gotMachine2.DesiredVersion != 2 {
		t.Fatalf("expected no version bump on second tick, got %d", gotMachine2.DesiredVersion)
	}
	if calls := notifier.snapshot(); len(calls) != 1 {
		t.Fatalf("expected still 1 notification, got %v", calls)
	}

	// Renew expiredUser -> ExpirySyncedAt cleared -> when it expires again, scheduler fires once more.
	renewedExp := now.Add(24 * time.Hour)
	renewed, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       expiredUser.ID,
		PlanID:       plan.ID,
		Mode:         domain.PlanAssignModeReplace,
		ExpiredAt:    &renewedExp,
		ResetTraffic: false,
		Now:          now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx renew failed: %v", err)
	}
	if renewed.ExpirySyncedAt != nil {
		t.Fatalf("expected ExpirySyncedAt cleared after renewal, got %v", renewed.ExpirySyncedAt)
	}

	afterNewExpiry := renewedExp.Add(time.Minute)
	resetCount3, expCount3, err := sched.Tick(ctx, afterNewExpiry)
	if err != nil {
		t.Fatalf("third Tick failed: %v", err)
	}
	if resetCount3 != 0 || expCount3 != 1 {
		t.Fatalf("expected (0, 1) after renewed user expired again, got (%d, %d)", resetCount3, expCount3)
	}
	if calls := notifier.snapshot(); len(calls) != 2 {
		t.Fatalf("expected 2nd machine notification after re-expiration, got %v", calls)
	}
}

func TestSchedulerTick_MonthlyPlanZeroResetDayPreservesAnchorAndRenewDueSchedule(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "scheduler_anchor.db"))
	if err != nil {
		t.Fatalf("sqlite.Open failed: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("st.Close failed: %v", err)
		}
	})

	if err := st.SavePortalSettings(ctx, &domain.PortalSettings{
		Enabled:    true,
		PortalPath: "/portal",
		SiteTitle:  "EdgeLink",
		Timezone:   "Asia/Shanghai",
	}); err != nil {
		t.Fatalf("SavePortalSettings failed: %v", err)
	}

	grp := &domain.UserGroup{Name: "pro-anchor"}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	plan := &domain.Plan{
		Name:              "Monthly Auto Anchor",
		GroupID:           grp.ID,
		TrafficLimitBytes: 1000,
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
		Username: "anchor_user",
		GroupID:  domain.PendingPlanGroupID,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	loc := lifecycle.ResolveTimezone("Asia/Shanghai")
	jan31 := time.Date(2025, 1, 31, 10, 0, 0, 0, loc)
	feb28Want := time.Date(2025, 2, 28, 10, 0, 0, 0, loc).UTC()
	mar31Want := time.Date(2025, 3, 31, 10, 0, 0, 0, loc).UTC()
	apr30Want := time.Date(2025, 4, 30, 10, 0, 0, 0, loc).UTC()

	initialNext := lifecycle.ComputeInitialNextResetAt(plan.ResetStrategy, plan.ResetDay, jan31, loc)
	assigned, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:             u.ID,
		PlanID:             plan.ID,
		Mode:               domain.PlanAssignModeReplace,
		ResetTraffic:       true,
		NextTrafficResetAt: initialNext,
		Now:                jan31,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx Jan 31 failed: %v", err)
	}
	if assigned.ResetDay != 31 {
		t.Fatalf("expected persisted ResetDay=31 on Jan 31 assignment, got %d", assigned.ResetDay)
	}
	if assigned.NextTrafficResetAt == nil || !assigned.NextTrafficResetAt.Equal(feb28Want) {
		t.Fatalf("expected NextTrafficResetAt=%v, got %v", feb28Want, assigned.NextTrafficResetAt)
	}

	// Same-plan renew before Feb 28 with ResetDay:nil, NextTrafficResetAt:nil must preserve ResetDay=31 and Feb 28 schedule.
	feb15 := time.Date(2025, 2, 15, 12, 0, 0, 0, loc)
	renewedEarly, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       plan.ID,
		Mode:         domain.PlanAssignModeRenew,
		ResetTraffic: false,
		Now:          feb15,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx early renew failed: %v", err)
	}
	if renewedEarly.ResetDay != 31 {
		t.Fatalf("expected ResetDay=31 preserved on renew, got %d", renewedEarly.ResetDay)
	}
	if renewedEarly.NextTrafficResetAt == nil || !renewedEarly.NextTrafficResetAt.Equal(feb28Want) {
		t.Fatalf("expected NextTrafficResetAt=%v preserved on renew, got %v", feb28Want, renewedEarly.NextTrafficResetAt)
	}

	// Simulate usage before Feb 28 tick.
	renewedEarly.TrafficUsedUp = 200
	renewedEarly.TrafficUsedDown = 300
	if err := st.UpdateUser(ctx, renewedEarly); err != nil {
		t.Fatalf("UpdateUser usage failed: %v", err)
	}

	sched := lifecycle.NewScheduler(st, nil)
	resetCount, expCount, err := sched.Tick(ctx, feb28Want.Add(time.Minute))
	if err != nil || resetCount != 1 || expCount != 0 {
		t.Fatalf("expected Feb 28 Tick (1, 0, nil), got (%d, %d, %v)", resetCount, expCount, err)
	}
	afterFebTick, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser after Feb 28 tick failed: %v", err)
	}
	if afterFebTick.ResetDay != 31 {
		t.Fatalf("expected ResetDay=31 after Feb 28 tick, got %d", afterFebTick.ResetDay)
	}
	if afterFebTick.NextTrafficResetAt == nil || !afterFebTick.NextTrafficResetAt.Equal(mar31Want) {
		t.Fatalf("expected anchor restored to Mar 31 (%v), got %v", mar31Want, afterFebTick.NextTrafficResetAt)
	}

	// Same-plan renew while NextTrafficResetAt <= now (due for imminent tick) must preserve NextTrafficResetAt.
	mar31DueNow := mar31Want.Add(2 * time.Minute)
	renewedDue, err := st.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:       u.ID,
		PlanID:       plan.ID,
		Mode:         domain.PlanAssignModeRenew,
		ResetTraffic: false,
		Now:          mar31DueNow,
	})
	if err != nil {
		t.Fatalf("AssignUserPlanTx due renew failed: %v", err)
	}
	if renewedDue.ResetDay != 31 {
		t.Fatalf("expected ResetDay=31 preserved on due renew, got %d", renewedDue.ResetDay)
	}
	if renewedDue.NextTrafficResetAt == nil || !renewedDue.NextTrafficResetAt.Equal(mar31Want) {
		t.Fatalf("expected due NextTrafficResetAt=%v preserved on renew, got %v", mar31Want, renewedDue.NextTrafficResetAt)
	}

	resetCount2, expCount2, err := sched.Tick(ctx, mar31DueNow.Add(time.Minute))
	if err != nil || resetCount2 != 1 || expCount2 != 0 {
		t.Fatalf("expected Mar 31 Tick (1, 0, nil) after due renew, got (%d, %d, %v)", resetCount2, expCount2, err)
	}
	afterMarTick, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser after Mar 31 tick failed: %v", err)
	}
	if afterMarTick.NextTrafficResetAt == nil || !afterMarTick.NextTrafficResetAt.Equal(apr30Want) {
		t.Fatalf("expected Apr 30 (%v) after Mar 31 tick, got %v", apr30Want, afterMarTick.NextTrafficResetAt)
	}
}
