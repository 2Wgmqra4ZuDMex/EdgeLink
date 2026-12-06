package entitlement

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/store/sqlite"
)

func newTestEnv(t *testing.T) (*sqlite.Store, *HookBus, *Service) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "entitlement_test.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open failed: %v", err)
	}
	bus := NewHookBus(32)
	svc := NewService(st, bus)
	t.Cleanup(func() {
		bus.Close()
		if err := st.Close(); err != nil {
			t.Errorf("store.Close failed: %v", err)
		}
	})
	return st, bus, svc
}

func TestApplyGrantIdempotencyMachineBumpsAndEventEmission(t *testing.T) {
	ctx := context.Background()
	st, bus, svc := newTestEnv(t)

	// Setup 3 machines: mOld (old group), mNew (new group), mUnrelated (not in either group).
	mOld := &domain.Machine{Name: "m-old", TokenHash: crypto.HashToken("tok-old")}
	mNew := &domain.Machine{Name: "m-new", TokenHash: crypto.HashToken("tok-new")}
	mUnrel := &domain.Machine{Name: "m-unrel", TokenHash: crypto.HashToken("tok-unrel")}
	for _, m := range []*domain.Machine{mOld, mNew, mUnrel} {
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine %s failed: %v", m.Name, err)
		}
	}

	inOld := &domain.Inbound{MachineID: mOld.ID, Tag: "in-old", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	inNew := &domain.Inbound{MachineID: mNew.ID, Tag: "in-new", Protocol: domain.ProtocolTrojan, ListenPort: 8443, Enabled: true}
	inUnrel := &domain.Inbound{MachineID: mUnrel.ID, Tag: "in-unrel", Protocol: domain.ProtocolHysteria2, ListenPort: 9443, Enabled: true}
	for _, in := range []*domain.Inbound{inOld, inNew, inUnrel} {
		if err := st.CreateInbound(ctx, in); err != nil {
			t.Fatalf("CreateInbound %s failed: %v", in.Tag, err)
		}
	}

	nOld := &domain.Node{Name: "N-Old", InboundID: inOld.ID, ServerAddr: "old.example.com", ServerPort: 443, Rate: 1.0, Visible: true}
	nNew := &domain.Node{Name: "N-New", InboundID: inNew.ID, ServerAddr: "new.example.com", ServerPort: 8443, Rate: 1.0, Visible: true}
	nUnrel := &domain.Node{Name: "N-Unrel", InboundID: inUnrel.ID, ServerAddr: "unrel.example.com", ServerPort: 9443, Rate: 1.0, Visible: true}
	for _, n := range []*domain.Node{nOld, nNew, nUnrel} {
		if err := st.CreateNode(ctx, n); err != nil {
			t.Fatalf("CreateNode %s failed: %v", n.Name, err)
		}
	}

	gOld := &domain.UserGroup{Name: "starter"}
	gNew := &domain.UserGroup{Name: "pro"}
	if err := st.CreateUserGroup(ctx, gOld); err != nil {
		t.Fatalf("CreateUserGroup gOld failed: %v", err)
	}
	if err := st.CreateUserGroup(ctx, gNew); err != nil {
		t.Fatalf("CreateUserGroup gNew failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, gOld.ID, []string{nOld.ID}); err != nil {
		t.Fatalf("SetGroupNodes gOld failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, gNew.ID, []string{nNew.ID}); err != nil {
		t.Fatalf("SetGroupNodes gNew failed: %v", err)
	}

	u := &domain.User{
		Username:          "grant-user",
		GroupID:           gOld.ID,
		TrafficLimitBytes: 1000,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	eventCh := make(chan domain.Event, 8)
	unsub := bus.Subscribe(func(evt domain.Event) {
		eventCh <- evt
	})
	defer unsub()

	req := domain.GrantRequest{
		UserID:     u.ID,
		SourceType: domain.GrantSourceOrder,
		SourceID:   "order-9001",
		GroupID:    &gNew.ID,
		DeltaBytes: 1024 * 1024,
		ExtendDays: 30,
	}
	grant, applied, err := svc.ApplyGrant(ctx, req)
	if err != nil || !applied || grant == nil {
		t.Fatalf("ApplyGrant failed: grant=%+v applied=%v err=%v", grant, applied, err)
	}

	select {
	case evt := <-eventCh:
		if evt.Type != domain.EventEntitlementApplied {
			t.Fatalf("expected event type %q, got %q", domain.EventEntitlementApplied, evt.Type)
		}
		if evt.Payload["source_id"] != "order-9001" || evt.Payload["user_id"] != u.ID {
			t.Fatalf("unexpected event payload: %+v", evt.Payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventEntitlementApplied")
	}

	gotOld, _ := st.GetMachine(ctx, mOld.ID)
	gotNew, _ := st.GetMachine(ctx, mNew.ID)
	gotUnrel, _ := st.GetMachine(ctx, mUnrel.ID)
	if gotOld.DesiredVersion != 2 || gotNew.DesiredVersion != 2 || gotUnrel.DesiredVersion != 1 {
		t.Fatalf("unexpected machine versions: old=%d new=%d unrel=%d (want 2, 2, 1)",
			gotOld.DesiredVersion, gotNew.DesiredVersion, gotUnrel.DesiredVersion)
	}

	// Idempotent replay: applied == false, 0 extra bumps, 0 extra events.
	replay, applied2, err := svc.ApplyGrant(ctx, req)
	if err != nil || applied2 || replay.ID != grant.ID {
		t.Fatalf("expected idempotent replay, got replay=%+v applied=%v err=%v", replay, applied2, err)
	}

	gotOld2, _ := st.GetMachine(ctx, mOld.ID)
	gotNew2, _ := st.GetMachine(ctx, mNew.ID)
	if gotOld2.DesiredVersion != 2 || gotNew2.DesiredVersion != 2 {
		t.Fatalf("replay must not bump desired_version: old=%d new=%d", gotOld2.DesiredVersion, gotNew2.DesiredVersion)
	}

	select {
	case extra := <-eventCh:
		t.Fatalf("replay emitted unexpected extra event: %+v", extra)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestConcurrentApplyGrantSingleBumpAndSingleEvent(t *testing.T) {
	ctx := context.Background()
	st, bus, svc := newTestEnv(t)

	m := &domain.Machine{Name: "m-race", TokenHash: crypto.HashToken("tok-race")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine failed: %v", err)
	}
	in := &domain.Inbound{MachineID: m.ID, Tag: "in-race", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, in); err != nil {
		t.Fatalf("CreateInbound failed: %v", err)
	}
	n := &domain.Node{Name: "N-Race", InboundID: in.ID, ServerAddr: "race.example.com", ServerPort: 443, Rate: 1.0, Visible: true}
	if err := st.CreateNode(ctx, n); err != nil {
		t.Fatalf("CreateNode failed: %v", err)
	}
	g := &domain.UserGroup{Name: "race-group"}
	if err := st.CreateUserGroup(ctx, g); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, g.ID, []string{n.ID}); err != nil {
		t.Fatalf("SetGroupNodes failed: %v", err)
	}
	u := &domain.User{Username: "race-user", GroupID: g.ID}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	var eventCount atomic.Int64
	bus.Subscribe(func(evt domain.Event) {
		if evt.Type == domain.EventEntitlementApplied {
			eventCount.Add(1)
		}
	})

	const callers = 12
	var wg sync.WaitGroup
	var appliedCount atomic.Int64
	errCh := make(chan error, callers)
	req := domain.GrantRequest{
		UserID:     u.ID,
		SourceType: domain.GrantSourceGiftcard,
		SourceID:   "gc-shared-1",
		DeltaBytes: 2048,
		ExtendDays: 7,
	}

	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, applied, err := svc.ApplyGrant(ctx, req)
			if err != nil {
				errCh <- err
				return
			}
			if applied {
				appliedCount.Add(1)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	bus.Close()

	if appliedCount.Load() != 1 {
		t.Fatalf("expected appliedCount=1, got %d", appliedCount.Load())
	}
	if eventCount.Load() != 1 {
		t.Fatalf("expected eventCount=1, got %d", eventCount.Load())
	}
	gotM, err := st.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatalf("GetMachine failed: %v", err)
	}
	if gotM.DesiredVersion != 2 {
		t.Fatalf("expected DesiredVersion=2 (single bump), got %d", gotM.DesiredVersion)
	}
}

func TestNilBusSafe(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "nilbus.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open failed: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("store.Close failed: %v", err)
		}
	})

	g := &domain.UserGroup{Name: "grp"}
	if err := st.CreateUserGroup(ctx, g); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	u := &domain.User{Username: "nilbus-user", GroupID: g.ID}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	svcNilBus := NewService(st, nil)
	if _, applied, err := svcNilBus.ApplyGrant(ctx, domain.GrantRequest{
		UserID:     u.ID,
		SourceType: domain.GrantSourceManual,
		SourceID:   "m-1",
		DeltaBytes: 500,
	}); err != nil || !applied {
		t.Fatalf("ApplyGrant with nil bus failed: applied=%v err=%v", applied, err)
	}
}

func TestHookBus_PanicRecoveryAndClose(t *testing.T) {
	bus := NewHookBus(8)
	t.Cleanup(bus.Close)

	panicked := make(chan struct{})
	var panicCalls atomic.Int64
	var delivered atomic.Int64
	unsubPanic := bus.Subscribe(func(domain.Event) {
		if panicCalls.Add(1) == 1 {
			defer close(panicked)
		}
		panic("boom subscriber")
	})
	bus.Subscribe(func(domain.Event) {
		delivered.Add(1)
	})

	evt := domain.Event{ID: "e", Type: domain.EventEntitlementApplied}
	if !bus.Publish(evt) {
		t.Fatal("expected first Publish to succeed")
	}
	select {
	case <-panicked:
	case <-time.After(2 * time.Second):
		t.Fatal("panicking subscriber was not invoked")
	}
	unsubPanic()
	unsubPanic() // idempotent unsubscribe

	// The callback confirms the dispatcher started, so the stack check must see it live.
	if !hasHookBusRunGoroutine() {
		t.Fatal("expected active (*HookBus).run goroutine before Close")
	}
	const eventCount = 5
	for i := 1; i < eventCount; i++ {
		if !bus.Publish(evt) {
			t.Fatalf("expected Publish %d to succeed", i+1)
		}
	}

	bus.Close()
	bus.Close() // idempotent Close

	if ok := bus.Publish(domain.Event{ID: "after-close", Type: domain.EventEntitlementApplied}); ok {
		t.Fatal("expected Publish after Close to return false")
	}
	if got := delivered.Load(); got != eventCount {
		t.Fatalf("expected all %d queued events delivered despite panicking subscriber, got %d", eventCount, got)
	}
	if got := panicCalls.Load(); got != 1 {
		t.Fatalf("expected panicking subscriber to be invoked only before unsubscribe, got %d calls", got)
	}

	deadline := time.Now().Add(time.Second)
	for hasHookBusRunGoroutine() {
		if time.Now().After(deadline) {
			t.Fatal("HookBus leaked (*HookBus).run goroutine after Close")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func hasHookBusRunGoroutine() bool {
	for size := 64 * 1024; ; size *= 2 {
		buf := make([]byte, size)
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Contains(string(buf[:n]), "edgelink/internal/server/entitlement.(*HookBus).run(")
		}
	}
}

func TestConcurrentGroupSwitchAndExtendNoLostMachineBump(t *testing.T) {
	ctx := context.Background()
	st, bus, svc := newTestEnv(t)

	m1 := &domain.Machine{Name: "m-g1", TokenHash: crypto.HashToken("tok-g1")}
	m2 := &domain.Machine{Name: "m-g2", TokenHash: crypto.HashToken("tok-g2")}
	for _, m := range []*domain.Machine{m1, m2} {
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine %s failed: %v", m.Name, err)
		}
	}
	in1 := &domain.Inbound{MachineID: m1.ID, Tag: "in-g1", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	in2 := &domain.Inbound{MachineID: m2.ID, Tag: "in-g2", Protocol: domain.ProtocolTrojan, ListenPort: 8443, Enabled: true}
	for _, in := range []*domain.Inbound{in1, in2} {
		if err := st.CreateInbound(ctx, in); err != nil {
			t.Fatalf("CreateInbound %s failed: %v", in.Tag, err)
		}
	}
	n1 := &domain.Node{Name: "N-G1", InboundID: in1.ID, ServerAddr: "g1.example.com", ServerPort: 443, Rate: 1.0, Visible: true}
	n2 := &domain.Node{Name: "N-G2", InboundID: in2.ID, ServerAddr: "g2.example.com", ServerPort: 8443, Rate: 1.0, Visible: true}
	for _, n := range []*domain.Node{n1, n2} {
		if err := st.CreateNode(ctx, n); err != nil {
			t.Fatalf("CreateNode %s failed: %v", n.Name, err)
		}
	}
	g1 := &domain.UserGroup{Name: "group-1"}
	g2 := &domain.UserGroup{Name: "group-2"}
	if err := st.CreateUserGroup(ctx, g1); err != nil {
		t.Fatalf("CreateUserGroup g1 failed: %v", err)
	}
	if err := st.CreateUserGroup(ctx, g2); err != nil {
		t.Fatalf("CreateUserGroup g2 failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, g1.ID, []string{n1.ID}); err != nil {
		t.Fatalf("SetGroupNodes g1 failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, g2.ID, []string{n2.ID}); err != nil {
		t.Fatalf("SetGroupNodes g2 failed: %v", err)
	}

	const trials = 30
	for i := 0; i < trials; i++ {
		u := &domain.User{
			Username: fmt.Sprintf("toctou-user-%d", i),
			GroupID:  g1.ID,
		}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatalf("trial %d CreateUser failed: %v", i, err)
		}

		beforeM1, err := st.GetMachine(ctx, m1.ID)
		if err != nil {
			t.Fatalf("trial %d GetMachine m1 failed: %v", i, err)
		}
		beforeM2, err := st.GetMachine(ctx, m2.ID)
		if err != nil {
			t.Fatalf("trial %d GetMachine m2 failed: %v", i, err)
		}

		var (
			ready sync.WaitGroup
			done  sync.WaitGroup
			start = make(chan struct{})

			gSwitch *domain.EntitlementGrant
			gExtend *domain.EntitlementGrant
			ap1     bool
			ap2     bool
			err1    error
			err2    error
		)
		ready.Add(2)
		done.Add(2)

		go func(idx int) {
			defer done.Done()
			ready.Done()
			<-start
			gSwitch, ap1, err1 = svc.ApplyGrant(ctx, domain.GrantRequest{
				UserID:     u.ID,
				SourceType: domain.GrantSourceOrder,
				SourceID:   fmt.Sprintf("switch-%d", idx),
				GroupID:    &g2.ID,
			})
		}(i)

		go func(idx int) {
			defer done.Done()
			ready.Done()
			<-start
			gExtend, ap2, err2 = svc.ApplyGrant(ctx, domain.GrantRequest{
				UserID:     u.ID,
				SourceType: domain.GrantSourceManual,
				SourceID:   fmt.Sprintf("extend-%d", idx),
				GroupID:    nil,
				ExtendDays: 5,
			})
		}(i)

		ready.Wait()
		close(start)
		done.Wait()

		if err1 != nil || !ap1 || gSwitch == nil {
			t.Fatalf("trial %d switch failed: grant=%+v applied=%v err=%v", i, gSwitch, ap1, err1)
		}
		if err2 != nil || !ap2 || gExtend == nil {
			t.Fatalf("trial %d extend failed: grant=%+v applied=%v err=%v", i, gExtend, ap2, err2)
		}

		afterM1, err := st.GetMachine(ctx, m1.ID)
		if err != nil {
			t.Fatalf("trial %d GetMachine m1 after failed: %v", i, err)
		}
		afterM2, err := st.GetMachine(ctx, m2.ID)
		if err != nil {
			t.Fatalf("trial %d GetMachine m2 after failed: %v", i, err)
		}

		d1 := afterM1.DesiredVersion - beforeM1.DesiredVersion
		d2 := afterM2.DesiredVersion - beforeM2.DesiredVersion
		if d1+d2 != 3 || !((d1 == 1 && d2 == 2) || (d1 == 2 && d2 == 1)) {
			t.Fatalf("trial %d unexpected machine bump deltas: d1=%d d2=%d", i, d1, d2)
		}
		if gExtend.AppliedAt.After(gSwitch.AppliedAt) && (d2 != 2 || d1 != 1) {
			t.Fatalf("trial %d lost post-switch m2 bump: extend committed after switch, got d1=%d d2=%d (want d1=1, d2=2)", i, d1, d2)
		}
		if gSwitch.AppliedAt.After(gExtend.AppliedAt) && (d1 != 2 || d2 != 1) {
			t.Fatalf("trial %d unexpected pre-switch deltas: switch committed after extend, got d1=%d d2=%d (want d1=2, d2=1)", i, d1, d2)
		}
	}
	_ = bus
}

type failingBumpStore struct {
	domain.Store
	bumpErr error
}

func (f *failingBumpStore) BumpMachineDesiredVersion(ctx context.Context, id string) (int64, error) {
	return 0, f.bumpErr
}

func TestApplyGrantReturnsCommittedGrantOnBumpFailure(t *testing.T) {
	ctx := context.Background()
	st, _, _ := newTestEnv(t)

	m := &domain.Machine{Name: "m-fail", TokenHash: crypto.HashToken("tok-fail")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine failed: %v", err)
	}
	in := &domain.Inbound{MachineID: m.ID, Tag: "in-fail", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, in); err != nil {
		t.Fatalf("CreateInbound failed: %v", err)
	}
	n := &domain.Node{Name: "N-Fail", InboundID: in.ID, ServerAddr: "fail.example.com", ServerPort: 443, Rate: 1.0, Visible: true}
	if err := st.CreateNode(ctx, n); err != nil {
		t.Fatalf("CreateNode failed: %v", err)
	}
	g := &domain.UserGroup{Name: "fail-group"}
	if err := st.CreateUserGroup(ctx, g); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, g.ID, []string{n.ID}); err != nil {
		t.Fatalf("SetGroupNodes failed: %v", err)
	}
	u := &domain.User{Username: "fail-user", GroupID: g.ID}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	bumpErr := errors.New("simulated bump failure")
	svc := NewService(&failingBumpStore{Store: st, bumpErr: bumpErr}, nil)

	grant, applied, err := svc.ApplyGrant(ctx, domain.GrantRequest{
		UserID:     u.ID,
		SourceType: domain.GrantSourceOrder,
		SourceID:   "ord-bump-fail",
		DeltaBytes: 1024,
	})
	if !errors.Is(err, bumpErr) {
		t.Fatalf("expected bumpErr, got %v", err)
	}
	if !applied {
		t.Fatalf("expected applied=true since grant committed, got false")
	}
	if grant == nil || grant.SourceID != "ord-bump-fail" {
		t.Fatalf("expected committed grant to be returned alongside error, got %+v", grant)
	}
}
