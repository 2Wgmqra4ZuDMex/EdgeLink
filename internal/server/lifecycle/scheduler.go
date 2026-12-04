package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"sort"
	"strings"
	"time"
	_ "time/tzdata"

	"edgelink/internal/domain"
)

// DefaultTimezone is the fallback IANA timezone used when portal settings have none configured.
const DefaultTimezone = "Asia/Shanghai"

// MachineNotifier pushes updated desired state to connected edge machines.
type MachineNotifier interface {
	NotifyMachine(ctx context.Context, machineID string) error
}

// SchedulerOption configures a Scheduler instance.
type SchedulerOption func(*Scheduler)

// WithLogger attaches a structured logger to Scheduler.
func WithLogger(l *log.Logger) SchedulerOption {
	return func(s *Scheduler) {
		if l != nil {
			s.logger = l
		}
	}
}

// Scheduler periodically executes monthly traffic resets and newly-expired user evictions.
type Scheduler struct {
	store    domain.Store
	notifier MachineNotifier
	logger   *log.Logger
}

// NewScheduler creates a lifecycle Scheduler backed by store and an optional MachineNotifier.
func NewScheduler(store domain.Store, notifier MachineNotifier, opts ...SchedulerOption) *Scheduler {
	s := &Scheduler{
		store:    store,
		notifier: notifier,
		logger:   log.New(io.Discard, "", 0),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// ResolveTimezone loads the named IANA location, falling back to Asia/Shanghai (and fixed UTC+8).
func ResolveTimezone(name string) *time.Location {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		trimmed = DefaultTimezone
	}
	if !strings.EqualFold(trimmed, "local") {
		if loc, err := time.LoadLocation(trimmed); err == nil {
			return loc
		}
	}
	if loc, err := time.LoadLocation(DefaultTimezone); err == nil {
		return loc
	}
	return time.FixedZone(DefaultTimezone, 8*3600)
}

// ValidateTimezone verifies that name is a valid, non-empty IANA timezone name (excluding "Local").
func ValidateTimezone(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.EqualFold(trimmed, "local") {
		return fmt.Errorf("%w: invalid timezone %q", domain.ErrInvalidInput, name)
	}
	if _, err := time.LoadLocation(trimmed); err != nil {
		return fmt.Errorf("%w: invalid timezone %q", domain.ErrInvalidInput, name)
	}
	return nil
}

// ClampDayOfMonth clamps day to [1, daysInMonth] for the given year and month.
func ClampDayOfMonth(year int, month time.Month, day int) int {
	daysInMonth := time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
	if day < 1 {
		return 1
	}
	if day > daysInMonth {
		return daysInMonth
	}
	return day
}

func addCalendarMonths(year int, month time.Month, months int) (int, time.Month) {
	total := (year*12 + int(month-1)) + months
	y := total / 12
	m := time.Month(total%12 + 1)
	if total%12 < 0 {
		y--
		m += 12
	}
	return y, m
}

// ComputeInitialNextResetAt computes the first scheduled traffic reset timestamp in UTC
// given a strategy, anchor day, current instant, and target timezone.
func ComputeInitialNextResetAt(strategy domain.ResetStrategy, resetDay int, now time.Time, loc *time.Location) *time.Time {
	if loc == nil {
		loc = ResolveTimezone("")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	localNow := now.In(loc)

	switch strategy {
	case "", domain.ResetStrategyNone:
		return nil
	case domain.ResetStrategyMonthly:
		anchorDay := resetDay
		if anchorDay < 1 || anchorDay > 31 {
			anchorDay = localNow.Day()
		}
		y, m := addCalendarMonths(localNow.Year(), localNow.Month(), 1)
		d := ClampDayOfMonth(y, m, anchorDay)
		next := time.Date(y, m, d, localNow.Hour(), localNow.Minute(), localNow.Second(), 0, loc).UTC()
		return &next
	case domain.ResetStrategyFixedDay:
		anchorDay := resetDay
		if anchorDay < 1 {
			anchorDay = 1
		} else if anchorDay > 31 {
			anchorDay = 31
		}
		y, m := localNow.Year(), localNow.Month()
		d := ClampDayOfMonth(y, m, anchorDay)
		cand := time.Date(y, m, d, 0, 0, 0, 0, loc)
		if !cand.After(localNow) {
			y, m = addCalendarMonths(y, m, 1)
			d = ClampDayOfMonth(y, m, anchorDay)
			cand = time.Date(y, m, d, 0, 0, 0, 0, loc)
		}
		next := cand.UTC()
		return &next
	default:
		return nil
	}
}

// ComputeNextResetAfterDue advances a due user's reset schedule strictly past now while
// preserving the user's anchor ResetDay (e.g., 31 across Feb 28/29 -> Mar 31) and
// catching up multi-month downtime in a single call.
func ComputeNextResetAfterDue(u domain.User, now time.Time, loc *time.Location) *time.Time {
	if loc == nil {
		loc = ResolveTimezone("")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	localNow := now.In(loc)

	switch u.ResetStrategy {
	case "", domain.ResetStrategyNone:
		return nil
	case domain.ResetStrategyMonthly:
		hasPrev := u.NextTrafficResetAt != nil && !u.NextTrafficResetAt.IsZero()
		base := localNow
		if hasPrev {
			base = u.NextTrafficResetAt.In(loc)
		}
		anchorDay := u.ResetDay
		if anchorDay < 1 || anchorDay > 31 {
			anchorDay = base.Day()
		}
		hour, min, sec := base.Hour(), base.Minute(), base.Second()
		y, m := base.Year(), base.Month()
		if !hasPrev {
			return ComputeInitialNextResetAt(domain.ResetStrategyMonthly, anchorDay, now, loc)
		}
		if yearDiff := localNow.Year() - y; yearDiff > 2 {
			y, m = addCalendarMonths(y, m, (yearDiff-1)*12)
		}
		for i := 0; i < 4800; i++ {
			y, m = addCalendarMonths(y, m, 1)
			d := ClampDayOfMonth(y, m, anchorDay)
			cand := time.Date(y, m, d, hour, min, sec, 0, loc)
			if cand.After(now) {
				next := cand.UTC()
				return &next
			}
		}
		return ComputeInitialNextResetAt(domain.ResetStrategyMonthly, anchorDay, now, loc)
	case domain.ResetStrategyFixedDay:
		anchorDay := u.ResetDay
		if anchorDay < 1 {
			anchorDay = 1
		} else if anchorDay > 31 {
			anchorDay = 31
		}
		if u.NextTrafficResetAt == nil || u.NextTrafficResetAt.IsZero() {
			return ComputeInitialNextResetAt(domain.ResetStrategyFixedDay, anchorDay, now, loc)
		}
		base := u.NextTrafficResetAt.In(loc)
		y, m := base.Year(), base.Month()
		if yearDiff := localNow.Year() - y; yearDiff > 2 {
			y, m = addCalendarMonths(y, m, (yearDiff-1)*12)
		}
		for i := 0; i < 4800; i++ {
			y, m = addCalendarMonths(y, m, 1)
			d := ClampDayOfMonth(y, m, anchorDay)
			cand := time.Date(y, m, d, 0, 0, 0, 0, loc)
			if cand.After(now) {
				next := cand.UTC()
				return &next
			}
		}
		return ComputeInitialNextResetAt(domain.ResetStrategyFixedDay, anchorDay, now, loc)
	default:
		return nil
	}
}

// Tick executes one lifecycle sweep at time now: resets due user traffic counters,
// marks newly-expired users once, bumps desired_version on affected machines, and
// notifies connected edge machines.
func (s *Scheduler) Tick(ctx context.Context, now time.Time) (resetCount, expiredCount int, err error) {
	if s == nil || s.store == nil {
		return 0, 0, fmt.Errorf("%w: lifecycle scheduler store is nil", domain.ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	loc := ResolveTimezone("")
	cfg, cfgErr := s.store.GetPortalSettings(ctx)
	if cfgErr == nil && cfg != nil {
		loc = ResolveTimezone(cfg.Timezone)
	} else if cfgErr != nil && !errors.Is(cfgErr, domain.ErrNotFound) {
		if errors.Is(cfgErr, context.Canceled) || errors.Is(cfgErr, context.DeadlineExceeded) {
			return 0, 0, cfgErr
		}
		s.logger.Printf("lifecycle: load portal settings failed, using default timezone %s: %v", DefaultTimezone, cfgErr)
	}

	resetUsers, resetErr := s.store.ProcessDueTrafficResetsTx(ctx, now, func(u domain.User, t time.Time) *time.Time {
		return ComputeNextResetAfterDue(u, t, loc)
	})
	expiredUsers, expErr := s.store.MarkNewlyExpiredUsersTx(ctx, now)

	affectedGroups := make(map[string]struct{})
	for _, u := range resetUsers {
		if u.GroupID != "" && u.GroupID != domain.PendingPlanGroupID {
			affectedGroups[u.GroupID] = struct{}{}
		}
	}
	for _, u := range expiredUsers {
		if u.GroupID != "" && u.GroupID != domain.PendingPlanGroupID {
			affectedGroups[u.GroupID] = struct{}{}
		}
	}

	if len(affectedGroups) > 0 {
		s.bumpAndNotifyGroups(ctx, affectedGroups)
	}

	blacklistMachines, blacklistErr := s.store.ExpireNginxBlacklist(ctx, now)
	if s.notifier != nil {
		for _, id := range blacklistMachines {
			if err := s.notifier.NotifyMachine(ctx, id); err != nil {
				s.logger.Printf("lifecycle: notify machine %s after blacklist expiration: %v", id, err)
			}
		}
	}
	return len(resetUsers), len(expiredUsers), errors.Join(resetErr, expErr, blacklistErr)
}

func (s *Scheduler) bumpAndNotifyGroups(ctx context.Context, groups map[string]struct{}) {
	machineSet := make(map[string]struct{})
	for gid := range groups {
		nodes, err := s.store.ListNodesForGroup(ctx, gid)
		if err != nil {
			s.logger.Printf("lifecycle: list nodes for group %s failed: %v", gid, err)
			continue
		}
		for _, n := range nodes {
			inb, err := s.store.GetInbound(ctx, n.InboundID)
			if err != nil || inb == nil || inb.MachineID == "" {
				continue
			}
			machineSet[inb.MachineID] = struct{}{}
		}
	}

	machineIDs := make([]string, 0, len(machineSet))
	for mid := range machineSet {
		machineIDs = append(machineIDs, mid)
	}
	sort.Strings(machineIDs)

	for _, mid := range machineIDs {
		if _, err := s.store.BumpMachineDesiredVersion(ctx, mid); err != nil {
			s.logger.Printf("lifecycle: bump desired_version for machine %s failed: %v", mid, err)
			continue
		}
		if s.notifier != nil {
			if err := s.notifier.NotifyMachine(ctx, mid); err != nil {
				s.logger.Printf("lifecycle: notify machine %s failed: %v", mid, err)
			}
		}
	}
}

// Start runs an immediate catch-up tick and then ticks periodically on interval until ctx is canceled.
func (s *Scheduler) Start(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}

	runTick := func() {
		timeout := interval
		if timeout > 30*time.Second {
			timeout = 30 * time.Second
		}
		if timeout < 5*time.Second {
			timeout = 5 * time.Second
		}
		tickCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if _, _, err := s.Tick(tickCtx, time.Now().UTC()); err != nil && !errors.Is(err, context.Canceled) {
			s.logger.Printf("lifecycle: tick error: %v", err)
		}
	}

	runTick()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runTick()
		}
	}
}
