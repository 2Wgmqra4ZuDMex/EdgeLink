package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/google/uuid"

	"edgelink/internal/domain"
)

const planSelectCols = `
	id, name, description, group_id, traffic_limit_bytes, reset_strategy, reset_day,
	duration_days, price_cents, currency, sort_order, visible, created_at, updated_at`

func scanPlan(sc scanner) (*domain.Plan, error) {
	var (
		p             domain.Plan
		resetStrategy string
		visible       int
		createdNs     int64
		updatedNs     int64
	)
	err := sc.Scan(
		&p.ID,
		&p.Name,
		&p.Description,
		&p.GroupID,
		&p.TrafficLimitBytes,
		&resetStrategy,
		&p.ResetDay,
		&p.DurationDays,
		&p.PriceCents,
		&p.Currency,
		&p.SortOrder,
		&visible,
		&createdNs,
		&updatedNs,
	)
	if err != nil {
		return nil, err
	}
	if resetStrategy == "" {
		p.ResetStrategy = domain.ResetStrategyNone
	} else {
		p.ResetStrategy = domain.ResetStrategy(resetStrategy)
	}
	p.Visible = intToBool(visible)
	p.CreatedAt = int64ToTime(createdNs)
	p.UpdatedAt = int64ToTime(updatedNs)
	return &p, nil
}

func validatePlanFields(p *domain.Plan) error {
	if p == nil || strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.GroupID) == "" {
		return fmt.Errorf("%w: plan name and group_id are required", domain.ErrInvalidInput)
	}
	p.Name = strings.TrimSpace(p.Name)
	p.GroupID = strings.TrimSpace(p.GroupID)
	if p.GroupID == domain.PendingPlanGroupID {
		return fmt.Errorf("%w: plan cannot target pending-plan group", domain.ErrInvalidInput)
	}
	if p.TrafficLimitBytes < 0 || p.DurationDays < 0 || p.PriceCents < 0 {
		return fmt.Errorf("%w: plan quota, duration, and price must be non-negative", domain.ErrInvalidInput)
	}
	if p.ResetStrategy == "" {
		p.ResetStrategy = domain.ResetStrategyNone
	}
	if !p.ResetStrategy.Valid() {
		return fmt.Errorf("%w: invalid reset_strategy %q", domain.ErrInvalidInput, p.ResetStrategy)
	}
	if p.ResetDay < 0 || p.ResetDay > 31 {
		return fmt.Errorf("%w: reset_day must be between 0 and 31", domain.ErrInvalidInput)
	}
	if p.ResetStrategy == domain.ResetStrategyFixedDay && (p.ResetDay < 1 || p.ResetDay > 31) {
		return fmt.Errorf("%w: fixed_day plan requires reset_day between 1 and 31", domain.ErrInvalidInput)
	}
	if p.ResetStrategy == domain.ResetStrategyNone {
		p.ResetDay = 0
	}
	if strings.TrimSpace(p.Currency) == "" {
		p.Currency = "USD"
	} else {
		p.Currency = strings.TrimSpace(p.Currency)
	}
	return nil
}

func (s *Store) CreatePlan(ctx context.Context, p *domain.Plan) error {
	if err := validatePlanFields(p); err != nil {
		return err
	}
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = now
	}

	const q = `
		INSERT INTO plans (
			id, name, description, group_id, traffic_limit_bytes, reset_strategy, reset_day,
			duration_days, price_cents, currency, sort_order, visible, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.writeDB.ExecContext(
		ctx, q,
		p.ID,
		p.Name,
		p.Description,
		p.GroupID,
		p.TrafficLimitBytes,
		string(p.ResetStrategy),
		p.ResetDay,
		p.DurationDays,
		p.PriceCents,
		p.Currency,
		p.SortOrder,
		boolToInt(p.Visible),
		toUnixNano(p.CreatedAt),
		toUnixNano(p.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetPlan(ctx context.Context, id string) (*domain.Plan, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: plan id is required", domain.ErrInvalidInput)
	}
	p, err := scanPlan(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+planSelectCols+` FROM plans WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return p, nil
}

func (s *Store) ListPlans(ctx context.Context) ([]domain.Plan, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+planSelectCols+` FROM plans ORDER BY sort_order ASC, created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.Plan{}
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *p)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdatePlan(ctx context.Context, p *domain.Plan) error {
	if p == nil || p.ID == "" {
		return fmt.Errorf("%w: plan id is required", domain.ErrInvalidInput)
	}
	if err := validatePlanFields(p); err != nil {
		return err
	}
	p.UpdatedAt = time.Now().UTC()

	const q = `
		UPDATE plans SET
			name = ?, description = ?, group_id = ?, traffic_limit_bytes = ?,
			reset_strategy = ?, reset_day = ?, duration_days = ?, price_cents = ?,
			currency = ?, sort_order = ?, visible = ?, updated_at = ?
		WHERE id = ?`
	res, err := s.writeDB.ExecContext(
		ctx, q,
		p.Name,
		p.Description,
		p.GroupID,
		p.TrafficLimitBytes,
		string(p.ResetStrategy),
		p.ResetDay,
		p.DurationDays,
		p.PriceCents,
		p.Currency,
		p.SortOrder,
		boolToInt(p.Visible),
		toUnixNano(p.UpdatedAt),
		p.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeletePlan(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: plan id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM plans WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

func (s *Store) CountUsersByPlan(ctx context.Context) (map[string]int64, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT plan_id, COUNT(*) FROM users WHERE plan_id IS NOT NULL AND plan_id != '' GROUP BY plan_id`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	counts := make(map[string]int64)
	for rows.Next() {
		var (
			planID string
			count  int64
		)
		if err := rows.Scan(&planID, &count); err != nil {
			return nil, translateErr(err, false)
		}
		counts[planID] = count
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return counts, nil
}

func defaultPortalSettings() *domain.PortalSettings {
	return &domain.PortalSettings{
		ID:                  1,
		Enabled:             false,
		PortalPath:          "/portal",
		SiteTitle:           "EdgeLink",
		Announcement:        "",
		RegistrationEnabled: false,
		InviteCodeEnc:       "",
		Timezone:            "Asia/Shanghai",
	}
}

func (s *Store) GetPortalSettings(ctx context.Context) (*domain.PortalSettings, error) {
	const q = `
		SELECT id, enabled, portal_path, site_title, announcement,
		       registration_enabled, invite_code_enc, timezone, created_at, updated_at
		FROM portal_settings
		WHERE id = 1`
	var (
		cfg          domain.PortalSettings
		enabled      int
		regEnabled   int
		createdNs    int64
		updatedNs    int64
	)
	err := s.readDB.QueryRowContext(ctx, q).Scan(
		&cfg.ID,
		&enabled,
		&cfg.PortalPath,
		&cfg.SiteTitle,
		&cfg.Announcement,
		&regEnabled,
		&cfg.InviteCodeEnc,
		&cfg.Timezone,
		&createdNs,
		&updatedNs,
	)
	if err == sql.ErrNoRows {
		return defaultPortalSettings(), nil
	}
	if err != nil {
		return nil, translateErr(err, false)
	}
	cfg.Enabled = intToBool(enabled)
	cfg.RegistrationEnabled = intToBool(regEnabled)
	cfg.CreatedAt = int64ToTime(createdNs)
	cfg.UpdatedAt = int64ToTime(updatedNs)
	if strings.TrimSpace(cfg.PortalPath) == "" {
		cfg.PortalPath = "/portal"
	}
	if strings.TrimSpace(cfg.SiteTitle) == "" {
		cfg.SiteTitle = "EdgeLink"
	}
	if strings.TrimSpace(cfg.Timezone) == "" {
		cfg.Timezone = "Asia/Shanghai"
	}
	return &cfg, nil
}

func (s *Store) SavePortalSettings(ctx context.Context, cfg *domain.PortalSettings) error {
	if cfg == nil {
		return fmt.Errorf("%w: portal settings are required", domain.ErrInvalidInput)
	}
	cfg.ID = 1
	if strings.TrimSpace(cfg.PortalPath) == "" {
		cfg.PortalPath = "/portal"
	}
	if strings.TrimSpace(cfg.SiteTitle) == "" {
		cfg.SiteTitle = "EdgeLink"
	}
	if strings.TrimSpace(cfg.Timezone) == "" {
		cfg.Timezone = "Asia/Shanghai"
	}
	now := time.Now().UTC()
	if cfg.CreatedAt.IsZero() {
		cfg.CreatedAt = now
	}
	cfg.UpdatedAt = now

	const q = `
		INSERT INTO portal_settings (
			id, enabled, portal_path, site_title, announcement,
			registration_enabled, invite_code_enc, timezone, created_at, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			portal_path = excluded.portal_path,
			site_title = excluded.site_title,
			announcement = excluded.announcement,
			registration_enabled = excluded.registration_enabled,
			invite_code_enc = excluded.invite_code_enc,
			timezone = excluded.timezone,
			updated_at = excluded.updated_at
		RETURNING created_at`
	var createdNs int64
	err := s.writeDB.QueryRowContext(
		ctx, q,
		boolToInt(cfg.Enabled),
		cfg.PortalPath,
		cfg.SiteTitle,
		cfg.Announcement,
		boolToInt(cfg.RegistrationEnabled),
		cfg.InviteCodeEnc,
		cfg.Timezone,
		toUnixNano(cfg.CreatedAt),
		toUnixNano(cfg.UpdatedAt),
	).Scan(&createdNs)
	if err != nil {
		return translateErr(err, false)
	}
	cfg.CreatedAt = int64ToTime(createdNs)
	return nil
}

func (s *Store) EnsurePendingPlanGroup(ctx context.Context) (*domain.UserGroup, error) {
	if g, err := s.GetUserGroup(ctx, domain.PendingPlanGroupID); err == nil {
		return g, nil
	} else if err != domain.ErrNotFound {
		return nil, err
	}

	now := time.Now().UTC()
	nowNs := toUnixNano(now)
	const insQ = `
		INSERT OR IGNORE INTO user_groups (
			id, name, default_traffic_limit_bytes, reset_strategy,
			speed_limit_mbps, device_limit, remark, created_at, updated_at
		) VALUES (?, ?, 0, 'none', 0, 0, ?, ?, ?)`
	if _, err := s.writeDB.ExecContext(
		ctx, insQ,
		domain.PendingPlanGroupID,
		domain.PendingPlanGroupName,
		"系统隔离组：用于暂存尚未分配套餐的自注册用户",
		nowNs,
		nowNs,
	); err != nil {
		return nil, translateErr(err, false)
	}

	const selQ = `
		SELECT id, name, default_traffic_limit_bytes, reset_strategy,
		       speed_limit_mbps, device_limit, remark, created_at, updated_at
		FROM user_groups
		WHERE id = ?`
	var (
		g             domain.UserGroup
		resetStrategy string
		createdNs     int64
		updatedNs     int64
	)
	err := s.writeDB.QueryRowContext(ctx, selQ, domain.PendingPlanGroupID).Scan(
		&g.ID,
		&g.Name,
		&g.DefaultTrafficLimitBytes,
		&resetStrategy,
		&g.SpeedLimitMbps,
		&g.DeviceLimit,
		&g.Remark,
		&createdNs,
		&updatedNs,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	g.ResetStrategy = domain.ResetStrategy(resetStrategy)
	g.CreatedAt = int64ToTime(createdNs)
	g.UpdatedAt = int64ToTime(updatedNs)
	return &g, nil
}

func addDaysClamped(base time.Time, days int) time.Time {
	if days <= 0 {
		return base.UTC()
	}
	if days > 10_000_000 || base.After(maxUnixNanoTime) {
		return maxUnixNanoTime
	}
	exp := base.UTC().AddDate(0, 0, days)
	if exp.After(maxUnixNanoTime) {
		return maxUnixNanoTime
	}
	return exp
}

func resolvePortalTimezoneTx(ctx context.Context, tx *sql.Tx) *time.Location {
	var tzName string
	if err := tx.QueryRowContext(ctx, `SELECT timezone FROM portal_settings WHERE id = 1`).Scan(&tzName); err != nil {
		tzName = "Asia/Shanghai"
	}
	trimmed := strings.TrimSpace(tzName)
	if trimmed == "" {
		trimmed = "Asia/Shanghai"
	}
	if !strings.EqualFold(trimmed, "local") {
		if loc, err := time.LoadLocation(trimmed); err == nil {
			return loc
		}
	}
	if loc, err := time.LoadLocation("Asia/Shanghai"); err == nil {
		return loc
	}
	return time.FixedZone("Asia/Shanghai", 8*3600)
}

func (s *Store) AssignUserPlanTx(ctx context.Context, req domain.AssignPlanRequest) (*domain.User, error) {
	if req.UserID == "" || req.PlanID == "" {
		return nil, fmt.Errorf("%w: user_id and plan_id are required", domain.ErrInvalidInput)
	}
	mode := req.Mode
	if mode == "" {
		mode = domain.PlanAssignModeReplace
	}
	if !mode.Valid() {
		return nil, fmt.Errorf("%w: invalid plan assign mode %q", domain.ErrInvalidInput, mode)
	}
	if req.DurationDays != nil && *req.DurationDays < 0 {
		return nil, fmt.Errorf("%w: duration_days must be non-negative", domain.ErrInvalidInput)
	}
	if req.ResetStrategy != nil && *req.ResetStrategy != "" && !req.ResetStrategy.Valid() {
		return nil, fmt.Errorf("%w: invalid reset_strategy %q", domain.ErrInvalidInput, *req.ResetStrategy)
	}
	if req.ResetDay != nil && (*req.ResetDay < 0 || *req.ResetDay > 31) {
		return nil, fmt.Errorf("%w: reset_day must be between 0 and 31", domain.ErrInvalidInput)
	}

	now := req.Now.UTC()
	if req.Now.IsZero() {
		now = time.Now().UTC()
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("sqlite: begin AssignUserPlanTx: %w", err)
	}
	defer tx.Rollback()

	user, err := scanUser(tx.QueryRowContext(
		ctx,
		`SELECT `+userSelectCols+` FROM users WHERE id = ?`,
		req.UserID,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}

	plan, err := scanPlan(tx.QueryRowContext(
		ctx,
		`SELECT `+planSelectCols+` FROM plans WHERE id = ?`,
		req.PlanID,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	if plan.GroupID == domain.PendingPlanGroupID {
		return nil, fmt.Errorf("%w: cannot assign plan targeting pending-plan group", domain.ErrInvalidInput)
	}

	var groupExists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM user_groups WHERE id = ?`, plan.GroupID).Scan(&groupExists); err != nil {
		return nil, translateErr(err, false)
	}

	strategy := plan.ResetStrategy
	if req.ResetStrategy != nil && *req.ResetStrategy != "" {
		strategy = *req.ResetStrategy
	}
	if strategy == "" {
		strategy = domain.ResetStrategyNone
	}

	var cachedLoc *time.Location
	portalLoc := func() *time.Location {
		if cachedLoc == nil {
			cachedLoc = resolvePortalTimezoneTx(ctx, tx)
		}
		return cachedLoc
	}

	var resetDay int
	switch {
	case strategy == domain.ResetStrategyNone:
		resetDay = 0
	case req.ResetDay != nil:
		resetDay = *req.ResetDay
		if strategy == domain.ResetStrategyFixedDay && (resetDay < 1 || resetDay > 31) {
			return nil, fmt.Errorf("%w: fixed_day strategy requires reset_day between 1 and 31", domain.ErrInvalidInput)
		}
		if strategy == domain.ResetStrategyMonthly && resetDay == 0 {
			resetDay = now.In(portalLoc()).Day()
		}
	case mode == domain.PlanAssignModeRenew && user.PlanID != nil && *user.PlanID == plan.ID && strategy == user.ResetStrategy && user.ResetDay >= 1 && user.ResetDay <= 31:
		resetDay = user.ResetDay
	case plan.ResetDay >= 1 && plan.ResetDay <= 31:
		resetDay = plan.ResetDay
	case strategy == domain.ResetStrategyMonthly:
		resetDay = now.In(portalLoc()).Day()
	case strategy == domain.ResetStrategyFixedDay:
		resetDay = 1
	}

	var (
		newExpiredAt       *time.Time
		extendDaysForGrant int
	)
	switch {
	case req.NeverExpire:
		newExpiredAt = nil
	case req.ExpiredAt != nil:
		exp := req.ExpiredAt.UTC()
		newExpiredAt = &exp
	default:
		days := plan.DurationDays
		if req.DurationDays != nil {
			days = *req.DurationDays
		}
		extendDaysForGrant = days
		if days > 0 {
			base := now
			if mode == domain.PlanAssignModeRenew && user.ExpiredAt != nil && user.ExpiredAt.After(now) {
				base = *user.ExpiredAt
			}
			exp := addDaysClamped(base, days)
			newExpiredAt = &exp
		}
	}

	prevPlanID := cloneStrPtr(user.PlanID)
	prevStrategy := user.ResetStrategy
	prevResetDay := user.ResetDay
	prevUp := user.TrafficUsedUp
	prevDown := user.TrafficUsedDown

	planIDCopy := plan.ID
	user.GroupID = plan.GroupID
	user.PlanID = &planIDCopy
	user.TrafficLimitBytes = plan.TrafficLimitBytes
	user.ResetStrategy = strategy
	user.ResetDay = resetDay
	user.ExpiredAt = newExpiredAt
	if user.ExpiredAt == nil || user.ExpiredAt.After(now) {
		user.ExpirySyncedAt = nil
	}

	if strategy == domain.ResetStrategyNone {
		user.NextTrafficResetAt = nil
	} else if req.NextTrafficResetAt != nil {
		t := req.NextTrafficResetAt.UTC()
		user.NextTrafficResetAt = &t
	} else {
		preserveExisting := mode == domain.PlanAssignModeRenew &&
			!req.ResetTraffic &&
			prevPlanID != nil && *prevPlanID == plan.ID &&
			prevStrategy == strategy &&
			prevResetDay == resetDay &&
			user.NextTrafficResetAt != nil
		if !preserveExisting {
			if req.NextResetFn != nil {
				if next := req.NextResetFn(strategy, resetDay, now, portalLoc()); next != nil {
					t := next.UTC()
					user.NextTrafficResetAt = &t
				} else {
					user.NextTrafficResetAt = nil
				}
			} else {
				user.NextTrafficResetAt = nil
			}
		}
	}

	if req.ResetTraffic {
		user.TrafficUsedUp = 0
		user.TrafficUsedDown = 0
		t := now
		user.LastTrafficResetAt = &t
	}
	user.UpdatedAt = now

	const updateQ = `
		UPDATE users SET
			group_id = ?, plan_id = ?, traffic_used_up = ?, traffic_used_down = ?,
			traffic_limit_bytes = ?, reset_strategy = ?, reset_day = ?,
			next_traffic_reset_at = ?, last_traffic_reset_at = ?,
			expired_at = ?, expiry_synced_at = ?, updated_at = ?
		WHERE id = ?`
	if _, err := tx.ExecContext(
		ctx, updateQ,
		user.GroupID,
		nullStrFromPtr(user.PlanID),
		user.TrafficUsedUp,
		user.TrafficUsedDown,
		user.TrafficLimitBytes,
		string(user.ResetStrategy),
		user.ResetDay,
		nullTimeToInt64(user.NextTrafficResetAt),
		nullTimeToInt64(user.LastTrafficResetAt),
		nullTimeToInt64(user.ExpiredAt),
		nullTimeToInt64(user.ExpirySyncedAt),
		toUnixNano(user.UpdatedAt),
		user.ID,
	); err != nil {
		return nil, translateErr(err, false)
	}

	if req.ResetTraffic {
		if err := insertTrafficResetLogTx(ctx, tx, user.ID, user.PlanID, user.ResetStrategy, "assign_plan", prevUp, prevDown, now); err != nil {
			return nil, err
		}
	}

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO entitlement_grants (
			id, user_id, source_type, source_id, group_id, delta_bytes, extend_days, applied_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		uuid.NewString(),
		user.ID,
		string(domain.GrantSourceManual),
		"assign-plan:"+uuid.NewString(),
		plan.GroupID,
		plan.TrafficLimitBytes,
		extendDaysForGrant,
		toUnixNano(now),
	); err != nil {
		return nil, translateErr(err, false)
	}

	if err := tx.Commit(); err != nil {
		return nil, translateErr(err, false)
	}
	return user, nil
}

func (s *Store) ResetUserTrafficTx(ctx context.Context, userID, reason string, now time.Time) (*domain.User, error) {
	if userID == "" {
		return nil, fmt.Errorf("%w: user_id is required", domain.ErrInvalidInput)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "manual"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("sqlite: begin ResetUserTrafficTx: %w", err)
	}
	defer tx.Rollback()

	user, err := scanUser(tx.QueryRowContext(
		ctx,
		`SELECT `+userSelectCols+` FROM users WHERE id = ?`,
		userID,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}

	prevUp := user.TrafficUsedUp
	prevDown := user.TrafficUsedDown

	user.TrafficUsedUp = 0
	user.TrafficUsedDown = 0
	t := now
	user.LastTrafficResetAt = &t
	user.UpdatedAt = now

	if _, err := tx.ExecContext(
		ctx,
		`UPDATE users SET
			traffic_used_up = 0,
			traffic_used_down = 0,
			last_traffic_reset_at = ?,
			updated_at = ?
		WHERE id = ?`,
		toUnixNano(now),
		toUnixNano(now),
		user.ID,
	); err != nil {
		return nil, translateErr(err, false)
	}

	if err := insertTrafficResetLogTx(ctx, tx, user.ID, user.PlanID, user.ResetStrategy, reason, prevUp, prevDown, now); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, translateErr(err, false)
	}
	return user, nil
}

func insertTrafficResetLogTx(
	ctx context.Context,
	tx *sql.Tx,
	userID string,
	planID *string,
	strategy domain.ResetStrategy,
	reason string,
	prevUp, prevDown int64,
	now time.Time,
) error {
	if strategy == "" {
		strategy = domain.ResetStrategyNone
	}
	nowNs := toUnixNano(now)
	_, err := tx.ExecContext(
		ctx,
		`INSERT INTO traffic_reset_logs (
			id, user_id, plan_id, reset_strategy, reason,
			prev_traffic_up, prev_traffic_down, reset_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		uuid.NewString(),
		userID,
		nullStrFromPtr(planID),
		string(strategy),
		reason,
		prevUp,
		prevDown,
		nowNs,
		nowNs,
	)
	return translateErr(err, false)
}

func (s *Store) ListTrafficResetLogs(ctx context.Context, userID string, limit int) ([]domain.TrafficResetLog, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT id, user_id, plan_id, reset_strategy, reason, prev_traffic_up, prev_traffic_down, reset_at, created_at FROM traffic_reset_logs`)
	if strings.TrimSpace(userID) != "" {
		query.WriteString(` WHERE user_id = ?`)
		args = append(args, strings.TrimSpace(userID))
	}
	query.WriteString(` ORDER BY reset_at DESC, created_at DESC, id DESC LIMIT ?`)
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.TrafficResetLog{}
	for rows.Next() {
		var (
			item      domain.TrafficResetLog
			planID    sql.NullString
			strategy  string
			resetNs   int64
			createdNs int64
		)
		if err := rows.Scan(
			&item.ID,
			&item.UserID,
			&planID,
			&strategy,
			&item.Reason,
			&item.PrevTrafficUp,
			&item.PrevTrafficDown,
			&resetNs,
			&createdNs,
		); err != nil {
			return nil, translateErr(err, false)
		}
		item.PlanID = strPtrFromNull(planID)
		if strategy == "" {
			item.ResetStrategy = domain.ResetStrategyNone
		} else {
			item.ResetStrategy = domain.ResetStrategy(strategy)
		}
		item.ResetAt = int64ToTime(resetNs)
		item.CreatedAt = int64ToTime(createdNs)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) ProcessDueTrafficResetsTx(ctx context.Context, now time.Time, nextFn func(u domain.User, now time.Time) *time.Time) ([]domain.User, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	nowNs := clampUnixNanoTime(now).UnixNano()

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("sqlite: begin ProcessDueTrafficResetsTx: %w", err)
	}
	defer tx.Rollback()

	const selQ = `
		SELECT ` + userSelectCols + `
		FROM users
		WHERE group_id != ?
		  AND banned = 0
		  AND (expired_at IS NULL OR expired_at > ?)
		  AND reset_strategy != 'none'
		  AND next_traffic_reset_at IS NOT NULL
		  AND next_traffic_reset_at <= ?
		ORDER BY next_traffic_reset_at ASC, id ASC`
	rows, err := tx.QueryContext(ctx, selQ, domain.PendingPlanGroupID, nowNs, nowNs)
	if err != nil {
		return nil, translateErr(err, false)
	}

	dueUsers := []domain.User{}
	for rows.Next() {
		u, scanErr := scanUser(rows)
		if scanErr != nil {
			_ = rows.Close()
			return nil, translateErr(scanErr, false)
		}
		dueUsers = append(dueUsers, *u)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, translateErr(err, false)
	}
	// Release the single write connection before executing UPDATE/INSERT statements.
	if err := rows.Close(); err != nil {
		return nil, translateErr(err, false)
	}

	for i := range dueUsers {
		u := &dueUsers[i]
		prevUp := u.TrafficUsedUp
		prevDown := u.TrafficUsedDown

		var nextReset *time.Time
		if nextFn != nil {
			nextReset = nextFn(*u, now)
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE users
			 SET traffic_used_up = 0,
			     traffic_used_down = 0,
			     last_traffic_reset_at = ?,
			     next_traffic_reset_at = ?,
			     updated_at = ?
			 WHERE id = ?`,
			nowNs,
			nullTimeToInt64(nextReset),
			nowNs,
			u.ID,
		); err != nil {
			return nil, translateErr(err, false)
		}

		if err := insertTrafficResetLogTx(ctx, tx, u.ID, u.PlanID, u.ResetStrategy, "scheduled", prevUp, prevDown, now); err != nil {
			return nil, err
		}

		t := now
		u.TrafficUsedUp = 0
		u.TrafficUsedDown = 0
		u.LastTrafficResetAt = &t
		u.NextTrafficResetAt = nextReset
		u.UpdatedAt = now
	}

	if err := tx.Commit(); err != nil {
		return nil, translateErr(err, false)
	}
	return dueUsers, nil
}

func (s *Store) MarkNewlyExpiredUsersTx(ctx context.Context, now time.Time) ([]domain.User, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	nowNs := clampUnixNanoTime(now).UnixNano()

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("sqlite: begin MarkNewlyExpiredUsersTx: %w", err)
	}
	defer tx.Rollback()

	const selQ = `
		SELECT ` + userSelectCols + `
		FROM users
		WHERE group_id != ?
		  AND banned = 0
		  AND expired_at IS NOT NULL
		  AND expired_at <= ?
		  AND expiry_synced_at IS NULL
		ORDER BY expired_at ASC, id ASC`
	rows, err := tx.QueryContext(ctx, selQ, domain.PendingPlanGroupID, nowNs)
	if err != nil {
		return nil, translateErr(err, false)
	}

	expiredUsers := []domain.User{}
	for rows.Next() {
		u, scanErr := scanUser(rows)
		if scanErr != nil {
			_ = rows.Close()
			return nil, translateErr(scanErr, false)
		}
		expiredUsers = append(expiredUsers, *u)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, translateErr(err, false)
	}
	// Release the single write connection before executing UPDATE statements.
	if err := rows.Close(); err != nil {
		return nil, translateErr(err, false)
	}

	for i := range expiredUsers {
		u := &expiredUsers[i]
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE users SET expiry_synced_at = ?, updated_at = ? WHERE id = ?`,
			nowNs,
			nowNs,
			u.ID,
		); err != nil {
			return nil, translateErr(err, false)
		}
		t := now
		u.ExpirySyncedAt = &t
		u.UpdatedAt = now
	}

	if err := tx.Commit(); err != nil {
		return nil, translateErr(err, false)
	}
	return expiredUsers, nil
}
