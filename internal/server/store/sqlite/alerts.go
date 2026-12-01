package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
)

const (
	alertChannelSelectCols = `id, name, type, config_enc, enabled, created_at, updated_at`
	alertRuleSelectCols    = `id, name, event_type, threshold_json, channel_ids_json, enabled, created_at, updated_at`
	alertEventSelectCols   = `id, rule_id, event_type, severity, machine_id, certificate_id, title, message, delivery_status, delivery_error, created_at`
)

func scanAlertChannel(sc scanner) (*domain.AlertChannel, error) {
	var (
		ch         domain.AlertChannel
		chType     string
		enabledInt int
		createdNs  int64
		updatedNs  int64
	)
	if err := sc.Scan(
		&ch.ID,
		&ch.Name,
		&chType,
		&ch.ConfigEnc,
		&enabledInt,
		&createdNs,
		&updatedNs,
	); err != nil {
		return nil, err
	}
	ch.Type = domain.AlertChannelType(chType)
	ch.Enabled = intToBool(enabledInt)
	ch.CreatedAt = int64ToTime(createdNs)
	ch.UpdatedAt = int64ToTime(updatedNs)
	return &ch, nil
}

func scanAlertRule(sc scanner) (*domain.AlertRule, error) {
	var (
		rule           domain.AlertRule
		evType         string
		channelIDsJSON string
		enabledInt     int
		createdNs      int64
		updatedNs      int64
	)
	if err := sc.Scan(
		&rule.ID,
		&rule.Name,
		&evType,
		&rule.ThresholdJSON,
		&channelIDsJSON,
		&enabledInt,
		&createdNs,
		&updatedNs,
	); err != nil {
		return nil, err
	}
	chIDs, err := unmarshalStringSlice(channelIDsJSON)
	if err != nil {
		return nil, err
	}
	rule.EventType = domain.EventType(evType)
	rule.ChannelIDs = chIDs
	rule.Enabled = intToBool(enabledInt)
	rule.CreatedAt = int64ToTime(createdNs)
	rule.UpdatedAt = int64ToTime(updatedNs)
	return &rule, nil
}

func scanAlertEvent(sc scanner) (*domain.AlertEvent, error) {
	var (
		ev        domain.AlertEvent
		ruleID    sql.NullString
		evType    string
		machineID sql.NullString
		certID    sql.NullString
		createdNs int64
	)
	if err := sc.Scan(
		&ev.ID,
		&ruleID,
		&evType,
		&ev.Severity,
		&machineID,
		&certID,
		&ev.Title,
		&ev.Message,
		&ev.DeliveryStatus,
		&ev.DeliveryError,
		&createdNs,
	); err != nil {
		return nil, err
	}
	ev.RuleID = strPtrFromNull(ruleID)
	ev.EventType = domain.EventType(evType)
	ev.MachineID = strPtrFromNull(machineID)
	ev.CertificateID = strPtrFromNull(certID)
	ev.CreatedAt = int64ToTime(createdNs)
	return &ev, nil
}

// --- AlertChannel CRUD ---

func (s *Store) CreateAlertChannel(ctx context.Context, ch *domain.AlertChannel) error {
	if ch == nil {
		return fmt.Errorf("%w: alert channel is required", domain.ErrInvalidInput)
	}
	ch.Name = strings.TrimSpace(ch.Name)
	ch.Type = domain.AlertChannelType(strings.ToLower(strings.TrimSpace(string(ch.Type))))
	if ch.Name == "" || !ch.Type.Valid() {
		return fmt.Errorf("%w: alert channel name and valid type are required", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(ch.ID) == "" {
		ch.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if ch.CreatedAt.IsZero() {
		ch.CreatedAt = now
	} else {
		ch.CreatedAt = ch.CreatedAt.UTC()
	}
	if ch.UpdatedAt.IsZero() {
		ch.UpdatedAt = ch.CreatedAt
	} else {
		ch.UpdatedAt = ch.UpdatedAt.UTC()
	}

	_, err := s.writeDB.ExecContext(
		ctx,
		`INSERT INTO alert_channels (`+alertChannelSelectCols+`) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		ch.ID,
		ch.Name,
		string(ch.Type),
		ch.ConfigEnc,
		boolToInt(ch.Enabled),
		toUnixNano(ch.CreatedAt),
		toUnixNano(ch.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetAlertChannel(ctx context.Context, id string) (*domain.AlertChannel, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: alert channel id is required", domain.ErrInvalidInput)
	}
	ch, err := scanAlertChannel(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+alertChannelSelectCols+` FROM alert_channels WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return ch, nil
}

func (s *Store) ListAlertChannels(ctx context.Context) ([]domain.AlertChannel, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+alertChannelSelectCols+` FROM alert_channels ORDER BY created_at DESC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.AlertChannel{}
	for rows.Next() {
		ch, err := scanAlertChannel(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *ch)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdateAlertChannel(ctx context.Context, ch *domain.AlertChannel) error {
	if ch == nil {
		return fmt.Errorf("%w: alert channel is required", domain.ErrInvalidInput)
	}
	ch.ID = strings.TrimSpace(ch.ID)
	ch.Name = strings.TrimSpace(ch.Name)
	ch.Type = domain.AlertChannelType(strings.ToLower(strings.TrimSpace(string(ch.Type))))
	if ch.ID == "" || ch.Name == "" || !ch.Type.Valid() {
		return fmt.Errorf("%w: alert channel id, name, and valid type are required", domain.ErrInvalidInput)
	}
	ch.UpdatedAt = time.Now().UTC()

	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE alert_channels SET name = ?, type = ?, config_enc = ?, enabled = ?, updated_at = ? WHERE id = ?`,
		ch.Name,
		string(ch.Type),
		ch.ConfigEnc,
		boolToInt(ch.Enabled),
		toUnixNano(ch.UpdatedAt),
		ch.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteAlertChannel(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("%w: alert channel id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM alert_channels WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

// --- AlertRule CRUD ---

func normalizeAlertRule(rule *domain.AlertRule) error {
	rule.Name = strings.TrimSpace(rule.Name)
	rule.EventType = domain.EventType(strings.TrimSpace(string(rule.EventType)))
	if rule.Name == "" || !rule.EventType.Valid() {
		return fmt.Errorf("%w: alert rule name and valid event_type are required", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(rule.ThresholdJSON) == "" {
		rule.ThresholdJSON = "{}"
	} else if !json.Valid([]byte(rule.ThresholdJSON)) {
		return fmt.Errorf("%w: invalid threshold_json", domain.ErrInvalidInput)
	}
	if rule.ChannelIDs == nil {
		rule.ChannelIDs = []string{}
	}
	return nil
}

func (s *Store) CreateAlertRule(ctx context.Context, rule *domain.AlertRule) error {
	if rule == nil {
		return fmt.Errorf("%w: alert rule is required", domain.ErrInvalidInput)
	}
	if err := normalizeAlertRule(rule); err != nil {
		return err
	}
	if strings.TrimSpace(rule.ID) == "" {
		rule.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = now
	} else {
		rule.CreatedAt = rule.CreatedAt.UTC()
	}
	if rule.UpdatedAt.IsZero() {
		rule.UpdatedAt = rule.CreatedAt
	} else {
		rule.UpdatedAt = rule.UpdatedAt.UTC()
	}

	chIDsJSON, err := marshalStringSlice(rule.ChannelIDs)
	if err != nil {
		return err
	}

	_, err = s.writeDB.ExecContext(
		ctx,
		`INSERT INTO alert_rules (`+alertRuleSelectCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.ID,
		rule.Name,
		string(rule.EventType),
		rule.ThresholdJSON,
		chIDsJSON,
		boolToInt(rule.Enabled),
		toUnixNano(rule.CreatedAt),
		toUnixNano(rule.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetAlertRule(ctx context.Context, id string) (*domain.AlertRule, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: alert rule id is required", domain.ErrInvalidInput)
	}
	rule, err := scanAlertRule(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+alertRuleSelectCols+` FROM alert_rules WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return rule, nil
}

func (s *Store) ListAlertRules(ctx context.Context) ([]domain.AlertRule, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+alertRuleSelectCols+` FROM alert_rules ORDER BY created_at DESC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.AlertRule{}
	for rows.Next() {
		rule, err := scanAlertRule(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *rule)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdateAlertRule(ctx context.Context, rule *domain.AlertRule) error {
	if rule == nil {
		return fmt.Errorf("%w: alert rule is required", domain.ErrInvalidInput)
	}
	rule.ID = strings.TrimSpace(rule.ID)
	if rule.ID == "" {
		return fmt.Errorf("%w: alert rule id is required", domain.ErrInvalidInput)
	}
	if err := normalizeAlertRule(rule); err != nil {
		return err
	}
	chIDsJSON, err := marshalStringSlice(rule.ChannelIDs)
	if err != nil {
		return err
	}
	rule.UpdatedAt = time.Now().UTC()

	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE alert_rules SET name = ?, event_type = ?, threshold_json = ?, channel_ids_json = ?, enabled = ?, updated_at = ? WHERE id = ?`,
		rule.Name,
		string(rule.EventType),
		rule.ThresholdJSON,
		chIDsJSON,
		boolToInt(rule.Enabled),
		toUnixNano(rule.UpdatedAt),
		rule.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteAlertRule(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("%w: alert rule id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM alert_rules WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

// --- AlertEvent CRUD ---

func (s *Store) CreateAlertEvent(ctx context.Context, ev *domain.AlertEvent) error {
	if ev == nil {
		return fmt.Errorf("%w: alert event is required", domain.ErrInvalidInput)
	}
	ev.EventType = domain.EventType(strings.TrimSpace(string(ev.EventType)))
	if ev.EventType == "" {
		return fmt.Errorf("%w: alert event event_type is required", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(ev.ID) == "" {
		ev.ID = uuid.NewString()
	}
	ev.RuleID = normalizeOptionalIDPtr(ev.RuleID)
	ev.MachineID = normalizeOptionalIDPtr(ev.MachineID)
	ev.CertificateID = normalizeOptionalIDPtr(ev.CertificateID)
	if strings.TrimSpace(ev.Severity) == "" {
		ev.Severity = "warning"
	}
	if strings.TrimSpace(ev.DeliveryStatus) == "" {
		ev.DeliveryStatus = "pending"
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	} else {
		ev.CreatedAt = ev.CreatedAt.UTC()
	}

	_, err := s.writeDB.ExecContext(
		ctx,
		`INSERT INTO alert_events (`+alertEventSelectCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID,
		nullStrFromPtr(ev.RuleID),
		string(ev.EventType),
		ev.Severity,
		nullStrFromPtr(ev.MachineID),
		nullStrFromPtr(ev.CertificateID),
		ev.Title,
		ev.Message,
		ev.DeliveryStatus,
		ev.DeliveryError,
		toUnixNano(ev.CreatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) ListAlertEvents(ctx context.Context, limit int) ([]domain.AlertEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+alertEventSelectCols+` FROM alert_events ORDER BY created_at DESC, id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.AlertEvent{}
	for rows.Next() {
		ev, err := scanAlertEvent(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *ev)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}
