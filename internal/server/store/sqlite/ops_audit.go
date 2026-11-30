package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
)

const opsAuditSelectCols = `
	id, session_id, machine_id, operator_id, mode, target_addr, ttl_sec,
	status, close_reason, bytes_tx, bytes_rx, opened_at, expires_at, closed_at`

func scanOpsAuditLog(sc scanner) (*domain.OpsAuditLog, error) {
	var (
		item      domain.OpsAuditLog
		mode      string
		openedNs  int64
		expiresNs int64
		closedNs  sql.NullInt64
	)
	if err := sc.Scan(
		&item.ID,
		&item.SessionID,
		&item.MachineID,
		&item.OperatorID,
		&mode,
		&item.TargetAddr,
		&item.TTLSec,
		&item.Status,
		&item.CloseReason,
		&item.BytesTX,
		&item.BytesRX,
		&openedNs,
		&expiresNs,
		&closedNs,
	); err != nil {
		return nil, err
	}
	item.Mode = domain.OpsSessionMode(mode)
	item.OpenedAt = int64ToTime(openedNs)
	item.ExpiresAt = int64ToTime(expiresNs)
	item.ClosedAt = nullInt64ToTimePtr(closedNs)
	return &item, nil
}

func (s *Store) CreateOpsAuditLog(ctx context.Context, entry *domain.OpsAuditLog) error {
	if entry == nil {
		return fmt.Errorf("%w: ops audit log entry is required", domain.ErrInvalidInput)
	}
	entry.SessionID = strings.TrimSpace(entry.SessionID)
	entry.MachineID = strings.TrimSpace(entry.MachineID)
	entry.OperatorID = strings.TrimSpace(entry.OperatorID)
	entry.TargetAddr = strings.TrimSpace(entry.TargetAddr)
	entry.Status = strings.TrimSpace(entry.Status)
	entry.CloseReason = strings.TrimSpace(entry.CloseReason)
	if entry.SessionID == "" || entry.MachineID == "" || !entry.Mode.Valid() || entry.TTLSec <= 0 {
		return fmt.Errorf("%w: session_id, machine_id, valid mode, and positive ttl_sec are required", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(entry.ID) == "" {
		entry.ID = uuid.NewString()
	}
	if entry.Status == "" {
		entry.Status = "active"
	}
	now := time.Now().UTC()
	if entry.OpenedAt.IsZero() {
		entry.OpenedAt = now
	} else {
		entry.OpenedAt = entry.OpenedAt.UTC()
	}
	if entry.ExpiresAt.IsZero() {
		entry.ExpiresAt = entry.OpenedAt.Add(time.Duration(entry.TTLSec) * time.Second)
	} else {
		entry.ExpiresAt = entry.ExpiresAt.UTC()
	}

	_, err := s.writeDB.ExecContext(
		ctx,
		`INSERT INTO ops_audit_logs (`+opsAuditSelectCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID,
		entry.SessionID,
		entry.MachineID,
		entry.OperatorID,
		string(entry.Mode),
		entry.TargetAddr,
		entry.TTLSec,
		entry.Status,
		entry.CloseReason,
		entry.BytesTX,
		entry.BytesRX,
		toUnixNano(entry.OpenedAt),
		toUnixNano(entry.ExpiresAt),
		nullTimeToInt64(entry.ClosedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetOpsAuditLogBySessionID(ctx context.Context, sessionID string) (*domain.OpsAuditLog, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil, fmt.Errorf("%w: session_id is required", domain.ErrInvalidInput)
	}
	entry, err := scanOpsAuditLog(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+opsAuditSelectCols+` FROM ops_audit_logs WHERE session_id = ?`,
		sessionID,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return entry, nil
}

func (s *Store) ListOpsAuditLogs(ctx context.Context, machineID string, limit int) ([]domain.OpsAuditLog, error) {
	machineID = strings.TrimSpace(machineID)
	if limit <= 0 {
		limit = 100
	} else if limit > 500 {
		limit = 500
	}

	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT ` + opsAuditSelectCols + ` FROM ops_audit_logs`)
	if machineID != "" {
		query.WriteString(` WHERE machine_id = ?`)
		args = append(args, machineID)
	}
	query.WriteString(` ORDER BY opened_at DESC, id DESC LIMIT ?`)
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.OpsAuditLog{}
	for rows.Next() {
		item, err := scanOpsAuditLog(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) CloseOpsAuditLog(ctx context.Context, sessionID, status, closeReason string, bytesTX, bytesRX int64, closedAt time.Time) error {
	sessionID = strings.TrimSpace(sessionID)
	status = strings.TrimSpace(status)
	closeReason = strings.TrimSpace(closeReason)
	if sessionID == "" {
		return fmt.Errorf("%w: session_id is required", domain.ErrInvalidInput)
	}
	if status == "" {
		status = "closed"
	}
	if bytesTX < 0 {
		bytesTX = 0
	}
	if bytesRX < 0 {
		bytesRX = 0
	}
	if closedAt.IsZero() {
		closedAt = time.Now().UTC()
	} else {
		closedAt = closedAt.UTC()
	}

	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE ops_audit_logs
		 SET status = ?, close_reason = ?, bytes_tx = ?, bytes_rx = ?, closed_at = ?
		 WHERE session_id = ?`,
		status,
		closeReason,
		bytesTX,
		bytesRX,
		toUnixNano(closedAt),
		sessionID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}
