package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
)

type scanner interface {
	Scan(dest ...any) error
}

// --- Admin Configuration ---

func (s *Store) GetAdminConfig(ctx context.Context) (*domain.AdminConfig, error) {
	const q = `
		SELECT id, admin_path, username, password_hash, totp_secret_enc, totp_enabled,
		       last_totp_step, session_secret_enc, created_at, updated_at
		FROM admin_config
		WHERE id = 1`
	var (
		cfg         domain.AdminConfig
		totpEnabled int
		createdAtNs int64
		updatedAtNs int64
	)
	err := s.readDB.QueryRowContext(ctx, q).Scan(
		&cfg.ID,
		&cfg.AdminPath,
		&cfg.Username,
		&cfg.PasswordHash,
		&cfg.TOTPSecretEnc,
		&totpEnabled,
		&cfg.LastTOTPStep,
		&cfg.SessionSecretEnc,
		&createdAtNs,
		&updatedAtNs,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	cfg.TOTPEnabled = intToBool(totpEnabled)
	cfg.CreatedAt = int64ToTime(createdAtNs)
	cfg.UpdatedAt = int64ToTime(updatedAtNs)
	return &cfg, nil
}

func (s *Store) SaveAdminConfig(ctx context.Context, cfg *domain.AdminConfig) error {
	if cfg == nil || strings.TrimSpace(cfg.AdminPath) == "" || strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.PasswordHash) == "" {
		return fmt.Errorf("%w: admin_path, username, and password_hash are required", domain.ErrInvalidInput)
	}
	now := time.Now().UTC()
	if cfg.CreatedAt.IsZero() {
		cfg.CreatedAt = now
	}
	cfg.UpdatedAt = now
	cfg.ID = 1
	initStep := int64(-1)
	if cfg.LastTOTPStep > 0 {
		initStep = cfg.LastTOTPStep
	}

	const q = `
		INSERT INTO admin_config (
			id, admin_path, username, password_hash, totp_secret_enc, totp_enabled,
			last_totp_step, session_secret_enc, created_at, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			admin_path         = excluded.admin_path,
			username           = excluded.username,
			password_hash      = excluded.password_hash,
			totp_secret_enc    = excluded.totp_secret_enc,
			totp_enabled       = excluded.totp_enabled,
			session_secret_enc = excluded.session_secret_enc,
			updated_at         = excluded.updated_at
		RETURNING created_at, last_totp_step`
	var createdNs int64
	err := s.writeDB.QueryRowContext(
		ctx, q,
		cfg.AdminPath,
		cfg.Username,
		cfg.PasswordHash,
		cfg.TOTPSecretEnc,
		boolToInt(cfg.TOTPEnabled),
		initStep,
		cfg.SessionSecretEnc,
		toUnixNano(cfg.CreatedAt),
		toUnixNano(cfg.UpdatedAt),
	).Scan(&createdNs, &cfg.LastTOTPStep)
	if err != nil {
		return translateErr(err, false)
	}
	cfg.CreatedAt = int64ToTime(createdNs)
	return nil
}

func (s *Store) IsInitialized(ctx context.Context) (bool, error) {
	var exists int
	err := s.readDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM admin_config WHERE id = 1)`).Scan(&exists)
	if err != nil {
		return false, translateErr(err, false)
	}
	return exists == 1, nil
}

func (s *Store) TryAdvanceTOTPStep(ctx context.Context, step int64) (bool, error) {
	if step < 0 {
		return false, fmt.Errorf("%w: totp step must be non-negative", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE admin_config SET last_totp_step = ?, updated_at = ? WHERE id = 1 AND last_totp_step < ?`,
		step,
		toUnixNano(time.Now().UTC()),
		step,
	)
	if err != nil {
		return false, translateErr(err, false)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *Store) RevokeJWT(ctx context.Context, jti string, expiresAt int64) error {
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return fmt.Errorf("%w: jti is required", domain.ErrInvalidInput)
	}
	nowUnix := time.Now().UTC().Unix()
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin RevokeJWT tx: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM revoked_jtis WHERE expires_at < ?`, nowUnix); err != nil {
		return translateErr(err, false)
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO revoked_jtis (jti, expires_at) VALUES (?, ?)
		 ON CONFLICT(jti) DO UPDATE SET expires_at = excluded.expires_at`,
		jti,
		expiresAt,
	); err != nil {
		return translateErr(err, false)
	}
	if err := tx.Commit(); err != nil {
		return translateErr(err, false)
	}
	return nil
}

func (s *Store) IsJWTRevoked(ctx context.Context, jti string, nowUnix int64) (bool, error) {
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return false, nil
	}
	var exists int
	err := s.readDB.QueryRowContext(
		ctx,
		`SELECT EXISTS(SELECT 1 FROM revoked_jtis WHERE jti = ? AND expires_at >= ?)`,
		jti,
		nowUnix,
	).Scan(&exists)
	if err != nil {
		return false, translateErr(err, false)
	}
	return exists == 1, nil
}

// --- Machines ---

const machineSelectCols = `
	id, name, region, public_ip, network_mode, edge_443_mode, dns_mode, dns_settings_json,
	net_tune_profile, ops_ssh_enabled, token_hash, status, capabilities_json, desired_version, applied_version,
	last_error, last_seen_at, telemetry_json, created_at, updated_at`

func scanMachine(sc scanner) (*domain.Machine, error) {
	var (
		m              domain.Machine
		networkMode    string
		edge443Mode    string
		dnsMode        string
		netTuneProfile string
		opsSSH         int
		status         string
		lastSeenNs     sql.NullInt64
		createdNs      int64
		updatedNs      int64
	)
	err := sc.Scan(
		&m.ID,
		&m.Name,
		&m.Region,
		&m.PublicIP,
		&networkMode,
		&edge443Mode,
		&dnsMode,
		&m.DNSSettingsJSON,
		&netTuneProfile,
		&opsSSH,
		&m.TokenHash,
		&status,
		&m.CapabilitiesJSON,
		&m.DesiredVersion,
		&m.AppliedVersion,
		&m.LastError,
		&lastSeenNs,
		&m.TelemetryJSON,
		&createdNs,
		&updatedNs,
	)
	if err != nil {
		return nil, err
	}
	m.NetworkMode = domain.NetworkMode(networkMode)
	m.Edge443Mode = domain.Edge443Mode(edge443Mode)
	m.DNSMode = domain.DNSMode(dnsMode)
	m.NetTuneProfile = domain.NetTuneProfile(netTuneProfile)
	if m.NetTuneProfile == "" {
		m.NetTuneProfile = domain.NetTuneProfileOff
	}
	m.OpsSSHEnabled = intToBool(opsSSH)
	m.Status = domain.MachineStatus(status)
	m.LastSeenAt = nullInt64ToTimePtr(lastSeenNs)
	m.CreatedAt = int64ToTime(createdNs)
	m.UpdatedAt = int64ToTime(updatedNs)
	return &m, nil
}

func (s *Store) CreateMachine(ctx context.Context, m *domain.Machine) error {
	if m == nil || strings.TrimSpace(m.Name) == "" || strings.TrimSpace(m.TokenHash) == "" {
		return fmt.Errorf("%w: machine name and token_hash are required", domain.ErrInvalidInput)
	}
	if m.NetworkMode == "" {
		m.NetworkMode = domain.NetworkModePublic
	}
	if !m.NetworkMode.Valid() {
		return fmt.Errorf("%w: invalid network_mode %q", domain.ErrInvalidInput, m.NetworkMode)
	}
	if m.Edge443Mode == "" {
		m.Edge443Mode = domain.Edge443ModeNginxStreamSNI
	}
	if !m.Edge443Mode.Valid() {
		return fmt.Errorf("%w: invalid edge_443_mode %q", domain.ErrInvalidInput, m.Edge443Mode)
	}
	if m.DNSMode == "" {
		m.DNSMode = domain.DNSModeSystem
	}
	if !m.DNSMode.Valid() {
		return fmt.Errorf("%w: invalid dns_mode %q", domain.ErrInvalidInput, m.DNSMode)
	}
	if strings.TrimSpace(m.DNSSettingsJSON) == "" {
		m.DNSSettingsJSON = "{}"
	}
	if m.NetTuneProfile == "" {
		m.NetTuneProfile = domain.NetTuneProfileOff
	}
	if !m.NetTuneProfile.Valid() {
		return fmt.Errorf("%w: invalid net_tune_profile %q", domain.ErrInvalidInput, m.NetTuneProfile)
	}
	if m.Status == "" {
		m.Status = domain.MachineStatusOffline
	}
	if m.DesiredVersion <= 0 {
		m.DesiredVersion = 1
	}
	if m.ID == "" {
		m.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	if m.UpdatedAt.IsZero() {
		m.UpdatedAt = now
	}

	const q = `
		INSERT INTO machines (
			id, name, region, public_ip, network_mode, edge_443_mode, dns_mode, dns_settings_json,
			net_tune_profile, ops_ssh_enabled, token_hash, status, capabilities_json, desired_version, applied_version,
			last_error, last_seen_at, telemetry_json, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.writeDB.ExecContext(
		ctx, q,
		m.ID,
		m.Name,
		m.Region,
		m.PublicIP,
		string(m.NetworkMode),
		string(m.Edge443Mode),
		string(m.DNSMode),
		m.DNSSettingsJSON,
		string(m.NetTuneProfile),
		boolToInt(m.OpsSSHEnabled),
		m.TokenHash,
		string(m.Status),
		m.CapabilitiesJSON,
		m.DesiredVersion,
		m.AppliedVersion,
		m.LastError,
		nullTimeToInt64(m.LastSeenAt),
		m.TelemetryJSON,
		toUnixNano(m.CreatedAt),
		toUnixNano(m.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetMachine(ctx context.Context, id string) (*domain.Machine, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: machine id is required", domain.ErrInvalidInput)
	}
	m, err := scanMachine(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+machineSelectCols+` FROM machines WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return m, nil
}

func (s *Store) GetMachineByTokenHash(ctx context.Context, tokenHash string) (*domain.Machine, error) {
	if tokenHash == "" {
		return nil, fmt.Errorf("%w: token hash is required", domain.ErrInvalidInput)
	}
	m, err := scanMachine(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+machineSelectCols+` FROM machines WHERE token_hash = ?`,
		tokenHash,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return m, nil
}

func (s *Store) ListMachines(ctx context.Context) ([]domain.Machine, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+machineSelectCols+` FROM machines ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.Machine{}
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func normalizeMachineUpdate(m *domain.Machine) error {
	if m == nil || m.ID == "" || strings.TrimSpace(m.Name) == "" || strings.TrimSpace(m.TokenHash) == "" {
		return fmt.Errorf("%w: machine id, name, and token_hash are required", domain.ErrInvalidInput)
	}
	if !m.NetworkMode.Valid() {
		return fmt.Errorf("%w: invalid network_mode %q", domain.ErrInvalidInput, m.NetworkMode)
	}
	if !m.Edge443Mode.Valid() {
		return fmt.Errorf("%w: invalid edge_443_mode %q", domain.ErrInvalidInput, m.Edge443Mode)
	}
	if !m.DNSMode.Valid() {
		return fmt.Errorf("%w: invalid dns_mode %q", domain.ErrInvalidInput, m.DNSMode)
	}
	if strings.TrimSpace(m.DNSSettingsJSON) == "" {
		m.DNSSettingsJSON = "{}"
	}
	if m.NetTuneProfile == "" {
		m.NetTuneProfile = domain.NetTuneProfileOff
	}
	if !m.NetTuneProfile.Valid() {
		return fmt.Errorf("%w: invalid net_tune_profile %q", domain.ErrInvalidInput, m.NetTuneProfile)
	}
	if m.Status == "" {
		m.Status = domain.MachineStatusOffline
	}
	m.UpdatedAt = time.Now().UTC()
	return nil
}

func (s *Store) UpdateMachine(ctx context.Context, m *domain.Machine) error {
	if err := normalizeMachineUpdate(m); err != nil {
		return err
	}

	const q = `
		UPDATE machines SET
			name = ?, region = ?, public_ip = ?, network_mode = ?, edge_443_mode = ?,
			dns_mode = ?, dns_settings_json = ?, net_tune_profile = ?, ops_ssh_enabled = ?, token_hash = ?, status = ?,
			capabilities_json = ?, last_error = ?,
			last_seen_at = ?, telemetry_json = ?, updated_at = ?
		WHERE id = ?`
	res, err := s.writeDB.ExecContext(
		ctx, q,
		m.Name,
		m.Region,
		m.PublicIP,
		string(m.NetworkMode),
		string(m.Edge443Mode),
		string(m.DNSMode),
		m.DNSSettingsJSON,
		string(m.NetTuneProfile),
		boolToInt(m.OpsSSHEnabled),
		m.TokenHash,
		string(m.Status),
		m.CapabilitiesJSON,
		m.LastError,
		nullTimeToInt64(m.LastSeenAt),
		m.TelemetryJSON,
		toUnixNano(m.UpdatedAt),
		m.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

// UpdateMachineConfiguration saves administrator-controlled settings and
// allocates their version without writing back a snapshot of edge state.
func (s *Store) UpdateMachineConfiguration(ctx context.Context, m *domain.Machine) error {
	if err := normalizeMachineUpdate(m); err != nil {
		return err
	}
	row := s.writeDB.QueryRowContext(ctx, `UPDATE machines SET
		name = ?, region = ?, public_ip = ?, network_mode = ?, edge_443_mode = ?,
		dns_mode = ?, dns_settings_json = ?, net_tune_profile = ?, ops_ssh_enabled = ?,
		desired_version = desired_version + 1, updated_at = ?
		WHERE id = ? RETURNING `+machineSelectCols,
		m.Name, m.Region, m.PublicIP, string(m.NetworkMode), string(m.Edge443Mode),
		string(m.DNSMode), m.DNSSettingsJSON, string(m.NetTuneProfile), boolToInt(m.OpsSSHEnabled),
		toUnixNano(m.UpdatedAt), m.ID)
	updated, err := scanMachine(row)
	if err != nil {
		return translateErr(err, false)
	}
	*m = *updated
	return nil
}

func (s *Store) DeleteMachine(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: machine id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM machines WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

func (s *Store) UpdateMachineStatusAndTelemetry(ctx context.Context, id string, status domain.MachineStatus, telemetryJSON string, lastSeenAt time.Time, lastError string) error {
	if id == "" {
		return fmt.Errorf("%w: machine id is required", domain.ErrInvalidInput)
	}
	if status == "" {
		status = domain.MachineStatusOnline
	}
	now := time.Now().UTC()
	if lastSeenAt.IsZero() {
		lastSeenAt = now
	}
	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE machines SET status = ?, telemetry_json = ?, last_seen_at = ?, last_error = ?, updated_at = ? WHERE id = ?`,
		string(status),
		telemetryJSON,
		toUnixNano(lastSeenAt),
		lastError,
		toUnixNano(now),
		id,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

// UpdateMachineTelemetry atomically updates status, telemetry_json, and last_seen_at
// without overwriting last_error, and returns the authoritative desired_version.
func (s *Store) UpdateMachineTelemetry(ctx context.Context, id string, status domain.MachineStatus, telemetryJSON string, lastSeenAt time.Time) (int64, error) {
	if id == "" {
		return 0, fmt.Errorf("%w: machine id is required", domain.ErrInvalidInput)
	}
	if status == "" {
		status = domain.MachineStatusOnline
	}
	now := time.Now().UTC()
	if lastSeenAt.IsZero() {
		lastSeenAt = now
	}
	var desired int64
	err := s.writeDB.QueryRowContext(
		ctx,
		`UPDATE machines SET status = ?, telemetry_json = ?, last_seen_at = ?, updated_at = ? WHERE id = ? RETURNING desired_version`,
		string(status),
		telemetryJSON,
		toUnixNano(lastSeenAt),
		toUnixNano(now),
		id,
	).Scan(&desired)
	if err != nil {
		return 0, translateErr(err, false)
	}
	return desired, nil
}

// UpdateMachineStatus updates only status and last_seen_at without touching last_error or telemetry_json.
func (s *Store) UpdateMachineStatus(ctx context.Context, id string, status domain.MachineStatus, lastSeenAt time.Time) error {
	if id == "" {
		return fmt.Errorf("%w: machine id is required", domain.ErrInvalidInput)
	}
	if status == "" {
		status = domain.MachineStatusOffline
	}
	now := time.Now().UTC()
	if lastSeenAt.IsZero() {
		lastSeenAt = now
	}
	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE machines SET status = ?, last_seen_at = ?, updated_at = ? WHERE id = ?`,
		string(status),
		toUnixNano(lastSeenAt),
		toUnixNano(now),
		id,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

// UpdateMachineCapabilitiesAndStatus updates capabilities_json, status, and last_seen_at
// without touching last_error, desired_version, applied_version, or telemetry_json.
func (s *Store) UpdateMachineCapabilitiesAndStatus(ctx context.Context, id, capabilitiesJSON string, status domain.MachineStatus, lastSeenAt time.Time) error {
	if id == "" {
		return fmt.Errorf("%w: machine id is required", domain.ErrInvalidInput)
	}
	if status == "" {
		status = domain.MachineStatusOnline
	}
	now := time.Now().UTC()
	if lastSeenAt.IsZero() {
		lastSeenAt = now
	}
	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE machines SET capabilities_json = ?, status = ?, last_seen_at = ?, updated_at = ? WHERE id = ?`,
		capabilitiesJSON,
		string(status),
		toUnixNano(lastSeenAt),
		toUnixNano(now),
		id,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) BumpMachineDesiredVersion(ctx context.Context, id string) (int64, error) {
	if id == "" {
		return 0, fmt.Errorf("%w: machine id is required", domain.ErrInvalidInput)
	}
	var desired int64
	err := s.writeDB.QueryRowContext(
		ctx,
		`UPDATE machines SET desired_version = desired_version + 1, updated_at = ? WHERE id = ? RETURNING desired_version`,
		toUnixNano(time.Now().UTC()),
		id,
	).Scan(&desired)
	if err != nil {
		return 0, translateErr(err, false)
	}
	return desired, nil
}

func (s *Store) BumpAllMachinesDesiredVersion(ctx context.Context) error {
	_, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE machines SET desired_version = desired_version + 1, updated_at = ?`,
		toUnixNano(time.Now().UTC()),
	)
	return translateErr(err, false)
}

func (s *Store) MarkMachineAppliedVersion(ctx context.Context, id string, appliedVersion int64, lastError string) error {
	if id == "" {
		return fmt.Errorf("%w: machine id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE machines
		 SET applied_version = CASE
		         WHEN ? > applied_version THEN ?
		         ELSE applied_version
		     END,
		     last_error = CASE
		         WHEN ? >= applied_version THEN ?
		         ELSE last_error
		     END,
		     updated_at = ?
		 WHERE id = ?`,
		appliedVersion,
		appliedVersion,
		appliedVersion,
		lastError,
		toUnixNano(time.Now().UTC()),
		id,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

// --- Inbounds ---

const inboundSelectCols = `
	id, machine_id, tag, protocol, listen, listen_port, tls_mode, certificate_id,
	transport_json, settings_json, enabled, version, created_at, updated_at`

func scanInbound(sc scanner) (*domain.Inbound, error) {
	var (
		in        domain.Inbound
		proto     string
		tlsMode   string
		certID    sql.NullString
		enabled   int
		createdNs int64
		updatedNs int64
	)
	err := sc.Scan(
		&in.ID,
		&in.MachineID,
		&in.Tag,
		&proto,
		&in.Listen,
		&in.ListenPort,
		&tlsMode,
		&certID,
		&in.TransportJSON,
		&in.SettingsJSON,
		&enabled,
		&in.Version,
		&createdNs,
		&updatedNs,
	)
	if err != nil {
		return nil, err
	}
	in.Protocol = domain.InboundProtocol(proto)
	in.TLSMode = domain.TLSMode(tlsMode)
	in.CertificateID = strPtrFromNull(certID)
	in.Enabled = intToBool(enabled)
	in.CreatedAt = int64ToTime(createdNs)
	in.UpdatedAt = int64ToTime(updatedNs)
	return &in, nil
}

func (s *Store) CreateInbound(ctx context.Context, in *domain.Inbound) error {
	if in == nil || in.MachineID == "" || strings.TrimSpace(in.Tag) == "" || !in.Protocol.Valid() || in.ListenPort <= 0 || in.ListenPort > 65535 {
		return fmt.Errorf("%w: invalid inbound fields", domain.ErrInvalidInput)
	}
	if in.TLSMode == "" {
		in.TLSMode = domain.TLSModeNone
	}
	if !in.TLSMode.Valid() {
		return fmt.Errorf("%w: invalid tls_mode %q", domain.ErrInvalidInput, in.TLSMode)
	}
	if in.Listen == "" {
		in.Listen = "0.0.0.0"
	}
	if in.Version <= 0 {
		in.Version = 1
	}
	if in.ID == "" {
		in.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if in.CreatedAt.IsZero() {
		in.CreatedAt = now
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = now
	}

	const q = `
		INSERT INTO inbounds (
			id, machine_id, tag, protocol, listen, listen_port, tls_mode, certificate_id,
			transport_json, settings_json, enabled, version, created_at, updated_at
		) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		WHERE ` + inboundMasqueradeSiteExistsSQL
	siteID := in.HY2MasqueradeSiteID()
	res, err := s.writeDB.ExecContext(
		ctx, q,
		in.ID,
		in.MachineID,
		in.Tag,
		string(in.Protocol),
		in.Listen,
		in.ListenPort,
		string(in.TLSMode),
		nullStrFromPtr(in.CertificateID),
		in.TransportJSON,
		in.SettingsJSON,
		boolToInt(in.Enabled),
		in.Version,
		toUnixNano(in.CreatedAt),
		toUnixNano(in.UpdatedAt),
		siteID,
		siteID,
		in.MachineID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	if err := checkRowsAffected(res); errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("%w: 伪装站在保存期间已变更", domain.ErrConflict)
	} else {
		return err
	}
}

const inboundMasqueradeSiteExistsSQL = `(? = '' OR EXISTS (
		SELECT 1 FROM nginx_configs WHERE id = ? AND machine_id = ? AND enabled = 1
	))`

func (s *Store) GetInbound(ctx context.Context, id string) (*domain.Inbound, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: inbound id is required", domain.ErrInvalidInput)
	}
	in, err := scanInbound(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+inboundSelectCols+` FROM inbounds WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return in, nil
}

func (s *Store) ListInboundsByMachine(ctx context.Context, machineID string) ([]domain.Inbound, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+inboundSelectCols+` FROM inbounds WHERE machine_id = ? ORDER BY created_at ASC, id ASC`,
		machineID,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.Inbound{}
	for rows.Next() {
		in, err := scanInbound(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *in)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) ListInbounds(ctx context.Context) ([]domain.Inbound, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+inboundSelectCols+` FROM inbounds ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.Inbound{}
	for rows.Next() {
		in, err := scanInbound(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *in)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdateInbound(ctx context.Context, in *domain.Inbound) error {
	if in == nil || in.ID == "" || in.MachineID == "" || strings.TrimSpace(in.Tag) == "" ||
		!in.Protocol.Valid() || !in.TLSMode.Valid() || in.ListenPort <= 0 || in.ListenPort > 65535 {
		return fmt.Errorf("%w: invalid inbound update fields", domain.ErrInvalidInput)
	}
	if in.Listen == "" {
		in.Listen = "0.0.0.0"
	}
	in.UpdatedAt = time.Now().UTC()

	const q = `
		UPDATE inbounds SET
			machine_id = ?, tag = ?, protocol = ?, listen = ?, listen_port = ?,
			tls_mode = ?, certificate_id = ?, transport_json = ?, settings_json = ?,
			enabled = ?, version = ?, updated_at = ?
		WHERE id = ? AND (
			(machine_id = ? AND ? = 'hysteria2') OR NOT EXISTS (
				SELECT 1 FROM nodes WHERE inbound_id = inbounds.id AND outbound_tag <> ''
			)
		) AND ` + inboundMasqueradeSiteExistsSQL
	siteID := in.HY2MasqueradeSiteID()
	res, err := s.writeDB.ExecContext(
		ctx, q,
		in.MachineID,
		in.Tag,
		string(in.Protocol),
		in.Listen,
		in.ListenPort,
		string(in.TLSMode),
		nullStrFromPtr(in.CertificateID),
		in.TransportJSON,
		in.SettingsJSON,
		boolToInt(in.Enabled),
		in.Version,
		toUnixNano(in.UpdatedAt),
		in.ID,
		in.MachineID,
		in.Protocol,
		siteID,
		siteID,
		in.MachineID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	if err := checkRowsAffected(res); errors.Is(err, domain.ErrNotFound) {
		if _, err := s.GetInbound(ctx, in.ID); err != nil {
			return err
		}
		return fmt.Errorf("%w: 无法保存入站，伪装站已变更或当前节点的出口不支持所选协议或机器", domain.ErrConflict)
	} else {
		return err
	}
}

func (s *Store) DeleteInbound(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: inbound id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM inbounds WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

// --- Outbounds ---

const outboundSelectCols = `
	id, machine_id, tag, type, detour_outbound_id, settings_json, enabled, created_at, updated_at`

func scanOutbound(sc scanner) (*domain.Outbound, error) {
	var (
		out       domain.Outbound
		outType   string
		detourID  sql.NullString
		enabled   int
		createdNs int64
		updatedNs int64
	)
	err := sc.Scan(
		&out.ID,
		&out.MachineID,
		&out.Tag,
		&outType,
		&detourID,
		&out.SettingsJSON,
		&enabled,
		&createdNs,
		&updatedNs,
	)
	if err != nil {
		return nil, err
	}
	out.Type = domain.OutboundType(outType)
	out.DetourOutboundID = strPtrFromNull(detourID)
	out.Enabled = intToBool(enabled)
	out.CreatedAt = int64ToTime(createdNs)
	out.UpdatedAt = int64ToTime(updatedNs)
	return &out, nil
}

func (s *Store) CreateOutbound(ctx context.Context, out *domain.Outbound) error {
	if out == nil || out.MachineID == "" || strings.TrimSpace(out.Tag) == "" || strings.TrimSpace(string(out.Type)) == "" {
		return fmt.Errorf("%w: invalid outbound fields", domain.ErrInvalidInput)
	}
	if out.ID == "" {
		out.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if out.CreatedAt.IsZero() {
		out.CreatedAt = now
	}
	if out.UpdatedAt.IsZero() {
		out.UpdatedAt = now
	}

	const q = `
		INSERT INTO outbounds (
			id, machine_id, tag, type, detour_outbound_id, settings_json, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.writeDB.ExecContext(
		ctx, q,
		out.ID,
		out.MachineID,
		out.Tag,
		string(out.Type),
		nullStrFromPtr(out.DetourOutboundID),
		out.SettingsJSON,
		boolToInt(out.Enabled),
		toUnixNano(out.CreatedAt),
		toUnixNano(out.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetOutbound(ctx context.Context, id string) (*domain.Outbound, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: outbound id is required", domain.ErrInvalidInput)
	}
	out, err := scanOutbound(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+outboundSelectCols+` FROM outbounds WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) ListOutboundsByMachine(ctx context.Context, machineID string) ([]domain.Outbound, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+outboundSelectCols+` FROM outbounds WHERE machine_id = ? ORDER BY created_at ASC, id ASC`,
		machineID,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.Outbound{}
	for rows.Next() {
		item, err := scanOutbound(rows)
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

func (s *Store) ListOutbounds(ctx context.Context) ([]domain.Outbound, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+outboundSelectCols+` FROM outbounds ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.Outbound{}
	for rows.Next() {
		item, err := scanOutbound(rows)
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

func (s *Store) UpdateOutbound(ctx context.Context, out *domain.Outbound) error {
	if out == nil || out.ID == "" || out.MachineID == "" || strings.TrimSpace(out.Tag) == "" || strings.TrimSpace(string(out.Type)) == "" {
		return fmt.Errorf("%w: invalid outbound update fields", domain.ErrInvalidInput)
	}
	out.UpdatedAt = time.Now().UTC()

	const q = `
		UPDATE outbounds SET
			machine_id = ?, tag = ?, type = ?, detour_outbound_id = ?,
			settings_json = ?, enabled = ?, updated_at = ?
		WHERE id = ?`
	res, err := s.writeDB.ExecContext(
		ctx, q,
		out.MachineID,
		out.Tag,
		string(out.Type),
		nullStrFromPtr(out.DetourOutboundID),
		out.SettingsJSON,
		boolToInt(out.Enabled),
		toUnixNano(out.UpdatedAt),
		out.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteOutbound(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: outbound id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM outbounds WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

// --- RouteRules ---

const routeRuleSelectCols = `
	id, machine_id, priority, match_json, outbound_tag, enabled, created_at, updated_at`

func scanRouteRule(sc scanner) (*domain.RouteRule, error) {
	var (
		rule      domain.RouteRule
		enabled   int
		createdNs int64
		updatedNs int64
	)
	err := sc.Scan(
		&rule.ID,
		&rule.MachineID,
		&rule.Priority,
		&rule.MatchJSON,
		&rule.OutboundTag,
		&enabled,
		&createdNs,
		&updatedNs,
	)
	if err != nil {
		return nil, err
	}
	rule.Enabled = intToBool(enabled)
	rule.CreatedAt = int64ToTime(createdNs)
	rule.UpdatedAt = int64ToTime(updatedNs)
	return &rule, nil
}

func (s *Store) CreateRouteRule(ctx context.Context, rule *domain.RouteRule) error {
	if rule == nil || rule.MachineID == "" || strings.TrimSpace(rule.OutboundTag) == "" {
		return fmt.Errorf("%w: invalid route rule fields", domain.ErrInvalidInput)
	}
	if rule.ID == "" {
		rule.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = now
	}
	if rule.UpdatedAt.IsZero() {
		rule.UpdatedAt = now
	}

	const q = `
		INSERT INTO route_rules (
			id, machine_id, priority, match_json, outbound_tag, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.writeDB.ExecContext(
		ctx, q,
		rule.ID,
		rule.MachineID,
		rule.Priority,
		rule.MatchJSON,
		rule.OutboundTag,
		boolToInt(rule.Enabled),
		toUnixNano(rule.CreatedAt),
		toUnixNano(rule.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetRouteRule(ctx context.Context, id string) (*domain.RouteRule, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: route rule id is required", domain.ErrInvalidInput)
	}
	rule, err := scanRouteRule(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+routeRuleSelectCols+` FROM route_rules WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return rule, nil
}

func (s *Store) ListRouteRulesByMachine(ctx context.Context, machineID string) ([]domain.RouteRule, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+routeRuleSelectCols+` FROM route_rules WHERE machine_id = ? ORDER BY priority ASC, created_at ASC, id ASC`,
		machineID,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.RouteRule{}
	for rows.Next() {
		rule, err := scanRouteRule(rows)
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

func (s *Store) ListRouteRules(ctx context.Context) ([]domain.RouteRule, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+routeRuleSelectCols+` FROM route_rules ORDER BY priority ASC, created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.RouteRule{}
	for rows.Next() {
		rule, err := scanRouteRule(rows)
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

func (s *Store) UpdateRouteRule(ctx context.Context, rule *domain.RouteRule) error {
	if rule == nil || rule.ID == "" || rule.MachineID == "" || strings.TrimSpace(rule.OutboundTag) == "" {
		return fmt.Errorf("%w: invalid route rule update fields", domain.ErrInvalidInput)
	}
	rule.UpdatedAt = time.Now().UTC()

	const q = `
		UPDATE route_rules SET
			machine_id = ?, priority = ?, match_json = ?, outbound_tag = ?, enabled = ?, updated_at = ?
		WHERE id = ?`
	res, err := s.writeDB.ExecContext(
		ctx, q,
		rule.MachineID,
		rule.Priority,
		rule.MatchJSON,
		rule.OutboundTag,
		boolToInt(rule.Enabled),
		toUnixNano(rule.UpdatedAt),
		rule.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteRouteRule(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: route rule id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM route_rules WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

// --- ReverseTunnels ---

const reverseTunnelSelectCols = `
	id, name, entry_machine_id, target_machine_id, transport, entry_listen_endpoint,
	entry_bind_addr, entry_local_port, target_inbound_id, certificate_id, protocols,
	tls_fingerprint, congestion_control, up_mbps, down_mbps, obfs_type,
	secret_enc, status, latency_ms, last_connected_at,
	enabled, created_at, updated_at`

func scanReverseTunnel(sc scanner) (*domain.ReverseTunnel, error) {
	var (
		tun        domain.ReverseTunnel
		transport  string
		certID     sql.NullString
		protocols  string
		cc         string
		obfsType   string
		lastConnNs sql.NullInt64
		enabled    int
		createdNs  int64
		updatedNs  int64
	)
	err := sc.Scan(
		&tun.ID,
		&tun.Name,
		&tun.EntryMachineID,
		&tun.TargetMachineID,
		&transport,
		&tun.EntryListenEndpoint,
		&tun.EntryBindAddr,
		&tun.EntryLocalPort,
		&tun.TargetInboundID,
		&certID,
		&protocols,
		&tun.TLSFingerprint,
		&cc,
		&tun.UpMbps,
		&tun.DownMbps,
		&obfsType,
		&tun.SecretEnc,
		&tun.Status,
		&tun.LatencyMS,
		&lastConnNs,
		&enabled,
		&createdNs,
		&updatedNs,
	)
	if err != nil {
		return nil, err
	}
	tun.Transport = domain.TunnelTransport(transport)
	tun.CertificateID = strPtrFromNull(certID)
	tun.Protocols = domain.TunnelProtocolMode(protocols)
	if tun.Protocols == "" {
		tun.Protocols = domain.TunnelProtocolAuto
	}
	tun.CongestionControl = domain.TunnelCongestionControl(cc)
	if tun.CongestionControl == "" {
		tun.CongestionControl = domain.TunnelCCBBR
	}
	tun.ObfsType = domain.TunnelObfsType(obfsType)
	tun.HasObfsPassword = tun.ObfsType == domain.TunnelObfsSalamander
	tun.LastConnectedAt = nullInt64ToTimePtr(lastConnNs)
	tun.Enabled = intToBool(enabled)
	tun.CreatedAt = int64ToTime(createdNs)
	tun.UpdatedAt = int64ToTime(updatedNs)
	return &tun, nil
}

func (s *Store) CreateReverseTunnel(ctx context.Context, tun *domain.ReverseTunnel) error {
	if tun == nil || strings.TrimSpace(tun.Name) == "" || tun.EntryMachineID == "" ||
		tun.TargetMachineID == "" || tun.TargetInboundID == "" ||
		tun.EntryLocalPort < 0 || tun.EntryLocalPort > 65535 {
		return fmt.Errorf("%w: invalid reverse tunnel fields", domain.ErrInvalidInput)
	}
	if tun.Transport == "" {
		tun.Transport = domain.TunnelTransportWireGuard
	}
	if !tun.Transport.Valid() {
		return fmt.Errorf("%w: invalid tunnel transport %q", domain.ErrInvalidInput, tun.Transport)
	}
	if tun.Protocols == "" {
		tun.Protocols = domain.TunnelProtocolAuto
	}
	if !tun.Protocols.Valid() {
		return fmt.Errorf("%w: invalid tunnel protocols %q", domain.ErrInvalidInput, tun.Protocols)
	}
	if tun.CongestionControl == "" {
		tun.CongestionControl = domain.TunnelCCBBR
	}
	if !tun.CongestionControl.Valid() {
		return fmt.Errorf("%w: invalid tunnel congestion_control %q", domain.ErrInvalidInput, tun.CongestionControl)
	}
	if !tun.ObfsType.Valid() {
		return fmt.Errorf("%w: invalid tunnel obfs_type %q", domain.ErrInvalidInput, tun.ObfsType)
	}
	if tun.UpMbps < 0 || tun.DownMbps < 0 {
		return fmt.Errorf("%w: tunnel bandwidth mbps must be non-negative", domain.ErrInvalidInput)
	}
	if tun.Status == "" {
		tun.Status = "pending"
	}
	if tun.ID == "" {
		tun.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if tun.CreatedAt.IsZero() {
		tun.CreatedAt = now
	}
	if tun.UpdatedAt.IsZero() {
		tun.UpdatedAt = now
	}

	const q = `
		INSERT INTO reverse_tunnels (
			id, name, entry_machine_id, target_machine_id, transport, entry_listen_endpoint,
			entry_bind_addr, entry_local_port, target_inbound_id, certificate_id, protocols,
			tls_fingerprint, congestion_control, up_mbps, down_mbps, obfs_type,
			secret_enc, status, latency_ms, last_connected_at, enabled,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.writeDB.ExecContext(
		ctx, q,
		tun.ID,
		tun.Name,
		tun.EntryMachineID,
		tun.TargetMachineID,
		string(tun.Transport),
		tun.EntryListenEndpoint,
		tun.EntryBindAddr,
		tun.EntryLocalPort,
		tun.TargetInboundID,
		nullStrFromPtr(tun.CertificateID),
		string(tun.Protocols),
		tun.TLSFingerprint,
		string(tun.CongestionControl),
		tun.UpMbps,
		tun.DownMbps,
		string(tun.ObfsType),
		tun.SecretEnc,
		tun.Status,
		tun.LatencyMS,
		nullTimeToInt64(tun.LastConnectedAt),
		boolToInt(tun.Enabled),
		toUnixNano(tun.CreatedAt),
		toUnixNano(tun.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetReverseTunnel(ctx context.Context, id string) (*domain.ReverseTunnel, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: reverse tunnel id is required", domain.ErrInvalidInput)
	}
	tun, err := scanReverseTunnel(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+reverseTunnelSelectCols+` FROM reverse_tunnels WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return tun, nil
}

func (s *Store) ListReverseTunnelsByMachine(ctx context.Context, machineID string) ([]domain.ReverseTunnel, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+reverseTunnelSelectCols+` FROM reverse_tunnels WHERE entry_machine_id = ? OR target_machine_id = ? ORDER BY created_at ASC, id ASC`,
		machineID,
		machineID,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.ReverseTunnel{}
	for rows.Next() {
		tun, err := scanReverseTunnel(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *tun)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) ListReverseTunnels(ctx context.Context) ([]domain.ReverseTunnel, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+reverseTunnelSelectCols+` FROM reverse_tunnels ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.ReverseTunnel{}
	for rows.Next() {
		tun, err := scanReverseTunnel(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *tun)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdateReverseTunnel(ctx context.Context, tun *domain.ReverseTunnel) error {
	if tun == nil || tun.ID == "" || strings.TrimSpace(tun.Name) == "" || tun.EntryMachineID == "" ||
		tun.TargetMachineID == "" || tun.TargetInboundID == "" || !tun.Transport.Valid() ||
		tun.EntryLocalPort < 0 || tun.EntryLocalPort > 65535 {
		return fmt.Errorf("%w: invalid reverse tunnel update fields", domain.ErrInvalidInput)
	}
	if tun.Protocols == "" {
		tun.Protocols = domain.TunnelProtocolAuto
	}
	if !tun.Protocols.Valid() {
		return fmt.Errorf("%w: invalid tunnel protocols %q", domain.ErrInvalidInput, tun.Protocols)
	}
	if tun.CongestionControl == "" {
		tun.CongestionControl = domain.TunnelCCBBR
	}
	if !tun.CongestionControl.Valid() {
		return fmt.Errorf("%w: invalid tunnel congestion_control %q", domain.ErrInvalidInput, tun.CongestionControl)
	}
	if !tun.ObfsType.Valid() {
		return fmt.Errorf("%w: invalid tunnel obfs_type %q", domain.ErrInvalidInput, tun.ObfsType)
	}
	if tun.UpMbps < 0 || tun.DownMbps < 0 {
		return fmt.Errorf("%w: tunnel bandwidth mbps must be non-negative", domain.ErrInvalidInput)
	}
	tun.UpdatedAt = time.Now().UTC()

	const q = `
		UPDATE reverse_tunnels SET
			name = ?, entry_machine_id = ?, target_machine_id = ?, transport = ?,
			entry_listen_endpoint = ?, entry_bind_addr = ?, entry_local_port = ?, target_inbound_id = ?,
			certificate_id = ?, protocols = ?, tls_fingerprint = ?,
			congestion_control = ?, up_mbps = ?, down_mbps = ?, obfs_type = ?,
			secret_enc = ?, status = ?, latency_ms = ?, last_connected_at = ?,
			enabled = ?, updated_at = ?
		WHERE id = ?`
	res, err := s.writeDB.ExecContext(
		ctx, q,
		tun.Name,
		tun.EntryMachineID,
		tun.TargetMachineID,
		string(tun.Transport),
		tun.EntryListenEndpoint,
		tun.EntryBindAddr,
		tun.EntryLocalPort,
		tun.TargetInboundID,
		nullStrFromPtr(tun.CertificateID),
		string(tun.Protocols),
		tun.TLSFingerprint,
		string(tun.CongestionControl),
		tun.UpMbps,
		tun.DownMbps,
		string(tun.ObfsType),
		tun.SecretEnc,
		tun.Status,
		tun.LatencyMS,
		nullTimeToInt64(tun.LastConnectedAt),
		boolToInt(tun.Enabled),
		toUnixNano(tun.UpdatedAt),
		tun.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) UpdateReverseTunnelStatus(ctx context.Context, id, status string, latencyMS int, lastConnectedAt *time.Time) error {
	id = strings.TrimSpace(id)
	status = strings.TrimSpace(status)
	if id == "" || status == "" {
		return fmt.Errorf("%w: reverse tunnel id and status are required", domain.ErrInvalidInput)
	}
	if latencyMS < 0 {
		latencyMS = 0
	}
	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE reverse_tunnels
		 SET status = ?,
		     latency_ms = ?,
		     last_connected_at = COALESCE(?, last_connected_at),
		     updated_at = ?
		 WHERE id = ?`,
		status,
		latencyMS,
		nullTimeToInt64(lastConnectedAt),
		toUnixNano(time.Now().UTC()),
		id,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteReverseTunnel(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: reverse tunnel id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM reverse_tunnels WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

// --- Nodes & UserGroups ---

const nodeSelectCols = `
	id, name, inbound_id, entry_machine_id, server_addr, server_port, sni, host_header,
	tls_enabled, rate, sort_order, tags, extra_params_json, visible, created_at, updated_at, outbound_tag`

func scanNode(sc scanner) (*domain.Node, error) {
	var (
		n         domain.Node
		entryID   sql.NullString
		tlsInt    int
		tagsJSON  string
		visible   int
		createdNs int64
		updatedNs int64
	)
	err := sc.Scan(
		&n.ID,
		&n.Name,
		&n.InboundID,
		&entryID,
		&n.ServerAddr,
		&n.ServerPort,
		&n.SNI,
		&n.HostHeader,
		&tlsInt,
		&n.Rate,
		&n.SortOrder,
		&tagsJSON,
		&n.ExtraParamsJSON,
		&visible,
		&createdNs,
		&updatedNs,
		&n.OutboundTag,
	)
	if err != nil {
		return nil, err
	}
	tags, err := unmarshalStringSlice(tagsJSON)
	if err != nil {
		return nil, err
	}
	n.EntryMachineID = strPtrFromNull(entryID)
	n.TLSEnabled = intToBool(tlsInt)
	n.Tags = tags
	n.Visible = intToBool(visible)
	n.CreatedAt = int64ToTime(createdNs)
	n.UpdatedAt = int64ToTime(updatedNs)
	return &n, nil
}

func (s *Store) CreateNode(ctx context.Context, n *domain.Node) error {
	if n == nil || strings.TrimSpace(n.Name) == "" || n.InboundID == "" ||
		strings.TrimSpace(n.ServerAddr) == "" || n.ServerPort <= 0 || n.ServerPort > 65535 || n.Rate < 0 {
		return fmt.Errorf("%w: invalid node fields", domain.ErrInvalidInput)
	}
	tagsJSON, err := marshalStringSlice(n.Tags)
	if err != nil {
		return err
	}
	if n.Tags == nil {
		n.Tags = []string{}
	}
	if n.ID == "" {
		n.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if n.CreatedAt.IsZero() {
		n.CreatedAt = now
	}
	if n.UpdatedAt.IsZero() {
		n.UpdatedAt = now
	}

	const q = `
		INSERT INTO nodes (
			id, name, inbound_id, entry_machine_id, server_addr, server_port, sni, host_header,
			tls_enabled, rate, sort_order, tags, extra_params_json, visible, created_at, updated_at, outbound_tag
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return translateErr(err, false)
	}
	defer tx.Rollback()
	if err := validateNodeOutboundTx(ctx, tx, n, ""); err != nil {
		return err
	}
	_, err = tx.ExecContext(
		ctx, q,
		n.ID,
		n.Name,
		n.InboundID,
		nullStrFromPtr(n.EntryMachineID),
		n.ServerAddr,
		n.ServerPort,
		n.SNI,
		n.HostHeader,
		boolToInt(n.TLSEnabled),
		n.Rate,
		n.SortOrder,
		tagsJSON,
		n.ExtraParamsJSON,
		boolToInt(n.Visible),
		toUnixNano(n.CreatedAt),
		toUnixNano(n.UpdatedAt),
		n.OutboundTag,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return translateErr(tx.Commit(), false)
}

func (s *Store) GetNode(ctx context.Context, id string) (*domain.Node, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: node id is required", domain.ErrInvalidInput)
	}
	n, err := scanNode(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+nodeSelectCols+` FROM nodes WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return n, nil
}

func (s *Store) ListNodes(ctx context.Context) ([]domain.Node, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+nodeSelectCols+` FROM nodes ORDER BY sort_order ASC, created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	return collectNodes(rows)
}

func (s *Store) ListOutboundNodesForInbound(ctx context.Context, inboundID string) ([]domain.Node, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT `+nodeSelectCols+`
		FROM nodes WHERE inbound_id = ? AND outbound_tag <> '' ORDER BY id`, inboundID)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()
	return collectNodes(rows)
}

func collectNodes(rows *sql.Rows) ([]domain.Node, error) {
	out := []domain.Node{}
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *n)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdateNode(ctx context.Context, n *domain.Node) error {
	if n == nil || n.ID == "" || strings.TrimSpace(n.Name) == "" || n.InboundID == "" ||
		strings.TrimSpace(n.ServerAddr) == "" || n.ServerPort <= 0 || n.ServerPort > 65535 || n.Rate < 0 {
		return fmt.Errorf("%w: invalid node update fields", domain.ErrInvalidInput)
	}
	tagsJSON, err := marshalStringSlice(n.Tags)
	if err != nil {
		return err
	}
	if n.Tags == nil {
		n.Tags = []string{}
	}
	n.UpdatedAt = time.Now().UTC()

	const q = `
		UPDATE nodes SET
			name = ?, inbound_id = ?, entry_machine_id = ?, server_addr = ?, server_port = ?,
			sni = ?, host_header = ?, tls_enabled = ?, rate = ?, sort_order = ?, tags = ?,
			extra_params_json = ?, visible = ?, updated_at = ?, outbound_tag = ?
		WHERE id = ?`
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return translateErr(err, false)
	}
	defer tx.Rollback()
	var previousInboundID, previousTag string
	if err := tx.QueryRowContext(ctx, `SELECT inbound_id, outbound_tag FROM nodes WHERE id = ?`, n.ID).Scan(&previousInboundID, &previousTag); err != nil {
		return translateErr(err, false)
	}
	if previousInboundID != n.InboundID {
		previousTag = ""
	}
	if err := validateNodeOutboundTx(ctx, tx, n, previousTag); err != nil {
		return err
	}
	res, err := tx.ExecContext(
		ctx, q,
		n.Name,
		n.InboundID,
		nullStrFromPtr(n.EntryMachineID),
		n.ServerAddr,
		n.ServerPort,
		n.SNI,
		n.HostHeader,
		boolToInt(n.TLSEnabled),
		n.Rate,
		n.SortOrder,
		tagsJSON,
		n.ExtraParamsJSON,
		boolToInt(n.Visible),
		toUnixNano(n.UpdatedAt),
		n.OutboundTag,
		n.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	if err := checkRowsAffected(res); err != nil {
		return err
	}
	return translateErr(tx.Commit(), false)
}

func validateNodeOutboundTx(ctx context.Context, tx *sql.Tx, n *domain.Node, previousTag string) error {
	var machineID string
	var protocol domain.InboundProtocol
	if err := tx.QueryRowContext(ctx, `SELECT machine_id, protocol FROM inbounds WHERE id = ?`, n.InboundID).Scan(&machineID, &protocol); err != nil {
		return translateErr(err, false)
	}
	n.OutboundTag = strings.TrimSpace(n.OutboundTag)
	withOutbound := n.OutboundTag != ""
	if withOutbound && (protocol != domain.ProtocolHysteria2 || strings.Contains(n.ID, "::")) {
		return fmt.Errorf("%w: only HY2 nodes with valid IDs can select an outbound", domain.ErrInvalidInput)
	}
	var conflict bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes
		WHERE inbound_id = ? AND id <> ? AND (outbound_tag <> '') <> ?)`, n.InboundID, n.ID, withOutbound).Scan(&conflict); err != nil {
		return translateErr(err, false)
	}
	if conflict {
		return fmt.Errorf("%w: 同一 HY2 入站下的节点必须全部选择出口，或全部留空", domain.ErrInvalidInput)
	}
	if !withOutbound || n.OutboundTag == domain.HY2BuiltinDirect || n.OutboundTag == previousTag {
		return nil
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM outbounds WHERE machine_id = ? AND tag = ?)`, machineID, n.OutboundTag).Scan(&exists); err != nil {
		return translateErr(err, false)
	}
	if !exists {
		return fmt.Errorf("%w: 出口必须属于该入站所在的机器", domain.ErrInvalidInput)
	}
	return nil
}

func (s *Store) DeleteNode(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: node id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

const userGroupSelectCols = `
	id, name, default_traffic_limit_bytes, reset_strategy, speed_limit_mbps,
	device_limit, remark, created_at, updated_at`

func scanUserGroup(sc scanner) (*domain.UserGroup, error) {
	var (
		g             domain.UserGroup
		resetStrategy string
		createdNs     int64
		updatedNs     int64
	)
	err := sc.Scan(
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
		return nil, err
	}
	g.ResetStrategy = domain.ResetStrategy(resetStrategy)
	g.CreatedAt = int64ToTime(createdNs)
	g.UpdatedAt = int64ToTime(updatedNs)
	return &g, nil
}

func (s *Store) CreateUserGroup(ctx context.Context, g *domain.UserGroup) error {
	if g == nil || strings.TrimSpace(g.Name) == "" {
		return fmt.Errorf("%w: user group name is required", domain.ErrInvalidInput)
	}
	if g.ResetStrategy == "" {
		g.ResetStrategy = domain.ResetStrategyNone
	}
	if !g.ResetStrategy.Valid() {
		return fmt.Errorf("%w: invalid reset_strategy %q", domain.ErrInvalidInput, g.ResetStrategy)
	}
	if g.DefaultTrafficLimitBytes < 0 || g.SpeedLimitMbps < 0 || g.DeviceLimit < 0 {
		return fmt.Errorf("%w: group limits must be non-negative", domain.ErrInvalidInput)
	}
	if g.ID == "" {
		g.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	if g.UpdatedAt.IsZero() {
		g.UpdatedAt = now
	}

	const q = `
		INSERT INTO user_groups (
			id, name, default_traffic_limit_bytes, reset_strategy, speed_limit_mbps,
			device_limit, remark, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.writeDB.ExecContext(
		ctx, q,
		g.ID,
		g.Name,
		g.DefaultTrafficLimitBytes,
		string(g.ResetStrategy),
		g.SpeedLimitMbps,
		g.DeviceLimit,
		g.Remark,
		toUnixNano(g.CreatedAt),
		toUnixNano(g.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetUserGroup(ctx context.Context, id string) (*domain.UserGroup, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: user group id is required", domain.ErrInvalidInput)
	}
	g, err := scanUserGroup(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+userGroupSelectCols+` FROM user_groups WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return g, nil
}

func (s *Store) ListUserGroups(ctx context.Context) ([]domain.UserGroup, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+userGroupSelectCols+` FROM user_groups ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.UserGroup{}
	for rows.Next() {
		g, err := scanUserGroup(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *g)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdateUserGroup(ctx context.Context, g *domain.UserGroup) error {
	if g == nil || g.ID == "" || strings.TrimSpace(g.Name) == "" {
		return fmt.Errorf("%w: user group id and name are required", domain.ErrInvalidInput)
	}
	if g.ResetStrategy == "" {
		g.ResetStrategy = domain.ResetStrategyNone
	}
	if !g.ResetStrategy.Valid() {
		return fmt.Errorf("%w: invalid reset_strategy %q", domain.ErrInvalidInput, g.ResetStrategy)
	}
	if g.DefaultTrafficLimitBytes < 0 || g.SpeedLimitMbps < 0 || g.DeviceLimit < 0 {
		return fmt.Errorf("%w: group limits must be non-negative", domain.ErrInvalidInput)
	}
	g.UpdatedAt = time.Now().UTC()

	const q = `
		UPDATE user_groups SET
			name = ?, default_traffic_limit_bytes = ?, reset_strategy = ?,
			speed_limit_mbps = ?, device_limit = ?, remark = ?, updated_at = ?
		WHERE id = ?`
	res, err := s.writeDB.ExecContext(
		ctx, q,
		g.Name,
		g.DefaultTrafficLimitBytes,
		string(g.ResetStrategy),
		g.SpeedLimitMbps,
		g.DeviceLimit,
		g.Remark,
		toUnixNano(g.UpdatedAt),
		g.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteUserGroup(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: user group id is required", domain.ErrInvalidInput)
	}
	if id == domain.PendingPlanGroupID {
		return fmt.Errorf("%w: cannot delete system pending-plan group", domain.ErrForbidden)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM user_groups WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

func (s *Store) SetGroupNodes(ctx context.Context, groupID string, nodeIDs []string) error {
	if groupID == "" {
		return fmt.Errorf("%w: group id is required", domain.ErrInvalidInput)
	}
	if groupID == domain.PendingPlanGroupID && len(nodeIDs) > 0 {
		return fmt.Errorf("%w: cannot bind nodes to system pending-plan group", domain.ErrForbidden)
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin SetGroupNodes tx: %w", err)
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM user_groups WHERE id = ?`, groupID).Scan(&exists); err != nil {
		return translateErr(err, false)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM group_nodes WHERE group_id = ?`, groupID); err != nil {
		return translateErr(err, false)
	}

	seen := make(map[string]struct{}, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		if nodeID == "" {
			return fmt.Errorf("%w: empty node id in SetGroupNodes", domain.ErrInvalidInput)
		}
		if _, dup := seen[nodeID]; dup {
			continue
		}
		seen[nodeID] = struct{}{}
		if _, err := tx.ExecContext(ctx, `INSERT INTO group_nodes (group_id, node_id) VALUES (?, ?)`, groupID, nodeID); err != nil {
			return translateErr(err, false)
		}
	}

	if err := tx.Commit(); err != nil {
		return translateErr(err, false)
	}
	return nil
}

func (s *Store) ListNodesForGroup(ctx context.Context, groupID string) ([]domain.Node, error) {
	const q = `
		SELECT n.id, n.name, n.inbound_id, n.entry_machine_id, n.server_addr, n.server_port,
		       n.sni, n.host_header, n.tls_enabled, n.rate, n.sort_order, n.tags,
		       n.extra_params_json, n.visible, n.created_at, n.updated_at, n.outbound_tag
		FROM nodes n
		INNER JOIN group_nodes gn ON gn.node_id = n.id
		WHERE gn.group_id = ?
		ORDER BY n.sort_order ASC, n.created_at ASC, n.id ASC`
	rows, err := s.readDB.QueryContext(ctx, q, groupID)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	return collectNodes(rows)
}

func (s *Store) ListNodesForUser(ctx context.Context, userID string) ([]domain.Node, error) {
	const q = `
		SELECT n.id, n.name, n.inbound_id, n.entry_machine_id, n.server_addr, n.server_port,
		       n.sni, n.host_header, n.tls_enabled, n.rate, n.sort_order, n.tags,
		       n.extra_params_json, n.visible, n.created_at, n.updated_at, n.outbound_tag
		FROM nodes n
		INNER JOIN group_nodes gn ON gn.node_id = n.id
		INNER JOIN users u ON u.group_id = gn.group_id
		WHERE u.id = ?
		ORDER BY n.sort_order ASC, n.created_at ASC, n.id ASC`
	rows, err := s.readDB.QueryContext(ctx, q, userID)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	return collectNodes(rows)
}

// --- Users ---

const userSelectCols = `
	id, username, email, password_hash, role, group_id, plan_id, uuid, sub_token,
	traffic_used_up, traffic_used_down, traffic_limit_bytes,
	reset_strategy, reset_day, next_traffic_reset_at, last_traffic_reset_at,
	expired_at, expiry_synced_at, banned, created_at, updated_at`

const userSelectColsAliased = `
	u.id, u.username, u.email, u.password_hash, u.role, u.group_id, u.plan_id, u.uuid, u.sub_token,
	u.traffic_used_up, u.traffic_used_down, u.traffic_limit_bytes,
	u.reset_strategy, u.reset_day, u.next_traffic_reset_at, u.last_traffic_reset_at,
	u.expired_at, u.expiry_synced_at, u.banned, u.created_at, u.updated_at`

func scanUser(sc scanner) (*domain.User, error) {
	var (
		u             domain.User
		role          string
		planID        sql.NullString
		resetStrategy string
		nextResetNs   sql.NullInt64
		lastResetNs   sql.NullInt64
		expNs         sql.NullInt64
		expSyncedNs   sql.NullInt64
		banned        int
		createdNs     int64
		updatedNs     int64
	)
	err := sc.Scan(
		&u.ID,
		&u.Username,
		&u.Email,
		&u.PasswordHash,
		&role,
		&u.GroupID,
		&planID,
		&u.UUID,
		&u.SubToken,
		&u.TrafficUsedUp,
		&u.TrafficUsedDown,
		&u.TrafficLimitBytes,
		&resetStrategy,
		&u.ResetDay,
		&nextResetNs,
		&lastResetNs,
		&expNs,
		&expSyncedNs,
		&banned,
		&createdNs,
		&updatedNs,
	)
	if err != nil {
		return nil, err
	}
	u.Role = domain.UserRole(role)
	u.PlanID = strPtrFromNull(planID)
	if resetStrategy == "" {
		u.ResetStrategy = domain.ResetStrategyNone
	} else {
		u.ResetStrategy = domain.ResetStrategy(resetStrategy)
	}
	u.NextTrafficResetAt = nullInt64ToTimePtr(nextResetNs)
	u.LastTrafficResetAt = nullInt64ToTimePtr(lastResetNs)
	u.ExpiredAt = nullInt64ToTimePtr(expNs)
	u.ExpirySyncedAt = nullInt64ToTimePtr(expSyncedNs)
	u.Banned = intToBool(banned)
	u.CreatedAt = int64ToTime(createdNs)
	u.UpdatedAt = int64ToTime(updatedNs)
	return &u, nil
}

func validateUserResetFields(u *domain.User) error {
	if u.ResetStrategy == "" {
		u.ResetStrategy = domain.ResetStrategyNone
	}
	if !u.ResetStrategy.Valid() {
		return fmt.Errorf("%w: invalid reset_strategy %q", domain.ErrInvalidInput, u.ResetStrategy)
	}
	if u.ResetDay < 0 || u.ResetDay > 31 {
		return fmt.Errorf("%w: reset_day must be between 0 and 31", domain.ErrInvalidInput)
	}
	if u.ResetStrategy == domain.ResetStrategyFixedDay && (u.ResetDay < 1 || u.ResetDay > 31) {
		return fmt.Errorf("%w: fixed_day reset_strategy requires reset_day between 1 and 31", domain.ErrInvalidInput)
	}
	return nil
}

func (s *Store) CreateUser(ctx context.Context, u *domain.User) error {
	if u == nil || strings.TrimSpace(u.Username) == "" || u.GroupID == "" {
		return fmt.Errorf("%w: username and group_id are required", domain.ErrInvalidInput)
	}
	if u.ID == "" {
		u.ID = uuid.NewString()
	}
	if u.UUID == "" {
		u.UUID = uuid.NewString()
	}
	if u.SubToken == "" {
		tok, err := crypto.RandomToken(16)
		if err != nil {
			return fmt.Errorf("sqlite: generate user sub_token: %w", err)
		}
		u.SubToken = tok
	}
	if u.Role == "" {
		u.Role = domain.UserRoleMember
	}
	if !u.Role.Valid() {
		return fmt.Errorf("%w: invalid user role %q", domain.ErrInvalidInput, u.Role)
	}
	if err := validateUserResetFields(u); err != nil {
		return err
	}
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = now
	}

	const q = `
		INSERT INTO users (
			id, username, email, password_hash, role, group_id, plan_id, uuid, sub_token,
			traffic_used_up, traffic_used_down, traffic_limit_bytes,
			reset_strategy, reset_day, next_traffic_reset_at, last_traffic_reset_at,
			expired_at, expiry_synced_at, banned, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.writeDB.ExecContext(
		ctx, q,
		u.ID,
		u.Username,
		u.Email,
		u.PasswordHash,
		string(u.Role),
		u.GroupID,
		nullStrFromPtr(u.PlanID),
		u.UUID,
		u.SubToken,
		u.TrafficUsedUp,
		u.TrafficUsedDown,
		u.TrafficLimitBytes,
		string(u.ResetStrategy),
		u.ResetDay,
		nullTimeToInt64(u.NextTrafficResetAt),
		nullTimeToInt64(u.LastTrafficResetAt),
		nullTimeToInt64(u.ExpiredAt),
		nullTimeToInt64(u.ExpirySyncedAt),
		boolToInt(u.Banned),
		toUnixNano(u.CreatedAt),
		toUnixNano(u.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetUser(ctx context.Context, id string) (*domain.User, error) {
	if id == "" {
		return nil, fmt.Errorf("%w: user id is required", domain.ErrInvalidInput)
	}
	u, err := scanUser(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+userSelectCols+` FROM users WHERE id = ?`,
		id,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return u, nil
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*domain.User, error) {
	if username == "" {
		return nil, fmt.Errorf("%w: username is required", domain.ErrInvalidInput)
	}
	u, err := scanUser(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+userSelectCols+` FROM users WHERE username = ?`,
		username,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return u, nil
}

// GetUserBySubToken resolves either users.sub_token or an unrevoked subscription_tokens record.
// It intentionally does not filter banned/expired/over-quota users so callers can return 403.
func (s *Store) GetUserBySubToken(ctx context.Context, token string) (*domain.User, error) {
	if token == "" {
		return nil, fmt.Errorf("%w: subscription token is required", domain.ErrInvalidInput)
	}
	u, err := scanUser(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+userSelectCols+` FROM users WHERE sub_token = ?`,
		token,
	))
	if err == nil {
		return u, nil
	}
	if err != sql.ErrNoRows {
		return nil, translateErr(err, false)
	}

	tokenHash := crypto.HashToken(token)
	const qTok = `
		SELECT ` + userSelectColsAliased + `
		FROM users u
		INNER JOIN subscription_tokens st ON st.user_id = u.id
		WHERE st.token_hash = ? AND st.revoked_at IS NULL`
	u, err = scanUser(s.readDB.QueryRowContext(ctx, qTok, tokenHash))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return u, nil
}

func (s *Store) GetUserByUUID(ctx context.Context, userUUID string) (*domain.User, error) {
	if userUUID == "" {
		return nil, fmt.Errorf("%w: user uuid is required", domain.ErrInvalidInput)
	}
	u, err := scanUser(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+userSelectCols+` FROM users WHERE uuid = ?`,
		userUUID,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return u, nil
}

func (s *Store) ListUsers(ctx context.Context) ([]domain.User, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+userSelectCols+` FROM users ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	return collectUsers(rows)
}

func collectUsers(rows *sql.Rows) ([]domain.User, error) {
	out := []domain.User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *u)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) UpdateUser(ctx context.Context, u *domain.User) error {
	if u == nil || u.ID == "" || strings.TrimSpace(u.Username) == "" || u.GroupID == "" || u.UUID == "" || u.SubToken == "" {
		return fmt.Errorf("%w: invalid user update fields", domain.ErrInvalidInput)
	}
	if u.Role == "" {
		u.Role = domain.UserRoleMember
	}
	if !u.Role.Valid() {
		return fmt.Errorf("%w: invalid user role %q", domain.ErrInvalidInput, u.Role)
	}
	if err := validateUserResetFields(u); err != nil {
		return err
	}
	now := time.Now().UTC()
	if u.ExpiredAt == nil || u.ExpiredAt.After(now) {
		u.ExpirySyncedAt = nil
	}
	u.UpdatedAt = now

	const q = `
		UPDATE users SET
			username = ?, email = ?, password_hash = ?, role = ?, group_id = ?, plan_id = ?, uuid = ?,
			sub_token = ?, traffic_used_up = ?, traffic_used_down = ?, traffic_limit_bytes = ?,
			reset_strategy = ?, reset_day = ?, next_traffic_reset_at = ?, last_traffic_reset_at = ?,
			expired_at = ?, expiry_synced_at = ?, banned = ?, updated_at = ?
		WHERE id = ?`
	res, err := s.writeDB.ExecContext(
		ctx, q,
		u.Username,
		u.Email,
		u.PasswordHash,
		string(u.Role),
		u.GroupID,
		nullStrFromPtr(u.PlanID),
		u.UUID,
		u.SubToken,
		u.TrafficUsedUp,
		u.TrafficUsedDown,
		u.TrafficLimitBytes,
		string(u.ResetStrategy),
		u.ResetDay,
		nullTimeToInt64(u.NextTrafficResetAt),
		nullTimeToInt64(u.LastTrafficResetAt),
		nullTimeToInt64(u.ExpiredAt),
		nullTimeToInt64(u.ExpirySyncedAt),
		boolToInt(u.Banned),
		toUnixNano(u.UpdatedAt),
		u.ID,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	if id == "" {
		return fmt.Errorf("%w: user id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

func (s *Store) ListActiveUsersForInbound(ctx context.Context, inboundID string, now time.Time) ([]domain.User, error) {
	if inboundID == "" {
		return nil, fmt.Errorf("%w: inbound id is required", domain.ErrInvalidInput)
	}
	nowNs := clampUnixNanoTime(now).UnixNano()
	const q = `
		SELECT ` + userSelectColsAliased + `
		FROM users u
		WHERE u.banned = 0
		  AND u.group_id != ?
		  AND (u.expired_at IS NULL OR u.expired_at > ?)
		  AND (u.traffic_limit_bytes <= 0 OR (
		      MAX(0, u.traffic_used_up) < u.traffic_limit_bytes
		      AND MAX(0, u.traffic_used_down) < (u.traffic_limit_bytes - MAX(0, u.traffic_used_up))
		  ))
		  AND EXISTS (
		      SELECT 1
		      FROM group_nodes gn
		      INNER JOIN nodes n ON n.id = gn.node_id
		      WHERE gn.group_id = u.group_id
		        AND n.inbound_id = ?
		  )
		ORDER BY u.created_at ASC, u.id ASC`
	rows, err := s.readDB.QueryContext(ctx, q, domain.PendingPlanGroupID, nowNs, inboundID)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	return collectUsers(rows)
}

// --- SubscriptionTokens ---

const subTokenSelectCols = `
	id, user_id, token_hash, name, client_hint, last_used_at, revoked_at, created_at`

func scanSubscriptionToken(sc scanner) (*domain.SubscriptionToken, error) {
	var (
		tok       domain.SubscriptionToken
		lastUsed  sql.NullInt64
		revokedAt sql.NullInt64
		createdNs int64
	)
	err := sc.Scan(
		&tok.ID,
		&tok.UserID,
		&tok.TokenHash,
		&tok.Name,
		&tok.ClientHint,
		&lastUsed,
		&revokedAt,
		&createdNs,
	)
	if err != nil {
		return nil, err
	}
	tok.LastUsedAt = nullInt64ToTimePtr(lastUsed)
	tok.RevokedAt = nullInt64ToTimePtr(revokedAt)
	tok.CreatedAt = int64ToTime(createdNs)
	return &tok, nil
}

func (s *Store) CreateSubscriptionToken(ctx context.Context, tok *domain.SubscriptionToken) error {
	if tok == nil || tok.UserID == "" || strings.TrimSpace(tok.TokenHash) == "" {
		return fmt.Errorf("%w: user_id and token_hash are required", domain.ErrInvalidInput)
	}
	if tok.ID == "" {
		tok.ID = uuid.NewString()
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}

	const q = `
		INSERT INTO subscription_tokens (
			id, user_id, token_hash, name, client_hint, last_used_at, revoked_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.writeDB.ExecContext(
		ctx, q,
		tok.ID,
		tok.UserID,
		tok.TokenHash,
		tok.Name,
		tok.ClientHint,
		nullTimeToInt64(tok.LastUsedAt),
		nullTimeToInt64(tok.RevokedAt),
		toUnixNano(tok.CreatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetSubscriptionTokenByHash(ctx context.Context, tokenHash string) (*domain.SubscriptionToken, error) {
	if tokenHash == "" {
		return nil, fmt.Errorf("%w: token hash is required", domain.ErrInvalidInput)
	}
	tok, err := scanSubscriptionToken(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+subTokenSelectCols+` FROM subscription_tokens WHERE token_hash = ?`,
		tokenHash,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return tok, nil
}

func (s *Store) ListSubscriptionTokensByUser(ctx context.Context, userID string) ([]domain.SubscriptionToken, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+subTokenSelectCols+` FROM subscription_tokens WHERE user_id = ? ORDER BY created_at ASC, id ASC`,
		userID,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.SubscriptionToken{}
	for rows.Next() {
		tok, err := scanSubscriptionToken(rows)
		if err != nil {
			return nil, translateErr(err, false)
		}
		out = append(out, *tok)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func (s *Store) TouchSubscriptionToken(ctx context.Context, id string, usedAt time.Time) error {
	if id == "" {
		return fmt.Errorf("%w: subscription token id is required", domain.ErrInvalidInput)
	}
	if usedAt.IsZero() {
		usedAt = time.Now().UTC()
	}
	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE subscription_tokens SET last_used_at = ? WHERE id = ?`,
		toUnixNano(usedAt),
		id,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

func (s *Store) RevokeSubscriptionToken(ctx context.Context, id string, revokedAt time.Time) error {
	if id == "" {
		return fmt.Errorf("%w: subscription token id is required", domain.ErrInvalidInput)
	}
	if revokedAt.IsZero() {
		revokedAt = time.Now().UTC()
	}
	res, err := s.writeDB.ExecContext(
		ctx,
		`UPDATE subscription_tokens SET revoked_at = ? WHERE id = ?`,
		toUnixNano(revokedAt),
		id,
	)
	if err != nil {
		return translateErr(err, false)
	}
	return checkRowsAffected(res)
}

// --- Traffic ---

func (s *Store) RecordTrafficBatch(ctx context.Context, machineID, reportID string, windowStart, windowEnd int64, records []domain.TrafficUsageRecord) error {
	_, _, err := s.RecordTrafficBatchDetailed(ctx, machineID, reportID, windowStart, windowEnd, records)
	return err
}

// RecordTrafficBatchDetailed persists traffic deltas atomically, deduplicating by reportID,
// and reports whether the batch was newly applied plus any user group IDs where a user
// newly transitioned from active to inactive/over-quota during this batch.
func (s *Store) RecordTrafficBatchDetailed(ctx context.Context, machineID, reportID string, windowStart, windowEnd int64, records []domain.TrafficUsageRecord) (bool, []string, error) {
	applied, newlyInactiveGroups, _, err := s.RecordTrafficBatchWithUsers(ctx, machineID, reportID, windowStart, windowEnd, records)
	return applied, newlyInactiveGroups, err
}

// RecordTrafficBatchWithUsers persists traffic deltas atomically, deduplicating by reportID,
// and reports whether the batch was newly applied, any user group IDs affected by quota
// exhaustion, and the specific users that transitioned from active to inactive/over-quota.
func (s *Store) RecordTrafficBatchWithUsers(ctx context.Context, machineID, reportID string, windowStart, windowEnd int64, records []domain.TrafficUsageRecord) (bool, []string, []domain.User, error) {
	if strings.TrimSpace(machineID) == "" || strings.TrimSpace(reportID) == "" {
		return false, nil, nil, fmt.Errorf("%w: machine_id and report_id are required", domain.ErrInvalidInput)
	}
	for i, rec := range records {
		if rec.UpBytes < 0 || rec.DownBytes < 0 {
			return false, nil, nil, fmt.Errorf("%w: negative traffic bytes at record %d", domain.ErrInvalidInput, i)
		}
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return false, nil, nil, fmt.Errorf("sqlite: begin RecordTrafficBatch tx: %w", err)
	}
	defer tx.Rollback()

	var machineExists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM machines WHERE id = ?`, machineID).Scan(&machineExists); err != nil {
		return false, nil, nil, translateErr(err, false)
	}

	now := time.Now().UTC()
	nowNs := now.UnixNano()

	res, err := tx.ExecContext(
		ctx,
		`INSERT INTO traffic_reports (report_id, machine_id, window_start, window_end, record_count, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(report_id) DO NOTHING`,
		reportID,
		machineID,
		windowStart,
		windowEnd,
		len(records),
		nowNs,
	)
	if err != nil {
		return false, nil, nil, translateErr(err, false)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, nil, nil, err
	}
	if affected == 0 {
		if err := tx.Commit(); err != nil {
			return false, nil, nil, translateErr(err, false)
		}
		return false, nil, nil, nil
	}

	recordedAtNs := nowNs
	if windowEnd > 0 {
		if windowEnd < 1_000_000_000_000 {
			recordedAtNs = time.Unix(windowEnd, 0).UTC().UnixNano()
		} else {
			recordedAtNs = windowEnd
		}
	}

	type trackedUser struct {
		user      domain.User
		wasActive bool
	}
	tracked := make(map[string]*trackedUser)

	for _, rec := range records {
		if rec.UpBytes == 0 && rec.DownBytes == 0 {
			continue
		}
		tu, seen := tracked[rec.UserUUID]
		if !seen {
			u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users WHERE uuid = ?`, rec.UserUUID))
			if err == sql.ErrNoRows {
				tracked[rec.UserUUID] = nil
				continue
			}
			if err != nil {
				return false, nil, nil, translateErr(err, false)
			}
			tu = &trackedUser{
				user:      *u,
				wasActive: u.IsActive(now),
			}
			tracked[rec.UserUUID] = tu
		} else if tu == nil {
			continue
		}

		nodeID, rate, err := resolveNodeAndRateTx(ctx, tx, machineID, rec.InboundTag, tu.user.GroupID)
		if err != nil {
			return false, nil, nil, err
		}

		billedUp := scaleTrafficBytes(rec.UpBytes, rate)
		billedDown := scaleTrafficBytes(rec.DownBytes, rate)

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE users
			 SET traffic_used_up = CASE
			         WHEN traffic_used_up >= 9223372036854775807 THEN 9223372036854775807
			         WHEN traffic_used_up < 0 THEN traffic_used_up + ?
			         WHEN ? >= 9223372036854775807 - traffic_used_up THEN 9223372036854775807
			         ELSE traffic_used_up + ?
			     END,
			     traffic_used_down = CASE
			         WHEN traffic_used_down >= 9223372036854775807 THEN 9223372036854775807
			         WHEN traffic_used_down < 0 THEN traffic_used_down + ?
			         WHEN ? >= 9223372036854775807 - traffic_used_down THEN 9223372036854775807
			         ELSE traffic_used_down + ?
			     END,
			     updated_at = ?
			 WHERE id = ?`,
			billedUp,
			billedUp,
			billedUp,
			billedDown,
			billedDown,
			billedDown,
			nowNs,
			tu.user.ID,
		); err != nil {
			return false, nil, nil, translateErr(err, false)
		}

		tu.user.TrafficUsedUp = saturatingAddSigned(tu.user.TrafficUsedUp, billedUp)
		tu.user.TrafficUsedDown = saturatingAddSigned(tu.user.TrafficUsedDown, billedDown)

		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO traffic_logs (
				id, user_id, node_id, machine_id, upload_bytes, download_bytes, rate_applied, recorded_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			uuid.NewString(),
			tu.user.ID,
			nodeID,
			machineID,
			billedUp,
			billedDown,
			rate,
			recordedAtNs,
		); err != nil {
			return false, nil, nil, translateErr(err, false)
		}
	}

	groupSet := make(map[string]struct{})
	var newlyExhaustedUsers []domain.User
	for _, tu := range tracked {
		if tu == nil || !tu.wasActive {
			continue
		}
		if !tu.user.IsActive(now) {
			tu.user.UpdatedAt = now
			newlyExhaustedUsers = append(newlyExhaustedUsers, tu.user)
			if tu.user.GroupID != "" {
				groupSet[tu.user.GroupID] = struct{}{}
			}
		}
	}
	if len(newlyExhaustedUsers) > 1 {
		sort.Slice(newlyExhaustedUsers, func(i, j int) bool {
			return newlyExhaustedUsers[i].ID < newlyExhaustedUsers[j].ID
		})
	}
	var newlyInactiveGroups []string
	if len(groupSet) > 0 {
		newlyInactiveGroups = make([]string, 0, len(groupSet))
		for gid := range groupSet {
			newlyInactiveGroups = append(newlyInactiveGroups, gid)
		}
		sort.Strings(newlyInactiveGroups)
	}

	if err := tx.Commit(); err != nil {
		return false, nil, nil, translateErr(err, false)
	}
	return true, newlyInactiveGroups, newlyExhaustedUsers, nil
}

func saturatingAddSigned(cur, delta int64) int64 {
	if delta <= 0 {
		return cur
	}
	if cur >= math.MaxInt64 {
		return math.MaxInt64
	}
	if cur < 0 {
		return cur + delta
	}
	if delta >= math.MaxInt64-cur {
		return math.MaxInt64
	}
	return cur + delta
}

func resolveNodeAndRateTx(ctx context.Context, tx *sql.Tx, machineID, inboundTag, groupID string) (sql.NullString, float64, error) {
	var (
		nodeID sql.NullString
		rate   float64
	)
	if tag, id, ok := splitLineScope(inboundTag); ok {
		const lineQuery = `SELECT n.id, n.rate FROM nodes n
			JOIN inbounds i ON i.id = n.inbound_id
			JOIN group_nodes gn ON gn.node_id = n.id
			WHERE i.machine_id = ? AND i.tag = ? AND n.id = ? AND gn.group_id = ?
			  AND i.protocol = 'hysteria2' AND n.outbound_tag <> ''`
		err := tx.QueryRowContext(ctx, lineQuery, machineID, tag, id, groupID).Scan(&nodeID, &rate)
		if err == nil {
			if rate < 0 {
				rate = 1
			}
			return nodeID, rate, nil
		}
		if err != sql.ErrNoRows {
			return sql.NullString{}, 0, translateErr(err, false)
		}
		// Legacy tags can contain ::. Keep looking for the literal tag, never
		// fall back to the other logical nodes of the shared inbound.
	}
	const qGroup = `
		SELECT n.id, n.rate
		FROM inbounds i
		INNER JOIN nodes n ON n.inbound_id = i.id
		INNER JOIN group_nodes gn ON gn.node_id = n.id
		WHERE i.machine_id = ? AND i.tag = ? AND gn.group_id = ?
		ORDER BY n.sort_order ASC, n.created_at ASC, n.id ASC
		LIMIT 1`
	err := tx.QueryRowContext(ctx, qGroup, machineID, inboundTag, groupID).Scan(&nodeID, &rate)
	if err == nil {
		if rate < 0 {
			rate = 1.0
		}
		return nodeID, rate, nil
	}
	if err != sql.ErrNoRows {
		return sql.NullString{}, 0, translateErr(err, false)
	}

	const qFallback = `
		SELECT n.id, n.rate
		FROM inbounds i
		INNER JOIN nodes n ON n.inbound_id = i.id
		WHERE i.machine_id = ? AND i.tag = ?
		ORDER BY n.sort_order ASC, n.created_at ASC, n.id ASC
		LIMIT 1`
	err = tx.QueryRowContext(ctx, qFallback, machineID, inboundTag).Scan(&nodeID, &rate)
	if err == nil {
		if rate < 0 {
			rate = 1.0
		}
		return nodeID, rate, nil
	}
	if err != sql.ErrNoRows {
		return sql.NullString{}, 0, translateErr(err, false)
	}
	return sql.NullString{}, 1.0, nil
}

func splitLineScope(scope string) (tag, id string, ok bool) {
	if i := strings.LastIndex(scope, "::"); i > 0 && i+2 < len(scope) {
		return scope[:i], scope[i+2:], true
	}
	return "", "", false
}

func scaleTrafficBytes(raw int64, rate float64) int64 {
	if raw <= 0 || rate <= 0 {
		return 0
	}
	if rate == 1.0 {
		return raw
	}
	scaled := math.Round(float64(raw) * rate)
	if math.IsNaN(scaled) || scaled <= 0 {
		return 0
	}
	const maxInt64Float = float64(uint64(1) << 63)
	if math.IsInf(scaled, 1) || scaled >= maxInt64Float {
		return math.MaxInt64
	}
	return int64(scaled)
}

func (s *Store) ListTrafficLogs(ctx context.Context, userID string, limit int) ([]domain.TrafficLog, error) {
	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT id, user_id, node_id, machine_id, upload_bytes, download_bytes, rate_applied, recorded_at FROM traffic_logs`)
	if userID != "" {
		query.WriteString(` WHERE user_id = ?`)
		args = append(args, userID)
	}
	query.WriteString(` ORDER BY recorded_at DESC, id DESC`)
	if limit > 0 {
		query.WriteString(` LIMIT ?`)
		args = append(args, limit)
	}

	rows, err := s.readDB.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()

	out := []domain.TrafficLog{}
	for rows.Next() {
		var (
			item       domain.TrafficLog
			nodeID     sql.NullString
			recordedNs int64
		)
		if err := rows.Scan(
			&item.ID,
			&item.UserID,
			&nodeID,
			&item.MachineID,
			&item.UploadBytes,
			&item.DownloadBytes,
			&item.RateApplied,
			&recordedNs,
		); err != nil {
			return nil, translateErr(err, false)
		}
		item.NodeID = strPtrFromNull(nodeID)
		item.RecordedAt = int64ToTime(recordedNs)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, translateErr(err, false)
	}
	return out, nil
}

func buildTrafficWhere(q domain.TrafficSummaryQuery) (string, []any) {
	var (
		clauses []string
		args    []any
	)
	if uid := strings.TrimSpace(q.UserID); uid != "" {
		clauses = append(clauses, "user_id = ?")
		args = append(args, uid)
	}
	if mid := strings.TrimSpace(q.MachineID); mid != "" {
		clauses = append(clauses, "machine_id = ?")
		args = append(args, mid)
	}
	if q.Since != nil && !q.Since.IsZero() {
		clauses = append(clauses, "recorded_at >= ?")
		args = append(args, q.Since.UTC().UnixNano())
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func (s *Store) SummarizeTraffic(ctx context.Context, q domain.TrafficSummaryQuery) (*domain.TrafficSummary, error) {
	whereSQL, whereArgs := buildTrafficWhere(q)
	summary := &domain.TrafficSummary{
		ByNode:   make([]domain.TrafficNodeSummary, 0),
		ByBucket: make([]domain.TrafficBucketSummary, 0),
	}

	nodeSQL := `
		SELECT
			user_id,
			machine_id,
			node_id,
			rate_applied,
			SUM(upload_bytes),
			SUM(download_bytes),
			COUNT(*),
			MAX(recorded_at)
		FROM traffic_logs` + whereSQL + `
		GROUP BY user_id, machine_id, COALESCE(node_id, ''), rate_applied
		ORDER BY SUM(upload_bytes + download_bytes) DESC, MAX(recorded_at) DESC`

	nodeRows, err := s.readDB.QueryContext(ctx, nodeSQL, whereArgs...)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer nodeRows.Close()

	for nodeRows.Next() {
		var (
			item   domain.TrafficNodeSummary
			nodeID sql.NullString
			lastNs int64
		)
		if err := nodeRows.Scan(
			&item.UserID,
			&item.MachineID,
			&nodeID,
			&item.RateApplied,
			&item.UploadBytes,
			&item.DownloadBytes,
			&item.ReportsCount,
			&lastNs,
		); err != nil {
			return nil, translateErr(err, false)
		}
		item.NodeID = strPtrFromNull(nodeID)
		item.TotalBytes = item.UploadBytes + item.DownloadBytes
		item.LastRecordedAt = int64ToTime(lastNs)

		summary.UploadBytes += item.UploadBytes
		summary.DownloadBytes += item.DownloadBytes
		summary.TotalBytes += item.TotalBytes
		summary.ReportsCount += item.ReportsCount
		summary.ByNode = append(summary.ByNode, item)
	}
	if err := nodeRows.Err(); err != nil {
		return nil, translateErr(err, false)
	}

	bucketSec := q.BucketSeconds
	if bucketSec <= 0 {
		bucketSec = 3600
	}
	bucketNs := bucketSec * int64(time.Second)

	bucketArgs := make([]any, 0, 2+len(whereArgs))
	bucketArgs = append(bucketArgs, bucketNs, bucketNs)
	bucketArgs = append(bucketArgs, whereArgs...)

	bucketSQL := `
		SELECT
			(recorded_at / ?) * ? AS bucket_start,
			SUM(upload_bytes),
			SUM(download_bytes),
			COUNT(*)
		FROM traffic_logs` + whereSQL + `
		GROUP BY bucket_start
		ORDER BY bucket_start ASC`

	bucketRows, err := s.readDB.QueryContext(ctx, bucketSQL, bucketArgs...)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer bucketRows.Close()

	for bucketRows.Next() {
		var (
			item    domain.TrafficBucketSummary
			startNs int64
		)
		if err := bucketRows.Scan(
			&startNs,
			&item.UploadBytes,
			&item.DownloadBytes,
			&item.ReportsCount,
		); err != nil {
			return nil, translateErr(err, false)
		}
		item.BucketStart = int64ToTime(startNs)
		item.TotalBytes = item.UploadBytes + item.DownloadBytes
		summary.ByBucket = append(summary.ByBucket, item)
	}
	if err := bucketRows.Err(); err != nil {
		return nil, translateErr(err, false)
	}

	return summary, nil
}

func (s *Store) PruneTrafficLogs(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM traffic_logs WHERE recorded_at < ?`, before.UTC().UnixNano())
	if err != nil {
		return 0, translateErr(err, false)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, translateErr(err, false)
	}
	return affected, nil
}

// --- Entitlements ---

const grantSelectCols = `
	id, user_id, source_type, source_id, group_id, delta_bytes, extend_days, applied_at`

func scanGrant(sc scanner) (*domain.EntitlementGrant, error) {
	var (
		g          domain.EntitlementGrant
		sourceType string
		groupID    sql.NullString
		appliedNs  int64
	)
	err := sc.Scan(
		&g.ID,
		&g.UserID,
		&sourceType,
		&g.SourceID,
		&groupID,
		&g.DeltaBytes,
		&g.ExtendDays,
		&appliedNs,
	)
	if err != nil {
		return nil, err
	}
	g.SourceType = domain.GrantSourceType(sourceType)
	g.GroupID = strPtrFromNull(groupID)
	g.AppliedAt = int64ToTime(appliedNs)
	return &g, nil
}

func (s *Store) ApplyEntitlementGrantTx(ctx context.Context, req domain.GrantRequest) (*domain.EntitlementGrant, bool, error) {
	grant, _, applied, err := s.applyEntitlementGrantTx(ctx, req)
	return grant, applied, err
}

// ApplyEntitlementGrantWithPrevGroupTx applies req atomically and also returns the user's
// pre-transaction group_id captured inside the immediate write transaction.
func (s *Store) ApplyEntitlementGrantWithPrevGroupTx(ctx context.Context, req domain.GrantRequest) (grant *domain.EntitlementGrant, prevGroupID string, applied bool, err error) {
	return s.applyEntitlementGrantTx(ctx, req)
}

func (s *Store) applyEntitlementGrantTx(ctx context.Context, req domain.GrantRequest) (*domain.EntitlementGrant, string, bool, error) {
	if req.UserID == "" || !req.SourceType.Valid() || strings.TrimSpace(req.SourceID) == "" || req.DeltaBytes < 0 || req.ExtendDays < 0 {
		return nil, "", false, fmt.Errorf("%w: invalid grant request", domain.ErrInvalidInput)
	}
	if req.GroupID != nil && strings.TrimSpace(*req.GroupID) == "" {
		return nil, "", false, fmt.Errorf("%w: group_id must not be empty when specified", domain.ErrInvalidInput)
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", false, fmt.Errorf("sqlite: begin ApplyEntitlementGrantTx: %w", err)
	}
	defer tx.Rollback()

	existing, err := scanGrant(tx.QueryRowContext(
		ctx,
		`SELECT `+grantSelectCols+` FROM entitlement_grants WHERE source_type = ? AND source_id = ?`,
		string(req.SourceType),
		req.SourceID,
	))
	if err == nil {
		if err := tx.Commit(); err != nil {
			return nil, "", false, translateErr(err, false)
		}
		return existing, "", false, nil
	}
	if err != sql.ErrNoRows {
		return nil, "", false, translateErr(err, false)
	}

	user, err := scanUser(tx.QueryRowContext(
		ctx,
		`SELECT `+userSelectCols+` FROM users WHERE id = ?`,
		req.UserID,
	))
	if err != nil {
		return nil, "", false, translateErr(err, false)
	}
	prevGroupID := user.GroupID

	if req.GroupID != nil {
		var groupExists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM user_groups WHERE id = ?`, *req.GroupID).Scan(&groupExists); err != nil {
			return nil, "", false, translateErr(err, false)
		}
		user.GroupID = *req.GroupID
	}

	baseLimit := user.TrafficLimitBytes
	if baseLimit < 0 {
		baseLimit = 0
	}
	var newLimit int64
	if req.DeltaBytes >= math.MaxInt64-baseLimit {
		newLimit = math.MaxInt64
	} else {
		newLimit = baseLimit + req.DeltaBytes
	}

	now := time.Now().UTC()
	if req.ExtendDays > 0 {
		base := now
		if user.ExpiredAt != nil && user.ExpiredAt.After(now) {
			base = *user.ExpiredAt
		}
		var exp time.Time
		if req.ExtendDays > 10_000_000 || base.After(maxUnixNanoTime) {
			exp = maxUnixNanoTime
		} else {
			exp = base.AddDate(0, 0, req.ExtendDays)
			if exp.After(maxUnixNanoTime) {
				exp = maxUnixNanoTime
			}
		}
		user.ExpiredAt = &exp
	}

	if user.ExpiredAt == nil || user.ExpiredAt.After(now) {
		user.ExpirySyncedAt = nil
	}

	if _, err := tx.ExecContext(
		ctx,
		`UPDATE users SET group_id = ?, traffic_limit_bytes = ?, expired_at = ?, expiry_synced_at = ?, updated_at = ? WHERE id = ?`,
		user.GroupID,
		newLimit,
		nullTimeToInt64(user.ExpiredAt),
		nullTimeToInt64(user.ExpirySyncedAt),
		toUnixNano(now),
		user.ID,
	); err != nil {
		return nil, "", false, translateErr(err, false)
	}

	grant := &domain.EntitlementGrant{
		ID:         uuid.NewString(),
		UserID:     req.UserID,
		SourceType: req.SourceType,
		SourceID:   req.SourceID,
		GroupID:    cloneStrPtr(req.GroupID),
		DeltaBytes: req.DeltaBytes,
		ExtendDays: req.ExtendDays,
		AppliedAt:  now,
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO entitlement_grants (
			id, user_id, source_type, source_id, group_id, delta_bytes, extend_days, applied_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		grant.ID,
		grant.UserID,
		string(grant.SourceType),
		grant.SourceID,
		nullStrFromPtr(grant.GroupID),
		grant.DeltaBytes,
		grant.ExtendDays,
		toUnixNano(grant.AppliedAt),
	); err != nil {
		return nil, "", false, translateErr(err, false)
	}

	if err := tx.Commit(); err != nil {
		return nil, "", false, translateErr(err, false)
	}
	return grant, prevGroupID, true, nil
}

func (s *Store) GetGrantBySource(ctx context.Context, sourceType domain.GrantSourceType, sourceID string) (*domain.EntitlementGrant, error) {
	if !sourceType.Valid() || strings.TrimSpace(sourceID) == "" {
		return nil, fmt.Errorf("%w: valid source_type and source_id are required", domain.ErrInvalidInput)
	}
	grant, err := scanGrant(s.readDB.QueryRowContext(
		ctx,
		`SELECT `+grantSelectCols+` FROM entitlement_grants WHERE source_type = ? AND source_id = ?`,
		string(sourceType),
		sourceID,
	))
	if err != nil {
		return nil, translateErr(err, false)
	}
	return grant, nil
}

func checkRowsAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}
