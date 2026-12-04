package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
)

const nginxConfigBaseCols = `id, machine_id, kind, name, domains, listen_ports, certificate_id, template_id, template_vars_json, raw_content, enabled, version, created_at, updated_at`
const nginxConfigSelectCols = nginxConfigBaseCols + `, auto_blacklist_json`

func marshalIntSlice(items []int) (string, error) {
	if items == nil {
		items = []int{}
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "", fmt.Errorf("%w: marshal int slice: %v", domain.ErrInvalidInput, err)
	}
	return string(b), nil
}

func unmarshalIntSlice(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return []int{}, nil
	}
	var out []int
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal int slice: %w", err)
	}
	if out == nil {
		out = []int{}
	}
	return out, nil
}

func normalizeOptionalIDPtr(p *string) *string {
	if p == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*p)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func scanNginxConfig(sc scanner) (*domain.NginxConfig, error) {
	var (
		c          domain.NginxConfig
		domainsRaw string
		portsRaw   string
		certID     sql.NullString
		enabledInt int
		createdNs  int64
		updatedNs  int64
		autoRaw    string
	)
	if err := sc.Scan(
		&c.ID,
		&c.MachineID,
		&c.Kind,
		&c.Name,
		&domainsRaw,
		&portsRaw,
		&certID,
		&c.TemplateID,
		&c.TemplateVarsJSON,
		&c.RawContent,
		&enabledInt,
		&c.Version,
		&createdNs,
		&updatedNs,
		&autoRaw,
	); err != nil {
		return nil, err
	}
	domains, err := unmarshalStringSlice(domainsRaw)
	if err != nil {
		return nil, err
	}
	ports, err := unmarshalIntSlice(portsRaw)
	if err != nil {
		return nil, err
	}
	c.Domains = domains
	c.ListenPorts = ports
	c.CertificateID = strPtrFromNull(certID)
	c.Enabled = intToBool(enabledInt)
	c.CreatedAt = int64ToTime(createdNs)
	c.UpdatedAt = int64ToTime(updatedNs)
	if err := json.Unmarshal([]byte(autoRaw), &c.AutoBlacklist); err != nil {
		return nil, fmt.Errorf("sqlite: decode automatic nginx blacklist: %w", err)
	}
	return &c, nil
}

func collectNginxConfigs(rows *sql.Rows) ([]domain.NginxConfig, error) {
	out := []domain.NginxConfig{}
	for rows.Next() {
		item, err := scanNginxConfig(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) CreateNginxConfig(ctx context.Context, cfg *domain.NginxConfig) error {
	return s.createNginxConfig(ctx, cfg, s.writeDB)
}

// Allocate the next desired version inside the site mutation's transaction.
// AppliedVersion is a receipt, even when it leads DesiredVersion.
func bumpNginxDesiredVersion(ctx context.Context, tx *sql.Tx, machineID string) error {
	var version int64
	err := tx.QueryRowContext(ctx, `UPDATE machines SET desired_version = desired_version + 1, updated_at = ?
		WHERE id = ? RETURNING desired_version`, toUnixNano(time.Now().UTC()), machineID).Scan(&version)
	return translateErr(err, false)
}

func (s *Store) CreateNginxConfigAndBump(ctx context.Context, cfg *domain.NginxConfig) error {
	if cfg == nil {
		return domain.ErrInvalidInput
	}
	policy, err := readNginxBlacklistPolicy(cfg)
	if err != nil {
		return err
	}
	if len(blacklistAddresses(policy.deny)) > maxNginxBlacklistEntries {
		return nginxBlacklistLimitError()
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.createNginxConfig(ctx, cfg, tx); err != nil {
		return err
	}
	if err := bumpNginxDesiredVersion(ctx, tx, cfg.MachineID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) createNginxConfig(ctx context.Context, cfg *domain.NginxConfig, db dbRunner) error {
	if cfg == nil {
		return fmt.Errorf("%w: nginx config is required", domain.ErrInvalidInput)
	}
	cfg.MachineID = strings.TrimSpace(cfg.MachineID)
	cfg.Name = strings.TrimSpace(cfg.Name)
	if cfg.MachineID == "" || cfg.Name == "" || !domain.IsValidNginxKind(cfg.Kind) {
		return fmt.Errorf("%w: machine_id, name, and valid kind are required", domain.ErrInvalidInput)
	}
	cfg.CertificateID = normalizeOptionalIDPtr(cfg.CertificateID)
	if strings.TrimSpace(cfg.ID) == "" {
		cfg.ID = uuid.NewString()
	}
	if strings.TrimSpace(cfg.TemplateVarsJSON) == "" {
		cfg.TemplateVarsJSON = "{}"
	}
	if cfg.Version <= 0 {
		cfg.Version = 1
	}
	if cfg.Domains == nil {
		cfg.Domains = []string{}
	}
	if cfg.ListenPorts == nil {
		cfg.ListenPorts = []int{}
	}
	now := time.Now().UTC()
	if cfg.CreatedAt.IsZero() {
		cfg.CreatedAt = now
	} else {
		cfg.CreatedAt = cfg.CreatedAt.UTC()
	}
	if cfg.UpdatedAt.IsZero() {
		cfg.UpdatedAt = cfg.CreatedAt
	} else {
		cfg.UpdatedAt = cfg.UpdatedAt.UTC()
	}

	domainsJSON, err := marshalStringSlice(cfg.Domains)
	if err != nil {
		return err
	}
	portsJSON, err := marshalIntSlice(cfg.ListenPorts)
	if err != nil {
		return err
	}

	_, err = db.ExecContext(
		ctx,
		`INSERT INTO nginx_configs (`+nginxConfigBaseCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cfg.ID,
		cfg.MachineID,
		cfg.Kind,
		cfg.Name,
		domainsJSON,
		portsJSON,
		nullStrFromPtr(cfg.CertificateID),
		cfg.TemplateID,
		cfg.TemplateVarsJSON,
		cfg.RawContent,
		boolToInt(cfg.Enabled),
		cfg.Version,
		toUnixNano(cfg.CreatedAt),
		toUnixNano(cfg.UpdatedAt),
	)
	return translateErr(err, false)
}

func (s *Store) GetNginxConfig(ctx context.Context, id string) (*domain.NginxConfig, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: nginx config id is required", domain.ErrInvalidInput)
	}
	row := s.readDB.QueryRowContext(
		ctx,
		`SELECT `+nginxConfigSelectCols+` FROM nginx_configs WHERE id = ?`,
		id,
	)
	cfg, err := scanNginxConfig(row)
	if err != nil {
		return nil, translateErr(err, false)
	}
	return cfg, nil
}

func (s *Store) ListNginxConfigs(ctx context.Context) ([]domain.NginxConfig, error) {
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+nginxConfigSelectCols+` FROM nginx_configs ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()
	out, err := collectNginxConfigs(rows)
	return out, translateErr(err, false)
}

func (s *Store) ListNginxConfigsByMachine(ctx context.Context, machineID string) ([]domain.NginxConfig, error) {
	machineID = strings.TrimSpace(machineID)
	if machineID == "" {
		return []domain.NginxConfig{}, nil
	}
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+nginxConfigSelectCols+` FROM nginx_configs WHERE machine_id = ? ORDER BY created_at ASC, id ASC`,
		machineID,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()
	out, err := collectNginxConfigs(rows)
	return out, translateErr(err, false)
}

func (s *Store) ListNginxConfigsByCertificate(ctx context.Context, certID string) ([]domain.NginxConfig, error) {
	certID = strings.TrimSpace(certID)
	if certID == "" {
		return []domain.NginxConfig{}, nil
	}
	rows, err := s.readDB.QueryContext(
		ctx,
		`SELECT `+nginxConfigSelectCols+` FROM nginx_configs WHERE certificate_id = ? ORDER BY created_at ASC, id ASC`,
		certID,
	)
	if err != nil {
		return nil, translateErr(err, false)
	}
	defer rows.Close()
	out, err := collectNginxConfigs(rows)
	return out, translateErr(err, false)
}

func (s *Store) UpdateNginxConfig(ctx context.Context, cfg *domain.NginxConfig) error {
	return s.updateNginxConfig(ctx, cfg, false, false)
}

func (s *Store) UpdateNginxConfigIfVersion(ctx context.Context, cfg *domain.NginxConfig, protectBlacklist bool) error {
	return s.updateNginxConfig(ctx, cfg, true, protectBlacklist)
}

func (s *Store) updateNginxConfig(ctx context.Context, cfg *domain.NginxConfig, checkVersion, protectBlacklist bool) error {
	if cfg == nil {
		return fmt.Errorf("%w: nginx config is required", domain.ErrInvalidInput)
	}
	cfg.ID = strings.TrimSpace(cfg.ID)
	cfg.MachineID = strings.TrimSpace(cfg.MachineID)
	cfg.Name = strings.TrimSpace(cfg.Name)
	if cfg.ID == "" || cfg.MachineID == "" || cfg.Name == "" || !domain.IsValidNginxKind(cfg.Kind) {
		return fmt.Errorf("%w: id, machine_id, name, and valid kind are required", domain.ErrInvalidInput)
	}
	cfg.CertificateID = normalizeOptionalIDPtr(cfg.CertificateID)
	if strings.TrimSpace(cfg.TemplateVarsJSON) == "" {
		cfg.TemplateVarsJSON = "{}"
	}
	if cfg.Domains == nil {
		cfg.Domains = []string{}
	}
	if cfg.ListenPorts == nil {
		cfg.ListenPorts = []int{}
	}
	cfg.UpdatedAt = time.Now().UTC()

	domainsJSON, err := marshalStringSlice(cfg.Domains)
	if err != nil {
		return err
	}
	portsJSON, err := marshalIntSlice(cfg.ListenPorts)
	if err != nil {
		return err
	}

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	old, err := scanNginxConfig(tx.QueryRowContext(ctx, `SELECT `+nginxConfigSelectCols+` FROM nginx_configs WHERE id = ?`, cfg.ID))
	if err != nil {
		return translateErr(err, false)
	}
	if checkVersion && old.Version != cfg.Version {
		return fmt.Errorf("%w: the site changed while editing; reload it and retry", domain.ErrConflict)
	}
	if checkVersion {
		if err := checkBlacklistReplacement(ctx, tx, old, cfg, protectBlacklist); err != nil {
			return err
		}
	}
	cfg.AutoBlacklist = old.AutoBlacklist
	if cfg.MachineID != old.MachineID || !cfg.SupportsNginxAutoBlacklist() {
		cfg.AutoBlacklist.Enabled = false
		cfg.AutoBlacklist.Entries = nil
	} else if !cfg.Enabled {
		cfg.AutoBlacklist.Entries = nil
	} else if len(cfg.AutoBlacklist.Entries) > 0 {
		// Low-level saves also accept drafts with invalid template JSON.
		if policy, err := readNginxBlacklistPolicy(cfg); err == nil {
			manual := newBlacklistPrefixIndex(policy.deny)
			cfg.AutoBlacklist.Entries = slices.DeleteFunc(cfg.AutoBlacklist.Entries, func(entry domain.NginxBlacklistEntry) bool {
				_, prefix := blacklistAddress(entry.Address)
				return prefix.IsValid() && manual.covering(prefix, "") != ""
			})
		}
	}
	autoRaw, err := json.Marshal(cfg.AutoBlacklist)
	if err != nil {
		return err
	}
	err = tx.QueryRowContext(
		ctx,
		`UPDATE nginx_configs
		 SET machine_id = ?, kind = ?, name = ?, domains = ?, listen_ports = ?, certificate_id = ?, template_id = ?, template_vars_json = ?, raw_content = ?, enabled = ?, auto_blacklist_json = ?, version = version + 1, updated_at = ?
		 WHERE id = ?
		 RETURNING version`,
		cfg.MachineID,
		cfg.Kind,
		cfg.Name,
		domainsJSON,
		portsJSON,
		nullStrFromPtr(cfg.CertificateID),
		cfg.TemplateID,
		cfg.TemplateVarsJSON,
		cfg.RawContent,
		boolToInt(cfg.Enabled),
		string(autoRaw),
		toUnixNano(cfg.UpdatedAt),
		cfg.ID,
	).Scan(&cfg.Version)
	if err != nil {
		return translateErr(err, false)
	}
	if checkVersion {
		if err := bumpNginxDesiredVersion(ctx, tx, cfg.MachineID); err != nil {
			return err
		}
		if old.MachineID != cfg.MachineID {
			if err := bumpNginxDesiredVersion(ctx, tx, old.MachineID); err != nil {
				return err
			}
		}
	}
	if err := reconcileBlacklistMetadata(ctx, tx, cfg); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteNginxConfig(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("%w: nginx config id is required", domain.ErrInvalidInput)
	}
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM nginx_configs WHERE id = ?`, id)
	if err != nil {
		return translateErr(err, true)
	}
	return checkRowsAffected(res)
}

func (s *Store) DeleteNginxConfigAndBump(ctx context.Context, id string) (string, error) {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT i.tag, i.settings_json FROM inbounds i
		JOIN nginx_configs n ON n.machine_id = i.machine_id WHERE n.id = ? AND i.protocol = 'hysteria2'`, id)
	if err != nil {
		return "", translateErr(err, false)
	}
	defer rows.Close()
	for rows.Next() {
		in := domain.Inbound{Protocol: domain.ProtocolHysteria2}
		if err := rows.Scan(&in.Tag, &in.SettingsJSON); err != nil {
			return "", translateErr(err, false)
		}
		if in.HY2MasqueradeSiteID() == id {
			return "", fmt.Errorf("%w: 请先修改引用该伪装站的 HY2 入站 %q", domain.ErrConflict, in.Tag)
		}
	}
	if err := rows.Err(); err != nil {
		return "", translateErr(err, false)
	}
	var machineID string
	if err := tx.QueryRowContext(ctx, `DELETE FROM nginx_configs WHERE id = ? RETURNING machine_id`, id).Scan(&machineID); err != nil {
		return "", translateErr(err, true)
	}
	if err := bumpNginxDesiredVersion(ctx, tx, machineID); err != nil {
		return "", err
	}
	return machineID, tx.Commit()
}
