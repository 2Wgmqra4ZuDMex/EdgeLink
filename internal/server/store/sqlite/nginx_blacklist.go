package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"edgelink/internal/domain"
)

func applyMigrationV9NginxBlacklist(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS nginx_blacklist_entries (
			site_id TEXT NOT NULL REFERENCES nginx_configs(id) ON DELETE CASCADE,
			address TEXT NOT NULL,
			actor TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT '',
			added_at INTEGER,
			expires_at INTEGER,
			removed_at INTEGER,
			desired_version INTEGER NOT NULL,
			PRIMARY KEY (site_id, address)
		);
		CREATE INDEX IF NOT EXISTS idx_nginx_blacklist_expiry ON nginx_blacklist_entries(expires_at)
			WHERE removed_at IS NULL AND expires_at IS NOT NULL;
		CREATE TABLE IF NOT EXISTS nginx_blacklist_apply_failures (
			machine_id TEXT PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
			desired_version INTEGER NOT NULL,
			nginx_rolled_back INTEGER NOT NULL DEFAULT 0
		);
	`); err != nil {
		return fmt.Errorf("sqlite: apply migration v9: %w", err)
	}
	return nil
}

// The existing site policy remains the source of the addresses compiled for Nginx.
// This table records provenance, expiration and the version that applies a change.
type nginxBlacklistPolicy struct {
	vars, security map[string]json.RawMessage
	deny, allow    []string
}

func readNginxBlacklistPolicy(cfg *domain.NginxConfig) (nginxBlacklistPolicy, error) {
	p := nginxBlacklistPolicy{vars: make(map[string]json.RawMessage), security: make(map[string]json.RawMessage)}
	if !cfg.SupportsNginxBlacklist() {
		return p, nil
	}
	if raw := strings.TrimSpace(cfg.TemplateVarsJSON); raw != "" && raw != "null" {
		if err := json.Unmarshal([]byte(raw), &p.vars); err != nil {
			return p, domain.ErrInvalidInput
		}
	}
	if raw := p.vars["security"]; len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &p.security); err != nil {
			return p, domain.ErrInvalidInput
		}
	}
	for field, dest := range map[string]*[]string{"ip_blacklist": &p.deny, "ip_whitelist": &p.allow} {
		if raw := p.security[field]; len(raw) > 0 {
			if err := json.Unmarshal(raw, dest); err != nil {
				return p, domain.ErrInvalidInput
			}
		}
	}
	return p, nil
}

func (p nginxBlacklistPolicy) encode() (string, error) {
	if len(p.deny) == 0 {
		delete(p.security, "ip_blacklist")
	} else {
		p.security["ip_blacklist"], _ = json.Marshal(p.deny)
	}
	if len(p.security) == 0 {
		delete(p.vars, "security")
	} else {
		sec, err := json.Marshal(p.security)
		if err != nil {
			return "", err
		}
		p.vars["security"] = sec
	}
	raw, err := json.Marshal(p.vars)
	return string(raw), err
}

func blacklistAddress(raw string) (string, netip.Prefix) {
	if addr, err := netip.ParseAddr(raw); err == nil && addr.Zone() == "" {
		return addr.String(), netip.PrefixFrom(addr, addr.BitLen())
	}
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		return prefix.Masked().String(), prefix.Masked()
	}
	return "", netip.Prefix{}
}

func readBlacklistSite(ctx context.Context, tx *sql.Tx, siteID string) (*domain.NginxConfig, error) {
	cfg, err := scanNginxConfig(tx.QueryRowContext(ctx, `SELECT `+nginxConfigSelectCols+` FROM nginx_configs WHERE id = ?`, siteID))
	if err != nil {
		return nil, translateErr(err, false)
	}
	if !cfg.SupportsNginxBlacklist() {
		return nil, fmt.Errorf("%w: site does not support a managed HTTP blacklist", domain.ErrInvalidInput)
	}
	return cfg, nil
}

func (s *Store) ListNginxBlacklist(ctx context.Context, siteID string) (domain.NginxBlacklistView, error) {
	view := domain.NginxBlacklistView{Entries: []domain.NginxBlacklistEntry{}}
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return view, err
	}
	defer tx.Rollback()
	cfg, err := readBlacklistSite(ctx, tx, siteID)
	if err != nil {
		return view, err
	}
	policy, err := readNginxBlacklistPolicy(cfg)
	if err != nil {
		return view, err
	}
	var online string
	var applied, desired, failed int64
	var rolledBack bool
	err = tx.QueryRowContext(ctx, `SELECT m.status, m.applied_version, m.desired_version,
		COALESCE(f.desired_version, 0), COALESCE(f.nginx_rolled_back, 0)
		FROM machines m LEFT JOIN nginx_blacklist_apply_failures f ON f.machine_id = m.id WHERE m.id = ?`, cfg.MachineID).
		Scan(&online, &applied, &desired, &failed, &rolledBack)
	if err != nil {
		return view, translateErr(err, false)
	}
	view.MachineUp = online == string(domain.MachineStatusOnline)
	view.AllowOnly = len(policy.allow) > 0
	rows, err := tx.QueryContext(ctx, `SELECT address, actor, note, added_at, expires_at, removed_at, desired_version
		FROM nginx_blacklist_entries WHERE site_id = ? AND
		(removed_at IS NULL OR desired_version > ? OR removed_at >= ?) ORDER BY removed_at DESC, address`,
		siteID, applied, toUnixNano(time.Now().Add(-24*time.Hour)))
	if err != nil {
		return view, err
	}
	defer rows.Close()
	metadata := make(map[string]domain.NginxBlacklistEntry)
	for rows.Next() {
		var entry domain.NginxBlacklistEntry
		var added, expiry, removed sql.NullInt64
		var version int64
		if err := rows.Scan(&entry.Address, &entry.Actor, &entry.Note, &added, &expiry, &removed, &version); err != nil {
			return view, err
		}
		entry.Source = "manual"
		if !added.Valid {
			entry.Source = "historical"
		}
		entry.AddedAt, entry.ExpiresAt, entry.RemovedAt = nullInt64ToTimePtr(added), nullInt64ToTimePtr(expiry), nullInt64ToTimePtr(removed)
		switch {
		case applied >= version:
			entry.State = "applied"
		case failed >= version:
			entry.State = "failed"
			if rolledBack {
				entry.State = "rolled_back"
			}
		default:
			entry.State = "pending"
		}
		if removed.Valid {
			view.Entries = append(view.Entries, entry)
		} else {
			if !cfg.Enabled {
				entry.State = "site_disabled"
			}
			metadata[entry.Address] = entry
		}
	}
	if err := rows.Err(); err != nil {
		return view, err
	}
	seen := make(map[string]bool)
	for _, raw := range policy.deny {
		address, prefix := blacklistAddress(raw)
		if address == "" || seen[address] {
			continue
		}
		seen[address] = true
		entry, exists := metadata[address]
		if !exists {
			entry = domain.NginxBlacklistEntry{Address: address, Source: "historical", State: "unknown"}
			if !cfg.Enabled {
				entry.State = "site_disabled"
			} else if desired > 0 && applied >= desired {
				entry.State = "applied"
			}
		}
		for _, other := range policy.deny {
			otherAddress, otherPrefix := blacklistAddress(other)
			if otherAddress != address && otherPrefix.IsValid() && prefix.Overlaps(otherPrefix) && !slices.Contains(entry.OtherDenies, otherAddress) {
				entry.OtherDenies = append(entry.OtherDenies, otherAddress)
			}
		}
		entry.OutsideAllowlist = view.AllowOnly && !slices.ContainsFunc(policy.allow, func(raw string) bool {
			_, allow := blacklistAddress(raw)
			return allow.IsValid() && allow.Bits() <= prefix.Bits() && allow.Contains(prefix.Addr())
		})
		view.Entries = append(view.Entries, entry)
	}
	return view, nil
}

func (s *Store) ChangeNginxBlacklist(ctx context.Context, siteID string, change domain.NginxBlacklistChange) (string, error) {
	address, _ := blacklistAddress(strings.TrimSpace(change.Address))
	if address == "" {
		return "", fmt.Errorf("%w: a valid IP address or CIDR is required", domain.ErrInvalidInput)
	}
	now := time.Now().UTC()
	if !change.Remove && change.ExpiresAt != nil {
		if !change.ExpiresAt.After(now) || !int64ToTime(toUnixNano(*change.ExpiresAt)).Equal(*change.ExpiresAt) {
			return "", fmt.Errorf("%w: expiration must be a representable future time", domain.ErrInvalidInput)
		}
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	machineID, err := changeBlacklistEntry(ctx, tx, siteID, address, change, now)
	if err != nil {
		return "", err
	}
	return machineID, tx.Commit()
}

func changeBlacklistEntry(ctx context.Context, tx *sql.Tx, siteID, address string, change domain.NginxBlacklistChange, now time.Time) (string, error) {
	cfg, err := readBlacklistSite(ctx, tx, siteID)
	if err != nil {
		return "", err
	}
	policy, err := readNginxBlacklistPolicy(cfg)
	if err != nil {
		return "", err
	}
	matches := func(raw string) bool {
		canonical, _ := blacklistAddress(raw)
		return canonical == address
	}
	exists := slices.ContainsFunc(policy.deny, matches)
	if change.Remove {
		if !exists {
			return "", nil
		}
		policy.deny = slices.DeleteFunc(policy.deny, matches)
	} else {
		if exists {
			return "", fmt.Errorf("%w: address is already on the blacklist", domain.ErrConflict)
		}
		policy.deny = append(policy.deny, address)
	}
	vars, err := policy.encode()
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE nginx_configs SET template_vars_json = ?, version = version + 1, updated_at = ? WHERE id = ?`, vars, toUnixNano(now), siteID); err != nil {
		return "", err
	}
	var version int64
	err = tx.QueryRowContext(ctx, `UPDATE machines SET desired_version = desired_version + 1, updated_at = ? WHERE id = ? RETURNING desired_version`, toUnixNano(now), cfg.MachineID).Scan(&version)
	if err != nil {
		return "", translateErr(err, false)
	}
	if change.Remove {
		_, err = tx.ExecContext(ctx, `INSERT INTO nginx_blacklist_entries (site_id, address, removed_at, desired_version)
			VALUES (?, ?, ?, ?) ON CONFLICT(site_id, address) DO UPDATE SET
			removed_at = excluded.removed_at, desired_version = excluded.desired_version`, siteID, address, toUnixNano(now), version)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO nginx_blacklist_entries (site_id, address, actor, note, added_at, expires_at, desired_version)
			VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(site_id, address) DO UPDATE SET actor = excluded.actor, note = excluded.note,
			added_at = excluded.added_at, expires_at = excluded.expires_at, removed_at = NULL, desired_version = excluded.desired_version`,
			siteID, address, change.Actor, change.Note, toUnixNano(now), nullTimeToInt64(change.ExpiresAt), version)
	}
	return cfg.MachineID, err
}

func (s *Store) ExpireNginxBlacklist(ctx context.Context, now time.Time) ([]string, error) {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT site_id, address FROM nginx_blacklist_entries
		WHERE removed_at IS NULL AND expires_at <= ? ORDER BY expires_at LIMIT 100`, toUnixNano(now))
	if err != nil {
		return nil, err
	}
	type dueEntry struct{ site, address string }
	var due []dueEntry
	for rows.Next() {
		var entry dueEntry
		if err := rows.Scan(&entry.site, &entry.address); err != nil {
			rows.Close()
			return nil, err
		}
		due = append(due, entry)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	machines := make(map[string]bool)
	for _, entry := range due {
		machine, err := changeBlacklistEntry(ctx, tx, entry.site, entry.address, domain.NginxBlacklistChange{Remove: true}, now)
		if err != nil {
			return nil, err
		}
		if machine != "" {
			machines[machine] = true
		} else if _, err := tx.ExecContext(ctx, `DELETE FROM nginx_blacklist_entries WHERE site_id = ? AND address = ?`, entry.site, entry.address); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(machines))
	for id := range machines {
		out = append(out, id)
	}
	slices.Sort(out)
	return out, nil
}

// A legacy site write can replace the address list. Drop metadata for entries it
// removes, and never attach an old expiration to an address it adds back.
func reconcileBlacklistMetadata(ctx context.Context, tx *sql.Tx, cfg *domain.NginxConfig, moved, reenabled bool) error {
	if !cfg.SupportsNginxBlacklist() {
		_, err := tx.ExecContext(ctx, `DELETE FROM nginx_blacklist_entries WHERE site_id = ?`, cfg.ID)
		return err
	}
	policy, err := readNginxBlacklistPolicy(cfg)
	if err != nil {
		// Low-level callers historically could persist drafts with invalid template JSON.
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT address, removed_at FROM nginx_blacklist_entries WHERE site_id = ?`, cfg.ID)
	if err != nil {
		return err
	}
	active := make(map[string]bool, len(policy.deny))
	for _, raw := range policy.deny {
		address, _ := blacklistAddress(raw)
		active[address] = true
	}
	var discard []string
	for rows.Next() {
		var address string
		var removed sql.NullInt64
		if err := rows.Scan(&address, &removed); err != nil {
			rows.Close()
			return err
		}
		if active[address] == removed.Valid || (removed.Valid && moved) {
			discard = append(discard, address)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, address := range discard {
		if _, err := tx.ExecContext(ctx, `DELETE FROM nginx_blacklist_entries WHERE site_id = ? AND address = ?`, cfg.ID, address); err != nil {
			return err
		}
	}
	if moved || reenabled {
		_, err = tx.ExecContext(ctx, `UPDATE nginx_blacklist_entries SET desired_version =
			(SELECT desired_version + 1 FROM machines WHERE id = ?) WHERE site_id = ? AND removed_at IS NULL`, cfg.MachineID, cfg.ID)
	}
	return err
}

// RecordMachineApplyFailure associates an existing apply.result with its desired
// version so a failure of older configuration cannot be shown for a newer ban.
func (s *Store) RecordMachineApplyFailure(ctx context.Context, machineID string, desired int64, message string, nginxRolledBack bool) error {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO nginx_blacklist_apply_failures (machine_id, desired_version, nginx_rolled_back)
		SELECT id, ?, ? FROM machines WHERE id = ? AND applied_version < ?
		ON CONFLICT(machine_id) DO UPDATE SET desired_version = excluded.desired_version, nginx_rolled_back = excluded.nginx_rolled_back
		WHERE excluded.desired_version >= nginx_blacklist_apply_failures.desired_version`, desired, nginxRolledBack, machineID, desired); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE machines SET last_error = ?, updated_at = ? WHERE id = ? AND applied_version < ?
		AND EXISTS (SELECT 1 FROM nginx_blacklist_apply_failures WHERE machine_id = ? AND desired_version = ?)`,
		message, toUnixNano(time.Now()), machineID, desired, machineID, desired); err != nil {
		return err
	}
	return tx.Commit()
}
