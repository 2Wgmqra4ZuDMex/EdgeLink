package sqlite

import (
	"bytes"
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

const maxNginxBlacklistEntries = 200

// UnmarshalJSON follows the compiler's struct decoding order, including case
// aliases, successive security objects and an explicit null resetting the policy.
type nginxPolicyFields map[string]json.RawMessage

func (fields *nginxPolicyFields) UnmarshalJSON(raw []byte) error {
	if bytes.Equal(raw, []byte("null")) {
		*fields = nil
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return domain.ErrInvalidInput
	}
	if *fields == nil {
		*fields = make(nginxPolicyFields)
	}
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return err
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		key := name.(string)
		switch folded := strings.ToLower(key); folded {
		case "ip_blacklist", "ip_whitelist", "access_log_enabled", "rate_limit_rps", "rate_limit_burst", "max_conns_per_ip", "block_bad_bots", "block_sensitive_paths":
			key = folded
			// Null is ignored by the compiler for scalar fields.
			if folded != "ip_blacklist" && folded != "ip_whitelist" && bytes.Equal(value, []byte("null")) {
				continue
			}
		}
		(*fields)[key] = value
	}
	_, err := decoder.Token()
	return err
}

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

func applyMigrationV10NginxBlacklistVersions(ctx context.Context, tx *sql.Tx) error {
	columns, err := tableColumns(ctx, tx, "nginx_blacklist_entries")
	if err != nil {
		return err
	}
	if !columns["added_version"] {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE nginx_blacklist_entries ADD COLUMN added_version INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nginx_blacklist_entries SET added_version = desired_version WHERE removed_at IS NULL AND added_at IS NOT NULL`); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS nginx_site_activation_versions (
		site_id TEXT NOT NULL REFERENCES nginx_configs(id) ON DELETE CASCADE,
		version INTEGER NOT NULL,
		enabled INTEGER NOT NULL,
		PRIMARY KEY (site_id, version)
	)`)
	if err != nil {
		return err
	}
	siteColumns, err := tableColumns(ctx, tx, "nginx_configs")
	if err != nil || len(siteColumns) == 0 {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO nginx_site_activation_versions (site_id, version, enabled)
	SELECT n.id, m.desired_version, 0 FROM nginx_configs n JOIN machines m ON n.machine_id = m.id
	WHERE n.enabled = 0 AND n.kind = 'http_site' AND NOT EXISTS (
		SELECT 1 FROM nginx_site_activation_versions a WHERE a.site_id = n.id
	);`)
	return err
}

func applyMigrationV11NginxConfirmation(ctx context.Context, tx *sql.Tx) error {
	for _, column := range []struct{ table, name string }{
		{"nginx_site_activation_versions", "needs_confirmation"},
		{"nginx_blacklist_apply_failures", "nginx_partial"},
		{"nginx_blacklist_apply_failures", "nginx_uncertain_version"},
	} {
		columns, err := tableColumns(ctx, tx, column.table)
		if err != nil {
			return err
		}
		if !columns[column.name] {
			if _, err := tx.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s INTEGER NOT NULL DEFAULT 0", column.table, column.name)); err != nil {
				return err
			}
		}
	}
	// V10's initial disabled row may have been inferred during migration.
	// Its version has no provenance, so require explicit confirmation.
	_, err := tx.ExecContext(ctx, `UPDATE nginx_site_activation_versions AS a SET needs_confirmation = 1
		WHERE a.enabled = 0 AND a.version = (SELECT MIN(first.version) FROM nginx_site_activation_versions first WHERE first.site_id = a.site_id)`)
	return err
}

func (s *Store) HasUnconfirmedNginxActivation(ctx context.Context, machineID string) (bool, error) {
	var pending bool
	err := s.readDB.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM nginx_configs n JOIN nginx_site_activation_versions a ON a.site_id = n.id
		WHERE n.machine_id = ? AND a.needs_confirmation = 1 AND a.version = (
			SELECT MAX(latest.version) FROM nginx_site_activation_versions latest WHERE latest.site_id = n.id
		)
	)`, machineID).Scan(&pending)
	return pending, err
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
		var typed struct {
			Security nginxPolicyFields `json:"security"`
		}
		if err := json.Unmarshal([]byte(raw), &typed); err != nil {
			return p, domain.ErrInvalidInput
		}
		if typed.Security != nil {
			p.security = typed.Security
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
	for key := range p.vars {
		if strings.EqualFold(key, "security") {
			delete(p.vars, key)
		}
	}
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

func blacklistAddresses(values []string) map[string]bool {
	addresses := make(map[string]bool, len(values))
	for _, raw := range values {
		if address, _ := blacklistAddress(raw); address != "" {
			addresses[address] = true
		}
	}
	return addresses
}

func nginxBlacklistLimitError() error {
	return fmt.Errorf("%w: 每个站点最多 %d 条黑名单，请先解除现有条目", domain.ErrConflict, maxNginxBlacklistEntries)
}

type blacklistPrefixIndex struct {
	exact    map[netip.Prefix][]string
	children map[netip.Prefix]string
}

func newBlacklistPrefixIndex(values []string) blacklistPrefixIndex {
	index := blacklistPrefixIndex{make(map[netip.Prefix][]string), make(map[netip.Prefix]string)}
	for _, raw := range values {
		address, prefix := blacklistAddress(raw)
		if !prefix.IsValid() || slices.Contains(index.exact[prefix], address) {
			continue
		}
		index.exact[prefix] = append(index.exact[prefix], address)
		for bits := prefix.Bits() - 1; bits >= 0; bits-- {
			parent := netip.PrefixFrom(prefix.Addr(), bits).Masked()
			if index.children[parent] != "" {
				break // Earlier insertions also indexed every ancestor of this parent.
			}
			index.children[parent] = address
		}
	}
	return index
}

func (index blacklistPrefixIndex) covering(prefix netip.Prefix, exclude string) string {
	for bits := prefix.Bits(); bits >= 0; bits-- {
		for _, value := range index.exact[netip.PrefixFrom(prefix.Addr(), bits).Masked()] {
			if value != exclude {
				return value
			}
		}
	}
	return ""
}

func (index blacklistPrefixIndex) overlap(prefix netip.Prefix, exclude string) string {
	if value := index.covering(prefix, exclude); value != "" {
		return value
	}
	return index.children[prefix]
}

func checkBlacklistReplacement(ctx context.Context, tx *sql.Tx, old, next *domain.NginxConfig, protect bool) error {
	before, err := readNginxBlacklistPolicy(old)
	if err != nil {
		return err
	}
	after, err := readNginxBlacklistPolicy(next)
	if err != nil {
		return err
	}
	oldAddresses, newAddresses := blacklistAddresses(before.deny), blacklistAddresses(after.deny)
	if len(newAddresses) > maxNginxBlacklistEntries {
		for address := range newAddresses {
			if !oldAddresses[address] {
				return nginxBlacklistLimitError()
			}
		}
	}
	if !protect {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT address FROM nginx_blacklist_entries WHERE site_id = ? AND added_at IS NOT NULL`, old.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return err
		}
		if oldAddresses[address] != newAddresses[address] {
			return fmt.Errorf("%w: 此次保存会修改已有黑名单，请刷新后用站点编辑器或黑名单重试", domain.ErrConflict)
		}
	}
	return rows.Err()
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

func (s *Store) ListNginxBlacklist(ctx context.Context, siteID string, live ...func(string) domain.NginxBlacklistRuntime) (domain.NginxBlacklistView, error) {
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
	view.MachineID, view.SiteVersion = cfg.MachineID, cfg.Version
	policy, err := readNginxBlacklistPolicy(cfg)
	if err != nil {
		return view, err
	}
	var desired int64
	err = tx.QueryRowContext(ctx, `SELECT desired_version FROM machines WHERE id = ?`, cfg.MachineID).Scan(&desired)
	if err != nil {
		return view, translateErr(err, false)
	}
	var runtime domain.NginxBlacklistRuntime
	if len(live) > 0 {
		runtime = live[0](cfg.MachineID)
		view.MachineUp = runtime.Online
		view.SyncFailure = runtime.CenterFailure
		view.PartialApply = runtime.PartialVersion > 0
	}
	var disabledAtRuntime bool
	var boundaryUnknown bool
	err = tx.QueryRowContext(ctx, `WITH effective AS (
		SELECT version, enabled, needs_confirmation FROM nginx_site_activation_versions
		WHERE site_id = ? AND version <= ? ORDER BY version DESC LIMIT 1
	)
	SELECT COALESCE((SELECT enabled = 0 FROM effective), 0),
		COALESCE((SELECT needs_confirmation = 1 AND version > ? FROM effective),
			EXISTS (SELECT 1 FROM nginx_site_activation_versions WHERE site_id = ? AND needs_confirmation = 1))`,
		siteID, runtime.RunningVersion, runtime.ConfirmedVersion, siteID).Scan(&disabledAtRuntime, &boundaryUnknown)
	if err != nil {
		return view, err
	}
	view.AllowOnly = len(policy.allow) > 0
	now := time.Now().UTC()
	rows, err := tx.QueryContext(ctx, `SELECT address, actor, note, added_at, expires_at, removed_at, added_version, desired_version
		FROM nginx_blacklist_entries WHERE site_id = ? AND
		(removed_at IS NULL OR desired_version > ? OR removed_at >= ?) ORDER BY removed_at DESC, address`,
		siteID, runtime.RunningVersion, toUnixNano(now.Add(-24*time.Hour)))
	if err != nil {
		return view, err
	}
	defer rows.Close()
	metadata := make(map[string]domain.NginxBlacklistEntry)
	for rows.Next() {
		var entry domain.NginxBlacklistEntry
		var added, expiry, removed sql.NullInt64
		var addedVersion, changeVersion int64
		if err := rows.Scan(&entry.Address, &entry.Actor, &entry.Note, &added, &expiry, &removed, &addedVersion, &changeVersion); err != nil {
			return view, err
		}
		entry.Source = "manual"
		if !added.Valid {
			entry.Source = "historical"
		}
		entry.AddedAt, entry.ExpiresAt, entry.RemovedAt = nullInt64ToTimePtr(added), nullInt64ToTimePtr(expiry), nullInt64ToTimePtr(removed)
		versions := domain.NginxBlacklistVersions{Added: addedVersion, Tracked: added.Valid || removed.Valid, SiteBoundaryUnknown: boundaryUnknown}
		if removed.Valid {
			versions.Removed = changeVersion
		}
		entry.State = runtime.EntryState(versions, desired, disabledAtRuntime)
		if removed.Valid {
			view.Entries = append(view.Entries, entry)
		} else {
			metadata[entry.Address] = entry
		}
	}
	if err := rows.Err(); err != nil {
		return view, err
	}
	deny := newBlacklistPrefixIndex(policy.deny)
	allow := newBlacklistPrefixIndex(policy.allow)
	seen := make(map[string]bool)
	for _, raw := range policy.deny {
		address, prefix := blacklistAddress(raw)
		if address == "" || seen[address] {
			continue
		}
		seen[address] = true
		entry, exists := metadata[address]
		if entry.ExpiresAt != nil && !entry.ExpiresAt.After(now) {
			view.ExpirationPending++
		}
		if !exists {
			entry = domain.NginxBlacklistEntry{Address: address, Source: "historical", State: runtime.EntryState(domain.NginxBlacklistVersions{SiteBoundaryUnknown: boundaryUnknown}, desired, disabledAtRuntime)}
		}
		if overlap := deny.overlap(prefix, address); overlap != "" {
			entry.OtherDenies = []string{overlap}
		}
		entry.OutsideAllowlist = view.AllowOnly && allow.covering(prefix, "") == ""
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
	if (change.MachineID != "" && cfg.MachineID != change.MachineID) ||
		(change.SiteVersion != nil && cfg.Version != *change.SiteVersion) {
		return "", fmt.Errorf("%w: 站点或黑名单已变化，请刷新后重新确认", domain.ErrConflict)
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
		if len(blacklistAddresses(policy.deny)) >= maxNginxBlacklistEntries {
			return "", nginxBlacklistLimitError()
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
	version, err := bumpMachineDesiredVersion(ctx, tx, cfg.MachineID)
	if err != nil {
		return "", err
	}
	if change.Remove {
		err = recordBlacklistRemoval(ctx, tx, siteID, address, now, version)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO nginx_blacklist_entries (site_id, address, actor, note, added_at, expires_at, added_version, desired_version)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(site_id, address) DO UPDATE SET actor = excluded.actor, note = excluded.note,
			added_at = excluded.added_at, expires_at = excluded.expires_at, removed_at = NULL,
			added_version = excluded.added_version, desired_version = excluded.desired_version`,
			siteID, address, change.Actor, change.Note, toUnixNano(now), nullTimeToInt64(change.ExpiresAt), version, version)
	}
	return cfg.MachineID, err
}

func recordBlacklistRemoval(ctx context.Context, tx *sql.Tx, siteID, address string, now time.Time, version int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO nginx_blacklist_entries (site_id, address, removed_at, desired_version)
		VALUES (?, ?, ?, ?) ON CONFLICT(site_id, address) DO UPDATE SET
		removed_at = excluded.removed_at, desired_version = excluded.desired_version`, siteID, address, toUnixNano(now), version)
	return err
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

// Site edits keep removal receipts until the edge applies the new desired state.
// An address added back through the editor must not inherit an old expiration.
func reconcileBlacklistMetadata(ctx context.Context, tx *sql.Tx, old, cfg *domain.NginxConfig, version int64) error {
	moved := old.MachineID != cfg.MachineID
	if moved {
		if _, err := tx.ExecContext(ctx, `DELETE FROM nginx_site_activation_versions WHERE site_id = ?`, cfg.ID); err != nil {
			return err
		}
	}
	if version > 0 && (moved || old.Enabled != cfg.Enabled) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO nginx_site_activation_versions (site_id, version, enabled) VALUES (?, ?, ?)`, cfg.ID, version, cfg.Enabled); err != nil {
			return err
		}
	}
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
		if (removed.Valid && (active[address] || moved)) || (!removed.Valid && !active[address] && (version == 0 || moved)) {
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
	if !moved && version > 0 {
		previous, err := readNginxBlacklistPolicy(old)
		if err != nil {
			return err
		}
		for address := range blacklistAddresses(previous.deny) {
			if !active[address] {
				if err := recordBlacklistRemoval(ctx, tx, cfg.ID, address, cfg.UpdatedAt, version); err != nil {
					return err
				}
			}
		}
	}
	if moved && version > 0 {
		_, err = tx.ExecContext(ctx, `UPDATE nginx_blacklist_entries SET desired_version = ?, added_version = ? WHERE site_id = ? AND removed_at IS NULL`, version, version, cfg.ID)
	}
	return err
}

// RecordMachineApplyFailure associates an existing apply.result with its desired
// version so a failure of older configuration cannot be shown for a newer ban.
func (s *Store) RecordMachineApplyFailure(ctx context.Context, machineID string, desired int64, message string, nginxRolledBack bool) error {
	return s.recordMachineApplyFailure(ctx, machineID, desired, message, nginxRolledBack, false, nil)
}

func (s *Store) LastMachineApplyFailure(ctx context.Context, machineID string) (*domain.NginxSyncFailure, error) {
	var failure domain.NginxSyncFailure
	var rolledBack, partial bool
	err := s.readDB.QueryRowContext(ctx, `SELECT f.desired_version, f.nginx_rolled_back, m.last_error, f.nginx_partial, f.nginx_uncertain_version
		FROM nginx_blacklist_apply_failures f JOIN machines m ON m.id = f.machine_id
		WHERE f.machine_id = ? AND m.last_error <> ''`, machineID).Scan(&failure.Version, &rolledBack, &failure.Message, &partial, &failure.UncertainNginxVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	failure.State = "failed"
	if partial {
		failure.State = "partial"
	} else if rolledBack {
		failure.State = "rolled_back"
	}
	return &failure, nil
}

func (s *Store) RecordMachineApplyFailureOnConnection(ctx context.Context, machineID string, desired int64, message string, nginxRolledBack, partial bool, running int64) error {
	return s.recordMachineApplyFailure(ctx, machineID, desired, message, nginxRolledBack, partial, &running)
}

func (s *Store) recordMachineApplyFailure(ctx context.Context, machineID string, desired int64, message string, nginxRolledBack, partial bool, running *int64) error {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var uncertainVersion int64
	if partial {
		uncertainVersion = desired
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO nginx_blacklist_apply_failures (machine_id, desired_version, nginx_rolled_back, nginx_partial, nginx_uncertain_version)
		SELECT id, ?, ?, ?, ? FROM machines WHERE id = ? AND COALESCE(?, applied_version) < ?
		ON CONFLICT(machine_id) DO UPDATE SET desired_version = excluded.desired_version,
			nginx_rolled_back = excluded.nginx_rolled_back, nginx_partial = excluded.nginx_partial,
			nginx_uncertain_version = MAX(excluded.nginx_uncertain_version, CASE WHEN
				(SELECT last_error FROM machines WHERE id = excluded.machine_id) <> ''
				THEN nginx_blacklist_apply_failures.nginx_uncertain_version ELSE 0 END)
		WHERE excluded.desired_version >= nginx_blacklist_apply_failures.desired_version`, desired, nginxRolledBack, partial, uncertainVersion, machineID, running, desired); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE machines SET last_error = ?, updated_at = ? WHERE id = ? AND COALESCE(?, applied_version) < ?
		AND EXISTS (SELECT 1 FROM nginx_blacklist_apply_failures WHERE machine_id = ? AND desired_version = ?)`,
		message, toUnixNano(time.Now()), machineID, running, desired, machineID, desired); err != nil {
		return err
	}
	return tx.Commit()
}
