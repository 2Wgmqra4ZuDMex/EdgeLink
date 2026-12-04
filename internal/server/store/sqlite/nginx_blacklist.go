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

// Preserve V10/V11 migration records for existing development databases.
func retainRetiredBlacklistMigration(context.Context, *sql.Tx) error { return nil }

// The site policy supplies the addresses compiled for Nginx. The blacklist
// entries table records provenance and expiration for manually added addresses.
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
	rows, err := tx.QueryContext(ctx, `SELECT address FROM nginx_blacklist_entries WHERE site_id = ? AND removed_at IS NULL AND added_at IS NOT NULL`, old.ID)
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
	cfg, err := readNginxSite(ctx, tx, siteID)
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
	cfg, err := readNginxSite(ctx, tx, siteID)
	if err != nil {
		return view, err
	}
	view.MachineID, view.SiteVersion = cfg.MachineID, cfg.Version
	view.ManualSupported = cfg.SupportsNginxBlacklist()
	view.AutoSupported = cfg.SupportsNginxAutoBlacklist()
	view.AutoLogEnabled = cfg.NginxAutoBlacklistLogEnabled()
	view.AutoEnabled = cfg.AutoBlacklist.Enabled
	view.AutoAllowlist = append([]string{}, cfg.AutoBlacklist.Allowlist...)
	if !view.ManualSupported {
		return view, nil
	}
	policy, err := readNginxBlacklistPolicy(cfg)
	if err != nil {
		return view, err
	}
	view.AllowOnly = len(policy.allow) > 0
	now := time.Now().UTC()
	rows, err := tx.QueryContext(ctx, `SELECT address, actor, note, added_at, expires_at
		FROM nginx_blacklist_entries WHERE site_id = ? AND removed_at IS NULL`, siteID)
	if err != nil {
		return view, err
	}
	defer rows.Close()
	metadata := make(map[string]domain.NginxBlacklistEntry)
	for rows.Next() {
		var entry domain.NginxBlacklistEntry
		var added, expiry sql.NullInt64
		if err := rows.Scan(&entry.Address, &entry.Actor, &entry.Note, &added, &expiry); err != nil {
			return view, err
		}
		entry.Source = "manual"
		entry.AddedAt, entry.ExpiresAt = nullInt64ToTimePtr(added), nullInt64ToTimePtr(expiry)
		metadata[entry.Address] = entry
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
			entry = domain.NginxBlacklistEntry{Address: address, Source: "historical"}
		}
		if overlap := deny.overlap(prefix, address); overlap != "" {
			entry.OtherDenies = []string{overlap}
		}
		entry.OutsideAllowlist = view.AllowOnly && allow.covering(prefix, "") == ""
		view.Entries = append(view.Entries, entry)
	}
	for _, entry := range cfg.AutoBlacklist.Entries {
		if entry.ExpiresAt != nil && !entry.ExpiresAt.After(now) {
			view.ExpirationPending++
		}
		_, prefix := blacklistAddress(entry.Address)
		if overlap := deny.overlap(prefix, ""); overlap != "" {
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
	if machineID != "" {
		if err := bumpNginxDesiredVersion(ctx, tx, machineID); err != nil {
			return "", err
		}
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
	if change.Auto {
		if !change.Remove {
			return "", domain.ErrInvalidInput
		}
		auto := &cfg.AutoBlacklist
		before := len(auto.Entries)
		auto.Entries = slices.DeleteFunc(auto.Entries, func(entry domain.NginxBlacklistEntry) bool { return entry.Address == address })
		if before == len(auto.Entries) {
			return "", nil
		}
		if change.AutoAllow && !slices.Contains(auto.Allowlist, address) {
			if len(auto.Allowlist) >= maxNginxBlacklistEntries {
				return "", fmt.Errorf("%w: 自动拉黑白名单最多 200 条", domain.ErrInvalidInput)
			}
			auto.Allowlist = append(auto.Allowlist, address)
			slices.Sort(auto.Allowlist)
		}
		return cfg.MachineID, writeAutoBlacklist(ctx, tx, cfg, now)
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
		_, prefix := blacklistAddress(address)
		cfg.AutoBlacklist.Entries = slices.DeleteFunc(cfg.AutoBlacklist.Entries, func(entry domain.NginxBlacklistEntry) bool {
			addr, err := netip.ParseAddr(entry.Address)
			return err == nil && prefix.Contains(addr)
		})
		if len(blacklistAddresses(policy.deny))+len(cfg.AutoBlacklist.Entries) >= maxNginxBlacklistEntries {
			return "", nginxBlacklistLimitError()
		}
		policy.deny = append(policy.deny, address)
	}
	vars, err := policy.encode()
	if err != nil {
		return "", err
	}
	autoRaw, err := json.Marshal(cfg.AutoBlacklist)
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE nginx_configs SET template_vars_json = ?, auto_blacklist_json = ?, version = version + 1, updated_at = ? WHERE id = ?`, vars, string(autoRaw), toUnixNano(now), siteID); err != nil {
		return "", err
	}
	if change.Remove {
		_, err = tx.ExecContext(ctx, `DELETE FROM nginx_blacklist_entries WHERE site_id = ? AND address = ?`, siteID, address)
	} else {
		// desired_version and removed_at are retained in the V9 schema for existing databases.
		_, err = tx.ExecContext(ctx, `INSERT INTO nginx_blacklist_entries (site_id, address, actor, note, added_at, expires_at, desired_version)
			VALUES (?, ?, ?, ?, ?, ?, 0) ON CONFLICT(site_id, address) DO UPDATE SET actor = excluded.actor, note = excluded.note,
			added_at = excluded.added_at, expires_at = excluded.expires_at, removed_at = NULL`,
			siteID, address, change.Actor, change.Note, toUnixNano(now), nullTimeToInt64(change.ExpiresAt))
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
	out := make([]string, 0, len(machines))
	for id := range machines {
		out = append(out, id)
	}
	slices.Sort(out)
	for _, machineID := range out {
		if err := bumpNginxDesiredVersion(ctx, tx, machineID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// Site edits preserve metadata only for addresses still on the blacklist.
func reconcileBlacklistMetadata(ctx context.Context, tx *sql.Tx, cfg *domain.NginxConfig) error {
	policy, err := readNginxBlacklistPolicy(cfg)
	if err != nil {
		// Low-level callers historically could persist drafts with invalid template JSON.
		return nil
	}
	active := blacklistAddresses(policy.deny)
	rows, err := tx.QueryContext(ctx, `SELECT address, removed_at IS NOT NULL FROM nginx_blacklist_entries WHERE site_id = ?`, cfg.ID)
	if err != nil {
		return err
	}
	var discard []string
	for rows.Next() {
		var address string
		var removed bool
		if err := rows.Scan(&address, &removed); err != nil {
			rows.Close()
			return err
		}
		if removed || !active[address] {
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
	return nil
}
