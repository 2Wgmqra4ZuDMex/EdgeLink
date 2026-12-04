package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"edgelink/internal/domain"
)

func readNginxSite(ctx context.Context, tx *sql.Tx, siteID string) (*domain.NginxConfig, error) {
	cfg, err := scanNginxConfig(tx.QueryRowContext(ctx, `SELECT `+nginxConfigSelectCols+` FROM nginx_configs WHERE id = ?`, siteID))
	return cfg, translateErr(err, false)
}

func writeAutoBlacklist(ctx context.Context, tx *sql.Tx, site *domain.NginxConfig, now time.Time) error {
	raw, err := json.Marshal(site.AutoBlacklist)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE nginx_configs SET auto_blacklist_json = ?, version = version + 1, updated_at = ? WHERE id = ?`,
		string(raw), toUnixNano(now), site.ID)
	return err
}

func (s *Store) SetNginxAutoBlacklist(ctx context.Context, siteID, machineID string, siteVersion int64, enabled *bool, allowlist *[]string) (bool, error) {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	site, err := readNginxSite(ctx, tx, siteID)
	if err != nil {
		return false, err
	}
	if site.MachineID != machineID || site.Version != siteVersion {
		return false, fmt.Errorf("%w: 站点或黑名单已变化，请刷新后重新确认", domain.ErrConflict)
	}
	if !site.SupportsNginxAutoBlacklist() {
		return false, fmt.Errorf("%w: 此站点不支持自动拉黑", domain.ErrInvalidInput)
	}
	auto := &site.AutoBlacklist
	changed := enabled != nil && auto.Enabled != *enabled
	dispatch := changed && site.Enabled // Start or stop the edge's site log binding.
	if enabled != nil {
		auto.Enabled = *enabled
		if !auto.Enabled {
			auto.Entries = nil
		}
	}
	if allowlist != nil {
		if len(*allowlist) > maxNginxBlacklistEntries {
			return false, fmt.Errorf("%w: 自动拉黑白名单最多 200 条", domain.ErrInvalidInput)
		}
		var addresses []string
		for _, raw := range *allowlist {
			address, _ := blacklistAddress(raw)
			if address == "" {
				return false, fmt.Errorf("%w: 请输入有效的白名单 IP 或网段", domain.ErrInvalidInput)
			}
			addresses = append(addresses, address)
		}
		slices.Sort(addresses)
		addresses = slices.Compact(addresses)
		changed = changed || !slices.Equal(addresses, auto.Allowlist)
		auto.Allowlist = addresses
		allowed := newBlacklistPrefixIndex(addresses)
		before := len(auto.Entries)
		auto.Entries = slices.DeleteFunc(auto.Entries, func(entry domain.NginxBlacklistEntry) bool {
			_, prefix := blacklistAddress(entry.Address)
			return prefix.IsValid() && allowed.covering(prefix, "") != ""
		})
		dispatch = dispatch || before != len(auto.Entries)
	}
	if !changed && !dispatch {
		return false, nil
	}
	if err := writeAutoBlacklist(ctx, tx, site, time.Now()); err != nil {
		return false, err
	}
	if dispatch {
		if err := bumpNginxDesiredVersion(ctx, tx, site.MachineID); err != nil {
			return false, err
		}
	}
	return dispatch, tx.Commit()
}

func (s *Store) ListNginxAutoBlacklistSites(ctx context.Context) ([]domain.NginxConfig, error) {
	return listNginxAutoBlacklistSites(ctx, s.readDB, "")
}

func listNginxAutoBlacklistSites(ctx context.Context, db dbRunner, machineID string) ([]domain.NginxConfig, error) {
	query := `SELECT ` + nginxConfigSelectCols + ` FROM nginx_configs
		WHERE json_extract(auto_blacklist_json, '$.enabled') = 1`
	var args []any
	if machineID != "" {
		query += ` AND machine_id = ?`
		args = append(args, machineID)
	}
	rows, err := db.QueryContext(ctx, query+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectNginxConfigs(rows)
}

// SweepNginxAutoBlacklist commits new and expired entries for one machine together.
func (s *Store) SweepNginxAutoBlacklist(ctx context.Context, machineID string, now time.Time, reports []domain.NginxAutoBlacklistCandidates) (bool, error) {
	if machineID == "" {
		return false, domain.ErrInvalidInput
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	sites, err := listNginxAutoBlacklistSites(ctx, tx, machineID)
	if err != nil || len(sites) == 0 {
		return false, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT public_ip FROM machines WHERE public_ip <> ''`)
	if err != nil {
		return false, err
	}
	own := make(map[netip.Addr]bool)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return false, err
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			own[addr.Unmap()] = true
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	bySite := make(map[string]domain.NginxAutoBlacklistCandidates, len(reports))
	for _, report := range reports {
		bySite[report.SiteID] = report
	}
	remaining, changed := 3, false
	for i := range sites {
		site := &sites[i]
		auto := &site.AutoBlacklist
		before := len(auto.Entries)
		policy, err := readNginxBlacklistPolicy(site)
		if err != nil {
			return false, err
		}
		allow := newBlacklistPrefixIndex(append(slices.Clone(auto.Allowlist), policy.allow...))
		manual := newBlacklistPrefixIndex(policy.deny)
		manualCount := len(blacklistAddresses(policy.deny))
		auto.Entries = slices.DeleteFunc(auto.Entries, func(entry domain.NginxBlacklistEntry) bool {
			addr, err := netip.ParseAddr(entry.Address)
			_, prefix := blacklistAddress(entry.Address)
			return err != nil || own[addr.Unmap()] || allow.covering(prefix, "") != "" ||
				manual.covering(prefix, "") != "" || entry.ExpiresAt == nil || !entry.ExpiresAt.After(now)
		})
		siteChanged := before != len(auto.Entries)
		report := bySite[site.ID]
		if site.Enabled && site.SupportsNginxAutoBlacklist() && report.SiteVersion == site.Version {
			expires := now.Add(time.Hour)
			for _, address := range report.Addresses {
				if remaining == 0 || len(auto.Entries)+manualCount >= maxNginxBlacklistEntries {
					break
				}
				addr, err := netip.ParseAddr(address)
				if err != nil || addr.Zone() != "" {
					continue
				}
				addr = addr.Unmap()
				address, prefix := blacklistAddress(addr.String())
				if own[addr] || allow.covering(prefix, "") != "" || manual.covering(prefix, "") != "" ||
					slices.ContainsFunc(auto.Entries, func(entry domain.NginxBlacklistEntry) bool { return entry.Address == address }) {
					continue
				}
				auto.Entries = append(auto.Entries, domain.NginxBlacklistEntry{
					Address: address, Source: "automatic", AddedAt: &now, ExpiresAt: &expires,
					Note: "十分钟内多次触发敏感路径拦截",
				})
				remaining--
				siteChanged = true
			}
		}
		if siteChanged {
			if err := writeAutoBlacklist(ctx, tx, site, now); err != nil {
				return false, err
			}
			changed = true
		}
	}
	if changed {
		if err := bumpNginxDesiredVersion(ctx, tx, machineID); err != nil {
			return false, err
		}
	}
	return changed, tx.Commit()
}
