package sqlite

import (
	"context"
	"database/sql"
	"time"

	"edgelink/internal/domain"
	"github.com/google/uuid"
)

func applyCloudflareMigration(ctx context.Context, tx *sql.Tx) error {
	// Older, partial schemas may not have a certificate table yet.
	cols, err := tableColumns(ctx, tx, "certificates")
	if err != nil {
		return err
	}
	if len(cols) > 0 && !cols["cloudflare_zone_id"] {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE certificates ADD COLUMN cloudflare_zone_id TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `CREATE TABLE cloudflare_record_links (
 zone_id TEXT NOT NULL, record_id TEXT NOT NULL, zone_name TEXT NOT NULL,
 access_id TEXT NOT NULL REFERENCES access_credentials(id) ON DELETE RESTRICT,
 machine_id TEXT REFERENCES machines(id) ON DELETE SET NULL,
 original_id TEXT NOT NULL, machine_name TEXT NOT NULL, machine_ip TEXT NOT NULL,
 name TEXT NOT NULL, type TEXT NOT NULL, content TEXT NOT NULL, proxied INTEGER NOT NULL,
 ttl INTEGER NOT NULL, modified_on TEXT NOT NULL, version TEXT NOT NULL,
 PRIMARY KEY(zone_id,record_id));
 CREATE TRIGGER cloudflare_machine_removed AFTER UPDATE OF machine_id ON cloudflare_record_links
 WHEN OLD.machine_id IS NOT NULL AND NEW.machine_id IS NULL
 BEGIN UPDATE cloudflare_record_links SET version=lower(hex(randomblob(16))) WHERE zone_id=NEW.zone_id AND record_id=NEW.record_id; END;
 CREATE TABLE machine_lease_dates (machine_id TEXT PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE, lease_date TEXT NOT NULL);`)
	if err != nil {
		return err
	}
	machines, err := tableColumns(ctx, tx, "machines")
	if err != nil {
		return err
	}
	if machines["public_ip"] && machines["name"] {
		_, err = tx.ExecContext(ctx, `CREATE TRIGGER cloudflare_machine_changed AFTER UPDATE OF public_ip,name ON machines
 WHEN OLD.public_ip IS NOT NEW.public_ip OR OLD.name IS NOT NEW.name
 BEGIN UPDATE cloudflare_record_links SET version=lower(hex(randomblob(16))) WHERE machine_id=NEW.id; END;`)
	}
	return err
}

func (s *Store) ListCloudflareLinks(ctx context.Context, machineID string) ([]domain.CloudflareLink, error) {
	// Snapshot and current owner must be read together. Machine changes also
	// invalidate the CAS version, including an offline local unlink confirmation.
	rows, err := s.readDB.QueryContext(ctx, `SELECT l.zone_id,l.record_id,l.zone_name,l.access_id,l.machine_id,
	 l.original_id,l.machine_name,l.machine_ip,l.name,l.type,l.content,l.proxied,l.ttl,l.modified_on,l.version,m.public_ip,m.name
	 FROM cloudflare_record_links l LEFT JOIN machines m ON m.id=l.machine_id
	 WHERE ?='' OR l.original_id=? ORDER BY l.machine_name,l.name,l.record_id`, machineID, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CloudflareLink{}
	for rows.Next() {
		var l domain.CloudflareLink
		if err := rows.Scan(&l.ZoneID, &l.RecordID, &l.ZoneName, &l.AccessID, &l.MachineID, &l.OriginalID, &l.MachineName, &l.MachineIP, &l.Name, &l.Type, &l.Content, &l.Proxied, &l.TTL, &l.ModifiedOn, &l.Version, &l.CurrentIP, &l.CurrentName); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func linkResult(res sql.Result, err error) error {
	if err != nil {
		return translateErr(err, false)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return domain.ErrConflict
	}
	return nil
}

// A single conditional statement also checks that the selected machine still
// matches what the administrator confirmed while Cloudflare was being read.
func (s *Store) SaveCloudflareLink(ctx context.Context, l domain.CloudflareLink) error {
	args := []any{l.ZoneName, l.AccessID, l.OriginalID, l.OriginalID, l.MachineName, l.MachineIP, l.Name, l.Type, l.Content, l.Proxied, l.TTL, l.ModifiedOn, uuid.NewString(), l.ZoneID, l.RecordID}
	match := ` EXISTS (SELECT 1 FROM machines WHERE id=? AND name=? AND public_ip=?)`
	args = append(args, l.OriginalID, l.MachineName, l.MachineIP)
	if l.Version == "" {
		return linkResult(s.writeDB.ExecContext(ctx, `INSERT INTO cloudflare_record_links (zone_name,access_id,machine_id,original_id,machine_name,machine_ip,name,type,content,proxied,ttl,modified_on,version,zone_id,record_id) SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE`+match+` ON CONFLICT(zone_id,record_id) DO NOTHING`, args...))
	}
	return linkResult(s.writeDB.ExecContext(ctx, `UPDATE cloudflare_record_links SET zone_name=?,access_id=?,machine_id=?,original_id=?,machine_name=?,machine_ip=?,name=?,type=?,content=?,proxied=?,ttl=?,modified_on=?,version=? WHERE zone_id=? AND record_id=? AND`+match+` AND version=?`, append(args, l.Version)...))
}

func (s *Store) DeleteCloudflareLink(ctx context.Context, z, r, v string) error {
	return linkResult(s.writeDB.ExecContext(ctx, `DELETE FROM cloudflare_record_links WHERE zone_id=? AND record_id=? AND version=?`, z, r, v))
}
func (s *Store) ListMachineLeaseDates(ctx context.Context) (map[string]string, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT machine_id,lease_date FROM machine_lease_dates`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	dates := map[string]string{}
	for rows.Next() {
		var id, date string
		if err := rows.Scan(&id, &date); err != nil {
			return nil, err
		}
		dates[id] = date
	}
	return dates, rows.Err()
}
func (s *Store) SetMachineLeaseDate(ctx context.Context, id, date string) error {
	if date == "" {
		_, err := s.writeDB.ExecContext(ctx, `DELETE FROM machine_lease_dates WHERE machine_id=?`, id)
		return err
	}
	if _, err := time.Parse(time.DateOnly, date); err != nil {
		return domain.ErrInvalidInput
	}
	_, err := s.writeDB.ExecContext(ctx, `INSERT INTO machine_lease_dates VALUES (?,?) ON CONFLICT(machine_id) DO UPDATE SET lease_date=excluded.lease_date`, id, date)
	return translateErr(err, false)
}
