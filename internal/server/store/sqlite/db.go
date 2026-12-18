package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"modernc.org/sqlite"

	"edgelink/internal/domain"
)

const driverName = "sqlite"

// Store is the pure-Go modernc.org/sqlite implementation of domain.Store.
type Store struct {
	writeDB  *sql.DB
	readDB   *sql.DB
	isMemory bool
}

var _ domain.Store = (*Store)(nil)

type dbRunner interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Open opens (or creates) a SQLite database at dsn, enforces WAL/FK/busy_timeout PRAGMAs,
// runs idempotent schema migrations, and configures a serialized write pool plus concurrent read pool.
func Open(dsn string) (*Store, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("%w: empty sqlite dsn", domain.ErrInvalidInput)
	}

	isMemory := isMemoryDSN(dsn)
	if !isMemory && !strings.HasPrefix(dsn, "file:") {
		basePath := dsn
		if idx := strings.IndexByte(basePath, '?'); idx >= 0 {
			basePath = basePath[:idx]
		}
		dir := filepath.Dir(basePath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("sqlite: create directory %q: %w", dir, err)
			}
		}
	}

	writeDSN := buildDSN(dsn, false)
	writeDB, err := sql.Open(driverName, writeDSN)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open write db: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)

	if err := configureWriteConnection(writeDB); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	if err := migrate(context.Background(), writeDB); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	readDB := writeDB
	if !isMemory {
		readDSN := buildDSN(dsn, true)
		readDB, err = sql.Open(driverName, readDSN)
		if err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("sqlite: open read db: %w", err)
		}
		maxConns := runtime.NumCPU()
		if maxConns < 4 {
			maxConns = 4
		}
		readDB.SetMaxOpenConns(maxConns)
		readDB.SetMaxIdleConns(4)
		readDB.SetConnMaxLifetime(0)

		if err := readDB.Ping(); err != nil {
			_ = readDB.Close()
			_ = writeDB.Close()
			return nil, fmt.Errorf("sqlite: ping read db: %w", err)
		}
	}

	return &Store{
		writeDB:  writeDB,
		readDB:   readDB,
		isMemory: isMemory,
	}, nil
}

// Close closes the read pool, checkpoints WAL on file-backed DBs, and closes the write pool.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.readDB != nil && s.readDB != s.writeDB {
		if err := s.readDB.Close(); err != nil {
			errs = append(errs, fmt.Errorf("sqlite: close read db: %w", err))
		}
		s.readDB = nil
	}
	if s.writeDB != nil {
		if !s.isMemory {
			_, _ = s.writeDB.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
		}
		if err := s.writeDB.Close(); err != nil {
			errs = append(errs, fmt.Errorf("sqlite: close write db: %w", err))
		}
		s.writeDB = nil
	}
	return errors.Join(errs...)
}

func configureWriteConnection(db *sql.DB) error {
	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, stmt := range pragmas {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("sqlite: execute %q: %w", stmt, err)
		}
	}
	return nil
}

func isMemoryDSN(dsn string) bool {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	return lower == ":memory:" || strings.Contains(lower, ":memory:") || strings.Contains(lower, "mode=memory")
}

func buildDSN(dsn string, readOnly bool) string {
	base := dsn
	rawQuery := ""
	if idx := strings.IndexByte(dsn, '?'); idx >= 0 {
		base = dsn[:idx]
		rawQuery = dsn[idx+1:]
	}

	existing := url.Values{}
	if rawQuery != "" {
		if parsed, err := url.ParseQuery(rawQuery); err == nil {
			existing = parsed
		}
	}

	type kv struct {
		key string
		val string
	}
	var desired []kv
	if readOnly {
		desired = []kv{
			{"_busy_timeout", "5000"},
			{"_foreign_keys", "on"},
			{"_query_only", "1"},
		}
	} else {
		desired = []kv{
			{"_busy_timeout", "5000"},
			{"_foreign_keys", "on"},
			{"_journal_mode", "wal"},
			{"_synchronous", "NORMAL"},
			{"_txlock", "immediate"},
		}
	}

	var added []string
	for _, pair := range desired {
		if !existing.Has(pair.key) {
			added = append(added, pair.key+"="+pair.val)
		}
	}
	if len(added) == 0 {
		return dsn
	}
	if rawQuery == "" {
		return base + "?" + strings.Join(added, "&")
	}
	return base + "?" + rawQuery + "&" + strings.Join(added, "&")
}

type migration struct {
	version int
	name    string
	apply   func(ctx context.Context, tx *sql.Tx) error
}

func migrate(ctx context.Context, db *sql.DB) error {
	return migrateThrough(ctx, db, 0)
}

func migrateThrough(ctx context.Context, db *sql.DB, lastVersion int) error {
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INTEGER PRIMARY KEY,
			name       TEXT NOT NULL,
			applied_at INTEGER NOT NULL
		);
	`); err != nil {
		return fmt.Errorf("sqlite: create schema_migrations: %w", err)
	}

	applied, err := loadAppliedMigrations(ctx, db)
	if err != nil {
		return err
	}

	migrations := []migration{
		{
			version: 1,
			name:    "initial_schema",
			apply: func(ctx context.Context, tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, initialSchemaSQL); err != nil {
					return fmt.Errorf("sqlite: apply migration v1: %w", err)
				}
				return nil
			},
		},
		{
			version: 2,
			name:    "machines_forward_compat",
			apply:   applyMigrationV2ForwardCompat,
		},
		{
			version: 3,
			name:    "auth_replay_and_revoked_jtis",
			apply:   applyMigrationV3AuthHardening,
		},
		{
			version: 4,
			name:    "machine_dns_settings_and_ops_audit",
			apply:   applyMigrationV4DNSAndOpsAudit,
		},
		{
			version: 5,
			name:    "alerts_and_monitoring",
			apply:   applyMigrationV5Alerts,
		},
		{
			version: 6,
			name:    "portal_and_plans_v6",
			apply:   applyMigrationV6PortalAndPlans,
		},
		{
			version: 7,
			name:    "tunnels_and_net_tune_v7",
			apply:   applyMigrationV7TunnelsAndNetTune,
		},
		{
			version: 8,
			name:    "quic_congestion_and_obfs_v8",
			apply:   applyMigrationV8QuicCongestionAndObfs,
		},
		{
			version: 9,
			name:    "nginx_blacklist_v9",
			apply:   applyMigrationV9NginxBlacklist,
		},
		{
			version: 10,
			name:    "nginx_blacklist_version_boundaries_v10",
			apply:   retainRetiredBlacklistMigration,
		},
		{
			version: 11,
			name:    "nginx_blacklist_confirmation_v11",
			apply:   retainRetiredBlacklistMigration,
		},
		{
			version: 12,
			name:    "nginx_auto_blacklist_v12",
			apply: func(ctx context.Context, tx *sql.Tx) error {
				// Some older schemas recorded the initial migration without the Nginx table.
				if _, err := tx.ExecContext(ctx, nginxConfigSchemaSQL); err != nil {
					return err
				}
				_, err := tx.ExecContext(ctx, `ALTER TABLE nginx_configs ADD COLUMN auto_blacklist_json TEXT NOT NULL DEFAULT '{}'`)
				return err
			},
		},
		{
			version: 13,
			name:    "node_outbound_tag_v13",
			apply: func(ctx context.Context, tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, nodeSchemaSQL); err != nil {
					return err
				}
				_, err := tx.ExecContext(ctx, `ALTER TABLE nodes ADD COLUMN outbound_tag TEXT NOT NULL DEFAULT ''`)
				return err
			},
		},
		{version: 14, name: "cloudflare_links_and_leases", apply: applyCloudflareMigration},
	}

	for _, m := range migrations {
		if lastVersion > 0 && m.version > lastVersion {
			break
		}
		if applied[m.version] {
			continue
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("sqlite: begin migration v%d: %w", m.version, err)
		}
		if err := m.apply(ctx, tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
			m.version,
			m.name,
			time.Now().UTC().UnixNano(),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("sqlite: record migration v%d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("sqlite: commit migration v%d: %w", m.version, err)
		}
	}
	return nil
}

func loadAppliedMigrations(ctx context.Context, db *sql.DB) (map[int]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: query schema_migrations: %w", err)
	}
	defer rows.Close()

	applied := make(map[int]bool)
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("sqlite: scan schema_migrations: %w", err)
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: iterate schema_migrations: %w", err)
	}
	return applied, nil
}

func applyMigrationV2ForwardCompat(ctx context.Context, tx *sql.Tx) error {
	cols, err := tableColumns(ctx, tx, "machines")
	if err != nil {
		return fmt.Errorf("sqlite: inspect machines columns: %w", err)
	}

	requiredCols := []struct {
		name string
		ddl  string
	}{
		{"network_mode", "ALTER TABLE machines ADD COLUMN network_mode TEXT NOT NULL DEFAULT 'public'"},
		{"edge_443_mode", "ALTER TABLE machines ADD COLUMN edge_443_mode TEXT NOT NULL DEFAULT 'nginx_stream_sni'"},
		{"dns_mode", "ALTER TABLE machines ADD COLUMN dns_mode TEXT NOT NULL DEFAULT 'system'"},
		{"ops_ssh_enabled", "ALTER TABLE machines ADD COLUMN ops_ssh_enabled INTEGER NOT NULL DEFAULT 0"},
	}
	for _, col := range requiredCols {
		if cols[col.name] {
			continue
		}
		if _, err := tx.ExecContext(ctx, col.ddl); err != nil {
			return fmt.Errorf("sqlite: add machines.%s: %w", col.name, err)
		}
	}
	return nil
}

func applyMigrationV3AuthHardening(ctx context.Context, tx *sql.Tx) error {
	var hasAdminConfig int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'admin_config'`).Scan(&hasAdminConfig); err != nil {
		return fmt.Errorf("sqlite: check admin_config existence: %w", err)
	}
	if hasAdminConfig > 0 {
		cols, err := tableColumns(ctx, tx, "admin_config")
		if err != nil {
			return fmt.Errorf("sqlite: inspect admin_config columns: %w", err)
		}
		if !cols["last_totp_step"] {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE admin_config ADD COLUMN last_totp_step INTEGER NOT NULL DEFAULT -1`); err != nil {
				return fmt.Errorf("sqlite: add admin_config.last_totp_step: %w", err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS revoked_jtis (
			jti        TEXT PRIMARY KEY,
			expires_at INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_revoked_jtis_exp ON revoked_jtis(expires_at);
	`); err != nil {
		return fmt.Errorf("sqlite: create revoked_jtis: %w", err)
	}
	return nil
}

func applyMigrationV4DNSAndOpsAudit(ctx context.Context, tx *sql.Tx) error {
	cols, err := tableColumns(ctx, tx, "machines")
	if err != nil {
		return fmt.Errorf("sqlite: inspect machines columns for v4: %w", err)
	}
	if !cols["dns_settings_json"] {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE machines ADD COLUMN dns_settings_json TEXT NOT NULL DEFAULT '{}'`); err != nil {
			return fmt.Errorf("sqlite: add machines.dns_settings_json: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS ops_audit_logs (
			id           TEXT PRIMARY KEY,
			session_id   TEXT NOT NULL UNIQUE,
			machine_id   TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
			operator_id  TEXT NOT NULL DEFAULT '',
			mode         TEXT NOT NULL,
			target_addr  TEXT NOT NULL DEFAULT '',
			ttl_sec      INTEGER NOT NULL,
			status       TEXT NOT NULL DEFAULT 'active',
			close_reason TEXT NOT NULL DEFAULT '',
			bytes_tx     INTEGER NOT NULL DEFAULT 0,
			bytes_rx     INTEGER NOT NULL DEFAULT 0,
			opened_at    INTEGER NOT NULL,
			expires_at   INTEGER NOT NULL,
			closed_at    INTEGER NULL
		);
		CREATE INDEX IF NOT EXISTS idx_ops_audit_machine_time ON ops_audit_logs(machine_id, opened_at DESC);
	`); err != nil {
		return fmt.Errorf("sqlite: create ops_audit_logs: %w", err)
	}
	return nil
}

func applyMigrationV5Alerts(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS alert_channels (
			id         TEXT PRIMARY KEY,
			name       TEXT NOT NULL,
			type       TEXT NOT NULL,
			config_enc TEXT NOT NULL DEFAULT '',
			enabled    INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS alert_rules (
			id               TEXT PRIMARY KEY,
			name             TEXT NOT NULL,
			event_type       TEXT NOT NULL,
			threshold_json   TEXT NOT NULL DEFAULT '{}',
			channel_ids_json TEXT NOT NULL DEFAULT '[]',
			enabled          INTEGER NOT NULL DEFAULT 1,
			created_at       INTEGER NOT NULL,
			updated_at       INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_alert_rules_event_enabled ON alert_rules(event_type, enabled);
		CREATE TABLE IF NOT EXISTS alert_events (
			id              TEXT PRIMARY KEY,
			rule_id         TEXT NULL REFERENCES alert_rules(id) ON DELETE SET NULL,
			event_type      TEXT NOT NULL,
			severity        TEXT NOT NULL DEFAULT 'warning',
			machine_id      TEXT NULL,
			certificate_id  TEXT NULL,
			title           TEXT NOT NULL DEFAULT '',
			message         TEXT NOT NULL DEFAULT '',
			delivery_status TEXT NOT NULL DEFAULT 'pending',
			delivery_error  TEXT NOT NULL DEFAULT '',
			created_at      INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_alert_events_created_at ON alert_events(created_at DESC);
	`); err != nil {
		return fmt.Errorf("sqlite: create alerts tables: %w", err)
	}
	return nil
}

func applyMigrationV6PortalAndPlans(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS portal_settings (
			id                   INTEGER PRIMARY KEY CHECK (id = 1),
			enabled              INTEGER NOT NULL DEFAULT 0,
			portal_path          TEXT NOT NULL DEFAULT '/portal',
			site_title           TEXT NOT NULL DEFAULT 'EdgeLink',
			announcement         TEXT NOT NULL DEFAULT '',
			registration_enabled INTEGER NOT NULL DEFAULT 0,
			invite_code_enc      TEXT NOT NULL DEFAULT '',
			timezone             TEXT NOT NULL DEFAULT 'Asia/Shanghai',
			created_at           INTEGER NOT NULL,
			updated_at           INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS traffic_reset_logs (
			id                TEXT PRIMARY KEY,
			user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			plan_id           TEXT NULL REFERENCES plans(id) ON DELETE SET NULL,
			reset_strategy    TEXT NOT NULL DEFAULT 'none',
			reason            TEXT NOT NULL DEFAULT '',
			prev_traffic_up   INTEGER NOT NULL DEFAULT 0,
			prev_traffic_down INTEGER NOT NULL DEFAULT 0,
			reset_at          INTEGER NOT NULL,
			created_at        INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_traffic_reset_logs_user_time ON traffic_reset_logs(user_id, reset_at DESC);
	`); err != nil {
		return fmt.Errorf("sqlite: create portal/reset tables: %w", err)
	}

	var hasPlans int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'plans'`).Scan(&hasPlans); err != nil {
		return fmt.Errorf("sqlite: check plans existence: %w", err)
	}
	if hasPlans > 0 {
		planCols, err := tableColumns(ctx, tx, "plans")
		if err != nil {
			return fmt.Errorf("sqlite: inspect plans columns: %w", err)
		}
		planAdds := []struct {
			name string
			ddl  string
		}{
			{"description", "ALTER TABLE plans ADD COLUMN description TEXT NOT NULL DEFAULT ''"},
			{"reset_day", "ALTER TABLE plans ADD COLUMN reset_day INTEGER NOT NULL DEFAULT 0"},
			{"sort_order", "ALTER TABLE plans ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0"},
		}
		for _, col := range planAdds {
			if planCols[col.name] {
				continue
			}
			if _, err := tx.ExecContext(ctx, col.ddl); err != nil {
				return fmt.Errorf("sqlite: add plans.%s: %w", col.name, err)
			}
		}
	}

	var hasUsers int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'users'`).Scan(&hasUsers); err != nil {
		return fmt.Errorf("sqlite: check users existence: %w", err)
	}
	if hasUsers > 0 {
		userCols, err := tableColumns(ctx, tx, "users")
		if err != nil {
			return fmt.Errorf("sqlite: inspect users columns: %w", err)
		}
		userAdds := []struct {
			name string
			ddl  string
		}{
			{"plan_id", "ALTER TABLE users ADD COLUMN plan_id TEXT NULL REFERENCES plans(id) ON DELETE SET NULL"},
			{"reset_strategy", "ALTER TABLE users ADD COLUMN reset_strategy TEXT NOT NULL DEFAULT 'none'"},
			{"reset_day", "ALTER TABLE users ADD COLUMN reset_day INTEGER NOT NULL DEFAULT 0"},
			{"next_traffic_reset_at", "ALTER TABLE users ADD COLUMN next_traffic_reset_at INTEGER NULL"},
			{"last_traffic_reset_at", "ALTER TABLE users ADD COLUMN last_traffic_reset_at INTEGER NULL"},
			{"expiry_synced_at", "ALTER TABLE users ADD COLUMN expiry_synced_at INTEGER NULL"},
		}
		for _, col := range userAdds {
			if userCols[col.name] {
				continue
			}
			if _, err := tx.ExecContext(ctx, col.ddl); err != nil {
				return fmt.Errorf("sqlite: add users.%s: %w", col.name, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `
			CREATE INDEX IF NOT EXISTS idx_users_next_reset ON users(next_traffic_reset_at);
			CREATE INDEX IF NOT EXISTS idx_users_plan ON users(plan_id);
		`); err != nil {
			return fmt.Errorf("sqlite: create users v6 indexes: %w", err)
		}
	}

	return nil
}

func applyMigrationV7TunnelsAndNetTune(ctx context.Context, tx *sql.Tx) error {
	var hasMachines int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'machines'`).Scan(&hasMachines); err != nil {
		return fmt.Errorf("sqlite: check machines existence for v7: %w", err)
	}
	if hasMachines > 0 {
		mCols, err := tableColumns(ctx, tx, "machines")
		if err != nil {
			return fmt.Errorf("sqlite: inspect machines columns for v7: %w", err)
		}
		if !mCols["net_tune_profile"] {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE machines ADD COLUMN net_tune_profile TEXT NOT NULL DEFAULT 'off'`); err != nil {
				return fmt.Errorf("sqlite: add machines.net_tune_profile: %w", err)
			}
		}
	}

	var hasTunnels int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'reverse_tunnels'`).Scan(&hasTunnels); err != nil {
		return fmt.Errorf("sqlite: check reverse_tunnels existence for v7: %w", err)
	}
	if hasTunnels > 0 {
		tCols, err := tableColumns(ctx, tx, "reverse_tunnels")
		if err != nil {
			return fmt.Errorf("sqlite: inspect reverse_tunnels columns for v7: %w", err)
		}
		adds := []struct {
			name string
			ddl  string
		}{
			{"entry_bind_addr", "ALTER TABLE reverse_tunnels ADD COLUMN entry_bind_addr TEXT NOT NULL DEFAULT ''"},
			{"certificate_id", "ALTER TABLE reverse_tunnels ADD COLUMN certificate_id TEXT NULL REFERENCES certificates(id) ON DELETE SET NULL"},
			{"protocols", "ALTER TABLE reverse_tunnels ADD COLUMN protocols TEXT NOT NULL DEFAULT 'auto'"},
			{"tls_fingerprint", "ALTER TABLE reverse_tunnels ADD COLUMN tls_fingerprint TEXT NOT NULL DEFAULT ''"},
		}
		for _, col := range adds {
			if tCols[col.name] {
				continue
			}
			if _, err := tx.ExecContext(ctx, col.ddl); err != nil {
				return fmt.Errorf("sqlite: add reverse_tunnels.%s: %w", col.name, err)
			}
		}
	}

	return nil
}

func applyMigrationV8QuicCongestionAndObfs(ctx context.Context, tx *sql.Tx) error {
	var hasTunnels int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'reverse_tunnels'`).Scan(&hasTunnels); err != nil {
		return fmt.Errorf("sqlite: check reverse_tunnels existence for v8: %w", err)
	}
	if hasTunnels == 0 {
		return nil
	}

	tCols, err := tableColumns(ctx, tx, "reverse_tunnels")
	if err != nil {
		return fmt.Errorf("sqlite: inspect reverse_tunnels columns for v8: %w", err)
	}
	adds := []struct {
		name string
		ddl  string
	}{
		{"congestion_control", "ALTER TABLE reverse_tunnels ADD COLUMN congestion_control TEXT NOT NULL DEFAULT 'bbr'"},
		{"up_mbps", "ALTER TABLE reverse_tunnels ADD COLUMN up_mbps INTEGER NOT NULL DEFAULT 0"},
		{"down_mbps", "ALTER TABLE reverse_tunnels ADD COLUMN down_mbps INTEGER NOT NULL DEFAULT 0"},
		{"obfs_type", "ALTER TABLE reverse_tunnels ADD COLUMN obfs_type TEXT NOT NULL DEFAULT ''"},
	}
	for _, col := range adds {
		if tCols[col.name] {
			continue
		}
		if _, err := tx.ExecContext(ctx, col.ddl); err != nil {
			return fmt.Errorf("sqlite: add reverse_tunnels.%s for v8: %w", col.name, err)
		}
	}
	return nil
}

func tableColumns(ctx context.Context, q dbRunner, table string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s);", table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

func translateErr(err error, isDelete bool) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrNotFound
	}
	var sqliteErr *sqlite.Error
	if errors.As(err, &sqliteErr) {
		switch sqliteErr.Code() {
		case 2067, 1555: // SQLITE_CONSTRAINT_UNIQUE, SQLITE_CONSTRAINT_PRIMARYKEY
			return fmt.Errorf("%w: %v", domain.ErrConflict, err)
		case 787: // SQLITE_CONSTRAINT_FOREIGNKEY
			if isDelete {
				return fmt.Errorf("%w: %v", domain.ErrConflict, err)
			}
			return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		case 1811: // SQLITE_CONSTRAINT_TRIGGER (SQLite FK RESTRICT/parent check on DELETE)
			if isDelete && strings.Contains(strings.ToUpper(err.Error()), "FOREIGN KEY") {
				return fmt.Errorf("%w: %v", domain.ErrConflict, err)
			}
			return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		case 275, 1299: // SQLITE_CONSTRAINT_CHECK, SQLITE_CONSTRAINT_NOTNULL
			return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		case 19: // Generic SQLITE_CONSTRAINT
			return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		}
	}
	return err
}

var (
	minUnixNanoTime = time.Unix(0, math.MinInt64).UTC()
	maxUnixNanoTime = time.Unix(0, math.MaxInt64).UTC()
)

func clampUnixNanoTime(t time.Time) time.Time {
	t = t.UTC()
	if t.After(maxUnixNanoTime) {
		return maxUnixNanoTime
	}
	if t.Before(minUnixNanoTime) {
		return minUnixNanoTime
	}
	return t
}

func toUnixNano(t time.Time) int64 {
	if t.IsZero() {
		return time.Now().UTC().UnixNano()
	}
	t = t.UTC()
	if t.After(maxUnixNanoTime) {
		return math.MaxInt64
	}
	if t.Before(minUnixNanoTime) {
		return math.MinInt64
	}
	return t.UnixNano()
}

func nullTimeToInt64(t *time.Time) sql.NullInt64 {
	if t == nil || t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{
		Int64: toUnixNano(*t),
		Valid: true,
	}
}

func int64ToTime(ns int64) time.Time {
	return time.Unix(0, ns).UTC()
}

func nullInt64ToTimePtr(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.Unix(0, v.Int64).UTC()
	return &t
}

func nullStrFromPtr(p *string) sql.NullString {
	if p == nil || *p == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: *p, Valid: true}
}

func strPtrFromNull(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	s := v.String
	return &s
}

func cloneStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	s := *p
	return &s
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func intToBool(v int) bool {
	return v != 0
}

func marshalStringSlice(items []string) (string, error) {
	if items == nil {
		items = []string{}
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "", fmt.Errorf("%w: marshal string slice: %v", domain.ErrInvalidInput, err)
	}
	return string(b), nil
}

func unmarshalStringSlice(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{}, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal string slice: %w", err)
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

const nginxConfigSchemaSQL = `
-- 6. nginx_configs
CREATE TABLE IF NOT EXISTS nginx_configs (
	id                 TEXT PRIMARY KEY,
	machine_id         TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	kind               TEXT NOT NULL,
	name               TEXT NOT NULL,
	domains            TEXT NOT NULL DEFAULT '[]',
	listen_ports       TEXT NOT NULL DEFAULT '[]',
	certificate_id     TEXT NULL REFERENCES certificates(id) ON DELETE SET NULL,
	template_id        TEXT NOT NULL DEFAULT '',
	template_vars_json TEXT NOT NULL DEFAULT '{}',
	raw_content        TEXT NOT NULL DEFAULT '',
	enabled            INTEGER NOT NULL DEFAULT 1,
	version            INTEGER NOT NULL DEFAULT 1,
	created_at         INTEGER NOT NULL,
	updated_at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nginx_configs_machine ON nginx_configs(machine_id);
`

const initialSchemaSQL = `
-- 1. admin_config
CREATE TABLE IF NOT EXISTS admin_config (
	id                 INTEGER PRIMARY KEY CHECK (id = 1),
	admin_path         TEXT NOT NULL,
	username           TEXT NOT NULL,
	password_hash      TEXT NOT NULL,
	totp_secret_enc    TEXT NOT NULL DEFAULT '',
	totp_enabled       INTEGER NOT NULL DEFAULT 0,
	last_totp_step     INTEGER NOT NULL DEFAULT -1,
	session_secret_enc TEXT NOT NULL DEFAULT '',
	created_at         INTEGER NOT NULL,
	updated_at         INTEGER NOT NULL
);

-- 1b. revoked_jtis
CREATE TABLE IF NOT EXISTS revoked_jtis (
	jti        TEXT PRIMARY KEY,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_jtis_exp ON revoked_jtis(expires_at);

-- 2. machines
CREATE TABLE IF NOT EXISTS machines (
	id                TEXT PRIMARY KEY,
	name              TEXT NOT NULL,
	region            TEXT NOT NULL DEFAULT '',
	public_ip         TEXT NOT NULL DEFAULT '',
	network_mode      TEXT NOT NULL DEFAULT 'public',
	edge_443_mode     TEXT NOT NULL DEFAULT 'nginx_stream_sni',
	dns_mode          TEXT NOT NULL DEFAULT 'system',
	dns_settings_json TEXT NOT NULL DEFAULT '{}',
	net_tune_profile  TEXT NOT NULL DEFAULT 'off',
	ops_ssh_enabled   INTEGER NOT NULL DEFAULT 0,
	token_hash        TEXT NOT NULL UNIQUE,
	status            TEXT NOT NULL DEFAULT 'offline',
	capabilities_json TEXT NOT NULL DEFAULT '{}',
	desired_version   INTEGER NOT NULL DEFAULT 1,
	applied_version   INTEGER NOT NULL DEFAULT 0,
	last_error        TEXT NOT NULL DEFAULT '',
	last_seen_at      INTEGER NULL,
	telemetry_json    TEXT NOT NULL DEFAULT '{}',
	created_at        INTEGER NOT NULL,
	updated_at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_machines_status ON machines(status);

-- 3. access_credentials
CREATE TABLE IF NOT EXISTS access_credentials (
	id            TEXT PRIMARY KEY,
	name          TEXT NOT NULL,
	provider_type TEXT NOT NULL,
	secret_enc    TEXT NOT NULL,
	created_at    INTEGER NOT NULL
);

-- 4. certificates
CREATE TABLE IF NOT EXISTS certificates (
	id               TEXT PRIMARY KEY,
	domains          TEXT NOT NULL DEFAULT '[]',
	sans_hash        TEXT NOT NULL DEFAULT '',
	acme_provider    TEXT NOT NULL DEFAULT '',
	challenge_type   TEXT NOT NULL DEFAULT '',
	access_id        TEXT NULL REFERENCES access_credentials(id) ON DELETE SET NULL,
	cert_pem         TEXT NOT NULL DEFAULT '',
	private_key_enc  TEXT NOT NULL DEFAULT '',
	issuer           TEXT NOT NULL DEFAULT '',
	not_before       INTEGER NULL,
	not_after        INTEGER NULL,
	auto_renew       INTEGER NOT NULL DEFAULT 1,
	last_renew_error TEXT NOT NULL DEFAULT '',
	status           TEXT NOT NULL DEFAULT 'pending',
	created_at       INTEGER NOT NULL,
	updated_at       INTEGER NOT NULL
);

-- 5. cert_deployments
CREATE TABLE IF NOT EXISTS cert_deployments (
	id                    TEXT PRIMARY KEY,
	certificate_id        TEXT NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
	deployer_type         TEXT NOT NULL,
	target_machine_id     TEXT NULL REFERENCES machines(id) ON DELETE CASCADE,
	target_path_cert      TEXT NOT NULL DEFAULT '',
	target_path_key       TEXT NOT NULL DEFAULT '',
	access_id             TEXT NULL REFERENCES access_credentials(id) ON DELETE SET NULL,
	config_json           TEXT NOT NULL DEFAULT '{}',
	last_deployed_version INTEGER NOT NULL DEFAULT 0,
	status                TEXT NOT NULL DEFAULT 'pending',
	last_error            TEXT NOT NULL DEFAULT '',
	created_at            INTEGER NOT NULL,
	updated_at            INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cert_deployments_cert ON cert_deployments(certificate_id);
CREATE INDEX IF NOT EXISTS idx_cert_deployments_machine ON cert_deployments(target_machine_id);

` + nginxConfigSchemaSQL + `

-- 7. inbounds
CREATE TABLE IF NOT EXISTS inbounds (
	id             TEXT PRIMARY KEY,
	machine_id     TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	tag            TEXT NOT NULL,
	protocol       TEXT NOT NULL,
	listen         TEXT NOT NULL DEFAULT '0.0.0.0',
	listen_port    INTEGER NOT NULL,
	tls_mode       TEXT NOT NULL DEFAULT 'none',
	certificate_id TEXT NULL REFERENCES certificates(id) ON DELETE SET NULL,
	transport_json TEXT NOT NULL DEFAULT '{}',
	settings_json  TEXT NOT NULL DEFAULT '{}',
	enabled        INTEGER NOT NULL DEFAULT 1,
	version        INTEGER NOT NULL DEFAULT 1,
	created_at     INTEGER NOT NULL,
	updated_at     INTEGER NOT NULL,
	UNIQUE(machine_id, tag)
);
CREATE INDEX IF NOT EXISTS idx_inbounds_machine ON inbounds(machine_id);

-- 8. outbounds
CREATE TABLE IF NOT EXISTS outbounds (
	id                 TEXT PRIMARY KEY,
	machine_id         TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	tag                TEXT NOT NULL,
	type               TEXT NOT NULL,
	detour_outbound_id TEXT NULL REFERENCES outbounds(id) ON DELETE SET NULL,
	settings_json      TEXT NOT NULL DEFAULT '{}',
	enabled            INTEGER NOT NULL DEFAULT 1,
	created_at         INTEGER NOT NULL,
	updated_at         INTEGER NOT NULL,
	UNIQUE(machine_id, tag)
);
CREATE INDEX IF NOT EXISTS idx_outbounds_machine ON outbounds(machine_id);

-- 9. route_rules
CREATE TABLE IF NOT EXISTS route_rules (
	id           TEXT PRIMARY KEY,
	machine_id   TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	priority     INTEGER NOT NULL DEFAULT 0,
	match_json   TEXT NOT NULL DEFAULT '{}',
	outbound_tag TEXT NOT NULL,
	enabled      INTEGER NOT NULL DEFAULT 1,
	created_at   INTEGER NOT NULL,
	updated_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_route_rules_machine_priority ON route_rules(machine_id, priority);

-- 10. reverse_tunnels
CREATE TABLE IF NOT EXISTS reverse_tunnels (
	id                    TEXT PRIMARY KEY,
	name                  TEXT NOT NULL,
	entry_machine_id      TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	target_machine_id     TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	transport             TEXT NOT NULL DEFAULT 'wireguard',
	entry_listen_endpoint TEXT NOT NULL DEFAULT '',
	entry_bind_addr       TEXT NOT NULL DEFAULT '',
	entry_local_port      INTEGER NOT NULL,
	target_inbound_id     TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
	certificate_id        TEXT NULL REFERENCES certificates(id) ON DELETE SET NULL,
	protocols             TEXT NOT NULL DEFAULT 'auto',
	tls_fingerprint       TEXT NOT NULL DEFAULT '',
	congestion_control    TEXT NOT NULL DEFAULT 'bbr',
	up_mbps               INTEGER NOT NULL DEFAULT 0,
	down_mbps             INTEGER NOT NULL DEFAULT 0,
	obfs_type             TEXT NOT NULL DEFAULT '',
	secret_enc            TEXT NOT NULL DEFAULT '',
	status                TEXT NOT NULL DEFAULT 'pending',
	latency_ms            INTEGER NOT NULL DEFAULT 0,
	last_connected_at     INTEGER NULL,
	enabled               INTEGER NOT NULL DEFAULT 1,
	created_at            INTEGER NOT NULL,
	updated_at            INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reverse_tunnels_entry ON reverse_tunnels(entry_machine_id);
CREATE INDEX IF NOT EXISTS idx_reverse_tunnels_target ON reverse_tunnels(target_machine_id);

-- 11. nodes
` + nodeSchemaSQL + `

-- 12. user_groups
` + remainingInitialSchemaSQL

const nodeSchemaSQL = `
CREATE TABLE IF NOT EXISTS nodes (
	id                TEXT PRIMARY KEY,
	name              TEXT NOT NULL,
	inbound_id        TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
	entry_machine_id  TEXT NULL REFERENCES machines(id) ON DELETE SET NULL,
	server_addr       TEXT NOT NULL,
	server_port       INTEGER NOT NULL,
	sni               TEXT NOT NULL DEFAULT '',
	host_header       TEXT NOT NULL DEFAULT '',
	tls_enabled       INTEGER NOT NULL DEFAULT 0,
	rate              REAL NOT NULL DEFAULT 1.0,
	sort_order        INTEGER NOT NULL DEFAULT 0,
	tags              TEXT NOT NULL DEFAULT '[]',
	extra_params_json TEXT NOT NULL DEFAULT '{}',
	visible           INTEGER NOT NULL DEFAULT 1,
	created_at        INTEGER NOT NULL,
	updated_at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_inbound ON nodes(inbound_id);
CREATE INDEX IF NOT EXISTS idx_nodes_sort ON nodes(sort_order, created_at);
`

const remainingInitialSchemaSQL = `
CREATE TABLE IF NOT EXISTS user_groups (
	id                          TEXT PRIMARY KEY,
	name                        TEXT NOT NULL UNIQUE,
	default_traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
	reset_strategy              TEXT NOT NULL DEFAULT 'none',
	speed_limit_mbps            INTEGER NOT NULL DEFAULT 0,
	device_limit                INTEGER NOT NULL DEFAULT 0,
	remark                      TEXT NOT NULL DEFAULT '',
	created_at                  INTEGER NOT NULL,
	updated_at                  INTEGER NOT NULL
);

-- 13. users
CREATE TABLE IF NOT EXISTS users (
	id                    TEXT PRIMARY KEY,
	username              TEXT NOT NULL UNIQUE,
	email                 TEXT NOT NULL DEFAULT '',
	password_hash         TEXT NOT NULL DEFAULT '',
	role                  TEXT NOT NULL DEFAULT 'member',
	group_id              TEXT NOT NULL REFERENCES user_groups(id) ON DELETE RESTRICT,
	plan_id               TEXT NULL REFERENCES plans(id) ON DELETE SET NULL,
	uuid                  TEXT NOT NULL UNIQUE,
	sub_token             TEXT NOT NULL UNIQUE,
	traffic_used_up       INTEGER NOT NULL DEFAULT 0,
	traffic_used_down     INTEGER NOT NULL DEFAULT 0,
	traffic_limit_bytes   INTEGER NOT NULL DEFAULT 0,
	reset_strategy        TEXT NOT NULL DEFAULT 'none',
	reset_day             INTEGER NOT NULL DEFAULT 0,
	next_traffic_reset_at INTEGER NULL,
	last_traffic_reset_at INTEGER NULL,
	expired_at            INTEGER NULL,
	expiry_synced_at      INTEGER NULL,
	banned                INTEGER NOT NULL DEFAULT 0,
	created_at            INTEGER NOT NULL,
	updated_at            INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_group_active ON users(group_id, banned, expired_at);
CREATE INDEX IF NOT EXISTS idx_users_next_reset ON users(next_traffic_reset_at);
CREATE INDEX IF NOT EXISTS idx_users_plan ON users(plan_id);

-- 14. group_nodes
CREATE TABLE IF NOT EXISTS group_nodes (
	group_id TEXT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
	node_id  TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	PRIMARY KEY (group_id, node_id)
);
CREATE INDEX IF NOT EXISTS idx_group_nodes_node ON group_nodes(node_id, group_id);

-- 15. subscription_tokens
CREATE TABLE IF NOT EXISTS subscription_tokens (
	id           TEXT PRIMARY KEY,
	user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	token_hash   TEXT NOT NULL UNIQUE,
	name         TEXT NOT NULL DEFAULT '',
	client_hint  TEXT NOT NULL DEFAULT '',
	last_used_at INTEGER NULL,
	revoked_at   INTEGER NULL,
	created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sub_tokens_user ON subscription_tokens(user_id);

-- 16. traffic_logs
CREATE TABLE IF NOT EXISTS traffic_logs (
	id             TEXT PRIMARY KEY,
	user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	node_id        TEXT NULL REFERENCES nodes(id) ON DELETE SET NULL,
	machine_id     TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	upload_bytes   INTEGER NOT NULL DEFAULT 0,
	download_bytes INTEGER NOT NULL DEFAULT 0,
	rate_applied   REAL NOT NULL DEFAULT 1.0,
	recorded_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_logs_user_time ON traffic_logs(user_id, recorded_at DESC);

-- 17. traffic_reports
CREATE TABLE IF NOT EXISTS traffic_reports (
	report_id    TEXT PRIMARY KEY,
	machine_id   TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	window_start INTEGER NOT NULL,
	window_end   INTEGER NOT NULL,
	record_count INTEGER NOT NULL DEFAULT 0,
	created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_reports_machine ON traffic_reports(machine_id, created_at DESC);

-- 18. plans
CREATE TABLE IF NOT EXISTS plans (
	id                  TEXT PRIMARY KEY,
	name                TEXT NOT NULL,
	description         TEXT NOT NULL DEFAULT '',
	group_id            TEXT NOT NULL REFERENCES user_groups(id) ON DELETE RESTRICT,
	traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
	reset_strategy      TEXT NOT NULL DEFAULT 'none',
	reset_day           INTEGER NOT NULL DEFAULT 0,
	duration_days       INTEGER NOT NULL DEFAULT 0,
	price_cents         INTEGER NOT NULL DEFAULT 0,
	currency            TEXT NOT NULL DEFAULT 'USD',
	sort_order          INTEGER NOT NULL DEFAULT 0,
	visible             INTEGER NOT NULL DEFAULT 1,
	created_at          INTEGER NOT NULL,
	updated_at          INTEGER NOT NULL
);

-- 19. payment_gateways
CREATE TABLE IF NOT EXISTS payment_gateways (
	id         TEXT PRIMARY KEY,
	driver     TEXT NOT NULL,
	name       TEXT NOT NULL,
	config_enc TEXT NOT NULL DEFAULT '',
	enabled    INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

-- 20. orders
CREATE TABLE IF NOT EXISTS orders (
	id           TEXT PRIMARY KEY,
	trade_no     TEXT NOT NULL UNIQUE,
	user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	plan_id      TEXT NOT NULL REFERENCES plans(id) ON DELETE RESTRICT,
	gateway_id   TEXT NOT NULL REFERENCES payment_gateways(id) ON DELETE RESTRICT,
	amount_cents INTEGER NOT NULL DEFAULT 0,
	status       TEXT NOT NULL DEFAULT 'pending',
	paid_at      INTEGER NULL,
	created_at   INTEGER NOT NULL,
	updated_at   INTEGER NOT NULL
);

-- 21. entitlement_grants
CREATE TABLE IF NOT EXISTS entitlement_grants (
	id          TEXT PRIMARY KEY,
	user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	source_type TEXT NOT NULL,
	source_id   TEXT NOT NULL,
	group_id    TEXT NULL REFERENCES user_groups(id) ON DELETE SET NULL,
	delta_bytes INTEGER NOT NULL DEFAULT 0,
	extend_days INTEGER NOT NULL DEFAULT 0,
	applied_at  INTEGER NOT NULL,
	UNIQUE(source_type, source_id)
);
CREATE INDEX IF NOT EXISTS idx_entitlement_grants_user ON entitlement_grants(user_id, applied_at DESC);

-- 22. portal_settings
CREATE TABLE IF NOT EXISTS portal_settings (
	id                   INTEGER PRIMARY KEY CHECK (id = 1),
	enabled              INTEGER NOT NULL DEFAULT 0,
	portal_path          TEXT NOT NULL DEFAULT '/portal',
	site_title           TEXT NOT NULL DEFAULT 'EdgeLink',
	announcement         TEXT NOT NULL DEFAULT '',
	registration_enabled INTEGER NOT NULL DEFAULT 0,
	invite_code_enc      TEXT NOT NULL DEFAULT '',
	timezone             TEXT NOT NULL DEFAULT 'Asia/Shanghai',
	created_at           INTEGER NOT NULL,
	updated_at           INTEGER NOT NULL
);

-- 23. traffic_reset_logs
CREATE TABLE IF NOT EXISTS traffic_reset_logs (
	id                TEXT PRIMARY KEY,
	user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	plan_id           TEXT NULL REFERENCES plans(id) ON DELETE SET NULL,
	reset_strategy    TEXT NOT NULL DEFAULT 'none',
	reason            TEXT NOT NULL DEFAULT '',
	prev_traffic_up   INTEGER NOT NULL DEFAULT 0,
	prev_traffic_down INTEGER NOT NULL DEFAULT 0,
	reset_at          INTEGER NOT NULL,
	created_at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_reset_logs_user_time ON traffic_reset_logs(user_id, reset_at DESC);
`
