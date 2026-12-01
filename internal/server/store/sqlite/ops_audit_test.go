package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
)

func TestMigrationV4AndOpsAudit(t *testing.T) {
	ctx := context.Background()

	// 1. Seed a legacy V3 database without machines.dns_settings_json and without ops_audit_logs.
	dbPath := filepath.Join(t.TempDir(), "v3_upgrade.db")
	rawDB, err := sql.Open(driverName, dbPath)
	if err != nil {
		t.Fatalf("sql.Open v3 db failed: %v", err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at INTEGER NOT NULL
		);
		INSERT INTO schema_migrations (version, name, applied_at) VALUES
			(1, 'initial_schema', 1),
			(2, 'machines_forward_compat', 2),
			(3, 'auth_replay_and_revoked_jtis', 3);
		CREATE TABLE admin_config (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			admin_path TEXT NOT NULL,
			username TEXT NOT NULL,
			password_hash TEXT NOT NULL,
			totp_secret_enc TEXT NOT NULL DEFAULT '',
			totp_enabled INTEGER NOT NULL DEFAULT 0,
			last_totp_step INTEGER NOT NULL DEFAULT -1,
			session_secret_enc TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);
		CREATE TABLE revoked_jtis (
			jti TEXT PRIMARY KEY,
			expires_at INTEGER NOT NULL
		);
		CREATE TABLE machines (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			region TEXT NOT NULL DEFAULT '',
			public_ip TEXT NOT NULL DEFAULT '',
			network_mode TEXT NOT NULL DEFAULT 'public',
			edge_443_mode TEXT NOT NULL DEFAULT 'nginx_stream_sni',
			dns_mode TEXT NOT NULL DEFAULT 'system',
			ops_ssh_enabled INTEGER NOT NULL DEFAULT 0,
			token_hash TEXT NOT NULL UNIQUE,
			status TEXT NOT NULL DEFAULT 'offline',
			capabilities_json TEXT NOT NULL DEFAULT '{}',
			desired_version INTEGER NOT NULL DEFAULT 1,
			applied_version INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			last_seen_at INTEGER NULL,
			telemetry_json TEXT NOT NULL DEFAULT '{}',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);
		INSERT INTO machines (id, name, token_hash, created_at, updated_at)
		VALUES ('m-legacy', 'legacy-edge', 'tok-hash-legacy', 1000, 1000);
	`)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy v3 schema failed: %v", err)
	}
	_ = rawDB.Close()

	// Open with Store -> applies V4 cleanly.
	upgraded, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v3->v4 upgraded DB failed: %v", err)
	}
	legacyM, err := upgraded.GetMachine(ctx, "m-legacy")
	if err != nil {
		_ = upgraded.Close()
		t.Fatalf("GetMachine(m-legacy) failed: %v", err)
	}
	if legacyM.DNSSettingsJSON != "{}" {
		_ = upgraded.Close()
		t.Fatalf("expected legacy machine dns_settings_json='{}', got %q", legacyM.DNSSettingsJSON)
	}
	if err := upgraded.Close(); err != nil {
		t.Fatalf("close upgraded DB failed: %v", err)
	}

	// Re-open same DB -> V4 is idempotent and preserves existing data.
	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open upgraded DB failed: %v", err)
	}
	legacyM2, err := reopened.GetMachine(ctx, "m-legacy")
	if err != nil || legacyM2.Name != "legacy-edge" || legacyM2.DNSSettingsJSON != "{}" {
		_ = reopened.Close()
		t.Fatalf("re-open data mismatch: %+v, err=%v", legacyM2, err)
	}
	var migCount int
	if err := reopened.readDB.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&migCount); err != nil {
		_ = reopened.Close()
		t.Fatalf("count schema_migrations failed: %v", err)
	}
	if migCount < 4 {
		_ = reopened.Close()
		t.Fatalf("expected at least 4 migrations on upgraded DB, got %d", migCount)
	}
	var v4Applied int
	if err := reopened.readDB.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 4`).Scan(&v4Applied); err != nil || v4Applied != 1 {
		_ = reopened.Close()
		t.Fatalf("expected migration v4 applied, got count=%d err=%v", v4Applied, err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("close reopened DB failed: %v", err)
	}

	// 2. Full V4 store tests on fresh DB.
	st := newTestStore(t)

	// DNSSettingsJSON default and custom persistence on Machine Create/Update.
	m1 := &domain.Machine{
		Name:          "edge-entry-01",
		Region:        "US",
		PublicIP:      "203.0.113.10",
		DNSMode:       domain.DNSModeUnboundLocal,
		OpsSSHEnabled: true,
		TokenHash:     crypto.HashToken("tok-entry"),
	}
	if err := st.CreateMachine(ctx, m1); err != nil {
		t.Fatalf("CreateMachine m1 failed: %v", err)
	}
	if m1.DNSSettingsJSON != "{}" {
		t.Fatalf("expected default DNSSettingsJSON='{}', got %q", m1.DNSSettingsJSON)
	}
	gotM1, err := st.GetMachine(ctx, m1.ID)
	if err != nil || gotM1.DNSSettingsJSON != "{}" {
		t.Fatalf("GetMachine m1 DNSSettingsJSON=%q, err=%v", gotM1.DNSSettingsJSON, err)
	}

	m1.DNSSettingsJSON = `{"cache_limit_mb":64,"do_ip6":true}`
	if err := st.UpdateMachine(ctx, m1); err != nil {
		t.Fatalf("UpdateMachine m1 failed: %v", err)
	}
	gotM1, err = st.GetMachine(ctx, m1.ID)
	if err != nil || gotM1.DNSSettingsJSON != `{"cache_limit_mb":64,"do_ip6":true}` {
		t.Fatalf("expected updated DNSSettingsJSON, got %q, err=%v", gotM1.DNSSettingsJSON, err)
	}

	// Clearing DNSSettingsJSON on update normalizes back to "{}".
	m1.DNSSettingsJSON = "  "
	if err := st.UpdateMachine(ctx, m1); err != nil {
		t.Fatalf("UpdateMachine m1 empty dns_settings failed: %v", err)
	}
	gotM1, err = st.GetMachine(ctx, m1.ID)
	if err != nil || gotM1.DNSSettingsJSON != "{}" {
		t.Fatalf("expected normalized DNSSettingsJSON='{}', got %q, err=%v", gotM1.DNSSettingsJSON, err)
	}

	m2 := &domain.Machine{
		Name:            "edge-nat-01",
		Region:          "CN",
		NetworkMode:     domain.NetworkModeNatReverse,
		DNSMode:         domain.DNSModeUnboundLocal,
		DNSSettingsJSON: `{"cache_limit_mb":16}`,
		OpsSSHEnabled:   true,
		TokenHash:       crypto.HashToken("tok-nat"),
	}
	if err := st.CreateMachine(ctx, m2); err != nil {
		t.Fatalf("CreateMachine m2 failed: %v", err)
	}

	// OpsAuditLog CRUD, filtering, close, conflict, and cascade delete.
	t0 := time.Unix(1700000000, 0).UTC()
	log1 := &domain.OpsAuditLog{
		SessionID:  "sess-pty-1",
		MachineID:  m1.ID,
		OperatorID: "admin-1",
		Mode:       domain.OpsSessionModeWebPTY,
		TTLSec:     300,
		OpenedAt:   t0,
		ExpiresAt:  t0.Add(300 * time.Second),
	}
	if err := st.CreateOpsAuditLog(ctx, log1); err != nil {
		t.Fatalf("CreateOpsAuditLog log1 failed: %v", err)
	}
	if log1.ID == "" || log1.Status != "active" {
		t.Fatalf("unexpected defaults on log1: %+v", log1)
	}

	// Duplicate session_id -> ErrConflict
	dupLog := &domain.OpsAuditLog{
		SessionID: "sess-pty-1",
		MachineID: m1.ID,
		Mode:      domain.OpsSessionModeWebPTY,
		TTLSec:    120,
	}
	if err := st.CreateOpsAuditLog(ctx, dupLog); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate session_id, got %v", err)
	}

	// Invalid machine_id -> ErrInvalidInput (FK constraint)
	if err := st.CreateOpsAuditLog(ctx, &domain.OpsAuditLog{
		SessionID: "sess-missing-m",
		MachineID: "no-such-machine",
		Mode:      domain.OpsSessionModeWebPTY,
		TTLSec:    60,
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for missing machine FK, got %v", err)
	}

	// Invalid mode -> ErrInvalidInput
	if err := st.CreateOpsAuditLog(ctx, &domain.OpsAuditLog{
		SessionID: "sess-bad-mode",
		MachineID: m1.ID,
		Mode:      domain.OpsSessionMode("shell"),
		TTLSec:    60,
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid mode, got %v", err)
	}

	log2 := &domain.OpsAuditLog{
		SessionID:  "sess-ssh-1",
		MachineID:  m2.ID,
		OperatorID: "admin-2",
		Mode:       domain.OpsSessionModeReverseSSHTCP,
		TargetAddr: "127.0.0.1:22",
		TTLSec:     600,
		OpenedAt:   t0.Add(10 * time.Second),
		ExpiresAt:  t0.Add(610 * time.Second),
	}
	if err := st.CreateOpsAuditLog(ctx, log2); err != nil {
		t.Fatalf("CreateOpsAuditLog log2 failed: %v", err)
	}

	gotLog1, err := st.GetOpsAuditLogBySessionID(ctx, "sess-pty-1")
	if err != nil || gotLog1.OperatorID != "admin-1" || gotLog1.ClosedAt != nil {
		t.Fatalf("GetOpsAuditLogBySessionID failed: %+v, err=%v", gotLog1, err)
	}
	if _, err := st.GetOpsAuditLogBySessionID(ctx, "missing-sess"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing session_id, got %v", err)
	}

	allLogs, err := st.ListOpsAuditLogs(ctx, "", 0)
	if err != nil || len(allLogs) != 2 || allLogs[0].SessionID != "sess-ssh-1" || allLogs[1].SessionID != "sess-pty-1" {
		t.Fatalf("ListOpsAuditLogs unfiltered/ordering mismatch: %+v, err=%v", allLogs, err)
	}
	limitedLogs, err := st.ListOpsAuditLogs(ctx, "", 1)
	if err != nil || len(limitedLogs) != 1 || limitedLogs[0].SessionID != "sess-ssh-1" {
		t.Fatalf("ListOpsAuditLogs limit=1 mismatch: %+v, err=%v", limitedLogs, err)
	}
	m2Logs, err := st.ListOpsAuditLogs(ctx, m2.ID, 10)
	if err != nil || len(m2Logs) != 1 || m2Logs[0].SessionID != "sess-ssh-1" {
		t.Fatalf("ListOpsAuditLogs by machineID mismatch: %+v, err=%v", m2Logs, err)
	}

	closedAt := t0.Add(45 * time.Second)
	if err := st.CloseOpsAuditLog(ctx, "sess-pty-1", "closed", "operator_closed", 1024, 4096, closedAt); err != nil {
		t.Fatalf("CloseOpsAuditLog failed: %v", err)
	}
	gotClosed, err := st.GetOpsAuditLogBySessionID(ctx, "sess-pty-1")
	if err != nil {
		t.Fatalf("GetOpsAuditLogBySessionID after close failed: %v", err)
	}
	if gotClosed.Status != "closed" || gotClosed.CloseReason != "operator_closed" ||
		gotClosed.BytesTX != 1024 || gotClosed.BytesRX != 4096 ||
		gotClosed.ClosedAt == nil || !gotClosed.ClosedAt.Equal(closedAt) {
		t.Fatalf("unexpected closed ops audit log: %+v", gotClosed)
	}
	if err := st.CloseOpsAuditLog(ctx, "missing-sess", "closed", "none", 0, 0, closedAt); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound closing missing session, got %v", err)
	}

	// ListOutbounds, ListRouteRules, ListReverseTunnels, UpdateReverseTunnelStatus.
	out1 := &domain.Outbound{MachineID: m1.ID, Tag: "direct", Type: domain.OutboundTypeDirect, SettingsJSON: `{}`, Enabled: true}
	out2 := &domain.Outbound{MachineID: m2.ID, Tag: "socks-out", Type: domain.OutboundTypeSocks, SettingsJSON: `{"server":"127.0.0.1"}`, Enabled: true}
	if err := st.CreateOutbound(ctx, out1); err != nil {
		t.Fatalf("CreateOutbound out1 failed: %v", err)
	}
	if err := st.CreateOutbound(ctx, out2); err != nil {
		t.Fatalf("CreateOutbound out2 failed: %v", err)
	}
	allOutbounds, err := st.ListOutbounds(ctx)
	if err != nil || len(allOutbounds) != 2 {
		t.Fatalf("ListOutbounds expected 2, got %d, err=%v", len(allOutbounds), err)
	}

	rr1 := &domain.RouteRule{MachineID: m1.ID, Priority: 20, MatchJSON: `{"domain":["b.example"]}`, OutboundTag: "direct", Enabled: true}
	rr2 := &domain.RouteRule{MachineID: m2.ID, Priority: 5, MatchJSON: `{"domain":["a.example"]}`, OutboundTag: "socks-out", Enabled: true}
	if err := st.CreateRouteRule(ctx, rr1); err != nil {
		t.Fatalf("CreateRouteRule rr1 failed: %v", err)
	}
	if err := st.CreateRouteRule(ctx, rr2); err != nil {
		t.Fatalf("CreateRouteRule rr2 failed: %v", err)
	}
	allRules, err := st.ListRouteRules(ctx)
	if err != nil || len(allRules) != 2 || allRules[0].ID != rr2.ID || allRules[1].ID != rr1.ID {
		t.Fatalf("ListRouteRules expected 2 ordered by priority, got %+v, err=%v", allRules, err)
	}

	in2 := &domain.Inbound{MachineID: m2.ID, Tag: "vless-nat", Protocol: domain.ProtocolVLESS, Listen: "127.0.0.1", ListenPort: 10443, Enabled: true}
	if err := st.CreateInbound(ctx, in2); err != nil {
		t.Fatalf("CreateInbound in2 failed: %v", err)
	}
	tun := &domain.ReverseTunnel{
		Name:                "nat-to-entry",
		EntryMachineID:      m1.ID,
		TargetMachineID:     m2.ID,
		Transport:           domain.TunnelTransportWSSYamux,
		EntryListenEndpoint: "wss://entry.example.com/tun",
		EntryLocalPort:      20001,
		TargetInboundID:     in2.ID,
		SecretEnc:           "enc",
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, tun); err != nil {
		t.Fatalf("CreateReverseTunnel failed: %v", err)
	}
	allTuns, err := st.ListReverseTunnels(ctx)
	if err != nil || len(allTuns) != 1 || allTuns[0].ID != tun.ID {
		t.Fatalf("ListReverseTunnels expected 1, got %+v, err=%v", allTuns, err)
	}

	connAt := t0.Add(2 * time.Minute)
	if err := st.UpdateReverseTunnelStatus(ctx, tun.ID, "connected", 28, &connAt); err != nil {
		t.Fatalf("UpdateReverseTunnelStatus connected failed: %v", err)
	}
	gotTun, err := st.GetReverseTunnel(ctx, tun.ID)
	if err != nil || gotTun.Status != "connected" || gotTun.LatencyMS != 28 ||
		gotTun.LastConnectedAt == nil || !gotTun.LastConnectedAt.Equal(connAt) {
		t.Fatalf("GetReverseTunnel after connected update unexpected: %+v, err=%v", gotTun, err)
	}

	// Updating with nil lastConnectedAt preserves previous LastConnectedAt.
	if err := st.UpdateReverseTunnelStatus(ctx, tun.ID, "disconnected", 0, nil); err != nil {
		t.Fatalf("UpdateReverseTunnelStatus disconnected failed: %v", err)
	}
	gotTun2, err := st.GetReverseTunnel(ctx, tun.ID)
	if err != nil || gotTun2.Status != "disconnected" || gotTun2.LatencyMS != 0 ||
		gotTun2.LastConnectedAt == nil || !gotTun2.LastConnectedAt.Equal(connAt) {
		t.Fatalf("GetReverseTunnel after disconnected update unexpected: %+v, err=%v", gotTun2, err)
	}
	if err := st.UpdateReverseTunnelStatus(ctx, "missing-tun", "connected", 10, nil); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing tunnel status update, got %v", err)
	}

	// Deleting machine m2 cascades to its ops_audit_logs.
	if err := st.DeleteMachine(ctx, m2.ID); err != nil {
		t.Fatalf("DeleteMachine m2 failed: %v", err)
	}
	if _, err := st.GetOpsAuditLogBySessionID(ctx, "sess-ssh-1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ON DELETE CASCADE to remove m2 ops_audit_log, got %v", err)
	}
	remainingLogs, err := st.ListOpsAuditLogs(ctx, "", 10)
	if err != nil || len(remainingLogs) != 1 || remainingLogs[0].SessionID != "sess-pty-1" {
		t.Fatalf("expected 1 remaining audit log after cascade, got %+v, err=%v", remainingLogs, err)
	}
}
