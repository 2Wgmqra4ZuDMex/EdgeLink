package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "edgelink_test.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q) failed: %v", dbPath, err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close() failed: %v", err)
		}
	})
	return st
}

func TestOpenPRAGMAsAndIdempotentMigrations(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "pragmas.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	var journalMode string
	if err := st.writeDB.QueryRow(`PRAGMA journal_mode;`).Scan(&journalMode); err != nil {
		_ = st.Close()
		t.Fatalf("PRAGMA journal_mode query failed: %v", err)
	}
	if journalMode != "wal" {
		_ = st.Close()
		t.Fatalf("expected journal_mode=wal, got %q", journalMode)
	}

	for name, db := range map[string]*sql.DB{"writeDB": st.writeDB, "readDB": st.readDB} {
		var fk int
		if err := db.QueryRow(`PRAGMA foreign_keys;`).Scan(&fk); err != nil {
			_ = st.Close()
			t.Fatalf("%s PRAGMA foreign_keys failed: %v", name, err)
		}
		if fk != 1 {
			_ = st.Close()
			t.Fatalf("%s expected foreign_keys=1, got %d", name, fk)
		}

		var busyTimeout int
		if err := db.QueryRow(`PRAGMA busy_timeout;`).Scan(&busyTimeout); err != nil {
			_ = st.Close()
			t.Fatalf("%s PRAGMA busy_timeout failed: %v", name, err)
		}
		if busyTimeout != 5000 {
			_ = st.Close()
			t.Fatalf("%s expected busy_timeout=5000, got %d", name, busyTimeout)
		}
	}

	// Verify domain tables + schema_migrations exist.
	expectedTables := []string{
		"schema_migrations", "admin_config", "machines", "access_credentials",
		"certificates", "cert_deployments", "nginx_configs", "inbounds",
		"outbounds", "route_rules", "reverse_tunnels", "nodes", "user_groups",
		"users", "group_nodes", "subscription_tokens", "traffic_logs",
		"traffic_reports", "plans", "payment_gateways", "orders", "entitlement_grants",
		"ops_audit_logs", "portal_settings", "traffic_reset_logs",
		"cloudflare_record_links", "machine_lease_dates",
	}
	for _, tbl := range expectedTables {
		var found string
		err := st.readDB.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name = ?`, tbl).Scan(&found)
		if err != nil || found != tbl {
			_ = st.Close()
			t.Fatalf("expected table %q to exist (found=%q, err=%v)", tbl, found, err)
		}
	}

	if err := st.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}

	// Re-open the same file-backed DB to verify idempotent migrations.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open failed: %v", err)
	}
	defer func() {
		if err := st2.Close(); err != nil {
			t.Errorf("second Close failed: %v", err)
		}
	}()

	var migCount int
	if err := st2.readDB.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&migCount); err != nil {
		t.Fatalf("count schema_migrations failed: %v", err)
	}
	if migCount != 14 {
		t.Fatalf("expected 14 applied migrations, got %d", migCount)
	}
}

func TestMigrationV2ForwardCompatibility(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	rawDB, err := sql.Open(driverName, dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy failed: %v", err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at INTEGER NOT NULL
		);
		INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, 'initial_schema', 1);
		CREATE TABLE machines (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			region TEXT NOT NULL DEFAULT '',
			public_ip TEXT NOT NULL DEFAULT '',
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
	`)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy schema failed: %v", err)
	}
	_ = rawDB.Close()

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open legacy DB failed: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	})

	cols, err := tableColumns(context.Background(), st.readDB, "machines")
	if err != nil {
		t.Fatalf("tableColumns failed: %v", err)
	}
	for _, col := range []string{"network_mode", "edge_443_mode", "dns_mode", "ops_ssh_enabled"} {
		if !cols[col] {
			t.Fatalf("expected v2 migration to add column machines.%s", col)
		}
	}
}

func TestAdminConfigCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	initd, err := st.IsInitialized(ctx)
	if err != nil {
		t.Fatalf("IsInitialized failed: %v", err)
	}
	if initd {
		t.Fatal("expected IsInitialized=false on empty DB")
	}

	if _, err := st.GetAdminConfig(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on empty admin_config, got %v", err)
	}

	if err := st.SaveAdminConfig(ctx, &domain.AdminConfig{AdminPath: "/secret"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for incomplete admin config, got %v", err)
	}

	cfg := &domain.AdminConfig{
		AdminPath:        "/ops-stealth",
		Username:         "rootadmin",
		PasswordHash:     "bcrypt-hash-1",
		TOTPSecretEnc:    "enc-secret-1",
		TOTPEnabled:      true,
		SessionSecretEnc: "enc-session-1",
	}
	if err := st.SaveAdminConfig(ctx, cfg); err != nil {
		t.Fatalf("SaveAdminConfig failed: %v", err)
	}
	if cfg.ID != 1 {
		t.Fatalf("expected cfg.ID=1, got %d", cfg.ID)
	}
	firstCreated := cfg.CreatedAt

	initd, err = st.IsInitialized(ctx)
	if err != nil || !initd {
		t.Fatalf("expected IsInitialized=true, got %v, err=%v", initd, err)
	}

	got, err := st.GetAdminConfig(ctx)
	if err != nil {
		t.Fatalf("GetAdminConfig failed: %v", err)
	}
	if got.AdminPath != "/ops-stealth" || !got.TOTPEnabled || got.Username != "rootadmin" {
		t.Fatalf("unexpected GetAdminConfig result: %+v", got)
	}

	// Upsert preserves CreatedAt and updates fields.
	time.Sleep(2 * time.Millisecond)
	cfg2 := &domain.AdminConfig{
		AdminPath:        "/ops-stealth-2",
		Username:         "rootadmin2",
		PasswordHash:     "bcrypt-hash-2",
		TOTPSecretEnc:    "enc-secret-2",
		TOTPEnabled:      false,
		SessionSecretEnc: "enc-session-2",
	}
	if err := st.SaveAdminConfig(ctx, cfg2); err != nil {
		t.Fatalf("SaveAdminConfig update failed: %v", err)
	}
	if !cfg2.CreatedAt.Equal(firstCreated) {
		t.Fatalf("expected CreatedAt preserved (%v), got %v", firstCreated, cfg2.CreatedAt)
	}
	got2, err := st.GetAdminConfig(ctx)
	if err != nil {
		t.Fatalf("GetAdminConfig after update failed: %v", err)
	}
	if got2.AdminPath != "/ops-stealth-2" || got2.TOTPEnabled || !got2.UpdatedAt.After(firstCreated) {
		t.Fatalf("unexpected updated AdminConfig: %+v", got2)
	}
}

func TestMachineInboundOutboundRouteTunnelCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	m1 := &domain.Machine{
		Name:          "edge-hk-01",
		Region:        "HK",
		PublicIP:      "203.0.113.10",
		TokenHash:     crypto.HashToken("tok-1"),
		OpsSSHEnabled: true,
	}
	if err := st.CreateMachine(ctx, m1); err != nil {
		t.Fatalf("CreateMachine m1 failed: %v", err)
	}
	if m1.ID == "" || m1.DesiredVersion != 1 || m1.NetworkMode != domain.NetworkModePublic || m1.Edge443Mode != domain.Edge443ModeNginxStreamSNI {
		t.Fatalf("unexpected defaults on created machine: %+v", m1)
	}

	// Duplicate token_hash -> ErrConflict
	dupM := &domain.Machine{Name: "dup", TokenHash: m1.TokenHash}
	if err := st.CreateMachine(ctx, dupM); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate token_hash, got %v", err)
	}

	m2 := &domain.Machine{
		Name:        "nat-us-01",
		Region:      "US",
		NetworkMode: domain.NetworkModeNatReverse,
		Edge443Mode: domain.Edge443ModeSingboxDirect,
		DNSMode:     domain.DNSModeUnboundLocal,
		TokenHash:   crypto.HashToken("tok-2"),
	}
	if err := st.CreateMachine(ctx, m2); err != nil {
		t.Fatalf("CreateMachine m2 failed: %v", err)
	}

	gotByTok, err := st.GetMachineByTokenHash(ctx, m2.TokenHash)
	if err != nil || gotByTok.ID != m2.ID {
		t.Fatalf("GetMachineByTokenHash failed: got=%+v err=%v", gotByTok, err)
	}

	machines, err := st.ListMachines(ctx)
	if err != nil || len(machines) != 2 {
		t.Fatalf("ListMachines expected 2, got %d, err=%v", len(machines), err)
	}

	m1.Region = "SG"
	m1.DNSMode = domain.DNSModeKnotLocal
	if err := st.UpdateMachine(ctx, m1); err != nil {
		t.Fatalf("UpdateMachine failed: %v", err)
	}

	seenAt := time.Now().UTC().Truncate(time.Millisecond)
	if err := st.UpdateMachineStatusAndTelemetry(ctx, m1.ID, domain.MachineStatusOnline, `{"cpu_pct":12.5}`, seenAt, ""); err != nil {
		t.Fatalf("UpdateMachineStatusAndTelemetry failed: %v", err)
	}
	v, err := st.BumpMachineDesiredVersion(ctx, m1.ID)
	if err != nil || v != 2 {
		t.Fatalf("BumpMachineDesiredVersion expected 2, got %d, err=%v", v, err)
	}
	if err := st.BumpAllMachinesDesiredVersion(ctx); err != nil {
		t.Fatalf("BumpAllMachinesDesiredVersion failed: %v", err)
	}
	if err := st.MarkMachineAppliedVersion(ctx, m1.ID, 3, "ok"); err != nil {
		t.Fatalf("MarkMachineAppliedVersion failed: %v", err)
	}
	gotM1, err := st.GetMachine(ctx, m1.ID)
	if err != nil {
		t.Fatalf("GetMachine failed: %v", err)
	}
	if gotM1.DesiredVersion != 3 || gotM1.AppliedVersion != 3 || gotM1.Status != domain.MachineStatusOnline ||
		gotM1.LastSeenAt == nil || !gotM1.LastSeenAt.Equal(seenAt) || gotM1.LastError != "ok" {
		t.Fatalf("unexpected machine state after updates: %+v", gotM1)
	}

	// Missing machine returns ErrNotFound
	if _, err := st.BumpMachineDesiredVersion(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := st.MarkMachineAppliedVersion(ctx, "missing", 1, ""); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Inbounds CRUD + unique (machine_id, tag)
	in1 := &domain.Inbound{
		MachineID:     m1.ID,
		Tag:           "vless-in",
		Protocol:      domain.ProtocolVLESS,
		Listen:        "0.0.0.0",
		ListenPort:    443,
		TLSMode:       domain.TLSModeReality,
		TransportJSON: `{"type":"tcp"}`,
		SettingsJSON:  `{"flow":"xtls-rprx-vision"}`,
		Enabled:       true,
	}
	if err := st.CreateInbound(ctx, in1); err != nil {
		t.Fatalf("CreateInbound in1 failed: %v", err)
	}
	if err := st.CreateInbound(ctx, &domain.Inbound{
		MachineID: m1.ID, Tag: "vless-in", Protocol: domain.ProtocolTrojan, ListenPort: 8443,
	}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate (machine_id, tag), got %v", err)
	}
	if err := st.CreateInbound(ctx, &domain.Inbound{
		MachineID: "nonexistent-machine", Tag: "t", Protocol: domain.ProtocolTrojan, ListenPort: 8443,
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid FK machine_id, got %v", err)
	}

	in2 := &domain.Inbound{
		MachineID:  m2.ID,
		Tag:        "hy2-in",
		Protocol:   domain.ProtocolHysteria2,
		ListenPort: 18443,
		TLSMode:    domain.TLSModeACMECert,
		Enabled:    true,
	}
	if err := st.CreateInbound(ctx, in2); err != nil {
		t.Fatalf("CreateInbound in2 failed: %v", err)
	}
	gotIn, err := st.GetInbound(ctx, in1.ID)
	if err != nil || gotIn.Tag != "vless-in" {
		t.Fatalf("GetInbound failed: %+v, err=%v", gotIn, err)
	}
	in1.ListenPort = 1443
	if err := st.UpdateInbound(ctx, in1); err != nil {
		t.Fatalf("UpdateInbound failed: %v", err)
	}
	listByM1, err := st.ListInboundsByMachine(ctx, m1.ID)
	if err != nil || len(listByM1) != 1 || listByM1[0].ListenPort != 1443 {
		t.Fatalf("ListInboundsByMachine unexpected: %+v, err=%v", listByM1, err)
	}
	allIn, err := st.ListInbounds(ctx)
	if err != nil || len(allIn) != 2 {
		t.Fatalf("ListInbounds expected 2, got %d, err=%v", len(allIn), err)
	}

	// Outbounds CRUD + self-FK detour
	outBase := &domain.Outbound{
		MachineID: m1.ID, Tag: "direct", Type: domain.OutboundTypeDirect, SettingsJSON: `{}`, Enabled: true,
	}
	if err := st.CreateOutbound(ctx, outBase); err != nil {
		t.Fatalf("CreateOutbound base failed: %v", err)
	}
	outDetour := &domain.Outbound{
		MachineID: m1.ID, Tag: "relay", Type: domain.OutboundTypeSocks, DetourOutboundID: &outBase.ID, SettingsJSON: `{"server":"127.0.0.1"}`, Enabled: true,
	}
	if err := st.CreateOutbound(ctx, outDetour); err != nil {
		t.Fatalf("CreateOutbound detour failed: %v", err)
	}
	outDetour.SettingsJSON = `{"server":"127.0.0.1","port":20001}`
	if err := st.UpdateOutbound(ctx, outDetour); err != nil {
		t.Fatalf("UpdateOutbound failed: %v", err)
	}
	outs, err := st.ListOutboundsByMachine(ctx, m1.ID)
	if err != nil || len(outs) != 2 {
		t.Fatalf("ListOutboundsByMachine expected 2, got %d, err=%v", len(outs), err)
	}
	if err := st.DeleteOutbound(ctx, outBase.ID); err != nil {
		t.Fatalf("DeleteOutbound base failed: %v", err)
	}
	gotDetour, err := st.GetOutbound(ctx, outDetour.ID)
	if err != nil || gotDetour.DetourOutboundID != nil {
		t.Fatalf("expected detour_outbound_id SET NULL on parent delete, got %+v, err=%v", gotDetour, err)
	}

	// RouteRules CRUD + priority ordering
	rr2 := &domain.RouteRule{MachineID: m1.ID, Priority: 20, MatchJSON: `{"domain":["a.com"]}`, OutboundTag: "relay", Enabled: true}
	rr1 := &domain.RouteRule{MachineID: m1.ID, Priority: 10, MatchJSON: `{"geosite":["cn"]}`, OutboundTag: "direct", Enabled: true}
	if err := st.CreateRouteRule(ctx, rr2); err != nil {
		t.Fatalf("CreateRouteRule rr2 failed: %v", err)
	}
	if err := st.CreateRouteRule(ctx, rr1); err != nil {
		t.Fatalf("CreateRouteRule rr1 failed: %v", err)
	}
	rr1.Priority = 5
	if err := st.UpdateRouteRule(ctx, rr1); err != nil {
		t.Fatalf("UpdateRouteRule failed: %v", err)
	}
	gotRR, err := st.GetRouteRule(ctx, rr1.ID)
	if err != nil || gotRR.Priority != 5 {
		t.Fatalf("GetRouteRule failed: %+v, err=%v", gotRR, err)
	}
	rrs, err := st.ListRouteRulesByMachine(ctx, m1.ID)
	if err != nil || len(rrs) != 2 || rrs[0].ID != rr1.ID || rrs[1].ID != rr2.ID {
		t.Fatalf("ListRouteRulesByMachine ordering mismatch: %+v, err=%v", rrs, err)
	}
	if err := st.DeleteRouteRule(ctx, rr2.ID); err != nil {
		t.Fatalf("DeleteRouteRule failed: %v", err)
	}

	// ReverseTunnels CRUD + ListReverseTunnelsByMachine matches BOTH entry and target
	connAt := time.Now().UTC().Truncate(time.Millisecond)
	tun := &domain.ReverseTunnel{
		Name:                "us-nat-tunnel",
		EntryMachineID:      m1.ID,
		TargetMachineID:     m2.ID,
		Transport:           domain.TunnelTransportWSSYamux,
		EntryListenEndpoint: "wss://hk.example.com/tun",
		EntryLocalPort:      20001,
		TargetInboundID:     in2.ID,
		SecretEnc:           "enc-secret",
		Status:              "connected",
		LatencyMS:           45,
		LastConnectedAt:     &connAt,
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, tun); err != nil {
		t.Fatalf("CreateReverseTunnel failed: %v", err)
	}
	gotTun, err := st.GetReverseTunnel(ctx, tun.ID)
	if err != nil || gotTun.LastConnectedAt == nil || !gotTun.LastConnectedAt.Equal(connAt) {
		t.Fatalf("GetReverseTunnel failed: %+v, err=%v", gotTun, err)
	}
	entryTuns, err := st.ListReverseTunnelsByMachine(ctx, m1.ID)
	if err != nil || len(entryTuns) != 1 || entryTuns[0].ID != tun.ID {
		t.Fatalf("ListReverseTunnelsByMachine(entry) failed: %+v, err=%v", entryTuns, err)
	}
	targetTuns, err := st.ListReverseTunnelsByMachine(ctx, m2.ID)
	if err != nil || len(targetTuns) != 1 || targetTuns[0].ID != tun.ID {
		t.Fatalf("ListReverseTunnelsByMachine(target) failed: %+v, err=%v", targetTuns, err)
	}
	tun.LatencyMS = 32
	if err := st.UpdateReverseTunnel(ctx, tun); err != nil {
		t.Fatalf("UpdateReverseTunnel failed: %v", err)
	}
	if err := st.DeleteReverseTunnel(ctx, tun.ID); err != nil {
		t.Fatalf("DeleteReverseTunnel failed: %v", err)
	}
	if err := st.DeleteInbound(ctx, in2.ID); err != nil {
		t.Fatalf("DeleteInbound in2 failed: %v", err)
	}
	if err := st.DeleteMachine(ctx, m2.ID); err != nil {
		t.Fatalf("DeleteMachine m2 failed: %v", err)
	}
	if _, err := st.GetMachine(ctx, m2.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteMachine, got %v", err)
	}
}

func TestNodesGroupsUsersSubTokensAndActiveUsersForInbound(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	m := &domain.Machine{Name: "edge-1", Region: "JP", TokenHash: crypto.HashToken("m-tok")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine failed: %v", err)
	}
	inA := &domain.Inbound{MachineID: m.ID, Tag: "in-a", Protocol: domain.ProtocolVLESS, ListenPort: 443, TLSMode: domain.TLSModeReality, Enabled: true}
	inB := &domain.Inbound{MachineID: m.ID, Tag: "in-b", Protocol: domain.ProtocolTrojan, ListenPort: 8443, TLSMode: domain.TLSModeACMECert, Enabled: true}
	if err := st.CreateInbound(ctx, inA); err != nil {
		t.Fatalf("CreateInbound inA failed: %v", err)
	}
	if err := st.CreateInbound(ctx, inB); err != nil {
		t.Fatalf("CreateInbound inB failed: %v", err)
	}

	// Two nodes sharing inA (tests DISTINCT / EXISTS deduplication) + free 0.0 rate node
	n1 := &domain.Node{Name: "JP-1", InboundID: inA.ID, ServerAddr: "jp1.example.com", ServerPort: 443, Rate: 0.0, SortOrder: 2, Tags: []string{"jp", "vip"}, Visible: true}
	n2 := &domain.Node{Name: "JP-2", InboundID: inA.ID, ServerAddr: "jp2.example.com", ServerPort: 443, Rate: 1.5, SortOrder: 1, Visible: false}
	n3 := &domain.Node{Name: "JP-B", InboundID: inB.ID, ServerAddr: "jpb.example.com", ServerPort: 8443, Rate: 1.0, SortOrder: 3, Visible: true}
	for _, n := range []*domain.Node{n1, n2, n3} {
		if err := st.CreateNode(ctx, n); err != nil {
			t.Fatalf("CreateNode %s failed: %v", n.Name, err)
		}
	}
	gotN1, err := st.GetNode(ctx, n1.ID)
	if err != nil || gotN1.Rate != 0.0 || len(gotN1.Tags) != 2 {
		t.Fatalf("GetNode n1 unexpected: %+v, err=%v", gotN1, err)
	}
	gotN2, err := st.GetNode(ctx, n2.ID)
	if err != nil || gotN2.Tags == nil || len(gotN2.Tags) != 0 {
		t.Fatalf("expected non-nil empty Tags slice for n2, got %+v, err=%v", gotN2, err)
	}
	allNodes, err := st.ListNodes(ctx)
	if err != nil || len(allNodes) != 3 || allNodes[0].ID != n2.ID {
		t.Fatalf("ListNodes ordering/count unexpected: %+v, err=%v", allNodes, err)
	}
	n1.Name = "JP-1-Updated"
	if err := st.UpdateNode(ctx, n1); err != nil {
		t.Fatalf("UpdateNode failed: %v", err)
	}

	gAuth := &domain.UserGroup{Name: "vip", DefaultTrafficLimitBytes: 1000, ResetStrategy: domain.ResetStrategyMonthly}
	gOther := &domain.UserGroup{Name: "other"}
	if err := st.CreateUserGroup(ctx, gAuth); err != nil {
		t.Fatalf("CreateUserGroup gAuth failed: %v", err)
	}
	if err := st.CreateUserGroup(ctx, gOther); err != nil {
		t.Fatalf("CreateUserGroup gOther failed: %v", err)
	}
	gAuth.Remark = "VIP Tier"
	if err := st.UpdateUserGroup(ctx, gAuth); err != nil {
		t.Fatalf("UpdateUserGroup failed: %v", err)
	}
	groups, err := st.ListUserGroups(ctx)
	if err != nil || len(groups) != 2 {
		t.Fatalf("ListUserGroups unexpected: %+v, err=%v", groups, err)
	}

	// SetGroupNodes with duplicates and replace semantics
	if err := st.SetGroupNodes(ctx, gAuth.ID, []string{n1.ID, n2.ID, n1.ID}); err != nil {
		t.Fatalf("SetGroupNodes gAuth failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, gOther.ID, []string{n3.ID}); err != nil {
		t.Fatalf("SetGroupNodes gOther failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, "missing-group", []string{n1.ID}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing group, got %v", err)
	}
	if err := st.SetGroupNodes(ctx, gAuth.ID, []string{"missing-node"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for missing node FK, got %v", err)
	}

	grpNodes, err := st.ListNodesForGroup(ctx, gAuth.ID)
	if err != nil || len(grpNodes) != 2 {
		t.Fatalf("ListNodesForGroup expected 2, got %d, err=%v", len(grpNodes), err)
	}

	now := time.Unix(1700000000, 0).UTC()
	past := now.Add(-time.Second)
	future := now.Add(time.Hour)

	usersToCreate := []*domain.User{
		{Username: "u_unlimited", GroupID: gAuth.ID, TrafficLimitBytes: 0, TrafficUsedUp: 99999, CreatedAt: now.Add(1 * time.Second)},
		{Username: "u_future_under", GroupID: gAuth.ID, TrafficLimitBytes: 1000, TrafficUsedUp: 400, TrafficUsedDown: 599, ExpiredAt: &future, CreatedAt: now.Add(2 * time.Second)},
		{Username: "u_banned", GroupID: gAuth.ID, Banned: true, CreatedAt: now.Add(3 * time.Second)},
		{Username: "u_expired_exact", GroupID: gAuth.ID, ExpiredAt: &now, CreatedAt: now.Add(4 * time.Second)},
		{Username: "u_expired_past", GroupID: gAuth.ID, ExpiredAt: &past, CreatedAt: now.Add(5 * time.Second)},
		{Username: "u_at_quota", GroupID: gAuth.ID, TrafficLimitBytes: 1000, TrafficUsedUp: 400, TrafficUsedDown: 600, CreatedAt: now.Add(6 * time.Second)},
		{Username: "u_other_group", GroupID: gOther.ID, CreatedAt: now.Add(7 * time.Second)},
	}
	for _, u := range usersToCreate {
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser %s failed: %v", u.Username, err)
		}
	}

	// Deleting a group with users must return ErrConflict (FK RESTRICT).
	if err := st.DeleteUserGroup(ctx, gAuth.ID); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict deleting user group with users, got %v", err)
	}

	// ListNodesForUser
	userNodes, err := st.ListNodesForUser(ctx, usersToCreate[0].ID)
	if err != nil || len(userNodes) != 2 {
		t.Fatalf("ListNodesForUser expected 2, got %d, err=%v", len(userNodes), err)
	}

	// ListActiveUsersForInbound(inA) -> only u_unlimited and u_future_under, each ONCE
	active, err := st.ListActiveUsersForInbound(ctx, inA.ID, now)
	if err != nil {
		t.Fatalf("ListActiveUsersForInbound failed: %v", err)
	}
	if len(active) != 2 {
		t.Fatalf("expected 2 active users for inA, got %d: %+v", len(active), active)
	}
	if active[0].Username != "u_unlimited" || active[1].Username != "u_future_under" {
		t.Fatalf("unexpected active users: %+v", active)
	}

	// GetUser / ByUsername / ByUUID / ListUsers / UpdateUser
	gotU, err := st.GetUserByUsername(ctx, "u_banned")
	if err != nil || gotU.ID != usersToCreate[2].ID {
		t.Fatalf("GetUserByUsername failed: %+v, err=%v", gotU, err)
	}
	gotByUUID, err := st.GetUserByUUID(ctx, usersToCreate[0].UUID)
	if err != nil || gotByUUID.ID != usersToCreate[0].ID {
		t.Fatalf("GetUserByUUID failed: %+v, err=%v", gotByUUID, err)
	}
	allUsers, err := st.ListUsers(ctx)
	if err != nil || len(allUsers) != len(usersToCreate) {
		t.Fatalf("ListUsers expected %d, got %d, err=%v", len(usersToCreate), len(allUsers), err)
	}

	// SubscriptionToken + GetUserBySubToken (must NOT filter banned/expired/over-quota!)
	rawSubTok := "extra-sub-token-secret"
	tok := &domain.SubscriptionToken{
		UserID:     usersToCreate[2].ID, // banned user!
		TokenHash:  crypto.HashToken(rawSubTok),
		Name:       "clash-ios",
		ClientHint: "stash",
	}
	if err := st.CreateSubscriptionToken(ctx, tok); err != nil {
		t.Fatalf("CreateSubscriptionToken failed: %v", err)
	}
	gotTok, err := st.GetSubscriptionTokenByHash(ctx, tok.TokenHash)
	if err != nil || gotTok.ID != tok.ID {
		t.Fatalf("GetSubscriptionTokenByHash failed: %+v, err=%v", gotTok, err)
	}
	// Primary sub_token resolves banned user
	if u, err := st.GetUserBySubToken(ctx, usersToCreate[2].SubToken); err != nil || u.ID != usersToCreate[2].ID || !u.Banned {
		t.Fatalf("GetUserBySubToken primary token for banned user failed: %+v, err=%v", u, err)
	}
	// Secondary subscription_tokens resolves banned user
	if u, err := st.GetUserBySubToken(ctx, rawSubTok); err != nil || u.ID != usersToCreate[2].ID {
		t.Fatalf("GetUserBySubToken secondary token failed: %+v, err=%v", u, err)
	}
	if err := st.TouchSubscriptionToken(ctx, tok.ID, now); err != nil {
		t.Fatalf("TouchSubscriptionToken failed: %v", err)
	}
	toks, err := st.ListSubscriptionTokensByUser(ctx, usersToCreate[2].ID)
	if err != nil || len(toks) != 1 || toks[0].LastUsedAt == nil {
		t.Fatalf("ListSubscriptionTokensByUser failed: %+v, err=%v", toks, err)
	}
	// Revoking secondary token blocks GetUserBySubToken
	if err := st.RevokeSubscriptionToken(ctx, tok.ID, now); err != nil {
		t.Fatalf("RevokeSubscriptionToken failed: %v", err)
	}
	if _, err := st.GetUserBySubToken(ctx, rawSubTok); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for revoked subscription token, got %v", err)
	}

	// Update & Delete user + group + node cleanup
	uEdit := usersToCreate[6]
	uEdit.Email = "updated@example.com"
	if err := st.UpdateUser(ctx, uEdit); err != nil {
		t.Fatalf("UpdateUser failed: %v", err)
	}
	if err := st.DeleteUser(ctx, uEdit.ID); err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}
	if err := st.DeleteUserGroup(ctx, gOther.ID); err != nil {
		t.Fatalf("DeleteUserGroup empty group failed: %v", err)
	}
	if err := st.DeleteNode(ctx, n3.ID); err != nil {
		t.Fatalf("DeleteNode failed: %v", err)
	}
}

func TestRecordTrafficBatchDedupAndRateMath(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	m := &domain.Machine{Name: "edge-us", TokenHash: crypto.HashToken("m-us")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine failed: %v", err)
	}
	inFrac := &domain.Inbound{MachineID: m.ID, Tag: "in-frac", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	inFree := &domain.Inbound{MachineID: m.ID, Tag: "in-free", Protocol: domain.ProtocolTrojan, ListenPort: 8443, Enabled: true}
	inNoNode := &domain.Inbound{MachineID: m.ID, Tag: "in-nonode", Protocol: domain.ProtocolHysteria2, ListenPort: 9443, Enabled: true}
	for _, in := range []*domain.Inbound{inFrac, inFree, inNoNode} {
		if err := st.CreateInbound(ctx, in); err != nil {
			t.Fatalf("CreateInbound failed: %v", err)
		}
	}

	nFrac := &domain.Node{Name: "N-Frac", InboundID: inFrac.ID, ServerAddr: "1.1.1.1", ServerPort: 443, Rate: 0.29, Visible: true}
	nFree := &domain.Node{Name: "N-Free", InboundID: inFree.ID, ServerAddr: "1.1.1.1", ServerPort: 8443, Rate: 0.0, Visible: true}
	if err := st.CreateNode(ctx, nFrac); err != nil {
		t.Fatalf("CreateNode nFrac failed: %v", err)
	}
	if err := st.CreateNode(ctx, nFree); err != nil {
		t.Fatalf("CreateNode nFree failed: %v", err)
	}

	g := &domain.UserGroup{Name: "std"}
	if err := st.CreateUserGroup(ctx, g); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, g.ID, []string{nFrac.ID, nFree.ID}); err != nil {
		t.Fatalf("SetGroupNodes failed: %v", err)
	}

	u := &domain.User{Username: "alice", GroupID: g.ID}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// Negative bytes rejected
	if err := st.RecordTrafficBatch(ctx, m.ID, "rep-neg", 100, 200, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, InboundTag: "in-frac", UpBytes: -1, DownBytes: 10},
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for negative bytes, got %v", err)
	}

	// Unknown machine -> ErrNotFound
	if err := st.RecordTrafficBatch(ctx, "no-such-machine", "rep-missing", 100, 200, nil); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown machine, got %v", err)
	}

	records := []domain.TrafficUsageRecord{
		// 100 * 0.29 = 29.0 (tests math.Round vs float64 truncation 28)
		{UserUUID: u.UUID, InboundTag: "in-frac", UpBytes: 100, DownBytes: 1000},
		// 0.0 free node
		{UserUUID: u.UUID, InboundTag: "in-free", UpBytes: 5000, DownBytes: 8000},
		// No node -> 1.0 rate, NodeID nil
		{UserUUID: u.UUID, InboundTag: "in-nonode", UpBytes: 250, DownBytes: 350},
		// Stale user UUID skipped gracefully
		{UserUUID: "deleted-user-uuid", InboundTag: "in-frac", UpBytes: 9999, DownBytes: 9999},
	}

	if err := st.RecordTrafficBatch(ctx, m.ID, "rep-001", 1700000000, 1700000060, records); err != nil {
		t.Fatalf("RecordTrafficBatch failed: %v", err)
	}
	// Duplicate report_id must be idempotent no-op
	if err := st.RecordTrafficBatch(ctx, m.ID, "rep-001", 1700000000, 1700000060, records); err != nil {
		t.Fatalf("duplicate RecordTrafficBatch failed: %v", err)
	}

	gotU, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser failed: %v", err)
	}
	// Expected up = 29 + 0 + 250 = 279; down = 290 + 0 + 350 = 640
	if gotU.TrafficUsedUp != 279 || gotU.TrafficUsedDown != 640 {
		t.Fatalf("unexpected billed traffic: up=%d down=%d (want 279, 640)", gotU.TrafficUsedUp, gotU.TrafficUsedDown)
	}

	logs, err := st.ListTrafficLogs(ctx, u.ID, 10)
	if err != nil {
		t.Fatalf("ListTrafficLogs failed: %v", err)
	}
	if len(logs) != 3 {
		t.Fatalf("expected 3 traffic logs, got %d", len(logs))
	}
	limited, err := st.ListTrafficLogs(ctx, "", 2)
	if err != nil || len(limited) != 2 {
		t.Fatalf("ListTrafficLogs limit=2 expected 2, got %d, err=%v", len(limited), err)
	}
}

func TestApplyEntitlementGrantTxAndReplay(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	g1 := &domain.UserGroup{Name: "basic"}
	g2 := &domain.UserGroup{Name: "pro"}
	if err := st.CreateUserGroup(ctx, g1); err != nil {
		t.Fatalf("CreateUserGroup g1 failed: %v", err)
	}
	if err := st.CreateUserGroup(ctx, g2); err != nil {
		t.Fatalf("CreateUserGroup g2 failed: %v", err)
	}

	past := time.Now().UTC().Add(-48 * time.Hour)
	u := &domain.User{
		Username:          "bob",
		GroupID:           g1.ID,
		TrafficLimitBytes: 1000,
		ExpiredAt:         &past,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// Grant 1 on expired user: extends from ~now, upgrades group to g2, adds 5000 bytes.
	req1 := domain.GrantRequest{
		UserID:     u.ID,
		SourceType: domain.GrantSourceOrder,
		SourceID:   "ord-100",
		GroupID:    &g2.ID,
		DeltaBytes: 5000,
		ExtendDays: 30,
	}
	before := time.Now().UTC()
	gr1, applied, err := st.ApplyEntitlementGrantTx(ctx, req1)
	if err != nil || !applied {
		t.Fatalf("ApplyEntitlementGrantTx req1 failed: applied=%v err=%v", applied, err)
	}
	if gr1.GroupID == nil || *gr1.GroupID != g2.ID {
		t.Fatalf("expected grant group_id=%s, got %+v", g2.ID, gr1.GroupID)
	}

	gotU, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser failed: %v", err)
	}
	if gotU.GroupID != g2.ID || gotU.TrafficLimitBytes != 6000 || gotU.ExpiredAt == nil {
		t.Fatalf("unexpected user after grant 1: %+v", gotU)
	}
	expectedMin := before.Add(30*24*time.Hour - time.Second)
	if gotU.ExpiredAt.Before(expectedMin) {
		t.Fatalf("expected expiry extended from now (>= %v), got %v", expectedMin, *gotU.ExpiredAt)
	}

	// Replay same (source_type, source_id) -> applied=false, no mutation
	replay, applied2, err := st.ApplyEntitlementGrantTx(ctx, req1)
	if err != nil || applied2 || replay.ID != gr1.ID {
		t.Fatalf("expected idempotent replay, got replay=%+v applied=%v err=%v", replay, applied2, err)
	}

	// Negative DeltaBytes must be rejected with ErrInvalidInput (never silently clamped to 0 unlimited).
	prevExp := *gotU.ExpiredAt
	negReq := domain.GrantRequest{
		UserID:     u.ID,
		SourceType: domain.GrantSourceManual,
		SourceID:   "man-neg",
		DeltaBytes: -100000,
		ExtendDays: 10,
	}
	if _, _, err := st.ApplyEntitlementGrantTx(ctx, negReq); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for negative DeltaBytes, got %v", err)
	}

	// Grant 2 on active future user with DeltaBytes=0: extends from existing ExpiredAt without altering TrafficLimitBytes
	req2 := domain.GrantRequest{
		UserID:     u.ID,
		SourceType: domain.GrantSourceManual,
		SourceID:   "man-1",
		DeltaBytes: 0,
		ExtendDays: 10,
	}
	_, applied3, err := st.ApplyEntitlementGrantTx(ctx, req2)
	if err != nil || !applied3 {
		t.Fatalf("ApplyEntitlementGrantTx req2 failed: applied=%v err=%v", applied3, err)
	}
	gotU2, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser failed: %v", err)
	}
	if gotU2.TrafficLimitBytes != 6000 {
		t.Fatalf("expected unchanged TrafficLimitBytes=6000, got %d", gotU2.TrafficLimitBytes)
	}
	if !gotU2.ExpiredAt.Equal(prevExp.Add(10 * 24 * time.Hour)) {
		t.Fatalf("expected expiry extended from previous expiry (%v + 10d), got %v", prevExp, *gotU2.ExpiredAt)
	}

	bySource, err := st.GetGrantBySource(ctx, domain.GrantSourceOrder, "ord-100")
	if err != nil || bySource.ID != gr1.ID {
		t.Fatalf("GetGrantBySource failed: %+v, err=%v", bySource, err)
	}
	if _, err := st.GetGrantBySource(ctx, domain.GrantSourceOrder, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing grant, got %v", err)
	}
}

func TestConcurrentStoreStressNoSQLiteBusy(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	m := &domain.Machine{Name: "stress-edge", TokenHash: crypto.HashToken("stress-tok")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine failed: %v", err)
	}
	in := &domain.Inbound{MachineID: m.ID, Tag: "stress-in", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, in); err != nil {
		t.Fatalf("CreateInbound failed: %v", err)
	}
	n := &domain.Node{Name: "stress-node", InboundID: in.ID, ServerAddr: "127.0.0.1", ServerPort: 443, Rate: 1.0, Visible: true}
	if err := st.CreateNode(ctx, n); err != nil {
		t.Fatalf("CreateNode failed: %v", err)
	}
	g := &domain.UserGroup{Name: "stress-grp"}
	if err := st.CreateUserGroup(ctx, g); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, g.ID, []string{n.ID}); err != nil {
		t.Fatalf("SetGroupNodes failed: %v", err)
	}
	u := &domain.User{Username: "stress-user", GroupID: g.ID, TrafficLimitBytes: 0}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	const workers = 16
	const reportsPerWorker = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers*4)

	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < reportsPerWorker; i++ {
				repID := fmt.Sprintf("rep-%d-%d", w, i)
				rec := []domain.TrafficUsageRecord{{UserUUID: u.UUID, InboundTag: "stress-in", UpBytes: 10, DownBytes: 20}}
				if err := st.RecordTrafficBatch(ctx, m.ID, repID, 1, 2, rec); err != nil {
					errCh <- fmt.Errorf("RecordTrafficBatch(%s): %w", repID, err)
					return
				}
				// Immediate replay of same reportID
				if err := st.RecordTrafficBatch(ctx, m.ID, repID, 1, 2, rec); err != nil {
					errCh <- fmt.Errorf("replay RecordTrafficBatch(%s): %w", repID, err)
					return
				}
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if _, err := st.ListActiveUsersForInbound(ctx, in.ID, time.Now().UTC()); err != nil {
					errCh <- fmt.Errorf("ListActiveUsersForInbound: %w", err)
					return
				}
				if _, err := st.ListMachines(ctx); err != nil {
					errCh <- fmt.Errorf("ListMachines: %w", err)
					return
				}
			}
		}()
	}

	// Concurrent identical entitlement grant race
	appliedCount := 0
	var countMu sync.Mutex
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, applied, err := st.ApplyEntitlementGrantTx(ctx, domain.GrantRequest{
				UserID:     u.ID,
				SourceType: domain.GrantSourceOrder,
				SourceID:   "concurrent-order-1",
				DeltaBytes: 1024,
				ExtendDays: 7,
			})
			if err != nil {
				errCh <- fmt.Errorf("ApplyEntitlementGrantTx: %w", err)
				return
			}
			if applied {
				countMu.Lock()
				appliedCount++
				countMu.Unlock()
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if appliedCount != 1 {
		t.Fatalf("expected exactly 1 applied grant across %d concurrent calls, got %d", workers, appliedCount)
	}

	gotU, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser failed: %v", err)
	}
	wantUp := int64(workers * reportsPerWorker * 10)
	wantDown := int64(workers * reportsPerWorker * 20)
	if gotU.TrafficUsedUp != wantUp || gotU.TrafficUsedDown != wantDown {
		t.Fatalf("unexpected concurrent traffic totals: up=%d down=%d (want %d, %d)", gotU.TrafficUsedUp, gotU.TrafficUsedDown, wantUp, wantDown)
	}
	if gotU.TrafficLimitBytes != 1024 {
		t.Fatalf("expected TrafficLimitBytes=1024, got %d", gotU.TrafficLimitBytes)
	}
}

func TestApplyEntitlementGrantLargeExtendDaysAndTimestampClamp(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	m := &domain.Machine{Name: "edge-life", TokenHash: crypto.HashToken("tok-life")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine failed: %v", err)
	}
	in := &domain.Inbound{MachineID: m.ID, Tag: "in-life", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, in); err != nil {
		t.Fatalf("CreateInbound failed: %v", err)
	}
	n := &domain.Node{Name: "node-life", InboundID: in.ID, ServerAddr: "life.example.com", ServerPort: 443, Rate: 1.0, Visible: true}
	if err := st.CreateNode(ctx, n); err != nil {
		t.Fatalf("CreateNode failed: %v", err)
	}
	g := &domain.UserGroup{Name: "lifetime-grp"}
	if err := st.CreateUserGroup(ctx, g); err != nil {
		t.Fatalf("CreateUserGroup failed: %v", err)
	}
	if err := st.SetGroupNodes(ctx, g.ID, []string{n.ID}); err != nil {
		t.Fatalf("SetGroupNodes failed: %v", err)
	}
	u := &domain.User{Username: "lifetime-user", GroupID: g.ID}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// 300-year lifetime grant previously overflowed time.Duration and wrapped UnixNano into 1742.
	_, applied, err := st.ApplyEntitlementGrantTx(ctx, domain.GrantRequest{
		UserID:     u.ID,
		SourceType: domain.GrantSourceManual,
		SourceID:   "lifetime-300y",
		ExtendDays: 365 * 300,
	})
	if err != nil || !applied {
		t.Fatalf("ApplyEntitlementGrantTx 300y failed: applied=%v err=%v", applied, err)
	}

	now := time.Now().UTC()
	gotU, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser failed: %v", err)
	}
	if gotU.ExpiredAt == nil || gotU.ExpiredAt.Year() < 2260 {
		t.Fatalf("expected ExpiredAt >= year 2260, got %v", gotU.ExpiredAt)
	}
	if !gotU.ExpiredAt.Equal(maxUnixNanoTime) {
		t.Fatalf("expected clamped ExpiredAt=%v, got %v", maxUnixNanoTime, *gotU.ExpiredAt)
	}
	if !gotU.IsActive(now) {
		t.Fatalf("expected 300-year grant user to be active at %v (ExpiredAt=%v)", now, *gotU.ExpiredAt)
	}

	active, err := st.ListActiveUsersForInbound(ctx, in.ID, now)
	if err != nil || len(active) != 1 || active[0].ID != u.ID {
		t.Fatalf("expected 300-year user active in SQLite query, got %+v, err=%v", active, err)
	}

	// Subsequent extend on an already-clamped user must remain clamped and active.
	_, applied2, err := st.ApplyEntitlementGrantTx(ctx, domain.GrantRequest{
		UserID:     u.ID,
		SourceType: domain.GrantSourceManual,
		SourceID:   "lifetime-extra-30d",
		ExtendDays: 30,
	})
	if err != nil || !applied2 {
		t.Fatalf("ApplyEntitlementGrantTx extra 30d failed: applied=%v err=%v", applied2, err)
	}
	gotU2, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser after extra 30d failed: %v", err)
	}
	if gotU2.ExpiredAt == nil || !gotU2.ExpiredAt.Equal(maxUnixNanoTime) || !gotU2.IsActive(now) {
		t.Fatalf("expected clamped ExpiredAt after extra extend, got %+v", gotU2)
	}

	// Direct toUnixNano bounds check.
	if got := toUnixNano(time.Date(2350, 1, 1, 0, 0, 0, 0, time.UTC)); got != math.MaxInt64 {
		t.Fatalf("expected math.MaxInt64 for far-future date, got %d", got)
	}
	if got := toUnixNano(time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC)); got != math.MinInt64 {
		t.Fatalf("expected math.MinInt64 for far-past date, got %d", got)
	}
}

func TestIsMemoryDSNAndFileMemoryOpen(t *testing.T) {
	cases := []struct {
		dsn  string
		want bool
	}{
		{dsn: ":memory:", want: true},
		{dsn: "file::memory:", want: true},
		{dsn: "FILE::MEMORY:?cache=shared", want: true},
		{dsn: "file:memdb1?mode=memory&cache=shared", want: true},
		{dsn: "edge.db", want: false},
		{dsn: "file:edge.db?cache=shared", want: false},
	}
	for _, tc := range cases {
		if got := isMemoryDSN(tc.dsn); got != tc.want {
			t.Errorf("isMemoryDSN(%q) = %v, want %v", tc.dsn, got, tc.want)
		}
	}

	st, err := Open("file::memory:")
	if err != nil {
		t.Fatalf("Open(file::memory:) failed: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	})
	if !st.isMemory || st.readDB != st.writeDB {
		t.Fatalf("expected file::memory: to use single in-memory pool (isMemory=%v, samePool=%v)", st.isMemory, st.readDB == st.writeDB)
	}
	g := &domain.UserGroup{Name: "mem-grp"}
	if err := st.CreateUserGroup(context.Background(), g); err != nil {
		t.Fatalf("CreateUserGroup on file::memory: failed: %v", err)
	}
	got, err := st.GetUserGroup(context.Background(), g.ID)
	if err != nil || got.Name != "mem-grp" {
		t.Fatalf("GetUserGroup on file::memory: failed: %+v, err=%v", got, err)
	}
}

func TestMarkMachineAppliedVersionMonotonic(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	m := &domain.Machine{
		Name:           "edge-ver",
		TokenHash:      crypto.HashToken("tok-ver"),
		DesiredVersion: 6,
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	if err := st.MarkMachineAppliedVersion(ctx, m.ID, 5, ""); err != nil {
		t.Fatalf("MarkMachineAppliedVersion(5): %v", err)
	}
	// Stale version 4 must not regress applied_version or clobber last_error.
	if err := st.MarkMachineAppliedVersion(ctx, m.ID, 4, "stale-error"); err != nil {
		t.Fatalf("MarkMachineAppliedVersion(4): %v", err)
	}
	got, err := st.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatalf("GetMachine: %v", err)
	}
	if got.AppliedVersion != 5 || got.LastError != "" {
		t.Fatalf("stale version regressed state: applied=%d last_error=%q", got.AppliedVersion, got.LastError)
	}

	// Same version 5 rollback/error update preserves applied_version=5 and records error.
	if err := st.MarkMachineAppliedVersion(ctx, m.ID, 5, "v6 check failed"); err != nil {
		t.Fatalf("MarkMachineAppliedVersion(5, err): %v", err)
	}
	got, err = st.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatalf("GetMachine: %v", err)
	}
	if got.AppliedVersion != 5 || got.LastError != "v6 check failed" {
		t.Fatalf("same-version error update failed: applied=%d last_error=%q", got.AppliedVersion, got.LastError)
	}

	// Higher version 6 advances applied_version and clears error.
	if err := st.MarkMachineAppliedVersion(ctx, m.ID, 6, ""); err != nil {
		t.Fatalf("MarkMachineAppliedVersion(6): %v", err)
	}
	got, err = st.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatalf("GetMachine: %v", err)
	}
	if got.AppliedVersion != 6 || got.LastError != "" {
		t.Fatalf("higher-version update failed: applied=%d last_error=%q", got.AppliedVersion, got.LastError)
	}
}

func TestRecordTrafficBatchSaturatesAtMaxInt64(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	m := &domain.Machine{Name: "edge-ovf", TokenHash: crypto.HashToken("tok-ovf")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	inb := &domain.Inbound{MachineID: m.ID, Tag: "in-ovf", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	node := &domain.Node{Name: "N-Ovf", InboundID: inb.ID, ServerAddr: "1.1.1.1", ServerPort: 443, Rate: 2.0, Visible: true}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	g := &domain.UserGroup{Name: "ovf-grp"}
	if err := st.CreateUserGroup(ctx, g); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	if err := st.SetGroupNodes(ctx, g.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes: %v", err)
	}

	u := &domain.User{
		Username:          "ovf-user",
		GroupID:           g.ID,
		TrafficUsedUp:     math.MaxInt64 - 100,
		TrafficUsedDown:   math.MaxInt64 - 50,
		TrafficLimitBytes: math.MaxInt64,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Report pushes both up & down well past math.MaxInt64 (including rate=2.0 scaling).
	if err := st.RecordTrafficBatch(ctx, m.ID, "rep-ovf-1", 100, 200, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: math.MaxInt64 / 2, DownBytes: math.MaxInt64},
	}); err != nil {
		t.Fatalf("RecordTrafficBatch #1: %v", err)
	}
	// Second batch while already saturated at math.MaxInt64 must also stay int64(MaxInt64).
	if err := st.RecordTrafficBatch(ctx, m.ID, "rep-ovf-2", 200, 300, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 500, DownBytes: 500},
	}); err != nil {
		t.Fatalf("RecordTrafficBatch #2: %v", err)
	}

	gotU, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser after MaxInt64 traffic: %v", err)
	}
	if gotU.TrafficUsedUp != math.MaxInt64 || gotU.TrafficUsedDown != math.MaxInt64 {
		t.Fatalf("expected saturated MaxInt64 counters, got up=%d down=%d", gotU.TrafficUsedUp, gotU.TrafficUsedDown)
	}

	all, err := st.ListUsers(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("ListUsers after MaxInt64 traffic failed: len=%d err=%v", len(all), err)
	}
	if gotU.IsActive(time.Now().UTC()) {
		t.Fatalf("expected saturated user with finite limit to be inactive")
	}

	active, err := st.ListActiveUsersForInbound(ctx, inb.ID, time.Now().UTC())
	if err != nil {
		t.Fatalf("ListActiveUsersForInbound failed: %v", err)
	}
	if len(active) != 0 {
		t.Fatalf("expected 0 active users when saturated, got %d", len(active))
	}
}

func TestApplyEntitlementGrantTxSaturatesAtMaxInt64(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	g := &domain.UserGroup{Name: "sat-grp"}
	if err := st.CreateUserGroup(ctx, g); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	u := &domain.User{
		Username:          "sat-user",
		GroupID:           g.ID,
		TrafficLimitBytes: math.MaxInt64 - 10,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	_, applied, err := st.ApplyEntitlementGrantTx(ctx, domain.GrantRequest{
		UserID:     u.ID,
		SourceType: domain.GrantSourceManual,
		SourceID:   "sat-grant-1",
		DeltaBytes: 1000,
	})
	if err != nil || !applied {
		t.Fatalf("ApplyEntitlementGrantTx saturation failed: applied=%v err=%v", applied, err)
	}

	got, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser failed: %v", err)
	}
	if got.TrafficLimitBytes != math.MaxInt64 {
		t.Fatalf("expected TrafficLimitBytes saturated at MaxInt64 (%d), got %d", int64(math.MaxInt64), got.TrafficLimitBytes)
	}
}

func TestTryAdvanceTOTPStepAndRevokedJWTs(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	if err := st.SaveAdminConfig(ctx, &domain.AdminConfig{
		AdminPath:        "/admin-test",
		Username:         "rootadmin",
		PasswordHash:     "hash",
		TOTPSecretEnc:    "enc-secret",
		TOTPEnabled:      true,
		SessionSecretEnc: "enc-session",
		LastTOTPStep:     -1,
	}); err != nil {
		t.Fatalf("SaveAdminConfig failed: %v", err)
	}

	ok, err := st.TryAdvanceTOTPStep(ctx, 100)
	if err != nil || !ok {
		t.Fatalf("expected first TryAdvanceTOTPStep(100) to succeed, got ok=%v err=%v", ok, err)
	}
	ok, err = st.TryAdvanceTOTPStep(ctx, 100)
	if err != nil || ok {
		t.Fatalf("expected replay TryAdvanceTOTPStep(100) to fail, got ok=%v err=%v", ok, err)
	}
	ok, err = st.TryAdvanceTOTPStep(ctx, 99)
	if err != nil || ok {
		t.Fatalf("expected older TryAdvanceTOTPStep(99) to fail, got ok=%v err=%v", ok, err)
	}
	ok, err = st.TryAdvanceTOTPStep(ctx, 101)
	if err != nil || !ok {
		t.Fatalf("expected newer TryAdvanceTOTPStep(101) to succeed, got ok=%v err=%v", ok, err)
	}

	now := time.Now().UTC().Unix()
	if err := st.RevokeJWT(ctx, "jti-active", now+300); err != nil {
		t.Fatalf("RevokeJWT active failed: %v", err)
	}
	if err := st.RevokeJWT(ctx, "jti-expired", now-10); err != nil {
		t.Fatalf("RevokeJWT expired failed: %v", err)
	}

	revoked, err := st.IsJWTRevoked(ctx, "jti-active", now)
	if err != nil || !revoked {
		t.Fatalf("expected jti-active to be revoked, got revoked=%v err=%v", revoked, err)
	}
	revokedExpired, err := st.IsJWTRevoked(ctx, "jti-expired", now)
	if err != nil || revokedExpired {
		t.Fatalf("expected jti-expired to be pruned/false, got revoked=%v err=%v", revokedExpired, err)
	}
	revokedMissing, err := st.IsJWTRevoked(ctx, "jti-missing", now)
	if err != nil || revokedMissing {
		t.Fatalf("expected jti-missing to be false, got revoked=%v err=%v", revokedMissing, err)
	}
}

func TestRecordTrafficBatchDetailedNewlyInactiveGroups(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	m := &domain.Machine{Name: "batch-det-edge", TokenHash: crypto.HashToken("tok")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	inb := &domain.Inbound{MachineID: m.ID, Tag: "vless-in", Protocol: domain.ProtocolVLESS, ListenPort: 443, Enabled: true}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	node := &domain.Node{InboundID: inb.ID, Name: "n1", ServerAddr: "1.2.3.4", ServerPort: 443, Rate: 1.0, Visible: true}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	grp := &domain.UserGroup{Name: "grp-1"}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes: %v", err)
	}
	u := &domain.User{
		Username:          "quota-user",
		GroupID:           grp.ID,
		TrafficLimitBytes: 1000,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// First batch below quota -> applied=true, newlyInactiveGroups=empty
	applied, groups, err := st.RecordTrafficBatchDetailed(ctx, m.ID, "rep-1", 10, 20, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 300, DownBytes: 200},
	})
	if err != nil || !applied || len(groups) != 0 {
		t.Fatalf("expected applied=true, groups=[], got applied=%v groups=%v err=%v", applied, groups, err)
	}

	// Second batch crosses quota -> applied=true, newlyInactiveGroups=[grp.ID]
	applied, groups, err = st.RecordTrafficBatchDetailed(ctx, m.ID, "rep-2", 20, 30, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 300, DownBytes: 300},
	})
	if err != nil || !applied || len(groups) != 1 || groups[0] != grp.ID {
		t.Fatalf("expected applied=true, groups=[%s], got applied=%v groups=%v err=%v", grp.ID, applied, groups, err)
	}

	// Duplicate replay of rep-2 -> applied=false, groups=[]
	applied, groups, err = st.RecordTrafficBatchDetailed(ctx, m.ID, "rep-2", 20, 30, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 300, DownBytes: 300},
	})
	if err != nil || applied || len(groups) != 0 {
		t.Fatalf("expected duplicate replay applied=false groups=[], got applied=%v groups=%v err=%v", applied, groups, err)
	}

	// Third batch while ALREADY inactive -> applied=true, groups=[] (no churn)
	applied, groups, err = st.RecordTrafficBatchDetailed(ctx, m.ID, "rep-3", 30, 40, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 100, DownBytes: 100},
	})
	if err != nil || !applied || len(groups) != 0 {
		t.Fatalf("expected already-inactive batch applied=true groups=[], got applied=%v groups=%v err=%v", applied, groups, err)
	}
}

func TestUpdateMachineTelemetryPreservesLastError(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	m := &domain.Machine{Name: "err-preserve", TokenHash: crypto.HashToken("tok")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	if _, err := st.BumpMachineDesiredVersion(ctx, m.ID); err != nil {
		t.Fatalf("BumpMachineDesiredVersion: %v", err)
	}
	if err := st.MarkMachineAppliedVersion(ctx, m.ID, 0, "config parse failed"); err != nil {
		t.Fatalf("MarkMachineAppliedVersion: %v", err)
	}

	desiredVer, err := st.UpdateMachineTelemetry(ctx, m.ID, domain.MachineStatusOnline, `{"cpu":12}`, time.Now().UTC())
	if err != nil {
		t.Fatalf("UpdateMachineTelemetry: %v", err)
	}
	if desiredVer != 2 {
		t.Fatalf("expected desiredVer=2, got %d", desiredVer)
	}

	got, err := st.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatalf("GetMachine: %v", err)
	}
	if got.LastError != "config parse failed" {
		t.Fatalf("expected LastError preserved as 'config parse failed', got %q", got.LastError)
	}
	if got.TelemetryJSON != `{"cpu":12}` || got.Status != domain.MachineStatusOnline {
		t.Fatalf("unexpected telemetry/status: %+v", got)
	}
}

func TestSummarizeAndPruneTrafficLogs(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	grp := &domain.UserGroup{Name: "grp-sum"}
	if err := st.CreateUserGroup(ctx, grp); err != nil {
		t.Fatalf("CreateUserGroup: %v", err)
	}
	u := &domain.User{
		Username:          "sum-user",
		UUID:              "33333333-3333-4333-8333-333333333333",
		GroupID:           grp.ID,
		TrafficLimitBytes: 100000,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	m := &domain.Machine{Name: "edge-sum", TokenHash: crypto.HashToken("sum-mach")}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	inb := &domain.Inbound{
		MachineID:  m.ID,
		Tag:        "hy2-sum",
		Protocol:   domain.ProtocolHysteria2,
		ListenPort: 8443,
		Enabled:    true,
	}
	if err := st.CreateInbound(ctx, inb); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	node := &domain.Node{
		Name:       "sum-node",
		InboundID:  inb.ID,
		ServerAddr: "sum.example.com",
		ServerPort: 8443,
		Rate:       2.0,
		Visible:    true,
	}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if err := st.SetGroupNodes(ctx, grp.ID, []string{node.ID}); err != nil {
		t.Fatalf("SetGroupNodes: %v", err)
	}

	nowSec := time.Now().UTC().Unix()
	if err := st.RecordTrafficBatch(ctx, m.ID, "sum-r1", nowSec-60, nowSec-30, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 100, DownBytes: 200},
	}); err != nil {
		t.Fatalf("RecordTrafficBatch 1: %v", err)
	}
	if err := st.RecordTrafficBatch(ctx, m.ID, "sum-r2", nowSec-30, nowSec, []domain.TrafficUsageRecord{
		{UserUUID: u.UUID, InboundTag: inb.Tag, UpBytes: 50, DownBytes: 150},
	}); err != nil {
		t.Fatalf("RecordTrafficBatch 2: %v", err)
	}

	since := time.Now().UTC().Add(-1 * time.Hour)
	sum, err := st.SummarizeTraffic(ctx, domain.TrafficSummaryQuery{
		UserID:        u.ID,
		MachineID:     m.ID,
		Since:         &since,
		BucketSeconds: 3600,
	})
	if err != nil {
		t.Fatalf("SummarizeTraffic: %v", err)
	}
	// Rate is 2.0 => (100+50)*2=300 up, (200+150)*2=700 down, total=1000.
	if sum.UploadBytes != 300 || sum.DownloadBytes != 700 || sum.TotalBytes != 1000 || sum.ReportsCount != 2 {
		t.Fatalf("unexpected totals: %+v", sum)
	}
	if len(sum.ByNode) != 1 || sum.ByNode[0].ReportsCount != 2 || sum.ByNode[0].TotalBytes != 1000 {
		t.Fatalf("unexpected by_node: %+v", sum.ByNode)
	}
	if len(sum.ByBucket) == 0 || sum.ByBucket[0].TotalBytes != 1000 {
		t.Fatalf("unexpected by_bucket: %+v", sum.ByBucket)
	}

	deleted, err := st.PruneTrafficLogs(ctx, time.Now().UTC().Add(time.Minute))
	if err != nil || deleted != 2 {
		t.Fatalf("PruneTrafficLogs = (%d, %v), want (2, nil)", deleted, err)
	}
	userAfter, _ := st.GetUser(ctx, u.ID)
	if userAfter.TrafficUsedUp != 300 || userAfter.TrafficUsedDown != 700 {
		t.Fatalf("pruning logs must not alter user quota counters: got up=%d down=%d", userAfter.TrafficUsedUp, userAfter.TrafficUsedDown)
	}
}

func TestMigrationV7TunnelsAndNetTune(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v6_upgrade.db")
	rawDB, err := sql.Open(driverName, dbPath)
	if err != nil {
		t.Fatalf("sql.Open v6 failed: %v", err)
	}
	v6DDL := `
		PRAGMA foreign_keys=ON;
		CREATE TABLE schema_migrations (
			version    INTEGER PRIMARY KEY,
			name       TEXT NOT NULL,
			applied_at INTEGER NOT NULL
		);
		INSERT INTO schema_migrations (version, name, applied_at) VALUES
			(1, 'initial_schema', 1),
			(2, 'machines_forward_compat', 1),
			(3, 'auth_replay_and_revoked_jtis', 1),
			(4, 'machine_dns_settings_and_ops_audit', 1),
			(5, 'alerts_and_monitoring', 1),
			(6, 'portal_and_plans_v6', 1);
		CREATE TABLE machines (
			id                TEXT PRIMARY KEY,
			name              TEXT NOT NULL,
			region            TEXT NOT NULL DEFAULT '',
			public_ip         TEXT NOT NULL DEFAULT '',
			network_mode      TEXT NOT NULL DEFAULT 'public',
			edge_443_mode     TEXT NOT NULL DEFAULT 'nginx_stream_sni',
			dns_mode          TEXT NOT NULL DEFAULT 'system',
			dns_settings_json TEXT NOT NULL DEFAULT '{}',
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
		CREATE TABLE access_credentials (
			id            TEXT PRIMARY KEY,
			name          TEXT NOT NULL,
			provider_type TEXT NOT NULL,
			secret_enc    TEXT NOT NULL,
			created_at    INTEGER NOT NULL
		);
		CREATE TABLE certificates (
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
		CREATE TABLE inbounds (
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
		CREATE TABLE reverse_tunnels (
			id                    TEXT PRIMARY KEY,
			name                  TEXT NOT NULL,
			entry_machine_id      TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
			target_machine_id     TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
			transport             TEXT NOT NULL DEFAULT 'wireguard',
			entry_listen_endpoint TEXT NOT NULL DEFAULT '',
			entry_local_port      INTEGER NOT NULL,
			target_inbound_id     TEXT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
			secret_enc            TEXT NOT NULL DEFAULT '',
			status                TEXT NOT NULL DEFAULT 'pending',
			latency_ms            INTEGER NOT NULL DEFAULT 0,
			last_connected_at     INTEGER NULL,
			enabled               INTEGER NOT NULL DEFAULT 1,
			created_at            INTEGER NOT NULL,
			updated_at            INTEGER NOT NULL
		);
		INSERT INTO machines (id, name, token_hash, created_at, updated_at) VALUES
			('m-v6-entry', 'legacy-entry', 'tok-v6-1', 1, 1),
			('m-v6-target', 'legacy-target', 'tok-v6-2', 1, 1);
		INSERT INTO inbounds (id, machine_id, tag, protocol, listen_port, created_at, updated_at) VALUES
			('inb-v6', 'm-v6-target', 'vless-v6', 'vless', 10443, 1, 1);
		INSERT INTO reverse_tunnels (id, name, entry_machine_id, target_machine_id, transport, entry_listen_endpoint, entry_local_port, target_inbound_id, created_at, updated_at) VALUES
			('tun-v6', 'legacy-tun', 'm-v6-entry', 'm-v6-target', 'wss_yamux', 'wss://old.example/ws', 20001, 'inb-v6', 1, 1);
	`
	if _, err := rawDB.Exec(v6DDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v6 schema failed: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close raw v6 db failed: %v", err)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v6->v7 upgrade failed: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	})

	var migName string
	if err := st.readDB.QueryRowContext(ctx, `SELECT name FROM schema_migrations WHERE version = 7`).Scan(&migName); err != nil || migName != "tunnels_and_net_tune_v7" {
		t.Fatalf("expected v7 migration recorded, got name=%q err=%v", migName, err)
	}

	legacyM, err := st.GetMachine(ctx, "m-v6-entry")
	if err != nil {
		t.Fatalf("GetMachine legacy: %v", err)
	}
	if legacyM.NetTuneProfile != domain.NetTuneProfileOff {
		t.Fatalf("expected legacy NetTuneProfile='off', got %q", legacyM.NetTuneProfile)
	}

	legacyTun, err := st.GetReverseTunnel(ctx, "tun-v6")
	if err != nil {
		t.Fatalf("GetReverseTunnel legacy: %v", err)
	}
	if legacyTun.EntryBindAddr != "" || legacyTun.CertificateID != nil || legacyTun.Protocols != domain.TunnelProtocolAuto || legacyTun.TLSFingerprint != "" {
		t.Fatalf("unexpected legacy ReverseTunnel V7 defaults: %+v", legacyTun)
	}

	// Update machine net_tune_profile and create a new machine with bbr_cake.
	legacyM.NetTuneProfile = domain.NetTuneProfileBBRFQ
	if err := st.UpdateMachine(ctx, legacyM); err != nil {
		t.Fatalf("UpdateMachine(bbr_fq): %v", err)
	}
	gotM, err := st.GetMachine(ctx, legacyM.ID)
	if err != nil || gotM.NetTuneProfile != domain.NetTuneProfileBBRFQ {
		t.Fatalf("expected NetTuneProfile=bbr_fq, got %+v err=%v", gotM, err)
	}

	mNew := &domain.Machine{
		Name:           "new-cake-node",
		TokenHash:      crypto.HashToken("tok-new-cake"),
		NetTuneProfile: domain.NetTuneProfileBBRCake,
	}
	if err := st.CreateMachine(ctx, mNew); err != nil {
		t.Fatalf("CreateMachine(bbr_cake): %v", err)
	}
	listedMachines, err := st.ListMachines(ctx)
	if err != nil || len(listedMachines) != 3 {
		t.Fatalf("ListMachines failed: len=%d err=%v", len(listedMachines), err)
	}
	var foundNew bool
	for _, item := range listedMachines {
		if item.ID == mNew.ID && item.NetTuneProfile == domain.NetTuneProfileBBRCake {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatalf("expected ListMachines to include new machine with NetTuneProfile=bbr_cake")
	}

	// Create certificate, bind to new quic_mux reverse tunnel, verify scan & ON DELETE SET NULL.
	cert := &domain.Certificate{
		Domains: []string{"quic.example.com"},
		Status:  "active",
	}
	if err := st.CreateCertificate(ctx, cert); err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certID := cert.ID
	tunNew := &domain.ReverseTunnel{
		Name:                "quic-tun",
		EntryMachineID:      legacyM.ID,
		TargetMachineID:     "m-v6-target",
		Transport:           domain.TunnelTransportQUICMux,
		EntryListenEndpoint: "quic://quic.example.com:29443",
		EntryBindAddr:       "0.0.0.0:29443",
		EntryLocalPort:      20002,
		TargetInboundID:     "inb-v6",
		CertificateID:       &certID,
		Protocols:           domain.TunnelProtocolTCPUDP,
		TLSFingerprint:      "chrome",
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, tunNew); err != nil {
		t.Fatalf("CreateReverseTunnel(quic_mux): %v", err)
	}
	gotTun, err := st.GetReverseTunnel(ctx, tunNew.ID)
	if err != nil {
		t.Fatalf("GetReverseTunnel(quic_mux): %v", err)
	}
	if gotTun.Transport != domain.TunnelTransportQUICMux || gotTun.EntryBindAddr != "0.0.0.0:29443" ||
		gotTun.CertificateID == nil || *gotTun.CertificateID != certID ||
		gotTun.Protocols != domain.TunnelProtocolTCPUDP || gotTun.TLSFingerprint != "chrome" {
		t.Fatalf("unexpected created ReverseTunnel: %+v", gotTun)
	}

	gotTun.EntryBindAddr = "127.0.0.1:28443"
	gotTun.Protocols = domain.TunnelProtocolUDP
	gotTun.TLSFingerprint = ""
	if err := st.UpdateReverseTunnel(ctx, gotTun); err != nil {
		t.Fatalf("UpdateReverseTunnel: %v", err)
	}
	byMachine, err := st.ListReverseTunnelsByMachine(ctx, legacyM.ID)
	if err != nil || len(byMachine) != 2 {
		t.Fatalf("ListReverseTunnelsByMachine failed: len=%d err=%v", len(byMachine), err)
	}
	allTuns, err := st.ListReverseTunnels(ctx)
	if err != nil || len(allTuns) != 2 {
		t.Fatalf("ListReverseTunnels failed: len=%d err=%v", len(allTuns), err)
	}
	var updatedFound bool
	for _, item := range allTuns {
		if item.ID == tunNew.ID {
			updatedFound = true
			if item.EntryBindAddr != "127.0.0.1:28443" || item.Protocols != domain.TunnelProtocolUDP || item.TLSFingerprint != "" {
				t.Fatalf("unexpected updated ReverseTunnel in list: %+v", item)
			}
		}
	}
	if !updatedFound {
		t.Fatalf("updated tunnel %s not found in ListReverseTunnels", tunNew.ID)
	}

	// Verify ON DELETE SET NULL on reverse_tunnels.certificate_id.
	if err := st.DeleteCertificate(ctx, certID); err != nil {
		t.Fatalf("DeleteCertificate: %v", err)
	}
	afterCertDel, err := st.GetReverseTunnel(ctx, tunNew.ID)
	if err != nil {
		t.Fatalf("GetReverseTunnel after DeleteCertificate: %v", err)
	}
	if afterCertDel.CertificateID != nil {
		t.Fatalf("expected CertificateID == nil after DeleteCertificate, got %v", *afterCertDel.CertificateID)
	}
}

func TestMigrationV8QuicCongestionAndObfs(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v7_upgrade.db")
	rawDB, err := sql.Open(driverName, dbPath)
	if err != nil {
		t.Fatalf("sql.Open v7 failed: %v", err)
	}
	v7DDL := `
		PRAGMA foreign_keys=ON;
		CREATE TABLE schema_migrations (
			version    INTEGER PRIMARY KEY,
			name       TEXT NOT NULL,
			applied_at INTEGER NOT NULL
		);
		INSERT INTO schema_migrations (version, name, applied_at) VALUES
			(1, 'initial_schema', 1),
			(2, 'machines_forward_compat', 1),
			(3, 'auth_replay_and_revoked_jtis', 1),
			(4, 'machine_dns_settings_and_ops_audit', 1),
			(5, 'alerts_and_monitoring', 1),
			(6, 'portal_and_plans_v6', 1),
			(7, 'tunnels_and_net_tune_v7', 1);
		CREATE TABLE machines (
			id                TEXT PRIMARY KEY,
			name              TEXT NOT NULL,
			region            TEXT NOT NULL DEFAULT '',
			public_ip         TEXT NOT NULL DEFAULT '',
			network_mode      TEXT NOT NULL DEFAULT 'public',
			edge_443_mode     TEXT NOT NULL DEFAULT 'nginx_stream_sni',
			dns_mode          TEXT NOT NULL DEFAULT 'system',
			dns_settings_json TEXT NOT NULL DEFAULT '{}',
			ops_ssh_enabled   INTEGER NOT NULL DEFAULT 0,
			net_tune_profile  TEXT NOT NULL DEFAULT 'off',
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
		CREATE TABLE access_credentials (
			id            TEXT PRIMARY KEY,
			name          TEXT NOT NULL,
			provider_type TEXT NOT NULL,
			secret_enc    TEXT NOT NULL,
			created_at    INTEGER NOT NULL
		);
		CREATE TABLE certificates (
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
		CREATE TABLE inbounds (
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
		CREATE TABLE reverse_tunnels (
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
			secret_enc            TEXT NOT NULL DEFAULT '',
			status                TEXT NOT NULL DEFAULT 'pending',
			latency_ms            INTEGER NOT NULL DEFAULT 0,
			last_connected_at     INTEGER NULL,
			enabled               INTEGER NOT NULL DEFAULT 1,
			created_at            INTEGER NOT NULL,
			updated_at            INTEGER NOT NULL
		);
		INSERT INTO machines (id, name, token_hash, created_at, updated_at) VALUES
			('m-v7-entry', 'legacy-entry-v7', 'tok-v7-1', 1, 1),
			('m-v7-target', 'legacy-target-v7', 'tok-v7-2', 1, 1);
		INSERT INTO inbounds (id, machine_id, tag, protocol, listen_port, created_at, updated_at) VALUES
			('inb-v7', 'm-v7-target', 'vless-v7', 'vless', 10443, 1, 1);
		INSERT INTO reverse_tunnels (
			id, name, entry_machine_id, target_machine_id, transport,
			entry_listen_endpoint, entry_bind_addr, entry_local_port,
			target_inbound_id, protocols, created_at, updated_at
		) VALUES (
			'tun-v7', 'legacy-quic-v7', 'm-v7-entry', 'm-v7-target', 'quic_mux',
			'quic://v7.example.com:29443', '0.0.0.0:29443', 20001,
			'inb-v7', 'tcp_udp', 1, 1
		);
	`
	if _, err := rawDB.Exec(v7DDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v7 schema failed: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close raw v7 db failed: %v", err)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v7->v8 upgrade failed: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	})

	var migName string
	if err := st.readDB.QueryRowContext(ctx, `SELECT name FROM schema_migrations WHERE version = 8`).Scan(&migName); err != nil || migName != "quic_congestion_and_obfs_v8" {
		t.Fatalf("expected v8 migration recorded, got name=%q err=%v", migName, err)
	}

	legacyTun, err := st.GetReverseTunnel(ctx, "tun-v7")
	if err != nil {
		t.Fatalf("GetReverseTunnel legacy v7: %v", err)
	}
	if legacyTun.CongestionControl != domain.TunnelCCBBR ||
		legacyTun.UpMbps != 0 ||
		legacyTun.DownMbps != 0 ||
		legacyTun.ObfsType != domain.TunnelObfsNone ||
		legacyTun.HasObfsPassword {
		t.Fatalf("unexpected legacy ReverseTunnel V8 defaults: %+v", legacyTun)
	}

	// Create and round-trip Brutal + Salamander tunnel.
	tunNew := &domain.ReverseTunnel{
		Name:                "quic-brutal-obfs",
		EntryMachineID:      "m-v7-entry",
		TargetMachineID:     "m-v7-target",
		Transport:           domain.TunnelTransportQUICMux,
		EntryListenEndpoint: "quic://v8.example.com:29444",
		EntryBindAddr:       "0.0.0.0:29444",
		EntryLocalPort:      20002,
		TargetInboundID:     "inb-v7",
		Protocols:           domain.TunnelProtocolTCPUDP,
		CongestionControl:   domain.TunnelCCBrutal,
		UpMbps:              50,
		DownMbps:            100,
		ObfsType:            domain.TunnelObfsSalamander,
		Enabled:             true,
	}
	if err := st.CreateReverseTunnel(ctx, tunNew); err != nil {
		t.Fatalf("CreateReverseTunnel(brutal+salamander): %v", err)
	}

	got, err := st.GetReverseTunnel(ctx, tunNew.ID)
	if err != nil {
		t.Fatalf("GetReverseTunnel: %v", err)
	}
	if got.CongestionControl != domain.TunnelCCBrutal ||
		got.UpMbps != 50 ||
		got.DownMbps != 100 ||
		got.ObfsType != domain.TunnelObfsSalamander ||
		!got.HasObfsPassword {
		t.Fatalf("unexpected created V8 ReverseTunnel: %+v", got)
	}

	// Update back to Reno without obfs.
	got.CongestionControl = domain.TunnelCCReno
	got.UpMbps = 0
	got.DownMbps = 0
	got.ObfsType = domain.TunnelObfsNone
	if err := st.UpdateReverseTunnel(ctx, got); err != nil {
		t.Fatalf("UpdateReverseTunnel(reno): %v", err)
	}

	listed, err := st.ListReverseTunnels(ctx)
	if err != nil || len(listed) != 2 {
		t.Fatalf("ListReverseTunnels failed: len=%d err=%v", len(listed), err)
	}
	var foundUpdated bool
	for _, item := range listed {
		if item.ID == tunNew.ID {
			foundUpdated = true
			if item.CongestionControl != domain.TunnelCCReno ||
				item.UpMbps != 0 ||
				item.DownMbps != 0 ||
				item.ObfsType != domain.TunnelObfsNone ||
				item.HasObfsPassword {
				t.Fatalf("unexpected updated ReverseTunnel in list: %+v", item)
			}
		}
	}
	if !foundUpdated {
		t.Fatalf("updated tunnel %s not found in ListReverseTunnels", tunNew.ID)
	}

	// Reject invalid congestion_control, invalid obfs_type, and negative Mbps on Create and Update.
	invalidCases := []struct {
		name string
		mod  func(*domain.ReverseTunnel)
	}{
		{
			name: "invalid_cc",
			mod:  func(r *domain.ReverseTunnel) { r.CongestionControl = "cubic" },
		},
		{
			name: "invalid_obfs",
			mod:  func(r *domain.ReverseTunnel) { r.ObfsType = "xor" },
		},
		{
			name: "negative_up_mbps",
			mod:  func(r *domain.ReverseTunnel) { r.UpMbps = -1 },
		},
		{
			name: "negative_down_mbps",
			mod:  func(r *domain.ReverseTunnel) { r.DownMbps = -5 },
		},
	}
	for _, tc := range invalidCases {
		badCreate := &domain.ReverseTunnel{
			Name:              "bad-" + tc.name,
			EntryMachineID:    "m-v7-entry",
			TargetMachineID:   "m-v7-target",
			Transport:         domain.TunnelTransportQUICMux,
			EntryLocalPort:    20003,
			TargetInboundID:   "inb-v7",
			CongestionControl: domain.TunnelCCBBR,
			Enabled:           true,
		}
		tc.mod(badCreate)
		if err := st.CreateReverseTunnel(ctx, badCreate); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("CreateReverseTunnel(%s): expected ErrInvalidInput, got %v", tc.name, err)
		}

		badUpdate := *got
		tc.mod(&badUpdate)
		if err := st.UpdateReverseTunnel(ctx, &badUpdate); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("UpdateReverseTunnel(%s): expected ErrInvalidInput, got %v", tc.name, err)
		}
	}
}
