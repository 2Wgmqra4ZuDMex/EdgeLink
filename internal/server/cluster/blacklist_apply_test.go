package cluster

import (
	"context"
	"strings"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/compiler"
)

func TestBlacklistApplyResultsAcrossRetries(t *testing.T) {
	for _, scenario := range []string{"older_success_before_rollback", "lost_retry_result_on_same_connection", "lost_success_before_new_rollback", "handshake_after_rollback", "late_heartbeat_after_rollback", "nginx_ok_singbox_failed"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			st := openTestStore(t)
			const token = "test-blacklist-results"
			machine := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token)}
			if err := st.CreateMachine(ctx, machine); err != nil {
				t.Fatal(err)
			}
			site := &domain.NginxConfig{MachineID: machine.ID, Name: "site", Kind: domain.NginxKindHTTPSite,
				TemplateID: "http_decoy", Domains: []string{"site.invalid"}, ListenPorts: []int{80}, Enabled: true,
				TemplateVarsJSON: `{"root_dir":"/srv/decoy"}`}
			if err := st.CreateNginxConfig(ctx, site); err != nil {
				t.Fatal(err)
			}
			if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "192.0.2.13"}); err != nil {
				t.Fatal(err)
			}
			current, err := st.GetMachine(ctx, machine.ID)
			if err != nil {
				t.Fatal(err)
			}
			banVersion := current.DesiredVersion
			hub := NewHub(st, compiler.NewCompiler())
			defer hub.Close()
			server := startInMemoryHubServer(t, hub)
			ws := server.dial(t, nil)
			defer func() { _ = ws.Close() }()
			sendEnvelope(t, ws, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: banVersion - 1})
			if reply, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || reply.Type != protocol.TypeAuthWelcome {
				t.Fatalf("welcome: %v, %v", reply, err)
			}
			expectPush := func(version int64) {
				t.Helper()
				reply, err := readEnvelopeTimeout(t, ws, 2*time.Second)
				if err != nil || reply.Type != protocol.TypeSyncDesiredState {
					t.Fatalf("wanted desired state %d: %v, %v", version, reply, err)
				}
				payload, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](reply)
				if err != nil || payload.DesiredVersion != version {
					t.Fatalf("unexpected desired state: %v, %v", payload, err)
				}
			}
			expectPush(banVersion)
			nextVersionFails := scenario == "older_success_before_rollback" || scenario == "lost_success_before_new_rollback" || scenario == "late_heartbeat_after_rollback"
			if nextVersionFails {
				newVersion, err := st.BumpMachineDesiredVersion(ctx, machine.ID)
				if err != nil {
					t.Fatal(err)
				}
				if err := hub.NotifyMachine(ctx, machine.ID); err != nil {
					t.Fatal(err)
				}
				expectPush(newVersion)
				if scenario == "older_success_before_rollback" {
					sendEnvelope(t, ws, protocol.TypeApplyResult, machine.ID, protocol.ApplyResultPayload{
						Status: "applied", DesiredVersion: banVersion, AppliedVersion: banVersion,
					})
				}
			}
			failed := banVersion
			previous := banVersion - 1
			if nextVersionFails {
				failed, previous = banVersion+1, banVersion
			}
			steps := map[string]protocol.ApplyStepResult{"nginx": {Status: "rolled_back", Error: "nginx apply failed (rolled back): test"}}
			if scenario == "nginx_ok_singbox_failed" {
				steps = map[string]protocol.ApplyStepResult{"nginx": {Status: "ok"}, "singbox": {Status: "failed"}}
			}
			sendEnvelope(t, ws, protocol.TypeApplyResult, machine.ID, protocol.ApplyResultPayload{
				Status: "rolled_back", DesiredVersion: failed, AppliedVersion: previous, ErrorMessage: "test rollback",
				Steps: steps,
			})
			waitForState := func(want string) {
				t.Helper()
				for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
					view, err := st.ListNginxBlacklist(ctx, site.ID, hub.NginxBlacklistRuntime)
					state, stateErr := st.GetMachine(ctx, machine.ID)
					if err == nil && stateErr == nil && len(view.Entries) == 1 && view.Entries[0].State == want && (state.LastError != "" || scenario != "older_success_before_rollback") {
						return
					}
				}
				view, _ := st.ListNginxBlacklist(ctx, site.ID, hub.NginxBlacklistRuntime)
				t.Fatalf("wanted blacklist state %q, got %+v", want, view.Entries)
			}
			if scenario == "lost_success_before_new_rollback" {
				sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, machine.ID, protocol.HeartbeatTelemetryPayload{AppliedVersion: banVersion})
			}
			if scenario == "late_heartbeat_after_rollback" {
				sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, machine.ID, protocol.HeartbeatTelemetryPayload{AppliedVersion: banVersion - 1, UptimeSec: 56})
				for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
					m, _ := st.GetMachine(ctx, machine.ID)
					if strings.Contains(m.TelemetryJSON, `"uptime_sec":56`) {
						break
					}
				}
			}
			if scenario == "nginx_ok_singbox_failed" {
				for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
					m, _ := st.GetMachine(ctx, machine.ID)
					if m.LastError != "" {
						break
					}
				}
				waitForState("pending")
				view, err := st.ListNginxBlacklist(ctx, site.ID, hub.NginxBlacklistRuntime)
				if err != nil || !view.PartialApply {
					t.Fatalf("expected partial application hint: %+v, %v", view, err)
				}
				return
			}
			if nextVersionFails {
				waitForState("applied")
				return
			}
			waitForState("rolled_back")
			if scenario == "handshake_after_rollback" {
				_ = ws.Close()
				ws = server.dial(t, nil)
				sendEnvelope(t, ws, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: banVersion})
				if reply, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || reply.Type != protocol.TypeAuthWelcome {
					t.Fatalf("reconnect welcome: %v, %v", reply, err)
				}
				expectPush(banVersion)
				// Reconnecting at the failed version is ambiguous, and the previous
				// explicit rollback stays visible until a successful result arrives.
				waitForState("rolled_back")
				sendEnvelope(t, ws, protocol.TypeApplyResult, machine.ID, protocol.ApplyResultPayload{
					Status: "rolled_back", DesiredVersion: banVersion, AppliedVersion: banVersion - 1,
					ErrorMessage: "test rollback again",
					Steps:        map[string]protocol.ApplyStepResult{"nginx": {Status: "rolled_back", Error: "nginx apply failed (rolled back): test"}},
				})
				waitForState("rolled_back")
			}
			hub.mu.RLock()
			conn := hub.conns[machine.ID]
			hub.mu.RUnlock()
			conn.pushMu.Lock()
			conn.lastHeartbeatResyncAt = time.Now().Add(-heartbeatResyncMaxCooldown)
			conn.pushMu.Unlock()
			// The edge's retry finished, but only its heartbeat reached the center.
			sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, machine.ID, protocol.HeartbeatTelemetryPayload{AppliedVersion: banVersion})
			expectPush(banVersion)
			// A passive report must not itself clear the rollback.
			waitForState("rolled_back")
			sendEnvelope(t, ws, protocol.TypeApplyResult, machine.ID, protocol.ApplyResultPayload{
				Status: "applied", DesiredVersion: banVersion, AppliedVersion: banVersion,
			})
			waitForState("applied")
		})
	}
}

func TestBlacklistDeliveryFailureAndRetry(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	machine := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken("delivery-fixture"), DesiredVersion: 5}
	if err := store.CreateMachine(ctx, machine); err != nil {
		t.Fatal(err)
	}
	hub := NewHub(store, compiler.NewCompiler())
	defer hub.Close()
	conn := &agentConn{machineID: machine.ID, sendCh: make(chan []byte, 1), done: make(chan struct{}),
		nginxRuntime: domain.NginxBlacklistRuntime{Online: true, RunningVersion: 4}}
	hub.mu.Lock()
	hub.conns[machine.ID] = conn
	hub.mu.Unlock()
	defer func() {
		hub.mu.Lock()
		delete(hub.conns, machine.ID)
		hub.mu.Unlock()
	}()
	conn.sendCh <- []byte("fixture full queue")
	if err := hub.NotifyMachine(ctx, machine.ID); err == nil {
		t.Fatal("full send queue accepted another configuration")
	}
	runtime := hub.NginxBlacklistRuntime(machine.ID)
	versions := domain.NginxBlacklistVersions{Added: 5, Tracked: true}
	if got := runtime.EntryState(versions, 5, false); got != "delivery_failed" {
		t.Fatalf("full queue yielded state %q", got)
	}
	<-conn.sendCh
	if err := hub.NotifyMachine(ctx, machine.ID); err != nil {
		t.Fatal(err)
	}
	runtime = hub.NginxBlacklistRuntime(machine.ID)
	if got := runtime.EntryState(versions, 5, false); got != "pending" {
		t.Fatalf("successful resend yielded state %q", got)
	}
}
