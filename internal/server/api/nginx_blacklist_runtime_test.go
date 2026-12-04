package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
)

type pausedMachineSaveBody struct {
	io.Reader
	started chan struct{}
	resume  chan struct{}
}

func (b *pausedMachineSaveBody) Read(p []byte) (int, error) {
	if b.started != nil {
		close(b.started)
		b.started = nil
		<-b.resume
	}
	return b.Reader.Read(p)
}

func TestAPI_MachineSaveConcurrentWithNginxChanges(t *testing.T) {
	for _, scenario := range []string{"one_blacklist_entry", "two_blacklist_entries", "site_edit"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			srv, st, _, _ := newTestAPIServer(t, "/ops")
			admin, _ := bootstrapAndLogin(t, srv)
			auth := map[string]string{"Authorization": "Bearer " + admin}
			const token = "machine-save-test-token"
			machine := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token)}
			if err := st.CreateMachine(ctx, machine); err != nil {
				t.Fatal(err)
			}
			site := &domain.NginxConfig{MachineID: machine.ID, Kind: domain.NginxKindHTTPSite, TemplateID: "http_decoy", Name: "site",
				Domains: []string{"site.invalid"}, ListenPorts: []int{80}, Enabled: true, TemplateVarsJSON: `{"root_dir":"/srv/decoy"}`}
			if err := st.CreateNginxConfig(ctx, site); err != nil {
				t.Fatal(err)
			}
			ts := httptest.NewServer(srv)
			defer ts.Close()
			ws, _, err := websocket.DefaultDialer.Dial(toWSURL(ts.URL, "/agent/ws"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			readFrame := func(want string) *protocol.Envelope {
				t.Helper()
				_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, raw, err := ws.ReadMessage()
				if err != nil {
					t.Fatalf("expected %s: %v", want, err)
				}
				env, err := protocol.DecodeEnvelope(raw)
				if err != nil || env.Type != want {
					t.Fatalf("expected %s: %v, %v", want, env, err)
				}
				return env
			}
			send := func(kind string, payload any) {
				t.Helper()
				env, err := protocol.NewEnvelope(kind, machine.ID, payload)
				if err != nil {
					t.Fatal(err)
				}
				if err := ws.WriteJSON(env); err != nil {
					t.Fatal(err)
				}
			}
			version := machine.DesiredVersion
			send(protocol.TypeAuthHello, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: version})
			readFrame(protocol.TypeAuthWelcome)
			body := &pausedMachineSaveBody{Reader: strings.NewReader(`{"dns_mode":"unbound_local"}`), started: make(chan struct{}), resume: make(chan struct{})}
			started := body.started
			req := httptest.NewRequest(http.MethodPut, "/ops/api/machines/"+machine.ID, body)
			req.Header.Set("Authorization", auth["Authorization"])
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { srv.ServeHTTP(rec, req); close(done) }()
			defer func() {
				if body.resume != nil {
					close(body.resume)
					<-done
				}
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("machine save did not reach the request body")
			}
			expectNext := func() protocol.SyncDesiredStatePayload {
				t.Helper()
				version++
				payload, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](readFrame(protocol.TypeSyncDesiredState))
				if err != nil || payload.DesiredVersion != version {
					t.Fatalf("want dispatched version %d, got %d, %v", version, payload.DesiredVersion, err)
				}
				return payload
			}
			base := "/ops/api/nginx-configs/" + site.ID
			if scenario == "site_edit" {
				if r := doReq(t, srv, http.MethodPut, base, map[string]string{"name": "updated site"}, auth); r.Code != 200 {
					t.Fatalf("site save returned %d: %s", r.Code, r.Body)
				}
				expectNext()
			} else {
				addresses := []string{"192.0.2.1"}
				if scenario == "two_blacklist_entries" {
					addresses = append(addresses, "192.0.2.2")
				}
				for _, addr := range addresses {
					if r := doReq(t, srv, http.MethodPost, base+"/blacklist", map[string]string{"address": addr, "machine_id": machine.ID}, auth); r.Code != 200 {
						t.Fatalf("blacklist save returned %d: %s", r.Code, r.Body)
					}
					expectNext()
				}
			}
			send(protocol.TypeApplyResult, protocol.ApplyResultPayload{Status: "applied", DesiredVersion: version, AppliedVersion: version})
			for deadline := time.Now().Add(time.Second); ; time.Sleep(5 * time.Millisecond) {
				stored, err := st.GetMachine(ctx, machine.ID)
				if err != nil {
					t.Fatal(err)
				}
				if stored.AppliedVersion == version {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("latest apply result was not persisted")
				}
			}
			acked := version
			close(body.resume)
			<-done
			body.resume = nil
			var saved domain.Machine
			if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &saved) != nil || saved.AppliedVersion != acked || saved.DesiredVersion != acked+1 {
				t.Errorf("expected saved version %d, applied %d, got HTTP %d and versions %d/%d", acked+1, acked, rec.Code, saved.DesiredVersion, saved.AppliedVersion)
			}
			if payload := expectNext(); payload.DNS == nil || payload.DNS.Mode != "unbound_local" {
				t.Fatalf("machine save did not dispatch its DNS change: %+v", payload.DNS)
			}
			stored, err := st.GetMachine(ctx, machine.ID)
			if err != nil || stored.DesiredVersion != version || stored.AppliedVersion != acked {
				t.Fatalf("expected stored version %d, applied %d: %+v, %v", version, acked, stored, err)
			}
		})
	}
}

func TestAPI_NginxBlacklistRuntimeRegressions(t *testing.T) {
	for _, scenario := range []string{"cold_start_rollback", "legacy_rollback_without_steps", "partial_apply_without_rollback_proof", "nginx_rollback_failed", "compile_failure_and_inbound_guard", "historical_remove_and_readd", "skipped_nginx_only_reports_whole_machine"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			srv, st, _, _ := newTestAPIServer(t, "/ops")
			admin, _ := bootstrapAndLogin(t, srv)
			auth := map[string]string{"Authorization": "Bearer " + admin}
			const token = "runtime-test-token"
			machine := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token)}
			if err := st.CreateMachine(ctx, machine); err != nil {
				t.Fatal(err)
			}
			site := &domain.NginxConfig{MachineID: machine.ID, Name: "site", Kind: domain.NginxKindHTTPSite, TemplateID: "http_decoy",
				Domains: []string{"site.invalid"}, ListenPorts: []int{80}, Enabled: true,
				TemplateVarsJSON: `{"root_dir":"/srv/decoy","security":{"ip_blacklist":["192.0.2.8"]}}`}
			var inbound *domain.Inbound
			if scenario == "compile_failure_and_inbound_guard" {
				inbound = &domain.Inbound{MachineID: machine.ID, Tag: "local", Protocol: domain.ProtocolVLESS, Listen: "127.0.0.1", ListenPort: 8085, Enabled: true}
				if err := st.CreateInbound(ctx, inbound); err != nil {
					t.Fatal(err)
				}
				vars, _ := json.Marshal(map[string]any{"routes": []map[string]string{{"inbound_id": inbound.ID, "path": "/ws", "transport": "ws"}}})
				site.TemplateVarsJSON, site.TemplateID = string(vars), "http_proxy_transport"
			}
			if err := st.CreateNginxConfig(ctx, site); err != nil {
				t.Fatal(err)
			}
			base := "/ops/api/nginx-configs/" + site.ID
			request := func(method, path string, body any, status int) []byte {
				t.Helper()
				r := doReq(t, srv, method, path, body, auth)
				if r.Code != status {
					t.Fatalf("%s returned %d, want %d: %s", method, r.Code, status, r.Body.String())
				}
				return r.Body.Bytes()
			}
			if scenario == "historical_remove_and_readd" {
				request(http.MethodPut, base, map[string]string{"template_vars_json": `{"root_dir":"/srv/decoy"}`}, 200)
				request(http.MethodGet, base, nil, 200)
				request(http.MethodPut, base, map[string]string{"template_vars_json": site.TemplateVarsJSON}, 200)
				got := string(request(http.MethodGet, base+"/blacklist", nil, 200))
				if !strings.Contains(got, `"address":"192.0.2.8"`) || strings.Contains(got, `"removed_at"`) {
					t.Fatalf("historical entry was not re-added: %s", got)
				}
				return
			}
			ts := httptest.NewServer(srv)
			defer ts.Close()
			ws, _, err := websocket.DefaultDialer.Dial(toWSURL(ts.URL, "/agent/ws"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			send := func(kind string, payload any) {
				t.Helper()
				envelope, err := protocol.NewEnvelope(kind, machine.ID, payload)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := protocol.EncodeEnvelope(envelope)
				if err != nil {
					t.Fatal(err)
				}
				if err := ws.WriteMessage(websocket.TextMessage, raw); err != nil {
					t.Fatal(err)
				}
			}
			receive := func(want string) {
				t.Helper()
				_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
				_, raw, err := ws.ReadMessage()
				if err != nil {
					t.Fatal(err)
				}
				envelope, err := protocol.DecodeEnvelope(raw)
				if err != nil || envelope.Type != want {
					t.Fatalf("expected %s: %v, %v", want, envelope, err)
				}
			}
			entry := map[string]string{"address": "198.51.100.9", "machine_id": machine.ID}
			if scenario == "skipped_nginx_only_reports_whole_machine" {
				send(protocol.TypeAuthHello, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: machine.DesiredVersion})
				receive(protocol.TypeAuthWelcome)
				added := request(http.MethodPost, base+"/blacklist", entry, 200)
				receive(protocol.TypeSyncDesiredState)
				var view domain.NginxBlacklistView
				if err := json.Unmarshal(added, &view); err != nil || !view.Dispatched {
					t.Fatalf("add was not dispatched: %s", added)
				}
				version, err := st.GetMachine(ctx, machine.ID)
				if err != nil {
					t.Fatal(err)
				}
				send(protocol.TypeApplyResult, protocol.ApplyResultPayload{DesiredVersion: version.DesiredVersion, AppliedVersion: machine.DesiredVersion, Status: "rolled_back",
					ErrorMessage: "fixture sing-box failure", Steps: map[string]protocol.ApplyStepResult{"nginx": {Status: "ok"}, "singbox": {Status: "failed"}}})
				request(http.MethodDelete, base+"/blacklist", map[string]any{"address": entry["address"], "machine_id": machine.ID, "site_version": view.SiteVersion}, 200)
				receive(protocol.TypeSyncDesiredState)
				version, err = st.GetMachine(ctx, machine.ID)
				if err != nil {
					t.Fatal(err)
				}
				send(protocol.TypeApplyResult, protocol.ApplyResultPayload{DesiredVersion: version.DesiredVersion, AppliedVersion: version.DesiredVersion, Status: "applied", Steps: map[string]protocol.ApplyStepResult{"nginx": {Status: "skipped"}}})
				for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
					body := request(http.MethodGet, base+"/blacklist", nil, 200)
					var response struct {
						Entries []map[string]any
						Sync    domain.MachineSyncStatus `json:"machine_sync"`
					}
					if err := json.Unmarshal(body, &response); err != nil {
						t.Fatal(err)
					}
					if response.Sync.State != "reported" {
						continue
					}
					if response.Sync.ReportedVersion != version.DesiredVersion || len(response.Entries) != 1 || response.Entries[0]["address"] != "192.0.2.8" {
						t.Fatalf("unexpected saved rules or machine report: %s", body)
					}
					if _, exists := response.Entries[0]["state"]; exists {
						t.Fatalf("row still claims application state: %s", body)
					}
					return
				}
				t.Fatal("whole-machine report was not displayed")
			}
			if scenario == "compile_failure_and_inbound_guard" {
				send(protocol.TypeAuthHello, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: machine.DesiredVersion})
				receive(protocol.TypeAuthWelcome)
				r := doReq(t, srv, http.MethodDelete, "/ops/api/inbounds/"+inbound.ID, nil, auth)
				if r.Code != http.StatusConflict {
					t.Errorf("referenced inbound deletion = %d, want 409", r.Code)
				}
				// Simulate a database saved before the guard was introduced.
				if err := st.DeleteInbound(ctx, inbound.ID); err != nil && !errors.Is(err, domain.ErrNotFound) {
					t.Fatal(err)
				}
				got := string(request(http.MethodPost, base+"/blacklist", entry, 200))
				if !strings.Contains(got, `"state":"compile_failed"`) || !strings.Contains(got, `"config_id":"`+site.ID+`"`) {
					t.Fatalf("compile failure missing: %s", got)
				}
				return
			}
			request(http.MethodPost, base+"/blacklist", entry, 200)
			current, err := st.GetMachine(ctx, machine.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.MarkMachineAppliedVersion(ctx, machine.ID, current.DesiredVersion, ""); err != nil {
				t.Fatal(err)
			}
			send(protocol.TypeAuthHello, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: current.DesiredVersion - 1})
			receive(protocol.TypeAuthWelcome)
			receive(protocol.TypeSyncDesiredState)
			result := protocol.ApplyResultPayload{DesiredVersion: current.DesiredVersion, AppliedVersion: current.DesiredVersion - 1,
				Status: "rolled_back", ErrorMessage: "fixture apply failure",
				Steps: map[string]protocol.ApplyStepResult{"nginx": {Status: "rolled_back", Error: "nginx apply failed (rolled back): fixture"}}}
			wantState := "rolled_back"
			switch scenario {
			case "legacy_rollback_without_steps":
				result.Steps = nil
				wantState = "failed"
			case "partial_apply_without_rollback_proof":
				result.Steps = map[string]protocol.ApplyStepResult{"nginx": {Status: "ok"}, "singbox": {Status: "failed"}}
				wantState = "failed"
			case "nginx_rollback_failed":
				result.Steps["nginx"] = protocol.ApplyStepResult{Status: "rolled_back", Error: "nginx apply failed (fixture); rollback failed: fixture"}
				wantState = "rollback_failed"
			}
			send(protocol.TypeApplyResult, result)
			for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
				record, err := st.GetMachine(ctx, machine.ID)
				if err != nil {
					t.Fatal(err)
				}
				got := string(request(http.MethodGet, base+"/blacklist", nil, 200))
				if strings.Contains(got, `"state":"`+wantState+`"`) {
					if record.LastError != "" || record.AppliedVersion != current.DesiredVersion {
						t.Fatalf("historical result changed: last error=%q version=%d", record.LastError, record.AppliedVersion)
					}
					return
				}
			}
			t.Fatal("cold start rollback did not override the historical success for this connection")
		})
	}
}

func TestAPI_NginxSNIExplicitBackendAllowsInboundDeletion(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		name := "uses_inbound"
		if explicit {
			name = "uses_explicit_backend"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			srv, st, _, _ := newTestAPIServer(t, "/ops")
			admin, _ := bootstrapAndLogin(t, srv)
			auth := map[string]string{"Authorization": "Bearer " + admin}
			machine := &domain.Machine{Name: "edge", TokenHash: "sni-test-token"}
			if err := st.CreateMachine(ctx, machine); err != nil {
				t.Fatal(err)
			}
			inbound := &domain.Inbound{MachineID: machine.ID, Tag: "local", Protocol: domain.ProtocolVLESS, Listen: "127.0.0.1", ListenPort: 8085, Enabled: true}
			if err := st.CreateInbound(ctx, inbound); err != nil {
				t.Fatal(err)
			}
			route := map[string]string{"sni": "route.invalid", "inbound_id": inbound.ID}
			vars := map[string]any{"default_inbound_id": inbound.ID, "routes": []map[string]string{route}}
			if explicit {
				route["backend"] = "127.0.0.1:8086"
				vars["default_backend"] = "127.0.0.1:8087"
			}
			raw, err := json.Marshal(vars)
			if err != nil {
				t.Fatal(err)
			}
			site := &domain.NginxConfig{MachineID: machine.ID, Name: "stream", Kind: domain.NginxKindStreamSNI,
				TemplateID: "stream_sni_router", ListenPorts: []int{443}, Enabled: true, TemplateVarsJSON: string(raw)}
			if err := st.CreateNginxConfig(ctx, site); err != nil {
				t.Fatal(err)
			}
			response := doReq(t, srv, http.MethodDelete, "/ops/api/inbounds/"+inbound.ID, nil, auth)
			want := http.StatusConflict
			if explicit {
				want = http.StatusOK
			}
			if response.Code != want {
				t.Fatalf("delete returned %d, want %d: %s", response.Code, want, response.Body.String())
			}
		})
	}
}
