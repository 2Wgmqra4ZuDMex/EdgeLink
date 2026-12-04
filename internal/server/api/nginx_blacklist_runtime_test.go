package api

import (
	"context"
	"encoding/json"
	"errors"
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
				if record.LastError == result.ErrorMessage {
					got := string(request(http.MethodGet, base+"/blacklist", nil, 200))
					if !strings.Contains(got, `"state":"`+wantState+`"`) || record.AppliedVersion != current.DesiredVersion {
						t.Fatalf("want %s with historical version preserved, got %s (persisted version %d)", wantState, got, record.AppliedVersion)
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
