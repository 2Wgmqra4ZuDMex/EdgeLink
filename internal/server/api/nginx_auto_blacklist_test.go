package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
)

func TestAPI_NginxAutoBlacklistBlocksUnsupportedAndOldEdge(t *testing.T) {
	ctx := context.Background()
	srv, st, hub, _ := newTestAPIServer(t, "/ops")
	admin, _ := bootstrapAndLogin(t, srv)
	auth := map[string]string{"Authorization": "Bearer " + admin}
	const token = "autoban-test-edge"
	machine := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token)}
	if err := st.CreateMachine(ctx, machine); err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(srv)
	defer web.Close()
	ws := connectTestAgentVersion(t, web.URL, machine.ID, token, "v0.6.4")
	defer ws.Close()
	if _, _, err := ws.ReadMessage(); err != nil { // Initial sync from the version-zero test agent.
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name, status, template, vars, raw string
		code                              int
	}{
		{"old edge", "upgrade_required", "http_decoy", `{}`, "", http.StatusConflict},
		{"snippet", "unsupported", "http_decoy", `{"include_snippets":["external.conf"]}`, "", http.StatusBadRequest},
		{"raw", "unsupported", "raw", `{}`, "server {}", http.StatusBadRequest},
		{"root proxy", "unsupported", "http_proxy_transport", `{"routes":[{"transport":"ws","path":"/","backend":"127.0.0.1:10001"}]}`, "", http.StatusBadRequest},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			site := domain.NginxConfig{Name: scenario.name, MachineID: machine.ID, Kind: domain.NginxKindHTTPSite,
				TemplateID: scenario.template, TemplateVarsJSON: scenario.vars, RawContent: scenario.raw,
				Domains: []string{"test.invalid"}, ListenPorts: []int{80}, Enabled: true}
			if err := st.CreateNginxConfig(ctx, &site); err != nil {
				t.Fatal(err)
			}
			endpoint := "/ops/api/nginx-configs/" + site.ID + "/blacklist"
			r := doReq(t, srv, http.MethodGet, endpoint, nil, auth)
			var view domain.NginxBlacklistView
			if err := json.Unmarshal(r.Body.Bytes(), &view); err != nil || r.Code != http.StatusOK || view.AutoStatus != scenario.status || view.AutoEnabled {
				t.Fatalf("unexpected blacklist response: %d %s, %v", r.Code, r.Body.String(), err)
			}
			r = doReq(t, srv, http.MethodPatch, endpoint, map[string]any{"machine_id": machine.ID, "site_version": view.SiteVersion, "auto_enabled": true}, auth)
			if r.Code != scenario.code {
				t.Fatalf("enable returned %d, want %d: %s", r.Code, scenario.code, r.Body.String())
			}
			if scenario.status != "upgrade_required" {
				return
			}
			// Seed persisted rules as if a capable edge previously applied them.
			on := true
			if _, err := st.SetNginxAutoBlacklist(ctx, site.ID, machine.ID, site.Version, &on, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := st.SweepNginxAutoBlacklist(ctx, machine.ID, time.Now(), []domain.NginxAutoBlacklistCandidates{
				{SiteID: site.ID, SiteVersion: site.Version + 1, Addresses: []string{"192.0.2.10"}},
			}); err != nil {
				t.Fatal(err)
			}
			if err := hub.NotifyMachineStrict(ctx, machine.ID); err != nil {
				t.Fatal(err)
			}
			_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, raw, err := ws.ReadMessage()
			if err != nil {
				t.Fatal(err)
			}
			env, err := protocol.DecodeEnvelope(raw)
			if err != nil || env.Type != protocol.TypeSyncDesiredState {
				t.Fatalf("wanted desired state, got %s, %v", raw, err)
			}
			frame, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](env)
			if err != nil || frame.Nginx == nil || len(frame.Nginx.AutoBlacklistLogs) != 0 || strings.Contains(frame.Nginx.Sites[0].Content, "edgelink_auto_block") {
				t.Fatalf("old edge got automatic rules: %s, %v", raw, err)
			}
		})
	}
}
