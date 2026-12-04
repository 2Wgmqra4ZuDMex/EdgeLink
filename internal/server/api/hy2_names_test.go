package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"edgelink/internal/domain"
)

func TestOutboundAPIRejectsBuiltinTagPrefix(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/reserved_outbound")
	token, _ := bootstrapAndLogin(t, srv)
	auth := map[string]string{"Authorization": "Bearer " + token}
	ctx := context.Background()
	machine := &domain.Machine{Name: "edge", TokenHash: "reserved-outbound-test"}
	if err := st.CreateMachine(ctx, machine); err != nil {
		t.Fatal(err)
	}
	out := &domain.Outbound{MachineID: machine.ID, Tag: "socks", Type: domain.OutboundTypeSocks, Enabled: true, SettingsJSON: `{"server":"127.0.0.1","server_port":1080}`}
	if err := st.CreateOutbound(ctx, out); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, method, path string
		body               map[string]any
	}{
		{"create", http.MethodPost, "/outbounds", map[string]any{"machine_id": machine.ID, "tag": domain.HY2BuiltinDirect, "type": "socks", "settings_json": out.SettingsJSON}},
		{"rename", http.MethodPatch, "/outbounds/" + out.ID, map[string]any{"tag": "  @builtin/another  "}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := doReq(t, srv, tt.method, srv.AdminPath()+"/api"+tt.path, tt.body, auth)
			if r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "这是系统保留名") {
				t.Fatalf("HTTP %d %s, want 400 for a system-reserved outbound tag", r.Code, r.Body.String())
			}
		})
	}
}

func TestHY2APIRejectsStatsTagCollision(t *testing.T) {
	for _, scenario := range []string{"create_inbound", "rename_legacy_inbound", "rename_multiline_inbound", "set_node_outbound", "create_node"} {
		t.Run(scenario, func(t *testing.T) {
			srv, st, _, _ := newTestAPIServer(t, "/hy2_stats_tags")
			token, _ := bootstrapAndLogin(t, srv)
			auth := map[string]string{"Authorization": "Bearer " + token}
			ctx := context.Background()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			machine := &domain.Machine{Name: "edge", TokenHash: "hy2-stats-tag-test"}
			must(st.CreateMachine(ctx, machine))
			shared := &domain.Inbound{MachineID: machine.ID, Tag: "edge::hy2", Protocol: domain.ProtocolHysteria2, ListenPort: 443, TLSMode: domain.TLSModeACMECert, Enabled: true}
			must(st.CreateInbound(ctx, shared))
			line := &domain.Node{ID: "node-a", InboundID: shared.ID, Name: "line", ServerAddr: "edge.example.test", ServerPort: 443, Rate: 3, OutboundTag: domain.HY2BuiltinDirect}
			if scenario == "set_node_outbound" {
				line.OutboundTag = ""
			}
			must(st.CreateNode(ctx, line))
			collision := shared.Tag + "::" + line.ID
			legacy := &domain.Inbound{MachineID: machine.ID, Tag: collision, Protocol: domain.ProtocolVLESS, ListenPort: 8443, TLSMode: domain.TLSModeNone, Enabled: true}
			if scenario == "rename_legacy_inbound" {
				legacy.Tag = "legacy"
			}
			if scenario == "rename_multiline_inbound" {
				legacy.Tag = "renamed::hy2::" + line.ID
			}
			if scenario != "create_inbound" {
				must(st.CreateInbound(ctx, legacy))
			}
			var method, path string
			var body map[string]any
			switch scenario {
			case "create_inbound":
				method, path = http.MethodPost, "/inbounds"
				body = map[string]any{"machine_id": machine.ID, "tag": collision, "protocol": "vless", "listen_port": 8443}
			case "rename_legacy_inbound":
				method, path = http.MethodPatch, "/inbounds/"+legacy.ID
				body = map[string]any{"tag": collision}
			case "rename_multiline_inbound":
				method, path = http.MethodPatch, "/inbounds/"+shared.ID
				body = map[string]any{"tag": "renamed::hy2"}
			case "set_node_outbound":
				method, path = http.MethodPatch, "/nodes/"+line.ID
				body = map[string]any{"outbound_tag": domain.HY2BuiltinDirect}
			case "create_node":
				method, path = http.MethodPost, "/nodes"
				body = map[string]any{"inbound_id": shared.ID, "name": "new line", "outbound_tag": domain.HY2BuiltinDirect, "server_addr": line.ServerAddr, "server_port": line.ServerPort}
			}
			r := doReq(t, srv, method, srv.AdminPath()+"/api"+path, body, auth)
			if r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), "统计名称冲突") {
				t.Fatalf("HTTP %d %s, want 409 for a conflicting stats tag", r.Code, r.Body.String())
			}
		})
	}
}
