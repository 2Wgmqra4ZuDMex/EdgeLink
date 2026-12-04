package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"edgelink/internal/domain"
	"edgelink/internal/server/hy2"
)

func TestHY2SharedInboundAPIValidation(t *testing.T) {
	srv, st, hub, _ := newTestAPIServer(t, "/hy2_validation")
	token, _ := bootstrapAndLogin(t, srv)
	ctx := context.Background()
	call := func(method, path string, body any, status int, text string) []byte {
		t.Helper()
		r := doReq(t, srv, method, srv.AdminPath()+"/api"+path, body, map[string]string{"Authorization": "Bearer " + token})
		if r.Code != status || !strings.Contains(r.Body.String(), text) {
			t.Fatalf("%s %s = %d %s, want %d containing %q", method, path, r.Code, r.Body.String(), status, text)
		}
		return r.Body.Bytes()
	}
	machine := &domain.Machine{Name: "local", TokenHash: "local-token"}
	remote := &domain.Machine{Name: "remote", TokenHash: "remote-token"}
	for _, m := range []*domain.Machine{machine, remote} {
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateOutbound(ctx, &domain.Outbound{MachineID: remote.ID, Tag: "remote-only", Type: domain.OutboundTypeDirect, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	cert := &domain.Certificate{Domains: []string{"*.example.test"}}
	if err := st.CreateCertificate(ctx, cert); err != nil {
		t.Fatal(err)
	}
	site := &domain.NginxConfig{MachineID: machine.ID, Name: "decoy", Kind: domain.NginxKindHTTPSite, TemplateID: "http_decoy", Domains: []string{"decoy.example.test"}, ListenPorts: []int{443}, CertificateID: &cert.ID, Enabled: true}
	apex := *site
	apex.Name, apex.Domains = "apex", []string{"example.test"}
	for _, cfg := range []*domain.NginxConfig{site, &apex} {
		if err := st.CreateNginxConfig(ctx, cfg); err != nil {
			t.Fatal(err)
		}
	}
	postInbound := func(tag, protocol, listen string, port int, settings string, status int, text string) domain.Inbound {
		t.Helper()
		payload := map[string]any{"machine_id": machine.ID, "tag": tag, "protocol": protocol, "listen": listen, "listen_port": port, "tls_mode": "acme_cert", "certificate_id": cert.ID, "settings_json": settings}
		body := call(http.MethodPost, "/inbounds", payload, status, text)
		var result domain.Inbound
		if status == http.StatusCreated {
			if err := json.Unmarshal(body, &result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	postInbound("bad-cert", "hysteria2", "0.0.0.0", 443, `{"masquerade_site_id":"`+apex.ID+`"}`, 400, "example.test")
	postInbound("obfs", "hysteria2", "0.0.0.0", 443, `{"masquerade_site_id":"`+site.ID+`","obfs":{"type":"salamander","password":"test"}}`, 400, "开了混淆，普通浏览器打不开伪装站，二选一")
	shared := postInbound("shared", "hysteria2", "0.0.0.0", 443, `{"masquerade_site_id":"`+site.ID+`","ports":"20000-20010","mport":"21000-21010"}`, 201, "shared")
	postInbound("same-port", "hysteria2", "127.0.0.1", 443, `{}`, 409, "重叠")
	postInbound("overlap-listen", "hysteria2", "0.0.0.0", 21003, `{}`, 409, "重叠")
	postInbound("overlap-hop", "hysteria2", "0.0.0.0", 8443, `{"port_hopping":"19990-20000"}`, 409, "重叠")
	other := postInbound("other", "hysteria2", "0.0.0.0", 8443, `{}`, 201, "other")
	call(http.MethodPatch, "/inbounds/"+other.ID, map[string]any{"settings_json": `{"mport":"20009-20015"}`}, 409, "重叠")
	call(http.MethodPatch, "/nginx-configs/"+site.ID, map[string]any{"enabled": false}, 409, "请先修改引用")
	call(http.MethodDelete, "/nginx-configs/"+site.ID, nil, 409, "请先修改引用")

	vless := postInbound("vless", "vless", "0.0.0.0", 10443, `{}`, 201, "vless")
	nodePayload := map[string]any{"name": "line", "inbound_id": vless.ID, "outbound_tag": "direct", "server_addr": "decoy.example.test", "server_port": 443}
	call(http.MethodPost, "/nodes", nodePayload, 400, "HY2")
	nodePayload["inbound_id"], nodePayload["outbound_tag"] = shared.ID, "remote-only"
	call(http.MethodPost, "/nodes", nodePayload, 400, "所在的机器")
	nodePayload["outbound_tag"] = "direct"
	var first domain.Node
	if err := json.Unmarshal(call(http.MethodPost, "/nodes", nodePayload, 201, "direct"), &first); err != nil {
		t.Fatal(err)
	}
	nodePayload["outbound_tag"] = ""
	call(http.MethodPost, "/nodes", nodePayload, 400, "全部")
	nodePayload["name"], nodePayload["outbound_tag"] = "second", "direct"
	call(http.MethodPost, "/nodes", nodePayload, 201, "direct")
	call(http.MethodPatch, "/nodes/"+first.ID, map[string]any{"outbound_tag": ""}, 400, "全部")
	if err := st.CreateOutbound(ctx, &domain.Outbound{MachineID: machine.ID, Tag: "local-exit", Type: domain.OutboundTypeDirect, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	before, err := st.GetMachine(ctx, machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	call(http.MethodPatch, "/nodes/"+first.ID, map[string]any{"outbound_tag": "local-exit"}, 200, "local-exit")
	frame, err := hub.CompileDesiredState(ctx, machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	if frame.DesiredVersion <= before.DesiredVersion || !strings.Contains(string(frame.Singbox.ConfigJSON), `"url":"https://decoy.example.test"`) {
		t.Fatalf("config did not advance or did not generate the masquerade: %+v", frame)
	}
}

func TestHY2LineAuthorizationSubscriptionAndVersion(t *testing.T) {
	srv, st, hub, masterKey := newTestAPIServer(t, "/hy2_subscriptions")
	token, _ := bootstrapAndLogin(t, srv)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	machine := &domain.Machine{Name: "sub-test", TokenHash: "sub-test"}
	must(st.CreateMachine(ctx, machine))
	inbound := &domain.Inbound{MachineID: machine.ID, Tag: "shared", Protocol: domain.ProtocolHysteria2, ListenPort: 443, Enabled: true,
		TLSMode: domain.TLSModeACMECert, SettingsJSON: `{"server_name":"edge.example.test","certificate_path":"/cert.pem","key_path":"/key.pem","port_hopping":"20000-20010","relay_users":[{"name":"relay","password":"test-relay"}]}`}
	must(st.CreateInbound(ctx, inbound))
	landing := &domain.Outbound{MachineID: machine.ID, Tag: "landing", Type: domain.OutboundTypeSocks, SettingsJSON: `{"server":"127.0.0.1","server_port":32123}`, Enabled: true}
	must(st.CreateOutbound(ctx, landing))
	must(st.CreateRouteRule(ctx, &domain.RouteRule{MachineID: machine.ID, Enabled: true, OutboundTag: "direct", MatchJSON: `{"auth_user":["relay"]}`}))
	makeNode := func(name, outbound string, visible bool) *domain.Node {
		node := &domain.Node{Name: name, InboundID: inbound.ID, OutboundTag: outbound, Visible: visible, ServerAddr: "edge.example.test", ServerPort: 443, Rate: 1}
		must(st.CreateNode(ctx, node))
		return node
	}
	a, b, hidden := makeNode("A", "direct", true), makeNode("B", "landing", true), makeNode("Hidden", "direct", false)
	group := &domain.UserGroup{Name: "line group"}
	must(st.CreateUserGroup(ctx, group))
	must(st.SetGroupNodes(ctx, group.ID, []string{a.ID, hidden.ID}))
	user := &domain.User{Username: "subscriber", GroupID: group.ID}
	must(st.CreateUser(ctx, user))
	passwords := make(map[string]string)
	names := make(map[string]string)
	for _, node := range []*domain.Node{a, b, hidden} {
		pw, err := hy2.LinePassword(masterKey, user.UUID, node.ID)
		must(err)
		passwords[node.ID] = pw
		names[node.ID] = inbound.Tag + "::" + node.ID + "::" + user.UUID
	}
	initial, err := hub.CompileDesiredState(ctx, machine.ID)
	must(err)
	config := string(initial.Singbox.ConfigJSON)
	for _, node := range []*domain.Node{a, hidden} {
		if !strings.Contains(config, passwords[node.ID]) || !strings.Contains(config, names[node.ID]) {
			t.Fatalf("line %s should authenticate", node.Name)
		}
	}
	if strings.Contains(config, passwords[b.ID]) {
		t.Fatal("unauthorized B password in config")
	}
	res := doReq(t, srv, http.MethodPut, srv.AdminPath()+"/api/groups/"+group.ID+"/nodes", map[string]any{"node_ids": []string{a.ID, b.ID, hidden.ID}}, map[string]string{"Authorization": "Bearer " + token})
	if res.Code != http.StatusOK {
		t.Fatalf("bind B: %d %s", res.Code, res.Body.String())
	}
	updated, err := hub.CompileDesiredState(ctx, machine.ID)
	must(err)
	if updated.DesiredVersion != initial.DesiredVersion+1 || !strings.Contains(string(updated.Singbox.ConfigJSON), passwords[b.ID]) {
		t.Fatal("binding B did not add its credential and advance config version")
	}
	for _, format := range []string{"clash", "sing-box", "uri"} {
		res := doReq(t, srv, http.MethodGet, "/sub/"+user.SubToken+"?format="+format, nil, nil)
		if res.Code != http.StatusOK {
			t.Fatalf("%s subscription: %d %s", format, res.Code, res.Body.String())
		}
		body := res.Body.String()
		if format == "uri" {
			raw, err := base64.StdEncoding.DecodeString(body)
			must(err)
			body = string(raw)
		}
		if !strings.Contains(body, passwords[a.ID]) || !strings.Contains(body, passwords[b.ID]) || strings.Contains(body, user.UUID) || strings.Contains(body, passwords[hidden.ID]) {
			t.Fatalf("%s subscription should contain exactly the visible line credentials and omit UUID", format)
		}
	}
}
