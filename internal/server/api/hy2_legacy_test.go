package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"edgelink/internal/domain"
)

func TestHY2LegacyFrameAndSubscriptionsMatchV065(t *testing.T) {
	srv, st, hub, _ := newTestAPIServer(t, "/hy2_legacy")
	ctx := context.Background()
	machine := &domain.Machine{ID: "legacy-machine", Name: "legacy", TokenHash: "test", Region: "US", DesiredVersion: 7}
	inbound := &domain.Inbound{ID: "legacy-inbound", MachineID: machine.ID, Tag: "legacy-hy2", Protocol: domain.ProtocolHysteria2, Listen: "0.0.0.0", ListenPort: 8443, TLSMode: domain.TLSModeACMECert, Enabled: true,
		SettingsJSON: `{"server_name":"legacy.example.test","certificate_path":"/cert.pem","key_path":"/key.pem","ports":"20000-20010","hop_interval":30,"masquerade":{"type":"string","content":"legacy"},"relay_users":[{"name":"relay","password":"test-relay"}]}`}
	node := &domain.Node{ID: "legacy-node", Name: "legacy node", InboundID: inbound.ID, ServerAddr: "legacy.example.test", ServerPort: 8443, Rate: 2.0, Visible: true}
	group := &domain.UserGroup{ID: "legacy-group", Name: "legacy group"}
	user := &domain.User{Username: "legacy user", GroupID: group.ID, UUID: "11111111-1111-4111-8111-111111111111", SubToken: "legacy-test-token"}
	for _, err := range []error{
		st.CreateMachine(ctx, machine), st.CreateInbound(ctx, inbound), st.CreateNode(ctx, node),
		st.CreateUserGroup(ctx, group), st.SetGroupNodes(ctx, group.ID, []string{node.ID}), st.CreateUser(ctx, user),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	frame, err := hub.CompileDesiredState(ctx, machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame.PortHops) != 1 || frame.DesiredVersion != 7 {
		t.Fatalf("fixture must exercise version and port hops: %+v", frame)
	}
	frameJSON, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	inputs := map[string][]byte{"desired state": frameJSON}
	for _, format := range []string{"clash", "sing-box", "uri"} {
		resp := doReq(t, srv, http.MethodGet, "/sub/"+user.SubToken+"?format="+format, nil, nil)
		if resp.Code != http.StatusOK {
			t.Fatalf("%s subscription = %d %s", format, resp.Code, resp.Body.String())
		}
		inputs[format] = resp.Body.Bytes()
	}
	// SHA-256 of the actual frames and HTTP bodies produced by 5a67984 (v0.6.5).
	want := map[string]string{
		"desired state": "329e598e35029ad4d76a7357c28322503b73919ac89bc4fb77258020d4f66437",
		"clash":         "6df3d310d9891b028031dff6ec6318a48bac0af6d609e1262648e66d29414429",
		"sing-box":      "d9426415f5d6501672cb73b7f545b15e5cda235110f851a9af0bcbd3e5f04ee1",
		"uri":           "a0efbb209e82ea0fd98f6a0da6e656f19298d6eaf97905429866f72085fd3200",
	}
	for name, data := range inputs {
		if digest := fmt.Sprintf("%x", sha256.Sum256(data)); digest != want[name] {
			t.Errorf("%s bytes changed: got %s, want %s", name, digest, want[name])
		}
	}
}
