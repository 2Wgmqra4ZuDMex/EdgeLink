package compiler

import (
	"context"
	"reflect"
	"testing"

	"edgelink/internal/domain"
)

func autoBlacklistSiteFixtures() NginxCompileInput {
	cert := "fixture"
	return NginxCompileInput{
		Machine:   domain.Machine{ID: "fixture", CapabilitiesJSON: `{"nginx_version":"1.24.0"}`},
		CertPaths: map[string]CertPaths{cert: {CertPath: "/etc/edgelink/certs/fixture/fullchain.pem", KeyPath: "/etc/edgelink/certs/fixture/key.pem"}},
		Configs: []domain.NginxConfig{
			{ID: "first", Name: "built-in", MachineID: "fixture", Kind: domain.NginxKindHTTPSite, Enabled: true, Domains: []string{"builtin.example"},
				TemplateID: NginxTemplateHTTPDecoy, ListenPorts: []int{80}, TemplateVarsJSON: `{"security":{"access_log_enabled":true,"ip_blacklist":["192.0.2.25"],"block_sensitive_paths":true}}`},
			{ID: "second", Name: "shared", MachineID: "fixture", Kind: domain.NginxKindHTTPSite, Enabled: true, Domains: []string{"shared.example"},
				TemplateID: NginxTemplateHTTPProxyTransport, ListenPorts: []int{443}, CertificateID: &cert,
				TemplateVarsJSON: `{"redirect_http":true,"root_dir":"/srv/decoy","routes":[{"transport":"ws","path":"/ws","backend":"127.0.0.1:12000"},{"transport":"grpc","path":"/rpc","backend":"127.0.0.1:12001"}],"security":{"access_log_enabled":true,"block_sensitive_paths":true}}`},
		},
	}
}

func TestNginxAutoBlacklistEmptyPreservesSiteFiles(t *testing.T) {
	ctx := context.Background()
	input := autoBlacklistSiteFixtures()
	input.AutoBlacklist = true
	disabled, err := CompileNginx(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"built-in.conf": "c8ce7a671ca7c72559d1bcc0c06d51946e3beeaeee20850015a4c51d51f7d634",
		"shared.conf":   "e54b60ff3aae40c428ca901a4b019129f2ca0be265c71ecb8c449f70a81b3ef5",
	}
	if len(disabled.Sites) != len(want) || len(disabled.AutoBlacklistLogs) != 0 {
		t.Fatalf("unexpected disabled config: %+v", disabled)
	}
	for _, site := range disabled.Sites {
		if site.SHA256 != want[site.Name] {
			t.Errorf("%s bytes differ from a16ca2d: digest %s", site.Name, site.SHA256)
		}
	}
	for i := range input.Configs {
		input.Configs[i].AutoBlacklist.Enabled = true
	}
	empty, err := CompileNginx(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(empty.Sites, disabled.Sites) || len(empty.AutoBlacklistLogs) != 2 {
		t.Fatalf("empty list must add only log bindings: %+v", empty)
	}
}
