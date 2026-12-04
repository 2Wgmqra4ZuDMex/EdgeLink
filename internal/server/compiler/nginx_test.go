package compiler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	"edgelink/internal/domain"
)

var testSafeNginxFilenameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\.conf$`)

func TestNginxManualBlacklistBuiltinDecoy(t *testing.T) {
	const baseline = `server {
    listen 80;
    server_name decoy.example;
    location / {
        default_type text/html;
        return 200 '<!doctype html><html><head><meta charset="utf-8"><title>Welcome</title></head><body><h1>Service Online</h1></body></html>';
    }
}
`
	const fallbackStart = "    location / {\n"
	const manualDeny = "$edgelink_manual_deny_bdeb9ba22af8fa73"
	const manualAllow = "$edgelink_manual_allow_bdeb9ba22af8fa73"
	for _, tc := range []struct {
		name string
		vars string
		want string
	}{
		{name: "no manual rules", want: baseline},
		{
			name: "whitelist only",
			vars: `{"security":{"ip_whitelist":["192.0.2.1"]}}`,
			want: strings.Replace(baseline, fallbackStart, "    allow 192.0.2.1;\n    deny all;\n"+fallbackStart, 1),
		},
		{
			name: "blacklist before overlapping whitelist",
			vars: `{"security":{"ip_blacklist":["192.0.2.17/28","2001:db8::1"],"ip_whitelist":["192.0.2.0/24"]}}`,
			want: "geo $remote_addr " + manualDeny + ` {
    192.0.2.16/28 1;
    2001:db8::1 1;
}

geo $remote_addr ` + manualAllow + ` {
    192.0.2.0/24 1;
}


` + strings.Replace(baseline, fallbackStart, `    deny 192.0.2.16/28;
    deny 2001:db8::1;
    allow 192.0.2.0/24;
    deny all;
`+fallbackStart+"        if ("+manualDeny+") { return 403; }\n        if ("+manualAllow+" = \"\") { return 403; }\n", 1),
		},
		{
			name: "IPv6-only blacklist with mapped clients",
			vars: `{"security":{"ip_blacklist":["::ffff:192.0.2.0/120"]}}`,
			want: "geo $remote_addr " + manualDeny + ` {
    ::ffff:192.0.2.0/120 1;
    192.0.2.0/24 1;
}

map "$remote_addr/` + manualDeny + `" ` + manualDeny + `_ipv6 {
    default 0;
    ~:.*/1$ 1;
}


` + strings.Replace(baseline, fallbackStart, "    deny ::ffff:192.0.2.0/120;\n"+fallbackStart+
				"        if ("+manualDeny+"_ipv6) { return 403; }\n", 1),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := domain.NginxConfig{ID: "decoy", Name: "decoy", Kind: domain.NginxKindHTTPSite,
				Enabled: true, TemplateID: NginxTemplateHTTPDecoy, ListenPorts: []int{80},
				Domains: []string{"decoy.example"}, TemplateVarsJSON: tc.vars}
			const autoGuard = "        if ($edgelink_auto_block_bdeb9ba22af8fa73) { return 403; }\n"
			const autoGeo = "geo $remote_addr $edgelink_auto_block_bdeb9ba22af8fa73 {\n    default 0;\n    198.51.100.23 1;\n}\n\n"
			for _, auto := range []bool{false, true} {
				want := tc.want
				if auto {
					site.AutoBlacklist = domain.NginxAutoBlacklist{Enabled: true,
						Entries: []domain.NginxBlacklistEntry{{Address: "198.51.100.23"}}}
					if strings.HasPrefix(want, "server {") {
						want = "\n" + want
					}
					want = autoGeo + strings.Replace(want, fallbackStart, fallbackStart+autoGuard, 1)
				}
				got, err := CompileNginx(context.Background(), NginxCompileInput{Configs: []domain.NginxConfig{site}, AutoBlacklist: auto})
				if err != nil {
					t.Fatal(err)
				}
				if got.Sites[0].Content != want {
					t.Errorf("auto=%t: config differs\n--- got ---\n%s\n--- want ---\n%s", auto, got.Sites[0].Content, want)
				}
			}
		})
	}
}

func TestCompileNginx_HTTPDecoyAndRedirect(t *testing.T) {
	ctx := context.Background()
	certID := "cert-1"
	vars, _ := json.Marshal(map[string]any{
		"upstream_url":     "https://example.org",
		"redirect_http":    true,
		"proxy_protocol":   true,
		"include_snippets": []string{"sec.conf"},
	})

	desired, err := CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{
			ID:               "m1",
			Edge443Mode:      domain.Edge443ModeNginxStreamSNI,
			CapabilitiesJSON: `{"nginx_version":"1.26.2"}`,
		},
		Configs: []domain.NginxConfig{
			{
				ID:               "cfg-decoy-1",
				MachineID:        "m1",
				Kind:             domain.NginxKindHTTPSite,
				Name:             "dls-decoy",
				Domains:          []string{"dls.mozheyu.top"},
				ListenPorts:      []int{443},
				CertificateID:    &certID,
				TemplateID:       NginxTemplateHTTPDecoy,
				TemplateVarsJSON: string(vars),
				Enabled:          true,
			},
		},
		CertPaths: map[string]CertPaths{
			"cert-1": {
				CertPath: "/etc/edgelink/certs/cert-1/fullchain.pem",
				KeyPath:  "/etc/edgelink/certs/cert-1/privkey.pem",
			},
		},
	})
	if err != nil {
		t.Fatalf("CompileNginx: %v", err)
	}
	if desired == nil || len(desired.Sites) != 1 {
		t.Fatalf("expected 1 site, got %+v", desired)
	}
	if desired.ReloadPolicy != "reload" {
		t.Fatalf("ReloadPolicy = %q, want reload", desired.ReloadPolicy)
	}

	site := desired.Sites[0]
	if !testSafeNginxFilenameRe.MatchString(site.Name) {
		t.Fatalf("unsafe filename %q", site.Name)
	}
	sum := sha256.Sum256([]byte(site.Content))
	if want := hex.EncodeToString(sum[:]); site.SHA256 != want {
		t.Fatalf("SHA256 = %q, want %q", site.SHA256, want)
	}

	mustContain := []string{
		"listen 443 ssl proxy_protocol;",
		"http2 on;",
		"server_name dls.mozheyu.top;",
		"ssl_certificate /etc/edgelink/certs/cert-1/fullchain.pem;",
		"ssl_certificate_key /etc/edgelink/certs/cert-1/privkey.pem;",
		"set_real_ip_from 127.0.0.1;",
		"real_ip_header proxy_protocol;",
		"proxy_pass https://example.org;",
		"include /etc/edgelink/nginx/snippets/sec.conf;",
		"listen 80;",
		"return 301 https://$host$request_uri;",
	}
	for _, needle := range mustContain {
		if !strings.Contains(site.Content, needle) {
			t.Fatalf("compiled site missing %q:\n%s", needle, site.Content)
		}
	}
	if strings.Contains(site.Content, "default_server") {
		t.Fatalf("port 80 redirect must NOT emit default_server:\n%s", site.Content)
	}
	if strings.Contains(site.Content, "listen [::]:") {
		t.Fatalf("IPv4-first default must NOT emit listen [::]:\n%s", site.Content)
	}

	// Fallback cert paths when CertPaths map is empty, plus enable_ipv6 and http2:false.
	http2False := false
	varsV6, _ := json.Marshal(HTTPDecoyVars{
		UpstreamURL: "https://example.org",
		EnableIPv6:  true,
		HTTP2:       &http2False,
	})
	desiredV6, err := CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI},
		Configs: []domain.NginxConfig{
			{
				ID:               "cfg-decoy-v6",
				MachineID:        "m1",
				Kind:             domain.NginxKindHTTPSite,
				Name:             "dls-v6",
				Domains:          []string{"*.cdn.mozheyu.top"},
				ListenPorts:      []int{443},
				CertificateID:    &certID,
				TemplateID:       NginxTemplateHTTPDecoy,
				TemplateVarsJSON: string(varsV6),
				Enabled:          true,
			},
		},
	})
	if err != nil {
		t.Fatalf("CompileNginx(v6): %v", err)
	}
	cV6 := desiredV6.Sites[0].Content
	if !strings.Contains(cV6, "listen [::]:443 ssl;") {
		t.Fatalf("expected listen [::]:443 ssl when enable_ipv6=true:\n%s", cV6)
	}
	if strings.Contains(cV6, "http2 on;") {
		t.Fatalf("expected no http2 on when http2=false:\n%s", cV6)
	}
	if !strings.Contains(cV6, "ssl_certificate /etc/edgelink/certs/cert-1/fullchain.pem;") {
		t.Fatalf("expected fallback cert path:\n%s", cV6)
	}
	if !strings.Contains(cV6, "server_name *.cdn.mozheyu.top;") {
		t.Fatalf("expected wildcard domain preserved:\n%s", cV6)
	}
	if strings.Contains(cV6, "server_name cdn.mozheyu.top;") {
		t.Fatalf("RFC 6125 violation: wildcard stripped to bare apex:\n%s", cV6)
	}
}

func TestCompileNginx_HTTPProxyTransport_WS_GRPC_XHTTP(t *testing.T) {
	ctx := context.Background()
	certID := "cert-1"
	vars, _ := json.Marshal(HTTPProxyTransportVars{
		UpstreamURL: "https://fallback.example.org",
		Routes: []HTTPTransportRoute{
			{InboundID: "inb-ws"},
			{InboundID: "inb-grpc"},
			{Transport: "grpc", Path: "/vless.GunService", Backend: "127.0.0.1:10444"},
			{Transport: "xhttp", Path: "/xhttp", Backend: "127.0.0.1:10445"},
		},
	})

	desired, err := CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI},
		Inbounds: []domain.Inbound{
			{
				ID:            "inb-ws",
				MachineID:     "m1",
				Tag:           "vless-ws",
				Protocol:      domain.ProtocolVLESS,
				Listen:        "127.0.0.1",
				ListenPort:    10443,
				TransportJSON: `{"type":"ws","path":"/ws-vless"}`,
				Enabled:       true,
			},
			{
				ID:            "inb-grpc",
				MachineID:     "m1",
				Tag:           "trojan-grpc",
				Protocol:      domain.ProtocolTrojan,
				Listen:        "0.0.0.0",
				ListenPort:    10446,
				TransportJSON: `{"type":"grpc","service_name":"trgrpc"}`,
				Enabled:       true,
			},
		},
		Configs: []domain.NginxConfig{
			{
				ID:               "cfg-proxy-1",
				MachineID:        "m1",
				Kind:             domain.NginxKindHTTPSite,
				Name:             "proxy-transports",
				Domains:          []string{"proxy.mozheyu.top"},
				ListenPorts:      []int{443},
				CertificateID:    &certID,
				TemplateID:       NginxTemplateHTTPProxyTransport,
				TemplateVarsJSON: string(vars),
				Enabled:          true,
			},
		},
	})
	if err != nil {
		t.Fatalf("CompileNginx: %v", err)
	}
	if desired == nil || len(desired.Sites) != 1 {
		t.Fatalf("expected 1 site, got %+v", desired)
	}
	content := desired.Sites[0].Content
	mustContain := []string{
		"location /ws-vless",
		"proxy_http_version 1.1;",
		"proxy_set_header Upgrade $http_upgrade;",
		`proxy_set_header Connection "upgrade";`,
		"proxy_buffering off;",
		"proxy_read_timeout 3600s;",
		"proxy_pass http://127.0.0.1:10443;",
		"location /trgrpc",
		"grpc_pass grpc://127.0.0.1:10446;",
		"location /vless.GunService",
		"grpc_pass grpc://127.0.0.1:10444;",
		"grpc_read_timeout 3600s;",
		"location /xhttp",
		"proxy_request_buffering off;",
		"chunked_transfer_encoding on;",
		"proxy_pass http://127.0.0.1:10445;",
		"location / {",
		"proxy_pass https://fallback.example.org;",
	}
	for _, needle := range mustContain {
		if !strings.Contains(content, needle) {
			t.Fatalf("compiled transport proxy missing %q:\n%s", needle, content)
		}
	}
}

func TestCompileNginx_StreamSNIRouter_UniqueMapVarsAndIPv4Default(t *testing.T) {
	ctx := context.Background()
	vars443, _ := json.Marshal(StreamSNIRouterVars{
		Routes: []StreamSNIRoute{
			{SNI: "dls.mozheyu.top", InboundID: "inb-vless"},
			{SNI: "*.cdn.mozheyu.top", Backend: "127.0.0.1:9443"},
		},
		DefaultBackend: "127.0.0.1:8443",
	})
	vars8443, _ := json.Marshal(StreamSNIRouterVars{
		Routes: []StreamSNIRoute{
			{SNI: "alt.mozheyu.top", Backend: "127.0.0.1:9444"},
		},
		DefaultBackend: "127.0.0.1:8444",
	})

	cfg443 := domain.NginxConfig{
		ID:               "stream-443-id",
		MachineID:        "m1",
		Kind:             domain.NginxKindStreamSNI,
		Name:             "sni-443",
		ListenPorts:      []int{443},
		TemplateID:       NginxTemplateStreamSNIRouter,
		TemplateVarsJSON: string(vars443),
		Enabled:          true,
	}
	cfg8443 := domain.NginxConfig{
		ID:               "stream-8443-id",
		MachineID:        "m1",
		Kind:             domain.NginxKindStreamSNI,
		Name:             "sni-8443",
		ListenPorts:      []int{8443},
		TemplateID:       NginxTemplateStreamSNIRouter,
		TemplateVarsJSON: string(vars8443),
		Enabled:          true,
	}
	inbounds := []domain.Inbound{
		{
			ID:         "inb-vless",
			MachineID:  "m1",
			Tag:        "vless-local",
			Protocol:   domain.ProtocolVLESS,
			Listen:     "0.0.0.0",
			ListenPort: 10443,
			Enabled:    true,
		},
	}

	d1, err := CompileNginx(ctx, NginxCompileInput{
		Machine:  domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI},
		Configs:  []domain.NginxConfig{cfg443, cfg8443},
		Inbounds: inbounds,
	})
	if err != nil {
		t.Fatalf("CompileNginx(order 1): %v", err)
	}
	d2, err := CompileNginx(ctx, NginxCompileInput{
		Machine:  domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI},
		Configs:  []domain.NginxConfig{cfg8443, cfg443},
		Inbounds: inbounds,
	})
	if err != nil {
		t.Fatalf("CompileNginx(order 2): %v", err)
	}
	if d1 == nil || len(d1.Streams) != 2 {
		t.Fatalf("expected 2 streams, got %+v", d1)
	}
	if d1.Streams[0].Name != d2.Streams[0].Name || d1.Streams[0].SHA256 != d2.Streams[0].SHA256 ||
		d1.Streams[1].Name != d2.Streams[1].Name || d1.Streams[1].SHA256 != d2.Streams[1].SHA256 {
		t.Fatalf("expected deterministic output across input order")
	}

	mapVarRe := regexp.MustCompile(`\$edgelink_sni_[0-9a-f]{8}`)
	s443 := d1.Streams[0]
	s8443 := d1.Streams[1]
	if s443.Name != "sni-443.conf" {
		s443, s8443 = s8443, s443
	}

	v1 := mapVarRe.FindString(s443.Content)
	v2 := mapVarRe.FindString(s8443.Content)
	if v1 == "" || v2 == "" || v1 == v2 {
		t.Fatalf("expected distinct $edgelink_sni_<8hex> vars, got %q and %q", v1, v2)
	}
	for _, needle := range []string{
		"ssl_preread on;",
		"listen 0.0.0.0:443;",
		"dls.mozheyu.top 127.0.0.1:10443;",
		"*.cdn.mozheyu.top 127.0.0.1:9443;",
		"default 127.0.0.1:8443;",
	} {
		if !strings.Contains(s443.Content, needle) {
			t.Fatalf("stream 443 missing %q:\n%s", needle, s443.Content)
		}
	}
	if strings.Contains(s443.Content, "[::]:443") {
		t.Fatalf("stream 443 must NOT emit [::]:443 by default:\n%s", s443.Content)
	}
}

func TestCompileNginx_RawAndSnippetWithCertPlaceholders(t *testing.T) {
	ctx := context.Background()
	certID := "cert-raw"

	desired, err := CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI},
		CertPaths: map[string]CertPaths{
			certID: {
				CertPath: "/custom/certs/fullchain.pem",
				KeyPath:  "/custom/certs/privkey.pem",
			},
		},
		Configs: []domain.NginxConfig{
			{
				ID:            "raw-1",
				MachineID:     "m1",
				Kind:          domain.NginxKindHTTPSite,
				Name:          "raw-site",
				CertificateID: &certID,
				TemplateID:    NginxTemplateRaw,
				RawContent:    "server {\n    ssl_certificate {{cert_path}};\n    ssl_certificate_key {{key_path}};\n}\n",
				Enabled:       true,
			},
			{
				ID:         "snip-1",
				MachineID:  "m1",
				Kind:       domain.NginxKindSnippet,
				Name:       "Security Headers",
				TemplateID: NginxTemplateSnippetRaw,
				RawContent: "add_header X-Content-Type-Options nosniff;\n",
				Enabled:    true,
			},
		},
	})
	if err != nil {
		t.Fatalf("CompileNginx: %v", err)
	}
	if len(desired.Sites) != 1 || len(desired.Snippets) != 1 {
		t.Fatalf("expected 1 site + 1 snippet, got %+v", desired)
	}
	if !strings.Contains(desired.Sites[0].Content, "ssl_certificate /custom/certs/fullchain.pem;") ||
		!strings.Contains(desired.Sites[0].Content, "ssl_certificate_key /custom/certs/privkey.pem;") {
		t.Fatalf("cert placeholders not substituted:\n%s", desired.Sites[0].Content)
	}
	if !testSafeNginxFilenameRe.MatchString(desired.Snippets[0].Name) {
		t.Fatalf("unsafe snippet filename %q", desired.Snippets[0].Name)
	}

	// Empty RawContent -> ErrInvalidInput.
	_, err = CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1"},
		Configs: []domain.NginxConfig{
			{
				ID:         "snip-empty",
				MachineID:  "m1",
				Kind:       domain.NginxKindSnippet,
				Name:       "empty-snip",
				TemplateID: NginxTemplateSnippetRaw,
				RawContent: "   \n ",
				Enabled:    true,
			},
		},
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("empty RawContent err = %v, want ErrInvalidInput", err)
	}

	// {{cert_path}} without CertificateID -> ErrInvalidInput.
	_, err = CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1"},
		Configs: []domain.NginxConfig{
			{
				ID:         "raw-nocert",
				MachineID:  "m1",
				Kind:       domain.NginxKindHTTPSite,
				Name:       "raw-nocert",
				TemplateID: NginxTemplateRaw,
				RawContent: "ssl_certificate {{cert_path}};",
				Enabled:    true,
			},
		},
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("raw cert placeholder without cert ID err = %v, want ErrInvalidInput", err)
	}
}

func TestCompileNginx_RejectsDirectiveInjectionInVarsAndDomains(t *testing.T) {
	ctx := context.Background()
	certID := "cert-1"
	machine := domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI}

	cases := []struct {
		name string
		cfg  domain.NginxConfig
	}{
		{
			name: "domain semicolon",
			cfg: domain.NginxConfig{
				ID: "c1", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad",
				Domains: []string{"a.com; include /etc/passwd;"}, ListenPorts: []int{443},
				CertificateID: &certID, TemplateID: NginxTemplateHTTPDecoy,
				TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
			},
		},
		{
			name: "domain bare wildcard",
			cfg: domain.NginxConfig{
				ID: "c2", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad",
				Domains: []string{"*"}, ListenPorts: []int{443},
				CertificateID: &certID, TemplateID: NginxTemplateHTTPDecoy,
				TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
			},
		},
		{
			name: "domain wildcard TLD only",
			cfg: domain.NginxConfig{
				ID: "c3", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad",
				Domains: []string{"*.com"}, ListenPorts: []int{443},
				CertificateID: &certID, TemplateID: NginxTemplateHTTPDecoy,
				TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
			},
		},
		{
			name: "listen_addr brace injection",
			cfg: domain.NginxConfig{
				ID: "c4", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad",
				Domains: []string{"ok.example.com"}, ListenPorts: []int{443},
				CertificateID: &certID, TemplateID: NginxTemplateHTTPDecoy,
				TemplateVarsJSON: `{"upstream_url":"https://example.org","listen_addr":"0.0.0.0; }"}`, Enabled: true,
			},
		},
		{
			name: "upstream_url newline injection",
			cfg: domain.NginxConfig{
				ID: "c5", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad",
				Domains: []string{"ok.example.com"}, ListenPorts: []int{443},
				CertificateID: &certID, TemplateID: NginxTemplateHTTPDecoy,
				TemplateVarsJSON: `{"upstream_url":"https://example.org\nreturn 200 pwned;"}`, Enabled: true,
			},
		},
		{
			name: "root_dir quote injection",
			cfg: domain.NginxConfig{
				ID: "c6", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad",
				Domains: []string{"ok.example.com"}, ListenPorts: []int{443},
				CertificateID: &certID, TemplateID: NginxTemplateHTTPDecoy,
				TemplateVarsJSON: `{"root_dir":"/var/www\" evil"}`, Enabled: true,
			},
		},
		{
			name: "include_snippets traversal",
			cfg: domain.NginxConfig{
				ID: "c7", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad",
				Domains: []string{"ok.example.com"}, ListenPorts: []int{443},
				CertificateID: &certID, TemplateID: NginxTemplateHTTPDecoy,
				TemplateVarsJSON: `{"upstream_url":"https://example.org","include_snippets":["../../etc/nginx/nginx.conf"]}`, Enabled: true,
			},
		},
		{
			name: "proxy path injection",
			cfg: domain.NginxConfig{
				ID: "c8", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad",
				Domains: []string{"ok.example.com"}, ListenPorts: []int{443},
				CertificateID: &certID, TemplateID: NginxTemplateHTTPProxyTransport,
				TemplateVarsJSON: `{"routes":[{"transport":"ws","path":"/ws { evil; }","backend":"127.0.0.1:10443"}]}`, Enabled: true,
			},
		},
		{
			name: "proxy backend space injection",
			cfg: domain.NginxConfig{
				ID: "c9", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad",
				Domains: []string{"ok.example.com"}, ListenPorts: []int{443},
				CertificateID: &certID, TemplateID: NginxTemplateHTTPProxyTransport,
				TemplateVarsJSON: `{"routes":[{"transport":"ws","path":"/ws","backend":"127.0.0.1:10443; evil"}]}`, Enabled: true,
			},
		},
		{
			name: "stream sni injection",
			cfg: domain.NginxConfig{
				ID: "c10", MachineID: "m1", Kind: domain.NginxKindStreamSNI, Name: "bad",
				ListenPorts: []int{443}, TemplateID: NginxTemplateStreamSNIRouter,
				TemplateVarsJSON: `{"routes":[{"sni":"a.com\r\n","backend":"127.0.0.1:10443"}],"default_backend":"127.0.0.1:8443"}`, Enabled: true,
			},
		},
		{
			name: "host_header dollar injection",
			cfg: domain.NginxConfig{
				ID: "c11", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad",
				Domains: []string{"ok.example.com"}, ListenPorts: []int{443},
				CertificateID: &certID, TemplateID: NginxTemplateHTTPProxyTransport,
				TemplateVarsJSON: `{"routes":[{"transport":"ws","path":"/ws","backend":"127.0.0.1:10443","host_header":"$host;"}]}`, Enabled: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileNginx(ctx, NginxCompileInput{
				Machine: machine,
				Configs: []domain.NginxConfig{tc.cfg},
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("%s: err = %v, want domain.ErrInvalidInput", tc.name, err)
			}
		})
	}
}

func TestCompileNginx_Port443ConflictInSingboxDirectMode(t *testing.T) {
	ctx := context.Background()
	certID := "cert-1"

	streamCfg := domain.NginxConfig{
		ID: "s1", MachineID: "m1", Kind: domain.NginxKindStreamSNI, Name: "sni-443",
		ListenPorts: []int{443}, TemplateID: NginxTemplateStreamSNIRouter,
		TemplateVarsJSON: `{"routes":[{"sni":"a.example.com","backend":"127.0.0.1:10443"}],"default_backend":"127.0.0.1:8443"}`,
		Enabled:          true,
	}
	httpCfg := domain.NginxConfig{
		ID: "h1", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "site-443",
		Domains: []string{"a.example.com"}, ListenPorts: []int{443},
		CertificateID: &certID, TemplateID: NginxTemplateHTTPDecoy,
		TemplateVarsJSON: `{"upstream_url":"https://example.org"}`,
		Enabled:          true,
	}
	rawCfg := domain.NginxConfig{
		ID: "r1", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "raw-443",
		TemplateID: NginxTemplateRaw,
		RawContent: "server {\n    listen 443 ssl;\n    server_name a.example.com;\n}\n",
		Enabled:    true,
	}

	tcp443Inbound := domain.Inbound{
		ID: "inb-vless-443", MachineID: "m1", Tag: "vless-443",
		Protocol: domain.ProtocolVLESS, Listen: "0.0.0.0", ListenPort: 443, Enabled: true,
	}
	udp443Hysteria := domain.Inbound{
		ID: "inb-hy2-443", MachineID: "m1", Tag: "hy2-443",
		Protocol: domain.ProtocolHysteria2, Listen: "0.0.0.0", ListenPort: 443, Enabled: true,
	}
	loopbackTCP443 := domain.Inbound{
		ID: "inb-local-443", MachineID: "m1", Tag: "local-443",
		Protocol: domain.ProtocolTrojan, Listen: "127.0.0.1", ListenPort: 443, Enabled: true,
	}

	singboxDirect := domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeSingboxDirect}
	nginxSNIMode := domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI}

	for _, cfg := range []domain.NginxConfig{streamCfg, httpCfg, rawCfg} {
		_, err := CompileNginx(ctx, NginxCompileInput{
			Machine:  singboxDirect,
			Configs:  []domain.NginxConfig{cfg},
			Inbounds: []domain.Inbound{tcp443Inbound},
		})
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("config %s with TCP 443 in singbox_direct: err = %v, want ErrConflict", cfg.Name, err)
		}
	}

	// UDP-only Hysteria2 on 443 does NOT conflict.
	if _, err := CompileNginx(ctx, NginxCompileInput{
		Machine:  singboxDirect,
		Configs:  []domain.NginxConfig{streamCfg},
		Inbounds: []domain.Inbound{udp443Hysteria},
	}); err != nil {
		t.Fatalf("UDP Hysteria2 on 443 should not conflict, got: %v", err)
	}

	// Loopback TCP 443 inbound does NOT conflict.
	if _, err := CompileNginx(ctx, NginxCompileInput{
		Machine:  singboxDirect,
		Configs:  []domain.NginxConfig{httpCfg},
		Inbounds: []domain.Inbound{loopbackTCP443},
	}); err != nil {
		t.Fatalf("loopback TCP 443 inbound should not conflict, got: %v", err)
	}

	// nginx_stream_sni mode allows Nginx on 443 even if an inbound had 443.
	if _, err := CompileNginx(ctx, NginxCompileInput{
		Machine:  nginxSNIMode,
		Configs:  []domain.NginxConfig{streamCfg},
		Inbounds: []domain.Inbound{tcp443Inbound},
	}); err != nil {
		t.Fatalf("nginx_stream_sni mode should allow Nginx on 443, got: %v", err)
	}
}

func TestCompileNginx_EmptyWhenNoEnabledConfigs(t *testing.T) {
	ctx := context.Background()
	out, err := CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1"},
	})
	if err != nil || out != nil {
		t.Fatalf("CompileNginx(empty) = (%+v, %v), want (nil, nil)", out, err)
	}

	out, err = CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1"},
		Configs: []domain.NginxConfig{
			{ID: "d1", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "disabled", Enabled: false},
		},
	})
	if err != nil || out != nil {
		t.Fatalf("CompileNginx(disabled-only) = (%+v, %v), want (nil, nil)", out, err)
	}
}

func TestCompileNginx_FilenameSlugCollisionAndSinglePreview(t *testing.T) {
	ctx := context.Background()
	certID := "cert-1"
	desired, err := CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI},
		Configs: []domain.NginxConfig{
			{
				ID: "1111aaaa-0000", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "Edge Site",
				Domains: []string{"a.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
				TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
			},
			{
				ID: "2222bbbb-0000", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "edge-site",
				Domains: []string{"b.example.com"}, ListenPorts: []int{8443}, CertificateID: &certID,
				TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("CompileNginx(collision): %v", err)
	}
	if len(desired.Sites) != 2 {
		t.Fatalf("expected 2 sites, got %d", len(desired.Sites))
	}
	if desired.Sites[0].Name == desired.Sites[1].Name {
		t.Fatalf("expected collision disambiguation, both got %q", desired.Sites[0].Name)
	}
	for _, s := range desired.Sites {
		if !testSafeNginxFilenameRe.MatchString(s.Name) {
			t.Fatalf("disambiguated filename %q invalid", s.Name)
		}
	}

	// Single preview compiles even when Enabled == false.
	preview, err := CompileSingleNginxConfig(ctx, domain.NginxConfig{
		ID: "prev-1", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "Preview Draft",
		Domains: []string{"preview.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
		TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: false,
	}, domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI}, nil, nil, "")
	if err != nil {
		t.Fatalf("CompileSingleNginxConfig: %v", err)
	}
	if preview.Name != "preview-draft.conf" || !strings.Contains(preview.Content, "preview.example.com") {
		t.Fatalf("unexpected preview output: %+v", preview)
	}
}

func TestCompileNginx_RawPort443ConflictEdgeCases(t *testing.T) {
	ctx := context.Background()
	singboxDirect := domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeSingboxDirect}
	tcp443Inbound := domain.Inbound{
		ID: "inb-vless-443", MachineID: "m1", Tag: "vless-443",
		Protocol: domain.ProtocolVLESS, Listen: "0.0.0.0", ListenPort: 443, Enabled: true,
	}

	conflictCases := []struct {
		name string
		cfg  domain.NginxConfig
	}{
		{
			name: "single_line_server_listen_443",
			cfg: domain.NginxConfig{
				ID: "rc1", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "raw-single",
				TemplateID: NginxTemplateRaw,
				RawContent: "server { listen 443 ssl; server_name a.example.com; }",
				Enabled:    true,
			},
		},
		{
			name: "single_line_stream_listen_443",
			cfg: domain.NginxConfig{
				ID: "rc2", MachineID: "m1", Kind: domain.NginxKindStreamSNI, Name: "raw-stream-single",
				TemplateID: NginxTemplateRaw,
				RawContent: "stream { server { listen 443; proxy_pass 127.0.0.1:8443; } }",
				Enabled:    true,
			},
		},
		{
			name: "semicolon_then_listen_443",
			cfg: domain.NginxConfig{
				ID: "rc3", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "raw-semi",
				TemplateID: NginxTemplateRaw,
				RawContent: "server {\n    server_name a.example.com; listen 443 ssl;\n}",
				Enabled:    true,
			},
		},
		{
			name: "non_empty_listen_ports_80_with_raw_443",
			cfg: domain.NginxConfig{
				ID: "rc4", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "raw-ports-80",
				ListenPorts: []int{80},
				TemplateID:  NginxTemplateRaw,
				RawContent:  "server {\n    listen 80;\n    listen 443 ssl;\n}\n",
				Enabled:     true,
			},
		},
		{
			name: "loopback_then_non_loopback_no_space",
			cfg: domain.NginxConfig{
				ID: "rc5", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "raw-loop-then-pub",
				TemplateID: NginxTemplateRaw,
				RawContent: "server { listen 127.0.0.1:443 ssl;listen 443 ssl; }",
				Enabled:    true,
			},
		},
	}

	for _, tc := range conflictCases {
		t.Run("conflict/"+tc.name, func(t *testing.T) {
			_, err := CompileNginx(ctx, NginxCompileInput{
				Machine:  singboxDirect,
				Configs:  []domain.NginxConfig{tc.cfg},
				Inbounds: []domain.Inbound{tcp443Inbound},
			})
			if !errors.Is(err, domain.ErrConflict) {
				t.Fatalf("%s: err = %v, want domain.ErrConflict", tc.name, err)
			}
		})
	}

	allowedCases := []struct {
		name string
		cfg  domain.NginxConfig
	}{
		{
			name: "commented_listen_443",
			cfg: domain.NginxConfig{
				ID: "ra1", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "raw-comment",
				TemplateID: NginxTemplateRaw,
				RawContent: "server {\n    # listen 443 ssl;\n    listen 8443 ssl;\n}\n",
				Enabled:    true,
			},
		},
		{
			name: "inline_commented_listen_443",
			cfg: domain.NginxConfig{
				ID: "ra2", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "raw-inline-comment",
				TemplateID: NginxTemplateRaw,
				RawContent: "server { server_name a.example.com; # listen 443 ssl;\n listen 8443 ssl; }",
				Enabled:    true,
			},
		},
		{
			name: "loopback_ipv4_443",
			cfg: domain.NginxConfig{
				ID: "ra3", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "raw-loop4",
				TemplateID: NginxTemplateRaw,
				RawContent: "server { listen 127.0.0.1:443 ssl; }",
				Enabled:    true,
			},
		},
		{
			name: "loopback_ipv6_443",
			cfg: domain.NginxConfig{
				ID: "ra4", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "raw-loop6",
				TemplateID: NginxTemplateRaw,
				RawContent: "server { listen [::1]:443 ssl; }",
				Enabled:    true,
			},
		},
	}

	for _, tc := range allowedCases {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			if _, err := CompileNginx(ctx, NginxCompileInput{
				Machine:  singboxDirect,
				Configs:  []domain.NginxConfig{tc.cfg},
				Inbounds: []domain.Inbound{tcp443Inbound},
			}); err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
		})
	}
}

func TestCompileNginx_FilenameSlugNoDoubleDots(t *testing.T) {
	ctx := context.Background()
	certID := "cert-1"
	names := []string{"a..b", "my..site.conf", "x...y"}

	for _, name := range names {
		cfg := domain.NginxConfig{
			ID: "slug-" + name, MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: name,
			Domains: []string{"a.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
			TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
		}
		desired, err := CompileNginx(ctx, NginxCompileInput{
			Machine: domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI},
			Configs: []domain.NginxConfig{cfg},
		})
		if err != nil {
			t.Fatalf("CompileNginx(%q): %v", name, err)
		}
		gotName := desired.Sites[0].Name
		if !testSafeNginxFilenameRe.MatchString(gotName) || strings.Contains(gotName, "..") || strings.ContainsAny(gotName, `/\`) {
			t.Fatalf("CompileNginx(%q) emitted unsafe filename %q", name, gotName)
		}

		single, err := CompileSingleNginxConfig(ctx, cfg, domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI}, nil, nil, "")
		if err != nil {
			t.Fatalf("CompileSingleNginxConfig(%q): %v", name, err)
		}
		if !testSafeNginxFilenameRe.MatchString(single.Name) || strings.Contains(single.Name, "..") || strings.ContainsAny(single.Name, `/\`) {
			t.Fatalf("CompileSingleNginxConfig(%q) emitted unsafe filename %q", name, single.Name)
		}
	}
}

func TestCompileNginx_RejectsDotCertIDAndPreTrimWhitespace(t *testing.T) {
	ctx := context.Background()
	machine := domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI}

	for _, badCertID := range []string{".", "..", "cert-1\n", "cert-1\r", " cert-1", "cert-1 ", "cert..1"} {
		id := badCertID
		_, err := CompileNginx(ctx, NginxCompileInput{
			Machine: machine,
			Configs: []domain.NginxConfig{
				{
					ID: "cert-decoy", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad-cert",
					Domains: []string{"a.example.com"}, ListenPorts: []int{443}, CertificateID: &id,
					TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
				},
			},
		})
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("http_decoy CertificateID %q: err = %v, want domain.ErrInvalidInput", badCertID, err)
		}

		_, err = CompileNginx(ctx, NginxCompileInput{
			Machine: machine,
			Configs: []domain.NginxConfig{
				{
					ID: "cert-raw", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad-cert-raw",
					CertificateID: &id, TemplateID: NginxTemplateRaw,
					RawContent: "server { ssl_certificate {{cert_path}}; ssl_certificate_key {{key_path}}; }", Enabled: true,
				},
			},
		})
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("raw CertificateID %q: err = %v, want domain.ErrInvalidInput", badCertID, err)
		}
	}

	certID := "cert-1"
	for _, badSnippetsDir := range []string{"/etc/snippets\n", "/etc/snippets ", " /etc/snippets", "   "} {
		_, err := CompileNginx(ctx, NginxCompileInput{
			Machine:     machine,
			SnippetsDir: badSnippetsDir,
			Configs: []domain.NginxConfig{
				{
					ID: "snip-dir", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "bad-snip-dir",
					Domains: []string{"a.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
					TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
				},
			},
		})
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("SnippetsDir %q: err = %v, want domain.ErrInvalidInput", badSnippetsDir, err)
		}
	}
}

func TestCompileNginx_IPv4MappedIPv6ListenAddrBracketed(t *testing.T) {
	ctx := context.Background()
	certID := "cert-1"
	vars, _ := json.Marshal(HTTPDecoyVars{
		UpstreamURL: "https://example.org",
		ListenAddr:  "::ffff:127.0.0.1",
		EnableIPv6:  true,
	})
	desired, err := CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI},
		Configs: []domain.NginxConfig{
			{
				ID: "v4mapped-http", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "v4mapped",
				Domains: []string{"a.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
				TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: string(vars), Enabled: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("CompileNginx: %v", err)
	}
	content := desired.Sites[0].Content
	if !strings.Contains(content, "listen [::ffff:127.0.0.1]:443 ssl http2;") {
		t.Fatalf("expected bracketed IPv4-mapped IPv6 listen endpoint, got:\n%s", content)
	}

	streamVars, _ := json.Marshal(StreamSNIRouterVars{
		Routes:         []StreamSNIRoute{{SNI: "a.example.com", Backend: "127.0.0.1:10443"}},
		DefaultBackend: "127.0.0.1:8443",
		ListenAddr:     "::ffff:127.0.0.1",
		EnableIPv6:     true,
	})
	desiredStream, err := CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI},
		Configs: []domain.NginxConfig{
			{
				ID: "v4mapped-stream", MachineID: "m1", Kind: domain.NginxKindStreamSNI, Name: "v4mapped-stream",
				ListenPorts: []int{443}, TemplateID: NginxTemplateStreamSNIRouter,
				TemplateVarsJSON: string(streamVars), Enabled: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("CompileNginx(stream v4mapped): %v", err)
	}
	if !strings.Contains(desiredStream.Streams[0].Content, "listen [::ffff:127.0.0.1]:443;") {
		t.Fatalf("expected bracketed IPv4-mapped IPv6 stream listen endpoint, got:\n%s", desiredStream.Streams[0].Content)
	}

	// IPv4-mapped IPv6 literal requires enable_ipv6=true because Nginx binds AF_INET6 for [::ffff:...].
	varsNoV6, _ := json.Marshal(HTTPDecoyVars{
		UpstreamURL: "https://example.org",
		ListenAddr:  "::ffff:127.0.0.1",
		EnableIPv6:  false,
	})
	_, err = CompileNginx(ctx, NginxCompileInput{
		Machine: domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI},
		Configs: []domain.NginxConfig{
			{
				ID: "v4mapped-nov6", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "v4mapped-nov6",
				Domains: []string{"a.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
				TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: string(varsNoV6), Enabled: true,
			},
		},
	})
	if !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("::ffff:127.0.0.1 with enable_ipv6=false err = %v, want domain.ErrInvalidInput", err)
	}
}

func TestCompileNginx_RejectsC1ControlChars(t *testing.T) {
	ctx := context.Background()
	certID := "cert-1"
	machine := domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI}

	c1CertID := "cert-1\u009b"
	cases := []struct {
		name        string
		snippetsDir string
		cfg         domain.NginxConfig
	}{
		{
			name: "upstream_url C1",
			cfg: domain.NginxConfig{
				ID: "c1-1", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "c1-url",
				Domains: []string{"a.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
				TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org/a` + "\u009b" + `b"}`, Enabled: true,
			},
		},
		{
			name: "root_dir C1",
			cfg: domain.NginxConfig{
				ID: "c1-2", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "c1-root",
				Domains: []string{"a.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
				TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"root_dir":"/var/www/a` + "\u009b" + `b"}`, Enabled: true,
			},
		},
		{
			name: "certificate_id C1",
			cfg: domain.NginxConfig{
				ID: "c1-3", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "c1-cert",
				Domains: []string{"a.example.com"}, ListenPorts: []int{443}, CertificateID: &c1CertID,
				TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
			},
		},
		{
			name:        "snippetsDir C1",
			snippetsDir: "/etc/edgelink/nginx/snippets\u009b",
			cfg: domain.NginxConfig{
				ID: "c1-4", MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: "c1-snip",
				Domains: []string{"a.example.com"}, ListenPorts: []int{443}, CertificateID: &certID,
				TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: `{"upstream_url":"https://example.org"}`, Enabled: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileNginx(ctx, NginxCompileInput{
				Machine:     machine,
				SnippetsDir: tc.snippetsDir,
				Configs:     []domain.NginxConfig{tc.cfg},
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("%s: err = %v, want domain.ErrInvalidInput", tc.name, err)
			}
		})
	}
}

func TestCompileNginx_StreamSNIRouterRejectsDefaultKeyword(t *testing.T) {
	ctx := context.Background()
	machine := domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI}

	for _, sni := range []string{"default", "DEFAULT"} {
		_, err := CompileNginx(ctx, NginxCompileInput{
			Machine: machine,
			Configs: []domain.NginxConfig{
				{
					ID: "sni-def-" + sni, MachineID: "m1", Kind: domain.NginxKindStreamSNI, Name: "sni-default",
					ListenPorts: []int{443}, TemplateID: NginxTemplateStreamSNIRouter,
					TemplateVarsJSON: `{"routes":[{"sni":"` + sni + `","backend":"127.0.0.1:10443"}],"default_backend":"127.0.0.1:8443"}`,
					Enabled:          true,
				},
			},
		})
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("SNI %q: err = %v, want domain.ErrInvalidInput", sni, err)
		}
	}
}

func TestCompileNginx_StreamSNIRouterHostnamesKeywordsAndCaseDedup(t *testing.T) {
	ctx := context.Background()
	machine := domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeNginxStreamSNI}

	// 1. Wildcard SNI router must emit hostnames; inside the map block before routes.
	desired, err := CompileNginx(ctx, NginxCompileInput{
		Machine: machine,
		Configs: []domain.NginxConfig{
			{
				ID: "sni-wc", MachineID: "m1", Kind: domain.NginxKindStreamSNI, Name: "sni-wildcard",
				ListenPorts: []int{443}, TemplateID: NginxTemplateStreamSNIRouter,
				TemplateVarsJSON: `{"routes":[{"sni":"*.cdn.mozheyu.top","backend":"127.0.0.1:9443"},{"sni":"dls.mozheyu.top","backend":"127.0.0.1:10443"}],"default_backend":"127.0.0.1:8443"}`,
				Enabled:          true,
			},
		},
	})
	if err != nil {
		t.Fatalf("CompileNginx(wildcard): %v", err)
	}
	content := desired.Streams[0].Content
	hostnamesIdx := strings.Index(content, "    hostnames;\n")
	wildcardIdx := strings.Index(content, "    *.cdn.mozheyu.top 127.0.0.1:9443;\n")
	if hostnamesIdx < 0 || wildcardIdx < 0 || hostnamesIdx > wildcardIdx {
		t.Fatalf("expected 'hostnames;' before wildcard route in map block:\n%s", content)
	}

	// 2. Reserved ngx_stream_map_module keywords must be rejected (case-insensitive).
	for _, kw := range []string{"default", "DEFAULT", "hostnames", "HOSTNAMES", "volatile", "Volatile", "include", "INCLUDE"} {
		_, err := CompileNginx(ctx, NginxCompileInput{
			Machine: machine,
			Configs: []domain.NginxConfig{
				{
					ID: "sni-kw-" + kw, MachineID: "m1", Kind: domain.NginxKindStreamSNI, Name: "sni-kw",
					ListenPorts: []int{443}, TemplateID: NginxTemplateStreamSNIRouter,
					TemplateVarsJSON: `{"routes":[{"sni":"` + kw + `","backend":"127.0.0.1:10443"}],"default_backend":"127.0.0.1:8443"}`,
					Enabled:          true,
				},
			},
		})
		if !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("reserved map keyword SNI %q: err = %v, want domain.ErrInvalidInput", kw, err)
		}
	}

	// 3. Case-differing duplicate SNIs must be rejected with ErrInvalidInput.
	dupCases := []struct {
		name string
		sniA string
		sniB string
	}{
		{name: "exact_case_dup", sniA: "a.example.com", sniB: "A.EXAMPLE.COM"},
		{name: "wildcard_case_dup", sniA: "*.cdn.example.com", sniB: "*.CDN.EXAMPLE.COM"},
	}
	for _, tc := range dupCases {
		t.Run(tc.name, func(t *testing.T) {
			vars, _ := json.Marshal(StreamSNIRouterVars{
				Routes: []StreamSNIRoute{
					{SNI: tc.sniA, Backend: "127.0.0.1:9443"},
					{SNI: tc.sniB, Backend: "127.0.0.1:9444"},
				},
				DefaultBackend: "127.0.0.1:8443",
			})
			_, err := CompileNginx(ctx, NginxCompileInput{
				Machine: machine,
				Configs: []domain.NginxConfig{
					{
						ID: "sni-dup-" + tc.name, MachineID: "m1", Kind: domain.NginxKindStreamSNI, Name: "sni-dup",
						ListenPorts: []int{443}, TemplateID: NginxTemplateStreamSNIRouter,
						TemplateVarsJSON: string(vars), Enabled: true,
					},
				},
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("%s (%q vs %q): err = %v, want domain.ErrInvalidInput", tc.name, tc.sniA, tc.sniB, err)
			}
		})
	}
}

func TestCompileNginx_RawPort443MidTokenHashAndQuotedListen(t *testing.T) {
	ctx := context.Background()
	singboxDirect := domain.Machine{ID: "m1", Edge443Mode: domain.Edge443ModeSingboxDirect}
	tcp443Inbound := domain.Inbound{
		ID: "inb-vless-443", MachineID: "m1", Tag: "vless-443",
		Protocol: domain.ProtocolVLESS, Listen: "0.0.0.0", ListenPort: 443, Enabled: true,
	}

	conflictCases := []struct {
		name string
		raw  string
	}{
		{
			name: "mid_token_hash_return_url",
			raw:  "server { return 200 http://example.com#frag; listen 443 ssl; }",
		},
		{
			name: "mid_token_hash_add_header_url",
			raw:  "server { add_header X-Link https://example.com#section; listen 443 ssl; }",
		},
		{
			name: "quoted_443_double",
			raw:  `server { listen "443" ssl; }`,
		},
		{
			name: "quoted_443_single",
			raw:  `server { listen '443' ssl; }`,
		},
		{
			name: "quoted_0000_443_single",
			raw:  `server { listen '0.0.0.0:443' ssl; }`,
		},
		{
			name: "quoted_ipv6_wildcard_443",
			raw:  `server { listen "[::]:443" ssl; }`,
		},
		{
			name: "loopback_then_quoted_443",
			raw:  `server { listen "127.0.0.1:443" ssl; listen "443" ssl; }`,
		},
	}

	for _, tc := range conflictCases {
		t.Run("conflict/"+tc.name, func(t *testing.T) {
			_, err := CompileNginx(ctx, NginxCompileInput{
				Machine: singboxDirect,
				Configs: []domain.NginxConfig{
					{
						ID: "r-" + tc.name, MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: tc.name,
						TemplateID: NginxTemplateRaw, RawContent: tc.raw, Enabled: true,
					},
				},
				Inbounds: []domain.Inbound{tcp443Inbound},
			})
			if !errors.Is(err, domain.ErrConflict) {
				t.Fatalf("%s: err = %v, want domain.ErrConflict", tc.name, err)
			}
		})
	}

	allowedCases := []struct {
		name string
		raw  string
	}{
		{
			name: "quoted_loopback_ipv6",
			raw:  `server { listen "[::1]:443" ssl; }`,
		},
		{
			name: "quoted_loopback_ipv4",
			raw:  `server { listen '127.0.0.1:443' ssl; }`,
		},
		{
			name: "quoted_loopback_localhost",
			raw:  `server { listen "localhost:443" ssl; }`,
		},
		{
			name: "comment_boundary_after_brace",
			raw:  "server {# listen \"443\" ssl;\n    listen 8443 ssl;\n}",
		},
		{
			name: "comment_boundary_after_semicolon_and_space",
			raw:  "server { listen 80; # listen \"443\" ssl;\n listen 8443 ssl; }",
		},
	}

	for _, tc := range allowedCases {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			_, err := CompileNginx(ctx, NginxCompileInput{
				Machine: singboxDirect,
				Configs: []domain.NginxConfig{
					{
						ID: "a-" + tc.name, MachineID: "m1", Kind: domain.NginxKindHTTPSite, Name: tc.name,
						TemplateID: NginxTemplateRaw, RawContent: tc.raw, Enabled: true,
					},
				},
				Inbounds: []domain.Inbound{tcp443Inbound},
			})
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
		})
	}
}

func TestCompileNginx_AdaptsHTTP2DirectiveToNginxVersion(t *testing.T) {
	ctx := context.Background()
	certID := "cert-1"
	falseVal := false

	cases := []struct {
		name             string
		capabilitiesJSON string
		templateID       string
		proxyProtocol    bool
		enableIPv6       bool
		http2            *bool
		wantListenLines  []string
		wantHTTP2On      bool
		forbidSubstrings []string
	}{
		{
			name:             "empty capabilities defaults to legacy http2",
			capabilitiesJSON: "",
			templateID:       NginxTemplateHTTPDecoy,
			wantListenLines:  []string{"    listen 443 ssl http2;\n"},
			wantHTTP2On:      false,
			forbidSubstrings: []string{"http2 on;"},
		},
		{
			name:             "empty json capabilities defaults to legacy http2",
			capabilitiesJSON: "{}",
			templateID:       NginxTemplateHTTPDecoy,
			wantListenLines:  []string{"    listen 443 ssl http2;\n"},
			wantHTTP2On:      false,
			forbidSubstrings: []string{"http2 on;"},
		},
		{
			name:             "invalid json capabilities defaults to legacy http2",
			capabilitiesJSON: "{not-json",
			templateID:       NginxTemplateHTTPDecoy,
			wantListenLines:  []string{"    listen 443 ssl http2;\n"},
			wantHTTP2On:      false,
			forbidSubstrings: []string{"http2 on;"},
		},
		{
			name:             "debian 12 nginx 1.22.1 uses legacy http2",
			capabilitiesJSON: `{"nginx_version":"1.22.1"}`,
			templateID:       NginxTemplateHTTPDecoy,
			proxyProtocol:    true,
			enableIPv6:       true,
			wantListenLines: []string{
				"    listen 443 ssl http2 proxy_protocol;\n",
				"    listen [::]:443 ssl http2 proxy_protocol;\n",
			},
			wantHTTP2On:      false,
			forbidSubstrings: []string{"http2 on;"},
		},
		{
			name:             "debian package suffix 1.22.1-9+deb12u1 uses legacy http2",
			capabilitiesJSON: `{"nginx_version":"1.22.1-9+deb12u1"}`,
			templateID:       NginxTemplateHTTPDecoy,
			wantListenLines:  []string{"    listen 443 ssl http2;\n"},
			wantHTTP2On:      false,
			forbidSubstrings: []string{"http2 on;"},
		},
		{
			name:             "ubuntu 24.04 nginx/1.24.0 uses legacy http2",
			capabilitiesJSON: `{"nginx_version":"nginx/1.24.0"}`,
			templateID:       NginxTemplateHTTPProxyTransport,
			proxyProtocol:    true,
			wantListenLines:  []string{"    listen 443 ssl http2 proxy_protocol;\n"},
			wantHTTP2On:      false,
			forbidSubstrings: []string{"http2 on;"},
		},
		{
			name:             "nginx 1.25.0 uses legacy http2",
			capabilitiesJSON: `{"nginx_version":"1.25.0"}`,
			templateID:       NginxTemplateHTTPDecoy,
			wantListenLines:  []string{"    listen 443 ssl http2;\n"},
			wantHTTP2On:      false,
			forbidSubstrings: []string{"http2 on;"},
		},
		{
			name:             "two-part 1.25 treated as 1.25.0 legacy http2",
			capabilitiesJSON: `{"nginx_version":"1.25"}`,
			templateID:       NginxTemplateHTTPDecoy,
			wantListenLines:  []string{"    listen 443 ssl http2;\n"},
			wantHTTP2On:      false,
			forbidSubstrings: []string{"http2 on;"},
		},
		{
			name:             "nginx 1.25.1 enables standalone http2 on",
			capabilitiesJSON: `{"nginx_version":"1.25.1"}`,
			templateID:       NginxTemplateHTTPDecoy,
			enableIPv6:       true,
			wantListenLines: []string{
				"    listen 443 ssl;\n",
				"    listen [::]:443 ssl;\n",
			},
			wantHTTP2On:      true,
			forbidSubstrings: []string{"ssl http2"},
		},
		{
			name:             "full nginx version banner 1.25.1 (Ubuntu) enables standalone http2 on",
			capabilitiesJSON: `{"nginx_version":"nginx version: nginx/1.25.1 (Ubuntu)"}`,
			templateID:       NginxTemplateHTTPDecoy,
			wantListenLines:  []string{"    listen 443 ssl;\n"},
			wantHTTP2On:      true,
			forbidSubstrings: []string{"ssl http2"},
		},
		{
			name:             "two-part 1.26 treated as 1.26.0 standalone http2 on",
			capabilitiesJSON: `{"nginx_version":"1.26"}`,
			templateID:       NginxTemplateHTTPDecoy,
			wantListenLines:  []string{"    listen 443 ssl;\n"},
			wantHTTP2On:      true,
			forbidSubstrings: []string{"ssl http2"},
		},
		{
			name:             "nginx 1.26.2 enables standalone http2 on with proxy_protocol",
			capabilitiesJSON: `{"nginx_version":"1.26.2"}`,
			templateID:       NginxTemplateHTTPProxyTransport,
			proxyProtocol:    true,
			enableIPv6:       true,
			wantListenLines: []string{
				"    listen 443 ssl proxy_protocol;\n",
				"    listen [::]:443 ssl proxy_protocol;\n",
			},
			wantHTTP2On:      true,
			forbidSubstrings: []string{"ssl http2"},
		},
		{
			name:             "http2 false omits both directives on legacy nginx",
			capabilitiesJSON: `{"nginx_version":"1.22.1"}`,
			templateID:       NginxTemplateHTTPDecoy,
			proxyProtocol:    true,
			enableIPv6:       true,
			http2:            &falseVal,
			wantListenLines: []string{
				"    listen 443 ssl proxy_protocol;\n",
				"    listen [::]:443 ssl proxy_protocol;\n",
			},
			wantHTTP2On:      false,
			forbidSubstrings: []string{"http2 on;", "ssl http2", "http2"},
		},
		{
			name:             "http2 false omits both directives on modern nginx",
			capabilitiesJSON: `{"nginx_version":"1.26.2"}`,
			templateID:       NginxTemplateHTTPDecoy,
			http2:            &falseVal,
			wantListenLines:  []string{"    listen 443 ssl;\n"},
			wantHTTP2On:      false,
			forbidSubstrings: []string{"http2 on;", "ssl http2", "http2"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var varsBytes []byte
			var err error
			if tc.templateID == NginxTemplateHTTPProxyTransport {
				varsBytes, err = json.Marshal(HTTPProxyTransportVars{
					UpstreamURL:   "https://example.org",
					ProxyProtocol: tc.proxyProtocol,
					EnableIPv6:    tc.enableIPv6,
					HTTP2:         tc.http2,
					Routes: []HTTPTransportRoute{
						{Transport: "ws", Path: "/ws", Backend: "127.0.0.1:10443"},
					},
				})
			} else {
				varsBytes, err = json.Marshal(HTTPDecoyVars{
					UpstreamURL:   "https://example.org",
					ProxyProtocol: tc.proxyProtocol,
					EnableIPv6:    tc.enableIPv6,
					HTTP2:         tc.http2,
				})
			}
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}

			desired, err := CompileNginx(ctx, NginxCompileInput{
				Machine: domain.Machine{
					ID:               "m1",
					Edge443Mode:      domain.Edge443ModeNginxStreamSNI,
					CapabilitiesJSON: tc.capabilitiesJSON,
				},
				Configs: []domain.NginxConfig{
					{
						ID:               "cfg-http2",
						MachineID:        "m1",
						Kind:             domain.NginxKindHTTPSite,
						Name:             "http2-test",
						Domains:          []string{"test.example.com"},
						ListenPorts:      []int{443},
						CertificateID:    &certID,
						TemplateID:       tc.templateID,
						TemplateVarsJSON: string(varsBytes),
						Enabled:          true,
					},
				},
			})
			if err != nil {
				t.Fatalf("CompileNginx: %v", err)
			}
			content := desired.Sites[0].Content
			for _, line := range tc.wantListenLines {
				if !strings.Contains(content, line) {
					t.Fatalf("missing listen line %q in:\n%s", line, content)
				}
			}
			if tc.wantHTTP2On && !strings.Contains(content, "    http2 on;\n") {
				t.Fatalf("expected 'http2 on;' in:\n%s", content)
			}
			for _, forbidden := range tc.forbidSubstrings {
				if strings.Contains(content, forbidden) {
					t.Fatalf("unexpected substring %q in:\n%s", forbidden, content)
				}
			}
		})
	}
}

func TestNginxSecurityPolicyAndBoundedLogAnalyzer(t *testing.T) {
	ctx := context.Background()
	certID := "cert-sec"
	machine := domain.Machine{
		ID:               "m-sec",
		Edge443Mode:      domain.Edge443ModeNginxStreamSNI,
		CapabilitiesJSON: `{"nginx_version":"1.24.0"}`,
	}

	t.Run("Security nil produces byte-identical v0.3.0 output", func(t *testing.T) {
		wantDecoy := strings.Join([]string{
			"server {",
			"    listen 443 ssl http2;",
			"    server_name decoy.example.com;",
			"",
			"    ssl_certificate /etc/edgelink/certs/cert-sec/fullchain.pem;",
			"    ssl_certificate_key /etc/edgelink/certs/cert-sec/privkey.pem;",
			"    ssl_protocols TLSv1.2 TLSv1.3;",
			"    ssl_session_cache shared:SSL:10m;",
			"    ssl_session_timeout 1d;",
			"",
			"    location / {",
			"        proxy_pass https://example.org;",
			"        proxy_http_version 1.1;",
			"        proxy_set_header Host $proxy_host;",
			"        proxy_set_header X-Real-IP $remote_addr;",
			"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
			"        proxy_ssl_server_name on;",
			"    }",
			"}",
			"",
			"server {",
			"    listen 80;",
			"    server_name decoy.example.com;",
			"    return 301 https://$host$request_uri;",
			"}",
			"",
		}, "\n")

		desiredDecoy, err := CompileNginx(ctx, NginxCompileInput{
			Machine: machine,
			Configs: []domain.NginxConfig{
				{
					ID:               "cfg-decoy-nil",
					MachineID:        "m-sec",
					Kind:             domain.NginxKindHTTPSite,
					Name:             "decoy-nil",
					Domains:          []string{"decoy.example.com"},
					ListenPorts:      []int{443},
					CertificateID:    &certID,
					TemplateID:       NginxTemplateHTTPDecoy,
					TemplateVarsJSON: `{"upstream_url":"https://example.org","redirect_http":true}`,
					Enabled:          true,
				},
			},
		})
		if err != nil {
			t.Fatalf("CompileNginx(decoy nil): %v", err)
		}
		if got := desiredDecoy.Sites[0].Content; got != wantDecoy {
			t.Fatalf("decoy Security==nil output changed:\n--- got ---\n%s\n--- want ---\n%s", got, wantDecoy)
		}

		desiredExplicitNull, err := CompileNginx(ctx, NginxCompileInput{
			Machine: machine,
			Configs: []domain.NginxConfig{
				{
					ID:               "cfg-decoy-nil",
					MachineID:        "m-sec",
					Kind:             domain.NginxKindHTTPSite,
					Name:             "decoy-nil",
					Domains:          []string{"decoy.example.com"},
					ListenPorts:      []int{443},
					CertificateID:    &certID,
					TemplateID:       NginxTemplateHTTPDecoy,
					TemplateVarsJSON: `{"upstream_url":"https://example.org","redirect_http":true,"security":null}`,
					Enabled:          true,
				},
			},
		})
		if err != nil {
			t.Fatalf("CompileNginx(decoy explicit null): %v", err)
		}
		if desiredExplicitNull.Sites[0].SHA256 != desiredDecoy.Sites[0].SHA256 {
			t.Fatalf("explicit security:null sha256 = %s, want %s", desiredExplicitNull.Sites[0].SHA256, desiredDecoy.Sites[0].SHA256)
		}

		wantTransport := strings.Join([]string{
			"server {",
			"    listen 443 ssl http2;",
			"    server_name proxy.example.com;",
			"",
			"    ssl_certificate /etc/edgelink/certs/cert-sec/fullchain.pem;",
			"    ssl_certificate_key /etc/edgelink/certs/cert-sec/privkey.pem;",
			"    ssl_protocols TLSv1.2 TLSv1.3;",
			"    ssl_session_cache shared:SSL:10m;",
			"    ssl_session_timeout 1d;",
			"",
			"    location /ws {",
			"        proxy_redirect off;",
			"        proxy_pass http://127.0.0.1:10443;",
			"        proxy_http_version 1.1;",
			"        proxy_set_header Upgrade $http_upgrade;",
			"        proxy_set_header Connection \"upgrade\";",
			"        proxy_set_header Host $host;",
			"        proxy_set_header X-Real-IP $remote_addr;",
			"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
			"        proxy_buffering off;",
			"        proxy_read_timeout 3600s;",
			"    }",
			"    location / {",
			"        proxy_pass https://example.org;",
			"        proxy_http_version 1.1;",
			"        proxy_set_header Host $proxy_host;",
			"        proxy_set_header X-Real-IP $remote_addr;",
			"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
			"        proxy_ssl_server_name on;",
			"    }",
			"}",
			"",
		}, "\n")

		desiredTransport, err := CompileNginx(ctx, NginxCompileInput{
			Machine: machine,
			Configs: []domain.NginxConfig{
				{
					ID:               "cfg-proxy-nil",
					MachineID:        "m-sec",
					Kind:             domain.NginxKindHTTPSite,
					Name:             "proxy-nil",
					Domains:          []string{"proxy.example.com"},
					ListenPorts:      []int{443},
					CertificateID:    &certID,
					TemplateID:       NginxTemplateHTTPProxyTransport,
					TemplateVarsJSON: `{"upstream_url":"https://example.org","routes":[{"transport":"ws","path":"/ws","backend":"127.0.0.1:10443"}]}`,
					Enabled:          true,
				},
			},
		})
		if err != nil {
			t.Fatalf("CompileNginx(proxy_transport nil): %v", err)
		}
		if got := desiredTransport.Sites[0].Content; got != wantTransport {
			t.Fatalf("proxy_transport Security==nil output changed:\n--- got ---\n%s\n--- want ---\n%s", got, wantTransport)
		}
	})

	t.Run("full HTTPSecurityPolicy compilation on decoy and proxy_transport", func(t *testing.T) {
		sec := &HTTPSecurityPolicy{
			RateLimitRPS:        25,
			RateLimitBurst:      40,
			MaxConnsPerIP:       15,
			BlockBadBots:        true,
			BlockSensitivePaths: true,
			IPWhitelist:         []string{"203.0.113.10", "10.0.0.5/24"},
			IPBlacklist:         []string{"198.51.100.7", "192.0.2.0/24", "2001:db8::/32"},
			AccessLogEnabled:    true,
		}
		decoyVars, _ := json.Marshal(HTTPDecoyVars{
			UpstreamURL: "https://example.org",
			Security:    sec,
		})
		proxyVars, _ := json.Marshal(HTTPProxyTransportVars{
			UpstreamURL: "https://example.org",
			Routes:      []HTTPTransportRoute{{Transport: "ws", Path: "/ws", Backend: "127.0.0.1:10443"}},
			Security:    sec,
		})

		for _, tc := range []struct {
			name     string
			template string
			varsJSON string
			ports    []int
		}{
			{name: "http_decoy", template: NginxTemplateHTTPDecoy, varsJSON: string(decoyVars), ports: []int{443}},
			{name: "http_proxy_transport", template: NginxTemplateHTTPProxyTransport, varsJSON: string(proxyVars), ports: []int{80, 443}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				desired, err := CompileNginx(ctx, NginxCompileInput{
					Machine: machine,
					Configs: []domain.NginxConfig{
						{
							ID:               "cfg-full-sec",
							MachineID:        "m-sec",
							Kind:             domain.NginxKindHTTPSite,
							Name:             "Edge Secure Site",
							Domains:          []string{"sec.example.com"},
							ListenPorts:      tc.ports,
							CertificateID:    &certID,
							TemplateID:       tc.template,
							TemplateVarsJSON: tc.varsJSON,
							Enabled:          true,
						},
					},
				})
				if err != nil {
					t.Fatalf("CompileNginx(%s): %v", tc.name, err)
				}
				content := desired.Sites[0].Content
				serverIdx := strings.Index(content, "server {")
				if serverIdx <= 0 {
					t.Fatalf("expected top-level zone directives before server { in:\n%s", content)
				}
				topLevel := content[:serverIdx]
				if !strings.Contains(topLevel, "limit_req_zone $binary_remote_addr zone=edgelink_req_") || !strings.Contains(topLevel, "rate=25r/s;") {
					t.Fatalf("missing top-level limit_req_zone in:\n%s", topLevel)
				}
				if !strings.Contains(topLevel, "limit_conn_zone $binary_remote_addr zone=edgelink_conn_") {
					t.Fatalf("missing top-level limit_conn_zone in:\n%s", topLevel)
				}

				for _, want := range []string{
					"    access_log /var/log/edgelink/nginx/edge-secure-site.access.log;",
					"    allow 203.0.113.10;",
					"    allow 10.0.0.0/24;",
					"    deny 198.51.100.7;",
					"    deny 192.0.2.0/24;",
					"    deny 2001:db8::/32;",
					"    deny all;",
					"    limit_req_status 429;",
					"    limit_req zone=edgelink_req_",
					" burst=40 nodelay;",
					"    limit_conn_status 429;",
					"    limit_conn edgelink_conn_",
					"    if ($http_user_agent ~*",
					"        return 444;",
					"    location ^~ /.env {",
					"    location ^~ /.git {",
					"    location ^~ /.htaccess {",
					"    location ^~ /wp-login.php {",
					"    location ^~ /wp-admin {",
					"    location ^~ /xmlrpc.php {",
					"    location ^~ /phpmyadmin {",
				} {
					if !strings.Contains(content, want) {
						t.Fatalf("missing directive %q in:\n%s", want, content)
					}
				}
				if strings.Contains(content, "curl") || strings.Contains(content, "wget") {
					t.Fatalf("bad-bot filter must not block curl/wget:\n%s", content)
				}
				if strings.Contains(content, "[::]") {
					t.Fatalf("IPv6 must remain disabled when enable_ipv6 is false:\n%s", content)
				}
				if strings.Contains(content, "default_server") {
					t.Fatalf("port 80 must never emit default_server:\n%s", content)
				}

				denyIdx := strings.Index(content, "    deny 198.51.100.7;")
				allowIdx := strings.Index(content, "    allow 203.0.113.10;")
				denyAllIdx := strings.Index(content, "    deny all;")
				if !(denyIdx >= 0 && denyIdx < allowIdx && allowIdx < denyAllIdx) {
					t.Fatalf("expected deny -> allow -> deny all ordering in:\n%s", content)
				}
			})
		}
	})

	t.Run("blacklist deny precedes overlapping whitelist CIDR allow before deny all", func(t *testing.T) {
		secVars, _ := json.Marshal(HTTPDecoyVars{
			UpstreamURL: "https://example.org",
			Security: &HTTPSecurityPolicy{
				IPWhitelist: []string{"10.0.0.0/8"},
				IPBlacklist: []string{"10.0.0.5"},
			},
		})
		desired, err := CompileNginx(ctx, NginxCompileInput{
			Machine: machine,
			Configs: []domain.NginxConfig{
				{
					ID: "cfg-overlap-acl", MachineID: "m-sec", Kind: domain.NginxKindHTTPSite, Name: "overlap-acl",
					Domains: []string{"acl.example.com"}, ListenPorts: []int{80},
					TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: string(secVars), Enabled: true,
				},
			},
		})
		if err != nil {
			t.Fatalf("CompileNginx(overlap-acl): %v", err)
		}
		content := desired.Sites[0].Content
		denyIdx := strings.Index(content, "    deny 10.0.0.5;")
		allowIdx := strings.Index(content, "    allow 10.0.0.0/8;")
		denyAllIdx := strings.Index(content, "    deny all;")
		if !(denyIdx >= 0 && denyIdx < allowIdx && allowIdx < denyAllIdx) {
			t.Fatalf("expected deny 10.0.0.5; before allow 10.0.0.0/8; before deny all; in:\n%s", content)
		}
	})

	t.Run("colliding site names produce distinct zones and access logs", func(t *testing.T) {
		secVars, _ := json.Marshal(HTTPDecoyVars{
			UpstreamURL: "https://example.org",
			Security: &HTTPSecurityPolicy{
				RateLimitRPS:     10,
				MaxConnsPerIP:    5,
				AccessLogEnabled: true,
			},
		})
		desired, err := CompileNginx(ctx, NginxCompileInput{
			Machine: machine,
			Configs: []domain.NginxConfig{
				{
					ID: "id-alpha-111", MachineID: "m-sec", Kind: domain.NginxKindHTTPSite, Name: "a.b",
					Domains: []string{"a1.example.com"}, ListenPorts: []int{80},
					TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: string(secVars), Enabled: true,
				},
				{
					ID: "id-beta-222", MachineID: "m-sec", Kind: domain.NginxKindHTTPSite, Name: "a-b",
					Domains: []string{"a2.example.com"}, ListenPorts: []int{80},
					TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: string(secVars), Enabled: true,
				},
			},
		})
		if err != nil {
			t.Fatalf("CompileNginx(collision): %v", err)
		}
		if len(desired.Sites) != 2 {
			t.Fatalf("Sites count = %d, want 2", len(desired.Sites))
		}
		extractLine := func(content, prefix string) string {
			for _, line := range strings.Split(content, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), prefix) {
					return strings.TrimSpace(line)
				}
			}
			return ""
		}
		req0 := extractLine(desired.Sites[0].Content, "limit_req_zone ")
		req1 := extractLine(desired.Sites[1].Content, "limit_req_zone ")
		if req0 == "" || req1 == "" || req0 == req1 {
			t.Fatalf("expected distinct limit_req_zone lines, got %q and %q", req0, req1)
		}
		conn0 := extractLine(desired.Sites[0].Content, "limit_conn_zone ")
		conn1 := extractLine(desired.Sites[1].Content, "limit_conn_zone ")
		if conn0 == "" || conn1 == "" || conn0 == conn1 {
			t.Fatalf("expected distinct limit_conn_zone lines, got %q and %q", conn0, conn1)
		}
		log0 := extractLine(desired.Sites[0].Content, "access_log ")
		log1 := extractLine(desired.Sites[1].Content, "access_log ")
		if log0 == "" || log1 == "" || log0 == log1 {
			t.Fatalf("expected distinct access_log lines, got %q and %q", log0, log1)
		}
	})

	t.Run("rejects invalid CIDRs, directive injection, and out-of-range numbers", func(t *testing.T) {
		badCases := []struct {
			name string
			sec  HTTPSecurityPolicy
		}{
			{name: "negative rps", sec: HTTPSecurityPolicy{RateLimitRPS: -1}},
			{name: "excessive rps", sec: HTTPSecurityPolicy{RateLimitRPS: 10001}},
			{name: "negative burst", sec: HTTPSecurityPolicy{RateLimitBurst: -1}},
			{name: "excessive burst", sec: HTTPSecurityPolicy{RateLimitBurst: 50001}},
			{name: "negative max conns", sec: HTTPSecurityPolicy{MaxConnsPerIP: -1}},
			{name: "excessive max conns", sec: HTTPSecurityPolicy{MaxConnsPerIP: 10001}},
			{name: "empty blacklist entry", sec: HTTPSecurityPolicy{IPBlacklist: []string{""}}},
			{name: "invalid CIDR", sec: HTTPSecurityPolicy{IPBlacklist: []string{"1.2.3.4/33"}}},
			{name: "not an IP", sec: HTTPSecurityPolicy{IPWhitelist: []string{"not-an-ip"}}},
			{name: "IPv6 zone ID", sec: HTTPSecurityPolicy{IPBlacklist: []string{"fe80::1%eth0"}}},
			{name: "semicolon injection", sec: HTTPSecurityPolicy{IPBlacklist: []string{"1.2.3.4; include /etc/passwd"}}},
			{name: "newline injection", sec: HTTPSecurityPolicy{IPWhitelist: []string{"1.2.3.4\nallow all;"}}},
			{name: "brace injection", sec: HTTPSecurityPolicy{IPBlacklist: []string{"1.2.3.4{}"}}},
			{name: "pre-trim whitespace", sec: HTTPSecurityPolicy{IPBlacklist: []string{" 1.2.3.4"}}},
		}

		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				varsJSON, _ := json.Marshal(HTTPDecoyVars{
					UpstreamURL: "https://example.org",
					Security:    &tc.sec,
				})
				_, err := CompileNginx(ctx, NginxCompileInput{
					Machine: machine,
					Configs: []domain.NginxConfig{
						{
							ID: "cfg-bad-sec", MachineID: "m-sec", Kind: domain.NginxKindHTTPSite, Name: "bad-sec",
							Domains: []string{"bad.example.com"}, ListenPorts: []int{80},
							TemplateID: NginxTemplateHTTPDecoy, TemplateVarsJSON: string(varsJSON), Enabled: true,
						},
					},
				})
				if !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("%s: got err=%v, want domain.ErrInvalidInput", tc.name, err)
				}
			})
		}
	})
}

func TestCompileNginx_ReverseTunnelAutoInjection(t *testing.T) {
	ctx := context.Background()
	certID := "cert-443-1"
	machine := domain.Machine{
		ID:      "m-entry-nginx",
		Name:    "entry-vps",
		DNSMode: domain.DNSModeSystem,
	}
	certPaths := map[string]CertPaths{
		certID: {
			CertPath: "/etc/edgelink/certs/cert-443-1/fullchain.pem",
			KeyPath:  "/etc/edgelink/certs/cert-443-1/privkey.pem",
		},
	}

	decoyVars, _ := json.Marshal(HTTPDecoyVars{
		UpstreamURL:  "https://example.org",
		RedirectHTTP: true,
	})
	decoyCfg := domain.NginxConfig{
		ID:               "cfg-decoy",
		MachineID:        machine.ID,
		Kind:             domain.NginxKindHTTPSite,
		Name:             "decoy-site",
		Domains:          []string{"dls.mozheyu.top", "*.cdn.mozheyu.top"},
		ListenPorts:      []int{443, 80},
		CertificateID:    &certID,
		TemplateID:       NginxTemplateHTTPDecoy,
		TemplateVarsJSON: string(decoyVars),
		Enabled:          true,
	}

	transportVars, _ := json.Marshal(HTTPProxyTransportVars{
		UpstreamURL: "https://example.org",
		Routes: []HTTPTransportRoute{
			{Path: "/vless-ws", Transport: "ws", Backend: "127.0.0.1:10080"},
		},
	})
	transportCfg := domain.NginxConfig{
		ID:               "cfg-tr",
		MachineID:        machine.ID,
		Kind:             domain.NginxKindHTTPSite,
		Name:             "transport-site",
		Domains:          []string{"tr.mozheyu.top"},
		ListenPorts:      []int{443},
		CertificateID:    &certID,
		TemplateID:       NginxTemplateHTTPProxyTransport,
		TemplateVarsJSON: string(transportVars),
		Enabled:          true,
	}

	baseline, err := CompileNginx(ctx, NginxCompileInput{
		Machine:   machine,
		Configs:   []domain.NginxConfig{decoyCfg, transportCfg},
		CertPaths: certPaths,
	})
	if err != nil {
		t.Fatalf("CompileNginx baseline: %v", err)
	}

	t.Run("byte_identical_when_no_matching_loopback_wss_yamux_tunnel", func(t *testing.T) {
		nonMatching := []domain.ReverseTunnel{
			{
				ID:                  "tun-quic",
				EntryMachineID:      machine.ID,
				TargetMachineID:     "m-nat",
				Transport:           domain.TunnelTransportQUICMux,
				EntryListenEndpoint: "quic://dls.mozheyu.top:29443",
				EntryBindAddr:       "127.0.0.1:29443",
				Enabled:             true,
			},
			{
				ID:                  "tun-standalone-wss",
				EntryMachineID:      machine.ID,
				TargetMachineID:     "m-nat",
				Transport:           domain.TunnelTransportWSSYamux,
				EntryListenEndpoint: "wss://dls.mozheyu.top:8443/el-tun-standalone",
				EntryBindAddr:       "",
				Enabled:             true,
			},
			{
				ID:                  "tun-disabled",
				EntryMachineID:      machine.ID,
				TargetMachineID:     "m-nat",
				Transport:           domain.TunnelTransportWSSYamux,
				EntryListenEndpoint: "wss://dls.mozheyu.top/el-tun-disabled",
				EntryBindAddr:       "127.0.0.1:28444",
				Enabled:             false,
			},
			{
				ID:                  "tun-other-domain",
				EntryMachineID:      machine.ID,
				TargetMachineID:     "m-nat",
				Transport:           domain.TunnelTransportWSSYamux,
				EntryListenEndpoint: "wss://other.example.net/el-tun-other",
				EntryBindAddr:       "127.0.0.1:28445",
				Enabled:             true,
			},
		}
		got, err := CompileNginx(ctx, NginxCompileInput{
			Machine:        machine,
			Configs:        []domain.NginxConfig{decoyCfg, transportCfg},
			CertPaths:      certPaths,
			ReverseTunnels: nonMatching,
		})
		if err != nil {
			t.Fatalf("CompileNginx nonMatching: %v", err)
		}
		for i := range baseline.Sites {
			if got.Sites[i].Content != baseline.Sites[i].Content || got.Sites[i].SHA256 != baseline.Sites[i].SHA256 {
				t.Fatalf("site %d changed when no tunnel matched:\ngot:\n%s\nwant:\n%s", i, got.Sites[i].Content, baseline.Sites[i].Content)
			}
		}
	})

	t.Run("injects_websocket_location_into_matching_sites", func(t *testing.T) {
		tuns := []domain.ReverseTunnel{
			{
				ID:                  "tun-exact",
				EntryMachineID:      machine.ID,
				TargetMachineID:     "m-nat",
				Transport:           domain.TunnelTransportWSSYamux,
				EntryListenEndpoint: "wss://dls.mozheyu.top/el-tun-abc",
				EntryBindAddr:       "127.0.0.1:28443",
				Enabled:             true,
			},
			{
				ID:                  "tun-wild",
				EntryMachineID:      machine.ID,
				TargetMachineID:     "m-nat",
				Transport:           domain.TunnelTransportWSSYamux,
				EntryListenEndpoint: "wss://edge1.cdn.mozheyu.top/el-tun-wild",
				EntryBindAddr:       "http://127.0.0.1:28444",
				Enabled:             true,
			},
			{
				ID:                  "tun-tr",
				EntryMachineID:      machine.ID,
				TargetMachineID:     "m-nat",
				Transport:           domain.TunnelTransportWSSYamux,
				EntryListenEndpoint: "wss://tr.mozheyu.top/el-tun-tr",
				EntryBindAddr:       "ws://127.0.0.1:28445",
				Enabled:             true,
			},
		}
		got, err := CompileNginx(ctx, NginxCompileInput{
			Machine:        machine,
			Configs:        []domain.NginxConfig{decoyCfg, transportCfg},
			CertPaths:      certPaths,
			ReverseTunnels: tuns,
		})
		if err != nil {
			t.Fatalf("CompileNginx inject: %v", err)
		}
		var decoyContent, trContent string
		for _, s := range got.Sites {
			if s.Name == "decoy-site.conf" {
				decoyContent = s.Content
			}
			if s.Name == "transport-site.conf" {
				trContent = s.Content
			}
		}
		for _, want := range []string{
			"location = /el-tun-abc {",
			"proxy_pass http://127.0.0.1:28443;",
			"location = /el-tun-wild {",
			"proxy_pass http://127.0.0.1:28444;",
			"proxy_set_header Upgrade $http_upgrade;",
			`proxy_set_header Connection "upgrade";`,
			"proxy_read_timeout 3600s;",
			"proxy_buffering off;",
		} {
			if !strings.Contains(decoyContent, want) {
				t.Fatalf("decoyContent missing %q:\n%s", want, decoyContent)
			}
		}
		if strings.Index(decoyContent, "location = /el-tun-abc {") > strings.Index(decoyContent, "location / {") {
			t.Fatalf("expected injected tunnel location before fallback location /:\n%s", decoyContent)
		}
		if !strings.Contains(trContent, "location = /el-tun-tr {") || !strings.Contains(trContent, "proxy_pass http://127.0.0.1:28445;") {
			t.Fatalf("transport site missing injected tunnel location:\n%s", trContent)
		}
		if strings.Index(trContent, "location = /el-tun-tr {") > strings.Index(trContent, "location /vless-ws {") {
			t.Fatalf("expected exact-match tunnel location = /el-tun-tr before prefix location /vless-ws:\n%s", trContent)
		}
	})

	t.Run("rejects_path_collision_and_unsafe_paths", func(t *testing.T) {
		_, err := CompileNginx(ctx, NginxCompileInput{
			Machine:   machine,
			Configs:   []domain.NginxConfig{transportCfg},
			CertPaths: certPaths,
			ReverseTunnels: []domain.ReverseTunnel{
				{
					ID:                  "tun-collide-route",
					EntryMachineID:      machine.ID,
					TargetMachineID:     "m-nat",
					Transport:           domain.TunnelTransportWSSYamux,
					EntryListenEndpoint: "wss://tr.mozheyu.top/vless-ws",
					EntryBindAddr:       "127.0.0.1:28443",
					Enabled:             true,
				},
			},
		})
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("expected ErrConflict on route collision, got %v", err)
		}

		_, err = CompileNginx(ctx, NginxCompileInput{
			Machine:   machine,
			Configs:   []domain.NginxConfig{decoyCfg},
			CertPaths: certPaths,
			ReverseTunnels: []domain.ReverseTunnel{
				{
					ID:                  "tun-dup-1",
					EntryMachineID:      machine.ID,
					TargetMachineID:     "m-nat",
					Transport:           domain.TunnelTransportWSSYamux,
					EntryListenEndpoint: "wss://dls.mozheyu.top/el-tun-dup",
					EntryBindAddr:       "127.0.0.1:28443",
					Enabled:             true,
				},
				{
					ID:                  "tun-dup-2",
					EntryMachineID:      machine.ID,
					TargetMachineID:     "m-nat",
					Transport:           domain.TunnelTransportWSSYamux,
					EntryListenEndpoint: "wss://dls.mozheyu.top/el-tun-dup",
					EntryBindAddr:       "127.0.0.1:28444",
					Enabled:             true,
				},
			},
		})
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("expected ErrConflict on duplicate tunnel path, got %v", err)
		}

		for _, badEndpoint := range []string{
			"wss://dls.mozheyu.top/",
			"wss://dls.mozheyu.top",
			"wss://dls.mozheyu.top/bad;injected",
			"wss://dls.mozheyu.top/bad/../path",
		} {
			_, err = CompileNginx(ctx, NginxCompileInput{
				Machine:   machine,
				Configs:   []domain.NginxConfig{decoyCfg},
				CertPaths: certPaths,
				ReverseTunnels: []domain.ReverseTunnel{
					{
						ID:                  "tun-bad-path",
						EntryMachineID:      machine.ID,
						TargetMachineID:     "m-nat",
						Transport:           domain.TunnelTransportWSSYamux,
						EntryListenEndpoint: badEndpoint,
						EntryBindAddr:       "127.0.0.1:28443",
						Enabled:             true,
					},
				},
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("endpoint %q: expected ErrInvalidInput, got %v", badEndpoint, err)
			}
		}
	})
}
