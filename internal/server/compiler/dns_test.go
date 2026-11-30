package compiler_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"edgelink/internal/domain"
	"edgelink/internal/server/compiler"
)

func TestCompileDNS_UnboundSecurityAndValidation(t *testing.T) {
	ctx := context.Background()

	// 1. system mode (empty or explicit) returns empty ConfigText/ListenAddr/SHA256
	for _, mode := range []domain.DNSMode{"", domain.DNSModeSystem} {
		got, err := compiler.CompileDNS(ctx, domain.Machine{
			ID:      "m-sys",
			DNSMode: mode,
		})
		if err != nil {
			t.Fatalf("CompileDNS(%q) unexpected error: %v", mode, err)
		}
		if got.Mode != string(domain.DNSModeSystem) || got.ConfigText != "" || got.ListenAddr != "" || got.SHA256 != "" {
			t.Fatalf("CompileDNS(%q) unexpected result: %+v", mode, got)
		}
	}

	// system mode still rejects invalid DNSSettingsJSON fast
	if _, err := compiler.CompileDNS(ctx, domain.Machine{
		ID:              "m-sys-bad",
		DNSMode:         domain.DNSModeSystem,
		DNSSettingsJSON: `{not-json`,
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on bad DNSSettingsJSON in system mode, got %v", err)
	}

	// 2. unbound_local defaults
	gotDef, err := compiler.CompileDNS(ctx, domain.Machine{
		ID:      "m-unbound-def",
		DNSMode: domain.DNSModeUnboundLocal,
	})
	if err != nil {
		t.Fatalf("CompileDNS(unbound_local default) failed: %v", err)
	}
	if gotDef.Mode != string(domain.DNSModeUnboundLocal) || gotDef.ListenAddr != "127.0.0.1:53" {
		t.Fatalf("unexpected header fields: %+v", gotDef)
	}
	sumDef := sha256.Sum256([]byte(gotDef.ConfigText))
	if gotDef.SHA256 != hex.EncodeToString(sumDef[:]) || len(gotDef.SHA256) != 64 {
		t.Fatalf("unexpected sha256: %q", gotDef.SHA256)
	}
	for _, want := range []string{
		"server:",
		"interface: 127.0.0.1",
		"port: 53",
		"access-control: 127.0.0.0/8 allow",
		"access-control: 0.0.0.0/0 refuse",
		"do-ip4: yes",
		"do-ip6: no",
		"qname-minimisation: yes",
		"prefetch: yes",
		"edns-buffer-size: 1232",
		"rrset-cache-size: 22m",
		"msg-cache-size: 10m",
		"hide-identity: yes",
		"hide-version: yes",
		"so-rcvbuf: 0",
	} {
		if !strings.Contains(gotDef.ConfigText, want) {
			t.Fatalf("expected %q in default Unbound config:\n%s", want, gotDef.ConfigText)
		}
	}

	// 3. unbound_local IPv6, toggles, cache bounds clamping, and determinism
	gotCustom, err := compiler.CompileDNS(ctx, domain.Machine{
		ID:      "m-unbound-custom",
		DNSMode: domain.DNSModeUnboundLocal,
		DNSSettingsJSON: `{
			"cache_limit_mb": 999,
			"do_ip6": true,
			"qname_minimisation": false,
			"prefetch": false,
			"edns_buffer_size": 1400,
			"custom_conf": "# safe tuning\nnum-threads: 2\nso-reuseport: yes"
		}`,
	})
	if err != nil {
		t.Fatalf("CompileDNS(unbound_local custom) failed: %v", err)
	}
	for _, want := range []string{
		"do-ip6: yes",
		"qname-minimisation: no",
		"prefetch: no",
		"edns-buffer-size: 1400",
		"rrset-cache-size: 171m",
		"msg-cache-size: 85m",
		"num-threads: 2",
		"so-reuseport: yes",
	} {
		if !strings.Contains(gotCustom.ConfigText, want) {
			t.Fatalf("expected %q in custom Unbound config:\n%s", want, gotCustom.ConfigText)
		}
	}

	// Lower bound clamp check (cache_limit_mb=2 -> 8MB, edns_buffer_size=128 -> 512)
	gotLow, err := compiler.CompileDNS(ctx, domain.Machine{
		ID:              "m-unbound-low",
		DNSMode:         domain.DNSModeUnboundLocal,
		DNSSettingsJSON: `{"cache_limit_mb": 2, "edns_buffer_size": 128}`,
	})
	if err != nil {
		t.Fatalf("CompileDNS(unbound_local low clamp) failed: %v", err)
	}
	if !strings.Contains(gotLow.ConfigText, "rrset-cache-size: 6m") ||
		!strings.Contains(gotLow.ConfigText, "msg-cache-size: 2m") ||
		!strings.Contains(gotLow.ConfigText, "edns-buffer-size: 512") {
		t.Fatalf("unexpected low-clamped Unbound config:\n%s", gotLow.ConfigText)
	}

	// Determinism check
	gotCustomAgain, err := compiler.CompileDNS(ctx, domain.Machine{
		ID:      "m-unbound-custom",
		DNSMode: domain.DNSModeUnboundLocal,
		DNSSettingsJSON: `{
			"custom_conf": "# safe tuning\nnum-threads: 2\nso-reuseport: yes",
			"edns_buffer_size": 1400,
			"prefetch": false,
			"qname_minimisation": false,
			"do_ip6": true,
			"cache_limit_mb": 999
		}`,
	})
	if err != nil {
		t.Fatalf("second CompileDNS call failed: %v", err)
	}
	if gotCustom.ConfigText != gotCustomAgain.ConfigText || gotCustom.SHA256 != gotCustomAgain.SHA256 {
		t.Fatalf("CompileDNS output not deterministic:\n%s\nvs\n%s", gotCustom.ConfigText, gotCustomAgain.ConfigText)
	}

	// 4. Syntax-drill passthrough must remain permitted for unbound-checkconf rollback drills
	gotDrill, err := compiler.CompileDNS(ctx, domain.Machine{
		ID:              "m-drill",
		DNSMode:         domain.DNSModeUnboundLocal,
		DNSSettingsJSON: `{"custom_conf": "edgelink-invalid-directive: yes"}`,
	})
	if err != nil {
		t.Fatalf("expected syntax-drill directive passthrough, got %v", err)
	}
	if !strings.Contains(gotDrill.ConfigText, "edgelink-invalid-directive: yes") {
		t.Fatalf("expected drill directive in compiled config:\n%s", gotDrill.ConfigText)
	}

	// 5. Security rejections on CustomConf and invalid JSON
	rejectedPayloads := []struct {
		name string
		raw  string
	}{
		{"non-object array", `["bad"]`},
		{"non-object string", `"bad"`},
		{"negative cache", `{"cache_limit_mb": -1}`},
		{"negative edns", `{"edns_buffer_size": -10}`},
		{"interface 0.0.0.0", `{"custom_conf": "interface: 0.0.0.0"}`},
		{"interface ::0", `{"custom_conf": "interface: ::0"}`},
		{"access-control allow all", `{"custom_conf": "access-control: 0.0.0.0/0 allow"}`},
		{"port override", `{"custom_conf": "port: 5353"}`},
		{"include directive", `{"custom_conf": "include: /etc/passwd"}`},
		{"include-toplevel directive", `{"custom_conf": "include-toplevel: /tmp/evil.conf"}`},
		{"chroot directive", `{"custom_conf": "chroot: \"\""}`},
		{"remote-control section", `{"custom_conf": "remote-control:\ncontrol-enable: yes"}`},
		{"control-enable directive", `{"custom_conf": "control-enable: yes"}`},
		{"username directive", `{"custom_conf": "username: root"}`},
		{"directory directive", `{"custom_conf": "directory: /tmp"}`},
		{"logfile directive", `{"custom_conf": "logfile: /tmp/unbound.log"}`},
		{"pidfile directive", `{"custom_conf": "pidfile: /tmp/unbound.pid"}`},
		{"forward-zone section", `{"custom_conf": "forward-zone:"}`},
		{"nul byte", `{"custom_conf": "num-threads: 2\u0000"}`},
	}
	for _, tc := range rejectedPayloads {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			_, err := compiler.CompileDNS(ctx, domain.Machine{
				ID:              "m-bad",
				DNSMode:         domain.DNSModeUnboundLocal,
				DNSSettingsJSON: tc.raw,
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s (%s), got %v", tc.name, tc.raw, err)
			}
		})
	}

	// 6. knot_local returns deterministic DesiredDNS on 127.0.0.1:53
	gotKnot1, err := compiler.CompileDNS(ctx, domain.Machine{
		ID:      "m-knot",
		DNSMode: domain.DNSModeKnotLocal,
	})
	if err != nil {
		t.Fatalf("CompileDNS(knot_local) failed: %v", err)
	}
	gotKnot2, err := compiler.CompileDNS(ctx, domain.Machine{
		ID:      "m-knot",
		DNSMode: domain.DNSModeKnotLocal,
	})
	if err != nil {
		t.Fatalf("CompileDNS(knot_local second) failed: %v", err)
	}
	if gotKnot1.Mode != string(domain.DNSModeKnotLocal) || gotKnot1.ListenAddr != "127.0.0.1:53" || gotKnot1.ConfigText == "" || len(gotKnot1.SHA256) != 64 {
		t.Fatalf("unexpected knot_local DesiredDNS: %+v", gotKnot1)
	}
	if gotKnot1.ConfigText != gotKnot2.ConfigText || gotKnot1.SHA256 != gotKnot2.SHA256 {
		t.Fatalf("knot_local not deterministic")
	}

	// 7. unsupported dns_mode rejected
	if _, err := compiler.CompileDNS(ctx, domain.Machine{
		ID:      "m-unknown",
		DNSMode: domain.DNSMode("coredns"),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unsupported dns_mode, got %v", err)
	}

	// 8. cancelled context rejected
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := compiler.CompileDNS(cancelledCtx, domain.Machine{
		ID:      "m-cancel",
		DNSMode: domain.DNSModeUnboundLocal,
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestParseDNSSettings_DefaultsBoundsAndErrors(t *testing.T) {
	for _, raw := range []string{"", "   ", "{}"} {
		got, err := compiler.ParseDNSSettings(raw)
		if err != nil {
			t.Fatalf("ParseDNSSettings(%q) failed: %v", raw, err)
		}
		if got.CacheLimitMB != 32 || got.DoIP6 || got.EDNSBufferSize != 1232 ||
			got.QnameMinimisation == nil || !*got.QnameMinimisation ||
			got.Prefetch == nil || !*got.Prefetch {
			t.Fatalf("ParseDNSSettings(%q) unexpected defaults: %+v", raw, got)
		}
	}

	gotMax, err := compiler.ParseDNSSettings(`{"cache_limit_mb":512,"edns_buffer_size":8192}`)
	if err != nil {
		t.Fatalf("ParseDNSSettings upper clamp failed: %v", err)
	}
	if gotMax.CacheLimitMB != 256 || gotMax.EDNSBufferSize != 4096 {
		t.Fatalf("expected upper bounds 256/4096, got %+v", gotMax)
	}

	for _, bad := range []string{`null`, `[]`, `123`, `{}{}`, `{"cache_limit_mb":"bad"}`} {
		if _, err := compiler.ParseDNSSettings(bad); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for %q, got %v", bad, err)
		}
	}
}

func TestCompileDNS_CustomConfHardening(t *testing.T) {
	ctx := context.Background()

	// Safe tuning directives (including quoted values containing ':' or '#' and syntax rollback drill)
	safeDirectives := []string{
		"num-threads: 2\nmsg-cache-slabs: 4\nrrset-cache-slabs: 4\ninfra-cache-slabs: 4\nkey-cache-slabs: 4\nso-reuseport: yes",
		`identity: "edge:1"`,
		`identity: "edge#1" # trailing comment with interface: 0.0.0.0`,
		"num-threads : 2",
		"edgelink-invalid-directive: yes",
	}
	for _, conf := range safeDirectives {
		rawJSON, err := json.Marshal(map[string]string{"custom_conf": conf})
		if err != nil {
			t.Fatalf("marshal failed: %v", err)
		}
		got, err := compiler.CompileDNS(ctx, domain.Machine{
			ID:              "m-safe",
			DNSMode:         domain.DNSModeUnboundLocal,
			DNSSettingsJSON: string(rawJSON),
		})
		if err != nil {
			t.Fatalf("expected safe custom_conf %q to pass, got %v", conf, err)
		}
		if !strings.Contains(got.ConfigText, strings.Split(conf, "\n")[0]) {
			t.Fatalf("expected compiled config to contain %q:\n%s", conf, got.ConfigText)
		}
	}

	// All 9 Challenger PoCs + multi-directive, lexer differential, quote/backslash, and expanded blocklist cases
	rejectedCustomConfs := []struct {
		name string
		conf string
	}{
		// Challenger PoCs 1-9
		{"poc1_multi_directive_interface_acl", "hide-identity: yes interface: 0.0.0.0 access-control: 0.0.0.0/0 allow"},
		{"poc2_multi_directive_include", "hide-identity: yes include: /etc/passwd"},
		{"poc3_multi_directive_forward_zone", `hide-identity: yes forward-zone: name: "." forward-addr: 8.8.8.8`},
		{"poc4_multi_directive_remote_control", "hide-identity: yes remote-control: control-enable: yes"},
		{"poc5_multi_directive_server_escape", "hide-identity: yes server: interface: 0.0.0.0"},
		{"poc6_python_script_exec", "module-config: \"python validator iterator\"\npython-script: /tmp/evil.py"},
		{"poc7_dynlib_file_exec", "module-config: \"dynlib validator iterator\"\ndynlib-file: /tmp/evil.so"},
		{"poc8_tls_service_key_read", "tls-service-key: /etc/shadow"},
		{"poc9_auto_trust_anchor_write", "auto-trust-anchor-file: /tmp/writable.key"},

		// Space/tab-separated colon & mixed case multi-directive smuggling
		{"space_colon_interface", "hide-identity: yes interface : 0.0.0.0"},
		{"tabs_mixed_case_interface", "hide-identity: yes\tINTERFACE\t:\t0.0.0.0"},
		{"multi_directive_both_safe", "num-threads: 2 so-reuseport: yes"},
		{"trailing_section_server", "hide-identity: yes server:"},
		{"trailing_section_ipset", "hide-identity: yes ipset:"},
		{"trailing_section_dnscrypt", "hide-identity: yes dnscrypt:"},
		{"adjacent_quote_smuggling", `identity: "edge"interface: 0.0.0.0`},
		{"single_quote_smuggling", "hide-identity: 'yes interface: 0.0.0.0'"},

		// Quote / backslash / multiline quote escapes
		{"unbalanced_double_quote", `identity: "unclosed`},
		{"unbalanced_single_quote", "identity: 'unclosed"},
		{"multiline_double_quote", "identity: \"edge\ninterface: 0.0.0.0\""},
		{"backslash_quote_escape", `identity: "edge\" interface: 0.0.0.0"`},
		{"trailing_backslash", `num-threads: 2 \`},

		// Malformed / bare / prefix-garbage lines
		{"leading_garbage_before_directive", "yes num-threads: 2"},
		{"bare_nonforbidden_section", "custom-section:"},
		{"no_colon_token", "num-threads 2"},

		// Expanded dangerous blocklist directives
		{"module_config", `module-config: "validator iterator"`},
		{"python_script", "python-script: /tmp/evil.py"},
		{"dynlib_file", "dynlib-file: /tmp/evil.so"},
		{"tls_service_key", "tls-service-key: /etc/ssl/private/key.pem"},
		{"tls_service_pem", "tls-service-pem: /etc/ssl/cert.pem"},
		{"https_key_file", "https-key-file: /etc/ssl/key.pem"},
		{"https_cert_file", "https-cert-file: /etc/ssl/cert.pem"},
		{"tls_cert_bundle", "tls-cert-bundle: /etc/ssl/certs/ca.crt"},
		{"tls_port", "tls-port: 853"},
		{"https_port", "https-port: 443"},
		{"quic_port", "quic-port: 853"},
		{"tls_additional_port", "tls-additional-port: 8853"},
		{"trust_anchor_file", "trust-anchor-file: /tmp/anchor"},
		{"auto_trust_anchor_file", "auto-trust-anchor-file: /tmp/root.key"},
		{"trusted_keys_file", "trusted-keys-file: /tmp/keys"},
		{"trust_anchor", `trust-anchor: ". DS 12345 13 2 DEADBEEF"`},
		{"trust_anchor_signaling", "trust-anchor-signaling: no"},
		{"root_hints", "root-hints: /tmp/root.hints"},
		{"server_key_file", "server-key-file: /etc/unbound/unbound_server.key"},
		{"server_cert_file", "server-cert-file: /etc/unbound/unbound_server.pem"},
		{"control_key_file", "control-key-file: /etc/unbound/unbound_control.key"},
		{"control_cert_file", "control-cert-file: /etc/unbound/unbound_control.pem"},
		{"outgoing_interface", "outgoing-interface: 192.0.2.1"},
		{"ip_transparent", "ip-transparent: yes"},
		{"ip_freebind", "ip-freebind: yes"},
		{"dnscrypt_section", "dnscrypt:"},
		{"dnscrypt_enable", "dnscrypt-enable: yes"},
		{"ipset_section", "ipset:"},
		{"ipset_name_v4", "ipset-name-v4: evil"},
		{"redis_server_host", "redis-server-host: 127.0.0.1"},
		{"redis_server_path", "redis-server-path: /var/run/redis.sock"},
		{"zonefile", "zonefile: /etc/passwd"},
	}

	for _, tc := range rejectedCustomConfs {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			rawJSON, err := json.Marshal(map[string]string{"custom_conf": tc.conf})
			if err != nil {
				t.Fatalf("marshal failed for %s: %v", tc.name, err)
			}
			_, err = compiler.CompileDNS(ctx, domain.Machine{
				ID:              "m-bad-custom",
				DNSMode:         domain.DNSModeUnboundLocal,
				DNSSettingsJSON: string(rawJSON),
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s (%q), got %v", tc.name, tc.conf, err)
			}
		})
	}
}
