package compiler_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
