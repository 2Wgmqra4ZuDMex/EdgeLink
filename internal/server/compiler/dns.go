package compiler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
)

const (
	defaultDNSCacheLimitMB   = 32
	minDNSCacheLimitMB       = 8
	maxDNSCacheLimitMB       = 256
	defaultDNSEDNSBufferSize = 1232
	minDNSEDNSBufferSize     = 512
	maxDNSEDNSBufferSize     = 4096
	localDNSListenAddr       = "127.0.0.1:53"
)

// DNSSettings configures the managed local recursive DNS resolver for an edge machine.
type DNSSettings struct {
	CacheLimitMB      int    `json:"cache_limit_mb,omitempty"`
	DoIP6             bool   `json:"do_ip6,omitempty"`
	QnameMinimisation *bool  `json:"qname_minimisation,omitempty"`
	Prefetch          *bool  `json:"prefetch,omitempty"`
	EDNSBufferSize    int    `json:"edns_buffer_size,omitempty"`
	CustomConf        string `json:"custom_conf,omitempty"`
}

func boolPtr(v bool) *bool {
	return &v
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// ParseDNSSettings parses, validates, and applies defaults/bounds to Machine.DNSSettingsJSON.
func ParseDNSSettings(raw string) (DNSSettings, error) {
	settings := DNSSettings{
		CacheLimitMB:      defaultDNSCacheLimitMB,
		DoIP6:             false,
		QnameMinimisation: boolPtr(true),
		Prefetch:          boolPtr(true),
		EDNSBufferSize:    defaultDNSEDNSBufferSize,
	}

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return settings, nil
	}

	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return DNSSettings{}, fmt.Errorf("%w: invalid dns_settings_json: %v", domain.ErrInvalidInput, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return DNSSettings{}, fmt.Errorf("%w: trailing data in dns_settings_json", domain.ErrInvalidInput)
	}
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return DNSSettings{}, fmt.Errorf("%w: dns_settings_json must be a JSON object", domain.ErrInvalidInput)
	}

	var parsed DNSSettings
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return DNSSettings{}, fmt.Errorf("%w: invalid dns_settings_json: %v", domain.ErrInvalidInput, err)
	}

	if parsed.CacheLimitMB < 0 {
		return DNSSettings{}, fmt.Errorf("%w: cache_limit_mb must not be negative", domain.ErrInvalidInput)
	}
	if parsed.CacheLimitMB > 0 {
		limit := parsed.CacheLimitMB
		if limit < minDNSCacheLimitMB {
			limit = minDNSCacheLimitMB
		} else if limit > maxDNSCacheLimitMB {
			limit = maxDNSCacheLimitMB
		}
		settings.CacheLimitMB = limit
	}

	if parsed.EDNSBufferSize < 0 {
		return DNSSettings{}, fmt.Errorf("%w: edns_buffer_size must not be negative", domain.ErrInvalidInput)
	}
	if parsed.EDNSBufferSize > 0 {
		buf := parsed.EDNSBufferSize
		if buf < minDNSEDNSBufferSize {
			buf = minDNSEDNSBufferSize
		} else if buf > maxDNSEDNSBufferSize {
			buf = maxDNSEDNSBufferSize
		}
		settings.EDNSBufferSize = buf
	}

	settings.DoIP6 = parsed.DoIP6
	if parsed.QnameMinimisation != nil {
		settings.QnameMinimisation = boolPtr(*parsed.QnameMinimisation)
	}
	if parsed.Prefetch != nil {
		settings.Prefetch = boolPtr(*parsed.Prefetch)
	}
	settings.CustomConf = parsed.CustomConf

	if _, err := validateCustomUnboundConf(settings.CustomConf); err != nil {
		return DNSSettings{}, err
	}

	return settings, nil
}

// CompileDNS compiles the desired local recursive DNS daemon configuration for a machine.
func CompileDNS(ctx context.Context, machine domain.Machine) (*protocol.DesiredDNS, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	settings, err := ParseDNSSettings(machine.DNSSettingsJSON)
	if err != nil {
		return nil, err
	}

	switch machine.DNSMode {
	case "", domain.DNSModeSystem:
		return &protocol.DesiredDNS{
			Mode: string(domain.DNSModeSystem),
		}, nil

	case domain.DNSModeUnboundLocal:
		customLines, err := validateCustomUnboundConf(settings.CustomConf)
		if err != nil {
			return nil, err
		}

		msgCacheMB := settings.CacheLimitMB / 3
		rrsetCacheMB := settings.CacheLimitMB - msgCacheMB
		qnameMin := settings.QnameMinimisation == nil || *settings.QnameMinimisation
		prefetch := settings.Prefetch == nil || *settings.Prefetch

		var b strings.Builder
		b.WriteString("# Managed by EdgeLink - do not edit manually\n")
		b.WriteString("server:\n")
		b.WriteString("  interface: 127.0.0.1\n")
		b.WriteString("  port: 53\n")
		b.WriteString("  access-control: 127.0.0.0/8 allow\n")
		b.WriteString("  access-control: 0.0.0.0/0 refuse\n")
		b.WriteString("  do-ip4: yes\n")
		fmt.Fprintf(&b, "  do-ip6: %s\n", yesNo(settings.DoIP6))
		fmt.Fprintf(&b, "  qname-minimisation: %s\n", yesNo(qnameMin))
		fmt.Fprintf(&b, "  prefetch: %s\n", yesNo(prefetch))
		fmt.Fprintf(&b, "  edns-buffer-size: %d\n", settings.EDNSBufferSize)
		fmt.Fprintf(&b, "  rrset-cache-size: %dm\n", rrsetCacheMB)
		fmt.Fprintf(&b, "  msg-cache-size: %dm\n", msgCacheMB)
		b.WriteString("  hide-identity: yes\n")
		b.WriteString("  hide-version: yes\n")
		b.WriteString("  so-rcvbuf: 0\n")
		for _, line := range customLines {
			fmt.Fprintf(&b, "  %s\n", line)
		}

		configText := b.String()
		sum := sha256.Sum256([]byte(configText))
		return &protocol.DesiredDNS{
			Mode:       string(domain.DNSModeUnboundLocal),
			ListenAddr: localDNSListenAddr,
			ConfigText: configText,
			SHA256:     hex.EncodeToString(sum[:]),
		}, nil

	case domain.DNSModeKnotLocal:
		var b strings.Builder
		b.WriteString("-- Managed by EdgeLink (knot_local driver seam)\n")
		b.WriteString("net.listen('127.0.0.1', 53, { kind = 'dns' })\n")
		fmt.Fprintf(&b, "cache.size = %d * MB\n", settings.CacheLimitMB)

		configText := b.String()
		sum := sha256.Sum256([]byte(configText))
		return &protocol.DesiredDNS{
			Mode:       string(domain.DNSModeKnotLocal),
			ListenAddr: localDNSListenAddr,
			ConfigText: configText,
			SHA256:     hex.EncodeToString(sum[:]),
		}, nil

	default:
		return nil, fmt.Errorf("%w: unsupported dns_mode %q", domain.ErrInvalidInput, machine.DNSMode)
	}
}

func validateCustomUnboundConf(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return nil, fmt.Errorf("%w: unbound custom_conf contains forbidden control character", domain.ErrInvalidInput)
		}
	}

	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	rawLines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(rawLines))

	for _, rawLine := range rawLines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		key := extractUnboundDirectiveKey(trimmed)
		if key == "" {
			return nil, fmt.Errorf("%w: invalid unbound custom_conf line %q", domain.ErrInvalidInput, trimmed)
		}
		if isForbiddenUnboundDirective(key) {
			return nil, fmt.Errorf("%w: forbidden unbound custom_conf directive %q", domain.ErrInvalidInput, key)
		}

		rest := trimmed[len(key):]
		if idx := strings.IndexByte(rest, '#'); idx >= 0 {
			rest = rest[:idx]
		}
		if strings.TrimSpace(rest) == ":" {
			return nil, fmt.Errorf("%w: unbound custom_conf section header %q is not allowed", domain.ErrInvalidInput, key)
		}

		out = append(out, trimmed)
	}
	return out, nil
}

func extractUnboundDirectiveKey(line string) string {
	end := len(line)
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ':', ' ', '\t', '#':
			end = i
			goto done
		}
	}
done:
	return strings.ToLower(line[:end])
}

func isForbiddenUnboundDirective(key string) bool {
	if strings.HasPrefix(key, "access-control-") {
		return true
	}
	switch key {
	case "interface",
		"interface-automatic",
		"port",
		"access-control",
		"include",
		"include-toplevel",
		"chroot",
		"directory",
		"username",
		"logfile",
		"pidfile",
		"remote-control",
		"control-enable",
		"control-interface",
		"control-port",
		"control-use-cert",
		"server",
		"forward-zone",
		"stub-zone",
		"auth-zone",
		"view",
		"python",
		"cachedb",
		"dynlib",
		"dnstap",
		"rpz":
		return true
	default:
		return false
	}
}
