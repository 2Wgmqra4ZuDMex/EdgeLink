package compiler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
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

const maxCustomUnboundConfBytes = 16 * 1024

type unboundValueValidator func(val string) error

var allowedUnboundDirectives = map[string]unboundValueValidator{
	// Threading & cache slab partitioning
	"num-threads":       validateUnboundIntRange(1, 64),
	"msg-cache-slabs":   validateUnboundPowerOfTwo(1, 64),
	"rrset-cache-slabs": validateUnboundPowerOfTwo(1, 64),
	"infra-cache-slabs": validateUnboundPowerOfTwo(1, 64),
	"key-cache-slabs":   validateUnboundPowerOfTwo(1, 64),

	// Socket / queue / logging tuning (excluding EdgeLink-managed so-rcvbuf)
	"so-reuseport":             validateUnboundYesNo,
	"so-sndbuf":                validateUnboundSizeBytes(0, 16*1024*1024),
	"verbosity":                validateUnboundIntRange(0, 5),
	"minimal-responses":        validateUnboundYesNo,
	"num-queries-per-thread":   validateUnboundIntRange(1, 4096),
	"jostle-timeout":           validateUnboundIntRange(50, 5000),
	"unwanted-reply-threshold": validateUnboundIntRange(0, 100000000),

	// Cache TTL & serve-expired tuning (excluding EdgeLink-managed cache sizes, prefetch, qname-minimisation, edns-buffer-size)
	"prefetch-key":                 validateUnboundYesNo,
	"serve-expired":                validateUnboundYesNo,
	"serve-expired-ttl":            validateUnboundIntRange(0, 604800),
	"serve-expired-ttl-reset":      validateUnboundYesNo,
	"serve-expired-reply-ttl":      validateUnboundIntRange(0, 3600),
	"serve-expired-client-timeout": validateUnboundIntRange(0, 10000),
	"cache-min-ttl":                validateUnboundIntRange(0, 86400),
	"cache-max-ttl":                validateUnboundIntRange(60, 604800),
	"cache-max-negative-ttl":       validateUnboundIntRange(0, 86400),
	"infra-host-ttl":               validateUnboundIntRange(60, 86400),

	// DNSSEC / protocol hardening toggles
	"harden-glue":            validateUnboundYesNo,
	"harden-dnssec-stripped": validateUnboundYesNo,
	"harden-below-nxdomain":  validateUnboundYesNo,
	"harden-referral-path":   validateUnboundYesNo,
	"harden-algo-downgrade":  validateUnboundYesNo,
	"harden-short-bufsize":   validateUnboundYesNo,
	"harden-large-queries":   validateUnboundYesNo,
	"use-caps-for-id":        validateUnboundYesNo,
	"aggressive-nsec":        validateUnboundYesNo,
	"val-clean-additional":   validateUnboundYesNo,

	// Intentional syntax-error drill directive for agent unbound-checkconf rollback verification
	"edgelink-invalid-directive": validateUnboundYesNo,
}

func validateCustomUnboundConf(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > maxCustomUnboundConfBytes {
		return nil, fmt.Errorf("%w: unbound custom_conf exceeds maximum size of %d bytes", domain.ErrInvalidInput, maxCustomUnboundConfBytes)
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if (b < 0x20 && b != '\n' && b != '\r' && b != '\t') || b >= 0x7f {
			return nil, fmt.Errorf("%w: unbound custom_conf must contain only printable ASCII characters and standard whitespace", domain.ErrInvalidInput)
		}
	}

	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	rawLines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(rawLines))

	for _, rawLine := range rawLines {
		trimmed := strings.Trim(rawLine, " \t")
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}

		codePart := trimmed
		if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
			if idx == 0 || (trimmed[idx-1] != ' ' && trimmed[idx-1] != '\t') {
				return nil, fmt.Errorf("%w: unquoted '#' in unbound custom_conf must be preceded by whitespace", domain.ErrInvalidInput)
			}
			codePart = strings.TrimRight(trimmed[:idx], " \t")
		}

		if strings.ContainsAny(codePart, "\"'\\") {
			return nil, fmt.Errorf("%w: quotes and backslashes are not allowed in unbound custom_conf", domain.ErrInvalidInput)
		}

		colonIdx := strings.IndexByte(codePart, ':')
		if colonIdx <= 0 {
			return nil, fmt.Errorf("%w: invalid unbound custom_conf line %q", domain.ErrInvalidInput, trimmed)
		}

		key := strings.ToLower(strings.TrimRight(codePart[:colonIdx], " \t"))
		if !isValidUnboundAllowlistKey(key) {
			return nil, fmt.Errorf("%w: invalid unbound custom_conf directive name %q", domain.ErrInvalidInput, key)
		}

		val := strings.Trim(codePart[colonIdx+1:], " \t")
		if val == "" {
			return nil, fmt.Errorf("%w: unbound custom_conf section header or empty value is not allowed for %q", domain.ErrInvalidInput, key)
		}
		if strings.ContainsAny(val, " \t:") {
			return nil, fmt.Errorf("%w: unbound custom_conf value for %q must be a single scalar token", domain.ErrInvalidInput, key)
		}

		validator, ok := allowedUnboundDirectives[key]
		if !ok {
			return nil, fmt.Errorf("%w: unbound custom_conf directive %q is not in the safe-tuning allowlist", domain.ErrInvalidInput, key)
		}
		if err := validator(val); err != nil {
			return nil, err
		}

		out = append(out, trimmed)
	}
	return out, nil
}

func isValidUnboundAllowlistKey(key string) bool {
	if len(key) == 0 {
		return false
	}
	if key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for i := 1; i < len(key); i++ {
		c := key[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func validateUnboundYesNo(val string) error {
	if val != "yes" && val != "no" {
		return fmt.Errorf("%w: unbound boolean value %q must be yes or no", domain.ErrInvalidInput, val)
	}
	return nil
}

func validateUnboundIntRange(minVal, maxVal int) unboundValueValidator {
	return func(val string) error {
		if val == "" {
			return fmt.Errorf("%w: empty integer value in unbound custom_conf", domain.ErrInvalidInput)
		}
		for i := 0; i < len(val); i++ {
			if val[i] < '0' || val[i] > '9' {
				return fmt.Errorf("%w: invalid integer value %q in unbound custom_conf", domain.ErrInvalidInput, val)
			}
		}
		n, err := strconv.Atoi(val)
		if err != nil || n < minVal || n > maxVal {
			return fmt.Errorf("%w: integer value %q out of range [%d, %d] in unbound custom_conf", domain.ErrInvalidInput, val, minVal, maxVal)
		}
		return nil
	}
}

func validateUnboundPowerOfTwo(minVal, maxVal int) unboundValueValidator {
	rangeCheck := validateUnboundIntRange(minVal, maxVal)
	return func(val string) error {
		if err := rangeCheck(val); err != nil {
			return err
		}
		n, err := strconv.Atoi(val)
		if err != nil || n <= 0 || (n&(n-1)) != 0 {
			return fmt.Errorf("%w: value %q must be a power of two in [%d, %d]", domain.ErrInvalidInput, val, minVal, maxVal)
		}
		return nil
	}
}

func validateUnboundSizeBytes(minBytes, maxBytes int64) unboundValueValidator {
	return func(val string) error {
		if val == "" {
			return fmt.Errorf("%w: empty size value in unbound custom_conf", domain.ErrInvalidInput)
		}
		numPart := val
		var multiplier int64 = 1
		last := val[len(val)-1]
		switch last {
		case 'k', 'K':
			multiplier = 1024
			numPart = val[:len(val)-1]
		case 'm', 'M':
			multiplier = 1024 * 1024
			numPart = val[:len(val)-1]
		}
		if numPart == "" {
			return fmt.Errorf("%w: invalid size value %q in unbound custom_conf", domain.ErrInvalidInput, val)
		}
		for i := 0; i < len(numPart); i++ {
			if numPart[i] < '0' || numPart[i] > '9' {
				return fmt.Errorf("%w: invalid size value %q in unbound custom_conf", domain.ErrInvalidInput, val)
			}
		}
		base, err := strconv.ParseInt(numPart, 10, 64)
		if err != nil || base < 0 || base > maxBytes/multiplier {
			return fmt.Errorf("%w: size value %q out of range [%d, %d] bytes", domain.ErrInvalidInput, val, minBytes, maxBytes)
		}
		total := base * multiplier
		if total < minBytes || total > maxBytes {
			return fmt.Errorf("%w: size value %q out of range [%d, %d] bytes", domain.ErrInvalidInput, val, minBytes, maxBytes)
		}
		return nil
	}
}
