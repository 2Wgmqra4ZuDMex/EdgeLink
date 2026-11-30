//go:build e2e

package e2e

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ParseTOTPSecret extracts a clean Base32 secret from either a raw Base32 string
// or an otpauth://totp/... URI.
func ParseTOTPSecret(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty TOTP secret")
	}
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("parse otpauth URI: %w", err)
		}
		sec := strings.TrimSpace(u.Query().Get("secret"))
		if sec == "" {
			return "", fmt.Errorf("otpauth URI missing secret query param: %q", s)
		}
		s = sec
	}
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	return s, nil
}

// GenerateTOTP computes a 6-digit RFC 6238 HMAC-SHA1 TOTP code (30s step).
func GenerateTOTP(secretOrURI string, at time.Time) (string, error) {
	sec, err := ParseTOTPSecret(secretOrURI)
	if err != nil {
		return "", err
	}
	// Pad Base32 to multiple of 8 if unpadded.
	if rem := len(sec) % 8; rem != 0 {
		sec += strings.Repeat("=", 8-rem)
	}
	key, err := base32.StdEncoding.DecodeString(sec)
	if err != nil {
		return "", fmt.Errorf("decode base32 TOTP secret: %w", err)
	}
	counter := uint64(at.Unix() / 30)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0F
	code := (uint32(sum[offset]&0x7F) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000), nil
}

// SubUserinfo holds parsed Subscription-Userinfo header counters.
type SubUserinfo struct {
	Upload   int64
	Download int64
	Total    int64
	Expire   int64
}

// ParseSubUserinfo parses `upload=X; download=Y; total=Z; expire=W`.
func ParseSubUserinfo(headerVal string) (SubUserinfo, error) {
	var out SubUserinfo
	if strings.TrimSpace(headerVal) == "" {
		return out, errors.New("missing Subscription-Userinfo header")
	}
	seen := map[string]bool{}
	parts := strings.Split(headerVal, ";")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, "=", 2)
		if len(kv) != 2 {
			return out, fmt.Errorf("invalid Subscription-Userinfo token %q", p)
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		vStr := strings.TrimSpace(kv[1])
		v, err := strconv.ParseInt(vStr, 10, 64)
		if err != nil {
			return out, fmt.Errorf("invalid integer for %s=%q: %w", k, vStr, err)
		}
		seen[k] = true
		switch k {
		case "upload":
			out.Upload = v
		case "download":
			out.Download = v
		case "total":
			out.Total = v
		case "expire":
			out.Expire = v
		}
	}
	for _, req := range []string{"upload", "download", "total", "expire"} {
		if !seen[req] {
			return out, fmt.Errorf("Subscription-Userinfo missing %q in %q", req, headerVal)
		}
	}
	return out, nil
}

// ClashProxy represents a parsed entry under Clash YAML `proxies:`.
type ClashProxy struct {
	Name              string
	Type              string
	Server            string
	Port              int
	UUID              string
	Password          string
	Flow              string
	TLS               bool
	ServerName        string
	SNI               string
	UDP               bool
	PacketEncoding    string
	ClientFingerprint string
	ALPN              []string
	Obfs              string
	ObfsPassword      string
	RealityPublicKey  string
	RealityShortID    string
	Raw               map[string]any
}

// ParseClashProxiesYAML parses pure-node Clash/Mihomo YAML without third-party yaml libs
// and strictly enforces the pure-node contract (no `rules:`, `route:`, or `rule-providers:`).
func ParseClashProxiesYAML(body string) ([]ClashProxy, error) {
	norm := strings.ReplaceAll(body, "\r\n", "\n")
	lines := strings.Split(norm, "\n")

	foundProxies := false
	inProxies := false
	proxiesDashIndent := -1
	itemKeyIndent := -1
	var rawEntries []map[string]any
	var cur map[string]any
	curNested := ""
	curNestedIndent := -1
	curListKey := ""
	pendingEmptyKey := ""

	resetItemContext := func() {
		curNested = ""
		curNestedIndent = -1
		curListKey = ""
		pendingEmptyKey = ""
	}

	flushCur := func() {
		if cur != nil {
			rawEntries = append(rawEntries, cur)
			cur = nil
			itemKeyIndent = -1
			resetItemContext()
		}
	}

	isForbiddenClashKey := func(k string) bool {
		switch strings.ToLower(unquoteYAML(k)) {
		case "rules", "route", "rule-providers":
			return true
		default:
			return false
		}
	}

	for i, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " "))

		// Reject forbidden routing keys at ANY indentation level (and with optional space before ':'),
		// while never rejecting quoted string values that happen to contain "rules:".
		if k, _, ok := splitYAMLKV(trimmed); ok {
			if isForbiddenClashKey(k) {
				return nil, fmt.Errorf("pure-node violation: found forbidden key %q on line %d", unquoteYAML(k), i+1)
			}
		}

		// Check for any accidental Clash rule lines anywhere.
		upper := strings.ToUpper(trimmed)
		for _, badRule := range []string{"DOMAIN-SUFFIX,", "DOMAIN-KEYWORD,", "GEOIP,", "GEOSITE,", "IP-CIDR,", "MATCH,"} {
			if strings.Contains(upper, badRule) {
				return nil, fmt.Errorf("pure-node violation: found rule line %q", trimmed)
			}
		}

		isDashItem := trimmed == "-" || strings.HasPrefix(trimmed, "- ")

		if indent == 0 && !(inProxies && isDashItem) {
			lower := strings.ToLower(trimmed)
			if k, v, ok := splitYAMLKV(trimmed); ok && strings.EqualFold(unquoteYAML(k), "proxies") {
				if v == "" || v == "[]" {
					foundProxies = true
					inProxies = true
					proxiesDashIndent = -1
					flushCur()
					continue
				}
			}
			if lower == "proxies:" || lower == "proxies: []" {
				foundProxies = true
				inProxies = true
				proxiesDashIndent = -1
				flushCur()
				continue
			}
			flushCur()
			inProxies = false
			proxiesDashIndent = -1
			continue
		}

		if !inProxies {
			continue
		}

		if isDashItem {
			afterDash := ""
			if len(trimmed) > 1 {
				afterDash = strings.TrimSpace(trimmed[1:])
			}
			if k, _, ok := splitYAMLKV(afterDash); ok && isForbiddenClashKey(k) {
				return nil, fmt.Errorf("pure-node violation: found forbidden key %q on line %d", unquoteYAML(k), i+1)
			}

			// Nested sequence item (e.g., `- h3` under `alpn:`) when indented deeper than top-level proxy `-`.
			if cur != nil && proxiesDashIndent >= 0 && indent > proxiesDashIndent {
				if curListKey == "" && pendingEmptyKey != "" {
					curListKey = pendingEmptyKey
					pendingEmptyKey = ""
					cur[curListKey] = []string{}
				}
				if curListKey != "" && !strings.HasPrefix(afterDash, "{") {
					lst, _ := cur[curListKey].([]string)
					lst = append(lst, unquoteYAML(afterDash))
					cur[curListKey] = lst
					continue
				}
			}

			// New proxy item at proxiesDashIndent (0 for yaml.v3 struct/slice, 2 or 4 for indented YAML).
			flushCur()
			if proxiesDashIndent < 0 {
				proxiesDashIndent = indent
			}
			if strings.HasPrefix(afterDash, "{") && strings.HasSuffix(afterDash, "}") {
				m, err := parseInlineYAMLMap(afterDash)
				if err != nil {
					return nil, fmt.Errorf("line %d inline map: %w", i+1, err)
				}
				for mk := range m {
					if isForbiddenClashKey(mk) {
						return nil, fmt.Errorf("pure-node violation: found forbidden key %q on line %d", mk, i+1)
					}
				}
				rawEntries = append(rawEntries, m)
				continue
			}

			cur = map[string]any{}
			if afterDash == "" {
				itemKeyIndent = -1
				continue
			}
			// Column where the first key after "- " starts.
			afterDashOffset := len(rawLine) - len(strings.TrimLeft(rawLine[indent+1:], " "))
			itemKeyIndent = afterDashOffset

			if k, v, ok := splitYAMLKV(afterDash); ok {
				k = unquoteYAML(k)
				if v == "" {
					pendingEmptyKey = k
				} else {
					cur[k] = parseYAMLScalarForKey(k, v)
				}
			}
			continue
		}

		if cur == nil {
			continue
		}

		if itemKeyIndent < 0 {
			itemKeyIndent = indent
		}

		// Lines indented deeper than proxy item keys belong to the active nested map (e.g. reality-opts).
		if indent > itemKeyIndent {
			if curNested == "" && pendingEmptyKey != "" {
				curNested = pendingEmptyKey
				curNestedIndent = indent
				pendingEmptyKey = ""
				cur[curNested] = map[string]any{}
			}
			if curNested != "" && (curNestedIndent < 0 || indent >= curNestedIndent) {
				if k, v, ok := splitYAMLKV(trimmed); ok {
					k = unquoteYAML(k)
					sub, okMap := cur[curNested].(map[string]any)
					if !okMap {
						sub = map[string]any{}
						cur[curNested] = sub
					}
					if v != "" {
						sub[k] = parseYAMLScalarForKey(k, v)
					}
					continue
				}
			}
		}

		// Back at proxy item key indentation (or shallower sibling key): close any nested map/list context.
		resetItemContext()
		if k, v, ok := splitYAMLKV(trimmed); ok {
			k = unquoteYAML(k)
			if v == "" {
				pendingEmptyKey = k
			} else {
				cur[k] = parseYAMLScalarForKey(k, v)
			}
		}
	}
	flushCur()

	if !foundProxies {
		return nil, errors.New("clash YAML missing top-level 'proxies:' key")
	}

	out := make([]ClashProxy, 0, len(rawEntries))
	for _, m := range rawEntries {
		p := ClashProxy{
			Name:              anyToString(m["name"]),
			Type:              strings.ToLower(anyToString(m["type"])),
			Server:            anyToString(m["server"]),
			Port:              anyToInt(m["port"]),
			UUID:              anyToString(m["uuid"]),
			Password:          anyToString(m["password"]),
			Flow:              anyToString(m["flow"]),
			TLS:               anyToBool(m["tls"]),
			ServerName:        anyToString(m["servername"]),
			SNI:               anyToString(m["sni"]),
			UDP:               anyToBool(m["udp"]),
			PacketEncoding:    anyToString(m["packet-encoding"]),
			ClientFingerprint: anyToString(m["client-fingerprint"]),
			Obfs:              anyToString(m["obfs"]),
			ObfsPassword:      anyToString(m["obfs-password"]),
			Raw:               m,
		}
		if alpn, ok := m["alpn"].([]string); ok {
			p.ALPN = alpn
		} else if alpnAny, ok := m["alpn"].([]any); ok {
			for _, item := range alpnAny {
				p.ALPN = append(p.ALPN, anyToString(item))
			}
		}
		if ro, ok := m["reality-opts"].(map[string]any); ok {
			p.RealityPublicKey = anyToString(ro["public-key"])
			p.RealityShortID = anyToString(ro["short-id"])
		}
		out = append(out, p)
	}
	return out, nil
}

func splitYAMLKV(s string) (string, string, bool) {
	var quote byte
	idx := -1
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote && (i == 0 || s[i-1] != '\\') {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			idx = i
			break
		}
	}
	if idx <= 0 {
		// Fallback for compact inline pairs like {a:1} without space after ':'
		var q2 byte
		for i := 0; i < len(s); i++ {
			ch := s[i]
			if q2 != 0 {
				if ch == q2 && (i == 0 || s[i-1] != '\\') {
					q2 = 0
				}
				continue
			}
			if ch == '"' || ch == '\'' {
				q2 = ch
				continue
			}
			if ch == ':' {
				idx = i
				break
			}
		}
	}
	if idx <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(s[:idx])
	v := strings.TrimSpace(s[idx+1:])
	// Strip trailing unquoted comments.
	if len(v) > 0 && v[0] != '"' && v[0] != '\'' {
		if cIdx := strings.Index(v, " #"); cIdx >= 0 {
			v = strings.TrimSpace(v[:cIdx])
		}
	}
	return k, v, true
}

func parseInlineYAMLMap(s string) (map[string]any, error) {
	inner := strings.TrimSpace(s)
	inner = strings.TrimPrefix(inner, "{")
	inner = strings.TrimSuffix(inner, "}")
	res := map[string]any{}
	tokens := splitTopLevelComma(inner)
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		k, v, ok := splitYAMLKV(tok)
		if !ok {
			return nil, fmt.Errorf("invalid inline yaml pair %q", tok)
		}
		k = unquoteYAML(k)
		if strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") {
			sub, err := parseInlineYAMLMap(v)
			if err != nil {
				return nil, err
			}
			res[k] = sub
		} else {
			res[k] = parseYAMLScalarForKey(k, v)
		}
	}
	return res, nil
}

func splitTopLevelComma(s string) []string {
	var parts []string
	var cur strings.Builder
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			cur.WriteByte(ch)
			if ch == quote && (i == 0 || s[i-1] != '\\') {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
			cur.WriteByte(ch)
		case '{', '[':
			depth++
			cur.WriteByte(ch)
		case '}', ']':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(ch)
		case ',':
			if depth == 0 {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteByte(ch)
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func isStringOnlyYAMLKey(key string) bool {
	switch strings.ToLower(unquoteYAML(key)) {
	case "short-id", "public-key", "password", "uuid", "name", "server",
		"servername", "sni", "flow", "packet-encoding", "client-fingerprint",
		"obfs", "obfs-password", "type", "alpn":
		return true
	default:
		return false
	}
}

func parseYAMLScalarForKey(key, v string) any {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		inner := strings.TrimSpace(v[1 : len(v)-1])
		if inner == "" {
			return []string{}
		}
		parts := splitTopLevelComma(inner)
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			out = append(out, unquoteYAML(strings.TrimSpace(p)))
		}
		return out
	}
	if isStringOnlyYAMLKey(key) {
		return unquoteYAML(v)
	}
	switch strings.ToLower(v) {
	case "true":
		return true
	case "false":
		return false
	}
	// Preserve leading zeros (e.g. 01234567) as strings rather than converting via strconv.Atoi.
	if !strings.HasPrefix(v, "\"") && !strings.HasPrefix(v, "'") && !(len(v) > 1 && v[0] == '0') {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return unquoteYAML(v)
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			if u, err := strconv.Unquote(s); err == nil {
				return u
			}
			return s[1 : len(s)-1]
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
		}
	}
	return s
}

func anyToString(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprintf("%v", x)
	}
}

func anyToInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(x)
		return n
	default:
		return 0
	}
}

func anyToBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true")
	default:
		return false
	}
}

// SingBoxOutbound represents a parsed entry in sing-box `{"outbounds": [...]}`.
type SingBoxOutbound struct {
	Type       string         `json:"type"`
	Tag        string         `json:"tag"`
	Server     string         `json:"server"`
	ServerPort int            `json:"server_port"`
	UUID       string         `json:"uuid"`
	Password   string         `json:"password"`
	Flow       string         `json:"flow"`
	TLS        map[string]any `json:"tls"`
	Obfs       map[string]any `json:"obfs"`
}

// ParseSingBoxOutboundsJSON validates a pure-node sing-box subscription JSON payload.
func ParseSingBoxOutboundsJSON(body []byte) ([]SingBoxOutbound, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("unmarshal sing-box subscription json: %w", err)
	}
	if _, hasRoute := raw["route"]; hasRoute {
		return nil, errors.New("pure-node violation: sing-box subscription contains forbidden 'route' key")
	}
	if _, hasRules := raw["rules"]; hasRules {
		return nil, errors.New("pure-node violation: sing-box subscription contains forbidden 'rules' key")
	}
	obRaw, ok := raw["outbounds"]
	if !ok {
		return nil, errors.New("sing-box subscription missing 'outbounds' key")
	}
	var out []SingBoxOutbound
	if err := json.Unmarshal(obRaw, &out); err != nil {
		return nil, fmt.Errorf("unmarshal sing-box outbounds: %w", err)
	}
	return out, nil
}

// ValidateSingBoxOutboundsJSON validates required endpoint, credential, TLS, and protocol-specific fields
// on parsed sing-box subscription outbounds.
func ValidateSingBoxOutboundsJSON(t *testing.T, obs []SingBoxOutbound, expectedCred string) {
	t.Helper()
	for _, ob := range obs {
		if strings.TrimSpace(ob.Tag) == "" {
			t.Errorf("sing-box outbound missing tag: %+v", ob)
		}
		if strings.TrimSpace(ob.Server) == "" {
			t.Errorf("sing-box outbound %q missing server", ob.Tag)
		}
		if ob.ServerPort <= 0 {
			t.Errorf("sing-box outbound %q invalid server_port=%d", ob.Tag, ob.ServerPort)
		}
		if ob.TLS == nil || !anyToBool(ob.TLS["enabled"]) {
			t.Errorf("sing-box outbound %q expected tls.enabled=true, got %+v", ob.Tag, ob.TLS)
		}
		switch strings.ToLower(ob.Type) {
		case "vless":
			if ob.UUID == "" || (expectedCred != "" && ob.UUID != expectedCred) {
				t.Errorf("sing-box vless outbound %q uuid=%q, want %q", ob.Tag, ob.UUID, expectedCred)
			}
			if ob.Flow != "xtls-rprx-vision" {
				t.Errorf("sing-box vless outbound %q flow=%q, want xtls-rprx-vision", ob.Tag, ob.Flow)
			}
			reality, ok := ob.TLS["reality"].(map[string]any)
			if !ok || !anyToBool(reality["enabled"]) || strings.TrimSpace(anyToString(reality["public_key"])) == "" {
				t.Errorf("sing-box vless outbound %q expected tls.reality enabled with non-empty public_key, got %+v", ob.Tag, ob.TLS["reality"])
			}
		case "hysteria2":
			if ob.Password == "" || (expectedCred != "" && ob.Password != expectedCred) {
				t.Errorf("sing-box hysteria2 outbound %q password=%q, want %q", ob.Tag, ob.Password, expectedCred)
			}
			hasH3 := false
			switch alpn := ob.TLS["alpn"].(type) {
			case []any:
				for _, item := range alpn {
					if strings.EqualFold(anyToString(item), "h3") {
						hasH3 = true
					}
				}
			case []string:
				for _, item := range alpn {
					if strings.EqualFold(item, "h3") {
						hasH3 = true
					}
				}
			}
			if !hasH3 {
				t.Errorf("sing-box hysteria2 outbound %q expected tls.alpn containing h3, got %+v", ob.Tag, ob.TLS["alpn"])
			}
		case "trojan":
			if ob.Password == "" || (expectedCred != "" && ob.Password != expectedCred) {
				t.Errorf("sing-box trojan outbound %q password=%q, want %q", ob.Tag, ob.Password, expectedCred)
			}
		default:
			t.Errorf("unexpected sing-box outbound type %q on tag %q", ob.Type, ob.Tag)
		}
	}
}

// ParsedProxyURI represents one line from a decoded Base64 URI list.
type ParsedProxyURI struct {
	Scheme   string
	UserInfo string
	Host     string
	Port     int
	Name     string
	Query    url.Values
	RawURI   string
}

// ParseBase64URIList decodes Base64 URI subscription output and parses each URI.
func ParseBase64URIList(body string) ([]ParsedProxyURI, error) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil, nil
	}
	var decoded []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		decoded, err = enc.DecodeString(trimmed)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("base64 decode subscription body: %w (body=%q)", err, trimmed)
	}

	text := strings.TrimSpace(string(decoded))
	if text == "" {
		return nil, nil
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out []ParsedProxyURI
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		u, err := url.Parse(line)
		if err != nil {
			return nil, fmt.Errorf("parse proxy URI %q: %w", line, err)
		}
		port := 0
		if pStr := u.Port(); pStr != "" {
			port, _ = strconv.Atoi(pStr)
		}
		userInfo := ""
		if u.User != nil {
			userInfo = u.User.Username()
		}
		name, _ := url.PathUnescape(u.Fragment)
		if name == "" {
			name = u.Fragment
		}
		out = append(out, ParsedProxyURI{
			Scheme:   strings.ToLower(u.Scheme),
			UserInfo: userInfo,
			Host:     u.Hostname(),
			Port:     port,
			Name:     name,
			Query:    u.Query(),
			RawURI:   line,
		})
	}
	return out, nil
}

// AssertUniqueRegionPrefixedNames verifies all node names start with [<region>]
// (when region is non-empty) and are 100% unique.
func AssertUniqueRegionPrefixedNames(t *testing.T, names []string, expectedRegion string) {
	t.Helper()
	seen := make(map[string]struct{}, len(names))
	prefix := ""
	if expectedRegion != "" {
		prefix = "[" + strings.ToUpper(expectedRegion) + "]"
	}
	for _, name := range names {
		if prefix != "" && !strings.HasPrefix(name, prefix) {
			t.Fatalf("node name %q missing expected region prefix %q", name, prefix)
		}
		if _, dup := seen[name]; dup {
			t.Fatalf("duplicate node name %q found in subscription list: %v", name, names)
		}
		seen[name] = struct{}{}
	}
}

// ValidateClashProtocolFields checks protocol-specific required fields in Clash YAML.
func ValidateClashProtocolFields(t *testing.T, p ClashProxy) {
	t.Helper()
	switch p.Type {
	case "vless":
		if !p.UDP {
			t.Errorf("clash vless node %q must have udp: true", p.Name)
		}
		if !strings.EqualFold(p.PacketEncoding, "xudp") {
			t.Errorf("clash vless node %q expected packet-encoding: xudp, got %q", p.Name, p.PacketEncoding)
		}
		if p.UUID == "" {
			t.Errorf("clash vless node %q missing uuid", p.Name)
		}
		if p.Flow != "xtls-rprx-vision" {
			t.Errorf("clash vless node %q expected flow xtls-rprx-vision, got %q", p.Name, p.Flow)
		}
		if !p.TLS {
			t.Errorf("clash vless reality node %q must have tls: true", p.Name)
		}
		if p.RealityPublicKey == "" {
			t.Errorf("clash vless reality node %q missing reality-opts.public-key", p.Name)
		}
	case "hysteria2":
		if p.Password == "" {
			t.Errorf("clash hysteria2 node %q missing password", p.Name)
		}
		hasH3 := false
		for _, a := range p.ALPN {
			if strings.EqualFold(a, "h3") {
				hasH3 = true
			}
		}
		if !hasH3 {
			t.Errorf("clash hysteria2 node %q expected alpn containing h3, got %v", p.Name, p.ALPN)
		}
	case "trojan":
		if !p.UDP {
			t.Errorf("clash trojan node %q must have udp: true", p.Name)
		}
		if p.Password == "" {
			t.Errorf("clash trojan node %q missing password", p.Name)
		}
	default:
		t.Errorf("unexpected clash proxy type %q on node %q", p.Type, p.Name)
	}
}

// CompiledConfigExpectation configures assertions for ValidateSingBoxCompiledConfig.
type CompiledConfigExpectation struct {
	ExpectUnboundDNS bool
	MustIncludeCreds []string
	MustExcludeCreds []string
	MinInboundCount  int
}

// ValidateSingBoxCompiledConfig verifies compiled sing-box config JSON emitted in sync.desired_state.
func ValidateSingBoxCompiledConfig(t *testing.T, configJSON []byte, exp CompiledConfigExpectation) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(configJSON, &doc); err != nil {
		t.Fatalf("compiled singbox config is invalid JSON: %v\nraw: %s", err, string(configJSON))
	}

	// Verify experimental.v2ray_api listening on 127.0.0.1:10085 with stats enabled.
	expObj, ok := doc["experimental"].(map[string]any)
	if !ok {
		t.Fatalf("compiled singbox config missing 'experimental' object: %s", string(configJSON))
	}
	v2rayAPI, ok := expObj["v2ray_api"].(map[string]any)
	if !ok {
		t.Fatalf("compiled singbox config missing 'experimental.v2ray_api': %s", string(configJSON))
	}
	if listen := anyToString(v2rayAPI["listen"]); listen != "127.0.0.1:10085" {
		t.Fatalf("experimental.v2ray_api.listen = %q, want 127.0.0.1:10085", listen)
	}
	statsObj, ok := v2rayAPI["stats"].(map[string]any)
	if !ok || !anyToBool(statsObj["enabled"]) {
		t.Fatalf("experimental.v2ray_api.stats.enabled must be true, got %v", v2rayAPI["stats"])
	}

	if exp.ExpectUnboundDNS {
		dnsObj, ok := doc["dns"].(map[string]any)
		if !ok {
			t.Fatalf("expected dns block for dns_mode=unbound_local, got none: %s", string(configJSON))
		}
		dnsBytes, _ := json.Marshal(dnsObj)
		if !strings.Contains(string(dnsBytes), "127.0.0.1") {
			t.Fatalf("expected unbound_local DNS pointing to 127.0.0.1:53, got %s", string(dnsBytes))
		}
	}

	inbounds, _ := doc["inbounds"].([]any)
	if len(inbounds) < exp.MinInboundCount {
		t.Fatalf("compiled singbox inbounds count = %d, want >= %d", len(inbounds), exp.MinInboundCount)
	}

	rawStr := string(configJSON)
	for _, cred := range exp.MustIncludeCreds {
		if cred != "" && !strings.Contains(rawStr, cred) {
			t.Fatalf("compiled singbox config expected to include credential %q, but did not", cred)
		}
	}
	for _, cred := range exp.MustExcludeCreds {
		if cred != "" && strings.Contains(rawStr, cred) {
			t.Fatalf("compiled singbox config expected to EXCLUDE credential %q, but found it", cred)
		}
	}
}
