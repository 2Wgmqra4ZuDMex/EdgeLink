package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/porthop"
	"edgelink/internal/server/hy2"
)

// Format identifies a supported pure-node subscription output format.
type Format string

const (
	FormatAuto    Format = ""
	FormatClash   Format = "clash"
	FormatSingBox Format = "sing-box"
	FormatURI     Format = "uri"
)

// NodeEntry binds a logical subscription Node to its underlying Inbound and
// resolved edge region code.
type NodeEntry struct {
	Node    domain.Node
	Inbound domain.Inbound
	Region  string
}

// RenderRequest encapsulates all inputs needed to render a user's pure-node subscription.
type RenderRequest struct {
	User                domain.User
	MasterKey           []byte
	Token               *domain.SubscriptionToken
	Entries             []NodeEntry
	Format              Format
	UserAgent           string
	ProfileTitle        string
	UpdateIntervalHours int
	Now                 time.Time
}

// RenderResult holds the rendered subscription payload and standardized HTTP headers.
type RenderResult struct {
	Format      Format
	Body        []byte
	ContentType string
	Headers     http.Header
}

// DetectFormat resolves the target subscription format from an explicit format
// query value or falls back to product-token inspection of User-Agent.
// The boolean return value reports whether User-Agent detection was used.
func DetectFormat(explicit string, userAgent string) (Format, bool, error) {
	norm := strings.ToLower(strings.TrimSpace(explicit))
	switch norm {
	case "", "auto":
		return detectFromUserAgent(userAgent), true, nil
	case "clash", "mihomo", "yaml":
		return FormatClash, false, nil
	case "sing-box", "singbox", "json":
		return FormatSingBox, false, nil
	case "uri", "base64", "links", "v2ray":
		return FormatURI, false, nil
	default:
		return "", false, fmt.Errorf("%w: unsupported subscription format %q", domain.ErrInvalidInput, explicit)
	}
}

func detectFromUserAgent(userAgent string) Format {
	product := strings.ToLower(strings.TrimSpace(userAgent))
	if idx := strings.IndexAny(product, "/ "); idx >= 0 {
		product = product[:idx]
	}
	switch {
	case strings.Contains(product, "clash"), product == "mihomo", product == "stash", product == "flclash":
		return FormatClash
	case product == "sing-box", product == "singbox", product == "sfa", product == "sfi", product == "sfm", product == "sft":
		return FormatSingBox
	default:
		return FormatURI
	}
}

// Render enforces user/token eligibility, negotiates format, filters/sorts/names nodes,
// and renders a pure-node subscription in Clash YAML, sing-box JSON, or Base64 URI format.
func Render(req RenderRequest) (*RenderResult, error) {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if err := checkEligibility(req.User, req.Token, now); err != nil {
		return nil, err
	}

	format, usedUA, err := DetectFormat(string(req.Format), req.UserAgent)
	if err != nil {
		return nil, err
	}

	resolved, err := prepareNodes(req.Entries)
	if err != nil {
		return nil, err
	}
	for i := range resolved {
		node := &resolved[i]
		if node.Protocol != domain.ProtocolHysteria2 {
			continue
		}
		node.HY2Password = req.User.UUID
		if node.LineID != "" {
			node.HY2Password, err = hy2.LinePassword(req.MasterKey, req.User.UUID, node.LineID)
			if err != nil {
				return nil, err
			}
		}
	}

	var body []byte
	var contentType string
	switch format {
	case FormatClash:
		body, err = renderClashYAML(resolved, req.User)
		contentType = "text/yaml; charset=utf-8"
	case FormatSingBox:
		body, err = renderSingBoxJSON(resolved, req.User)
		contentType = "application/json; charset=utf-8"
	case FormatURI:
		body = renderBase64URIs(resolved, req.User)
		contentType = "text/plain; charset=utf-8"
	default:
		return nil, fmt.Errorf("%w: unsupported format %q", domain.ErrInvalidInput, format)
	}
	if err != nil {
		return nil, err
	}

	headers := buildHeaders(req, usedUA)
	return &RenderResult{
		Format:      format,
		Body:        body,
		ContentType: contentType,
		Headers:     headers,
	}, nil
}

func checkEligibility(user domain.User, tok *domain.SubscriptionToken, now time.Time) error {
	if tok != nil && tok.RevokedAt != nil {
		return fmt.Errorf("%w: subscription token revoked", domain.ErrForbidden)
	}
	if user.Banned {
		return fmt.Errorf("%w: user banned", domain.ErrForbidden)
	}
	if user.IsPendingPlan() {
		return fmt.Errorf("%w: pending plan assignment", domain.ErrForbidden)
	}
	if user.ExpiredAt != nil && !user.ExpiredAt.After(now) {
		return fmt.Errorf("%w: user expired", domain.ErrForbidden)
	}
	if isTrafficQuotaExhausted(user.TrafficUsedUp, user.TrafficUsedDown, user.TrafficLimitBytes) {
		return fmt.Errorf("%w: traffic quota exhausted", domain.ErrForbidden)
	}
	if !user.IsActive(now) {
		return fmt.Errorf("%w: user inactive", domain.ErrForbidden)
	}
	return nil
}

func isTrafficQuotaExhausted(up, down, limit int64) bool {
	if limit <= 0 {
		return false
	}
	if up < 0 {
		up = 0
	}
	if down < 0 {
		down = 0
	}
	return up >= limit || down >= limit || up >= limit-down
}

type resolvedNode struct {
	LineID         string
	HY2Password    string
	DisplayName    string
	Protocol       domain.InboundProtocol
	Server         string
	ServerForURI   string
	Port           int
	TLSMode        domain.TLSMode
	TLSEnabled     bool
	SNI            string
	Insecure       bool
	ALPN           []string
	Fingerprint    string
	PublicKey      string
	ShortID        string
	Flow           string
	Transport      map[string]any
	TransportType  string
	ObfsType       string
	ObfsPassword   string
	UpMbps         int
	DownMbps       int
	Ports          string
	PortRanges     []porthop.Range
	HopIntervalSec int
}

func prepareNodes(entries []NodeEntry) ([]resolvedNode, error) {
	visible := make([]NodeEntry, 0, len(entries))
	for _, entry := range entries {
		if !entry.Node.Visible || !entry.Inbound.Enabled {
			continue
		}
		visible = append(visible, entry)
	}

	sort.Slice(visible, func(i, j int) bool {
		if visible[i].Node.SortOrder != visible[j].Node.SortOrder {
			return visible[i].Node.SortOrder < visible[j].Node.SortOrder
		}
		if visible[i].Node.Name != visible[j].Node.Name {
			return visible[i].Node.Name < visible[j].Node.Name
		}
		return visible[i].Node.ID < visible[j].Node.ID
	})

	taken := make(map[string]bool, len(visible))
	resolved := make([]resolvedNode, 0, len(visible))

	for _, entry := range visible {
		rn, err := resolveNodeEntry(entry, taken)
		if err != nil {
			return nil, err
		}
		resolved = append(resolved, rn)
	}
	return resolved, nil
}

func resolveNodeEntry(entry NodeEntry, taken map[string]bool) (resolvedNode, error) {
	settings, err := parseJSONObject(entry.Inbound.SettingsJSON)
	if err != nil {
		return resolvedNode{}, fmt.Errorf("%w: inbound %q settings_json: %v", domain.ErrInvalidInput, entry.Inbound.Tag, err)
	}
	extra, err := parseJSONObject(entry.Node.ExtraParamsJSON)
	if err != nil {
		return resolvedNode{}, fmt.Errorf("%w: node %q extra_params_json: %v", domain.ErrInvalidInput, entry.Node.ID, err)
	}
	transport, err := parseJSONObject(entry.Inbound.TransportJSON)
	if err != nil {
		return resolvedNode{}, fmt.Errorf("%w: inbound %q transport_json: %v", domain.ErrInvalidInput, entry.Inbound.Tag, err)
	}

	bareHost := normalizeHost(entry.Node.ServerAddr)
	if bareHost == "" {
		return resolvedNode{}, fmt.Errorf("%w: node %q has empty server_addr", domain.ErrInvalidInput, entry.Node.ID)
	}
	port := entry.Node.ServerPort
	if port <= 0 {
		port = entry.Inbound.ListenPort
	}
	if port < 1 || port > 65535 {
		return resolvedNode{}, fmt.Errorf("%w: node %q has invalid port %d", domain.ErrInvalidInput, entry.Node.ID, port)
	}

	baseName := strings.TrimSpace(entry.Node.Name)
	if baseName == "" {
		baseName = strings.TrimSpace(entry.Inbound.Tag)
	}
	if baseName == "" {
		baseName = bareHost
	}
	region := strings.ToUpper(strings.TrimSpace(entry.Region))
	displayName := baseName
	if region != "" {
		prefix := "[" + region + "]"
		if len(baseName) < len(prefix) || !strings.EqualFold(baseName[:len(prefix)], prefix) {
			displayName = fmt.Sprintf("%s %s", prefix, baseName)
		}
	}
	displayName = uniqueName(displayName, taken)
	taken[displayName] = true

	tlsMode := entry.Inbound.TLSMode
	if tlsMode == "" {
		tlsMode = domain.TLSModeNone
	}
	tlsEnabled := entry.Node.TLSEnabled || tlsMode != domain.TLSModeNone
	if entry.Inbound.Protocol == domain.ProtocolHysteria2 {
		tlsEnabled = true
	}

	realityMap, _ := settings["reality"].(map[string]any)

	sni := strings.TrimSpace(entry.Node.SNI)
	if sni == "" {
		if s, ok := stringVal(settings, "server_name"); ok && strings.TrimSpace(s) != "" {
			sni = strings.TrimSpace(s)
		} else if s, ok := stringVal(realityMap, "server_name"); ok && strings.TrimSpace(s) != "" {
			sni = strings.TrimSpace(s)
		}
	}

	insecure := firstBool(extra, "insecure", "allow_insecure", "skip-cert-verify", "skip_cert_verify") ||
		firstBool(settings, "insecure", "allow_insecure")

	alpn := firstStringSlice(extra, "alpn")
	if len(alpn) == 0 {
		alpn = firstStringSlice(settings, "alpn")
	}
	if entry.Inbound.Protocol == domain.ProtocolHysteria2 && len(alpn) == 0 {
		alpn = []string{"h3"}
	}

	fp := firstString(extra, "client_fingerprint", "client-fingerprint", "fingerprint", "fp")
	if fp == "" {
		fp = firstString(settings, "client_fingerprint", "fingerprint", "fp")
	}
	if fp == "" {
		fp = firstString(realityMap, "fingerprint", "fp")
	}
	if fp == "" && tlsMode == domain.TLSModeReality {
		fp = "chrome"
	}

	pubKey := firstString(extra, "public_key", "pbk")
	if pubKey == "" {
		pubKey = firstString(realityMap, "public_key", "pbk")
	}
	if pubKey == "" {
		pubKey = firstString(settings, "public_key", "pbk")
	}

	shortID := firstString(extra, "short_id", "sid")
	if shortID == "" {
		shortID = firstStringOrFirstElem(realityMap, "short_id", "short_ids", "sid")
	}
	if shortID == "" {
		shortID = firstStringOrFirstElem(settings, "short_id", "short_ids", "sid")
	}

	transportType := strings.ToLower(strings.TrimSpace(firstString(transport, "type")))
	if transportType == "tcp" {
		transportType = ""
	}
	isTCP := transportType == ""

	var resolvedTransport map[string]any
	if transportType != "" {
		resolvedTransport = normalizeClientTransport(transport, transportType, strings.TrimSpace(entry.Node.HostHeader), tlsEnabled, sni)
	}

	flow := ""
	if entry.Inbound.Protocol == domain.ProtocolVLESS && tlsEnabled && isTCP {
		if f := firstString(extra, "flow"); f != "" {
			flow = f
		} else if f := firstString(settings, "flow"); f != "" {
			flow = f
		} else if tlsMode == domain.TLSModeReality {
			flow = "xtls-rprx-vision"
		}
	}

	var obfsType, obfsPass string
	if entry.Inbound.Protocol == domain.ProtocolHysteria2 {
		obfsType, obfsPass, err = resolveObfs(settings, extra, entry.Inbound.Tag)
		if err != nil {
			return resolvedNode{}, err
		}
	}
	upMbps := firstInt(extra, "up_mbps")
	if upMbps == 0 {
		upMbps = firstInt(settings, "up_mbps")
	}
	downMbps := firstInt(extra, "down_mbps")
	if downMbps == 0 {
		downMbps = firstInt(settings, "down_mbps")
	}
	portsSpec := firstString(extra, "port_hopping", "ports", "mport")
	fromPortHoppingKey := firstString(extra, "port_hopping") != ""
	if portsSpec == "" {
		portsSpec = firstString(settings, "port_hopping", "ports", "mport")
		if firstString(settings, "port_hopping") != "" {
			fromPortHoppingKey = true
		}
	}
	var portRanges []porthop.Range
	var ports string
	if entry.Inbound.Protocol == domain.ProtocolHysteria2 && strings.TrimSpace(portsSpec) != "" {
		parsedRanges, parseErr := porthop.Parse(portsSpec)
		if parseErr != nil {
			if fromPortHoppingKey {
				return resolvedNode{}, fmt.Errorf("%w: node %q port_hopping: %v", domain.ErrInvalidInput, entry.Node.ID, parseErr)
			}
			// Preserve legacy unparsed mport strings for URI escaping compatibility.
			ports = strings.TrimSpace(portsSpec)
		} else {
			portRanges = parsedRanges
			ports = porthop.FormatDash(portRanges)
		}
	} else {
		ports = strings.TrimSpace(portsSpec)
	}

	hopIntervalSec, err := resolveHopInterval(extra, settings)
	if err != nil {
		return resolvedNode{}, fmt.Errorf("%w: node %q hop_interval: %v", domain.ErrInvalidInput, entry.Node.ID, err)
	}

	switch entry.Inbound.Protocol {
	case domain.ProtocolVLESS, domain.ProtocolHysteria2, domain.ProtocolTrojan:
	default:
		return resolvedNode{}, fmt.Errorf("%w: unsupported subscription protocol %q", domain.ErrInvalidInput, entry.Inbound.Protocol)
	}

	var lineID string
	if entry.Node.OutboundTag != "" {
		lineID = entry.Node.ID
	}
	return resolvedNode{
		LineID:         lineID,
		DisplayName:    displayName,
		Protocol:       entry.Inbound.Protocol,
		Server:         bareHost,
		ServerForURI:   hostForURI(bareHost),
		Port:           port,
		TLSMode:        tlsMode,
		TLSEnabled:     tlsEnabled,
		SNI:            sni,
		Insecure:       insecure,
		ALPN:           alpn,
		Fingerprint:    fp,
		PublicKey:      pubKey,
		ShortID:        shortID,
		Flow:           flow,
		Transport:      resolvedTransport,
		TransportType:  transportType,
		ObfsType:       obfsType,
		ObfsPassword:   obfsPass,
		UpMbps:         upMbps,
		DownMbps:       downMbps,
		Ports:          ports,
		PortRanges:     portRanges,
		HopIntervalSec: hopIntervalSec,
	}, nil
}

func uniqueName(base string, taken map[string]bool) string {
	if !taken[base] {
		return base
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s-%d", base, i)
		if !taken[candidate] {
			return candidate
		}
	}
}

func normalizeHost(addr string) string {
	h := strings.TrimSpace(addr)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) >= 2 {
		h = h[1 : len(h)-1]
	}
	return strings.TrimSpace(h)
}

func hostForURI(bareHost string) string {
	if strings.Contains(bareHost, ":") {
		return "[" + bareHost + "]"
	}
	return bareHost
}

func normalizeClientTransport(raw map[string]any, transportType, hostHeader string, tlsEnabled bool, sni string) map[string]any {
	out := make(map[string]any, len(raw)+2)
	for k, v := range raw {
		out[k] = v
	}
	out["type"] = transportType

	if transportType != "ws" && transportType != "httpupgrade" {
		return out
	}

	effectiveHost := hostHeader
	if effectiveHost == "" {
		effectiveHost = firstString(out, "host")
	}
	if effectiveHost == "" {
		if headers, ok := out["headers"].(map[string]any); ok {
			for k, v := range headers {
				if strings.EqualFold(k, "Host") {
					switch hv := v.(type) {
					case string:
						if hv != "" {
							effectiveHost = hv
						}
					case []any:
						if len(hv) > 0 {
							if s, ok := hv[0].(string); ok && s != "" {
								effectiveHost = s
							}
						}
					}
					break
				}
			}
		}
	}
	if effectiveHost == "" && tlsEnabled && sni != "" {
		effectiveHost = sni
	}

	if transportType == "httpupgrade" {
		if effectiveHost != "" {
			out["host"] = effectiveHost
		}
		return out
	}

	// WebSocket carries Host under headers["Host"].
	if effectiveHost != "" {
		headers := map[string]any{"Host": effectiveHost}
		if oldHeaders, ok := out["headers"].(map[string]any); ok {
			for k, v := range oldHeaders {
				if !strings.EqualFold(k, "Host") {
					headers[k] = v
				}
			}
		}
		out["headers"] = headers
	}
	return out
}

func resolveObfs(settings, extra map[string]any, tag string) (string, string, error) {
	sType, sPass, sOK, err := parseHysteria2ObfsMap(settings, tag)
	if err != nil {
		return "", "", err
	}
	eType, ePass, eOK, err := parseHysteria2ObfsMap(extra, tag)
	if err != nil {
		return "", "", err
	}
	if eOK {
		return eType, ePass, nil
	}
	if sOK {
		return sType, sPass, nil
	}
	return "", "", nil
}

func parseHysteria2ObfsMap(src map[string]any, tag string) (string, string, bool, error) {
	if len(src) == 0 {
		return "", "", false, nil
	}
	if rawObfs, exists := src["obfs"]; exists && rawObfs != nil {
		if obfsStr, ok := rawObfs.(string); ok {
			obfsType := strings.TrimSpace(obfsStr)
			obfsPass, _ := stringVal(src, "obfs_password")
			if obfsType == "" && obfsPass == "" {
				return "", "", false, nil
			}
			if obfsType == "" {
				obfsType = "salamander"
			}
			if obfsType != "salamander" {
				return "", "", false, fmt.Errorf("%w: hysteria2 inbound %q unsupported obfs type %q", domain.ErrInvalidInput, tag, obfsType)
			}
			if obfsPass == "" {
				return "", "", false, fmt.Errorf("%w: hysteria2 inbound %q obfs requires non-empty password", domain.ErrInvalidInput, tag)
			}
			return obfsType, obfsPass, true, nil
		}
		obfsMap, ok := rawObfs.(map[string]any)
		if !ok {
			return "", "", false, fmt.Errorf("%w: hysteria2 inbound %q obfs must be an object", domain.ErrInvalidInput, tag)
		}
		obfsType, _ := stringVal(obfsMap, "type")
		obfsPass, _ := stringVal(obfsMap, "password")
		obfsType = strings.TrimSpace(obfsType)
		if obfsType == "" && obfsPass == "" {
			return "", "", false, nil
		}
		if obfsType == "" {
			obfsType = "salamander"
		}
		if obfsType != "salamander" {
			return "", "", false, fmt.Errorf("%w: hysteria2 inbound %q unsupported obfs type %q", domain.ErrInvalidInput, tag, obfsType)
		}
		if obfsPass == "" {
			return "", "", false, fmt.Errorf("%w: hysteria2 inbound %q obfs requires non-empty password", domain.ErrInvalidInput, tag)
		}
		return obfsType, obfsPass, true, nil
	}

	obfsType, hasType := stringVal(src, "obfs_type")
	obfsPass, hasPass := stringVal(src, "obfs_password")
	if !hasType && !hasPass {
		return "", "", false, nil
	}
	obfsType = strings.TrimSpace(obfsType)
	if obfsType == "" && obfsPass == "" {
		return "", "", false, nil
	}
	if obfsType == "" {
		obfsType = "salamander"
	}
	if obfsType != "salamander" {
		return "", "", false, fmt.Errorf("%w: hysteria2 inbound %q unsupported obfs type %q", domain.ErrInvalidInput, tag, obfsType)
	}
	if obfsPass == "" {
		return "", "", false, fmt.Errorf("%w: hysteria2 inbound %q obfs requires non-empty password", domain.ErrInvalidInput, tag)
	}
	return obfsType, obfsPass, true, nil
}

// --- Format 1: Clash / Mihomo YAML (Pure proxies: only) ---

func renderClashYAML(nodes []resolvedNode, user domain.User) ([]byte, error) {
	proxies := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		p := buildClashProxy(n, user)
		proxies = append(proxies, p)
	}
	doc := map[string]any{
		"proxies": proxies,
	}
	return yaml.Marshal(doc)
}

func buildClashProxy(n resolvedNode, user domain.User) map[string]any {
	p := map[string]any{
		"name":   n.DisplayName,
		"type":   string(n.Protocol),
		"server": n.Server,
		"port":   n.Port,
	}

	switch n.Protocol {
	case domain.ProtocolVLESS:
		p["uuid"] = user.UUID
		p["udp"] = true
		p["packet-encoding"] = "xudp"
		if n.Flow != "" {
			p["flow"] = n.Flow
		}
		if n.TLSEnabled {
			p["tls"] = true
			if n.SNI != "" {
				p["servername"] = n.SNI
			}
			if n.Insecure {
				p["skip-cert-verify"] = true
			}
			if len(n.ALPN) > 0 {
				p["alpn"] = n.ALPN
			}
			if n.Fingerprint != "" {
				p["client-fingerprint"] = n.Fingerprint
			}
			if n.TLSMode == domain.TLSModeReality {
				realityOpts := map[string]any{
					"public-key": n.PublicKey,
				}
				if n.ShortID != "" {
					realityOpts["short-id"] = n.ShortID
				}
				p["reality-opts"] = realityOpts
			}
		}
		attachClashTransport(p, n)

	case domain.ProtocolHysteria2:
		p["password"] = n.HY2Password
		p["alpn"] = n.ALPN
		if n.SNI != "" {
			p["sni"] = n.SNI
		}
		if n.Insecure {
			p["skip-cert-verify"] = true
		}
		if n.ObfsType != "" && n.ObfsPassword != "" {
			p["obfs"] = n.ObfsType
			p["obfs-password"] = n.ObfsPassword
		}
		if n.UpMbps > 0 {
			p["up"] = n.UpMbps
		}
		if n.DownMbps > 0 {
			p["down"] = n.DownMbps
		}
		if n.Ports != "" {
			p["ports"] = n.Ports
		}
		if n.HopIntervalSec > 0 {
			p["hop-interval"] = n.HopIntervalSec
		}

	case domain.ProtocolTrojan:
		p["password"] = user.UUID
		p["udp"] = true
		if n.TLSEnabled {
			if n.SNI != "" {
				p["sni"] = n.SNI
			}
			if n.Insecure {
				p["skip-cert-verify"] = true
			}
			if len(n.ALPN) > 0 {
				p["alpn"] = n.ALPN
			}
			if n.Fingerprint != "" {
				p["client-fingerprint"] = n.Fingerprint
			}
			if n.TLSMode == domain.TLSModeReality {
				realityOpts := map[string]any{
					"public-key": n.PublicKey,
				}
				if n.ShortID != "" {
					realityOpts["short-id"] = n.ShortID
				}
				p["reality-opts"] = realityOpts
			}
		}
		attachClashTransport(p, n)
	}

	return p
}

func attachClashTransport(p map[string]any, n resolvedNode) {
	if n.TransportType == "" {
		if n.Protocol == domain.ProtocolVLESS {
			p["network"] = "tcp"
		}
		return
	}

	switch n.TransportType {
	case "ws", "httpupgrade":
		p["network"] = "ws"
		wsOpts := map[string]any{}
		if path := firstString(n.Transport, "path"); path != "" {
			wsOpts["path"] = path
		}
		headers := map[string]any{}
		if rawHeaders, ok := n.Transport["headers"].(map[string]any); ok {
			for k, v := range rawHeaders {
				key := k
				if strings.EqualFold(k, "Host") {
					key = "Host"
				}
				if arr, ok := v.([]any); ok && len(arr) > 0 {
					headers[key] = arr[0]
				} else {
					headers[key] = v
				}
			}
		}
		if _, hasHost := headers["Host"]; !hasHost {
			if host := firstString(n.Transport, "host"); host != "" {
				headers["Host"] = host
			}
		}
		if len(headers) > 0 {
			wsOpts["headers"] = headers
		}
		if ed := firstString(n.Transport, "early_data_header_name"); ed != "" {
			wsOpts["early-data-header-name"] = ed
		}
		if maxED := firstInt(n.Transport, "max_early_data"); maxED > 0 {
			wsOpts["max-early-data"] = maxED
		}
		if n.TransportType == "httpupgrade" {
			wsOpts["v2ray-http-upgrade"] = true
		}
		p["ws-opts"] = wsOpts

	case "grpc":
		p["network"] = "grpc"
		grpcOpts := map[string]any{}
		if svc := firstString(n.Transport, "service_name"); svc != "" {
			grpcOpts["grpc-service-name"] = svc
		}
		p["grpc-opts"] = grpcOpts

	case "http":
		if n.TLSEnabled {
			h2Opts := map[string]any{}
			if path := firstStringOrFirstElem(n.Transport, "path"); path != "" {
				h2Opts["path"] = path
			}
			if hosts := firstStringSlice(n.Transport, "host"); len(hosts) > 0 {
				h2Opts["host"] = hosts
			}
			p["network"] = "h2"
			p["h2-opts"] = h2Opts
		} else {
			httpOpts := map[string]any{}
			if paths := firstStringSlice(n.Transport, "path"); len(paths) > 0 {
				httpOpts["path"] = paths
			}
			headers := map[string]any{}
			if rawHeaders, ok := n.Transport["headers"].(map[string]any); ok {
				for k, v := range rawHeaders {
					key := k
					if strings.EqualFold(k, "Host") {
						key = "Host"
					}
					if vals := firstStringSlice(map[string]any{k: v}, k); len(vals) > 0 {
						headers[key] = vals
					}
				}
			}
			if _, hasHost := headers["Host"]; !hasHost {
				if hosts := firstStringSlice(n.Transport, "host"); len(hosts) > 0 {
					headers["Host"] = hosts
				}
			}
			if len(headers) > 0 {
				httpOpts["headers"] = headers
			}
			p["network"] = "http"
			p["http-opts"] = httpOpts
		}
	}
}

// --- Format 2: sing-box JSON (Pure {"outbounds": [...]} only) ---

func renderSingBoxJSON(nodes []resolvedNode, user domain.User) ([]byte, error) {
	outbounds := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		out := buildSingBoxOutbound(n, user)
		outbounds = append(outbounds, out)
	}
	doc := map[string]any{
		"outbounds": outbounds,
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return []byte(strings.TrimSuffix(buf.String(), "\n")), nil
}

func buildSingBoxOutbound(n resolvedNode, user domain.User) map[string]any {
	out := map[string]any{
		"type":        string(n.Protocol),
		"tag":         n.DisplayName,
		"server":      n.Server,
		"server_port": n.Port,
	}

	switch n.Protocol {
	case domain.ProtocolVLESS:
		out["uuid"] = user.UUID
		out["packet_encoding"] = "xudp"
		if n.Flow != "" {
			out["flow"] = n.Flow
		}
		if tlsObj := buildSingBoxTLS(n); tlsObj != nil {
			out["tls"] = tlsObj
		}
		if n.Transport != nil {
			out["transport"] = n.Transport
		}

	case domain.ProtocolHysteria2:
		out["password"] = n.HY2Password
		if len(n.PortRanges) > 0 {
			delete(out, "server_port")
			out["server_ports"] = porthop.FormatSingBox(n.PortRanges)
			if n.HopIntervalSec > 0 {
				out["hop_interval"] = fmt.Sprintf("%ds", n.HopIntervalSec)
			}
		}
		if n.UpMbps > 0 {
			out["up_mbps"] = n.UpMbps
		}
		if n.DownMbps > 0 {
			out["down_mbps"] = n.DownMbps
		}
		if n.ObfsType != "" && n.ObfsPassword != "" {
			out["obfs"] = map[string]any{
				"type":     n.ObfsType,
				"password": n.ObfsPassword,
			}
		}
		tlsObj := map[string]any{
			"enabled": true,
			"alpn":    n.ALPN,
		}
		if n.SNI != "" {
			tlsObj["server_name"] = n.SNI
		}
		if n.Insecure {
			tlsObj["insecure"] = true
		}
		out["tls"] = tlsObj

	case domain.ProtocolTrojan:
		out["password"] = user.UUID
		if tlsObj := buildSingBoxTLS(n); tlsObj != nil {
			out["tls"] = tlsObj
		}
		if n.Transport != nil {
			out["transport"] = n.Transport
		}
	}

	return out
}

func buildSingBoxTLS(n resolvedNode) map[string]any {
	if !n.TLSEnabled {
		return nil
	}
	tlsObj := map[string]any{
		"enabled": true,
	}
	if n.SNI != "" {
		tlsObj["server_name"] = n.SNI
	}
	if len(n.ALPN) > 0 {
		tlsObj["alpn"] = n.ALPN
	}
	if n.Insecure {
		tlsObj["insecure"] = true
	}
	if n.Fingerprint != "" {
		tlsObj["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": n.Fingerprint,
		}
	}
	if n.TLSMode == domain.TLSModeReality {
		realityObj := map[string]any{
			"enabled":    true,
			"public_key": n.PublicKey,
			"short_id":   n.ShortID,
		}
		tlsObj["reality"] = realityObj
	}
	return tlsObj
}

// --- Format 3: Base64 URI List ---

type linkParam struct {
	Key   string
	Value string
}

func renderBase64URIs(nodes []resolvedNode, user domain.User) []byte {
	if len(nodes) == 0 {
		return []byte("")
	}
	uris := make([]string, 0, len(nodes))
	for _, n := range nodes {
		uris = append(uris, buildNodeURI(n, user))
	}
	raw := strings.Join(uris, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(raw))
	return []byte(encoded)
}

func buildNodeURI(n resolvedNode, user domain.User) string {
	var params []linkParam

	switch n.Protocol {
	case domain.ProtocolVLESS:
		netType := n.TransportType
		if netType == "" {
			netType = "tcp"
		}
		params = append(params, linkParam{"type", netType})
		params = append(params, linkParam{"encryption", "none"})
		appendTransportURIParams(&params, n)
		appendTLSURIParams(&params, n, "allowInsecure")
		if n.Flow != "" {
			params = append(params, linkParam{"flow", n.Flow})
		}
		return formatShareURL("vless", url.User(user.UUID), n.ServerForURI, n.Port, params, n.DisplayName)

	case domain.ProtocolHysteria2:
		if n.SNI != "" {
			params = append(params, linkParam{"sni", n.SNI})
		}
		if len(n.ALPN) > 0 {
			params = append(params, linkParam{"alpn", strings.Join(n.ALPN, ",")})
		}
		if n.Insecure {
			params = append(params, linkParam{"insecure", "1"})
		}
		if n.ObfsType != "" && n.ObfsPassword != "" {
			params = append(params, linkParam{"obfs", n.ObfsType})
			params = append(params, linkParam{"obfs-password", n.ObfsPassword})
		}
		if n.Ports != "" {
			params = append(params, linkParam{"mport", n.Ports})
		}
		return formatShareURL("hysteria2", url.User(n.HY2Password), n.ServerForURI, n.Port, params, n.DisplayName)

	case domain.ProtocolTrojan:
		netType := n.TransportType
		if netType == "" {
			netType = "tcp"
		}
		params = append(params, linkParam{"type", netType})
		appendTransportURIParams(&params, n)
		appendTLSURIParams(&params, n, "allowInsecure")
		return formatShareURL("trojan", url.User(user.UUID), n.ServerForURI, n.Port, params, n.DisplayName)
	}

	return ""
}

func appendTransportURIParams(params *[]linkParam, n resolvedNode) {
	if n.TransportType == "" || n.Transport == nil {
		return
	}
	switch n.TransportType {
	case "ws":
		if path := firstString(n.Transport, "path"); path != "" {
			if maxED := firstInt(n.Transport, "max_early_data"); maxED > 0 {
				if edName := firstString(n.Transport, "early_data_header_name"); edName == "Sec-WebSocket-Protocol" {
					sep := "?"
					if strings.Contains(path, "?") {
						sep = "&"
					}
					path = fmt.Sprintf("%s%sed=%d", path, sep, maxED)
				}
			}
			*params = append(*params, linkParam{"path", path})
		}
		if host := extractTransportHost(n.Transport); host != "" {
			*params = append(*params, linkParam{"host", host})
		}
	case "httpupgrade":
		if path := firstString(n.Transport, "path"); path != "" {
			*params = append(*params, linkParam{"path", path})
		}
		if host := extractTransportHost(n.Transport); host != "" {
			*params = append(*params, linkParam{"host", host})
		}
	case "grpc":
		if svc := firstString(n.Transport, "service_name"); svc != "" {
			*params = append(*params, linkParam{"serviceName", svc})
		}
	case "http":
		if path := firstStringOrFirstElem(n.Transport, "path"); path != "" {
			*params = append(*params, linkParam{"path", path})
		}
		if hosts := firstStringSlice(n.Transport, "host"); len(hosts) > 0 {
			*params = append(*params, linkParam{"host", strings.Join(hosts, ",")})
		}
	}
}

func extractTransportHost(transport map[string]any) string {
	if host := firstString(transport, "host"); host != "" {
		return host
	}
	if headers, ok := transport["headers"].(map[string]any); ok {
		for k, v := range headers {
			if strings.EqualFold(k, "Host") {
				switch hv := v.(type) {
				case string:
					return hv
				case []any:
					if len(hv) > 0 {
						if s, ok := hv[0].(string); ok {
							return s
						}
					}
				}
			}
		}
	}
	return ""
}

func appendTLSURIParams(params *[]linkParam, n resolvedNode, insecureKey string) {
	if !n.TLSEnabled {
		*params = append(*params, linkParam{"security", "none"})
		return
	}
	if n.TLSMode == domain.TLSModeReality {
		*params = append(*params, linkParam{"security", "reality"})
		if n.PublicKey != "" {
			*params = append(*params, linkParam{"pbk", n.PublicKey})
		}
		if n.ShortID != "" {
			*params = append(*params, linkParam{"sid", n.ShortID})
		}
	} else {
		*params = append(*params, linkParam{"security", "tls"})
		if n.Insecure {
			*params = append(*params, linkParam{insecureKey, "1"})
		}
	}
	if n.Fingerprint != "" {
		*params = append(*params, linkParam{"fp", n.Fingerprint})
	}
	if n.SNI != "" {
		*params = append(*params, linkParam{"sni", n.SNI})
	}
	if len(n.ALPN) > 0 {
		*params = append(*params, linkParam{"alpn", strings.Join(n.ALPN, ",")})
	}
}

func formatShareURL(scheme string, user *url.Userinfo, hostForURI string, port int, params []linkParam, fragment string) string {
	u := url.URL{
		Scheme:   scheme,
		User:     user,
		Host:     fmt.Sprintf("%s:%d", hostForURI, port),
		Fragment: fragment,
	}
	if len(params) > 0 {
		q := make([]string, 0, len(params))
		for _, p := range params {
			switch p.Key {
			case "alpn", "mport":
				escaped := strings.ReplaceAll(url.QueryEscape(p.Value), "%2C", ",")
				q = append(q, fmt.Sprintf("%s=%s", p.Key, escaped))
			default:
				q = append(q, fmt.Sprintf("%s=%s", p.Key, url.QueryEscape(p.Value)))
			}
		}
		u.RawQuery = strings.Join(q, "&")
	}
	return u.String()
}

// --- Subscription HTTP Headers ---

func buildHeaders(req RenderRequest, usedUA bool) http.Header {
	h := make(http.Header)

	var expireUnix int64
	if req.User.ExpiredAt != nil {
		expireUnix = req.User.ExpiredAt.Unix()
	}
	h.Set("Subscription-Userinfo", fmt.Sprintf(
		"upload=%d; download=%d; total=%d; expire=%d",
		req.User.TrafficUsedUp,
		req.User.TrafficUsedDown,
		req.User.TrafficLimitBytes,
		expireUnix,
	))

	interval := req.UpdateIntervalHours
	if interval <= 0 {
		interval = 24
	}
	h.Set("Profile-Update-Interval", strconv.Itoa(interval))

	title := sanitizeTitle(req.ProfileTitle)
	h.Set("Profile-Title", title)
	h.Set("Content-Disposition", contentDispositionHeader(title))
	h.Set("Vary", "User-Agent")

	return h
}

func sanitizeTitle(raw string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw)
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return "EdgeLink"
	}
	return cleaned
}

func contentDispositionHeader(title string) string {
	filename := strings.TrimSpace(title)
	if filename == "" {
		filename = "EdgeLink"
	}
	return fmt.Sprintf("attachment; filename=\"%s\"; filename*=UTF-8''%s",
		asciiSafeFilename(filename),
		rfc5987Encode(filename),
	)
}

func asciiSafeFilename(filename string) string {
	var b strings.Builder
	for _, r := range filename {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('_')
		case r >= 0x20 && r <= 0x7e:
			b.WriteRune(r)
		}
	}
	fallback := strings.TrimSpace(b.String())
	if fallback == "" {
		return "subscription"
	}
	return fallback
}

func rfc5987Encode(filename string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for _, ch := range []byte(filename) {
		if isRFC5987AttrChar(ch) {
			b.WriteByte(ch)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[ch>>4])
		b.WriteByte(hexDigits[ch&0x0f])
	}
	return b.String()
}

func isRFC5987AttrChar(b byte) bool {
	if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '!', '#', '$', '&', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

// --- JSON Helpers ---

func parseJSONObject(raw string) (map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()

	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("trailing data in JSON object")
	}
	if val == nil {
		return map[string]any{}, nil
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object")
	}
	return obj, nil
}

func stringVal(m map[string]any, key string) (string, bool) {
	if m == nil {
		return "", false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := stringVal(m, k); ok && s != "" {
			return s
		}
	}
	return ""
}

func firstStringOrFirstElem(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if m == nil {
			continue
		}
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			if x != "" {
				return x
			}
		case []any:
			if len(x) > 0 {
				if s, ok := x[0].(string); ok && s != "" {
					return s
				}
			}
		case []string:
			if len(x) > 0 && x[0] != "" {
				return x[0]
			}
		}
	}
	return ""
}

func firstStringSlice(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		if m == nil {
			continue
		}
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case []string:
			if len(x) > 0 {
				out := make([]string, len(x))
				copy(out, x)
				return out
			}
		case []any:
			out := make([]string, 0, len(x))
			for _, item := range x {
				if s, ok := item.(string); ok && s != "" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				return out
			}
		case string:
			if x != "" {
				return []string{x}
			}
		}
	}
	return nil
}

func firstBool(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if m == nil {
			continue
		}
		if b, ok := m[k].(bool); ok && b {
			return true
		}
	}
	return false
}

func firstInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if m == nil {
			continue
		}
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch n := v.(type) {
		case json.Number:
			if i, err := strconv.Atoi(n.String()); err == nil {
				return i
			}
		case int:
			return n
		case int64:
			return int(n)
		case float64:
			return int(n)
		}
	}
	return 0
}

func resolveHopInterval(extra, settings map[string]any) (int, error) {
	for _, src := range []map[string]any{extra, settings} {
		if len(src) == 0 {
			continue
		}
		for _, key := range []string{"hop_interval", "hop-interval"} {
			if raw, exists := src[key]; exists && raw != nil {
				if s, ok := raw.(string); ok && strings.TrimSpace(s) == "" {
					continue
				}
				return porthop.ParseHopIntervalSec(raw)
			}
		}
	}
	return 0, nil
}
