package compiler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/server/hy2"
)

const defaultV2RayAPIListen = "127.0.0.1:10085"

// CertPaths identifies the filesystem paths where a certificate and private key
// are deployed on an edge machine.
type CertPaths struct {
	CertPath string
	KeyPath  string
}

// InboundInput pairs a machine's Inbound definition with the active users
// authorized to connect to that inbound.
type InboundInput struct {
	Inbound  domain.Inbound
	Users    []domain.User
	HY2Lines []HY2LineInput
}

// CompileInput contains the complete desired proxy topology for a single edge machine.
type CompileInput struct {
	Machine             domain.Machine
	Inbounds            []InboundInput
	Outbounds           []domain.Outbound
	RouteRules          []domain.RouteRule
	CertPaths           map[string]CertPaths
	DecryptKey          []byte
	RuleSetURLs         map[string]string
	SyntheticInbounds   []map[string]any
	SyntheticOutbounds  []map[string]any
	SyntheticEndpoints  []map[string]any
	SyntheticRouteRules []map[string]any
	Now                 time.Time
}

// CompiledConfig holds the deterministic canonical sing-box JSON configuration
// and its lowercase 64-character SHA-256 hex digest.
type CompiledConfig struct {
	ConfigJSON []byte
	SHA256     string
}

// Option configures a Compiler instance.
type Option func(*Compiler)

// WithDecryptKey configures a default 32-byte AES-256-GCM key used to decrypt
// encrypted inbound secrets (such as Reality private_key_enc).
func WithDecryptKey(key []byte) Option {
	return func(c *Compiler) {
		if len(key) > 0 {
			cp := make([]byte, len(key))
			copy(cp, key)
			c.decryptKey = cp
		}
	}
}

// Compiler transforms EdgeLink machine topology models into canonical sing-box JSON.
type Compiler struct {
	mu         sync.RWMutex
	adapters   map[domain.InboundProtocol]ProtocolAdapter
	decryptKey []byte
}

// NewCompiler creates a Compiler pre-registered with the Phase 1 protocol adapters
// (VLESS, Hysteria2, and Trojan).
func NewCompiler(opts ...Option) *Compiler {
	c := &Compiler{
		adapters: make(map[domain.InboundProtocol]ProtocolAdapter),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	_ = c.Register(domain.ProtocolVLESS, vlessAdapter{})
	_ = c.Register(domain.ProtocolHysteria2, hysteria2Adapter{})
	_ = c.Register(domain.ProtocolTrojan, trojanAdapter{})
	return c
}

// DecryptKey returns a defensive copy of the configured default decryption key.
func (c *Compiler) DecryptKey() []byte {
	if len(c.decryptKey) == 0 {
		return nil
	}
	cp := make([]byte, len(c.decryptKey))
	copy(cp, c.decryptKey)
	return cp
}

// Register registers or replaces a ProtocolAdapter for the given InboundProtocol.
func (c *Compiler) Register(protocol domain.InboundProtocol, adapter ProtocolAdapter) error {
	if protocol == "" {
		return fmt.Errorf("%w: protocol must not be empty", domain.ErrInvalidInput)
	}
	if adapter == nil {
		return fmt.Errorf("%w: protocol adapter must not be nil", domain.ErrInvalidInput)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.adapters[protocol] = adapter
	return nil
}

// Compile compiles input into a canonical deterministic sing-box configuration JSON
// and computes its lowercase SHA-256 hex digest.
func (c *Compiler) Compile(ctx context.Context, input CompileInput) (*CompiledConfig, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	now := input.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	decryptKey := c.decryptKey
	if len(input.DecryptKey) > 0 {
		decryptKey = input.DecryptKey
	}

	bctx := BuildContext{
		Machine:    input.Machine,
		CertPaths:  input.CertPaths,
		DecryptKey: decryptKey,
	}

	// 1. Filter, deduplicate, and deterministically sort enabled inbounds.
	enabledInbounds := make([]InboundInput, 0, len(input.Inbounds))
	seenInboundTags := make(map[string]struct{}, len(input.Inbounds))
	for _, item := range input.Inbounds {
		if !item.Inbound.Enabled {
			continue
		}
		tag := strings.TrimSpace(item.Inbound.Tag)
		if tag == "" {
			return nil, fmt.Errorf("%w: enabled inbound %q has empty tag", domain.ErrInvalidInput, item.Inbound.ID)
		}
		if _, dup := seenInboundTags[tag]; dup {
			return nil, fmt.Errorf("%w: duplicate enabled inbound tag %q", domain.ErrConflict, tag)
		}
		seenInboundTags[tag] = struct{}{}
		item.Inbound.Tag = tag
		enabledInbounds = append(enabledInbounds, item)
	}
	sort.Slice(enabledInbounds, func(i, j int) bool {
		if enabledInbounds[i].Inbound.Tag != enabledInbounds[j].Inbound.Tag {
			return enabledInbounds[i].Inbound.Tag < enabledInbounds[j].Inbound.Tag
		}
		return enabledInbounds[i].Inbound.ID < enabledInbounds[j].Inbound.ID
	})

	// 2. Compile each inbound via its registered ProtocolAdapter and gather stats alignment.
	compiledInbounds := make([]map[string]any, 0, len(enabledInbounds))
	inboundTags := make([]string, 0, len(enabledInbounds))
	statsUserSet := make(map[string]struct{})
	var lineRoutes []hy2LineRoute

	for _, item := range enabledInbounds {
		adapter, ok := c.getAdapter(item.Inbound.Protocol)
		if !ok {
			return nil, fmt.Errorf("%w: unsupported inbound protocol %q", domain.ErrInvalidInput, item.Inbound.Protocol)
		}

		activeUsers := filterAndSortUsers(item.Users, now)
		inboundContext := bctx
		if len(item.HY2Lines) > 0 {
			inboundContext.hy2LineUsers = []relayUserEntry{}
			for _, line := range item.HY2Lines {
				route := hy2LineRoute{inbound: item.Inbound.Tag, outbound: line.Node.OutboundTag}
				for _, u := range filterAndSortUsers(line.Users, now) {
					name, err := hy2LineStatsName(item.Inbound.Tag, line.Node.ID, u.UUID)
					if err != nil {
						return nil, err
					}
					password, err := hy2.LinePassword(decryptKey, u.UUID, line.Node.ID)
					if err != nil {
						return nil, err
					}
					inboundContext.hy2LineUsers = append(inboundContext.hy2LineUsers, relayUserEntry{Name: name, Credential: password})
					statsUserSet[name] = struct{}{}
					route.users = append(route.users, name)
				}
				// An empty auth_user filter would match other users on this inbound.
				if len(route.users) > 0 {
					lineRoutes = append(lineRoutes, route)
				}
			}
		} else {
			for _, u := range activeUsers {
				statsUserSet[ScopedStatsUserName(item.Inbound.Tag, u.UUID)] = struct{}{}
			}
		}

		compiled, err := adapter.BuildInbound(ctx, item.Inbound, activeUsers, inboundContext)
		if err != nil {
			return nil, err
		}
		compiledInbounds = append(compiledInbounds, compiled)
		inboundTags = append(inboundTags, item.Inbound.Tag)
	}

	sort.Strings(inboundTags)
	statsUsers := make([]string, 0, len(statsUserSet))
	for scopedUser := range statsUserSet {
		statsUsers = append(statsUsers, scopedUser)
	}
	sort.Strings(statsUsers)

	for _, synIn := range input.SyntheticInbounds {
		tag, _ := synIn["tag"].(string)
		tag = strings.TrimSpace(tag)
		if tag == "" {
			return nil, fmt.Errorf("%w: synthetic inbound has empty tag", domain.ErrInvalidInput)
		}
		if _, dup := seenInboundTags[tag]; dup {
			return nil, fmt.Errorf("%w: duplicate enabled inbound tag %q", domain.ErrConflict, tag)
		}
		seenInboundTags[tag] = struct{}{}
		cloned := cloneJSONMap(synIn)
		cloned["tag"] = tag
		compiledInbounds = append(compiledInbounds, cloned)
	}

	// 3. Build DNS section based on machine DNSMode.
	dnsBlock, dnsFinalTag, err := buildDNSConfig(input.Machine.DNSMode)
	if err != nil {
		return nil, err
	}

	// 4. Filter, validate, and deterministically compile outbounds and endpoints.
	compiledOutbounds, compiledEndpoints, seenTags, routableTags, rejectTags, directTags, err := buildOutboundsAndEndpoints(input.Outbounds)
	if err != nil {
		return nil, err
	}

	for _, synOut := range input.SyntheticOutbounds {
		tag, _ := synOut["tag"].(string)
		tag = strings.TrimSpace(tag)
		if tag == "" {
			return nil, fmt.Errorf("%w: synthetic outbound has empty tag", domain.ErrInvalidInput)
		}
		if _, dup := seenTags[tag]; dup {
			return nil, fmt.Errorf("%w: duplicate enabled outbound tag %q", domain.ErrConflict, tag)
		}
		seenTags[tag] = struct{}{}
		routableTags[tag] = struct{}{}
		if typ, _ := synOut["type"].(string); strings.EqualFold(strings.TrimSpace(typ), string(domain.OutboundTypeDirect)) {
			directTags[tag] = struct{}{}
		}
		cloned := cloneJSONMap(synOut)
		cloned["tag"] = tag
		compiledOutbounds = append(compiledOutbounds, cloned)
	}

	for _, synEP := range input.SyntheticEndpoints {
		tag, _ := synEP["tag"].(string)
		tag = strings.TrimSpace(tag)
		if tag == "" {
			return nil, fmt.Errorf("%w: synthetic endpoint has empty tag", domain.ErrInvalidInput)
		}
		if _, dup := seenTags[tag]; dup {
			return nil, fmt.Errorf("%w: duplicate enabled endpoint tag %q", domain.ErrConflict, tag)
		}
		seenTags[tag] = struct{}{}
		routableTags[tag] = struct{}{}
		cloned := cloneJSONMap(synEP)
		cloned["tag"] = tag
		compiledEndpoints = append(compiledEndpoints, cloned)
	}

	// 5. Build route rules starting with sniff and optional sing-box 1.14 rule_set synthesis.
	syntheticRoutes := input.SyntheticRouteRules
	if len(lineRoutes) > 0 {
		builtinTag := "direct"
		if slices.ContainsFunc(lineRoutes, func(line hy2LineRoute) bool { return line.outbound == domain.HY2BuiltinDirect }) &&
			slices.ContainsFunc(input.Outbounds, func(out domain.Outbound) bool { return out.Enabled && out.Tag == "direct" }) {
			// The saved outbound owns the plain tag. Give the built-in outbound a
			// separate tag so an explicit built-in choice still dials directly.
			builtinTag = "hy2-builtin-direct"
			for suffix := 2; ; suffix++ {
				if _, exists := seenTags[builtinTag]; !exists {
					break
				}
				builtinTag = fmt.Sprintf("hy2-builtin-direct-%d", suffix)
			}
			compiledOutbounds = append(compiledOutbounds, map[string]any{"type": "direct", "tag": builtinTag})
			routableTags[builtinTag] = struct{}{}
		}
		syntheticRoutes = append(compileHY2LineRules(lineRoutes, input.Outbounds, routableTags, builtinTag), syntheticRoutes...)
	}
	routeBlock, hasRemoteRuleSets, err := buildRouteConfig(input.RouteRules, syntheticRoutes, routableTags, rejectTags, directTags, dnsFinalTag, input.RuleSetURLs)
	if err != nil {
		return nil, err
	}

	// 6. Assemble top-level sing-box document.
	root := map[string]any{
		"log": map[string]any{
			"level":     "info",
			"timestamp": true,
		},
		"dns":       dnsBlock,
		"inbounds":  compiledInbounds,
		"outbounds": compiledOutbounds,
		"route":     routeBlock,
		"experimental": map[string]any{
			"v2ray_api": map[string]any{
				"listen": defaultV2RayAPIListen,
				"stats": map[string]any{
					"enabled":  true,
					"inbounds": inboundTags,
					"users":    statsUsers,
				},
			},
		},
	}
	if hasRemoteRuleSets {
		root["http_clients"] = []map[string]any{
			{
				"tag": "default",
			},
		}
	}
	if len(compiledEndpoints) > 0 {
		root["endpoints"] = compiledEndpoints
	}

	canonicalBytes, err := marshalCanonicalJSON(root)
	if err != nil {
		return nil, fmt.Errorf("compiler: marshal canonical JSON: %w", err)
	}
	sum := sha256.Sum256(canonicalBytes)
	return &CompiledConfig{
		ConfigJSON: canonicalBytes,
		SHA256:     hex.EncodeToString(sum[:]),
	}, nil
}

func (c *Compiler) getAdapter(protocol domain.InboundProtocol) (ProtocolAdapter, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	a, ok := c.adapters[protocol]
	return a, ok
}

func filterAndSortUsers(users []domain.User, now time.Time) []domain.User {
	if len(users) == 0 {
		return []domain.User{}
	}
	seenUUID := make(map[string]struct{}, len(users))
	active := make([]domain.User, 0, len(users))
	for _, u := range users {
		if u.UUID == "" || !u.IsActive(now) || isTrafficQuotaExhausted(u.TrafficUsedUp, u.TrafficUsedDown, u.TrafficLimitBytes) {
			continue
		}
		if _, dup := seenUUID[u.UUID]; dup {
			continue
		}
		seenUUID[u.UUID] = struct{}{}
		active = append(active, u)
	}
	sort.Slice(active, func(i, j int) bool {
		if active[i].UUID != active[j].UUID {
			return active[i].UUID < active[j].UUID
		}
		return active[i].ID < active[j].ID
	})
	return active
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

func buildDNSConfig(mode domain.DNSMode) (map[string]any, string, error) {
	switch mode {
	case domain.DNSModeUnboundLocal:
		return map[string]any{
			"servers": []map[string]any{
				{
					"tag":         "unbound-local",
					"type":        "udp",
					"server":      "127.0.0.1",
					"server_port": 53,
				},
			},
			"rules": []any{},
			"final": "unbound-local",
		}, "unbound-local", nil
	case domain.DNSModeKnotLocal:
		return map[string]any{
			"servers": []map[string]any{
				{
					"tag":         "knot-local",
					"type":        "udp",
					"server":      "127.0.0.1",
					"server_port": 53,
				},
			},
			"rules": []any{},
			"final": "knot-local",
		}, "knot-local", nil
	case domain.DNSModeSystem, "":
		return map[string]any{
			"servers": []map[string]any{
				{
					"tag":  "local",
					"type": "local",
				},
			},
			"rules": []any{},
			"final": "local",
		}, "local", nil
	default:
		return nil, "", fmt.Errorf("%w: unsupported dns_mode %q", domain.ErrInvalidInput, mode)
	}
}

func buildOutboundsAndEndpoints(outbounds []domain.Outbound) ([]map[string]any, []map[string]any, map[string]struct{}, map[string]struct{}, map[string]struct{}, map[string]struct{}, error) {
	enabled := make([]domain.Outbound, 0, len(outbounds))
	tagByID := make(map[string]string, len(outbounds))
	typeByID := make(map[string]domain.OutboundType, len(outbounds))
	seenTags := make(map[string]struct{}, len(outbounds)+1)
	routableTags := make(map[string]struct{}, len(outbounds)+1)
	rejectTags := make(map[string]struct{}, 4)
	directTags := make(map[string]struct{}, 2)

	for _, out := range outbounds {
		if !out.Enabled {
			continue
		}
		if !out.Type.Valid() {
			return nil, nil, nil, nil, nil, nil, fmt.Errorf("%w: outbound %q has unsupported type %q", domain.ErrInvalidInput, out.Tag, out.Type)
		}
		tag := strings.TrimSpace(out.Tag)
		if tag == "" {
			return nil, nil, nil, nil, nil, nil, fmt.Errorf("%w: enabled outbound %q has empty tag", domain.ErrInvalidInput, out.ID)
		}
		if _, dup := seenTags[tag]; dup {
			return nil, nil, nil, nil, nil, nil, fmt.Errorf("%w: duplicate enabled outbound tag %q", domain.ErrConflict, tag)
		}
		seenTags[tag] = struct{}{}
		out.Tag = tag
		if out.ID != "" {
			tagByID[out.ID] = tag
			typeByID[out.ID] = out.Type
		}
		if out.Type == domain.OutboundTypeBlock {
			rejectTags[tag] = struct{}{}
		} else {
			routableTags[tag] = struct{}{}
		}
		enabled = append(enabled, out)
	}

	sort.Slice(enabled, func(i, j int) bool {
		if enabled[i].Tag != enabled[j].Tag {
			return enabled[i].Tag < enabled[j].Tag
		}
		return enabled[i].ID < enabled[j].ID
	})

	compiledOutbounds := make([]map[string]any, 0, len(enabled)+1)
	compiledEndpoints := make([]map[string]any, 0)

	if _, hasDirect := seenTags["direct"]; !hasDirect {
		compiledOutbounds = append(compiledOutbounds, map[string]any{
			"type": "direct",
			"tag":  "direct",
		})
		seenTags["direct"] = struct{}{}
		routableTags["direct"] = struct{}{}
		directTags["direct"] = struct{}{}
	} else if _, directIsRoutable := routableTags["direct"]; !directIsRoutable {
		return nil, nil, nil, nil, nil, nil, fmt.Errorf("%w: outbound tag \"direct\" cannot have type %q", domain.ErrInvalidInput, domain.OutboundTypeBlock)
	}

	for _, builtinReject := range []string{"block", "reject"} {
		if _, shadowed := routableTags[builtinReject]; !shadowed {
			rejectTags[builtinReject] = struct{}{}
		}
	}

	detourByID := make(map[string]string, len(enabled))
	groupMembersByTag := make(map[string][]string)
	for _, out := range enabled {
		if out.Type == domain.OutboundTypeBlock {
			// sing-box 1.13+ removed legacy "block" outbounds; route rules targeting
			// its tag are compiled to {"action": "reject"} instead.
			continue
		}

		settings, err := parseJSONObject(out.SettingsJSON, "settings_json")
		if err != nil {
			return nil, nil, nil, nil, nil, nil, fmt.Errorf("%w: outbound %q: %v", domain.ErrInvalidInput, out.Tag, err)
		}
		if rawDetour, hasDetour := settings["detour"]; hasDetour && rawDetour != nil {
			if d, ok := rawDetour.(string); !ok || strings.TrimSpace(d) != "" {
				return nil, nil, nil, nil, nil, nil, fmt.Errorf("%w: outbound %q cannot specify settings_json.detour; use detour_outbound_id", domain.ErrInvalidInput, out.Tag)
			}
		}

		obj := make(map[string]any, len(settings)+3)
		for k, v := range settings {
			obj[k] = v
		}
		delete(obj, "detour")
		obj["type"] = string(out.Type)
		obj["tag"] = out.Tag

		if out.DetourOutboundID != nil && strings.TrimSpace(*out.DetourOutboundID) != "" {
			if out.Type == domain.OutboundTypeSelector || out.Type == domain.OutboundTypeURLTest {
				return nil, nil, nil, nil, nil, nil, fmt.Errorf("%w: %s outbound %q cannot set detour_outbound_id", domain.ErrInvalidInput, out.Type, out.Tag)
			}
			detourID := strings.TrimSpace(*out.DetourOutboundID)
			targetTag, ok := tagByID[detourID]
			if !ok {
				return nil, nil, nil, nil, nil, nil, fmt.Errorf("%w: outbound %q detour target %q not found or disabled", domain.ErrInvalidInput, out.Tag, detourID)
			}
			targetType := typeByID[detourID]
			if targetType == domain.OutboundTypeBlock || targetType == domain.OutboundTypeSelector || targetType == domain.OutboundTypeURLTest {
				return nil, nil, nil, nil, nil, nil, fmt.Errorf("%w: outbound %q cannot detour through %s outbound %q", domain.ErrInvalidInput, out.Tag, targetType, targetTag)
			}
			if targetTag == out.Tag {
				return nil, nil, nil, nil, nil, nil, fmt.Errorf("%w: outbound %q cannot detour to itself", domain.ErrInvalidInput, out.Tag)
			}
			if out.ID != "" {
				detourByID[out.ID] = detourID
			}
			obj["detour"] = targetTag
		} else if out.Type == domain.OutboundTypeDirect && !hasDirectOverride(settings) {
			directTags[out.Tag] = struct{}{}
		}

		if out.Type == domain.OutboundTypeSelector || out.Type == domain.OutboundTypeURLTest {
			members, err := ValidateGroupOutboundSettings(out.Tag, settings, routableTags)
			if err != nil {
				return nil, nil, nil, nil, nil, nil, err
			}
			obj["outbounds"] = members
			groupMembersByTag[out.Tag] = members
		}

		if out.Type == domain.OutboundTypeWireGuard {
			compiledEndpoints = append(compiledEndpoints, normalizeWireGuardEndpoint(obj))
			continue
		}
		compiledOutbounds = append(compiledOutbounds, obj)
	}

	if err := validateDetourDAG(detourByID, tagByID); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if err := ValidateGroupDAG(groupMembersByTag); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	return compiledOutbounds, compiledEndpoints, seenTags, routableTags, rejectTags, directTags, nil
}

// ScopedStatsUserName formats the per-inbound sing-box user identifier so
// v2ray_api stats preserve exact inbound attribution across multi-inbound machines.
func ScopedStatsUserName(inboundTag, userUUID string) string {
	return inboundTag + "::" + userUUID
}

func hasDirectOverride(settings map[string]any) bool {
	if settings == nil {
		return false
	}
	if rawDetour, ok := settings["detour"]; ok && rawDetour != nil {
		if d, ok := rawDetour.(string); !ok || strings.TrimSpace(d) != "" {
			return true
		}
	}
	if addr, ok := stringVal(settings, "override_address"); ok && strings.TrimSpace(addr) != "" {
		return true
	}
	if port, hasPort, err := intVal(settings, "override_port"); err == nil && hasPort && port > 0 {
		return true
	}
	return false
}

// ValidateGroupOutboundSettings validates selector/urltest settings.outbounds[] and default.
func ValidateGroupOutboundSettings(tag string, settings map[string]any, knownTags map[string]struct{}) ([]string, error) {
	if settings == nil {
		return nil, fmt.Errorf("%w: group outbound %q requires non-empty outbounds list", domain.ErrInvalidInput, tag)
	}
	rawMembers, hasMembers := settings["outbounds"]
	if !hasMembers || rawMembers == nil {
		return nil, fmt.Errorf("%w: group outbound %q requires non-empty outbounds list", domain.ErrInvalidInput, tag)
	}
	var members []string
	switch v := rawMembers.(type) {
	case []string:
		members = make([]string, 0, len(v))
		for _, item := range v {
			m := strings.TrimSpace(item)
			if m == "" {
				return nil, fmt.Errorf("%w: group outbound %q outbounds must not contain empty tags", domain.ErrInvalidInput, tag)
			}
			members = append(members, m)
		}
	case []any:
		members = make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			m := strings.TrimSpace(s)
			if !ok || m == "" {
				return nil, fmt.Errorf("%w: group outbound %q outbounds must contain non-empty strings", domain.ErrInvalidInput, tag)
			}
			members = append(members, m)
		}
	default:
		return nil, fmt.Errorf("%w: group outbound %q outbounds must be a string array", domain.ErrInvalidInput, tag)
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("%w: group outbound %q requires non-empty outbounds list", domain.ErrInvalidInput, tag)
	}

	memberSet := make(map[string]struct{}, len(members))
	for _, m := range members {
		if m == tag {
			return nil, fmt.Errorf("%w: group outbound %q cannot reference itself", domain.ErrInvalidInput, tag)
		}
		if _, ok := knownTags[m]; !ok && m != "direct" {
			return nil, fmt.Errorf("%w: group outbound %q references unknown or disabled outbound %q", domain.ErrInvalidInput, tag, m)
		}
		memberSet[m] = struct{}{}
	}

	if rawDef, hasDef := settings["default"]; hasDef && rawDef != nil {
		defStr, ok := rawDef.(string)
		if !ok {
			return nil, fmt.Errorf("%w: group outbound %q default must be a string", domain.ErrInvalidInput, tag)
		}
		if def := strings.TrimSpace(defStr); def != "" {
			if _, ok := memberSet[def]; !ok {
				return nil, fmt.Errorf("%w: group outbound %q default %q must be listed in outbounds", domain.ErrInvalidInput, tag, def)
			}
		}
	}
	return members, nil
}

// ValidateGroupDAG rejects self-references and cycles across selector/urltest outbound groups.
func ValidateGroupDAG(groupMembersByTag map[string][]string) error {
	if len(groupMembersByTag) == 0 {
		return nil
	}
	tags := make([]string, 0, len(groupMembersByTag))
	for tag := range groupMembersByTag {
		tags = append(tags, tag)
	}
	sort.Strings(tags)

	state := make(map[string]uint8, len(groupMembersByTag)) // 0=unvisited, 1=visiting, 2=done
	var visit func(tag string) error
	visit = func(tag string) error {
		switch state[tag] {
		case 2:
			return nil
		case 1:
			return fmt.Errorf("%w: outbound group cycle detected involving %q", domain.ErrInvalidInput, tag)
		}
		members, isGroup := groupMembersByTag[tag]
		if !isGroup {
			state[tag] = 2
			return nil
		}
		state[tag] = 1
		for _, m := range members {
			if err := visit(m); err != nil {
				return err
			}
		}
		state[tag] = 2
		return nil
	}
	for _, tag := range tags {
		if err := visit(tag); err != nil {
			return err
		}
	}
	return nil
}

func validateDetourDAG(detourByID, tagByID map[string]string) error {
	if len(detourByID) == 0 {
		return nil
	}
	ids := make([]string, 0, len(detourByID))
	for id := range detourByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	state := make(map[string]uint8, len(detourByID)) // 0=unvisited, 1=visiting, 2=done
	for _, start := range ids {
		if state[start] == 2 {
			continue
		}
		var path []string
		curr := start
		for curr != "" {
			switch state[curr] {
			case 2:
				curr = ""
			case 1:
				return fmt.Errorf("%w: outbound detour cycle detected involving %q", domain.ErrInvalidInput, tagByID[curr])
			default:
				state[curr] = 1
				path = append(path, curr)
				curr = detourByID[curr]
			}
		}
		for _, id := range path {
			state[id] = 2
		}
	}
	return nil
}

func normalizeWireGuardEndpoint(obj map[string]any) map[string]any {
	if _, hasAddr := obj["address"]; !hasAddr || obj["address"] == nil {
		if v, ok := obj["local_address"]; ok && v != nil {
			obj["address"] = v
		}
	}
	if _, hasSystem := obj["system"]; !hasSystem || obj["system"] == nil {
		if v, ok := obj["system_interface"]; ok && v != nil {
			obj["system"] = v
		}
	}
	if _, hasName := obj["name"]; !hasName || obj["name"] == nil {
		if v, ok := obj["interface_name"]; ok && v != nil {
			obj["name"] = v
		}
	}

	topReserved, hasTopReserved := obj["reserved"]
	var normalizedPeers []map[string]any
	if rawPeers, exists := obj["peers"]; exists && rawPeers != nil {
		switch ps := rawPeers.(type) {
		case []any:
			for _, item := range ps {
				if pm, ok := item.(map[string]any); ok {
					normalizedPeers = append(normalizedPeers, normalizeWireGuardPeer(pm, topReserved, hasTopReserved))
				}
			}
		case []map[string]any:
			for _, pm := range ps {
				normalizedPeers = append(normalizedPeers, normalizeWireGuardPeer(pm, topReserved, hasTopReserved))
			}
		}
	}

	if len(normalizedPeers) == 0 {
		_, hasServer := obj["server"]
		_, hasPort := obj["server_port"]
		_, hasPub := obj["peer_public_key"]
		_, hasPSK := obj["pre_shared_key"]
		if hasServer || hasPort || hasPub || hasPSK || (hasTopReserved && topReserved != nil) {
			peer := make(map[string]any, 6)
			if v, ok := obj["server"]; ok && v != nil {
				peer["address"] = v
			}
			if v, ok := obj["server_port"]; ok && v != nil {
				peer["port"] = v
			}
			if v, ok := obj["peer_public_key"]; ok && v != nil {
				peer["public_key"] = v
			}
			if v, ok := obj["pre_shared_key"]; ok && v != nil {
				peer["pre_shared_key"] = v
			}
			if hasTopReserved && topReserved != nil {
				peer["reserved"] = topReserved
			}
			peer["allowed_ips"] = []string{"0.0.0.0/0", "::/0"}
			normalizedPeers = []map[string]any{peer}
		}
	}

	if len(normalizedPeers) > 0 {
		obj["peers"] = normalizedPeers
	} else {
		delete(obj, "peers")
	}

	for _, legacyKey := range []string{
		"server",
		"server_port",
		"local_address",
		"system_interface",
		"interface_name",
		"peer_public_key",
		"pre_shared_key",
		"reserved",
		"gso",
		"network",
	} {
		delete(obj, legacyKey)
	}
	return obj
}

func normalizeWireGuardPeer(pm map[string]any, topReserved any, hasTopReserved bool) map[string]any {
	peer := make(map[string]any, len(pm)+1)
	for k, v := range pm {
		peer[k] = v
	}
	if _, hasAddr := peer["address"]; !hasAddr || peer["address"] == nil {
		if v, ok := peer["server"]; ok && v != nil {
			peer["address"] = v
		}
	}
	if _, hasPort := peer["port"]; !hasPort || peer["port"] == nil {
		if v, ok := peer["server_port"]; ok && v != nil {
			peer["port"] = v
		}
	}
	delete(peer, "server")
	delete(peer, "server_port")
	if _, hasRes := peer["reserved"]; (!hasRes || peer["reserved"] == nil) && hasTopReserved && topReserved != nil {
		peer["reserved"] = topReserved
	}
	return peer
}

func buildRouteConfig(rules []domain.RouteRule, syntheticRules []map[string]any, outboundTags map[string]struct{}, rejectTags map[string]struct{}, directTags map[string]struct{}, dnsFinalTag string, globalRuleSetURLs map[string]string) (map[string]any, bool, error) {
	enabled := make([]domain.RouteRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		enabled = append(enabled, r)
	}

	sort.Slice(enabled, func(i, j int) bool {
		if enabled[i].Priority != enabled[j].Priority {
			return enabled[i].Priority < enabled[j].Priority
		}
		if !enabled[i].CreatedAt.Equal(enabled[j].CreatedAt) {
			return enabled[i].CreatedAt.Before(enabled[j].CreatedAt)
		}
		return enabled[i].ID < enabled[j].ID
	})

	compiledRules := make([]map[string]any, 0, len(enabled)+len(syntheticRules)+1)
	compiledRules = append(compiledRules, map[string]any{
		"action": "sniff",
	})

	synthesizedRuleSets := make(map[string]string)

	for idx, synRule := range syntheticRules {
		if synRule == nil {
			continue
		}
		cloned := cloneJSONMap(synRule)
		if outRaw, hasOut := cloned["outbound"]; hasOut && outRaw != nil {
			outTag, ok := outRaw.(string)
			if !ok || strings.TrimSpace(outTag) == "" {
				return nil, false, fmt.Errorf("%w: synthetic route rule[%d] has invalid outbound", domain.ErrInvalidInput, idx)
			}
			outTag = strings.TrimSpace(outTag)
			if _, isRoutable := outboundTags[outTag]; !isRoutable {
				return nil, false, fmt.Errorf("%w: synthetic route rule[%d] references unknown outbound %q", domain.ErrInvalidInput, idx, outTag)
			}
			cloned["outbound"] = outTag
		}
		if err := normalizeAndCollectRuleSets(cloned, fmt.Sprintf("synthetic[%d]", idx), globalRuleSetURLs, synthesizedRuleSets); err != nil {
			return nil, false, err
		}
		compiledRules = append(compiledRules, cloned)
	}

	for _, r := range enabled {
		targetTag := strings.TrimSpace(r.OutboundTag)
		if targetTag == "" {
			return nil, false, fmt.Errorf("%w: route rule %q has empty outbound_tag", domain.ErrInvalidInput, r.ID)
		}
		_, isRoutable := outboundTags[targetTag]
		_, isReject := rejectTags[targetTag]
		_, isDirect := directTags[targetTag]
		if !isRoutable && !isReject {
			return nil, false, fmt.Errorf("%w: route rule %q references unknown outbound %q", domain.ErrInvalidInput, r.ID, targetTag)
		}
		matchObj, err := parseJSONObject(r.MatchJSON, "match_json")
		if err != nil {
			return nil, false, fmt.Errorf("%w: route rule %q: %v", domain.ErrInvalidInput, r.ID, err)
		}
		effectiveReject := isReject && !isRoutable
		if !effectiveReject && !isDirect {
			if rawAction, hasAction := matchObj["action"]; hasAction && rawAction != nil {
				if actionStr, ok := rawAction.(string); ok && strings.EqualFold(strings.TrimSpace(actionStr), "resolve") {
					return nil, false, fmt.Errorf("%w: route rule %q cannot set action \"resolve\" on non-direct outbound %q (use sniff domain preservation)", domain.ErrInvalidInput, r.ID, targetTag)
				}
			}
			for _, stratKey := range []string{"domain_strategy", "strategy"} {
				if rawStrategy, hasStrategy := matchObj[stratKey]; hasStrategy && rawStrategy != nil {
					if s, ok := rawStrategy.(string); !ok || strings.TrimSpace(s) != "" {
						return nil, false, fmt.Errorf("%w: route rule %q cannot set %s on non-direct outbound %q (use sniff domain preservation)", domain.ErrInvalidInput, r.ID, stratKey, targetTag)
					}
				}
			}
		}
		ruleObj := make(map[string]any, len(matchObj)+2)
		for k, v := range matchObj {
			ruleObj[k] = v
		}
		if err := normalizeAndCollectRuleSets(ruleObj, r.ID, globalRuleSetURLs, synthesizedRuleSets); err != nil {
			return nil, false, err
		}
		if effectiveReject {
			ruleObj["action"] = "reject"
			delete(ruleObj, "outbound")
		} else {
			ruleObj["action"] = "route"
			ruleObj["outbound"] = targetTag
		}
		compiledRules = append(compiledRules, ruleObj)
	}

	routeBlock := map[string]any{
		"rules":                   compiledRules,
		"final":                   "direct",
		"default_domain_resolver": dnsFinalTag,
	}

	hasRemoteRuleSets := len(synthesizedRuleSets) > 0
	if hasRemoteRuleSets {
		tags := make([]string, 0, len(synthesizedRuleSets))
		for tag := range synthesizedRuleSets {
			tags = append(tags, tag)
		}
		sort.Strings(tags)

		ruleSetDefs := make([]map[string]any, 0, len(tags))
		for _, tag := range tags {
			ruleSetDefs = append(ruleSetDefs, map[string]any{
				"tag":    tag,
				"type":   "remote",
				"format": "binary",
				"url":    synthesizedRuleSets[tag],
			})
		}
		routeBlock["rule_set"] = ruleSetDefs
		routeBlock["default_http_client"] = "default"
	}

	return routeBlock, hasRemoteRuleSets, nil
}

func normalizeAndCollectRuleSets(ruleObj map[string]any, ruleLabel string, globalURLs, collected map[string]string) error {
	ruleURLs := make(map[string]string)
	if rawURLs, hasURLs := ruleObj["rule_set_urls"]; hasURLs {
		if rawURLs != nil {
			m, ok := rawURLs.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: route rule %q rule_set_urls must be a JSON object", domain.ErrInvalidInput, ruleLabel)
			}
			for k, v := range m {
				tag := strings.TrimSpace(k)
				urlStr, ok := v.(string)
				urlStr = strings.TrimSpace(urlStr)
				if tag == "" || !ok || urlStr == "" {
					return fmt.Errorf("%w: route rule %q rule_set_urls[%q] must be a non-empty string URL", domain.ErrInvalidInput, ruleLabel, k)
				}
				ruleURLs[tag] = urlStr
			}
		}
		delete(ruleObj, "rule_set_urls")
	}

	var combinedTags []string
	if rawRS, hasRS := ruleObj["rule_set"]; hasRS {
		if rawRS != nil {
			tags, err := parseRuleStringSlice(rawRS, "rule_set", ruleLabel)
			if err != nil {
				return err
			}
			combinedTags = append(combinedTags, tags...)
		}
		delete(ruleObj, "rule_set")
	}

	if rawGS, hasGS := ruleObj["geosite"]; hasGS {
		if rawGS != nil {
			tags, err := parseRuleStringSlice(rawGS, "geosite", ruleLabel)
			if err != nil {
				return err
			}
			for _, t := range tags {
				if !strings.HasPrefix(t, "geosite-") {
					t = "geosite-" + t
				}
				combinedTags = append(combinedTags, t)
			}
		}
		delete(ruleObj, "geosite")
	}

	if rawGI, hasGI := ruleObj["geoip"]; hasGI {
		if rawGI != nil {
			tags, err := parseRuleStringSlice(rawGI, "geoip", ruleLabel)
			if err != nil {
				return err
			}
			for _, t := range tags {
				if strings.EqualFold(t, "private") {
					ruleObj["ip_is_private"] = true
					continue
				}
				if !strings.HasPrefix(t, "geoip-") {
					t = "geoip-" + t
				}
				combinedTags = append(combinedTags, t)
			}
		}
		delete(ruleObj, "geoip")
	}

	if len(combinedTags) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(combinedTags))
	deduped := make([]string, 0, len(combinedTags))
	for _, tag := range combinedTags {
		if _, dup := seen[tag]; dup {
			continue
		}
		seen[tag] = struct{}{}
		deduped = append(deduped, tag)
	}
	sort.Strings(deduped)
	ruleObj["rule_set"] = deduped

	for _, tag := range deduped {
		urlStr := ""
		if u, ok := ruleURLs[tag]; ok && strings.TrimSpace(u) != "" {
			urlStr = strings.TrimSpace(u)
		} else if globalURLs != nil && strings.TrimSpace(globalURLs[tag]) != "" {
			urlStr = strings.TrimSpace(globalURLs[tag])
		} else if preset, ok := LookupBuiltinRuleSet(tag); ok {
			urlStr = preset.URL
		}
		if urlStr == "" {
			return fmt.Errorf("%w: route rule %q references unknown rule_set %q without custom URL", domain.ErrInvalidInput, ruleLabel, tag)
		}
		if prevURL, exists := collected[tag]; exists && prevURL != urlStr {
			return fmt.Errorf("%w: route rule %q has conflicting URL for rule_set %q (%q vs %q)", domain.ErrInvalidInput, ruleLabel, tag, prevURL, urlStr)
		}
		collected[tag] = urlStr
	}

	return nil
}

func parseRuleStringSlice(raw any, fieldName, ruleLabel string) ([]string, error) {
	var out []string
	switch v := raw.(type) {
	case []string:
		for _, item := range v {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				return nil, fmt.Errorf("%w: route rule %q %s contains empty entry", domain.ErrInvalidInput, ruleLabel, fieldName)
			}
			out = append(out, trimmed)
		}
	case []any:
		for _, item := range v {
			s, ok := item.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return nil, fmt.Errorf("%w: route rule %q %s must contain non-empty strings", domain.ErrInvalidInput, ruleLabel, fieldName)
			}
			out = append(out, strings.TrimSpace(s))
		}
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil, fmt.Errorf("%w: route rule %q %s must not be empty", domain.ErrInvalidInput, ruleLabel, fieldName)
		}
		out = append(out, trimmed)
	default:
		return nil, fmt.Errorf("%w: route rule %q %s must be a string or string array", domain.ErrInvalidInput, ruleLabel, fieldName)
	}
	return out, nil
}

func cloneJSONMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneJSONValue(v)
	}
	return dst
}

func cloneJSONValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneJSONMap(x)
	case []map[string]any:
		out := make([]map[string]any, len(x))
		for i, item := range x {
			out[i] = cloneJSONMap(item)
		}
		return out
	case []string:
		out := make([]string, len(x))
		copy(out, x)
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = cloneJSONValue(item)
		}
		return out
	default:
		return v
	}
}

// marshalCanonicalJSON writes deterministic JSON with recursively sorted map keys
// and HTML escaping disabled.
func marshalCanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case map[string]any:
		return writeCanonicalMap(buf, x)
	case map[string]string:
		m := make(map[string]any, len(x))
		for k, val := range x {
			m[k] = val
		}
		return writeCanonicalMap(buf, m)
	case []map[string]any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalMap(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case []string:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeEncodedScalar(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case json.Number:
		buf.WriteString(x.String())
		return nil
	case []byte:
		return writeEncodedScalar(buf, x)
	default:
		if v == nil {
			buf.WriteString("null")
			return nil
		}
		if _, ok := v.(json.Marshaler); ok {
			return writeEncodedScalar(buf, v)
		}
		rv := reflect.ValueOf(v)
		switch rv.Kind() {
		case reflect.Map:
			if rv.IsNil() {
				buf.WriteString("null")
				return nil
			}
			if rv.Type().Key().Kind() != reflect.String {
				return writeEncodedScalar(buf, v)
			}
			keys := rv.MapKeys()
			sort.Slice(keys, func(i, j int) bool {
				return keys[i].String() < keys[j].String()
			})
			buf.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					buf.WriteByte(',')
				}
				if err := writeEncodedScalar(buf, k.String()); err != nil {
					return err
				}
				buf.WriteByte(':')
				if err := writeCanonicalValue(buf, rv.MapIndex(k).Interface()); err != nil {
					return err
				}
			}
			buf.WriteByte('}')
			return nil
		case reflect.Slice, reflect.Array:
			if rv.Kind() == reflect.Slice && rv.IsNil() {
				buf.WriteString("null")
				return nil
			}
			if rv.Kind() == reflect.Slice && rv.Type().Elem().Kind() == reflect.Uint8 {
				return writeEncodedScalar(buf, v)
			}
			buf.WriteByte('[')
			for i := 0; i < rv.Len(); i++ {
				if i > 0 {
					buf.WriteByte(',')
				}
				if err := writeCanonicalValue(buf, rv.Index(i).Interface()); err != nil {
					return err
				}
			}
			buf.WriteByte(']')
			return nil
		default:
			return writeEncodedScalar(buf, v)
		}
	}
}

func writeCanonicalMap(buf *bytes.Buffer, m map[string]any) error {
	if m == nil {
		buf.WriteString("null")
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := writeEncodedScalar(buf, k); err != nil {
			return err
		}
		buf.WriteByte(':')
		if err := writeCanonicalValue(buf, m[k]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

func writeEncodedScalar(buf *bytes.Buffer, v any) error {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	// json.Encoder.Encode appends a trailing '\n'; strip it.
	b := bytes.TrimSuffix(tmp.Bytes(), []byte{'\n'})
	buf.Write(b)
	return nil
}
