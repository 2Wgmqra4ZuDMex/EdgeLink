package api

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/compiler"
)

const (
	chainModeEdgelinkMachine  = "edgelink_machine"
	chainModeReverseTunnel    = "reverse_tunnel"
	chainModeWARP             = "warp"
	chainModeResidentialSocks = "residential_socks"
)

// ============================================================================
// Chain Orchestrator DTOs (/api/chains/*)
// ============================================================================

type chainPresetsResponse struct {
	OutboundTemplates []compiler.OutboundTemplateInfo `json:"outbound_templates"`
	RoutePresets      []compiler.RoutePresetInfo      `json:"route_presets"`
	RuleSets          []compiler.RuleSetPreset        `json:"rule_sets"`
}

type chainRequest struct {
	Mode              string                     `json:"mode"` // "edgelink_machine" | "reverse_tunnel" | "warp" | "residential_socks"
	EntryMachineID    string                     `json:"entry_machine_id"`
	EntryInboundID    string                     `json:"entry_inbound_id,omitempty"`
	LandingMachineID  string                     `json:"landing_machine_id,omitempty"`
	LandingInboundID  string                     `json:"landing_inbound_id,omitempty"`
	LandingInbound    *wizardLandingInboundInput `json:"landing_inbound,omitempty"`
	ReverseTunnelID   string                     `json:"reverse_tunnel_id,omitempty"`
	OutboundType      domain.OutboundType        `json:"outbound_type,omitempty"`
	OutboundTag       string                     `json:"outbound_tag,omitempty"`
	DetourOutboundID  string                     `json:"detour_outbound_id,omitempty"`
	Hops              []chainHopInput            `json:"hops,omitempty"`
	GroupOutboundType domain.OutboundType        `json:"group_outbound_type,omitempty"` // optional "selector" | "urltest"
	GroupOutboundTag  string                     `json:"group_outbound_tag,omitempty"`
	Warp              *chainWARPInput            `json:"warp,omitempty"`
	Socks             *chainSocksInput           `json:"socks,omitempty"`
	RouteMode         string                     `json:"route_mode,omitempty"` // "ai_split" | "rule_set" | "inbound" | "custom"
	RuleSet           []string                   `json:"rule_set,omitempty"`
	DomainSuffix      []string                   `json:"domain_suffix,omitempty"`
	Domain            []string                   `json:"domain,omitempty"`
	IPCIDR            []string                   `json:"ip_cidr,omitempty"`
	RoutePriority     int                        `json:"route_priority,omitempty"`
	RouteMatchJSON    string                     `json:"route_match_json,omitempty"`
	NodeName          string                     `json:"node_name,omitempty"`
	ServerAddr        string                     `json:"server_addr,omitempty"`
	ServerPort        int                        `json:"server_port,omitempty"`
	Rate              *float64                   `json:"rate,omitempty"`
	Tags              []string                   `json:"tags,omitempty"`
	GroupIDs          []string                   `json:"group_ids,omitempty"`
}

type chainHopInput struct {
	OutboundID   string              `json:"outbound_id,omitempty"`
	Tag          string              `json:"tag,omitempty"`
	Type         domain.OutboundType `json:"type,omitempty"`
	Settings     map[string]any      `json:"settings,omitempty"`
	SettingsJSON string              `json:"settings_json,omitempty"`
}

type chainWARPInput struct {
	PrivateKey string   `json:"private_key"`
	PublicKey  string   `json:"public_key"`
	Endpoint   string   `json:"endpoint"`
	Addresses  []string `json:"addresses"`
	Reserved   []int    `json:"reserved,omitempty"`
	MTU        int      `json:"mtu,omitempty"`
}

type chainSocksInput struct {
	Type       string `json:"type,omitempty"` // "socks" (default) | "http"
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	Version    string `json:"version,omitempty"`
}

type chainHopSummary struct {
	Tag        string              `json:"tag"`
	Type       domain.OutboundType `json:"type"`
	Role       string              `json:"role"` // "existing_detour" | "hop" | "landing" | "group"
	DetourTag  string              `json:"detour_tag,omitempty"`
	OutboundID string              `json:"outbound_id,omitempty"`
}

type chainPlannedResources struct {
	Inbounds      []domain.Inbound     `json:"inbounds"`
	Outbounds     []domain.Outbound    `json:"outbounds"`
	RouteRules    []domain.RouteRule   `json:"route_rules"`
	Nodes         []domain.Node        `json:"nodes"`
	GroupBindings []wizardGroupBinding `json:"group_bindings"`
}

type chainSingboxDiffSummary struct {
	EntrySingboxSHA256   string   `json:"entry_singbox_sha256"`
	LandingSingboxSHA256 string   `json:"landing_singbox_sha256,omitempty"`
	RuleSets             []string `json:"rule_sets"`
	EntryDNSMode         string   `json:"entry_dns_mode"`
	LandingDNSMode       string   `json:"landing_dns_mode,omitempty"`
	RelayUserInjected    bool     `json:"relay_user_injected"`
}

type chainPreviewResponse struct {
	Valid              bool                    `json:"valid"`
	Warnings           []string                `json:"warnings"`
	Mode               string                  `json:"mode"`
	Hops               []chainHopSummary       `json:"hops"`
	EntryMachineID     string                  `json:"entry_machine_id"`
	LandingMachineID   string                  `json:"landing_machine_id,omitempty"`
	PlannedResources   chainPlannedResources   `json:"planned_resources"`
	SingboxDiffSummary chainSingboxDiffSummary `json:"singbox_diff_summary"`
}

type chainProvisionResponse struct {
	ChainID          string               `json:"chain_id"`
	Mode             string               `json:"mode"`
	EntryMachineID   string               `json:"entry_machine_id"`
	LandingMachineID string               `json:"landing_machine_id,omitempty"`
	Hops             []chainHopSummary    `json:"hops"`
	Inbounds         []domain.Inbound     `json:"inbounds"`
	Outbounds        []domain.Outbound    `json:"outbounds"`
	RouteRules       []domain.RouteRule   `json:"route_rules"`
	Nodes            []domain.Node        `json:"nodes"`
	GroupBindings    []wizardGroupBinding `json:"group_bindings"`
}

type chainListItem struct {
	ChainID            string    `json:"chain_id"`
	NodeID             string    `json:"node_id"`
	NodeName           string    `json:"node_name"`
	Mode               string    `json:"mode"`
	EntryMachineID     string    `json:"entry_machine_id"`
	EntryMachineName   string    `json:"entry_machine_name"`
	LandingMachineID   string    `json:"landing_machine_id,omitempty"`
	LandingMachineName string    `json:"landing_machine_name,omitempty"`
	ReverseTunnelID    string    `json:"reverse_tunnel_id,omitempty"`
	OutboundTag        string    `json:"outbound_tag"`
	HopTags            []string  `json:"hop_tags"`
	RouteMode          string    `json:"route_mode"`
	RuleSets           []string  `json:"rule_sets"`
	Status             string    `json:"status"`
	Rate               float64   `json:"rate"`
	Visible            bool      `json:"visible"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// ============================================================================
// Routing & Handlers
// ============================================================================

func (s *Server) routeChains(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleListChains(w, r)
	case 1:
		switch rest[0] {
		case "presets":
			if r.Method != http.MethodGet {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleChainPresets(w, r)
		case "preview":
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleChainPreview(w, r)
		case "provision":
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			s.handleChainProvision(w, r)
		default:
			writeJSONError(w, http.StatusNotFound, "not found")
		}
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleChainPresets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, chainPresetsResponse{
		OutboundTemplates: compiler.BuiltinOutboundTemplates(),
		RoutePresets:      compiler.BuiltinRouteRulePresets(),
		RuleSets:          compiler.BuiltinRuleSetCatalog(),
	})
}

func (s *Server) handleListChains(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	machineByID := make(map[string]domain.Machine, len(machines))
	for _, m := range machines {
		machineByID[m.ID] = m
	}

	inbounds, err := s.store.ListInbounds(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	inboundByID := make(map[string]domain.Inbound, len(inbounds))
	for _, inb := range inbounds {
		inboundByID[inb.ID] = inb
	}

	outbounds, err := s.store.ListOutbounds(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	outboundByMachineTag := make(map[string]domain.Outbound, len(outbounds))
	for _, out := range outbounds {
		outboundByMachineTag[out.MachineID+"::"+strings.TrimSpace(out.Tag)] = out
	}

	tunnels, err := s.store.ListReverseTunnels(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	tunnelByID := make(map[string]domain.ReverseTunnel, len(tunnels))
	for _, tun := range tunnels {
		tunnelByID[tun.ID] = tun
	}

	routeRules, err := s.store.ListRouteRules(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	routeRuleByID := make(map[string]domain.RouteRule, len(routeRules))
	for _, rr := range routeRules {
		routeRuleByID[rr.ID] = rr
	}

	items := make([]chainListItem, 0)
	for _, n := range nodes {
		if strings.TrimSpace(n.ExtraParamsJSON) == "" {
			continue
		}
		var extra map[string]any
		if err := json.Unmarshal([]byte(n.ExtraParamsJSON), &extra); err != nil || extra == nil {
			continue
		}
		chainID := stringMapVal(extra, "chain_id")
		if chainID == "" {
			continue
		}

		entryID := stringMapVal(extra, "entry_machine_id")
		if n.EntryMachineID != nil && strings.TrimSpace(*n.EntryMachineID) != "" {
			entryID = strings.TrimSpace(*n.EntryMachineID)
		}
		landingID := stringMapVal(extra, "landing_machine_id")
		landingInbID := stringMapVal(extra, "landing_inbound_id")
		mode := stringMapVal(extra, "chain_mode")
		revTunnelID := stringMapVal(extra, "reverse_tunnel_id")
		outboundTag := stringMapVal(extra, "outbound_tag")
		landingOutboundTag := stringMapVal(extra, "landing_outbound_tag")
		routeRuleID := stringMapVal(extra, "route_rule_id")
		routeMode := stringMapVal(extra, "route_mode")
		hopTags := parseStringSliceAny(extra["hop_tags"])
		ruleSets := parseStringSliceAny(extra["rule_sets"])

		var entryName, landingName string
		status := "active"
		if em, ok := machineByID[entryID]; ok {
			entryName = em.Name
			if em.Status != domain.MachineStatusOnline {
				status = string(em.Status)
			}
		} else if entryID != "" {
			status = "degraded"
		}
		if landingID != "" {
			if lm, ok := machineByID[landingID]; ok {
				landingName = lm.Name
				if status == "active" && lm.Status != domain.MachineStatusOnline {
					status = string(lm.Status)
				}
			} else {
				status = "degraded"
			}
		}

		// Reflect disabled or missing linked resources (inbounds, outbounds, reverse tunnels) as degraded.
		if inb, ok := inboundByID[n.InboundID]; !ok || !inb.Enabled {
			status = "degraded"
		}
		if landingInbID != "" {
			if inb, ok := inboundByID[landingInbID]; !ok || !inb.Enabled {
				status = "degraded"
			}
		}
		if revTunnelID != "" {
			if tun, ok := tunnelByID[revTunnelID]; !ok || !tun.Enabled {
				status = "degraded"
			} else if tun.TargetInboundID != "" {
				if tInb, ok := inboundByID[tun.TargetInboundID]; !ok || !tInb.Enabled {
					status = "degraded"
				}
			}
		}
		if entryID != "" && outboundTag != "" {
			if out, ok := outboundByMachineTag[entryID+"::"+outboundTag]; !ok || !out.Enabled {
				status = "degraded"
			} else if out.Type == domain.OutboundTypeSelector || out.Type == domain.OutboundTypeURLTest {
				var grpSettings map[string]any
				if json.Unmarshal([]byte(out.SettingsJSON), &grpSettings) != nil || grpSettings == nil {
					status = "degraded"
				} else {
					members := parseStringSliceAny(grpSettings["outbounds"])
					if len(members) == 0 {
						status = "degraded"
					} else {
						for _, mTag := range members {
							if mTag == "direct" || mTag == "block" || mTag == "reject" {
								continue
							}
							if mOut, mOK := outboundByMachineTag[entryID+"::"+mTag]; !mOK || !mOut.Enabled {
								status = "degraded"
								break
							}
						}
					}
				}
			}
		}
		if entryID != "" && landingOutboundTag != "" {
			if out, ok := outboundByMachineTag[entryID+"::"+landingOutboundTag]; !ok || !out.Enabled {
				status = "degraded"
			}
		}
		if routeRuleID != "" {
			if rr, ok := routeRuleByID[routeRuleID]; !ok || !rr.Enabled {
				status = "degraded"
			}
		}
		if entryID != "" {
			for _, ht := range hopTags {
				if ht == "" {
					continue
				}
				if out, ok := outboundByMachineTag[entryID+"::"+ht]; !ok || !out.Enabled {
					status = "degraded"
					break
				}
			}
		}

		items = append(items, chainListItem{
			ChainID:            chainID,
			NodeID:             n.ID,
			NodeName:           n.Name,
			Mode:               mode,
			EntryMachineID:     entryID,
			EntryMachineName:   entryName,
			LandingMachineID:   landingID,
			LandingMachineName: landingName,
			ReverseTunnelID:    revTunnelID,
			OutboundTag:        outboundTag,
			HopTags:            hopTags,
			RouteMode:          routeMode,
			RuleSets:           ruleSets,
			Status:             status,
			Rate:               n.Rate,
			Visible:            n.Visible,
			CreatedAt:          n.CreatedAt,
			UpdatedAt:          n.UpdatedAt,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].CreatedAt.After(items[j].CreatedAt)
		}
		return items[i].ChainID < items[j].ChainID
	})

	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleChainPreview(w http.ResponseWriter, r *http.Request) {
	var req chainRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	plan, err := s.buildChainPlan(r.Context(), req, true)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	redactedInbounds := make([]domain.Inbound, 0, len(plan.plannedInbounds))
	for _, inb := range plan.plannedInbounds {
		redactedInbounds = append(redactedInbounds, redactInbound(inb))
	}
	nodes := make([]domain.Node, 0, 1)
	if plan.node != nil {
		nodes = append(nodes, *plan.node)
	}
	bindings := plan.groupBindings
	if bindings == nil {
		bindings = []wizardGroupBinding{}
	}
	warnings := plan.warnings
	if warnings == nil {
		warnings = []string{}
	}
	hops := plan.hops
	if hops == nil {
		hops = []chainHopSummary{}
	}

	writeJSON(w, http.StatusOK, chainPreviewResponse{
		Valid:            true,
		Warnings:         warnings,
		Mode:             plan.mode,
		Hops:             hops,
		EntryMachineID:   plan.entryMachine.ID,
		LandingMachineID: plan.landingMachineID,
		PlannedResources: chainPlannedResources{
			Inbounds:      redactedInbounds,
			Outbounds:     plan.outbounds,
			RouteRules:    []domain.RouteRule{plan.routeRule},
			Nodes:         nodes,
			GroupBindings: bindings,
		},
		SingboxDiffSummary: plan.diffSummary,
	})
}

func (s *Server) handleChainProvision(w http.ResponseWriter, r *http.Request) {
	var req chainRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	lockKeys := make([]string, 0, 2+len(req.GroupIDs))
	if entryID := strings.TrimSpace(req.EntryMachineID); entryID != "" {
		lockKeys = append(lockKeys, "machine:"+entryID)
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case chainModeEdgelinkMachine:
		if landID := strings.TrimSpace(req.LandingMachineID); landID != "" {
			lockKeys = append(lockKeys, "machine:"+landID)
		}
	case chainModeReverseTunnel:
		if revTunnelID := strings.TrimSpace(req.ReverseTunnelID); revTunnelID != "" {
			if tun, err := s.store.GetReverseTunnel(r.Context(), revTunnelID); err == nil && tun != nil {
				if targetID := strings.TrimSpace(tun.TargetMachineID); targetID != "" {
					lockKeys = append(lockKeys, "machine:"+targetID)
				}
			}
		}
	}
	for _, gid := range normalizeWizardStringSlice(req.GroupIDs) {
		lockKeys = append(lockKeys, "group:"+gid)
	}

	unlock := s.lockChainKeys(lockKeys...)
	defer unlock()

	held := make(map[string]struct{}, len(lockKeys))
	for _, k := range lockKeys {
		held[k] = struct{}{}
	}

	plan, err := s.buildChainPlan(r.Context(), req, false)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	plan.heldLockKeys = held
	resp, err := s.executeChainPlan(r.Context(), plan)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

// ============================================================================
// Chain Planning (Strictly Read-Only + Dry-Run Compile)
// ============================================================================

type chainPlan struct {
	chainID              string
	mode                 string
	entryMachine         domain.Machine
	entryInbound         *domain.Inbound
	landingMachine       *domain.Machine
	landingMachineID     string
	landingInboundID     string
	landingInboundCreate *domain.Inbound
	landingInboundUpdate *domain.Inbound
	prevLandingInbound   *domain.Inbound
	relayUserCred        string
	relayUserEntry       map[string]any
	plannedInbounds      []domain.Inbound
	outbounds            []domain.Outbound
	routeRule            domain.RouteRule
	node                 *domain.Node
	groupBindings        []wizardGroupBinding
	hops                 []chainHopSummary
	warnings             []string
	diffSummary          chainSingboxDiffSummary
	affectedMachineIDs   []string
	heldLockKeys         map[string]struct{}
}

func (p *chainPlan) hasHeldLock(key string) bool {
	if p == nil || len(p.heldLockKeys) == 0 {
		return false
	}
	_, ok := p.heldLockKeys[key]
	return ok
}

func (s *Server) buildChainPlan(ctx context.Context, req chainRequest, isPreview bool) (*chainPlan, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case chainModeEdgelinkMachine, chainModeReverseTunnel, chainModeWARP, chainModeResidentialSocks:
	default:
		return nil, fmt.Errorf("%w: unsupported chain mode %q", domain.ErrInvalidInput, req.Mode)
	}

	entryID := strings.TrimSpace(req.EntryMachineID)
	if entryID == "" {
		return nil, fmt.Errorf("%w: entry_machine_id is required", domain.ErrInvalidInput)
	}
	entryMach, err := s.store.GetMachine(ctx, entryID)
	if err != nil {
		return nil, err
	}

	rate := 1.0
	if req.Rate != nil {
		if *req.Rate <= 0 || math.IsNaN(*req.Rate) || math.IsInf(*req.Rate, 0) {
			return nil, fmt.Errorf("%w: rate must be > 0", domain.ErrInvalidInput)
		}
		rate = *req.Rate
	}
	priority := req.RoutePriority
	if priority < 0 {
		return nil, fmt.Errorf("%w: route_priority must be >= 0", domain.ErrInvalidInput)
	}
	if priority == 0 {
		priority = 10
	}
	if req.ServerPort < 0 || req.ServerPort > 65535 {
		return nil, fmt.Errorf("%w: server_port %d out of range [1, 65535]", domain.ErrInvalidInput, req.ServerPort)
	}

	plan := &chainPlan{
		chainID:      uuid.NewString(),
		mode:         mode,
		entryMachine: *entryMach,
	}

	// Resolve Entry inbound.
	entryInbounds, err := s.store.ListInboundsByMachine(ctx, entryID)
	if err != nil {
		return nil, err
	}
	var entryInb *domain.Inbound
	if reqEntryInbID := strings.TrimSpace(req.EntryInboundID); reqEntryInbID != "" {
		found, err := s.store.GetInbound(ctx, reqEntryInbID)
		if err != nil {
			return nil, err
		}
		if found.MachineID != entryID {
			return nil, fmt.Errorf("%w: entry_inbound_id %q does not belong to entry machine %q", domain.ErrInvalidInput, reqEntryInbID, entryID)
		}
		if !found.Enabled {
			return nil, fmt.Errorf("%w: entry_inbound_id %q is disabled", domain.ErrInvalidInput, reqEntryInbID)
		}
		entryInb = found
	} else {
		entryInb = selectPrimaryInbound(entryInbounds)
	}
	if entryInb == nil {
		if isPreview {
			plan.warnings = append(plan.warnings, "entry machine has no enabled inbound; logical node creation skipped in preview")
		} else if strings.TrimSpace(req.NodeName) != "" || len(req.GroupIDs) > 0 {
			return nil, fmt.Errorf("%w: entry machine %q has no enabled inbound for logical node", domain.ErrInvalidInput, entryID)
		} else {
			plan.warnings = append(plan.warnings, "entry machine has no enabled inbound; provisioned outbound and route rule only")
		}
	}
	plan.entryInbound = entryInb

	// Resolve mode-specific landing outbound and optional landing inbound update.
	var (
		landingOutType     domain.OutboundType
		landingOutSettings map[string]any
		relayUserInjected  bool
		revTunnelID        string
	)

	switch mode {
	case chainModeEdgelinkMachine:
		landingID := strings.TrimSpace(req.LandingMachineID)
		if landingID == "" {
			return nil, fmt.Errorf("%w: landing_machine_id is required for edgelink_machine mode", domain.ErrInvalidInput)
		}
		if landingID == entryID {
			return nil, fmt.Errorf("%w: entry_machine_id and landing_machine_id must differ (self-loop)", domain.ErrInvalidInput)
		}
		landMach, err := s.store.GetMachine(ctx, landingID)
		if err != nil {
			return nil, err
		}
		plan.landingMachine = landMach
		plan.landingMachineID = landMach.ID

		landInbounds, err := s.store.ListInboundsByMachine(ctx, landMach.ID)
		if err != nil {
			return nil, err
		}
		var targetInb domain.Inbound
		isCreate := false
		if reqLandInbID := strings.TrimSpace(req.LandingInboundID); reqLandInbID != "" {
			found, err := s.store.GetInbound(ctx, reqLandInbID)
			if err != nil {
				return nil, err
			}
			if found.MachineID != landMach.ID {
				return nil, fmt.Errorf("%w: landing_inbound_id %q does not belong to landing machine %q", domain.ErrInvalidInput, reqLandInbID, landMach.ID)
			}
			if !found.Enabled {
				return nil, fmt.Errorf("%w: landing_inbound_id %q is disabled", domain.ErrInvalidInput, reqLandInbID)
			}
			targetInb = *found
		} else if req.LandingInbound != nil {
			created, err := s.buildChainLandingInbound(ctx, landMach.ID, landInbounds, req.LandingInbound, plan.chainID)
			if err != nil {
				return nil, err
			}
			targetInb = created
			isCreate = true
		} else {
			primary := selectPrimaryInbound(landInbounds)
			if primary == nil {
				return nil, fmt.Errorf("%w: landing machine %q has no enabled inbound", domain.ErrInvalidInput, landMach.ID)
			}
			targetInb = *primary
		}

		plan.landingInboundID = targetInb.ID
		outType, outSettings, updatedInb, relayCred, relayEntry, err := s.buildRelayTargetAndClientOutbound(ctx, *landMach, targetInb, req.OutboundType, plan.chainID, "", 0)
		if err != nil {
			return nil, err
		}
		landingOutType = outType
		landingOutSettings = outSettings
		relayUserInjected = true
		plan.relayUserCred = relayCred
		plan.relayUserEntry = relayEntry

		if isCreate {
			plan.landingInboundCreate = &updatedInb
		} else {
			prevCopy := targetInb
			plan.prevLandingInbound = &prevCopy
			plan.landingInboundUpdate = &updatedInb
		}
		plan.plannedInbounds = append(plan.plannedInbounds, updatedInb)

	case chainModeReverseTunnel:
		revTunnelID = strings.TrimSpace(req.ReverseTunnelID)
		if revTunnelID == "" {
			return nil, fmt.Errorf("%w: reverse_tunnel_id is required for reverse_tunnel mode", domain.ErrInvalidInput)
		}
		tun, err := s.store.GetReverseTunnel(ctx, revTunnelID)
		if err != nil {
			return nil, err
		}
		if tun.EntryMachineID != entryID {
			return nil, fmt.Errorf("%w: reverse_tunnel %q belongs to entry machine %q, not %q", domain.ErrInvalidInput, tun.ID, tun.EntryMachineID, entryID)
		}
		if !tun.Enabled {
			return nil, fmt.Errorf("%w: reverse_tunnel %q is disabled", domain.ErrInvalidInput, tun.ID)
		}
		targetMach, err := s.store.GetMachine(ctx, tun.TargetMachineID)
		if err != nil {
			return nil, err
		}
		targetInb, err := s.store.GetInbound(ctx, tun.TargetInboundID)
		if err != nil {
			return nil, err
		}
		if targetInb.MachineID != tun.TargetMachineID {
			return nil, fmt.Errorf("%w: reverse_tunnel %q target_inbound_id %q does not belong to target machine %q", domain.ErrInvalidInput, tun.ID, targetInb.ID, tun.TargetMachineID)
		}
		if !targetInb.Enabled {
			return nil, fmt.Errorf("%w: reverse_tunnel %q target_inbound_id %q is disabled", domain.ErrInvalidInput, tun.ID, targetInb.ID)
		}
		plan.landingMachine = targetMach
		plan.landingMachineID = targetMach.ID
		plan.landingInboundID = targetInb.ID

		if req.OutboundType == domain.OutboundTypeDirect {
			t, sMap, err := compiler.BuildOutboundTemplate("direct", map[string]any{
				"override_address": "127.0.0.1",
				"override_port":    tun.EntryLocalPort,
			})
			if err != nil {
				return nil, err
			}
			landingOutType = t
			landingOutSettings = sMap
		} else {
			outType, outSettings, updatedInb, relayCred, relayEntry, err := s.buildRelayTargetAndClientOutbound(ctx, *targetMach, *targetInb, req.OutboundType, plan.chainID, "127.0.0.1", tun.EntryLocalPort)
			if err != nil {
				return nil, err
			}
			landingOutType = outType
			landingOutSettings = outSettings
			relayUserInjected = true
			plan.relayUserCred = relayCred
			plan.relayUserEntry = relayEntry
			prevCopy := *targetInb
			plan.prevLandingInbound = &prevCopy
			plan.landingInboundUpdate = &updatedInb
			plan.plannedInbounds = append(plan.plannedInbounds, updatedInb)
		}

	case chainModeWARP:
		if req.Warp == nil {
			return nil, fmt.Errorf("%w: warp configuration is required for warp mode", domain.ErrInvalidInput)
		}
		params := map[string]any{
			"private_key": req.Warp.PrivateKey,
			"public_key":  req.Warp.PublicKey,
			"endpoint":    req.Warp.Endpoint,
			"addresses":   req.Warp.Addresses,
		}
		if len(req.Warp.Reserved) > 0 {
			params["reserved"] = req.Warp.Reserved
		}
		if req.Warp.MTU > 0 {
			params["mtu"] = req.Warp.MTU
		}
		t, sMap, err := compiler.BuildOutboundTemplate("warp", params)
		if err != nil {
			return nil, err
		}
		landingOutType = t
		landingOutSettings = sMap

	case chainModeResidentialSocks:
		if req.Socks == nil {
			return nil, fmt.Errorf("%w: socks configuration is required for residential_socks mode", domain.ErrInvalidInput)
		}
		kind := "residential_socks"
		if strings.EqualFold(strings.TrimSpace(req.Socks.Type), "http") {
			kind = "residential_http"
		}
		params := map[string]any{
			"server":      req.Socks.Server,
			"server_port": req.Socks.ServerPort,
			"username":    req.Socks.Username,
			"password":    req.Socks.Password,
			"version":     req.Socks.Version,
		}
		t, sMap, err := compiler.BuildOutboundTemplate(kind, params)
		if err != nil {
			return nil, err
		}
		landingOutType = t
		landingOutSettings = sMap
	}

	// Build detour hops + landing outbound + optional selector/urltest group outbound.
	existingEntryOutbounds, err := s.store.ListOutboundsByMachine(ctx, entryID)
	if err != nil {
		return nil, err
	}
	existingByID := make(map[string]domain.Outbound, len(existingEntryOutbounds))
	usedTags := make(map[string]struct{}, len(existingEntryOutbounds)+len(req.Hops)+5)
	for _, reserved := range []string{"direct", "block", "reject"} {
		usedTags[reserved] = struct{}{}
	}
	for _, out := range existingEntryOutbounds {
		existingByID[out.ID] = out
		usedTags[strings.TrimSpace(out.Tag)] = struct{}{}
	}

	var prevDetourID *string
	var prevDetourTag string
	hopTags := make([]string, 0, len(req.Hops)+1)

	if dID := strings.TrimSpace(req.DetourOutboundID); dID != "" {
		detourOut, ok := existingByID[dID]
		if !ok {
			return nil, fmt.Errorf("%w: detour_outbound_id %q not found on entry machine %q", domain.ErrInvalidInput, dID, entryID)
		}
		if isNonDetourableOutboundType(detourOut.Type) {
			return nil, fmt.Errorf("%w: cannot detour through %s outbound %q", domain.ErrInvalidInput, detourOut.Type, detourOut.Tag)
		}
		prevDetourID = &detourOut.ID
		prevDetourTag = detourOut.Tag
		hopTags = append(hopTags, detourOut.Tag)
		plan.hops = append(plan.hops, chainHopSummary{
			Tag:        detourOut.Tag,
			Type:       detourOut.Type,
			Role:       "existing_detour",
			OutboundID: detourOut.ID,
		})
	}

	shortID := plan.chainID[:8]
	for idx, hopIn := range req.Hops {
		if existingID := strings.TrimSpace(hopIn.OutboundID); existingID != "" {
			if prevDetourID != nil {
				return nil, fmt.Errorf("%w: hop[%d].outbound_id cannot follow detour_outbound_id or an earlier hop", domain.ErrInvalidInput, idx)
			}
			hopOut, ok := existingByID[existingID]
			if !ok {
				return nil, fmt.Errorf("%w: hop[%d].outbound_id %q not found on entry machine %q", domain.ErrInvalidInput, idx, existingID, entryID)
			}
			if isNonDetourableOutboundType(hopOut.Type) {
				return nil, fmt.Errorf("%w: hop[%d] cannot detour through %s outbound %q", domain.ErrInvalidInput, idx, hopOut.Type, hopOut.Tag)
			}
			prevDetourID = &hopOut.ID
			prevDetourTag = hopOut.Tag
			hopTags = append(hopTags, hopOut.Tag)
			plan.hops = append(plan.hops, chainHopSummary{
				Tag:        hopOut.Tag,
				Type:       hopOut.Type,
				Role:       "existing_detour",
				OutboundID: hopOut.ID,
			})
			continue
		}

		if !hopIn.Type.Valid() || isNonDetourableOutboundType(hopIn.Type) {
			return nil, fmt.Errorf("%w: hop[%d] has unsupported detour outbound type %q", domain.ErrInvalidInput, idx, hopIn.Type)
		}
		hopTag := strings.TrimSpace(hopIn.Tag)
		if hopTag == "" {
			hopTag = fmt.Sprintf("chain-%s-hop-%d", shortID, idx+1)
		}
		if err := validateChainOutboundTag(hopTag, usedTags, entryID); err != nil {
			return nil, err
		}
		usedTags[hopTag] = struct{}{}

		settingsObj := map[string]any{}
		if len(hopIn.Settings) > 0 {
			for k, v := range hopIn.Settings {
				settingsObj[k] = v
			}
		} else if strings.TrimSpace(hopIn.SettingsJSON) != "" {
			sj, err := normalizeJSONObjectString(hopIn.SettingsJSON)
			if err != nil {
				return nil, fmt.Errorf("%w: hop[%d].settings_json: %v", domain.ErrInvalidInput, idx, err)
			}
			if err := json.Unmarshal([]byte(sj), &settingsObj); err != nil || settingsObj == nil {
				return nil, fmt.Errorf("%w: hop[%d].settings_json must be a JSON object", domain.ErrInvalidInput, idx)
			}
		}
		normalizedSettings, err := validateInlineHopSettings(idx, hopIn.Type, settingsObj)
		if err != nil {
			return nil, err
		}
		settingsBytes, err := json.Marshal(normalizedSettings)
		if err != nil {
			return nil, fmt.Errorf("%w: hop[%d].settings: %v", domain.ErrInvalidInput, idx, err)
		}
		settingsJSON := string(settingsBytes)

		hopOut := domain.Outbound{
			ID:               uuid.NewString(),
			MachineID:        entryID,
			Tag:              hopTag,
			Type:             hopIn.Type,
			DetourOutboundID: prevDetourID,
			SettingsJSON:     settingsJSON,
			Enabled:          true,
		}
		plan.outbounds = append(plan.outbounds, hopOut)
		plan.hops = append(plan.hops, chainHopSummary{
			Tag:        hopOut.Tag,
			Type:       hopOut.Type,
			Role:       "hop",
			DetourTag:  prevDetourTag,
			OutboundID: hopOut.ID,
		})
		hopTags = append(hopTags, hopOut.Tag)
		idCopy := hopOut.ID
		prevDetourID = &idCopy
		prevDetourTag = hopOut.Tag
	}

	landingTag := strings.TrimSpace(req.OutboundTag)
	if landingTag == "" {
		landingTag = fmt.Sprintf("chain-%s-%s", mode, shortID)
	}
	if err := validateChainOutboundTag(landingTag, usedTags, entryID); err != nil {
		return nil, err
	}
	usedTags[landingTag] = struct{}{}

	landingSettingsBytes, err := json.Marshal(landingOutSettings)
	if err != nil {
		return nil, err
	}
	landingOut := domain.Outbound{
		ID:               uuid.NewString(),
		MachineID:        entryID,
		Tag:              landingTag,
		Type:             landingOutType,
		DetourOutboundID: prevDetourID,
		SettingsJSON:     string(landingSettingsBytes),
		Enabled:          true,
	}
	plan.outbounds = append(plan.outbounds, landingOut)
	plan.hops = append(plan.hops, chainHopSummary{
		Tag:        landingOut.Tag,
		Type:       landingOut.Type,
		Role:       "landing",
		DetourTag:  prevDetourTag,
		OutboundID: landingOut.ID,
	})

	routeTargetTag := landingOut.Tag
	if req.GroupOutboundType != "" {
		if req.GroupOutboundType != domain.OutboundTypeSelector && req.GroupOutboundType != domain.OutboundTypeURLTest {
			return nil, fmt.Errorf("%w: group_outbound_type must be selector or urltest", domain.ErrInvalidInput)
		}
		groupTag := strings.TrimSpace(req.GroupOutboundTag)
		if groupTag == "" {
			groupTag = landingOut.Tag + "-group"
		}
		if err := validateChainOutboundTag(groupTag, usedTags, entryID); err != nil {
			return nil, err
		}
		usedTags[groupTag] = struct{}{}

		_, grpSettings, err := compiler.BuildOutboundTemplate(string(req.GroupOutboundType), map[string]any{
			"outbounds": []string{landingOut.Tag},
		})
		if err != nil {
			return nil, err
		}
		gb, _ := json.Marshal(grpSettings)
		grpOut := domain.Outbound{
			ID:           uuid.NewString(),
			MachineID:    entryID,
			Tag:          groupTag,
			Type:         req.GroupOutboundType,
			SettingsJSON: string(gb),
			Enabled:      true,
		}
		plan.outbounds = append(plan.outbounds, grpOut)
		plan.hops = append(plan.hops, chainHopSummary{
			Tag:        grpOut.Tag,
			Type:       grpOut.Type,
			Role:       "group",
			OutboundID: grpOut.ID,
		})
		routeTargetTag = grpOut.Tag
	}

	mergedEntryOutbounds := append(append([]domain.Outbound(nil), existingEntryOutbounds...), plan.outbounds...)
	if err := validateAllOutboundDetourDAG(mergedEntryOutbounds); err != nil {
		return nil, err
	}

	// Build RouteRule & enforce cross-machine DNS invariants.
	matchObj, routeMode, ruleSets, err := buildChainRouteMatch(req, entryInb)
	if err != nil {
		return nil, err
	}
	if !isTrueDirectOutbound(landingOut) || req.GroupOutboundType != "" {
		if rawAct, has := matchObj["action"]; has && rawAct != nil {
			if actStr, ok := rawAct.(string); ok && strings.EqualFold(strings.TrimSpace(actStr), "resolve") {
				return nil, fmt.Errorf("%w: chain route rule cannot set action \"resolve\" on non-direct outbound %q", domain.ErrInvalidInput, routeTargetTag)
			}
		}
		for _, stratKey := range []string{"domain_strategy", "strategy"} {
			if rawStrat, has := matchObj[stratKey]; has && rawStrat != nil {
				if s, ok := rawStrat.(string); !ok || strings.TrimSpace(s) != "" {
					return nil, fmt.Errorf("%w: chain route rule cannot set %s on non-direct outbound %q", domain.ErrInvalidInput, stratKey, routeTargetTag)
				}
			}
		}
	}
	matchBytes, err := json.Marshal(matchObj)
	if err != nil {
		return nil, err
	}
	plan.routeRule = domain.RouteRule{
		ID:          uuid.NewString(),
		MachineID:   entryID,
		Priority:    priority,
		MatchJSON:   string(matchBytes),
		OutboundTag: routeTargetTag,
		Enabled:     true,
	}

	// Build Logical Node when Entry inbound is available.
	if entryInb != nil {
		nodeName := strings.TrimSpace(req.NodeName)
		if nodeName == "" {
			nodeName = fmt.Sprintf("Chain-%s", shortID)
		}
		serverAddr := firstNonEmpty(req.ServerAddr, entryMach.PublicIP, "127.0.0.1")
		serverPort := req.ServerPort
		if serverPort <= 0 {
			serverPort = entryInb.ListenPort
		}
		sni, tlsEnabled := extractInboundNodeDefaults(*entryInb)

		extraMap := map[string]any{
			"chain_id":             plan.chainID,
			"chain_mode":           plan.mode,
			"outbound_tag":         routeTargetTag,
			"landing_outbound_tag": landingOut.Tag,
			"route_rule_id":        plan.routeRule.ID,
			"hop_tags":             hopTags,
			"route_mode":           routeMode,
			"rule_sets":            ruleSets,
		}
		if plan.landingMachineID != "" {
			extraMap["landing_machine_id"] = plan.landingMachineID
		}
		if plan.landingInboundID != "" {
			extraMap["landing_inbound_id"] = plan.landingInboundID
		}
		if revTunnelID != "" {
			extraMap["reverse_tunnel_id"] = revTunnelID
		}
		extraBytes, _ := json.Marshal(extraMap)

		plan.node = &domain.Node{
			ID:              uuid.NewString(),
			Name:            nodeName,
			InboundID:       entryInb.ID,
			EntryMachineID:  strPtr(entryMach.ID),
			ServerAddr:      serverAddr,
			ServerPort:      serverPort,
			SNI:             sni,
			TLSEnabled:      tlsEnabled,
			Rate:            rate,
			SortOrder:       10,
			Tags:            normalizeWizardStringSlice(req.Tags),
			ExtraParamsJSON: string(extraBytes),
			Visible:         true,
		}
	}

	// Plan additive group bindings (validating group existence even on preview).
	cleanGroupIDs := normalizeWizardStringSlice(req.GroupIDs)
	var addedNodeIDs []string
	if plan.node != nil {
		addedNodeIDs = []string{plan.node.ID}
	}
	for _, gid := range cleanGroupIDs {
		grp, err := s.store.GetUserGroup(ctx, gid)
		if err != nil {
			return nil, err
		}
		existingNodes, err := s.store.ListNodesForGroup(ctx, gid)
		if err != nil {
			return nil, err
		}
		existingIDs := make([]string, 0, len(existingNodes))
		for _, n := range existingNodes {
			existingIDs = append(existingIDs, n.ID)
		}
		plan.groupBindings = append(plan.groupBindings, wizardGroupBinding{
			GroupID:         gid,
			GroupName:       grp.Name,
			ExistingNodeIDs: existingIDs,
			AddedNodeIDs:    append([]string(nil), addedNodeIDs...),
			MergedNodeIDs:   mergeUniqueIDs(existingIDs, addedNodeIDs),
		})
	}

	// Dry-run compile Entry machine snapshot.
	existingEntryRules, err := s.store.ListRouteRulesByMachine(ctx, entryID)
	if err != nil {
		return nil, err
	}
	entryNginx, err := s.store.ListNginxConfigsByMachine(ctx, entryID)
	if err != nil {
		return nil, err
	}
	entryTunnels, err := s.store.ListReverseTunnelsByMachine(ctx, entryID)
	if err != nil {
		return nil, err
	}
	entryCertPaths, err := s.buildValidationCertPaths(ctx, entryID, nil)
	if err != nil {
		return nil, err
	}

	mergedEntryRules := append(append([]domain.RouteRule(nil), existingEntryRules...), plan.routeRule)
	var extraInbounds map[string]domain.Inbound
	if plan.landingInboundUpdate != nil && mode == chainModeReverseTunnel {
		extraInbounds = map[string]domain.Inbound{
			plan.landingInboundUpdate.ID: *plan.landingInboundUpdate,
		}
	}

	compiledEntry, _, err := s.compileDryRunSnapshot(
		ctx,
		*entryMach,
		entryInbounds,
		mergedEntryOutbounds,
		mergedEntryRules,
		entryNginx,
		entryTunnels,
		extraInbounds,
		entryCertPaths,
	)
	if err != nil {
		return nil, err
	}

	plan.diffSummary = chainSingboxDiffSummary{
		EntrySingboxSHA256: compiledEntry.SHA256,
		RuleSets:           ruleSets,
		EntryDNSMode:       string(entryMach.DNSMode),
		RelayUserInjected:  relayUserInjected,
	}

	// Dry-run compile Landing/Target machine snapshot if its inbound is created or modified.
	if plan.landingMachine != nil && (plan.landingInboundCreate != nil || plan.landingInboundUpdate != nil) {
		landID := plan.landingMachine.ID
		landInbounds, err := s.store.ListInboundsByMachine(ctx, landID)
		if err != nil {
			return nil, err
		}
		if plan.landingInboundCreate != nil {
			landInbounds = append(landInbounds, *plan.landingInboundCreate)
		} else if plan.landingInboundUpdate != nil {
			for i := range landInbounds {
				if landInbounds[i].ID == plan.landingInboundUpdate.ID {
					landInbounds[i] = *plan.landingInboundUpdate
				}
			}
		}
		landOutbounds, err := s.store.ListOutboundsByMachine(ctx, landID)
		if err != nil {
			return nil, err
		}
		landRules, err := s.store.ListRouteRulesByMachine(ctx, landID)
		if err != nil {
			return nil, err
		}
		landNginx, err := s.store.ListNginxConfigsByMachine(ctx, landID)
		if err != nil {
			return nil, err
		}
		landTunnels, err := s.store.ListReverseTunnelsByMachine(ctx, landID)
		if err != nil {
			return nil, err
		}
		landCertPaths, err := s.buildValidationCertPaths(ctx, landID, nil)
		if err != nil {
			return nil, err
		}

		compiledLanding, _, err := s.compileDryRunSnapshot(
			ctx,
			*plan.landingMachine,
			landInbounds,
			landOutbounds,
			landRules,
			landNginx,
			landTunnels,
			nil,
			landCertPaths,
		)
		if err != nil {
			return nil, err
		}
		plan.diffSummary.LandingSingboxSHA256 = compiledLanding.SHA256
		plan.diffSummary.LandingDNSMode = string(plan.landingMachine.DNSMode)
	}

	// Compute affected machines for bumpAndNotifyMachines.
	affectedMap := map[string]struct{}{entryID: {}}
	if plan.landingMachine != nil && (plan.landingInboundCreate != nil || plan.landingInboundUpdate != nil) {
		affectedMap[plan.landingMachine.ID] = struct{}{}
	}
	for mid := range affectedMap {
		plan.affectedMachineIDs = append(plan.affectedMachineIDs, mid)
	}
	sort.Strings(plan.affectedMachineIDs)

	return plan, nil
}

// ============================================================================
// Provisioning Execution & LIFO Rollback Compensation
// ============================================================================

func (s *Server) executeChainPlan(ctx context.Context, plan *chainPlan) (*chainProvisionResponse, error) {
	var rollbacks []func()
	runRollbacks := func() {
		for i := len(rollbacks) - 1; i >= 0; i-- {
			rollbacks[i]()
		}
	}
	rbCtx := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 5*time.Second)
	}

	resp := &chainProvisionResponse{
		ChainID:          plan.chainID,
		Mode:             plan.mode,
		EntryMachineID:   plan.entryMachine.ID,
		LandingMachineID: plan.landingMachineID,
		Hops:             plan.hops,
		Inbounds:         []domain.Inbound{},
		Outbounds:        []domain.Outbound{},
		RouteRules:       []domain.RouteRule{},
		Nodes:            []domain.Node{},
		GroupBindings:    []wizardGroupBinding{},
	}

	// Step 1: Create or update landing inbound (injecting relay_users).
	if plan.landingInboundCreate != nil {
		inb := *plan.landingInboundCreate
		if err := s.store.CreateInbound(ctx, &inb); err != nil {
			runRollbacks()
			return nil, err
		}
		createdID := inb.ID
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.DeleteInbound(c, createdID)
		})
		resp.Inbounds = append(resp.Inbounds, redactInbound(inb))
	} else if plan.landingInboundUpdate != nil && plan.prevLandingInbound != nil {
		inbID := plan.landingInboundUpdate.ID
		needInboundLock := !plan.hasHeldLock("machine:" + plan.landingMachineID)
		unlockInb := func() {}
		if needInboundLock {
			unlockInb = s.lockChainKeys("inbound:" + inbID)
		}
		latestInb, getErr := s.store.GetInbound(ctx, inbID)
		if getErr != nil {
			unlockInb()
			runRollbacks()
			return nil, getErr
		}
		if !latestInb.Enabled {
			unlockInb()
			runRollbacks()
			return nil, fmt.Errorf("%w: landing inbound %q is disabled", domain.ErrInvalidInput, latestInb.Tag)
		}
		upd, err := appendRelayUserToInbound(*latestInb, plan.relayUserEntry)
		if err != nil {
			unlockInb()
			runRollbacks()
			return nil, err
		}
		if err := s.store.UpdateInbound(ctx, &upd); err != nil {
			unlockInb()
			runRollbacks()
			return nil, err
		}
		unlockInb()

		credToRemove := plan.relayUserCred
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			if needInboundLock {
				rbUnlock := s.lockChainKeys("inbound:" + inbID)
				defer rbUnlock()
			}
			currInb, err := s.store.GetInbound(c, inbID)
			if err != nil || currInb == nil {
				return
			}
			restored, changed, err := removeRelayUserFromInbound(*currInb, credToRemove)
			if err != nil || !changed {
				return
			}
			_ = s.store.UpdateInbound(c, &restored)
		})
		resp.Inbounds = append(resp.Inbounds, redactInbound(upd))
	}

	// Step 2: Create Entry Outbounds in dependency order.
	for _, item := range plan.outbounds {
		out := item
		if err := s.store.CreateOutbound(ctx, &out); err != nil {
			runRollbacks()
			return nil, err
		}
		createdID := out.ID
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.DeleteOutbound(c, createdID)
		})
		resp.Outbounds = append(resp.Outbounds, out)
	}

	// Step 3: Create Entry RouteRule.
	rule := plan.routeRule
	if err := s.store.CreateRouteRule(ctx, &rule); err != nil {
		runRollbacks()
		return nil, err
	}
	createdRuleID := rule.ID
	rollbacks = append(rollbacks, func() {
		c, cancel := rbCtx()
		defer cancel()
		_ = s.store.DeleteRouteRule(c, createdRuleID)
	})
	resp.RouteRules = append(resp.RouteRules, rule)

	// Step 4: Create Logical Node if planned.
	if plan.node != nil {
		node := *plan.node
		if err := s.store.CreateNode(ctx, &node); err != nil {
			runRollbacks()
			return nil, err
		}
		createdNodeID := node.ID
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.DeleteNode(c, createdNodeID)
		})
		resp.Nodes = append(resp.Nodes, node)
	}

	// Step 5: Apply additive group_nodes bindings (synchronized per group in sorted ID order).
	if len(plan.groupBindings) > 0 {
		groupKeys := make([]string, 0, len(plan.groupBindings))
		for _, gb := range plan.groupBindings {
			gk := "group:" + gb.GroupID
			if !plan.hasHeldLock(gk) {
				groupKeys = append(groupKeys, gk)
			}
		}
		unlockGroups := func() {}
		if len(groupKeys) > 0 {
			unlockGroups = s.lockChainKeys(groupKeys...)
		}
		var groupErr error
		for _, gb := range plan.groupBindings {
			oldNodes, err := s.store.ListNodesForGroup(ctx, gb.GroupID)
			if err != nil {
				groupErr = err
				break
			}
			oldIDs := make([]string, 0, len(oldNodes))
			for _, n := range oldNodes {
				oldIDs = append(oldIDs, n.ID)
			}
			mergedIDs := mergeUniqueIDs(oldIDs, gb.AddedNodeIDs)
			if err := s.store.SetGroupNodes(ctx, gb.GroupID, mergedIDs); err != nil {
				groupErr = err
				break
			}
			gid := gb.GroupID
			needGroupLock := !plan.hasHeldLock("group:" + gid)
			removeIDs := append([]string(nil), gb.AddedNodeIDs...)
			rollbacks = append(rollbacks, func() {
				if len(removeIDs) == 0 {
					return
				}
				c, cancel := rbCtx()
				defer cancel()
				if needGroupLock {
					rbUnlock := s.lockChainKeys("group:" + gid)
					defer rbUnlock()
				}
				currNodes, err := s.store.ListNodesForGroup(c, gid)
				if err != nil {
					return
				}
				dropSet := make(map[string]struct{}, len(removeIDs))
				for _, id := range removeIDs {
					dropSet[id] = struct{}{}
				}
				kept := make([]string, 0, len(currNodes))
				for _, n := range currNodes {
					if _, drop := dropSet[n.ID]; !drop {
						kept = append(kept, n.ID)
					}
				}
				_ = s.store.SetGroupNodes(c, gid, kept)
			})
			resp.GroupBindings = append(resp.GroupBindings, wizardGroupBinding{
				GroupID:         gb.GroupID,
				GroupName:       gb.GroupName,
				ExistingNodeIDs: oldIDs,
				AddedNodeIDs:    append([]string(nil), gb.AddedNodeIDs...),
				MergedNodeIDs:   mergedIDs,
			})
		}
		unlockGroups()
		if groupErr != nil {
			runRollbacks()
			return nil, groupErr
		}
	}

	// Step 6: Bump desired_version & notify Entry, Landing/Target, and group machines.
	affected := make(map[string]struct{}, len(plan.affectedMachineIDs)+2)
	for _, mid := range plan.affectedMachineIDs {
		affected[mid] = struct{}{}
	}
	for _, gb := range resp.GroupBindings {
		nodes, err := s.store.ListNodesForGroup(ctx, gb.GroupID)
		if err == nil {
			s.collectMachinesFromNodes(ctx, nodes, affected)
		}
	}
	affectedIDs := make([]string, 0, len(affected))
	for mid := range affected {
		affectedIDs = append(affectedIDs, mid)
	}
	sort.Strings(affectedIDs)
	s.bumpAndNotifyMachines(ctx, affectedIDs...)

	return resp, nil
}

// ============================================================================
// Mode-Specific Helpers
// ============================================================================

func (s *Server) buildChainLandingInbound(
	ctx context.Context,
	machineID string,
	existingInbounds []domain.Inbound,
	li *wizardLandingInboundInput,
	chainID string,
) (domain.Inbound, error) {
	proto := li.Protocol
	if proto == "" {
		proto = domain.ProtocolVLESS
	}
	if proto != domain.ProtocolVLESS && proto != domain.ProtocolTrojan && proto != domain.ProtocolHysteria2 {
		return domain.Inbound{}, fmt.Errorf("%w: unsupported landing_inbound.protocol %q", domain.ErrInvalidInput, proto)
	}
	port := li.ListenPort
	if port == 0 {
		port = 1443
	}
	if port < 1 || port > 65535 {
		return domain.Inbound{}, fmt.Errorf("%w: landing_inbound.listen_port %d out of range", domain.ErrInvalidInput, port)
	}
	tag := firstNonEmpty(li.Tag, "chain-land-"+chainID[:8])
	tlsMode := li.TLSMode
	if tlsMode == "" {
		if proto == domain.ProtocolVLESS {
			tlsMode = domain.TLSModeReality
		} else {
			tlsMode = domain.TLSModeNone
		}
	}

	transportJSON := "{}"
	if strings.EqualFold(strings.TrimSpace(li.Transport), "ws") {
		wsPath := strings.TrimSpace(li.WSPath)
		if wsPath == "" {
			wsPath = "/ws"
		}
		tb, _ := json.Marshal(map[string]any{"type": "ws", "path": wsPath})
		transportJSON = string(tb)
	}

	var inb domain.Inbound
	switch tlsMode {
	case domain.TLSModeNone:
		inb = domain.Inbound{
			ID:            uuid.NewString(),
			MachineID:     machineID,
			Tag:           tag,
			Protocol:      proto,
			Listen:        "0.0.0.0",
			ListenPort:    port,
			TLSMode:       domain.TLSModeNone,
			TransportJSON: transportJSON,
			SettingsJSON:  "{}",
			Enabled:       true,
		}
	case domain.TLSModeReality:
		if proto != domain.ProtocolVLESS {
			return domain.Inbound{}, fmt.Errorf("%w: landing_inbound reality requires protocol vless", domain.ErrInvalidInput)
		}
		var err error
		inb, _, _, _, _, err = s.buildRealityInbound(machineID, tag, "0.0.0.0", port, &wizardVLESSRealityInput{
			Enabled:         true,
			Tag:             tag,
			ListenPort:      port,
			ServerName:      li.ServerName,
			HandshakeServer: li.HandshakeServer,
			HandshakePort:   li.HandshakePort,
			PrivateKey:      li.PrivateKey,
			PublicKey:       li.PublicKey,
			ShortID:         li.ShortID,
		})
		if err != nil {
			return domain.Inbound{}, err
		}
		inb.TransportJSON = transportJSON
	default:
		return domain.Inbound{}, fmt.Errorf("%w: landing_inbound tls_mode %q not supported for auto-create", domain.ErrInvalidInput, tlsMode)
	}

	if err := s.checkPlannedInboundConflicts(ctx, existingInbounds, inb); err != nil {
		return domain.Inbound{}, err
	}
	return inb, nil
}

func (s *Server) buildRelayTargetAndClientOutbound(
	ctx context.Context,
	targetMachine domain.Machine,
	targetInb domain.Inbound,
	requestedOutType domain.OutboundType,
	chainID string,
	overrideServer string,
	overridePort int,
) (domain.OutboundType, map[string]any, domain.Inbound, string, map[string]any, error) {
	if targetInb.Protocol != domain.ProtocolVLESS &&
		targetInb.Protocol != domain.ProtocolTrojan &&
		targetInb.Protocol != domain.ProtocolHysteria2 {
		return "", nil, domain.Inbound{}, "", nil, fmt.Errorf("%w: landing inbound %q protocol %q cannot be relayed", domain.ErrInvalidInput, targetInb.Tag, targetInb.Protocol)
	}

	outType := requestedOutType
	if outType == "" {
		outType = domain.OutboundType(targetInb.Protocol)
	}
	if string(outType) != string(targetInb.Protocol) {
		return "", nil, domain.Inbound{}, "", nil, fmt.Errorf("%w: outbound_type %q does not match landing inbound protocol %q", domain.ErrInvalidInput, outType, targetInb.Protocol)
	}

	settings := map[string]any{}
	if strings.TrimSpace(targetInb.SettingsJSON) != "" {
		if err := json.Unmarshal([]byte(targetInb.SettingsJSON), &settings); err != nil || settings == nil {
			return "", nil, domain.Inbound{}, "", nil, fmt.Errorf("%w: landing inbound %q has invalid settings_json", domain.ErrInvalidInput, targetInb.Tag)
		}
	}

	// Parse TransportJSON early so VLESS flow propagation matches compiler TCP/TLS rules.
	var trMap map[string]any
	transportType := ""
	if strings.TrimSpace(targetInb.TransportJSON) != "" && strings.TrimSpace(targetInb.TransportJSON) != "{}" {
		if err := json.Unmarshal([]byte(targetInb.TransportJSON), &trMap); err == nil && len(trMap) > 0 {
			transportType = strings.ToLower(stringMapVal(trMap, "type"))
		}
	}
	isTCP := transportType == "" || transportType == "tcp"

	vlessFlow := ""
	if targetInb.Protocol == domain.ProtocolVLESS && targetInb.TLSMode != domain.TLSModeNone && targetInb.TLSMode != "" && isTCP {
		if flow := stringMapVal(settings, "flow"); flow != "" {
			vlessFlow = flow
		} else if targetInb.TLSMode == domain.TLSModeReality {
			vlessFlow = "xtls-rprx-vision"
		}
	}

	relayName := "relay-" + chainID[:8]
	relayCred := uuid.NewString()

	relayEntry := map[string]any{
		"name": relayName,
	}
	if targetInb.Protocol == domain.ProtocolVLESS {
		relayEntry["uuid"] = relayCred
		if vlessFlow != "" {
			relayEntry["flow"] = vlessFlow
		}
	} else {
		relayEntry["password"] = relayCred
	}

	updatedInb, err := appendRelayUserToInbound(targetInb, relayEntry)
	if err != nil {
		return "", nil, domain.Inbound{}, "", nil, err
	}

	server := strings.TrimSpace(overrideServer)
	if server == "" {
		server = firstNonEmpty(targetMachine.PublicIP, stringMapVal(settings, "server_name"))
	}
	if server == "" && targetInb.CertificateID != nil && *targetInb.CertificateID != "" {
		if c, cErr := s.store.GetCertificate(ctx, *targetInb.CertificateID); cErr == nil && c != nil && len(c.Domains) > 0 {
			for _, d := range c.Domains {
				if !strings.Contains(d, "*") {
					server = d
					break
				}
			}
		}
	}
	if server == "" {
		return "", nil, domain.Inbound{}, "", nil, fmt.Errorf("%w: landing machine %q has no public_ip or server_name", domain.ErrInvalidInput, targetMachine.ID)
	}
	port := overridePort
	if port <= 0 {
		port = targetInb.ListenPort
	}

	params := map[string]any{
		"server":      server,
		"server_port": port,
	}
	if targetInb.Protocol == domain.ProtocolVLESS {
		params["uuid"] = relayCred
		if vlessFlow != "" {
			params["flow"] = vlessFlow
		}
	} else {
		params["password"] = relayCred
	}

	if transportType != "" && transportType != "tcp" && len(trMap) > 0 {
		params["transport"] = trMap
	}

	if targetInb.Protocol == domain.ProtocolHysteria2 {
		if rawObfs, has := settings["obfs"]; has && rawObfs != nil {
			params["obfs"] = rawObfs
		}
		if rawObfsType, has := settings["obfs_type"]; has && rawObfsType != nil {
			params["obfs_type"] = rawObfsType
		}
		if rawObfsPass, has := settings["obfs_password"]; has && rawObfsPass != nil {
			params["obfs_password"] = rawObfsPass
		}
	}

	// Map TLSMode into client outbound.
	switch targetInb.TLSMode {
	case domain.TLSModeReality:
		realityMap, _ := settings["reality"].(map[string]any)
		sni := firstNonEmpty(stringMapVal(realityMap, "server_name"), stringMapVal(settings, "server_name"))
		if sni == "" {
			if hs, ok := realityMap["handshake"].(map[string]any); ok {
				sni = stringMapVal(hs, "server")
			}
		}
		if sni == "" {
			sni = "www.microsoft.com"
		}
		pubKey := firstNonEmpty(stringMapVal(realityMap, "public_key"), stringMapVal(settings, "public_key"))
		if pubKey == "" {
			plainKey := firstNonEmpty(stringMapVal(realityMap, "private_key"), stringMapVal(settings, "private_key"))
			encKey := firstNonEmpty(stringMapVal(realityMap, "private_key_enc"), stringMapVal(settings, "private_key_enc"))
			if plainKey == "" && encKey != "" && len(s.cfg.MasterKey) == 32 {
				if dec, dErr := crypto.DecryptAESGCM(s.cfg.MasterKey, encKey); dErr == nil {
					plainKey = string(dec)
				}
			}
			if plainKey != "" {
				if derived, dErr := deriveRealityPublicKey(plainKey); dErr == nil {
					pubKey = derived
				}
			}
		}
		if pubKey == "" {
			return "", nil, domain.Inbound{}, "", nil, fmt.Errorf("%w: landing reality inbound %q missing public_key", domain.ErrInvalidInput, targetInb.Tag)
		}
		shortID := firstShortID(realityMap, settings)
		tlsBlock := map[string]any{
			"enabled":     true,
			"server_name": sni,
			"utls": map[string]any{
				"enabled":     true,
				"fingerprint": "chrome",
			},
			"reality": map[string]any{
				"enabled":    true,
				"public_key": pubKey,
				"short_id":   shortID,
			},
		}
		params["tls"] = tlsBlock

	case domain.TLSModeACMECert:
		sni := stringMapVal(settings, "server_name")
		if sni == "" && targetInb.CertificateID != nil && *targetInb.CertificateID != "" {
			if c, cErr := s.store.GetCertificate(ctx, *targetInb.CertificateID); cErr == nil && c != nil && len(c.Domains) > 0 {
				for _, d := range c.Domains {
					if !strings.Contains(d, "*") {
						sni = d
						break
					}
				}
			}
		}
		tlsBlock := map[string]any{
			"enabled": true,
		}
		if sni != "" {
			tlsBlock["server_name"] = sni
		}
		if targetInb.Protocol == domain.ProtocolHysteria2 {
			tlsBlock["alpn"] = []string{"h3"}
		}
		if targetInb.CertificateID != nil && strings.TrimSpace(*targetInb.CertificateID) != "" {
			if c, cErr := s.store.GetCertificate(ctx, *targetInb.CertificateID); cErr == nil && c != nil && c.ACMEProvider == "self_signed" {
				tlsBlock["insecure"] = true
			}
		} else if overrideServer == "127.0.0.1" {
			tlsBlock["insecure"] = true
		}
		params["tls"] = tlsBlock
	}

	kind := "relay_" + string(outType)
	builtType, builtSettings, err := compiler.BuildOutboundTemplate(kind, params)
	if err != nil {
		return "", nil, domain.Inbound{}, "", nil, err
	}
	return builtType, builtSettings, updatedInb, relayCred, relayEntry, nil
}

func buildChainRouteMatch(req chainRequest, entryInbound *domain.Inbound) (map[string]any, string, []string, error) {
	matchObj := map[string]any{}
	routeMode := strings.ToLower(strings.TrimSpace(req.RouteMode))

	if raw := strings.TrimSpace(req.RouteMatchJSON); raw != "" {
		if err := json.Unmarshal([]byte(raw), &matchObj); err != nil || matchObj == nil {
			return nil, "", nil, fmt.Errorf("%w: route_match_json must be a JSON object", domain.ErrInvalidInput)
		}
		if routeMode == "" {
			routeMode = "custom"
		}
	}

	ruleSets := parseStringSliceAny(matchObj["rule_set"])
	if reqRS := normalizeWizardStringSlice(req.RuleSet); len(reqRS) > 0 {
		ruleSets = mergeUniqueIDs(ruleSets, reqRS)
		if routeMode == "" {
			routeMode = "rule_set"
		}
	}
	if routeMode == "ai_split" {
		presetObj, err := compiler.BuildRouteRulePreset("ai_to_landing", nil)
		if err != nil {
			return nil, "", nil, err
		}
		ruleSets = mergeUniqueIDs(parseStringSliceAny(presetObj["rule_set"]), ruleSets)
	}
	if len(ruleSets) > 0 {
		matchObj["rule_set"] = ruleSets
	}

	if ds := normalizeWizardStringSlice(req.DomainSuffix); len(ds) > 0 {
		matchObj["domain_suffix"] = mergeUniqueIDs(parseStringSliceAny(matchObj["domain_suffix"]), ds)
		if routeMode == "" {
			routeMode = "custom"
		}
	}
	if dom := normalizeWizardStringSlice(req.Domain); len(dom) > 0 {
		matchObj["domain"] = mergeUniqueIDs(parseStringSliceAny(matchObj["domain"]), dom)
		if routeMode == "" {
			routeMode = "custom"
		}
	}
	if cidrs := normalizeWizardStringSlice(req.IPCIDR); len(cidrs) > 0 {
		matchObj["ip_cidr"] = mergeUniqueIDs(parseStringSliceAny(matchObj["ip_cidr"]), cidrs)
		if routeMode == "" {
			routeMode = "custom"
		}
	}

	if routeMode == "inbound" && entryInbound != nil && matchObj["inbound"] == nil {
		matchObj["inbound"] = []string{entryInbound.Tag}
	}

	if len(matchObj) == 0 {
		if entryInbound != nil {
			matchObj["inbound"] = []string{entryInbound.Tag}
			if routeMode == "" {
				routeMode = "inbound"
			}
		} else {
			matchObj["network"] = []string{"tcp", "udp"}
			if routeMode == "" {
				routeMode = "network"
			}
		}
	}

	if ruleSets == nil {
		ruleSets = []string{}
	}
	return matchObj, routeMode, ruleSets, nil
}

func selectPrimaryInbound(inbounds []domain.Inbound) *domain.Inbound {
	var candidates []domain.Inbound
	for _, inb := range inbounds {
		if inb.Enabled {
			candidates = append(candidates, inb)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if (candidates[i].ListenPort == 443) != (candidates[j].ListenPort == 443) {
			return candidates[i].ListenPort == 443
		}
		if candidates[i].ListenPort != candidates[j].ListenPort {
			return candidates[i].ListenPort < candidates[j].ListenPort
		}
		if !candidates[i].CreatedAt.Equal(candidates[j].CreatedAt) {
			return candidates[i].CreatedAt.Before(candidates[j].CreatedAt)
		}
		return candidates[i].ID < candidates[j].ID
	})
	picked := candidates[0]
	return &picked
}

func extractInboundNodeDefaults(inb domain.Inbound) (string, bool) {
	tlsEnabled := inb.TLSMode != domain.TLSModeNone && inb.TLSMode != ""
	var sni string
	if strings.TrimSpace(inb.SettingsJSON) != "" {
		var settings map[string]any
		if json.Unmarshal([]byte(inb.SettingsJSON), &settings) == nil && settings != nil {
			sni = stringMapVal(settings, "server_name")
			if sni == "" {
				if r, ok := settings["reality"].(map[string]any); ok {
					sni = stringMapVal(r, "server_name")
				}
			}
		}
	}
	return sni, tlsEnabled
}

func firstShortID(realityMap, settings map[string]any) string {
	for _, m := range []map[string]any{realityMap, settings} {
		if m == nil {
			continue
		}
		for _, key := range []string{"short_id", "short_ids"} {
			raw, exists := m[key]
			if !exists || raw == nil {
				continue
			}
			switch v := raw.(type) {
			case string:
				if t := strings.TrimSpace(v); t != "" {
					return t
				}
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			case []string:
				for _, s := range v {
					if strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
	}
	return ""
}

func parseStringSliceAny(raw any) []string {
	if raw == nil {
		return []string{}
	}
	switch v := raw.(type) {
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		return []string{}
	}
}

func parseStringOrSliceAny(raw any) []string {
	if raw == nil {
		return []string{}
	}
	switch v := raw.(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return []string{s}
		}
		return []string{}
	case []string:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		return []string{}
	}
}

func (s *Server) lockChainKeys(keys ...string) func() {
	unique := make([]string, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		if k == "" {
			continue
		}
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		unique = append(unique, k)
	}
	sort.Strings(unique)
	if len(unique) == 0 {
		return func() {}
	}
	mus := make([]*sync.Mutex, len(unique))
	s.chainMu.Lock()
	if s.chainLocks == nil {
		s.chainLocks = make(map[string]*sync.Mutex)
	}
	for i, k := range unique {
		m, ok := s.chainLocks[k]
		if !ok {
			m = &sync.Mutex{}
			s.chainLocks[k] = m
		}
		mus[i] = m
	}
	s.chainMu.Unlock()

	for _, m := range mus {
		m.Lock()
	}
	return func() {
		for i := len(mus) - 1; i >= 0; i-- {
			mus[i].Unlock()
		}
	}
}

func appendRelayUserToInbound(inb domain.Inbound, relayEntry map[string]any) (domain.Inbound, error) {
	settings := map[string]any{}
	if strings.TrimSpace(inb.SettingsJSON) != "" {
		if err := json.Unmarshal([]byte(inb.SettingsJSON), &settings); err != nil || settings == nil {
			return domain.Inbound{}, fmt.Errorf("%w: landing inbound %q has invalid settings_json", domain.ErrInvalidInput, inb.Tag)
		}
	}
	var relayUsers []any
	switch existing := settings["relay_users"].(type) {
	case []any:
		relayUsers = append(relayUsers, existing...)
	case nil:
	default:
		return domain.Inbound{}, fmt.Errorf("%w: landing inbound %q has non-array relay_users", domain.ErrInvalidInput, inb.Tag)
	}
	if len(relayEntry) > 0 {
		entryCopy := make(map[string]any, len(relayEntry))
		for k, v := range relayEntry {
			entryCopy[k] = v
		}
		relayUsers = append(relayUsers, entryCopy)
	}
	settings["relay_users"] = relayUsers

	updatedBytes, err := json.Marshal(settings)
	if err != nil {
		return domain.Inbound{}, err
	}
	out := inb
	out.SettingsJSON = string(updatedBytes)
	return out, nil
}

func removeRelayUserFromInbound(inb domain.Inbound, cred string) (domain.Inbound, bool, error) {
	if cred == "" {
		return inb, false, nil
	}
	settings := map[string]any{}
	if strings.TrimSpace(inb.SettingsJSON) != "" {
		if err := json.Unmarshal([]byte(inb.SettingsJSON), &settings); err != nil || settings == nil {
			return domain.Inbound{}, false, fmt.Errorf("%w: landing inbound %q has invalid settings_json", domain.ErrInvalidInput, inb.Tag)
		}
	}
	raw, exists := settings["relay_users"]
	if !exists || raw == nil {
		return inb, false, nil
	}
	existing, ok := raw.([]any)
	if !ok {
		return inb, false, nil
	}
	kept := make([]any, 0, len(existing))
	removed := false
	for _, item := range existing {
		m, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		if stringMapVal(m, "uuid") == cred || stringMapVal(m, "password") == cred {
			removed = true
			continue
		}
		kept = append(kept, item)
	}
	if !removed {
		return inb, false, nil
	}
	if len(kept) == 0 {
		delete(settings, "relay_users")
	} else {
		settings["relay_users"] = kept
	}
	updatedBytes, err := json.Marshal(settings)
	if err != nil {
		return domain.Inbound{}, false, err
	}
	out := inb
	out.SettingsJSON = string(updatedBytes)
	return out, true, nil
}

func validateBuiltinOutboundTag(tag string) error {
	if strings.HasPrefix(tag, "@builtin/") {
		return fmt.Errorf("%w: %q 这是系统保留名", domain.ErrInvalidInput, tag)
	}
	return nil
}

func validateChainOutboundTag(tag string, usedTags map[string]struct{}, entryID string) error {
	trimmed := strings.TrimSpace(tag)
	if trimmed == "" {
		return fmt.Errorf("%w: outbound tag must not be empty", domain.ErrInvalidInput)
	}
	if err := validateBuiltinOutboundTag(trimmed); err != nil {
		return err
	}
	switch strings.ToLower(trimmed) {
	case "direct", "block", "reject":
		return fmt.Errorf("%w: outbound tag %q is reserved", domain.ErrInvalidInput, trimmed)
	}
	if _, dup := usedTags[trimmed]; dup {
		return fmt.Errorf("%w: outbound tag %q already exists on entry machine %q", domain.ErrConflict, trimmed, entryID)
	}
	return nil
}

func isNonDetourableOutboundType(t domain.OutboundType) bool {
	return t == domain.OutboundTypeBlock || t == domain.OutboundTypeSelector || t == domain.OutboundTypeURLTest
}

func validateInlineHopSettings(idx int, hopType domain.OutboundType, settingsObj map[string]any) (map[string]any, error) {
	if hopType == domain.OutboundTypeWireGuard {
		if rawPeers, hasPeers := settingsObj["peers"]; hasPeers && rawPeers != nil {
			privKey := stringMapVal(settingsObj, "private_key")
			if privKey == "" {
				return nil, fmt.Errorf("%w: hop[%d] wireguard requires private_key", domain.ErrInvalidInput, idx)
			}
			addrs := parseStringOrSliceAny(settingsObj["address"])
			if len(addrs) == 0 {
				addrs = parseStringOrSliceAny(settingsObj["local_address"])
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("%w: hop[%d] wireguard requires address", domain.ErrInvalidInput, idx)
			}

			var rawPeerMaps []map[string]any
			switch ps := rawPeers.(type) {
			case []any:
				if len(ps) == 0 {
					return nil, fmt.Errorf("%w: hop[%d] wireguard peers must be non-empty", domain.ErrInvalidInput, idx)
				}
				rawPeerMaps = make([]map[string]any, 0, len(ps))
				for pIdx, item := range ps {
					pm, ok := item.(map[string]any)
					if !ok || pm == nil {
						return nil, fmt.Errorf("%w: hop[%d] wireguard peers[%d] must be a JSON object", domain.ErrInvalidInput, idx, pIdx)
					}
					rawPeerMaps = append(rawPeerMaps, pm)
				}
			case []map[string]any:
				if len(ps) == 0 {
					return nil, fmt.Errorf("%w: hop[%d] wireguard peers must be non-empty", domain.ErrInvalidInput, idx)
				}
				rawPeerMaps = ps
			default:
				return nil, fmt.Errorf("%w: hop[%d] wireguard peers must be an array", domain.ErrInvalidInput, idx)
			}

			normalizedPeers := make([]map[string]any, 0, len(rawPeerMaps))
			for pIdx, pm := range rawPeerMaps {
				if pm == nil {
					return nil, fmt.Errorf("%w: hop[%d] wireguard peers[%d] must be a JSON object", domain.ErrInvalidInput, idx, pIdx)
				}
				peerAddr := firstNonEmpty(stringMapVal(pm, "address"), stringMapVal(pm, "server"))
				if peerAddr == "" {
					return nil, fmt.Errorf("%w: hop[%d] wireguard peers[%d] requires address", domain.ErrInvalidInput, idx, pIdx)
				}
				peerPort, hasPort, portErr := wireGuardPeerPort(pm)
				if portErr != nil || !hasPort || peerPort < 1 || peerPort > 65535 {
					return nil, fmt.Errorf("%w: hop[%d] wireguard peers[%d] requires valid port [1, 65535]", domain.ErrInvalidInput, idx, pIdx)
				}
				peerPub := stringMapVal(pm, "public_key")
				if peerPub == "" {
					return nil, fmt.Errorf("%w: hop[%d] wireguard peers[%d] requires public_key", domain.ErrInvalidInput, idx, pIdx)
				}
				normPeer := make(map[string]any, len(pm)+2)
				for k, v := range pm {
					normPeer[k] = v
				}
				delete(normPeer, "server")
				delete(normPeer, "server_port")
				normPeer["address"] = peerAddr
				normPeer["port"] = peerPort
				normPeer["public_key"] = peerPub
				if _, hasAllowed := normPeer["allowed_ips"]; !hasAllowed || normPeer["allowed_ips"] == nil {
					normPeer["allowed_ips"] = []string{"0.0.0.0/0", "::/0"}
				}
				normalizedPeers = append(normalizedPeers, normPeer)
			}

			normalized := make(map[string]any, len(settingsObj)+2)
			for k, v := range settingsObj {
				normalized[k] = v
			}
			delete(normalized, "local_address")
			normalized["address"] = addrs
			normalized["private_key"] = privKey
			normalized["peers"] = normalizedPeers
			return normalized, nil
		}
		_, normalized, err := compiler.BuildOutboundTemplate("warp", settingsObj)
		if err != nil {
			return nil, fmt.Errorf("hop[%d]: %w", idx, err)
		}
		return normalized, nil
	}
	_, normalized, err := compiler.BuildOutboundTemplate(string(hopType), settingsObj)
	if err != nil {
		return nil, fmt.Errorf("hop[%d]: %w", idx, err)
	}
	return normalized, nil
}

func wireGuardPeerPort(pm map[string]any) (int, bool, error) {
	for _, key := range []string{"port", "server_port"} {
		raw, exists := pm[key]
		if !exists || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case int:
			return v, true, nil
		case int64:
			return int(v), true, nil
		case float64:
			if float64(int(v)) != v {
				return 0, true, fmt.Errorf("expected integer port, got %v", v)
			}
			return int(v), true, nil
		case json.Number:
			n, err := v.Int64()
			if err != nil {
				return 0, true, err
			}
			return int(n), true, nil
		default:
			return 0, true, fmt.Errorf("expected integer port, got %T", raw)
		}
	}
	return 0, false, nil
}
