package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/compiler"
)

// ============================================================================
// Outbounds CRUD (/api/outbounds)
// ============================================================================

type outboundCreateRequest struct {
	MachineID        string              `json:"machine_id"`
	Tag              string              `json:"tag"`
	Type             domain.OutboundType `json:"type"`
	DetourOutboundID *string             `json:"detour_outbound_id"`
	SettingsJSON     string              `json:"settings_json"`
	Enabled          *bool               `json:"enabled"`
}

type outboundUpdateRequest struct {
	MachineID        *string              `json:"machine_id"`
	Tag              *string              `json:"tag"`
	Type             *domain.OutboundType `json:"type"`
	DetourOutboundID nullableString       `json:"detour_outbound_id"`
	SettingsJSON     *string              `json:"settings_json"`
	Enabled          *bool                `json:"enabled"`
}

func isValidOutboundType(t domain.OutboundType) bool {
	return t.Valid()
}

func (s *Server) routeOutbounds(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			s.handleListOutbounds(w, r)
		case http.MethodPost:
			s.handleCreateOutbound(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			s.handleGetOutbound(w, r, id)
		case http.MethodPut, http.MethodPatch:
			s.handleUpdateOutbound(w, r, id)
		case http.MethodDelete:
			s.handleDeleteOutbound(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleListOutbounds(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	machineID := strings.TrimSpace(r.URL.Query().Get("machine_id"))
	var (
		items []domain.Outbound
		err   error
	)
	if machineID != "" {
		items, err = s.store.ListOutboundsByMachine(ctx, machineID)
	} else {
		items, err = s.store.ListOutbounds(ctx)
	}
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []domain.Outbound{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleGetOutbound(w http.ResponseWriter, r *http.Request, id string) {
	out, err := s.store.GetOutbound(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateOutbound(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req outboundCreateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	machineID := strings.TrimSpace(req.MachineID)
	if machineID == "" {
		writeJSONError(w, http.StatusBadRequest, "machine_id is required")
		return
	}
	if _, err := s.store.GetMachine(ctx, machineID); err != nil {
		writeDomainError(w, err)
		return
	}

	tag := strings.TrimSpace(req.Tag)
	if tag == "" {
		writeJSONError(w, http.StatusBadRequest, "tag is required")
		return
	}
	if err := validateBuiltinOutboundTag(tag); err != nil {
		writeDomainError(w, err)
		return
	}
	if !isValidOutboundType(req.Type) {
		writeJSONError(w, http.StatusBadRequest, "invalid outbound type")
		return
	}
	settingsJSON, err := normalizeJSONObjectString(req.SettingsJSON)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid settings_json")
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	var detourID *string
	if req.DetourOutboundID != nil {
		if trimmed := strings.TrimSpace(*req.DetourOutboundID); trimmed != "" {
			detourID = &trimmed
		}
	}

	existing, err := s.store.ListOutboundsByMachine(ctx, machineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	for _, item := range existing {
		if strings.TrimSpace(item.Tag) == tag {
			writeDomainError(w, fmt.Errorf("%w: outbound tag %q already exists on machine %s", domain.ErrConflict, tag, machineID))
			return
		}
	}

	candidate := &domain.Outbound{
		ID:               uuid.NewString(),
		MachineID:        machineID,
		Tag:              tag,
		Type:             req.Type,
		DetourOutboundID: detourID,
		SettingsJSON:     settingsJSON,
		Enabled:          enabled,
	}

	merged := append(append([]domain.Outbound(nil), existing...), *candidate)
	if err := s.validateOutboundDetour(ctx, candidate, merged); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := s.dryRunCompileMachine(ctx, machineID, machineCompileOverrides{outbounds: merged}); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := s.store.CreateOutbound(ctx, candidate); err != nil {
		writeDomainError(w, err)
		return
	}
	s.bumpAndNotifyMachines(ctx, candidate.MachineID)
	writeJSON(w, http.StatusCreated, candidate)
}

func (s *Server) handleUpdateOutbound(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetOutbound(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	oldMachineID := cur.MachineID

	var req outboundUpdateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.MachineID != nil {
		mid := strings.TrimSpace(*req.MachineID)
		if mid == "" {
			writeJSONError(w, http.StatusBadRequest, "machine_id must not be empty")
			return
		}
		if _, err := s.store.GetMachine(ctx, mid); err != nil {
			writeDomainError(w, err)
			return
		}
		cur.MachineID = mid
	}
	if req.Tag != nil {
		tag := strings.TrimSpace(*req.Tag)
		if tag == "" {
			writeJSONError(w, http.StatusBadRequest, "tag must not be empty")
			return
		}
		if tag != cur.Tag {
			if err := validateBuiltinOutboundTag(tag); err != nil {
				writeDomainError(w, err)
				return
			}
		}
		cur.Tag = tag
	}
	if req.Type != nil {
		if !isValidOutboundType(*req.Type) {
			writeJSONError(w, http.StatusBadRequest, "invalid outbound type")
			return
		}
		cur.Type = *req.Type
	}
	if req.DetourOutboundID.Set {
		if req.DetourOutboundID.Value == nil || strings.TrimSpace(*req.DetourOutboundID.Value) == "" {
			cur.DetourOutboundID = nil
		} else {
			trimmed := strings.TrimSpace(*req.DetourOutboundID.Value)
			cur.DetourOutboundID = &trimmed
		}
	}
	if req.SettingsJSON != nil {
		sj, err := normalizeJSONObjectString(*req.SettingsJSON)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid settings_json")
			return
		}
		cur.SettingsJSON = sj
	} else if strings.TrimSpace(cur.SettingsJSON) == "" {
		cur.SettingsJSON = "{}"
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}

	existingTarget, err := s.store.ListOutboundsByMachine(ctx, cur.MachineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	mergedTarget := make([]domain.Outbound, 0, len(existingTarget)+1)
	replaced := false
	for _, item := range existingTarget {
		if item.ID == cur.ID {
			mergedTarget = append(mergedTarget, *cur)
			replaced = true
			continue
		}
		if strings.TrimSpace(item.Tag) == cur.Tag {
			writeDomainError(w, fmt.Errorf("%w: outbound tag %q already exists on machine %s", domain.ErrConflict, cur.Tag, cur.MachineID))
			return
		}
		mergedTarget = append(mergedTarget, item)
	}
	if !replaced {
		mergedTarget = append(mergedTarget, *cur)
	}

	if err := s.validateOutboundDetour(ctx, cur, mergedTarget); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := s.dryRunCompileMachine(ctx, cur.MachineID, machineCompileOverrides{outbounds: mergedTarget}); err != nil {
		writeDomainError(w, err)
		return
	}
	if oldMachineID != cur.MachineID {
		oldOutbounds, err := s.store.ListOutboundsByMachine(ctx, oldMachineID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		remainingOld := make([]domain.Outbound, 0, len(oldOutbounds))
		for _, item := range oldOutbounds {
			if item.ID == cur.ID {
				continue
			}
			if item.DetourOutboundID != nil && *item.DetourOutboundID == cur.ID {
				writeDomainError(w, fmt.Errorf("%w: outbound %q is still referenced as detour by outbound %q on machine %s", domain.ErrConflict, cur.ID, item.Tag, oldMachineID))
				return
			}
			remainingOld = append(remainingOld, item)
		}
		if err := s.dryRunCompileMachine(ctx, oldMachineID, machineCompileOverrides{outbounds: remainingOld}); err != nil {
			writeDomainError(w, err)
			return
		}
	}

	if err := s.store.UpdateOutbound(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}
	s.bumpAndNotifyMachines(ctx, oldMachineID, cur.MachineID)
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handleDeleteOutbound(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetOutbound(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	outbounds, err := s.store.ListOutboundsByMachine(ctx, cur.MachineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	for _, item := range outbounds {
		if item.ID == cur.ID || !item.Enabled {
			continue
		}
		if item.DetourOutboundID != nil && strings.TrimSpace(*item.DetourOutboundID) == cur.ID {
			writeDomainError(w, fmt.Errorf("%w: outbound %q is referenced as detour by enabled outbound %q", domain.ErrConflict, cur.Tag, item.Tag))
			return
		}
	}

	tag := strings.TrimSpace(cur.Tag)
	if tag != "direct" && tag != "block" && tag != "reject" {
		for _, item := range outbounds {
			if item.ID == cur.ID || !item.Enabled {
				continue
			}
			if item.Type == domain.OutboundTypeSelector || item.Type == domain.OutboundTypeURLTest {
				if settings, perr := parseSettingsObject(item.SettingsJSON); perr == nil {
					for _, member := range parseStringSliceAny(settings["outbounds"]) {
						if member == tag {
							writeDomainError(w, fmt.Errorf("%w: outbound %q is referenced by enabled group outbound %q", domain.ErrConflict, tag, item.Tag))
							return
						}
					}
				}
			}
		}
		rules, err := s.store.ListRouteRulesByMachine(ctx, cur.MachineID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		for _, rule := range rules {
			if !rule.Enabled {
				continue
			}
			if strings.TrimSpace(rule.OutboundTag) == tag {
				writeDomainError(w, fmt.Errorf("%w: outbound %q is referenced by enabled route rule %q", domain.ErrConflict, tag, rule.ID))
				return
			}
		}
	}

	if err := s.store.DeleteOutbound(ctx, id); err != nil {
		writeDomainError(w, err)
		return
	}
	s.bumpAndNotifyMachines(ctx, cur.MachineID)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) validateOutboundDetour(ctx context.Context, candidate *domain.Outbound, machineOutbounds []domain.Outbound) error {
	candSettings, err := parseSettingsObject(candidate.SettingsJSON)
	if err != nil {
		return fmt.Errorf("%w: outbound %q settings_json: %v", domain.ErrInvalidInput, candidate.Tag, err)
	}
	if rawDetour, hasDetour := candSettings["detour"]; hasDetour && rawDetour != nil {
		if d, ok := rawDetour.(string); !ok || strings.TrimSpace(d) != "" {
			return fmt.Errorf("%w: outbound %q cannot specify settings_json.detour; use detour_outbound_id", domain.ErrInvalidInput, candidate.Tag)
		}
	}

	if candidate.DetourOutboundID != nil && strings.TrimSpace(*candidate.DetourOutboundID) != "" {
		if candidate.Type == domain.OutboundTypeBlock || candidate.Type == domain.OutboundTypeSelector || candidate.Type == domain.OutboundTypeURLTest {
			return fmt.Errorf("%w: %s outbound %q cannot set detour_outbound_id", domain.ErrInvalidInput, candidate.Type, candidate.Tag)
		}
		detourID := strings.TrimSpace(*candidate.DetourOutboundID)
		if detourID == candidate.ID {
			return fmt.Errorf("%w: outbound %q cannot detour to itself", domain.ErrInvalidInput, candidate.Tag)
		}
		target, err := s.store.GetOutbound(ctx, detourID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return fmt.Errorf("%w: detour_outbound_id %q not found", domain.ErrInvalidInput, detourID)
			}
			return err
		}
		if target.MachineID != candidate.MachineID {
			return fmt.Errorf("%w: detour_outbound_id %q belongs to machine %q, not %q", domain.ErrInvalidInput, detourID, target.MachineID, candidate.MachineID)
		}
		if target.Type == domain.OutboundTypeBlock || target.Type == domain.OutboundTypeSelector || target.Type == domain.OutboundTypeURLTest {
			return fmt.Errorf("%w: outbound %q cannot detour through %s outbound %q", domain.ErrInvalidInput, candidate.Tag, target.Type, target.Tag)
		}
	}
	if err := validateAllOutboundDetourDAG(machineOutbounds); err != nil {
		return err
	}
	return validateAllOutboundGroups(candidate, machineOutbounds)
}

func parseSettingsObject(raw string) (map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return map[string]any{}, nil
	}
	return obj, nil
}

func validateAllOutboundGroups(candidate *domain.Outbound, machineOutbounds []domain.Outbound) error {
	knownTags := make(map[string]struct{}, len(machineOutbounds)+1)
	knownTags["direct"] = struct{}{}
	for _, out := range machineOutbounds {
		if out.Type == domain.OutboundTypeBlock {
			continue
		}
		if t := strings.TrimSpace(out.Tag); t != "" {
			knownTags[t] = struct{}{}
		}
	}

	groupMembersByTag := make(map[string][]string)
	for _, out := range machineOutbounds {
		if out.Type != domain.OutboundTypeSelector && out.Type != domain.OutboundTypeURLTest {
			continue
		}
		tag := strings.TrimSpace(out.Tag)
		settings, err := parseSettingsObject(out.SettingsJSON)
		if err != nil {
			if out.ID == candidate.ID {
				return fmt.Errorf("%w: outbound %q settings_json: %v", domain.ErrInvalidInput, tag, err)
			}
			continue
		}
		members, err := compiler.ValidateGroupOutboundSettings(tag, settings, knownTags)
		if err != nil {
			if out.ID == candidate.ID || out.Enabled {
				return err
			}
			continue
		}
		groupMembersByTag[tag] = members
	}
	return compiler.ValidateGroupDAG(groupMembersByTag)
}

func validateAllOutboundDetourDAG(outbounds []domain.Outbound) error {
	detourByID := make(map[string]string, len(outbounds))
	tagByID := make(map[string]string, len(outbounds))
	for _, out := range outbounds {
		if out.ID == "" {
			continue
		}
		tagByID[out.ID] = out.Tag
		if out.DetourOutboundID != nil && strings.TrimSpace(*out.DetourOutboundID) != "" {
			detourByID[out.ID] = strings.TrimSpace(*out.DetourOutboundID)
		}
	}
	if len(detourByID) == 0 {
		return nil
	}

	ids := make([]string, 0, len(detourByID))
	for id := range detourByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	state := make(map[string]uint8, len(outbounds)) // 0=unvisited, 1=visiting, 2=done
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

// ============================================================================
// Route Rules CRUD (/api/route-rules)
// ============================================================================

type routeRuleCreateRequest struct {
	MachineID   string `json:"machine_id"`
	Priority    int    `json:"priority"`
	MatchJSON   string `json:"match_json"`
	OutboundTag string `json:"outbound_tag"`
	Enabled     *bool  `json:"enabled"`
}

type routeRuleUpdateRequest struct {
	MachineID   *string `json:"machine_id"`
	Priority    *int    `json:"priority"`
	MatchJSON   *string `json:"match_json"`
	OutboundTag *string `json:"outbound_tag"`
	Enabled     *bool   `json:"enabled"`
}

func (s *Server) routeRouteRules(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			s.handleListRouteRules(w, r)
		case http.MethodPost:
			s.handleCreateRouteRule(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			s.handleGetRouteRule(w, r, id)
		case http.MethodPut, http.MethodPatch:
			s.handleUpdateRouteRule(w, r, id)
		case http.MethodDelete:
			s.handleDeleteRouteRule(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleListRouteRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	machineID := strings.TrimSpace(r.URL.Query().Get("machine_id"))
	var (
		items []domain.RouteRule
		err   error
	)
	if machineID != "" {
		items, err = s.store.ListRouteRulesByMachine(ctx, machineID)
	} else {
		items, err = s.store.ListRouteRules(ctx)
	}
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []domain.RouteRule{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleGetRouteRule(w http.ResponseWriter, r *http.Request, id string) {
	rule, err := s.store.GetRouteRule(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) handleCreateRouteRule(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req routeRuleCreateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	machineID := strings.TrimSpace(req.MachineID)
	if machineID == "" {
		writeJSONError(w, http.StatusBadRequest, "machine_id is required")
		return
	}
	if _, err := s.store.GetMachine(ctx, machineID); err != nil {
		writeDomainError(w, err)
		return
	}
	if req.Priority < 0 {
		writeJSONError(w, http.StatusBadRequest, "priority must be >= 0")
		return
	}
	outboundTag := strings.TrimSpace(req.OutboundTag)
	if outboundTag == "" {
		writeJSONError(w, http.StatusBadRequest, "outbound_tag is required")
		return
	}
	matchJSON, err := normalizeJSONObjectString(req.MatchJSON)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid match_json")
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	candidate := &domain.RouteRule{
		ID:          uuid.NewString(),
		MachineID:   machineID,
		Priority:    req.Priority,
		MatchJSON:   matchJSON,
		OutboundTag: outboundTag,
		Enabled:     enabled,
	}

	if err := s.validateRouteRuleCandidate(ctx, candidate); err != nil {
		writeDomainError(w, err)
		return
	}

	existingRules, err := s.store.ListRouteRulesByMachine(ctx, machineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	merged := append(append([]domain.RouteRule(nil), existingRules...), *candidate)
	if err := s.dryRunCompileMachine(ctx, machineID, machineCompileOverrides{routeRules: merged}); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := s.store.CreateRouteRule(ctx, candidate); err != nil {
		writeDomainError(w, err)
		return
	}
	s.bumpAndNotifyMachines(ctx, candidate.MachineID)
	writeJSON(w, http.StatusCreated, candidate)
}

func (s *Server) handleUpdateRouteRule(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetRouteRule(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	oldMachineID := cur.MachineID

	var req routeRuleUpdateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.MachineID != nil {
		mid := strings.TrimSpace(*req.MachineID)
		if mid == "" {
			writeJSONError(w, http.StatusBadRequest, "machine_id must not be empty")
			return
		}
		if _, err := s.store.GetMachine(ctx, mid); err != nil {
			writeDomainError(w, err)
			return
		}
		cur.MachineID = mid
	}
	if req.Priority != nil {
		if *req.Priority < 0 {
			writeJSONError(w, http.StatusBadRequest, "priority must be >= 0")
			return
		}
		cur.Priority = *req.Priority
	}
	if req.MatchJSON != nil {
		mj, err := normalizeJSONObjectString(*req.MatchJSON)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid match_json")
			return
		}
		cur.MatchJSON = mj
	} else if strings.TrimSpace(cur.MatchJSON) == "" {
		cur.MatchJSON = "{}"
	}
	if req.OutboundTag != nil {
		tag := strings.TrimSpace(*req.OutboundTag)
		if tag == "" {
			writeJSONError(w, http.StatusBadRequest, "outbound_tag must not be empty")
			return
		}
		cur.OutboundTag = tag
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}

	if err := s.validateRouteRuleCandidate(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}

	existingRules, err := s.store.ListRouteRulesByMachine(ctx, cur.MachineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	merged := make([]domain.RouteRule, 0, len(existingRules)+1)
	replaced := false
	for _, item := range existingRules {
		if item.ID == cur.ID {
			merged = append(merged, *cur)
			replaced = true
			continue
		}
		merged = append(merged, item)
	}
	if !replaced {
		merged = append(merged, *cur)
	}

	if err := s.dryRunCompileMachine(ctx, cur.MachineID, machineCompileOverrides{routeRules: merged}); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := s.store.UpdateRouteRule(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}
	s.bumpAndNotifyMachines(ctx, oldMachineID, cur.MachineID)
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handleDeleteRouteRule(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetRouteRule(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if err := s.store.DeleteRouteRule(ctx, id); err != nil {
		writeDomainError(w, err)
		return
	}
	s.bumpAndNotifyMachines(ctx, cur.MachineID)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// validateRouteRuleCandidate validates match_json syntax, outbound_tag existence,
// and explicitly blocks "action": "resolve" or non-empty "domain_strategy" toward
// any non-direct outbound even when the route rule is disabled.
func (s *Server) validateRouteRuleCandidate(ctx context.Context, rule *domain.RouteRule) error {
	var matchObj map[string]any
	if err := json.Unmarshal([]byte(rule.MatchJSON), &matchObj); err != nil || matchObj == nil {
		return fmt.Errorf("%w: match_json must be a JSON object", domain.ErrInvalidInput)
	}

	outbounds, err := s.store.ListOutboundsByMachine(ctx, rule.MachineID)
	if err != nil {
		return err
	}

	targetTag := strings.TrimSpace(rule.OutboundTag)
	var (
		matched    *domain.Outbound
		isDirect   bool
		knownTag   bool
		isDisabled bool
	)
	for i := range outbounds {
		if strings.TrimSpace(outbounds[i].Tag) == targetTag {
			matched = &outbounds[i]
			break
		}
	}
	if matched != nil {
		knownTag = true
		isDirect = isTrueDirectOutbound(*matched)
		isDisabled = !matched.Enabled
	} else {
		switch targetTag {
		case "direct":
			knownTag = true
			isDirect = true
		case "block", "reject":
			knownTag = true
			isDirect = false
		}
	}

	if !knownTag {
		return fmt.Errorf("%w: route rule references unknown outbound_tag %q on machine %s", domain.ErrInvalidInput, targetTag, rule.MachineID)
	}
	if rule.Enabled && isDisabled && targetTag != "direct" && targetTag != "block" && targetTag != "reject" {
		return fmt.Errorf("%w: route rule references disabled outbound_tag %q on machine %s", domain.ErrInvalidInput, targetTag, rule.MachineID)
	}

	if !isDirect {
		if rawAction, hasAction := matchObj["action"]; hasAction && rawAction != nil {
			if actionStr, ok := rawAction.(string); ok && strings.EqualFold(strings.TrimSpace(actionStr), "resolve") {
				return fmt.Errorf("%w: route rule cannot set action \"resolve\" on non-direct outbound %q", domain.ErrInvalidInput, targetTag)
			}
		}
		for _, stratKey := range []string{"domain_strategy", "strategy"} {
			if rawStrategy, hasStrategy := matchObj[stratKey]; hasStrategy && rawStrategy != nil {
				if stratStr, ok := rawStrategy.(string); !ok || strings.TrimSpace(stratStr) != "" {
					return fmt.Errorf("%w: route rule cannot set %s on non-direct outbound %q", domain.ErrInvalidInput, stratKey, targetTag)
				}
			}
		}
	}
	return nil
}

func isTrueDirectOutbound(out domain.Outbound) bool {
	if out.Type != domain.OutboundTypeDirect {
		return false
	}
	if out.DetourOutboundID != nil && strings.TrimSpace(*out.DetourOutboundID) != "" {
		return false
	}
	trimmed := strings.TrimSpace(out.SettingsJSON)
	if trimmed == "" {
		return true
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var settings map[string]any
	if err := dec.Decode(&settings); err != nil {
		return false
	}
	if settings == nil {
		return true
	}
	if rawDetour, ok := settings["detour"]; ok && rawDetour != nil {
		if d, ok := rawDetour.(string); !ok || strings.TrimSpace(d) != "" {
			return false
		}
	}
	if rawAddr, ok := settings["override_address"]; ok && rawAddr != nil {
		if addr, ok := rawAddr.(string); ok && strings.TrimSpace(addr) != "" {
			return false
		}
	}
	if rawPort, ok := settings["override_port"]; ok && rawPort != nil {
		switch p := rawPort.(type) {
		case json.Number:
			if n, err := p.Int64(); err == nil && n > 0 {
				return false
			}
		case float64:
			if p > 0 {
				return false
			}
		case int:
			if p > 0 {
				return false
			}
		case int64:
			if p > 0 {
				return false
			}
		case string:
			if strings.TrimSpace(p) != "" && strings.TrimSpace(p) != "0" {
				return false
			}
		}
	}
	return true
}

// ============================================================================
// Reverse Tunnels CRUD (/api/reverse-tunnels)
// ============================================================================

const maxReverseTunnelBandwidthMbps = 10000

type reverseTunnelCreateRequest struct {
	Name                    string                         `json:"name"`
	EntryMachineID          string                         `json:"entry_machine_id"`
	TargetMachineID         string                         `json:"target_machine_id"`
	Transport               domain.TunnelTransport         `json:"transport"`
	EntryListenEndpoint     string                         `json:"entry_listen_endpoint"`
	EntryBindAddr           string                         `json:"entry_bind_addr"`
	EntryLocalPort          int                            `json:"entry_local_port"`
	TargetInboundID         string                         `json:"target_inbound_id"`
	CertificateID           *string                        `json:"certificate_id"`
	Protocols               domain.TunnelProtocolMode      `json:"protocols"`
	TLSFingerprint          string                         `json:"tls_fingerprint"`
	CongestionControl       domain.TunnelCongestionControl `json:"congestion_control"`
	UpMbps                  int                            `json:"up_mbps"`
	DownMbps                int                            `json:"down_mbps"`
	ObfsType                domain.TunnelObfsType          `json:"obfs_type"`
	ObfsPassword            string                         `json:"obfs_password"`
	Enabled                 *bool                          `json:"enabled"`
	AutoCreateTargetInbound bool                           `json:"auto_create_target_inbound"`
	InnerProtocol           domain.InboundProtocol         `json:"inner_protocol"`
	AutoCreateEntryOutbound bool                           `json:"auto_create_entry_outbound"`
	EntryOutboundTag        string                         `json:"entry_outbound_tag"`
}

type reverseTunnelCreateResponse struct {
	domain.ReverseTunnel
	TargetInbound *domain.Inbound  `json:"target_inbound,omitempty"`
	EntryOutbound *domain.Outbound `json:"entry_outbound,omitempty"`
}

type reverseTunnelUpdateRequest struct {
	Name                *string                         `json:"name"`
	EntryMachineID      *string                         `json:"entry_machine_id"`
	TargetMachineID     *string                         `json:"target_machine_id"`
	Transport           *domain.TunnelTransport         `json:"transport"`
	EntryListenEndpoint *string                         `json:"entry_listen_endpoint"`
	EntryBindAddr       *string                         `json:"entry_bind_addr"`
	EntryLocalPort      *int                            `json:"entry_local_port"`
	TargetInboundID     *string                         `json:"target_inbound_id"`
	CertificateID       nullableString                  `json:"certificate_id"`
	Protocols           *domain.TunnelProtocolMode      `json:"protocols"`
	TLSFingerprint      *string                         `json:"tls_fingerprint"`
	CongestionControl   *domain.TunnelCongestionControl `json:"congestion_control"`
	UpMbps              *int                            `json:"up_mbps"`
	DownMbps            *int                            `json:"down_mbps"`
	ObfsType            *domain.TunnelObfsType          `json:"obfs_type"`
	ObfsPassword        *string                         `json:"obfs_password"`
	ClearObfsPassword   bool                            `json:"clear_obfs_password"`
	Enabled             *bool                           `json:"enabled"`
}

func (s *Server) routeReverseTunnels(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			s.handleListReverseTunnels(w, r)
		case http.MethodPost:
			s.handleCreateReverseTunnel(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			s.handleGetReverseTunnel(w, r, id)
		case http.MethodPut, http.MethodPatch:
			s.handleUpdateReverseTunnel(w, r, id)
		case http.MethodDelete:
			s.handleDeleteReverseTunnel(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleListReverseTunnels(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	machineID := strings.TrimSpace(r.URL.Query().Get("machine_id"))
	var (
		items []domain.ReverseTunnel
		err   error
	)
	if machineID != "" {
		items, err = s.store.ListReverseTunnelsByMachine(ctx, machineID)
	} else {
		items, err = s.store.ListReverseTunnels(ctx)
	}
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []domain.ReverseTunnel{}
	}
	for i := range items {
		s.enrichReverseTunnelView(&items[i])
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleGetReverseTunnel(w http.ResponseWriter, r *http.Request, id string) {
	tun, err := s.store.GetReverseTunnel(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.enrichReverseTunnelView(tun)
	writeJSON(w, http.StatusOK, tun)
}

func (s *Server) handleCreateReverseTunnel(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req reverseTunnelCreateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	entryID := strings.TrimSpace(req.EntryMachineID)
	targetID := strings.TrimSpace(req.TargetMachineID)
	targetInbID := strings.TrimSpace(req.TargetInboundID)
	if entryID == "" || targetID == "" {
		writeDomainError(w, fmt.Errorf("%w: entry_machine_id and target_machine_id are required", domain.ErrInvalidInput))
		return
	}
	if entryID == targetID {
		writeDomainError(w, fmt.Errorf("%w: entry_machine_id and target_machine_id must differ", domain.ErrInvalidInput))
		return
	}
	if req.AutoCreateTargetInbound && targetInbID != "" {
		writeDomainError(w, fmt.Errorf("%w: target_inbound_id must be empty when auto_create_target_inbound is true", domain.ErrInvalidInput))
		return
	}

	innerProto := domain.InboundProtocol(strings.ToLower(strings.TrimSpace(string(req.InnerProtocol))))
	if req.AutoCreateTargetInbound && innerProto == "" {
		innerProto = domain.ProtocolVLESS
	}
	if req.AutoCreateTargetInbound || innerProto != "" {
		switch innerProto {
		case domain.ProtocolVLESS, domain.ProtocolHysteria2, domain.ProtocolTrojan:
		default:
			writeDomainError(w, fmt.Errorf("%w: unsupported inner_protocol %q (expected vless, hysteria2, or trojan)", domain.ErrInvalidInput, innerProto))
			return
		}
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	certID, ok := s.resolveValidatedCertID(w, ctx, req.CertificateID)
	if !ok {
		return
	}
	protocols := domain.TunnelProtocolMode(strings.TrimSpace(string(req.Protocols)))
	if protocols == "" {
		protocols = domain.TunnelProtocolAuto
	}
	transport := domain.TunnelTransport(strings.TrimSpace(string(req.Transport)))
	cc, upMbps, downMbps, obfsType, obfsPassword, err := resolveCreateReverseTunnelQUICSettings(req, transport)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	autoCreateMode := req.AutoCreateTargetInbound || req.AutoCreateEntryOutbound
	// Always serialize tunnel creation across entry/target machines (including manual
	// target_inbound_id mode) so concurrent WAL readDB checks cannot race on port/obfs parity.
	unlock := s.lockChainKeys("machine:"+entryID, "machine:"+targetID)
	defer unlock()

	tun := &domain.ReverseTunnel{
		ID:                  uuid.NewString(),
		Name:                strings.TrimSpace(req.Name),
		EntryMachineID:      entryID,
		TargetMachineID:     targetID,
		Transport:           transport,
		EntryListenEndpoint: strings.TrimSpace(req.EntryListenEndpoint),
		EntryBindAddr:       strings.TrimSpace(req.EntryBindAddr),
		EntryLocalPort:      req.EntryLocalPort,
		TargetInboundID:     targetInbID,
		CertificateID:       certID,
		Protocols:           protocols,
		TLSFingerprint:      strings.ToLower(strings.TrimSpace(req.TLSFingerprint)),
		CongestionControl:   cc,
		UpMbps:              upMbps,
		DownMbps:            downMbps,
		ObfsType:            obfsType,
		Status:              "pending",
		Enabled:             enabled,
	}

	var (
		targetMachine          *domain.Machine
		existingEntryInbounds  []domain.Inbound
		existingEntryTunnels   []domain.ReverseTunnel
		existingEntryOutbounds []domain.Outbound
		targetInbounds         []domain.Inbound
		targetTunnels          []domain.ReverseTunnel
		plannedTargetInb       *domain.Inbound
		entryOutbound          *domain.Outbound
		relayCred              string
	)

	if autoCreateMode {
		if _, err = s.store.GetMachine(ctx, entryID); err != nil {
			writeDomainError(w, err)
			return
		}
		targetMachine, err = s.store.GetMachine(ctx, targetID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		existingEntryInbounds, err = s.store.ListInboundsByMachine(ctx, entryID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		existingEntryTunnels, err = s.store.ListReverseTunnelsByMachine(ctx, entryID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		targetInbounds, err = s.store.ListInboundsByMachine(ctx, targetID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		targetTunnels, err = s.store.ListReverseTunnelsByMachine(ctx, targetID)
		if err != nil {
			writeDomainError(w, err)
			return
		}

		if tun.EntryLocalPort == 0 {
			usedEntryPorts := map[int]struct{}{
				10085: {},
			}
			for _, in := range existingEntryInbounds {
				usedEntryPorts[in.ListenPort] = struct{}{}
			}
			for _, t := range existingEntryTunnels {
				if t.EntryMachineID != entryID {
					continue
				}
				usedEntryPorts[t.EntryLocalPort] = struct{}{}
				if p, hasPort := extractBindAddrPort(t.EntryBindAddr); hasPort {
					usedEntryPorts[p] = struct{}{}
				}
				if p, hasPort := extractReverseTunnelEntryPublicUDPPort(t); t.Enabled && hasPort {
					usedEntryPorts[p] = struct{}{}
				}
			}
			if p, hasPort := extractBindAddrPort(tun.EntryBindAddr); hasPort {
				usedEntryPorts[p] = struct{}{}
			}
			if p, hasPort := extractReverseTunnelEntryPublicUDPPort(*tun); tun.Enabled && hasPort {
				usedEntryPorts[p] = struct{}{}
			}
			freePort := allocateFreeMachinePort(18443, usedEntryPorts)
			if freePort == 0 {
				writeDomainError(w, fmt.Errorf("%w: no free entry_local_port available on machine %s", domain.ErrConflict, entryID))
				return
			}
			tun.EntryLocalPort = freePort
		}

		if req.AutoCreateTargetInbound {
			usedTargetPorts := map[int]struct{}{
				10085: {},
			}
			usedTargetTags := make(map[string]struct{}, len(targetInbounds))
			for _, in := range targetInbounds {
				usedTargetPorts[in.ListenPort] = struct{}{}
				usedTargetTags[in.Tag] = struct{}{}
			}
			for _, t := range targetTunnels {
				if t.EntryMachineID != targetID {
					continue
				}
				if t.EntryLocalPort > 0 {
					usedTargetPorts[t.EntryLocalPort] = struct{}{}
				}
				if p, hasPort := extractBindAddrPort(t.EntryBindAddr); hasPort {
					usedTargetPorts[p] = struct{}{}
				}
				if t.Enabled && innerProto == domain.ProtocolHysteria2 {
					if pubPort, hasPub := extractReverseTunnelEntryPublicUDPPort(t); hasPub {
						usedTargetPorts[pubPort] = struct{}{}
					}
				}
			}
			targetPort := allocateFreeMachinePort(10443, usedTargetPorts)
			if targetPort == 0 {
				writeDomainError(w, fmt.Errorf("%w: no free loopback port available on target machine %s", domain.ErrConflict, targetID))
				return
			}

			baseTargetTag := fmt.Sprintf("tun-rx-%s-%s", innerProto, tun.ID[:8])
			targetTag := baseTargetTag
			if _, dup := usedTargetTags[targetTag]; dup {
				for i := 2; ; i++ {
					cand := fmt.Sprintf("%s-%d", baseTargetTag, i)
					if _, exists := usedTargetTags[cand]; !exists {
						targetTag = cand
						break
					}
				}
			}

			tlsMode := domain.TLSModeNone
			if innerProto == domain.ProtocolHysteria2 {
				tlsMode = domain.TLSModeACMECert
			}
			plannedTargetInb = &domain.Inbound{
				ID:            uuid.NewString(),
				MachineID:     targetID,
				Tag:           targetTag,
				Protocol:      innerProto,
				Listen:        "127.0.0.1",
				ListenPort:    targetPort,
				TLSMode:       tlsMode,
				CertificateID: nil,
				TransportJSON: "{}",
				SettingsJSON:  "{}",
				Enabled:       true,
			}
			if err := checkInboundPortConflictsWithTunnels(targetTunnels, *plannedTargetInb); err != nil {
				writeDomainError(w, err)
				return
			}
			tun.TargetInboundID = plannedTargetInb.ID
		}
	}

	targetInb, err := s.validateReverseTunnelCandidateWithObfs(ctx, tun, "", plannedTargetInb, obfsPassword)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if req.AutoCreateEntryOutbound && !targetInb.Enabled {
		writeDomainError(w, fmt.Errorf("%w: target inbound %q must be enabled when auto_create_entry_outbound is true", domain.ErrInvalidInput, targetInb.Tag))
		return
	}

	if req.AutoCreateEntryOutbound {
		existingEntryOutbounds, err = s.store.ListOutboundsByMachine(ctx, entryID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		usedTags := make(map[string]struct{}, len(existingEntryOutbounds))
		for _, ob := range existingEntryOutbounds {
			usedTags[ob.Tag] = struct{}{}
		}
		entryOutTag, err := resolveAutoTunnelOutboundTag(req.EntryOutboundTag, *targetMachine, targetInb.Protocol, usedTags, entryID)
		if err != nil {
			writeDomainError(w, err)
			return
		}

		outType, outSettings, updatedInb, cred, _, err := s.buildRelayTargetAndClientOutbound(
			ctx, *targetMachine, *targetInb, "", tun.ID, "127.0.0.1", tun.EntryLocalPort,
		)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		outBytes, err := json.Marshal(outSettings)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		*targetInb = updatedInb
		relayCred = cred
		entryOutbound = &domain.Outbound{
			ID:           uuid.NewString(),
			MachineID:    entryID,
			Tag:          entryOutTag,
			Type:         outType,
			SettingsJSON: string(outBytes),
			Enabled:      true,
		}
	}

	secretEnc, err := s.generateEncryptedTunnelSecretBundleWithObfs(ctx, tun.ID, obfsPassword)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	tun.SecretEnc = secretEnc

	if !autoCreateMode {
		if err := s.dryRunCompileTunnelPair(ctx, tun, targetInb, "", ""); err != nil {
			writeDomainError(w, err)
			return
		}
	} else {
		var mergedTargetInbounds []domain.Inbound
		if req.AutoCreateTargetInbound {
			mergedTargetInbounds = make([]domain.Inbound, 0, len(targetInbounds)+1)
			mergedTargetInbounds = append(mergedTargetInbounds, targetInbounds...)
			mergedTargetInbounds = append(mergedTargetInbounds, *targetInb)
		} else if req.AutoCreateEntryOutbound {
			mergedTargetInbounds = make([]domain.Inbound, 0, len(targetInbounds))
			replaced := false
			for _, in := range targetInbounds {
				if in.ID == targetInb.ID {
					mergedTargetInbounds = append(mergedTargetInbounds, *targetInb)
					replaced = true
					continue
				}
				mergedTargetInbounds = append(mergedTargetInbounds, in)
			}
			if !replaced {
				mergedTargetInbounds = append(mergedTargetInbounds, *targetInb)
			}
		} else {
			mergedTargetInbounds = targetInbounds
		}

		mergedTargetTunnels := make([]domain.ReverseTunnel, 0, len(targetTunnels)+1)
		mergedTargetTunnels = append(mergedTargetTunnels, targetTunnels...)
		mergedTargetTunnels = append(mergedTargetTunnels, *tun)

		extraInbounds := map[string]domain.Inbound{
			targetInb.ID: *targetInb,
		}

		if err := s.dryRunCompileMachine(ctx, targetID, machineCompileOverrides{
			inbounds:       mergedTargetInbounds,
			reverseTunnels: mergedTargetTunnels,
			extraInbounds:  extraInbounds,
		}); err != nil {
			writeDomainError(w, err)
			return
		}

		var mergedEntryOutbounds []domain.Outbound
		if entryOutbound != nil {
			mergedEntryOutbounds = make([]domain.Outbound, 0, len(existingEntryOutbounds)+1)
			mergedEntryOutbounds = append(mergedEntryOutbounds, existingEntryOutbounds...)
			mergedEntryOutbounds = append(mergedEntryOutbounds, *entryOutbound)
		}
		mergedEntryTunnels := make([]domain.ReverseTunnel, 0, len(existingEntryTunnels)+1)
		mergedEntryTunnels = append(mergedEntryTunnels, existingEntryTunnels...)
		mergedEntryTunnels = append(mergedEntryTunnels, *tun)

		if err := s.dryRunCompileMachine(ctx, entryID, machineCompileOverrides{
			outbounds:      mergedEntryOutbounds,
			reverseTunnels: mergedEntryTunnels,
			extraInbounds:  extraInbounds,
		}); err != nil {
			writeDomainError(w, err)
			return
		}
	}

	var rollbacks []func()
	runRollback := func() {
		for i := len(rollbacks) - 1; i >= 0; i-- {
			rollbacks[i]()
		}
	}

	if req.AutoCreateTargetInbound {
		if err := s.store.CreateInbound(ctx, targetInb); err != nil {
			runRollback()
			writeDomainError(w, err)
			return
		}
		inbID := targetInb.ID
		rollbacks = append(rollbacks, func() {
			rbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.store.DeleteInbound(rbCtx, inbID)
		})
	} else if req.AutoCreateEntryOutbound {
		if err := s.store.UpdateInbound(ctx, targetInb); err != nil {
			runRollback()
			writeDomainError(w, err)
			return
		}
		inbID := targetInb.ID
		cred := relayCred
		rollbacks = append(rollbacks, func() {
			rbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			curInb, gErr := s.store.GetInbound(rbCtx, inbID)
			if gErr != nil || curInb == nil {
				return
			}
			reverted, changed, rErr := removeRelayUserFromInbound(*curInb, cred)
			if rErr == nil && changed {
				_ = s.store.UpdateInbound(rbCtx, &reverted)
			}
		})
	}

	if err := s.store.CreateReverseTunnel(ctx, tun); err != nil {
		runRollback()
		writeDomainError(w, err)
		return
	}
	tunID := tun.ID
	rollbacks = append(rollbacks, func() {
		rbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.store.DeleteReverseTunnel(rbCtx, tunID)
	})

	if entryOutbound != nil {
		if err := s.store.CreateOutbound(ctx, entryOutbound); err != nil {
			runRollback()
			writeDomainError(w, err)
			return
		}
	}

	s.bumpAndNotifyMachines(ctx, tun.EntryMachineID, tun.TargetMachineID)
	s.enrichReverseTunnelView(tun)
	if !autoCreateMode {
		writeJSON(w, http.StatusCreated, tun)
		return
	}
	redactedTarget := redactInbound(*targetInb)
	writeJSON(w, http.StatusCreated, reverseTunnelCreateResponse{
		ReverseTunnel: *tun,
		TargetInbound: &redactedTarget,
		EntryOutbound: entryOutbound,
	})
}

func (s *Server) handleUpdateReverseTunnel(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	peek, err := s.store.GetReverseTunnel(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var req reverseTunnelUpdateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	collectMachineKeys := func(curEntryID, curTargetID string) []string {
		keys := make([]string, 0, 4)
		for _, mid := range []string{curEntryID, curTargetID} {
			if trimmed := strings.TrimSpace(mid); trimmed != "" {
				keys = append(keys, "machine:"+trimmed)
			}
		}
		if req.EntryMachineID != nil {
			if trimmed := strings.TrimSpace(*req.EntryMachineID); trimmed != "" {
				keys = append(keys, "machine:"+trimmed)
			}
		}
		if req.TargetMachineID != nil {
			if trimmed := strings.TrimSpace(*req.TargetMachineID); trimmed != "" {
				keys = append(keys, "machine:"+trimmed)
			}
		}
		return keys
	}

	lockEntryID := peek.EntryMachineID
	lockTargetID := peek.TargetMachineID
	var (
		cur    *domain.ReverseTunnel
		unlock func()
	)
	for {
		unlock = s.lockChainKeys(collectMachineKeys(lockEntryID, lockTargetID)...)
		cur, err = s.store.GetReverseTunnel(ctx, id)
		if err != nil {
			unlock()
			writeDomainError(w, err)
			return
		}
		if cur.EntryMachineID == lockEntryID && cur.TargetMachineID == lockTargetID {
			break
		}
		unlock()
		lockEntryID = cur.EntryMachineID
		lockTargetID = cur.TargetMachineID
	}
	defer unlock()

	oldEntryID := cur.EntryMachineID
	oldTargetID := cur.TargetMachineID

	var existingObfsPassword string
	if strings.TrimSpace(cur.SecretEnc) != "" {
		bundle, dErr := compiler.DecryptTunnelSecrets(s.cfg.MasterKey, cur.SecretEnc)
		if dErr != nil {
			writeDomainError(w, fmt.Errorf("decrypt reverse tunnel secrets: %v", dErr))
			return
		}
		existingObfsPassword = bundle.ObfsPassword
	}

	if req.Name != nil {
		cur.Name = strings.TrimSpace(*req.Name)
	}
	if req.EntryMachineID != nil {
		cur.EntryMachineID = strings.TrimSpace(*req.EntryMachineID)
	}
	if req.TargetMachineID != nil {
		cur.TargetMachineID = strings.TrimSpace(*req.TargetMachineID)
	}
	if req.Transport != nil {
		cur.Transport = domain.TunnelTransport(strings.TrimSpace(string(*req.Transport)))
	}
	if req.EntryListenEndpoint != nil {
		cur.EntryListenEndpoint = strings.TrimSpace(*req.EntryListenEndpoint)
	}
	if req.EntryBindAddr != nil {
		cur.EntryBindAddr = strings.TrimSpace(*req.EntryBindAddr)
	}
	if req.EntryLocalPort != nil {
		cur.EntryLocalPort = *req.EntryLocalPort
	}
	if req.TargetInboundID != nil {
		cur.TargetInboundID = strings.TrimSpace(*req.TargetInboundID)
	}
	if req.CertificateID.Set {
		certID, ok := s.resolveValidatedCertID(w, ctx, req.CertificateID.Value)
		if !ok {
			return
		}
		cur.CertificateID = certID
	}
	if req.Protocols != nil {
		cur.Protocols = domain.TunnelProtocolMode(strings.TrimSpace(string(*req.Protocols)))
	}
	if req.TLSFingerprint != nil {
		cur.TLSFingerprint = strings.ToLower(strings.TrimSpace(*req.TLSFingerprint))
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}

	nextObfsPassword, err := resolveUpdateReverseTunnelQUICSettings(cur, req, existingObfsPassword)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	targetInb, err := s.validateReverseTunnelCandidateWithObfs(ctx, cur, cur.ID, nil, nextObfsPassword)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	if strings.TrimSpace(cur.SecretEnc) == "" {
		secretEnc, err := s.generateEncryptedTunnelSecretBundleWithObfs(ctx, cur.ID, nextObfsPassword)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		cur.SecretEnc = secretEnc
	} else if nextObfsPassword != existingObfsPassword {
		secretEnc, err := s.updateEncryptedTunnelSecretObfs(cur.SecretEnc, nextObfsPassword)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		cur.SecretEnc = secretEnc
	}

	if err := s.dryRunCompileTunnelPair(ctx, cur, targetInb, oldEntryID, oldTargetID); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := s.store.UpdateReverseTunnel(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}
	s.bumpAndNotifyMachines(ctx, oldEntryID, oldTargetID, cur.EntryMachineID, cur.TargetMachineID)
	s.enrichReverseTunnelView(cur)
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handleDeleteReverseTunnel(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	peek, err := s.store.GetReverseTunnel(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	collectMachineKeys := func(entryID, targetID string) []string {
		keys := make([]string, 0, 2)
		if trimmed := strings.TrimSpace(entryID); trimmed != "" {
			keys = append(keys, "machine:"+trimmed)
		}
		if trimmed := strings.TrimSpace(targetID); trimmed != "" {
			keys = append(keys, "machine:"+trimmed)
		}
		return keys
	}

	lockEntryID := peek.EntryMachineID
	lockTargetID := peek.TargetMachineID
	var (
		cur    *domain.ReverseTunnel
		unlock func()
	)
	for {
		unlock = s.lockChainKeys(collectMachineKeys(lockEntryID, lockTargetID)...)
		cur, err = s.store.GetReverseTunnel(ctx, id)
		if err != nil {
			unlock()
			writeDomainError(w, err)
			return
		}
		if cur.EntryMachineID == lockEntryID && cur.TargetMachineID == lockTargetID {
			break
		}
		unlock()
		lockEntryID = cur.EntryMachineID
		lockTargetID = cur.TargetMachineID
	}
	defer unlock()

	if err := s.store.DeleteReverseTunnel(ctx, id); err != nil {
		writeDomainError(w, err)
		return
	}
	s.bumpAndNotifyMachines(ctx, cur.EntryMachineID, cur.TargetMachineID)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) validateReverseTunnelCandidate(ctx context.Context, tun *domain.ReverseTunnel, excludeID string, plannedTargetInb *domain.Inbound) (*domain.Inbound, error) {
	return s.validateReverseTunnelCandidateWithObfs(ctx, tun, excludeID, plannedTargetInb, "")
}

func (s *Server) validateReverseTunnelCandidateWithObfs(ctx context.Context, tun *domain.ReverseTunnel, excludeID string, plannedTargetInb *domain.Inbound, candidateObfsPassword string) (*domain.Inbound, error) {
	if tun.Name == "" {
		return nil, fmt.Errorf("%w: name is required", domain.ErrInvalidInput)
	}
	if tun.EntryMachineID == "" || tun.TargetMachineID == "" {
		return nil, fmt.Errorf("%w: entry_machine_id and target_machine_id are required", domain.ErrInvalidInput)
	}
	if tun.EntryMachineID == tun.TargetMachineID {
		return nil, fmt.Errorf("%w: entry_machine_id and target_machine_id must differ", domain.ErrInvalidInput)
	}
	_, err := s.store.GetMachine(ctx, tun.EntryMachineID)
	if err != nil {
		return nil, err
	}
	_, err = s.store.GetMachine(ctx, tun.TargetMachineID)
	if err != nil {
		return nil, err
	}
	if tun.Enabled && tun.ObfsType == domain.TunnelObfsSalamander && (s.hub == nil || !s.hub.TunnelSalamanderReady(tun.EntryMachineID, tun.TargetMachineID)) {
		return nil, fmt.Errorf("%w: Salamander requires both entry and target edge nodes to be connected and report EdgeLink Agent v0.6.3 or newer", domain.ErrInvalidInput)
	}
	if !tun.Transport.Valid() {
		return nil, fmt.Errorf("%w: invalid transport %q (expected wireguard, wss_yamux, or quic_mux)", domain.ErrInvalidInput, tun.Transport)
	}
	if tun.Protocols == "" {
		tun.Protocols = domain.TunnelProtocolAuto
	}
	if !tun.Protocols.Valid() {
		return nil, fmt.Errorf("%w: invalid protocols %q (expected auto, tcp, udp, or tcp_udp)", domain.ErrInvalidInput, tun.Protocols)
	}
	if err := validateReverseTunnelTLSFingerprint(tun.TLSFingerprint); err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}
	if err := validateReverseTunnelBindAddr(tun.Transport, tun.EntryBindAddr); err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}
	if tun.EntryLocalPort < 1 || tun.EntryLocalPort > 65535 {
		return nil, fmt.Errorf("%w: entry_local_port must be between 1 and 65535", domain.ErrInvalidInput)
	}
	if err := validateReverseTunnelEndpoint(tun.Transport, tun.EntryListenEndpoint); err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}
	if tun.Transport == domain.TunnelTransportWSSYamux && compiler.IsLoopbackTunnelBindAddr(tun.EntryBindAddr) {
		if err := compiler.ValidateWSSLoopbackEndpointPath(tun.EntryListenEndpoint); err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		}
	}
	if tun.TargetInboundID == "" {
		return nil, fmt.Errorf("%w: target_inbound_id is required", domain.ErrInvalidInput)
	}

	var targetInb *domain.Inbound
	if plannedTargetInb != nil {
		copied := *plannedTargetInb
		targetInb = &copied
	} else {
		targetInb, err = s.store.GetInbound(ctx, tun.TargetInboundID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, fmt.Errorf("%w: target_inbound_id %q not found", domain.ErrInvalidInput, tun.TargetInboundID)
			}
			return nil, err
		}
	}
	if targetInb.MachineID != tun.TargetMachineID {
		return nil, fmt.Errorf("%w: target_inbound_id %q belongs to machine %q, not target_machine_id %q",
			domain.ErrInvalidInput, tun.TargetInboundID, targetInb.MachineID, tun.TargetMachineID)
	}
	if targetInb.ListenPort < 1 || targetInb.ListenPort > 65535 {
		return nil, fmt.Errorf("%w: target inbound %q has invalid listen_port %d", domain.ErrInvalidInput, targetInb.ID, targetInb.ListenPort)
	}
	if !inboundCoversLoopback(targetInb.Listen) {
		return nil, fmt.Errorf("%w: target inbound %q listen address %q must cover loopback (127.0.0.1 or 0.0.0.0)",
			domain.ErrConflict, targetInb.Tag, targetInb.Listen)
	}
	if tun.Enabled && !targetInb.Enabled {
		return nil, fmt.Errorf("%w: target inbound %q must be enabled when reverse tunnel is enabled",
			domain.ErrInvalidInput, targetInb.Tag)
	}

	entryTunnels, err := s.store.ListReverseTunnelsByMachine(ctx, tun.EntryMachineID)
	if err != nil {
		return nil, err
	}
	entryInbounds, err := s.store.ListInboundsByMachine(ctx, tun.EntryMachineID)
	if err != nil {
		return nil, err
	}
	if err := s.checkReverseTunnelPorts(ctx, entryInbounds, entryTunnels, tun, *targetInb, excludeID, candidateObfsPassword); err != nil {
		return nil, err
	}

	return targetInb, nil
}

func extractBindAddrPort(bindAddr string) (int, bool) {
	raw := strings.TrimSpace(bindAddr)
	if raw == "" {
		return 0, false
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		scheme := strings.ToLower(raw[:idx])
		if scheme != "http" && scheme != "ws" {
			return 0, false
		}
		raw = raw[idx+3:]
	}
	if strings.ContainsAny(raw, "/?#") {
		return 0, false
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || strings.TrimSpace(host) == "" {
		return 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func allocateFreeMachinePort(start int, used map[int]struct{}) int {
	for p := start; p <= 65535; p++ {
		if _, busy := used[p]; !busy {
			return p
		}
	}
	for p := 1024; p < start; p++ {
		if _, busy := used[p]; !busy {
			return p
		}
	}
	return 0
}

func resolveAutoTunnelOutboundTag(explicit string, targetMachine domain.Machine, proto domain.InboundProtocol, usedTags map[string]struct{}, entryID string) (string, error) {
	trimmed := strings.TrimSpace(explicit)
	if trimmed != "" {
		if err := validateChainOutboundTag(trimmed, usedTags, entryID); err != nil {
			return "", err
		}
		return trimmed, nil
	}

	shortProto := string(proto)
	switch proto {
	case domain.ProtocolHysteria2:
		shortProto = "hy2"
	case domain.ProtocolTrojan:
		shortProto = "trojan"
	case domain.ProtocolVLESS:
		shortProto = "vless"
	}
	baseName := strings.TrimSpace(targetMachine.Name)
	if baseName == "" || validateBuiltinOutboundTag(baseName) != nil {
		baseName = "nat"
	}
	baseTag := baseName + "-" + shortProto
	isReserved := func(tag string) bool {
		switch strings.ToLower(strings.TrimSpace(tag)) {
		case "direct", "block", "reject":
			return true
		default:
			return false
		}
	}
	if !isReserved(baseTag) {
		if _, dup := usedTags[baseTag]; !dup {
			return baseTag, nil
		}
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", baseTag, i)
		if isReserved(cand) {
			continue
		}
		if _, dup := usedTags[cand]; !dup {
			return cand, nil
		}
	}
}

func validateReverseTunnelEndpoint(transport domain.TunnelTransport, endpoint string) error {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return errors.New("entry_listen_endpoint is required")
	}
	switch transport {
	case domain.TunnelTransportWireGuard:
		if idx := strings.Index(raw, "://"); idx >= 0 {
			scheme := strings.ToLower(raw[:idx])
			if scheme != "wg" && scheme != "udp" {
				return fmt.Errorf("unsupported wireguard endpoint scheme %q", scheme)
			}
			raw = raw[idx+3:]
		}
		if strings.ContainsAny(raw, "/?#") {
			return fmt.Errorf("invalid wireguard entry_listen_endpoint %q", endpoint)
		}
		host, portStr, err := net.SplitHostPort(raw)
		if err != nil || strings.TrimSpace(host) == "" {
			return fmt.Errorf("wireguard entry_listen_endpoint %q must be host:port or wg://host:port", endpoint)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("wireguard entry_listen_endpoint %q has invalid port %q", endpoint, portStr)
		}
		return nil

	case domain.TunnelTransportWSSYamux:
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("invalid wss_yamux entry_listen_endpoint %q: %v", endpoint, err)
		}
		scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
		if scheme != "ws" && scheme != "wss" {
			return fmt.Errorf("wss_yamux entry_listen_endpoint %q must use ws:// or wss:// scheme", endpoint)
		}
		if strings.TrimSpace(u.Hostname()) == "" {
			return fmt.Errorf("wss_yamux entry_listen_endpoint %q missing host", endpoint)
		}
		if portStr := strings.TrimSpace(u.Port()); portStr != "" {
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 1 || port > 65535 {
				return fmt.Errorf("wss_yamux entry_listen_endpoint %q has invalid port %q", endpoint, portStr)
			}
		}
		return nil

	case domain.TunnelTransportQUICMux:
		if idx := strings.Index(raw, "://"); idx >= 0 {
			scheme := strings.ToLower(raw[:idx])
			if scheme != "quic" {
				return fmt.Errorf("quic_mux entry_listen_endpoint %q must use quic:// or host:port", endpoint)
			}
			raw = raw[idx+3:]
		}
		if strings.ContainsAny(raw, "/?#") || hasUnsafeTunnelStr(raw) {
			return fmt.Errorf("invalid quic_mux entry_listen_endpoint %q", endpoint)
		}
		host, portStr, err := net.SplitHostPort(raw)
		if err != nil || strings.TrimSpace(host) == "" {
			return fmt.Errorf("quic_mux entry_listen_endpoint %q must be host:port or quic://host:port", endpoint)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("quic_mux entry_listen_endpoint %q has invalid port %q", endpoint, portStr)
		}
		return nil

	default:
		return fmt.Errorf("unsupported transport %q", transport)
	}
}

func validateReverseTunnelBindAddr(transport domain.TunnelTransport, bindAddr string) error {
	raw := strings.TrimSpace(bindAddr)
	if raw == "" {
		return nil
	}
	if hasUnsafeTunnelStr(raw) {
		return fmt.Errorf("entry_bind_addr %q contains unsafe characters", bindAddr)
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		if transport != domain.TunnelTransportWSSYamux {
			return fmt.Errorf("entry_bind_addr %q scheme is only allowed for wss_yamux", bindAddr)
		}
		scheme := strings.ToLower(raw[:idx])
		if scheme != "http" && scheme != "ws" {
			return fmt.Errorf("entry_bind_addr %q unsupported scheme %q", bindAddr, scheme)
		}
		raw = raw[idx+3:]
	}
	if strings.ContainsAny(raw, "/?#") {
		return fmt.Errorf("invalid entry_bind_addr %q", bindAddr)
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || strings.TrimSpace(host) == "" {
		return fmt.Errorf("entry_bind_addr %q must be host:port", bindAddr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("entry_bind_addr %q has invalid port %q", bindAddr, portStr)
	}
	return nil
}

func validateReverseTunnelTLSFingerprint(fp string) error {
	trimmed := strings.ToLower(strings.TrimSpace(fp))
	switch trimmed {
	case "", "chrome", "firefox", "safari", "ios", "android", "edge", "randomized":
		return nil
	default:
		return fmt.Errorf("unsupported tls_fingerprint %q", fp)
	}
}

func hasUnsafeTunnelStr(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
		if strings.ContainsRune(";{}\"'\\`#$", r) {
			return true
		}
	}
	return false
}

func (s *Server) enrichReverseTunnelView(tun *domain.ReverseTunnel) {
	if tun == nil {
		return
	}
	if tun.Enabled && tun.ObfsType == domain.TunnelObfsSalamander {
		var online, compatible bool
		if s.hub != nil {
			online, compatible = s.hub.TunnelSalamanderAvailability(tun.EntryMachineID, tun.TargetMachineID)
		}
		if !compatible {
			tun.Status = "error"
			reason := "边缘版本不符合要求（两端均须为 v0.6.3 或更新的正式版）"
			if !online {
				reason = "有边缘节点离线"
			}
			tun.StatusReason = reason + "，中心暂不下发此隧道。边缘可能仍在使用旧配置，应用不含此隧道的配置后才会撤下。"
		}
	}
	if tun.CongestionControl == "" {
		tun.CongestionControl = domain.TunnelCCBBR
	}
	if strings.TrimSpace(tun.SecretEnc) == "" {
		tun.HasObfsPassword = false
		return
	}
	bundle, err := compiler.DecryptTunnelSecrets(s.cfg.MasterKey, tun.SecretEnc)
	if err != nil {
		tun.HasObfsPassword = false
		return
	}
	tun.HasObfsPassword = strings.TrimSpace(bundle.ObfsPassword) != ""
}

func resolveCreateReverseTunnelQUICSettings(req reverseTunnelCreateRequest, transport domain.TunnelTransport) (domain.TunnelCongestionControl, int, int, domain.TunnelObfsType, string, error) {
	if req.ObfsPassword != "" && strings.TrimSpace(req.ObfsPassword) == "" {
		return "", 0, 0, "", "", fmt.Errorf("%w: obfs_password must not be whitespace-only", domain.ErrInvalidInput)
	}
	cc := domain.TunnelCongestionControl(strings.ToLower(strings.TrimSpace(string(req.CongestionControl))))
	if cc == "" {
		cc = domain.TunnelCCBBR
	}
	if !cc.Valid() {
		return "", 0, 0, "", "", fmt.Errorf("%w: invalid congestion_control %q (expected bbr, brutal, or reno)", domain.ErrInvalidInput, req.CongestionControl)
	}
	if req.UpMbps < 0 || req.UpMbps > maxReverseTunnelBandwidthMbps || req.DownMbps < 0 || req.DownMbps > maxReverseTunnelBandwidthMbps {
		return "", 0, 0, "", "", fmt.Errorf("%w: up_mbps and down_mbps must be between 0 and %d", domain.ErrInvalidInput, maxReverseTunnelBandwidthMbps)
	}
	obfsType := domain.TunnelObfsType(strings.ToLower(strings.TrimSpace(string(req.ObfsType))))
	if !obfsType.Valid() {
		return "", 0, 0, "", "", fmt.Errorf("%w: invalid obfs_type %q (expected empty or salamander)", domain.ErrInvalidInput, req.ObfsType)
	}

	if transport != domain.TunnelTransportQUICMux {
		if cc != domain.TunnelCCBBR || req.UpMbps != 0 || req.DownMbps != 0 || obfsType != domain.TunnelObfsNone || req.ObfsPassword != "" {
			return "", 0, 0, "", "", fmt.Errorf("%w: congestion_control, up_mbps, down_mbps, and salamander obfuscation are only supported for quic_mux tunnels", domain.ErrInvalidInput)
		}
		return domain.TunnelCCBBR, 0, 0, domain.TunnelObfsNone, "", nil
	}

	if cc == domain.TunnelCCBrutal && req.UpMbps == 0 && req.DownMbps == 0 {
		return "", 0, 0, "", "", fmt.Errorf("%w: brutal congestion_control requires up_mbps > 0 or down_mbps > 0", domain.ErrInvalidInput)
	}
	if req.ObfsPassword != "" && obfsType == domain.TunnelObfsNone {
		obfsType = domain.TunnelObfsSalamander
	}
	if obfsType == domain.TunnelObfsSalamander && strings.TrimSpace(req.ObfsPassword) == "" {
		return "", 0, 0, "", "", fmt.Errorf("%w: salamander obfuscation requires obfs_password", domain.ErrInvalidInput)
	}
	return cc, req.UpMbps, req.DownMbps, obfsType, req.ObfsPassword, nil
}

func resolveUpdateReverseTunnelQUICSettings(cur *domain.ReverseTunnel, req reverseTunnelUpdateRequest, existingObfsPassword string) (string, error) {
	var reqCC domain.TunnelCongestionControl
	if req.CongestionControl != nil {
		reqCC = domain.TunnelCongestionControl(strings.ToLower(strings.TrimSpace(string(*req.CongestionControl))))
		if reqCC == "" {
			reqCC = domain.TunnelCCBBR
		}
		if !reqCC.Valid() {
			return "", fmt.Errorf("%w: invalid congestion_control %q (expected bbr, brutal, or reno)", domain.ErrInvalidInput, *req.CongestionControl)
		}
	}
	if req.UpMbps != nil && (*req.UpMbps < 0 || *req.UpMbps > maxReverseTunnelBandwidthMbps) {
		return "", fmt.Errorf("%w: up_mbps must be between 0 and %d", domain.ErrInvalidInput, maxReverseTunnelBandwidthMbps)
	}
	if req.DownMbps != nil && (*req.DownMbps < 0 || *req.DownMbps > maxReverseTunnelBandwidthMbps) {
		return "", fmt.Errorf("%w: down_mbps must be between 0 and %d", domain.ErrInvalidInput, maxReverseTunnelBandwidthMbps)
	}
	var reqObfsType domain.TunnelObfsType
	if req.ObfsType != nil {
		reqObfsType = domain.TunnelObfsType(strings.ToLower(strings.TrimSpace(string(*req.ObfsType))))
		if !reqObfsType.Valid() {
			return "", fmt.Errorf("%w: invalid obfs_type %q (expected empty or salamander)", domain.ErrInvalidInput, *req.ObfsType)
		}
	}
	if req.ObfsPassword != nil && *req.ObfsPassword != "" && strings.TrimSpace(*req.ObfsPassword) == "" {
		return "", fmt.Errorf("%w: obfs_password must not be whitespace-only", domain.ErrInvalidInput)
	}
	if req.ClearObfsPassword && ((req.ObfsType != nil && reqObfsType == domain.TunnelObfsSalamander) || (req.ObfsPassword != nil && *req.ObfsPassword != "")) {
		return "", fmt.Errorf("%w: cannot set salamander obfuscation or obfs_password while clear_obfs_password is true", domain.ErrInvalidInput)
	}

	if cur.Transport != domain.TunnelTransportQUICMux {
		if (req.CongestionControl != nil && reqCC != domain.TunnelCCBBR) ||
			(req.UpMbps != nil && *req.UpMbps != 0) ||
			(req.DownMbps != nil && *req.DownMbps != 0) ||
			(req.ObfsType != nil && reqObfsType != domain.TunnelObfsNone) ||
			(req.ObfsPassword != nil && *req.ObfsPassword != "") {
			return "", fmt.Errorf("%w: congestion_control, up_mbps, down_mbps, and salamander obfuscation are only supported for quic_mux tunnels", domain.ErrInvalidInput)
		}
		cur.CongestionControl = domain.TunnelCCBBR
		cur.UpMbps = 0
		cur.DownMbps = 0
		cur.ObfsType = domain.TunnelObfsNone
		return "", nil
	}

	if req.CongestionControl != nil {
		cur.CongestionControl = reqCC
	} else {
		cur.CongestionControl = domain.TunnelCongestionControl(strings.ToLower(strings.TrimSpace(string(cur.CongestionControl))))
		if cur.CongestionControl == "" {
			cur.CongestionControl = domain.TunnelCCBBR
		}
	}
	if req.UpMbps != nil {
		cur.UpMbps = *req.UpMbps
	}
	if req.DownMbps != nil {
		cur.DownMbps = *req.DownMbps
	}
	if cur.UpMbps < 0 || cur.UpMbps > maxReverseTunnelBandwidthMbps || cur.DownMbps < 0 || cur.DownMbps > maxReverseTunnelBandwidthMbps {
		return "", fmt.Errorf("%w: up_mbps and down_mbps must be between 0 and %d", domain.ErrInvalidInput, maxReverseTunnelBandwidthMbps)
	}
	if cur.CongestionControl == domain.TunnelCCBrutal && cur.UpMbps == 0 && cur.DownMbps == 0 {
		return "", fmt.Errorf("%w: brutal congestion_control requires up_mbps > 0 or down_mbps > 0", domain.ErrInvalidInput)
	}

	if req.ClearObfsPassword {
		cur.ObfsType = domain.TunnelObfsNone
		return "", nil
	}

	hasNewPass := req.ObfsPassword != nil && *req.ObfsPassword != ""
	if req.ObfsType != nil {
		cur.ObfsType = reqObfsType
	} else {
		cur.ObfsType = domain.TunnelObfsType(strings.ToLower(strings.TrimSpace(string(cur.ObfsType))))
	}
	if hasNewPass && cur.ObfsType == domain.TunnelObfsNone {
		cur.ObfsType = domain.TunnelObfsSalamander
	}
	if cur.ObfsType == domain.TunnelObfsNone {
		return "", nil
	}

	nextPass := existingObfsPassword
	if hasNewPass {
		nextPass = *req.ObfsPassword
	}
	if strings.TrimSpace(nextPass) == "" {
		return "", fmt.Errorf("%w: salamander obfuscation requires obfs_password", domain.ErrInvalidInput)
	}
	return nextPass, nil
}

func (s *Server) generateEncryptedTunnelSecretBundle(ctx context.Context, tunnelID string) (string, error) {
	return s.generateEncryptedTunnelSecretBundleWithObfs(ctx, tunnelID, "")
}

func (s *Server) generateEncryptedTunnelSecretBundleWithObfs(ctx context.Context, tunnelID, obfsPassword string) (string, error) {
	existing, err := s.store.ListReverseTunnels(ctx)
	if err != nil {
		return "", err
	}
	usedSubnets := make(map[string]struct{}, len(existing)*2)
	for _, tun := range existing {
		if strings.TrimSpace(tun.SecretEnc) == "" {
			continue
		}
		bundle, dErr := compiler.DecryptTunnelSecrets(s.cfg.MasterKey, tun.SecretEnc)
		if dErr != nil {
			continue
		}
		if ip := strings.TrimSpace(bundle.EntryTunnelIP); ip != "" {
			usedSubnets[ip] = struct{}{}
		}
		if ip := strings.TrimSpace(bundle.TargetTunnelIP); ip != "" {
			usedSubnets[ip] = struct{}{}
		}
	}

	entryIP, targetIP := compiler.AllocateTunnelSubnet(tunnelID, usedSubnets)
	entryPriv, entryPub, err := crypto.GenerateWireGuardKeypair()
	if err != nil {
		return "", fmt.Errorf("generate entry wireguard keypair: %w", err)
	}
	targetPriv, targetPub, err := crypto.GenerateWireGuardKeypair()
	if err != nil {
		return "", fmt.Errorf("generate target wireguard keypair: %w", err)
	}
	sharedToken, err := crypto.RandomToken(32)
	if err != nil {
		return "", fmt.Errorf("generate tunnel shared token: %w", err)
	}

	bundle := compiler.TunnelSecretBundle{
		EntryPrivateKey:  entryPriv,
		EntryPublicKey:   entryPub,
		TargetPrivateKey: targetPriv,
		TargetPublicKey:  targetPub,
		EntryTunnelIP:    entryIP,
		TargetTunnelIP:   targetIP,
		SharedToken:      sharedToken,
		ObfsPassword:     obfsPassword,
	}
	return compiler.EncryptTunnelSecrets(s.cfg.MasterKey, bundle)
}

func (s *Server) updateEncryptedTunnelSecretObfs(secretEnc, obfsPassword string) (string, error) {
	bundle, err := compiler.DecryptTunnelSecrets(s.cfg.MasterKey, secretEnc)
	if err != nil {
		return "", fmt.Errorf("decrypt tunnel secrets for obfuscation update: %v", err)
	}
	if bundle.ObfsPassword == obfsPassword {
		return secretEnc, nil
	}
	bundle.ObfsPassword = obfsPassword
	return compiler.EncryptTunnelSecrets(s.cfg.MasterKey, bundle)
}

func (s *Server) dryRunCompileTunnelPair(ctx context.Context, tun *domain.ReverseTunnel, targetInb *domain.Inbound, oldEntryID, oldTargetID string) error {
	extraInbounds := map[string]domain.Inbound{}
	if targetInb != nil {
		extraInbounds[targetInb.ID] = *targetInb
	}

	// Dry-run compile entry and target machines with the candidate tunnel included.
	for _, mid := range []string{tun.EntryMachineID, tun.TargetMachineID} {
		existing, err := s.store.ListReverseTunnelsByMachine(ctx, mid)
		if err != nil {
			return err
		}
		merged := make([]domain.ReverseTunnel, 0, len(existing)+1)
		replaced := false
		for _, item := range existing {
			if item.ID == tun.ID {
				merged = append(merged, *tun)
				replaced = true
				continue
			}
			merged = append(merged, item)
		}
		if !replaced {
			merged = append(merged, *tun)
		}
		if err := s.dryRunCompileMachine(ctx, mid, machineCompileOverrides{
			reverseTunnels: merged,
			extraInbounds:  extraInbounds,
		}); err != nil {
			return err
		}
	}

	// If entry or target machine changed during an update, verify old machines still compile without this tunnel.
	for _, oldID := range []string{oldEntryID, oldTargetID} {
		if oldID == "" || oldID == tun.EntryMachineID || oldID == tun.TargetMachineID {
			continue
		}
		existing, err := s.store.ListReverseTunnelsByMachine(ctx, oldID)
		if err != nil {
			return err
		}
		remaining := make([]domain.ReverseTunnel, 0, len(existing))
		for _, item := range existing {
			if item.ID != tun.ID {
				remaining = append(remaining, item)
			}
		}
		if err := s.dryRunCompileMachine(ctx, oldID, machineCompileOverrides{
			reverseTunnels: remaining,
		}); err != nil {
			return err
		}
	}

	return nil
}

// ============================================================================
// Shared Dry-Run Compile & Multi-Machine Sync Helpers
// ============================================================================

type machineCompileOverrides struct {
	inbounds       []domain.Inbound
	outbounds      []domain.Outbound
	routeRules     []domain.RouteRule
	reverseTunnels []domain.ReverseTunnel
	extraInbounds  map[string]domain.Inbound
}

func (s *Server) dryRunCompiler() *compiler.Compiler {
	if s.comp != nil {
		return s.comp
	}
	return compiler.NewCompiler(compiler.WithDecryptKey(s.cfg.MasterKey))
}

func (s *Server) dryRunCompileMachine(ctx context.Context, machineID string, ov machineCompileOverrides) error {
	machine, err := s.store.GetMachine(ctx, machineID)
	if err != nil {
		return err
	}
	inbounds := ov.inbounds
	if inbounds == nil {
		inbounds, err = s.store.ListInboundsByMachine(ctx, machineID)
		if err != nil {
			return err
		}
	}

	outbounds := ov.outbounds
	if outbounds == nil {
		outbounds, err = s.store.ListOutboundsByMachine(ctx, machineID)
		if err != nil {
			return err
		}
	}

	rules := ov.routeRules
	if rules == nil {
		rules, err = s.store.ListRouteRulesByMachine(ctx, machineID)
		if err != nil {
			return err
		}
	}

	tunnels := ov.reverseTunnels
	if tunnels == nil {
		tunnels, err = s.store.ListReverseTunnelsByMachine(ctx, machineID)
		if err != nil {
			return err
		}
	}

	certPaths, err := s.buildValidationCertPaths(ctx, machineID, nil)
	if err != nil {
		return err
	}
	for _, tun := range tunnels {
		if tun.CertificateID != nil && strings.TrimSpace(*tun.CertificateID) != "" {
			cid := strings.TrimSpace(*tun.CertificateID)
			if _, ok := certPaths[cid]; !ok {
				if extra, cpErr := s.buildValidationCertPaths(ctx, machineID, &cid); cpErr == nil {
					for k, v := range extra {
						certPaths[k] = v
					}
				}
			}
		}
	}

	nginxCfgs, err := s.store.ListNginxConfigsByMachine(ctx, machineID)
	if err != nil {
		return err
	}
	if len(nginxCfgs) > 0 {
		if _, err := compiler.CompileNginx(ctx, compiler.NginxCompileInput{
			Machine:        *machine,
			Configs:        nginxCfgs,
			Inbounds:       inbounds,
			ReverseTunnels: tunnels,
			CertPaths:      certPaths,
		}); err != nil {
			return err
		}
	}

	inboundsByID := make(map[string]domain.Inbound, len(inbounds)+len(ov.extraInbounds)+len(tunnels))
	for _, in := range inbounds {
		inboundsByID[in.ID] = in
	}
	for id, in := range ov.extraInbounds {
		inboundsByID[id] = in
	}
	for _, tun := range tunnels {
		if !tun.Enabled || strings.TrimSpace(tun.TargetInboundID) == "" {
			continue
		}
		if _, exists := inboundsByID[tun.TargetInboundID]; exists {
			continue
		}
		targetInb, gErr := s.store.GetInbound(ctx, tun.TargetInboundID)
		if gErr == nil && targetInb != nil {
			inboundsByID[targetInb.ID] = *targetInb
		} else if gErr != nil && !errors.Is(gErr, domain.ErrNotFound) {
			return gErr
		}
	}

	compiledTunnels, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
		Machine:      *machine,
		Tunnels:      tunnels,
		InboundsByID: inboundsByID,
		CertPaths:    certPaths,
		DecryptKey:   s.cfg.MasterKey,
	})
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	var nginxConfigs []domain.NginxConfig
	for _, in := range inbounds {
		if in.Enabled && in.HY2MasqueradeSiteID() != "" {
			nginxConfigs, err = s.store.ListNginxConfigsByMachine(ctx, machineID)
			if err != nil {
				return err
			}
			break
		}
	}
	inboundInputs, err := compiler.LoadInboundInputs(ctx, s.store, inbounds, nginxConfigs, now, func(in domain.Inbound) domain.Inbound {
		return dryRunACMECertFallback(in, certPaths)
	})
	if err != nil {
		return err
	}

	_, err = s.dryRunCompiler().Compile(ctx, compiler.CompileInput{
		Machine:             *machine,
		Inbounds:            inboundInputs,
		Outbounds:           outbounds,
		RouteRules:          rules,
		CertPaths:           certPaths,
		DecryptKey:          s.cfg.MasterKey,
		SyntheticInbounds:   compiledTunnels.SyntheticInbounds,
		SyntheticOutbounds:  compiledTunnels.SyntheticOutbounds,
		SyntheticEndpoints:  compiledTunnels.SyntheticEndpoints,
		SyntheticRouteRules: compiledTunnels.SyntheticRouteRules,
		Now:                 now,
	})
	return err
}

func dryRunACMECertFallback(in domain.Inbound, certPaths map[string]compiler.CertPaths) domain.Inbound {
	if !in.Enabled || in.TLSMode != domain.TLSModeACMECert {
		return in
	}
	if in.CertificateID != nil && *in.CertificateID != "" {
		if _, ok := certPaths[*in.CertificateID]; ok {
			return in
		}
	}
	settings := map[string]any{}
	if strings.TrimSpace(in.SettingsJSON) != "" {
		if err := json.Unmarshal([]byte(in.SettingsJSON), &settings); err != nil {
			return in
		}
	}
	changed := false
	if v, _ := settings["certificate_path"].(string); strings.TrimSpace(v) == "" {
		settings["certificate_path"] = "/etc/edgelink/certs/server.crt"
		changed = true
	}
	if v, _ := settings["key_path"].(string); strings.TrimSpace(v) == "" {
		settings["key_path"] = "/etc/edgelink/certs/server.key"
		changed = true
	}
	if !changed {
		return in
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		return in
	}
	in.SettingsJSON = string(raw)
	return in
}

func (s *Server) bumpAndNotifyMachines(ctx context.Context, machineIDs ...string) {
	seen := make(map[string]struct{}, len(machineIDs))
	unique := make([]string, 0, len(machineIDs))
	for _, mid := range machineIDs {
		mid = strings.TrimSpace(mid)
		if mid == "" {
			continue
		}
		if _, ok := seen[mid]; ok {
			continue
		}
		seen[mid] = struct{}{}
		_, _ = s.store.BumpMachineDesiredVersion(ctx, mid)
		unique = append(unique, mid)
	}
	s.notifyMachines(ctx, unique...)
}
