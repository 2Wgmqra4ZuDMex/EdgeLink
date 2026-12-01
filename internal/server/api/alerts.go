package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"edgelink/internal/domain"
	"edgelink/internal/server/alert"
)

func (s *Server) routeAlerts(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) == 0 {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	switch rest[0] {
	case "channels":
		s.routeAlertChannels(w, r, rest[1:])
	case "rules":
		s.routeAlertRules(w, r, rest[1:])
	case "events":
		s.routeAlertEvents(w, r, rest[1:])
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) routeAlertChannels(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			views, err := s.alertSvc.ListChannels(r.Context())
			if err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, views)
		case http.MethodPost:
			var req alert.ChannelInput
			if err := decodeJSONBody(r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			view, err := s.alertSvc.CreateChannel(r.Context(), req)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, view)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			view, err := s.alertSvc.GetChannel(r.Context(), id)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, view)
		case http.MethodPut, http.MethodPatch:
			var req alert.ChannelInput
			if err := decodeJSONBody(r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			view, err := s.alertSvc.UpdateChannel(r.Context(), id, req)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, view)
		case http.MethodDelete:
			if err := s.store.DeleteAlertChannel(r.Context(), id); err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 2:
		id, action := rest[0], rest[1]
		if action == "test" {
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			if err := s.alertSvc.TestChannel(r.Context(), id); err != nil {
				writeAlertOpError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		writeJSONError(w, http.StatusNotFound, "not found")
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

type alertRuleRequest struct {
	Name          *string           `json:"name,omitempty"`
	EventType     *domain.EventType `json:"event_type,omitempty"`
	ThresholdJSON *string           `json:"threshold_json,omitempty"`
	Threshold     map[string]any    `json:"threshold,omitempty"`
	ChannelIDs    *[]string         `json:"channel_ids,omitempty"`
	Enabled       *bool             `json:"enabled,omitempty"`
}

func (s *Server) routeAlertRules(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			rules, err := s.store.ListAlertRules(r.Context())
			if err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, rules)
		case http.MethodPost:
			var req alertRuleRequest
			if err := decodeJSONBody(r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			if req.Name == nil || strings.TrimSpace(*req.Name) == "" {
				writeJSONError(w, http.StatusBadRequest, "rule name is required")
				return
			}
			if req.EventType == nil || !req.EventType.Valid() {
				writeJSONError(w, http.StatusBadRequest, "valid event_type is required")
				return
			}
			thresholdJSON, err := resolveRuleThresholdJSON(req.ThresholdJSON, req.Threshold, "{}")
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			if req.ChannelIDs == nil {
				writeJSONError(w, http.StatusBadRequest, "channel_ids is required")
				return
			}
			channelIDs, err := s.validateRuleChannelIDs(r.Context(), *req.ChannelIDs)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			enabled := true
			if req.Enabled != nil {
				enabled = *req.Enabled
			}
			rule := &domain.AlertRule{
				Name:          strings.TrimSpace(*req.Name),
				EventType:     *req.EventType,
				ThresholdJSON: thresholdJSON,
				ChannelIDs:    channelIDs,
				Enabled:       enabled,
			}
			if err := s.store.CreateAlertRule(r.Context(), rule); err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, rule)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			rule, err := s.store.GetAlertRule(r.Context(), id)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, rule)
		case http.MethodPut, http.MethodPatch:
			existing, err := s.store.GetAlertRule(r.Context(), id)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			var req alertRuleRequest
			if err := decodeJSONBody(r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			if req.Name != nil {
				trimmed := strings.TrimSpace(*req.Name)
				if trimmed == "" {
					writeJSONError(w, http.StatusBadRequest, "rule name cannot be empty")
					return
				}
				existing.Name = trimmed
			}
			if req.EventType != nil {
				if !req.EventType.Valid() {
					writeJSONError(w, http.StatusBadRequest, "invalid event_type")
					return
				}
				existing.EventType = *req.EventType
			}
			if req.ThresholdJSON != nil || req.Threshold != nil {
				thresholdJSON, err := resolveRuleThresholdJSON(req.ThresholdJSON, req.Threshold, existing.ThresholdJSON)
				if err != nil {
					writeJSONError(w, http.StatusBadRequest, err.Error())
					return
				}
				existing.ThresholdJSON = thresholdJSON
			}
			if req.ChannelIDs != nil {
				channelIDs, err := s.validateRuleChannelIDs(r.Context(), *req.ChannelIDs)
				if err != nil {
					writeDomainError(w, err)
					return
				}
				existing.ChannelIDs = channelIDs
			}
			if req.Enabled != nil {
				existing.Enabled = *req.Enabled
			}
			if err := s.store.UpdateAlertRule(r.Context(), existing); err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, existing)
		case http.MethodDelete:
			if err := s.store.DeleteAlertRule(r.Context(), id); err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) routeAlertEvents(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) != 0 {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	limit := 100
	if r.URL.Query().Has("limit") {
		raw := strings.TrimSpace(r.URL.Query().Get("limit"))
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			writeJSONError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limit = parsed
	}

	events, err := s.store.ListAlertEvents(r.Context(), limit)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) validateRuleChannelIDs(ctx context.Context, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: at least one channel_id is required", domain.ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			return nil, fmt.Errorf("%w: channel_ids cannot contain empty id", domain.ErrInvalidInput)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		if _, err := s.store.GetAlertChannel(ctx, id); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, fmt.Errorf("%w: alert channel %q not found", domain.ErrInvalidInput, id)
			}
			return nil, err
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func resolveRuleThresholdJSON(rawPtr *string, obj map[string]any, fallback string) (string, error) {
	if rawPtr != nil {
		trimmed := strings.TrimSpace(*rawPtr)
		if trimmed == "" {
			return "{}", nil
		}
		if !json.Valid([]byte(trimmed)) {
			return "", errors.New("threshold_json must be valid JSON")
		}
		return trimmed, nil
	}
	if obj != nil {
		b, err := json.Marshal(obj)
		if err != nil {
			return "", errors.New("invalid threshold object")
		}
		return string(b), nil
	}
	if strings.TrimSpace(fallback) == "" {
		return "{}", nil
	}
	return fallback, nil
}

func writeAlertOpError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidInput),
		errors.Is(err, domain.ErrNotFound),
		errors.Is(err, domain.ErrConflict),
		errors.Is(err, domain.ErrAlreadyInitialized),
		errors.Is(err, domain.ErrForbidden),
		errors.Is(err, domain.ErrUnauthorized):
		writeDomainError(w, err)
	default:
		writeJSONError(w, http.StatusBadGateway, sanitizeErrorMessage(err, "alert delivery failed"))
	}
}
