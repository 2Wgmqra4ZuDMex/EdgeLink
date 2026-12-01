package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/server/lifecycle"
)

type planWithStats struct {
	domain.Plan
	UserCount int64 `json:"user_count"`
}

// flexibleTimestamp parses either integer Unix seconds (<= 0 means unset/never-expire)
// or an RFC3339 timestamp string.
type flexibleTimestamp struct {
	Set         bool
	NeverExpire bool
	Time        *time.Time
}

func (ft *flexibleTimestamp) UnmarshalJSON(data []byte) error {
	ft.Set = true
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		ft.NeverExpire = false
		ft.Time = nil
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			ft.NeverExpire = true
			ft.Time = nil
			return nil
		}
		if unixSec, err := strconv.ParseInt(s, 10, 64); err == nil {
			if unixSec <= 0 {
				ft.NeverExpire = true
				ft.Time = nil
				return nil
			}
			t := time.Unix(unixSec, 0).UTC()
			ft.Time = &t
			return nil
		}
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t, err = time.Parse(time.RFC3339Nano, s)
			if err != nil {
				return err
			}
		}
		utc := t.UTC()
		ft.Time = &utc
		return nil
	}

	var unixSec int64
	if err := json.Unmarshal(data, &unixSec); err != nil {
		return err
	}
	if unixSec <= 0 {
		ft.NeverExpire = true
		ft.Time = nil
		return nil
	}
	t := time.Unix(unixSec, 0).UTC()
	ft.Time = &t
	return nil
}

func (s *Server) routePlans(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			s.handleListPlans(w, r)
		case http.MethodPost:
			s.handleCreatePlan(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			s.handleGetPlan(w, r, id)
		case http.MethodPut, http.MethodPatch:
			s.handleUpdatePlan(w, r, id)
		case http.MethodDelete:
			s.handleDeletePlan(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleListPlans(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	plans, err := s.store.ListPlans(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	counts, err := s.store.CountUsersByPlan(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	out := make([]planWithStats, 0, len(plans))
	for _, p := range plans {
		out = append(out, planWithStats{
			Plan:      p,
			UserCount: counts[p.ID],
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetPlan(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	p, err := s.store.GetPlan(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	counts, err := s.store.CountUsersByPlan(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, planWithStats{
		Plan:      *p,
		UserCount: counts[p.ID],
	})
}

func normalizeAndValidatePlan(p *domain.Plan) (int, string, bool) {
	p.Name = strings.TrimSpace(p.Name)
	p.GroupID = strings.TrimSpace(p.GroupID)
	if p.Name == "" || p.GroupID == "" {
		return http.StatusBadRequest, "name and group_id are required", false
	}
	if p.GroupID == domain.PendingPlanGroupID {
		return http.StatusBadRequest, "plan cannot target pending-plan group", false
	}
	if p.TrafficLimitBytes < 0 || p.DurationDays < 0 || p.PriceCents < 0 {
		return http.StatusBadRequest, "traffic_limit_bytes, duration_days, and price_cents must be non-negative", false
	}
	if p.ResetStrategy == "" {
		p.ResetStrategy = domain.ResetStrategyNone
	}
	if !p.ResetStrategy.Valid() {
		return http.StatusBadRequest, "invalid reset_strategy", false
	}
	if p.ResetDay < 0 || p.ResetDay > 31 {
		return http.StatusBadRequest, "reset_day must be between 0 and 31", false
	}
	if p.ResetStrategy == domain.ResetStrategyFixedDay && (p.ResetDay < 1 || p.ResetDay > 31) {
		return http.StatusBadRequest, "fixed_day plan requires reset_day between 1 and 31", false
	}
	if p.ResetStrategy == domain.ResetStrategyNone {
		p.ResetDay = 0
	}
	p.Currency = strings.TrimSpace(p.Currency)
	if p.Currency == "" {
		p.Currency = "USD"
	}
	return 0, "", true
}

func (s *Server) handleCreatePlan(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Name              string               `json:"name"`
		Description       string               `json:"description"`
		GroupID           string               `json:"group_id"`
		TrafficLimitBytes int64                `json:"traffic_limit_bytes"`
		ResetStrategy     domain.ResetStrategy `json:"reset_strategy"`
		ResetDay          int                  `json:"reset_day"`
		DurationDays      int                  `json:"duration_days"`
		PriceCents        int64                `json:"price_cents"`
		Currency          string               `json:"currency"`
		SortOrder         int                  `json:"sort_order"`
		Visible           *bool                `json:"visible"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	visible := true
	if req.Visible != nil {
		visible = *req.Visible
	}

	p := &domain.Plan{
		Name:              req.Name,
		Description:       req.Description,
		GroupID:           req.GroupID,
		TrafficLimitBytes: req.TrafficLimitBytes,
		ResetStrategy:     req.ResetStrategy,
		ResetDay:          req.ResetDay,
		DurationDays:      req.DurationDays,
		PriceCents:        req.PriceCents,
		Currency:          req.Currency,
		SortOrder:         req.SortOrder,
		Visible:           visible,
	}
	if code, msg, ok := normalizeAndValidatePlan(p); !ok {
		writeJSONError(w, code, msg)
		return
	}
	if _, err := s.store.GetUserGroup(ctx, p.GroupID); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := s.store.CreatePlan(ctx, p); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, planWithStats{
		Plan:      *p,
		UserCount: 0,
	})
}

func (s *Server) handleUpdatePlan(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetPlan(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	var req struct {
		Name              *string               `json:"name"`
		Description       *string               `json:"description"`
		GroupID           *string               `json:"group_id"`
		TrafficLimitBytes *int64                `json:"traffic_limit_bytes"`
		ResetStrategy     *domain.ResetStrategy `json:"reset_strategy"`
		ResetDay          *int                  `json:"reset_day"`
		DurationDays      *int                  `json:"duration_days"`
		PriceCents        *int64                `json:"price_cents"`
		Currency          *string               `json:"currency"`
		SortOrder         *int                  `json:"sort_order"`
		Visible           *bool                 `json:"visible"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.Name != nil {
		cur.Name = *req.Name
	}
	if req.Description != nil {
		cur.Description = *req.Description
	}
	if req.GroupID != nil {
		cur.GroupID = *req.GroupID
	}
	if req.TrafficLimitBytes != nil {
		cur.TrafficLimitBytes = *req.TrafficLimitBytes
	}
	if req.ResetStrategy != nil {
		if *req.ResetStrategy == "" {
			cur.ResetStrategy = domain.ResetStrategyNone
		} else {
			cur.ResetStrategy = *req.ResetStrategy
		}
	}
	if req.ResetDay != nil {
		cur.ResetDay = *req.ResetDay
	}
	if req.DurationDays != nil {
		cur.DurationDays = *req.DurationDays
	}
	if req.PriceCents != nil {
		cur.PriceCents = *req.PriceCents
	}
	if req.Currency != nil {
		cur.Currency = *req.Currency
	}
	if req.SortOrder != nil {
		cur.SortOrder = *req.SortOrder
	}
	if req.Visible != nil {
		cur.Visible = *req.Visible
	}

	if code, msg, ok := normalizeAndValidatePlan(cur); !ok {
		writeJSONError(w, code, msg)
		return
	}
	if _, err := s.store.GetUserGroup(ctx, cur.GroupID); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := s.store.UpdatePlan(ctx, cur); err != nil {
		writeDomainError(w, err)
		return
	}
	counts, err := s.store.CountUsersByPlan(ctx)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, planWithStats{
		Plan:      *cur,
		UserCount: counts[cur.ID],
	})
}

func (s *Server) handleDeletePlan(w http.ResponseWriter, r *http.Request, id string) {
	if err := s.store.DeletePlan(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleAssignUserPlan(w http.ResponseWriter, r *http.Request, userID string) {
	ctx := r.Context()
	curUser, err := s.store.GetUser(ctx, userID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	prevGroupID := curUser.GroupID

	var req struct {
		PlanID        string                `json:"plan_id"`
		Mode          domain.PlanAssignMode `json:"mode"`
		DurationDays  *int                  `json:"duration_days"`
		ExpiredAt     *flexibleTimestamp    `json:"expired_at"`
		NeverExpire   bool                  `json:"never_expire"`
		ResetTraffic  *bool                 `json:"reset_traffic"`
		ResetStrategy *domain.ResetStrategy `json:"reset_strategy"`
		ResetDay      *int                  `json:"reset_day"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	planID := strings.TrimSpace(req.PlanID)
	if planID == "" {
		writeJSONError(w, http.StatusBadRequest, "plan_id is required")
		return
	}
	mode := req.Mode
	if mode == "" {
		mode = domain.PlanAssignModeReplace
	}
	if !mode.Valid() {
		writeJSONError(w, http.StatusBadRequest, "invalid mode (expected replace or renew)")
		return
	}
	if req.DurationDays != nil && *req.DurationDays < 0 {
		writeJSONError(w, http.StatusBadRequest, "duration_days must be non-negative")
		return
	}
	if req.ResetStrategy != nil && !req.ResetStrategy.Valid() {
		writeJSONError(w, http.StatusBadRequest, "invalid reset_strategy")
		return
	}
	if req.ResetDay != nil && (*req.ResetDay < 0 || *req.ResetDay > 31) {
		writeJSONError(w, http.StatusBadRequest, "reset_day must be between 0 and 31")
		return
	}

	plan, err := s.store.GetPlan(ctx, planID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if plan.GroupID == domain.PendingPlanGroupID {
		writeJSONError(w, http.StatusBadRequest, "cannot assign plan targeting pending-plan group")
		return
	}

	strategy := plan.ResetStrategy
	if req.ResetStrategy != nil && *req.ResetStrategy != "" {
		strategy = *req.ResetStrategy
	}
	if strategy == "" {
		strategy = domain.ResetStrategyNone
	}
	if strategy == domain.ResetStrategyFixedDay && req.ResetDay != nil && (*req.ResetDay < 1 || *req.ResetDay > 31) {
		writeJSONError(w, http.StatusBadRequest, "fixed_day strategy requires reset_day between 1 and 31")
		return
	}

	resetTraffic := mode == domain.PlanAssignModeReplace
	if req.ResetTraffic != nil {
		resetTraffic = *req.ResetTraffic
	}

	var expiredAt *time.Time
	neverExpire := req.NeverExpire
	if !neverExpire && req.ExpiredAt != nil && req.ExpiredAt.Set {
		if req.ExpiredAt.NeverExpire {
			neverExpire = true
		} else if req.ExpiredAt.Time != nil {
			expiredAt = req.ExpiredAt.Time
		}
	}

	now := time.Now().UTC()
	updated, err := s.store.AssignUserPlanTx(ctx, domain.AssignPlanRequest{
		UserID:             userID,
		PlanID:             planID,
		Mode:               mode,
		DurationDays:       req.DurationDays,
		ExpiredAt:          expiredAt,
		NeverExpire:        neverExpire,
		ResetTraffic:       resetTraffic,
		ResetStrategy:      req.ResetStrategy,
		ResetDay:           req.ResetDay,
		NextTrafficResetAt: nil,
		NextResetFn:        lifecycle.ComputeInitialNextResetAt,
		Now:                now,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	s.bumpAndNotifyGroups(ctx, prevGroupID, updated.GroupID)
	writeJSON(w, http.StatusOK, toUserResponse(*updated))
}

func (s *Server) handleResetUserTraffic(w http.ResponseWriter, r *http.Request, userID string) {
	ctx := r.Context()
	reason := "manual"

	if r.Body != nil {
		var req struct {
			Reason string `json:"reason"`
		}
		err := decodeJSONBody(r, &req)
		if err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if err == nil && strings.TrimSpace(req.Reason) != "" {
			reason = strings.TrimSpace(req.Reason)
		}
	}

	updated, err := s.store.ResetUserTrafficTx(ctx, userID, reason, time.Now().UTC())
	if err != nil {
		writeDomainError(w, err)
		return
	}

	if !updated.IsPendingPlan() {
		s.bumpAndNotifyGroups(ctx, updated.GroupID)
	}
	writeJSON(w, http.StatusOK, toUserResponse(*updated))
}

func (s *Server) handleListUserResetLogs(w http.ResponseWriter, r *http.Request, userID string) {
	ctx := r.Context()
	if _, err := s.store.GetUser(ctx, userID); err != nil {
		writeDomainError(w, err)
		return
	}

	limit := 50
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = v
	}

	logs, err := s.store.ListTrafficResetLogs(ctx, userID, limit)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if logs == nil {
		logs = []domain.TrafficResetLog{}
	}
	writeJSON(w, http.StatusOK, logs)
}
