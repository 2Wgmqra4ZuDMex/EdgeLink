package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"edgelink/internal/domain"
	"edgelink/internal/server/cluster"
)

func (s *Server) handleAdminOpsSessionWS(w http.ResponseWriter, r *http.Request, sessionID, kind string) {
	_, ok := s.authenticateAdminRequest(r)
	if !ok {
		if qTok := strings.TrimSpace(r.URL.Query().Get("token")); qTok != "" {
			_, ok = s.authenticateAdminJWT(r.Context(), qTok)
		}
	}
	if !ok && s.hub != nil {
		var candidates []string
		if hdr := strings.TrimSpace(r.Header.Get("X-Ops-Ticket")); hdr != "" {
			candidates = append(candidates, hdr)
		}
		if authz := strings.TrimSpace(r.Header.Get("Authorization")); len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
			if tok := strings.TrimSpace(authz[7:]); tok != "" {
				candidates = append(candidates, tok)
			}
		}
		if qTicket := strings.TrimSpace(r.URL.Query().Get("ticket")); qTicket != "" {
			candidates = append(candidates, qTicket)
		}
		if qTok := strings.TrimSpace(r.URL.Query().Get("token")); qTok != "" {
			candidates = append(candidates, qTok)
		}
		for _, cand := range candidates {
			if s.hub.ValidateOpsTicket(sessionID, cand) {
				ok = true
				break
			}
		}
	}
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.hub == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "cluster hub unavailable")
		return
	}
	s.hub.HandleAdminOpsWS(w, r, sessionID, kind)
}

func (s *Server) handleOpenMachineOpsSession(w http.ResponseWriter, r *http.Request, machineID string, claims *sessionClaims) {
	var req struct {
		Mode         domain.OpsSessionMode `json:"mode"`
		TargetAddr   string                `json:"target_addr"`
		TTLSec       *int                  `json:"ttl_sec"`
		BindLocalTCP bool                  `json:"bind_local_tcp"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if s.hub == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "cluster hub unavailable")
		return
	}

	ttlSec := 600
	if req.TTLSec != nil {
		ttlSec = *req.TTLSec
	}

	operatorID := "admin"
	if claims != nil && strings.TrimSpace(claims.Sub) != "" {
		operatorID = strings.TrimSpace(claims.Sub)
	}

	info, err := s.hub.OpenOpsSession(r.Context(), cluster.OpsOpenRequest{
		MachineID:    machineID,
		OperatorID:   operatorID,
		Mode:         req.Mode,
		TargetAddr:   req.TargetAddr,
		TTLSec:       ttlSec,
		BindLocalTCP: req.BindLocalTCP,
	})
	if err != nil {
		if errors.Is(err, cluster.ErrMachineOffline) {
			writeJSONError(w, http.StatusServiceUnavailable, "machine is offline")
			return
		}
		writeDomainError(w, err)
		return
	}

	resp := map[string]any{
		"session_id":  info.SessionID,
		"machine_id":  info.MachineID,
		"operator_id": info.OperatorID,
		"mode":        info.Mode,
		"target_addr": info.TargetAddr,
		"ttl_sec":     info.TTLSec,
		"opened_at":   info.OpenedAt,
		"expires_at":  info.ExpiresAt,
		"ws_url":      fmt.Sprintf("%s/api/ops/sessions/%s/ws", s.adminPath, info.SessionID),
		"tcp_ws_url":  fmt.Sprintf("%s/api/ops/sessions/%s/tcp-ws", s.adminPath, info.SessionID),
		"ticket":      info.Ticket,
	}
	if info.LocalTCPAddr != "" {
		resp["local_tcp_addr"] = info.LocalTCPAddr
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleListMachineOpsSessions(w http.ResponseWriter, r *http.Request, machineID string) {
	if _, err := s.store.GetMachine(r.Context(), machineID); err != nil {
		writeDomainError(w, err)
		return
	}
	if s.hub == nil {
		writeJSON(w, http.StatusOK, []cluster.OpsSessionInfo{})
		return
	}
	sessions := s.hub.ListActiveOpsSessions(machineID)
	if sessions == nil {
		sessions = []cluster.OpsSessionInfo{}
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (s *Server) handleCloseMachineOpsSession(w http.ResponseWriter, r *http.Request, machineID, sessionID string) {
	ctx := r.Context()
	if _, err := s.store.GetMachine(ctx, machineID); err != nil {
		writeDomainError(w, err)
		return
	}
	audit, err := s.store.GetOpsAuditLogBySessionID(ctx, sessionID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if audit.MachineID != machineID {
		writeJSONError(w, http.StatusNotFound, "ops session not found")
		return
	}
	if s.hub == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "cluster hub unavailable")
		return
	}
	if err := s.hub.CloseOpsSession(ctx, sessionID, "operator_closed"); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"session_id": sessionID,
	})
}

func (s *Server) handleListMachineOpsAudit(w http.ResponseWriter, r *http.Request, machineID string) {
	ctx := r.Context()
	if _, err := s.store.GetMachine(ctx, machineID); err != nil {
		writeDomainError(w, err)
		return
	}

	limit := 50
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n <= 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		if n > 200 {
			n = 200
		}
		limit = n
	}

	logs, err := s.store.ListOpsAuditLogs(ctx, machineID, limit)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if logs == nil {
		logs = []domain.OpsAuditLog{}
	}
	writeJSON(w, http.StatusOK, logs)
}
