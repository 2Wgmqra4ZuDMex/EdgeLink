package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
)

var controlActionTimeout = 15 * time.Second

type nullableString struct {
	Set   bool
	Value *string
}

func (ns *nullableString) UnmarshalJSON(data []byte) error {
	ns.Set = true
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		ns.Value = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return err
	}
	ns.Value = &s
	return nil
}

type nginxConfigCreateRequest struct {
	MachineID        string          `json:"machine_id"`
	Kind             string          `json:"kind"`
	Name             string          `json:"name"`
	Domains          []string        `json:"domains"`
	ListenPorts      []int           `json:"listen_ports"`
	CertificateID    *string         `json:"certificate_id"`
	TemplateID       string          `json:"template_id"`
	TemplateVarsJSON string          `json:"template_vars_json"`
	TemplateVars     json.RawMessage `json:"template_vars"`
	RawContent       string          `json:"raw_content"`
	Enabled          *bool           `json:"enabled"`
}

type nginxConfigUpdateRequest struct {
	ConfigVersion    *int64          `json:"config_version"`
	MachineID        *string         `json:"machine_id"`
	Kind             *string         `json:"kind"`
	Name             *string         `json:"name"`
	Domains          *[]string       `json:"domains"`
	ListenPorts      *[]int          `json:"listen_ports"`
	CertificateID    nullableString  `json:"certificate_id"`
	TemplateID       *string         `json:"template_id"`
	TemplateVarsJSON *string         `json:"template_vars_json"`
	TemplateVars     json.RawMessage `json:"template_vars"`
	RawContent       *string         `json:"raw_content"`
	Enabled          *bool           `json:"enabled"`
}

func (s *Server) routeNginxConfigs(w http.ResponseWriter, r *http.Request, rest []string, claims *sessionClaims) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			s.handleListNginxConfigs(w, r)
		case http.MethodPost:
			s.handleCreateNginxConfig(w, r)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		if rest[0] == "preview" {
			if r.Method == http.MethodPost {
				s.handlePreviewNginxConfig(w, r)
				return
			}
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			s.handleGetNginxConfig(w, r, id)
		case http.MethodPut, http.MethodPatch:
			s.handleUpdateNginxConfig(w, r, id)
		case http.MethodDelete:
			s.handleDeleteNginxConfig(w, r, id)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 2:
		if rest[1] != "blacklist" {
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		}
		s.handleNginxBlacklist(w, r, rest[0], claims.Sub)
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleListNginxConfigs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	machineID := strings.TrimSpace(r.URL.Query().Get("machine_id"))
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind != "" && !domain.IsValidNginxKind(kind) {
		writeJSONError(w, http.StatusBadRequest, "invalid nginx config kind")
		return
	}

	var (
		items []domain.NginxConfig
		err   error
	)
	if machineID != "" {
		items, err = s.store.ListNginxConfigsByMachine(ctx, machineID)
	} else {
		items, err = s.store.ListNginxConfigs(ctx)
	}
	if err != nil {
		writeDomainError(w, err)
		return
	}

	out := make([]domain.NginxConfig, 0, len(items))
	for _, item := range items {
		if kind != "" && item.Kind != kind {
			continue
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetNginxConfig(w http.ResponseWriter, r *http.Request, id string) {
	cfg, err := s.store.GetNginxConfig(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleCreateNginxConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req nginxConfigCreateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	machineID := strings.TrimSpace(req.MachineID)
	if machineID == "" {
		writeJSONError(w, http.StatusBadRequest, "machine_id is required")
		return
	}
	unlock := s.lockChainKeys("machine:" + machineID)
	defer unlock()
	machine, err := s.store.GetMachine(ctx, machineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	kind := strings.TrimSpace(req.Kind)
	if !domain.IsValidNginxKind(kind) {
		writeJSONError(w, http.StatusBadRequest, "invalid nginx config kind")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "name is required")
		return
	}

	varsJSON, err := normalizeCreateNginxTemplateVars(req.TemplateVarsJSON, req.TemplateVars)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid template_vars_json")
		return
	}

	certID, ok := s.resolveValidatedCertID(w, ctx, req.CertificateID)
	if !ok {
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	candidate := &domain.NginxConfig{
		MachineID:        machineID,
		Kind:             kind,
		Name:             name,
		Domains:          normalizeNginxDomains(req.Domains),
		ListenPorts:      normalizeListenPorts(req.ListenPorts),
		CertificateID:    certID,
		TemplateID:       strings.TrimSpace(req.TemplateID),
		TemplateVarsJSON: varsJSON,
		RawContent:       req.RawContent,
		Enabled:          enabled,
	}

	if err := s.validateAndCompileNginxConfig(ctx, *candidate, *machine, ""); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := s.store.CreateNginxConfigAndBump(ctx, candidate); err != nil {
		writeDomainError(w, err)
		return
	}
	s.notifyMachines(ctx, candidate.MachineID)
	writeJSON(w, http.StatusCreated, candidate)
}

func (s *Server) handleUpdateNginxConfig(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	cur, err := s.store.GetNginxConfig(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	oldMachineID := cur.MachineID

	var req nginxConfigUpdateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.ConfigVersion != nil && *req.ConfigVersion != cur.Version {
		writeJSONError(w, http.StatusConflict, "the site changed while editing; reopen the site editor and retry")
		return
	}

	if req.MachineID != nil {
		mid := strings.TrimSpace(*req.MachineID)
		if mid == "" {
			writeJSONError(w, http.StatusBadRequest, "machine_id must not be empty")
			return
		}
		cur.MachineID = mid
	}
	machine, err := s.store.GetMachine(ctx, cur.MachineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	if req.Kind != nil {
		kind := strings.TrimSpace(*req.Kind)
		if !domain.IsValidNginxKind(kind) {
			writeJSONError(w, http.StatusBadRequest, "invalid nginx config kind")
			return
		}
		cur.Kind = kind
	}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeJSONError(w, http.StatusBadRequest, "name must not be empty")
			return
		}
		cur.Name = name
	}
	if req.Domains != nil {
		cur.Domains = normalizeNginxDomains(*req.Domains)
	}
	if req.ListenPorts != nil {
		cur.ListenPorts = normalizeListenPorts(*req.ListenPorts)
	}
	if req.CertificateID.Set {
		certID, ok := s.resolveValidatedCertID(w, ctx, req.CertificateID.Value)
		if !ok {
			return
		}
		cur.CertificateID = certID
	}
	if req.TemplateID != nil {
		cur.TemplateID = strings.TrimSpace(*req.TemplateID)
	}
	trimmedRawVars := bytes.TrimSpace(req.TemplateVars)
	if req.TemplateVarsJSON != nil && strings.TrimSpace(*req.TemplateVarsJSON) != "" {
		varsJSON, err := normalizeJSONObjectString(*req.TemplateVarsJSON)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid template_vars_json")
			return
		}
		cur.TemplateVarsJSON = varsJSON
	} else if len(trimmedRawVars) > 0 && !bytes.Equal(trimmedRawVars, []byte("null")) {
		varsJSON, err := normalizeJSONObjectString(string(trimmedRawVars))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid template_vars")
			return
		}
		cur.TemplateVarsJSON = varsJSON
	} else if req.TemplateVarsJSON != nil {
		cur.TemplateVarsJSON = "{}"
	}
	if req.RawContent != nil {
		cur.RawContent = *req.RawContent
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}
	unlock := s.lockChainKeys("machine:"+oldMachineID, "machine:"+cur.MachineID)
	defer unlock()

	if err := s.validateHY2MasqueradeSiteChange(ctx, cur.ID, oldMachineID, cur); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := s.validateAndCompileNginxConfig(ctx, *cur, *machine, cur.ID); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := s.store.UpdateNginxConfigIfVersion(ctx, cur, req.ConfigVersion == nil); err != nil {
		writeDomainError(w, err)
		return
	}

	if oldMachineID != cur.MachineID {
		s.notifyMachines(ctx, oldMachineID, cur.MachineID)
	} else {
		s.notifyMachines(ctx, cur.MachineID)
	}
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handleDeleteNginxConfig(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	machineID, err := s.store.DeleteNginxConfigAndBump(ctx, id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	s.notifyMachines(ctx, machineID)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handlePreviewNginxConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req nginxConfigCreateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	kind := strings.TrimSpace(req.Kind)
	if !domain.IsValidNginxKind(kind) {
		writeJSONError(w, http.StatusBadRequest, "invalid nginx config kind")
		return
	}
	varsJSON, err := normalizeCreateNginxTemplateVars(req.TemplateVarsJSON, req.TemplateVars)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid template_vars_json")
		return
	}
	certID, ok := s.resolveValidatedCertID(w, ctx, req.CertificateID)
	if !ok {
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "preview"
	}

	var (
		machine   domain.Machine
		inbounds  []domain.Inbound
		certPaths map[string]compiler.CertPaths
	)
	machineID := strings.TrimSpace(req.MachineID)
	if machineID != "" {
		m, err := s.store.GetMachine(ctx, machineID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		machine = *m
		inbounds, err = s.store.ListInboundsByMachine(ctx, machineID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		certPaths, err = s.buildValidationCertPaths(ctx, machineID, certID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
	} else {
		machine = domain.Machine{Edge443Mode: domain.Edge443ModeNginxStreamSNI}
		certPaths = make(map[string]compiler.CertPaths)
		if certID != nil && *certID != "" {
			cPath, kPath := cert.DefaultCertPaths(*certID)
			certPaths[*certID] = compiler.CertPaths{CertPath: cPath, KeyPath: kPath}
		}
	}

	candidate := domain.NginxConfig{
		MachineID:        machineID,
		Kind:             kind,
		Name:             name,
		Domains:          normalizeNginxDomains(req.Domains),
		ListenPorts:      normalizeListenPorts(req.ListenPorts),
		CertificateID:    certID,
		TemplateID:       strings.TrimSpace(req.TemplateID),
		TemplateVarsJSON: varsJSON,
		RawContent:       req.RawContent,
		Enabled:          enabled,
	}

	file, err := compiler.CompileSingleNginxConfig(ctx, candidate, machine, inbounds, certPaths, "")
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"filename": file.Name,
		"kind":     candidate.Kind,
		"content":  file.Content,
		"sha256":   file.SHA256,
	})
}

func (s *Server) handleMachineControl(w http.ResponseWriter, r *http.Request, machineID string) {
	ctx := r.Context()
	var req struct {
		Action string            `json:"action"`
		Params map[string]string `json:"params"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	action := strings.TrimSpace(req.Action)
	timeout := controlActionTimeout
	switch action {
	case "reload_nginx", "reload_dns", "restart_singbox", "reload_singbox", "check_status", "nginx_log_summary":
	case "upgrade_agent":
		timeout = upgradeActionTimeout
	case protocol.DNSCheckAction, protocol.DNSReapplyAction:
		s.handleMachineDNSControl(w, r, machineID, action, req.Params)
		return
	default:
		writeJSONError(w, http.StatusBadRequest, "unsupported control action")
		return
	}

	if _, err := s.store.GetMachine(ctx, machineID); err != nil {
		writeDomainError(w, err)
		return
	}
	if s.hub == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "cluster hub unavailable")
		return
	}

	ctrlCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ack, err := s.hub.SendControlAction(ctrlCtx, machineID, action, req.Params)
	if err != nil {
		switch {
		case errors.Is(err, cluster.ErrMachineOffline):
			writeJSONError(w, http.StatusServiceUnavailable, "machine is offline")
		case errors.Is(err, context.DeadlineExceeded):
			writeJSONError(w, http.StatusGatewayTimeout, "control action timed out")
		default:
			writeJSONError(w, http.StatusServiceUnavailable, sanitizeErrorMessage(err, "control action failed"))
		}
		return
	}
	writeJSON(w, http.StatusOK, ack)
}

// handleMachineDNSControl sends check_dns / reapply_dns. Both take no admin
// parameters, require an Unbound machine whose current connection negotiated
// automatic selection and confirmed the target, and never bump the Desired
// State version. The ack only means the Edge Node accepted the request.
func (s *Server) handleMachineDNSControl(w http.ResponseWriter, r *http.Request, machineID, action string, params map[string]string) {
	ctx := r.Context()
	if len(params) != 0 {
		writeJSONError(w, http.StatusBadRequest, "dns actions take no parameters")
		return
	}
	machine, err := s.store.GetMachine(ctx, machineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if machine.DNSMode != domain.DNSModeUnboundLocal {
		writeJSONError(w, http.StatusConflict, "本机 DNS 模式不是本机安全递归解析")
		return
	}
	if s.hub == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "cluster hub unavailable")
		return
	}
	ctrlCtx, cancel := context.WithTimeout(ctx, controlActionTimeout)
	defer cancel()
	ack, err := s.hub.SendDNSControl(ctrlCtx, machineID, action, machine.DesiredVersion)
	if err != nil {
		switch {
		case errors.Is(err, cluster.ErrMachineOffline):
			writeJSONError(w, http.StatusServiceUnavailable, "machine is offline")
		case errors.Is(err, context.DeadlineExceeded):
			writeJSONError(w, http.StatusGatewayTimeout, "control action timed out")
		case errors.Is(err, domain.ErrConflict), errors.Is(err, domain.ErrInvalidInput):
			writeDomainError(w, err)
		default:
			writeJSONError(w, http.StatusServiceUnavailable, sanitizeErrorMessage(err, "control action failed"))
		}
		return
	}
	writeJSON(w, http.StatusOK, ack)
}

func (s *Server) handleGetMachineNginxLogSummary(w http.ResponseWriter, r *http.Request, machineID string) {
	ctx := r.Context()
	q := r.URL.Query()

	windowMinutes := 60
	if rawWin := strings.TrimSpace(q.Get("window_minutes")); rawWin != "" {
		v, err := strconv.Atoi(rawWin)
		if err != nil || v < 1 || v > 43200 {
			writeJSONError(w, http.StatusBadRequest, "window_minutes must be an integer between 1 and 43200")
			return
		}
		windowMinutes = v
	}

	maxLines := 5000
	if rawMax := strings.TrimSpace(q.Get("max_lines")); rawMax != "" {
		v, err := strconv.Atoi(rawMax)
		if err != nil || v <= 0 {
			writeJSONError(w, http.StatusBadRequest, "max_lines must be a positive integer")
			return
		}
		if v > 10000 {
			v = 10000
		}
		maxLines = v
	}

	if _, err := s.store.GetMachine(ctx, machineID); err != nil {
		writeDomainError(w, err)
		return
	}
	if s.hub == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "cluster hub unavailable")
		return
	}

	ctrlCtx, cancel := context.WithTimeout(ctx, controlActionTimeout)
	defer cancel()

	params := map[string]string{
		"window_minutes": strconv.Itoa(windowMinutes),
		"max_lines":      strconv.Itoa(maxLines),
	}
	ack, err := s.hub.SendControlAction(ctrlCtx, machineID, "nginx_log_summary", params)
	if err != nil {
		switch {
		case errors.Is(err, cluster.ErrMachineOffline):
			writeJSONError(w, http.StatusServiceUnavailable, "machine is offline")
		case errors.Is(err, context.DeadlineExceeded):
			writeJSONError(w, http.StatusGatewayTimeout, "nginx log summary request timed out")
		default:
			writeJSONError(w, http.StatusServiceUnavailable, sanitizeErrorMessage(err, "nginx log summary failed"))
		}
		return
	}
	if ack == nil || !ack.Success {
		msg := "agent failed to analyze nginx access logs"
		if ack != nil && strings.TrimSpace(ack.Message) != "" {
			msg = strings.TrimSpace(ack.Message)
		}
		writeJSONError(w, http.StatusBadGateway, msg)
		return
	}

	trimmed := bytes.TrimSpace(ack.Data)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		writeJSONError(w, http.StatusBadGateway, "agent returned invalid nginx log summary payload")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(trimmed)
}

func (s *Server) resolveValidatedCertID(w http.ResponseWriter, ctx context.Context, raw *string) (*string, bool) {
	if raw == nil {
		return nil, true
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil, true
	}
	if _, err := s.store.GetCertificate(ctx, trimmed); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			writeJSONError(w, http.StatusBadRequest, "certificate_id not found")
			return nil, false
		}
		writeDomainError(w, err)
		return nil, false
	}
	return &trimmed, true
}

func (s *Server) buildValidationCertPaths(ctx context.Context, machineID string, certID *string) (map[string]compiler.CertPaths, error) {
	certPaths := make(map[string]compiler.CertPaths)
	if s.certSvc != nil {
		paths, _, err := s.certSvc.BuildMachineCerts(ctx, machineID)
		if err != nil {
			return nil, err
		}
		for k, v := range paths {
			certPaths[k] = v
		}
	}
	if certID != nil && *certID != "" {
		if _, exists := certPaths[*certID]; !exists {
			cPath, kPath := cert.DefaultCertPaths(*certID)
			certPaths[*certID] = compiler.CertPaths{CertPath: cPath, KeyPath: kPath}
		}
	}
	return certPaths, nil
}

func (s *Server) validateAndCompileNginxConfig(ctx context.Context, candidate domain.NginxConfig, machine domain.Machine, excludeID string) error {
	inbounds, err := s.store.ListInboundsByMachine(ctx, machine.ID)
	if err != nil {
		return err
	}
	certPaths, err := s.buildValidationCertPaths(ctx, machine.ID, candidate.CertificateID)
	if err != nil {
		return err
	}
	if _, err := compiler.CompileSingleNginxConfig(ctx, candidate, machine, inbounds, certPaths, ""); err != nil {
		return err
	}
	if !candidate.Enabled {
		return nil
	}

	existing, err := s.store.ListNginxConfigsByMachine(ctx, machine.ID)
	if err != nil {
		return err
	}
	merged := make([]domain.NginxConfig, 0, len(existing)+1)
	replaced := false
	for _, item := range existing {
		if excludeID != "" && item.ID == excludeID {
			merged = append(merged, candidate)
			replaced = true
			continue
		}
		merged = append(merged, item)
	}
	if !replaced {
		merged = append(merged, candidate)
	}

	tunnels, err := s.store.ListReverseTunnelsByMachine(ctx, machine.ID)
	if err != nil {
		return err
	}

	_, err = compiler.CompileNginx(ctx, compiler.NginxCompileInput{
		Machine:        machine,
		Configs:        merged,
		Inbounds:       inbounds,
		ReverseTunnels: tunnels,
		CertPaths:      certPaths,
	})
	return err
}

func normalizeNginxDomains(domains []string) []string {
	if len(domains) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		out = append(out, strings.TrimSpace(d))
	}
	return out
}

func normalizeListenPorts(ports []int) []int {
	if len(ports) == 0 {
		return []int{}
	}
	out := make([]int, len(ports))
	copy(out, ports)
	return out
}

func normalizeCreateNginxTemplateVars(rawStr string, rawObj json.RawMessage) (string, error) {
	if strings.TrimSpace(rawStr) != "" {
		return normalizeJSONObjectString(rawStr)
	}
	if trimmed := bytes.TrimSpace(rawObj); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		return normalizeJSONObjectString(string(trimmed))
	}
	return "{}", nil
}
