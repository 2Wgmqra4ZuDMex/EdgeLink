package api

import (
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/server/cert"
)

func writeCertOpError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrMachineOffline):
		writeJSONError(w, http.StatusServiceUnavailable, sanitizeErrorMessage(err, "target machine is offline"))
	case errors.Is(err, domain.ErrInvalidInput),
		errors.Is(err, domain.ErrNotFound),
		errors.Is(err, domain.ErrConflict),
		errors.Is(err, domain.ErrAlreadyInitialized),
		errors.Is(err, domain.ErrForbidden),
		errors.Is(err, domain.ErrUnauthorized):
		writeDomainError(w, err)
	default:
		writeJSONError(w, http.StatusBadGateway, sanitizeErrorMessage(err, "certificate operation failed"))
	}
}

// ============================================================================
// DNS / Deploy Access Credentials CRUD (Secret-Redacted)
// ============================================================================

func (s *Server) routeCredentials(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			if r.URL.Query().Get("providers") == "1" {
				writeJSON(w, http.StatusOK, cert.SupportedDNSProviders())
				return
			}
			views, err := s.certSvc.ListCredentialViews(r.Context())
			if err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, views)
		case http.MethodPost:
			var req struct {
				Name         string            `json:"name"`
				ProviderType string            `json:"provider_type"`
				Secret       map[string]string `json:"secret"`
			}
			if err := decodeJSONBody(r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			view, err := s.certSvc.CreateCredential(r.Context(), req.Name, req.ProviderType, req.Secret)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, view)
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		if rest[0] == "providers" && r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, cert.SupportedDNSProviders())
			return
		}
		id := rest[0]
		switch r.Method {
		case http.MethodPut, http.MethodPatch:
			var req struct {
				Name         string            `json:"name"`
				ProviderType string            `json:"provider_type"`
				Secret       map[string]string `json:"secret"`
			}
			if err := decodeJSONBody(r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			view, err := s.certSvc.UpdateCredential(r.Context(), id, req.Name, req.ProviderType, req.Secret)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, view)
		case http.MethodDelete:
			if err := s.certSvc.DeleteCredential(r.Context(), id); err != nil {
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

// ============================================================================
// Multi-Domain Certificates CRUD, ACME Issue/Renew & Distribution
// ============================================================================

type certificateView struct {
	domain.Certificate
	InboundsCount     int `json:"inbounds_count"`
	DeploymentsCount  int `json:"deployments_count"`
	NginxConfigsCount int `json:"nginx_configs_count"`
	DaysRemaining     int `json:"days_remaining"`
}

func (s *Server) buildCertificateView(r *http.Request, c domain.Certificate) certificateView {
	ctx := r.Context()
	inbs, _ := s.store.ListInboundsByCertificate(ctx, c.ID)
	deps, _ := s.store.ListCertDeployments(ctx, c.ID)
	nginxs, _ := s.store.ListNginxConfigsByCertificate(ctx, c.ID)
	days := 0
	if c.NotAfter != nil {
		rem := time.Until(*c.NotAfter).Hours() / 24.0
		if rem > 0 {
			days = int(math.Ceil(rem))
		}
	}
	return certificateView{
		Certificate:       c,
		InboundsCount:     len(inbs),
		DeploymentsCount:  len(deps),
		NginxConfigsCount: len(nginxs),
		DaysRemaining:     days,
	}
}

func (s *Server) routeCertificates(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			list, err := s.store.ListCertificates(r.Context())
			if err != nil {
				writeDomainError(w, err)
				return
			}
			views := make([]certificateView, 0, len(list))
			for _, c := range list {
				views = append(views, s.buildCertificateView(r, c))
			}
			writeJSON(w, http.StatusOK, views)
		case http.MethodPost:
			var req cert.CertificateInput
			if err := decodeJSONBody(r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			created, err := s.certSvc.CreateCertificate(r.Context(), req)
			if err != nil {
				if created != nil {
					status := http.StatusBadGateway
					if errors.Is(err, domain.ErrInvalidInput) {
						status = http.StatusBadRequest
					}
					writeJSON(w, status, map[string]any{"certificate_id": created.ID, "error": "证书已建档，签发失败。请使用原证书重试。" + sanitizeErrorMessage(err, "签发失败")})
					return
				}
				writeCertOpError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, s.buildCertificateView(r, *created))
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 1:
		id := rest[0]
		switch r.Method {
		case http.MethodGet:
			c, err := s.store.GetCertificate(r.Context(), id)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, s.buildCertificateView(r, *c))
		case http.MethodPut, http.MethodPatch:
			var req cert.CertificateInput
			if err := decodeJSONBody(r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			updated, err := s.certSvc.UpdateCertificate(r.Context(), id, req)
			if err != nil {
				if errors.Is(err, cert.ErrCloudflareZoneUnverified) {
					writeCertOpError(w, err)
				} else {
					writeDomainError(w, err)
				}
				return
			}
			writeJSON(w, http.StatusOK, s.buildCertificateView(r, *updated))
		case http.MethodDelete:
			ctx := r.Context()
			affectedMachines, _ := s.store.ListMachinesUsingCertificate(ctx, id)
			if err := s.store.DeleteCertificate(ctx, id); err != nil {
				writeDomainError(w, err)
				return
			}
			for _, mid := range affectedMachines {
				_, _ = s.store.BumpMachineDesiredVersion(ctx, mid)
			}
			s.notifyMachines(ctx, affectedMachines...)
			writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
		default:
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case 2:
		id, action := rest[0], rest[1]
		switch action {
		case "issue", "renew":
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			updated, err := s.certSvc.IssueOrRenew(r.Context(), id)
			if err != nil {
				writeCertOpError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, s.buildCertificateView(r, *updated))
		case "distribute":
			if r.Method != http.MethodPost {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			if err := s.certSvc.DistributeCertificate(r.Context(), id); err != nil {
				writeCertOpError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"distributed": true})
		case "deployments":
			switch r.Method {
			case http.MethodGet:
				if _, err := s.store.GetCertificate(r.Context(), id); err != nil {
					writeDomainError(w, err)
					return
				}
				deps, err := s.store.ListCertDeployments(r.Context(), id)
				if err != nil {
					writeDomainError(w, err)
					return
				}
				writeJSON(w, http.StatusOK, deps)
			case http.MethodPost:
				s.handleCreateCertDeployment(w, r, id)
			default:
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			}
		default:
			writeJSONError(w, http.StatusNotFound, "not found")
		}
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleCreateCertDeployment(w http.ResponseWriter, r *http.Request, certID string) {
	var req struct {
		DeployerType    string  `json:"deployer_type"`
		TargetMachineID *string `json:"target_machine_id"`
		TargetPathCert  string  `json:"target_path_cert"`
		TargetPathKey   string  `json:"target_path_key"`
		AccessID        *string `json:"access_id"`
		ConfigJSON      string  `json:"config_json"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	dep := &domain.CertDeployment{
		CertificateID:   certID,
		DeployerType:    req.DeployerType,
		TargetMachineID: req.TargetMachineID,
		TargetPathCert:  strings.TrimSpace(req.TargetPathCert),
		TargetPathKey:   strings.TrimSpace(req.TargetPathKey),
		AccessID:        req.AccessID,
		ConfigJSON:      req.ConfigJSON,
	}
	if err := s.certSvc.CreateDeployment(r.Context(), dep); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, dep)
}

func (s *Server) routeCertDeployments(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		certID := strings.TrimSpace(r.URL.Query().Get("certificate_id"))
		deps, err := s.store.ListCertDeployments(r.Context(), certID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, deps)
	case 1:
		if rest[0] == "providers" {
			if r.Method != http.MethodGet {
				writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			writeJSON(w, http.StatusOK, cert.SupportedDeployProviders())
			return
		}
		if r.Method != http.MethodDelete {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if err := s.store.DeleteCertDeployment(r.Context(), rest[0]); err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
	case 2:
		if rest[1] == "trigger" && r.Method == http.MethodPost {
			dep, err := s.certSvc.TriggerDeployment(r.Context(), rest[0])
			if err != nil {
				writeCertOpError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, dep)
			return
		}
		writeJSONError(w, http.StatusNotFound, "not found")
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}
