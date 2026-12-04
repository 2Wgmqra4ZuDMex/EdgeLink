package api

import (
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"edgelink/internal/domain"
	"edgelink/internal/server/compiler"
)

func (s *Server) handleNginxBlacklist(w http.ResponseWriter, r *http.Request, siteID, actor string) {
	ctx := r.Context()
	dispatched := false
	switch r.Method {
	case http.MethodGet:
	case http.MethodPatch:
		var request struct {
			MachineID   string    `json:"machine_id"`
			SiteVersion int64     `json:"site_version"`
			Enabled     *bool     `json:"auto_enabled"`
			Allowlist   *[]string `json:"auto_allowlist"`
		}
		if err := decodeJSONBody(r, &request); err != nil || request.MachineID == "" || request.SiteVersion <= 0 ||
			(request.Enabled == nil && request.Allowlist == nil) {
			writeJSONError(w, http.StatusBadRequest, "缺少站点版本或自动拉黑设置")
			return
		}
		if request.Enabled != nil && *request.Enabled {
			site, err := s.store.GetNginxConfig(ctx, siteID)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			if !site.SupportsNginxAutoBlacklist() {
				writeJSONError(w, http.StatusBadRequest, "此站点不支持自动拉黑")
				return
			}
			rootProxy, err := compiler.NginxSiteHasRootProxy(ctx, *site, s.store.ListInboundsByMachine)
			if err != nil {
				writeDomainError(w, err)
				return
			}
			if rootProxy {
				writeJSONError(w, http.StatusBadRequest, "代理占用 /，此站点不支持自动拉黑")
				return
			}
			if s.hub == nil || s.hub.NginxAutoBlacklistStatus(site.MachineID) != "ready" {
				writeJSONError(w, http.StatusConflict, "需要升级边缘并等待边缘服务器在线")
				return
			}
		}
		changed, err := s.store.SetNginxAutoBlacklist(ctx, siteID, request.MachineID, request.SiteVersion, request.Enabled, request.Allowlist)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if changed && s.hub != nil {
			dispatched = s.hub.NotifyMachineStrict(ctx, request.MachineID) == nil
		}
	case http.MethodPost, http.MethodDelete:
		var request struct {
			MachineID   string     `json:"machine_id"`
			SiteVersion *int64     `json:"site_version"`
			Address     string     `json:"address"`
			Note        string     `json:"note"`
			ExpiresAt   *time.Time `json:"expires_at"`
			Auto        bool       `json:"automatic"`
			AutoAllow   bool       `json:"auto_allow"`
		}
		if err := decodeJSONBody(r, &request); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		request.MachineID = strings.TrimSpace(request.MachineID)
		if request.MachineID == "" {
			writeJSONError(w, http.StatusBadRequest, "请选择要确认的边缘服务器")
			return
		}
		if r.Method == http.MethodDelete && (request.SiteVersion == nil || *request.SiteVersion <= 0) {
			writeJSONError(w, http.StatusBadRequest, "缺少站点版本，请刷新黑名单后重新确认")
			return
		}
		note := strings.TrimSpace(request.Note)
		if utf8.RuneCountInString(note) > 500 {
			writeJSONError(w, http.StatusBadRequest, "note must be at most 500 characters")
			return
		}
		machineID, err := s.store.ChangeNginxBlacklist(ctx, siteID, domain.NginxBlacklistChange{
			MachineID: request.MachineID, SiteVersion: request.SiteVersion,
			Address: request.Address, Actor: actor, Note: note, ExpiresAt: request.ExpiresAt,
			Remove: r.Method == http.MethodDelete,
			Auto:   request.Auto, AutoAllow: request.AutoAllow,
		})
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if machineID != "" && s.hub != nil {
			dispatched = s.hub.NotifyMachineStrict(ctx, machineID) == nil
		}
	default:
		w.Header().Set("Allow", "GET, PATCH, POST, DELETE")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	view, err := s.store.ListNginxBlacklist(ctx, siteID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	machine, err := s.store.GetMachine(ctx, view.MachineID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	view.Sync = domain.MachineSyncStatus{State: "offline"}
	view.AutoStatus = "offline"
	if s.hub != nil {
		view.Sync = s.hub.MachineSyncStatus(machine.ID, machine.DesiredVersion)
		view.AutoStatus = s.hub.NginxAutoBlacklistStatus(machine.ID)
	}
	if !view.AutoSupported {
		view.AutoStatus = "unsupported"
	} else {
		site, err := s.store.GetNginxConfig(ctx, siteID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		rootProxy, err := compiler.NginxSiteHasRootProxy(ctx, *site, s.store.ListInboundsByMachine)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if rootProxy {
			view.AutoStatus = "unsupported"
			view.AutoUnsupportedReason = "代理占用 /，没有可拦截的伪装网页"
		}
	}
	view.Dispatched = dispatched
	writeJSON(w, http.StatusOK, view)
}
