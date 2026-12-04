package api

import (
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"edgelink/internal/domain"
)

func (s *Server) handleNginxBlacklist(w http.ResponseWriter, r *http.Request, siteID, actor string) {
	ctx := r.Context()
	dispatched := false
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost, http.MethodDelete:
		var request struct {
			MachineID   string     `json:"machine_id"`
			SiteVersion *int64     `json:"site_version"`
			Address     string     `json:"address"`
			Note        string     `json:"note"`
			ExpiresAt   *time.Time `json:"expires_at"`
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
		})
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if machineID != "" && s.hub != nil {
			dispatched = s.hub.NotifyMachineStrict(ctx, machineID) == nil
		}
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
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
	if s.hub != nil {
		view.Sync = s.hub.MachineSyncStatus(machine.ID, machine.DesiredVersion, machine.LastError)
	}
	view.Dispatched = dispatched
	writeJSON(w, http.StatusOK, view)
}
