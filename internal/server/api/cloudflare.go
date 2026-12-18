package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/lifecycle"
)

func (s *Server) routeCloudflare(w http.ResponseWriter, r *http.Request, p []string) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	respond := func(result any, err error) {
		if err != nil {
			writeCertOpError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
	page, err := strconv.Atoi(firstNonEmpty(r.URL.Query().Get("page"), "1"))
	if err != nil || page < 1 {
		writeDomainError(w, domain.ErrInvalidInput)
		return
	}
	switch {
	case len(p) == 1 && p[0] == "leases" && r.Method == "GET":
		v, err := s.leaseView(ctx, time.Now())
		if err != nil {
			writeDomainError(w, err)
			return
		}
		respond(v, nil)
	case len(p) == 2 && p[0] == "leases" && r.Method == "PUT":
		if err := s.saveLease(r, p[1]); err != nil {
			writeDomainError(w, err)
			return
		}
		respond(map[string]bool{"saved": true}, nil)
	case len(p) == 1 && p[0] == "links" && r.Method == "GET":
		links, err := s.store.ListCloudflareLinks(ctx, r.URL.Query().Get("machine_id"))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		respond(links, nil)
	case len(p) == 3 && p[0] == "links" && r.Method == "DELETE":
		var req struct {
			Version string `json:"version"`
		}
		if decodeJSONBody(r, &req) != nil {
			writeDomainError(w, domain.ErrInvalidInput)
			return
		}
		respond(map[string]bool{"unlinked": true}, s.certSvc.UnlinkCloudflare(ctx, p[1], p[2], req.Version))
	case len(p) >= 4 && p[1] == "zones" && p[3] == "records" && r.Method != "GET":
		var in cert.CFChange
		if decodeJSONBody(r, &in) != nil {
			writeDomainError(w, domain.ErrInvalidInput)
			return
		}
		switch {
		case len(p) == 5 && p[4] == "preview" && r.Method == "POST":
			respond(s.certSvc.PreviewCloudflare(ctx, p[0], p[2], in))
			return
		case len(p) == 6 && p[5] == "link" && r.Method == "PUT" && in.RecordID == p[4]:
			respond(map[string]bool{"linked": true}, s.certSvc.LinkCloudflare(ctx, p[0], p[2], in))
			return
		case len(p) == 4 && r.Method == "POST" && in.Action == "create":
		case len(p) == 5 && in.RecordID == p[4] && (r.Method == "PATCH" && in.Action == "update" || r.Method == "DELETE" && in.Action == "delete"):
		default:
			writeDomainError(w, domain.ErrInvalidInput)
			return
		}
		result, err := s.certSvc.ApplyCloudflare(ctx, p[0], p[2], in)
		// Only a verified remote write can return a populated result and an
		// error together. Do not ask the browser to repeat the cloud operation.
		if err != nil && (result.Record != nil || result.Deleted) {
			id, action := in.RecordID, "link"
			if result.Record != nil {
				id = result.Record.ID
			}
			if result.Deleted || in.Unlink {
				action = "unlink"
			}
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "云端已成功，本地关联更新失败。请按记录 ID 核对，仅重试本地操作。", "cloudflare_result": result, "access_id": p[0], "zone_id": p[2], "record_id": id, "local_action": action})
			return
		}
		respond(result, err)
	case len(p) == 2 && p[1] == "zones" && r.Method == "GET":
		respond(s.certSvc.CloudflareZones(ctx, p[0], page))
	case len(p) == 4 && p[1] == "zones" && p[3] == "records" && r.Method == "GET":
		respond(s.certSvc.CloudflareRecords(ctx, p[0], p[2], page))
	case len(p) == 5 && p[1] == "zones" && p[3] == "records" && r.Method == "GET":
		respond(s.certSvc.CloudflareRecord(ctx, p[0], p[2], p[4]))
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

type cfLease struct {
	MachineID string `json:"machine_id"`
	Name      string `json:"name"`
	Date      string `json:"lease_date"`
	Days      int    `json:"days"`
	Status    string `json:"status"`
	Links     int    `json:"links"`
}
type cfLeases struct {
	Today string    `json:"today"`
	Items []cfLease `json:"items"`
}

func (s *Server) leaseView(ctx context.Context, now time.Time) (cfLeases, error) {
	v := cfLeases{Today: now.In(lifecycle.ResolveTimezone("Asia/Shanghai")).Format(time.DateOnly), Items: []cfLease{}}
	today, _ := time.Parse(time.DateOnly, v.Today)
	machines, err := s.store.ListMachines(ctx)
	if err != nil {
		return v, err
	}
	dates, err := s.store.ListMachineLeaseDates(ctx)
	if err != nil {
		return v, err
	}
	links, err := s.store.ListCloudflareLinks(ctx, "")
	if err != nil {
		return v, err
	}
	counts := map[string]int{}
	for _, l := range links {
		if l.MachineID != nil {
			counts[*l.MachineID]++
		}
	}
	for _, m := range machines {
		l := cfLease{MachineID: m.ID, Name: m.Name, Date: dates[m.ID], Links: counts[m.ID]}
		if l.Date != "" {
			d, err := time.Parse(time.DateOnly, l.Date)
			if err != nil {
				return v, err
			}
			l.Days = int((d.Unix() - today.Unix()) / 86400)
			switch {
			case l.Days < 0:
				l.Status = "overdue"
			case l.Days == 0:
				l.Status = "today"
			case l.Days <= 7:
				l.Status = "soon"
			default:
				l.Status = "active"
			}
		}
		v.Items = append(v.Items, l)
	}
	return v, nil
}

func (s *Server) saveLease(r *http.Request, id string) error {
	var in struct {
		Date     json.RawMessage `json:"lease_date"`
		Expected *string         `json:"expected_date"`
	}
	if decodeJSONBody(r, &in) != nil || len(in.Date) == 0 {
		return domain.ErrInvalidInput
	}
	var date string
	if string(in.Date) != "null" {
		if json.Unmarshal(in.Date, &date) != nil {
			return domain.ErrInvalidInput
		}
		d, err := time.Parse(time.DateOnly, date)
		if err != nil || d.Year() < 1 {
			return domain.ErrInvalidInput
		}
	}
	s.leaseMu.Lock()
	defer s.leaseMu.Unlock()
	ctx := r.Context()
	if _, err := s.store.GetMachine(ctx, id); err != nil {
		return err
	}
	if in.Expected != nil {
		dates, err := s.store.ListMachineLeaseDates(ctx)
		if err != nil {
			return err
		}
		if dates[id] != *in.Expected {
			return domain.ErrConflict
		}
	}
	return s.store.SetMachineLeaseDate(ctx, id, date)
}
