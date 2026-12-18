package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/server/cert"
)

type cfTransport func(*http.Request) (*http.Response, error)

func (f cfTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type cfFailLinkOnce struct {
	domain.Store
	fail bool
}

func (st *cfFailLinkOnce) SaveCloudflareLink(ctx context.Context, l domain.CloudflareLink) error {
	if st.fail {
		st.fail = false
		return errors.New("unsafe-local-marker")
	}
	return st.Store.SaveCloudflareLink(ctx, l)
}

func TestCloudflareAdminWriteContract(t *testing.T) {
	s, st, _, token := newNATTestEnv(t, func(st domain.Store) domain.Store { return &cfFailLinkOnce{Store: st, fail: true} })
	ctx := t.Context()
	auth := map[string]string{"Authorization": "Bearer " + token}
	c, err := s.certSvc.CreateCredential(ctx, "mock", "cf", map[string]string{"api_token": "fake-marker"})
	if err != nil {
		t.Fatal(err)
	}
	m := domain.Machine{Name: "edge", TokenHash: "mock", PublicIP: "192.0.2.2"}
	if err := st.CreateMachine(ctx, &m); err != nil {
		t.Fatal(err)
	}
	s.certSvc.SetNotifier(func(context.Context, string) error { t.Fatal("DNS unexpectedly notified a machine"); return nil })
	const record = `{"id":"r1","name":"node.example.test","type":"A","content":"192.0.2.2","ttl":120,"proxied":false,"proxiable":true,"modified_on":"now","comment":"fake-marker"}`
	writes, reads := 0, 0
	cert.WithCloudflareTransport(cfTransport(func(r *http.Request) (*http.Response, error) {
		result := `{"id":"z1","name":"example.test","account":{"id":"acct"}}`
		info := ""
		switch r.Method + " " + r.URL.Path {
		case "GET /client/v4/zones/z1":
			reads++
		case "GET /client/v4/zones/z1/dns_records":
			if r.URL.Query().Get("name") != "node.example.test" {
				t.Fatal("missing name filter")
			}
			reads++
			result = `[]`
			info = `,"result_info":{"count":0,"page":1,"total_pages":0}`
		case "POST /client/v4/zones/z1/dns_records":
			writes++
			result = `{"id":"r1"}`
		case "GET /client/v4/zones/z1/dns_records/r1":
			reads++
			result = record
		default:
			t.Fatalf("unexpected call %s %s", r.Method, r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"success":true,"result":` + result + info + `}`))}, nil
	}))(s.certSvc)
	root := s.AdminPath() + "/api/"
	base := root + "cloudflare/" + c.ID + "/zones/z1/records"
	call := func(method, path string, body any, status int, out any) {
		t.Helper()
		r := doReq(t, s, method, path, body, auth)
		if r.Code != status || strings.Contains(r.Body.String(), "fake-marker") {
			t.Fatalf("%s: status %d, expected %d or data not redacted", method, r.Code, status)
		}
		if out != nil {
			if err := json.Unmarshal(r.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	input := map[string]any{"action": "create", "machine_id": m.ID, "machine_ip": m.PublicIP, "draft": map[string]any{"name": "node.example.test", "type": "A", "content": m.PublicIP, "ttl": 120, "proxied": false}}
	var preview cert.CFPreview
	call("POST", base, input, 409, nil)
	call("POST", base+"/preview", input, 200, &preview)
	if writes != 0 || preview.Expected == "" {
		t.Fatal("unsafe preview")
	}
	input["expected"] = preview.Expected
	var partial struct {
		Result   cert.CFResult `json:"cloudflare_result"`
		Zone     string        `json:"zone_id"`
		Record   string        `json:"record_id"`
		Recovery string        `json:"local_action"`
		Error    string        `json:"error"`
	}
	call("POST", base, input, 502, &partial)
	if partial.Zone != "z1" || partial.Record != "r1" || partial.Recovery != "link" || strings.Contains(partial.Error, "unsafe-local-marker") {
		t.Fatal("no exact local recovery information")
	}
	result := partial.Result
	if writes != 1 || result.Record == nil || result.Record.ID != "r1" {
		t.Fatal("incorrect create")
	}
	link := map[string]any{"action": "link", "record_id": "r1", "snapshot": result.Record.Snapshot, "machine_id": m.ID, "machine_ip": m.PublicIP}
	call("PUT", base+"/other/link", link, 400, nil)
	call("PUT", base+"/r1/link", link, 200, nil)
	call("DELETE", root+"credentials/"+c.ID, nil, 409, nil)
	before := reads
	var links []domain.CloudflareLink
	call("GET", root+"cloudflare/links?machine_id="+m.ID, nil, 200, &links)
	if len(links) != 1 {
		t.Fatal(links)
	}
	call("DELETE", root+"cloudflare/links/z1/r1", map[string]string{"version": links[0].Version}, 200, nil)
	call("DELETE", root+"credentials/"+c.ID, nil, 200, nil)
	got, err := st.GetMachine(ctx, m.ID)
	if err != nil || reads != before || writes != 1 || got.DesiredVersion != m.DesiredVersion {
		t.Fatal("unexpected external effect", err)
	}
}

func TestCloudflareLeaseNoSync(t *testing.T) {
	s, st, _, token := newNATTestEnv(t, nil)
	ctx := t.Context()
	auth := map[string]string{"Authorization": "Bearer " + token}
	base := s.AdminPath() + "/api/cloudflare/leases"
	m := domain.Machine{Name: "edge", TokenHash: "mock"}
	if err := st.CreateMachine(ctx, &m); err != nil {
		t.Fatal(err)
	}
	s.certSvc.SetNotifier(func(context.Context, string) error { t.Fatal("notified"); return nil })
	cert.WithCloudflareTransport(cfTransport(func(*http.Request) (*http.Response, error) { t.Fatal("network"); return nil, nil }))(s.certSvc)
	put := func(value any, want int) {
		t.Helper()
		rec := doReq(t, s, "PUT", base+"/"+m.ID, map[string]any{"lease_date": value}, auth)
		if rec.Code != want {
			t.Fatal(rec.Code, rec.Body.String())
		}
	}
	for _, bad := range []string{"", "2025-02-29", "2027-2-01", "0000-01-01"} {
		put(bad, 400)
	}
	now := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		date   any
		status string
	}{{"2027-01-02", "active"}, {"2027-01-01", "soon"}, {"2026-12-25", "today"}, {"2026-12-24", "overdue"}, {"2027-02-28", "active"}, {nil, ""}} {
		put(tc.date, 200)
		v, err := s.leaseView(ctx, now)
		if err != nil || v.Today != "2026-12-25" || len(v.Items) != 1 || v.Items[0].Status != tc.status {
			t.Fatal(v, err)
		}
	}
	if rec := doReq(t, s, "GET", base, nil, auth); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	put("2027-01-01", 200)
	got, err := st.GetMachine(ctx, m.ID)
	if err != nil || got.DesiredVersion != m.DesiredVersion {
		t.Fatal(err)
	}
	if err := st.DeleteMachine(ctx, m.ID); err != nil {
		t.Fatal(err)
	}
	put(nil, 404)
	v, err := s.leaseView(ctx, now)
	if err != nil || len(v.Items) != 0 {
		t.Fatal(v, err)
	}
}

func TestCloudflareCertificateSelectionAndPartial(t *testing.T) {
	s, st, _, token := newWizardTestEnv(t, nil, &stubWizardIssuer{err: errors.New("unsafe-issuer-marker")})
	ctx := t.Context()
	auth := map[string]string{"Authorization": "Bearer " + token}
	c, err := s.certSvc.CreateCredential(ctx, "multi", "cf", map[string]string{"api_token": "test"})
	if err != nil {
		t.Fatal(err)
	}
	cert.WithCloudflareTransport(cfTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/zones/b") {
			t.Fatal("unexpected Zone access")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"success":true,"result":{"id":"b","name":"example.test"}}`))}, nil
	}))(s.certSvc)
	base := s.AdminPath() + "/api/certificates"
	input := map[string]any{"domains": []string{"outside.test"}, "cloudflare_zone_id": "b", "access_id": c.ID, "issue_now": true}
	if rec := doReq(t, s, "POST", base, input, auth); rec.Code != 400 {
		t.Errorf("outside Zone: %d", rec.Code)
	}
	input["domains"] = []string{"edge.example.test"}
	rec := doReq(t, s, "POST", base, input, auth)
	var failure struct {
		ID string `json:"certificate_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &failure)
	if rec.Code != 502 || failure.ID == "" || strings.Contains(rec.Body.String(), "unsafe-issuer-marker") {
		t.Fatalf("missing created ID or unsafe failure: %d", rec.Code)
	}
	rows, err := st.ListCertificates(ctx)
	if err != nil || len(rows) != 1 || rows[0].ID != failure.ID || strings.Contains(rows[0].LastRenewError, "unsafe-issuer-marker") {
		t.Fatal("bad persisted failure", err)
	}
	if edit := doReq(t, s, "PATCH", base+"/"+failure.ID, map[string]any{"domains": []string{"edge.zone-c.test"}}, auth); edit.Code != 400 || !strings.Contains(edit.Body.String(), "Zone") {
		t.Fatalf("incompatible edit status=%d", edit.Code)
	}
	if edit := doReq(t, s, "PATCH", base+"/"+failure.ID, map[string]any{"domains": []string{"other.example.test"}}, auth); edit.Code != 200 {
		t.Fatalf("same Zone edit status=%d", edit.Code)
	}
	cert.WithIssuer(&stubWizardIssuer{})(s.certSvc)
	renew := doReq(t, s, "POST", base+"/"+failure.ID+"/renew", nil, auth)
	rows, err = st.ListCertificates(ctx)
	if err != nil || renew.Code != 200 || len(rows) != 1 || rows[0].Status != "valid" {
		t.Fatal(renew.Code, err)
	}
}

func TestCloudflareAdminOnly(t *testing.T) {
	s, _, _, token := newNATTestEnv(t, nil)
	c, err := s.certSvc.CreateCredential(t.Context(), "mock", "cloudflare", map[string]string{"api_token": "fake-marker"})
	if err != nil {
		t.Fatal(err)
	}
	path := s.AdminPath() + "/api/cloudflare/" + c.ID + "/zones"
	portal, err := s.issuePortalSession(httptest.NewRecorder(), domain.User{ID: "usr"}, "/portal")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	cert.WithCloudflareTransport(cfTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 401, Body: io.NopCloser(strings.NewReader(`{"success":false,"errors":[{"message":"fake-marker"}]}`))}, nil
	}))(s.certSvc)
	for _, tok := range []string{"", portal, token} {
		rec := doReq(t, s, "GET", path, nil, map[string]string{"Authorization": "Bearer " + tok})
		want := 401
		if tok == token {
			want = 502
		}
		if rec.Code != want || strings.Contains(rec.Body.String(), "fake-marker") {
			t.Fatal(rec.Code, want)
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
}
