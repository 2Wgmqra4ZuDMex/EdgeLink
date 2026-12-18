package cert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"edgelink/internal/domain"
)

type cfFake struct {
	mu        sync.Mutex
	records   []CFRecord
	writes    []string
	patch     map[string]any
	timeout   bool
	missingID bool
}

func sampleCF(id, ip string) CFRecord {
	return CFRecord{ID: id, ModifiedOn: "old", Proxiable: true, CFValues: CFValues{Name: "edge.example.test", Type: "A", Content: ip, TTL: 300}}
}
func (f *cfFake) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/client/v4/zones/z1" {
		return cfReply(200, mockZone)
	}
	const root = "/client/v4/zones/z1/dns_records"
	if !strings.HasPrefix(r.URL.Path, root) {
		return cfReply(400, `{}`)
	}
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, root), "/")
	reply := func(v any) (*http.Response, error) {
		b, _ := json.Marshal(v)
		return cfReply(200, `{"success":true,"result":`+string(b)+`}`)
	}
	if r.Method == "GET" && id == "" {
		items := []CFRecord{}
		for _, v := range f.records {
			if name := r.URL.Query().Get("name"); name == "" || v.Name == name {
				items = append(items, v)
			}
		}
		pages := max(len(items), 1)
		page := 1
		if r.URL.Query().Get("page") == "2" {
			page = 2
		}
		if len(items) > 0 {
			items = items[page-1 : page]
		}
		b, _ := json.Marshal(items)
		return cfReply(200, fmt.Sprintf(`{"success":true,"result":%s,"result_info":{"page":%d,"total_pages":%d,"count":%d}}`, b, page, pages, len(items)))
	}
	if r.Method != "GET" {
		f.writes = append(f.writes, r.Method+" "+id)
		if f.timeout {
			return nil, context.DeadlineExceeded
		}
		if f.missingID {
			return reply(map[string]string{})
		}
	}
	if r.Method == "POST" {
		v := sampleCF("new", "")
		_ = json.NewDecoder(r.Body).Decode(&v.CFValues)
		f.records = append(f.records, v)
		return reply(v)
	}
	for i, v := range f.records {
		if v.ID != id {
			continue
		}
		switch r.Method {
		case "GET":
			return reply(v)
		case "PATCH":
			f.patch = nil
			_ = json.NewDecoder(r.Body).Decode(&f.patch)
			b, _ := json.Marshal(f.patch)
			_ = json.Unmarshal(b, &v)
			v.ModifiedOn = "changed"
			f.records[i] = v
			return reply(v)
		case "DELETE":
			f.records = append(f.records[:i], f.records[i+1:]...)
			return reply(v)
		}
	}
	return cfReply(404, `{"success":false,"errors":[{"code":81044}]}`)
}
func editCF(t *testing.T, s *Service, a string) CFChange {
	t.Helper()
	r, err := s.CloudflareRecord(t.Context(), a, "z1", "r2")
	if err != nil {
		t.Fatal(err)
	}
	r.Content = "192.0.2.3"
	return CFChange{Action: "update", RecordID: r.ID, Snapshot: r.Snapshot, Draft: r.CFValues}
}
func previewCF(t *testing.T, s *Service, a string, in CFChange) CFChange {
	t.Helper()
	p, err := s.PreviewCloudflare(t.Context(), a, "z1", in)
	if err != nil {
		t.Fatal(err)
	}
	in.Expected = p.Expected
	return in
}

func TestCloudflareExactMutation(t *testing.T) {
	_, s, _ := newCertTestEnv(t)
	ctx := t.Context()
	a := cfCredential(t, s, "z1")
	f := &cfFake{records: []CFRecord{sampleCF("r1", "192.0.2.1"), sampleCF("r2", "192.0.2.2")}}
	WithCloudflareTransport(f)(s)
	in := editCF(t, s, a)
	for _, v := range []CFValues{{"A", "_acme-challenge.example.test", "192.0.2.3", 1, false}, {"A", "notexample.test", "192.0.2.3", 1, false}, {"A", "edge.example.test", "::1", 1, false}, {"CNAME", "edge.example.test", "target.example.test", 1, false}, {"A", "edge.example.test", "192.0.2.1", 1, false}, {"A", "edge.example.test", "192.0.2.4", 120, true}} {
		bad := in
		bad.Draft = v
		if _, err := s.PreviewCloudflare(ctx, a, "z1", bad); err == nil {
			t.Fatal(v)
		}
	}
	in = previewCF(t, s, a, in)
	if len(f.writes) != 0 {
		t.Fatal(f.writes)
	}
	out, err := s.ApplyCloudflare(ctx, a, "z1", in)
	if err != nil || out.Record.Content != "192.0.2.3" || len(f.patch) != 1 || f.writes[0] != "PATCH r2" {
		t.Fatal(err, f.writes, f.patch)
	}
	in = previewCF(t, s, a, CFChange{Action: "delete", RecordID: "r2", Snapshot: out.Record.Snapshot})
	_, err = s.ApplyCloudflare(ctx, a, "z1", in)
	if err != nil || len(f.records) != 1 || f.records[0].ID != "r1" {
		t.Fatal(err)
	}
	for _, mode := range []string{"timeout", "missing-id"} {
		f.timeout = mode == "timeout"
		f.missingID = !f.timeout
		in = previewCF(t, s, a, CFChange{Action: "create", Draft: sampleCF("", "192.0.2.4").CFValues})
		if _, err = s.ApplyCloudflare(ctx, a, "z1", in); !errors.Is(err, cfUnknown) {
			t.Fatal(err)
		}
		if _, err = s.ApplyCloudflare(ctx, a, "z1", in); !errors.Is(err, domain.ErrConflict) {
			t.Fatal(err)
		}
	}
	if len(f.writes) != 4 {
		t.Fatal(f.writes)
	}
}
func TestCloudflareRotationAndSuccessfulCreateLink(t *testing.T) {
	st, s, _ := newCertTestEnv(t)
	ctx := t.Context()
	a := cfCredential(t, s, "z1")
	f := &cfFake{}
	WithCloudflareTransport(f)(s)
	m := domain.Machine{Name: "edge", PublicIP: "2001:db8::1", TokenHash: "unit"}
	if err := st.CreateMachine(ctx, &m); err != nil {
		t.Fatal(err)
	}
	in := previewCF(t, s, a, CFChange{Action: "create", MachineID: m.ID, MachineIP: m.PublicIP, Draft: CFValues{Type: "AAAA", Name: "edge.example.test", Content: "2001:0db8::1", TTL: 1}})
	if _, err := s.UpdateCredential(ctx, a, "", "", map[string]string{"api_token": "rotated"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyCloudflare(ctx, a, "z1", in); !errors.Is(err, domain.ErrConflict) || len(f.writes) != 0 {
		t.Fatalf("old preview survived rotation: %v", err)
	}
	in = previewCF(t, s, a, in)
	result, err := s.ApplyCloudflare(ctx, a, "z1", in)
	if err != nil {
		t.Fatal(err)
	}
	links, err := st.ListCloudflareLinks(ctx, m.ID)
	if err != nil || len(links) != 1 || links[0].RecordID != result.Record.ID || links[0].Content != m.PublicIP {
		t.Fatal(links, err)
	}
	in = previewCF(t, s, a, CFChange{Action: "delete", RecordID: result.Record.ID, Snapshot: result.Record.Snapshot, LinkVersion: links[0].Version})
	f.timeout = true
	if _, err := s.ApplyCloudflare(ctx, a, "z1", in); !errors.Is(err, cfUnknown) {
		t.Fatal(err)
	}
	links, err = st.ListCloudflareLinks(ctx, m.ID)
	if err != nil || len(links) != 1 {
		t.Fatal("unconfirmed delete lost link")
	}
	f.timeout = false
	in = previewCF(t, s, a, in)
	if _, err := s.ApplyCloudflare(ctx, a, "z1", in); err != nil {
		t.Fatal(err)
	}
	links, err = st.ListCloudflareLinks(ctx, m.ID)
	if err != nil || len(links) != 0 {
		t.Fatal("confirmed delete kept link")
	}
}

func TestCloudflareReadFailureBeforeWrite(t *testing.T) {
	_, s, _ := newCertTestEnv(t)
	ctx := t.Context()
	a := cfCredential(t, s, "z1")
	for _, code := range []int{200, 500} {
		WithCloudflareTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method != "GET" {
				t.Fatalf("unexpected write %s", req.Method)
			}
			if strings.HasSuffix(req.URL.Path, "/zones/z1") {
				return cfReply(200, mockZone)
			}
			return cfReply(code, `{"success":true,"result":[],"result_info":{"page":1,"total_pages":2,"count":0}}`)
		}))(s)
		_, err := s.PreviewCloudflare(ctx, a, "z1", CFChange{Action: "create", Draft: sampleCF("", "192.0.2.1").CFValues})
		if err == nil || errors.Is(err, domain.ErrConflict) != (code == 200) {
			t.Fatal(code, err)
		}
	}
}

func TestCloudflareConcurrentChange(t *testing.T) {
	_, s, _ := newCertTestEnv(t)
	ctx := t.Context()
	a, b := cfCredential(t, s, "z1"), cfCredential(t, s, "")
	f := &cfFake{records: []CFRecord{sampleCF("r1", "192.0.2.1"), sampleCF("r2", "192.0.2.2")}}
	WithCloudflareTransport(f)(s)
	stale := previewCF(t, s, a, editCF(t, s, a))
	f.records[0].ID = "rebuilt"
	if _, err := s.ApplyCloudflare(ctx, a, "z1", stale); !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	changes := map[string]CFChange{a: previewCF(t, s, a, editCF(t, s, a)), b: previewCF(t, s, b, editCF(t, s, b))}
	for id, v := range changes {
		wg.Go(func() {
			if _, err := s.ApplyCloudflare(ctx, id, "z1", v); err != nil && !errors.Is(err, domain.ErrConflict) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(f.writes) != 1 {
		t.Fatal(f.writes)
	}
}

type cfBrokenStore struct{ domain.Store }

func (cfBrokenStore) SaveCloudflareLink(context.Context, domain.CloudflareLink) error {
	return errors.New("mock local failure")
}
func TestCloudflareLastPageMachineBarrier(t *testing.T) {
	for _, tc := range []struct{ action, owner, change string }{{"delete", "original", "ip"}, {"delete", "original", "delete"}, {"update", "original", "ip"}, {"update", "original", "delete"}, {"update", "selected", "ip"}, {"create", "selected", "delete"}, {"create", "selected", "ip"}} {
		t.Run(tc.action+"-"+tc.owner+"-"+tc.change, func(t *testing.T) {
			st, s, _ := newCertTestEnv(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			a := cfCredential(t, s, "z1")
			original := &domain.Machine{Name: "owner", PublicIP: "192.0.2.2", TokenHash: "owner"}
			selected := &domain.Machine{Name: "next", PublicIP: "192.0.2.3", TokenHash: "next"}
			for _, m := range []*domain.Machine{original, selected} {
				if err := st.CreateMachine(ctx, m); err != nil {
					t.Fatal(err)
				}
			}
			f := &cfFake{records: []CFRecord{sampleCF("r1", "192.0.2.1"), sampleCF("r2", "192.0.2.2")}}
			WithCloudflareTransport(f)(s)
			in := editCF(t, s, a)
			in.Action = tc.action
			if tc.action != "create" {
				in.MachineID, in.MachineIP = original.ID, original.PublicIP
				if err := s.LinkCloudflare(ctx, a, "z1", in); err != nil {
					t.Fatal(err)
				}
				links, err := st.ListCloudflareLinks(ctx, original.ID)
				if err != nil || len(links) != 1 {
					t.Fatal(err)
				}
				in.LinkVersion = links[0].Version
				in.MachineID, in.MachineIP = "", ""
			} else {
				in.RecordID, in.Snapshot = "", ""
			}
			if tc.action != "delete" {
				if tc.owner == "original" {
					in.Unlink = true
				} else {
					in.MachineID, in.MachineIP = selected.ID, selected.PublicIP
				}
			}
			in = previewCF(t, s, a, in)
			paused, resume := make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			WithCloudflareTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == "GET" && r.URL.Query().Get("page") == "2" {
					close(paused)
					select {
					case <-resume:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return f.RoundTrip(r)
			}))(s)
			go func() { _, err := s.ApplyCloudflare(ctx, a, "z1", in); done <- err }()
			select {
			case <-paused:
			case <-ctx.Done():
				t.Fatal("last page not reached")
			}
			m := original
			if tc.owner == "selected" {
				m = selected
			}
			var changeErr error
			if tc.change == "ip" {
				m.PublicIP = "192.0.2.77"
				changeErr = st.UpdateMachine(ctx, m)
			} else {
				changeErr = st.DeleteMachine(ctx, m.ID)
			}
			close(resume)
			err := <-done
			if changeErr != nil || !errors.Is(err, domain.ErrConflict) || len(f.writes) != 0 {
				t.Fatalf("local change=%v commit=%v upstream writes=%v", changeErr, err, f.writes)
			}
		})
	}
}

func TestCloudflareLinkDrift(t *testing.T) {
	st, s, _ := newCertTestEnv(t)
	ctx := t.Context()
	a := cfCredential(t, s, "z1")
	f := &cfFake{records: []CFRecord{sampleCF("r2", "192.0.2.2")}}
	WithCloudflareTransport(f)(s)
	s.SetNotifier(func(context.Context, string) error { t.Fatal("sync"); return nil })
	m := domain.Machine{Name: "edge", TokenHash: "mock", PublicIP: "192.0.2.2"}
	if err := st.CreateMachine(ctx, &m); err != nil {
		t.Fatal(err)
	}
	in := editCF(t, s, a)
	in.MachineID = m.ID
	in.MachineIP = m.PublicIP
	if err := s.LinkCloudflare(ctx, a, "z1", in); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkCloudflare(ctx, a, "z1", in); !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	links, _ := st.ListCloudflareLinks(ctx, m.ID)
	in.LinkVersion = links[0].Version
	remove := previewCF(t, s, a, CFChange{Action: "delete", RecordID: in.RecordID, Snapshot: in.Snapshot, LinkVersion: in.LinkVersion})
	move := previewCF(t, s, a, CFChange{Action: "update", RecordID: in.RecordID, Snapshot: in.Snapshot, LinkVersion: in.LinkVersion, Draft: in.Draft, Unlink: true})
	in = previewCF(t, s, a, in)
	m.PublicIP = "192.0.2.4"
	if err := st.UpdateMachine(ctx, &m); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyCloudflare(ctx, a, "z1", in); !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	for _, change := range []CFChange{move, remove} {
		if _, err := s.ApplyCloudflare(ctx, a, "z1", change); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("stale %s after original machine drift: %v", change.Action, err)
		}
	}
	if err := s.UnlinkCloudflare(ctx, "z1", "r2", in.LinkVersion); !errors.Is(err, domain.ErrConflict) {
		t.Fatal("unlink ignored IP drift")
	}
	links, _ = st.ListCloudflareLinks(ctx, m.ID)
	in.LinkVersion = links[0].Version
	in.MachineIP = m.PublicIP
	in = previewCF(t, s, a, in)
	s.store = cfBrokenStore{st}
	if _, err := s.ApplyCloudflare(ctx, a, "z1", in); err == nil || !strings.Contains(err.Error(), "本地") {
		t.Fatal(err)
	}
	f.records[0].ID = "new-id"
	if err := s.LinkCloudflare(ctx, a, "z1", in); !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	if len(f.writes) != 1 {
		t.Fatal(f.writes)
	}
}
