package cert

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
)

func cfReply(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
}

const mockZone = `{"success":true,"result":{"id":"z1","name":"example.test","account":{"name":"Team","id":"a1"}}}`

func cfCredential(t *testing.T, s *Service, zone string) string {
	t.Helper()
	// Seed legacy fixtures (short synthetic IDs); new scope syntax is tested via CreateCredential.
	b, _ := json.Marshal(map[string]string{"api_token": "fake-marker", "zone_id": zone})
	enc, err := crypto.EncryptAESGCM(s.masterKey, b)
	if err != nil {
		t.Fatal(err)
	}
	c := domain.AccessCredential{Name: "test", ProviderType: "cloudflare", SecretEnc: enc}
	err = s.store.CreateAccessCredential(t.Context(), &c)
	if err != nil {
		t.Fatal(err)
	}
	return c.ID
}

func TestCloudflareAmbiguousOrManagedRecord(t *testing.T) {
	_, s, _ := newCertTestEnv(t)
	a := cfCredential(t, s, "z1")
	ctx := t.Context()
	for _, extra := range []string{``, `,"proxied":false,"locked":true`, `,"proxied":false,"meta":{"managed_by_argo_tunnel":true}`, `,"proxied":false,"meta":{"managed_by_apps":true}`, `,"proxied":false,"managed":true`} {
		WithCloudflareTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/zones/z1") {
				return cfReply(200, mockZone)
			}
			if req.Method != "GET" {
				t.Fatal(req.Method)
			}
			return cfReply(200, `{"success":true,"result":{"id":"r1","name":"edge.example.test","type":"A","content":"192.0.2.1","ttl":120,"modified_on":"now"`+extra+`}}`)
		}))(s)
		r, err := s.CloudflareRecord(ctx, a, "z1", "r1")
		if err != nil || r.ReadOnly == "" {
			t.Fatalf("unsafe record %q was editable: %v", extra, err)
		}
	}
}

func TestCloudflareScopeAndPages(t *testing.T) {
	_, s, _ := newCertTestEnv(t)
	ctx := t.Context()
	fixed := cfCredential(t, s, "z1")
	free := cfCredential(t, s, "")
	calls := 0
	WithCloudflareTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Scheme != "https" || r.URL.Host != "api.cloudflare.com" || r.Header.Get("Authorization") != "Bearer fake-marker" {
			t.Fatal("unexpected request")
		}
		switch r.URL.Path {
		case "/client/v4/zones/z1":
			return cfReply(200, mockZone)
		case "/client/v4/zones":
			if r.URL.Query().Get("page") != "2" || r.URL.Query().Get("per_page") != "50" {
				t.Fatal(r.URL.Path)
			}
			return cfReply(200, `{"success":true,"result":[{"id":"z2","name":"other.test","account":{"id":"a2","name":"Other"}}],"result_info":{"page":2,"total_pages":2,"count":1}}`)
		case "/client/v4/zones/z1/dns_records":
			return cfReply(200, `{"success":true,"result":[{"id":"r1","type":"TXT","name":"example.test","content":"ok","comment":"fake-marker"}],"result_info":{"page":1,"total_pages":1,"count":1}}`)
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
			return nil, nil
		}
	}))(s)
	if _, err := s.CloudflareRecords(ctx, fixed, "z2", 1); !errors.Is(err, domain.ErrForbidden) || calls != 0 {
		t.Fatal(err, calls)
	}
	if _, err := s.CloudflareRecord(ctx, free, "../z1", "r1"); err == nil || calls != 0 {
		t.Fatal(err, calls)
	}
	zones, err := s.CloudflareZones(ctx, fixed, 1)
	if err != nil || len(zones.Items) != 1 || zones.Items[0].Account.ID != "a1" || calls != 1 {
		t.Fatal(zones, err)
	}
	zones, err = s.CloudflareZones(ctx, free, 2)
	if err != nil || zones.Items[0].Account.ID != "a2" {
		t.Fatal(zones, err)
	}
	records, err := s.CloudflareRecords(ctx, fixed, "z1", 1)
	if err != nil || records.Items[0].ReadOnly == "" || records.Items[0].Snapshot == "" {
		t.Fatal(err)
	}
	b, _ := json.Marshal(records)
	if strings.Contains(string(b), "marker") {
		t.Fatal("raw fields leaked")
	}
	for _, status := range []int{200, 401, 403, 429, 500, 302} {
		WithCloudflareTransport(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return cfReply(status, `{"success":false,"errors":[{"message":"fake-marker"}]}`)
		}))(s)
		if _, err = s.CloudflareZones(ctx, fixed, 1); err == nil || strings.Contains(err.Error(), "marker") {
			t.Fatal(status)
		}
	}
}
