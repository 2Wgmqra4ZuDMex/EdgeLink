package cert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/server/entitlement"
	"github.com/go-acme/lego/v4/challenge/dns01"
)

const testFixedID = "0123456789abcdef0123456789abcdef"

func TestCloudflareACMEZoneAndRedaction(t *testing.T) {
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	for _, first := range []string{"a", "b"} {
		reads, writes := 0, 0
		p := &cloudflareProvider{client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" {
				writes++
				return cfReply(200, `{"success":true,"result":{"id":"rid"}}`)
			}
			if r.URL.Query().Get("name") != "example.test" {
				return cfReply(200, `{"success":true,"result":[],"result_info":{"page":1,"count":0,"total_pages":0}}`)
			}
			reads++
			id, page := first, 1
			if r.URL.Query().Get("page") == "2" {
				id = "b"
				if first == "b" {
					id = "a"
				}
				page = 2
			}
			return cfReply(200, fmt.Sprintf(`{"success":true,"result":[{"id":"%s","name":"example.test","account":{"id":"%s"}}],"result_info":{"page":%d,"count":1,"total_pages":2,"total_count":2}}`, id, id, page))
		})}, recs: map[string]cfRecordRef{}}
		err := p.Present("edge.example.test", "test", "test")
		if err == nil || !strings.Contains(err.Error(), "固定 Zone") || writes != 0 || reads != 2 {
			t.Errorf("order=%s, reads=%d, writes=%d, ambiguous result not protected", first, reads, writes)
		}
	}
	for _, mode := range []string{"url", "body", "json", "timeout"} {
		p := &cloudflareProvider{zoneID: "fixed", client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			switch mode {
			case "url":
				return nil, errors.New("https://redaction-marker.example.invalid")
			case "timeout":
				return nil, fmt.Errorf("redaction-marker %w", context.DeadlineExceeded)
			case "body":
				return cfReply(403, `redaction-marker`)
			default:
				return cfReply(200, `{"success":false,"errors":[{"code":10000,"message":"redaction-marker"}]}`)
			}
		})}}
		if err := p.Present("edge.example.test", "test", "test"); err == nil || strings.Contains(err.Error(), "redaction-marker") {
			t.Errorf("%s: unredacted upstream failure", mode)
		}
	}
}

func TestCloudflareMalformedWriteIsUnknown(t *testing.T) {
	for _, response := range []string{`null`, `{}`, `{"result":{"id":"r1"}}`, `{"success":null}`, `{"success":false}`, `{"success":true,"errors":[{"code":10000}]}`} {
		c := cfSession{client: http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return cfReply(200, response) })}}
		if _, err := c.request(t.Context(), "POST", "/z1/dns_records", CFValues{}, new(CFRecord)); !errors.Is(err, cfUnknown) {
			t.Errorf("malformed write response %s was not unknown", response)
		}
	}
}

func TestCloudflareSelectedZonePersistsThroughRenew(t *testing.T) {
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	st, s, _ := newCertTestEnv(t)
	a := cfCredential(t, s, "")
	ctx := t.Context()
	wrong := true
	writes := 0
	WithCloudflareTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/client/v4/zones/b":
			return cfReply(200, `{"success":true,"result":{"id":"b","name":"example.test"}}`)
		case "/client/v4/zones":
			if r.URL.Query().Get("name") != "example.test" {
				return cfReply(200, `{"success":true,"result":[],"result_info":{"page":1,"count":0,"total_pages":0}}`)
			}
			id := "b"
			if wrong {
				id = "a"
			}
			return cfReply(200, `{"success":true,"result":[{"id":"`+id+`","name":"example.test"}],"result_info":{"page":1,"count":1,"total_pages":1}}`)
		case "/client/v4/zones/b/dns_records":
			writes++
			return cfReply(200, `{"success":true,"result":{"id":"exact"}}`)
		case "/client/v4/zones/b/dns_records/exact":
			return cfReply(200, `{"success":true,"result":{"id":"exact"}}`)
		default:
			t.Fatalf("unsafe scope %s", r.URL.Path)
			return nil, nil
		}
	}))(s)
	c, err := s.CreateCertificate(ctx, CertificateInput{Domains: []string{"edge.example.test"}, ACMEProvider: "letsencrypt", AccessID: &a, CloudflareZoneID: "b"})
	if err != nil {
		t.Fatal(err)
	}
	saved, err := st.GetCertificate(ctx, c.ID)
	if err != nil || saved.CloudflareZoneID != "b" {
		t.Fatal("scope not saved")
	}
	if _, err := s.IssueOrRenew(ctx, c.ID); err == nil || !strings.Contains(err.Error(), "固定 Zone") || writes != 0 {
		t.Fatal("unsafe scope change")
	}
	wrong = false
	if _, err := s.IssueOrRenew(ctx, c.ID); err != nil || writes != 1 {
		t.Fatal(err, writes)
	}
}

func TestCloudflareBoundCNAMERejectsAccountSwitch(t *testing.T) {
	for _, tc := range []struct {
		label, originID, originName, targetID string
		allowed                               bool
	}{
		{"lost-original", "a", "example.test", "a", false},
		{"different-name", "b", "unrelated.test", "b", false},
		{"same-zone-foreign-target", "b", "example.test", "a", false},
		{"same-zone-verified", "b", "example.test", "b", true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			reads, writes := 0, 0
			p := &cloudflareProvider{expectedZoneID: "b", recs: map[string]cfRecordRef{}, client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != "GET" {
					writes++
					return cfReply(200, `{"success":true,"result":{"id":"rid"}}`)
				}
				if r.URL.Path == "/client/v4/zones/b" {
					reads++
					return cfReply(200, fmt.Sprintf(`{"success":true,"result":{"id":%q,"name":%q}}`, tc.originID, tc.originName))
				}
				if r.URL.Query().Get("name") != "example.test" {
					return cfReply(200, `{"success":true,"result":[],"result_info":{"page":1,"count":0,"total_pages":0}}`)
				}
				return cfReply(200, fmt.Sprintf(`{"success":true,"result":[{"id":%q,"name":"example.test"}],"result_info":{"page":1,"count":1,"total_pages":1}}`, tc.targetID))
			})}}
			err := p.presentChallenge(dns01.ChallengeInfo{FQDN: "_acme-challenge.edge.example.test.", EffectiveFQDN: "validation.example.test.", Value: "fake"})
			if reads != 1 || tc.allowed && (err != nil || writes != 1) || !tc.allowed && (err == nil || writes != 0) {
				t.Fatalf("original reads=%d TXT writes=%d error=%v", reads, writes, err)
			}
		})
	}
}

func TestCloudflareCertificateEditBinding(t *testing.T) {
	st, s, _ := newCertTestEnv(t)
	ctx := t.Context()
	a := cfCredential(t, s, "")
	compatible := cfCredential(t, s, "b")
	other := cfCredential(t, s, "c")
	WithCloudflareTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/client/v4/zones/b" {
			t.Fatal("unexpected request")
		}
		return cfReply(200, `{"success":true,"result":{"id":"b","name":"example.test"}}`)
	}))(s)
	c, err := s.CreateCertificate(ctx, CertificateInput{Domains: []string{"edge.example.test"}, AccessID: &a, CloudflareZoneID: "b"})
	if err != nil {
		t.Fatal(err)
	}
	empty := ""
	for _, edit := range []CertificateInput{{AccessID: &other}, {Domains: []string{"edge.another.test"}}, {CloudflareZoneID: "c"}, {AccessID: &empty}, {ACMEProvider: "manual"}, {ACMEProvider: "self_signed"}, {Domains: []string{"edge.another.test"}, AccessID: &other}} {
		if _, err := s.UpdateCertificate(ctx, c.ID, edit); err == nil || !strings.Contains(err.Error(), "Zone") {
			t.Errorf("incompatible bound edit accepted or unclear: %v", err)
		}
	}
	got, err := st.GetCertificate(ctx, c.ID)
	if err != nil || got.CloudflareZoneID != "b" || got.AccessID == nil || *got.AccessID != a || got.Domains[0] != "edge.example.test" {
		t.Fatal("rejected edit modified persisted certificate")
	}
	if _, err := s.UpdateCertificate(ctx, c.ID, CertificateInput{Domains: []string{"*.example.test"}, AccessID: &compatible}); err != nil {
		t.Fatal(err)
	}
	off := false
	if _, err := s.UpdateCertificate(ctx, c.ID, CertificateInput{AutoRenew: &off}); err != nil {
		t.Fatal(err)
	}
	got, err = st.GetCertificate(ctx, c.ID)
	if err != nil || got.CloudflareZoneID != "b" || got.AccessID == nil || *got.AccessID != compatible || got.AutoRenew || got.Domains[0] != "*.example.test" {
		t.Fatal("compatible edit was not persisted")
	}
	legacy, err := s.CreateCertificate(ctx, CertificateInput{Domains: []string{"old.test"}, AccessID: &a})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateCertificate(ctx, legacy.ID, CertificateInput{Domains: []string{"different.test"}, AccessID: &other}); err != nil {
		t.Fatal(err)
	}
}

func TestCloudflareDelegatedAndFixedDNS01(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		reads, writes := 0, 0
		provider := &cloudflareProvider{expectedZoneID: "original", recs: map[string]cfRecordRef{}, client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == "GET" {
				reads++
				if r.URL.Path == "/client/v4/zones/original" {
					return cfReply(200, `{"success":true,"result":{"id":"original","name":"example.test"}}`)
				}
				if r.URL.Query().Get("name") != "delegate.test" {
					return cfReply(200, `{"success":true,"result":[],"result_info":{"page":1,"count":0,"total_pages":0}}`)
				}
				return cfReply(200, `{"success":true,"result":[{"id":"delegated","name":"delegate.test"}],"result_info":{"page":1,"count":1,"total_pages":1}}`)
			}
			if r.Method != "POST" || r.URL.Path != "/client/v4/zones/delegated/dns_records" {
				t.Fatalf("wrong delegated target %s", r.URL.Path)
			}
			writes++
			return cfReply(200, `{"success":true,"result":{"id":"exact"}}`)
		})}}
		if fixed {
			provider.zoneID = "delegated"
			provider.expectedZoneID = ""
		}
		err := provider.presentChallenge(dns01.ChallengeInfo{FQDN: "_acme-challenge.example.test.", EffectiveFQDN: "target.delegate.test.", Value: "fake"})
		if err != nil || writes != 1 || fixed && reads != 0 || !fixed && reads != 3 {
			t.Fatal(err, reads, writes)
		}
	}
}

func TestCloudflareRenewFailureEventAndLog(t *testing.T) {
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	st, s, _ := newCertTestEnv(t)
	a := cfCredential(t, s, "z1")
	ctx := t.Context()
	events := make(chan domain.Event, 1)
	bus := entitlement.NewHookBus(4)
	defer bus.Close()
	bus.Subscribe(func(e domain.Event) {
		if e.Type == domain.EventCertRenewFailed {
			select {
			case events <- e:
			default:
			}
		}
	})
	s.SetHookBus(bus)
	WithCloudflareTransport(roundTripFunc(func(*http.Request) (*http.Response, error) { return cfReply(403, `redaction-marker`) }))(s)
	var logs bytes.Buffer
	WithLogger(log.New(&logs, "", 0))(s)
	c, err := s.CreateCertificate(ctx, CertificateInput{Domains: []string{"edge.example.test"}, ACMEProvider: "letsencrypt", AccessID: &a})
	if err != nil {
		t.Fatal(err)
	}
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.StartRenewLoop(run, 10*time.Millisecond) }()
	var event domain.Event
	select {
	case event = <-events:
	case <-time.After(4 * time.Second):
		cancel()
		<-done
		t.Fatal("no failure event")
	}
	cancel()
	<-done
	saved, err := st.GetCertificate(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Status != "error" || logs.Len() == 0 || event.Payload["error"] == nil || strings.Contains(fmt.Sprint(logs.String(), event.Payload, saved.LastRenewError), "marker") {
		t.Fatal("missing or unredacted failure")
	}
}

func TestCloudflareFixedZoneSyntax(t *testing.T) {
	_, s, _ := newCertTestEnv(t)
	a := cfCredential(t, s, "")
	for _, bad := range []string{"../a", "a", strings.Repeat("p", 32)} {
		if _, err := s.CreateCredential(t.Context(), "fixed", "cf", map[string]string{"api_token": "mock", "zone_id": bad}); err == nil {
			t.Error("accepted bad new scope")
		}
		if _, err := s.UpdateCredential(t.Context(), a, "", "", map[string]string{"zone_id": bad}); err == nil {
			t.Error("accepted bad narrowed scope")
		}
	}
}
