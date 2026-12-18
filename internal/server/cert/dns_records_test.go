package cert

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"

	"edgelink/internal/domain"
)

func TestUpsertDNSRecord_Validation(t *testing.T) {
	ctx := context.Background()
	_, svc, _ := newCertTestEnv(t)

	origNewClient := newHTTPClient
	newHTTPClient = func() *http.Client {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				t.Fatalf("unexpected outbound HTTP request during validation test: %s %s", req.Method, req.URL.String())
				return nil, errors.New("unexpected network call")
			}),
		}
	}
	t.Cleanup(func() { newHTTPClient = origNewClient })

	cfCred, err := svc.CreateCredential(ctx, "cf-valid", "cloudflare", map[string]string{
		"api_token": "tok-123",
	})
	if err != nil {
		t.Fatalf("CreateCredential(cf): %v", err)
	}
	hookCred, err := svc.CreateCredential(ctx, "hook-unsupported", "webhook", map[string]string{
		"webhook_url": "https://dns.mock.local/hook",
	})
	if err != nil {
		t.Fatalf("CreateCredential(webhook): %v", err)
	}

	cases := []struct {
		name       string
		accessID   string
		fqdn       string
		recordType string
		value      string
		wantErr    error
	}{
		{
			name:       "empty accessID",
			accessID:   "   ",
			fqdn:       "edge.example.com",
			recordType: "A",
			value:      "1.2.3.4",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "missing credential",
			accessID:   "non-existent-id",
			fqdn:       "edge.example.com",
			recordType: "A",
			value:      "1.2.3.4",
			wantErr:    domain.ErrNotFound,
		},
		{
			name:       "unsupported webhook provider",
			accessID:   hookCred.ID,
			fqdn:       "edge.example.com",
			recordType: "A",
			value:      "1.2.3.4",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "unsupported record type TXT",
			accessID:   cfCred.ID,
			fqdn:       "edge.example.com",
			recordType: "TXT",
			value:      "1.2.3.4",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "empty record type",
			accessID:   cfCred.ID,
			fqdn:       "edge.example.com",
			recordType: "",
			value:      "1.2.3.4",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "invalid IP value",
			accessID:   cfCred.ID,
			fqdn:       "edge.example.com",
			recordType: "A",
			value:      "not-an-ip",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "IPv6 passed as A",
			accessID:   cfCred.ID,
			fqdn:       "edge.example.com",
			recordType: "A",
			value:      "2001:db8::1",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "IPv4 passed as AAAA",
			accessID:   cfCred.ID,
			fqdn:       "edge.example.com",
			recordType: "AAAA",
			value:      "192.0.2.1",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "IPv4-mapped IPv6 passed as AAAA",
			accessID:   cfCred.ID,
			fqdn:       "edge.example.com",
			recordType: "AAAA",
			value:      "::ffff:192.0.2.1",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "empty fqdn",
			accessID:   cfCred.ID,
			fqdn:       " ",
			recordType: "A",
			value:      "192.0.2.1",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "wildcard fqdn",
			accessID:   cfCred.ID,
			fqdn:       "*.example.com",
			recordType: "A",
			value:      "192.0.2.1",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "IP literal fqdn",
			accessID:   cfCred.ID,
			fqdn:       "192.0.2.1",
			recordType: "A",
			value:      "192.0.2.1",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "single label fqdn",
			accessID:   cfCred.ID,
			fqdn:       "localhost",
			recordType: "A",
			value:      "192.0.2.1",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "invalid label leading hyphen",
			accessID:   cfCred.ID,
			fqdn:       "-bad.example.com",
			recordType: "A",
			value:      "192.0.2.1",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "empty label double dot",
			accessID:   cfCred.ID,
			fqdn:       "bad..example.com",
			recordType: "A",
			value:      "192.0.2.1",
			wantErr:    domain.ErrInvalidInput,
		},
		{
			name:       "fqdn exceeds 253 chars",
			accessID:   cfCred.ID,
			fqdn:       strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) + ".com",
			recordType: "A",
			value:      "192.0.2.1",
			wantErr:    domain.ErrInvalidInput,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.UpsertDNSRecord(ctx, tc.accessID, tc.fqdn, tc.recordType, tc.value)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("UpsertDNSRecord() err = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestUpsertDNSRecord_Cloudflare_A_And_AAAA(t *testing.T) {
	ctx := context.Background()
	_, svc, _ := newCertTestEnv(t)

	cred, err := svc.CreateCredential(ctx, "cf-prod", "cloudflare", map[string]string{
		"api_token": "cf-secret-token",
	})
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	type cfRec struct {
		Modified string `json:"modified_on"`
		ID       string `json:"id"`
		Type     string `json:"type"`
		Name     string `json:"name"`
		Content  string `json:"content"`
		TTL      int    `json:"ttl"`
		Proxied  bool   `json:"proxied"`
	}

	var mu sync.Mutex
	records := map[string]cfRec{}
	var ops []string

	WithCloudflareTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if req.URL.Host != "api.cloudflare.com" {
			rec.WriteHeader(http.StatusNotFound)
			return rec.Result(), nil
		}
		if req.Header.Get("Authorization") != "Bearer cf-secret-token" {
			rec.WriteHeader(http.StatusUnauthorized)
			return rec.Result(), nil
		}

		mu.Lock()
		defer mu.Unlock()

		switch {
		case req.Method == http.MethodGet && req.URL.Path == "/client/v4/zones":
			return cfReply(200, `{"success":true,"result":[{"id":"other","name":"com.test"},{"id":"zone-123","name":"example.com"}],"result_info":{"page":1,"total_pages":1,"count":2}}`)
		case req.URL.Path == "/client/v4/zones/zone-123":
			return cfReply(200, `{"success":true,"result":{"name":"example.com","id":"zone-123"}}`)
		case req.Method == "GET" && strings.Contains(req.URL.Path, "/dns_records/"):
			for _, r := range records {
				if strings.HasSuffix(req.URL.Path, "/"+r.ID) {
					_ = json.NewEncoder(rec).Encode(map[string]any{"success": true, "result": r})
				}
			}

		case req.Method == http.MethodGet && req.URL.Path == "/client/v4/zones/zone-123/dns_records":
			qName := req.URL.Query().Get("name")
			matched := []cfRec{}
			for _, v := range records {
				if v.Name == qName {
					matched = append(matched, v)
				}
			}
			_ = json.NewEncoder(rec).Encode(map[string]any{
				"success":     true,
				"result":      matched,
				"result_info": map[string]int{"page": 1, "total_pages": 1, "count": len(matched)},
			})

		case req.Method == http.MethodPost && req.URL.Path == "/client/v4/zones/zone-123/dns_records":
			var payload cfRec
			raw, _ := io.ReadAll(req.Body)
			if err := json.Unmarshal(raw, &payload); err != nil {
				rec.WriteHeader(http.StatusBadRequest)
				return rec.Result(), nil
			}
			if payload.TTL != 120 || payload.Proxied {
				t.Errorf("unexpected create payload ttl=%d proxied=%v", payload.TTL, payload.Proxied)
			}
			payload.ID = "rec-" + payload.Type
			payload.Modified = "created"
			records[payload.Type+"|"+payload.Name] = payload
			ops = append(ops, "POST:"+payload.Type+":"+payload.Content)
			_ = json.NewEncoder(rec).Encode(map[string]any{
				"success": true,
				"result":  map[string]string{"id": payload.ID},
			})

		case req.Method == http.MethodPut && strings.HasPrefix(req.URL.Path, "/client/v4/zones/zone-123/dns_records/"):
			recID := strings.TrimPrefix(req.URL.Path, "/client/v4/zones/zone-123/dns_records/")
			var payload cfRec
			raw, _ := io.ReadAll(req.Body)
			if err := json.Unmarshal(raw, &payload); err != nil {
				rec.WriteHeader(http.StatusBadRequest)
				return rec.Result(), nil
			}
			payload.ID = recID
			records[payload.Type+"|"+payload.Name] = payload
			ops = append(ops, "PUT:"+payload.Type+":"+payload.Content)
			_ = json.NewEncoder(rec).Encode(map[string]any{
				"success": true,
				"result":  map[string]string{"id": payload.ID},
			})

		default:
			rec.WriteHeader(http.StatusNotFound)
		}
		return rec.Result(), nil
	}))(svc)
	// 1. A create (with whitespace/uppercase/trailing dot normalization)
	if err := svc.UpsertDNSRecord(ctx, cred.ID, " Node.Example.COM. ", "a", " 203.0.113.10 "); err != nil {
		t.Fatalf("Cloudflare A create: %v", err)
	}
	// 2. A idempotent no-op
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "node.example.com", "A", "203.0.113.10"); err != nil {
		t.Fatalf("Cloudflare A idempotent: %v", err)
	}
	// 3. Never overwrite a different address.
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "node.example.com", "A", "203.0.113.11"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("Cloudflare A update: %v", err)
	}
	// 4. AAAA create (canonicalized IPv6)
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "v6.example.com", "aaaa", "2001:0db8:0000:0000:0000:0000:0000:0001"); err != nil {
		t.Fatalf("Cloudflare AAAA create: %v", err)
	}
	// 5. AAAA idempotent no-op
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "v6.example.com", "AAAA", "2001:db8::1"); err != nil {
		t.Fatalf("Cloudflare AAAA idempotent: %v", err)
	}
	// 6. AAAA update
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "v6.example.com", "AAAA", "2001:db8::2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("Cloudflare AAAA update: %v", err)
	}

	wantOps := []string{
		"POST:A:203.0.113.10",
		"POST:AAAA:2001:db8::1",
	}
	if strings.Join(ops, ",") != strings.Join(wantOps, ",") {
		t.Fatalf("ops = %v, want %v", ops, wantOps)
	}
}

func TestWizardCloudflareSafeReuse(t *testing.T) {
	_, s, _ := newCertTestEnv(t)
	a := cfCredential(t, s, "z1")
	r := sampleCF("r1", "192.0.2.1")
	orange := r
	orange.Proxied = true
	alias := r
	alias.Type = "CNAME"
	alias.Content = "other.example.test"
	other := sampleCF("r2", "192.0.2.2")
	for _, rows := range [][]CFRecord{{r}, {r, other}, {orange}, {alias}, {other}} {
		f := &cfFake{records: rows}
		WithCloudflareTransport(f)(s)
		result, err := s.WizardDNSRecord(t.Context(), a, r.Name, r.Type, r.Content)
		if len(rows) == 1 && rows[0] == r {
			if result != "reused" || err != nil {
				t.Fatal(result, err)
			}
		} else if !errors.Is(err, domain.ErrConflict) {
			t.Fatal(err)
		}
		if len(f.writes) != 0 {
			t.Fatal(f.writes)
		}
	}
}

func verifyAliRPCSignature(q url.Values, secret string) bool {
	sig := q.Get("Signature")
	if sig == "" {
		return false
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		if k == "Signature" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var canonical strings.Builder
	for i, k := range keys {
		if i > 0 {
			canonical.WriteByte('&')
		}
		canonical.WriteString(aliPercentEncode(k))
		canonical.WriteByte('=')
		canonical.WriteString(aliPercentEncode(q.Get(k)))
	}
	stringToSign := "GET&%2F&" + aliPercentEncode(canonical.String())
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return sig == expected
}

func TestUpsertDNSRecord_AliDNS_A_And_AAAA(t *testing.T) {
	ctx := context.Background()
	_, svc, _ := newCertTestEnv(t)

	cred, err := svc.CreateCredential(ctx, "ali-prod", "alidns", map[string]string{
		"access_key_id":     "ali-ak-id",
		"access_key_secret": "ali-ak-secret",
	})
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	type aliRec struct {
		RecordID string `json:"RecordId"`
		RR       string `json:"RR"`
		Type     string `json:"Type"`
		Value    string `json:"Value"`
	}

	var mu sync.Mutex
	records := map[string]aliRec{}
	var actions []string

	origNewClient := newHTTPClient
	newHTTPClient = func() *http.Client {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				if req.URL.Host != "alidns.aliyuncs.com" {
					rec.WriteHeader(http.StatusNotFound)
					return rec.Result(), nil
				}
				q := req.URL.Query()
				if !verifyAliRPCSignature(q, "ali-ak-secret") {
					rec.WriteHeader(http.StatusForbidden)
					_, _ = rec.WriteString(`{"Code":"SignatureDoesNotMatch","Message":"bad signature"}`)
					return rec.Result(), nil
				}

				mu.Lock()
				defer mu.Unlock()

				action := q.Get("Action")
				actions = append(actions, action+":"+q.Get("Type")+q.Get("TypeKeyWord"))
				switch action {
				case "DescribeDomainRecords":
					if q.Get("DomainName") != "example.com" || q.Get("RRKeyWord") != "edge" || q.Get("PageSize") != "100" {
						t.Errorf("unexpected DescribeDomainRecords query: %v", q)
					}
					tKey := q.Get("TypeKeyWord")
					// Include an unrelated keyword-matching RR ("edge-other") to verify exact RR matching.
					list := []aliRec{{
						RecordID: "rec-other",
						RR:       "edge-other",
						Type:     tKey,
						Value:    "198.51.100.99",
					}}
					if existing, ok := records[tKey+"|"+q.Get("RRKeyWord")]; ok {
						list = append(list, existing)
					}
					_ = json.NewEncoder(rec).Encode(map[string]any{
						"DomainRecords": map[string]any{
							"Record": list,
						},
					})

				case "AddDomainRecord":
					rr := q.Get("RR")
					rType := q.Get("Type")
					val := q.Get("Value")
					id := "ali-" + rType
					records[rType+"|"+rr] = aliRec{RecordID: id, RR: rr, Type: rType, Value: val}
					_ = json.NewEncoder(rec).Encode(map[string]any{
						"RecordId": id,
					})

				case "UpdateDomainRecord":
					id := q.Get("RecordId")
					rr := q.Get("RR")
					rType := q.Get("Type")
					val := q.Get("Value")
					if id == "" {
						rec.WriteHeader(http.StatusBadRequest)
						return rec.Result(), nil
					}
					records[rType+"|"+rr] = aliRec{RecordID: id, RR: rr, Type: rType, Value: val}
					_ = json.NewEncoder(rec).Encode(map[string]any{
						"RecordId": id,
					})

				default:
					rec.WriteHeader(http.StatusBadRequest)
				}
				return rec.Result(), nil
			}),
		}
	}
	t.Cleanup(func() { newHTTPClient = origNewClient })

	// 1. A create
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "edge.example.com", "A", "203.0.113.10"); err != nil {
		t.Fatalf("AliDNS A create: %v", err)
	}
	// 2. A idempotent no-op
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "edge.example.com", "A", "203.0.113.10"); err != nil {
		t.Fatalf("AliDNS A idempotent: %v", err)
	}
	// 3. A update
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "edge.example.com", "A", "203.0.113.20"); err != nil {
		t.Fatalf("AliDNS A update: %v", err)
	}
	// 4. AAAA create
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "edge.example.com", "AAAA", "2001:db8::10"); err != nil {
		t.Fatalf("AliDNS AAAA create: %v", err)
	}
	// 5. AAAA idempotent no-op
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "edge.example.com", "AAAA", "2001:0db8::10"); err != nil {
		t.Fatalf("AliDNS AAAA idempotent: %v", err)
	}
	// 6. AAAA update
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "edge.example.com", "AAAA", "2001:db8::20"); err != nil {
		t.Fatalf("AliDNS AAAA update: %v", err)
	}

	wantActions := []string{
		"DescribeDomainRecords:A",
		"AddDomainRecord:A",
		"DescribeDomainRecords:A",
		"DescribeDomainRecords:A",
		"UpdateDomainRecord:A",
		"DescribeDomainRecords:AAAA",
		"AddDomainRecord:AAAA",
		"DescribeDomainRecords:AAAA",
		"DescribeDomainRecords:AAAA",
		"UpdateDomainRecord:AAAA",
	}
	if strings.Join(actions, ",") != strings.Join(wantActions, ",") {
		t.Fatalf("actions = %v, want %v", actions, wantActions)
	}
}

func TestUpsertDNSRecord_AliDNS_ErrorPayload(t *testing.T) {
	ctx := context.Background()
	_, svc, _ := newCertTestEnv(t)

	cred, err := svc.CreateCredential(ctx, "ali-err", "alidns", map[string]string{
		"access_key_id":     "ali-ak-id",
		"access_key_secret": "ali-ak-secret",
	})
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	origNewClient := newHTTPClient
	newHTTPClient = func() *http.Client {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				rec.WriteHeader(http.StatusOK)
				_, _ = rec.WriteString(`{"Code":"InvalidDomainName.NoExist","Message":"The domain name does not exist."}`)
				return rec.Result(), nil
			}),
		}
	}
	t.Cleanup(func() { newHTTPClient = origNewClient })

	err = svc.UpsertDNSRecord(ctx, cred.ID, "edge.example.com", "A", "203.0.113.10")
	if err == nil || !strings.Contains(err.Error(), "InvalidDomainName.NoExist") {
		t.Fatalf("expected AliDNS error code surfaced, got %v", err)
	}
}

func TestUpsertDNSRecord_DNSPod_A_And_AAAA(t *testing.T) {
	ctx := context.Background()
	_, svc, _ := newCertTestEnv(t)

	cred, err := svc.CreateCredential(ctx, "dnspod-prod", "dnspod", map[string]string{
		"secret_id":  "dp-sid",
		"secret_key": "dp-skey",
	})
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	type dpRec struct {
		RecordID int64  `json:"RecordId"`
		Name     string `json:"Name"`
		Type     string `json:"Type"`
		Value    string `json:"Value"`
	}

	var mu sync.Mutex
	records := map[string]dpRec{}
	nextID := int64(100)
	var actions []string

	origNewClient := newHTTPClient
	newHTTPClient = func() *http.Client {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				if req.URL.Host != "dnspod.tencentcloudapi.com" {
					rec.WriteHeader(http.StatusNotFound)
					return rec.Result(), nil
				}
				auth := req.Header.Get("Authorization")
				if !strings.HasPrefix(auth, "TC3-HMAC-SHA256 Credential=dp-sid/") || req.Header.Get("X-TC-Version") != "2021-03-23" {
					rec.WriteHeader(http.StatusUnauthorized)
					return rec.Result(), nil
				}
				action := req.Header.Get("X-TC-Action")
				raw, _ := io.ReadAll(req.Body)
				var body map[string]any
				_ = json.Unmarshal(raw, &body)

				mu.Lock()
				defer mu.Unlock()

				switch action {
				case "DescribeRecordList":
					rType, _ := body["RecordType"].(string)
					sub, _ := body["Subdomain"].(string)
					actions = append(actions, "DescribeRecordList:"+rType)
					existing, ok := records[rType+"|"+sub]
					if !ok {
						_ = json.NewEncoder(rec).Encode(map[string]any{
							"Response": map[string]any{
								"Error": map[string]any{
									"Code":    "ResourceNotFound.NoDataOfRecord",
									"Message": "No data of record",
								},
							},
						})
					} else {
						_ = json.NewEncoder(rec).Encode(map[string]any{
							"Response": map[string]any{
								"RecordList": []dpRec{existing},
							},
						})
					}

				case "CreateRecord":
					rType, _ := body["RecordType"].(string)
					sub, _ := body["SubDomain"].(string)
					val, _ := body["Value"].(string)
					line, _ := body["RecordLine"].(string)
					if line != "默认" {
						t.Errorf("CreateRecord RecordLine = %q, want 默认", line)
					}
					nextID++
					records[rType+"|"+sub] = dpRec{RecordID: nextID, Name: sub, Type: rType, Value: val}
					actions = append(actions, "CreateRecord:"+rType+":"+val)
					_ = json.NewEncoder(rec).Encode(map[string]any{
						"Response": map[string]any{
							"RecordId": nextID,
						},
					})

				case "ModifyRecord":
					rType, _ := body["RecordType"].(string)
					sub, _ := body["SubDomain"].(string)
					val, _ := body["Value"].(string)
					line, _ := body["RecordLine"].(string)
					recIDFloat, _ := body["RecordId"].(float64)
					if line != "默认" || recIDFloat == 0 {
						t.Errorf("ModifyRecord line=%q recID=%v", line, recIDFloat)
					}
					records[rType+"|"+sub] = dpRec{RecordID: int64(recIDFloat), Name: sub, Type: rType, Value: val}
					actions = append(actions, "ModifyRecord:"+rType+":"+val)
					_ = json.NewEncoder(rec).Encode(map[string]any{
						"Response": map[string]any{
							"RecordId": int64(recIDFloat),
						},
					})

				default:
					rec.WriteHeader(http.StatusBadRequest)
				}
				return rec.Result(), nil
			}),
		}
	}
	t.Cleanup(func() { newHTTPClient = origNewClient })

	// 1. A create (ResourceNotFound.NoDataOfRecord -> CreateRecord)
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "node.example.com", "A", "198.51.100.5"); err != nil {
		t.Fatalf("DNSPod A create: %v", err)
	}
	// 2. A idempotent no-op
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "node.example.com", "A", "198.51.100.5"); err != nil {
		t.Fatalf("DNSPod A idempotent: %v", err)
	}
	// 3. A update
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "node.example.com", "A", "198.51.100.6"); err != nil {
		t.Fatalf("DNSPod A update: %v", err)
	}
	// 4. AAAA create
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "node.example.com", "AAAA", "2001:db8::5"); err != nil {
		t.Fatalf("DNSPod AAAA create: %v", err)
	}
	// 5. AAAA idempotent no-op
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "node.example.com", "AAAA", "2001:0db8::5"); err != nil {
		t.Fatalf("DNSPod AAAA idempotent: %v", err)
	}
	// 6. AAAA update
	if err := svc.UpsertDNSRecord(ctx, cred.ID, "node.example.com", "AAAA", "2001:db8::6"); err != nil {
		t.Fatalf("DNSPod AAAA update: %v", err)
	}

	wantActions := []string{
		"DescribeRecordList:A",
		"CreateRecord:A:198.51.100.5",
		"DescribeRecordList:A",
		"DescribeRecordList:A",
		"ModifyRecord:A:198.51.100.6",
		"DescribeRecordList:AAAA",
		"CreateRecord:AAAA:2001:db8::5",
		"DescribeRecordList:AAAA",
		"DescribeRecordList:AAAA",
		"ModifyRecord:AAAA:2001:db8::6",
	}
	if strings.Join(actions, ",") != strings.Join(wantActions, ",") {
		t.Fatalf("actions = %v, want %v", actions, wantActions)
	}
}

func TestUpsertDNSRecord_DNSPod_APIError(t *testing.T) {
	ctx := context.Background()
	_, svc, _ := newCertTestEnv(t)

	cred, err := svc.CreateCredential(ctx, "dnspod-err", "dnspod", map[string]string{
		"secret_id":  "dp-sid",
		"secret_key": "dp-skey",
	})
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	origNewClient := newHTTPClient
	newHTTPClient = func() *http.Client {
		return &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				_ = json.NewEncoder(rec).Encode(map[string]any{
					"Response": map[string]any{
						"Error": map[string]any{
							"Code":    "InvalidParameter.DomainInvalid",
							"Message": "domain invalid",
						},
					},
				})
				return rec.Result(), nil
			}),
		}
	}
	t.Cleanup(func() { newHTTPClient = origNewClient })

	err = svc.UpsertDNSRecord(ctx, cred.ID, "node.example.com", "A", "198.51.100.5")
	if err == nil || !strings.Contains(err.Error(), "InvalidParameter.DomainInvalid") {
		t.Fatalf("expected DNSPod error code surfaced, got %v", err)
	}
}
