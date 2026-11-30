package cert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"

	"edgelink/internal/domain"
)

// DNSProviderInfo describes a supported DNS/Deploy credential provider type.
type DNSProviderInfo struct {
	Type         string   `json:"type"`
	Label        string   `json:"label"`
	RequiredKeys []string `json:"required_keys"`
	OptionalKeys []string `json:"optional_keys,omitempty"`
}

// SupportedDNSProviders returns all built-in DNS-01 and deployment credential provider types.
func SupportedDNSProviders() []DNSProviderInfo {
	return []DNSProviderInfo{
		{
			Type:         "cloudflare",
			Label:        "Cloudflare DNS (API Token)",
			RequiredKeys: []string{"api_token"},
			OptionalKeys: []string{"zone_id"},
		},
		{
			Type:         "alidns",
			Label:        "阿里云 DNS (Aliyun)",
			RequiredKeys: []string{"access_key_id", "access_key_secret"},
		},
		{
			Type:         "dnspod",
			Label:        "腾讯云 DNSPod (TC3)",
			RequiredKeys: []string{"secret_id", "secret_key"},
		},
		{
			Type:         "webhook",
			Label:        "通用 HTTP Webhook",
			RequiredKeys: []string{"webhook_url"},
			OptionalKeys: []string{"bearer_token"},
		},
	}
}

// NormalizeProviderType canonicalizes supported provider names (e.g., tencentcloud -> dnspod).
func NormalizeProviderType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cloudflare", "cf":
		return "cloudflare"
	case "alidns", "aliyun":
		return "alidns"
	case "dnspod", "tencent", "tencentcloud":
		return "dnspod"
	case "webhook":
		return "webhook"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// ValidateCredentialSecret verifies provider_type is known and required secret keys are present.
func ValidateCredentialSecret(providerType string, secret map[string]string) error {
	norm := NormalizeProviderType(providerType)
	switch norm {
	case "cloudflare":
		if strings.TrimSpace(secret["api_token"]) == "" {
			return fmt.Errorf("%w: cloudflare requires api_token", domain.ErrInvalidInput)
		}
	case "alidns":
		if strings.TrimSpace(secret["access_key_id"]) == "" || strings.TrimSpace(secret["access_key_secret"]) == "" {
			return fmt.Errorf("%w: alidns requires access_key_id and access_key_secret", domain.ErrInvalidInput)
		}
	case "dnspod":
		if strings.TrimSpace(secret["secret_id"]) == "" || strings.TrimSpace(secret["secret_key"]) == "" {
			return fmt.Errorf("%w: dnspod requires secret_id and secret_key", domain.ErrInvalidInput)
		}
	case "webhook":
		rawURL := strings.TrimSpace(secret["webhook_url"])
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%w: webhook requires valid http(s) webhook_url", domain.ErrInvalidInput)
		}
	default:
		return fmt.Errorf("%w: unsupported provider_type %q", domain.ErrInvalidInput, providerType)
	}
	return nil
}

var newHTTPClient = func() *http.Client {
	return &http.Client{Timeout: 20 * time.Second}
}

// NewDNS01Provider builds a pure-Go challenge.Provider using only standard library HTTP/crypto.
func NewDNS01Provider(providerType string, secret map[string]string) (challenge.Provider, error) {
	if err := ValidateCredentialSecret(providerType, secret); err != nil {
		return nil, err
	}
	client := newHTTPClient()
	switch NormalizeProviderType(providerType) {
	case "cloudflare":
		return &cloudflareProvider{
			token:  strings.TrimSpace(secret["api_token"]),
			zoneID: strings.TrimSpace(secret["zone_id"]),
			client: client,
			recs:   make(map[string]cfRecordRef),
		}, nil
	case "alidns":
		return &alidnsProvider{
			accessKeyID:     strings.TrimSpace(secret["access_key_id"]),
			accessKeySecret: strings.TrimSpace(secret["access_key_secret"]),
			client:          client,
			endpoint:        "https://alidns.aliyuncs.com/",
		}, nil
	case "dnspod":
		return &dnspodProvider{
			secretID:  strings.TrimSpace(secret["secret_id"]),
			secretKey: strings.TrimSpace(secret["secret_key"]),
			client:    client,
			endpoint:  "https://dnspod.tencentcloudapi.com",
			host:      "dnspod.tencentcloudapi.com",
			recs:      make(map[string]dnspodRecordRef),
		}, nil
	case "webhook":
		return &webhookDNSProvider{
			webhookURL: strings.TrimSpace(secret["webhook_url"]),
			token:      strings.TrimSpace(secret["bearer_token"]),
			client:     client,
		}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported DNS-01 provider %q", domain.ErrInvalidInput, providerType)
	}
}

// --- Cloudflare REST API v4 ---

type cfRecordRef struct {
	zoneID   string
	recordID string
}

type cloudflareProvider struct {
	token   string
	zoneID  string
	baseURL string
	client  *http.Client

	mu   sync.Mutex
	recs map[string]cfRecordRef
}

func (p *cloudflareProvider) apiBase() string {
	if p.baseURL != "" {
		return strings.TrimRight(p.baseURL, "/")
	}
	return "https://api.cloudflare.com/client/v4"
}

func (p *cloudflareProvider) Present(domainName, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domainName, keyAuth)
	fqdn := strings.TrimSuffix(info.EffectiveFQDN, ".")

	zoneID, err := p.resolveZoneID(context.Background(), fqdn)
	if err != nil {
		return err
	}

	body, _ := json.Marshal(map[string]any{
		"type":    "TXT",
		"name":    fqdn,
		"content": info.Value,
		"ttl":     120,
	})
	var resp struct {
		Success bool `json:"success"`
		Result  struct {
			ID string `json:"id"`
		} `json:"result"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := p.doJSON(context.Background(), http.MethodPost, fmt.Sprintf("%s/zones/%s/dns_records", p.apiBase(), url.PathEscape(zoneID)), body, &resp); err != nil {
		return err
	}
	if !resp.Success || resp.Result.ID == "" {
		return fmt.Errorf("cloudflare dns create failed: %+v", resp.Errors)
	}

	p.mu.Lock()
	p.recs[fqdn+"|"+info.Value] = cfRecordRef{zoneID: zoneID, recordID: resp.Result.ID}
	p.mu.Unlock()
	return nil
}

func (p *cloudflareProvider) CleanUp(domainName, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domainName, keyAuth)
	fqdn := strings.TrimSuffix(info.EffectiveFQDN, ".")

	p.mu.Lock()
	ref, ok := p.recs[fqdn+"|"+info.Value]
	delete(p.recs, fqdn+"|"+info.Value)
	p.mu.Unlock()
	if !ok || ref.zoneID == "" || ref.recordID == "" {
		return nil
	}

	var resp struct {
		Success bool `json:"success"`
	}
	return p.doJSON(context.Background(), http.MethodDelete, fmt.Sprintf("%s/zones/%s/dns_records/%s", p.apiBase(), url.PathEscape(ref.zoneID), url.PathEscape(ref.recordID)), nil, &resp)
}

func (p *cloudflareProvider) resolveZoneID(ctx context.Context, fqdn string) (string, error) {
	if p.zoneID != "" {
		return p.zoneID, nil
	}
	labels := strings.Split(fqdn, ".")
	for i := 0; i < len(labels)-1; i++ {
		cand := strings.Join(labels[i:], ".")
		var resp struct {
			Success bool `json:"success"`
			Result  []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		endpoint := fmt.Sprintf("%s/zones?name=%s", p.apiBase(), url.QueryEscape(cand))
		if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &resp); err == nil && resp.Success && len(resp.Result) > 0 {
			return resp.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("cloudflare: unable to locate zone_id for %q", fqdn)
}

func (p *cloudflareProvider) doJSON(ctx context.Context, method, endpoint string, body []byte, out any) error {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("cloudflare HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return err
		}
	}
	return nil
}

// --- Aliyun DNS OpenAPI 2015-01-09 ---

type alidnsProvider struct {
	accessKeyID     string
	accessKeySecret string
	endpoint        string
	client          *http.Client
}

func (p *alidnsProvider) Present(domainName, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domainName, keyAuth)
	fqdn := strings.TrimSuffix(info.EffectiveFQDN, ".")
	root, rr := splitDomainAndRR(fqdn)
	return p.callRPC(context.Background(), map[string]string{
		"Action":     "AddDomainRecord",
		"DomainName": root,
		"RR":         rr,
		"Type":       "TXT",
		"Value":      info.Value,
	})
}

func (p *alidnsProvider) CleanUp(domainName, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domainName, keyAuth)
	fqdn := strings.TrimSuffix(info.EffectiveFQDN, ".")
	root, rr := splitDomainAndRR(fqdn)
	return p.callRPC(context.Background(), map[string]string{
		"Action":     "DeleteSubDomainRecords",
		"DomainName": root,
		"RR":         rr,
		"Type":       "TXT",
	})
}

func (p *alidnsProvider) callRPC(ctx context.Context, extra map[string]string) error {
	return p.callRPCJSON(ctx, extra, nil)
}

func (p *alidnsProvider) callRPCJSON(ctx context.Context, extra map[string]string, out any) error {
	nonceBuf := make([]byte, 12)
	_, _ = rand.Read(nonceBuf)
	params := map[string]string{
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      p.accessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   hex.EncodeToString(nonceBuf),
	}
	for k, v := range extra {
		params[k] = v
	}
	keys := make([]string, 0, len(params))
	for k := range params {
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
		canonical.WriteString(aliPercentEncode(params[k]))
	}
	stringToSign := "GET&%2F&" + aliPercentEncode(canonical.String())
	mac := hmac.New(sha1.New, []byte(p.accessKeySecret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	fullURL := p.endpoint + "?" + canonical.String() + "&Signature=" + aliPercentEncode(sig)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("alidns HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		var apiErr struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		}
		if err := json.Unmarshal(raw, &apiErr); err == nil && strings.TrimSpace(apiErr.Code) != "" {
			return fmt.Errorf("alidns %s: %s", apiErr.Code, apiErr.Message)
		}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return err
		}
	}
	return nil
}

func aliPercentEncode(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

// --- TencentCloud DNSPod v3 (TC3-HMAC-SHA256) ---

type dnspodRecordRef struct {
	domain   string
	recordID int64
}

type dnspodProvider struct {
	secretID  string
	secretKey string
	endpoint  string
	host      string
	client    *http.Client

	mu   sync.Mutex
	recs map[string]dnspodRecordRef
}

func (p *dnspodProvider) Present(domainName, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domainName, keyAuth)
	fqdn := strings.TrimSuffix(info.EffectiveFQDN, ".")
	root, rr := splitDomainAndRR(fqdn)

	var out struct {
		Response struct {
			RecordID int64 `json:"RecordId"`
			Error    *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"Response"`
	}
	err := p.callTC3(context.Background(), "CreateRecord", map[string]any{
		"Domain":     root,
		"SubDomain":  rr,
		"RecordType": "TXT",
		"RecordLine": "默认",
		"Value":      info.Value,
	}, &out)
	if err != nil {
		return err
	}
	if out.Response.Error != nil {
		return fmt.Errorf("dnspod %s: %s", out.Response.Error.Code, out.Response.Error.Message)
	}
	if out.Response.RecordID != 0 {
		p.mu.Lock()
		p.recs[fqdn+"|"+info.Value] = dnspodRecordRef{domain: root, recordID: out.Response.RecordID}
		p.mu.Unlock()
	}
	return nil
}

func (p *dnspodProvider) CleanUp(domainName, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domainName, keyAuth)
	fqdn := strings.TrimSuffix(info.EffectiveFQDN, ".")

	p.mu.Lock()
	ref, ok := p.recs[fqdn+"|"+info.Value]
	delete(p.recs, fqdn+"|"+info.Value)
	p.mu.Unlock()
	if !ok || ref.recordID == 0 {
		return nil
	}

	var out struct {
		Response struct {
			Error *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"Response"`
	}
	err := p.callTC3(context.Background(), "DeleteRecord", map[string]any{
		"Domain":   ref.domain,
		"RecordId": ref.recordID,
	}, &out)
	if err != nil {
		return err
	}
	if out.Response.Error != nil {
		return fmt.Errorf("dnspod %s: %s", out.Response.Error.Code, out.Response.Error.Message)
	}
	return nil
}

func (p *dnspodProvider) callTC3(ctx context.Context, action string, bodyMap map[string]any, out any) error {
	payloadBytes, _ := json.Marshal(bodyMap)
	now := time.Now().UTC()
	ts := now.Unix()
	date := now.Format("2006-01-02")

	payloadHash := sha256HexBytes(payloadBytes)
	canonicalHeaders := fmt.Sprintf("content-type:application/json; charset=utf-8\nhost:%s\nx-tc-action:%s\n", p.host, strings.ToLower(action))
	signedHeaders := "content-type;host;x-tc-action"
	canonicalRequest := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, payloadHash)

	credentialScope := date + "/dnspod/tc3_request"
	stringToSign := fmt.Sprintf("TC3-HMAC-SHA256\n%d\n%s\n%s", ts, credentialScope, sha256HexBytes([]byte(canonicalRequest)))

	secretDate := hmacSHA256Bytes([]byte("TC3"+p.secretKey), []byte(date))
	secretService := hmacSHA256Bytes(secretDate, []byte("dnspod"))
	secretSigning := hmacSHA256Bytes(secretService, []byte("tc3_request"))
	signature := hex.EncodeToString(hmacSHA256Bytes(secretSigning, []byte(stringToSign)))

	authHeader := fmt.Sprintf(
		"TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		p.secretID, credentialScope, signedHeaders, signature,
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Host", p.host)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", "2021-03-23")
	req.Header.Set("X-TC-Timestamp", fmt.Sprintf("%d", ts))
	req.Header.Set("Authorization", authHeader)

	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("dnspod HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// --- Generic Webhook DNS-01 Provider ---

type webhookDNSProvider struct {
	webhookURL string
	token      string
	client     *http.Client
}

func (p *webhookDNSProvider) Present(domainName, token, keyAuth string) error {
	return p.postAction("present", domainName, keyAuth)
}

func (p *webhookDNSProvider) CleanUp(domainName, token, keyAuth string) error {
	return p.postAction("cleanup", domainName, keyAuth)
}

func (p *webhookDNSProvider) postAction(action, domainName, keyAuth string) error {
	info := dns01.GetChallengeInfo(domainName, keyAuth)
	body, _ := json.Marshal(map[string]string{
		"action": action,
		"domain": domainName,
		"fqdn":   strings.TrimSuffix(info.EffectiveFQDN, "."),
		"value":  info.Value,
	})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, p.webhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("webhook dns %s HTTP %d: %s", action, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func splitDomainAndRR(fqdn string) (rootDomain, rr string) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	labels := strings.Split(trimmed, ".")
	if len(labels) <= 2 {
		return trimmed, "@"
	}
	// Heuristic: keep last 2 labels as root domain (overridable if needed for multi-level TLDs later).
	rootDomain = strings.Join(labels[len(labels)-2:], ".")
	rr = strings.Join(labels[:len(labels)-2], ".")
	return rootDomain, rr
}

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func hmacSHA256Bytes(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(msg)
	return m.Sum(nil)
}

const (
	dnsPropagationTimeout  = 180 * time.Second
	dnsPropagationInterval = 3 * time.Second
)

func (p *cloudflareProvider) Timeout() (timeout, interval time.Duration) {
	return dnsPropagationTimeout, dnsPropagationInterval
}

func (p *alidnsProvider) Timeout() (timeout, interval time.Duration) {
	return dnsPropagationTimeout, dnsPropagationInterval
}

func (p *dnspodProvider) Timeout() (timeout, interval time.Duration) {
	return dnsPropagationTimeout, dnsPropagationInterval
}

func (p *webhookDNSProvider) Timeout() (timeout, interval time.Duration) {
	return dnsPropagationTimeout, dnsPropagationInterval
}

var (
	_ challenge.Provider        = (*cloudflareProvider)(nil)
	_ challenge.Provider        = (*alidnsProvider)(nil)
	_ challenge.Provider        = (*dnspodProvider)(nil)
	_ challenge.Provider        = (*webhookDNSProvider)(nil)
	_ challenge.ProviderTimeout = (*cloudflareProvider)(nil)
	_ challenge.ProviderTimeout = (*alidnsProvider)(nil)
	_ challenge.ProviderTimeout = (*dnspodProvider)(nil)
	_ challenge.ProviderTimeout = (*webhookDNSProvider)(nil)
)
