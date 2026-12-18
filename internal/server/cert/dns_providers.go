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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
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
		{
			Type:         "ssh",
			Label:        "通用 SSH 主机 (证书部署)",
			RequiredKeys: []string{"host", "username"},
			OptionalKeys: []string{"port", "private_key", "password", "passphrase", "host_key_fingerprint"},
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
	case "ssh":
		return "ssh"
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
	case "ssh":
		host := strings.TrimSpace(secret["host"])
		if host == "" || hasWhitespaceOrControl(host) {
			return fmt.Errorf("%w: ssh requires valid host", domain.ErrInvalidInput)
		}
		username := strings.TrimSpace(secret["username"])
		if username == "" || hasWhitespaceOrControl(username) {
			return fmt.Errorf("%w: ssh requires valid username", domain.ErrInvalidInput)
		}
		if strings.TrimSpace(secret["private_key"]) == "" && strings.TrimSpace(secret["password"]) == "" {
			return fmt.Errorf("%w: ssh requires private_key or password", domain.ErrInvalidInput)
		}
		if portRaw := strings.TrimSpace(secret["port"]); portRaw != "" {
			port, err := strconv.Atoi(portRaw)
			if err != nil || port < 1 || port > 65535 {
				return fmt.Errorf("%w: ssh port must be between 1 and 65535", domain.ErrInvalidInput)
			}
		}
	default:
		return fmt.Errorf("%w: unsupported provider_type %q", domain.ErrInvalidInput, providerType)
	}
	return nil
}

func hasWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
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
	token          string
	zoneID         string
	expectedZoneID string // selected by the DNS tab; never substitute another account on renewal
	baseURL        string
	client         *http.Client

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
	return p.presentChallenge(dns01.GetChallengeInfo(domainName, keyAuth))
}

func (p *cloudflareProvider) presentChallenge(info dns01.ChallengeInfo) error {
	fqdn := strings.TrimSuffix(info.EffectiveFQDN, ".")

	zoneID, err := p.challengeZone(context.Background(), info)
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
	}
	if err := p.doJSON(context.Background(), http.MethodPost, fmt.Sprintf("%s/zones/%s/dns_records", p.apiBase(), url.PathEscape(zoneID)), body, &resp); err != nil {
		return err
	}
	if !resp.Success || !cfID.MatchString(resp.Result.ID) {
		return cfUnknown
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

// ErrCloudflareZoneUnverified identifies a provider lookup failure without exposing its response.
var ErrCloudflareZoneUnverified = errors.New("Cloudflare 无法确认唯一的验证域名，请核对授权并使用固定 Zone ID")

// A CNAME changes the challenge owner, not the administrator's source scope.
// Re-check the bound Zone with the current token even for a delegated challenge.
func (p *cloudflareProvider) challengeZone(ctx context.Context, info dns01.ChallengeInfo) (string, error) {
	if p.expectedZoneID == "" {
		return p.resolveZoneID(ctx, info.EffectiveFQDN)
	}
	client := cfSession{token: p.token, fixed: p.zoneID, client: *p.client}
	client.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	original, err := client.zone(ctx, p.expectedZoneID)
	source, target := cfName(info.FQDN), cfName(info.EffectiveFQDN)
	if err != nil || !inZone(source, original.Name) {
		return "", ErrCloudflareZoneUnverified
	}
	if p.zoneID != "" {
		if !inZone(target, original.Name) {
			return "", ErrCloudflareZoneUnverified
		}
		return original.ID, nil
	}
	resolved, err := p.lookupZone(ctx, target)
	if err != nil {
		return "", err
	}
	if resolved.ID == original.ID {
		if resolved.Name != original.Name {
			return "", ErrCloudflareZoneUnverified
		}
		return original.ID, nil
	}
	// Different IDs for the same Zone name are different accounts, not delegation.
	// A parent Zone must not absorb a target under the bound Zone either.
	if source == target || (inZone(original.Name, resolved.Name) && inZone(target, original.Name)) {
		return "", ErrCloudflareZoneUnverified
	}
	return resolved.ID, nil
}

func (p *cloudflareProvider) resolveZoneID(ctx context.Context, fqdn string) (string, error) {
	if p.zoneID != "" {
		if !cfID.MatchString(p.zoneID) {
			return "", ErrCloudflareZoneUnverified
		}
		return p.zoneID, nil
	}
	z, err := p.lookupZone(ctx, fqdn)
	return z.ID, err
}

func (p *cloudflareProvider) lookupZone(ctx context.Context, fqdn string) (CFZone, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	labels := strings.Split(cfName(fqdn), ".")
	for i := 0; i < len(labels)-1; i++ {
		cand := strings.Join(labels[i:], ".")
		// Query only the candidate suffix. A failed or incomplete lookup is not
		// evidence that the parent Zone is the correct place to write TXT.
		if strings.Contains(cand, "_") {
			continue
		}
		zones, err := cfAll(func(page int) (CFPage[CFZone], error) {
			var resp cfEnvelope
			endpoint := fmt.Sprintf("%s/zones?name=%s&page=%d&per_page=50", p.apiBase(), url.QueryEscape(cand), page)
			if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
				return CFPage[CFZone]{}, err
			}
			var rows []CFZone
			if json.Unmarshal(resp.Result, &rows) != nil || rows == nil {
				return CFPage[CFZone]{}, ErrCloudflareZoneUnverified
			}
			for i := range rows {
				if checkZone(&rows[i]) != nil || rows[i].Name != cand {
					return CFPage[CFZone]{}, ErrCloudflareZoneUnverified
				}
			}
			return checkedCFPage(resp, rows, page)
		}, func(z CFZone) string { return z.ID })
		if err != nil || len(zones) > 1 {
			return CFZone{}, ErrCloudflareZoneUnverified
		}
		if len(zones) == 1 {
			return zones[0], nil
		}
	}
	return CFZone{}, ErrCloudflareZoneUnverified
}

func (p *cloudflareProvider) doJSON(ctx context.Context, method, endpoint string, body []byte, out any) error {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return errors.New("Cloudflare 请求地址无效")
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	client := *p.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return errors.New("Cloudflare 请求超时，请核对记录")
		}
		return errors.New("Cloudflare 连接失败，请核对授权和网络")
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	var env cfEnvelope
	valid := readErr == nil && len(raw) <= 1<<20 && json.Unmarshal(raw, &env) == nil
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return errors.New("Cloudflare 授权不足，请核对权限")
	case resp.StatusCode == 429:
		return errors.New("Cloudflare 限流，请稍后核对")
	case resp.StatusCode < 200 || resp.StatusCode >= 300 || !valid || env.Success == nil || !*env.Success || len(env.Errors) != 0:
		return errors.New("Cloudflare 请求失败，请核对授权及记录")
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return cfInvalidResponse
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

// AliyunRPCRequest configures a signed Aliyun OpenAPI RPC call (HMAC-SHA1).
type AliyunRPCRequest struct {
	Method          string
	Endpoint        string
	Version         string
	AccessKeyID     string
	AccessKeySecret string
	Params          map[string]string
}

// CallAliyunRPC executes a signed Aliyun RPC request (GET or POST form-urlencoded) and decodes JSON into out.
func CallAliyunRPC(ctx context.Context, client *http.Client, r AliyunRPCRequest, out any) error {
	if client == nil {
		client = newHTTPClient()
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = http.MethodGet
	}
	version := strings.TrimSpace(r.Version)
	if version == "" {
		version = "2015-01-09"
	}
	endpoint := strings.TrimSpace(r.Endpoint)
	if endpoint == "" {
		endpoint = "https://alidns.aliyuncs.com/"
	}

	nonceBuf := make([]byte, 12)
	_, _ = rand.Read(nonceBuf)
	params := map[string]string{
		"Format":           "JSON",
		"Version":          version,
		"AccessKeyId":      r.AccessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   hex.EncodeToString(nonceBuf),
	}
	for k, v := range r.Params {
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
	stringToSign := method + "&%2F&" + aliPercentEncode(canonical.String())
	mac := hmac.New(sha1.New, []byte(r.AccessKeySecret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	signedQuery := canonical.String() + "&Signature=" + aliPercentEncode(sig)

	var req *http.Request
	var err error
	if method == http.MethodPost {
		postEndpoint := strings.TrimRight(endpoint, "?")
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, postEndpoint, strings.NewReader(signedQuery))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		sep := "?"
		if strings.Contains(endpoint, "?") {
			sep = "&"
		}
		req, err = http.NewRequestWithContext(ctx, method, endpoint+sep+signedQuery, nil)
		if err != nil {
			return err
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("aliyun rpc HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		var apiErr struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		}
		if err := json.Unmarshal(raw, &apiErr); err == nil && strings.TrimSpace(apiErr.Code) != "" {
			return fmt.Errorf("aliyun %s: %s", apiErr.Code, apiErr.Message)
		}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return err
		}
	}
	return nil
}

func (p *alidnsProvider) callRPCJSON(ctx context.Context, extra map[string]string, out any) error {
	return CallAliyunRPC(ctx, p.client, AliyunRPCRequest{
		Method:          http.MethodGet,
		Endpoint:        p.endpoint,
		Version:         "2015-01-09",
		AccessKeyID:     p.accessKeyID,
		AccessKeySecret: p.accessKeySecret,
		Params:          extra,
	}, out)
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

// TencentTC3Request configures a signed TencentCloud v3 (TC3-HMAC-SHA256) JSON RPC call.
type TencentTC3Request struct {
	Endpoint  string
	Host      string
	Service   string
	Version   string
	Action    string
	Region    string
	SecretID  string
	SecretKey string
	Body      map[string]any
}

// CallTencentTC3 executes a signed TencentCloud TC3 request and decodes the raw JSON response into out.
// Callers inspect Response.Error directly when service-specific non-fatal error codes (e.g. ResourceNotFound) apply.
func CallTencentTC3(ctx context.Context, client *http.Client, r TencentTC3Request, out any) error {
	if client == nil {
		client = newHTTPClient()
	}
	endpoint := strings.TrimSpace(r.Endpoint)
	host := strings.TrimSpace(r.Host)
	if host == "" {
		if parsed, err := url.Parse(endpoint); err == nil && parsed.Host != "" {
			host = parsed.Host
		}
	}
	service := strings.TrimSpace(r.Service)
	if service == "" {
		service = "dnspod"
	}
	bodyMap := r.Body
	if bodyMap == nil {
		bodyMap = map[string]any{}
	}
	payloadBytes, _ := json.Marshal(bodyMap)
	now := time.Now().UTC()
	ts := now.Unix()
	date := now.Format("2006-01-02")

	payloadHash := sha256HexBytes(payloadBytes)
	canonicalHeaders := fmt.Sprintf("content-type:application/json; charset=utf-8\nhost:%s\nx-tc-action:%s\n", host, strings.ToLower(r.Action))
	signedHeaders := "content-type;host;x-tc-action"
	canonicalRequest := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, payloadHash)

	credentialScope := date + "/" + service + "/tc3_request"
	stringToSign := fmt.Sprintf("TC3-HMAC-SHA256\n%d\n%s\n%s", ts, credentialScope, sha256HexBytes([]byte(canonicalRequest)))

	secretDate := hmacSHA256Bytes([]byte("TC3"+r.SecretKey), []byte(date))
	secretService := hmacSHA256Bytes(secretDate, []byte(service))
	secretSigning := hmacSHA256Bytes(secretService, []byte("tc3_request"))
	signature := hex.EncodeToString(hmacSHA256Bytes(secretSigning, []byte(stringToSign)))

	authHeader := fmt.Sprintf(
		"TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		r.SecretID, credentialScope, signedHeaders, signature,
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		return err
	}
	req.Host = host
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Host", host)
	req.Header.Set("X-TC-Action", r.Action)
	req.Header.Set("X-TC-Version", r.Version)
	req.Header.Set("X-TC-Timestamp", fmt.Sprintf("%d", ts))
	if region := strings.TrimSpace(r.Region); region != "" {
		req.Header.Set("X-TC-Region", region)
	}
	req.Header.Set("Authorization", authHeader)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s HTTP %d: %s", service, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (p *dnspodProvider) callTC3(ctx context.Context, action string, bodyMap map[string]any, out any) error {
	return CallTencentTC3(ctx, p.client, TencentTC3Request{
		Endpoint:  p.endpoint,
		Host:      p.host,
		Service:   "dnspod",
		Version:   "2021-03-23",
		Action:    action,
		SecretID:  p.secretID,
		SecretKey: p.secretKey,
		Body:      bodyMap,
	}, out)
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
