package cert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"edgelink/internal/domain"
)

const cfBase = "https://api.cloudflare.com/client/v4/zones"

var cfID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var cfFixedID = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
var (
	cfInvalidResponse = errors.New("Cloudflare 响应不完整，请刷新核对")
	cfIncompletePage  = errors.New("Cloudflare 分页不完整，请刷新核对")
	cfUnknown         = errors.New("Cloudflare 写入结果未确认，请刷新核对")
	cfMissing         = fmt.Errorf("%w: Cloudflare 记录不存在，请刷新核对", domain.ErrConflict)
	cfChanged         = fmt.Errorf("%w: 记录、授权或关联已变化，请刷新核对", domain.ErrConflict)
)

type CFZone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Account struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"account"`
}
type CFValues struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}
type CFRecord struct {
	CFValues
	ID         string `json:"id"`
	Proxiable  bool   `json:"proxiable"`
	ModifiedOn string `json:"modified_on"`
	ReadOnly   string `json:"read_only,omitempty"`
	Snapshot   string `json:"snapshot"`
}
type cfRawRecord struct {
	CFRecord
	// Missing proxy state must not be interpreted as a confirmed gray record.
	ProxyState *bool  `json:"proxied"`
	Managed    bool   `json:"managed"`
	ZoneID     string `json:"zone_id"`
	Locked     bool   `json:"locked"`
	Meta       struct {
		Auto    bool   `json:"auto_added"`
		Managed bool   `json:"managed_by_apps"`
		Argo    bool   `json:"managed_by_argo_tunnel"`
		Source  string `json:"source"`
	} `json:"meta"`
}
type CFPage[T any] struct {
	Items      []T `json:"items"`
	Page       int `json:"page"`
	TotalPages int `json:"total_pages"`
	total      *int
}
type cfEnvelope struct {
	Success *bool           `json:"success"`
	Result  json.RawMessage `json:"result"`
	Info    struct {
		Page  int  `json:"page"`
		Pages *int `json:"total_pages"`
		Count *int `json:"count"`
		Total *int `json:"total_count"`
	} `json:"result_info"`
	Errors []struct {
		Code int `json:"code"`
	} `json:"errors"`
}

// WithCloudflareTransport supplies a per-service HTTP transport for tests;
// the production endpoint is never configured via a credential or API request.
func WithCloudflareTransport(rt http.RoundTripper) ServiceOption {
	return func(s *Service) { s.cfTransport = rt }
}

type cfSession struct {
	token, fixed, scope string
	client              http.Client
}

func (s *Service) cf(ctx context.Context, id string) (*cfSession, error) {
	if !cfID.MatchString(id) {
		return nil, domain.ErrInvalidInput
	}
	c, err := s.store.GetAccessCredential(ctx, id)
	if err != nil {
		return nil, err
	}
	if NormalizeProviderType(c.ProviderType) != "cloudflare" {
		return nil, domain.ErrInvalidInput
	}
	sec, err := s.decryptSecretMap(c.SecretEnc)
	if err != nil || strings.TrimSpace(sec["api_token"]) == "" {
		return nil, errors.New("无法读取 Cloudflare 授权")
	}
	return &cfSession{
		token: strings.TrimSpace(sec["api_token"]), fixed: strings.TrimSpace(sec["zone_id"]),
		scope: cfHash(c.ID, c.Name, c.SecretEnc),
		client: http.Client{Transport: s.cfTransport, Timeout: 12 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}
func cfHash(parts ...any) string {
	b, _ := json.Marshal(parts)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Never propagate network errors, upstream payloads, or authentication status.
func (c *cfSession) request(ctx context.Context, method, path string, body any, out any) (cfEnvelope, error) {
	var env cfEnvelope
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return env, domain.ErrInvalidInput
		}
	}
	r, err := http.NewRequestWithContext(ctx, method, cfBase+path, &buf)
	if err != nil {
		return env, domain.ErrInvalidInput
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("Content-Type", "application/json")
	failed := cfInvalidResponse
	if method != "GET" {
		failed = cfUnknown
	}
	resp, err := c.client.Do(r)
	if err != nil {
		return env, failed
	}
	defer resp.Body.Close()
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	valid := err == nil && len(data) <= limit && json.Unmarshal(data, &env) == nil
	code := 0
	if valid && len(env.Errors) > 0 {
		code = env.Errors[0].Code
	}
	// Never infer rejection from a missing boolean, contradictory response or
	// HTTP error page. A caller cannot safely repeat an unconfirmed mutation.
	accepted := valid && env.Success != nil && *env.Success && len(env.Errors) == 0 && resp.StatusCode >= 200 && resp.StatusCode < 300
	rejected := valid && env.Success != nil && !*env.Success && code > 0 && (len(env.Result) == 0 || string(env.Result) == "null") && resp.StatusCode < 500
	if method != "GET" && !accepted && !rejected {
		return env, cfUnknown
	}
	switch {
	case resp.StatusCode == 429:
		return env, errors.New("Cloudflare 限流，请稍后刷新核对")
	case resp.StatusCode == 401 || resp.StatusCode == 403 || code == 10000 || code == 9109:
		need := "Zone Read"
		if strings.Contains(path, "/dns_records") {
			need = "DNS Read 或 Write"
			if method != "GET" {
				need = "DNS Write"
			}
		}
		return env, errors.New("Cloudflare 授权不足，请检查令牌和 " + need + " 权限")
	case method == "GET" && resp.StatusCode == 404 && code == 81044 && rejected:
		return env, cfMissing
	case !valid || resp.StatusCode >= 500:
		return env, failed
	case !accepted:
		return env, errors.New("Cloudflare 请求被拒绝，请核对授权、范围及记录设置")
	case len(env.Result) == 0 || string(env.Result) == "null" || json.Unmarshal(env.Result, out) != nil:
		return env, failed
	}
	return env, nil
}
func cfPage[T any](ctx context.Context, c *cfSession, path string, page int, name string) (CFPage[T], error) {
	var p CFPage[T]
	if page < 1 || page > 10000 {
		return p, domain.ErrInvalidInput
	}
	query := url.Values{"page": {strconv.Itoa(page)}, "per_page": {"50"}}
	if name != "" {
		query.Set("name", name)
	}
	env, err := c.request(ctx, "GET", path+"?"+query.Encode(), nil, &p.Items)
	if err != nil {
		return p, err
	}
	return checkedCFPage(env, p.Items, page)
}
func checkedCFPage[T any](env cfEnvelope, items []T, page int) (CFPage[T], error) {
	p := CFPage[T]{Items: items}
	info := env.Info
	if info.Page != page || info.Pages == nil || *info.Pages < 0 || *info.Pages > 10000 || info.Count == nil || *info.Count != len(p.Items) || len(p.Items) > 50 || page > max(1, *info.Pages) || (*info.Pages == 0 && len(p.Items) > 0) || (len(p.Items) == 0 && *info.Pages > 1) {
		return p, cfIncompletePage
	}
	p.Page = page
	p.TotalPages = max(1, *info.Pages)
	p.total = info.Total
	return p, nil
}
func cfName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}
func inZone(name, zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }
func checkZone(z *CFZone) error {
	z.Name = cfName(z.Name)
	if _, err := normalizeRecordFQDN(z.Name); err != nil || !cfID.MatchString(z.ID) {
		return cfInvalidResponse
	}
	return nil
}
func (c *cfSession) zone(ctx context.Context, id string) (CFZone, error) {
	var z CFZone
	if !cfID.MatchString(id) {
		return z, domain.ErrInvalidInput
	}
	if c.fixed != "" && id != c.fixed {
		return z, fmt.Errorf("%w: 超出固定 Zone 范围", domain.ErrForbidden)
	}
	_, err := c.request(ctx, "GET", "/"+id, nil, &z)
	if err != nil {
		return z, err
	}
	if z.ID != id {
		return z, cfInvalidResponse
	}
	return z, checkZone(&z)
}
func (c *cfSession) zones(ctx context.Context, page int) (CFPage[CFZone], error) {
	if c.fixed != "" {
		if page != 1 {
			return CFPage[CFZone]{}, domain.ErrInvalidInput
		}
		z, err := c.zone(ctx, c.fixed)
		return CFPage[CFZone]{Items: []CFZone{z}, Page: 1, TotalPages: 1}, err
	}
	p, err := cfPage[CFZone](ctx, c, "", page, "")
	if err != nil {
		return p, err
	}
	for i := range p.Items {
		if err := checkZone(&p.Items[i]); err != nil {
			return p, err
		}
	}
	return p, nil
}
func acmeLabel(name string) bool { return strings.Contains("."+cfName(name)+".", "._acme-challenge.") }
func cfType(t string) bool       { return t == "A" || t == "AAAA" || t == "CNAME" }
func (c *cfSession) view(z CFZone, raw cfRawRecord) (CFRecord, error) {
	r := raw.CFRecord
	if raw.ProxyState != nil {
		r.Proxied = *raw.ProxyState
	}
	r.Name = cfName(r.Name)
	r.Snapshot = ""
	r.ReadOnly = ""
	if !cfID.MatchString(r.ID) || !inZone(r.Name, z.Name) || r.Type == "" || raw.ZoneID != "" && raw.ZoneID != z.ID {
		return CFRecord{}, cfInvalidResponse
	}
	if r.Type == "CNAME" {
		r.Content = cfName(r.Content)
	} else if r.Type == "A" || r.Type == "AAAA" {
		if ip, _, err := normalizeRecordIP(r.Type, r.Content); err == nil {
			r.Content = ip
		}
	}
	switch {
	case acmeLabel(r.Name):
		r.ReadOnly = "ACME 验证或委派"
	case !cfType(r.Type):
		r.ReadOnly = "仅支持修改 A、AAAA、CNAME"
	case raw.Managed || raw.Locked || raw.Meta.Auto || raw.Meta.Managed || raw.Meta.Argo || raw.Meta.Source != "":
		r.ReadOnly = "受管或锁定的记录"
	case raw.ProxyState == nil || r.ModifiedOn == "" || r.TTL < 1 || r.Content == "":
		r.ReadOnly = "记录信息不完整"
	}
	r.Snapshot = cfHash(c.scope, z.ID, z.Name, z.Account.ID, r)
	return r, nil
}
func cfPath(z CFZone) string { return "/" + z.ID + "/dns_records" }
func (c *cfSession) records(ctx context.Context, z CFZone, page int, name string) (CFPage[CFRecord], error) {
	raw, err := cfPage[cfRawRecord](ctx, c, cfPath(z), page, name)
	out := CFPage[CFRecord]{Items: []CFRecord{}, Page: page, TotalPages: raw.TotalPages, total: raw.total}
	if err != nil {
		return out, err
	}
	for _, v := range raw.Items {
		r, err := c.view(z, v)
		if err != nil || name != "" && r.Name != name {
			return out, cfIncompletePage
		}
		out.Items = append(out.Items, r)
	}
	return out, nil
}
func (c *cfSession) record(ctx context.Context, z CFZone, id string) (CFRecord, error) {
	if !cfID.MatchString(id) {
		return CFRecord{}, domain.ErrInvalidInput
	}
	var raw cfRawRecord
	_, err := c.request(ctx, "GET", cfPath(z)+"/"+id, nil, &raw)
	if err != nil {
		return CFRecord{}, err
	}
	if raw.ID != id {
		return CFRecord{}, cfInvalidResponse
	}
	return c.view(z, raw)
}
func (s *Service) CloudflareZones(ctx context.Context, access string, page int) (CFPage[CFZone], error) {
	s.credentialMu.RLock()
	defer s.credentialMu.RUnlock()
	c, err := s.cf(ctx, access)
	if err != nil {
		return CFPage[CFZone]{}, err
	}
	return c.zones(ctx, page)
}
func (s *Service) cfZone(ctx context.Context, access, zone string) (*cfSession, CFZone, error) {
	c, err := s.cf(ctx, access)
	if err != nil {
		return nil, CFZone{}, err
	}
	z, err := c.zone(ctx, zone)
	return c, z, err
}
func (s *Service) CloudflareRecords(ctx context.Context, access, zone string, page int) (CFPage[CFRecord], error) {
	s.credentialMu.RLock()
	defer s.credentialMu.RUnlock()
	c, z, err := s.cfZone(ctx, access, zone)
	if err != nil {
		return CFPage[CFRecord]{}, err
	}
	return c.records(ctx, z, page, "")
}
func (s *Service) CloudflareRecord(ctx context.Context, access, zone, id string) (CFRecord, error) {
	s.credentialMu.RLock()
	defer s.credentialMu.RUnlock()
	c, z, err := s.cfZone(ctx, access, zone)
	if err != nil {
		return CFRecord{}, err
	}
	return c.record(ctx, z, id)
}
