package cert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"edgelink/internal/domain"
)

// DeployProviderField describes a single UI/configuration field for a certificate DeployProvider.
type DeployProviderField struct {
	Key          string   `json:"key"`
	Label        string   `json:"label"`
	Type         string   `json:"type"`
	Required     bool     `json:"required"`
	Target       string   `json:"target"` // "top_level" | "config"
	Placeholder  string   `json:"placeholder,omitempty"`
	Description  string   `json:"description,omitempty"`
	DefaultValue any      `json:"default_value,omitempty"`
	Options      []string `json:"options,omitempty"`
}

// DeployProviderInfo describes a supported certificate deployment provider and its dynamic UI schema.
type DeployProviderInfo struct {
	ID                     string                `json:"id"`
	Label                  string                `json:"label"`
	Description            string                `json:"description"`
	Category               string                `json:"category"` // "cluster" | "cloud" | "host" | "webhook"
	CredentialProviderType string                `json:"credential_provider_type,omitempty"`
	RequiresCredential     bool                  `json:"requires_credential"`
	SupportsTargetPaths    bool                  `json:"supports_target_paths"`
	RequiresTargetPaths    bool                  `json:"requires_target_paths"`
	Fields                 []DeployProviderField `json:"fields"`
}

// SupportedDeployProviders returns metadata and dynamic form schemas for all 10 built-in DeployProviders.
func SupportedDeployProviders() []DeployProviderInfo {
	return []DeployProviderInfo{
		{
			ID:                  "edge_machine",
			Label:               "边缘服务器同步",
			Description:         "通过中心节点 DesiredState 同步证书到指定边缘服务器本地目录，并自动触发重载。",
			Category:            "cluster",
			RequiresCredential:  false,
			SupportsTargetPaths: true,
			RequiresTargetPaths: false,
			Fields: []DeployProviderField{
				{
					Key:         "target_machine_id",
					Label:       "目标边缘服务器",
					Type:        "machine_select",
					Required:    true,
					Target:      "top_level",
					Description: "选择接收证书的边缘服务器。",
				},
				{
					Key:         "target_path_cert",
					Label:       "证书文件路径",
					Type:        "text",
					Required:    false,
					Target:      "top_level",
					Placeholder: "/etc/edgelink/certs/<id>/fullchain.pem",
					Description: "留空则使用默认受管路径。",
				},
				{
					Key:         "target_path_key",
					Label:       "私钥文件路径",
					Type:        "text",
					Required:    false,
					Target:      "top_level",
					Placeholder: "/etc/edgelink/certs/<id>/privkey.pem",
					Description: "留空则使用默认受管路径。",
				},
			},
		},
		{
			ID:                     "cloudflare_ssl",
			Label:                  "Cloudflare SSL (自定义证书)",
			Description:            "通过 Cloudflare API v4 上传或更新 Zone 的 Custom SSL 证书。",
			Category:               "cloud",
			CredentialProviderType: "cloudflare",
			RequiresCredential:     true,
			SupportsTargetPaths:    false,
			RequiresTargetPaths:    false,
			Fields: []DeployProviderField{
				{
					Key:         "zone_id",
					Label:       "Zone ID",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "留空则从凭据或证书域名自动解析",
					Description: "可选覆盖 Cloudflare 域名 Zone ID。",
				},
				{
					Key:          "bundle_method",
					Label:        "证书链打包策略",
					Type:         "select",
					Required:     false,
					Target:       "config",
					DefaultValue: "ubiquitous",
					Options:      []string{"ubiquitous", "optimal", "force"},
					Description:  "Cloudflare Custom SSL bundle_method。",
				},
				{
					Key:         "geo_restrictions_label",
					Label:       "区域限制标签",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "us / eu / highest_security (可选)",
					Description: "可选 Cloudflare Keyless/Geo 限制区域标签。",
				},
			},
		},
		{
			ID:                     "aliyun_cdn",
			Label:                  "阿里云 CDN",
			Description:            "调用阿里云 CDN SetCdnDomainSSLCertificate 推送并启用 HTTPS 证书。",
			Category:               "cloud",
			CredentialProviderType: "alidns",
			RequiresCredential:     true,
			SupportsTargetPaths:    false,
			RequiresTargetPaths:    false,
			Fields: []DeployProviderField{
				{
					Key:         "domain",
					Label:       "加速域名",
					Type:        "text",
					Required:    true,
					Target:      "config",
					Placeholder: "cdn.example.com",
					Description: "需要更新证书的阿里云 CDN 加速域名。",
				},
				{
					Key:         "cert_name",
					Label:       "证书名称",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "留空自动生成",
					Description: "阿里云侧显示的证书名称。",
				},
			},
		},
		{
			ID:                     "aliyun_slb",
			Label:                  "阿里云 SLB / CLB",
			Description:            "上传服务器证书到阿里云 SLB 并绑定到指定 HTTPS 监听端口。",
			Category:               "cloud",
			CredentialProviderType: "alidns",
			RequiresCredential:     true,
			SupportsTargetPaths:    false,
			RequiresTargetPaths:    false,
			Fields: []DeployProviderField{
				{
					Key:         "region_id",
					Label:       "地域 ID (RegionId)",
					Type:        "text",
					Required:    true,
					Target:      "config",
					Placeholder: "cn-hangzhou",
				},
				{
					Key:         "load_balancer_id",
					Label:       "负载均衡实例 ID",
					Type:        "text",
					Required:    true,
					Target:      "config",
					Placeholder: "lb-bp1xxxxxxxx",
				},
				{
					Key:          "listener_port",
					Label:        "HTTPS 监听端口",
					Type:         "number",
					Required:     true,
					Target:       "config",
					DefaultValue: 443,
					Placeholder:  "443",
				},
				{
					Key:         "cert_name",
					Label:       "证书名称",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "留空自动生成",
				},
			},
		},
		{
			ID:                     "aliyun_esa",
			Label:                  "阿里云 ESA (边缘安全加速)",
			Description:            "调用阿里云 ESA SetCertificate 上传并绑定站点边缘证书。",
			Category:               "cloud",
			CredentialProviderType: "alidns",
			RequiresCredential:     true,
			SupportsTargetPaths:    false,
			RequiresTargetPaths:    false,
			Fields: []DeployProviderField{
				{
					Key:         "site_id",
					Label:       "站点 ID (SiteId)",
					Type:        "text",
					Required:    true,
					Target:      "config",
					Placeholder: "1234567890",
				},
				{
					Key:         "cert_id",
					Label:       "已有证书 ID",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "可选，更新已有 ESA 证书时填写",
				},
				{
					Key:         "cert_name",
					Label:       "证书名称",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "留空自动生成",
				},
				{
					Key:          "region",
					Label:        "服务区域",
					Type:         "text",
					Required:     false,
					Target:       "config",
					DefaultValue: "cn-hangzhou",
					Placeholder:  "cn-hangzhou",
				},
			},
		},
		{
			ID:                     "tencent_cdn",
			Label:                  "腾讯云 CDN",
			Description:            "上传证书至腾讯云 SSL 并更新指定 CDN 域名 HTTPS 证书配置。",
			Category:               "cloud",
			CredentialProviderType: "dnspod",
			RequiresCredential:     true,
			SupportsTargetPaths:    false,
			RequiresTargetPaths:    false,
			Fields: []DeployProviderField{
				{
					Key:         "domain",
					Label:       "CDN 域名",
					Type:        "text",
					Required:    true,
					Target:      "config",
					Placeholder: "cdn.example.com",
				},
				{
					Key:         "alias",
					Label:       "证书备注名",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "留空自动生成",
				},
			},
		},
		{
			ID:                     "tencent_clb",
			Label:                  "腾讯云 CLB",
			Description:            "上传证书至腾讯云 SSL 并更新 CLB 监听器证书。",
			Category:               "cloud",
			CredentialProviderType: "dnspod",
			RequiresCredential:     true,
			SupportsTargetPaths:    false,
			RequiresTargetPaths:    false,
			Fields: []DeployProviderField{
				{
					Key:         "region",
					Label:       "地域 (Region)",
					Type:        "text",
					Required:    true,
					Target:      "config",
					Placeholder: "ap-guangzhou",
				},
				{
					Key:         "load_balancer_id",
					Label:       "CLB 实例 ID",
					Type:        "text",
					Required:    true,
					Target:      "config",
					Placeholder: "lb-xxxxxxxx",
				},
				{
					Key:         "listener_id",
					Label:       "HTTPS 监听器 ID",
					Type:        "text",
					Required:    true,
					Target:      "config",
					Placeholder: "lbl-xxxxxxxx",
				},
				{
					Key:         "alias",
					Label:       "证书备注名",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "留空自动生成",
				},
			},
		},
		{
			ID:                     "ssh",
			Label:                  "通用 SSH 远程主机",
			Description:            "通过 SSH 原子写入证书/私钥文件到任意远程 Linux 主机，并可选执行服务重载命令。",
			Category:               "host",
			CredentialProviderType: "ssh",
			RequiresCredential:     true,
			SupportsTargetPaths:    true,
			RequiresTargetPaths:    true,
			Fields: []DeployProviderField{
				{
					Key:         "target_path_cert",
					Label:       "远程证书路径",
					Type:        "text",
					Required:    true,
					Target:      "top_level",
					Placeholder: "/etc/nginx/ssl/fullchain.pem",
				},
				{
					Key:         "target_path_key",
					Label:       "远程私钥路径",
					Type:        "text",
					Required:    true,
					Target:      "top_level",
					Placeholder: "/etc/nginx/ssl/privkey.pem",
				},
				{
					Key:         "host_key_fingerprint",
					Label:       "主机公钥指纹 (SHA256)",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "SHA256:...",
					Description: "强安全校验：若凭据未填写且未开启跳过校验，则必须提供。",
				},
				{
					Key:          "insecure_skip_host_key",
					Label:        "跳过主机指纹校验 (不推荐)",
					Type:         "boolean",
					Required:     false,
					Target:       "config",
					DefaultValue: false,
					Description:  "仅在受控内网测试环境使用，生产环境请配置 SHA256 指纹。",
				},
				{
					Key:         "post_command",
					Label:       "部署后执行命令",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "nginx -t && systemctl reload nginx",
					Description: "证书写入成功后在远程主机执行的命令（超时 30 秒）。",
				},
			},
		},
		{
			ID:                     "webhook",
			Label:                  "增强 HTTP Webhook",
			Description:            "将证书与私钥 JSON 推送到自定义 HTTP(S) 端点，支持 HMAC-SHA256 签名与自定义请求头。",
			Category:               "webhook",
			CredentialProviderType: "webhook",
			RequiresCredential:     false,
			SupportsTargetPaths:    false,
			RequiresTargetPaths:    false,
			Fields: []DeployProviderField{
				{
					Key:         "url",
					Label:       "Webhook URL",
					Type:        "text",
					Required:    false,
					Target:      "config",
					Placeholder: "https://hooks.example.com/cert",
					Description: "若已选择 Webhook 凭据可留空以沿用凭据 URL。",
				},
				{
					Key:         "hmac_secret",
					Label:       "HMAC 签名密钥",
					Type:        "password",
					Required:    false,
					Target:      "config",
					Placeholder: "用于生成 X-EdgeLink-Signature: sha256=...",
				},
				{
					Key:         "bearer_token",
					Label:       "Bearer Token",
					Type:        "password",
					Required:    false,
					Target:      "config",
					Placeholder: "可选 Authorization Bearer 令牌",
				},
				{
					Key:         "headers",
					Label:       "自定义请求头",
					Type:        "key_value",
					Required:    false,
					Target:      "config",
					Description: "附加 HTTP 请求头键值对。",
				},
				{
					Key:          "timeout_sec",
					Label:        "请求超时 (秒)",
					Type:         "number",
					Required:     false,
					Target:       "config",
					DefaultValue: 15,
					Description:  "范围 3–60 秒，默认 15 秒。",
				},
			},
		},
		{
			ID:                  "local_file",
			Label:               "中心服务器本地文件",
			Description:         "将证书和私钥原子写入中心服务器本机文件系统（0644/0600）。",
			Category:            "host",
			RequiresCredential:  false,
			SupportsTargetPaths: true,
			RequiresTargetPaths: true,
			Fields: []DeployProviderField{
				{
					Key:         "target_path_cert",
					Label:       "本地证书路径",
					Type:        "text",
					Required:    true,
					Target:      "top_level",
					Placeholder: "/etc/ssl/edgelink/fullchain.pem",
				},
				{
					Key:         "target_path_key",
					Label:       "本地私钥路径",
					Type:        "text",
					Required:    true,
					Target:      "top_level",
					Placeholder: "/etc/ssl/edgelink/privkey.pem",
				},
			},
		},
	}
}

// Registry manages registered certificate DeployProvider plugins.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]domain.DeployProvider
}

// NewRegistry initializes a DeployProvider registry with optional providers.
func NewRegistry(initial ...domain.DeployProvider) *Registry {
	r := &Registry{
		providers: make(map[string]domain.DeployProvider),
	}
	for _, p := range initial {
		if p != nil && p.ID() != "" {
			r.providers[p.ID()] = p
		}
	}
	return r
}

// Register adds or replaces a DeployProvider by its ID.
func (r *Registry) Register(p domain.DeployProvider) {
	if p == nil || strings.TrimSpace(p.ID()) == "" {
		return
	}
	r.mu.Lock()
	r.providers[strings.ToLower(strings.TrimSpace(p.ID()))] = p
	r.mu.Unlock()
}

// Get retrieves a registered DeployProvider by ID.
func (r *Registry) Get(id string) (domain.DeployProvider, bool) {
	r.mu.RLock()
	p, ok := r.providers[strings.ToLower(strings.TrimSpace(id))]
	r.mu.RUnlock()
	return p, ok
}

// ListIDs returns sorted registered DeployProvider IDs.
func (r *Registry) ListIDs() []string {
	r.mu.RLock()
	ids := make([]string, 0, len(r.providers))
	for id := range r.providers {
		ids = append(ids, id)
	}
	r.mu.RUnlock()
	sort.Strings(ids)
	return ids
}

// EdgeMachineDeployer pushes updated certificates to an EdgeLink edge node via DesiredState sync.
type EdgeMachineDeployer struct {
	store  domain.Store
	notify func(ctx context.Context, machineID string) error
}

func (d *EdgeMachineDeployer) ID() string { return "edge_machine" }

func (d *EdgeMachineDeployer) Validate(_ context.Context, cfg map[string]any) error {
	mid, _ := cfg["target_machine_id"].(string)
	if strings.TrimSpace(mid) == "" {
		return fmt.Errorf("%w: edge_machine deployer requires target_machine_id", domain.ErrInvalidInput)
	}
	return nil
}

func (d *EdgeMachineDeployer) Deploy(ctx context.Context, _, _ []byte, meta domain.DeployMeta) error {
	mid := strings.TrimSpace(meta.TargetMachineID)
	if mid == "" {
		if v, ok := meta.Config["target_machine_id"].(string); ok {
			mid = strings.TrimSpace(v)
		}
	}
	if mid == "" {
		return fmt.Errorf("%w: target_machine_id is required", domain.ErrInvalidInput)
	}
	if _, err := d.store.BumpMachineDesiredVersion(ctx, mid); err != nil {
		return err
	}
	if d.notify != nil {
		return d.notify(ctx, mid)
	}
	return nil
}

// WebhookDeployer POSTs certificate/key PEM bundles to an external HTTP webhook target.
type WebhookDeployer struct {
	client *http.Client
}

func (d *WebhookDeployer) ID() string { return "webhook" }

func (d *WebhookDeployer) Validate(_ context.Context, cfg map[string]any) error {
	if _, err := parseWebhookURL(cfg); err != nil {
		return err
	}
	if _, err := parseWebhookTimeoutSec(cfg); err != nil {
		return err
	}
	if _, err := parseWebhookHeaders(cfg); err != nil {
		return err
	}
	return nil
}

func (d *WebhookDeployer) Deploy(ctx context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	rawURL, err := parseWebhookURL(meta.Config)
	if err != nil {
		return err
	}
	timeoutSec, err := parseWebhookTimeoutSec(meta.Config)
	if err != nil {
		return err
	}
	headers, err := parseWebhookHeaders(meta.Config)
	if err != nil {
		return err
	}
	bearer := stringFromMap(meta.Config, "bearer_token")
	hmacSecret := stringFromMap(meta.Config, "hmac_secret")

	payload, _ := json.Marshal(map[string]any{
		"certificate_id":   meta.CertificateID,
		"domains":          meta.Domains,
		"cert_pem":         string(certPEM),
		"key_pem":          string(keyPEM),
		"target_path_cert": meta.TargetPathCert,
		"target_path_key":  meta.TargetPathKey,
		"deployed_at":      time.Now().UTC().Format(time.RFC3339),
	})

	baseClient := d.client
	if baseClient == nil {
		baseClient = newHTTPClient()
	}
	clientCopy := *baseClient
	clientCopy.Timeout = time.Duration(timeoutSec) * time.Second

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if hmacSecret != "" {
		mac := hmac.New(sha256.New, []byte(hmacSecret))
		_, _ = mac.Write(payload)
		req.Header.Set("X-EdgeLink-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := clientCopy.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("webhook deploy HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func parseWebhookURL(cfg map[string]any) (string, error) {
	rawURL := stringFromMap(cfg, "url", "webhook_url")
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%w: webhook deployer requires valid http(s) url", domain.ErrInvalidInput)
	}
	return rawURL, nil
}

func parseWebhookTimeoutSec(cfg map[string]any) (int, error) {
	if cfg == nil {
		return 15, nil
	}
	raw, exists := cfg["timeout_sec"]
	if !exists || raw == nil {
		return 15, nil
	}
	if s, ok := raw.(string); ok && strings.TrimSpace(s) == "" {
		return 15, nil
	}
	sec, ok, err := intFromMap(cfg, "timeout_sec")
	if err != nil {
		return 0, fmt.Errorf("%w: invalid webhook timeout_sec: %v", domain.ErrInvalidInput, err)
	}
	if !ok || sec == 0 {
		return 15, nil
	}
	if sec < 3 || sec > 60 {
		return 0, fmt.Errorf("%w: webhook timeout_sec must be between 3 and 60", domain.ErrInvalidInput)
	}
	return sec, nil
}

func parseWebhookHeaders(cfg map[string]any) (map[string]string, error) {
	if cfg == nil {
		return nil, nil
	}
	raw, exists := cfg["headers"]
	if !exists || raw == nil {
		return nil, nil
	}
	out := make(map[string]string)
	switch typed := raw.(type) {
	case map[string]string:
		for k, v := range typed {
			if err := validateHeaderPair(k, v); err != nil {
				return nil, err
			}
			out[strings.TrimSpace(k)] = v
		}
	case map[string]any:
		for k, v := range typed {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("%w: webhook header %q value must be string", domain.ErrInvalidInput, k)
			}
			if err := validateHeaderPair(k, s); err != nil {
				return nil, err
			}
			out[strings.TrimSpace(k)] = s
		}
	default:
		return nil, fmt.Errorf("%w: webhook headers must be a JSON object of string values", domain.ErrInvalidInput)
	}
	return out, nil
}

func validateHeaderPair(k, v string) error {
	if strings.TrimSpace(k) == "" {
		return fmt.Errorf("%w: webhook header name cannot be empty", domain.ErrInvalidInput)
	}
	if strings.ContainsAny(k, "\r\n\x00:") || strings.ContainsAny(v, "\r\n\x00") {
		return fmt.Errorf("%w: webhook header contains forbidden control characters", domain.ErrInvalidInput)
	}
	return nil
}

func stringFromMap(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, k := range keys {
		if raw, ok := m[k]; ok && raw != nil {
			if s, ok := raw.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func intFromMap(m map[string]any, key string) (int, bool, error) {
	if m == nil {
		return 0, false, nil
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return 0, false, nil
	}
	switch v := raw.(type) {
	case int:
		return v, true, nil
	case int64:
		return int(v), true, nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v != math.Trunc(v) {
			return 0, false, fmt.Errorf("expected integer")
		}
		return int(v), true, nil
	case json.Number:
		n, err := strconv.Atoi(v.String())
		if err != nil {
			return 0, false, err
		}
		return n, true, nil
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return 0, false, nil
		}
		n, err := strconv.Atoi(trimmed)
		if err != nil {
			return 0, false, err
		}
		return n, true, nil
	default:
		return 0, false, fmt.Errorf("unexpected type %T", raw)
	}
}

// LocalFileDeployer writes cert/key PEM files atomically on the center node host filesystem.
type LocalFileDeployer struct{}

func (d *LocalFileDeployer) ID() string { return "local_file" }

func (d *LocalFileDeployer) Validate(_ context.Context, cfg map[string]any) error {
	certPath, _ := cfg["target_path_cert"].(string)
	keyPath, _ := cfg["target_path_key"].(string)
	if strings.TrimSpace(certPath) == "" || strings.TrimSpace(keyPath) == "" {
		return fmt.Errorf("%w: local_file deployer requires target_path_cert and target_path_key", domain.ErrInvalidInput)
	}
	return nil
}

func (d *LocalFileDeployer) Deploy(_ context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	if strings.TrimSpace(meta.TargetPathCert) == "" || strings.TrimSpace(meta.TargetPathKey) == "" {
		return fmt.Errorf("%w: target_path_cert and target_path_key are required", domain.ErrInvalidInput)
	}
	if err := writeAtomicPEM(meta.TargetPathCert, certPEM, 0o644); err != nil {
		return err
	}
	return writeAtomicPEM(meta.TargetPathKey, keyPEM, 0o600)
}

func writeAtomicPEM(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("local_file mkdir %s: %w", dir, err)
	}
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	tmpPath := fmt.Sprintf("%s.tmp.%x", targetPath, suffix)
	if err := os.WriteFile(tmpPath, data, perm); err != nil {
		return fmt.Errorf("local_file write %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		if runtime.GOOS == "windows" {
			_ = os.Remove(targetPath)
			if retryErr := os.Rename(tmpPath, targetPath); retryErr == nil {
				return nil
			}
		}
		_ = os.Remove(tmpPath)
		return fmt.Errorf("local_file rename %s -> %s: %w", tmpPath, targetPath, err)
	}
	return nil
}
