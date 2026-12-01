package cert

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"edgelink/internal/domain"
)

var (
	sshRemotePathRegex = regexp.MustCompile(`^/[a-zA-Z0-9._/@+-]+$`)
)

// CloudflareSSLDeployer uploads or updates Custom SSL certificates on Cloudflare Zones.
type CloudflareSSLDeployer struct{}

func (d *CloudflareSSLDeployer) ID() string { return "cloudflare_ssl" }

func (d *CloudflareSSLDeployer) Validate(_ context.Context, cfg map[string]any) error {
	if stringFromMap(cfg, "api_token") == "" {
		return fmt.Errorf("%w: cloudflare_ssl requires api_token", domain.ErrInvalidInput)
	}
	if err := validateOptionalBaseURL(stringFromMap(cfg, "api_base_url", "endpoint")); err != nil {
		return err
	}
	if bm := stringFromMap(cfg, "bundle_method"); bm != "" {
		switch bm {
		case "ubiquitous", "optimal", "force":
		default:
			return fmt.Errorf("%w: cloudflare_ssl unsupported bundle_method %q", domain.ErrInvalidInput, bm)
		}
	}
	return nil
}

func (d *CloudflareSSLDeployer) Deploy(ctx context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	if err := d.Validate(ctx, meta.Config); err != nil {
		return err
	}
	apiToken := stringFromMap(meta.Config, "api_token")
	zoneID := stringFromMap(meta.Config, "zone_id")
	baseURL := stringFromMap(meta.Config, "api_base_url", "endpoint")

	cf := &cloudflareProvider{
		token:   apiToken,
		zoneID:  zoneID,
		baseURL: baseURL,
		client:  newHTTPClient(),
		recs:    make(map[string]cfRecordRef),
	}

	if zoneID == "" {
		cand := firstNonEmpty(stringFromMap(meta.Config, "hostname", "domain"), firstDomain(meta.Domains))
		cand = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cand)), "*.")
		if cand == "" {
			return fmt.Errorf("%w: cloudflare_ssl requires zone_id or certificate domains", domain.ErrInvalidInput)
		}
		resolved, err := cf.resolveZoneID(ctx, cand)
		if err != nil {
			return err
		}
		zoneID = resolved
	}

	listEndpoint := fmt.Sprintf("%s/zones/%s/custom_certificates", cf.apiBase(), url.PathEscape(zoneID))
	var listResp struct {
		Success bool `json:"success"`
		Result  []struct {
			ID    string   `json:"id"`
			Hosts []string `json:"hosts"`
		} `json:"result"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := cf.doJSON(ctx, http.MethodGet, listEndpoint, nil, &listResp); err != nil {
		return err
	}
	if !listResp.Success {
		return fmt.Errorf("cloudflare_ssl list failed: %+v", listResp.Errors)
	}

	targetHosts := make(map[string]struct{})
	for _, dom := range meta.Domains {
		if norm := strings.ToLower(strings.TrimSpace(dom)); norm != "" {
			targetHosts[norm] = struct{}{}
		}
	}
	if extraHost := strings.ToLower(stringFromMap(meta.Config, "hostname", "domain")); extraHost != "" {
		targetHosts[extraHost] = struct{}{}
	}

	var matchedCertID string
	for _, item := range listResp.Result {
		for _, h := range item.Hosts {
			if _, ok := targetHosts[strings.ToLower(strings.TrimSpace(h))]; ok {
				matchedCertID = item.ID
				break
			}
		}
		if matchedCertID != "" {
			break
		}
	}

	bundleMethod := firstNonEmpty(stringFromMap(meta.Config, "bundle_method"), "ubiquitous")
	bodyMap := map[string]any{
		"certificate":   string(certPEM),
		"private_key":   string(keyPEM),
		"bundle_method": bundleMethod,
	}
	if geoLabel := stringFromMap(meta.Config, "geo_restrictions_label"); geoLabel != "" {
		bodyMap["geo_restrictions"] = map[string]string{"label": geoLabel}
	}
	bodyBytes, _ := json.Marshal(bodyMap)

	method := http.MethodPost
	mutEndpoint := fmt.Sprintf("%s/zones/%s/custom_certificates", cf.apiBase(), url.PathEscape(zoneID))
	if matchedCertID != "" {
		method = http.MethodPatch
		mutEndpoint = fmt.Sprintf("%s/zones/%s/custom_certificates/%s", cf.apiBase(), url.PathEscape(zoneID), url.PathEscape(matchedCertID))
	}

	var mutResp struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := cf.doJSON(ctx, method, mutEndpoint, bodyBytes, &mutResp); err != nil {
		return err
	}
	if !mutResp.Success {
		return fmt.Errorf("cloudflare_ssl deploy failed: %+v", mutResp.Errors)
	}
	return nil
}

// AliyunCDNDeployer deploys SSL certificates to an Aliyun CDN domain via SetCdnDomainSSLCertificate.
type AliyunCDNDeployer struct{}

func (d *AliyunCDNDeployer) ID() string { return "aliyun_cdn" }

func (d *AliyunCDNDeployer) Validate(_ context.Context, cfg map[string]any) error {
	if stringFromMap(cfg, "access_key_id") == "" || stringFromMap(cfg, "access_key_secret") == "" {
		return fmt.Errorf("%w: aliyun_cdn requires access_key_id and access_key_secret", domain.ErrInvalidInput)
	}
	if stringFromMap(cfg, "domain") == "" {
		return fmt.Errorf("%w: aliyun_cdn requires domain", domain.ErrInvalidInput)
	}
	return validateOptionalBaseURL(stringFromMap(cfg, "api_base_url", "endpoint"))
}

func (d *AliyunCDNDeployer) Deploy(ctx context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	if err := d.Validate(ctx, meta.Config); err != nil {
		return err
	}
	endpoint := firstNonEmpty(stringFromMap(meta.Config, "api_base_url", "endpoint"), "https://cdn.aliyuncs.com/")
	certName := firstNonEmpty(stringFromMap(meta.Config, "cert_name"), defaultCloudCertName(meta.CertificateID))

	return CallAliyunRPC(ctx, newHTTPClient(), AliyunRPCRequest{
		Method:          http.MethodPost,
		Endpoint:        endpoint,
		Version:         "2018-05-10",
		AccessKeyID:     stringFromMap(meta.Config, "access_key_id"),
		AccessKeySecret: stringFromMap(meta.Config, "access_key_secret"),
		Params: map[string]string{
			"Action":      "SetCdnDomainSSLCertificate",
			"DomainName":  stringFromMap(meta.Config, "domain"),
			"CertName":    certName,
			"CertType":    "upload",
			"SSLProtocol": "on",
			"SSLPub":      string(certPEM),
			"SSLPri":      string(keyPEM),
		},
	}, nil)
}

// AliyunSLBDeployer uploads a certificate and binds it to an Aliyun SLB HTTPS listener.
type AliyunSLBDeployer struct{}

func (d *AliyunSLBDeployer) ID() string { return "aliyun_slb" }

func (d *AliyunSLBDeployer) Validate(_ context.Context, cfg map[string]any) error {
	if stringFromMap(cfg, "access_key_id") == "" || stringFromMap(cfg, "access_key_secret") == "" {
		return fmt.Errorf("%w: aliyun_slb requires access_key_id and access_key_secret", domain.ErrInvalidInput)
	}
	if stringFromMap(cfg, "region_id") == "" || stringFromMap(cfg, "load_balancer_id") == "" {
		return fmt.Errorf("%w: aliyun_slb requires region_id and load_balancer_id", domain.ErrInvalidInput)
	}
	port, ok, err := intFromMap(cfg, "listener_port")
	if err != nil || !ok || port < 1 || port > 65535 {
		return fmt.Errorf("%w: aliyun_slb requires valid listener_port (1..65535)", domain.ErrInvalidInput)
	}
	return validateOptionalBaseURL(stringFromMap(cfg, "api_base_url", "endpoint"))
}

func (d *AliyunSLBDeployer) Deploy(ctx context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	if err := d.Validate(ctx, meta.Config); err != nil {
		return err
	}
	endpoint := firstNonEmpty(stringFromMap(meta.Config, "api_base_url", "endpoint"), "https://slb.aliyuncs.com/")
	ak := stringFromMap(meta.Config, "access_key_id")
	sk := stringFromMap(meta.Config, "access_key_secret")
	regionID := stringFromMap(meta.Config, "region_id")
	lbID := stringFromMap(meta.Config, "load_balancer_id")
	port, _, _ := intFromMap(meta.Config, "listener_port")
	certName := firstNonEmpty(stringFromMap(meta.Config, "cert_name"), defaultCloudCertName(meta.CertificateID))

	client := newHTTPClient()
	var uploadResp struct {
		ServerCertificateID string `json:"ServerCertificateId"`
	}
	if err := CallAliyunRPC(ctx, client, AliyunRPCRequest{
		Method:          http.MethodPost,
		Endpoint:        endpoint,
		Version:         "2014-05-15",
		AccessKeyID:     ak,
		AccessKeySecret: sk,
		Params: map[string]string{
			"Action":                "UploadServerCertificate",
			"RegionId":              regionID,
			"ServerCertificateName": certName,
			"ServerCertificate":     string(certPEM),
			"PrivateKey":            string(keyPEM),
		},
	}, &uploadResp); err != nil {
		return err
	}
	if strings.TrimSpace(uploadResp.ServerCertificateID) == "" {
		return fmt.Errorf("aliyun_slb UploadServerCertificate returned empty ServerCertificateId")
	}

	return CallAliyunRPC(ctx, client, AliyunRPCRequest{
		Method:          http.MethodPost,
		Endpoint:        endpoint,
		Version:         "2014-05-15",
		AccessKeyID:     ak,
		AccessKeySecret: sk,
		Params: map[string]string{
			"Action":              "SetLoadBalancerHTTPSListenerAttribute",
			"RegionId":            regionID,
			"LoadBalancerId":      lbID,
			"ListenerPort":        strconv.Itoa(port),
			"ServerCertificateId": strings.TrimSpace(uploadResp.ServerCertificateID),
		},
	}, nil)
}

// AliyunESADeployer uploads and configures an SSL certificate on an Aliyun ESA site.
type AliyunESADeployer struct{}

func (d *AliyunESADeployer) ID() string { return "aliyun_esa" }

func (d *AliyunESADeployer) Validate(_ context.Context, cfg map[string]any) error {
	if stringFromMap(cfg, "access_key_id") == "" || stringFromMap(cfg, "access_key_secret") == "" {
		return fmt.Errorf("%w: aliyun_esa requires access_key_id and access_key_secret", domain.ErrInvalidInput)
	}
	if stringFromMap(cfg, "site_id") == "" {
		return fmt.Errorf("%w: aliyun_esa requires site_id", domain.ErrInvalidInput)
	}
	return validateOptionalBaseURL(stringFromMap(cfg, "api_base_url", "endpoint"))
}

func (d *AliyunESADeployer) Deploy(ctx context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	if err := d.Validate(ctx, meta.Config); err != nil {
		return err
	}
	endpoint := firstNonEmpty(stringFromMap(meta.Config, "api_base_url", "endpoint"), "https://esa.cn-hangzhou.aliyuncs.com/")
	certName := firstNonEmpty(stringFromMap(meta.Config, "cert_name"), defaultCloudCertName(meta.CertificateID))
	region := firstNonEmpty(stringFromMap(meta.Config, "region"), "cn-hangzhou")

	params := map[string]string{
		"Action":      "SetCertificate",
		"SiteId":      stringFromMap(meta.Config, "site_id"),
		"Type":        "upload",
		"Name":        certName,
		"Region":      region,
		"Certificate": string(certPEM),
		"PrivateKey":  string(keyPEM),
	}
	if certID := stringFromMap(meta.Config, "cert_id"); certID != "" {
		params["Id"] = certID
	}

	return CallAliyunRPC(ctx, newHTTPClient(), AliyunRPCRequest{
		Method:          http.MethodPost,
		Endpoint:        endpoint,
		Version:         "2024-09-10",
		AccessKeyID:     stringFromMap(meta.Config, "access_key_id"),
		AccessKeySecret: stringFromMap(meta.Config, "access_key_secret"),
		Params:          params,
	}, nil)
}

type tencentTC3ErrorEnvelope struct {
	Response struct {
		CertificateID string `json:"CertificateId"`
		Error         *struct {
			Code    string `json:"Code"`
			Message string `json:"Message"`
		} `json:"Error"`
	} `json:"Response"`
}

func tencentUploadCertificate(ctx context.Context, client *http.Client, endpoint, region, secretID, secretKey, alias string, certPEM, keyPEM []byte) (string, error) {
	var out tencentTC3ErrorEnvelope
	err := CallTencentTC3(ctx, client, TencentTC3Request{
		Endpoint:  endpoint,
		Service:   "ssl",
		Version:   "2019-12-05",
		Action:    "UploadCertificate",
		Region:    region,
		SecretID:  secretID,
		SecretKey: secretKey,
		Body: map[string]any{
			"CertificatePublicKey":  string(certPEM),
			"CertificatePrivateKey": string(keyPEM),
			"CertificateType":       "SVR",
			"Alias":                 alias,
		},
	}, &out)
	if err != nil {
		return "", err
	}
	if out.Response.Error != nil {
		return "", fmt.Errorf("tencent ssl %s: %s", out.Response.Error.Code, out.Response.Error.Message)
	}
	if strings.TrimSpace(out.Response.CertificateID) == "" {
		return "", fmt.Errorf("tencent ssl UploadCertificate returned empty CertificateId")
	}
	return strings.TrimSpace(out.Response.CertificateID), nil
}

// TencentCDNDeployer uploads a certificate to TencentCloud SSL and binds it to a CDN domain.
type TencentCDNDeployer struct{}

func (d *TencentCDNDeployer) ID() string { return "tencent_cdn" }

func (d *TencentCDNDeployer) Validate(_ context.Context, cfg map[string]any) error {
	if stringFromMap(cfg, "secret_id") == "" || stringFromMap(cfg, "secret_key") == "" {
		return fmt.Errorf("%w: tencent_cdn requires secret_id and secret_key", domain.ErrInvalidInput)
	}
	if stringFromMap(cfg, "domain") == "" {
		return fmt.Errorf("%w: tencent_cdn requires domain", domain.ErrInvalidInput)
	}
	for _, key := range []string{"api_base_url", "endpoint", "ssl_endpoint", "cdn_endpoint"} {
		if err := validateOptionalBaseURL(stringFromMap(cfg, key)); err != nil {
			return err
		}
	}
	return nil
}

func (d *TencentCDNDeployer) Deploy(ctx context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	if err := d.Validate(ctx, meta.Config); err != nil {
		return err
	}
	secretID := stringFromMap(meta.Config, "secret_id")
	secretKey := stringFromMap(meta.Config, "secret_key")
	domainName := stringFromMap(meta.Config, "domain")
	alias := firstNonEmpty(stringFromMap(meta.Config, "alias"), defaultCloudCertName(meta.CertificateID))

	baseOverride := stringFromMap(meta.Config, "api_base_url", "endpoint")
	sslEndpoint := firstNonEmpty(stringFromMap(meta.Config, "ssl_endpoint"), baseOverride, "https://ssl.tencentcloudapi.com")
	cdnEndpoint := firstNonEmpty(stringFromMap(meta.Config, "cdn_endpoint"), baseOverride, "https://cdn.tencentcloudapi.com")

	client := newHTTPClient()
	certID, err := tencentUploadCertificate(ctx, client, sslEndpoint, "", secretID, secretKey, alias, certPEM, keyPEM)
	if err != nil {
		return err
	}

	var out tencentTC3ErrorEnvelope
	if err := CallTencentTC3(ctx, client, TencentTC3Request{
		Endpoint:  cdnEndpoint,
		Service:   "cdn",
		Version:   "2018-06-06",
		Action:    "UpdateDomainConfig",
		SecretID:  secretID,
		SecretKey: secretKey,
		Body: map[string]any{
			"Domain": domainName,
			"Https": map[string]any{
				"Switch": "on",
				"CertInfo": map[string]any{
					"CertId": certID,
				},
			},
		},
	}, &out); err != nil {
		return err
	}
	if out.Response.Error != nil {
		return fmt.Errorf("tencent cdn %s: %s", out.Response.Error.Code, out.Response.Error.Message)
	}
	return nil
}

// TencentCLBDeployer uploads a certificate to TencentCloud SSL and binds it to a CLB listener.
type TencentCLBDeployer struct{}

func (d *TencentCLBDeployer) ID() string { return "tencent_clb" }

func (d *TencentCLBDeployer) Validate(_ context.Context, cfg map[string]any) error {
	if stringFromMap(cfg, "secret_id") == "" || stringFromMap(cfg, "secret_key") == "" {
		return fmt.Errorf("%w: tencent_clb requires secret_id and secret_key", domain.ErrInvalidInput)
	}
	if stringFromMap(cfg, "region") == "" || stringFromMap(cfg, "load_balancer_id") == "" || stringFromMap(cfg, "listener_id") == "" {
		return fmt.Errorf("%w: tencent_clb requires region, load_balancer_id, and listener_id", domain.ErrInvalidInput)
	}
	for _, key := range []string{"api_base_url", "endpoint", "ssl_endpoint", "clb_endpoint"} {
		if err := validateOptionalBaseURL(stringFromMap(cfg, key)); err != nil {
			return err
		}
	}
	return nil
}

func (d *TencentCLBDeployer) Deploy(ctx context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	if err := d.Validate(ctx, meta.Config); err != nil {
		return err
	}
	secretID := stringFromMap(meta.Config, "secret_id")
	secretKey := stringFromMap(meta.Config, "secret_key")
	region := stringFromMap(meta.Config, "region")
	lbID := stringFromMap(meta.Config, "load_balancer_id")
	listenerID := stringFromMap(meta.Config, "listener_id")
	alias := firstNonEmpty(stringFromMap(meta.Config, "alias"), defaultCloudCertName(meta.CertificateID))

	baseOverride := stringFromMap(meta.Config, "api_base_url", "endpoint")
	sslEndpoint := firstNonEmpty(stringFromMap(meta.Config, "ssl_endpoint"), baseOverride, "https://ssl.tencentcloudapi.com")
	clbEndpoint := firstNonEmpty(stringFromMap(meta.Config, "clb_endpoint"), baseOverride, "https://clb.tencentcloudapi.com")

	client := newHTTPClient()
	certID, err := tencentUploadCertificate(ctx, client, sslEndpoint, region, secretID, secretKey, alias, certPEM, keyPEM)
	if err != nil {
		return err
	}

	var out tencentTC3ErrorEnvelope
	if err := CallTencentTC3(ctx, client, TencentTC3Request{
		Endpoint:  clbEndpoint,
		Service:   "clb",
		Version:   "2018-03-17",
		Action:    "ModifyListener",
		Region:    region,
		SecretID:  secretID,
		SecretKey: secretKey,
		Body: map[string]any{
			"LoadBalancerId": lbID,
			"ListenerId":     listenerID,
			"Certificate": map[string]any{
				"SSLMode": "UNIDIRECTIONAL",
				"CertId":  certID,
			},
		},
	}, &out); err != nil {
		return err
	}
	if out.Response.Error != nil {
		return fmt.Errorf("tencent clb %s: %s", out.Response.Error.Code, out.Response.Error.Message)
	}
	return nil
}

// SSHDeployer deploys certificates atomically to a remote host over SSH with strict host-key verification.
type SSHDeployer struct{}

func (d *SSHDeployer) ID() string { return "ssh" }

func (d *SSHDeployer) Validate(_ context.Context, cfg map[string]any) error {
	certPath := stringFromMap(cfg, "target_path_cert")
	keyPath := stringFromMap(cfg, "target_path_key")
	if err := validateRemoteCertPath(certPath); err != nil {
		return fmt.Errorf("%w: target_path_cert: %v", domain.ErrInvalidInput, err)
	}
	if err := validateRemoteCertPath(keyPath); err != nil {
		return fmt.Errorf("%w: target_path_key: %v", domain.ErrInvalidInput, err)
	}

	host := stringFromMap(cfg, "host")
	if host == "" || hasWhitespaceOrControl(host) {
		return fmt.Errorf("%w: ssh requires valid host", domain.ErrInvalidInput)
	}
	username := stringFromMap(cfg, "username")
	if username == "" || hasWhitespaceOrControl(username) {
		return fmt.Errorf("%w: ssh requires valid username", domain.ErrInvalidInput)
	}
	if stringFromMap(cfg, "private_key") == "" && stringFromMap(cfg, "password") == "" {
		return fmt.Errorf("%w: ssh requires private_key or password", domain.ErrInvalidInput)
	}
	if port, ok, err := intFromMap(cfg, "port"); err != nil {
		return fmt.Errorf("%w: invalid ssh port: %v", domain.ErrInvalidInput, err)
	} else if ok && (port < 1 || port > 65535) {
		return fmt.Errorf("%w: ssh port must be between 1 and 65535", domain.ErrInvalidInput)
	}

	skipHostKey, _ := boolFromMap(cfg, "insecure_skip_host_key")
	if !skipHostKey && stringFromMap(cfg, "host_key_fingerprint") == "" {
		return fmt.Errorf("%w: ssh deployer requires host_key_fingerprint unless insecure_skip_host_key is true", domain.ErrInvalidInput)
	}

	if postCmd, ok := cfg["post_command"].(string); ok && strings.ContainsAny(postCmd, "\x00\r\n") {
		return fmt.Errorf("%w: ssh post_command cannot contain newlines or NUL bytes", domain.ErrInvalidInput)
	}
	return nil
}

func (d *SSHDeployer) Deploy(ctx context.Context, certPEM, keyPEM []byte, meta domain.DeployMeta) error {
	cfg := make(map[string]any, len(meta.Config)+2)
	for k, v := range meta.Config {
		cfg[k] = v
	}
	certPath := firstNonEmpty(meta.TargetPathCert, stringFromMap(cfg, "target_path_cert"))
	keyPath := firstNonEmpty(meta.TargetPathKey, stringFromMap(cfg, "target_path_key"))
	cfg["target_path_cert"] = certPath
	cfg["target_path_key"] = keyPath

	if err := d.Validate(ctx, cfg); err != nil {
		return err
	}

	host := stringFromMap(cfg, "host")
	username := stringFromMap(cfg, "username")
	port := 22
	if p, ok, _ := intFromMap(cfg, "port"); ok && p > 0 {
		port = p
	}

	var authMethods []ssh.AuthMethod
	if privKey := stringFromMap(cfg, "private_key"); privKey != "" {
		passphrase := stringFromMap(cfg, "passphrase")
		var signer ssh.Signer
		var err error
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privKey), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(privKey))
		}
		if err != nil {
			return fmt.Errorf("%w: invalid ssh private_key: %v", domain.ErrInvalidInput, err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if password := stringFromMap(cfg, "password"); password != "" {
		authMethods = append(authMethods, ssh.Password(password))
	}

	skipHostKey, _ := boolFromMap(cfg, "insecure_skip_host_key")
	expectedFP := stringFromMap(cfg, "host_key_fingerprint")
	var hostKeyCallback ssh.HostKeyCallback
	if skipHostKey {
		hostKeyCallback = ssh.InsecureIgnoreHostKey()
	} else {
		hostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			actualFP := ssh.FingerprintSHA256(key)
			if subtle.ConstantTimeCompare([]byte(actualFP), []byte(expectedFP)) != 1 {
				return fmt.Errorf("ssh host key fingerprint mismatch: got %s, want %s", actualFP, expectedFP)
			}
			return nil
		}
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: 15 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("ssh dial %s: %w", addr, err)
	}

	sshCfg := &ssh.ClientConfig{
		User:            username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         15 * time.Second,
	}
	conn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	client := ssh.NewClient(conn, chans, reqs)
	defer client.Close()

	if err := uploadFileViaSSH(ctx, client, certPath, certPEM, "022", "0644"); err != nil {
		return fmt.Errorf("ssh upload cert: %w", err)
	}
	if err := uploadFileViaSSH(ctx, client, keyPath, keyPEM, "077", "0600"); err != nil {
		return fmt.Errorf("ssh upload key: %w", err)
	}

	if postCmd := stringFromMap(cfg, "post_command"); postCmd != "" {
		cmdCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := runSSHExec(cmdCtx, client, postCmd, nil); err != nil {
			return fmt.Errorf("ssh post_command: %w", err)
		}
	}
	return nil
}

func uploadFileViaSSH(ctx context.Context, client *ssh.Client, remotePath string, content []byte, umaskStr, modeStr string) error {
	dir := path.Dir(remotePath)
	tmpPath := fmt.Sprintf("%s.edgelink.tmp.%d", remotePath, time.Now().UnixNano())
	cmd := fmt.Sprintf(
		"mkdir -p %s && (umask %s && cat > %s && chmod %s %s && mv -f %s %s) || { rc=$?; rm -f %s; exit $rc; }",
		shellQuote(dir),
		umaskStr,
		shellQuote(tmpPath),
		modeStr,
		shellQuote(tmpPath),
		shellQuote(tmpPath),
		shellQuote(remotePath),
		shellQuote(tmpPath),
	)
	return runSSHExec(ctx, client, cmd, content)
}

func runSSHExec(ctx context.Context, client *ssh.Client, cmd string, stdinData []byte) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	if stdinData != nil {
		sess.Stdin = strings.NewReader(string(stdinData))
	}

	done := make(chan error, 1)
	go func() {
		out, runErr := sess.CombinedOutput(cmd)
		if runErr != nil {
			msg := strings.TrimSpace(string(out))
			if msg != "" {
				done <- fmt.Errorf("%w: %s", runErr, msg)
				return
			}
		}
		done <- runErr
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = sess.Close()
		return ctx.Err()
	}
}

func validateRemoteCertPath(p string) error {
	if p == "" {
		return fmt.Errorf("path is required")
	}
	if len(p) > 512 {
		return fmt.Errorf("path exceeds 512 characters")
	}
	if !strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return fmt.Errorf("path must be an absolute non-directory POSIX path")
	}
	if !sshRemotePathRegex.MatchString(p) {
		return fmt.Errorf("path contains disallowed characters")
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("path contains invalid segment %q", seg)
		}
	}
	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func validateOptionalBaseURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: invalid api_base_url %q", domain.ErrInvalidInput, raw)
	}
	return nil
}

func boolFromMap(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return false, false
	}
	switch v := raw.(type) {
	case bool:
		return v, true
	case string:
		trimmed := strings.ToLower(strings.TrimSpace(v))
		if trimmed == "true" {
			return true, true
		}
		if trimmed == "false" {
			return false, true
		}
	}
	return false, false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func firstDomain(domains []string) string {
	for _, d := range domains {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func defaultCloudCertName(certID string) string {
	id := strings.TrimSpace(certID)
	if len(id) > 12 {
		id = id[:12]
	}
	if id == "" {
		id = "cert"
	}
	return fmt.Sprintf("edgelink-%s-%d", id, time.Now().UTC().Unix())
}
