package cert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/entitlement"
)

const (
	defaultRenewWindow = 30 * 24 * time.Hour
	defaultCertBaseDir = "/etc/edgelink/certs"
)

// DefaultCertPaths returns the canonical edge filesystem paths for certificate certID.
func DefaultCertPaths(certID string) (certPath, keyPath string) {
	safeID := strings.TrimSpace(certID)
	dir := path.Join(defaultCertBaseDir, safeID)
	return path.Join(dir, "fullchain.pem"), path.Join(dir, "privkey.pem")
}

// Service manages DNS credentials, ACME/self-signed/manual TLS certificates,
// automatic renewal, and least-privilege edge + external distribution.
type Service struct {
	store        domain.Store
	masterKey    []byte
	issuer       Issuer
	registry     *Registry
	logger       *log.Logger
	credentialMu sync.RWMutex // serialize rotation/deletion against Cloudflare operations
	cfZones      [64]cfGate
	cfTransport  http.RoundTripper

	notifyMu      sync.RWMutex
	notifyMachine func(ctx context.Context, machineID string) error
	hookBus       *entitlement.HookBus
}

// ServiceOption configures optional dependencies on cert.Service.
type ServiceOption func(*Service)

// WithIssuer overrides the ACME certificate issuer (useful in unit tests).
func WithIssuer(issuer Issuer) ServiceOption {
	return func(s *Service) {
		if issuer != nil {
			s.issuer = issuer
		}
	}
}

// WithLogger sets the logger used by background renewal and distribution.
func WithLogger(logger *log.Logger) ServiceOption {
	return func(s *Service) {
		if logger != nil {
			s.logger = logger
		}
	}
}

// WithNotifier sets the edge machine push callback invoked after cert changes.
func WithNotifier(fn func(ctx context.Context, machineID string) error) ServiceOption {
	return func(s *Service) {
		s.notifyMachine = fn
	}
}

// WithHookBus attaches an async domain HookBus for certificate renewal and deployment events.
func WithHookBus(bus *entitlement.HookBus) ServiceOption {
	return func(s *Service) {
		if bus != nil {
			s.hookBus = bus
		}
	}
}

// NewService constructs a cert.Service wired with built-in and external DeployProviders.
func NewService(store domain.Store, masterKey []byte, opts ...ServiceOption) *Service {
	keyCopy := make([]byte, len(masterKey))
	copy(keyCopy, masterKey)

	svc := &Service{
		store:     store,
		masterKey: keyCopy,
		issuer:    LegoIssuer{},
		logger:    log.New(io.Discard, "", 0),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}

	edgeDeployer := &EdgeMachineDeployer{
		store: store,
		notify: func(ctx context.Context, machineID string) error {
			return svc.notify(ctx, machineID)
		},
	}
	svc.registry = NewRegistry(
		edgeDeployer,
		&CloudflareSSLDeployer{},
		&AliyunCDNDeployer{},
		&AliyunSLBDeployer{},
		&AliyunESADeployer{},
		&TencentCDNDeployer{},
		&TencentCLBDeployer{},
		&SSHDeployer{},
		&WebhookDeployer{},
		&LocalFileDeployer{},
	)
	return svc
}

// SetNotifier binds the cluster Hub notification callback after initialization.
func (s *Service) SetNotifier(fn func(ctx context.Context, machineID string) error) {
	s.notifyMu.Lock()
	s.notifyMachine = fn
	s.notifyMu.Unlock()
}

// SetHookBus binds the domain event HookBus after initialization.
func (s *Service) SetHookBus(bus *entitlement.HookBus) {
	s.notifyMu.Lock()
	s.hookBus = bus
	s.notifyMu.Unlock()
}

func (s *Service) publishEvent(eventType domain.EventType, payload map[string]any) {
	s.notifyMu.RLock()
	bus := s.hookBus
	s.notifyMu.RUnlock()
	if bus == nil {
		return
	}
	bus.Publish(domain.Event{
		ID:        uuid.NewString(),
		Type:      eventType,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	})
}

// Registry returns the DeployProvider registry.
func (s *Service) Registry() *Registry {
	return s.registry
}

func (s *Service) notify(ctx context.Context, machineID string) error {
	s.notifyMu.RLock()
	fn := s.notifyMachine
	s.notifyMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(ctx, machineID)
}

// CredentialView is the redacted API representation of an AccessCredential.
type CredentialView struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	ProviderType string    `json:"provider_type"`
	SecretKeys   []string  `json:"secret_keys"`
	CreatedAt    time.Time `json:"created_at"`
}

func (s *Service) CreateCredential(ctx context.Context, name, providerType string, secret map[string]string) (*CredentialView, error) {
	normType := NormalizeProviderType(providerType)
	if z := strings.TrimSpace(secret["zone_id"]); normType == "cloudflare" && z != "" && !cfFixedID.MatchString(z) {
		return nil, cfInvalid("固定 Zone ID 必须是 32 位十六进制字符")
	}
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("%w: credential name is required", domain.ErrInvalidInput)
	}
	if err := ValidateCredentialSecret(normType, secret); err != nil {
		return nil, err
	}
	rawJSON, err := json.Marshal(secret)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal secret: %v", domain.ErrInvalidInput, err)
	}
	enc, err := crypto.EncryptAESGCM(s.masterKey, rawJSON)
	if err != nil {
		return nil, fmt.Errorf("cert: encrypt credential secret: %w", err)
	}
	cred := &domain.AccessCredential{
		ID:           uuid.NewString(),
		Name:         strings.TrimSpace(name),
		ProviderType: normType,
		SecretEnc:    enc,
	}
	if err := s.store.CreateAccessCredential(ctx, cred); err != nil {
		return nil, err
	}
	return &CredentialView{
		ID:           cred.ID,
		Name:         cred.Name,
		ProviderType: cred.ProviderType,
		SecretKeys:   sortedMapKeys(secret),
		CreatedAt:    cred.CreatedAt,
	}, nil
}

func (s *Service) DeleteCredential(ctx context.Context, id string) error {
	s.credentialMu.Lock()
	defer s.credentialMu.Unlock()
	return s.store.DeleteAccessCredential(ctx, id)
}

func (s *Service) UpdateCredential(ctx context.Context, id, name, providerType string, secret map[string]string) (*CredentialView, error) {
	s.credentialMu.Lock()
	defer s.credentialMu.Unlock()
	existing, err := s.store.GetAccessCredential(ctx, id)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(name) != "" {
		existing.Name = strings.TrimSpace(name)
	}
	wasCF := NormalizeProviderType(existing.ProviderType) == "cloudflare"
	if strings.TrimSpace(providerType) != "" {
		existing.ProviderType = NormalizeProviderType(providerType)
	}
	if wasCF != (NormalizeProviderType(existing.ProviderType) == "cloudflare") {
		return nil, fmt.Errorf("%w: 请新建授权，不能切换 Cloudflare 类型", domain.ErrConflict)
	}
	curSecret, decryptErr := s.decryptSecretMap(existing.SecretEnc)
	if wasCF {
		if decryptErr != nil {
			return nil, fmt.Errorf("%w: 无法读取原授权", domain.ErrConflict)
		}
		if old, next := strings.TrimSpace(curSecret["zone_id"]), strings.TrimSpace(secret["zone_id"]); old == "" && next != "" && !cfFixedID.MatchString(next) {
			return nil, cfInvalid("固定 Zone ID 必须是 32 位十六进制字符")
		} else if old != "" && next != "" && old != next {
			return nil, fmt.Errorf("%w: 固定 Zone 不可替换，请新建授权", domain.ErrConflict)
		}
		for k, v := range secret {
			if v = strings.TrimSpace(v); v != "" {
				curSecret[k] = v
			}
		}
		if len(secret) > 0 {
			secret = curSecret
		}
	}
	if len(secret) > 0 {
		if err := ValidateCredentialSecret(existing.ProviderType, secret); err != nil {
			return nil, err
		}
		rawJSON, err := json.Marshal(secret)
		if err != nil {
			return nil, fmt.Errorf("%w: marshal secret: %v", domain.ErrInvalidInput, err)
		}
		enc, err := crypto.EncryptAESGCM(s.masterKey, rawJSON)
		if err != nil {
			return nil, fmt.Errorf("cert: encrypt credential secret: %w", err)
		}
		existing.SecretEnc = enc
		curSecret = secret
	} else if err := ValidateCredentialSecret(existing.ProviderType, curSecret); err != nil {
		return nil, err
	}

	if err := s.store.UpdateAccessCredential(ctx, existing); err != nil {
		return nil, err
	}
	return &CredentialView{
		ID:           existing.ID,
		Name:         existing.Name,
		ProviderType: existing.ProviderType,
		SecretKeys:   sortedMapKeys(curSecret),
		CreatedAt:    existing.CreatedAt,
	}, nil
}

func (s *Service) ListCredentialViews(ctx context.Context) ([]CredentialView, error) {
	creds, err := s.store.ListAccessCredentials(ctx)
	if err != nil {
		return nil, err
	}
	views := make([]CredentialView, 0, len(creds))
	for _, c := range creds {
		sec, _ := s.decryptSecretMap(c.SecretEnc)
		views = append(views, CredentialView{
			ID:           c.ID,
			Name:         c.Name,
			ProviderType: c.ProviderType,
			SecretKeys:   sortedMapKeys(sec),
			CreatedAt:    c.CreatedAt,
		})
	}
	return views, nil
}

// CertificateInput defines create parameters for ACME, self-signed, or manual certificates.
type CertificateInput struct {
	CloudflareZoneID string   `json:"cloudflare_zone_id,omitempty"`
	Domains          []string `json:"domains"`
	ACMEProvider     string   `json:"acme_provider"`
	ChallengeType    string   `json:"challenge_type"`
	AccessID         *string  `json:"access_id"`
	AutoRenew        *bool    `json:"auto_renew"`
	CertPEM          string   `json:"cert_pem"`
	KeyPEM           string   `json:"key_pem"`
	IssueNow         bool     `json:"issue_now"`
}

func (s *Service) CreateCertificate(ctx context.Context, req CertificateInput) (*domain.Certificate, error) {
	domains := normalizeDomains(req.Domains)
	provider := strings.ToLower(strings.TrimSpace(req.ACMEProvider))
	if provider == "" {
		if strings.TrimSpace(req.CertPEM) != "" || strings.TrimSpace(req.KeyPEM) != "" {
			provider = "manual"
		} else {
			provider = "letsencrypt"
		}
	}

	challengeType := strings.ToLower(strings.TrimSpace(req.ChallengeType))
	if challengeType == "" {
		if provider == "manual" || provider == "self_signed" {
			challengeType = provider
		} else {
			challengeType = "dns-01"
		}
	}

	autoRenew := provider != "manual"
	if req.AutoRenew != nil {
		autoRenew = *req.AutoRenew
	}

	var accessID *string
	if req.AccessID != nil && strings.TrimSpace(*req.AccessID) != "" {
		aid := strings.TrimSpace(*req.AccessID)
		if _, err := s.store.GetAccessCredential(ctx, aid); err != nil {
			return nil, fmt.Errorf("%w: access_id not found", domain.ErrInvalidInput)
		}
		accessID = &aid
	}

	cert := &domain.Certificate{
		ID:            uuid.NewString(),
		Domains:       domains,
		ACMEProvider:  provider,
		ChallengeType: challengeType,
		AccessID:      accessID,
		AutoRenew:     autoRenew,
		Status:        "pending",
	}
	if req.CloudflareZoneID != "" {
		cert.CloudflareZoneID = req.CloudflareZoneID
		if err := s.checkCertificateZone(ctx, cert); err != nil {
			return nil, err
		}
	}

	switch provider {
	case "manual":
		issued, err := ParseAndValidatePEM(req.CertPEM, req.KeyPEM)
		if err != nil {
			return nil, err
		}
		if len(cert.Domains) == 0 {
			cert.Domains = issued.Domains
		}
		if len(cert.Domains) == 0 {
			return nil, fmt.Errorf("%w: certificate domains could not be determined", domain.ErrInvalidInput)
		}
		if err := s.applyIssuedToCert(cert, issued); err != nil {
			return nil, err
		}
	case "self_signed":
		if len(cert.Domains) == 0 {
			return nil, fmt.Errorf("%w: domains are required for self_signed certificate", domain.ErrInvalidInput)
		}
		if req.IssueNow || strings.TrimSpace(req.CertPEM) == "" {
			issued, err := GenerateSelfSigned(cert.Domains, 365)
			if err != nil {
				return nil, err
			}
			if err := s.applyIssuedToCert(cert, issued); err != nil {
				return nil, err
			}
		}
	default:
		if len(cert.Domains) == 0 {
			return nil, fmt.Errorf("%w: domains are required for ACME certificate", domain.ErrInvalidInput)
		}
	}

	cert.SANsHash = hashDomains(cert.Domains)
	if err := s.store.CreateCertificate(ctx, cert); err != nil {
		return nil, err
	}

	if req.IssueNow && provider != "manual" && provider != "self_signed" {
		updated, err := s.IssueOrRenew(ctx, cert.ID)
		if err != nil {
			// The row already exists. Let callers retry issuance by ID.
			return cert, err
		}
		return updated, nil
	}
	return cert, nil
}

func (s *Service) checkCertificateZone(ctx context.Context, c *domain.Certificate) error {
	if c.AccessID == nil || c.ACMEProvider == "manual" || c.ACMEProvider == "self_signed" || c.ChallengeType != "dns-01" {
		return cfInvalid("已绑定 Cloudflare Zone 的证书须使用对应的 DNS-01 授权")
	}
	_, zone, err := s.cfZone(ctx, *c.AccessID, c.CloudflareZoneID)
	if err != nil {
		if errors.Is(err, domain.ErrInvalidInput) || errors.Is(err, domain.ErrForbidden) {
			return cfInvalid("所选授权与证书绑定的 Cloudflare Zone 不符，请使用原区域授权")
		}
		return ErrCloudflareZoneUnverified
	}
	for _, name := range c.Domains {
		if !inZone(strings.TrimPrefix(cfName(name), "*."), zone.Name) {
			return cfInvalid("证书域名超出所选 Cloudflare Zone，请为其他区域新建证书")
		}
	}
	return nil
}

func (s *Service) UpdateCertificate(ctx context.Context, id string, req CertificateInput) (*domain.Certificate, error) {
	cert, err := s.store.GetCertificate(ctx, id)
	if err != nil {
		return nil, err
	}
	if req.CloudflareZoneID != "" && req.CloudflareZoneID != cert.CloudflareZoneID {
		return nil, cfInvalid("不能更换证书绑定的 Cloudflare Zone，请新建证书")
	}
	oldHash, oldAccess := cert.SANsHash, cert.AccessID
	if len(req.Domains) > 0 {
		cert.Domains = normalizeDomains(req.Domains)
		cert.SANsHash = hashDomains(cert.Domains)
	}
	if strings.TrimSpace(req.ACMEProvider) != "" {
		cert.ACMEProvider = strings.ToLower(strings.TrimSpace(req.ACMEProvider))
	}
	if strings.TrimSpace(req.ChallengeType) != "" {
		cert.ChallengeType = strings.ToLower(strings.TrimSpace(req.ChallengeType))
	}
	if req.AccessID != nil {
		if strings.TrimSpace(*req.AccessID) == "" {
			cert.AccessID = nil
		} else {
			aid := strings.TrimSpace(*req.AccessID)
			if _, err := s.store.GetAccessCredential(ctx, aid); err != nil {
				return nil, fmt.Errorf("%w: access_id not found", domain.ErrInvalidInput)
			}
			cert.AccessID = &aid
		}
	}
	if req.AutoRenew != nil {
		cert.AutoRenew = *req.AutoRenew
	}
	if cert.CloudflareZoneID != "" {
		if cert.AccessID == nil || cert.ACMEProvider == "manual" || cert.ACMEProvider == "self_signed" || cert.ChallengeType != "dns-01" || req.CertPEM != "" || req.KeyPEM != "" {
			return nil, cfInvalid("已绑定 Cloudflare Zone 的证书须使用对应的 DNS-01 授权，其他方式请新建证书")
		}
		// Renewal-only changes must remain available when the provider is offline.
		if oldHash != cert.SANsHash || oldAccess == nil || *oldAccess != *cert.AccessID {
			if err := s.checkCertificateZone(ctx, cert); err != nil {
				return nil, err
			}
		}
	}

	pemUpdated := false
	if strings.TrimSpace(req.CertPEM) != "" || strings.TrimSpace(req.KeyPEM) != "" {
		issued, err := ParseAndValidatePEM(req.CertPEM, req.KeyPEM)
		if err != nil {
			return nil, err
		}
		if len(cert.Domains) == 0 {
			cert.Domains = issued.Domains
			cert.SANsHash = hashDomains(cert.Domains)
		}
		if err := s.applyIssuedToCert(cert, issued); err != nil {
			return nil, err
		}
		pemUpdated = true
	}

	if err := s.store.UpdateCertificate(ctx, cert); err != nil {
		return nil, err
	}
	if pemUpdated {
		if err := s.DistributeCertificate(ctx, cert.ID); err != nil {
			s.logger.Printf("cert: distribute after update (%s) warning: %v", cert.ID, err)
		}
	}
	return cert, nil
}

// IssueOrRenew issues or renews certificate certID via self_signed or ACME DNS-01 and distributes it.
func (s *Service) IssueOrRenew(ctx context.Context, certID string) (*domain.Certificate, error) {
	cert, err := s.store.GetCertificate(ctx, certID)
	if err != nil {
		return nil, err
	}

	switch strings.ToLower(strings.TrimSpace(cert.ACMEProvider)) {
	case "manual":
		return nil, fmt.Errorf("%w: manual certificate cannot be auto-issued; upload updated PEM instead", domain.ErrInvalidInput)
	case "self_signed":
		issued, err := GenerateSelfSigned(cert.Domains, 365)
		if err != nil {
			return nil, s.recordRenewFailure(ctx, cert, err)
		}
		if err := s.applyIssuedToCert(cert, issued); err != nil {
			return nil, s.recordRenewFailure(ctx, cert, err)
		}
	default:
		if cert.AccessID == nil || strings.TrimSpace(*cert.AccessID) == "" {
			return nil, s.recordRenewFailure(ctx, cert, fmt.Errorf("%w: DNS access_id is required for ACME DNS-01", domain.ErrInvalidInput))
		}
		cred, err := s.store.GetAccessCredential(ctx, *cert.AccessID)
		if err != nil {
			return nil, s.recordRenewFailure(ctx, cert, fmt.Errorf("load DNS credential: %w", err))
		}
		secretMap, err := s.decryptSecretMap(cred.SecretEnc)
		if err != nil {
			return nil, s.recordRenewFailure(ctx, cert, err)
		}
		dnsProv, err := NewDNS01Provider(cred.ProviderType, secretMap)
		if err != nil {
			return nil, s.recordRenewFailure(ctx, cert, err)
		}
		cf, isCF := dnsProv.(*cloudflareProvider)
		if isCF {
			cf.expectedZoneID = cert.CloudflareZoneID
			if s.cfTransport != nil {
				client := *cf.client
				client.Transport = s.cfTransport
				cf.client = &client
			}
		}
		issued, err := s.issuer.Obtain(ctx, ObtainRequest{
			Domains:      cert.Domains,
			ACMEProvider: cert.ACMEProvider,
			Email:        secretMap["email"],
			EABKid:       secretMap["eab_kid"],
			EABHMAC:      secretMap["eab_hmac"],
			DNSProvider:  dnsProv,
		})
		if err != nil {
			// lego can aggregate arbitrary CA and DNS errors, including response bodies.
			// Only persist a bounded, non-secret classification for Cloudflare.
			if isCF {
				switch {
				case errors.Is(err, ErrCloudflareZoneUnverified) || strings.Contains(err.Error(), ErrCloudflareZoneUnverified.Error()):
					err = ErrCloudflareZoneUnverified
				case strings.Contains(err.Error(), "NXDOMAIN looking up TXT"):
					err = errors.New("ACME: NXDOMAIN looking up TXT，请核对权威 DNS 和验证记录")
				case errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "Cloudflare 请求超时"):
					err = errors.New("Cloudflare DNS-01 验证超时，请核对解析")
				default:
					err = errors.New("Cloudflare DNS-01 签发失败，请核对授权、固定 Zone 和域名验证")
				}
			}
			return nil, s.recordRenewFailure(ctx, cert, err)
		}
		if err := s.applyIssuedToCert(cert, issued); err != nil {
			return nil, s.recordRenewFailure(ctx, cert, err)
		}
	}

	if err := s.store.UpdateCertificate(ctx, cert); err != nil {
		return nil, err
	}
	s.publishEvent(domain.EventCertRenewed, map[string]any{
		"certificate_id": cert.ID,
		"domains":        cert.Domains,
		"acme_provider":  cert.ACMEProvider,
		"status":         cert.Status,
	})
	if err := s.DistributeCertificate(ctx, cert.ID); err != nil {
		s.logger.Printf("cert: distribute after renew (%s) warning: %v", cert.ID, err)
	}
	return cert, nil
}

func (s *Service) recordRenewFailure(ctx context.Context, cert *domain.Certificate, cause error) error {
	cert.Status = "error"
	cert.LastRenewError = cause.Error()
	_ = s.store.UpdateCertificate(ctx, cert)
	s.publishEvent(domain.EventCertRenewFailed, map[string]any{
		"certificate_id": cert.ID,
		"domains":        cert.Domains,
		"acme_provider":  cert.ACMEProvider,
		"status":         cert.Status,
		"error":          cause.Error(),
	})
	return cause
}

func (s *Service) applyIssuedToCert(cert *domain.Certificate, issued *IssuedCert) error {
	keyEnc, err := crypto.EncryptAESGCM(s.masterKey, []byte(issued.KeyPEM))
	if err != nil {
		return fmt.Errorf("cert: encrypt private key: %w", err)
	}
	cert.CertPEM = issued.CertPEM
	cert.PrivateKeyEnc = keyEnc
	cert.Issuer = issued.Issuer
	nb := issued.NotBefore
	na := issued.NotAfter
	cert.NotBefore = &nb
	cert.NotAfter = &na
	cert.LastRenewError = ""
	cert.Status = "valid"
	return nil
}

// DistributeCertificate pushes the latest certificate to all bound edge nodes and external CertDeployments.
func (s *Service) DistributeCertificate(ctx context.Context, certID string) error {
	cert, err := s.store.GetCertificate(ctx, certID)
	if err != nil {
		return err
	}

	notifiedMachines := make(map[string]struct{})
	offlineMachines := make(map[string]struct{})
	notifyErrors := make(map[string]error)
	var errs []error

	machineIDs, err := s.store.ListMachinesUsingCertificate(ctx, certID)
	if err != nil {
		return err
	}
	for _, mid := range machineIDs {
		if _, err := s.store.BumpMachineDesiredVersion(ctx, mid); err != nil {
			errs = append(errs, fmt.Errorf("machine %s bump: %w", mid, err))
			notifyErrors[mid] = err
			continue
		}
		if err := s.notify(ctx, mid); err != nil {
			if errors.Is(err, domain.ErrMachineOffline) {
				offlineMachines[mid] = struct{}{}
				continue
			}
			errs = append(errs, fmt.Errorf("machine %s notify: %w", mid, err))
			notifyErrors[mid] = err
			continue
		}
		notifiedMachines[mid] = struct{}{}
	}

	deps, err := s.store.ListCertDeployments(ctx, certID)
	if err != nil {
		return err
	}
	for _, dep := range deps {
		if dep.DeployerType == "edge_machine" && dep.TargetMachineID != nil {
			mid := *dep.TargetMachineID
			if _, already := notifiedMachines[mid]; already {
				dep.Status = "deployed"
				dep.LastError = ""
				dep.LastDeployedVersion++
				_ = s.store.UpdateCertDeployment(ctx, &dep)
				continue
			}
			if _, isOffline := offlineMachines[mid]; isOffline {
				dep.Status = "pending"
				dep.LastError = domain.ErrMachineOffline.Error()
				_ = s.store.UpdateCertDeployment(ctx, &dep)
				continue
			}
			if nerr, failed := notifyErrors[mid]; failed {
				dep.Status = "error"
				dep.LastError = nerr.Error()
				_ = s.store.UpdateCertDeployment(ctx, &dep)
				continue
			}
		}
		if _, err := s.triggerDeploymentWithCert(ctx, &dep, cert); err != nil {
			if dep.DeployerType == "edge_machine" && errors.Is(err, domain.ErrMachineOffline) {
				continue
			}
			errs = append(errs, fmt.Errorf("deployment %s (%s): %w", dep.ID, dep.DeployerType, err))
		}
	}

	if len(errs) > 0 {
		errMsgs := make([]string, 0, len(errs))
		for _, e := range errs {
			errMsgs = append(errMsgs, e.Error())
		}
		s.publishEvent(domain.EventCertRenewFailed, map[string]any{
			"certificate_id": cert.ID,
			"domains":        cert.Domains,
			"error":          strings.Join(errMsgs, "; "),
			"errors":         errMsgs,
		})
		return fmt.Errorf("cert distribute errors: %v", errs)
	}
	return nil
}

// TriggerDeployment runs a single CertDeployment target immediately.
func (s *Service) TriggerDeployment(ctx context.Context, deploymentID string) (*domain.CertDeployment, error) {
	dep, err := s.store.GetCertDeployment(ctx, deploymentID)
	if err != nil {
		return nil, err
	}
	cert, err := s.store.GetCertificate(ctx, dep.CertificateID)
	if err != nil {
		return nil, err
	}
	res, err := s.triggerDeploymentWithCert(ctx, dep, cert)
	if err != nil {
		s.publishEvent(domain.EventCertRenewFailed, map[string]any{
			"certificate_id": cert.ID,
			"domains":        cert.Domains,
			"deployment_id":  dep.ID,
			"deployer_type":  dep.DeployerType,
			"error":          err.Error(),
		})
	}
	return res, err
}

func (s *Service) triggerDeploymentWithCert(ctx context.Context, dep *domain.CertDeployment, cert *domain.Certificate) (*domain.CertDeployment, error) {
	provider, ok := s.registry.Get(dep.DeployerType)
	if !ok {
		err := fmt.Errorf("%w: unsupported deployer_type %q", domain.ErrInvalidInput, dep.DeployerType)
		dep.Status = "error"
		dep.LastError = err.Error()
		_ = s.store.UpdateCertDeployment(ctx, dep)
		return dep, err
	}

	if strings.TrimSpace(cert.CertPEM) == "" || strings.TrimSpace(cert.PrivateKeyEnc) == "" {
		err := fmt.Errorf("%w: certificate %s has not been issued yet", domain.ErrInvalidInput, cert.ID)
		dep.Status = "error"
		dep.LastError = err.Error()
		_ = s.store.UpdateCertDeployment(ctx, dep)
		return dep, err
	}
	keyPEM, err := crypto.DecryptAESGCM(s.masterKey, cert.PrivateKeyEnc)
	if err != nil {
		dep.Status = "error"
		dep.LastError = err.Error()
		_ = s.store.UpdateCertDeployment(ctx, dep)
		return dep, err
	}

	cfgMap := map[string]any{}
	if strings.TrimSpace(dep.ConfigJSON) != "" {
		if err := json.Unmarshal([]byte(dep.ConfigJSON), &cfgMap); err != nil {
			err = fmt.Errorf("%w: invalid config_json: %v", domain.ErrInvalidInput, err)
			dep.Status = "error"
			dep.LastError = err.Error()
			_ = s.store.UpdateCertDeployment(ctx, dep)
			return dep, err
		}
		if cfgMap == nil {
			cfgMap = map[string]any{}
		}
	}
	if dep.TargetMachineID != nil && *dep.TargetMachineID != "" {
		cfgMap["target_machine_id"] = *dep.TargetMachineID
	}
	if dep.TargetPathCert != "" {
		cfgMap["target_path_cert"] = dep.TargetPathCert
	}
	if dep.TargetPathKey != "" {
		cfgMap["target_path_key"] = dep.TargetPathKey
	}
	if dep.AccessID != nil && strings.TrimSpace(*dep.AccessID) != "" {
		cred, err := s.store.GetAccessCredential(ctx, strings.TrimSpace(*dep.AccessID))
		if err != nil {
			err = fmt.Errorf("load deployment credential: %w", err)
			dep.Status = "error"
			dep.LastError = err.Error()
			_ = s.store.UpdateCertDeployment(ctx, dep)
			return dep, err
		}
		sec, err := s.decryptSecretMap(cred.SecretEnc)
		if err != nil {
			dep.Status = "error"
			dep.LastError = err.Error()
			_ = s.store.UpdateCertDeployment(ctx, dep)
			return dep, err
		}
		for k, v := range sec {
			if existing, exists := cfgMap[k]; !exists || isBlankMapValue(existing) {
				cfgMap[k] = v
			}
		}
	}

	if err := provider.Validate(ctx, cfgMap); err != nil {
		dep.Status = "error"
		dep.LastError = err.Error()
		_ = s.store.UpdateCertDeployment(ctx, dep)
		return dep, err
	}

	meta := domain.DeployMeta{
		CertificateID:  cert.ID,
		Domains:        cert.Domains,
		TargetPathCert: dep.TargetPathCert,
		TargetPathKey:  dep.TargetPathKey,
		Config:         cfgMap,
	}
	if dep.TargetMachineID != nil {
		meta.TargetMachineID = *dep.TargetMachineID
	}

	if err := provider.Deploy(ctx, []byte(cert.CertPEM), keyPEM, meta); err != nil {
		if dep.DeployerType == "edge_machine" && errors.Is(err, domain.ErrMachineOffline) {
			dep.Status = "pending"
		} else {
			dep.Status = "error"
		}
		dep.LastError = err.Error()
		_ = s.store.UpdateCertDeployment(ctx, dep)
		return dep, err
	}

	dep.Status = "deployed"
	dep.LastError = ""
	dep.LastDeployedVersion++
	if err := s.store.UpdateCertDeployment(ctx, dep); err != nil {
		return dep, err
	}
	return dep, nil
}

// CreateDeployment validates and persists a CertDeployment rule.
func (s *Service) CreateDeployment(ctx context.Context, dep *domain.CertDeployment) error {
	if dep == nil {
		return fmt.Errorf("%w: deployment is required", domain.ErrInvalidInput)
	}
	if _, err := s.store.GetCertificate(ctx, dep.CertificateID); err != nil {
		return err
	}
	dep.DeployerType = strings.ToLower(strings.TrimSpace(dep.DeployerType))
	provider, ok := s.registry.Get(dep.DeployerType)
	if !ok {
		return fmt.Errorf("%w: unsupported deployer_type %q", domain.ErrInvalidInput, dep.DeployerType)
	}

	if dep.DeployerType == "edge_machine" {
		if dep.TargetMachineID == nil || strings.TrimSpace(*dep.TargetMachineID) == "" {
			return fmt.Errorf("%w: target_machine_id is required for edge_machine deployer", domain.ErrInvalidInput)
		}
		if _, err := s.store.GetMachine(ctx, *dep.TargetMachineID); err != nil {
			return err
		}
		defCert, defKey := DefaultCertPaths(dep.CertificateID)
		if strings.TrimSpace(dep.TargetPathCert) == "" {
			dep.TargetPathCert = defCert
		}
		if strings.TrimSpace(dep.TargetPathKey) == "" {
			dep.TargetPathKey = defKey
		}
	}

	cfgMap := map[string]any{}
	if strings.TrimSpace(dep.ConfigJSON) != "" {
		if err := json.Unmarshal([]byte(dep.ConfigJSON), &cfgMap); err != nil {
			return fmt.Errorf("%w: invalid config_json: %v", domain.ErrInvalidInput, err)
		}
		if cfgMap == nil {
			return fmt.Errorf("%w: config_json must be a JSON object", domain.ErrInvalidInput)
		}
	}
	if dep.TargetMachineID != nil && *dep.TargetMachineID != "" {
		cfgMap["target_machine_id"] = *dep.TargetMachineID
	}
	if dep.TargetPathCert != "" {
		cfgMap["target_path_cert"] = dep.TargetPathCert
	}
	if dep.TargetPathKey != "" {
		cfgMap["target_path_key"] = dep.TargetPathKey
	}
	if dep.AccessID != nil && strings.TrimSpace(*dep.AccessID) != "" {
		aid := strings.TrimSpace(*dep.AccessID)
		cred, err := s.store.GetAccessCredential(ctx, aid)
		if err != nil {
			return fmt.Errorf("%w: access_id not found", domain.ErrInvalidInput)
		}
		sec, err := s.decryptSecretMap(cred.SecretEnc)
		if err != nil {
			return err
		}
		dep.AccessID = &aid
		for k, v := range sec {
			if existing, exists := cfgMap[k]; !exists || isBlankMapValue(existing) {
				cfgMap[k] = v
			}
		}
	}
	if err := provider.Validate(ctx, cfgMap); err != nil {
		return err
	}
	return s.store.CreateCertDeployment(ctx, dep)
}

func isBlankMapValue(v any) bool {
	if v == nil {
		return true
	}
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) == ""
}

// BuildMachineCerts computes the minimal least-privilege certificate bundle for machineID.
func (s *Service) BuildMachineCerts(ctx context.Context, machineID string) (map[string]compiler.CertPaths, []protocol.DesiredCert, error) {
	inbounds, err := s.store.ListInboundsByMachine(ctx, machineID)
	if err != nil {
		return nil, nil, err
	}
	nginxCfgs, err := s.store.ListNginxConfigsByMachine(ctx, machineID)
	if err != nil {
		return nil, nil, err
	}
	deps, err := s.store.ListCertDeploymentsByMachine(ctx, machineID)
	if err != nil {
		return nil, nil, err
	}
	tunnels, err := s.store.ListReverseTunnelsByMachine(ctx, machineID)
	if err != nil {
		return nil, nil, err
	}

	type pathPair struct {
		certPath string
		keyPath  string
	}
	wanted := make(map[string]pathPair)

	for _, in := range inbounds {
		if !in.Enabled || in.CertificateID == nil || strings.TrimSpace(*in.CertificateID) == "" {
			continue
		}
		cid := strings.TrimSpace(*in.CertificateID)
		if _, exists := wanted[cid]; !exists {
			cPath, kPath := DefaultCertPaths(cid)
			wanted[cid] = pathPair{certPath: cPath, keyPath: kPath}
		}
	}
	for _, ncfg := range nginxCfgs {
		if !ncfg.Enabled || ncfg.CertificateID == nil || strings.TrimSpace(*ncfg.CertificateID) == "" {
			continue
		}
		cid := strings.TrimSpace(*ncfg.CertificateID)
		if _, exists := wanted[cid]; !exists {
			cPath, kPath := DefaultCertPaths(cid)
			wanted[cid] = pathPair{certPath: cPath, keyPath: kPath}
		}
	}
	for _, tun := range tunnels {
		if !tun.Enabled || tun.EntryMachineID != machineID || tun.CertificateID == nil || strings.TrimSpace(*tun.CertificateID) == "" {
			continue
		}
		cid := strings.TrimSpace(*tun.CertificateID)
		if _, exists := wanted[cid]; !exists {
			cPath, kPath := DefaultCertPaths(cid)
			wanted[cid] = pathPair{certPath: cPath, keyPath: kPath}
		}
	}
	for _, dep := range deps {
		if dep.DeployerType != "edge_machine" {
			continue
		}
		cid := strings.TrimSpace(dep.CertificateID)
		if cid == "" {
			continue
		}
		cPath, kPath := DefaultCertPaths(cid)
		if strings.TrimSpace(dep.TargetPathCert) != "" {
			cPath = strings.TrimSpace(dep.TargetPathCert)
		}
		if strings.TrimSpace(dep.TargetPathKey) != "" {
			kPath = strings.TrimSpace(dep.TargetPathKey)
		}
		wanted[cid] = pathPair{certPath: cPath, keyPath: kPath}
	}

	if len(wanted) == 0 {
		return nil, nil, nil
	}

	certIDs := make([]string, 0, len(wanted))
	for cid := range wanted {
		certIDs = append(certIDs, cid)
	}
	sort.Strings(certIDs)

	compilerPaths := make(map[string]compiler.CertPaths, len(certIDs))
	desiredCerts := make([]protocol.DesiredCert, 0, len(certIDs))

	for _, cid := range certIDs {
		cert, err := s.store.GetCertificate(ctx, cid)
		if err != nil {
			continue
		}
		if strings.TrimSpace(cert.CertPEM) == "" || strings.TrimSpace(cert.PrivateKeyEnc) == "" {
			continue
		}
		keyBytes, err := crypto.DecryptAESGCM(s.masterKey, cert.PrivateKeyEnc)
		if err != nil {
			return nil, nil, fmt.Errorf("cert: decrypt private key for %s: %w", cid, err)
		}
		pair := wanted[cid]
		compilerPaths[cid] = compiler.CertPaths{
			CertPath: pair.certPath,
			KeyPath:  pair.keyPath,
		}
		sum := sha256.Sum256(append([]byte(cert.CertPEM+"\n"), keyBytes...))
		desiredCerts = append(desiredCerts, protocol.DesiredCert{
			ID:       cid,
			CertPEM:  cert.CertPEM,
			KeyPEM:   string(keyBytes),
			PathCert: pair.certPath,
			PathKey:  pair.keyPath,
			SHA256:   hex.EncodeToString(sum[:]),
		})
	}

	return compilerPaths, desiredCerts, nil
}

// CheckAndRenewDue renews all auto-renew certificates expiring within 30 days of now.
func (s *Service) CheckAndRenewDue(ctx context.Context, now time.Time) (int, error) {
	certs, err := s.store.ListCertificates(ctx)
	if err != nil {
		return 0, err
	}
	renewed := 0
	var errs []error
	for _, c := range certs {
		if !c.AutoRenew || strings.EqualFold(c.ACMEProvider, "manual") {
			continue
		}
		due := c.NotAfter == nil || c.NotAfter.Sub(now) <= defaultRenewWindow
		if !due {
			continue
		}
		if _, err := s.IssueOrRenew(ctx, c.ID); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.ID, err))
			continue
		}
		renewed++
	}
	if len(errs) > 0 {
		return renewed, fmt.Errorf("cert renew check errors: %v", errs)
	}
	return renewed, nil
}

// StartRenewLoop runs periodic certificate expiry checks until ctx is cancelled.
func (s *Service) StartRenewLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 12 * time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			if _, err := s.CheckAndRenewDue(runCtx, time.Now().UTC()); err != nil {
				s.logger.Printf("cert renew loop warning: %v", err)
			}
			cancel()
		}
	}
}

func (s *Service) decryptSecretMap(enc string) (map[string]string, error) {
	pt, err := crypto.DecryptAESGCM(s.masterKey, enc)
	if err != nil {
		return nil, fmt.Errorf("cert: decrypt secret: %w", err)
	}
	var out map[string]string
	if err := json.Unmarshal(pt, &out); err != nil {
		return nil, fmt.Errorf("cert: decode secret JSON: %w", err)
	}
	if out == nil {
		out = map[string]string{}
	}
	return out, nil
}

func normalizeDomains(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		d := strings.ToLower(strings.TrimSpace(item))
		if d == "" {
			continue
		}
		if _, ok := seen[d]; !ok {
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	return out
}

func hashDomains(domains []string) string {
	cp := append([]string(nil), domains...)
	sort.Strings(cp)
	sum := sha256.Sum256([]byte(strings.Join(cp, ",")))
	return hex.EncodeToString(sum[:])
}

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
