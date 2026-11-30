package cert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"

	"edgelink/internal/domain"
)

// ObtainRequest specifies domains, CA directory, and DNS-01 provider for certificate issuance.
type ObtainRequest struct {
	Domains      []string
	ACMEProvider string
	Email        string
	EABKid       string
	EABHMAC      string
	DNSProvider  challenge.Provider
}

// IssuedCert holds validated X.509 PEM pair and extracted certificate metadata.
type IssuedCert struct {
	CertPEM   string
	KeyPEM    string
	Domains   []string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
}

// Issuer obtains TLS certificates from an ACME authority.
type Issuer interface {
	Obtain(ctx context.Context, req ObtainRequest) (*IssuedCert, error)
}

// LegoIssuer uses github.com/go-acme/lego/v4 to execute DNS-01 ACME challenges.
type LegoIssuer struct{}

func (LegoIssuer) Obtain(ctx context.Context, req ObtainRequest) (*IssuedCert, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if len(req.Domains) == 0 {
		return nil, fmt.Errorf("%w: at least one domain is required", domain.ErrInvalidInput)
	}
	if req.DNSProvider == nil {
		return nil, fmt.Errorf("%w: DNS-01 provider is required for ACME issuance", domain.ErrInvalidInput)
	}

	acctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cert: generate acme account key: %w", err)
	}
	email := strings.TrimSpace(req.Email)
	user := &acmeUser{
		email: email,
		key:   acctKey,
	}

	cfg := lego.NewConfig(user)
	cfg.CADirURL = resolveCADirURL(req.ACMEProvider)
	cfg.Certificate.KeyType = certcrypto.EC256

	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("cert: create lego client: %w", err)
	}

	if err := client.Challenge.SetDNS01Provider(
		req.DNSProvider,
		dns01.AddRecursiveNameservers([]string{"1.1.1.1:53", "8.8.8.8:53"}),
		dns01.RecursiveNSsPropagationRequirement(),
		dns01.WrapPreCheck(func(domainName, fqdn, value string, check dns01.PreCheckFunc) (bool, error) {
			ok, err := check(fqdn, value)
			if !ok || err != nil {
				return ok, err
			}
			// Brief global edge settle cushion after authoritative and public recursive NS see the TXT record.
			time.Sleep(5 * time.Second)
			return true, nil
		}),
	); err != nil {
		return nil, fmt.Errorf("cert: configure DNS-01 challenge: %w", err)
	}

	if strings.TrimSpace(req.EABKid) != "" && strings.TrimSpace(req.EABHMAC) != "" {
		reg, err := client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
			TermsOfServiceAgreed: true,
			Kid:                  strings.TrimSpace(req.EABKid),
			HmacEncoded:          strings.TrimSpace(req.EABHMAC),
		})
		if err != nil {
			return nil, fmt.Errorf("cert: acme EAB registration failed: %w", err)
		}
		user.registration = reg
	} else {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("cert: acme registration failed: %w", err)
		}
		user.registration = reg
	}

	res, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: req.Domains,
		Bundle:  true,
	})
	if err != nil {
		return nil, fmt.Errorf("cert: acme obtain failed: %w", err)
	}

	return ParseAndValidatePEM(string(res.Certificate), string(res.PrivateKey))
}

func resolveCADirURL(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", "letsencrypt", "letsencrypt_prod":
		return lego.LEDirectoryProduction
	case "letsencrypt_staging", "staging":
		return lego.LEDirectoryStaging
	case "zerossl":
		return "https://acme.zerossl.com/v2/DV90"
	default:
		if strings.HasPrefix(provider, "https://") || strings.HasPrefix(provider, "http://") {
			return provider
		}
		return lego.LEDirectoryProduction
	}
}

type acmeUser struct {
	email        string
	registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *acmeUser) GetEmail() string                        { return u.email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.registration }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// GenerateSelfSigned generates a valid ECDSA P-256 self-signed X.509 certificate for the given SAN domains.
func GenerateSelfSigned(domains []string, validDays int) (*IssuedCert, error) {
	if len(domains) == 0 {
		return nil, fmt.Errorf("%w: domains must not be empty", domain.ErrInvalidInput)
	}
	if validDays <= 0 {
		validDays = 365
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cert: generate ECDSA key: %w", err)
	}
	serialMax := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialMax)
	if err != nil {
		return nil, fmt.Errorf("cert: generate serial: %w", err)
	}

	now := time.Now().UTC().Add(-5 * time.Minute)
	notAfter := now.Add(time.Duration(validDays) * 24 * time.Hour)

	var dnsNames []string
	var ipAddrs []net.IP
	for _, raw := range domains {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		if ip := net.ParseIP(d); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else {
			dnsNames = append(dnsNames, d)
		}
	}

	cn := domains[0]
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"EdgeLink Self-Signed"},
		},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("cert: sign self-signed x509: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("cert: marshal EC key: %w", err)
	}

	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	return ParseAndValidatePEM(certPEM, keyPEM)
}

// ParseAndValidatePEM validates a PEM certificate + private key pair and extracts SANs, issuer, and validity.
func ParseAndValidatePEM(certPEM, keyPEM string) (*IssuedCert, error) {
	trimmedCert := strings.TrimSpace(certPEM)
	trimmedKey := strings.TrimSpace(keyPEM)
	if trimmedCert == "" || trimmedKey == "" {
		return nil, fmt.Errorf("%w: both cert_pem and key_pem are required", domain.ErrInvalidInput)
	}

	pair, err := tls.X509KeyPair([]byte(trimmedCert), []byte(trimmedKey))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid TLS certificate/key pair: %v", domain.ErrInvalidInput, err)
	}
	if len(pair.Certificate) == 0 {
		return nil, fmt.Errorf("%w: no x509 certificate found in PEM", domain.ErrInvalidInput)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("%w: parse leaf x509: %v", domain.ErrInvalidInput, err)
	}

	var domains []string
	seen := make(map[string]struct{})
	addDom := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		if _, exists := seen[d]; !exists {
			seen[d] = struct{}{}
			domains = append(domains, d)
		}
	}
	for _, d := range leaf.DNSNames {
		addDom(d)
	}
	for _, ip := range leaf.IPAddresses {
		addDom(ip.String())
	}
	if len(domains) == 0 && leaf.Subject.CommonName != "" {
		addDom(leaf.Subject.CommonName)
	}

	issuer := strings.TrimSpace(leaf.Issuer.CommonName)
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = strings.TrimSpace(leaf.Issuer.Organization[0])
	}
	if issuer == "" {
		issuer = leaf.Issuer.String()
	}

	return &IssuedCert{
		CertPEM:   trimmedCert + "\n",
		KeyPEM:    trimmedKey + "\n",
		Domains:   domains,
		Issuer:    issuer,
		NotBefore: leaf.NotBefore.UTC(),
		NotAfter:  leaf.NotAfter.UTC(),
	}, nil
}
