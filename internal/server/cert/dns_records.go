package cert

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"edgelink/internal/domain"
)

var dnsLabelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// UpsertDNSRecord retains the legacy interface. Cloudflare never overwrites.
func (s *Service) UpsertDNSRecord(ctx context.Context, accessID, fqdn, recordType, value string) error {
	_, err := s.WizardDNSRecord(ctx, accessID, fqdn, recordType, value)
	return err
}

func (s *Service) WizardDNSRecord(ctx context.Context, accessID, fqdn, recordType, value string) (string, error) {
	normAccessID := strings.TrimSpace(accessID)
	if normAccessID == "" {
		return "", fmt.Errorf("%w: access_id is required", domain.ErrInvalidInput)
	}

	normType := strings.ToUpper(strings.TrimSpace(recordType))
	if normType != "A" && normType != "AAAA" {
		return "", fmt.Errorf("%w: record_type must be A or AAAA", domain.ErrInvalidInput)
	}

	normValue, targetIP, err := normalizeRecordIP(normType, value)
	if err != nil {
		return "", err
	}

	normFQDN, err := normalizeRecordFQDN(fqdn)
	if err != nil {
		return "", err
	}

	cred, err := s.store.GetAccessCredential(ctx, normAccessID)
	if err != nil {
		return "", err
	}

	normProvider := NormalizeProviderType(cred.ProviderType)
	if normProvider == "cloudflare" {
		return s.wizardCloudflare(ctx, normAccessID, CFValues{Type: normType, Name: normFQDN, Content: normValue, TTL: 120})
	}
	if normProvider != "alidns" && normProvider != "dnspod" {
		return "", fmt.Errorf("%w: DNS A/AAAA upsert unsupported for provider %q", domain.ErrInvalidInput, cred.ProviderType)
	}

	secretMap, err := s.decryptSecretMap(cred.SecretEnc)
	if err != nil {
		return "", err
	}
	if err := ValidateCredentialSecret(normProvider, secretMap); err != nil {
		return "", err
	}

	client := newHTTPClient()
	switch normProvider {
	case "alidns":
		p := &alidnsProvider{
			accessKeyID:     strings.TrimSpace(secretMap["access_key_id"]),
			accessKeySecret: strings.TrimSpace(secretMap["access_key_secret"]),
			client:          client,
			endpoint:        "https://alidns.aliyuncs.com/",
		}
		return "", p.upsertRecord(ctx, normFQDN, normType, normValue, targetIP)

	case "dnspod":
		p := &dnspodProvider{
			secretID:  strings.TrimSpace(secretMap["secret_id"]),
			secretKey: strings.TrimSpace(secretMap["secret_key"]),
			client:    client,
			endpoint:  "https://dnspod.tencentcloudapi.com",
			host:      "dnspod.tencentcloudapi.com",
			recs:      make(map[string]dnspodRecordRef),
		}
		return "", p.upsertRecord(ctx, normFQDN, normType, normValue, targetIP)

	default:
		return "", fmt.Errorf("%w: DNS A/AAAA upsert unsupported for provider %q", domain.ErrInvalidInput, cred.ProviderType)
	}
}

func normalizeRecordIP(recordType, rawValue string) (string, net.IP, error) {
	ip := net.ParseIP(strings.TrimSpace(rawValue))
	if ip == nil {
		return "", nil, fmt.Errorf("%w: invalid IP address %q", domain.ErrInvalidInput, rawValue)
	}
	switch recordType {
	case "A":
		v4 := ip.To4()
		if v4 == nil {
			return "", nil, fmt.Errorf("%w: record_type A requires an IPv4 address", domain.ErrInvalidInput)
		}
		return v4.String(), v4, nil
	case "AAAA":
		if ip.To4() != nil {
			return "", nil, fmt.Errorf("%w: record_type AAAA requires an IPv6 address", domain.ErrInvalidInput)
		}
		v6 := ip.To16()
		return v6.String(), v6, nil
	default:
		return "", nil, fmt.Errorf("%w: record_type must be A or AAAA", domain.ErrInvalidInput)
	}
}

func normalizeRecordFQDN(rawFQDN string) (string, error) {
	fqdn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawFQDN)), ".")
	if fqdn == "" || len(fqdn) > 253 {
		return "", fmt.Errorf("%w: invalid fqdn %q", domain.ErrInvalidInput, rawFQDN)
	}
	if strings.Contains(fqdn, "*") {
		return "", fmt.Errorf("%w: wildcard fqdn %q is not allowed for A/AAAA record", domain.ErrInvalidInput, rawFQDN)
	}
	if net.ParseIP(fqdn) != nil {
		return "", fmt.Errorf("%w: IP literal %q is not a valid fqdn", domain.ErrInvalidInput, rawFQDN)
	}
	if !strings.Contains(fqdn, ".") {
		return "", fmt.Errorf("%w: fqdn %q must contain at least two labels", domain.ErrInvalidInput, rawFQDN)
	}
	for _, label := range strings.Split(fqdn, ".") {
		if !dnsLabelPattern.MatchString(label) {
			return "", fmt.Errorf("%w: invalid DNS label %q in fqdn %q", domain.ErrInvalidInput, label, rawFQDN)
		}
	}
	return fqdn, nil
}

func ipRecordMatches(existingValue, canonicalValue string, targetIP net.IP) bool {
	trimmed := strings.TrimSpace(existingValue)
	if trimmed == canonicalValue {
		return true
	}
	if parsed := net.ParseIP(trimmed); parsed != nil && targetIP != nil {
		return parsed.Equal(targetIP)
	}
	return false
}

func (s *Service) wizardCloudflare(ctx context.Context, access string, v CFValues) (string, error) {
	s.credentialMu.RLock()
	defer s.credentialMu.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	c, err := s.cf(ctx, access)
	if err != nil {
		return "", err
	}
	conflict := fmt.Errorf("%w: 未找到唯一可用域名或同名解析冲突，请到 Cloudflare DNS 核对", domain.ErrConflict)
	best := CFZone{ID: c.fixed}
	if c.fixed == "" {
		zones, err := cfAll(func(i int) (CFPage[CFZone], error) { return c.zones(ctx, i) }, func(z CFZone) string { return z.ID })
		if err != nil {
			return "", err
		}
		ambiguous := false
		for _, z := range zones {
			if !inZone(v.Name, z.Name) {
				continue
			}
			if len(z.Name) > len(best.Name) {
				best = z
				ambiguous = false
			} else if z.Name == best.Name {
				ambiguous = true
			}
		}
		if best.ID == "" || ambiguous {
			return "", conflict
		}
	}
	g := s.cfGate(best.ID)
	g.Lock()
	defer g.Unlock()
	z, err := c.zone(ctx, best.ID)
	if err != nil {
		return "", err
	}
	if !inZone(v.Name, z.Name) || c.fixed == "" && (best.Name != z.Name || best.Account.ID != z.Account.ID) {
		return "", conflict
	}
	rows, err := c.related(ctx, z, v.Name)
	if err != nil {
		return "", err
	}
	reuse := false
	for _, r := range rows {
		if r.Proxied || r.Type == "NS" || r.Type == "CNAME" {
			return "", conflict
		}
		if r.Type != "A" && r.Type != "AAAA" {
			continue
		}
		if reuse || r.ReadOnly != "" || r.Type != v.Type || r.Content != v.Content {
			return "", conflict
		}
		reuse = true
	}
	if reuse {
		return "reused", nil
	}
	_, err = c.write(ctx, g, CFPreview{Zone: z, After: &v, Related: rows})
	if errors.Is(err, cfUnknown) {
		return "unknown", err
	}
	if err != nil {
		return "", err
	}
	return "created", nil
}

func (p *alidnsProvider) upsertRecord(ctx context.Context, fqdn, recordType, value string, targetIP net.IP) error {
	root, rr := splitDomainAndRR(fqdn)

	var listOut struct {
		DomainRecords struct {
			Record []struct {
				RecordID string `json:"RecordId"`
				RR       string `json:"RR"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
			} `json:"Record"`
		} `json:"DomainRecords"`
	}
	if err := p.callRPCJSON(ctx, map[string]string{
		"Action":      "DescribeDomainRecords",
		"DomainName":  root,
		"RRKeyWord":   rr,
		"TypeKeyWord": recordType,
		"PageSize":    "100",
	}, &listOut); err != nil {
		return err
	}

	var matchedID, matchedValue string
	for _, rec := range listOut.DomainRecords.Record {
		if strings.EqualFold(rec.RR, rr) && strings.EqualFold(rec.Type, recordType) {
			matchedID = rec.RecordID
			matchedValue = rec.Value
			break
		}
	}

	if matchedID != "" {
		if ipRecordMatches(matchedValue, value, targetIP) {
			return nil
		}
		return p.callRPCJSON(ctx, map[string]string{
			"Action":   "UpdateDomainRecord",
			"RecordId": matchedID,
			"RR":       rr,
			"Type":     recordType,
			"Value":    value,
		}, nil)
	}

	return p.callRPCJSON(ctx, map[string]string{
		"Action":     "AddDomainRecord",
		"DomainName": root,
		"RR":         rr,
		"Type":       recordType,
		"Value":      value,
	}, nil)
}

func (p *dnspodProvider) upsertRecord(ctx context.Context, fqdn, recordType, value string, targetIP net.IP) error {
	root, rr := splitDomainAndRR(fqdn)

	var listOut struct {
		Response struct {
			RecordList []struct {
				RecordID int64  `json:"RecordId"`
				Name     string `json:"Name"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
			} `json:"RecordList"`
			Error *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"Response"`
	}
	if err := p.callTC3(ctx, "DescribeRecordList", map[string]any{
		"Domain":     root,
		"Subdomain":  rr,
		"RecordType": recordType,
	}, &listOut); err != nil {
		return err
	}
	if listOut.Response.Error != nil {
		if listOut.Response.Error.Code != "ResourceNotFound.NoDataOfRecord" {
			return fmt.Errorf("dnspod %s: %s", listOut.Response.Error.Code, listOut.Response.Error.Message)
		}
		listOut.Response.RecordList = nil
	}

	var matchedID int64
	var matchedValue string
	for _, rec := range listOut.Response.RecordList {
		if strings.EqualFold(rec.Name, rr) && strings.EqualFold(rec.Type, recordType) {
			matchedID = rec.RecordID
			matchedValue = rec.Value
			break
		}
	}

	if matchedID != 0 && ipRecordMatches(matchedValue, value, targetIP) {
		return nil
	}

	var mutOut struct {
		Response struct {
			RecordID int64 `json:"RecordId"`
			Error    *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"Response"`
	}

	if matchedID != 0 {
		if err := p.callTC3(ctx, "ModifyRecord", map[string]any{
			"Domain":     root,
			"RecordId":   matchedID,
			"SubDomain":  rr,
			"RecordType": recordType,
			"RecordLine": "默认",
			"Value":      value,
		}, &mutOut); err != nil {
			return err
		}
	} else {
		if err := p.callTC3(ctx, "CreateRecord", map[string]any{
			"Domain":     root,
			"SubDomain":  rr,
			"RecordType": recordType,
			"RecordLine": "默认",
			"Value":      value,
		}, &mutOut); err != nil {
			return err
		}
	}
	if mutOut.Response.Error != nil {
		return fmt.Errorf("dnspod %s: %s", mutOut.Response.Error.Code, mutOut.Response.Error.Message)
	}
	return nil
}
