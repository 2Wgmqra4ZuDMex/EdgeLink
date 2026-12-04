package api

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"edgelink/internal/domain"
	"edgelink/internal/server/compiler"
)

func (s *Server) validateHY2Inbound(ctx context.Context, in domain.Inbound) error {
	if in.Protocol != domain.ProtocolHysteria2 {
		return nil
	}
	if id := in.HY2MasqueradeSiteID(); id != "" {
		site, err := s.store.GetNginxConfig(ctx, id)
		if errors.Is(err, domain.ErrNotFound) {
			return fmt.Errorf("%w: 伪装站不存在", domain.ErrInvalidInput)
		}
		if err != nil {
			return err
		}
		if err := s.validateHY2MasqueradeSite(ctx, in, *site); err != nil {
			return err
		}
	}
	if !in.Enabled {
		return nil
	}
	existing, err := s.store.ListInboundsByMachine(ctx, in.MachineID)
	if err != nil {
		return err
	}
	return checkHY2InboundPortOverlap(existing, in)
}

func checkHY2InboundPortOverlap(existing []domain.Inbound, in domain.Inbound) error {
	ranges, err := extractInboundHysteria2UDPRanges(in)
	if err != nil {
		return err
	}
	for _, other := range existing {
		if other.ID == in.ID || !other.Enabled || other.Protocol != domain.ProtocolHysteria2 {
			continue
		}
		otherRanges, err := extractInboundHysteria2UDPRanges(other)
		if err != nil {
			return err
		}
		for _, a := range ranges {
			for _, b := range otherRanges {
				if a.Start <= b.End && b.Start <= a.End {
					return fmt.Errorf("%w: HY2 入站 %q 的 UDP %s 与 %q 的 UDP %s 重叠", domain.ErrConflict, in.Tag, formatPortRange(a), other.Tag, formatPortRange(b))
				}
			}
		}
	}
	return nil
}

func (s *Server) validateHY2MasqueradeSite(ctx context.Context, in domain.Inbound, site domain.NginxConfig) error {
	host, _, err := compiler.HY2MasqueradeOrigin(in, site)
	if err != nil {
		return err
	}
	if in.TLSMode != domain.TLSModeACMECert || in.CertificateID == nil {
		return fmt.Errorf("%w: HY2 入站必须选择覆盖伪装站域名 %q 的托管证书", domain.ErrInvalidInput, host)
	}
	cert, err := s.store.GetCertificate(ctx, *in.CertificateID)
	if err != nil {
		return err
	}
	if cert.CertPEM == "" {
		return validateCertCoversHost(cert.Domains, host)
	}
	block, _ := pem.Decode([]byte(cert.CertPEM))
	if block != nil {
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err == nil && leaf.VerifyHostname(host) == nil {
			return nil
		}
	}
	return fmt.Errorf("%w: HY2 证书不覆盖伪装站域名 %q", domain.ErrInvalidInput, host)
}

func (s *Server) validateHY2MasqueradeSiteChange(ctx context.Context, siteID, oldMachineID string, next *domain.NginxConfig) error {
	inbounds, err := s.store.ListInboundsByMachine(ctx, oldMachineID)
	if err != nil {
		return err
	}
	for _, in := range inbounds {
		if in.HY2MasqueradeSiteID() != siteID {
			continue
		}
		if s.validateHY2MasqueradeSite(ctx, in, *next) != nil {
			return fmt.Errorf("%w: 请先修改引用该伪装站的 HY2 入站 %q", domain.ErrConflict, in.Tag)
		}
	}
	return nil
}
