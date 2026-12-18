package api

import (
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/compiler"
)

const (
	wizardTemplatePublicNginxStreamSNI = "public_nginx_stream_sni"
	wizardTemplatePublicSingboxDirect  = "public_singbox_direct"
	wizardTemplateNatReverseLanding    = "nat_reverse_landing"
)

// Special-purpose prefixes unsuitable for an automatically selected QUIC entry.
var wizardQUICSpecialPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("100:0:0:1::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
}

// IANA marks these subprefixes of 2001::/23 as globally reachable.
var wizardQUICGlobalIPv6Exceptions = []netip.Prefix{
	netip.MustParsePrefix("2001:1::1/128"),
	netip.MustParsePrefix("2001:1::2/128"),
	netip.MustParsePrefix("2001:1::3/128"),
	netip.MustParsePrefix("2001:3::/32"),
	netip.MustParsePrefix("2001:4:112::/48"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2001:30::/28"),
}

var (
	wizardDNSLabelRe        = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	wizardNginxListenPortRe = regexp.MustCompile(`(?i)^listen\s+["']?(?:[^\s"']*:)?(\d+)["']?(?:\s|$)`)
)

// ============================================================================
// Wizard Request & Response Schemas
// ============================================================================

type wizardRequest struct {
	Template       string                     `json:"template"`
	MachineID      string                     `json:"machine_id,omitempty"`
	Machine        *wizardMachineInput        `json:"machine,omitempty"`
	Domain         string                     `json:"domain,omitempty"`
	DNS            *wizardDNSInput            `json:"dns,omitempty"`
	CertificateID  string                     `json:"certificate_id,omitempty"`
	Cert           *wizardCertInput           `json:"cert,omitempty"`
	Protocols      *wizardProtocolsInput      `json:"protocols,omitempty"`
	LandingInbound *wizardLandingInboundInput `json:"landing_inbound,omitempty"`
	EntryMachineID string                     `json:"entry_machine_id,omitempty"`
	Tunnel         *wizardTunnelInput         `json:"tunnel,omitempty"`
	EntryForward   *wizardEntryForwardInput   `json:"entry_forward,omitempty"`
	NodePrefix     string                     `json:"node_prefix,omitempty"`
	Rate           *float64                   `json:"rate,omitempty"`
	Tags           []string                   `json:"tags,omitempty"`
	GroupIDs       []string                   `json:"group_ids,omitempty"`
	ServerOrigin   string                     `json:"server_origin,omitempty"`
}

type wizardMachineInput struct {
	Name            string         `json:"name"`
	Region          string         `json:"region,omitempty"`
	PublicIP        string         `json:"public_ip,omitempty"`
	DNSMode         domain.DNSMode `json:"dns_mode,omitempty"`
	DNSSettingsJSON string         `json:"dns_settings_json,omitempty"`
	OpsSSHEnabled   bool           `json:"ops_ssh_enabled,omitempty"`
}

type wizardDNSInput struct {
	Enabled    bool   `json:"enabled"`
	AccessID   string `json:"access_id"`
	FQDN       string `json:"fqdn,omitempty"`
	RecordType string `json:"record_type,omitempty"`
	Value      string `json:"value,omitempty"`
}

type wizardCertInput struct {
	ACMEProvider  string   `json:"acme_provider,omitempty"`
	ChallengeType string   `json:"challenge_type,omitempty"`
	AccessID      *string  `json:"access_id,omitempty"`
	Domains       []string `json:"domains,omitempty"`
	AutoRenew     *bool    `json:"auto_renew,omitempty"`
	CertPEM       string   `json:"cert_pem,omitempty"`
	KeyPEM        string   `json:"key_pem,omitempty"`
	IssueNow      bool     `json:"issue_now,omitempty"`
}

type wizardProtocolsInput struct {
	VLESSWS      *wizardVLESSWSInput      `json:"vless_ws,omitempty"`
	VLESSReality *wizardVLESSRealityInput `json:"vless_reality,omitempty"`
	Hysteria2    *wizardHysteria2Input    `json:"hysteria2,omitempty"`
	DecoyURL     string                   `json:"decoy_url,omitempty"`
	HTTPPort     int                      `json:"http_port,omitempty"`
}

type wizardVLESSWSInput struct {
	Enabled    bool   `json:"enabled"`
	Tag        string `json:"tag,omitempty"`
	ListenPort int    `json:"listen_port,omitempty"`
	WSPath     string `json:"ws_path,omitempty"`
	TLSMode    string `json:"tls_mode,omitempty"`
}

type wizardVLESSRealityInput struct {
	Enabled         bool   `json:"enabled"`
	Tag             string `json:"tag,omitempty"`
	ListenPort      int    `json:"listen_port,omitempty"`
	ServerName      string `json:"server_name,omitempty"`
	HandshakeServer string `json:"handshake_server,omitempty"`
	HandshakePort   int    `json:"handshake_port,omitempty"`
	PrivateKey      string `json:"private_key,omitempty"`
	PublicKey       string `json:"public_key,omitempty"`
	ShortID         string `json:"short_id,omitempty"`
	Fingerprint     string `json:"fingerprint,omitempty"`
}

type wizardHysteria2Input struct {
	Enabled      bool   `json:"enabled"`
	Tag          string `json:"tag,omitempty"`
	ListenPort   int    `json:"listen_port,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"`
	PortHopping  string `json:"port_hopping,omitempty"`
	HopInterval  int    `json:"hop_interval,omitempty"`
	UpMbps       int    `json:"up_mbps,omitempty"`
	DownMbps     int    `json:"down_mbps,omitempty"`
}

type wizardLandingInboundInput struct {
	Tag             string                 `json:"tag,omitempty"`
	Protocol        domain.InboundProtocol `json:"protocol,omitempty"`
	ListenPort      int                    `json:"listen_port,omitempty"`
	TLSMode         domain.TLSMode         `json:"tls_mode,omitempty"`
	Transport       string                 `json:"transport,omitempty"`
	WSPath          string                 `json:"ws_path,omitempty"`
	ServerName      string                 `json:"server_name,omitempty"`
	HandshakeServer string                 `json:"handshake_server,omitempty"`
	HandshakePort   int                    `json:"handshake_port,omitempty"`
	PrivateKey      string                 `json:"private_key,omitempty"`
	PublicKey       string                 `json:"public_key,omitempty"`
	ShortID         string                 `json:"short_id,omitempty"`
}

type wizardTunnelInput struct {
	Name                string                 `json:"name,omitempty"`
	Transport           domain.TunnelTransport `json:"transport,omitempty"`
	EntryListenEndpoint string                 `json:"entry_listen_endpoint"`
	EntryLocalPort      int                    `json:"entry_local_port,omitempty"`
}

type wizardEntryForwardInput struct {
	Mode           string `json:"mode,omitempty"`
	PublicPort     int    `json:"public_port,omitempty"`
	SNI            string `json:"sni,omitempty"`
	DefaultBackend string `json:"default_backend,omitempty"`
	OutboundTag    string `json:"outbound_tag,omitempty"`
	RouteMatchJSON string `json:"route_match_json,omitempty"`
	RoutePriority  int    `json:"route_priority,omitempty"`
	EntryInboundID string `json:"entry_inbound_id,omitempty"`
}

type wizardDNSPlan struct {
	AccessID   string `json:"access_id"`
	FQDN       string `json:"fqdn"`
	RecordType string `json:"record_type"`
	Value      string `json:"value"`
}

type wizardCertPlan struct {
	ExistingID   string   `json:"existing_id,omitempty"`
	ACMEProvider string   `json:"acme_provider,omitempty"`
	AccessID     *string  `json:"access_id,omitempty"`
	Domains      []string `json:"domains"`
	IssueNow     bool     `json:"issue_now"`
}

type wizardGroupBinding struct {
	GroupID         string   `json:"group_id"`
	GroupName       string   `json:"group_name"`
	ExistingNodeIDs []string `json:"existing_node_ids"`
	AddedNodeIDs    []string `json:"added_node_ids"`
	MergedNodeIDs   []string `json:"merged_node_ids"`
}

type wizardCompiledPreview struct {
	TargetSingboxSHA256 string   `json:"target_singbox_sha256"`
	TargetNginxFiles    []string `json:"target_nginx_files"`
	TargetDNSMode       string   `json:"target_dns_mode"`
	EntrySingboxSHA256  string   `json:"entry_singbox_sha256,omitempty"`
	EntryNginxFiles     []string `json:"entry_nginx_files,omitempty"`
}

type wizardPreviewResponse struct {
	Template        string                `json:"template"`
	Valid           bool                  `json:"valid"`
	Summary         string                `json:"summary"`
	Warnings        []string              `json:"warnings"`
	Machine         domain.Machine        `json:"machine"`
	MachineIsNew    bool                  `json:"machine_is_new"`
	DNSPlan         *wizardDNSPlan        `json:"dns_plan,omitempty"`
	CertificatePlan *wizardCertPlan       `json:"certificate_plan,omitempty"`
	Inbounds        []domain.Inbound      `json:"inbounds"`
	NginxConfigs    []domain.NginxConfig  `json:"nginx_configs"`
	ReverseTunnel   *domain.ReverseTunnel `json:"reverse_tunnel,omitempty"`
	Outbounds       []domain.Outbound     `json:"outbounds"`
	RouteRules      []domain.RouteRule    `json:"route_rules"`
	Nodes           []domain.Node         `json:"nodes"`
	GroupBindings   []wizardGroupBinding  `json:"group_bindings"`
	CompiledPreview wizardCompiledPreview `json:"compiled_preview"`
}

type wizardProvisionResponse struct {
	Template       string                `json:"template"`
	Warnings       []string              `json:"warnings,omitempty"`
	Machine        domain.Machine        `json:"machine"`
	MachineIsNew   bool                  `json:"machine_is_new"`
	MachineToken   string                `json:"machine_token,omitempty"`
	InstallCommand string                `json:"install_command,omitempty"`
	DNSUpdated     bool                  `json:"dns_updated"`
	DNSOutcome     string                `json:"dns_outcome,omitempty"`
	DNSRecord      *wizardDNSPlan        `json:"dns_record,omitempty"`
	Certificate    *certificateView      `json:"certificate,omitempty"`
	Inbounds       []domain.Inbound      `json:"inbounds"`
	NginxConfigs   []domain.NginxConfig  `json:"nginx_configs"`
	ReverseTunnel  *domain.ReverseTunnel `json:"reverse_tunnel,omitempty"`
	Outbounds      []domain.Outbound     `json:"outbounds"`
	RouteRules     []domain.RouteRule    `json:"route_rules"`
	Nodes          []domain.Node         `json:"nodes"`
	GroupBindings  []wizardGroupBinding  `json:"group_bindings"`
}

// ============================================================================
// Routing & Handlers
// ============================================================================

func (s *Server) routeWizard(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) != 1 {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	switch rest[0] {
	case "preview":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleWizardPreview(w, r)
	case "provision":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleWizardProvision(w, r)
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) handleWizardPreview(w http.ResponseWriter, r *http.Request) {
	var req wizardRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	plan, err := s.buildWizardPlan(r.Context(), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, plan.toPreviewResponse())
}

func (s *Server) handleWizardProvision(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req wizardRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	groupIDs := normalizeWizardStringSlice(req.GroupIDs)
	lockKeys := make([]string, 0, 2+len(groupIDs))
	if mid := strings.TrimSpace(req.MachineID); mid != "" {
		lockKeys = append(lockKeys, "machine:"+mid)
	}
	if entryID := strings.TrimSpace(req.EntryMachineID); entryID != "" {
		lockKeys = append(lockKeys, "machine:"+entryID)
	}
	for _, gid := range groupIDs {
		lockKeys = append(lockKeys, "group:"+gid)
	}
	unlock := s.lockChainKeys(lockKeys...)
	defer unlock()

	plan, err := s.buildWizardPlan(ctx, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	resp, err := s.executeWizardPlan(ctx, r, req, plan)
	if err != nil {
		if plan.dnsOutcome != "" {
			hint := map[string]string{"created": "已写入 DNS，未自动撤销，请到 Cloudflare DNS 核对", "reused": "已复用原 DNS 记录，未修改解析", "unknown": "DNS 写入结果未确认，请到 Cloudflare DNS 刷新核对"}[plan.dnsOutcome]
			status := http.StatusInternalServerError
			var upstream *wizardUpstreamError
			switch {
			case errors.Is(err, domain.ErrConflict), errors.Is(err, domain.ErrAlreadyInitialized):
				status = 409
			case errors.Is(err, domain.ErrInvalidInput):
				status = 400
			case errors.Is(err, domain.ErrNotFound):
				status = 404
			case errors.Is(err, domain.ErrForbidden):
				status = 403
			case errors.Is(err, domain.ErrUnauthorized):
				status = 401
			case errors.As(err, &upstream):
				status = 502
				if errors.Is(err, domain.ErrMachineOffline) {
					status = 503
				}
			}
			writeJSON(w, status, map[string]string{"error": plan.failedStep + "失败。" + hint, "dns_outcome": plan.dnsOutcome, "failed_step": plan.failedStep})
			return
		}
		var upstreamErr *wizardUpstreamError
		if errors.As(err, &upstreamErr) {
			writeCertOpError(w, upstreamErr.err)
			return
		}
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

// ============================================================================
// Internal Plan & Dry-Run Validation
// ============================================================================

type wizardNginxAction struct {
	isUpdate bool
	cfg      domain.NginxConfig
	previous *domain.NginxConfig
}

type wizardPlan struct {
	template string
	summary  string
	warnings []string

	targetMachine      domain.Machine
	targetMachineIsNew bool
	entryMachine       *domain.Machine

	dnsPlan    *wizardDNSPlan
	dnsOutcome string
	failedStep string // fixed safe label, never the underlying DB, CA or provider payload

	existingCert  *domain.Certificate
	plannedCertID string
	certInput     *cert.CertificateInput
	certPlan      *wizardCertPlan

	targetInbounds []domain.Inbound
	nginxActions   []wizardNginxAction
	reverseTunnel  *domain.ReverseTunnel
	entryOutbounds []domain.Outbound
	entryRules     []domain.RouteRule
	nodes          []domain.Node

	groupBindings   []wizardGroupBinding
	compiledPreview wizardCompiledPreview
}

func (p *wizardPlan) toPreviewResponse() wizardPreviewResponse {
	redactedInbounds := make([]domain.Inbound, 0, len(p.targetInbounds))
	for _, inb := range p.targetInbounds {
		redactedInbounds = append(redactedInbounds, redactInbound(inb))
	}

	nginxConfigs := make([]domain.NginxConfig, 0, len(p.nginxActions))
	for _, act := range p.nginxActions {
		nginxConfigs = append(nginxConfigs, act.cfg)
	}

	outbounds := make([]domain.Outbound, len(p.entryOutbounds))
	copy(outbounds, p.entryOutbounds)
	rules := make([]domain.RouteRule, len(p.entryRules))
	copy(rules, p.entryRules)
	nodes := make([]domain.Node, len(p.nodes))
	copy(nodes, p.nodes)

	warnings := p.warnings
	if warnings == nil {
		warnings = []string{}
	}
	bindings := p.groupBindings
	if bindings == nil {
		bindings = []wizardGroupBinding{}
	}

	return wizardPreviewResponse{
		Template:        p.template,
		Valid:           true,
		Summary:         p.summary,
		Warnings:        warnings,
		Machine:         p.targetMachine,
		MachineIsNew:    p.targetMachineIsNew,
		DNSPlan:         p.dnsPlan,
		CertificatePlan: p.certPlan,
		Inbounds:        redactedInbounds,
		NginxConfigs:    nginxConfigs,
		ReverseTunnel:   p.reverseTunnel,
		Outbounds:       outbounds,
		RouteRules:      rules,
		Nodes:           nodes,
		GroupBindings:   bindings,
		CompiledPreview: p.compiledPreview,
	}
}

func (s *Server) buildWizardPlan(ctx context.Context, req wizardRequest) (*wizardPlan, error) {
	template := strings.TrimSpace(req.Template)
	switch template {
	case wizardTemplatePublicNginxStreamSNI, wizardTemplatePublicSingboxDirect, wizardTemplateNatReverseLanding:
	default:
		return nil, fmt.Errorf("%w: unsupported wizard template %q", domain.ErrInvalidInput, req.Template)
	}

	plan := &wizardPlan{
		template: template,
		warnings: []string{},
	}

	// 1. Validate rate and tags.
	rate := 1.0
	if req.Rate != nil {
		if *req.Rate <= 0 {
			return nil, fmt.Errorf("%w: rate must be greater than 0", domain.ErrInvalidInput)
		}
		rate = *req.Rate
	}
	tags := normalizeWizardStringSlice(req.Tags)

	// 2. Resolve/validate Target Machine.
	if err := s.planTargetMachine(ctx, req, plan); err != nil {
		return nil, err
	}

	// 3. Validate domain if provided.
	hostDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.Domain)), ".")
	if hostDomain != "" {
		if err := validateWizardHostname(hostDomain); err != nil {
			return nil, err
		}
	}

	// 4. Validate optional DNS upsert plan.
	if err := s.planDNSUpsert(ctx, req, hostDomain, plan); err != nil {
		return nil, err
	}

	// 5. Resolve/validate Certificate (existing or new) if provided.
	if err := s.planCertificate(ctx, req, hostDomain, plan); err != nil {
		return nil, err
	}

	// 6. Build template-specific topology (Inbounds, Nginx, Tunnels, Outbounds, RouteRules, Nodes).
	switch template {
	case wizardTemplatePublicNginxStreamSNI:
		if err := s.planPublicNginxStreamSNI(ctx, req, hostDomain, rate, tags, plan); err != nil {
			return nil, err
		}
	case wizardTemplatePublicSingboxDirect:
		if err := s.planPublicSingboxDirect(ctx, req, hostDomain, rate, tags, plan); err != nil {
			return nil, err
		}
	case wizardTemplateNatReverseLanding:
		if err := s.planNatReverseLanding(ctx, req, hostDomain, rate, tags, plan); err != nil {
			return nil, err
		}
	}

	// 7. Validate UserGroup IDs and plan additive group_nodes bindings.
	if err := s.planGroupBindings(ctx, req.GroupIDs, plan); err != nil {
		return nil, err
	}

	// 8. Run full in-memory dry-run compilation before any DB write or external call.
	if err := s.dryRunCompileWizardPlan(ctx, plan); err != nil {
		return nil, err
	}

	return plan, nil
}

func (s *Server) planTargetMachine(ctx context.Context, req wizardRequest, plan *wizardPlan) error {
	wantNetMode := domain.NetworkModePublic
	wantEdge443 := domain.Edge443ModeNginxStreamSNI
	switch plan.template {
	case wizardTemplatePublicSingboxDirect:
		wantEdge443 = domain.Edge443ModeSingboxDirect
	case wizardTemplateNatReverseLanding:
		wantNetMode = domain.NetworkModeNatReverse
		wantEdge443 = domain.Edge443ModeSingboxDirect
	}

	mid := strings.TrimSpace(req.MachineID)
	if mid != "" {
		m, err := s.store.GetMachine(ctx, mid)
		if err != nil {
			return err
		}
		if m.NetworkMode != wantNetMode {
			return fmt.Errorf("%w: template %s requires machine network_mode %q (got %q)", domain.ErrInvalidInput, plan.template, wantNetMode, m.NetworkMode)
		}
		if plan.template == wizardTemplatePublicNginxStreamSNI && m.Edge443Mode != domain.Edge443ModeNginxStreamSNI {
			return fmt.Errorf("%w: template %s requires machine edge_443_mode %q (got %q)", domain.ErrInvalidInput, plan.template, domain.Edge443ModeNginxStreamSNI, m.Edge443Mode)
		}
		if plan.template == wizardTemplatePublicSingboxDirect && m.Edge443Mode != domain.Edge443ModeSingboxDirect {
			return fmt.Errorf("%w: template %s requires machine edge_443_mode %q (got %q)", domain.ErrInvalidInput, plan.template, domain.Edge443ModeSingboxDirect, m.Edge443Mode)
		}
		plan.targetMachine = *m
		plan.targetMachineIsNew = false
		return nil
	}

	if req.Machine == nil {
		return fmt.Errorf("%w: either machine_id or machine is required", domain.ErrInvalidInput)
	}
	name := strings.TrimSpace(req.Machine.Name)
	if name == "" {
		return fmt.Errorf("%w: machine.name is required", domain.ErrInvalidInput)
	}
	dnsMode := req.Machine.DNSMode
	if dnsMode == "" {
		dnsMode = domain.DNSModeSystem
	}
	if !dnsMode.Valid() {
		return fmt.Errorf("%w: invalid machine.dns_mode %q", domain.ErrInvalidInput, dnsMode)
	}
	dnsSettingsJSON, err := normalizeJSONObjectString(req.Machine.DNSSettingsJSON)
	if err != nil {
		return err
	}
	if _, err := compiler.ParseDNSSettings(dnsSettingsJSON); err != nil {
		return err
	}

	m := domain.Machine{
		ID:               uuid.NewString(),
		Name:             name,
		Region:           strings.TrimSpace(req.Machine.Region),
		PublicIP:         strings.TrimSpace(req.Machine.PublicIP),
		NetworkMode:      wantNetMode,
		Edge443Mode:      wantEdge443,
		DNSMode:          dnsMode,
		DNSSettingsJSON:  dnsSettingsJSON,
		OpsSSHEnabled:    req.Machine.OpsSSHEnabled,
		Status:           domain.MachineStatusOffline,
		CapabilitiesJSON: "{}",
		TelemetryJSON:    "{}",
	}
	if _, err := compiler.CompileDNS(ctx, m); err != nil {
		return err
	}
	plan.targetMachine = m
	plan.targetMachineIsNew = true
	return nil
}

func (s *Server) planDNSUpsert(ctx context.Context, req wizardRequest, hostDomain string, plan *wizardPlan) error {
	if req.DNS == nil || !req.DNS.Enabled {
		return nil
	}
	accessID := strings.TrimSpace(req.DNS.AccessID)
	if accessID == "" {
		return fmt.Errorf("%w: dns.access_id is required when dns.enabled is true", domain.ErrInvalidInput)
	}
	cred, err := s.store.GetAccessCredential(ctx, accessID)
	if err != nil {
		return err
	}
	normProv := cert.NormalizeProviderType(cred.ProviderType)
	if normProv != "cloudflare" && normProv != "alidns" && normProv != "dnspod" {
		return fmt.Errorf("%w: dns upsert unsupported for provider %q", domain.ErrInvalidInput, cred.ProviderType)
	}

	fqdn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(firstNonEmpty(req.DNS.FQDN, hostDomain))), ".")
	if err := validateWizardHostname(fqdn); err != nil {
		return fmt.Errorf("%w: invalid dns.fqdn: %v", domain.ErrInvalidInput, err)
	}

	value := strings.TrimSpace(firstNonEmpty(req.DNS.Value, plan.targetMachine.PublicIP))
	if value == "" {
		return fmt.Errorf("%w: dns.value (or machine.public_ip) is required when dns.enabled is true", domain.ErrInvalidInput)
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return fmt.Errorf("%w: invalid dns.value IP %q", domain.ErrInvalidInput, value)
	}

	recType := strings.ToUpper(strings.TrimSpace(req.DNS.RecordType))
	if recType == "" {
		if ip.To4() != nil {
			recType = "A"
		} else {
			recType = "AAAA"
		}
	}
	switch recType {
	case "A":
		if ip.To4() == nil {
			return fmt.Errorf("%w: dns.record_type A requires an IPv4 address", domain.ErrInvalidInput)
		}
		value = ip.To4().String()
	case "AAAA":
		if ip.To4() != nil {
			return fmt.Errorf("%w: dns.record_type AAAA requires an IPv6 address", domain.ErrInvalidInput)
		}
		value = ip.To16().String()
	default:
		return fmt.Errorf("%w: dns.record_type must be A or AAAA", domain.ErrInvalidInput)
	}

	plan.dnsPlan = &wizardDNSPlan{
		AccessID:   accessID,
		FQDN:       fqdn,
		RecordType: recType,
		Value:      value,
	}
	return nil
}

func (s *Server) planCertificate(ctx context.Context, req wizardRequest, hostDomain string, plan *wizardPlan) error {
	certID := strings.TrimSpace(req.CertificateID)
	if certID != "" {
		c, err := s.store.GetCertificate(ctx, certID)
		if err != nil {
			return err
		}
		plan.existingCert = c
		plan.plannedCertID = c.ID
		plan.certPlan = &wizardCertPlan{
			ExistingID:   c.ID,
			ACMEProvider: c.ACMEProvider,
			AccessID:     c.AccessID,
			Domains:      append([]string(nil), c.Domains...),
			IssueNow:     false,
		}
		return nil
	}

	if req.Cert == nil {
		return nil
	}

	domains := normalizeWizardDomains(req.Cert.Domains)
	if len(domains) == 0 && hostDomain != "" {
		domains = []string{hostDomain}
	}

	provider := strings.ToLower(strings.TrimSpace(req.Cert.ACMEProvider))
	if provider == "" {
		if strings.TrimSpace(req.Cert.CertPEM) != "" || strings.TrimSpace(req.Cert.KeyPEM) != "" {
			provider = "manual"
		} else {
			provider = "letsencrypt"
		}
	}

	var accessID *string
	if req.Cert.AccessID != nil && strings.TrimSpace(*req.Cert.AccessID) != "" {
		aid := strings.TrimSpace(*req.Cert.AccessID)
		if _, err := s.store.GetAccessCredential(ctx, aid); err != nil {
			return err
		}
		accessID = &aid
	}

	switch provider {
	case "manual":
		issued, err := cert.ParseAndValidatePEM(req.Cert.CertPEM, req.Cert.KeyPEM)
		if err != nil {
			return err
		}
		if len(domains) == 0 {
			domains = issued.Domains
		}
	case "self_signed":
		if len(domains) == 0 {
			return fmt.Errorf("%w: cert.domains or domain is required for self_signed certificate", domain.ErrInvalidInput)
		}
	case "letsencrypt", "letsencrypt_staging", "zerossl":
		if len(domains) == 0 {
			return fmt.Errorf("%w: cert.domains or domain is required for ACME certificate", domain.ErrInvalidInput)
		}
		if req.Cert.IssueNow && accessID == nil {
			return fmt.Errorf("%w: cert.access_id is required when cert.issue_now is true for ACME provider %q", domain.ErrInvalidInput, provider)
		}
	default:
		return fmt.Errorf("%w: unsupported cert.acme_provider %q", domain.ErrInvalidInput, provider)
	}

	plan.plannedCertID = uuid.NewString()
	plan.certInput = &cert.CertificateInput{
		Domains:       domains,
		ACMEProvider:  provider,
		ChallengeType: strings.TrimSpace(req.Cert.ChallengeType),
		AccessID:      accessID,
		AutoRenew:     req.Cert.AutoRenew,
		CertPEM:       req.Cert.CertPEM,
		KeyPEM:        req.Cert.KeyPEM,
		IssueNow:      req.Cert.IssueNow,
	}
	plan.certPlan = &wizardCertPlan{
		ACMEProvider: provider,
		AccessID:     accessID,
		Domains:      append([]string(nil), domains...),
		IssueNow:     req.Cert.IssueNow,
	}
	return nil
}

func (s *Server) planPublicNginxStreamSNI(ctx context.Context, req wizardRequest, hostDomain string, rate float64, tags []string, plan *wizardPlan) error {
	if hostDomain == "" {
		return fmt.Errorf("%w: domain is required for template %s", domain.ErrInvalidInput, wizardTemplatePublicNginxStreamSNI)
	}
	if plan.certPlan == nil {
		return fmt.Errorf("%w: certificate_id or cert is required for template %s", domain.ErrInvalidInput, wizardTemplatePublicNginxStreamSNI)
	}
	if err := validateCertCoversHost(plan.certPlan.Domains, hostDomain); err != nil {
		return err
	}

	prot := req.Protocols
	if prot == nil {
		prot = &wizardProtocolsInput{
			VLESSWS: &wizardVLESSWSInput{
				Enabled:    true,
				ListenPort: 10080,
				WSPath:     "/ws",
			},
		}
	}

	enableWS := prot.VLESSWS != nil && prot.VLESSWS.Enabled
	enableReality := prot.VLESSReality != nil && prot.VLESSReality.Enabled
	enableHy2 := prot.Hysteria2 != nil && prot.Hysteria2.Enabled
	if !enableWS && !enableReality && !enableHy2 {
		return fmt.Errorf("%w: at least one protocol (vless_ws, vless_reality, or hysteria2) must be enabled", domain.ErrInvalidInput)
	}

	if prot.HTTPPort < 0 || prot.HTTPPort > 65535 || prot.HTTPPort == 443 {
		return fmt.Errorf("%w: protocols.http_port must be in [1, 65535] and not 443", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(prot.DecoyURL) != "" {
		if _, err := url.ParseRequestURI(strings.TrimSpace(prot.DecoyURL)); err != nil {
			return fmt.Errorf("%w: invalid protocols.decoy_url: %v", domain.ErrInvalidInput, err)
		}
	}

	prefix := firstNonEmpty(req.NodePrefix, plan.targetMachine.Name, hostDomain)
	existingInbounds, err := s.loadExistingMachineInbounds(ctx, plan)
	if err != nil {
		return err
	}
	var (
		existingTargetNginx   []domain.NginxConfig
		existingTargetTunnels []domain.ReverseTunnel
	)
	if !plan.targetMachineIsNew {
		existingTargetNginx, err = s.store.ListNginxConfigsByMachine(ctx, plan.targetMachine.ID)
		if err != nil {
			return err
		}
		existingTargetTunnels, err = s.store.ListReverseTunnelsByMachine(ctx, plan.targetMachine.ID)
		if err != nil {
			return err
		}
	}

	usedTargetAllPorts := make(map[int]string)
	usedTargetNonInboundPorts := make(map[int]string)
	usedTargetUDPPorts := make(map[int]string)
	for _, inb := range existingInbounds {
		if inb.ListenPort > 0 {
			usedTargetAllPorts[inb.ListenPort] = fmt.Sprintf("inbound %q", inb.Tag)
			if inb.Protocol == domain.ProtocolHysteria2 {
				usedTargetUDPPorts[inb.ListenPort] = fmt.Sprintf("UDP inbound %q", inb.Tag)
			}
		}
	}
	for _, nc := range existingTargetNginx {
		if !nc.Enabled {
			continue
		}
		for _, p := range collectNginxConfigPorts(nc) {
			if _, exists := usedTargetAllPorts[p]; !exists {
				usedTargetAllPorts[p] = fmt.Sprintf("nginx config %q", nc.Name)
			}
			if _, exists := usedTargetNonInboundPorts[p]; !exists {
				usedTargetNonInboundPorts[p] = fmt.Sprintf("nginx config %q", nc.Name)
			}
		}
	}
	for _, tun := range existingTargetTunnels {
		if tun.EntryMachineID != plan.targetMachine.ID {
			continue
		}
		if tun.EntryLocalPort > 0 {
			if _, exists := usedTargetAllPorts[tun.EntryLocalPort]; !exists {
				usedTargetAllPorts[tun.EntryLocalPort] = fmt.Sprintf("reverse tunnel %q entry_local_port", tun.Name)
			}
			if _, exists := usedTargetNonInboundPorts[tun.EntryLocalPort]; !exists {
				usedTargetNonInboundPorts[tun.EntryLocalPort] = fmt.Sprintf("reverse tunnel %q entry_local_port", tun.Name)
			}
		}
		if tun.Transport == domain.TunnelTransportWireGuard {
			if wgPort, ok := parseWireGuardEndpointPort(tun.EntryListenEndpoint); ok {
				if _, exists := usedTargetUDPPorts[wgPort]; !exists {
					usedTargetUDPPorts[wgPort] = fmt.Sprintf("wireguard tunnel %q", tun.Name)
				}
			}
		}
	}

	httpPort := prot.HTTPPort
	if httpPort == 0 {
		excludePorts := []int{443}
		if enableWS && prot.VLESSWS.ListenPort > 0 {
			excludePorts = append(excludePorts, prot.VLESSWS.ListenPort)
		}
		if enableReality && prot.VLESSReality.ListenPort > 0 {
			excludePorts = append(excludePorts, prot.VLESSReality.ListenPort)
		}
		if enableHy2 && prot.Hysteria2.ListenPort > 0 {
			excludePorts = append(excludePorts, prot.Hysteria2.ListenPort)
		}
		allocPort, ok := firstFreePort(7443, 65535, usedTargetAllPorts, excludePorts...)
		if !ok {
			return fmt.Errorf("%w: no free protocols.http_port available on machine %s", domain.ErrConflict, plan.targetMachine.ID)
		}
		httpPort = allocPort
	} else if reason, occupied := usedTargetAllPorts[httpPort]; occupied {
		return fmt.Errorf("%w: protocols.http_port %d collides with existing %s on machine %s", domain.ErrConflict, httpPort, reason, plan.targetMachine.ID)
	}
	plannedInbounds := make([]domain.Inbound, 0, 3)

	var vlessWSInbound *domain.Inbound
	var wsPath string
	if enableWS {
		port := prot.VLESSWS.ListenPort
		if port == 0 {
			port = 10080
		}
		if port == httpPort {
			return fmt.Errorf("%w: vless_ws.listen_port (%d) must not equal protocols.http_port", domain.ErrConflict, port)
		}
		if reason, occupied := usedTargetNonInboundPorts[port]; occupied {
			return fmt.Errorf("%w: vless_ws.listen_port %d collides with existing %s on machine %s", domain.ErrConflict, port, reason, plan.targetMachine.ID)
		}
		wsPath = strings.TrimSpace(prot.VLESSWS.WSPath)
		if wsPath == "" {
			wsPath = "/ws"
		}
		if !strings.HasPrefix(wsPath, "/") {
			return fmt.Errorf("%w: vless_ws.ws_path must start with '/'", domain.ErrInvalidInput)
		}
		transportJSON, _ := json.Marshal(map[string]any{
			"type": "ws",
			"path": wsPath,
		})
		inb := domain.Inbound{
			ID:            uuid.NewString(),
			MachineID:     plan.targetMachine.ID,
			Tag:           firstNonEmpty(prot.VLESSWS.Tag, "vless-ws"),
			Protocol:      domain.ProtocolVLESS,
			Listen:        "127.0.0.1",
			ListenPort:    port,
			TLSMode:       domain.TLSModeNone,
			TransportJSON: string(transportJSON),
			SettingsJSON:  "{}",
			Enabled:       true,
		}
		if err := s.checkPlannedInboundConflicts(ctx, append(append([]domain.Inbound(nil), existingInbounds...), plannedInbounds...), inb); err != nil {
			return err
		}
		plannedInbounds = append(plannedInbounds, inb)
		vlessWSInbound = &plannedInbounds[len(plannedInbounds)-1]

		plan.nodes = append(plan.nodes, domain.Node{
			ID:              uuid.NewString(),
			Name:            prefix + " VLESS-WS",
			InboundID:       inb.ID,
			ServerAddr:      hostDomain,
			ServerPort:      443,
			SNI:             hostDomain,
			HostHeader:      hostDomain,
			TLSEnabled:      true,
			Rate:            rate,
			SortOrder:       len(plan.nodes) + 1,
			Tags:            tags,
			ExtraParamsJSON: "{}",
			Visible:         true,
		})
	}

	var realityInbound *domain.Inbound
	var realitySNI string
	if enableReality {
		port := prot.VLESSReality.ListenPort
		if port == 0 {
			port = 10443
		}
		if port == httpPort {
			return fmt.Errorf("%w: vless_reality.listen_port (%d) must not equal protocols.http_port", domain.ErrConflict, port)
		}
		if reason, occupied := usedTargetNonInboundPorts[port]; occupied {
			return fmt.Errorf("%w: vless_reality.listen_port %d collides with existing %s on machine %s", domain.ErrConflict, port, reason, plan.targetMachine.ID)
		}
		inb, pubKey, shortID, sni, fp, err := s.buildRealityInbound(
			plan.targetMachine.ID,
			firstNonEmpty(prot.VLESSReality.Tag, "vless-reality"),
			"127.0.0.1",
			port,
			prot.VLESSReality,
		)
		if err != nil {
			return err
		}
		if strings.EqualFold(sni, hostDomain) {
			return fmt.Errorf("%w: vless_reality.server_name (%q) must differ from domain (%q) under stream_sni_router", domain.ErrInvalidInput, sni, hostDomain)
		}
		if err := s.checkPlannedInboundConflicts(ctx, append(append([]domain.Inbound(nil), existingInbounds...), plannedInbounds...), inb); err != nil {
			return err
		}
		plannedInbounds = append(plannedInbounds, inb)
		realityInbound = &plannedInbounds[len(plannedInbounds)-1]
		realitySNI = sni

		extraJSON, _ := json.Marshal(map[string]any{
			"public_key":  pubKey,
			"short_id":    shortID,
			"fingerprint": fp,
			"flow":        "xtls-rprx-vision",
		})
		plan.nodes = append(plan.nodes, domain.Node{
			ID:              uuid.NewString(),
			Name:            prefix + " Reality",
			InboundID:       inb.ID,
			ServerAddr:      hostDomain,
			ServerPort:      443,
			SNI:             sni,
			TLSEnabled:      true,
			Rate:            rate,
			SortOrder:       len(plan.nodes) + 1,
			Tags:            tags,
			ExtraParamsJSON: string(extraJSON),
			Visible:         true,
		})
	}

	if enableHy2 {
		port := prot.Hysteria2.ListenPort
		if port == 0 {
			port = 8443
		}
		if reason, occupied := usedTargetUDPPorts[port]; occupied {
			return fmt.Errorf("%w: hysteria2.listen_port %d collides with existing %s on machine %s", domain.ErrConflict, port, reason, plan.targetMachine.ID)
		}
		inb, extraJSON, err := buildHysteria2Inbound(
			plan.targetMachine.ID,
			firstNonEmpty(prot.Hysteria2.Tag, "hy2"),
			"0.0.0.0",
			port,
			plan.plannedCertID,
			hostDomain,
			prot.Hysteria2,
		)
		if err != nil {
			return err
		}
		if err := s.checkPlannedInboundConflicts(ctx, append(append([]domain.Inbound(nil), existingInbounds...), plannedInbounds...), inb); err != nil {
			return err
		}
		plannedInbounds = append(plannedInbounds, inb)

		plan.nodes = append(plan.nodes, domain.Node{
			ID:              uuid.NewString(),
			Name:            prefix + " Hysteria2",
			InboundID:       inb.ID,
			ServerAddr:      hostDomain,
			ServerPort:      port,
			SNI:             hostDomain,
			TLSEnabled:      true,
			Rate:            rate,
			SortOrder:       len(plan.nodes) + 1,
			Tags:            tags,
			ExtraParamsJSON: extraJSON,
			Visible:         true,
		})
	}

	plan.targetInbounds = plannedInbounds

	// Build Nginx http_site (http_proxy_transport or http_decoy) on 127.0.0.1:<httpPort>
	certIDPtr := strPtr(plan.plannedCertID)
	var httpSite domain.NginxConfig
	if vlessWSInbound != nil {
		vars := compiler.HTTPProxyTransportVars{
			ListenAddr:    "127.0.0.1",
			UpstreamURL:   strings.TrimSpace(prot.DecoyURL),
			RedirectHTTP:  false,
			ProxyProtocol: false,
			Routes: []compiler.HTTPTransportRoute{
				{
					InboundID:  vlessWSInbound.ID,
					Transport:  "ws",
					Path:       wsPath,
					HostHeader: hostDomain,
				},
			},
		}
		varsBytes, _ := json.Marshal(vars)
		httpSite = domain.NginxConfig{
			ID:               uuid.NewString(),
			MachineID:        plan.targetMachine.ID,
			Kind:             domain.NginxKindHTTPSite,
			Name:             "wizard-http-proxy",
			Domains:          []string{hostDomain},
			ListenPorts:      []int{httpPort},
			CertificateID:    certIDPtr,
			TemplateID:       compiler.NginxTemplateHTTPProxyTransport,
			TemplateVarsJSON: string(varsBytes),
			Enabled:          true,
		}
	} else {
		vars := compiler.HTTPDecoyVars{
			ListenAddr:    "127.0.0.1",
			UpstreamURL:   strings.TrimSpace(prot.DecoyURL),
			RedirectHTTP:  false,
			ProxyProtocol: false,
		}
		varsBytes, _ := json.Marshal(vars)
		httpSite = domain.NginxConfig{
			ID:               uuid.NewString(),
			MachineID:        plan.targetMachine.ID,
			Kind:             domain.NginxKindHTTPSite,
			Name:             "wizard-http-decoy",
			Domains:          []string{hostDomain},
			ListenPorts:      []int{httpPort},
			CertificateID:    certIDPtr,
			TemplateID:       compiler.NginxTemplateHTTPDecoy,
			TemplateVarsJSON: string(varsBytes),
			Enabled:          true,
		}
	}

	// Build or merge into Nginx stream_sni_router on 0.0.0.0:443 with proxy_protocol: false
	httpBackend := fmt.Sprintf("127.0.0.1:%d", httpPort)
	var (
		targetRouter   *domain.NginxConfig
		conflicting443 *domain.NginxConfig
	)
	for i := range existingTargetNginx {
		nc := &existingTargetNginx[i]
		if !nc.Enabled || nc.Kind == domain.NginxKindSnippet {
			continue
		}
		if !slices.Contains(collectNginxConfigPorts(*nc), 443) {
			continue
		}
		if nc.Kind == domain.NginxKindStreamSNI && nc.TemplateID == compiler.NginxTemplateStreamSNIRouter {
			if targetRouter == nil {
				targetRouter = nc
			}
		} else if conflicting443 == nil {
			conflicting443 = nc
		}
	}
	if targetRouter == nil && conflicting443 != nil {
		return fmt.Errorf("%w: port 443 is already bound by existing nginx config %q on machine %s",
			domain.ErrConflict, conflicting443.Name, plan.targetMachine.ID)
	}

	if targetRouter != nil {
		prevCopy := *targetRouter
		prevCopy.Domains = append([]string(nil), targetRouter.Domains...)
		prevCopy.ListenPorts = append([]int(nil), targetRouter.ListenPorts...)

		var vars compiler.StreamSNIRouterVars
		if err := json.Unmarshal([]byte(targetRouter.TemplateVarsJSON), &vars); err != nil {
			return fmt.Errorf("%w: existing stream_sni_router has invalid template_vars_json", domain.ErrInvalidInput)
		}
		for _, existingRoute := range vars.Routes {
			if strings.EqualFold(existingRoute.SNI, hostDomain) {
				return fmt.Errorf("%w: sni %q is already routed in nginx config %q", domain.ErrConflict, hostDomain, targetRouter.Name)
			}
			if realityInbound != nil && strings.EqualFold(existingRoute.SNI, realitySNI) {
				return fmt.Errorf("%w: reality sni %q is already routed in nginx config %q", domain.ErrConflict, realitySNI, targetRouter.Name)
			}
		}
		vars.Routes = append(vars.Routes, compiler.StreamSNIRoute{
			SNI:     hostDomain,
			Backend: httpBackend,
		})
		if realityInbound != nil {
			vars.Routes = append(vars.Routes, compiler.StreamSNIRoute{
				SNI:       realitySNI,
				InboundID: realityInbound.ID,
			})
		}
		streamVarsBytes, _ := json.Marshal(vars)
		updated := *targetRouter
		updated.TemplateVarsJSON = string(streamVarsBytes)
		updated.Domains = mergeUniqueDomainsCaseInsensitive(targetRouter.Domains, []string{hostDomain})
		updated.ListenPorts = append([]int(nil), targetRouter.ListenPorts...)

		plan.nginxActions = []wizardNginxAction{
			{cfg: httpSite},
			{
				isUpdate: true,
				cfg:      updated,
				previous: &prevCopy,
			},
		}
	} else {
		streamRoutes := []compiler.StreamSNIRoute{
			{
				SNI:     hostDomain,
				Backend: httpBackend,
			},
		}
		if realityInbound != nil {
			streamRoutes = append(streamRoutes, compiler.StreamSNIRoute{
				SNI:       realitySNI,
				InboundID: realityInbound.ID,
			})
		}
		streamVars := compiler.StreamSNIRouterVars{
			Routes:         streamRoutes,
			DefaultBackend: httpBackend,
			ProxyProtocol:  false,
		}
		streamVarsBytes, _ := json.Marshal(streamVars)
		streamCfg := domain.NginxConfig{
			ID:               uuid.NewString(),
			MachineID:        plan.targetMachine.ID,
			Kind:             domain.NginxKindStreamSNI,
			Name:             "wizard-stream-sni",
			Domains:          []string{hostDomain},
			ListenPorts:      []int{443},
			TemplateID:       compiler.NginxTemplateStreamSNIRouter,
			TemplateVarsJSON: string(streamVarsBytes),
			Enabled:          true,
		}

		plan.nginxActions = []wizardNginxAction{
			{cfg: httpSite},
			{cfg: streamCfg},
		}
	}
	plan.summary = fmt.Sprintf("Provision public Nginx+SNI edge node %s (%s) with %d inbound(s) and %d nginx config(s)",
		plan.targetMachine.Name, hostDomain, len(plan.targetInbounds), len(plan.nginxActions))
	return nil
}

func (s *Server) planPublicSingboxDirect(ctx context.Context, req wizardRequest, hostDomain string, rate float64, tags []string, plan *wizardPlan) error {
	prot := req.Protocols
	if prot == nil {
		prot = &wizardProtocolsInput{
			VLESSReality: &wizardVLESSRealityInput{
				Enabled:         true,
				ListenPort:      443,
				ServerName:      "www.apple.com",
				HandshakeServer: "www.apple.com",
				HandshakePort:   443,
			},
		}
	}

	enableReality := prot.VLESSReality != nil && prot.VLESSReality.Enabled
	enableHy2 := prot.Hysteria2 != nil && prot.Hysteria2.Enabled
	enableWS := prot.VLESSWS != nil && prot.VLESSWS.Enabled
	if !enableReality && !enableHy2 && !enableWS {
		return fmt.Errorf("%w: at least one protocol (vless_reality, hysteria2, or vless_ws) must be enabled", domain.ErrInvalidInput)
	}

	serverAddr := firstNonEmpty(hostDomain, plan.targetMachine.PublicIP)
	if serverAddr == "" {
		return fmt.Errorf("%w: either domain or machine.public_ip is required for node server_addr", domain.ErrInvalidInput)
	}

	prefix := firstNonEmpty(req.NodePrefix, plan.targetMachine.Name, serverAddr)
	existingInbounds, err := s.loadExistingMachineInbounds(ctx, plan)
	if err != nil {
		return err
	}
	plannedInbounds := make([]domain.Inbound, 0, 3)

	if enableReality {
		port := prot.VLESSReality.ListenPort
		if port == 0 {
			port = 443
		}
		inb, pubKey, shortID, sni, fp, err := s.buildRealityInbound(
			plan.targetMachine.ID,
			firstNonEmpty(prot.VLESSReality.Tag, "vless-reality"),
			"0.0.0.0",
			port,
			prot.VLESSReality,
		)
		if err != nil {
			return err
		}
		if err := s.checkPlannedInboundConflicts(ctx, append(append([]domain.Inbound(nil), existingInbounds...), plannedInbounds...), inb); err != nil {
			return err
		}
		plannedInbounds = append(plannedInbounds, inb)

		extraJSON, _ := json.Marshal(map[string]any{
			"public_key":  pubKey,
			"short_id":    shortID,
			"fingerprint": fp,
			"flow":        "xtls-rprx-vision",
		})
		plan.nodes = append(plan.nodes, domain.Node{
			ID:              uuid.NewString(),
			Name:            prefix + " Reality",
			InboundID:       inb.ID,
			ServerAddr:      serverAddr,
			ServerPort:      port,
			SNI:             sni,
			TLSEnabled:      true,
			Rate:            rate,
			SortOrder:       len(plan.nodes) + 1,
			Tags:            tags,
			ExtraParamsJSON: string(extraJSON),
			Visible:         true,
		})
	}

	if enableHy2 {
		if plan.certPlan == nil {
			return fmt.Errorf("%w: certificate_id or cert is required when hysteria2 is enabled", domain.ErrInvalidInput)
		}
		if hostDomain == "" {
			return fmt.Errorf("%w: domain is required when hysteria2 is enabled", domain.ErrInvalidInput)
		}
		if err := validateCertCoversHost(plan.certPlan.Domains, hostDomain); err != nil {
			return err
		}

		port := prot.Hysteria2.ListenPort
		if port == 0 {
			if enableReality {
				port = 8443
			} else {
				port = 443
			}
		}
		inb, extraJSON, err := buildHysteria2Inbound(
			plan.targetMachine.ID,
			firstNonEmpty(prot.Hysteria2.Tag, "hy2"),
			"0.0.0.0",
			port,
			plan.plannedCertID,
			hostDomain,
			prot.Hysteria2,
		)
		if err != nil {
			return err
		}
		if err := s.checkPlannedInboundConflicts(ctx, append(append([]domain.Inbound(nil), existingInbounds...), plannedInbounds...), inb); err != nil {
			return err
		}
		plannedInbounds = append(plannedInbounds, inb)

		plan.nodes = append(plan.nodes, domain.Node{
			ID:              uuid.NewString(),
			Name:            prefix + " Hysteria2",
			InboundID:       inb.ID,
			ServerAddr:      hostDomain,
			ServerPort:      port,
			SNI:             hostDomain,
			TLSEnabled:      true,
			Rate:            rate,
			SortOrder:       len(plan.nodes) + 1,
			Tags:            tags,
			ExtraParamsJSON: extraJSON,
			Visible:         true,
		})
	}

	if enableWS {
		port := prot.VLESSWS.ListenPort
		if port == 0 {
			if enableReality || enableHy2 {
				port = 8443
			} else {
				port = 443
			}
		}
		wsPath := strings.TrimSpace(prot.VLESSWS.WSPath)
		if wsPath == "" {
			wsPath = "/ws"
		}
		if !strings.HasPrefix(wsPath, "/") {
			return fmt.Errorf("%w: vless_ws.ws_path must start with '/'", domain.ErrInvalidInput)
		}
		tlsMode := domain.TLSMode(strings.TrimSpace(prot.VLESSWS.TLSMode))
		if tlsMode == "" {
			if plan.certPlan != nil {
				tlsMode = domain.TLSModeACMECert
			} else {
				tlsMode = domain.TLSModeNone
			}
		}
		var certPtr *string
		settingsJSON := "{}"
		tlsEnabled := false
		sni := ""
		if tlsMode == domain.TLSModeACMECert {
			if plan.certPlan == nil || hostDomain == "" {
				return fmt.Errorf("%w: domain and certificate_id/cert are required for vless_ws acme_cert TLS", domain.ErrInvalidInput)
			}
			if err := validateCertCoversHost(plan.certPlan.Domains, hostDomain); err != nil {
				return err
			}
			certPtr = strPtr(plan.plannedCertID)
			sb, _ := json.Marshal(map[string]any{"server_name": hostDomain})
			settingsJSON = string(sb)
			tlsEnabled = true
			sni = hostDomain
		} else if tlsMode != domain.TLSModeNone {
			return fmt.Errorf("%w: vless_ws.tls_mode must be acme_cert or none", domain.ErrInvalidInput)
		}

		transportJSON, _ := json.Marshal(map[string]any{
			"type": "ws",
			"path": wsPath,
		})
		inb := domain.Inbound{
			ID:            uuid.NewString(),
			MachineID:     plan.targetMachine.ID,
			Tag:           firstNonEmpty(prot.VLESSWS.Tag, "vless-ws"),
			Protocol:      domain.ProtocolVLESS,
			Listen:        "0.0.0.0",
			ListenPort:    port,
			TLSMode:       tlsMode,
			CertificateID: certPtr,
			TransportJSON: string(transportJSON),
			SettingsJSON:  settingsJSON,
			Enabled:       true,
		}
		if err := s.checkPlannedInboundConflicts(ctx, append(append([]domain.Inbound(nil), existingInbounds...), plannedInbounds...), inb); err != nil {
			return err
		}
		plannedInbounds = append(plannedInbounds, inb)

		plan.nodes = append(plan.nodes, domain.Node{
			ID:              uuid.NewString(),
			Name:            prefix + " VLESS-WS",
			InboundID:       inb.ID,
			ServerAddr:      serverAddr,
			ServerPort:      port,
			SNI:             sni,
			HostHeader:      sni,
			TLSEnabled:      tlsEnabled,
			Rate:            rate,
			SortOrder:       len(plan.nodes) + 1,
			Tags:            tags,
			ExtraParamsJSON: "{}",
			Visible:         true,
		})
	}

	plan.targetInbounds = plannedInbounds
	plan.summary = fmt.Sprintf("Provision singbox_direct edge node %s (%s) with %d inbound(s) and 0 nginx configs",
		plan.targetMachine.Name, serverAddr, len(plan.targetInbounds))
	return nil
}

func (s *Server) planNatReverseLanding(ctx context.Context, req wizardRequest, hostDomain string, rate float64, tags []string, plan *wizardPlan) error {
	entryID := strings.TrimSpace(req.EntryMachineID)
	if entryID == "" {
		return fmt.Errorf("%w: entry_machine_id is required for template %s", domain.ErrInvalidInput, wizardTemplateNatReverseLanding)
	}
	if entryID == plan.targetMachine.ID {
		return fmt.Errorf("%w: entry_machine_id must differ from target machine_id", domain.ErrInvalidInput)
	}
	entryMach, err := s.store.GetMachine(ctx, entryID)
	if err != nil {
		return err
	}
	if entryMach.NetworkMode != domain.NetworkModePublic {
		return fmt.Errorf("%w: entry_machine_id %q must have network_mode \"public\" (got %q)", domain.ErrInvalidInput, entryID, entryMach.NetworkMode)
	}
	plan.entryMachine = entryMach

	// 1. Plan Landing Inbound on NAT Target (always bound to 127.0.0.1).
	li := req.LandingInbound
	if li == nil {
		li = &wizardLandingInboundInput{}
	}
	proto := li.Protocol
	if proto == "" {
		proto = domain.ProtocolVLESS
	}
	if proto != domain.ProtocolVLESS && proto != domain.ProtocolTrojan {
		return fmt.Errorf("%w: nat_reverse_landing landing_inbound.protocol must be vless or trojan", domain.ErrInvalidInput)
	}
	landingPort := li.ListenPort
	if landingPort == 0 {
		landingPort = 20443
	}
	if landingPort < 1 || landingPort > 65535 {
		return fmt.Errorf("%w: landing_inbound.listen_port must be between 1 and 65535", domain.ErrInvalidInput)
	}
	landingTLS := li.TLSMode
	if landingTLS == "" {
		landingTLS = domain.TLSModeNone
	}

	transportJSON := "{}"
	switch strings.ToLower(strings.TrimSpace(li.Transport)) {
	case "", "tcp":
	case "ws":
		wsPath := strings.TrimSpace(li.WSPath)
		if wsPath == "" {
			wsPath = "/ws"
		}
		if !strings.HasPrefix(wsPath, "/") {
			return fmt.Errorf("%w: landing_inbound.ws_path must start with '/'", domain.ErrInvalidInput)
		}
		tb, _ := json.Marshal(map[string]any{"type": "ws", "path": wsPath})
		transportJSON = string(tb)
	default:
		return fmt.Errorf("%w: unsupported landing_inbound.transport %q", domain.ErrInvalidInput, li.Transport)
	}

	landingTag := firstNonEmpty(li.Tag, "nat-landing")
	var (
		landingInb   domain.Inbound
		nodeExtra    = "{}"
		landingSNI   string
		nodeTLSEnbl  bool
		existingInbs []domain.Inbound
	)
	existingInbs, err = s.loadExistingMachineInbounds(ctx, plan)
	if err != nil {
		return err
	}

	switch landingTLS {
	case domain.TLSModeNone:
		landingInb = domain.Inbound{
			ID:            uuid.NewString(),
			MachineID:     plan.targetMachine.ID,
			Tag:           landingTag,
			Protocol:      proto,
			Listen:        "127.0.0.1",
			ListenPort:    landingPort,
			TLSMode:       domain.TLSModeNone,
			TransportJSON: transportJSON,
			SettingsJSON:  "{}",
			Enabled:       true,
		}
	case domain.TLSModeACMECert:
		sniHost := firstNonEmpty(li.ServerName, hostDomain)
		if plan.certPlan == nil || sniHost == "" {
			return fmt.Errorf("%w: certificate_id/cert and server_name/domain required for landing_inbound acme_cert", domain.ErrInvalidInput)
		}
		if err := validateCertCoversHost(plan.certPlan.Domains, sniHost); err != nil {
			return err
		}
		sb, _ := json.Marshal(map[string]any{"server_name": sniHost})
		landingInb = domain.Inbound{
			ID:            uuid.NewString(),
			MachineID:     plan.targetMachine.ID,
			Tag:           landingTag,
			Protocol:      proto,
			Listen:        "127.0.0.1",
			ListenPort:    landingPort,
			TLSMode:       domain.TLSModeACMECert,
			CertificateID: strPtr(plan.plannedCertID),
			TransportJSON: transportJSON,
			SettingsJSON:  string(sb),
			Enabled:       true,
		}
		landingSNI = sniHost
		nodeTLSEnbl = true
	case domain.TLSModeReality:
		if proto != domain.ProtocolVLESS {
			return fmt.Errorf("%w: landing_inbound reality requires protocol vless", domain.ErrInvalidInput)
		}
		rInput := &wizardVLESSRealityInput{
			Enabled:         true,
			Tag:             landingTag,
			ListenPort:      landingPort,
			ServerName:      li.ServerName,
			HandshakeServer: li.HandshakeServer,
			HandshakePort:   li.HandshakePort,
			PrivateKey:      li.PrivateKey,
			PublicKey:       li.PublicKey,
			ShortID:         li.ShortID,
		}
		var pubKey, shortID, sni, fp string
		landingInb, pubKey, shortID, sni, fp, err = s.buildRealityInbound(plan.targetMachine.ID, landingTag, "127.0.0.1", landingPort, rInput)
		if err != nil {
			return err
		}
		landingInb.TransportJSON = transportJSON
		eb, _ := json.Marshal(map[string]any{
			"public_key":  pubKey,
			"short_id":    shortID,
			"fingerprint": fp,
			"flow":        "xtls-rprx-vision",
		})
		nodeExtra = string(eb)
		landingSNI = sni
		nodeTLSEnbl = true
	default:
		return fmt.Errorf("%w: unsupported landing_inbound.tls_mode %q", domain.ErrInvalidInput, landingTLS)
	}

	if err := s.checkPlannedInboundConflicts(ctx, existingInbs, landingInb); err != nil {
		return err
	}
	plan.targetInbounds = []domain.Inbound{landingInb}

	// 2. Plan ReverseTunnel and enforce Entry machine collision guards.
	tunIn := req.Tunnel
	if tunIn == nil {
		tunIn = &wizardTunnelInput{}
	}
	transport := tunIn.Transport
	if transport == "" {
		transport = domain.TunnelTransportWSSYamux
	}
	if !transport.Valid() {
		return fmt.Errorf("%w: invalid tunnel.transport %q", domain.ErrInvalidInput, transport)
	}
	entryLocalPort := tunIn.EntryLocalPort
	if entryLocalPort == 0 {
		entryLocalPort = 18443
	}
	if entryLocalPort < 1 || entryLocalPort > 65535 {
		return fmt.Errorf("%w: tunnel.entry_local_port must be between 1 and 65535", domain.ErrInvalidInput)
	}

	entryTunnels, err := s.store.ListReverseTunnelsByMachine(ctx, entryID)
	if err != nil {
		return err
	}
	entryInbounds, err := s.store.ListInboundsByMachine(ctx, entryID)
	if err != nil {
		return err
	}

	// Collision guards on entry_machine_id:
	// (a) entry_local_port vs existing reverse_tunnels on Entry machine
	for _, existing := range entryTunnels {
		if existing.EntryMachineID == entryID && existing.EntryLocalPort == entryLocalPort {
			return fmt.Errorf("%w: entry_local_port %d is already used by tunnel %q on entry machine %s",
				domain.ErrConflict, entryLocalPort, existing.Name, entryID)
		}
	}
	// (b) entry_local_port vs existing Entry inbounds.listen_port
	for _, existingInb := range entryInbounds {
		if existingInb.ListenPort == entryLocalPort {
			return fmt.Errorf("%w: entry_local_port %d collides with existing inbound %q on entry machine %s",
				domain.ErrConflict, entryLocalPort, existingInb.Tag, entryID)
		}
	}

	// Collect Entry UDP ports for WireGuard / QUICMux listen_port auto-allocation / collision guard.
	usedEntryUDPPorts := make(map[int]string)
	if transport == domain.TunnelTransportQUICMux {
		usedEntryUDPPorts[entryLocalPort] = "this tunnel's loopback UDP forwarding"
	}
	for _, existing := range entryTunnels {
		if existing.EntryMachineID != entryID || !existing.Enabled {
			continue
		}
		if tunnelHasUDPForward(existing) && (existing.Protocols == "" || existing.Protocols == domain.TunnelProtocolAuto) {
			inbound, err := s.store.GetInbound(ctx, existing.TargetInboundID)
			if err != nil {
				return err
			}
			existing.Protocols = resolvedTunnelProtocolMode(existing.Protocols, inbound.Protocol)
		}
		if existing.EntryLocalPort > 0 && tunnelHasUDPForward(existing) {
			usedEntryUDPPorts[existing.EntryLocalPort] = fmt.Sprintf("loopback UDP forwarding for tunnel %q", existing.Name)
		}
		if p, ok := extractReverseTunnelEntryPublicUDPPort(existing); ok {
			if _, exists := usedEntryUDPPorts[p]; !exists {
				usedEntryUDPPorts[p] = fmt.Sprintf("%s tunnel %q", existing.Transport, existing.Name)
			}
		}
	}
	for _, existingInb := range entryInbounds {
		if !existingInb.Enabled || existingInb.Protocol != domain.ProtocolHysteria2 {
			continue
		}
		if existingInb.ListenPort > 0 {
			if _, exists := usedEntryUDPPorts[existingInb.ListenPort]; !exists {
				usedEntryUDPPorts[existingInb.ListenPort] = fmt.Sprintf("UDP inbound %q", existingInb.Tag)
			}
		}
		if ranges, rErr := extractInboundHysteria2UDPRanges(existingInb); rErr == nil {
			for _, r := range ranges {
				start := r.Start
				if start < 29443 {
					start = 29443
				}
				for p := start; p <= r.End; p++ {
					if _, exists := usedEntryUDPPorts[p]; !exists {
						usedEntryUDPPorts[p] = fmt.Sprintf("UDP inbound %q", existingInb.Tag)
					}
				}
			}
		}
	}

	tunID := uuid.NewString()
	endpoint := strings.TrimSpace(tunIn.EntryListenEndpoint)
	entryHost := firstNonEmpty(hostDomain, entryMach.PublicIP)
	if transport == domain.TunnelTransportQUICMux {
		if endpoint == "" {
			ip, parseErr := netip.ParseAddr(strings.TrimSpace(entryMach.PublicIP))
			ip = ip.Unmap()
			if parseErr != nil || !isWizardQUICPublicIP(ip) {
				return fmt.Errorf("%w: 入口边缘服务器的公网地址无法自动用于 QUIC 回连，请填写直连域名或完整端点", domain.ErrInvalidInput)
			}
			entryHost = ip.String()
		} else if validateWizardHostname(endpoint) == nil {
			entryHost = strings.TrimSuffix(strings.ToLower(endpoint), ".")
			endpoint = ""
		}
	}
	if endpoint == "" {
		if entryHost == "" {
			return fmt.Errorf("%w: tunnel.entry_listen_endpoint is required", domain.ErrInvalidInput)
		}
		switch transport {
		case domain.TunnelTransportWireGuard:
			allocPort, ok := firstFreePort(51820, 65535, usedEntryUDPPorts)
			if !ok {
				return fmt.Errorf("%w: no free WireGuard UDP listen_port available on entry machine %s", domain.ErrConflict, entryID)
			}
			endpoint = net.JoinHostPort(entryHost, strconv.Itoa(allocPort))
		case domain.TunnelTransportQUICMux:
			allocPort, ok := firstFreePort(29443, 65535, usedEntryUDPPorts)
			if !ok {
				return fmt.Errorf("%w: no free QUIC UDP listen_port available on entry machine %s", domain.ErrConflict, entryID)
			}
			endpoint = fmt.Sprintf("quic://%s", net.JoinHostPort(entryHost, strconv.Itoa(allocPort)))
		default:
			endpoint = fmt.Sprintf("wss://%s:9443/el-tun-%s", entryHost, tunID[:8])
		}
	}
	if err := validateReverseTunnelEndpoint(transport, endpoint); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}
	var tunnelCertID *string
	if transport == domain.TunnelTransportQUICMux || (transport == domain.TunnelTransportWSSYamux && strings.HasPrefix(strings.ToLower(endpoint), "wss://")) {
		tunnelCertID, err = s.selectWizardTunnelCertificate(ctx, endpoint)
		if err != nil {
			return err
		}
		if tunnelCertID == nil {
			plan.warnings = append(plan.warnings, "公网入口没有匹配域名的可用托管证书。反向隧道将使用自签证书，落地边缘节点不会验证入口证书。")
		}
	}

	// (c) duplicate WireGuard UDP listen_port on Entry machine
	if transport == domain.TunnelTransportWireGuard {
		wgPort, ok := parseWireGuardEndpointPort(endpoint)
		if !ok {
			return fmt.Errorf("%w: invalid wireguard entry_listen_endpoint %q", domain.ErrInvalidInput, endpoint)
		}
		if reason, occupied := usedEntryUDPPorts[wgPort]; occupied {
			return fmt.Errorf("%w: wireguard UDP listen_port %d collides with existing %s on entry machine %s",
				domain.ErrConflict, wgPort, reason, entryID)
		}
	}
	// (d) duplicate wss_yamux (scheme, host, port, wsPath) on Entry machine
	if transport == domain.TunnelTransportWSSYamux {
		candKey, err := normalizeWSSYamuxRouteKey(endpoint)
		if err != nil {
			return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		}
		for _, existing := range entryTunnels {
			if existing.EntryMachineID != entryID || existing.Transport != domain.TunnelTransportWSSYamux {
				continue
			}
			existKey, kErr := normalizeWSSYamuxRouteKey(existing.EntryListenEndpoint)
			if kErr == nil && existKey == candKey {
				return fmt.Errorf("%w: wss_yamux endpoint %q collides with existing tunnel %q on entry machine %s",
					domain.ErrConflict, endpoint, existing.Name, entryID)
			}
		}
	}

	secretEnc, err := s.generateEncryptedTunnelSecretBundle(ctx, tunID)
	if err != nil {
		return err
	}
	tunName := firstNonEmpty(tunIn.Name, plan.targetMachine.Name+"-rev")
	plan.reverseTunnel = &domain.ReverseTunnel{
		ID:                  tunID,
		Name:                tunName,
		EntryMachineID:      entryID,
		TargetMachineID:     plan.targetMachine.ID,
		Transport:           transport,
		EntryListenEndpoint: endpoint,
		EntryLocalPort:      entryLocalPort,
		CertificateID:       tunnelCertID,
		TargetInboundID:     landingInb.ID,
		CongestionControl:   domain.TunnelCCBBR,
		SecretEnc:           secretEnc,
		Status:              "pending",
		Enabled:             true,
	}
	if err := s.checkReverseTunnelPorts(ctx, entryInbounds, entryTunnels, plan.reverseTunnel, landingInb, "", ""); err != nil {
		return err
	}

	// 3. Plan Entry forwarding (stream_sni, direct_port, or outbound_route).
	ef := req.EntryForward
	if ef == nil {
		ef = &wizardEntryForwardInput{}
	}
	fwdMode := strings.ToLower(strings.TrimSpace(ef.Mode))
	if fwdMode == "" {
		switch {
		case strings.TrimSpace(ef.OutboundTag) != "" || strings.TrimSpace(ef.RouteMatchJSON) != "" || strings.TrimSpace(ef.EntryInboundID) != "":
			fwdMode = "outbound_route"
		case (strings.TrimSpace(ef.SNI) != "" || hostDomain != "") && entryMach.Edge443Mode == domain.Edge443ModeNginxStreamSNI:
			fwdMode = "stream_sni"
		default:
			fwdMode = "direct_port"
		}
	}

	var nodePort int
	var nodeSNI = landingSNI
	localBackend := fmt.Sprintf("127.0.0.1:%d", entryLocalPort)

	existingEntryNginx, err := s.store.ListNginxConfigsByMachine(ctx, entryID)
	if err != nil {
		return err
	}

	switch fwdMode {
	case "stream_sni":
		publicPort := ef.PublicPort
		if publicPort == 0 {
			publicPort = 443
		}
		if publicPort < 1 || publicPort > 65535 {
			return fmt.Errorf("%w: entry_forward.public_port must be between 1 and 65535", domain.ErrInvalidInput)
		}
		sni := firstNonEmpty(ef.SNI, landingSNI, hostDomain)
		if sni == "" {
			return fmt.Errorf("%w: entry_forward.sni or domain is required for stream_sni forwarding", domain.ErrInvalidInput)
		}
		if err := validateWizardHostname(sni); err != nil {
			return fmt.Errorf("%w: invalid entry_forward.sni: %v", domain.ErrInvalidInput, err)
		}

		var targetRouter *domain.NginxConfig
		for i := range existingEntryNginx {
			nc := &existingEntryNginx[i]
			if !nc.Enabled || nc.Kind != domain.NginxKindStreamSNI || nc.TemplateID != compiler.NginxTemplateStreamSNIRouter {
				continue
			}
			ports := nc.ListenPorts
			if len(ports) == 0 {
				ports = []int{443}
			}
			for _, p := range ports {
				if p == publicPort {
					targetRouter = nc
					break
				}
			}
			if targetRouter != nil {
				break
			}
		}

		if targetRouter != nil {
			prevCopy := *targetRouter
			prevCopy.Domains = append([]string(nil), targetRouter.Domains...)
			prevCopy.ListenPorts = append([]int(nil), targetRouter.ListenPorts...)
			var vars compiler.StreamSNIRouterVars
			if err := json.Unmarshal([]byte(targetRouter.TemplateVarsJSON), &vars); err != nil {
				return fmt.Errorf("%w: existing entry stream_sni_router has invalid template_vars_json", domain.ErrInvalidInput)
			}
			for _, existingRoute := range vars.Routes {
				if strings.EqualFold(existingRoute.SNI, sni) {
					return fmt.Errorf("%w: sni %q is already routed in entry nginx config %q", domain.ErrConflict, sni, targetRouter.Name)
				}
			}
			vars.Routes = append(vars.Routes, compiler.StreamSNIRoute{
				SNI:     sni,
				Backend: localBackend,
			})
			vb, _ := json.Marshal(vars)
			updated := *targetRouter
			updated.TemplateVarsJSON = string(vb)
			updated.Domains = mergeUniqueDomainsCaseInsensitive(targetRouter.Domains, []string{sni})
			updated.ListenPorts = append([]int(nil), targetRouter.ListenPorts...)
			plan.nginxActions = append(plan.nginxActions, wizardNginxAction{
				isUpdate: true,
				cfg:      updated,
				previous: &prevCopy,
			})
		} else {
			defaultBackend := firstNonEmpty(ef.DefaultBackend, localBackend)
			vars := compiler.StreamSNIRouterVars{
				Routes: []compiler.StreamSNIRoute{
					{SNI: sni, Backend: localBackend},
				},
				DefaultBackend: defaultBackend,
				ProxyProtocol:  false,
			}
			vb, _ := json.Marshal(vars)
			plan.nginxActions = append(plan.nginxActions, wizardNginxAction{
				cfg: domain.NginxConfig{
					ID:               uuid.NewString(),
					MachineID:        entryID,
					Kind:             domain.NginxKindStreamSNI,
					Name:             "wizard-entry-sni-" + tunID[:8],
					Domains:          []string{sni},
					ListenPorts:      []int{publicPort},
					TemplateID:       compiler.NginxTemplateStreamSNIRouter,
					TemplateVarsJSON: string(vb),
					Enabled:          true,
				},
			})
		}
		nodePort = publicPort
		if nodeSNI == "" {
			nodeSNI = sni
		}

	case "direct_port":
		usedEntryTCPPorts := make(map[int]string)
		for _, existingInb := range entryInbounds {
			if existingInb.ListenPort > 0 {
				usedEntryTCPPorts[existingInb.ListenPort] = fmt.Sprintf("entry inbound %q", existingInb.Tag)
			}
		}
		for _, nc := range existingEntryNginx {
			if !nc.Enabled {
				continue
			}
			for _, p := range collectNginxConfigPorts(nc) {
				if _, exists := usedEntryTCPPorts[p]; !exists {
					usedEntryTCPPorts[p] = fmt.Sprintf("nginx config %q", nc.Name)
				}
			}
		}
		for _, existing := range entryTunnels {
			if existing.EntryMachineID == entryID && existing.EntryLocalPort > 0 {
				if _, exists := usedEntryTCPPorts[existing.EntryLocalPort]; !exists {
					usedEntryTCPPorts[existing.EntryLocalPort] = fmt.Sprintf("reverse tunnel %q entry_local_port", existing.Name)
				}
			}
		}
		usedEntryTCPPorts[entryLocalPort] = "current tunnel entry_local_port"

		publicPort := ef.PublicPort
		if publicPort < 0 || publicPort > 65535 {
			return fmt.Errorf("%w: entry_forward.public_port must be between 1 and 65535", domain.ErrInvalidInput)
		}
		if publicPort == 0 {
			allocPort, ok := firstFreePort(20443, 65535, usedEntryTCPPorts)
			if !ok {
				return fmt.Errorf("%w: no free direct_port available on entry machine %s", domain.ErrConflict, entryID)
			}
			publicPort = allocPort
		} else if reason, occupied := usedEntryTCPPorts[publicPort]; occupied {
			return fmt.Errorf("%w: entry_forward.public_port %d collides with existing %s on entry machine %s",
				domain.ErrConflict, publicPort, reason, entryID)
		}
		rawContent := fmt.Sprintf("server {\n    listen 0.0.0.0:%d;\n    proxy_pass %s;\n}\n", publicPort, localBackend)
		plan.nginxActions = append(plan.nginxActions, wizardNginxAction{
			cfg: domain.NginxConfig{
				ID:               uuid.NewString(),
				MachineID:        entryID,
				Kind:             domain.NginxKindStreamSNI,
				Name:             "wizard-entry-port-" + tunID[:8],
				Domains:          []string{},
				ListenPorts:      []int{publicPort},
				TemplateID:       compiler.NginxTemplateRaw,
				TemplateVarsJSON: "{}",
				RawContent:       rawContent,
				Enabled:          true,
			},
		})
		nodePort = publicPort

	case "outbound_route":
		publicPort := ef.PublicPort
		if publicPort == 0 {
			publicPort = entryLocalPort
		}
		if publicPort < 1 || publicPort > 65535 {
			return fmt.Errorf("%w: entry_forward.public_port must be between 1 and 65535", domain.ErrInvalidInput)
		}
		outboundTag := firstNonEmpty(ef.OutboundTag, "rev-"+tunID[:8])
		if err := validateBuiltinOutboundTag(outboundTag); err != nil {
			return err
		}
		existingOutbounds, err := s.store.ListOutboundsByMachine(ctx, entryID)
		if err != nil {
			return err
		}
		for _, item := range existingOutbounds {
			if strings.TrimSpace(item.Tag) == outboundTag {
				return fmt.Errorf("%w: outbound tag %q already exists on entry machine %s", domain.ErrConflict, outboundTag, entryID)
			}
		}
		outSettings, _ := json.Marshal(map[string]any{
			"override_address": "127.0.0.1",
			"override_port":    entryLocalPort,
		})
		out := domain.Outbound{
			ID:           uuid.NewString(),
			MachineID:    entryID,
			Tag:          outboundTag,
			Type:         domain.OutboundTypeDirect,
			SettingsJSON: string(outSettings),
			Enabled:      true,
		}

		matchJSON := strings.TrimSpace(ef.RouteMatchJSON)
		if matchJSON == "" {
			if einID := strings.TrimSpace(ef.EntryInboundID); einID != "" {
				ein, err := s.store.GetInbound(ctx, einID)
				if err != nil {
					return err
				}
				if ein.MachineID != entryID {
					return fmt.Errorf("%w: entry_forward.entry_inbound_id %q does not belong to entry machine %q", domain.ErrInvalidInput, einID, entryID)
				}
				mb, _ := json.Marshal(map[string]any{"inbound": []string{ein.Tag}})
				matchJSON = string(mb)
			} else {
				mb, _ := json.Marshal(map[string]any{"port": []int{publicPort}})
				matchJSON = string(mb)
			}
		} else {
			var err error
			matchJSON, err = normalizeJSONObjectString(matchJSON)
			if err != nil {
				return fmt.Errorf("%w: invalid entry_forward.route_match_json", domain.ErrInvalidInput)
			}
		}

		priority := ef.RoutePriority
		if priority < 0 {
			return fmt.Errorf("%w: entry_forward.route_priority must be >= 0", domain.ErrInvalidInput)
		}
		if priority == 0 {
			priority = 100
		}
		rule := domain.RouteRule{
			ID:          uuid.NewString(),
			MachineID:   entryID,
			Priority:    priority,
			MatchJSON:   matchJSON,
			OutboundTag: outboundTag,
			Enabled:     true,
		}
		plan.entryOutbounds = append(plan.entryOutbounds, out)
		plan.entryRules = append(plan.entryRules, rule)
		nodePort = publicPort

	default:
		return fmt.Errorf("%w: unsupported entry_forward.mode %q", domain.ErrInvalidInput, ef.Mode)
	}

	serverAddr := firstNonEmpty(hostDomain, entryMach.PublicIP)
	if serverAddr == "" {
		return fmt.Errorf("%w: domain or entry machine public_ip is required for logical node server_addr", domain.ErrInvalidInput)
	}
	prefix := firstNonEmpty(req.NodePrefix, plan.targetMachine.Name, serverAddr)
	plan.nodes = []domain.Node{
		{
			ID:              uuid.NewString(),
			Name:            prefix + " NAT",
			InboundID:       landingInb.ID,
			EntryMachineID:  strPtr(entryID),
			ServerAddr:      serverAddr,
			ServerPort:      nodePort,
			SNI:             nodeSNI,
			TLSEnabled:      nodeTLSEnbl,
			Rate:            rate,
			SortOrder:       1,
			Tags:            tags,
			ExtraParamsJSON: nodeExtra,
			Visible:         true,
		},
	}

	plan.summary = fmt.Sprintf("Provision NAT reverse landing %s via entry %s (%s, %s port %d)",
		plan.targetMachine.Name, entryMach.Name, transport, fwdMode, nodePort)
	return nil
}

func (s *Server) planGroupBindings(ctx context.Context, groupIDs []string, plan *wizardPlan) error {
	cleanIDs := normalizeWizardStringSlice(groupIDs)
	if len(cleanIDs) == 0 {
		return nil
	}
	newNodeIDs := make([]string, 0, len(plan.nodes))
	for _, n := range plan.nodes {
		newNodeIDs = append(newNodeIDs, n.ID)
	}
	for _, gid := range cleanIDs {
		grp, err := s.store.GetUserGroup(ctx, gid)
		if err != nil {
			return err
		}
		existingNodes, err := s.store.ListNodesForGroup(ctx, gid)
		if err != nil {
			return err
		}
		existingIDs := make([]string, 0, len(existingNodes))
		for _, n := range existingNodes {
			existingIDs = append(existingIDs, n.ID)
		}
		mergedIDs := mergeUniqueIDs(existingIDs, newNodeIDs)
		plan.groupBindings = append(plan.groupBindings, wizardGroupBinding{
			GroupID:         gid,
			GroupName:       grp.Name,
			ExistingNodeIDs: existingIDs,
			AddedNodeIDs:    append([]string(nil), newNodeIDs...),
			MergedNodeIDs:   mergedIDs,
		})
	}
	return nil
}

func (s *Server) dryRunCompileWizardPlan(ctx context.Context, plan *wizardPlan) error {
	// Dry-run Target machine.
	var (
		existingTargetInbounds  []domain.Inbound
		existingTargetOutbounds []domain.Outbound
		existingTargetRules     []domain.RouteRule
		existingTargetNginx     []domain.NginxConfig
		existingTargetTunnels   []domain.ReverseTunnel
		err                     error
	)
	if !plan.targetMachineIsNew {
		existingTargetInbounds, err = s.store.ListInboundsByMachine(ctx, plan.targetMachine.ID)
		if err != nil {
			return err
		}
		existingTargetOutbounds, err = s.store.ListOutboundsByMachine(ctx, plan.targetMachine.ID)
		if err != nil {
			return err
		}
		existingTargetRules, err = s.store.ListRouteRulesByMachine(ctx, plan.targetMachine.ID)
		if err != nil {
			return err
		}
		existingTargetNginx, err = s.store.ListNginxConfigsByMachine(ctx, plan.targetMachine.ID)
		if err != nil {
			return err
		}
		existingTargetTunnels, err = s.store.ListReverseTunnelsByMachine(ctx, plan.targetMachine.ID)
		if err != nil {
			return err
		}
	}

	targetCertPaths := make(map[string]compiler.CertPaths)
	if !plan.targetMachineIsNew {
		targetCertPaths, err = s.buildValidationCertPaths(ctx, plan.targetMachine.ID, nil)
		if err != nil {
			return err
		}
	}
	if plan.plannedCertID != "" {
		if _, ok := targetCertPaths[plan.plannedCertID]; !ok {
			cPath, kPath := cert.DefaultCertPaths(plan.plannedCertID)
			targetCertPaths[plan.plannedCertID] = compiler.CertPaths{CertPath: cPath, KeyPath: kPath}
		}
	}

	targetInbounds := append(append([]domain.Inbound(nil), existingTargetInbounds...), plan.targetInbounds...)
	targetNginx := append([]domain.NginxConfig(nil), existingTargetNginx...)
	if plan.template != wizardTemplateNatReverseLanding {
		for _, act := range plan.nginxActions {
			targetNginx = applyNginxAction(targetNginx, act)
		}
	}
	targetTunnels := append([]domain.ReverseTunnel(nil), existingTargetTunnels...)
	if plan.reverseTunnel != nil {
		targetTunnels = append(targetTunnels, *plan.reverseTunnel)
	}

	compiledTarget, targetNginxFiles, err := s.compileDryRunSnapshot(
		ctx,
		plan.targetMachine,
		targetInbounds,
		existingTargetOutbounds,
		existingTargetRules,
		targetNginx,
		targetTunnels,
		nil,
		targetCertPaths,
	)
	if err != nil {
		return err
	}

	plan.compiledPreview = wizardCompiledPreview{
		TargetSingboxSHA256: compiledTarget.SHA256,
		TargetNginxFiles:    targetNginxFiles,
		TargetDNSMode:       string(plan.targetMachine.DNSMode),
	}

	// Dry-run Entry machine for nat_reverse_landing.
	if plan.entryMachine != nil {
		entryID := plan.entryMachine.ID
		entryInbounds, err := s.store.ListInboundsByMachine(ctx, entryID)
		if err != nil {
			return err
		}
		entryOutbounds, err := s.store.ListOutboundsByMachine(ctx, entryID)
		if err != nil {
			return err
		}
		entryRules, err := s.store.ListRouteRulesByMachine(ctx, entryID)
		if err != nil {
			return err
		}
		entryNginx, err := s.store.ListNginxConfigsByMachine(ctx, entryID)
		if err != nil {
			return err
		}
		entryTunnels, err := s.store.ListReverseTunnelsByMachine(ctx, entryID)
		if err != nil {
			return err
		}
		var tunnelCertID *string
		if plan.reverseTunnel != nil {
			tunnelCertID = plan.reverseTunnel.CertificateID
		}
		entryCertPaths, err := s.buildValidationCertPaths(ctx, entryID, tunnelCertID)
		if err != nil {
			return err
		}

		mergedOutbounds := append(append([]domain.Outbound(nil), entryOutbounds...), plan.entryOutbounds...)
		mergedRules := append(append([]domain.RouteRule(nil), entryRules...), plan.entryRules...)
		mergedNginx := append([]domain.NginxConfig(nil), entryNginx...)
		for _, act := range plan.nginxActions {
			mergedNginx = applyNginxAction(mergedNginx, act)
		}
		mergedTunnels := append(append([]domain.ReverseTunnel(nil), entryTunnels...), *plan.reverseTunnel)

		extraInbounds := make(map[string]domain.Inbound, len(plan.targetInbounds))
		for _, inb := range plan.targetInbounds {
			extraInbounds[inb.ID] = inb
		}

		compiledEntry, entryNginxFiles, err := s.compileDryRunSnapshot(
			ctx,
			*plan.entryMachine,
			entryInbounds,
			mergedOutbounds,
			mergedRules,
			mergedNginx,
			mergedTunnels,
			extraInbounds,
			entryCertPaths,
		)
		if err != nil {
			return err
		}
		plan.compiledPreview.EntrySingboxSHA256 = compiledEntry.SHA256
		plan.compiledPreview.EntryNginxFiles = entryNginxFiles
	}

	return nil
}

func (s *Server) compileDryRunSnapshot(
	ctx context.Context,
	machine domain.Machine,
	inbounds []domain.Inbound,
	outbounds []domain.Outbound,
	rules []domain.RouteRule,
	nginxCfgs []domain.NginxConfig,
	tunnels []domain.ReverseTunnel,
	extraInbounds map[string]domain.Inbound,
	certPaths map[string]compiler.CertPaths,
) (*compiler.CompiledConfig, []string, error) {
	if _, err := compiler.CompileDNS(ctx, machine); err != nil {
		return nil, nil, err
	}

	desiredNginx, err := compiler.CompileNginx(ctx, compiler.NginxCompileInput{
		Machine:        machine,
		Configs:        nginxCfgs,
		Inbounds:       inbounds,
		ReverseTunnels: tunnels,
		CertPaths:      certPaths,
	})
	if err != nil {
		return nil, nil, err
	}
	nginxFiles := collectDesiredNginxFilenames(desiredNginx)

	inboundsByID := make(map[string]domain.Inbound, len(inbounds)+len(extraInbounds)+len(tunnels))
	for _, in := range inbounds {
		inboundsByID[in.ID] = in
	}
	for id, in := range extraInbounds {
		inboundsByID[id] = in
	}
	for _, tun := range tunnels {
		if !tun.Enabled || strings.TrimSpace(tun.TargetInboundID) == "" {
			continue
		}
		if _, exists := inboundsByID[tun.TargetInboundID]; exists {
			continue
		}
		targetInb, gErr := s.store.GetInbound(ctx, tun.TargetInboundID)
		if gErr == nil && targetInb != nil {
			inboundsByID[targetInb.ID] = *targetInb
		} else if gErr != nil && !errors.Is(gErr, domain.ErrNotFound) {
			return nil, nil, gErr
		}
	}

	compiledTunnels, err := compiler.CompileMachineTunnels(ctx, compiler.TunnelCompileInput{
		Machine:      machine,
		Tunnels:      tunnels,
		InboundsByID: inboundsByID,
		CertPaths:    certPaths,
		DecryptKey:   s.cfg.MasterKey,
	})
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	inboundInputs, err := compiler.LoadInboundInputs(ctx, s.store, inbounds, nginxCfgs, now, func(in domain.Inbound) domain.Inbound {
		return dryRunACMECertFallback(in, certPaths)
	})
	if err != nil {
		return nil, nil, err
	}

	compiled, err := s.dryRunCompiler().Compile(ctx, compiler.CompileInput{
		Machine:             machine,
		Inbounds:            inboundInputs,
		Outbounds:           outbounds,
		RouteRules:          rules,
		CertPaths:           certPaths,
		DecryptKey:          s.cfg.MasterKey,
		SyntheticInbounds:   compiledTunnels.SyntheticInbounds,
		SyntheticOutbounds:  compiledTunnels.SyntheticOutbounds,
		SyntheticEndpoints:  compiledTunnels.SyntheticEndpoints,
		SyntheticRouteRules: compiledTunnels.SyntheticRouteRules,
		Now:                 now,
	})
	if err != nil {
		return nil, nil, err
	}
	return compiled, nginxFiles, nil
}

// ============================================================================
// Provisioning Execution & LIFO Rollback Compensation
// ============================================================================

func (s *Server) executeWizardPlan(ctx context.Context, r *http.Request, req wizardRequest, plan *wizardPlan) (*wizardProvisionResponse, error) {
	var rollbacks []func()
	runRollbacks := func() {
		for i := len(rollbacks) - 1; i >= 0; i-- {
			rollbacks[i]()
		}
	}
	rbCtx := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 5*time.Second)
	}

	resp := &wizardProvisionResponse{
		Template:     plan.template,
		Warnings:     plan.warnings,
		MachineIsNew: plan.targetMachineIsNew,
	}

	// Step 1: Create new Machine if needed.
	if plan.targetMachineIsNew {
		plainTok, err := crypto.RandomToken(32)
		if err != nil {
			return nil, fmt.Errorf("generate machine token: %w", err)
		}
		m := plan.targetMachine
		m.TokenHash = crypto.HashToken(plainTok)
		if err := s.store.CreateMachine(ctx, &m); err != nil {
			return nil, err
		}
		createdMachineID := m.ID
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.DeleteMachine(c, createdMachineID)
		})
		resp.Machine = m
		resp.MachineToken = plainTok
		resp.InstallCommand = fmt.Sprintf("sudo sh install-agent.sh --server %s --token %s",
			resolveWizardServerOrigin(r, req.ServerOrigin), plainTok)
	} else {
		resp.Machine = plan.targetMachine
	}

	// Step 2: Upsert DNS A/AAAA record if requested.
	plan.failedStep = "写入 DNS"
	if plan.dnsPlan != nil {
		outcome, err := s.certSvc.WizardDNSRecord(ctx, plan.dnsPlan.AccessID, plan.dnsPlan.FQDN, plan.dnsPlan.RecordType, plan.dnsPlan.Value)
		plan.dnsOutcome = outcome
		if err != nil {
			runRollbacks()
			return nil, &wizardUpstreamError{err: err}
		}
		resp.DNSUpdated = outcome != "reused"
		resp.DNSOutcome = outcome
		resp.DNSRecord = plan.dnsPlan
	}

	// Step 3: Create / issue Certificate if creating a new one.
	plan.failedStep = "创建证书"
	actualCertID := plan.plannedCertID
	if plan.certInput != nil {
		createInput := *plan.certInput
		wantIssueNow := createInput.IssueNow
		if createInput.ACMEProvider != "manual" && createInput.ACMEProvider != "self_signed" {
			// Create record first with IssueNow=false so we always have created.ID for LIFO rollback if ACME fails.
			createInput.IssueNow = false
		}
		createdCert, err := s.certSvc.CreateCertificate(ctx, createInput)
		if err != nil {
			runRollbacks()
			return nil, &wizardUpstreamError{err: err}
		}
		createdCertID := createdCert.ID
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.DeleteCertificate(c, createdCertID)
		})

		if wantIssueNow && createdCert.ACMEProvider != "manual" && createdCert.ACMEProvider != "self_signed" {
			plan.failedStep = "签发证书"
			issuedCert, err := s.certSvc.IssueOrRenew(ctx, createdCert.ID)
			if err != nil {
				runRollbacks()
				return nil, &wizardUpstreamError{err: err}
			}
			createdCert = issuedCert
		}
		actualCertID = createdCert.ID
		view := s.buildCertificateView(r, *createdCert)
		resp.Certificate = &view
	} else if plan.existingCert != nil {
		view := s.buildCertificateView(r, *plan.existingCert)
		resp.Certificate = &view
	}

	// Step 4: Create Inbounds (remapping plannedCertID -> actualCertID if a new cert was created).
	plan.failedStep = "创建入站"
	createdInbounds := make([]domain.Inbound, 0, len(plan.targetInbounds))
	for _, item := range plan.targetInbounds {
		inb := item
		if inb.CertificateID != nil && *inb.CertificateID == plan.plannedCertID && actualCertID != "" {
			inb.CertificateID = strPtr(actualCertID)
		}
		if err := s.store.CreateInbound(ctx, &inb); err != nil {
			runRollbacks()
			return nil, err
		}
		createdInbID := inb.ID
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.DeleteInbound(c, createdInbID)
		})
		createdInbounds = append(createdInbounds, redactInbound(inb))
	}
	resp.Inbounds = createdInbounds

	// Step 5: Create or update NginxConfigs.
	plan.failedStep = "保存 Nginx 配置"
	createdNginx := make([]domain.NginxConfig, 0, len(plan.nginxActions))
	for _, act := range plan.nginxActions {
		nc := act.cfg
		if nc.CertificateID != nil && *nc.CertificateID == plan.plannedCertID && actualCertID != "" {
			nc.CertificateID = strPtr(actualCertID)
		}
		if act.isUpdate {
			prevCopy := *act.previous
			if err := s.store.UpdateNginxConfig(ctx, &nc); err != nil {
				runRollbacks()
				return nil, err
			}
			rollbacks = append(rollbacks, func() {
				c, cancel := rbCtx()
				defer cancel()
				restore := prevCopy
				_ = s.store.UpdateNginxConfig(c, &restore)
			})
		} else {
			if err := s.store.CreateNginxConfig(ctx, &nc); err != nil {
				runRollbacks()
				return nil, err
			}
			createdNCID := nc.ID
			rollbacks = append(rollbacks, func() {
				c, cancel := rbCtx()
				defer cancel()
				_ = s.store.DeleteNginxConfig(c, createdNCID)
			})
		}
		createdNginx = append(createdNginx, nc)
	}
	resp.NginxConfigs = createdNginx

	// Step 6: Create ReverseTunnel + Entry Outbounds/RouteRules (for nat_reverse_landing).
	plan.failedStep = "创建反向隧道和路由"
	if plan.reverseTunnel != nil {
		tun := *plan.reverseTunnel
		if err := s.store.CreateReverseTunnel(ctx, &tun); err != nil {
			runRollbacks()
			return nil, err
		}
		createdTunID := tun.ID
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.DeleteReverseTunnel(c, createdTunID)
		})
		resp.ReverseTunnel = &tun
	}

	createdOutbounds := make([]domain.Outbound, 0, len(plan.entryOutbounds))
	for _, item := range plan.entryOutbounds {
		out := item
		if err := s.store.CreateOutbound(ctx, &out); err != nil {
			runRollbacks()
			return nil, err
		}
		createdOutID := out.ID
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.DeleteOutbound(c, createdOutID)
		})
		createdOutbounds = append(createdOutbounds, out)
	}
	resp.Outbounds = createdOutbounds

	createdRules := make([]domain.RouteRule, 0, len(plan.entryRules))
	for _, item := range plan.entryRules {
		rule := item
		if err := s.store.CreateRouteRule(ctx, &rule); err != nil {
			runRollbacks()
			return nil, err
		}
		createdRuleID := rule.ID
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.DeleteRouteRule(c, createdRuleID)
		})
		createdRules = append(createdRules, rule)
	}
	resp.RouteRules = createdRules

	// Step 7: Create Logical Nodes.
	plan.failedStep = "创建订阅线路"
	createdNodes := make([]domain.Node, 0, len(plan.nodes))
	for _, item := range plan.nodes {
		node := item
		if err := s.store.CreateNode(ctx, &node); err != nil {
			runRollbacks()
			return nil, err
		}
		createdNodeID := node.ID
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.DeleteNode(c, createdNodeID)
		})
		createdNodes = append(createdNodes, node)
	}
	resp.Nodes = createdNodes

	// Step 8: Additive group_nodes merge.
	plan.failedStep = "绑定用户组"
	appliedBindings := make([]wizardGroupBinding, 0, len(plan.groupBindings))
	for _, gb := range plan.groupBindings {
		oldNodes, err := s.store.ListNodesForGroup(ctx, gb.GroupID)
		if err != nil {
			runRollbacks()
			return nil, err
		}
		oldIDs := make([]string, 0, len(oldNodes))
		for _, n := range oldNodes {
			oldIDs = append(oldIDs, n.ID)
		}
		mergedIDs := mergeUniqueIDs(oldIDs, gb.AddedNodeIDs)
		if err := s.store.SetGroupNodes(ctx, gb.GroupID, mergedIDs); err != nil {
			runRollbacks()
			return nil, err
		}
		gid := gb.GroupID
		restoreIDs := append([]string(nil), oldIDs...)
		rollbacks = append(rollbacks, func() {
			c, cancel := rbCtx()
			defer cancel()
			_ = s.store.SetGroupNodes(c, gid, restoreIDs)
		})
		appliedBindings = append(appliedBindings, wizardGroupBinding{
			GroupID:         gb.GroupID,
			GroupName:       gb.GroupName,
			ExistingNodeIDs: oldIDs,
			AddedNodeIDs:    append([]string(nil), gb.AddedNodeIDs...),
			MergedNodeIDs:   mergedIDs,
		})
	}
	resp.GroupBindings = appliedBindings

	// Step 9: Bump desired_version and notify affected machines (including Entry & Target).
	affected := map[string]struct{}{
		resp.Machine.ID: {},
	}
	if plan.entryMachine != nil {
		affected[plan.entryMachine.ID] = struct{}{}
	}
	for _, gb := range appliedBindings {
		nodes, err := s.store.ListNodesForGroup(ctx, gb.GroupID)
		if err == nil {
			s.collectMachinesFromNodes(ctx, nodes, affected)
		}
	}
	affectedIDs := make([]string, 0, len(affected))
	for mid := range affected {
		affectedIDs = append(affectedIDs, mid)
	}
	sort.Strings(affectedIDs)
	s.bumpAndNotifyMachines(ctx, affectedIDs...)

	if refreshed, err := s.store.GetMachine(ctx, resp.Machine.ID); err == nil && refreshed != nil {
		resp.Machine = *refreshed
	}
	if resp.Certificate != nil && actualCertID != "" {
		if refreshedCert, err := s.store.GetCertificate(ctx, actualCertID); err == nil && refreshedCert != nil {
			view := s.buildCertificateView(r, *refreshedCert)
			resp.Certificate = &view
		}
	}
	return resp, nil
}

// ============================================================================
// Helpers: RFC 6125 Matching, Inbound Builders, Collision & Origin Helpers
// ============================================================================

func isWizardQUICPublicIP(ip netip.Addr) bool {
	if ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	contains := func(prefix netip.Prefix) bool { return prefix.Contains(ip) }
	return !slices.ContainsFunc(wizardQUICSpecialPrefixes, contains) ||
		slices.ContainsFunc(wizardQUICGlobalIPv6Exceptions, contains)
}

func (s *Server) selectWizardTunnelCertificate(ctx context.Context, endpoint string) (*string, error) {
	_, address, ok := strings.Cut(endpoint, "://")
	if !ok {
		address = endpoint
	}
	u, err := url.Parse("https://" + address)
	if err != nil {
		return nil, err
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if net.ParseIP(host) != nil {
		return nil, nil
	}
	certificates, err := s.store.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	best := matchingWizardTunnelCertificate(host, certificates, nil, time.Now())
	if best == nil {
		return nil, nil
	}
	return &best.ID, nil
}

func matchingWizardTunnelCertificate(host string, certificates []domain.Certificate, roots *x509.CertPool, now time.Time) *domain.Certificate {
	var best *domain.Certificate
	var bestExpiry time.Time
	var exactMatch bool
	for i := range certificates {
		candidate := &certificates[i]
		if candidate.ACMEProvider == "self_signed" || strings.TrimSpace(candidate.PrivateKeyEnc) == "" {
			continue
		}
		leafBlock, chain := pem.Decode([]byte(candidate.CertPEM))
		if leafBlock == nil || leafBlock.Type != "CERTIFICATE" {
			continue
		}
		leaf, err := x509.ParseCertificate(leafBlock.Bytes)
		if err != nil || leaf.VerifyHostname(host) != nil {
			continue
		}
		intermediates := x509.NewCertPool()
		intermediates.AppendCertsFromPEM(chain)
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates, CurrentTime: now}); err != nil {
			continue
		}
		exact := slices.ContainsFunc(leaf.DNSNames, func(name string) bool { return strings.EqualFold(host, name) })
		if best == nil || (exact && !exactMatch) || (exact == exactMatch && leaf.NotAfter.After(bestExpiry)) {
			best = candidate
			bestExpiry = leaf.NotAfter
			exactMatch = exact
		}
	}
	return best
}

// matchesCertDomain verifies RFC 6125 single-label wildcard and exact SAN matching.
// *.example.com matches node.example.com and rejects example.com and a.b.example.com.
func matchesCertDomain(host, pattern string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	if h == "" || p == "" || strings.Contains(h, "*") || net.ParseIP(h) != nil {
		return false
	}
	if h == p {
		return true
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[2:]
		parts := strings.Split(suffix, ".")
		if len(parts) < 2 {
			return false
		}
		for _, part := range parts {
			if part == "" || strings.Contains(part, "*") {
				return false
			}
		}
		if !strings.HasSuffix(h, "."+suffix) {
			return false
		}
		label := h[:len(h)-len(suffix)-1]
		return label != "" && !strings.Contains(label, ".")
	}
	return false
}

func validateCertCoversHost(certDomains []string, host string) error {
	trimmed := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if trimmed == "" || strings.Contains(trimmed, "*") || net.ParseIP(trimmed) != nil {
		return fmt.Errorf("%w: host %q must be a concrete hostname", domain.ErrInvalidInput, host)
	}
	for _, pat := range certDomains {
		if matchesCertDomain(trimmed, pat) {
			return nil
		}
	}
	return fmt.Errorf("%w: certificate domains %v do not cover host %q per RFC 6125", domain.ErrInvalidInput, certDomains, host)
}

func validateWizardHostname(host string) error {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || len(h) > 253 {
		return fmt.Errorf("%w: invalid domain %q", domain.ErrInvalidInput, host)
	}
	if strings.Contains(h, "*") {
		return fmt.Errorf("%w: wildcard domain %q is not allowed here", domain.ErrInvalidInput, host)
	}
	if net.ParseIP(h) != nil {
		return fmt.Errorf("%w: IP address %q is not a valid domain name", domain.ErrInvalidInput, host)
	}
	if !strings.Contains(h, ".") {
		return fmt.Errorf("%w: domain %q must contain at least two labels", domain.ErrInvalidInput, host)
	}
	for _, lbl := range strings.Split(h, ".") {
		if !wizardDNSLabelRe.MatchString(lbl) {
			return fmt.Errorf("%w: invalid DNS label %q in domain %q", domain.ErrInvalidInput, lbl, host)
		}
	}
	return nil
}

func (s *Server) loadExistingMachineInbounds(ctx context.Context, plan *wizardPlan) ([]domain.Inbound, error) {
	if plan.targetMachineIsNew {
		return nil, nil
	}
	return s.store.ListInboundsByMachine(ctx, plan.targetMachine.ID)
}

func (s *Server) checkPlannedInboundConflicts(ctx context.Context, existing []domain.Inbound, candidate domain.Inbound) error {
	if err := s.checkInboundConflicts(ctx, existing, candidate); err != nil {
		return err
	}
	if candidate.Enabled && candidate.Protocol == domain.ProtocolHysteria2 {
		return checkHY2InboundPortOverlap(existing, candidate)
	}
	return nil
}

func (s *Server) buildRealityInbound(machineID, tag, listen string, port int, cfg *wizardVLESSRealityInput) (inb domain.Inbound, pubKey, shortID, sni, fp string, err error) {
	if port < 1 || port > 65535 {
		return domain.Inbound{}, "", "", "", "", fmt.Errorf("%w: reality listen_port must be between 1 and 65535", domain.ErrInvalidInput)
	}
	hsServer := strings.TrimSpace(firstNonEmpty(cfg.HandshakeServer, cfg.ServerName, "www.apple.com"))
	sni = strings.TrimSpace(firstNonEmpty(cfg.ServerName, hsServer))
	hsPort := cfg.HandshakePort
	if hsPort == 0 {
		hsPort = 443
	}
	if hsPort < 1 || hsPort > 65535 {
		return domain.Inbound{}, "", "", "", "", fmt.Errorf("%w: reality handshake_port must be between 1 and 65535", domain.ErrInvalidInput)
	}

	privKey := strings.TrimSpace(cfg.PrivateKey)
	pubKey = strings.TrimSpace(cfg.PublicKey)
	if privKey == "" {
		privKey, pubKey, err = crypto.GenerateRealityKeypair()
		if err != nil {
			return domain.Inbound{}, "", "", "", "", err
		}
	} else if pubKey == "" {
		derived, dErr := deriveRealityPublicKey(privKey)
		if dErr != nil {
			return domain.Inbound{}, "", "", "", "", fmt.Errorf("%w: invalid reality private_key: %v", domain.ErrInvalidInput, dErr)
		}
		pubKey = derived
	}

	shortID = strings.TrimSpace(cfg.ShortID)
	if shortID == "" {
		shortID, err = crypto.GenerateShortID()
		if err != nil {
			return domain.Inbound{}, "", "", "", "", err
		}
	}
	fp = firstNonEmpty(cfg.Fingerprint, "chrome")

	rawSettings, _ := json.Marshal(map[string]any{
		"flow": "xtls-rprx-vision",
		"reality": map[string]any{
			"server_name": sni,
			"handshake": map[string]any{
				"server":      hsServer,
				"server_port": hsPort,
			},
			"private_key": privKey,
			"public_key":  pubKey,
			"short_id":    shortID,
			"short_ids":   []string{shortID},
		},
	})
	encSettings, err := prepareInboundSettings(domain.TLSModeReality, string(rawSettings), "", s.cfg.MasterKey)
	if err != nil {
		return domain.Inbound{}, "", "", "", "", err
	}

	inb = domain.Inbound{
		ID:            uuid.NewString(),
		MachineID:     machineID,
		Tag:           tag,
		Protocol:      domain.ProtocolVLESS,
		Listen:        listen,
		ListenPort:    port,
		TLSMode:       domain.TLSModeReality,
		TransportJSON: "{}",
		SettingsJSON:  encSettings,
		Enabled:       true,
	}
	return inb, pubKey, shortID, sni, fp, nil
}

func deriveRealityPublicKey(privBase64 string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(privBase64))
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(privBase64))
		if err != nil {
			return "", err
		}
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func buildHysteria2Inbound(machineID, tag, listen string, port int, certID, serverName string, cfg *wizardHysteria2Input) (domain.Inbound, string, error) {
	if port < 1 || port > 65535 {
		return domain.Inbound{}, "", fmt.Errorf("%w: hysteria2 listen_port must be between 1 and 65535", domain.ErrInvalidInput)
	}
	if cfg.UpMbps < 0 || cfg.DownMbps < 0 {
		return domain.Inbound{}, "", fmt.Errorf("%w: hysteria2 up_mbps and down_mbps must be non-negative", domain.ErrInvalidInput)
	}

	settings := map[string]any{
		"server_name": serverName,
	}
	extra := map[string]any{
		"alpn": []string{"h3"},
	}

	if pass := strings.TrimSpace(cfg.ObfsPassword); pass != "" {
		settings["obfs"] = map[string]any{
			"type":     "salamander",
			"password": pass,
		}
		extra["obfs"] = "salamander"
		extra["obfs_password"] = pass
	}
	if hop := strings.TrimSpace(cfg.PortHopping); hop != "" {
		settings["port_hopping"] = hop
		extra["port_hopping"] = hop
	}
	if cfg.HopInterval > 0 {
		settings["hop_interval"] = cfg.HopInterval
		extra["hop_interval"] = cfg.HopInterval
	}
	if cfg.UpMbps > 0 {
		settings["up_mbps"] = cfg.UpMbps
		extra["up_mbps"] = cfg.UpMbps
	}
	if cfg.DownMbps > 0 {
		settings["down_mbps"] = cfg.DownMbps
		extra["down_mbps"] = cfg.DownMbps
	}

	settingsBytes, _ := json.Marshal(settings)
	extraBytes, _ := json.Marshal(extra)

	return domain.Inbound{
		ID:            uuid.NewString(),
		MachineID:     machineID,
		Tag:           tag,
		Protocol:      domain.ProtocolHysteria2,
		Listen:        listen,
		ListenPort:    port,
		TLSMode:       domain.TLSModeACMECert,
		CertificateID: strPtr(certID),
		TransportJSON: "{}",
		SettingsJSON:  string(settingsBytes),
		Enabled:       true,
	}, string(extraBytes), nil
}

func normalizeWSSYamuxRouteKey(endpoint string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return "", fmt.Errorf("invalid wss_yamux endpoint %q: %v", endpoint, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "ws" && scheme != "wss" {
		return "", fmt.Errorf("wss_yamux endpoint %q must use ws:// or wss://", endpoint)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", fmt.Errorf("wss_yamux endpoint %q missing host", endpoint)
	}
	port := strings.TrimSpace(u.Port())
	if port == "" {
		if scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	wsPath := u.Path
	if wsPath == "" {
		wsPath = "/"
	}
	return fmt.Sprintf("%s|%s|%s|%s", scheme, host, port, wsPath), nil
}

func resolveWizardServerOrigin(r *http.Request, override string) string {
	if trimmed := strings.TrimRight(strings.TrimSpace(override), "/"); trimmed != "" {
		return trimmed
	}
	if r != nil {
		host := strings.TrimSpace(firstNonEmpty(r.Header.Get("X-Forwarded-Host"), r.Host))
		if host != "" {
			scheme := "http"
			if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
				scheme = "https"
			}
			return fmt.Sprintf("%s://%s", scheme, host)
		}
	}
	return "https://your-center-server"
}

func applyNginxAction(existing []domain.NginxConfig, act wizardNginxAction) []domain.NginxConfig {
	if !act.isUpdate {
		return append(existing, act.cfg)
	}
	out := make([]domain.NginxConfig, 0, len(existing))
	replaced := false
	for _, item := range existing {
		if item.ID == act.cfg.ID {
			out = append(out, act.cfg)
			replaced = true
			continue
		}
		out = append(out, item)
	}
	if !replaced {
		out = append(out, act.cfg)
	}
	return out
}

func collectDesiredNginxFilenames(desired *protocol.DesiredNginx) []string {
	if desired == nil {
		return []string{}
	}
	files := make([]string, 0, len(desired.Sites)+len(desired.Streams)+len(desired.Snippets))
	for _, f := range desired.Sites {
		files = append(files, "http/"+f.Name)
	}
	for _, f := range desired.Streams {
		files = append(files, "stream/"+f.Name)
	}
	for _, f := range desired.Snippets {
		files = append(files, "snippets/"+f.Name)
	}
	sort.Strings(files)
	return files
}

func mergeUniqueIDs(existing, added []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(added))
	out := make([]string, 0, len(existing)+len(added))
	for _, id := range existing {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, id := range added {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func normalizeWizardStringSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func normalizeWizardDomains(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(item)), ".")
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

func mergeUniqueDomainsCaseInsensitive(existing, added []string) []string {
	combined := make([]string, 0, len(existing)+len(added))
	combined = append(combined, existing...)
	combined = append(combined, added...)
	return normalizeWizardDomains(combined)
}

func parseWireGuardEndpointPort(endpoint string) (int, bool) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return 0, false
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		scheme := strings.ToLower(raw[:idx])
		if scheme != "wg" && scheme != "udp" {
			return 0, false
		}
		raw = raw[idx+3:]
	}
	if strings.ContainsAny(raw, "/?#") {
		return 0, false
	}
	_, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func collectNginxConfigPorts(nc domain.NginxConfig) []int {
	if !nc.Enabled || nc.Kind == domain.NginxKindSnippet {
		return nil
	}
	seen := make(map[int]struct{}, len(nc.ListenPorts)+2)
	out := make([]int, 0, len(nc.ListenPorts)+2)
	addPort := func(p int) {
		if p < 1 || p > 65535 {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	for _, p := range nc.ListenPorts {
		addPort(p)
	}
	tpl := strings.TrimSpace(nc.TemplateID)
	if tpl == compiler.NginxTemplateRaw || tpl == "" {
		for _, line := range strings.Split(nc.RawContent, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
				trimmed = strings.TrimSpace(trimmed[:idx])
			}
			normalized := strings.ReplaceAll(strings.ReplaceAll(trimmed, "{", ";"), "}", ";")
			for _, stmt := range strings.Split(normalized, ";") {
				s := strings.TrimSpace(stmt)
				if s == "" {
					continue
				}
				if m := wizardNginxListenPortRe.FindStringSubmatch(s); len(m) >= 2 {
					if p, err := strconv.Atoi(m[1]); err == nil {
						addPort(p)
					}
				}
			}
		}
	} else {
		if len(nc.ListenPorts) == 0 {
			addPort(443)
		}
		if nc.Kind == domain.NginxKindHTTPSite && strings.TrimSpace(nc.TemplateVarsJSON) != "" {
			var vars struct {
				RedirectHTTP bool `json:"redirect_http"`
			}
			if json.Unmarshal([]byte(nc.TemplateVarsJSON), &vars) == nil && vars.RedirectHTTP {
				addPort(80)
			}
		}
	}
	return out
}

func firstFreePort(start, max int, used map[int]string, extraExclude ...int) (int, bool) {
	if start < 1 {
		start = 1
	}
	if max > 65535 {
		max = 65535
	}
	for p := start; p <= max; p++ {
		if _, occupied := used[p]; occupied {
			continue
		}
		excluded := false
		for _, ex := range extraExclude {
			if ex == p {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		return p, true
	}
	return 0, false
}

func strPtr(s string) *string {
	v := s
	return &v
}

type wizardUpstreamError struct {
	err error
}

func (e *wizardUpstreamError) Error() string {
	return e.err.Error()
}

func (e *wizardUpstreamError) Unwrap() error {
	return e.err
}
