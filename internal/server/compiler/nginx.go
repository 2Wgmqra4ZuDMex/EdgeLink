package compiler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
)

const (
	NginxTemplateRaw                = "raw"
	NginxTemplateHTTPDecoy          = "http_decoy"
	NginxTemplateHTTPProxyTransport = "http_proxy_transport"
	NginxTemplateStreamSNIRouter    = "stream_sni_router"
	NginxTemplateSnippetRaw         = "snippet_raw"
	DefaultNginxSnippetsDir         = "/etc/edgelink/nginx/snippets"

	defaultNginxCertBaseDir = "/etc/edgelink/certs"
)

var (
	safeNginxFilenameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\.conf$`)
	safeCertIDRe        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	dnsLabelRe          = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	safeNginxPathRe     = regexp.MustCompile(`^/[a-zA-Z0-9/._~-]*$`)
	rawListen443Re      = regexp.MustCompile(`(?i)(?:^|[;{}])\s*listen\s+["']?([^;\s"']*:)?443["']?(?:\s|;|\}|$)`)
)

// NginxCompileInput holds all state needed to compile enabled Nginx configs for a machine.
type NginxCompileInput struct {
	Machine        domain.Machine
	Configs        []domain.NginxConfig
	Inbounds       []domain.Inbound
	ReverseTunnels []domain.ReverseTunnel
	CertPaths      map[string]CertPaths
	SnippetsDir    string
	AutoBlacklist  bool
}

type NginxConfigCompileError struct {
	ConfigID string
	Cause    error
}

func (err *NginxConfigCompileError) Error() string { return err.Cause.Error() }
func (err *NginxConfigCompileError) Unwrap() error { return err.Cause }

type NginxMissingInboundError struct{ InboundID string }

func (err *NginxMissingInboundError) Error() string {
	return fmt.Sprintf("%v: inbound %q not found", domain.ErrInvalidInput, err.InboundID)
}
func (err *NginxMissingInboundError) Unwrap() error { return domain.ErrInvalidInput }

func NginxConfigReferencesInbound(cfg domain.NginxConfig, inboundID string) (bool, error) {
	if !cfg.Enabled {
		return false, nil
	}
	switch strings.TrimSpace(cfg.TemplateID) {
	case NginxTemplateHTTPProxyTransport:
		var vars HTTPProxyTransportVars
		if err := unmarshalTemplateVars(cfg.TemplateVarsJSON, &vars); err != nil {
			return false, err
		}
		for _, route := range vars.Routes {
			if strings.TrimSpace(route.InboundID) == inboundID {
				return true, nil
			}
		}
	case NginxTemplateStreamSNIRouter:
		var vars StreamSNIRouterVars
		if err := unmarshalTemplateVars(cfg.TemplateVarsJSON, &vars); err != nil {
			return false, err
		}
		_, dependency, _ := resolveBackendTarget(vars.DefaultBackend, vars.DefaultInboundID, nil, "default_backend")
		if dependency == inboundID {
			return true, nil
		}
		for _, route := range vars.Routes {
			_, dependency, _ := resolveBackendTarget(route.Backend, route.InboundID, nil, "route backend")
			if dependency == inboundID {
				return true, nil
			}
		}
	}
	return false, nil
}

// NginxSiteHasRootProxy checks the same explicit and inbound-derived paths used by the compiler.
func NginxSiteHasRootProxy(ctx context.Context, cfg domain.NginxConfig, listInbounds func(context.Context, string) ([]domain.Inbound, error)) (bool, error) {
	if cfg.TemplateID != NginxTemplateHTTPProxyTransport {
		return false, nil
	}
	var vars HTTPProxyTransportVars
	if err := unmarshalTemplateVars(cfg.TemplateVarsJSON, &vars); err != nil {
		return false, err
	}
	var inboundsByID map[string]domain.Inbound
	for _, route := range vars.Routes {
		if isHTTPRootRoute(route) {
			return true, nil
		}
		if route.Path != "" || strings.TrimSpace(route.InboundID) == "" {
			continue
		}
		if inboundsByID == nil {
			inbounds, err := listInbounds(ctx, cfg.MachineID)
			if err != nil {
				return false, err
			}
			inboundsByID = indexInboundsByID(inbounds)
		}
		resolved, err := resolveHTTPTransportRoute(route, inboundsByID)
		if err == nil && isHTTPRootRoute(resolved) {
			return true, nil
		}
	}
	return false, nil
}

func isHTTPRootRoute(route HTTPTransportRoute) bool { return route.Path == "/" }

// HTTPSecurityPolicy configures rate limiting, connection limits, IP access control,
// bot/sensitive-path blocking, and access logging for compiled HTTP sites.
type HTTPSecurityPolicy struct {
	RateLimitRPS        int      `json:"rate_limit_rps,omitempty"`
	RateLimitBurst      int      `json:"rate_limit_burst,omitempty"`
	MaxConnsPerIP       int      `json:"max_conns_per_ip,omitempty"`
	BlockBadBots        bool     `json:"block_bad_bots,omitempty"`
	BlockSensitivePaths bool     `json:"block_sensitive_paths,omitempty"`
	IPBlacklist         []string `json:"ip_blacklist,omitempty"`
	IPWhitelist         []string `json:"ip_whitelist,omitempty"`
	AccessLogEnabled    bool     `json:"access_log_enabled,omitempty"`
}

// HTTPDecoyVars configures an HTTPS decoy / reverse-proxy site.
type HTTPDecoyVars struct {
	UpstreamURL     string              `json:"upstream_url,omitempty"`
	RootDir         string              `json:"root_dir,omitempty"`
	ListenAddr      string              `json:"listen_addr,omitempty"`
	RedirectHTTP    bool                `json:"redirect_http,omitempty"`
	ProxyProtocol   bool                `json:"proxy_protocol,omitempty"`
	EnableIPv6      bool                `json:"enable_ipv6,omitempty"`
	HTTP2           *bool               `json:"http2,omitempty"`
	IncludeSnippets []string            `json:"include_snippets,omitempty"`
	Security        *HTTPSecurityPolicy `json:"security,omitempty"`
}

// HTTPTransportRoute maps a transport path to an inbound or explicit local backend.
type HTTPTransportRoute struct {
	InboundID  string `json:"inbound_id,omitempty"`
	Transport  string `json:"transport,omitempty"`
	Path       string `json:"path,omitempty"`
	Backend    string `json:"backend,omitempty"`
	HostHeader string `json:"host_header,omitempty"`
}

// HTTPProxyTransportVars configures an HTTPS site serving WS/gRPC/XHTTP proxy routes with a decoy fallback.
type HTTPProxyTransportVars struct {
	Routes          []HTTPTransportRoute `json:"routes"`
	UpstreamURL     string               `json:"upstream_url,omitempty"`
	RootDir         string               `json:"root_dir,omitempty"`
	ListenAddr      string               `json:"listen_addr,omitempty"`
	RedirectHTTP    bool                 `json:"redirect_http,omitempty"`
	ProxyProtocol   bool                 `json:"proxy_protocol,omitempty"`
	EnableIPv6      bool                 `json:"enable_ipv6,omitempty"`
	HTTP2           *bool                `json:"http2,omitempty"`
	IncludeSnippets []string             `json:"include_snippets,omitempty"`
	Security        *HTTPSecurityPolicy  `json:"security,omitempty"`
}

// StreamSNIRoute maps an SNI hostname to an inbound or explicit TCP backend.
type StreamSNIRoute struct {
	SNI       string `json:"sni"`
	InboundID string `json:"inbound_id,omitempty"`
	Backend   string `json:"backend,omitempty"`
}

// StreamSNIRouterVars configures an L4 stream ssl_preread SNI router.
type StreamSNIRouterVars struct {
	Routes           []StreamSNIRoute `json:"routes"`
	DefaultBackend   string           `json:"default_backend,omitempty"`
	DefaultInboundID string           `json:"default_inbound_id,omitempty"`
	ListenAddr       string           `json:"listen_addr,omitempty"`
	EnableIPv6       bool             `json:"enable_ipv6,omitempty"`
	ProxyProtocol    bool             `json:"proxy_protocol,omitempty"`
}

type compileNginxItem struct {
	cfg      domain.NginxConfig
	baseSlug string
	filename string
}

// CompileNginx compiles all enabled Nginx configs for a machine into deterministic DesiredNginx files.
// Returns (nil, nil) when there are zero enabled configs.
func CompileNginx(ctx context.Context, input NginxCompileInput) (*protocol.DesiredNginx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	snippetsDir, err := validateSnippetsDir(input.SnippetsDir)
	if err != nil {
		return nil, err
	}

	enabled := make([]compileNginxItem, 0, len(input.Configs))
	for _, cfg := range input.Configs {
		if !cfg.Enabled {
			continue
		}
		if !domain.IsValidNginxKind(cfg.Kind) {
			return nil, fmt.Errorf("%w: invalid nginx config kind %q", domain.ErrInvalidInput, cfg.Kind)
		}
		enabled = append(enabled, compileNginxItem{
			cfg:      cfg,
			baseSlug: slugifyNginxFilenameBase(cfg.Name),
		})
	}
	if len(enabled) == 0 {
		return nil, nil
	}

	// Deterministic canonical ordering before filename collision disambiguation and map variable allocation.
	sort.Slice(enabled, func(i, j int) bool {
		if enabled[i].cfg.Kind != enabled[j].cfg.Kind {
			return enabled[i].cfg.Kind < enabled[j].cfg.Kind
		}
		if enabled[i].baseSlug != enabled[j].baseSlug {
			return enabled[i].baseSlug < enabled[j].baseSlug
		}
		if enabled[i].cfg.ID != enabled[j].cfg.ID {
			return enabled[i].cfg.ID < enabled[j].cfg.ID
		}
		return enabled[i].cfg.Name < enabled[j].cfg.Name
	})

	type kindSlug struct {
		kind string
		slug string
	}
	slugCounts := make(map[kindSlug]int, len(enabled))
	for _, item := range enabled {
		slugCounts[kindSlug{kind: item.cfg.Kind, slug: item.baseSlug}]++
	}
	usedNamesByKind := make(map[string]map[string]struct{}, 3)
	for i := range enabled {
		kind := enabled[i].cfg.Kind
		if usedNamesByKind[kind] == nil {
			usedNamesByKind[kind] = make(map[string]struct{})
		}
		candidate := enabled[i].baseSlug + ".conf"
		if slugCounts[kindSlug{kind: kind, slug: enabled[i].baseSlug}] > 1 {
			candidate = fmt.Sprintf("%s-%s.conf", enabled[i].baseSlug, shortConfigID(enabled[i].cfg))
		}
		if _, exists := usedNamesByKind[kind][candidate]; exists {
			for n := 2; ; n++ {
				alt := fmt.Sprintf("%s-%s-%d.conf", enabled[i].baseSlug, shortConfigID(enabled[i].cfg), n)
				if _, taken := usedNamesByKind[kind][alt]; !taken {
					candidate = alt
					break
				}
			}
		}
		if !isValidCompiledNginxFilename(candidate) {
			return nil, fmt.Errorf("%w: compiled filename %q is invalid", domain.ErrInvalidInput, candidate)
		}
		usedNamesByKind[kind][candidate] = struct{}{}
		enabled[i].filename = candidate
	}

	parsedTunnels, err := collectNginxTunnelRoutes(input.Machine.ID, input.ReverseTunnels)
	if err != nil {
		return nil, err
	}

	inboundsByID := indexInboundsByID(input.Inbounds)
	usedMapVars := make(map[string]struct{}, len(enabled))
	out := &protocol.DesiredNginx{
		ReloadPolicy: "reload",
	}

	for _, item := range enabled {
		if !input.AutoBlacklist || !item.cfg.SupportsNginxAutoBlacklist() {
			item.cfg.AutoBlacklist = domain.NginxAutoBlacklist{}
		}
		file, err := compileNginxConfigInternal(ctx, item.cfg, item.filename, input.Machine, input.Inbounds, inboundsByID, parsedTunnels, input.CertPaths, snippetsDir, usedMapVars, out)
		if err != nil {
			return nil, &NginxConfigCompileError{ConfigID: item.cfg.ID, Cause: err}
		}
		switch item.cfg.Kind {
		case domain.NginxKindHTTPSite:
			out.Sites = append(out.Sites, file)
		case domain.NginxKindStreamSNI:
			out.Streams = append(out.Streams, file)
		case domain.NginxKindSnippet:
			out.Snippets = append(out.Snippets, file)
		}
	}

	sortNginxFiles(out.Sites)
	sortNginxFiles(out.Streams)
	sortNginxFiles(out.Snippets)
	return out, nil
}

// CompileSingleNginxConfig compiles one Nginx config (e.g. for dry-run API preview),
// regardless of whether cfg.Enabled is true or false.
func CompileSingleNginxConfig(ctx context.Context, cfg domain.NginxConfig, machine domain.Machine, inbounds []domain.Inbound, certPaths map[string]CertPaths, snippetsDir string) (protocol.DesiredNginxFile, error) {
	if err := ctx.Err(); err != nil {
		return protocol.DesiredNginxFile{}, err
	}
	if !domain.IsValidNginxKind(cfg.Kind) {
		return protocol.DesiredNginxFile{}, fmt.Errorf("%w: invalid nginx config kind %q", domain.ErrInvalidInput, cfg.Kind)
	}
	cleanSnippetsDir, err := validateSnippetsDir(snippetsDir)
	if err != nil {
		return protocol.DesiredNginxFile{}, err
	}
	filename := slugifyNginxFilenameBase(cfg.Name) + ".conf"
	if !isValidCompiledNginxFilename(filename) {
		return protocol.DesiredNginxFile{}, fmt.Errorf("%w: compiled filename %q is invalid", domain.ErrInvalidInput, filename)
	}
	inboundsByID := indexInboundsByID(inbounds)
	usedMapVars := make(map[string]struct{}, 1)
	cfg.AutoBlacklist = domain.NginxAutoBlacklist{}
	return compileNginxConfigInternal(ctx, cfg, filename, machine, inbounds, inboundsByID, nil, certPaths, cleanSnippetsDir, usedMapVars, nil)
}

func compileNginxConfigInternal(
	ctx context.Context,
	cfg domain.NginxConfig,
	filename string,
	machine domain.Machine,
	inbounds []domain.Inbound,
	inboundsByID map[string]domain.Inbound,
	tunnels []parsedNginxTunnel,
	certPaths map[string]CertPaths,
	snippetsDir string,
	usedMapVars map[string]struct{},
	desired *protocol.DesiredNginx,
) (protocol.DesiredNginxFile, error) {
	if err := ctx.Err(); err != nil {
		return protocol.DesiredNginxFile{}, err
	}

	tpl := strings.TrimSpace(cfg.TemplateID)
	var content string
	var err error

	switch cfg.Kind {
	case domain.NginxKindSnippet:
		if tpl != "" && tpl != NginxTemplateSnippetRaw {
			return protocol.DesiredNginxFile{}, fmt.Errorf("%w: snippet kind does not support template %q", domain.ErrInvalidInput, cfg.TemplateID)
		}
		content, err = compileRawNginxContent(cfg, certPaths)

	case domain.NginxKindHTTPSite:
		switch tpl {
		case NginxTemplateRaw:
			content, err = compileRawNginxSite(cfg, machine, inbounds, certPaths)
		case "":
			if strings.TrimSpace(cfg.RawContent) == "" {
				return protocol.DesiredNginxFile{}, fmt.Errorf("%w: template_id is required for http_site", domain.ErrInvalidInput)
			}
			content, err = compileRawNginxSite(cfg, machine, inbounds, certPaths)
		case NginxTemplateHTTPDecoy:
			content, err = compileHTTPDecoy(cfg, filename, machine, inbounds, tunnels, certPaths, snippetsDir, desired)
		case NginxTemplateHTTPProxyTransport:
			content, err = compileHTTPProxyTransport(cfg, filename, machine, inbounds, inboundsByID, tunnels, certPaths, snippetsDir, desired)
		default:
			return protocol.DesiredNginxFile{}, fmt.Errorf("%w: http_site does not support template %q", domain.ErrInvalidInput, cfg.TemplateID)
		}

	case domain.NginxKindStreamSNI:
		switch tpl {
		case NginxTemplateRaw:
			content, err = compileRawNginxSite(cfg, machine, inbounds, certPaths)
		case "":
			if strings.TrimSpace(cfg.RawContent) == "" {
				return protocol.DesiredNginxFile{}, fmt.Errorf("%w: template_id is required for stream_sni", domain.ErrInvalidInput)
			}
			content, err = compileRawNginxSite(cfg, machine, inbounds, certPaths)
		case NginxTemplateStreamSNIRouter:
			content, err = compileStreamSNIRouter(cfg, machine, inbounds, inboundsByID, usedMapVars)
		default:
			return protocol.DesiredNginxFile{}, fmt.Errorf("%w: stream_sni does not support template %q", domain.ErrInvalidInput, cfg.TemplateID)
		}

	default:
		return protocol.DesiredNginxFile{}, fmt.Errorf("%w: unsupported nginx config kind %q", domain.ErrInvalidInput, cfg.Kind)
	}
	if err != nil {
		return protocol.DesiredNginxFile{}, err
	}

	sum := sha256.Sum256([]byte(content))
	return protocol.DesiredNginxFile{
		Name:    filename,
		Content: content,
		SHA256:  hex.EncodeToString(sum[:]),
	}, nil
}

func compileRawNginxSite(cfg domain.NginxConfig, machine domain.Machine, inbounds []domain.Inbound, certPaths map[string]CertPaths) (string, error) {
	if err := checkPort443Conflict(cfg, "", cfg.ListenPorts, machine, inbounds); err != nil {
		return "", err
	}
	return compileRawNginxContent(cfg, certPaths)
}

func compileRawNginxContent(cfg domain.NginxConfig, certPaths map[string]CertPaths) (string, error) {
	raw := strings.ReplaceAll(cfg.RawContent, "\r\n", "\n")
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%w: raw_content must not be empty", domain.ErrInvalidInput)
	}
	needsCert := strings.Contains(raw, "{{cert_path}}") || strings.Contains(raw, "{{key_path}}")
	if needsCert {
		paths, err := resolveNginxCertPaths(cfg.CertificateID, certPaths)
		if err != nil {
			return "", err
		}
		raw = strings.ReplaceAll(raw, "{{cert_path}}", paths.CertPath)
		raw = strings.ReplaceAll(raw, "{{key_path}}", paths.KeyPath)
	}
	if !strings.HasSuffix(raw, "\n") {
		raw += "\n"
	}
	return raw, nil
}

func compileHTTPDecoy(cfg domain.NginxConfig, filename string, machine domain.Machine, inbounds []domain.Inbound, tunnels []parsedNginxTunnel, certPaths map[string]CertPaths, snippetsDir string, desired *protocol.DesiredNginx) (string, error) {
	var vars HTTPDecoyVars
	if err := unmarshalTemplateVars(cfg.TemplateVarsJSON, &vars); err != nil {
		return "", err
	}
	domains, err := validateNginxDomains(cfg.Domains)
	if err != nil {
		return "", err
	}
	if err := validateNginxListenAddr(vars.ListenAddr, vars.EnableIPv6); err != nil {
		return "", err
	}
	if err := validateIncludeSnippets(vars.IncludeSnippets); err != nil {
		return "", err
	}
	if vars.UpstreamURL != "" {
		if err := validateNginxURL(vars.UpstreamURL); err != nil {
			return "", err
		}
	}
	if vars.RootDir != "" {
		if err := validateNginxRootDir(vars.RootDir); err != nil {
			return "", err
		}
	}
	secPolicy, err := validateHTTPSecurityPolicy(vars.Security)
	if err != nil {
		return "", err
	}

	ports, err := validateListenPorts(cfg.ListenPorts, []int{443})
	if err != nil {
		return "", err
	}
	if err := checkPort443Conflict(cfg, vars.ListenAddr, ports, machine, inbounds); err != nil {
		return "", err
	}

	tunnelRoutes, err := matchNginxTunnelRoutes(cfg.Name, domains, nil, tunnels)
	if err != nil {
		return "", err
	}
	registerNginxAutoBlacklistLog(desired, cfg, filename, secPolicy)

	return renderHTTPSiteConfig(httpSiteRenderOpts{
		siteSlug:        strings.TrimSuffix(filename, ".conf"),
		domains:         domains,
		ports:           ports,
		listenAddr:      vars.ListenAddr,
		enableIPv6:      vars.EnableIPv6,
		http2:           vars.HTTP2 == nil || *vars.HTTP2,
		standaloneHTTP2: supportsStandaloneHTTP2(machine.CapabilitiesJSON),
		proxyProtocol:   vars.ProxyProtocol,
		redirectHTTP:    vars.RedirectHTTP,
		includeSnippets: vars.IncludeSnippets,
		snippetsDir:     snippetsDir,
		certID:          cfg.CertificateID,
		certPaths:       certPaths,
		upstreamURL:     vars.UpstreamURL,
		rootDir:         vars.RootDir,
		tunnelRoutes:    tunnelRoutes,
		security:        secPolicy,
		autoEntries:     nginxAutoEntries(cfg),
	})
}

func compileHTTPProxyTransport(cfg domain.NginxConfig, filename string, machine domain.Machine, inbounds []domain.Inbound, inboundsByID map[string]domain.Inbound, tunnels []parsedNginxTunnel, certPaths map[string]CertPaths, snippetsDir string, desired *protocol.DesiredNginx) (string, error) {
	var vars HTTPProxyTransportVars
	if err := unmarshalTemplateVars(cfg.TemplateVarsJSON, &vars); err != nil {
		return "", err
	}
	domains, err := validateNginxDomains(cfg.Domains)
	if err != nil {
		return "", err
	}
	if err := validateNginxListenAddr(vars.ListenAddr, vars.EnableIPv6); err != nil {
		return "", err
	}
	if err := validateIncludeSnippets(vars.IncludeSnippets); err != nil {
		return "", err
	}
	if vars.UpstreamURL != "" {
		if err := validateNginxURL(vars.UpstreamURL); err != nil {
			return "", err
		}
	}
	if vars.RootDir != "" {
		if err := validateNginxRootDir(vars.RootDir); err != nil {
			return "", err
		}
	}
	secPolicy, err := validateHTTPSecurityPolicy(vars.Security)
	if err != nil {
		return "", err
	}
	if len(vars.Routes) == 0 {
		return "", fmt.Errorf("%w: http_proxy_transport requires at least one route", domain.ErrInvalidInput)
	}

	resolvedRoutes := make([]HTTPTransportRoute, 0, len(vars.Routes))
	seenPaths := make(map[string]struct{}, len(vars.Routes))
	for _, r := range vars.Routes {
		resolved, err := resolveHTTPTransportRoute(r, inboundsByID)
		if err != nil {
			return "", err
		}
		if _, dup := seenPaths[resolved.Path]; dup {
			return "", fmt.Errorf("%w: duplicate transport route path %q", domain.ErrInvalidInput, resolved.Path)
		}
		seenPaths[resolved.Path] = struct{}{}
		resolvedRoutes = append(resolvedRoutes, resolved)
	}

	ports, err := validateListenPorts(cfg.ListenPorts, []int{443})
	if err != nil {
		return "", err
	}
	if err := checkPort443Conflict(cfg, vars.ListenAddr, ports, machine, inbounds); err != nil {
		return "", err
	}

	tunnelRoutes, err := matchNginxTunnelRoutes(cfg.Name, domains, seenPaths, tunnels)
	if err != nil {
		return "", err
	}
	if _, root := seenPaths["/"]; !root {
		registerNginxAutoBlacklistLog(desired, cfg, filename, secPolicy)
	}

	return renderHTTPSiteConfig(httpSiteRenderOpts{
		siteSlug:        strings.TrimSuffix(filename, ".conf"),
		domains:         domains,
		ports:           ports,
		listenAddr:      vars.ListenAddr,
		enableIPv6:      vars.EnableIPv6,
		http2:           vars.HTTP2 == nil || *vars.HTTP2,
		standaloneHTTP2: supportsStandaloneHTTP2(machine.CapabilitiesJSON),
		proxyProtocol:   vars.ProxyProtocol,
		redirectHTTP:    vars.RedirectHTTP,
		includeSnippets: vars.IncludeSnippets,
		snippetsDir:     snippetsDir,
		certID:          cfg.CertificateID,
		certPaths:       certPaths,
		upstreamURL:     vars.UpstreamURL,
		rootDir:         vars.RootDir,
		routes:          resolvedRoutes,
		tunnelRoutes:    tunnelRoutes,
		security:        secPolicy,
		autoEntries:     nginxAutoEntries(cfg),
	})
}

func compileStreamSNIRouter(cfg domain.NginxConfig, machine domain.Machine, inbounds []domain.Inbound, inboundsByID map[string]domain.Inbound, usedMapVars map[string]struct{}) (string, error) {
	var vars StreamSNIRouterVars
	if err := unmarshalTemplateVars(cfg.TemplateVarsJSON, &vars); err != nil {
		return "", err
	}
	if err := validateNginxListenAddr(vars.ListenAddr, vars.EnableIPv6); err != nil {
		return "", err
	}

	ports, err := validateListenPorts(cfg.ListenPorts, []int{443})
	if err != nil {
		return "", err
	}
	if err := checkPort443Conflict(cfg, vars.ListenAddr, ports, machine, inbounds); err != nil {
		return "", err
	}

	defaultBackend, _, err := resolveBackendTarget(vars.DefaultBackend, vars.DefaultInboundID, inboundsByID, "default_backend")
	if err != nil {
		return "", err
	}

	type resolvedSNI struct {
		sni     string
		backend string
	}
	resolved := make([]resolvedSNI, 0, len(vars.Routes))
	seenSNI := make(map[string]struct{}, len(vars.Routes))
	for _, r := range vars.Routes {
		if isReservedNginxMapKeyword(r.SNI) {
			return "", fmt.Errorf("%w: invalid stream sni %q: reserved keyword", domain.ErrInvalidInput, r.SNI)
		}
		if err := validateNginxHost(r.SNI, true, false); err != nil {
			return "", fmt.Errorf("%w: invalid stream sni %q: %v", domain.ErrInvalidInput, r.SNI, err)
		}
		sniKey := strings.ToLower(r.SNI)
		if _, dup := seenSNI[sniKey]; dup {
			return "", fmt.Errorf("%w: duplicate stream sni %q", domain.ErrInvalidInput, r.SNI)
		}
		seenSNI[sniKey] = struct{}{}

		backend, _, err := resolveBackendTarget(r.Backend, r.InboundID, inboundsByID, "route backend")
		if err != nil {
			return "", err
		}
		resolved = append(resolved, resolvedSNI{sni: r.SNI, backend: backend})
	}
	sort.Slice(resolved, func(i, j int) bool {
		if resolved[i].sni != resolved[j].sni {
			return resolved[i].sni < resolved[j].sni
		}
		return resolved[i].backend < resolved[j].backend
	})

	mapVar := allocateUniqueSNIMapVar(cfg, usedMapVars)

	var b strings.Builder
	fmt.Fprintf(&b, "map $ssl_preread_server_name %s {\n", mapVar)
	b.WriteString("    hostnames;\n")
	for _, r := range resolved {
		fmt.Fprintf(&b, "    %s %s;\n", r.sni, r.backend)
	}
	fmt.Fprintf(&b, "    default %s;\n", defaultBackend)
	b.WriteString("}\n\n")

	b.WriteString("server {\n")
	listenAddr := vars.ListenAddr
	for _, port := range ports {
		if listenAddr == "" {
			fmt.Fprintf(&b, "    listen 0.0.0.0:%d;\n", port)
			if vars.EnableIPv6 {
				fmt.Fprintf(&b, "    listen [::]:%d;\n", port)
			}
		} else {
			fmt.Fprintf(&b, "    listen %s;\n", formatListenEndpoint(listenAddr, port))
		}
	}
	b.WriteString("    ssl_preread on;\n")
	if vars.ProxyProtocol {
		b.WriteString("    proxy_protocol on;\n")
	}
	fmt.Fprintf(&b, "    proxy_pass %s;\n", mapVar)
	b.WriteString("}\n")
	return b.String(), nil
}

type validatedHTTPSecurityPolicy struct {
	rateLimitRPS        int
	rateLimitBurst      int
	maxConnsPerIP       int
	blockBadBots        bool
	blockSensitivePaths bool
	ipBlacklist         []string
	ipWhitelist         []string
	accessLogEnabled    bool
}

type httpSiteRenderOpts struct {
	siteSlug        string
	domains         []string
	ports           []int
	listenAddr      string
	enableIPv6      bool
	http2           bool
	standaloneHTTP2 bool
	proxyProtocol   bool
	redirectHTTP    bool
	includeSnippets []string
	snippetsDir     string
	certID          *string
	certPaths       map[string]CertPaths
	upstreamURL     string
	rootDir         string
	routes          []HTTPTransportRoute
	tunnelRoutes    []parsedNginxTunnel
	security        *validatedHTTPSecurityPolicy
	autoEntries     []domain.NginxBlacklistEntry
}

func nginxAutoEntries(cfg domain.NginxConfig) []domain.NginxBlacklistEntry {
	if !cfg.AutoBlacklist.Enabled {
		return nil
	}
	return cfg.AutoBlacklist.Entries
}

func registerNginxAutoBlacklistLog(desired *protocol.DesiredNginx, cfg domain.NginxConfig, filename string, security *validatedHTTPSecurityPolicy) {
	if desired == nil || !cfg.AutoBlacklist.Enabled || security == nil || !security.accessLogEnabled {
		return
	}
	if desired.AutoBlacklistLogs == nil {
		desired.AutoBlacklistLogs = make(map[string]protocol.NginxAutoBlacklistLog)
	}
	desired.AutoBlacklistLogs[cfg.ID] = protocol.NginxAutoBlacklistLog{
		File: strings.TrimSuffix(filename, ".conf") + ".access.log",
		Key:  cfg.NginxAutoLogKey(),
	}
}

func renderHTTPSiteConfig(opts httpSiteRenderOpts) (string, error) {
	tlsPorts := make([]int, 0, len(opts.ports))
	hasPort80 := false
	for _, p := range opts.ports {
		if p == 80 {
			hasPort80 = true
		} else {
			tlsPorts = append(tlsPorts, p)
		}
	}

	var cert CertPaths
	if len(tlsPorts) > 0 {
		var err error
		cert, err = resolveNginxCertPaths(opts.certID, opts.certPaths)
		if err != nil {
			return "", err
		}
	}

	var b strings.Builder
	hasRootRoute := slices.ContainsFunc(opts.routes, isHTTPRootRoute)
	autoVariable := ""
	if len(opts.autoEntries) > 0 && !hasRootRoute {
		// Keep even the longest valid filename within Nginx's default variable hash bucket.
		slugHash := sha256.Sum256([]byte(opts.siteSlug))
		autoVariable = "$edgelink_auto_block_" + hex.EncodeToString(slugHash[:8])
		fmt.Fprintf(&b, "geo $remote_addr %s {\n    default 0;\n", autoVariable)
		addresses := make([]string, 0, len(opts.autoEntries))
		for _, entry := range opts.autoEntries {
			addr, err := netip.ParseAddr(entry.Address)
			if err != nil || addr.Zone() != "" {
				return "", fmt.Errorf("%w: invalid automatic blacklist IP", domain.ErrInvalidInput)
			}
			addresses = append(addresses, addr.Unmap().String())
		}
		slices.Sort(addresses)
		for _, address := range slices.Compact(addresses) {
			fmt.Fprintf(&b, "    %s 1;\n", address)
		}
		b.WriteString("}\n\n")
	}
	var manualDeny, manualAllow string
	if !hasRootRoute && opts.upstreamURL == "" && opts.rootDir == "" && opts.security != nil && len(opts.security.ipBlacklist) > 0 {
		slugHash := sha256.Sum256([]byte(opts.siteSlug))
		suffix := hex.EncodeToString(slugHash[:8])
		manualDeny = writeNginxManualDenyGeo(&b, "$edgelink_manual_deny_"+suffix, opts.security)
		if len(opts.security.ipWhitelist) > 0 {
			manualAllow = "$edgelink_manual_allow_" + suffix
			writeNginxIPMembershipGeo(&b, manualAllow, opts.security.ipWhitelist)
		}
	}
	zoneSuffix := ""
	if opts.security != nil {
		zoneSuffix = sanitizeNginxZoneIdent(opts.siteSlug)
		zonesWritten := false
		if opts.security.rateLimitRPS > 0 {
			fmt.Fprintf(&b, "limit_req_zone $binary_remote_addr zone=edgelink_req_%s:10m rate=%dr/s;\n", zoneSuffix, opts.security.rateLimitRPS)
			zonesWritten = true
		}
		if opts.security.maxConnsPerIP > 0 {
			fmt.Fprintf(&b, "limit_conn_zone $binary_remote_addr zone=edgelink_conn_%s:10m;\n", zoneSuffix)
			zonesWritten = true
		}
		if zonesWritten {
			b.WriteByte('\n')
		}
	}

	serverNames := strings.Join(opts.domains, " ")

	if len(tlsPorts) > 0 {
		legacyHTTP2 := opts.http2 && !opts.standaloneHTTP2
		b.WriteString("server {\n")
		for _, port := range tlsPorts {
			b.WriteString(formatHTTPListenLine(opts.listenAddr, port, true, legacyHTTP2, opts.proxyProtocol))
			if opts.enableIPv6 && opts.listenAddr == "" {
				b.WriteString(formatHTTPListenLine("[::]", port, true, legacyHTTP2, opts.proxyProtocol))
			}
		}
		if opts.http2 && opts.standaloneHTTP2 {
			b.WriteString("    http2 on;\n")
		}
		fmt.Fprintf(&b, "    server_name %s;\n\n", serverNames)
		fmt.Fprintf(&b, "    ssl_certificate %s;\n", cert.CertPath)
		fmt.Fprintf(&b, "    ssl_certificate_key %s;\n", cert.KeyPath)
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		b.WriteString("    ssl_session_cache shared:SSL:10m;\n")
		b.WriteString("    ssl_session_timeout 1d;\n\n")

		if opts.proxyProtocol {
			b.WriteString("    set_real_ip_from 127.0.0.1;\n")
			b.WriteString("    real_ip_header proxy_protocol;\n\n")
		}
		for _, snip := range opts.includeSnippets {
			fmt.Fprintf(&b, "    include %s;\n", path.Join(opts.snippetsDir, snip))
		}
		if len(opts.includeSnippets) > 0 {
			b.WriteByte('\n')
		}
		if opts.security != nil {
			if writeHTTPSecurityDirectives(&b, opts.siteSlug, zoneSuffix, opts.security) {
				b.WriteByte('\n')
			}
		}

		for _, tr := range opts.tunnelRoutes {
			writeNginxTunnelLocation(&b, tr)
		}
		for _, r := range opts.routes {
			writeHTTPTransportLocation(&b, r)
		}
		if !hasRootRoute {
			writeHTTPFallbackLocation(&b, opts.upstreamURL, opts.rootDir, autoVariable, manualDeny, manualAllow)
		}
		b.WriteString("}\n")
	}

	if opts.redirectHTTP || hasPort80 {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("server {\n")
		b.WriteString(formatHTTPListenLine(opts.listenAddr, 80, false, false, false))
		if opts.enableIPv6 && opts.listenAddr == "" {
			b.WriteString(formatHTTPListenLine("[::]", 80, false, false, false))
		}
		fmt.Fprintf(&b, "    server_name %s;\n", serverNames)
		if opts.redirectHTTP && len(tlsPorts) > 0 {
			b.WriteString("    return 301 https://$host$request_uri;\n")
		} else {
			for _, snip := range opts.includeSnippets {
				fmt.Fprintf(&b, "    include %s;\n", path.Join(opts.snippetsDir, snip))
			}
			if opts.security != nil {
				writeHTTPSecurityDirectives(&b, opts.siteSlug, zoneSuffix, opts.security)
			}
			for _, tr := range opts.tunnelRoutes {
				writeNginxTunnelLocation(&b, tr)
			}
			for _, r := range opts.routes {
				writeHTTPTransportLocation(&b, r)
			}
			if !hasRootRoute {
				writeHTTPFallbackLocation(&b, opts.upstreamURL, opts.rootDir, autoVariable, manualDeny, manualAllow)
			}
		}
		b.WriteString("}\n")
	}

	return b.String(), nil
}

var sensitiveNginxBlockPaths = []string{
	"/.env",
	"/.git",
	"/.htaccess",
	"/wp-login.php",
	"/wp-admin",
	"/xmlrpc.php",
	"/phpmyadmin",
}

func writeHTTPSecurityDirectives(b *strings.Builder, siteSlug, zoneSuffix string, sec *validatedHTTPSecurityPolicy) bool {
	if sec == nil {
		return false
	}
	wrote := false
	if sec.accessLogEnabled {
		slug := strings.TrimSpace(siteSlug)
		if slug == "" {
			slug = "site"
		}
		fmt.Fprintf(b, "    access_log /var/log/edgelink/nginx/%s.access.log;\n", slug)
		wrote = true
	}
	for _, ip := range sec.ipBlacklist {
		fmt.Fprintf(b, "    deny %s;\n", ip)
		wrote = true
	}
	for _, ip := range sec.ipWhitelist {
		fmt.Fprintf(b, "    allow %s;\n", ip)
		wrote = true
	}
	if len(sec.ipWhitelist) > 0 {
		b.WriteString("    deny all;\n")
		wrote = true
	}
	if sec.rateLimitRPS > 0 {
		b.WriteString("    limit_req_status 429;\n")
		if sec.rateLimitBurst > 0 {
			fmt.Fprintf(b, "    limit_req zone=edgelink_req_%s burst=%d nodelay;\n", zoneSuffix, sec.rateLimitBurst)
		} else {
			fmt.Fprintf(b, "    limit_req zone=edgelink_req_%s nodelay;\n", zoneSuffix)
		}
		wrote = true
	}
	if sec.maxConnsPerIP > 0 {
		b.WriteString("    limit_conn_status 429;\n")
		fmt.Fprintf(b, "    limit_conn edgelink_conn_%s %d;\n", zoneSuffix, sec.maxConnsPerIP)
		wrote = true
	}
	if sec.blockBadBots {
		b.WriteString("    if ($http_user_agent ~* \"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|acunetix|nessus|nuclei|feroxbuster|ffuf|havij|jaeles|openvas|scrapy|ahrefsbot|semrushbot|mj12bot|dotbot|bytespider)\") {\n")
		b.WriteString("        return 444;\n")
		b.WriteString("    }\n")
		wrote = true
	}
	if sec.blockSensitivePaths {
		for _, p := range sensitiveNginxBlockPaths {
			fmt.Fprintf(b, "    location ^~ %s {\n        return 444;\n    }\n", p)
		}
		wrote = true
	}
	return wrote
}

func validateHTTPSecurityPolicy(sec *HTTPSecurityPolicy) (*validatedHTTPSecurityPolicy, error) {
	if sec == nil {
		return nil, nil
	}
	if sec.RateLimitRPS < 0 || sec.RateLimitRPS > 10000 {
		return nil, fmt.Errorf("%w: security.rate_limit_rps %d out of range [0, 10000]", domain.ErrInvalidInput, sec.RateLimitRPS)
	}
	if sec.RateLimitBurst < 0 || sec.RateLimitBurst > 50000 {
		return nil, fmt.Errorf("%w: security.rate_limit_burst %d out of range [0, 50000]", domain.ErrInvalidInput, sec.RateLimitBurst)
	}
	if sec.MaxConnsPerIP < 0 || sec.MaxConnsPerIP > 10000 {
		return nil, fmt.Errorf("%w: security.max_conns_per_ip %d out of range [0, 10000]", domain.ErrInvalidInput, sec.MaxConnsPerIP)
	}
	blacklist, err := validateNginxIPOrCIDRList(sec.IPBlacklist, "ip_blacklist")
	if err != nil {
		return nil, err
	}
	whitelist, err := validateNginxIPOrCIDRList(sec.IPWhitelist, "ip_whitelist")
	if err != nil {
		return nil, err
	}
	return &validatedHTTPSecurityPolicy{
		rateLimitRPS:        sec.RateLimitRPS,
		rateLimitBurst:      sec.RateLimitBurst,
		maxConnsPerIP:       sec.MaxConnsPerIP,
		blockBadBots:        sec.BlockBadBots,
		blockSensitivePaths: sec.BlockSensitivePaths,
		ipBlacklist:         blacklist,
		ipWhitelist:         whitelist,
		accessLogEnabled:    sec.AccessLogEnabled,
	}, nil
}

func validateNginxIPOrCIDRList(entries []string, field string) ([]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, raw := range entries {
		if raw == "" || hasUnsafeNginxToken(raw) {
			return nil, fmt.Errorf("%w: invalid %s entry %q", domain.ErrInvalidInput, field, raw)
		}
		var canonical string
		if addr, err := netip.ParseAddr(raw); err == nil {
			if addr.Zone() != "" {
				return nil, fmt.Errorf("%w: invalid %s entry %q: IPv6 zone not allowed", domain.ErrInvalidInput, field, raw)
			}
			canonical = addr.String()
		} else if prefix, err := netip.ParsePrefix(raw); err == nil {
			if prefix.Addr().Zone() != "" {
				return nil, fmt.Errorf("%w: invalid %s entry %q: IPv6 zone not allowed", domain.ErrInvalidInput, field, raw)
			}
			canonical = prefix.Masked().String()
		} else {
			return nil, fmt.Errorf("%w: invalid %s entry %q: must be IP or CIDR", domain.ErrInvalidInput, field, raw)
		}
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}

func sanitizeNginxZoneIdent(siteSlug string) string {
	var b strings.Builder
	prevUnderscore := false
	for _, r := range strings.ToLower(siteSlug) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevUnderscore = false
		default:
			if !prevUnderscore && b.Len() > 0 {
				b.WriteByte('_')
				prevUnderscore = true
			}
		}
		if b.Len() >= 40 {
			break
		}
	}
	clean := strings.Trim(b.String(), "_")
	if clean == "" {
		clean = "site"
	}
	sum := sha256.Sum256([]byte(siteSlug))
	return clean + "_" + hex.EncodeToString(sum[:3])
}

func writeHTTPTransportLocation(b *strings.Builder, r HTTPTransportRoute) {
	hostHeader := "$host"
	if r.HostHeader != "" {
		hostHeader = r.HostHeader
	}
	fmt.Fprintf(b, "    location %s {\n", r.Path)
	switch r.Transport {
	case "grpc":
		fmt.Fprintf(b, "        grpc_pass grpc://%s;\n", r.Backend)
		fmt.Fprintf(b, "        grpc_set_header Host %s;\n", hostHeader)
		b.WriteString("        grpc_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        grpc_read_timeout 3600s;\n")
	case "xhttp", "splithttp":
		fmt.Fprintf(b, "        proxy_pass http://%s;\n", r.Backend)
		b.WriteString("        proxy_http_version 1.1;\n")
		fmt.Fprintf(b, "        proxy_set_header Host %s;\n", hostHeader)
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_request_buffering off;\n")
		b.WriteString("        proxy_buffering off;\n")
		b.WriteString("        chunked_transfer_encoding on;\n")
		b.WriteString("        proxy_read_timeout 3600s;\n")
	case "ws", "httpupgrade":
		b.WriteString("        proxy_redirect off;\n")
		fmt.Fprintf(b, "        proxy_pass http://%s;\n", r.Backend)
		b.WriteString("        proxy_http_version 1.1;\n")
		b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
		b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		fmt.Fprintf(b, "        proxy_set_header Host %s;\n", hostHeader)
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_buffering off;\n")
		b.WriteString("        proxy_read_timeout 3600s;\n")
	default: // "http"
		fmt.Fprintf(b, "        proxy_pass http://%s;\n", r.Backend)
		b.WriteString("        proxy_http_version 1.1;\n")
		fmt.Fprintf(b, "        proxy_set_header Host %s;\n", hostHeader)
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_buffering off;\n")
		b.WriteString("        proxy_read_timeout 3600s;\n")
	}
	b.WriteString("    }\n")
}

func writeNginxManualDenyGeo(b *strings.Builder, variable string, policy *validatedHTTPSecurityPolicy) string {
	entries := policy.ipBlacklist
	// geo always looks up mapped IPv6 clients as IPv4. The access module only
	// does so when it has an IPv4 rule, including a whitelist's final deny all.
	if len(policy.ipWhitelist) == 0 && !slices.ContainsFunc(entries, func(entry string) bool {
		return !strings.Contains(entry, ":")
	}) {
		if mapped := mappedNginxDenyPrefixes(entries); len(mapped) > 0 {
			writeNginxIPMembershipGeo(b, variable, append(slices.Clone(entries), mapped...))
			ipv6Only := variable + "_ipv6"
			fmt.Fprintf(b, "map \"$remote_addr/%s\" %s {\n    default 0;\n    ~:.*/1$ 1;\n}\n\n", variable, ipv6Only)
			return ipv6Only
		}
	}
	writeNginxIPMembershipGeo(b, variable, entries)
	return variable
}

func mappedNginxDenyPrefixes(entries []string) []string {
	mappedBase := netip.MustParseAddr("::ffff:0.0.0.0")
	var mapped []string
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			prefix = netip.PrefixFrom(netip.MustParseAddr(entry), 128)
		}
		if prefix.Bits() <= 96 && prefix.Contains(mappedBase) {
			return []string{"0.0.0.0/0"}
		}
		if addr := prefix.Addr(); addr.Is4In6() {
			if prefix.Bits() == 128 {
				mapped = append(mapped, addr.Unmap().String())
			} else {
				mapped = append(mapped, netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96).String())
			}
		}
	}
	slices.Sort(mapped)
	return slices.Compact(mapped)
}

func writeNginxIPMembershipGeo(b *strings.Builder, variable string, entries []string) {
	fmt.Fprintf(b, "geo $remote_addr %s {\n", variable)
	for _, entry := range entries {
		fmt.Fprintf(b, "    %s 1;\n", entry)
	}
	b.WriteString("}\n\n")
}

func writeHTTPFallbackLocation(b *strings.Builder, upstreamURL, rootDir, autoVariable, manualDeny, manualAllow string) {
	b.WriteString("    location / {\n")
	if autoVariable != "" {
		fmt.Fprintf(b, "        if (%s) { return 403; }\n", autoVariable)
	}
	switch {
	case upstreamURL != "":
		fmt.Fprintf(b, "        proxy_pass %s;\n", upstreamURL)
		b.WriteString("        proxy_http_version 1.1;\n")
		b.WriteString("        proxy_set_header Host $proxy_host;\n")
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		if strings.HasPrefix(strings.ToLower(upstreamURL), "https://") {
			b.WriteString("        proxy_ssl_server_name on;\n")
		}
	case rootDir != "":
		fmt.Fprintf(b, "        root %s;\n", rootDir)
		b.WriteString("        index index.html index.htm;\n")
		b.WriteString("        try_files $uri $uri/ =404;\n")
	default:
		// return runs before the server's access rules. Separate membership
		// checks keep deny first even if an overlapping allow prefix is longer.
		if manualDeny != "" {
			fmt.Fprintf(b, "        if (%s) { return 403; }\n", manualDeny)
		}
		if manualAllow != "" {
			fmt.Fprintf(b, "        if (%s = \"\") { return 403; }\n", manualAllow)
		}
		b.WriteString("        default_type text/html;\n")
		b.WriteString("        return 200 '<!doctype html><html><head><meta charset=\"utf-8\"><title>Welcome</title></head><body><h1>Service Online</h1></body></html>';\n")
	}
	b.WriteString("    }\n")
}

func formatHTTPListenLine(listenAddr string, port int, ssl bool, http2 bool, proxyProtocol bool) string {
	var parts []string
	if listenAddr == "" {
		parts = append(parts, strconv.Itoa(port))
	} else {
		parts = append(parts, formatListenEndpoint(listenAddr, port))
	}
	if ssl {
		parts = append(parts, "ssl")
		if http2 {
			parts = append(parts, "http2")
		}
	}
	if proxyProtocol {
		parts = append(parts, "proxy_protocol")
	}
	return fmt.Sprintf("    listen %s;\n", strings.Join(parts, " "))
}

// supportsStandaloneHTTP2 reports whether the machine's reported nginx_version
// supports the standalone `http2 on;` directive (introduced in Nginx 1.25.1).
// Empty, missing, or unparseable versions default to false so Debian 12 (1.22.1),
// Ubuntu 24.04 (1.24.0), and uninitialized machines safely receive `listen ... ssl http2;`.
func supportsStandaloneHTTP2(capabilitiesJSON string) bool {
	trimmed := strings.TrimSpace(capabilitiesJSON)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return false
	}
	var caps struct {
		NginxVersion string `json:"nginx_version"`
	}
	if err := json.Unmarshal([]byte(trimmed), &caps); err != nil {
		return false
	}
	major, minor, patch, ok := parseNginxSemver(caps.NginxVersion)
	if !ok {
		return false
	}
	if major != 1 {
		return major > 1
	}
	if minor != 25 {
		return minor > 25
	}
	return patch >= 1
}

func parseNginxSemver(raw string) (major, minor, patch int, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, 0, 0, false
	}
	if idx := strings.Index(strings.ToLower(s), "nginx/"); idx >= 0 {
		s = strings.TrimSpace(s[idx+len("nginx/"):])
	} else if idx := strings.IndexByte(s, '/'); idx >= 0 && !strings.ContainsAny(s[:idx], " \t0123456789") {
		s = strings.TrimSpace(s[idx+1:])
	}
	if end := strings.IndexFunc(s, func(r rune) bool {
		return (r < '0' || r > '9') && r != '.'
	}); end >= 0 {
		s = s[:end]
	}
	if s == "" {
		return 0, 0, 0, false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj < 0 {
		return 0, 0, 0, false
	}
	min, err := strconv.Atoi(parts[1])
	if err != nil || min < 0 {
		return 0, 0, 0, false
	}
	pat := 0
	if len(parts) == 3 {
		pat, err = strconv.Atoi(parts[2])
		if err != nil || pat < 0 {
			return 0, 0, 0, false
		}
	}
	return maj, min, pat, true
}

func formatListenEndpoint(listenAddr string, port int) string {
	stripped := strings.TrimSuffix(strings.TrimPrefix(listenAddr, "["), "]")
	if strings.Contains(stripped, ":") {
		return fmt.Sprintf("[%s]:%d", stripped, port)
	}
	return fmt.Sprintf("%s:%d", stripped, port)
}

func resolveHTTPTransportRoute(r HTTPTransportRoute, inboundsByID map[string]domain.Inbound) (HTTPTransportRoute, error) {
	out := HTTPTransportRoute{
		InboundID:  strings.TrimSpace(r.InboundID),
		Transport:  strings.ToLower(r.Transport),
		Path:       r.Path,
		Backend:    r.Backend,
		HostHeader: r.HostHeader,
	}

	if out.InboundID != "" {
		in, ok := inboundsByID[out.InboundID]
		if !ok {
			return HTTPTransportRoute{}, &NginxMissingInboundError{InboundID: out.InboundID}
		}
		if out.Backend == "" {
			backend, err := inboundLocalBackend(in)
			if err != nil {
				return HTTPTransportRoute{}, err
			}
			out.Backend = backend
		}
		obj, tt, err := parseTransport(in.TransportJSON)
		if err != nil {
			return HTTPTransportRoute{}, fmt.Errorf("%w: inbound %q transport_json: %v", domain.ErrInvalidInput, in.ID, err)
		}
		if out.Transport == "" {
			out.Transport = tt
		}
		if out.Path == "" {
			switch out.Transport {
			case "grpc":
				if svc, ok := stringVal(obj, "service_name"); ok && strings.TrimSpace(svc) != "" {
					out.Path = "/" + strings.TrimPrefix(strings.TrimSpace(svc), "/")
				}
			case "ws", "httpupgrade", "xhttp", "splithttp", "http":
				if p, ok := stringVal(obj, "path"); ok && strings.TrimSpace(p) != "" {
					out.Path = strings.TrimSpace(p)
				}
			}
		}
	}

	switch out.Transport {
	case "ws", "httpupgrade", "grpc", "xhttp", "splithttp", "http":
	default:
		return HTTPTransportRoute{}, fmt.Errorf("%w: unsupported proxy transport %q", domain.ErrInvalidInput, out.Transport)
	}
	if err := validateNginxPath(out.Path); err != nil {
		return HTTPTransportRoute{}, err
	}
	if err := validateNginxBackend(out.Backend); err != nil {
		return HTTPTransportRoute{}, err
	}
	if out.HostHeader != "" {
		if err := validateNginxHost(out.HostHeader, false, true); err != nil {
			return HTTPTransportRoute{}, fmt.Errorf("%w: invalid host_header %q: %v", domain.ErrInvalidInput, out.HostHeader, err)
		}
	}
	return out, nil
}

func resolveBackendTarget(explicitBackend, inboundID string, inboundsByID map[string]domain.Inbound, fieldName string) (string, string, error) {
	backend := explicitBackend
	inID := strings.TrimSpace(inboundID)
	dependency := ""
	if backend == "" && inID != "" {
		dependency = inID
		in, ok := inboundsByID[inID]
		if !ok {
			return "", dependency, &NginxMissingInboundError{InboundID: inID}
		}
		var err error
		backend, err = inboundLocalBackend(in)
		if err != nil {
			return "", dependency, err
		}
	}
	if backend == "" {
		return "", dependency, fmt.Errorf("%w: %s is required", domain.ErrInvalidInput, fieldName)
	}
	if err := validateNginxBackend(backend); err != nil {
		return "", dependency, err
	}
	return backend, dependency, nil
}

func inboundLocalBackend(in domain.Inbound) (string, error) {
	if in.ListenPort < 1 || in.ListenPort > 65535 {
		return "", fmt.Errorf("%w: inbound %q has invalid listen_port %d", domain.ErrInvalidInput, in.Tag, in.ListenPort)
	}
	host := strings.TrimSpace(in.Listen)
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(in.ListenPort)), nil
}

func resolveNginxCertPaths(certID *string, certPaths map[string]CertPaths) (CertPaths, error) {
	if certID == nil || *certID == "" {
		return CertPaths{}, fmt.Errorf("%w: certificate_id is required for TLS site", domain.ErrInvalidInput)
	}
	id := *certID
	if hasUnsafeNginxToken(id) || strings.Contains(id, "..") || !safeCertIDRe.MatchString(id) {
		return CertPaths{}, fmt.Errorf("%w: invalid certificate_id %q", domain.ErrInvalidInput, id)
	}
	if cp, ok := certPaths[id]; ok && (cp.CertPath != "" || cp.KeyPath != "") {
		if cp.CertPath == "" || cp.KeyPath == "" || hasUnsafeNginxToken(cp.CertPath) || hasUnsafeNginxToken(cp.KeyPath) {
			return CertPaths{}, fmt.Errorf("%w: unsafe certificate path for %q", domain.ErrInvalidInput, id)
		}
		return CertPaths{CertPath: cp.CertPath, KeyPath: cp.KeyPath}, nil
	}
	dir := path.Join(defaultNginxCertBaseDir, id)
	return CertPaths{
		CertPath: path.Join(dir, "fullchain.pem"),
		KeyPath:  path.Join(dir, "privkey.pem"),
	}, nil
}

func checkPort443Conflict(cfg domain.NginxConfig, listenAddr string, ports []int, machine domain.Machine, inbounds []domain.Inbound) error {
	if !cfg.Enabled || machine.Edge443Mode != domain.Edge443ModeSingboxDirect {
		return nil
	}
	if cfg.Kind != domain.NginxKindHTTPSite && cfg.Kind != domain.NginxKindStreamSNI {
		return nil
	}
	if isLoopbackAddr(listenAddr) {
		return nil
	}
	binds443 := slices.Contains(ports, 443)
	tpl := strings.TrimSpace(cfg.TemplateID)
	if !binds443 && (tpl == NginxTemplateRaw || tpl == "") {
		binds443 = rawBindsNonLoopback443(cfg.RawContent)
	}
	if !binds443 {
		return nil
	}

	for _, in := range inbounds {
		if !in.Enabled || in.ListenPort != 443 {
			continue
		}
		if in.Protocol == domain.ProtocolHysteria2 {
			continue
		}
		if isLoopbackAddr(in.Listen) {
			continue
		}
		return fmt.Errorf("%w: port 443 is already owned by sing-box inbound %q in singbox_direct mode", domain.ErrConflict, in.Tag)
	}
	return nil
}

func rawBindsNonLoopback443(raw string) bool {
	cleaned := stripNginxComments(raw)
	for pos := 0; pos < len(cleaned); {
		loc := rawListen443Re.FindStringSubmatchIndex(cleaned[pos:])
		if loc == nil {
			break
		}
		hostPrefix := ""
		if loc[2] >= 0 && loc[3] >= 0 {
			hostPrefix = strings.TrimSuffix(strings.TrimSpace(cleaned[pos+loc[2]:pos+loc[3]]), ":")
		}
		if hostPrefix == "" || !isLoopbackAddr(hostPrefix) {
			return true
		}
		next := pos + loc[1]
		if loc[1] > 0 && (cleaned[next-1] == ';' || cleaned[next-1] == '{' || cleaned[next-1] == '}') {
			next--
		}
		if next <= pos {
			next = pos + 1
		}
		pos = next
	}
	return false
}

func stripNginxComments(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	inSingle := false
	inDouble := false
	escaped := false
	inComment := false
	atTokenStart := true
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inComment {
			if c == '\n' {
				inComment = false
				atTokenStart = true
				b.WriteByte(c)
			}
			continue
		}
		if escaped {
			escaped = false
			atTokenStart = false
			b.WriteByte(c)
			continue
		}
		if (inSingle || inDouble) && c == '\\' {
			escaped = true
			atTokenStart = false
			b.WriteByte(c)
			continue
		}
		if !inDouble && c == '\'' {
			inSingle = !inSingle
			atTokenStart = false
			b.WriteByte(c)
			continue
		}
		if !inSingle && c == '"' {
			inDouble = !inDouble
			atTokenStart = false
			b.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			if c == '#' && atTokenStart {
				inComment = true
				continue
			}
			switch c {
			case ' ', '\t', '\r', '\n', ';', '{', '}':
				atTokenStart = true
			default:
				atTokenStart = false
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isReservedNginxMapKeyword(s string) bool {
	switch strings.ToLower(s) {
	case "default", "hostnames", "volatile", "include":
		return true
	default:
		return false
	}
}

func isLoopbackAddr(addr string) bool {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return false
	}
	stripped := strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
	if strings.EqualFold(stripped, "localhost") {
		return true
	}
	ip := net.ParseIP(stripped)
	return ip != nil && ip.IsLoopback()
}

func unmarshalTemplateVars(raw string, dst any) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		trimmed = "{}"
	}
	if err := json.Unmarshal([]byte(trimmed), dst); err != nil {
		return fmt.Errorf("%w: invalid template_vars_json: %v", domain.ErrInvalidInput, err)
	}
	return nil
}

func validateNginxDomains(domains []string) ([]string, error) {
	if len(domains) == 0 {
		return nil, fmt.Errorf("%w: at least one domain is required", domain.ErrInvalidInput)
	}
	out := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, raw := range domains {
		if err := validateNginxHost(raw, true, true); err != nil {
			return nil, err
		}
		if _, dup := seen[raw]; dup {
			continue
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	return out, nil
}

func validateNginxHost(host string, allowWildcard bool, allowIP bool) error {
	if host == "" || len(host) > 253 || hasUnsafeNginxToken(host) {
		return fmt.Errorf("%w: invalid host %q", domain.ErrInvalidInput, host)
	}
	if strings.HasPrefix(host, "*.") {
		if !allowWildcard {
			return fmt.Errorf("%w: wildcard host %q is not allowed here", domain.ErrInvalidInput, host)
		}
		rest := host[2:]
		if rest == "" || strings.Contains(rest, "*") || !strings.Contains(rest, ".") {
			return fmt.Errorf("%w: invalid wildcard host %q", domain.ErrInvalidInput, host)
		}
		return validateDNSLabels(rest, host)
	}
	if strings.Contains(host, "*") {
		return fmt.Errorf("%w: invalid wildcard syntax in host %q", domain.ErrInvalidInput, host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !allowIP || ip.To4() == nil {
			return fmt.Errorf("%w: IP address %q is not allowed as hostname here", domain.ErrInvalidInput, host)
		}
		return nil
	}
	return validateDNSLabels(host, host)
}

func validateDNSLabels(s string, full string) error {
	labels := strings.Split(s, ".")
	for _, lbl := range labels {
		if !dnsLabelRe.MatchString(lbl) {
			return fmt.Errorf("%w: invalid DNS label %q in %q", domain.ErrInvalidInput, lbl, full)
		}
	}
	return nil
}

func validateNginxListenAddr(addr string, allowIPv6 bool) error {
	if addr == "" {
		return nil
	}
	if hasUnsafeNginxToken(addr) {
		return fmt.Errorf("%w: invalid listen_addr %q", domain.ErrInvalidInput, addr)
	}
	stripped := addr
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		stripped = addr[1 : len(addr)-1]
	} else if strings.ContainsAny(addr, "[]") {
		return fmt.Errorf("%w: malformed listen_addr %q", domain.ErrInvalidInput, addr)
	}
	ip := net.ParseIP(stripped)
	if ip == nil {
		return fmt.Errorf("%w: listen_addr %q must be a valid IP address", domain.ErrInvalidInput, addr)
	}
	if (ip.To4() == nil || strings.Contains(stripped, ":")) && !allowIPv6 {
		return fmt.Errorf("%w: IPv6 listen_addr %q requires enable_ipv6=true", domain.ErrInvalidInput, addr)
	}
	return nil
}

func validateNginxPath(p string) error {
	if p == "" || hasUnsafeNginxToken(p) || !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.Contains(p, "//") {
		return fmt.Errorf("%w: invalid route path %q", domain.ErrInvalidInput, p)
	}
	if !safeNginxPathRe.MatchString(p) {
		return fmt.Errorf("%w: route path %q contains disallowed characters", domain.ErrInvalidInput, p)
	}
	return nil
}

func validateNginxBackend(addr string) error {
	if addr == "" || hasUnsafeNginxToken(addr) {
		return fmt.Errorf("%w: invalid backend %q", domain.ErrInvalidInput, addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return fmt.Errorf("%w: backend %q must be host:port", domain.ErrInvalidInput, addr)
	}
	if net.ParseIP(host) == nil {
		if err := validateNginxHost(host, false, true); err != nil {
			return fmt.Errorf("%w: invalid backend host %q", domain.ErrInvalidInput, host)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%w: invalid backend port in %q", domain.ErrInvalidInput, addr)
	}
	return nil
}

func validateNginxURL(raw string) error {
	if raw == "" || hasUnsafeNginxToken(raw) {
		return fmt.Errorf("%w: invalid upstream_url %q", domain.ErrInvalidInput, raw)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%w: invalid upstream_url %q", domain.ErrInvalidInput, raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: upstream_url %q must use http or https scheme", domain.ErrInvalidInput, raw)
	}
	hostname := u.Hostname()
	if hostname == "" {
		return fmt.Errorf("%w: upstream_url %q missing host", domain.ErrInvalidInput, raw)
	}
	if net.ParseIP(hostname) == nil {
		if err := validateNginxHost(hostname, false, true); err != nil {
			return fmt.Errorf("%w: invalid upstream_url host %q", domain.ErrInvalidInput, hostname)
		}
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("%w: invalid upstream_url port %q", domain.ErrInvalidInput, p)
		}
	}
	return nil
}

func validateNginxRootDir(dir string) error {
	if dir == "" || hasUnsafeNginxToken(dir) || !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("%w: invalid root_dir %q", domain.ErrInvalidInput, dir)
	}
	for _, seg := range strings.Split(dir, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: root_dir %q must not contain ..", domain.ErrInvalidInput, dir)
		}
	}
	return nil
}

func validateIncludeSnippets(names []string) error {
	for _, raw := range names {
		if raw == "" || hasUnsafeNginxToken(raw) || strings.Contains(raw, "/") || strings.Contains(raw, "..") || !safeNginxFilenameRe.MatchString(raw) {
			return fmt.Errorf("%w: invalid include_snippet %q", domain.ErrInvalidInput, raw)
		}
	}
	return nil
}

func validateSnippetsDir(dir string) (string, error) {
	if dir == "" {
		return DefaultNginxSnippetsDir, nil
	}
	if hasUnsafeNginxToken(dir) || !strings.HasPrefix(dir, "/") {
		return "", fmt.Errorf("%w: invalid snippetsDir %q", domain.ErrInvalidInput, dir)
	}
	for _, seg := range strings.Split(dir, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: snippetsDir %q must not contain ..", domain.ErrInvalidInput, dir)
		}
	}
	return path.Clean(dir), nil
}

func validateListenPorts(ports []int, defaultPorts []int) ([]int, error) {
	if len(ports) == 0 {
		out := make([]int, len(defaultPorts))
		copy(out, defaultPorts)
		return out, nil
	}
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: invalid listen port %d", domain.ErrInvalidInput, p)
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func hasUnsafeNginxToken(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
		if strings.ContainsRune(";{}\"'\\`#$", r) {
			return true
		}
	}
	return false
}

func indexInboundsByID(inbounds []domain.Inbound) map[string]domain.Inbound {
	out := make(map[string]domain.Inbound, len(inbounds))
	for _, in := range inbounds {
		if in.ID != "" {
			out[in.ID] = in
		}
	}
	return out
}

func allocateUniqueSNIMapVar(cfg domain.NginxConfig, used map[string]struct{}) string {
	seed := cfg.ID
	if strings.TrimSpace(seed) == "" {
		seed = cfg.Name
	}
	for n := 0; ; n++ {
		input := seed
		if n > 0 {
			input = fmt.Sprintf("%s#%d", seed, n)
		}
		sum := sha256.Sum256([]byte(input))
		candidate := "$edgelink_sni_" + hex.EncodeToString(sum[:4])
		if _, exists := used[candidate]; !exists {
			used[candidate] = struct{}{}
			return candidate
		}
	}
}

func isValidCompiledNginxFilename(name string) bool {
	return safeNginxFilenameRe.MatchString(name) && !strings.Contains(name, "..")
}

func slugifyNginxFilenameBase(name string) string {
	s := strings.TrimSpace(name)
	if len(s) > 5 && strings.EqualFold(s[len(s)-5:], ".conf") {
		s = s[:len(s)-5]
	}
	s = strings.ToLower(s)
	var b strings.Builder
	prevDash := false
	prevDot := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_':
			b.WriteRune(r)
			prevDash = false
			prevDot = false
		case r == '.':
			if !prevDot {
				b.WriteByte('.')
				prevDot = true
			}
			prevDash = false
		case r == '-' || unicode.IsSpace(r):
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
			prevDot = false
		default:
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
			prevDot = false
		}
	}
	slug := strings.Trim(b.String(), ".-_")
	if slug == "" || !isASCIIAlphaNum(slug[0]) {
		if slug == "" {
			slug = "site"
		} else {
			slug = "site-" + slug
		}
	}
	if len(slug) > 96 {
		slug = strings.Trim(slug[:96], ".-_")
		if slug == "" {
			slug = "site"
		}
	}
	return slug
}

func shortConfigID(cfg domain.NginxConfig) string {
	var b strings.Builder
	for _, r := range strings.ToLower(cfg.ID) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() == 8 {
				return b.String()
			}
		}
	}
	sum := sha256.Sum256([]byte(cfg.ID + ":" + cfg.Name))
	return hex.EncodeToString(sum[:4])
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func sortNginxFiles(files []protocol.DesiredNginxFile) {
	sort.Slice(files, func(i, j int) bool {
		return files[i].Name < files[j].Name
	})
}

type parsedNginxTunnel struct {
	tunnelID string
	host     string
	wsPath   string
	backend  string
}

func collectNginxTunnelRoutes(machineID string, tunnels []domain.ReverseTunnel) ([]parsedNginxTunnel, error) {
	if len(tunnels) == 0 {
		return nil, nil
	}
	out := make([]parsedNginxTunnel, 0, len(tunnels))
	for _, tun := range tunnels {
		if !tun.Enabled || tun.Transport != domain.TunnelTransportWSSYamux {
			continue
		}
		if machineID != "" && tun.EntryMachineID != machineID {
			continue
		}
		bindRaw := strings.TrimSpace(tun.EntryBindAddr)
		if bindRaw == "" {
			continue
		}
		bindAddr, err := normalizeTunnelBindAddr(domain.TunnelTransportWSSYamux, bindRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: reverse tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
		}
		if !isLoopbackHostPort(bindAddr) {
			continue
		}
		if hasUnsafeNginxToken(bindAddr) {
			return nil, fmt.Errorf("%w: reverse tunnel %q entry_bind_addr contains unsafe characters", domain.ErrInvalidInput, tun.ID)
		}

		if err := ValidateWSSLoopbackEndpointPath(tun.EntryListenEndpoint); err != nil {
			return nil, fmt.Errorf("%w: reverse tunnel %q: %v", domain.ErrInvalidInput, tun.ID, err)
		}
		u, uErr := url.Parse(strings.TrimSpace(tun.EntryListenEndpoint))
		if uErr != nil {
			return nil, fmt.Errorf("%w: reverse tunnel %q invalid endpoint: %v", domain.ErrInvalidInput, tun.ID, uErr)
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
		wsPath := u.Path

		out = append(out, parsedNginxTunnel{
			tunnelID: tun.ID,
			host:     host,
			wsPath:   wsPath,
			backend:  bindAddr,
		})
	}
	return out, nil
}

func matchNginxTunnelRoutes(siteName string, siteDomains []string, existingPaths map[string]struct{}, tunnels []parsedNginxTunnel) ([]parsedNginxTunnel, error) {
	if len(tunnels) == 0 || len(siteDomains) == 0 {
		return nil, nil
	}
	var matched []parsedNginxTunnel
	seenTunnelPaths := make(map[string]struct{})
	for _, tr := range tunnels {
		domainMatch := false
		for _, dom := range siteDomains {
			if matchesNginxTunnelDomain(tr.host, dom) {
				domainMatch = true
				break
			}
		}
		if !domainMatch {
			continue
		}
		if existingPaths != nil {
			if _, exists := existingPaths[tr.wsPath]; exists {
				return nil, fmt.Errorf("%w: reverse tunnel %q path %q collides with existing route on site %q", domain.ErrConflict, tr.tunnelID, tr.wsPath, siteName)
			}
		}
		if _, dup := seenTunnelPaths[tr.wsPath]; dup {
			return nil, fmt.Errorf("%w: duplicate reverse tunnel path %q on site %q", domain.ErrConflict, tr.wsPath, siteName)
		}
		seenTunnelPaths[tr.wsPath] = struct{}{}
		matched = append(matched, tr)
	}
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].wsPath != matched[j].wsPath {
			return matched[i].wsPath < matched[j].wsPath
		}
		return matched[i].backend < matched[j].backend
	})
	return matched, nil
}

func matchesNginxTunnelDomain(host, pattern string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	if h == "" || p == "" || strings.Contains(h, "*") {
		return false
	}
	if h == p {
		return true
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[2:]
		if suffix == "" || strings.Contains(suffix, "*") || !strings.Contains(suffix, ".") {
			return false
		}
		if !strings.HasSuffix(h, "."+suffix) {
			return false
		}
		label := h[:len(h)-len(suffix)-1]
		return label != "" && !strings.Contains(label, ".")
	}
	return false
}

func writeNginxTunnelLocation(b *strings.Builder, tr parsedNginxTunnel) {
	fmt.Fprintf(b, "    location = %s {\n", tr.wsPath)
	b.WriteString("        proxy_redirect off;\n")
	fmt.Fprintf(b, "        proxy_pass http://%s;\n", tr.backend)
	b.WriteString("        proxy_http_version 1.1;\n")
	b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
	b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
	b.WriteString("        proxy_set_header Host $host;\n")
	b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	b.WriteString("        proxy_buffering off;\n")
	b.WriteString("        proxy_read_timeout 3600s;\n")
	b.WriteString("    }\n")
}
