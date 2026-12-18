package domain

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Sentinel domain errors shared across seams and adapters.
var (
	ErrNotFound           = errors.New("domain: not found")
	ErrConflict           = errors.New("domain: conflict")
	ErrUnauthorized       = errors.New("domain: unauthorized")
	ErrForbidden          = errors.New("domain: forbidden")
	ErrInvalidInput       = errors.New("domain: invalid input")
	ErrAlreadyInitialized = errors.New("domain: already initialized")
	ErrMachineOffline     = errors.New("domain: machine is offline")
)

type NetworkMode string

const (
	NetworkModePublic     NetworkMode = "public"
	NetworkModeNatReverse NetworkMode = "nat_reverse"
)

func (m NetworkMode) Valid() bool {
	return m == NetworkModePublic || m == NetworkModeNatReverse
}

type Edge443Mode string

const (
	Edge443ModeNginxStreamSNI Edge443Mode = "nginx_stream_sni"
	Edge443ModeSingboxDirect  Edge443Mode = "singbox_direct"
)

func (m Edge443Mode) Valid() bool {
	return m == Edge443ModeNginxStreamSNI || m == Edge443ModeSingboxDirect
}

type DNSMode string

const (
	DNSModeSystem       DNSMode = "system"
	DNSModeUnboundLocal DNSMode = "unbound_local"
	DNSModeKnotLocal    DNSMode = "knot_local"
)

func (m DNSMode) Valid() bool {
	return m == DNSModeSystem || m == DNSModeUnboundLocal || m == DNSModeKnotLocal
}

type OpsSessionMode string

const (
	OpsSessionModeWebPTY        OpsSessionMode = "web_pty"
	OpsSessionModeReverseSSHTCP OpsSessionMode = "reverse_ssh_tcp"
)

func (m OpsSessionMode) Valid() bool {
	return m == OpsSessionModeWebPTY || m == OpsSessionModeReverseSSHTCP
}

type MachineStatus string

const (
	MachineStatusOnline  MachineStatus = "online"
	MachineStatusOffline MachineStatus = "offline"
)

type InboundProtocol string

const (
	ProtocolVLESS       InboundProtocol = "vless"
	ProtocolHysteria2   InboundProtocol = "hysteria2"
	ProtocolTrojan      InboundProtocol = "trojan"
	ProtocolShadowsocks InboundProtocol = "shadowsocks"
	ProtocolAnyTLS      InboundProtocol = "anytls"
)

func (p InboundProtocol) Valid() bool {
	switch p {
	case ProtocolVLESS, ProtocolHysteria2, ProtocolTrojan, ProtocolShadowsocks, ProtocolAnyTLS:
		return true
	default:
		return false
	}
}

type TLSMode string

const (
	TLSModeNone     TLSMode = "none"
	TLSModeACMECert TLSMode = "acme_cert"
	TLSModeReality  TLSMode = "reality"
)

func (m TLSMode) Valid() bool {
	return m == TLSModeNone || m == TLSModeACMECert || m == TLSModeReality
}

type OutboundType string

const (
	OutboundTypeDirect      OutboundType = "direct"
	OutboundTypeBlock       OutboundType = "block"
	OutboundTypeSocks       OutboundType = "socks"
	OutboundTypeHTTP        OutboundType = "http"
	OutboundTypeVLESS       OutboundType = "vless"
	OutboundTypeTrojan      OutboundType = "trojan"
	OutboundTypeHysteria2   OutboundType = "hysteria2"
	OutboundTypeShadowsocks OutboundType = "shadowsocks"
	OutboundTypeWireGuard   OutboundType = "wireguard"
	OutboundTypeSelector    OutboundType = "selector"
	OutboundTypeURLTest     OutboundType = "urltest"
)

func (t OutboundType) Valid() bool {
	switch t {
	case OutboundTypeDirect,
		OutboundTypeBlock,
		OutboundTypeSocks,
		OutboundTypeHTTP,
		OutboundTypeVLESS,
		OutboundTypeTrojan,
		OutboundTypeHysteria2,
		OutboundTypeShadowsocks,
		OutboundTypeWireGuard,
		OutboundTypeSelector,
		OutboundTypeURLTest:
		return true
	default:
		return false
	}
}

type TunnelTransport string

const (
	TunnelTransportWireGuard TunnelTransport = "wireguard"
	TunnelTransportWSSYamux  TunnelTransport = "wss_yamux"
	TunnelTransportQUICMux   TunnelTransport = "quic_mux"
)

func (t TunnelTransport) Valid() bool {
	return t == TunnelTransportWireGuard || t == TunnelTransportWSSYamux || t == TunnelTransportQUICMux
}

type NetTuneProfile string

const (
	NetTuneProfileOff     NetTuneProfile = "off"
	NetTuneProfileBBRFQ   NetTuneProfile = "bbr_fq"
	NetTuneProfileBBRCake NetTuneProfile = "bbr_cake"
)

func (p NetTuneProfile) Valid() bool {
	return p == NetTuneProfileOff || p == NetTuneProfileBBRFQ || p == NetTuneProfileBBRCake
}

type TunnelProtocolMode string

const (
	TunnelProtocolAuto   TunnelProtocolMode = "auto"
	TunnelProtocolTCP    TunnelProtocolMode = "tcp"
	TunnelProtocolUDP    TunnelProtocolMode = "udp"
	TunnelProtocolTCPUDP TunnelProtocolMode = "tcp_udp"
)

func (m TunnelProtocolMode) Valid() bool {
	return m == TunnelProtocolAuto || m == TunnelProtocolTCP || m == TunnelProtocolUDP || m == TunnelProtocolTCPUDP
}

type TunnelCongestionControl string

const (
	TunnelCCBBR    TunnelCongestionControl = "bbr"
	TunnelCCBrutal TunnelCongestionControl = "brutal"
	TunnelCCReno   TunnelCongestionControl = "reno"
)

func (c TunnelCongestionControl) Valid() bool {
	return c == TunnelCCBBR || c == TunnelCCBrutal || c == TunnelCCReno
}

type TunnelObfsType string

const (
	TunnelObfsNone       TunnelObfsType = ""
	TunnelObfsSalamander TunnelObfsType = "salamander"
)

func (o TunnelObfsType) Valid() bool {
	return o == TunnelObfsNone || o == TunnelObfsSalamander
}

type UserRole string

const (
	UserRoleAdmin  UserRole = "admin"
	UserRoleMember UserRole = "member"
)

func (r UserRole) Valid() bool {
	return r == UserRoleAdmin || r == UserRoleMember
}

type ResetStrategy string

const (
	ResetStrategyMonthly  ResetStrategy = "monthly"
	ResetStrategyFixedDay ResetStrategy = "fixed_day"
	ResetStrategyNone     ResetStrategy = "none"
)

func (s ResetStrategy) Valid() bool {
	return s == ResetStrategyNone || s == ResetStrategyMonthly || s == ResetStrategyFixedDay
}

const (
	// PendingPlanGroupID is the isolated system group assigned to self-registered
	// users before an administrator assigns a concrete plan.
	PendingPlanGroupID   = "system-pending-plan"
	PendingPlanGroupName = "待分配套餐 (系统默认)"
)

type PlanAssignMode string

const (
	PlanAssignModeReplace PlanAssignMode = "replace"
	PlanAssignModeRenew   PlanAssignMode = "renew"
)

func (m PlanAssignMode) Valid() bool {
	return m == PlanAssignModeReplace || m == PlanAssignModeRenew
}

type GrantSourceType string

const (
	GrantSourceOrder    GrantSourceType = "order"
	GrantSourceManual   GrantSourceType = "manual"
	GrantSourceGiftcard GrantSourceType = "giftcard"
)

func (g GrantSourceType) Valid() bool {
	return g == GrantSourceOrder || g == GrantSourceManual || g == GrantSourceGiftcard
}

type EventType string

const (
	EventUserCreated        EventType = "user.created"
	EventUserUpdated        EventType = "user.updated"
	EventUserBanned         EventType = "user.banned"
	EventTrafficExceeded    EventType = "traffic.exceeded"
	EventTrafficAnomaly     EventType = "traffic.anomaly"
	EventNodeOffline        EventType = "node.offline"
	EventNodeOnline         EventType = "node.online"
	EventCertRenewed        EventType = "cert.renewed"
	EventCertRenewFailed    EventType = "cert.renew_failed"
	EventAgentUpgraded      EventType = "agent.upgraded"
	EventEntitlementApplied EventType = "entitlement.applied"
)

// Valid reports whether e is a supported EventType.
func (e EventType) Valid() bool {
	switch e {
	case EventUserCreated,
		EventUserUpdated,
		EventUserBanned,
		EventTrafficExceeded,
		EventTrafficAnomaly,
		EventNodeOffline,
		EventNodeOnline,
		EventCertRenewed,
		EventCertRenewFailed,
		EventAgentUpgraded,
		EventEntitlementApplied:
		return true
	default:
		return false
	}
}

type AlertChannelType string

const (
	AlertChannelTelegram AlertChannelType = "telegram"
	AlertChannelWebhook  AlertChannelType = "webhook"
	AlertChannelSMTP     AlertChannelType = "smtp"
)

// Valid reports whether t is a supported AlertChannelType.
func (t AlertChannelType) Valid() bool {
	return t == AlertChannelTelegram || t == AlertChannelWebhook || t == AlertChannelSMTP
}

// AdminConfig stores the singleton center node bootstrap and operator 2FA state.
type AdminConfig struct {
	ID               int64     `json:"id"`
	AdminPath        string    `json:"admin_path"`
	Username         string    `json:"username"`
	PasswordHash     string    `json:"-"`
	TOTPSecretEnc    string    `json:"-"`
	TOTPEnabled      bool      `json:"totp_enabled"`
	LastTOTPStep     int64     `json:"-"`
	SessionSecretEnc string    `json:"-"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Machine represents a physical or virtual edge node registered with the center node.
type Machine struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	Region           string         `json:"region"`
	PublicIP         string         `json:"public_ip"`
	NetworkMode      NetworkMode    `json:"network_mode"`
	Edge443Mode      Edge443Mode    `json:"edge_443_mode"`
	DNSMode          DNSMode        `json:"dns_mode"`
	DNSSettingsJSON  string         `json:"dns_settings_json"`
	NetTuneProfile   NetTuneProfile `json:"net_tune_profile"`
	OpsSSHEnabled    bool           `json:"ops_ssh_enabled"`
	TokenHash        string         `json:"-"`
	Status           MachineStatus  `json:"status"`
	CapabilitiesJSON string         `json:"capabilities_json"`
	DesiredVersion   int64          `json:"desired_version"`
	AppliedVersion   int64          `json:"applied_version"`
	LastError        string         `json:"last_error"`
	LastSeenAt       *time.Time     `json:"last_seen_at,omitempty"`
	TelemetryJSON    string         `json:"telemetry_json"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

// OpsAuditLog records the lifecycle and byte accounting of an ephemeral operations session.
type OpsAuditLog struct {
	ID          string         `json:"id"`
	SessionID   string         `json:"session_id"`
	MachineID   string         `json:"machine_id"`
	OperatorID  string         `json:"operator_id"`
	Mode        OpsSessionMode `json:"mode"`
	TargetAddr  string         `json:"target_addr"`
	TTLSec      int            `json:"ttl_sec"`
	Status      string         `json:"status"`
	CloseReason string         `json:"close_reason"`
	BytesTX     int64          `json:"bytes_tx"`
	BytesRX     int64          `json:"bytes_rx"`
	OpenedAt    time.Time      `json:"opened_at"`
	ExpiresAt   time.Time      `json:"expires_at"`
	ClosedAt    *time.Time     `json:"closed_at,omitempty"`
}

// AccessCredential holds encrypted external DNS or deployment provider credentials.
type AccessCredential struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	ProviderType string    `json:"provider_type"`
	SecretEnc    string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

// Certificate is a managed TLS identity shared across machines and ingress services.
type Certificate struct {
	ID               string     `json:"id"`
	Domains          []string   `json:"domains"`
	SANsHash         string     `json:"sans_hash"`
	ACMEProvider     string     `json:"acme_provider"`
	ChallengeType    string     `json:"challenge_type"`
	CloudflareZoneID string     `json:"cloudflare_zone_id,omitempty"`
	AccessID         *string    `json:"access_id,omitempty"`
	CertPEM          string     `json:"cert_pem"`
	PrivateKeyEnc    string     `json:"-"`
	Issuer           string     `json:"issuer"`
	NotBefore        *time.Time `json:"not_before,omitempty"`
	NotAfter         *time.Time `json:"not_after,omitempty"`
	AutoRenew        bool       `json:"auto_renew"`
	LastRenewError   string     `json:"last_renew_error"`
	Status           string     `json:"status"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// CertDeployment binds a certificate to a machine or external deployment provider.
type CertDeployment struct {
	ID                  string    `json:"id"`
	CertificateID       string    `json:"certificate_id"`
	DeployerType        string    `json:"deployer_type"`
	TargetMachineID     *string   `json:"target_machine_id,omitempty"`
	TargetPathCert      string    `json:"target_path_cert"`
	TargetPathKey       string    `json:"target_path_key"`
	AccessID            *string   `json:"access_id,omitempty"`
	ConfigJSON          string    `json:"config_json"`
	LastDeployedVersion int64     `json:"last_deployed_version"`
	Status              string    `json:"status"`
	LastError           string    `json:"last_error"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

const (
	NginxKindHTTPSite  = "http_site"
	NginxKindStreamSNI = "stream_sni"
	NginxKindSnippet   = "snippet"
)

// IsValidNginxKind reports whether kind is a supported NginxConfig kind.
func IsValidNginxKind(kind string) bool {
	switch kind {
	case NginxKindHTTPSite, NginxKindStreamSNI, NginxKindSnippet:
		return true
	default:
		return false
	}
}

// NginxConfig stores managed HTTP site, stream SNI, or snippet definitions for a machine.
type NginxConfig struct {
	ID               string             `json:"id"`
	MachineID        string             `json:"machine_id"`
	Kind             string             `json:"kind"`
	Name             string             `json:"name"`
	Domains          []string           `json:"domains"`
	ListenPorts      []int              `json:"listen_ports"`
	CertificateID    *string            `json:"certificate_id,omitempty"`
	TemplateID       string             `json:"template_id"`
	TemplateVarsJSON string             `json:"template_vars_json"`
	RawContent       string             `json:"raw_content"`
	AutoBlacklist    NginxAutoBlacklist `json:"-"`
	Enabled          bool               `json:"enabled"`
	Version          int64              `json:"version"`
	CreatedAt        time.Time          `json:"created_at"`
	UpdatedAt        time.Time          `json:"updated_at"`
}

// Inbound describes a physical sing-box listener on a machine.
type Inbound struct {
	ID            string          `json:"id"`
	MachineID     string          `json:"machine_id"`
	Tag           string          `json:"tag"`
	Protocol      InboundProtocol `json:"protocol"`
	Listen        string          `json:"listen"`
	ListenPort    int             `json:"listen_port"`
	TLSMode       TLSMode         `json:"tls_mode"`
	CertificateID *string         `json:"certificate_id,omitempty"`
	TransportJSON string          `json:"transport_json"`
	SettingsJSON  string          `json:"settings_json"`
	Enabled       bool            `json:"enabled"`
	Version       int64           `json:"version"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

func (in Inbound) HY2MasqueradeSiteID() string {
	var settings struct {
		SiteID string `json:"masquerade_site_id"`
	}
	if in.Protocol == ProtocolHysteria2 && json.Unmarshal([]byte(in.SettingsJSON), &settings) == nil {
		return strings.TrimSpace(settings.SiteID)
	}
	return ""
}

// Outbound defines an egress path or chained detour on a machine.
type Outbound struct {
	ID               string       `json:"id"`
	MachineID        string       `json:"machine_id"`
	Tag              string       `json:"tag"`
	Type             OutboundType `json:"type"`
	DetourOutboundID *string      `json:"detour_outbound_id,omitempty"`
	SettingsJSON     string       `json:"settings_json"`
	Enabled          bool         `json:"enabled"`
	CreatedAt        time.Time    `json:"created_at"`
	UpdatedAt        time.Time    `json:"updated_at"`
}

// RouteRule defines traffic matching and outbound steering on a machine.
type RouteRule struct {
	ID          string    `json:"id"`
	MachineID   string    `json:"machine_id"`
	Priority    int       `json:"priority"`
	MatchJSON   string    `json:"match_json"`
	OutboundTag string    `json:"outbound_tag"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ReverseTunnel configures a point-to-point data-plane tunnel from a NAT edge to a public entry edge.
type ReverseTunnel struct {
	ID                  string                  `json:"id"`
	Name                string                  `json:"name"`
	EntryMachineID      string                  `json:"entry_machine_id"`
	TargetMachineID     string                  `json:"target_machine_id"`
	Transport           TunnelTransport         `json:"transport"`
	EntryListenEndpoint string                  `json:"entry_listen_endpoint"`
	EntryBindAddr       string                  `json:"entry_bind_addr"`
	EntryLocalPort      int                     `json:"entry_local_port"`
	TargetInboundID     string                  `json:"target_inbound_id"`
	CertificateID       *string                 `json:"certificate_id,omitempty"`
	Protocols           TunnelProtocolMode      `json:"protocols"`
	TLSFingerprint      string                  `json:"tls_fingerprint"`
	CongestionControl   TunnelCongestionControl `json:"congestion_control"`
	UpMbps              int                     `json:"up_mbps"`
	DownMbps            int                     `json:"down_mbps"`
	ObfsType            TunnelObfsType          `json:"obfs_type"`
	HasObfsPassword     bool                    `json:"has_obfs_password"`
	StatusReason        string                  `json:"status_reason,omitempty"`
	SecretEnc           string                  `json:"-"`
	Status              string                  `json:"status"`
	LatencyMS           int                     `json:"latency_ms"`
	LastConnectedAt     *time.Time              `json:"last_connected_at,omitempty"`
	Enabled             bool                    `json:"enabled"`
	CreatedAt           time.Time               `json:"created_at"`
	UpdatedAt           time.Time               `json:"updated_at"`
}

// HY2BuiltinDirect is the logical node's explicit built-in outbound choice.
const HY2BuiltinDirect = "@builtin/direct"

// Node represents a logical subscription entry decoupled from physical inbounds.
type Node struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	InboundID       string    `json:"inbound_id"`
	OutboundTag     string    `json:"outbound_tag,omitempty"`
	EntryMachineID  *string   `json:"entry_machine_id,omitempty"`
	ServerAddr      string    `json:"server_addr"`
	ServerPort      int       `json:"server_port"`
	SNI             string    `json:"sni"`
	HostHeader      string    `json:"host_header"`
	TLSEnabled      bool      `json:"tls_enabled"`
	Rate            float64   `json:"rate"`
	SortOrder       int       `json:"sort_order"`
	Tags            []string  `json:"tags"`
	ExtraParamsJSON string    `json:"extra_params_json"`
	Visible         bool      `json:"visible"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// UserGroup defines node authorization and default quota policies for member users.
type UserGroup struct {
	ID                       string        `json:"id"`
	Name                     string        `json:"name"`
	DefaultTrafficLimitBytes int64         `json:"default_traffic_limit_bytes"`
	ResetStrategy            ResetStrategy `json:"reset_strategy"`
	SpeedLimitMbps           int           `json:"speed_limit_mbps"`
	DeviceLimit              int           `json:"device_limit"`
	Remark                   string        `json:"remark"`
	CreatedAt                time.Time     `json:"created_at"`
	UpdatedAt                time.Time     `json:"updated_at"`
}

// User represents a proxy consumer identity with quota, expiry, and subscription credential.
type User struct {
	ID                 string        `json:"id"`
	Username           string        `json:"username"`
	Email              string        `json:"email"`
	PasswordHash       string        `json:"-"`
	Role               UserRole      `json:"role"`
	GroupID            string        `json:"group_id"`
	PlanID             *string       `json:"plan_id,omitempty"`
	UUID               string        `json:"uuid"`
	SubToken           string        `json:"sub_token"`
	TrafficUsedUp      int64         `json:"traffic_used_up"`
	TrafficUsedDown    int64         `json:"traffic_used_down"`
	TrafficLimitBytes  int64         `json:"traffic_limit_bytes"`
	ResetStrategy      ResetStrategy `json:"reset_strategy"`
	ResetDay           int           `json:"reset_day"`
	NextTrafficResetAt *time.Time    `json:"next_traffic_reset_at,omitempty"`
	LastTrafficResetAt *time.Time    `json:"last_traffic_reset_at,omitempty"`
	ExpiredAt          *time.Time    `json:"expired_at,omitempty"`
	ExpirySyncedAt     *time.Time    `json:"expiry_synced_at,omitempty"`
	Banned             bool          `json:"banned"`
	CreatedAt          time.Time     `json:"created_at"`
	UpdatedAt          time.Time     `json:"updated_at"`
}

// IsPendingPlan reports whether the user is still awaiting admin plan assignment.
func (u User) IsPendingPlan() bool {
	return u.GroupID == PendingPlanGroupID
}

// IsActive reports whether the user is permitted proxy and subscription access at time now.
func (u User) IsActive(now time.Time) bool {
	if u.Banned || u.IsPendingPlan() {
		return false
	}
	if u.ExpiredAt != nil && !u.ExpiredAt.After(now) {
		return false
	}
	if u.TrafficLimitBytes > 0 {
		up := u.TrafficUsedUp
		if up < 0 {
			up = 0
		}
		down := u.TrafficUsedDown
		if down < 0 {
			down = 0
		}
		if up >= u.TrafficLimitBytes || down >= u.TrafficLimitBytes || up >= u.TrafficLimitBytes-down {
			return false
		}
	}
	return true
}

// Plan defines a reusable commercial/acquaintance subscription package bound to a UserGroup.
type Plan struct {
	ID                string        `json:"id"`
	Name              string        `json:"name"`
	Description       string        `json:"description"`
	GroupID           string        `json:"group_id"`
	TrafficLimitBytes int64         `json:"traffic_limit_bytes"`
	ResetStrategy     ResetStrategy `json:"reset_strategy"`
	ResetDay          int           `json:"reset_day"`
	DurationDays      int           `json:"duration_days"`
	PriceCents        int64         `json:"price_cents"`
	Currency          string        `json:"currency"`
	SortOrder         int           `json:"sort_order"`
	Visible           bool          `json:"visible"`
	CreatedAt         time.Time     `json:"created_at"`
	UpdatedAt         time.Time     `json:"updated_at"`
}

// PortalSettings stores singleton configuration for the self-service user portal.
type PortalSettings struct {
	ID                  int64     `json:"id"`
	Enabled             bool      `json:"enabled"`
	PortalPath          string    `json:"portal_path"`
	SiteTitle           string    `json:"site_title"`
	Announcement        string    `json:"announcement"`
	RegistrationEnabled bool      `json:"registration_enabled"`
	InviteCodeEnc       string    `json:"-"`
	Timezone            string    `json:"timezone"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// TrafficResetLog records a scheduled, manual, or plan-assignment traffic counter reset.
type TrafficResetLog struct {
	ID              string        `json:"id"`
	UserID          string        `json:"user_id"`
	PlanID          *string       `json:"plan_id,omitempty"`
	ResetStrategy   ResetStrategy `json:"reset_strategy"`
	Reason          string        `json:"reason"`
	PrevTrafficUp   int64         `json:"prev_traffic_up"`
	PrevTrafficDown int64         `json:"prev_traffic_down"`
	ResetAt         time.Time     `json:"reset_at"`
	CreatedAt       time.Time     `json:"created_at"`
}

// AssignPlanRequest specifies an atomic plan assignment or renewal transaction for a user.
type AssignPlanRequest struct {
	UserID             string
	PlanID             string
	Mode               PlanAssignMode
	DurationDays       *int
	ExpiredAt          *time.Time
	NeverExpire        bool
	ResetTraffic       bool
	ResetStrategy      *ResetStrategy
	ResetDay           *int
	NextTrafficResetAt *time.Time
	NextResetFn        func(strategy ResetStrategy, resetDay int, now time.Time, loc *time.Location) *time.Time
	Now                time.Time
}

// SubscriptionToken is an independently revocable bearer token for fetching subscriptions.
type SubscriptionToken struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	TokenHash  string     `json:"-"`
	Name       string     `json:"name"`
	ClientHint string     `json:"client_hint"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// TrafficUsageRecord is an incremental raw traffic measurement collected from CoreDriver.
type TrafficUsageRecord struct {
	UserUUID   string `json:"user_uuid"`
	InboundTag string `json:"inbound_tag"`
	UpBytes    int64  `json:"up_bytes"`
	DownBytes  int64  `json:"down_bytes"`
}

// TrafficLog is a persisted, rate-adjusted traffic ledger entry.
type TrafficLog struct {
	ID            string    `json:"id"`
	UserID        string    `json:"user_id"`
	NodeID        *string   `json:"node_id,omitempty"`
	MachineID     string    `json:"machine_id"`
	UploadBytes   int64     `json:"upload_bytes"`
	DownloadBytes int64     `json:"download_bytes"`
	RateApplied   float64   `json:"rate_applied"`
	RecordedAt    time.Time `json:"recorded_at"`
}

// TrafficSummaryQuery filters aggregated traffic summaries.
type TrafficSummaryQuery struct {
	UserID        string
	MachineID     string
	Since         *time.Time
	BucketSeconds int64
}

// TrafficNodeSummary aggregates traffic per (user, machine, node, rate).
type TrafficNodeSummary struct {
	UserID         string    `json:"user_id"`
	MachineID      string    `json:"machine_id"`
	NodeID         *string   `json:"node_id,omitempty"`
	RateApplied    float64   `json:"rate_applied"`
	UploadBytes    int64     `json:"upload_bytes"`
	DownloadBytes  int64     `json:"download_bytes"`
	TotalBytes     int64     `json:"total_bytes"`
	ReportsCount   int64     `json:"reports_count"`
	LastRecordedAt time.Time `json:"last_recorded_at"`
}

// TrafficBucketSummary aggregates traffic into fixed time buckets.
type TrafficBucketSummary struct {
	BucketStart   time.Time `json:"bucket_start"`
	UploadBytes   int64     `json:"upload_bytes"`
	DownloadBytes int64     `json:"download_bytes"`
	TotalBytes    int64     `json:"total_bytes"`
	ReportsCount  int64     `json:"reports_count"`
}

// TrafficSummary contains overall totals plus node/user and time-bucket breakdowns.
type TrafficSummary struct {
	UploadBytes   int64                  `json:"upload_bytes"`
	DownloadBytes int64                  `json:"download_bytes"`
	TotalBytes    int64                  `json:"total_bytes"`
	ReportsCount  int64                  `json:"reports_count"`
	ByNode        []TrafficNodeSummary   `json:"by_node"`
	ByBucket      []TrafficBucketSummary `json:"by_bucket"`
}

// EntitlementGrant is an idempotent entitlement ledger record applied to a user.
type EntitlementGrant struct {
	ID         string          `json:"id"`
	UserID     string          `json:"user_id"`
	SourceType GrantSourceType `json:"source_type"`
	SourceID   string          `json:"source_id"`
	GroupID    *string         `json:"group_id,omitempty"`
	DeltaBytes int64           `json:"delta_bytes"`
	ExtendDays int             `json:"extend_days"`
	AppliedAt  time.Time       `json:"applied_at"`
}

// GrantRequest specifies an entitlement adjustment from commerce or admin workflows.
type GrantRequest struct {
	UserID     string          `json:"user_id"`
	SourceType GrantSourceType `json:"source_type"`
	SourceID   string          `json:"source_id"`
	GroupID    *string         `json:"group_id,omitempty"`
	DeltaBytes int64           `json:"delta_bytes"`
	ExtendDays int             `json:"extend_days"`
}

// CoreStatus describes the runtime state of the hosted proxy core.
type CoreStatus struct {
	Running      bool       `json:"running"`
	PID          int        `json:"pid"`
	Version      string     `json:"version"`
	ConfigSHA256 string     `json:"config_sha256"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
}

// DeployMeta provides deployment target metadata for DeployProvider implementations.
type DeployMeta struct {
	CertificateID   string         `json:"certificate_id"`
	Domains         []string       `json:"domains"`
	TargetMachineID string         `json:"target_machine_id,omitempty"`
	TargetPathCert  string         `json:"target_path_cert,omitempty"`
	TargetPathKey   string         `json:"target_path_key,omitempty"`
	Config          map[string]any `json:"config,omitempty"`
}

// Event represents an asynchronous domain lifecycle event emitted on HookBus.
type Event struct {
	ID        string         `json:"id"`
	Type      EventType      `json:"type"`
	Timestamp time.Time      `json:"timestamp"`
	Payload   map[string]any `json:"payload,omitempty"`
}

// AlertChannel stores an encrypted notification destination for alerting.
type AlertChannel struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	Type      AlertChannelType `json:"type"`
	ConfigEnc string           `json:"-"`
	Enabled   bool             `json:"enabled"`
	CreatedAt time.Time        `json:"created_at"`
	UpdatedAt time.Time        `json:"updated_at"`
}

// AlertRule defines matching criteria, cooldown deduplication, and target channels for alerts.
type AlertRule struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	EventType     EventType `json:"event_type"`
	ThresholdJSON string    `json:"threshold_json"`
	ChannelIDs    []string  `json:"channel_ids"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// AlertEvent records an alert evaluation and delivery audit entry.
type AlertEvent struct {
	ID             string    `json:"id"`
	RuleID         *string   `json:"rule_id,omitempty"`
	EventType      EventType `json:"event_type"`
	Severity       string    `json:"severity"`
	MachineID      *string   `json:"machine_id,omitempty"`
	CertificateID  *string   `json:"certificate_id,omitempty"`
	Title          string    `json:"title"`
	Message        string    `json:"message"`
	DeliveryStatus string    `json:"delivery_status"`
	DeliveryError  string    `json:"delivery_error"`
	CreatedAt      time.Time `json:"created_at"`
}
