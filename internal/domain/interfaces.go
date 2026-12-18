package domain

import (
	"context"
	"time"
)

// Store is the persistence seam for the center control plane.
// Implementations must enforce relational integrity, return ErrNotFound for missing
// records, and execute RecordTrafficBatch and ApplyEntitlementGrantTx atomically.
type Store interface {
	// Admin configuration & auth state
	GetAdminConfig(ctx context.Context) (*AdminConfig, error)
	SaveAdminConfig(ctx context.Context, cfg *AdminConfig) error
	IsInitialized(ctx context.Context) (bool, error)
	TryAdvanceTOTPStep(ctx context.Context, step int64) (bool, error)
	RevokeJWT(ctx context.Context, jti string, expiresAt int64) error
	IsJWTRevoked(ctx context.Context, jti string, nowUnix int64) (bool, error)

	// Machines
	CreateMachine(ctx context.Context, m *Machine) error
	GetMachine(ctx context.Context, id string) (*Machine, error)
	GetMachineByTokenHash(ctx context.Context, tokenHash string) (*Machine, error)
	ListMachines(ctx context.Context) ([]Machine, error)
	UpdateMachine(ctx context.Context, m *Machine) error
	UpdateMachineConfiguration(ctx context.Context, m *Machine) error
	DeleteMachine(ctx context.Context, id string) error
	UpdateMachineCapabilitiesAndStatus(ctx context.Context, id, capabilitiesJSON string, status MachineStatus, lastSeenAt time.Time) error
	UpdateMachineStatus(ctx context.Context, id string, status MachineStatus, lastSeenAt time.Time) error
	UpdateMachineStatusAndTelemetry(ctx context.Context, id string, status MachineStatus, telemetryJSON string, lastSeenAt time.Time, lastError string) error
	BumpMachineDesiredVersion(ctx context.Context, id string) (int64, error)
	BumpAllMachinesDesiredVersion(ctx context.Context) error
	MarkMachineAppliedVersion(ctx context.Context, id string, appliedVersion int64, lastError string) error

	// Inbounds
	CreateInbound(ctx context.Context, in *Inbound) error
	GetInbound(ctx context.Context, id string) (*Inbound, error)
	ListInboundsByMachine(ctx context.Context, machineID string) ([]Inbound, error)
	ListInbounds(ctx context.Context) ([]Inbound, error)
	UpdateInbound(ctx context.Context, in *Inbound) error
	DeleteInbound(ctx context.Context, id string) error

	// Outbounds
	CreateOutbound(ctx context.Context, out *Outbound) error
	GetOutbound(ctx context.Context, id string) (*Outbound, error)
	ListOutboundsByMachine(ctx context.Context, machineID string) ([]Outbound, error)
	ListOutbounds(ctx context.Context) ([]Outbound, error)
	UpdateOutbound(ctx context.Context, out *Outbound) error
	DeleteOutbound(ctx context.Context, id string) error

	// RouteRules
	CreateRouteRule(ctx context.Context, rule *RouteRule) error
	GetRouteRule(ctx context.Context, id string) (*RouteRule, error)
	ListRouteRulesByMachine(ctx context.Context, machineID string) ([]RouteRule, error)
	ListRouteRules(ctx context.Context) ([]RouteRule, error)
	UpdateRouteRule(ctx context.Context, rule *RouteRule) error
	DeleteRouteRule(ctx context.Context, id string) error

	// ReverseTunnels
	CreateReverseTunnel(ctx context.Context, tun *ReverseTunnel) error
	GetReverseTunnel(ctx context.Context, id string) (*ReverseTunnel, error)
	ListReverseTunnelsByMachine(ctx context.Context, machineID string) ([]ReverseTunnel, error)
	ListReverseTunnels(ctx context.Context) ([]ReverseTunnel, error)
	UpdateReverseTunnel(ctx context.Context, tun *ReverseTunnel) error
	UpdateReverseTunnelStatus(ctx context.Context, id, status string, latencyMS int, lastConnectedAt *time.Time) error
	DeleteReverseTunnel(ctx context.Context, id string) error

	// OpsAuditLogs
	CreateOpsAuditLog(ctx context.Context, entry *OpsAuditLog) error
	GetOpsAuditLogBySessionID(ctx context.Context, sessionID string) (*OpsAuditLog, error)
	ListOpsAuditLogs(ctx context.Context, machineID string, limit int) ([]OpsAuditLog, error)
	CloseOpsAuditLog(ctx context.Context, sessionID, status, closeReason string, bytesTX, bytesRX int64, closedAt time.Time) error

	// Nodes & UserGroups
	CreateNode(ctx context.Context, n *Node) error
	GetNode(ctx context.Context, id string) (*Node, error)
	ListNodes(ctx context.Context) ([]Node, error)
	ListOutboundNodesForInbound(ctx context.Context, inboundID string) ([]Node, error)
	UpdateNode(ctx context.Context, n *Node) error
	DeleteNode(ctx context.Context, id string) error

	CreateUserGroup(ctx context.Context, g *UserGroup) error
	GetUserGroup(ctx context.Context, id string) (*UserGroup, error)
	ListUserGroups(ctx context.Context) ([]UserGroup, error)
	UpdateUserGroup(ctx context.Context, g *UserGroup) error
	DeleteUserGroup(ctx context.Context, id string) error
	SetGroupNodes(ctx context.Context, groupID string, nodeIDs []string) error
	ListNodesForGroup(ctx context.Context, groupID string) ([]Node, error)
	ListNodesForUser(ctx context.Context, userID string) ([]Node, error)

	// Users
	CreateUser(ctx context.Context, u *User) error
	GetUser(ctx context.Context, id string) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	// GetUserBySubToken resolves either users.sub_token or an unrevoked subscription_tokens record.
	GetUserBySubToken(ctx context.Context, token string) (*User, error)
	GetUserByUUID(ctx context.Context, uuid string) (*User, error)
	ListUsers(ctx context.Context) ([]User, error)
	UpdateUser(ctx context.Context, u *User) error
	DeleteUser(ctx context.Context, id string) error
	// ListActiveUsersForInbound returns non-banned, unexpired, under-quota users authorized for inboundID.
	ListActiveUsersForInbound(ctx context.Context, inboundID string, now time.Time) ([]User, error)

	// SubscriptionTokens
	CreateSubscriptionToken(ctx context.Context, tok *SubscriptionToken) error
	GetSubscriptionTokenByHash(ctx context.Context, tokenHash string) (*SubscriptionToken, error)
	ListSubscriptionTokensByUser(ctx context.Context, userID string) ([]SubscriptionToken, error)
	TouchSubscriptionToken(ctx context.Context, id string, usedAt time.Time) error
	RevokeSubscriptionToken(ctx context.Context, id string, revokedAt time.Time) error

	// Traffic
	// RecordTrafficBatch persists traffic deltas inside a single transaction, deduplicating by reportID.
	RecordTrafficBatch(ctx context.Context, machineID, reportID string, windowStart, windowEnd int64, records []TrafficUsageRecord) error
	ListTrafficLogs(ctx context.Context, userID string, limit int) ([]TrafficLog, error)
	SummarizeTraffic(ctx context.Context, q TrafficSummaryQuery) (*TrafficSummary, error)
	PruneTrafficLogs(ctx context.Context, before time.Time) (int64, error)

	// Entitlements
	// ApplyEntitlementGrantTx applies req idempotently keyed by (source_type, source_id).
	// Returns (grant, true, nil) when newly applied, or (existingGrant, false, nil) on replay.
	ApplyEntitlementGrantTx(ctx context.Context, req GrantRequest) (*EntitlementGrant, bool, error)
	GetGrantBySource(ctx context.Context, sourceType GrantSourceType, sourceID string) (*EntitlementGrant, error)

	// AccessCredentials, Certificates & CertDeployments
	CreateAccessCredential(ctx context.Context, cred *AccessCredential) error
	GetAccessCredential(ctx context.Context, id string) (*AccessCredential, error)
	ListAccessCredentials(ctx context.Context) ([]AccessCredential, error)
	UpdateAccessCredential(ctx context.Context, cred *AccessCredential) error
	DeleteAccessCredential(ctx context.Context, id string) error
	ListCloudflareLinks(ctx context.Context, machineID string) ([]CloudflareLink, error)
	SaveCloudflareLink(ctx context.Context, link CloudflareLink) error
	DeleteCloudflareLink(ctx context.Context, zoneID, recordID, version string) error
	ListMachineLeaseDates(ctx context.Context) (map[string]string, error)
	SetMachineLeaseDate(ctx context.Context, machineID, date string) error

	CreateCertificate(ctx context.Context, cert *Certificate) error
	GetCertificate(ctx context.Context, id string) (*Certificate, error)
	ListCertificates(ctx context.Context) ([]Certificate, error)
	UpdateCertificate(ctx context.Context, cert *Certificate) error
	DeleteCertificate(ctx context.Context, id string) error

	CreateCertDeployment(ctx context.Context, dep *CertDeployment) error
	GetCertDeployment(ctx context.Context, id string) (*CertDeployment, error)
	ListCertDeployments(ctx context.Context, certID string) ([]CertDeployment, error)
	ListCertDeploymentsByMachine(ctx context.Context, machineID string) ([]CertDeployment, error)
	UpdateCertDeployment(ctx context.Context, dep *CertDeployment) error
	DeleteCertDeployment(ctx context.Context, id string) error

	ListMachinesUsingCertificate(ctx context.Context, certID string) ([]string, error)
	ListInboundsByCertificate(ctx context.Context, certID string) ([]Inbound, error)

	// NginxConfigs
	CreateNginxConfig(ctx context.Context, cfg *NginxConfig) error
	CreateNginxConfigAndBump(ctx context.Context, cfg *NginxConfig) error
	GetNginxConfig(ctx context.Context, id string) (*NginxConfig, error)
	ListNginxConfigs(ctx context.Context) ([]NginxConfig, error)
	ListNginxConfigsByMachine(ctx context.Context, machineID string) ([]NginxConfig, error)
	ListNginxConfigsByCertificate(ctx context.Context, certID string) ([]NginxConfig, error)
	UpdateNginxConfig(ctx context.Context, cfg *NginxConfig) error
	UpdateNginxConfigIfVersion(ctx context.Context, cfg *NginxConfig, protectBlacklist bool) error
	DeleteNginxConfig(ctx context.Context, id string) error
	DeleteNginxConfigAndBump(ctx context.Context, id string) (string, error)
	ListNginxBlacklist(ctx context.Context, siteID string) (NginxBlacklistView, error)
	ChangeNginxBlacklist(ctx context.Context, siteID string, change NginxBlacklistChange) (string, error)
	ExpireNginxBlacklist(ctx context.Context, now time.Time) ([]string, error)
	SetNginxAutoBlacklist(ctx context.Context, siteID, machineID string, siteVersion int64, enabled *bool, allowlist *[]string) (bool, error)
	ListNginxAutoBlacklistSites(ctx context.Context) ([]NginxConfig, error)
	SweepNginxAutoBlacklist(ctx context.Context, machineID string, now time.Time, candidates []NginxAutoBlacklistCandidates) (bool, error)

	// Alerting
	CreateAlertChannel(ctx context.Context, ch *AlertChannel) error
	GetAlertChannel(ctx context.Context, id string) (*AlertChannel, error)
	ListAlertChannels(ctx context.Context) ([]AlertChannel, error)
	UpdateAlertChannel(ctx context.Context, ch *AlertChannel) error
	DeleteAlertChannel(ctx context.Context, id string) error

	CreateAlertRule(ctx context.Context, rule *AlertRule) error
	GetAlertRule(ctx context.Context, id string) (*AlertRule, error)
	ListAlertRules(ctx context.Context) ([]AlertRule, error)
	UpdateAlertRule(ctx context.Context, rule *AlertRule) error
	DeleteAlertRule(ctx context.Context, id string) error

	CreateAlertEvent(ctx context.Context, ev *AlertEvent) error
	ListAlertEvents(ctx context.Context, limit int) ([]AlertEvent, error)

	// Plans, Portal & Lifecycle
	CreatePlan(ctx context.Context, p *Plan) error
	GetPlan(ctx context.Context, id string) (*Plan, error)
	ListPlans(ctx context.Context) ([]Plan, error)
	UpdatePlan(ctx context.Context, p *Plan) error
	DeletePlan(ctx context.Context, id string) error
	CountUsersByPlan(ctx context.Context) (map[string]int64, error)

	GetPortalSettings(ctx context.Context) (*PortalSettings, error)
	SavePortalSettings(ctx context.Context, cfg *PortalSettings) error

	EnsurePendingPlanGroup(ctx context.Context) (*UserGroup, error)
	AssignUserPlanTx(ctx context.Context, req AssignPlanRequest) (*User, error)
	ResetUserTrafficTx(ctx context.Context, userID, reason string, now time.Time) (*User, error)
	ListTrafficResetLogs(ctx context.Context, userID string, limit int) ([]TrafficResetLog, error)
	ProcessDueTrafficResetsTx(ctx context.Context, now time.Time, nextFn func(u User, now time.Time) *time.Time) ([]User, error)
	MarkNewlyExpiredUsersTx(ctx context.Context, now time.Time) ([]User, error)

	Close() error
}

// CoreDriver manages the lifecycle and traffic collection of the proxy core (ProcessDriver or EmbeddedDriver).
type CoreDriver interface {
	ApplyConfig(ctx context.Context, configJSON []byte, sha256Hex string) error
	Reload(ctx context.Context) error
	Stats(ctx context.Context) ([]TrafficUsageRecord, error)
	Status(ctx context.Context) (CoreStatus, error)
	Stop(ctx context.Context) error
}

// EntitlementService is the sole write seam for modifying user group, traffic quota, and expiry.
type EntitlementService interface {
	ApplyGrant(ctx context.Context, req GrantRequest) (*EntitlementGrant, bool, error)
}

// DeployProvider deploys TLS certificates to cluster machines or external infrastructure targets.
type DeployProvider interface {
	ID() string
	Validate(ctx context.Context, config map[string]any) error
	Deploy(ctx context.Context, certPEM, keyPEM []byte, meta DeployMeta) error
}
