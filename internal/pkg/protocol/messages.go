package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const CurrentProtoVersion = 1

const (
	TypeAuthHello          = "auth.hello"
	TypeAuthWelcome        = "auth.welcome"
	TypeHeartbeatTelemetry = "heartbeat.telemetry"
	TypeSyncDesiredState   = "sync.desired_state"
	TypeApplyResult        = "apply.result"
	TypeTrafficReport      = "traffic.report"
	TypeTrafficAck         = "traffic.ack"
	TypeControlAction      = "control.action"
	TypeControlAck         = "control.ack"
	TypeOpsSessionOpen     = "ops.session_open"
	TypeOpsSessionClose    = "ops.session_close"
)

// IsValidMessageType reports whether msgType is one of the 11 defined EdgeLink message types.
func IsValidMessageType(msgType string) bool {
	switch msgType {
	case TypeAuthHello,
		TypeAuthWelcome,
		TypeHeartbeatTelemetry,
		TypeSyncDesiredState,
		TypeApplyResult,
		TypeTrafficReport,
		TypeTrafficAck,
		TypeControlAction,
		TypeControlAck,
		TypeOpsSessionOpen,
		TypeOpsSessionClose:
		return true
	default:
		return false
	}
}

// Envelope is the unified JSON WebSocket frame exchanged between edgelink-server and edgelink-agent.
type Envelope struct {
	ProtoVersion int             `json:"proto_version"`
	ID           string          `json:"id"`
	Type         string          `json:"type"`
	TS           int64           `json:"ts"`
	MachineID    string          `json:"machine_id,omitempty"`
	Payload      json.RawMessage `json:"payload,omitempty"`
}

// AuthHelloPayload is sent by an edge node upon opening the WebSocket connection.
type AuthHelloPayload struct {
	MachineToken       string `json:"machine_token"`
	AgentVersion       string `json:"agent_version"`
	Hostname           string `json:"hostname"`
	OS                 string `json:"os"`
	Arch               string `json:"arch"`
	NginxVersion       string `json:"nginx_version,omitempty"`
	SingboxVersion     string `json:"singbox_version,omitempty"`
	UnboundVersion     string `json:"unbound_version,omitempty"`
	AppliedVersion     int64  `json:"applied_version"`
	NginxAutoBlacklist bool   `json:"nginx_auto_blacklist,omitempty"`
	// DNSAutoV1 announces that this Edge Node can pick the local recursion
	// method itself and report DNS checks.
	DNSAutoV1 bool `json:"dns_auto_v1,omitempty"`
}

// AuthWelcomePayload is returned by the center node after authenticating AuthHello.
type AuthWelcomePayload struct {
	MachineID            string `json:"machine_id"`
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
	NeedFullSync         bool   `json:"need_full_sync"`
	DesiredVersion       int64  `json:"desired_version,omitempty"`
	// DNSAutoV1 echoes hello.dns_auto_v1 only when the Center Node supports it.
	// Without it the Edge Node applies the delivered config as standard recursion.
	DNSAutoV1 bool `json:"dns_auto_v1,omitempty"`
}

// Control actions for automatic local DNS selection (negotiated by dns_auto_v1).
const (
	DNSCheckAction   = "check_dns"
	DNSReapplyAction = "reapply_dns"
)

// DNSCheckReport is the Edge Node's latest DNS selection or check result.
// Method and the option lists describe what is actually in effect, not what
// was attempted. Version is the Desired State version the result belongs to;
// Seq increases with every new result.
type DNSCheckReport struct {
	Version        int64    `json:"version"`
	Seq            uint64   `json:"seq"`
	Kind           string   `json:"kind,omitempty"`
	Method         string   `json:"method,omitempty"`
	ChoiceReason   string   `json:"choice_reason,omitempty"`
	UDP            string   `json:"udp,omitempty"`
	TCP            string   `json:"tcp,omitempty"`
	Standard       string   `json:"standard,omitempty"`
	TCPOnly        string   `json:"tcp_only,omitempty"`
	Local          string   `json:"local,omitempty"`
	Detail         string   `json:"detail,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	Passed         int      `json:"passed"`
	Total          int      `json:"total"`
	ElapsedMS      int64    `json:"elapsed_ms"`
	AppliedOptions []string `json:"applied_options,omitempty"`
	OmittedOptions []string `json:"omitted_options,omitempty"`
}

// TunnelTelemetry reports runtime connectivity and latency for a configured reverse tunnel.
type TunnelTelemetry struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	LatencyMS int    `json:"latency_ms"`
	LastError string `json:"last_error,omitempty"`
}

// HeartbeatTelemetryPayload carries periodic machine health and applied state version metrics.
type HeartbeatTelemetryPayload struct {
	CPUPct         float64           `json:"cpu_pct"`
	MemUsedBytes   uint64            `json:"mem_used_bytes"`
	MemTotalBytes  uint64            `json:"mem_total_bytes"`
	UptimeSec      int64             `json:"uptime_sec"`
	NginxAlive     bool              `json:"nginx_alive"`
	SingboxAlive   bool              `json:"singbox_alive"`
	DNSAlive       bool              `json:"dns_alive,omitempty"`
	ActiveConns    int               `json:"active_conns"`
	AppliedVersion int64             `json:"applied_version"`
	Tunnels        []TunnelTelemetry `json:"tunnels,omitempty"`
	NetTuneProfile string            `json:"net_tune_profile,omitempty"`
	NetTuneCC      string            `json:"net_tune_cc,omitempty"`
	NetTuneQdisc   string            `json:"net_tune_qdisc,omitempty"`
	NetTuneRmemMax int64             `json:"net_tune_rmem_max,omitempty"`
	NetTuneNote    string            `json:"net_tune_note,omitempty"`
	// DNSCheck is sent only on connections that negotiated dns_auto_v1.
	DNSCheck *DNSCheckReport `json:"dns_check,omitempty"`
}

// DesiredCert describes a TLS certificate bundle synced to an edge node.
type DesiredCert struct {
	ID       string `json:"id"`
	CertPEM  string `json:"cert_pem"`
	KeyPEM   string `json:"key_pem"`
	PathCert string `json:"path_cert"`
	PathKey  string `json:"path_key"`
	SHA256   string `json:"sha256"`
}

// DesiredNginxFile represents a single rendered Nginx configuration file.
type DesiredNginxFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
	SHA256  string `json:"sha256"`
}

// DesiredNginx groups Nginx site, stream, and snippet files with reload policy.
type DesiredNginx struct {
	Sites             []DesiredNginxFile               `json:"sites,omitempty"`
	Streams           []DesiredNginxFile               `json:"streams,omitempty"`
	Snippets          []DesiredNginxFile               `json:"snippets,omitempty"`
	ReloadPolicy      string                           `json:"reload_policy,omitempty"`
	AutoBlacklistLogs map[string]NginxAutoBlacklistLog `json:"auto_blacklist_logs,omitempty"`
}

type NginxAutoBlacklistLog struct {
	File string `json:"file"`
	Key  string `json:"key"`
}

const NginxAutoBlacklistLogAction = "nginx_auto_blacklist_log"

// NginxAutoBlacklistLogCount reports matched 444 responses and distinct path classes.
type NginxAutoBlacklistLogCount struct {
	IP          string `json:"ip"`
	Requests    int    `json:"requests"`
	PathClasses int    `json:"path_classes"`
}

// DesiredDNS describes local recursive DNS configuration for an edge node.
type DesiredDNS struct {
	Mode       string `json:"mode"`
	ConfigText string `json:"config_text"`
	ListenAddr string `json:"listen_addr"`
	SHA256     string `json:"sha256"`
}

// DesiredTunnel describes a point-to-point reverse tunnel specification for an edge node.
type DesiredTunnel struct {
	ID                string   `json:"id"`
	Role              string   `json:"role"`
	Transport         string   `json:"transport"`
	Endpoint          string   `json:"endpoint"`
	BindAddr          string   `json:"bind_addr,omitempty"`
	LocalPort         int      `json:"local_port"`
	TargetAddr        string   `json:"target_addr"`
	Secret            string   `json:"secret"`
	Protocols         []string `json:"protocols,omitempty"`
	TLSServerName     string   `json:"tls_server_name,omitempty"`
	TLSFingerprint    string   `json:"tls_fingerprint,omitempty"`
	CertPath          string   `json:"cert_path,omitempty"`
	KeyPath           string   `json:"key_path,omitempty"`
	TLSInsecure       *bool    `json:"tls_insecure,omitempty"`
	CongestionControl string   `json:"congestion_control,omitempty"`
	UpMbps            int      `json:"up_mbps,omitempty"`
	DownMbps          int      `json:"down_mbps,omitempty"`
	ObfsType          string   `json:"obfs_type,omitempty"`
	ObfsPassword      string   `json:"obfs_password,omitempty"`
}

// DesiredNetTune describes host-level TCP/UDP network tuning parameters for an edge node.
type DesiredNetTune struct {
	Profile string `json:"profile"`
	SHA256  string `json:"sha256"`
}

// DesiredPortHop describes an edge UDP port-hopping DNAT/REDIRECT mapping for Hysteria2.
type DesiredPortHop struct {
	Tag        string   `json:"tag"`
	TargetPort int      `json:"target_port"`
	PortRanges []string `json:"port_ranges"`
}

// DesiredSingbox carries the compiled sing-box configuration JSON and its SHA-256 digest.
type DesiredSingbox struct {
	ConfigJSON json.RawMessage `json:"config_json"`
	SHA256     string          `json:"sha256"`
}

// SyncDesiredStatePayload pushes the declarative desired state for a machine.
type SyncDesiredStatePayload struct {
	DesiredVersion int64            `json:"desired_version"`
	Certs          []DesiredCert    `json:"certs,omitempty"`
	Nginx          *DesiredNginx    `json:"nginx,omitempty"`
	DNS            *DesiredDNS      `json:"dns,omitempty"`
	Tunnels        []DesiredTunnel  `json:"tunnels,omitempty"`
	PortHops       []DesiredPortHop `json:"port_hops,omitempty"`
	Singbox        *DesiredSingbox  `json:"singbox,omitempty"`
	NetTune        *DesiredNetTune  `json:"net_tune,omitempty"`
}

// ApplyStepResult captures the outcome of a single subsystem reconciliation step.
type ApplyStepResult struct {
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// ApplyResultPayload reports the outcome of applying a SyncDesiredStatePayload.
type ApplyResultPayload struct {
	DesiredVersion int64                      `json:"desired_version"`
	AppliedVersion int64                      `json:"applied_version,omitempty"`
	Status         string                     `json:"status"`
	Steps          map[string]ApplyStepResult `json:"steps,omitempty"`
	ErrorMessage   string                     `json:"error_message,omitempty"`
}

// TrafficRecordPayload represents incremental per-user, per-inbound byte counters.
type TrafficRecordPayload struct {
	UserUUID   string `json:"user_uuid"`
	InboundTag string `json:"inbound_tag"`
	UpBytes    int64  `json:"up_bytes"`
	DownBytes  int64  `json:"down_bytes"`
}

// TrafficReportPayload sends an idempotent batch of traffic deltas for a closed window.
type TrafficReportPayload struct {
	ReportID    string                 `json:"report_id"`
	WindowStart int64                  `json:"window_start"`
	WindowEnd   int64                  `json:"window_end"`
	Records     []TrafficRecordPayload `json:"records"`
}

// TrafficAckPayload acknowledges receipt and persistence of a TrafficReportPayload.
type TrafficAckPayload struct {
	ReportID string `json:"report_id"`
	Accepted bool   `json:"accepted"`
	Error    string `json:"error,omitempty"`
}

// ControlActionPayload dispatches an immediate operational action to an edge node.
type ControlActionPayload struct {
	RequestID string            `json:"request_id"`
	Action    string            `json:"action"`
	Params    map[string]string `json:"params,omitempty"`
}

// ControlAckPayload returns the result of a ControlActionPayload.
type ControlAckPayload struct {
	RequestID string          `json:"request_id"`
	Action    string          `json:"action,omitempty"`
	Success   bool            `json:"success"`
	Message   string          `json:"message,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
}

// OpsSessionOpenPayload initiates a TTL-limited ephemeral operations session.
type OpsSessionOpenPayload struct {
	SessionID    string `json:"session_id"`
	Mode         string `json:"mode"`
	TargetAddr   string `json:"target_addr"`
	TTLSec       int    `json:"ttl_sec"`
	OperatorID   string `json:"operator_id"`
	SessionToken string `json:"session_token,omitempty"`
}

// OpsSessionClosePayload terminates an ephemeral operations session.
type OpsSessionClosePayload struct {
	SessionID  string `json:"session_id"`
	Mode       string `json:"mode,omitempty"`
	Reason     string `json:"reason,omitempty"`
	OperatorID string `json:"operator_id,omitempty"`
}

// NewEnvelope constructs a new Envelope with CurrentProtoVersion, a fresh UUID, and current Unix timestamp.
func NewEnvelope(msgType, machineID string, payload any) (*Envelope, error) {
	if msgType == "" {
		return nil, errors.New("protocol: message type must not be empty")
	}
	if !IsValidMessageType(msgType) {
		return nil, fmt.Errorf("protocol: unknown message type %q", msgType)
	}
	var rawPayload json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("protocol: marshal payload for %s: %w", msgType, err)
		}
		rawPayload = b
	}
	return &Envelope{
		ProtoVersion: CurrentProtoVersion,
		ID:           uuid.NewString(),
		Type:         msgType,
		TS:           time.Now().Unix(),
		MachineID:    machineID,
		Payload:      rawPayload,
	}, nil
}

// EncodeEnvelope validates and marshals an Envelope into JSON bytes.
func EncodeEnvelope(env *Envelope) ([]byte, error) {
	if env == nil {
		return nil, errors.New("protocol: envelope must not be nil")
	}
	if env.Type == "" {
		return nil, errors.New("protocol: envelope type must not be empty")
	}
	if !IsValidMessageType(env.Type) {
		return nil, fmt.Errorf("protocol: unknown message type %q", env.Type)
	}
	if env.ProtoVersion != CurrentProtoVersion {
		return nil, fmt.Errorf("protocol: unsupported proto_version %d", env.ProtoVersion)
	}
	return json.Marshal(env)
}

// DecodeEnvelope unmarshals JSON bytes into an Envelope and validates protocol version and type.
func DecodeEnvelope(data []byte) (*Envelope, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("protocol: empty envelope data")
	}
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("protocol: unmarshal envelope: %w", err)
	}
	if env.ProtoVersion != CurrentProtoVersion {
		return nil, fmt.Errorf("protocol: unsupported proto_version %d", env.ProtoVersion)
	}
	if env.Type == "" {
		return nil, errors.New("protocol: envelope type must not be empty")
	}
	if !IsValidMessageType(env.Type) {
		return nil, fmt.Errorf("protocol: unknown message type %q", env.Type)
	}
	return &env, nil
}

// DecodePayload unmarshals an Envelope's Payload into the strongly-typed target T.
func DecodePayload[T any](env *Envelope) (T, error) {
	var zero T
	if env == nil {
		return zero, errors.New("protocol: envelope must not be nil")
	}
	trimmed := bytes.TrimSpace(env.Payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return zero, fmt.Errorf("protocol: empty payload for message %s", env.Type)
	}
	var out T
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return zero, fmt.Errorf("protocol: unmarshal payload for %s: %w", env.Type, err)
	}
	return out, nil
}
