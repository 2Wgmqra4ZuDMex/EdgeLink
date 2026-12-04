export type NetworkMode = "public" | "nat_reverse";
export type Edge443Mode = "nginx_stream_sni" | "singbox_direct";
export type DNSMode = "system" | "unbound_local" | "knot_local";
export type NetTuneProfile = "off" | "bbr_fq" | "bbr_cake";
export type MachineStatus = "online" | "offline";

export type InboundProtocol = "vless" | "hysteria2" | "trojan";
export type TLSMode = "none" | "acme_cert" | "reality";
export type TransportType = "tcp" | "ws" | "httpupgrade" | "grpc" | "http";

export type UserRole = "admin" | "member";
export type ResetStrategy = "none" | "monthly" | "fixed_day";

export interface Machine {
  id: string;
  name: string;
  region: string;
  public_ip: string;
  network_mode: NetworkMode;
  edge_443_mode: Edge443Mode;
  dns_mode: DNSMode;
  dns_settings_json?: string;
  net_tune_profile?: NetTuneProfile;
  ops_ssh_enabled: boolean;
  status: MachineStatus;
  capabilities_json: string;
  desired_version: number;
  applied_version: number;
  last_error: string;
  last_seen_at?: string;
  telemetry_json: string;
  created_at: string;
  updated_at: string;
}

export interface CreateMachineResponse extends Machine {
  token: string;
  machine_token: string;
}

export interface MachineCapabilities {
  agent_version?: string;
  hostname?: string;
  os?: string;
  arch?: string;
  nginx_version?: string;
  singbox_version?: string;
  unbound_version?: string;
}

export interface TunnelTelemetry {
  id: string;
  status: string;
  latency_ms: number;
  last_error?: string;
}

export interface MachineTelemetry {
  cpu_pct?: number;
  mem_used_bytes?: number;
  mem_total_bytes?: number;
  uptime_sec?: number;
  nginx_alive?: boolean;
  singbox_alive?: boolean;
  dns_alive?: boolean;
  active_conns?: number;
  applied_version?: number;
  tunnels?: TunnelTelemetry[];
  net_tune_profile?: NetTuneProfile | string;
  net_tune_cc?: string;
  net_tune_qdisc?: string;
  net_tune_rmem_max?: number;
  net_tune_note?: string;
}

export interface DNSSettings {
  cache_limit_mb: number;
  do_ip6: boolean;
  qname_minimisation: boolean;
  prefetch: boolean;
  edns_buffer_size: number;
  custom_conf: string;
}

export interface DNSPreviewResponse {
  mode: DNSMode | string;
  listen_addr: string;
  config_text: string;
  sha256: string;
}

export interface Inbound {
  id: string;
  machine_id: string;
  tag: string;
  protocol: InboundProtocol | string;
  listen: string;
  listen_port: number;
  tls_mode: TLSMode;
  certificate_id?: string | null;
  transport_json: string;
  settings_json: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface InboundPayload {
  machine_id: string;
  tag: string;
  protocol: InboundProtocol | string;
  listen?: string;
  listen_port: number;
  tls_mode?: TLSMode;
  certificate_id?: string | null;
  transport_json?: string;
  settings_json?: string;
  enabled?: boolean;
  route_outbound_tag?: string;
  route_priority?: number;
}

export interface InboundCreateResponse extends Inbound {
  route_rule?: RouteRule;
}

export interface RealityKeypairResponse {
  private_key: string;
  public_key: string;
  short_id: string;
  short_ids: string[];
}

export interface Node {
  id: string;
  name: string;
  inbound_id: string;
  outbound_tag?: string;
  entry_machine_id?: string | null;
  server_addr: string;
  server_port: number;
  sni: string;
  host_header: string;
  tls_enabled: boolean;
  rate: number;
  sort_order: number;
  tags: string[];
  extra_params_json: string;
  visible: boolean;
  created_at: string;
  updated_at: string;
}

export interface UserGroup {
  id: string;
  name: string;
  default_traffic_limit_bytes: number;
  reset_strategy: ResetStrategy;
  speed_limit_mbps: number;
  device_limit: number;
  remark: string;
  created_at: string;
  updated_at: string;
}

export interface UserResponse {
  id: string;
  username: string;
  email: string;
  role: UserRole;
  group_id: string;
  plan_id?: string | null;
  uuid: string;
  sub_token: string;
  traffic_used_up: number;
  traffic_used_down: number;
  traffic_limit_bytes: number;
  reset_strategy: ResetStrategy;
  reset_day: number;
  next_traffic_reset_at?: string | null;
  last_traffic_reset_at?: string | null;
  expired_at: number; // Unix seconds; 0 = never expires
  banned: boolean;
  pending_plan: boolean;
  created_at: string;
  updated_at: string;
}

export interface TrafficLog {
  id: string;
  user_id: string;
  node_id?: string | null;
  machine_id: string;
  upload_bytes: number;
  download_bytes: number;
  rate_applied: number;
  recorded_at: string;
}

export interface AuthStatusResponse {
  initialized: boolean;
}

export interface AuthSetupResponse {
  initialized: boolean;
  username: string;
  totp_secret: string;
  otpauth_url: string;
}

export interface AuthLoginResponse {
  token: string;
  access_token: string;
  username: string;
}

export type DNSProviderType =
  | "cloudflare"
  | "alidns"
  | "dnspod"
  | "webhook"
  | "ssh";
export type ACMEProviderType =
  | "letsencrypt"
  | "letsencrypt_staging"
  | "zerossl"
  | "self_signed"
  | "manual";
export type DeployerType =
  | "edge_machine"
  | "cloudflare_ssl"
  | "aliyun_cdn"
  | "aliyun_slb"
  | "aliyun_esa"
  | "tencent_cdn"
  | "tencent_clb"
  | "ssh"
  | "webhook"
  | "local_file";

export interface DNSProviderInfo {
  type: DNSProviderType | string;
  label: string;
  required_keys: string[];
  optional_keys?: string[];
}

export type DeployProviderCategory = "cluster" | "cloud" | "host" | "webhook";
export type DeployProviderFieldType =
  | "machine_select"
  | "text"
  | "password"
  | "number"
  | "select"
  | "boolean"
  | "key_value";

export interface DeployProviderField {
  key: string;
  label: string;
  type: DeployProviderFieldType | string;
  required: boolean;
  target: "top_level" | "config" | string;
  placeholder?: string;
  description?: string;
  default_value?: unknown;
  options?: string[];
}

export interface DeployProviderInfo {
  id: DeployerType | string;
  label: string;
  description: string;
  category: DeployProviderCategory | string;
  credential_provider_type?: DNSProviderType | string;
  requires_credential: boolean;
  supports_target_paths: boolean;
  requires_target_paths: boolean;
  fields: DeployProviderField[];
}

export interface AccessCredentialView {
  id: string;
  name: string;
  provider_type: DNSProviderType | string;
  secret_keys: string[];
  created_at: string;
}

export interface CertificateView {
  id: string;
  domains: string[];
  sans_hash: string;
  acme_provider: ACMEProviderType | string;
  challenge_type: string;
  access_id?: string | null;
  cert_pem: string;
  issuer: string;
  not_before?: string;
  not_after?: string;
  auto_renew: boolean;
  last_renew_error: string;
  status: string;
  inbounds_count: number;
  deployments_count: number;
  nginx_configs_count: number;
  days_remaining: number;
  created_at: string;
  updated_at: string;
}

export interface CertDeployment {
  id: string;
  certificate_id: string;
  deployer_type: DeployerType | string;
  target_machine_id?: string | null;
  target_path_cert: string;
  target_path_key: string;
  access_id?: string | null;
  config_json: string;
  last_deployed_version: number;
  status: string;
  last_error: string;
  created_at: string;
  updated_at: string;
}

export type TrafficRange = "24h" | "7d" | "30d" | "all";
export type TrafficBucket = "hour" | "day";

export interface TrafficNodeSummary {
  user_id: string;
  machine_id: string;
  node_id?: string | null;
  rate_applied: number;
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  reports_count: number;
  last_recorded_at: string;
}

export interface TrafficBucketSummary {
  bucket_start: string;
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  reports_count: number;
}

export interface TrafficSummary {
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  reports_count: number;
  by_node: TrafficNodeSummary[];
  by_bucket: TrafficBucketSummary[];
}

export type NginxKind = "http_site" | "stream_sni" | "snippet";

export type NginxTemplateID =
  | "http_decoy"
  | "http_proxy_transport"
  | "stream_sni_router"
  | "raw"
  | "snippet_raw";

export type NginxProxyTransport =
  | "ws"
  | "httpupgrade"
  | "grpc"
  | "xhttp"
  | "splithttp"
  | "http";

export interface HTTPSecurityPolicy {
  rate_limit_rps?: number;
  rate_limit_burst?: number;
  max_conns_per_ip?: number;
  block_bad_bots?: boolean;
  block_sensitive_paths?: boolean;
  ip_blacklist?: string[];
  ip_whitelist?: string[];
  access_log_enabled?: boolean;
}

export interface HTTPDecoyVars {
  upstream_url?: string;
  root_dir?: string;
  listen_addr?: string;
  redirect_http?: boolean;
  proxy_protocol?: boolean;
  enable_ipv6?: boolean;
  http2?: boolean;
  include_snippets?: string[];
  security?: HTTPSecurityPolicy;
}

export interface HTTPTransportRoute {
  inbound_id?: string;
  transport?: NginxProxyTransport | string;
  path?: string;
  backend?: string;
  host_header?: string;
}

export interface HTTPProxyTransportVars {
  routes: HTTPTransportRoute[];
  upstream_url?: string;
  root_dir?: string;
  listen_addr?: string;
  redirect_http?: boolean;
  proxy_protocol?: boolean;
  enable_ipv6?: boolean;
  http2?: boolean;
  include_snippets?: string[];
  security?: HTTPSecurityPolicy;
}

export interface StreamSNIRoute {
  sni: string;
  inbound_id?: string;
  backend?: string;
}

export interface StreamSNIRouterVars {
  routes: StreamSNIRoute[];
  default_backend?: string;
  default_inbound_id?: string;
  listen_addr?: string;
  enable_ipv6?: boolean;
  proxy_protocol?: boolean;
}

export interface NginxConfig {
  id: string;
  machine_id: string;
  kind: NginxKind;
  name: string;
  domains: string[];
  listen_ports: number[];
  certificate_id?: string | null;
  template_id: NginxTemplateID | string;
  template_vars_json: string;
  raw_content: string;
  enabled: boolean;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface NginxPreviewResponse {
  filename: string;
  kind: NginxKind;
  content: string;
  sha256: string;
}

export type MachineControlAction =
  | "reload_nginx"
  | "reload_dns"
  | "restart_singbox"
  | "reload_singbox"
  | "check_status"
  | "upgrade_agent"
  | "nginx_log_summary";

export interface ControlActionResponse {
  request_id: string;
  action?: string;
  success: boolean;
  message?: string;
  data?: unknown;
}

export type OpsSessionMode = "web_pty" | "reverse_ssh_tcp";

export interface OpsSessionCreateRequest {
  mode: OpsSessionMode;
  target_addr?: string;
  ttl_sec?: number;
  bind_local_tcp?: boolean;
}

export interface OpsSessionInfo {
  session_id: string;
  machine_id: string;
  operator_id?: string;
  mode: OpsSessionMode;
  target_addr: string;
  ttl_sec: number;
  opened_at: string;
  expires_at: string;
  ws_url?: string;
  tcp_ws_url?: string;
  ticket?: string;
  local_tcp_addr?: string;
}

export interface OpsAuditLog {
  id: string;
  session_id: string;
  machine_id: string;
  operator_id: string;
  mode: OpsSessionMode;
  target_addr: string;
  ttl_sec: number;
  status: string;
  close_reason: string;
  bytes_tx: number;
  bytes_rx: number;
  opened_at: string;
  expires_at: string;
  closed_at?: string;
}

export type OutboundType =
  | "direct"
  | "block"
  | "socks"
  | "http"
  | "vless"
  | "trojan"
  | "hysteria2"
  | "shadowsocks"
  | "wireguard"
  | "selector"
  | "urltest";

export interface Outbound {
  id: string;
  machine_id: string;
  tag: string;
  type: OutboundType;
  detour_outbound_id?: string | null;
  settings_json: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface OutboundPayload {
  machine_id: string;
  tag: string;
  type: OutboundType;
  detour_outbound_id?: string | null;
  settings_json?: string;
  enabled?: boolean;
}

export interface RouteRule {
  id: string;
  machine_id: string;
  priority: number;
  match_json: string;
  outbound_tag: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface RouteRulePayload {
  machine_id: string;
  priority: number;
  match_json?: string;
  outbound_tag: string;
  enabled?: boolean;
}

export type TunnelTransport = "wireguard" | "wss_yamux" | "quic_mux";
export type TunnelProtocolMode = "auto" | "tcp" | "udp" | "tcp_udp";
export type TunnelCongestionControl = "bbr" | "brutal" | "reno";
export type TunnelObfsType = "" | "salamander";

export interface ReverseTunnel {
  id: string;
  name: string;
  entry_machine_id: string;
  target_machine_id: string;
  transport: TunnelTransport;
  entry_listen_endpoint: string;
  entry_bind_addr?: string;
  entry_local_port: number;
  target_inbound_id: string;
  certificate_id?: string | null;
  protocols?: TunnelProtocolMode;
  tls_fingerprint?: string;
  congestion_control?: TunnelCongestionControl;
  up_mbps?: number;
  down_mbps?: number;
  obfs_type?: TunnelObfsType;
  has_obfs_password?: boolean;
  status_reason?: string;
  status: string;
  latency_ms: number;
  last_connected_at?: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface ReverseTunnelPayload {
  name: string;
  entry_machine_id: string;
  target_machine_id: string;
  transport: TunnelTransport;
  entry_listen_endpoint: string;
  entry_bind_addr?: string;
  entry_local_port?: number;
  target_inbound_id?: string;
  certificate_id?: string | null;
  protocols?: TunnelProtocolMode;
  tls_fingerprint?: string;
  congestion_control?: TunnelCongestionControl;
  up_mbps?: number;
  down_mbps?: number;
  obfs_type?: TunnelObfsType;
  obfs_password?: string;
  clear_obfs_password?: boolean;
  enabled?: boolean;
  auto_create_target_inbound?: boolean;
  inner_protocol?: InboundProtocol;
  auto_create_entry_outbound?: boolean;
  entry_outbound_tag?: string;
}

export interface ReverseTunnelCreateResponse extends ReverseTunnel {
  target_inbound?: Inbound;
  entry_outbound?: Outbound;
}

export type WizardTemplate =
  | "public_nginx_stream_sni"
  | "public_singbox_direct"
  | "nat_reverse_landing";

export type WizardEntryForwardMode =
  | "stream_sni"
  | "direct_port"
  | "outbound_route";

export interface WizardMachineInput {
  name: string;
  region?: string;
  public_ip?: string;
  dns_mode?: DNSMode;
  dns_settings_json?: string;
  ops_ssh_enabled?: boolean;
}

export interface WizardDNSInput {
  enabled: boolean;
  access_id: string;
  fqdn?: string;
  record_type?: "A" | "AAAA";
  value?: string;
}

export interface WizardCertInput {
  acme_provider?: ACMEProviderType | string;
  challenge_type?: string;
  access_id?: string | null;
  domains?: string[];
  auto_renew?: boolean;
  cert_pem?: string;
  key_pem?: string;
  issue_now?: boolean;
}

export interface WizardVLESSWSInput {
  enabled: boolean;
  tag?: string;
  listen_port?: number;
  ws_path?: string;
  tls_mode?: "acme_cert" | "none" | string;
}

export interface WizardVLESSRealityInput {
  enabled: boolean;
  tag?: string;
  listen_port?: number;
  server_name?: string;
  handshake_server?: string;
  handshake_port?: number;
  private_key?: string;
  public_key?: string;
  short_id?: string;
  fingerprint?: string;
}

export interface WizardHysteria2Input {
  enabled: boolean;
  tag?: string;
  listen_port?: number;
  obfs_password?: string;
  port_hopping?: string;
  hop_interval?: number;
  up_mbps?: number;
  down_mbps?: number;
}

export interface WizardProtocolsInput {
  vless_ws?: WizardVLESSWSInput;
  vless_reality?: WizardVLESSRealityInput;
  hysteria2?: WizardHysteria2Input;
  decoy_url?: string;
  http_port?: number;
}

export interface WizardLandingInboundInput {
  tag?: string;
  protocol?: "vless" | "trojan" | "hysteria2" | string;
  listen_port?: number;
  tls_mode?: TLSMode;
  transport?: "tcp" | "ws" | string;
  ws_path?: string;
  server_name?: string;
  handshake_server?: string;
  handshake_port?: number;
  private_key?: string;
  public_key?: string;
  short_id?: string;
}

export interface WizardTunnelInput {
  name?: string;
  transport?: TunnelTransport;
  entry_listen_endpoint: string;
  entry_local_port?: number;
}

export interface WizardEntryForwardInput {
  mode?: WizardEntryForwardMode;
  public_port?: number;
  sni?: string;
  default_backend?: string;
  outbound_tag?: string;
  route_match_json?: string;
  route_priority?: number;
  entry_inbound_id?: string;
}

export interface WizardRequest {
  template: WizardTemplate;
  machine_id?: string;
  machine?: WizardMachineInput;
  domain?: string;
  dns?: WizardDNSInput;
  certificate_id?: string;
  cert?: WizardCertInput;
  protocols?: WizardProtocolsInput;
  landing_inbound?: WizardLandingInboundInput;
  entry_machine_id?: string;
  tunnel?: WizardTunnelInput;
  entry_forward?: WizardEntryForwardInput;
  node_prefix?: string;
  rate?: number;
  tags?: string[];
  group_ids?: string[];
  server_origin?: string;
}

export interface WizardDNSPlan {
  access_id: string;
  fqdn: string;
  record_type: "A" | "AAAA" | string;
  value: string;
}

export interface WizardCertPlan {
  existing_id?: string;
  acme_provider?: string;
  access_id?: string | null;
  domains: string[];
  issue_now: boolean;
}

export interface WizardGroupBinding {
  group_id: string;
  group_name: string;
  existing_node_ids: string[];
  added_node_ids: string[];
  merged_node_ids: string[];
}

export interface WizardCompiledPreview {
  target_singbox_sha256: string;
  target_nginx_files: string[];
  target_dns_mode: string;
  entry_singbox_sha256?: string;
  entry_nginx_files?: string[];
}

export interface WizardPreviewResponse {
  template: WizardTemplate | string;
  valid: boolean;
  summary: string;
  warnings: string[];
  machine: Machine;
  machine_is_new: boolean;
  dns_plan?: WizardDNSPlan | null;
  certificate_plan?: WizardCertPlan | null;
  inbounds: Inbound[];
  nginx_configs: NginxConfig[];
  reverse_tunnel?: ReverseTunnel | null;
  outbounds: Outbound[];
  route_rules: RouteRule[];
  nodes: Node[];
  group_bindings: WizardGroupBinding[];
  compiled_preview: WizardCompiledPreview;
}

export interface WizardProvisionResponse {
  template: WizardTemplate | string;
  warnings?: string[];
  machine: Machine;
  machine_is_new: boolean;
  machine_token?: string;
  install_command?: string;
  dns_updated: boolean;
  dns_record?: WizardDNSPlan | null;
  certificate?: CertificateView | null;
  inbounds: Inbound[];
  nginx_configs: NginxConfig[];
  reverse_tunnel?: ReverseTunnel | null;
  outbounds: Outbound[];
  route_rules: RouteRule[];
  nodes: Node[];
  group_bindings: WizardGroupBinding[];
}

export interface RuleSetPreset {
  tag: string;
  name: string;
  category: string;
  type: string;
  format: string;
  url: string;
  description: string;
}

export interface OutboundTemplateInfo {
  kind: string;
  name: string;
  type: OutboundType;
  description: string;
  required_params: string[];
  optional_params?: string[];
}

export interface RoutePresetInfo {
  preset: string;
  name: string;
  description: string;
  default_rule_sets?: string[];
}

export interface ChainPresetsResponse {
  outbound_templates: OutboundTemplateInfo[];
  route_presets: RoutePresetInfo[];
  rule_sets: RuleSetPreset[];
}

export type ChainMode =
  | "edgelink_machine"
  | "reverse_tunnel"
  | "warp"
  | "residential_socks";

export type ChainRouteMode = "ai_split" | "rule_set" | "inbound" | "custom";

export interface ChainHopInput {
  outbound_id?: string;
  tag?: string;
  type?: OutboundType;
  settings?: Record<string, unknown>;
  settings_json?: string;
}

export interface ChainWARPInput {
  private_key: string;
  public_key: string;
  endpoint: string;
  addresses: string[];
  reserved?: number[];
  mtu?: number;
}

export interface ChainSocksInput {
  type?: "socks" | "http" | string;
  server: string;
  server_port: number;
  username?: string;
  password?: string;
  version?: string;
}

export interface ChainRequest {
  mode: ChainMode;
  entry_machine_id: string;
  entry_inbound_id?: string;
  landing_machine_id?: string;
  landing_inbound_id?: string;
  landing_inbound?: WizardLandingInboundInput;
  reverse_tunnel_id?: string;
  outbound_type?: OutboundType;
  outbound_tag?: string;
  detour_outbound_id?: string;
  hops?: ChainHopInput[];
  group_outbound_type?: "selector" | "urltest" | OutboundType;
  group_outbound_tag?: string;
  warp?: ChainWARPInput;
  socks?: ChainSocksInput;
  route_mode?: ChainRouteMode | string;
  rule_set?: string[];
  domain_suffix?: string[];
  domain?: string[];
  ip_cidr?: string[];
  route_priority?: number;
  route_match_json?: string;
  node_name?: string;
  server_addr?: string;
  server_port?: number;
  rate?: number;
  tags?: string[];
  group_ids?: string[];
}

export type ChainProvisionRequest = ChainRequest;

export interface ChainHopSummary {
  tag: string;
  type: OutboundType | string;
  role: "existing_detour" | "hop" | "landing" | "group" | string;
  detour_tag?: string;
  outbound_id?: string;
}

export interface ChainPlannedResources {
  inbounds: Inbound[];
  outbounds: Outbound[];
  route_rules: RouteRule[];
  nodes: Node[];
  group_bindings: WizardGroupBinding[];
}

export interface ChainSingboxDiffSummary {
  entry_singbox_sha256: string;
  landing_singbox_sha256?: string;
  rule_sets: string[];
  entry_dns_mode: string;
  landing_dns_mode?: string;
  relay_user_injected: boolean;
}

export interface ChainPreviewResponse {
  valid: boolean;
  warnings: string[];
  mode: ChainMode | string;
  hops: ChainHopSummary[];
  entry_machine_id: string;
  landing_machine_id?: string;
  planned_resources: ChainPlannedResources;
  singbox_diff_summary: ChainSingboxDiffSummary;
}

export interface ChainProvisionResponse {
  chain_id: string;
  mode: ChainMode | string;
  entry_machine_id: string;
  landing_machine_id?: string;
  hops: ChainHopSummary[];
  inbounds: Inbound[];
  outbounds: Outbound[];
  route_rules: RouteRule[];
  nodes: Node[];
  group_bindings: WizardGroupBinding[];
}

export interface ChainListItem {
  chain_id: string;
  node_id: string;
  node_name: string;
  mode: ChainMode | string;
  entry_machine_id: string;
  entry_machine_name: string;
  landing_machine_id?: string;
  landing_machine_name?: string;
  reverse_tunnel_id?: string;
  outbound_tag: string;
  hop_tags: string[];
  route_mode: string;
  rule_sets: string[];
  status: string;
  rate: number;
  visible: boolean;
  created_at: string;
  updated_at: string;
}

export type AlertChannelType = "telegram" | "webhook" | "smtp";

export type AlertEventType =
  | "node.offline"
  | "node.online"
  | "traffic.exceeded"
  | "traffic.anomaly"
  | "cert.renewed"
  | "cert.renew_failed"
  | "agent.upgraded"
  | "user.created"
  | "user.updated"
  | "user.banned"
  | "entitlement.applied";

export type AlertSeverity = "critical" | "warning" | "info";
export type AlertDeliveryStatus = "sent" | "failed" | "pending";

export interface AlertChannelView {
  id: string;
  name: string;
  type: AlertChannelType | string;
  config: Record<string, unknown>;
  secret_keys?: string[];
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface AlertChannelInput {
  name?: string;
  type?: AlertChannelType | string;
  config?: Record<string, unknown>;
  enabled?: boolean;
}

export interface AlertRuleThreshold {
  cooldown_sec?: number;
  window_bytes_threshold?: number;
  baseline_multiplier?: number;
  min_baseline_samples?: number;
  min_anomaly_bytes?: number;
}

export interface AlertRule {
  id: string;
  name: string;
  event_type: AlertEventType | string;
  threshold_json: string;
  channel_ids: string[];
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface AlertRulePayload {
  name?: string;
  event_type?: AlertEventType | string;
  threshold_json?: string;
  threshold?: AlertRuleThreshold;
  channel_ids?: string[];
  enabled?: boolean;
}

export interface AlertEvent {
  id: string;
  rule_id?: string | null;
  event_type: AlertEventType | string;
  severity: AlertSeverity | string;
  machine_id?: string | null;
  certificate_id?: string | null;
  title: string;
  message: string;
  delivery_status: AlertDeliveryStatus | string;
  delivery_error: string;
  created_at: string;
}

export interface ReleaseAsset {
  name: string;
  os: string;
  arch: string;
  download_url: string;
  sha256: string;
}

export interface ReleaseInfo {
  tag_name: string;
  published_at: string;
  html_url: string;
  assets: ReleaseAsset[];
}

export interface UpgradeMachineRequest {
  target_version?: string;
  download_url?: string;
  sha256?: string;
  proxy_via_center?: boolean;
}

export interface UpgradeResult {
  target_version: string;
  previous_path: string;
  backup_path: string;
  sha256: string;
  bytes: number;
  smoke_output: string;
  restart_pending: boolean;
}

export interface LogCountEntry {
  value: string;
  count: number;
  blocked_count?: number;
}

export interface SuspiciousLogEntry {
  timestamp: string;
  client_ip: string;
  method: string;
  path: string;
  status: number;
  user_agent: string;
  reason: string;
  file?: string;
}

export interface AccessLogSummary {
  window_minutes: number;
  total_requests: number;
  blocked_count: number;
  status_counts: Record<string, number>;
  top_ips: LogCountEntry[];
  top_paths: LogCountEntry[];
  top_user_agents: LogCountEntry[];
  recent_suspicious: SuspiciousLogEntry[];
  files_scanned: string[];
}

export interface NginxBlacklistEntry {
  address: string;
  source: "manual" | "historical" | "automatic";
  actor?: string;
  note?: string;
  added_at?: string;
  expires_at?: string;
  other_denies?: string[];
  outside_allowlist?: boolean;
}

export interface NginxBlacklistView {
  machine_id: string;
  site_version: number;
  expiration_pending: number;
  entries: NginxBlacklistEntry[];
  allow_only: boolean;
  manual_supported: boolean;
  auto_enabled: boolean;
  auto_log_enabled: boolean;
  auto_status: "ready" | "offline" | "unsupported" | "upgrade_required";
  auto_unsupported_reason?: string;
  auto_allowlist: string[];
  dispatched?: boolean;
  machine_sync: {
    state: "reported" | "heartbeat_reported" | "pending" | "offline" | "failed" | "rolled_back" | "rollback_failed" | "compile_failed" | "delivery_failed";
    reported_version?: number;
    message?: string;
    config_id?: string;
  };
}

export interface Plan {
  id: string;
  name: string;
  description: string;
  group_id: string;
  traffic_limit_bytes: number;
  reset_strategy: ResetStrategy;
  reset_day: number;
  duration_days: number;
  price_cents: number;
  currency: string;
  sort_order: number;
  visible: boolean;
  created_at: string;
  updated_at: string;
}

export interface PlanWithStats extends Plan {
  user_count: number;
}

export interface PlanPayload {
  name: string;
  description?: string;
  group_id: string;
  traffic_limit_bytes: number;
  reset_strategy: ResetStrategy;
  reset_day: number;
  duration_days: number;
  price_cents: number;
  currency?: string;
  sort_order?: number;
  visible?: boolean;
}

export type PlanAssignMode = "replace" | "renew";

export interface AssignPlanPayload {
  plan_id: string;
  mode?: PlanAssignMode;
  duration_days?: number;
  expired_at?: number | string;
  never_expire?: boolean;
  reset_traffic?: boolean;
  reset_strategy?: ResetStrategy;
  reset_day?: number;
}

export interface TrafficResetLog {
  id: string;
  user_id: string;
  plan_id?: string | null;
  reset_strategy: ResetStrategy | string;
  reason: string;
  prev_traffic_up: number;
  prev_traffic_down: number;
  reset_at: string;
  created_at: string;
}

export interface PortalSettingsView {
  id: number;
  enabled: boolean;
  portal_path: string;
  site_title: string;
  announcement: string;
  registration_enabled: boolean;
  invite_code_set: boolean;
  invite_code_required: boolean;
  timezone: string;
  created_at: string;
  updated_at: string;
}

export interface PortalSettingsUpdatePayload {
  enabled?: boolean;
  portal_path?: string;
  site_title?: string;
  announcement?: string;
  registration_enabled?: boolean;
  invite_code?: string;
  clear_invite_code?: boolean;
  timezone?: string;
}

export interface PortalPublicStatus {
  enabled: boolean;
  site_title: string;
  announcement: string;
  registration_enabled: boolean;
  invite_code_required: boolean;
}

export interface PortalPlanSummary {
  id: string;
  name: string;
  description: string;
  traffic_limit_bytes: number;
  reset_strategy: ResetStrategy;
  reset_day: number;
  duration_days: number;
  price_cents: number;
  currency: string;
}

export interface PortalGroupSummary {
  id: string;
  name: string;
  speed_limit_mbps: number;
  device_limit: number;
}

export type PortalUserStatus =
  | "banned"
  | "pending_plan"
  | "expired"
  | "quota_exceeded"
  | "active";

export interface PortalMeResponse {
  id: string;
  username: string;
  email: string;
  role: UserRole;
  group_id: string;
  plan_id?: string | null;
  sub_token?: string;
  traffic_used_up: number;
  traffic_used_down: number;
  traffic_limit_bytes: number;
  reset_strategy: ResetStrategy;
  reset_day: number;
  next_traffic_reset_at?: string | null;
  last_traffic_reset_at?: string | null;
  expired_at: number; // Unix seconds; 0 = never expires
  banned: boolean;
  pending_plan: boolean;
  status: PortalUserStatus;
  plan?: PortalPlanSummary | null;
  group?: PortalGroupSummary | null;
  site_title: string;
  announcement: string;
  timezone: string;
  created_at: string;
  updated_at: string;
}

export interface PortalNodeStatus {
  id: string;
  name: string;
  region: string;
  protocol: string;
  rate: number;
  tags: string[];
  online: boolean;
  status: "online" | "offline" | string;
  last_seen_at?: string | null;
}

export interface PortalAuthResponse {
  token: string;
  access_token: string;
  user: PortalMeResponse;
}

export interface PortalResetSubTokenResponse {
  sub_token: string;
  user: PortalMeResponse;
}

export interface PortalChangePasswordResponse {
  token: string;
  access_token: string;
}
