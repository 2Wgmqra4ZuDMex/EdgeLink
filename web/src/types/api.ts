export type NetworkMode = "public" | "nat_reverse";
export type Edge443Mode = "nginx_stream_sni" | "singbox_direct";
export type DNSMode = "system" | "unbound_local" | "knot_local";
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
  uuid: string;
  sub_token: string;
  traffic_used_up: number;
  traffic_used_down: number;
  traffic_limit_bytes: number;
  expired_at: number; // Unix seconds; 0 = never expires
  banned: boolean;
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

export type DNSProviderType = "cloudflare" | "alidns" | "dnspod" | "webhook";
export type ACMEProviderType =
  | "letsencrypt"
  | "letsencrypt_staging"
  | "zerossl"
  | "self_signed"
  | "manual";
export type DeployerType = "edge_machine" | "webhook" | "local_file";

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

export interface HTTPDecoyVars {
  upstream_url?: string;
  root_dir?: string;
  listen_addr?: string;
  redirect_http?: boolean;
  proxy_protocol?: boolean;
  enable_ipv6?: boolean;
  http2?: boolean;
  include_snippets?: string[];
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
  | "check_status";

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
  | "vless"
  | "wireguard"
  | "selector";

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

export type TunnelTransport = "wireguard" | "wss_yamux";

export interface ReverseTunnel {
  id: string;
  name: string;
  entry_machine_id: string;
  target_machine_id: string;
  transport: TunnelTransport;
  entry_listen_endpoint: string;
  entry_local_port: number;
  target_inbound_id: string;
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
  entry_local_port: number;
  target_inbound_id: string;
  enabled?: boolean;
}
