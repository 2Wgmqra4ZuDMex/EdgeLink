import { buildApiUrl } from "@/lib/admin-path";
import type {
  AccessCredentialView,
  CFZone, CFPage, CFRecord, CFChange, CFPreview, CFLink, CFLease,
  CFRecovery,
  AccessLogSummary,
  NginxBlacklistView,
  AlertChannelInput,
  AlertChannelView,
  AlertEvent,
  AlertRule,
  AlertRulePayload,
  AssignPlanPayload,
  AuthLoginResponse,
  AuthSetupResponse,
  AuthStatusResponse,
  CertDeployment,
  CertificateView,
  ChainPresetsResponse,
  ControlActionResponse,
  CreateMachineResponse,
  DNSMode,
  DNSPreviewResponse,
  DNSProviderInfo,
  DeployProviderInfo,
  DeployerType,
  Edge443Mode,
  Inbound,
  InboundCreateResponse,
  InboundPayload,
  Machine,
  MachineControlAction,
  NetTuneProfile,
  NetworkMode,
  NginxConfig,
  NginxKind,
  NginxPreviewResponse,
  NginxTemplateID,
  Node,
  OpsAuditLog,
  OpsSessionCreateRequest,
  OpsSessionInfo,
  Outbound,
  OutboundPayload,
  PlanPayload,
  PlanWithStats,
  PortalSettingsUpdatePayload,
  PortalSettingsView,
  RealityKeypairResponse,
  ReleaseInfo,
  ResetStrategy,
  ReverseTunnel,
  ReverseTunnelCreateResponse,
  ReverseTunnelPayload,
  RouteRule,
  RouteRulePayload,
  TrafficBucket,
  TrafficLog,
  TrafficRange,
  TrafficResetLog,
  TrafficSummary,
  UpgradeMachineRequest,
  UserGroup,
  UserResponse,
  UserRole,
  WizardPreviewResponse,
  WizardProvisionResponse,
  WizardRequest,
} from "@/types/api";

const TOKEN_STORAGE_KEY = "edgelink_admin_token";

let memoryToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export class ApiError extends Error {
  status: number;
  certificateId?: string;
  recovery?: CFRecovery;
  dnsOutcome?: string;
  failedStep?: string;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export function getAuthToken(): string | null {
  if (memoryToken) {
    return memoryToken;
  }
  try {
    const stored = window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
    if (stored) {
      memoryToken = stored;
      return stored;
    }
  } catch {
    // Ignore storage access errors in restricted contexts.
  }
  return null;
}

export function setAuthToken(token: string): void {
  memoryToken = token;
  try {
    window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  } catch {
    // Ignore storage access errors.
  }
}

export function clearAuthToken(): void {
  memoryToken = null;
  try {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // Ignore storage access errors.
  }
}

interface RequestOptions extends RequestInit {
  skipAuthRedirect?: boolean;
}

async function request<T>(endpoint: string, options: RequestOptions = {}): Promise<T> {
  const { skipAuthRedirect, headers: extraHeaders, ...init } = options;
  const headers = new Headers(extraHeaders);

  if (init.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const token = getAuthToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(buildApiUrl(endpoint), {
    ...init,
    headers,
    credentials: "same-origin",
  });

  const text = await response.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }

  if (!response.ok) {
    if (response.status === 401) {
      clearAuthToken();
      if (!skipAuthRedirect && unauthorizedHandler) {
        unauthorizedHandler();
      }
    }
    const errMsg =
      typeof parsed === "object" &&
      parsed !== null &&
      "error" in parsed &&
      typeof (parsed as { error: unknown }).error === "string"
        ? (parsed as { error: string }).error
        : `HTTP ${response.status}`;
    const error = new ApiError(response.status, errMsg);
    // Keep only the recovery fields, never attach arbitrary response bodies.
    if (parsed && typeof parsed === "object") {
      const detail = parsed as Record<string, unknown>;
      if (typeof detail.certificate_id === "string") error.certificateId = detail.certificate_id;
      if (typeof detail.dns_outcome === "string") error.dnsOutcome = detail.dns_outcome;
      if (typeof detail.failed_step === "string") error.failedStep = detail.failed_step;
      const { access_id, zone_id, record_id, local_action } = detail;
      if (detail.cloudflare_result && typeof access_id === "string" && typeof zone_id === "string" &&
          typeof record_id === "string" && (local_action === "link" || local_action === "unlink")) {
        error.recovery = { access_id, zone_id, record_id, local_action };
      }
    }
    throw error;
  }

  return parsed as T;
}

export interface MachinePayload {
  name: string;
  region?: string;
  public_ip?: string;
  network_mode?: NetworkMode;
  edge_443_mode?: Edge443Mode;
  dns_mode?: DNSMode;
  dns_settings_json?: string;
  net_tune_profile?: NetTuneProfile;
  ops_ssh_enabled?: boolean;
  /** Create only: browser origin used as --server in the install command. */
  server_origin?: string;
}

export type {
  InboundCreateResponse,
  InboundPayload,
  ReverseTunnelCreateResponse,
} from "@/types/api";

export interface NodePayload {
  name: string;
  inbound_id: string;
  outbound_tag?: string;
  entry_machine_id?: string | null;
  server_addr: string;
  server_port: number;
  sni?: string;
  host_header?: string;
  tls_enabled?: boolean;
  rate?: number;
  sort_order?: number;
  tags?: string[];
  extra_params_json?: string;
  visible?: boolean;
}

export interface GroupPayload {
  name: string;
  default_traffic_limit_bytes?: number;
  reset_strategy?: ResetStrategy;
  speed_limit_mbps?: number;
  device_limit?: number;
  remark?: string;
}

export interface UserCreatePayload {
  username: string;
  email?: string;
  password?: string;
  role?: UserRole;
  group_id: string;
  traffic_limit_bytes?: number;
  expired_at?: number;
  banned?: boolean;
}

export interface UserUpdatePayload {
  username?: string;
  email?: string;
  password?: string;
  role?: UserRole;
  group_id?: string;
  plan_id?: string | null;
  reset_strategy?: ResetStrategy;
  reset_day?: number;
  traffic_limit_bytes?: number;
  expired_at?: number;
  banned?: boolean;
}

export interface CredentialPayload {
  name: string;
  provider_type: string;
  secret?: Record<string, string>;
}

export interface CertificatePayload {
  cloudflare_zone_id?: string;
  domains?: string[];
  acme_provider?: string;
  challenge_type?: string;
  access_id?: string | null;
  auto_renew?: boolean;
  cert_pem?: string;
  key_pem?: string;
  issue_now?: boolean;
}

export interface CertDeploymentPayload {
  deployer_type: DeployerType | string;
  target_machine_id?: string | null;
  target_path_cert?: string;
  target_path_key?: string;
  access_id?: string | null;
  config_json?: string;
}

export interface NginxConfigPayload {
  config_version?: number;
  machine_id: string;
  kind: NginxKind;
  name: string;
  domains?: string[];
  listen_ports?: number[];
  certificate_id?: string | null;
  template_id?: NginxTemplateID | string;
  template_vars_json?: string;
  template_vars?: Record<string, unknown>;
  raw_content?: string;
  enabled?: boolean;
}

export interface NginxConfigPreviewPayload {
  machine_id?: string;
  kind: NginxKind;
  name?: string;
  domains?: string[];
  listen_ports?: number[];
  certificate_id?: string | null;
  template_id?: NginxTemplateID | string;
  template_vars_json?: string;
  template_vars?: Record<string, unknown>;
  raw_content?: string;
  enabled?: boolean;
}

const cfZones = (access: string) => `/cloudflare/${encodeURIComponent(access)}/zones`;
const cfRecords = (access: string, zone: string) => `${cfZones(access)}/${encodeURIComponent(zone)}/records`;

export const api = {
  cloudflare: {
    leases: (signal:AbortSignal) => request<{today:string;items:CFLease[]}>("/cloudflare/leases",{signal}),
    saveLease: (id:string,date:string,expected:string) => request<{saved:boolean}>(`/cloudflare/leases/${encodeURIComponent(id)}`, {method:"PUT",body:JSON.stringify({lease_date:date||null,expected_date:expected})}),
    zones: (access:string, page:number, signal:AbortSignal) => request<CFPage<CFZone>>(`${cfZones(access)}?page=${page}`, {signal}),
    records: (access:string, zone:string, page:number, signal:AbortSignal) => request<CFPage<CFRecord>>(`${cfRecords(access,zone)}?page=${page}`, {signal}),
    record: (access:string, zone:string, id:string, signal:AbortSignal) => request<CFRecord>(`${cfRecords(access,zone)}/${encodeURIComponent(id)}`,{signal}),
    preview: (access:string, zone:string, change:CFChange) => request<CFPreview>(`${cfRecords(access,zone)}/preview`, {method:"POST",body:JSON.stringify(change)}),
    apply: (access:string, zone:string, change:CFChange) => {
      const method = {create:"POST",update:"PATCH",delete:"DELETE",link:"PUT"}[change.action];
      const path = change.record_id ? `/${encodeURIComponent(change.record_id)}` : "";
      return request<{record?:CFRecord;deleted?:boolean;linked?:boolean}>(`${cfRecords(access,zone)}${path}${change.action==="link"?"/link":""}`, {method,body:JSON.stringify(change)});
    },
    links: (signal:AbortSignal, machine?:string) => request<CFLink[]>(`/cloudflare/links${machine?`?machine_id=${encodeURIComponent(machine)}`:""}`,{signal}),
    unlink: (link:CFLink) => request<{unlinked:boolean}>(`/cloudflare/links/${encodeURIComponent(link.zone_id)}/${encodeURIComponent(link.record_id)}`,{method:"DELETE",body:JSON.stringify({version:link.version})}),
  },
  auth: {
    status: () => request<AuthStatusResponse>("/auth/status", { skipAuthRedirect: true }),
    setup: (payload: { username: string; password: string }) =>
      request<AuthSetupResponse>("/auth/setup", {
        method: "POST",
        body: JSON.stringify(payload),
        skipAuthRedirect: true,
      }),
    login: (payload: { username: string; password: string; totp_code: string }) =>
      request<AuthLoginResponse>("/auth/login", {
        method: "POST",
        body: JSON.stringify(payload),
        skipAuthRedirect: true,
      }),
    logout: () =>
      request<{ ok: boolean }>("/auth/logout", {
        method: "POST",
        skipAuthRedirect: true,
      }),
  },
  machines: {
    list: (signal?: AbortSignal) => request<Machine[]>("/machines", { signal }),
    get: (id: string) => request<Machine>(`/machines/${encodeURIComponent(id)}`),
    create: (payload: MachinePayload) =>
      request<CreateMachineResponse>("/machines", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: Partial<MachinePayload>) =>
      request<Machine>(`/machines/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/machines/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
    sync: (id: string) =>
      request<{ desired_version: number }>(`/machines/${encodeURIComponent(id)}/sync`, {
        method: "POST",
      }),
    control: (
      id: string,
      action: MachineControlAction,
      params?: Record<string, string>,
    ) =>
      request<ControlActionResponse>(`/machines/${encodeURIComponent(id)}/control`, {
        method: "POST",
        body: JSON.stringify(params ? { action, params } : { action }),
      }),
    previewDNS: (
      id: string,
      data?: { dns_mode?: DNSMode; dns_settings_json?: string },
    ) =>
      request<DNSPreviewResponse>(`/machines/${encodeURIComponent(id)}/dns/preview`, {
        method: "POST",
        body: data ? JSON.stringify(data) : undefined,
      }),
    upgrade: (id: string, payload: UpgradeMachineRequest = {}) =>
      request<ControlActionResponse>(`/machines/${encodeURIComponent(id)}/upgrade`, {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    nginxLogSummary: (
      id: string,
      params?: { window_minutes?: number; max_lines?: number },
    ) => {
      const search = new URLSearchParams();
      if (params?.window_minutes !== undefined) {
        search.set("window_minutes", String(params.window_minutes));
      }
      if (params?.max_lines !== undefined) {
        search.set("max_lines", String(params.max_lines));
      }
      const qs = search.toString();
      return request<AccessLogSummary>(
        `/machines/${encodeURIComponent(id)}/nginx/logs/summary${qs ? `?${qs}` : ""}`,
      );
    },
  },
  ops: {
    createSession: (machineId: string, payload: OpsSessionCreateRequest) =>
      request<OpsSessionInfo>(`/machines/${encodeURIComponent(machineId)}/ops/sessions`, {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    listSessions: (machineId: string) =>
      request<OpsSessionInfo[]>(`/machines/${encodeURIComponent(machineId)}/ops/sessions`),
    closeSession: (machineId: string, sessionId: string) =>
      request<{ ok: boolean; session_id: string }>(
        `/machines/${encodeURIComponent(machineId)}/ops/sessions/${encodeURIComponent(sessionId)}`,
        {
          method: "DELETE",
        },
      ),
    listAudit: (machineId: string, limit = 50) =>
      request<OpsAuditLog[]>(
        `/machines/${encodeURIComponent(machineId)}/ops/audit?limit=${encodeURIComponent(String(limit))}`,
      ),
  },
  outbounds: {
    list: (machineId?: string) => {
      const qs = machineId ? `?machine_id=${encodeURIComponent(machineId)}` : "";
      return request<Outbound[]>(`/outbounds${qs}`);
    },
    create: (payload: OutboundPayload) =>
      request<Outbound>("/outbounds", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: Partial<OutboundPayload>) =>
      request<Outbound>(`/outbounds/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/outbounds/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
  },
  routeRules: {
    list: (machineId?: string) => {
      const qs = machineId ? `?machine_id=${encodeURIComponent(machineId)}` : "";
      return request<RouteRule[]>(`/route-rules${qs}`);
    },
    create: (payload: RouteRulePayload) =>
      request<RouteRule>("/route-rules", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: Partial<RouteRulePayload>) =>
      request<RouteRule>(`/route-rules/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/route-rules/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
  },
  reverseTunnels: {
    list: (machineId?: string) => {
      const qs = machineId ? `?machine_id=${encodeURIComponent(machineId)}` : "";
      return request<ReverseTunnel[]>(`/reverse-tunnels${qs}`);
    },
    create: (payload: ReverseTunnelPayload) =>
      request<ReverseTunnelCreateResponse>("/reverse-tunnels", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: Partial<ReverseTunnelPayload>) =>
      request<ReverseTunnel>(`/reverse-tunnels/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/reverse-tunnels/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
  },
  inbounds: {
    list: (machineId?: string) => {
      const qs = machineId ? `?machine_id=${encodeURIComponent(machineId)}` : "";
      return request<Inbound[]>(`/inbounds${qs}`);
    },
    create: (payload: InboundPayload) =>
      request<InboundCreateResponse>("/inbounds", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: Partial<InboundPayload>) =>
      request<Inbound>(`/inbounds/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/inbounds/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
    generateRealityKeypair: () =>
      request<RealityKeypairResponse>("/inbounds/reality-keypair", {
        method: "POST",
      }),
  },
  nodes: {
    list: () => request<Node[]>("/nodes"),
    create: (payload: NodePayload) =>
      request<Node>("/nodes", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: Partial<NodePayload>) =>
      request<Node>(`/nodes/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/nodes/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
  },
  groups: {
    list: () => request<UserGroup[]>("/groups"),
    create: (payload: GroupPayload) =>
      request<UserGroup>("/groups", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: Partial<GroupPayload>) =>
      request<UserGroup>(`/groups/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/groups/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
    getNodes: (id: string) => request<Node[]>(`/groups/${encodeURIComponent(id)}/nodes`),
    setNodes: (id: string, nodeIds: string[]) =>
      request<{ group_id: string; node_ids: string[] }>(`/groups/${encodeURIComponent(id)}/nodes`, {
        method: "PUT",
        body: JSON.stringify({ node_ids: nodeIds }),
      }),
  },
  users: {
    list: () => request<UserResponse[]>("/users"),
    create: (payload: UserCreatePayload) =>
      request<UserResponse>("/users", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: UserUpdatePayload) =>
      request<UserResponse>(`/users/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/users/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
    resetSubToken: (id: string) =>
      request<UserResponse>(`/users/${encodeURIComponent(id)}/reset-sub-token`, {
        method: "POST",
      }),
    assignPlan: (id: string, payload: AssignPlanPayload) =>
      request<UserResponse>(`/users/${encodeURIComponent(id)}/assign-plan`, {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    resetTraffic: (id: string, reason?: string) =>
      request<UserResponse>(`/users/${encodeURIComponent(id)}/reset-traffic`, {
        method: "POST",
        body: reason ? JSON.stringify({ reason }) : undefined,
      }),
    resetLogs: (id: string, limit = 50) =>
      request<TrafficResetLog[]>(
        `/users/${encodeURIComponent(id)}/reset-logs?limit=${encodeURIComponent(String(limit))}`,
      ),
  },
  plans: {
    list: () => request<PlanWithStats[]>("/plans"),
    get: (id: string) => request<PlanWithStats>(`/plans/${encodeURIComponent(id)}`),
    create: (payload: PlanPayload) =>
      request<PlanWithStats>("/plans", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: Partial<PlanPayload>) =>
      request<PlanWithStats>(`/plans/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/plans/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
  },
  portal: {
    getSettings: () => request<PortalSettingsView>("/portal/settings"),
    updateSettings: (payload: PortalSettingsUpdatePayload) =>
      request<PortalSettingsView>("/portal/settings", {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
  },
  traffic: {
    logs: (params?: { user_id?: string; limit?: number }) => {
      const search = new URLSearchParams();
      if (params?.user_id) {
        search.set("user_id", params.user_id);
      }
      if (params?.limit !== undefined) {
        search.set("limit", String(params.limit));
      }
      const qs = search.toString();
      return request<TrafficLog[]>(`/traffic/logs${qs ? `?${qs}` : ""}`);
    },
    summary: (params?: {
      range?: TrafficRange;
      user_id?: string;
      machine_id?: string;
      bucket?: TrafficBucket;
    }) => {
      const search = new URLSearchParams();
      if (params?.range) {
        search.set("range", params.range);
      }
      if (params?.user_id) {
        search.set("user_id", params.user_id);
      }
      if (params?.machine_id) {
        search.set("machine_id", params.machine_id);
      }
      if (params?.bucket) {
        search.set("bucket", params.bucket);
      }
      const qs = search.toString();
      return request<TrafficSummary>(`/traffic/summary${qs ? `?${qs}` : ""}`);
    },
    prune: (beforeDays = 30) =>
      request<{ deleted: number }>(`/traffic/logs?before_days=${beforeDays}`, {
        method: "DELETE",
      }),
  },
  credentials: {
    list: () => request<AccessCredentialView[]>("/credentials"),
    providers: () => request<DNSProviderInfo[]>("/credentials/providers"),
    create: (payload: CredentialPayload) =>
      request<AccessCredentialView>("/credentials", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: CredentialPayload) =>
      request<AccessCredentialView>(`/credentials/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/credentials/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
  },
  certificates: {
    list: () => request<CertificateView[]>("/certificates"),
    get: (id: string) => request<CertificateView>(`/certificates/${encodeURIComponent(id)}`),
    create: (payload: CertificatePayload) =>
      request<CertificateView>("/certificates", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: CertificatePayload) =>
      request<CertificateView>(`/certificates/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/certificates/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
    issue: (id: string) =>
      request<CertificateView>(`/certificates/${encodeURIComponent(id)}/issue`, {
        method: "POST",
      }),
    renew: (id: string) =>
      request<CertificateView>(`/certificates/${encodeURIComponent(id)}/renew`, {
        method: "POST",
      }),
    distribute: (id: string) =>
      request<{ distributed: boolean }>(`/certificates/${encodeURIComponent(id)}/distribute`, {
        method: "POST",
      }),
    listDeployments: (id: string) =>
      request<CertDeployment[]>(`/certificates/${encodeURIComponent(id)}/deployments`),
    createDeployment: (id: string, payload: CertDeploymentPayload) =>
      request<CertDeployment>(`/certificates/${encodeURIComponent(id)}/deployments`, {
        method: "POST",
        body: JSON.stringify(payload),
      }),
  },
  certDeployments: {
    list: (certificateId?: string) => {
      const qs = certificateId ? `?certificate_id=${encodeURIComponent(certificateId)}` : "";
      return request<CertDeployment[]>(`/cert-deployments${qs}`);
    },
    providers: () => request<DeployProviderInfo[]>("/cert-deployments/providers"),
    trigger: (id: string) =>
      request<CertDeployment>(`/cert-deployments/${encodeURIComponent(id)}/trigger`, {
        method: "POST",
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/cert-deployments/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
  },
  nginxConfigs: {
    blacklist: (id: string, signal?: AbortSignal) =>
      request<NginxBlacklistView>(`/nginx-configs/${encodeURIComponent(id)}/blacklist`, { signal }),
    addBlacklistEntry: (id: string, payload: { address: string; machine_id: string; note: string; expires_at?: string }) =>
      request<NginxBlacklistView>(`/nginx-configs/${encodeURIComponent(id)}/blacklist`, {
        method: "POST", body: JSON.stringify(payload),
      }),
    removeBlacklistEntry: (id: string, payload: { address: string; machine_id: string; site_version: number; automatic?: boolean; auto_allow?: boolean }) =>
      request<NginxBlacklistView>(`/nginx-configs/${encodeURIComponent(id)}/blacklist`, {
        method: "DELETE", body: JSON.stringify(payload),
      }),
    setAutoBlacklist: (id: string, payload: { machine_id: string; site_version: number; auto_enabled?: boolean; auto_allowlist?: string[] }) =>
      request<NginxBlacklistView>(`/nginx-configs/${encodeURIComponent(id)}/blacklist`, {
        method: "PATCH", body: JSON.stringify(payload),
      }),
    list: (params?: { machine_id?: string; kind?: NginxKind }) => {
      const search = new URLSearchParams();
      if (params?.machine_id) {
        search.set("machine_id", params.machine_id);
      }
      if (params?.kind) {
        search.set("kind", params.kind);
      }
      const qs = search.toString();
      return request<NginxConfig[]>(`/nginx-configs${qs ? `?${qs}` : ""}`);
    },
    get: (id: string) =>
      request<NginxConfig>(`/nginx-configs/${encodeURIComponent(id)}`),
    create: (payload: NginxConfigPayload) =>
      request<NginxConfig>("/nginx-configs", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: Partial<NginxConfigPayload>) =>
      request<NginxConfig>(`/nginx-configs/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/nginx-configs/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
    preview: (payload: NginxConfigPreviewPayload) =>
      request<NginxPreviewResponse>("/nginx-configs/preview", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
  },
  wizard: {
    preview: (payload: WizardRequest) =>
      request<WizardPreviewResponse>("/wizard/preview", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    provision: (payload: WizardRequest) =>
      request<WizardProvisionResponse>("/wizard/provision", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
  },
  chains: {
    presets: () => request<ChainPresetsResponse>("/chains/presets"),
  },
  releases: {
    latest: () => request<ReleaseInfo>("/releases/latest"),
  },
  alerts: {
    channels: {
      list: () => request<AlertChannelView[]>("/alerts/channels"),
      get: (id: string) =>
        request<AlertChannelView>(`/alerts/channels/${encodeURIComponent(id)}`),
      create: (payload: AlertChannelInput) =>
        request<AlertChannelView>("/alerts/channels", {
          method: "POST",
          body: JSON.stringify(payload),
        }),
      update: (id: string, payload: AlertChannelInput) =>
        request<AlertChannelView>(`/alerts/channels/${encodeURIComponent(id)}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        }),
      delete: (id: string) =>
        request<{ deleted: boolean }>(`/alerts/channels/${encodeURIComponent(id)}`, {
          method: "DELETE",
        }),
      test: (id: string) =>
        request<{ ok: boolean }>(`/alerts/channels/${encodeURIComponent(id)}/test`, {
          method: "POST",
        }),
    },
    rules: {
      list: () => request<AlertRule[]>("/alerts/rules"),
      get: (id: string) =>
        request<AlertRule>(`/alerts/rules/${encodeURIComponent(id)}`),
      create: (payload: AlertRulePayload) =>
        request<AlertRule>("/alerts/rules", {
          method: "POST",
          body: JSON.stringify(payload),
        }),
      update: (id: string, payload: AlertRulePayload) =>
        request<AlertRule>(`/alerts/rules/${encodeURIComponent(id)}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        }),
      delete: (id: string) =>
        request<{ deleted: boolean }>(`/alerts/rules/${encodeURIComponent(id)}`, {
          method: "DELETE",
        }),
    },
    events: {
      list: (limit = 100) =>
        request<AlertEvent[]>(
          `/alerts/events?limit=${encodeURIComponent(String(limit))}`,
        ),
    },
  },
};
