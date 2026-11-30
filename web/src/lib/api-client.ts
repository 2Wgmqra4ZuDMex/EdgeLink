import { buildApiUrl } from "@/lib/admin-path";
import type {
  AccessCredentialView,
  AuthLoginResponse,
  AuthSetupResponse,
  AuthStatusResponse,
  CertDeployment,
  CertificateView,
  CreateMachineResponse,
  DNSMode,
  Edge443Mode,
  Inbound,
  Machine,
  NetworkMode,
  Node,
  RealityKeypairResponse,
  ResetStrategy,
  TLSMode,
  TrafficBucket,
  TrafficLog,
  TrafficRange,
  TrafficSummary,
  UserGroup,
  UserResponse,
  UserRole,
} from "@/types/api";

const TOKEN_STORAGE_KEY = "edgelink_admin_token";

let memoryToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export class ApiError extends Error {
  status: number;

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
    throw new ApiError(response.status, errMsg);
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
  ops_ssh_enabled?: boolean;
}

export interface InboundPayload {
  machine_id: string;
  tag: string;
  protocol: string;
  listen?: string;
  listen_port: number;
  tls_mode?: TLSMode;
  certificate_id?: string | null;
  transport_json?: string;
  settings_json?: string;
  enabled?: boolean;
}

export interface NodePayload {
  name: string;
  inbound_id: string;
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
  deployer_type: string;
  target_machine_id?: string | null;
  target_path_cert?: string;
  target_path_key?: string;
  access_id?: string | null;
  config_json?: string;
}

export const api = {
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
    list: () => request<Machine[]>("/machines"),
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
  },
  inbounds: {
    list: (machineId?: string) => {
      const qs = machineId ? `?machine_id=${encodeURIComponent(machineId)}` : "";
      return request<Inbound[]>(`/inbounds${qs}`);
    },
    create: (payload: InboundPayload) =>
      request<Inbound>("/inbounds", {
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
    trigger: (id: string) =>
      request<CertDeployment>(`/cert-deployments/${encodeURIComponent(id)}/trigger`, {
        method: "POST",
      }),
    delete: (id: string) =>
      request<{ deleted: boolean }>(`/cert-deployments/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
  },
};
