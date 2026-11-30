import type {
  ACMEProviderType,
  CertificateView,
  DNSMode,
  DNSSettings,
  Inbound,
  Machine,
  ReverseTunnel,
  ReverseTunnelPayload,
  TLSMode,
  TunnelTransport,
  WizardEntryForwardMode,
  WizardRequest,
  WizardTemplate,
} from "../types/api.ts";
import {
  isWildcardDomain,
  matchesCertDomain,
  parseDomainList,
} from "./nginx-templates.ts";

export const DEFAULT_DNS_SETTINGS: DNSSettings = {
  cache_limit_mb: 32,
  do_ip6: false,
  qname_minimisation: true,
  prefetch: true,
  edns_buffer_size: 1232,
  custom_conf: "",
};

const MIN_DNS_CACHE_LIMIT_MB = 8;
const MAX_DNS_CACHE_LIMIT_MB = 256;
const MIN_DNS_EDNS_BUFFER_SIZE = 512;
const MAX_DNS_EDNS_BUFFER_SIZE = 4096;

function clampInt(
  value: unknown,
  fallback: number,
  min: number,
  max: number,
): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    return fallback;
  }
  const rounded = Math.round(value);
  if (rounded < min) {
    return min;
  }
  if (rounded > max) {
    return max;
  }
  return rounded;
}

export function parseDNSSettings(rawJson?: string | null): DNSSettings {
  if (!rawJson || !rawJson.trim()) {
    return { ...DEFAULT_DNS_SETTINGS };
  }
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return { ...DEFAULT_DNS_SETTINGS };
    }
    const obj = parsed as Record<string, unknown>;
    return {
      cache_limit_mb: clampInt(
        obj.cache_limit_mb,
        DEFAULT_DNS_SETTINGS.cache_limit_mb,
        MIN_DNS_CACHE_LIMIT_MB,
        MAX_DNS_CACHE_LIMIT_MB,
      ),
      do_ip6: Boolean(obj.do_ip6),
      qname_minimisation:
        typeof obj.qname_minimisation === "boolean"
          ? obj.qname_minimisation
          : DEFAULT_DNS_SETTINGS.qname_minimisation,
      prefetch:
        typeof obj.prefetch === "boolean"
          ? obj.prefetch
          : DEFAULT_DNS_SETTINGS.prefetch,
      edns_buffer_size: clampInt(
        obj.edns_buffer_size,
        DEFAULT_DNS_SETTINGS.edns_buffer_size,
        MIN_DNS_EDNS_BUFFER_SIZE,
        MAX_DNS_EDNS_BUFFER_SIZE,
      ),
      custom_conf: typeof obj.custom_conf === "string" ? obj.custom_conf : "",
    };
  } catch {
    return { ...DEFAULT_DNS_SETTINGS };
  }
}

export function buildDNSSettingsJSON(input: Partial<DNSSettings>): string {
  const payload: Record<string, unknown> = {
    cache_limit_mb: clampInt(
      input.cache_limit_mb,
      DEFAULT_DNS_SETTINGS.cache_limit_mb,
      MIN_DNS_CACHE_LIMIT_MB,
      MAX_DNS_CACHE_LIMIT_MB,
    ),
    do_ip6: Boolean(input.do_ip6),
    qname_minimisation:
      typeof input.qname_minimisation === "boolean"
        ? input.qname_minimisation
        : DEFAULT_DNS_SETTINGS.qname_minimisation,
    prefetch:
      typeof input.prefetch === "boolean"
        ? input.prefetch
        : DEFAULT_DNS_SETTINGS.prefetch,
    edns_buffer_size: clampInt(
      input.edns_buffer_size,
      DEFAULT_DNS_SETTINGS.edns_buffer_size,
      MIN_DNS_EDNS_BUFFER_SIZE,
      MAX_DNS_EDNS_BUFFER_SIZE,
    ),
  };

  const trimmedCustom = input.custom_conf?.trim() ?? "";
  if (trimmedCustom) {
    payload.custom_conf = trimmedCustom;
  }

  return JSON.stringify(payload);
}

export function buildOpsWebSocketUrl(
  wsPath: string,
  ticket?: string,
  origin?: string,
): string {
  const baseOrigin =
    origin?.trim() ||
    (typeof window !== "undefined" && window.location?.origin
      ? window.location.origin
      : "http://127.0.0.1");

  const url = new URL(wsPath.trim(), baseOrigin);
  if (url.protocol === "http:") {
    url.protocol = "ws:";
  } else if (url.protocol === "https:") {
    url.protocol = "wss:";
  } else if (url.protocol !== "ws:" && url.protocol !== "wss:") {
    throw new Error(`Unsupported WebSocket origin protocol: ${url.protocol}`);
  }

  // Never propagate an admin JWT query parameter in WebSocket URLs.
  url.searchParams.delete("token");

  const cleanTicket = ticket?.trim() ?? "";
  if (cleanTicket) {
    url.searchParams.set("ticket", cleanTicket);
  } else {
    url.searchParams.delete("ticket");
  }

  return url.toString();
}

export function buildReverseSSHProxyCommand(
  tcpWsUrl: string,
  ticket: string,
  origin?: string,
): string {
  const wsUrl = buildOpsWebSocketUrl(tcpWsUrl, undefined, origin);
  const cleanTicket = ticket.trim();
  return `ssh -o ProxyCommand="edgelink-agent ssh-proxy --url ${wsUrl} --token ${cleanTicket}" root@127.0.0.1`;
}

function formatHostForPort(rawHost: string): string {
  const host = rawHost.trim() || "127.0.0.1";
  if (host.includes(":") && !host.startsWith("[")) {
    return `[${host}]`;
  }
  return host;
}

function extractWireGuardEndpointPort(endpoint?: string): number | null {
  const raw = endpoint?.trim() ?? "";
  if (!raw) {
    return null;
  }
  let hostPort = raw;
  if (raw.includes("://")) {
    const idx = raw.indexOf("://");
    const scheme = raw.slice(0, idx).toLowerCase();
    if (scheme !== "wg" && scheme !== "udp") {
      return null;
    }
    hostPort = raw.slice(idx + 3);
  }
  const match = hostPort.match(/^(?:\[[^\]]+\]|[^:/?#]+):(\d+)$/);
  if (!match) {
    return null;
  }
  const port = Number(match[1]);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

export function buildReverseTunnelDefaults(params: {
  entryMachine?: Pick<Machine, "id" | "name" | "public_ip"> | null;
  targetMachine?: Pick<Machine, "id" | "name"> | null;
  targetInbound?: Pick<Inbound, "id" | "listen_port" | "tag"> | null;
  transport?: TunnelTransport;
  existingTunnels?: readonly (Pick<
    ReverseTunnel,
    "entry_machine_id" | "entry_local_port"
  > &
    Partial<Pick<ReverseTunnel, "transport" | "entry_listen_endpoint">>)[];
}): ReverseTunnelPayload {
  const entryMachineId = params.entryMachine?.id ?? "";
  const targetMachineId = params.targetMachine?.id ?? "";
  const transport: TunnelTransport = params.transport ?? "wireguard";

  const entryTunnels = (params.existingTunnels ?? []).filter(
    (t) => !entryMachineId || t.entry_machine_id === entryMachineId,
  );

  const usedPorts = new Set<number>(entryTunnels.map((t) => t.entry_local_port));
  let entryLocalPort = 18443;
  while (usedPorts.has(entryLocalPort) && entryLocalPort < 65535) {
    entryLocalPort += 1;
  }

  const usedWireGuardPorts = new Set<number>();
  for (const t of entryTunnels) {
    if (t.transport && t.transport !== "wireguard") {
      continue;
    }
    const wgPort = extractWireGuardEndpointPort(t.entry_listen_endpoint);
    if (wgPort !== null) {
      usedWireGuardPorts.add(wgPort);
    }
  }
  let wireGuardPort = 51820;
  while (usedWireGuardPorts.has(wireGuardPort) && wireGuardPort < 65535) {
    wireGuardPort += 1;
  }

  const host = formatHostForPort(params.entryMachine?.public_ip ?? "");
  const entryListenEndpoint =
    transport === "wss_yamux"
      ? `wss://${host}:8443/tunnel`
      : `${host}:${wireGuardPort}`;

  const entrySlug = (params.entryMachine?.name || "entry").trim();
  const targetSlug = (params.targetMachine?.name || "target").trim();

  return {
    name: `${entrySlug}-to-${targetSlug}`,
    entry_machine_id: entryMachineId,
    target_machine_id: targetMachineId,
    transport,
    entry_listen_endpoint: entryListenEndpoint,
    entry_local_port: entryLocalPort,
    target_inbound_id: params.targetInbound?.id ?? "",
    enabled: true,
  };
}

function isValidHostPort(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || /[/\?#]/.test(trimmed)) {
    return false;
  }
  const match = trimmed.match(/^(\[[^\]]+\]|[^:]+):(\d+)$/);
  if (!match) {
    return false;
  }
  const host = match[1].replace(/^\[|\]$/g, "").trim();
  const port = Number(match[2]);
  return Boolean(host) && Number.isInteger(port) && port >= 1 && port <= 65535;
}

export function validateReverseTunnelDraft(
  draft: Partial<ReverseTunnelPayload>,
): string | null {
  if (!draft.name?.trim()) {
    return "请输入反向隧道名称";
  }
  if (!draft.entry_machine_id?.trim()) {
    return "请选择公网入口边缘服务器";
  }
  if (!draft.target_machine_id?.trim()) {
    return "请选择 NAT 目标边缘服务器";
  }
  if (draft.entry_machine_id === draft.target_machine_id) {
    return "入口边缘服务器与 NAT 目标边缘服务器不能为同一台节点";
  }
  if (!draft.target_inbound_id?.trim()) {
    return "请选择目标节点上的 sing-box 入站";
  }

  const port = draft.entry_local_port;
  if (
    typeof port !== "number" ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  ) {
    return "入口本地转发端口必须在 1–65535 之间";
  }

  const transport = draft.transport;
  if (transport !== "wireguard" && transport !== "wss_yamux") {
    return "传输协议仅支持 wireguard 或 wss_yamux";
  }

  const endpoint = draft.entry_listen_endpoint?.trim() ?? "";
  if (!endpoint) {
    return "请输入入口监听端点";
  }

  if (transport === "wireguard") {
    let hostPort = endpoint;
    if (endpoint.includes("://")) {
      const idx = endpoint.indexOf("://");
      const scheme = endpoint.slice(0, idx).toLowerCase();
      if (scheme !== "wg" && scheme !== "udp") {
        return "WireGuard 端点仅支持 host:port、wg:// 或 udp:// 格式";
      }
      hostPort = endpoint.slice(idx + 3);
    }
    if (!isValidHostPort(hostPort)) {
      return "WireGuard 端点必须包含有效主机和端口（例如 203.0.113.10:51820）";
    }
    return null;
  }

  try {
    const parsed = new URL(endpoint);
    if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
      return "wss_yamux 端点必须使用 ws:// 或 wss:// 协议";
    }
    if (!parsed.hostname) {
      return "wss_yamux 端点缺少主机名";
    }
    if (parsed.port) {
      const p = Number(parsed.port);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        return "wss_yamux 端点端口号无效";
      }
    }
  } catch {
    return "wss_yamux 端点格式无效（例如 wss://edge.example.com:8443/tunnel）";
  }

  return null;
}

export function validateWildcardSNI(
  hostname: string,
  certDomains: readonly string[],
): { valid: boolean; reason?: string } {
  const cleanHost = hostname.trim().toLowerCase();
  if (!cleanHost) {
    return { valid: false, reason: "域名 / SNI 不能为空" };
  }
  if (isWildcardDomain(cleanHost)) {
    return { valid: false, reason: "请填写具体子域名（例如 node.example.com），不能直接填写通配符" };
  }
  if (certDomains.length === 0) {
    return { valid: false, reason: "所选证书未包含任何域名 SAN" };
  }
  const matched = certDomains.some((pattern) =>
    matchesCertDomain(cleanHost, pattern),
  );
  if (!matched) {
    const hasWildcard = certDomains.some((d) => isWildcardDomain(d));
    return {
      valid: false,
      reason: hasWildcard
        ? "RFC 6125 规范：通配符证书（如 *.example.com）仅覆盖单级子域名，不覆盖裸根域名或多级子域名"
        : `域名 ${cleanHost} 不在证书 SAN 列表内`,
    };
  }
  return { valid: true };
}

export type WizardStepNumber = 1 | 2 | 3 | 4;
export type WizardMachineMode = "new" | "existing";
export type WizardCertMode = "existing" | "issue_new" | "none";

export interface WizardDraftState {
  template: WizardTemplate;

  // Step 2: Machine & Network
  machine_mode: WizardMachineMode;
  existing_machine_id: string;
  machine_name: string;
  machine_region: string;
  machine_public_ip: string;
  dns_mode: DNSMode;
  dns_settings: DNSSettings;
  ops_ssh_enabled: boolean;

  // Step 2 (nat_reverse_landing): Entry & Tunnel
  entry_machine_id: string;
  tunnel_name: string;
  tunnel_transport: TunnelTransport;
  entry_listen_endpoint: string;
  entry_local_port: number;

  // Step 3: Domain, DNS Upsert, Certificate & Protocols
  domain: string;
  dns_enabled: boolean;
  dns_access_id: string;
  dns_fqdn: string;
  dns_record_type: "A" | "AAAA";
  dns_value: string;

  cert_mode: WizardCertMode;
  certificate_id: string;
  cert_acme_provider: ACMEProviderType | string;
  cert_access_id: string;
  cert_domains_raw: string;
  cert_auto_renew: boolean;
  cert_issue_now: boolean;
  cert_pem: string;
  key_pem: string;

  // Public templates protocols
  decoy_url: string;
  http_port: number;
  vless_ws_enabled: boolean;
  vless_ws_tag: string;
  vless_ws_port: number;
  vless_ws_path: string;
  vless_ws_tls_mode: "acme_cert" | "none";

  vless_reality_enabled: boolean;
  vless_reality_tag: string;
  vless_reality_port: number;
  vless_reality_server_name: string;
  vless_reality_handshake_server: string;
  vless_reality_handshake_port: number;
  vless_reality_fingerprint: string;

  hysteria2_enabled: boolean;
  hysteria2_tag: string;
  hysteria2_port: number;
  hysteria2_obfs_password: string;
  hysteria2_port_hopping: string;
  hysteria2_hop_interval: number;
  hysteria2_up_mbps: number;
  hysteria2_down_mbps: number;

  // NAT reverse landing inbound & entry forward
  landing_tag: string;
  landing_protocol: "vless" | "trojan";
  landing_port: number;
  landing_tls_mode: TLSMode;
  landing_transport: "tcp" | "ws";
  landing_ws_path: string;
  landing_server_name: string;
  landing_handshake_server: string;
  landing_handshake_port: number;

  entry_forward_mode: WizardEntryForwardMode;
  entry_forward_public_port: number;
  entry_forward_sni: string;
  entry_forward_default_backend: string;
  entry_forward_outbound_tag: string;
  entry_forward_route_match_json: string;
  entry_forward_route_priority: number;
  entry_forward_inbound_id: string;

  // Logical Node & Group Bindings
  node_prefix: string;
  rate: number;
  tags_raw: string;
  group_ids: string[];
}

export interface WizardDraftContext {
  entryMachine?: Pick<
    Machine,
    "id" | "name" | "public_ip" | "edge_443_mode"
  > | null;
  existingTunnels?: readonly (Pick<
    ReverseTunnel,
    "entry_machine_id" | "entry_local_port"
  > &
    Partial<Pick<ReverseTunnel, "transport" | "entry_listen_endpoint">>)[];
  defaultCertId?: string;
}

export function createDefaultWizardDraft(
  template: WizardTemplate,
  context?: WizardDraftContext,
): WizardDraftState {
  const entryMachine = context?.entryMachine ?? null;
  const tunnelDefaults = buildReverseTunnelDefaults({
    entryMachine,
    targetMachine: null,
    targetInbound: null,
    transport: "wireguard",
    existingTunnels: context?.existingTunnels,
  });

  const entryIsStreamSNI = entryMachine?.edge_443_mode === "nginx_stream_sni";

  return {
    template,

    machine_mode: "new",
    existing_machine_id: "",
    machine_name: "",
    machine_region: "",
    machine_public_ip: "",
    dns_mode: "unbound_local",
    dns_settings: { ...DEFAULT_DNS_SETTINGS },
    ops_ssh_enabled: false,

    entry_machine_id: entryMachine?.id ?? "",
    tunnel_name: "",
    tunnel_transport: "wireguard",
    entry_listen_endpoint: entryMachine ? tunnelDefaults.entry_listen_endpoint : "",
    entry_local_port: tunnelDefaults.entry_local_port,

    domain: "",
    dns_enabled: false,
    dns_access_id: "",
    dns_fqdn: "",
    dns_record_type: "A",
    dns_value: "",

    cert_mode:
      template === "public_nginx_stream_sni"
        ? context?.defaultCertId
          ? "existing"
          : "issue_new"
        : "none",
    certificate_id: context?.defaultCertId ?? "",
    cert_acme_provider: "letsencrypt",
    cert_access_id: "",
    cert_domains_raw: "",
    cert_auto_renew: true,
    cert_issue_now: true,
    cert_pem: "",
    key_pem: "",

    decoy_url: template === "public_nginx_stream_sni" ? "https://www.apple.com" : "",
    http_port: 7443,
    vless_ws_enabled: template === "public_nginx_stream_sni",
    vless_ws_tag: "vless-ws",
    vless_ws_port: template === "public_nginx_stream_sni" ? 10080 : 8443,
    vless_ws_path: "/ws",
    vless_ws_tls_mode:
      template === "public_nginx_stream_sni" ? "none" : "acme_cert",

    vless_reality_enabled: template === "public_singbox_direct",
    vless_reality_tag: "vless-reality",
    vless_reality_port: template === "public_singbox_direct" ? 443 : 10443,
    vless_reality_server_name: "www.apple.com",
    vless_reality_handshake_server: "www.apple.com",
    vless_reality_handshake_port: 443,
    vless_reality_fingerprint: "chrome",

    hysteria2_enabled: false,
    hysteria2_tag: "hy2",
    hysteria2_port: 8443,
    hysteria2_obfs_password: "",
    hysteria2_port_hopping: "",
    hysteria2_hop_interval: 30,
    hysteria2_up_mbps: 0,
    hysteria2_down_mbps: 0,

    landing_tag: "nat-landing",
    landing_protocol: "vless",
    landing_port: 20443,
    landing_tls_mode: "none",
    landing_transport: "tcp",
    landing_ws_path: "/ws",
    landing_server_name: "",
    landing_handshake_server: "www.apple.com",
    landing_handshake_port: 443,

    entry_forward_mode: entryIsStreamSNI ? "stream_sni" : "direct_port",
    entry_forward_public_port: entryIsStreamSNI ? 443 : 20443,
    entry_forward_sni: "",
    entry_forward_default_backend: "",
    entry_forward_outbound_tag: "",
    entry_forward_route_match_json: "",
    entry_forward_route_priority: 100,
    entry_forward_inbound_id: "",

    node_prefix: "",
    rate: 1,
    tags_raw: "",
    group_ids: [],
  };
}

export function validateWizardDomainAgainstCert(
  domain: string,
  certDomains: readonly string[],
): { valid: boolean; reason?: string } {
  const clean = domain.trim().replace(/\.+$/, "").toLowerCase();
  if (!clean) {
    return { valid: false, reason: "域名 / SNI 不能为空" };
  }
  return validateWildcardSNI(clean, certDomains);
}

export function resolveWizardDraftCertDomains(
  draft: Pick<
    WizardDraftState,
    "cert_mode" | "certificate_id" | "cert_domains_raw" | "domain"
  >,
  certs: readonly CertificateView[],
): string[] {
  if (draft.cert_mode === "existing") {
    const found = certs.find((c) => c.id === draft.certificate_id);
    return found?.domains ?? [];
  }
  if (draft.cert_mode === "issue_new") {
    const parsed = parseDomainList(draft.cert_domains_raw)
      .map((d) => d.trim().replace(/\.+$/, "").toLowerCase())
      .filter(Boolean);
    if (parsed.length > 0) {
      return parsed;
    }
    const fallback = draft.domain.trim().replace(/\.+$/, "").toLowerCase();
    return fallback ? [fallback] : [];
  }
  return [];
}

function isValidPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function isValidHostnameFormat(raw: string): boolean {
  const host = raw.trim().replace(/\.+$/, "").toLowerCase();
  if (!host || host.length > 253 || host.includes("*") || !host.includes(".")) {
    return false;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
    return false;
  }
  return host
    .split(".")
    .every((lbl) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(lbl));
}

function validateTunnelEndpointOnly(
  transport: TunnelTransport,
  endpoint: string,
): string | null {
  const trimmed = endpoint.trim();
  if (!trimmed) {
    return "请输入反向隧道入口监听端点";
  }
  if (transport === "wireguard") {
    let hostPort = trimmed;
    if (trimmed.includes("://")) {
      const idx = trimmed.indexOf("://");
      const scheme = trimmed.slice(0, idx).toLowerCase();
      if (scheme !== "wg" && scheme !== "udp") {
        return "WireGuard 端点仅支持 host:port、wg:// 或 udp:// 格式";
      }
      hostPort = trimmed.slice(idx + 3);
    }
    if (!isValidHostPort(hostPort)) {
      return "WireGuard 端点必须包含有效主机和端口（例如 203.0.113.10:51820）";
    }
    return null;
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
      return "wss_yamux 端点必须使用 ws:// 或 wss:// 协议";
    }
    if (!parsed.hostname) {
      return "wss_yamux 端点缺少主机名";
    }
    if (parsed.port) {
      const p = Number(parsed.port);
      if (!isValidPort(p)) {
        return "wss_yamux 端点端口号无效";
      }
    }
  } catch {
    return "wss_yamux 端点格式无效（例如 wss://edge.example.com:9443/tunnel）";
  }
  return null;
}

export function validateWizardStep(
  step: WizardStepNumber,
  draft: WizardDraftState,
  certs: readonly CertificateView[],
  machines?: readonly Pick<
    Machine,
    "id" | "network_mode" | "edge_443_mode" | "public_ip"
  >[],
): string[] {
  const errors: string[] = [];

  if (step === 1) {
    if (
      draft.template !== "public_nginx_stream_sni" &&
      draft.template !== "public_singbox_direct" &&
      draft.template !== "nat_reverse_landing"
    ) {
      errors.push("请选择有效的上线模板");
    }
    return errors;
  }

  if (step === 2) {
    if (draft.machine_mode === "existing") {
      if (!draft.existing_machine_id.trim()) {
        errors.push("请选择已有边缘服务器");
      } else if (machines) {
        const chosen = machines.find((m) => m.id === draft.existing_machine_id);
        if (chosen) {
          if (
            draft.template === "public_nginx_stream_sni" &&
            (chosen.network_mode !== "public" ||
              chosen.edge_443_mode !== "nginx_stream_sni")
          ) {
            errors.push(
              "所选已有边缘服务器需为 public + nginx_stream_sni 模式",
            );
          } else if (
            draft.template === "public_singbox_direct" &&
            (chosen.network_mode !== "public" ||
              chosen.edge_443_mode !== "singbox_direct")
          ) {
            errors.push("所选已有边缘服务器需为 public + singbox_direct 模式");
          } else if (
            draft.template === "nat_reverse_landing" &&
            chosen.network_mode !== "nat_reverse"
          ) {
            errors.push("所选已有边缘服务器需为 nat_reverse 模式");
          }
        }
      }
    } else {
      if (!draft.machine_name.trim()) {
        errors.push("请输入新边缘服务器名称");
      }
      if (
        draft.template !== "nat_reverse_landing" &&
        !draft.machine_public_ip.trim()
      ) {
        errors.push("公网模板请填写新边缘服务器的公网 IP 或主机地址");
      }
    }

    if (draft.template === "nat_reverse_landing") {
      if (!draft.entry_machine_id.trim()) {
        errors.push("请选择公网入口边缘服务器 (entry_machine_id)");
      } else if (
        draft.machine_mode === "existing" &&
        draft.entry_machine_id.trim() === draft.existing_machine_id.trim()
      ) {
        errors.push("公网入口边缘服务器不能与 NAT 目标边缘服务器为同一台节点");
      }
      if (!isValidPort(draft.entry_local_port)) {
        errors.push("入口本地转发端口必须在 1–65535 之间");
      }
      const endpointErr = validateTunnelEndpointOnly(
        draft.tunnel_transport,
        draft.entry_listen_endpoint,
      );
      if (endpointErr) {
        errors.push(endpointErr);
      }
    }

    return errors;
  }

  if (step === 3) {
    const cleanDomain = draft.domain.trim().replace(/\.+$/, "").toLowerCase();
    const certDomains = resolveWizardDraftCertDomains(draft, certs);

    if (cleanDomain && !isValidHostnameFormat(cleanDomain)) {
      errors.push("具体域名格式无效（不可包含通配符或 IP 地址）");
    }

    if (draft.dns_enabled) {
      if (!draft.dns_access_id.trim()) {
        errors.push("开启 DNS 自动解析后请选择 DNS 服务商凭据");
      }
      const fqdn =
        draft.dns_fqdn.trim().replace(/\.+$/, "").toLowerCase() || cleanDomain;
      if (!fqdn || !isValidHostnameFormat(fqdn)) {
        errors.push("开启 DNS 自动解析后请填写有效的解析域名 (FQDN)");
      }
      const existingMachineIP =
        draft.machine_mode === "existing" && machines
          ? machines.find((m) => m.id === draft.existing_machine_id)?.public_ip ??
            ""
          : "";
      const dnsValue =
        draft.dns_value.trim() ||
        draft.machine_public_ip.trim() ||
        existingMachineIP.trim();
      if (!dnsValue) {
        errors.push("开启 DNS 自动解析后请填写解析目标 IP（或填写边缘服务器公网 IP）");
      }
    }

    if (draft.cert_mode === "existing" && !draft.certificate_id.trim()) {
      errors.push("请选择已有 SSL 证书");
    } else if (draft.cert_mode === "issue_new") {
      if (draft.cert_acme_provider === "manual") {
        if (!draft.cert_pem.trim() || !draft.key_pem.trim()) {
          errors.push("手动上传证书需要填写 Cert PEM 与 Key PEM");
        }
      } else {
        if (certDomains.length === 0) {
          errors.push("申请新证书时请至少填写一个域名 SAN");
        }
        if (
          draft.cert_acme_provider !== "self_signed" &&
          draft.cert_issue_now &&
          !draft.cert_access_id.trim()
        ) {
          errors.push("立即签发 ACME 证书需要选择 DNS 验证凭据");
        }
      }
    }

    if (draft.template === "public_nginx_stream_sni") {
      if (!cleanDomain) {
        errors.push("Nginx + SNI 模板必须填写具体域名");
      }
      if (draft.cert_mode === "none") {
        errors.push("Nginx + SNI 模板必须绑定或签发 SSL 证书");
      } else if (cleanDomain) {
        const certCheck = validateWizardDomainAgainstCert(
          cleanDomain,
          certDomains,
        );
        if (!certCheck.valid && certCheck.reason) {
          errors.push(certCheck.reason);
        }
      }
      if (
        !draft.vless_ws_enabled &&
        !draft.vless_reality_enabled &&
        !draft.hysteria2_enabled
      ) {
        errors.push("请至少启用一个代理协议入站");
      }
      if (!isValidPort(draft.http_port) || draft.http_port === 443) {
        errors.push("Nginx 内部 HTTP 回落端口必须在 1–65535 之间且不能为 443");
      }
      if (draft.vless_ws_enabled) {
        if (!isValidPort(draft.vless_ws_port)) {
          errors.push("VLESS-WS 监听端口必须在 1–65535 之间");
        } else if (draft.vless_ws_port === draft.http_port) {
          errors.push("VLESS-WS 监听端口不能与 Nginx HTTP 端口相同");
        }
        if (!draft.vless_ws_path.trim().startsWith("/")) {
          errors.push("VLESS-WS 路径必须以 / 开头");
        }
      }
      if (draft.vless_reality_enabled) {
        if (!isValidPort(draft.vless_reality_port)) {
          errors.push("VLESS-Reality 监听端口必须在 1–65535 之间");
        } else if (draft.vless_reality_port === draft.http_port) {
          errors.push("VLESS-Reality 监听端口不能与 Nginx HTTP 端口相同");
        }
        if (
          cleanDomain &&
          draft.vless_reality_server_name.trim().toLowerCase() === cleanDomain
        ) {
          errors.push("SNI 分流模式下 VLESS-Reality 伪装域名不能与站点域名相同");
        }
      }
      if (draft.hysteria2_enabled) {
        if (!isValidPort(draft.hysteria2_port)) {
          errors.push("Hysteria2 监听端口必须在 1–65535 之间");
        } else if (draft.hysteria2_port === draft.http_port) {
          errors.push("Hysteria2 监听端口不能与 Nginx HTTP 端口相同");
        }
      }
      if (
        draft.vless_ws_enabled &&
        draft.vless_reality_enabled &&
        isValidPort(draft.vless_ws_port) &&
        draft.vless_ws_port === draft.vless_reality_port
      ) {
        errors.push("VLESS-WS 与 VLESS-Reality 监听端口不能相同");
      }
      if (
        draft.vless_ws_enabled &&
        draft.hysteria2_enabled &&
        isValidPort(draft.vless_ws_port) &&
        draft.vless_ws_port === draft.hysteria2_port
      ) {
        errors.push("VLESS-WS 与 Hysteria2 监听端口不能相同");
      }
      if (
        draft.vless_reality_enabled &&
        draft.hysteria2_enabled &&
        isValidPort(draft.vless_reality_port) &&
        draft.vless_reality_port === draft.hysteria2_port
      ) {
        errors.push("VLESS-Reality 与 Hysteria2 监听端口不能相同");
      }
    } else if (draft.template === "public_singbox_direct") {
      if (
        !draft.vless_reality_enabled &&
        !draft.hysteria2_enabled &&
        !draft.vless_ws_enabled
      ) {
        errors.push("请至少启用一个代理协议入站");
      }
      if (draft.vless_reality_enabled && !isValidPort(draft.vless_reality_port)) {
        errors.push("VLESS-Reality 监听端口必须在 1–65535 之间");
      }
      if (draft.hysteria2_enabled) {
        if (!isValidPort(draft.hysteria2_port)) {
          errors.push("Hysteria2 监听端口必须在 1–65535 之间");
        }
        if (!cleanDomain || draft.cert_mode === "none") {
          errors.push("启用 Hysteria2 需要填写具体域名并绑定证书");
        } else {
          const certCheck = validateWizardDomainAgainstCert(
            cleanDomain,
            certDomains,
          );
          if (!certCheck.valid && certCheck.reason) {
            errors.push(certCheck.reason);
          }
        }
      }
      if (draft.vless_ws_enabled) {
        if (!isValidPort(draft.vless_ws_port)) {
          errors.push("VLESS-WS 监听端口必须在 1–65535 之间");
        }
        if (!draft.vless_ws_path.trim().startsWith("/")) {
          errors.push("VLESS-WS 路径必须以 / 开头");
        }
        if (draft.vless_ws_tls_mode === "acme_cert") {
          if (!cleanDomain || draft.cert_mode === "none") {
            errors.push("VLESS-WS 开启 ACME TLS 需要填写具体域名并绑定证书");
          } else {
            const certCheck = validateWizardDomainAgainstCert(
              cleanDomain,
              certDomains,
            );
            if (!certCheck.valid && certCheck.reason) {
              errors.push(certCheck.reason);
            }
          }
        }
      }
      if (
        draft.vless_reality_enabled &&
        draft.vless_ws_enabled &&
        isValidPort(draft.vless_reality_port) &&
        draft.vless_reality_port === draft.vless_ws_port
      ) {
        errors.push("VLESS-Reality 与 VLESS-WS 监听端口不能相同");
      }
      if (
        draft.vless_reality_enabled &&
        draft.hysteria2_enabled &&
        isValidPort(draft.vless_reality_port) &&
        draft.vless_reality_port === draft.hysteria2_port
      ) {
        errors.push("VLESS-Reality 与 Hysteria2 监听端口不能相同");
      }
      if (
        draft.vless_ws_enabled &&
        draft.hysteria2_enabled &&
        isValidPort(draft.vless_ws_port) &&
        draft.vless_ws_port === draft.hysteria2_port
      ) {
        errors.push("VLESS-WS 与 Hysteria2 监听端口不能相同");
      }
    } else if (draft.template === "nat_reverse_landing") {
      if (!isValidPort(draft.landing_port)) {
        errors.push("落地入站端口必须在 1–65535 之间");
      }
      if (
        draft.landing_tls_mode === "reality" &&
        draft.landing_protocol !== "vless"
      ) {
        errors.push("Reality TLS 仅支持 VLESS 协议");
      }
      if (
        draft.landing_transport === "ws" &&
        !draft.landing_ws_path.trim().startsWith("/")
      ) {
        errors.push("落地入站 WS 路径必须以 / 开头");
      }
      if (draft.landing_tls_mode === "acme_cert") {
        const sniHost =
          draft.landing_server_name.trim().replace(/\.+$/, "").toLowerCase() ||
          cleanDomain;
        if (!sniHost || draft.cert_mode === "none") {
          errors.push("落地入站启用证书 TLS 需要填写域名并绑定证书");
        } else {
          const certCheck = validateWizardDomainAgainstCert(
            sniHost,
            certDomains,
          );
          if (!certCheck.valid && certCheck.reason) {
            errors.push(certCheck.reason);
          }
        }
      }
      if (!isValidPort(draft.entry_forward_public_port)) {
        errors.push("公网入口转发端口必须在 1–65535 之间");
      }
      if (draft.entry_forward_mode === "stream_sni") {
        const fwdSNI =
          draft.entry_forward_sni.trim() ||
          draft.landing_server_name.trim() ||
          cleanDomain;
        if (!fwdSNI || !isValidHostnameFormat(fwdSNI)) {
          errors.push("SNI 分流转发模式需要填写有效的公网 SNI 域名");
        }
      } else if (
        draft.entry_forward_mode === "direct_port" &&
        draft.entry_forward_public_port === draft.entry_local_port
      ) {
        errors.push("入口公网端口不能与隧道本地转发端口相同");
      } else if (
        draft.entry_forward_mode === "outbound_route" &&
        draft.entry_forward_route_match_json.trim()
      ) {
        try {
          const parsed: unknown = JSON.parse(
            draft.entry_forward_route_match_json,
          );
          if (
            typeof parsed !== "object" ||
            parsed === null ||
            Array.isArray(parsed)
          ) {
            errors.push(
              "出站路由匹配规则 (route_match_json) 必须是有效的 JSON 对象",
            );
          }
        } catch {
          errors.push("出站路由匹配规则 (route_match_json) 不是有效的 JSON 格式");
        }
      }
    }

    if (!Number.isFinite(draft.rate) || draft.rate <= 0) {
      errors.push("流量倍率必须大于 0");
    }

    return errors;
  }

  // Step 4: aggregate steps 1–3
  return [
    ...validateWizardStep(1, draft, certs, machines),
    ...validateWizardStep(2, draft, certs, machines),
    ...validateWizardStep(3, draft, certs, machines),
  ];
}

export function buildWizardRequestPayload(
  draft: WizardDraftState,
  serverOrigin?: string,
): WizardRequest {
  const cleanDomain = draft.domain.trim().replace(/\.+$/, "").toLowerCase();
  const tags = parseDomainList(draft.tags_raw);

  const payload: WizardRequest = {
    template: draft.template,
    rate: Number.isFinite(draft.rate) && draft.rate > 0 ? draft.rate : 1,
    ...(draft.node_prefix.trim() ? { node_prefix: draft.node_prefix.trim() } : {}),
    ...(tags.length > 0 ? { tags } : {}),
    ...(draft.group_ids.length > 0 ? { group_ids: [...draft.group_ids] } : {}),
    ...(serverOrigin?.trim() ? { server_origin: serverOrigin.trim() } : {}),
  };

  if (draft.machine_mode === "existing") {
    payload.machine_id = draft.existing_machine_id.trim();
  } else {
    payload.machine = {
      name: draft.machine_name.trim(),
      region: draft.machine_region.trim() || undefined,
      public_ip: draft.machine_public_ip.trim() || undefined,
      dns_mode: draft.dns_mode,
      dns_settings_json:
        draft.dns_mode === "unbound_local"
          ? buildDNSSettingsJSON(draft.dns_settings)
          : "{}",
      ops_ssh_enabled: draft.ops_ssh_enabled,
    };
  }

  if (cleanDomain) {
    payload.domain = cleanDomain;
  }

  if (draft.dns_enabled) {
    const fqdn =
      draft.dns_fqdn.trim().replace(/\.+$/, "").toLowerCase() || cleanDomain;
    payload.dns = {
      enabled: true,
      access_id: draft.dns_access_id.trim(),
      fqdn: fqdn || undefined,
      record_type: draft.dns_record_type,
      value:
        draft.dns_value.trim() || draft.machine_public_ip.trim() || undefined,
    };
  }

  if (draft.cert_mode === "existing" && draft.certificate_id.trim()) {
    payload.certificate_id = draft.certificate_id.trim();
  } else if (draft.cert_mode === "issue_new") {
    const parsedDomains = parseDomainList(draft.cert_domains_raw)
      .map((d) => d.trim().replace(/\.+$/, "").toLowerCase())
      .filter(Boolean);
    const certDomains =
      parsedDomains.length > 0
        ? parsedDomains
        : cleanDomain
          ? [cleanDomain]
          : [];
    payload.cert = {
      acme_provider: draft.cert_acme_provider,
      challenge_type: "dns-01",
      access_id: draft.cert_access_id.trim() || null,
      domains: certDomains,
      auto_renew: draft.cert_auto_renew,
      issue_now: draft.cert_issue_now,
      ...(draft.cert_acme_provider === "manual"
        ? {
            cert_pem: draft.cert_pem.trim(),
            key_pem: draft.key_pem.trim(),
          }
        : {}),
    };
  }

  if (draft.template === "public_nginx_stream_sni") {
    payload.protocols = {
      decoy_url: draft.decoy_url.trim() || undefined,
      http_port: draft.http_port,
      vless_ws: {
        enabled: draft.vless_ws_enabled,
        tag: draft.vless_ws_tag.trim() || "vless-ws",
        listen_port: draft.vless_ws_port,
        ws_path: draft.vless_ws_path.trim() || "/ws",
      },
      vless_reality: {
        enabled: draft.vless_reality_enabled,
        tag: draft.vless_reality_tag.trim() || "vless-reality",
        listen_port: draft.vless_reality_port,
        server_name: draft.vless_reality_server_name.trim() || "www.apple.com",
        handshake_server:
          draft.vless_reality_handshake_server.trim() ||
          draft.vless_reality_server_name.trim() ||
          "www.apple.com",
        handshake_port: draft.vless_reality_handshake_port || 443,
        fingerprint: draft.vless_reality_fingerprint.trim() || "chrome",
      },
      hysteria2: {
        enabled: draft.hysteria2_enabled,
        tag: draft.hysteria2_tag.trim() || "hy2",
        listen_port: draft.hysteria2_port,
        obfs_password: draft.hysteria2_obfs_password.trim() || undefined,
        port_hopping: draft.hysteria2_port_hopping.trim() || undefined,
        hop_interval: draft.hysteria2_hop_interval || undefined,
        up_mbps: draft.hysteria2_up_mbps || undefined,
        down_mbps: draft.hysteria2_down_mbps || undefined,
      },
    };
  } else if (draft.template === "public_singbox_direct") {
    payload.protocols = {
      vless_reality: {
        enabled: draft.vless_reality_enabled,
        tag: draft.vless_reality_tag.trim() || "vless-reality",
        listen_port: draft.vless_reality_port,
        server_name: draft.vless_reality_server_name.trim() || "www.apple.com",
        handshake_server:
          draft.vless_reality_handshake_server.trim() ||
          draft.vless_reality_server_name.trim() ||
          "www.apple.com",
        handshake_port: draft.vless_reality_handshake_port || 443,
        fingerprint: draft.vless_reality_fingerprint.trim() || "chrome",
      },
      vless_ws: {
        enabled: draft.vless_ws_enabled,
        tag: draft.vless_ws_tag.trim() || "vless-ws",
        listen_port: draft.vless_ws_port,
        ws_path: draft.vless_ws_path.trim() || "/ws",
        tls_mode: draft.vless_ws_tls_mode,
      },
      hysteria2: {
        enabled: draft.hysteria2_enabled,
        tag: draft.hysteria2_tag.trim() || "hy2",
        listen_port: draft.hysteria2_port,
        obfs_password: draft.hysteria2_obfs_password.trim() || undefined,
        port_hopping: draft.hysteria2_port_hopping.trim() || undefined,
        hop_interval: draft.hysteria2_hop_interval || undefined,
        up_mbps: draft.hysteria2_up_mbps || undefined,
        down_mbps: draft.hysteria2_down_mbps || undefined,
      },
    };
  } else if (draft.template === "nat_reverse_landing") {
    payload.entry_machine_id = draft.entry_machine_id.trim();
    payload.landing_inbound = {
      tag: draft.landing_tag.trim() || "nat-landing",
      protocol: draft.landing_protocol,
      listen_port: draft.landing_port,
      tls_mode: draft.landing_tls_mode,
      transport: draft.landing_transport,
      ...(draft.landing_transport === "ws"
        ? { ws_path: draft.landing_ws_path.trim() || "/ws" }
        : {}),
      ...(draft.landing_tls_mode === "acme_cert"
        ? {
            server_name:
              draft.landing_server_name.trim() || cleanDomain || undefined,
          }
        : {}),
      ...(draft.landing_tls_mode === "reality"
        ? {
            server_name:
              draft.landing_server_name.trim() ||
              draft.landing_handshake_server.trim() ||
              "www.apple.com",
            handshake_server:
              draft.landing_handshake_server.trim() || "www.apple.com",
            handshake_port: draft.landing_handshake_port || 443,
          }
        : {}),
    };
    payload.tunnel = {
      name: draft.tunnel_name.trim() || undefined,
      transport: draft.tunnel_transport,
      entry_listen_endpoint: draft.entry_listen_endpoint.trim(),
      entry_local_port: draft.entry_local_port,
    };
    payload.entry_forward = {
      mode: draft.entry_forward_mode,
      public_port: draft.entry_forward_public_port,
      ...(draft.entry_forward_mode === "stream_sni"
        ? {
            sni:
              draft.entry_forward_sni.trim() ||
              draft.landing_server_name.trim() ||
              cleanDomain ||
              undefined,
            default_backend:
              draft.entry_forward_default_backend.trim() || undefined,
          }
        : {}),
      ...(draft.entry_forward_mode === "outbound_route"
        ? {
            outbound_tag: draft.entry_forward_outbound_tag.trim() || undefined,
            route_match_json:
              draft.entry_forward_route_match_json.trim() || undefined,
            route_priority: draft.entry_forward_route_priority || 100,
            entry_inbound_id:
              draft.entry_forward_inbound_id.trim() || undefined,
          }
        : {}),
    };
  }

  return payload;
}
