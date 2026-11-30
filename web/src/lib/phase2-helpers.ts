import type {
  DNSSettings,
  Inbound,
  Machine,
  ReverseTunnel,
  ReverseTunnelPayload,
  TunnelTransport,
} from "../types/api.ts";
import { isWildcardDomain, matchesCertDomain } from "./nginx-templates.ts";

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

export function buildReverseTunnelDefaults(params: {
  entryMachine?: Pick<Machine, "id" | "name" | "public_ip"> | null;
  targetMachine?: Pick<Machine, "id" | "name"> | null;
  targetInbound?: Pick<Inbound, "id" | "listen_port" | "tag"> | null;
  transport?: TunnelTransport;
  existingTunnels?: readonly Pick<
    ReverseTunnel,
    "entry_machine_id" | "entry_local_port"
  >[];
}): ReverseTunnelPayload {
  const entryMachineId = params.entryMachine?.id ?? "";
  const targetMachineId = params.targetMachine?.id ?? "";
  const transport: TunnelTransport = params.transport ?? "wireguard";

  const usedPorts = new Set<number>(
    (params.existingTunnels ?? [])
      .filter((t) => !entryMachineId || t.entry_machine_id === entryMachineId)
      .map((t) => t.entry_local_port),
  );
  let entryLocalPort = 18443;
  while (usedPorts.has(entryLocalPort) && entryLocalPort < 65535) {
    entryLocalPort += 1;
  }

  const host = formatHostForPort(params.entryMachine?.public_ip ?? "");
  const entryListenEndpoint =
    transport === "wss_yamux"
      ? `wss://${host}:8443/tunnel`
      : `${host}:51820`;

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
