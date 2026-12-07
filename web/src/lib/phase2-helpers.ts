import type {
  ACMEProviderType,
  CertificateView,
  DNSMode,
  DNSSettings,
  Edge443Mode,
  Inbound,
  InboundProtocol,
  Machine,
  NetTuneProfile,
  NetworkMode,
  NginxConfig,
  Outbound,
  ReverseTunnel,
  ReverseTunnelPayload,
  RouteRule,
  TLSMode,
  TunnelCongestionControl,
  TunnelObfsType,
  TunnelProtocolMode,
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
import { canonicalizeIPOrCIDR } from "./phase3-helpers.ts";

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

export const EDGE_ALLOW_OPS_SSH_COMMAND =
  "sudo sed -i '/^ALLOW_OPS_SSH=/d' /etc/edgelink-agent/agent.env && echo 'ALLOW_OPS_SSH=true' | sudo tee -a /etc/edgelink-agent/agent.env && sudo systemctl restart edgelink-agent";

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

function isIPLiteral(host: string): boolean {
  const h = host.trim().replace(/^\[|\]$/g, "");
  if (!h) {
    return false;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    return true;
  }
  return h.includes(":");
}

const UNSAFE_TUNNEL_STR_RE = /[\u0000-\u001F\u007F\s;{}'"\\`#$]/;
const VALID_TLS_FINGERPRINTS = new Set([
  "",
  "chrome",
  "firefox",
  "safari",
  "ios",
  "android",
  "edge",
  "randomized",
]);
const VALID_TUNNEL_PROTOCOLS = new Set<TunnelProtocolMode>([
  "auto",
  "tcp",
  "udp",
  "tcp_udp",
]);
const VALID_TUNNEL_CONGESTION_CONTROLS = new Set<TunnelCongestionControl>([
  "bbr",
  "brutal",
  "reno",
]);
const VALID_TUNNEL_OBFS_TYPES = new Set<TunnelObfsType>(["", "salamander"]);
const MAX_TUNNEL_BANDWIDTH_MBPS = 10000;

function extractEndpointPortWithSchemes(
  endpoint: string | undefined,
  allowedSchemes: readonly string[],
): number | null {
  const raw = endpoint?.trim() ?? "";
  if (!raw) {
    return null;
  }
  let hostPort = raw;
  if (raw.includes("://")) {
    const idx = raw.indexOf("://");
    const scheme = raw.slice(0, idx).toLowerCase();
    if (!allowedSchemes.includes(scheme)) {
      return null;
    }
    hostPort = raw.slice(idx + 3);
    const pathIdx = hostPort.search(/[/?#]/);
    if (pathIdx >= 0) {
      hostPort = hostPort.slice(0, pathIdx);
    }
  }
  const match = hostPort.match(/^(?:\[[^\]]+\]|[^:/?#]+):(\d+)$/);
  if (!match) {
    return null;
  }
  const port = Number(match[1]);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

function extractWireGuardEndpointPort(endpoint?: string): number | null {
  return extractEndpointPortWithSchemes(endpoint, ["wg", "udp"]);
}

function extractQuicEndpointPort(endpoint?: string): number | null {
  return extractEndpointPortWithSchemes(endpoint, ["quic"]);
}

export function extractTunnelPublicUDPPort(
  transport: TunnelTransport | string | undefined,
  endpoint?: string,
  bindAddr?: string,
): number | null {
  if (transport === "quic_mux") {
    return (
      extractEndpointPortWithSchemes(bindAddr, ["quic", "udp"]) ??
      extractQuicEndpointPort(endpoint)
    );
  }
  if (transport === "wireguard") {
    return extractWireGuardEndpointPort(endpoint);
  }
  return null;
}

function extractLoopbackBindPort(bindAddr?: string): number | null {
  const raw = bindAddr?.trim() ?? "";
  if (!raw) {
    return null;
  }
  let hostPort = raw;
  if (raw.includes("://")) {
    const idx = raw.indexOf("://");
    const scheme = raw.slice(0, idx).toLowerCase();
    if (scheme !== "http" && scheme !== "ws") {
      return null;
    }
    hostPort = raw.slice(idx + 3);
  }
  const match = hostPort.match(/^(\[[^\]]+\]|[^:/?#]+):(\d+)$/);
  if (!match) {
    return null;
  }
  const host = match[1].replace(/^\[|\]$/g, "").trim().toLowerCase();
  const port = Number(match[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  if (host === "127.0.0.1" || host === "localhost" || host === "::1") {
    return port;
  }
  return null;
}

export function isLoopbackTunnelBindAddr(bindAddr?: string): boolean {
  return extractLoopbackBindPort(bindAddr) !== null;
}

export function reverseTunnelBindAddrAfterTransportChange(
  entryBindAddr: string,
  currentTransport: TunnelTransport,
  nextTransport: TunnelTransport,
): string {
  return currentTransport === nextTransport ? entryBindAddr : "";
}

export function reverseTunnelBindUpdate(entryBindAddr: string): Pick<ReverseTunnelPayload, "entry_bind_addr"> {
  return { entry_bind_addr: entryBindAddr.trim() };
}

export function keepReverseTunnelBindAddr(
  edited: boolean,
  currentTransport: TunnelTransport,
  nextTransport: TunnelTransport,
  behindNginx443: boolean,
  suggestedBindAddr?: string,
): boolean {
  return edited && currentTransport === nextTransport &&
    (!behindNginx443 || Boolean(suggestedBindAddr));
}

export function generateTunnelWsPath(): string {
  const bytes = new Uint8Array(8);
  if (typeof globalThis.crypto !== "undefined" && typeof globalThis.crypto.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `/el-tun-${hex}`;
}

export function listEntryNginxHttpsDomains(
  entryMachineId: string,
  nginxConfigs?: readonly Pick<
    NginxConfig,
    "id" | "machine_id" | "kind" | "domains" | "listen_ports" | "enabled"
  >[],
): string[] {
  if (!nginxConfigs || nginxConfigs.length === 0) {
    return [];
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const cfg of nginxConfigs) {
    if (cfg.enabled === false) {
      continue;
    }
    if (entryMachineId && cfg.machine_id !== entryMachineId) {
      continue;
    }
    if (cfg.kind !== "http_site") {
      continue;
    }
    if (
      Array.isArray(cfg.listen_ports) &&
      cfg.listen_ports.length > 0 &&
      !cfg.listen_ports.includes(443)
    ) {
      continue;
    }
    for (const rawDomain of cfg.domains ?? []) {
      const clean = rawDomain.trim().replace(/\.+$/, "").toLowerCase();
      if (!clean || clean.includes("*")) {
        continue;
      }
      if (!seen.has(clean)) {
        seen.add(clean);
        out.push(clean);
      }
    }
  }
  return out;
}

export interface PortRange {
  start: number;
  end: number;
}

type Hysteria2InboundLike = Pick<
  Inbound,
  "machine_id" | "listen_port"
> &
  Partial<Pick<Inbound, "protocol" | "tag" | "settings_json" | "enabled">>;

type TunnelEntryCertLike = Pick<CertificateView, "id" | "domains" | "status"> &
  Partial<Pick<CertificateView, "days_remaining" | "not_after">>;

export function parsePortHoppingRanges(spec: string): PortRange[] {
  if (!spec) {
    return [];
  }
  // Go's strings.TrimSpace also recognizes U+0085, which JavaScript's \s omits.
  const normalized = spec.replace(/[\s\u0085]*([-:])[\s\u0085]*/g, "$1");
  const tokens = normalized.split(/[\s\u0085,;，；]+/);
  const ranges: PortRange[] = [];
  for (const token of tokens) {
    const rangeMatch = token.match(/^(\+?\d+)(?:[-:](\+?\d+))?$/);
    if (!rangeMatch) {
      continue;
    }
    const start = Number(rangeMatch[1]);
    const end = Number(rangeMatch[2] ?? rangeMatch[1]);
    if (isValidPort(start) && isValidPort(end) && start <= end) {
      ranges.push({ start, end });
    }
  }
  return ranges;
}

export function listMachineHysteria2UDPRanges(
  machineId: string,
  inbounds?: readonly Hysteria2InboundLike[],
): Array<{ inboundTag: string; rangeText: string; range: PortRange }> {
  if (!inbounds || inbounds.length === 0) {
    return [];
  }
  const results: Array<{
    inboundTag: string;
    rangeText: string;
    range: PortRange;
  }> = [];
  for (const inb of inbounds) {
    if (inb.enabled === false) {
      continue;
    }
    if (machineId && inb.machine_id !== machineId) {
      continue;
    }
    if (String(inb.protocol || "").trim().toLowerCase() !== "hysteria2") {
      continue;
    }
    const inboundTag = (inb.tag ?? "").trim() || "hysteria2";
    if (
      Number.isInteger(inb.listen_port) &&
      inb.listen_port >= 1 &&
      inb.listen_port <= 65535
    ) {
      results.push({
        inboundTag,
        rangeText: String(inb.listen_port),
        range: { start: inb.listen_port, end: inb.listen_port },
      });
    }
    const settings = parseJsonObjectSafe(inb.settings_json);
    if (!settings) {
      continue;
    }
    for (const key of ["port_hopping", "ports", "mport"] as const) {
      const val = settings[key];
      let raw = "";
      if (typeof val === "string") {
        raw = val;
      } else if (Array.isArray(val)) {
        raw = val
          .filter(
            (v): v is string | number =>
              typeof v === "string" || typeof v === "number",
          )
          .map(String)
          .join(",");
      }
      if (!raw.trim()) {
        continue;
      }
      for (const r of parsePortHoppingRanges(raw)) {
        results.push({
          inboundTag,
          rangeText: r.start === r.end ? String(r.start) : `${r.start}-${r.end}`,
          range: r,
        });
      }
    }
  }
  return results;
}

export function findTunnelPortHoppingConflict(
  port: number,
  machineId: string,
  inbounds?: readonly Hysteria2InboundLike[],
): { inboundTag: string; rangeText: string } | null {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  const ranges = listMachineHysteria2UDPRanges(machineId, inbounds);
  for (const item of ranges) {
    if (port >= item.range.start && port <= item.range.end) {
      return { inboundTag: item.inboundTag, rangeText: item.rangeText };
    }
  }
  return null;
}

function normalizeCandidateDomain(raw?: string | null): string {
  const clean = (raw ?? "").trim().replace(/\.+$/, "").toLowerCase();
  if (!clean || clean.includes("*") || isIPLiteral(clean)) {
    return "";
  }
  return clean;
}

function isUsableTunnelCertificate(cert: TunnelEntryCertLike): boolean {
  const status = (cert.status ?? "").trim().toLowerCase();
  if (
    status === "error" ||
    status === "pending" ||
    status === "revoked" ||
    status === "expired"
  ) {
    return false;
  }
  if (typeof cert.days_remaining === "number" && cert.days_remaining <= 0) {
    return false;
  }
  if (cert.days_remaining == null && cert.not_after) {
    const expiresAt = Date.parse(cert.not_after);
    if (Number.isFinite(expiresAt) && expiresAt <= Date.now()) {
      return false;
    }
  }
  return (
    status === "valid" ||
    status === "issued" ||
    (typeof cert.days_remaining === "number" && cert.days_remaining > 0)
  );
}

export function pickMatchingCertificateForTunnelEntry(params: {
  entryMachine?: Pick<Machine, "id" | "public_ip"> | null;
  entryNginxSites?: readonly Pick<
    NginxConfig,
    "id" | "machine_id" | "kind" | "domains" | "listen_ports" | "enabled"
  >[];
  certificates?: readonly TunnelEntryCertLike[];
  endpointHost?: string;
}): { certificateId: string; matchedDomain: string } | null {
  const usableCerts = (params.certificates ?? []).filter((c) =>
    isUsableTunnelCertificate(c),
  );
  if (usableCerts.length === 0) {
    return null;
  }

  const entryMachineId = params.entryMachine?.id ?? "";
  const candidateHosts: string[] = [];
  const seenHosts = new Set<string>();
  const pushHost = (raw?: string | null) => {
    const clean = normalizeCandidateDomain(raw);
    if (clean && !seenHosts.has(clean)) {
      seenHosts.add(clean);
      candidateHosts.push(clean);
    }
  };

  pushHost(params.endpointHost);
  pushHost(params.entryMachine?.public_ip);
  for (const domain of listEntryNginxHttpsDomains(
    entryMachineId,
    params.entryNginxSites,
  )) {
    pushHost(domain);
  }
  for (const cfg of params.entryNginxSites ?? []) {
    if (cfg.enabled === false) {
      continue;
    }
    if (entryMachineId && cfg.machine_id !== entryMachineId) {
      continue;
    }
    if (cfg.kind !== "http_site" && cfg.kind !== "stream_sni") {
      continue;
    }
    for (const rawDomain of cfg.domains ?? []) {
      pushHost(rawDomain);
    }
  }

  if (candidateHosts.length === 0) {
    return null;
  }

  // Pass 1: exact SAN match takes priority over wildcard SANs.
  for (const host of candidateHosts) {
    for (const cert of usableCerts) {
      const hasExact = (cert.domains ?? []).some((rawPattern) => {
        const pat = rawPattern.trim().replace(/\.+$/, "").toLowerCase();
        return Boolean(pat) && !isWildcardDomain(pat) && pat === host;
      });
      if (hasExact) {
        return { certificateId: cert.id, matchedDomain: host };
      }
    }
  }

  // Pass 2: RFC 6125 single-level wildcard match, preserving concrete subdomain.
  for (const host of candidateHosts) {
    for (const cert of usableCerts) {
      const hasWildcardMatch = (cert.domains ?? []).some((rawPattern) =>
        matchesCertDomain(host, rawPattern),
      );
      if (hasWildcardMatch) {
        return { certificateId: cert.id, matchedDomain: host };
      }
    }
  }

  return null;
}

function pickFreeUDPPort(
  preferredStart: number,
  occupiedPorts: ReadonlySet<number>,
  blockedRanges: readonly PortRange[],
): number {
  const sortedRanges = [...blockedRanges].sort(
    (a, b) => a.start - b.start || a.end - b.end,
  );
  const findFrom = (start: number, limit: number): number | null => {
    let port = start;
    let rangeIdx = 0;
    while (port <= limit) {
      while (
        rangeIdx < sortedRanges.length &&
        sortedRanges[rangeIdx].end < port
      ) {
        rangeIdx += 1;
      }
      if (
        rangeIdx < sortedRanges.length &&
        port >= sortedRanges[rangeIdx].start &&
        port <= sortedRanges[rangeIdx].end
      ) {
        port = sortedRanges[rangeIdx].end + 1;
        continue;
      }
      if (!occupiedPorts.has(port)) {
        return port;
      }
      port += 1;
    }
    return null;
  };
  return (
    findFrom(preferredStart, 65535) ??
    findFrom(1024, preferredStart - 1) ??
    preferredStart
  );
}

export type BuiltReverseTunnelDefaults = ReverseTunnelPayload & {
  entry_local_port: number;
  target_inbound_id: string;
};

export const DEFAULT_REVERSE_TUNNEL_TRANSPORT: TunnelTransport = "quic_mux";

function quicHostMayOverlapIPv4Loopback(host: string): boolean {
  const ip = canonicalizeIPOrCIDR(host.replace(/^\[|\]$/g, "").replace(/\.$/, ""))
    ?.replace(/^::ffff:/, "");
  // Like the Center Node, assume hostnames and wildcard addresses can overlap.
  return ip === undefined || ip === "0.0.0.0" || ip === "::" || ip === "127.0.0.1";
}

export function buildReverseTunnelDefaults(params: {
  entryMachine?: Pick<Machine, "id" | "name" | "public_ip"> | null;
  targetMachine?: Pick<Machine, "id" | "name"> | null;
  targetInbound?: Pick<Inbound, "id" | "listen_port" | "tag"> | null;
  transport?: TunnelTransport;
  entryNginxSites?: readonly Pick<
    NginxConfig,
    "id" | "machine_id" | "kind" | "domains" | "listen_ports" | "enabled"
  >[];
  entrySiteDomain?: string;
  behindNginx443?: boolean;
  entryInbounds?: readonly (Hysteria2InboundLike & Partial<Pick<Inbound, "id">>)[];
  certificates?: readonly TunnelEntryCertLike[];
  existingTunnels?: readonly (Pick<
    ReverseTunnel,
    "entry_machine_id" | "entry_local_port"
  > &
    Partial<
      Pick<
        ReverseTunnel,
        | "transport"
        | "entry_listen_endpoint"
        | "entry_bind_addr"
        | "enabled"
        | "protocols"
        | "target_inbound_id"
      >
    >)[];
}): BuiltReverseTunnelDefaults {
  const entryMachineId = params.entryMachine?.id ?? "";
  const targetMachineId = params.targetMachine?.id ?? "";
  const transport = params.transport ?? DEFAULT_REVERSE_TUNNEL_TRANSPORT;

  const entryTunnels = (params.existingTunnels ?? []).filter(
    (t) => !entryMachineId || t.entry_machine_id === entryMachineId,
  );

  const usedPorts = new Set<number>([
    V2RAY_API_RESERVED_PORT,
    ...entryTunnels.map((t) => t.entry_local_port),
    ...(params.entryInbounds ?? [])
      .filter((i) => !entryMachineId || i.machine_id === entryMachineId)
      .map((i) => i.listen_port)
      .filter((p) => Number.isInteger(p) && p > 0),
  ]);
  let entryLocalPort = 18443;
  while (usedPorts.has(entryLocalPort) && entryLocalPort < 65535) {
    entryLocalPort += 1;
  }

  const usedWireGuardPorts = new Set<number>();
  const usedQuicPorts = new Set<number>();
  const usedLoopbackBindPorts = new Set<number>();
  for (const t of entryTunnels) {
    if (!t.transport || t.transport === "wireguard") {
      const wgPort = extractWireGuardEndpointPort(t.entry_listen_endpoint);
      if (wgPort !== null) {
        usedWireGuardPorts.add(wgPort);
      }
    }
    if (t.transport === "quic_mux") {
      const qPort =
        extractEndpointPortWithSchemes(t.entry_bind_addr, ["quic", "udp"]) ??
        extractQuicEndpointPort(t.entry_listen_endpoint);
      if (qPort !== null) {
        usedQuicPorts.add(qPort);
      }
    }
    const lbPort = extractLoopbackBindPort(t.entry_bind_addr);
    if (lbPort !== null) {
      usedLoopbackBindPorts.add(lbPort);
    }
  }

  const hy2Ranges = listMachineHysteria2UDPRanges(
    entryMachineId,
    params.entryInbounds,
  ).map((item) => item.range);
  const usedUDPPorts = new Set<number>([
    ...usedWireGuardPorts,
    ...usedQuicPorts,
  ]);
  const wireGuardPort = pickFreeUDPPort(51820, usedUDPPorts, hy2Ranges);

  let loopbackBindPort = 28443;
  while (
    (usedLoopbackBindPorts.has(loopbackBindPort) ||
      usedPorts.has(loopbackBindPort) ||
      loopbackBindPort === entryLocalPort) &&
    loopbackBindPort < 65535
  ) {
    loopbackBindPort += 1;
  }

  const host = formatHostForPort(params.entryMachine?.public_ip ?? "");
  const availableNginxDomains = listEntryNginxHttpsDomains(
    entryMachineId,
    params.entryNginxSites,
  );
  const selectedSiteDomain =
    params.entrySiteDomain?.trim() || availableNginxDomains[0] || "";
  const useNginxLoopback =
    transport === "wss_yamux" &&
    params.behindNginx443 !== false &&
    Boolean(selectedSiteDomain);

  let entryListenEndpoint = "";
  let entryBindAddr = "";
  let tlsFingerprint = "";
  let matchedCertId: string | undefined;

  if (transport === "wss_yamux") {
    tlsFingerprint = "chrome";
    if (useNginxLoopback) {
      entryListenEndpoint = `wss://${selectedSiteDomain}${generateTunnelWsPath()}`;
      entryBindAddr = `127.0.0.1:${loopbackBindPort}`;
    } else {
      const matchedCert = pickMatchingCertificateForTunnelEntry({
        entryMachine: params.entryMachine,
        entryNginxSites: params.entryNginxSites,
        certificates: params.certificates,
      });
      const effectiveHost = matchedCert
        ? formatHostForPort(matchedCert.matchedDomain)
        : host;
      entryListenEndpoint = `wss://${effectiveHost}:8443/tunnel`;
      if (matchedCert) {
        matchedCertId = matchedCert.certificateId;
      }
    }
  } else if (transport === "quic_mux") {
    const matchedCert = pickMatchingCertificateForTunnelEntry({
      entryMachine: params.entryMachine,
      entryNginxSites: params.entryNginxSites,
      certificates: params.certificates,
    });
    const effectiveHost = matchedCert
      ? formatHostForPort(matchedCert.matchedDomain)
      : host;
    if (quicHostMayOverlapIPv4Loopback(effectiveHost)) {
      for (const tunnel of entryTunnels) {
        if (
          tunnel.enabled === false ||
          (tunnel.transport !== "wss_yamux" && tunnel.transport !== "quic_mux")
        ) {
          continue;
        }
        const protocols = tunnel.protocols || "auto";
        const targetProtocol = protocols === "auto" && tunnel.target_inbound_id
          ? params.entryInbounds?.find((inbound) => inbound.id === tunnel.target_inbound_id)?.protocol
          : undefined;
        // Auto follows the target inbound. With no target metadata, reserve the port conservatively.
        const autoMayForwardUDP = protocols === "auto" &&
          (!targetProtocol || targetProtocol === "hysteria2" || targetProtocol === "shadowsocks");
        if (protocols === "udp" || protocols === "tcp_udp" || autoMayForwardUDP) {
          usedUDPPorts.add(tunnel.entry_local_port);
        }
      }
    }
    const quicPort = pickFreeUDPPort(29443, usedUDPPorts, hy2Ranges);
    entryListenEndpoint = `quic://${effectiveHost}:${quicPort}`;
    if (matchedCert) {
      matchedCertId = matchedCert.certificateId;
    }
  } else {
    entryListenEndpoint = `${host}:${wireGuardPort}`;
  }

  const entrySlug = (params.entryMachine?.name || "entry").trim();
  const targetSlug = (params.targetMachine?.name || "target").trim();

  return {
    name: `${entrySlug}-to-${targetSlug}`,
    entry_machine_id: entryMachineId,
    target_machine_id: targetMachineId,
    transport,
    entry_listen_endpoint: entryListenEndpoint,
    entry_bind_addr: entryBindAddr,
    entry_local_port: entryLocalPort,
    target_inbound_id: params.targetInbound?.id ?? "",
    ...(matchedCertId ? { certificate_id: matchedCertId } : {}),
    protocols: "auto",
    tls_fingerprint: tlsFingerprint,
    ...(transport === "quic_mux"
      ? {
          congestion_control: "bbr" as TunnelCongestionControl,
          up_mbps: 0,
          down_mbps: 0,
          obfs_type: "" as TunnelObfsType,
        }
      : {}),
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

function validateTunnelBindAddr(
  transport: TunnelTransport,
  bindAddr?: string,
): string | null {
  const raw = bindAddr?.trim() ?? "";
  if (!raw) {
    return null;
  }
  if (UNSAFE_TUNNEL_STR_RE.test(raw)) {
    return "入口监听绑定地址包含非法字符或空格";
  }
  let hostPort = raw;
  if (raw.includes("://")) {
    if (transport !== "wss_yamux") {
      return "仅 HTTPS/WSS 隧道的绑定地址支持 http:// 或 ws:// 前缀";
    }
    const idx = raw.indexOf("://");
    const scheme = raw.slice(0, idx).toLowerCase();
    if (scheme !== "http" && scheme !== "ws") {
      return "HTTPS/WSS 本地绑定地址仅支持 http:// 或 ws://";
    }
    hostPort = raw.slice(idx + 3);
  }
  if (!isValidHostPort(hostPort)) {
    return "入口绑定地址格式必须为 主机:端口（例如 127.0.0.1:28443）";
  }
  return null;
}

const RESERVED_OUTBOUND_TAGS = new Set(["direct", "block", "reject"]);
const V2RAY_API_RESERVED_PORT = 10085;

export function validateReverseTunnelDraftIssue(
  draft: Partial<ReverseTunnelPayload>,
  options?: {
    entryInbounds?: readonly Hysteria2InboundLike[];
    hasExistingObfsPassword?: boolean;
  },
): { message: string; field: string } | null {
  if (!draft.name?.trim()) {
    return { message: "请输入反向隧道名称", field: "name" };
  }
  if (!draft.entry_machine_id?.trim()) {
    return { message: "请选择公网入口", field: "entry_machine_id" };
  }
  if (!draft.target_machine_id?.trim()) {
    return { message: "请选择无公网主机", field: "target_machine_id" };
  }
  if (draft.entry_machine_id === draft.target_machine_id) {
    return { message: "公网入口与无公网主机不能为同一台边缘服务器", field: "entry_machine_id" };
  }

  const autoCreateTarget = draft.auto_create_target_inbound === true;
  if (autoCreateTarget) {
    if (draft.inner_protocol !== undefined) {
      if (
        draft.inner_protocol !== "vless" &&
        draft.inner_protocol !== "hysteria2" &&
        draft.inner_protocol !== "trojan"
      ) {
        return { message: "内层落地协议仅支持 vless、hysteria2 或 trojan", field: "" };
      }
    }
    if (draft.entry_local_port !== undefined) {
      const port = draft.entry_local_port;
      if (
        typeof port !== "number" ||
        !Number.isInteger(port) ||
        port < 0 ||
        port > 65535
      ) {
        return { message: "入口本地转发端口必须在 0–65535 之间（0 表示自动分配）", field: "entry_local_port" };
      }
    }
  } else {
    if (!draft.target_inbound_id?.trim()) {
      return { message: "请选择无公网主机上的入站配置", field: "target_inbound_id" };
    }

    const port = draft.entry_local_port;
    if (
      typeof port !== "number" ||
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535
    ) {
      return { message: "入口本地转发端口必须在 1–65535 之间", field: "entry_local_port" };
    }
  }

  if (draft.auto_create_entry_outbound === true && draft.entry_outbound_tag?.trim()) {
    if (RESERVED_OUTBOUND_TAGS.has(draft.entry_outbound_tag.trim().toLowerCase())) {
      return { message: "公网入口的出站名称不能使用保留名称 direct、block 或 reject", field: "entry_outbound_tag" };
    }
  }

  const transport = draft.transport;
  if (
    transport !== "wireguard" &&
    transport !== "wss_yamux" &&
    transport !== "quic_mux"
  ) {
    return { message: "传输协议仅支持 wss_yamux、quic_mux 或 wireguard", field: "" };
  }

  if (draft.protocols !== undefined && String(draft.protocols).trim() !== "") {
    if (!VALID_TUNNEL_PROTOCOLS.has(draft.protocols)) {
      return { message: "承载协议模式仅支持 auto、tcp、udp 或 tcp_udp", field: "protocols" };
    }
  }

  if (draft.tls_fingerprint !== undefined) {
    const fp = draft.tls_fingerprint.trim().toLowerCase();
    if (!VALID_TLS_FINGERPRINTS.has(fp)) {
      return { message: "TLS 指纹伪装仅支持 chrome、firefox、safari、ios、android、edge 或 randomized", field: "tls_fingerprint" };
    }
  }

  if (
    draft.congestion_control !== undefined &&
    (draft.congestion_control as string) !== ""
  ) {
    if (!VALID_TUNNEL_CONGESTION_CONTROLS.has(draft.congestion_control)) {
      return { message: "拥塞控制模式仅支持 bbr、brutal 或 reno", field: "congestion_control" };
    }
  }

  if (draft.up_mbps !== undefined) {
    if (
      typeof draft.up_mbps !== "number" ||
      !Number.isInteger(draft.up_mbps) ||
      draft.up_mbps < 0 ||
      draft.up_mbps > MAX_TUNNEL_BANDWIDTH_MBPS
    ) {
      return { message: "无公网主机上行带宽（up_mbps）必须为 0–10000 之间的整数（Mbps）", field: "up_mbps" };
    }
  }

  if (draft.down_mbps !== undefined) {
    if (
      typeof draft.down_mbps !== "number" ||
      !Number.isInteger(draft.down_mbps) ||
      draft.down_mbps < 0 ||
      draft.down_mbps > MAX_TUNNEL_BANDWIDTH_MBPS
    ) {
      return { message: "公网入口下行带宽（down_mbps）必须为 0–10000 之间的整数（Mbps）", field: "down_mbps" };
    }
  }

  if (draft.obfs_type !== undefined && !VALID_TUNNEL_OBFS_TYPES.has(draft.obfs_type)) {
    return { message: "QUIC 混淆类型仅支持留空（标准 HTTP/3）或 salamander", field: "obfs_password" };
  }

  const trimmedObfsPassword = draft.obfs_password?.trim() ?? "";
  if (
    draft.obfs_password !== undefined &&
    draft.obfs_password !== "" &&
    !trimmedObfsPassword
  ) {
    return { message: "Salamander 混淆密码不能为空白字符", field: "obfs_password" };
  }

  const effectiveCC: TunnelCongestionControl =
    (draft.congestion_control as string)
      ? (draft.congestion_control as TunnelCongestionControl)
      : "bbr";
  const effectiveUpMbps = draft.up_mbps ?? 0;
  const effectiveDownMbps = draft.down_mbps ?? 0;
  const effectiveObfsType: TunnelObfsType =
    draft.obfs_type !== undefined
      ? draft.obfs_type
      : trimmedObfsPassword
        ? "salamander"
        : "";

  if (transport !== "quic_mux") {
    if (
      effectiveCC === "brutal" ||
      effectiveUpMbps > 0 ||
      effectiveDownMbps > 0 ||
      effectiveObfsType === "salamander" ||
      trimmedObfsPassword !== ""
    ) {
      return { message: "仅 QUIC 隧道支持 Brutal 拥塞控制、带宽限速或 Salamander 混淆配置", field: "" };
    }
  } else {
    if (
      effectiveCC === "brutal" &&
      effectiveUpMbps === 0 &&
      effectiveDownMbps === 0
    ) {
      return { message: "Brutal 固定速率模式要求至少填写一个方向的带宽（无公网主机上行或公网入口下行大于 0 Mbps）", field: "bandwidth_required" };
    }
    if (
      draft.obfs_type === "salamander" &&
      draft.clear_obfs_password === true &&
      !trimmedObfsPassword
    ) {
      return { message: "启用 Salamander 混淆时不能同时清除混淆密码", field: "obfs_password" };
    }
    if (
      effectiveObfsType === "salamander" &&
      !trimmedObfsPassword &&
      !options?.hasExistingObfsPassword
    ) {
      return { message: "启用 Salamander 混淆时必须填写混淆密码", field: "obfs_password" };
    }
  }

  const bindErr = validateTunnelBindAddr(transport, draft.entry_bind_addr);
  if (bindErr) {
    return { message: bindErr, field: "entry_bind_addr" };
  }

  const endpointErr = validateTunnelEndpointOnly(
    transport,
    draft.entry_listen_endpoint ?? "",
  );
  if (endpointErr) {
    return { message: endpointErr, field: "entry_listen_endpoint" };
  }

  if (
    transport === "wss_yamux" &&
    isLoopbackTunnelBindAddr(draft.entry_bind_addr)
  ) {
    try {
      const parsed = new URL((draft.entry_listen_endpoint ?? "").trim());
      if (parsed.search || parsed.hash) {
        return { message: "藏在 Nginx 443 后的 WSS 端点不能包含查询参数或锚点", field: "wss_path" };
      }
      if (!parsed.pathname || parsed.pathname === "/") {
        return { message: "藏在 Nginx 443 后的 WSS 端点必须指定非根路径（例如 /el-tun-xxxx）", field: "wss_path" };
      }
      if (UNSAFE_TUNNEL_STR_RE.test(parsed.pathname)) {
        return { message: "WSS 隐藏路径包含非法字符", field: "wss_path" };
      }
    } catch {
      return { message: "WSS 端点格式无效", field: "entry_listen_endpoint" };
    }
  }

  if (
    draft.enabled !== false &&
    (transport === "quic_mux" || transport === "wireguard")
  ) {
    const udpPort = extractTunnelPublicUDPPort(
      transport,
      draft.entry_listen_endpoint,
      draft.entry_bind_addr,
    );
    if (udpPort !== null) {
      const conflict = findTunnelPortHoppingConflict(
        udpPort,
        draft.entry_machine_id ?? "",
        options?.entryInbounds,
      );
      if (conflict) {
        return {
          message: `公网 UDP 端口 ${udpPort} 与公网入口 Hysteria2 入站「${conflict.inboundTag}」的监听/跳跃端口（${conflict.rangeText}）冲突，请更换端口`,
          field: transport === "quic_mux" && draft.entry_bind_addr?.trim() ? "entry_bind_addr" : "entry_listen_endpoint",
        };
      }
    }
  }

  return null;
}

export function validateReverseTunnelDraft(
  ...args: Parameters<typeof validateReverseTunnelDraftIssue>
): string | null {
  return validateReverseTunnelDraftIssue(...args)?.message ?? null;
}

export function resolveMachineCreateDefaults(networkMode: NetworkMode): {
  network_mode: NetworkMode;
  edge_443_mode: Edge443Mode;
  dns_mode: DNSMode;
  net_tune_profile: NetTuneProfile;
} {
  return {
    network_mode: networkMode,
    edge_443_mode:
      networkMode === "nat_reverse" ? "singbox_direct" : "nginx_stream_sni",
    dns_mode: "system",
    net_tune_profile: "off",
  };
}

export function resolveInboundDefaultsForMachine(
  machine?: Pick<Machine, "network_mode" | "public_ip" | "name"> | null,
  protocol: InboundProtocol = "vless",
): {
  listen: string;
  tlsMode: TLSMode;
  autoPublishNode: boolean;
  routeServerAddr: string;
} {
  const isNAT = machine?.network_mode === "nat_reverse";
  const tlsMode: TLSMode =
    protocol === "hysteria2"
      ? "acme_cert"
      : isNAT
        ? "none"
        : protocol === "trojan"
          ? "acme_cert"
          : "reality";
  return {
    listen: isNAT ? "127.0.0.1" : "0.0.0.0",
    tlsMode,
    autoPublishNode: !isNAT,
    routeServerAddr: isNAT ? "" : machine?.public_ip ?? "",
  };
}

export function formatNetworkModeLabel(mode?: NetworkMode | string): string {
  switch (mode) {
    case "nat_reverse":
      return "无公网主机";
    case "public":
      return "公网直连";
    default:
      return mode || "—";
  }
}

export function formatEdge443ModeLabel(mode?: Edge443Mode | string): string {
  switch (mode) {
    case "nginx_stream_sni":
      return "Nginx 443 分流";
    case "singbox_direct":
      return "sing-box 直管";
    default:
      return mode || "—";
  }
}

export function formatDNSModeLabel(mode?: DNSMode | string): string {
  switch (mode) {
    case "system":
      return "系统 DNS";
    case "unbound_local":
      return "本机 Unbound";
    case "knot_local":
      return "Knot (旧版兼容)";
    default:
      return mode || "—";
  }
}

export function formatNetTuneLabel(
  profile?: NetTuneProfile | string,
): string {
  switch (profile) {
    case "bbr_fq":
      return "BBR+FQ";
    case "bbr_cake":
      return "BBR+CAKE";
    case "off":
    case "":
    case undefined:
      return "系统默认";
    default:
      return profile;
  }
}

export function formatTunnelTransportLabel(
  transport?: TunnelTransport | string,
): string {
  switch (transport) {
    case "wss_yamux":
      return "HTTPS/WSS 伪装";
    case "quic_mux":
      return "QUIC 原生双协议";
    case "wireguard":
      return "WireGuard";
    default:
      return transport || "—";
  }
}

export function formatTunnelProtocolsLabel(
  protocols?: TunnelProtocolMode | string,
): string {
  switch (protocols) {
    case "auto":
    case "":
    case undefined:
      return "自动匹配";
    case "tcp":
      return "仅 TCP";
    case "udp":
      return "仅 UDP";
    case "tcp_udp":
      return "TCP + UDP";
    default:
      return protocols;
  }
}

export function getTunnelBandwidthDescription(mode: TunnelCongestionControl): string {
  switch (mode) {
    case "reno":
      return "Reno 兼容模式下，上传和下载的带宽设置均不生效。切回 BBR 或 Brutal 后可继续使用原来填写的数值。";
    case "brutal":
      return "Brutal 至少要填一个方向的带宽；没填的方向用 BBR。";
    default:
      return "每个方向留空或填 0 时使用 BBR 自动控速，填写正整数则在该方向使用 Brutal 固定速率。";
  }
}

export function formatTunnelCongestionLabel(
  cc?: TunnelCongestionControl | string,
  upMbps?: number,
  downMbps?: number,
): string {
  const up = typeof upMbps === "number" && upMbps > 0 ? upMbps : 0;
  const down = typeof downMbps === "number" && downMbps > 0 ? downMbps : 0;
  switch (cc) {
    case "reno":
      return "Reno 兼容";
    case "brutal":
      return up > 0 || down > 0
        ? `Brutal (${up}/${down} Mbps)`
        : "Brutal 固定速率";
    case "bbr":
    case "":
    case undefined:
      return up > 0 || down > 0
        ? `BBR + Brutal (${up}/${down} Mbps)`
        : "BBR 自动控速";
    default:
      return cc.trim() || "BBR 自动控速";
  }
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

  if (transport === "quic_mux") {
    let hostPort = trimmed;
    if (trimmed.includes("://")) {
      const idx = trimmed.indexOf("://");
      const scheme = trimmed.slice(0, idx).toLowerCase();
      if (scheme !== "quic") {
        return "QUIC 原生隧道端点必须使用 quic://host:port 或 host:port 格式";
      }
      hostPort = trimmed.slice(idx + 3);
    }
    if (UNSAFE_TUNNEL_STR_RE.test(hostPort) || !isValidHostPort(hostPort)) {
      return "QUIC 原生隧道端点格式无效（例如 quic://edge.example.com:29443）";
    }
    return null;
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
      return "HTTPS/WSS 隧道端点必须使用 ws:// 或 wss:// 协议";
    }
    if (!parsed.hostname) {
      return "HTTPS/WSS 隧道端点缺少主机名";
    }
    if (parsed.port) {
      const p = Number(parsed.port);
      if (!isValidPort(p)) {
        return "HTTPS/WSS 隧道端点端口号无效";
      }
    }
  } catch {
    return "HTTPS/WSS 隧道端点格式无效（例如 wss://edge.example.com/el-tun-xxxx）";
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
        errors.push("请选择公网入口 (entry_machine_id)");
      } else if (
        draft.machine_mode === "existing" &&
        draft.entry_machine_id.trim() === draft.existing_machine_id.trim()
      ) {
        errors.push("公网入口不能与无公网主机为同一台边缘服务器");
      }
      if (!isValidPort(draft.entry_local_port)) {
        errors.push("入口本地转发端口必须在 1–65535 之间");
      }
      const endpoint = draft.entry_listen_endpoint.trim();
      const endpointErr = draft.tunnel_transport === "quic_mux" &&
        (endpoint === "" || isValidHostnameFormat(endpoint))
        ? null
        : validateTunnelEndpointOnly(draft.tunnel_transport, endpoint);
      if (endpointErr) {
        errors.push(endpointErr);
      }
      const entry = machines?.find((machine) => machine.id === draft.entry_machine_id);
      if (draft.tunnel_transport === "quic_mux" && !endpoint && entry && !entry.public_ip?.trim()) {
        errors.push("公网入口没有公网地址，请填写可直连入口的域名或端点");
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

function parseJsonObjectSafe(
  raw?: string | null,
): Record<string, unknown> | null {
  if (!raw || !raw.trim()) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function parsePositivePortValue(val: unknown): number | null {
  if (typeof val === "number") {
    return Number.isInteger(val) && val >= 1 && val <= 65535 ? val : null;
  }
  if (typeof val === "string" && /^\d+$/.test(val.trim())) {
    const port = Number(val.trim());
    return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
  }
  return null;
}

function formatShortProtocolLabel(protocol: InboundProtocol | string): string {
  const normalized = String(protocol || "").trim().toLowerCase();
  switch (normalized) {
    case "hysteria2":
      return "HY2";
    case "vless":
      return "VLESS";
    case "trojan":
      return "Trojan";
    default:
      return normalized ? normalized.toUpperCase() : "NODE";
  }
}

export function formatTLSModeLabel(mode?: TLSMode | string): string {
  switch (mode) {
    case "reality":
      return "Reality 伪装";
    case "acme_cert":
      return "TLS 证书";
    case "none":
      return "无加密";
    default:
      return mode || "—";
  }
}

export function suggestFreeInboundPort(
  machineId: string,
  protocol: InboundProtocol | string,
  existingInbounds: readonly (Hysteria2InboundLike & Partial<Pick<Inbound, "listen">>)[],
  options?: {
    machine?: Pick<Machine, "edge_443_mode"> | null;
    loopback?: boolean;
    nginxConfigs?: readonly Pick<
      NginxConfig,
      "machine_id" | "kind" | "listen_ports" | "enabled"
    >[];
    reverseTunnels?: readonly (Pick<
      ReverseTunnel,
      | "entry_machine_id"
      | "transport"
      | "entry_listen_endpoint"
      | "entry_local_port"
    > &
      Partial<Pick<ReverseTunnel, "entry_bind_addr" | "enabled">>)[];
  },
): number {
  const usedPorts = new Set<number>([V2RAY_API_RESERVED_PORT]);
  for (const inb of existingInbounds) {
    if (machineId && inb.machine_id !== machineId) {
      continue;
    }
    if (options?.loopback && inb.listen && !["127.0.0.1", "localhost", "0.0.0.0", "::"].includes(inb.listen.trim().toLowerCase())) {
      continue;
    }
    if (Number.isInteger(inb.listen_port) && inb.listen_port > 0) {
      usedPorts.add(inb.listen_port);
    }
  }

  if (options?.machine?.edge_443_mode === "nginx_stream_sni") {
    usedPorts.add(443);
  }
  for (const cfg of options?.nginxConfigs ?? []) {
    if (cfg.enabled === false) {
      continue;
    }
    if (machineId && cfg.machine_id !== machineId) {
      continue;
    }
    if (cfg.kind !== "http_site" && cfg.kind !== "stream_sni") {
      continue;
    }
    if (
      !Array.isArray(cfg.listen_ports) ||
      cfg.listen_ports.length === 0 ||
      cfg.listen_ports.includes(443)
    ) {
      usedPorts.add(443);
    }
  }

  for (const t of options?.reverseTunnels ?? []) {
    if (t.enabled === false) {
      continue;
    }
    if (machineId && t.entry_machine_id !== machineId) {
      continue;
    }
    if (Number.isInteger(t.entry_local_port) && t.entry_local_port > 0) {
      usedPorts.add(t.entry_local_port);
    }
    const bindPort = extractEndpointPortWithSchemes(t.entry_bind_addr, [
      "http",
      "ws",
      "quic",
      "udp",
    ]);
    if (bindPort !== null) {
      usedPorts.add(bindPort);
    }
    if (t.transport === "quic_mux") {
      const qPort = extractQuicEndpointPort(t.entry_listen_endpoint);
      if (qPort !== null) {
        usedPorts.add(qPort);
      }
    } else if (t.transport === "wireguard") {
      const wgPort = extractWireGuardEndpointPort(t.entry_listen_endpoint);
      if (wgPort !== null) {
        usedPorts.add(wgPort);
      }
    } else if (t.transport === "wss_yamux") {
      const wssPort = extractEndpointPortWithSchemes(t.entry_listen_endpoint, [
        "ws",
        "wss",
      ]);
      if (wssPort !== null) {
        usedPorts.add(wssPort);
      } else if (!t.entry_bind_addr?.trim()) {
        const epLower = t.entry_listen_endpoint.trim().toLowerCase();
        if (epLower.startsWith("wss://")) {
          usedPorts.add(443);
        } else if (epLower.startsWith("ws://")) {
          usedPorts.add(80);
        }
      }
    }
  }

  const normalizedProto = String(protocol || "").trim().toLowerCase();
  if (!options?.loopback && normalizedProto !== "hysteria2" && !usedPorts.has(443)) {
    return 443;
  }

  const preferredPort = options?.loopback ? 10443 : 8443;
  if (normalizedProto === "hysteria2") {
    const ranges = listMachineHysteria2UDPRanges(machineId, existingInbounds);
    return pickFreeUDPPort(preferredPort, usedPorts, ranges.map(({ range }) => range));
  }

  let port = preferredPort;
  while (usedPorts.has(port) && port < 65535) {
    port += 1;
  }
  return port;
}

export function suggestTunnelOutboundTag(
  targetMachineName: string,
  innerProtocol: InboundProtocol | string,
  existingOutbounds: readonly Pick<Outbound, "machine_id" | "tag">[],
  entryMachineId?: string,
): string {
  const normalizedProto = String(innerProtocol || "").trim().toLowerCase();
  const shortProto =
    normalizedProto === "hysteria2"
      ? "hy2"
      : normalizedProto === "trojan"
        ? "trojan"
        : "vless";
  const cleanName =
    targetMachineName
      .trim()
      .replace(/\s+/g, "-")
      .replace(/^-+|-+$/g, "") || "nat";
  const base = `${cleanName}-${shortProto}`;

  const usedTags = new Set<string>();
  for (const outbound of existingOutbounds) {
    if (entryMachineId && outbound.machine_id !== entryMachineId) {
      continue;
    }
    const cleanTag = outbound.tag.trim();
    if (cleanTag) {
      usedTags.add(cleanTag);
    }
  }

  const isAvailable = (candidate: string) =>
    !RESERVED_OUTBOUND_TAGS.has(candidate.toLowerCase()) &&
    !usedTags.has(candidate);

  if (isAvailable(base)) {
    return base;
  }

  let suffix = 2;
  while (!isAvailable(`${base}-${suffix}`)) {
    suffix += 1;
  }
  return `${base}-${suffix}`;
}

export function findReverseTunnelForOutbound<
  T extends Pick<ReverseTunnel, "entry_machine_id" | "entry_local_port"> &
    Partial<Pick<ReverseTunnel, "enabled">>,
>(
  outbound:
    | Pick<Outbound, "machine_id" | "type" | "settings_json">
    | null
    | undefined,
  tunnels: readonly T[],
): T | null {
  if (!outbound || !outbound.machine_id) {
    return null;
  }
  if (
    outbound.type === "block" ||
    outbound.type === "selector" ||
    outbound.type === "urltest"
  ) {
    return null;
  }

  const settings = parseJsonObjectSafe(outbound.settings_json);
  if (!settings) {
    return null;
  }

  let server = "";
  let port: number | null = null;
  if (outbound.type === "direct") {
    server =
      typeof settings.override_address === "string"
        ? settings.override_address.trim().toLowerCase()
        : "";
    port = parsePositivePortValue(settings.override_port);
  } else {
    server =
      typeof settings.server === "string"
        ? settings.server.trim().toLowerCase()
        : "";
    port = parsePositivePortValue(settings.server_port);
  }

  if (server !== "127.0.0.1" || port === null) {
    return null;
  }

  return (
    tunnels.find(
      (t) =>
        t.entry_machine_id === outbound.machine_id &&
        t.entry_local_port === port &&
        t.enabled !== false,
    ) ??
    tunnels.find(
      (t) =>
        t.entry_machine_id === outbound.machine_id &&
        t.entry_local_port === port,
    ) ??
    null
  );
}

export interface NATBoundOutboundItem<
  TTunnel = ReverseTunnel,
  TOutbound = Outbound,
  TMachine = Machine,
> {
  tunnel: TTunnel;
  outbound: TOutbound;
  entryMachine: TMachine | null;
}

export function listNATBoundOutbounds<
  TTunnel extends Pick<
    ReverseTunnel,
    "entry_machine_id" | "target_machine_id" | "entry_local_port"
  > &
    Partial<Pick<ReverseTunnel, "enabled">> = ReverseTunnel,
  TOutbound extends Pick<
    Outbound,
    "id" | "machine_id" | "type" | "settings_json"
  > &
    Partial<Pick<Outbound, "enabled">> = Outbound,
  TMachine extends Pick<Machine, "id"> = Machine,
>(
  natMachineId: string,
  tunnels: readonly TTunnel[],
  outbounds: readonly TOutbound[],
  machines: readonly TMachine[],
): NATBoundOutboundItem<TTunnel, TOutbound, TMachine>[] {
  if (!natMachineId.trim()) {
    return [];
  }

  const natTunnels = tunnels.filter(
    (t) => t.target_machine_id === natMachineId && t.enabled !== false,
  );
  if (natTunnels.length === 0) {
    return [];
  }

  const machineById = new Map<string, TMachine>();
  for (const m of machines) {
    machineById.set(m.id, m);
  }

  const result: NATBoundOutboundItem<TTunnel, TOutbound, TMachine>[] = [];
  const seenOutboundIds = new Set<string>();

  for (const outbound of outbounds) {
    if (outbound.enabled === false) {
      continue;
    }
    const tunnel = findReverseTunnelForOutbound(outbound, natTunnels);
    if (!tunnel || seenOutboundIds.has(outbound.id)) {
      continue;
    }
    seenOutboundIds.add(outbound.id);
    result.push({
      tunnel,
      outbound,
      entryMachine: machineById.get(tunnel.entry_machine_id) ?? null,
    });
  }

  return result;
}

export function filterOutboundsByMachine<
  TOutbound extends Pick<Outbound, "machine_id" | "type" | "settings_json">,
  TTunnel extends Pick<
    ReverseTunnel,
    "entry_machine_id" | "target_machine_id" | "entry_local_port"
  > &
    Partial<Pick<ReverseTunnel, "enabled">>,
>(
  outbounds: readonly TOutbound[],
  tunnels: readonly TTunnel[],
  machineFilter: string,
): TOutbound[] {
  const filterId = (machineFilter ?? "").trim();
  if (!filterId || filterId === "all") {
    return [...outbounds];
  }
  return outbounds.filter(
    (o) =>
      o.machine_id === filterId ||
      findReverseTunnelForOutbound(o, tunnels)?.target_machine_id === filterId,
  );
}

export type InboundRouteSummaryKind =
  | "tunnel_receiver"
  | "nat_tunnel"
  | "direct"
  | "block"
  | "outbound";

export interface InboundRouteSummary<
  TRule = RouteRule,
  TOutbound = Outbound,
  TTunnel = ReverseTunnel,
  TMachine = Machine,
> {
  kind: InboundRouteSummaryKind;
  label: string;
  outboundTag: string | null;
  isTunnelReceiver: boolean;
  isDefaultDirect: boolean;
  rule: TRule | null;
  outbound: TOutbound | null;
  tunnel: TTunnel | null;
  targetMachine: TMachine | null;
  entryMachine: TMachine | null;
}

function ruleTargetsInboundTag(
  matchObj: Record<string, unknown>,
  inboundTag: string,
): boolean {
  const raw = matchObj.inbound;
  if (Array.isArray(raw)) {
    return raw.some(
      (item) => typeof item === "string" && item.trim() === inboundTag,
    );
  }
  if (typeof raw === "string") {
    return raw.trim() === inboundTag;
  }
  return false;
}

// Match the fields that buildRouteConfig and normalizeAndCollectRuleSets discard.
function isAdditionalRouteMatchCondition([key, value]: [string, unknown]): boolean {
  switch (key) {
    case "inbound":
    case "action":
    case "outbound":
      return false;
    case "rule_set":
    case "geosite":
    case "geoip":
      return value !== null && !(Array.isArray(value) && value.length === 0);
    case "rule_set_urls":
      if (value === null) {
        return false;
      }
      if (typeof value !== "object" || Array.isArray(value)) {
        return true;
      }
      return Object.entries(value).some(([tag, url]) =>
        !tag.trim() || typeof url !== "string" || !url.trim(),
      );
    default:
      return true;
  }
}

export function compareRouteRules<
  TRule extends Pick<RouteRule, "priority"> &
    Partial<Pick<RouteRule, "created_at" | "id">>,
>(a: TRule, b: TRule): number {
  const prioDiff = (a.priority ?? 0) - (b.priority ?? 0);
  if (prioDiff !== 0) {
    return prioDiff;
  }
  const createdA = a.created_at ?? "";
  const createdB = b.created_at ?? "";
  if (createdA !== createdB) {
    const timeDiff = Date.parse(createdA) - Date.parse(createdB);
    if (Number.isNaN(timeDiff)) {
      return createdA < createdB ? -1 : 1;
    }
    if (timeDiff !== 0) {
      return timeDiff;
    }
    // Go timestamps can carry more precision than Date.parse preserves.
    const subMillisecond = (value: string) =>
      Number((value.match(/\.(\d+)(?:Z|[+-]\d{2}:\d{2})$/)?.[1] ?? "").slice(3, 9).padEnd(6, "0"));
    const precisionDiff = subMillisecond(createdA) - subMillisecond(createdB);
    if (precisionDiff !== 0) {
      return precisionDiff;
    }
  }
  const idA = a.id ?? "";
  const idB = b.id ?? "";
  if (idA !== idB) {
    return idA < idB ? -1 : 1;
  }
  return 0;
}

function isOutboundDirectNoOverride(
  outbound: Pick<Outbound, "type" | "settings_json"> &
    Partial<Pick<Outbound, "detour_outbound_id">>,
): boolean {
  if (outbound.type !== "direct" || outbound.detour_outbound_id) {
    return false;
  }
  const settings = parseJsonObjectSafe(outbound.settings_json || "{}");
  if (!settings) {
    return false;
  }
  if (
    typeof settings.override_address === "string" &&
    settings.override_address.trim() !== ""
  ) {
    return false;
  }
  if (parsePositivePortValue(settings.override_port) !== null) {
    return false;
  }
  return true;
}

export function resolveInboundRouteSummary<
  TRule extends Pick<
    RouteRule,
    "machine_id" | "priority" | "match_json" | "outbound_tag"
  > &
    Partial<Pick<RouteRule, "id" | "enabled" | "created_at">> = RouteRule,
  TOutbound extends Pick<
    Outbound,
    "machine_id" | "tag" | "type" | "settings_json"
  > &
    Partial<Pick<Outbound, "enabled" | "detour_outbound_id">> = Outbound,
  TTunnel extends Pick<
    ReverseTunnel,
    | "entry_machine_id"
    | "target_machine_id"
    | "entry_local_port"
    | "target_inbound_id"
  > &
    Partial<Pick<ReverseTunnel, "enabled">> = ReverseTunnel,
  TMachine extends Pick<Machine, "id" | "name"> = Machine,
>(
  inbound: Pick<Inbound, "id" | "machine_id" | "tag">,
  routeRules: readonly TRule[],
  outbounds: readonly TOutbound[],
  tunnels: readonly TTunnel[],
  machines: readonly TMachine[],
): InboundRouteSummary<TRule, TOutbound, TTunnel, TMachine> {
  const receiverTunnel =
    tunnels.find(
      (t) => t.target_inbound_id === inbound.id && t.enabled !== false,
    ) ??
    tunnels.find((t) => t.target_inbound_id === inbound.id) ??
    null;

  if (receiverTunnel) {
    const entryMachine =
      machines.find((m) => m.id === receiverTunnel.entry_machine_id) ?? null;
    return {
      kind: "tunnel_receiver",
      label: "隧道专用入站",
      outboundTag: null,
      isTunnelReceiver: true,
      isDefaultDirect: false,
      rule: null,
      outbound: null,
      tunnel: receiverTunnel,
      targetMachine: null,
      entryMachine,
    };
  }

  const sortedRules = routeRules
    .filter((r) => r.machine_id === inbound.machine_id && r.enabled !== false)
    .sort(compareRouteRules);

  let matchedRule: TRule | null = null;
  const partialOutboundTags: string[] = [];
  const cleanTag = inbound.tag.trim();
  for (const rule of sortedRules) {
    const rawMatch = rule.match_json?.trim() ?? "";
    const matchObj = rawMatch === "" || rawMatch === "null" ? {} : parseJsonObjectSafe(rawMatch);
    if (!matchObj) {
      continue;
    }
    const hasInboundCondition = Object.hasOwn(matchObj, "inbound");
    if (hasInboundCondition && (!cleanTag || !ruleTargetsInboundTag(matchObj, cleanTag))) {
      continue;
    }
    if (!Object.entries(matchObj).some(isAdditionalRouteMatchCondition)) {
      matchedRule = rule;
      break;
    }
    partialOutboundTags.push(rule.outbound_tag.trim());
  }

  const outboundTag = matchedRule?.outbound_tag.trim() || "direct";
  const hasDifferentPartialOutbound = partialOutboundTags.some((tag) => tag !== outboundTag);
  const label = (outbound: string) =>
    `出口：${outbound}${hasDifferentPartialOutbound ? "（部分流量另走）" : ""}`;
  if (!matchedRule) {
    return {
      kind: "direct",
      label: label("本机直出"),
      outboundTag: "direct",
      isTunnelReceiver: false,
      isDefaultDirect: true,
      rule: null,
      outbound: null,
      tunnel: null,
      targetMachine: null,
      entryMachine: null,
    };
  }

  const lowerTag = outboundTag.toLowerCase();

  if (lowerTag === "direct") {
    return {
      kind: "direct",
      label: label("本机直出"),
      outboundTag: "direct",
      isTunnelReceiver: false,
      isDefaultDirect: false,
      rule: matchedRule,
      outbound: null,
      tunnel: null,
      targetMachine: null,
      entryMachine: null,
    };
  }

  const matchedOutbound =
    outbounds.find(
      (o) =>
        o.machine_id === inbound.machine_id &&
        o.tag === outboundTag &&
        o.enabled !== false,
    ) ??
    outbounds.find(
      (o) => o.machine_id === inbound.machine_id && o.tag === outboundTag,
    ) ??
    null;

  if (
    lowerTag === "block" ||
    lowerTag === "reject" ||
    matchedOutbound?.type === "block"
  ) {
    return {
      kind: "block",
      label: label("阻断"),
      outboundTag,
      isTunnelReceiver: false,
      isDefaultDirect: false,
      rule: matchedRule,
      outbound: matchedOutbound,
      tunnel: null,
      targetMachine: null,
      entryMachine: null,
    };
  }

  if (matchedOutbound) {
    const tunnel = findReverseTunnelForOutbound(matchedOutbound, tunnels);
    if (tunnel) {
      const targetMachine =
        machines.find((m) => m.id === tunnel.target_machine_id) ?? null;
      const targetName =
        targetMachine?.name?.trim() || tunnel.target_machine_id;
      const protoBadge =
        matchedOutbound.type === "direct"
          ? "隧道"
          : formatShortProtocolLabel(matchedOutbound.type);
      return {
        kind: "nat_tunnel",
        label: label(`${outboundTag}（经 ${targetName} · ${protoBadge}）`),
        outboundTag,
        isTunnelReceiver: false,
        isDefaultDirect: false,
        rule: matchedRule,
        outbound: matchedOutbound,
        tunnel,
        targetMachine,
        entryMachine: null,
      };
    }

    if (isOutboundDirectNoOverride(matchedOutbound)) {
      return {
        kind: "direct",
        label: label("本机直出"),
        outboundTag,
        isTunnelReceiver: false,
        isDefaultDirect: false,
        rule: matchedRule,
        outbound: matchedOutbound,
        tunnel: null,
        targetMachine: null,
        entryMachine: null,
      };
    }
  }

  return {
    kind: "outbound",
    label: label(outboundTag),
    outboundTag,
    isTunnelReceiver: false,
    isDefaultDirect: false,
    rule: matchedRule,
    outbound: matchedOutbound,
    tunnel: null,
    targetMachine: null,
    entryMachine: null,
  };
}

export function resolveSuggestedNodeName(
  entryMachine: Pick<Machine, "id" | "name"> | null | undefined,
  protocol: InboundProtocol | string,
  outboundTag: string | undefined,
  tunnels: readonly (Pick<
    ReverseTunnel,
    "entry_machine_id" | "target_machine_id" | "entry_local_port"
  > &
    Partial<Pick<ReverseTunnel, "enabled">>)[],
  outbounds: readonly (Pick<
    Outbound,
    "machine_id" | "tag" | "type" | "settings_json"
  > &
    Partial<Pick<Outbound, "enabled">>)[],
  machines: readonly Pick<Machine, "id" | "name">[],
): string {
  const protoShort = formatShortProtocolLabel(protocol);
  const cleanTag = (outboundTag ?? "").trim();

  if (
    entryMachine &&
    cleanTag &&
    !RESERVED_OUTBOUND_TAGS.has(cleanTag.toLowerCase())
  ) {
    const matchedOutbound =
      outbounds.find(
        (o) =>
          o.machine_id === entryMachine.id &&
          o.tag === cleanTag &&
          o.enabled !== false,
      ) ??
      outbounds.find(
        (o) => o.machine_id === entryMachine.id && o.tag === cleanTag,
      );

    if (matchedOutbound) {
      const tunnel = findReverseTunnelForOutbound(matchedOutbound, tunnels);
      if (tunnel) {
        const targetMachine = machines.find(
          (m) => m.id === tunnel.target_machine_id,
        );
        const targetName = targetMachine?.name?.trim();
        if (targetName) {
          return `${targetName}-${protoShort}`;
        }
      }
    }
  }

  const entryName = entryMachine?.name?.trim() || "";
  if (entryName) {
    return `${entryName}-${protoShort}`;
  }
  return protoShort;
}
