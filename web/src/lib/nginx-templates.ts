import type {
  HTTPDecoyVars,
  HTTPProxyTransportVars,
  HTTPSecurityPolicy,
  HTTPTransportRoute,
  Inbound,
  NginxProxyTransport,
  StreamSNIRoute,
  StreamSNIRouterVars,
} from "../types/api.ts";

function isIPLiteral(host: string): boolean {
  const h = host.trim();
  if (!h) {
    return false;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    return true;
  }
  return h.includes(":");
}

export function isWildcardDomain(domain: string): boolean {
  return domain.trim().includes("*");
}

export function hasWildcardDomain(domains: readonly string[]): boolean {
  return domains.some((d) => isWildcardDomain(d));
}

/**
 * Matches a concrete hostname against an exact or RFC 6125 single-label wildcard SAN.
 * `*.example.com` matches `dls.example.com`, and rejects `example.com`, `a.b.example.com`,
 * or single-label suffixes such as `*.com`.
 */
export function matchesCertDomain(host: string, pattern: string): boolean {
  const normalizedHost = host.trim().replace(/\.+$/, "").toLowerCase();
  const normalizedPattern = pattern.trim().replace(/\.+$/, "").toLowerCase();
  if (!normalizedHost || !normalizedPattern || normalizedHost.includes("*")) {
    return false;
  }
  if (normalizedHost === normalizedPattern) {
    return true;
  }
  if (normalizedPattern.startsWith("*.")) {
    if (isIPLiteral(normalizedHost)) {
      return false;
    }
    const suffix = normalizedPattern.slice(2);
    const suffixParts = suffix.split(".");
    if (suffixParts.length < 2 || suffixParts.some((part) => part.length === 0)) {
      return false;
    }
    if (!normalizedHost.endsWith("." + suffix)) {
      return false;
    }
    const label = normalizedHost.slice(0, normalizedHost.length - suffix.length - 1);
    return label.length > 0 && !label.includes(".");
  }
  return false;
}

/**
 * Suggests a safe initial domain for an Nginx HTTP site from a certificate's SAN list.
 * Per RFC 6125, wildcard entries (`*.example.com`) never cover the bare apex domain and
 * are NEVER stripped into `example.com` — returns `""` when no exact non-IP SAN is available.
 */
export function suggestDomainForCert(
  certDomains: readonly string[],
  preferredHost?: string,
): string {
  const normalized = certDomains.map((d) => d.trim().toLowerCase()).filter(Boolean);
  const candidate = preferredHost?.trim().toLowerCase() ?? "";
  if (candidate && !isIPLiteral(candidate) && !candidate.includes("*")) {
    if (normalized.some((pat) => matchesCertDomain(candidate, pat))) {
      return candidate;
    }
  }
  const exact = normalized.find((d) => !d.includes("*") && !isIPLiteral(d));
  return exact ?? "";
}

export function parseDomainList(raw: string): string[] {
  const parts = raw
    .split(/[\s,，]+/)
    .map((item) => item.trim())
    .filter(Boolean);
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of parts) {
    const key = part.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(part);
    }
  }
  return out;
}

export function validatePortListInput(raw: string): {
  ports: number[];
  invalidTokens: string[];
} {
  const tokens = raw
    .split(/[\s,，]+/)
    .map((item) => item.trim())
    .filter(Boolean);
  const seen = new Set<number>();
  const invalidTokens: string[] = [];
  for (const token of tokens) {
    if (!/^\d+$/.test(token)) {
      invalidTokens.push(token);
      continue;
    }
    const port = Number(token);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      invalidTokens.push(token);
      continue;
    }
    seen.add(port);
  }
  return {
    ports: [...seen].sort((a, b) => a - b),
    invalidTokens,
  };
}

export function parsePortList(raw: string, fallback: number[] = [443]): number[] {
  const { ports } = validatePortListInput(raw);
  if (ports.length === 0) {
    return [...fallback];
  }
  return ports;
}

export function parseTemplateVars(
  rawJson: string | null | undefined,
): Record<string, unknown> {
  if (!rawJson || !rawJson.trim()) {
    return {};
  }
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return {};
  } catch {
    return {};
  }
}

function asString(val: unknown): string {
  return typeof val === "string" ? val.trim() : "";
}

function asStringArray(val: unknown): string[] {
  if (!Array.isArray(val)) {
    return [];
  }
  return val
    .filter((item): item is string => typeof item === "string")
    .map((item) => item.trim())
    .filter(Boolean);
}

function cleanSnippets(snippets: readonly string[] | undefined): string[] {
  if (!snippets) {
    return [];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of snippets) {
    const trimmed = item.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

function asNonNegativeInt(val: unknown): number {
  if (typeof val === "number" && Number.isFinite(val)) {
    return Math.max(0, Math.trunc(val));
  }
  if (typeof val === "string" && /^\d+$/.test(val.trim())) {
    return Math.max(0, Number(val.trim()));
  }
  return 0;
}

function cleanIPStringList(list: readonly string[] | undefined): string[] {
  if (!list || list.length === 0) {
    return [];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of list) {
    const trimmed = raw.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export function cleanHTTPSecurityPolicy(
  input: HTTPSecurityPolicy | null | undefined,
): HTTPSecurityPolicy | undefined {
  if (!input) {
    return undefined;
  }
  const rateLimitRPS = asNonNegativeInt(input.rate_limit_rps);
  const rateLimitBurst = asNonNegativeInt(input.rate_limit_burst);
  const maxConnsPerIP = asNonNegativeInt(input.max_conns_per_ip);
  const blockBadBots = Boolean(input.block_bad_bots);
  const blockSensitivePaths = Boolean(input.block_sensitive_paths);
  const ipBlacklist = cleanIPStringList(input.ip_blacklist);
  const ipWhitelist = cleanIPStringList(input.ip_whitelist);
  const accessLogEnabled = Boolean(input.access_log_enabled);

  const out: HTTPSecurityPolicy = {};
  if (rateLimitRPS > 0) {
    out.rate_limit_rps = rateLimitRPS;
  }
  if (rateLimitBurst > 0) {
    out.rate_limit_burst = rateLimitBurst;
  }
  if (maxConnsPerIP > 0) {
    out.max_conns_per_ip = maxConnsPerIP;
  }
  if (blockBadBots) {
    out.block_bad_bots = true;
  }
  if (blockSensitivePaths) {
    out.block_sensitive_paths = true;
  }
  if (ipBlacklist.length > 0) {
    out.ip_blacklist = ipBlacklist;
  }
  if (ipWhitelist.length > 0) {
    out.ip_whitelist = ipWhitelist;
  }
  if (accessLogEnabled) {
    out.access_log_enabled = true;
  }

  return Object.keys(out).length > 0 ? out : undefined;
}

export function parseHTTPSecurityPolicy(
  raw: unknown,
): HTTPSecurityPolicy | undefined {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return undefined;
  }
  const rec = raw as Record<string, unknown>;
  return cleanHTTPSecurityPolicy({
    rate_limit_rps: asNonNegativeInt(rec.rate_limit_rps),
    rate_limit_burst: asNonNegativeInt(rec.rate_limit_burst),
    max_conns_per_ip: asNonNegativeInt(rec.max_conns_per_ip),
    block_bad_bots: Boolean(rec.block_bad_bots),
    block_sensitive_paths: Boolean(rec.block_sensitive_paths),
    ip_blacklist: asStringArray(rec.ip_blacklist),
    ip_whitelist: asStringArray(rec.ip_whitelist),
    access_log_enabled: Boolean(rec.access_log_enabled),
  });
}

function parseSiteSecurityPolicy(vars: Record<string, unknown>): HTTPSecurityPolicy | undefined {
  let fields: Record<string, unknown> = Object.create(null);
  for (const [key, value] of Object.entries(vars)) {
    if (key.toLowerCase() !== "security") continue;
    if (value === null) {
      fields = Object.create(null);
      continue;
    }
    if (typeof value !== "object" || Array.isArray(value)) continue;
    for (const [name, field] of Object.entries(value)) {
      const canonical = name.toLowerCase();
      if (field !== null || canonical === "ip_blacklist" || canonical === "ip_whitelist") {
        fields[canonical] = field;
      }
    }
  }
  return parseHTTPSecurityPolicy(fields);
}

export function parseHTTPDecoyVars(
  rawJson: string | null | undefined,
): HTTPDecoyVars {
  const raw = parseTemplateVars(rawJson);
  const out: HTTPDecoyVars = {
    upstream_url: asString(raw.upstream_url),
    root_dir: asString(raw.root_dir),
    listen_addr: asString(raw.listen_addr),
    redirect_http: Boolean(raw.redirect_http),
    proxy_protocol: Boolean(raw.proxy_protocol),
    enable_ipv6: Boolean(raw.enable_ipv6),
    http2: raw.http2 !== false,
    include_snippets: asStringArray(raw.include_snippets),
  };
  const security = parseSiteSecurityPolicy(raw);
  if (security) {
    out.security = security;
  }
  return out;
}

export function buildHTTPDecoyVars(input: HTTPDecoyVars): HTTPDecoyVars {
  const out: HTTPDecoyVars = {
    redirect_http: Boolean(input.redirect_http),
    proxy_protocol: Boolean(input.proxy_protocol),
    enable_ipv6: Boolean(input.enable_ipv6),
  };
  const upstreamUrl = input.upstream_url?.trim() ?? "";
  if (upstreamUrl) {
    out.upstream_url = upstreamUrl;
  }
  const rootDir = input.root_dir?.trim() ?? "";
  if (rootDir) {
    out.root_dir = rootDir;
  }
  const listenAddr = input.listen_addr?.trim() ?? "";
  if (listenAddr) {
    out.listen_addr = listenAddr;
  }
  if (input.http2 === false) {
    out.http2 = false;
  }
  const snippets = cleanSnippets(input.include_snippets);
  if (snippets.length > 0) {
    out.include_snippets = snippets;
  }
  const security = cleanHTTPSecurityPolicy(input.security);
  if (security) {
    out.security = security;
  }
  return out;
}

export function parseHTTPProxyTransportVars(
  rawJson: string | null | undefined,
): HTTPProxyTransportVars {
  const raw = parseTemplateVars(rawJson);
  const rawRoutes = Array.isArray(raw.routes) ? raw.routes : [];
  const routes: HTTPTransportRoute[] = [];
  for (const item of rawRoutes) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      continue;
    }
    const rec = item as Record<string, unknown>;
    routes.push({
      inbound_id: asString(rec.inbound_id),
      transport: asString(rec.transport),
      path: asString(rec.path),
      backend: asString(rec.backend),
      host_header: asString(rec.host_header),
    });
  }
  const out: HTTPProxyTransportVars = {
    routes,
    upstream_url: asString(raw.upstream_url),
    root_dir: asString(raw.root_dir),
    listen_addr: asString(raw.listen_addr),
    redirect_http: Boolean(raw.redirect_http),
    proxy_protocol: Boolean(raw.proxy_protocol),
    enable_ipv6: Boolean(raw.enable_ipv6),
    http2: raw.http2 !== false,
    include_snippets: asStringArray(raw.include_snippets),
  };
  const security = parseSiteSecurityPolicy(raw);
  if (security) {
    out.security = security;
  }
  return out;
}

export function buildHTTPProxyTransportVars(
  input: HTTPProxyTransportVars,
): HTTPProxyTransportVars {
  const routes: HTTPTransportRoute[] = input.routes
    .map((route) => {
      const clean: HTTPTransportRoute = {};
      const inboundId = route.inbound_id?.trim() ?? "";
      const transport = route.transport?.trim() ?? "";
      const path = route.path?.trim() ?? "";
      const backend = route.backend?.trim() ?? "";
      const hostHeader = route.host_header?.trim() ?? "";
      if (inboundId) {
        clean.inbound_id = inboundId;
      }
      if (transport) {
        clean.transport = transport;
      }
      if (path) {
        clean.path = path;
      }
      if (backend) {
        clean.backend = backend;
      }
      if (hostHeader) {
        clean.host_header = hostHeader;
      }
      return clean;
    })
    .filter((route) => Object.keys(route).length > 0);

  return {
    routes,
    ...buildHTTPDecoyVars(input),
  };
}

export function parseStreamSNIRouterVars(
  rawJson: string | null | undefined,
): StreamSNIRouterVars {
  const raw = parseTemplateVars(rawJson);
  const rawRoutes = Array.isArray(raw.routes) ? raw.routes : [];
  const routes: StreamSNIRoute[] = [];
  for (const item of rawRoutes) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      continue;
    }
    const rec = item as Record<string, unknown>;
    routes.push({
      sni: asString(rec.sni),
      inbound_id: asString(rec.inbound_id),
      backend: asString(rec.backend),
    });
  }
  return {
    routes,
    default_backend: asString(raw.default_backend),
    default_inbound_id: asString(raw.default_inbound_id),
    listen_addr: asString(raw.listen_addr),
    enable_ipv6: Boolean(raw.enable_ipv6),
    proxy_protocol: Boolean(raw.proxy_protocol),
  };
}

export function buildStreamSNIRouterVars(
  input: StreamSNIRouterVars,
): StreamSNIRouterVars {
  const routes: StreamSNIRoute[] = input.routes
    .map((route) => {
      const clean: StreamSNIRoute = {
        sni: route.sni.trim(),
      };
      const inboundId = route.inbound_id?.trim() ?? "";
      const backend = route.backend?.trim() ?? "";
      if (inboundId) {
        clean.inbound_id = inboundId;
      }
      if (backend) {
        clean.backend = backend;
      }
      return clean;
    })
    .filter((route) => route.sni !== "");

  const out: StreamSNIRouterVars = {
    routes,
    enable_ipv6: Boolean(input.enable_ipv6),
    proxy_protocol: Boolean(input.proxy_protocol),
  };
  const defaultBackend = input.default_backend?.trim() ?? "";
  if (defaultBackend) {
    out.default_backend = defaultBackend;
  }
  const defaultInboundId = input.default_inbound_id?.trim() ?? "";
  if (defaultInboundId) {
    out.default_inbound_id = defaultInboundId;
  }
  const listenAddr = input.listen_addr?.trim() ?? "";
  if (listenAddr) {
    out.listen_addr = listenAddr;
  }
  return out;
}

const SUPPORTED_PROXY_TRANSPORTS = new Set<string>([
  "ws",
  "httpupgrade",
  "grpc",
  "xhttp",
  "splithttp",
  "http",
]);

export function deriveInboundNginxDefaults(
  inbound: Pick<Inbound, "listen" | "listen_port" | "transport_json">,
): {
  backend: string;
  transport: NginxProxyTransport;
  path: string;
} {
  const rawListen = inbound.listen.trim();
  const host =
    !rawListen || rawListen === "0.0.0.0" || rawListen === "::"
      ? "127.0.0.1"
      : rawListen;
  const formattedHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const backend = `${formattedHost}:${inbound.listen_port}`;

  const tr = parseTemplateVars(inbound.transport_json);
  const rawType = asString(tr.type).toLowerCase();
  const transport: NginxProxyTransport = SUPPORTED_PROXY_TRANSPORTS.has(rawType)
    ? (rawType as NginxProxyTransport)
    : "ws";

  let path = "/";
  if (transport === "grpc") {
    const svc = asString(tr.service_name);
    if (svc) {
      path = svc.startsWith("/") ? svc : `/${svc}`;
    } else {
      path = "/grpc";
    }
  } else {
    const rawPath = asString(tr.path);
    if (rawPath) {
      path = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
    }
  }

  return {
    backend,
    transport,
    path,
  };
}
