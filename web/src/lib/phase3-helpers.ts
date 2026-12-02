import type {
  AccessCredentialView,
  AlertChannelInput,
  AlertChannelType,
  AlertChannelView,
  AlertEventType,
  AlertRuleThreshold,
  CertDeployment,
  ChainHopInput,
  ChainMode,
  ChainRequest,
  ChainRouteMode,
  DNSProviderType,
  DeployProviderInfo,
  DeployerType,
  HTTPSecurityPolicy,
  Inbound,
  Machine,
  Outbound,
  OutboundType,
  ReleaseAsset,
  ReverseTunnel,
  RoutePresetInfo,
  RuleSetPreset,
} from "../types/api.ts";

export const DEFAULT_CLOUDFLARE_WARP_PUBLIC_KEY =
  "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
export const DEFAULT_WARP_ENDPOINT = "engage.cloudflareclient.com:2408";
export const DEFAULT_WARP_ADDRESSES = ["172.16.0.2/32"];
export const DEFAULT_WARP_MTU = 1280;

export const OUTBOUND_TYPE_ITEMS: { label: string; value: OutboundType }[] = [
  { label: "direct (直连)", value: "direct" },
  { label: "block (阻断)", value: "block" },
  { label: "socks (SOCKS5/4)", value: "socks" },
  { label: "http (HTTP/HTTPS 代理)", value: "http" },
  { label: "vless (VLESS 中继)", value: "vless" },
  { label: "trojan (Trojan 中继)", value: "trojan" },
  { label: "hysteria2 (Hysteria2 中继)", value: "hysteria2" },
  { label: "shadowsocks (Shadowsocks 中继)", value: "shadowsocks" },
  { label: "wireguard (WireGuard / WARP)", value: "wireguard" },
  { label: "selector (手动策略组)", value: "selector" },
  { label: "urltest (自动测速组)", value: "urltest" },
];

export const NON_DETOURABLE_OUTBOUND_TYPES: ReadonlySet<OutboundType> = new Set<OutboundType>([
  "block",
  "selector",
  "urltest",
]);

export const RESERVED_OUTBOUND_TAGS: ReadonlySet<string> = new Set([
  "direct",
  "block",
  "reject",
]);

export const SHADOWSOCKS_METHODS = [
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305",
  "aes-256-gcm",
  "aes-128-gcm",
  "chacha20-ietf-poly1305",
];

export const BUILTIN_RULE_SET_FALLBACK: RuleSetPreset[] = [
  {
    tag: "geoip-cn",
    name: "China IP",
    category: "geo",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
    description: "中国大陆 IPv4/IPv6 CIDR 段",
  },
  {
    tag: "geoip-telegram",
    name: "Telegram IP",
    category: "messaging",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-telegram.srs",
    description: "Telegram 服务器 IP 段",
  },
  {
    tag: "geosite-anthropic",
    name: "Anthropic / Claude",
    category: "ai",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-anthropic.srs",
    description: "Anthropic 与 Claude AI 域名",
  },
  {
    tag: "geosite-category-ads-all",
    name: "Ads Blocklist",
    category: "ads",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
    description: "常见广告与追踪域名集合",
  },
  {
    tag: "geosite-cn",
    name: "China Domains",
    category: "geo",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
    description: "中国大陆常用域名",
  },
  {
    tag: "geosite-geolocation-!cn",
    name: "Non-China Domains",
    category: "geo",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
    description: "中国大陆以外常见国际域名",
  },
  {
    tag: "geosite-google",
    name: "Google / Gemini",
    category: "ai",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-google.srs",
    description: "Google 与 Gemini 相关域名",
  },
  {
    tag: "geosite-netflix",
    name: "Netflix",
    category: "streaming",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-netflix.srs",
    description: "Netflix 流媒体域名",
  },
  {
    tag: "geosite-openai",
    name: "OpenAI / ChatGPT",
    category: "ai",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs",
    description: "OpenAI 与 ChatGPT 域名",
  },
  {
    tag: "geosite-telegram",
    name: "Telegram Domains",
    category: "messaging",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-telegram.srs",
    description: "Telegram 网页与媒体域名",
  },
  {
    tag: "geosite-youtube",
    name: "YouTube",
    category: "streaming",
    type: "remote",
    format: "binary",
    url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-youtube.srs",
    description: "YouTube 流媒体域名",
  },
];

export const BUILTIN_ROUTE_PRESET_FALLBACK: RoutePresetInfo[] = [
  {
    preset: "ai_to_landing",
    name: "AI 服务分流到落地",
    description: "将 OpenAI / Anthropic 等高风控 AI 流量经由落地出站转发",
    default_rule_sets: ["geosite-openai", "geosite-anthropic"],
  },
  {
    preset: "china_direct",
    name: "中国大陆直连",
    description: "中国大陆域名与 IP 直连放行",
    default_rule_sets: ["geosite-cn", "geoip-cn"],
  },
  {
    preset: "ad_block",
    name: "广告与追踪拦截",
    description: "屏蔽常见广告和行为追踪域名",
    default_rule_sets: ["geosite-category-ads-all"],
  },
  {
    preset: "inbound_to_outbound",
    name: "按入站全流量转发",
    description: "将选定入口入站的全部流量导向指定出站",
  },
];

export type OutboundTemplateKind =
  | "direct"
  | "block"
  | "warp"
  | "residential_socks"
  | "residential_http"
  | "relay_vless"
  | "relay_trojan"
  | "relay_hysteria2"
  | "relay_shadowsocks"
  | "selector"
  | "urltest";

export type RoutePresetKind =
  | "custom"
  | "ai_to_landing"
  | "china_direct"
  | "ad_block"
  | "inbound_to_outbound";

export function splitTagList(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\s,，]+/)) {
    const trimmed = part.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export function parseEndpointHostPort(
  rawEndpoint: string,
): { host: string; port: number; error?: string } {
  const ep = rawEndpoint.trim();
  if (!ep) {
    return { host: "", port: 0, error: "端点地址不能为空" };
  }
  let host = "";
  let portStr = "";
  if (ep.startsWith("[")) {
    const closeIdx = ep.indexOf("]");
    if (closeIdx <= 1 || closeIdx + 1 >= ep.length || ep[closeIdx + 1] !== ":") {
      return { host: "", port: 0, error: "IPv6 端点格式必须为 [host]:port" };
    }
    host = ep.slice(1, closeIdx).trim();
    portStr = ep.slice(closeIdx + 2).trim();
  } else {
    const lastColon = ep.lastIndexOf(":");
    if (lastColon <= 0 || ep.indexOf(":") !== lastColon) {
      return { host: "", port: 0, error: "端点格式必须为 host:port" };
    }
    host = ep.slice(0, lastColon).trim();
    portStr = ep.slice(lastColon + 1).trim();
  }
  if (!host || !/^\d+$/.test(portStr)) {
    return { host: "", port: 0, error: "端点端口必须是 1-65535 的整数" };
  }
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { host: "", port: 0, error: "端点端口必须是 1-65535 的整数" };
  }
  return { host, port };
}

export function parseByteList(raw: string): { bytes: number[]; error?: string } {
  const parts = raw
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0) {
    return { bytes: [] };
  }
  const bytes: number[] = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) {
      return { bytes: [], error: `reserved 字节值 "${part}" 必须是 0-255 的整数` };
    }
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return { bytes: [], error: `reserved 字节值 "${part}" 必须是 0-255 的整数` };
    }
    bytes.push(n);
  }
  return { bytes };
}

export function parsePortList(raw: string): { ports: number[]; error?: string } {
  const parts = splitTagList(raw);
  if (parts.length === 0) {
    return { ports: [] };
  }
  const ports: number[] = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) {
      return { ports: [], error: `端口 "${part}" 必须是 1-65535 的整数` };
    }
    const n = Number(part);
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      return { ports: [], error: `端口 "${part}" 必须是 1-65535 的整数` };
    }
    ports.push(n);
  }
  return { ports };
}

export interface WARPSettingsInput {
  private_key: string;
  public_key?: string;
  endpoint?: string;
  addresses?: string[];
  reserved?: number[];
  mtu?: number;
}

export function buildWARPSettings(
  input: WARPSettingsInput,
): { settings: Record<string, unknown> | null; error?: string } {
  const privateKey = input.private_key.trim();
  if (!privateKey) {
    return { settings: null, error: "WARP 私钥 (private_key) 不能为空" };
  }
  const publicKey = (input.public_key ?? "").trim() || DEFAULT_CLOUDFLARE_WARP_PUBLIC_KEY;
  const endpointRaw = (input.endpoint ?? "").trim() || DEFAULT_WARP_ENDPOINT;
  const ep = parseEndpointHostPort(endpointRaw);
  if (ep.error) {
    return { settings: null, error: `WARP 端点无效：${ep.error}` };
  }
  const addresses =
    input.addresses && input.addresses.length > 0
      ? input.addresses.map((a) => a.trim()).filter(Boolean)
      : [...DEFAULT_WARP_ADDRESSES];
  if (addresses.length === 0) {
    return { settings: null, error: "WARP 本地接口地址不能为空" };
  }
  const mtu = input.mtu === undefined || input.mtu === 0 ? DEFAULT_WARP_MTU : input.mtu;
  if (!Number.isInteger(mtu) || mtu <= 0) {
    return { settings: null, error: "WARP MTU 必须是正整数" };
  }
  const peer: Record<string, unknown> = {
    address: ep.host,
    port: ep.port,
    public_key: publicKey,
    allowed_ips: ["0.0.0.0/0", "::/0"],
  };
  if (input.reserved && input.reserved.length > 0) {
    for (const b of input.reserved) {
      if (!Number.isInteger(b) || b < 0 || b > 255) {
        return { settings: null, error: `WARP reserved 字节值 ${String(b)} 必须在 0-255 之间` };
      }
    }
    peer.reserved = [...input.reserved];
  }
  return {
    settings: {
      address: addresses,
      private_key: privateKey,
      mtu,
      peers: [peer],
    },
  };
}

export interface ResidentialSocksInput {
  type?: "socks" | "http";
  server: string;
  server_port: number;
  username?: string;
  password?: string;
  version?: string;
  tls_enabled?: boolean;
  server_name?: string;
  insecure?: boolean;
  path?: string;
}

export function buildResidentialSocksSettings(
  input: ResidentialSocksInput,
): { type: "socks" | "http"; settings: Record<string, unknown> | null; error?: string } {
  const proxyType: "socks" | "http" = input.type === "http" ? "http" : "socks";
  const server = input.server.trim();
  if (!server) {
    return { type: proxyType, settings: null, error: "代理服务器地址不能为空" };
  }
  if (
    !Number.isInteger(input.server_port) ||
    input.server_port < 1 ||
    input.server_port > 65535
  ) {
    return { type: proxyType, settings: null, error: "代理端口必须是 1-65535 的整数" };
  }

  const settings: Record<string, unknown> = {
    server,
    server_port: input.server_port,
  };
  if (input.username && input.username.trim()) {
    settings.username = input.username.trim();
  }
  if (input.password) {
    settings.password = input.password;
  }

  if (proxyType === "socks") {
    const version = (input.version ?? "").trim();
    if (version) {
      if (version !== "4" && version !== "4a" && version !== "5") {
        return { type: proxyType, settings: null, error: "SOCKS 版本必须为 4、4a 或 5" };
      }
      settings.version = version;
    }
  } else {
    if (input.path && input.path.trim()) {
      settings.path = input.path.trim();
    }
    const shouldEmitHTTPSTLS =
      input.tls_enabled === true ||
      (input.tls_enabled === undefined &&
        (Boolean(input.server_name && input.server_name.trim()) ||
          Boolean(input.insecure)));
    if (shouldEmitHTTPSTLS) {
      const tls: Record<string, unknown> = { enabled: true };
      if (input.server_name && input.server_name.trim()) {
        tls.server_name = input.server_name.trim();
      }
      if (input.insecure) {
        tls.insecure = true;
      }
      settings.tls = tls;
    }
  }

  return { type: proxyType, settings };
}

export interface OutboundFormState {
  type: OutboundType;
  server: string;
  server_port: string;
  username: string;
  password: string;
  socks_version: string;
  http_path: string;
  uuid: string;
  flow: string;
  ss_method: string;
  tls_enabled: boolean;
  server_name: string;
  insecure: boolean;
  utls_fingerprint: string;
  reality_public_key: string;
  reality_short_id: string;
  transport_type: "tcp" | "ws" | "grpc";
  ws_path: string;
  ws_host: string;
  grpc_service_name: string;
  up_mbps: string;
  down_mbps: string;
  obfs_password: string;
  warp_private_key: string;
  warp_public_key: string;
  warp_endpoint: string;
  warp_addresses_raw: string;
  warp_reserved_raw: string;
  warp_mtu: string;
  override_address: string;
  override_port: string;
  group_outbounds: string[];
  group_extra_tags_raw: string;
  selector_default: string;
  selector_interrupt: boolean;
  urltest_url: string;
  urltest_interval: string;
  urltest_tolerance: string;
  use_raw_settings: boolean;
  raw_settings_json: string;
  has_extra_keys: boolean;
}

export function createDefaultOutboundFormState(
  type: OutboundType = "direct",
): OutboundFormState {
  return {
    type,
    server: "",
    server_port: type === "http" ? "8080" : type === "socks" ? "1080" : type === "direct" ? "" : "443",
    username: "",
    password: "",
    socks_version: "5",
    http_path: "",
    uuid: "",
    flow: "",
    ss_method: "2022-blake3-aes-128-gcm",
    tls_enabled: type === "hysteria2" || type === "trojan" || type === "vless",
    server_name: "",
    insecure: false,
    utls_fingerprint: "",
    reality_public_key: "",
    reality_short_id: "",
    transport_type: "tcp",
    ws_path: "/ws",
    ws_host: "",
    grpc_service_name: "",
    up_mbps: "",
    down_mbps: "",
    obfs_password: "",
    warp_private_key: "",
    warp_public_key: DEFAULT_CLOUDFLARE_WARP_PUBLIC_KEY,
    warp_endpoint: DEFAULT_WARP_ENDPOINT,
    warp_addresses_raw: DEFAULT_WARP_ADDRESSES.join(", "),
    warp_reserved_raw: "",
    warp_mtu: String(DEFAULT_WARP_MTU),
    override_address: "",
    override_port: "",
    group_outbounds: [],
    group_extra_tags_raw: "",
    selector_default: "",
    selector_interrupt: false,
    urltest_url: "https://www.gstatic.com/generate_204",
    urltest_interval: "3m",
    urltest_tolerance: "50",
    use_raw_settings: false,
    raw_settings_json: "{}",
    has_extra_keys: false,
  };
}

export function applyOutboundTemplatePreset(
  kind: OutboundTemplateKind,
  prev?: OutboundFormState,
): OutboundFormState {
  const typeMap: Record<OutboundTemplateKind, OutboundType> = {
    direct: "direct",
    block: "block",
    warp: "wireguard",
    residential_socks: "socks",
    residential_http: "http",
    relay_vless: "vless",
    relay_trojan: "trojan",
    relay_hysteria2: "hysteria2",
    relay_shadowsocks: "shadowsocks",
    selector: "selector",
    urltest: "urltest",
  };
  const next = createDefaultOutboundFormState(typeMap[kind]);
  if (kind === "warp") {
    next.warp_private_key = prev?.warp_private_key ?? "";
    next.warp_public_key = DEFAULT_CLOUDFLARE_WARP_PUBLIC_KEY;
    next.warp_endpoint = DEFAULT_WARP_ENDPOINT;
    next.warp_addresses_raw = DEFAULT_WARP_ADDRESSES.join(", ");
    next.warp_mtu = String(DEFAULT_WARP_MTU);
  } else if (kind === "residential_socks") {
    next.server_port = "1080";
    next.socks_version = "5";
  } else if (kind === "residential_http") {
    next.server_port = "8080";
    next.tls_enabled = false;
  } else if (kind === "relay_vless") {
    next.server_port = "443";
    next.tls_enabled = true;
    next.utls_fingerprint = "chrome";
  } else if (kind === "relay_trojan") {
    next.server_port = "443";
    next.tls_enabled = true;
  } else if (kind === "relay_hysteria2") {
    next.server_port = "443";
    next.tls_enabled = true;
  } else if (kind === "relay_shadowsocks") {
    next.server_port = "8388";
    next.ss_method = "2022-blake3-aes-128-gcm";
    next.tls_enabled = false;
  }
  return next;
}

const KNOWN_OUTBOUND_KEYS_BY_TYPE: Record<OutboundType, ReadonlySet<string>> = {
  direct: new Set(["override_address", "override_port"]),
  block: new Set([]),
  socks: new Set(["server", "server_port", "username", "password", "version"]),
  http: new Set(["server", "server_port", "username", "password", "path", "tls"]),
  vless: new Set(["server", "server_port", "uuid", "flow", "tls", "transport"]),
  trojan: new Set(["server", "server_port", "password", "tls", "transport"]),
  hysteria2: new Set(["server", "server_port", "password", "up_mbps", "down_mbps", "obfs", "tls"]),
  shadowsocks: new Set(["server", "server_port", "method", "password"]),
  wireguard: new Set(["address", "local_address", "private_key", "public_key", "peer_public_key", "endpoint", "server", "server_port", "port", "mtu", "reserved", "peers"]),
  selector: new Set(["outbounds", "default", "interrupt_exist_connections"]),
  urltest: new Set(["outbounds", "url", "interval", "tolerance"]),
};

export function parseOutboundSettingsToForm(
  type: OutboundType,
  rawJson?: string | null,
  availableOutboundTags: string[] = [],
): OutboundFormState {
  const form = createDefaultOutboundFormState(type);
  const trimmed = (rawJson ?? "").trim();
  form.raw_settings_json = trimmed || "{}";
  if (!trimmed || trimmed === "{}") {
    return form;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    form.use_raw_settings = true;
    form.has_extra_keys = true;
    return form;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    form.use_raw_settings = true;
    form.has_extra_keys = true;
    return form;
  }
  const obj = parsed as Record<string, unknown>;
  const knownKeys = KNOWN_OUTBOUND_KEYS_BY_TYPE[type] ?? new Set<string>();
  const extraKeys = Object.keys(obj).filter((k) => !knownKeys.has(k));

  if (typeof obj.server === "string") form.server = obj.server;
  if (typeof obj.server_port === "number" && Number.isFinite(obj.server_port)) {
    form.server_port = String(obj.server_port);
  }
  if (typeof obj.username === "string") form.username = obj.username;
  if (typeof obj.password === "string") form.password = obj.password;
  if (typeof obj.version === "string") form.socks_version = obj.version;
  if (typeof obj.path === "string") form.http_path = obj.path;
  if (typeof obj.uuid === "string") form.uuid = obj.uuid;
  if (typeof obj.flow === "string") form.flow = obj.flow;
  if (typeof obj.method === "string") form.ss_method = obj.method;
  if (typeof obj.override_address === "string") form.override_address = obj.override_address;
  if (typeof obj.override_port === "number" && Number.isFinite(obj.override_port)) {
    form.override_port = String(obj.override_port);
  }
  if (typeof obj.up_mbps === "number" && Number.isFinite(obj.up_mbps)) {
    form.up_mbps = String(obj.up_mbps);
  }
  if (typeof obj.down_mbps === "number" && Number.isFinite(obj.down_mbps)) {
    form.down_mbps = String(obj.down_mbps);
  }
  if (obj.obfs !== undefined) {
    if (typeof obj.obfs === "object" && obj.obfs !== null && !Array.isArray(obj.obfs)) {
      const obfs = obj.obfs as Record<string, unknown>;
      if (typeof obfs.password === "string") {
        form.obfs_password = obfs.password;
      }
      const obfsKeys = Object.keys(obfs).filter((k) => k !== "type" && k !== "password");
      if (obfsKeys.length > 0 || (obfs.type !== undefined && obfs.type !== "salamander")) {
        extraKeys.push("obfs");
      }
    } else {
      extraKeys.push("obfs");
    }
  }

  if (typeof obj.tls === "object" && obj.tls !== null && !Array.isArray(obj.tls)) {
    const tls = obj.tls as Record<string, unknown>;
    form.tls_enabled = tls.enabled === undefined ? true : Boolean(tls.enabled);
    if (typeof tls.server_name === "string") form.server_name = tls.server_name;
    if (typeof tls.insecure === "boolean") form.insecure = tls.insecure;
    if (typeof tls.utls === "object" && tls.utls !== null && !Array.isArray(tls.utls)) {
      const utls = tls.utls as Record<string, unknown>;
      if (typeof utls.fingerprint === "string") form.utls_fingerprint = utls.fingerprint;
      const utlsExtra = Object.keys(utls).filter((k) => k !== "enabled" && k !== "fingerprint");
      if (utlsExtra.length > 0 || utls.enabled === false) {
        extraKeys.push("tls.utls");
      }
    } else if (tls.utls !== undefined) {
      extraKeys.push("tls.utls");
    }
    if (typeof tls.reality === "object" && tls.reality !== null && !Array.isArray(tls.reality)) {
      const reality = tls.reality as Record<string, unknown>;
      if (typeof reality.public_key === "string") form.reality_public_key = reality.public_key;
      if (typeof reality.short_id === "string") form.reality_short_id = reality.short_id;
      const realityExtra = Object.keys(reality).filter(
        (k) => k !== "enabled" && k !== "public_key" && k !== "short_id",
      );
      if (realityExtra.length > 0 || type !== "vless" || reality.enabled === false) {
        extraKeys.push("tls.reality");
      }
    } else if (tls.reality !== undefined) {
      extraKeys.push("tls.reality");
    }
    const handledTLSKeys = new Set(["enabled", "server_name", "insecure", "utls", "reality"]);
    for (const k of Object.keys(tls)) {
      if (k === "alpn") {
        const isDefaultHy2Alpn =
          type === "hysteria2" &&
          Array.isArray(tls.alpn) &&
          tls.alpn.length === 1 &&
          tls.alpn[0] === "h3";
        if (!isDefaultHy2Alpn) {
          extraKeys.push("tls.alpn");
        }
      } else if (!handledTLSKeys.has(k)) {
        extraKeys.push(`tls.${k}`);
      }
    }
  } else if (typeof obj.tls === "boolean") {
    form.tls_enabled = obj.tls;
  } else if (obj.tls !== undefined) {
    extraKeys.push("tls");
  } else if (type === "http" || type === "vless" || type === "trojan") {
    form.tls_enabled = false;
  }

  if (obj.transport !== undefined) {
    if (typeof obj.transport === "object" && obj.transport !== null && !Array.isArray(obj.transport)) {
      const tr = obj.transport as Record<string, unknown>;
      const trType = typeof tr.type === "string" ? tr.type.toLowerCase() : "";
      if (trType === "ws") {
        form.transport_type = "ws";
        if (typeof tr.path === "string") form.ws_path = tr.path;
        if (typeof tr.headers === "object" && tr.headers !== null && !Array.isArray(tr.headers)) {
          const headers = tr.headers as Record<string, unknown>;
          if (typeof headers.Host === "string") form.ws_host = headers.Host;
          const extraHeaderKeys = Object.keys(headers).filter((k) => k !== "Host");
          if (extraHeaderKeys.length > 0) {
            extraKeys.push("transport.headers");
          }
        } else if (tr.headers !== undefined) {
          extraKeys.push("transport.headers");
        }
        const extraWSKeys = Object.keys(tr).filter(
          (k) => k !== "type" && k !== "path" && k !== "headers",
        );
        if (extraWSKeys.length > 0) {
          extraKeys.push(...extraWSKeys.map((k) => `transport.${k}`));
        }
      } else if (trType === "grpc") {
        form.transport_type = "grpc";
        if (typeof tr.service_name === "string") form.grpc_service_name = tr.service_name;
        const extraGRPCKeys = Object.keys(tr).filter(
          (k) => k !== "type" && k !== "service_name",
        );
        if (extraGRPCKeys.length > 0) {
          extraKeys.push(...extraGRPCKeys.map((k) => `transport.${k}`));
        }
      } else if (trType === "tcp" || trType === "") {
        form.transport_type = "tcp";
        const extraTCPKeys = Object.keys(tr).filter((k) => k !== "type");
        if (extraTCPKeys.length > 0) {
          extraKeys.push(...extraTCPKeys.map((k) => `transport.${k}`));
        }
      } else {
        extraKeys.push(`transport.type:${trType}`);
      }
    } else {
      extraKeys.push("transport");
    }
  }

  if (type === "wireguard") {
    if (typeof obj.private_key === "string") form.warp_private_key = obj.private_key;
    if (typeof obj.mtu === "number" && Number.isFinite(obj.mtu)) {
      form.warp_mtu = String(obj.mtu);
    }
    const addrRaw = obj.address ?? obj.local_address;
    if (Array.isArray(addrRaw)) {
      form.warp_addresses_raw = addrRaw.filter((v): v is string => typeof v === "string").join(", ");
    } else if (typeof addrRaw === "string") {
      form.warp_addresses_raw = addrRaw;
    }
    if (Array.isArray(obj.peers) && obj.peers.length > 0) {
      const firstPeer = obj.peers[0];
      if (typeof firstPeer === "object" && firstPeer !== null && !Array.isArray(firstPeer)) {
        const peer = firstPeer as Record<string, unknown>;
        if (typeof peer.public_key === "string") form.warp_public_key = peer.public_key;
        const pAddr =
          typeof peer.address === "string"
            ? peer.address
            : typeof peer.server === "string"
              ? peer.server
              : "";
        const pPort =
          typeof peer.port === "number"
            ? peer.port
            : typeof peer.server_port === "number"
              ? peer.server_port
              : 2408;
        if (pAddr) {
          form.warp_endpoint = pAddr.includes(":") ? `[${pAddr}]:${pPort}` : `${pAddr}:${pPort}`;
        }
        if (Array.isArray(peer.reserved)) {
          form.warp_reserved_raw = peer.reserved
            .filter((n): n is number => typeof n === "number")
            .join(", ");
          if (peer.reserved.some((n) => typeof n !== "number")) {
            extraKeys.push("peers[0].reserved");
          }
        } else if (peer.reserved !== undefined) {
          extraKeys.push("peers[0].reserved");
        }
        const handledPeerKeys = new Set([
          "address",
          "server",
          "port",
          "server_port",
          "public_key",
          "allowed_ips",
          "reserved",
        ]);
        for (const k of Object.keys(peer)) {
          if (!handledPeerKeys.has(k)) {
            extraKeys.push(`peers[0].${k}`);
          }
        }
        if (peer.allowed_ips !== undefined) {
          const isDefaultAllowed =
            Array.isArray(peer.allowed_ips) &&
            peer.allowed_ips.length === 2 &&
            peer.allowed_ips[0] === "0.0.0.0/0" &&
            peer.allowed_ips[1] === "::/0";
          if (!isDefaultAllowed) {
            extraKeys.push("peers[0].allowed_ips");
          }
        }
      } else {
        extraKeys.push("peers[0]");
      }
      if (obj.peers.length > 1) {
        extraKeys.push("peers[1+]");
      }
    } else {
      if (typeof obj.public_key === "string") form.warp_public_key = obj.public_key;
      if (typeof obj.peer_public_key === "string") form.warp_public_key = obj.peer_public_key;
      if (typeof obj.endpoint === "string") form.warp_endpoint = obj.endpoint;
      if (Array.isArray(obj.reserved)) {
        form.warp_reserved_raw = obj.reserved
          .filter((n): n is number => typeof n === "number")
          .join(", ");
      }
    }
  }

  if (type === "selector" || type === "urltest") {
    const outList = Array.isArray(obj.outbounds)
      ? obj.outbounds.filter((v): v is string => typeof v === "string")
      : [];
    const availSet = new Set(availableOutboundTags);
    if (availSet.size > 0) {
      form.group_outbounds = outList.filter((t) => availSet.has(t));
      const extras = outList.filter((t) => !availSet.has(t));
      form.group_extra_tags_raw = extras.join(", ");
    } else {
      form.group_extra_tags_raw = outList.join(", ");
    }
    if (typeof obj.default === "string") form.selector_default = obj.default;
    if (typeof obj.interrupt_exist_connections === "boolean") {
      form.selector_interrupt = obj.interrupt_exist_connections;
    }
    if (typeof obj.url === "string") form.urltest_url = obj.url;
    if (typeof obj.interval === "string") form.urltest_interval = obj.interval;
    if (typeof obj.tolerance === "number" && Number.isFinite(obj.tolerance)) {
      form.urltest_tolerance = String(obj.tolerance);
    }
  }

  form.has_extra_keys = extraKeys.length > 0;
  if (extraKeys.length > 0) {
    form.use_raw_settings = true;
  }
  return form;
}

export function buildOutboundTemplateSettings(
  form: OutboundFormState,
): { settings: Record<string, unknown> | null; error?: string } {
  if (form.use_raw_settings) {
    const raw = form.raw_settings_json.trim() || "{}";
    try {
      const parsed: unknown = JSON.parse(raw);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        return { settings: null, error: "settings_json 必须是合法的 JSON 对象" };
      }
      return { settings: parsed as Record<string, unknown> };
    } catch {
      return { settings: null, error: "settings_json JSON 格式无效" };
    }
  }

  switch (form.type) {
    case "direct": {
      const out: Record<string, unknown> = {};
      if (form.override_address.trim()) {
        out.override_address = form.override_address.trim();
      }
      if (form.override_port.trim()) {
        const port = Number(form.override_port);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          return { settings: null, error: "direct override_port 必须是 1-65535 的整数" };
        }
        out.override_port = port;
      }
      return { settings: out };
    }
    case "block":
      return { settings: {} };
    case "wireguard": {
      const resParsed = parseByteList(form.warp_reserved_raw);
      if (resParsed.error) {
        return { settings: null, error: resParsed.error };
      }
      const mtuNum = form.warp_mtu.trim() ? Number(form.warp_mtu) : DEFAULT_WARP_MTU;
      return buildWARPSettings({
        private_key: form.warp_private_key,
        public_key: form.warp_public_key,
        endpoint: form.warp_endpoint,
        addresses: splitTagList(form.warp_addresses_raw),
        reserved: resParsed.bytes,
        mtu: mtuNum,
      });
    }
    case "socks":
    case "http": {
      const port = Number(form.server_port);
      const built = buildResidentialSocksSettings({
        type: form.type,
        server: form.server,
        server_port: port,
        username: form.username,
        password: form.password,
        version: form.socks_version,
        path: form.http_path,
        tls_enabled: form.tls_enabled,
        server_name: form.server_name,
        insecure: form.insecure,
      });
      return { settings: built.settings, error: built.error };
    }
    case "vless":
    case "trojan":
    case "hysteria2":
    case "shadowsocks": {
      const server = form.server.trim();
      const port = Number(form.server_port);
      if (!server) {
        return { settings: null, error: `${form.type} 远端服务器地址不能为空` };
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return { settings: null, error: `${form.type} 端口必须是 1-65535 的整数` };
      }
      const out: Record<string, unknown> = {
        server,
        server_port: port,
      };
      if (form.type === "vless") {
        if (!form.uuid.trim()) {
          return { settings: null, error: "VLESS 出站必须填写 UUID" };
        }
        out.uuid = form.uuid.trim();
        if (form.flow.trim()) {
          out.flow = form.flow.trim();
        }
      } else if (form.type === "trojan") {
        if (!form.password) {
          return { settings: null, error: "Trojan 出站必须填写密码" };
        }
        out.password = form.password;
      } else if (form.type === "hysteria2") {
        if (!form.password) {
          return { settings: null, error: "Hysteria2 出站必须填写密码" };
        }
        out.password = form.password;
        if (form.up_mbps.trim()) {
          const up = Number(form.up_mbps);
          if (!Number.isInteger(up) || up <= 0) {
            return { settings: null, error: "Hysteria2 上行带宽 (up_mbps) 必须是正整数" };
          }
          out.up_mbps = up;
        }
        if (form.down_mbps.trim()) {
          const down = Number(form.down_mbps);
          if (!Number.isInteger(down) || down <= 0) {
            return { settings: null, error: "Hysteria2 下行带宽 (down_mbps) 必须是正整数" };
          }
          out.down_mbps = down;
        }
        if (form.obfs_password.trim()) {
          out.obfs = {
            type: "salamander",
            password: form.obfs_password.trim(),
          };
        }
      } else if (form.type === "shadowsocks") {
        if (!form.ss_method.trim() || !form.password) {
          return { settings: null, error: "Shadowsocks 出站必须填写加密方式与密码" };
        }
        out.method = form.ss_method.trim();
        out.password = form.password;
      }

      if (form.type === "vless" || form.type === "trojan" || form.type === "hysteria2") {
        const shouldEmitTLS = form.type === "hysteria2" || form.tls_enabled;
        if (shouldEmitTLS) {
          const tls: Record<string, unknown> = { enabled: true };
          if (form.server_name.trim()) {
            tls.server_name = form.server_name.trim();
          }
          if (form.insecure) {
            tls.insecure = true;
          }
          if (form.type === "hysteria2") {
            tls.alpn = ["h3"];
          }
          if (form.utls_fingerprint.trim()) {
            tls.utls = {
              enabled: true,
              fingerprint: form.utls_fingerprint.trim(),
            };
          }
          if (form.type === "vless" && form.reality_public_key.trim()) {
            const reality: Record<string, unknown> = {
              enabled: true,
              public_key: form.reality_public_key.trim(),
            };
            if (form.reality_short_id.trim()) {
              reality.short_id = form.reality_short_id.trim();
            }
            tls.reality = reality;
          }
          out.tls = tls;
        }
      }

      if (form.type === "vless" || form.type === "trojan") {
        if (form.transport_type === "ws") {
          const tr: Record<string, unknown> = { type: "ws" };
          if (form.ws_path.trim()) {
            tr.path = form.ws_path.trim();
          }
          if (form.ws_host.trim()) {
            tr.headers = { Host: form.ws_host.trim() };
          }
          out.transport = tr;
        } else if (form.transport_type === "grpc") {
          const tr: Record<string, unknown> = { type: "grpc" };
          if (form.grpc_service_name.trim()) {
            tr.service_name = form.grpc_service_name.trim();
          }
          out.transport = tr;
        }
      }
      return { settings: out };
    }
    case "selector":
    case "urltest": {
      const mergedTags = Array.from(
        new Set([...form.group_outbounds, ...splitTagList(form.group_extra_tags_raw)]),
      );
      if (mergedTags.length === 0) {
        return { settings: null, error: "策略组至少需要选择一个候选出站 Tag" };
      }
      const out: Record<string, unknown> = {
        outbounds: mergedTags,
      };
      if (form.type === "selector") {
        if (form.selector_default.trim()) {
          out.default = form.selector_default.trim();
        }
        if (form.selector_interrupt) {
          out.interrupt_exist_connections = true;
        }
      } else {
        out.url = form.urltest_url.trim() || "https://www.gstatic.com/generate_204";
        out.interval = form.urltest_interval.trim() || "3m";
        const tol = form.urltest_tolerance.trim() ? Number(form.urltest_tolerance) : 50;
        if (!Number.isInteger(tol) || tol <= 0) {
          return { settings: null, error: "urltest 容差 (tolerance) 必须是正整数" };
        }
        out.tolerance = tol;
      }
      return { settings: out };
    }
    default:
      return { settings: null, error: `不支持的出站类型: ${String(form.type)}` };
  }
}

export function isLoopbackTunnelOutbound<
  TTunnel extends Pick<
    ReverseTunnel,
    "id" | "name" | "entry_machine_id" | "entry_local_port"
  > &
    Partial<Pick<ReverseTunnel, "enabled">> = ReverseTunnel,
>(
  form: Pick<OutboundFormState, "type" | "server" | "server_port">,
  machineId?: string,
  reverseTunnels?: readonly TTunnel[],
): { isLoopback: boolean; matchedTunnel: TTunnel | null } {
  const isTunnelInnerType =
    form.type === "hysteria2" ||
    form.type === "vless" ||
    form.type === "trojan";
  const server = form.server.trim().toLowerCase();
  const isLoopbackHost =
    server === "127.0.0.1" ||
    server === "localhost" ||
    server === "::1" ||
    server === "[::1]";
  const portText = form.server_port.trim();
  const port = Number(portText);
  const isValidPort =
    portText !== "" && Number.isInteger(port) && port >= 1 && port <= 65535;
  const isLoopback = isTunnelInnerType && isLoopbackHost && isValidPort;

  if (!isLoopback || !reverseTunnels || reverseTunnels.length === 0) {
    return { isLoopback, matchedTunnel: null };
  }

  let fallbackMatch: TTunnel | null = null;
  for (const t of reverseTunnels) {
    if (machineId && t.entry_machine_id !== machineId) {
      continue;
    }
    if (t.entry_local_port !== port) {
      continue;
    }
    if (t.enabled !== false) {
      return { isLoopback: true, matchedTunnel: t };
    }
    if (!fallbackMatch) {
      fallbackMatch = t;
    }
  }

  return { isLoopback: true, matchedTunnel: fallbackMatch };
}

export function isOutboundTrueDirect(outbound?: Outbound | null): boolean {
  if (!outbound || outbound.type !== "direct") {
    return false;
  }
  if (outbound.detour_outbound_id) {
    return false;
  }
  try {
    const parsed: unknown = JSON.parse(outbound.settings_json || "{}");
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      if (typeof obj.override_address === "string" && obj.override_address.trim() !== "") {
        return false;
      }
      if (typeof obj.override_port === "number" && obj.override_port > 0) {
        return false;
      }
    }
  } catch {
    return false;
  }
  return true;
}

export function validateOutboundDraft(params: {
  machine_id: string;
  tag: string;
  type: OutboundType;
  detour_outbound_id?: string | null;
  editing_outbound_id?: string | null;
  form: OutboundFormState;
  machine_outbounds?: Outbound[];
}): { settings_json?: string; error?: string } {
  if (!params.machine_id.trim()) {
    return { error: "请选择所属边缘服务器" };
  }
  if (!params.tag.trim()) {
    return { error: "请输入出站 Tag" };
  }
  if (params.detour_outbound_id) {
    if (params.editing_outbound_id && params.detour_outbound_id === params.editing_outbound_id) {
      return { error: "链式前置出站不能指向自身" };
    }
    const detour = (params.machine_outbounds ?? []).find(
      (o) => o.id === params.detour_outbound_id,
    );
    if (detour && NON_DETOURABLE_OUTBOUND_TYPES.has(detour.type)) {
      return { error: `不支持将 ${detour.type} 类型出站「${detour.tag}」作为链式前置` };
    }
  }
  const built = buildOutboundTemplateSettings(params.form);
  if (built.error || !built.settings) {
    return { error: built.error ?? "出站参数无效" };
  }
  return { settings_json: JSON.stringify(built.settings) };
}

export interface RouteRuleMatchFormState {
  preset: RoutePresetKind;
  rule_set: string[];
  extra_rule_set_raw: string;
  domain_suffix_raw: string;
  domain_raw: string;
  ip_cidr_raw: string;
  inbound_tags: string[];
  extra_inbound_raw: string;
  port_raw: string;
  use_raw_match: boolean;
  raw_match_json: string;
  has_extra_keys: boolean;
}

export function buildRouteRuleMatchObject(
  input: Partial<RouteRuleMatchFormState>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  let ruleSets = Array.from(
    new Set([
      ...(input.rule_set ?? []).map((s) => s.trim()).filter(Boolean),
      ...splitTagList(input.extra_rule_set_raw ?? ""),
    ]),
  );

  if (input.preset === "ai_to_landing" && ruleSets.length === 0) {
    ruleSets = ["geosite-openai", "geosite-anthropic"];
  } else if (input.preset === "china_direct" && ruleSets.length === 0) {
    ruleSets = ["geosite-cn", "geoip-cn"];
  } else if (input.preset === "ad_block" && ruleSets.length === 0) {
    ruleSets = ["geosite-category-ads-all"];
  }

  if (ruleSets.length > 0) {
    out.rule_set = ruleSets;
  }

  const suffixes = splitTagList(input.domain_suffix_raw ?? "");
  if (suffixes.length > 0) {
    out.domain_suffix = suffixes;
  }
  const domains = splitTagList(input.domain_raw ?? "");
  if (domains.length > 0) {
    out.domain = domains;
  }
  const cidrs = splitTagList(input.ip_cidr_raw ?? "");
  if (cidrs.length > 0) {
    out.ip_cidr = cidrs;
  }
  const inbounds = Array.from(
    new Set([
      ...(input.inbound_tags ?? []).map((s) => s.trim()).filter(Boolean),
      ...splitTagList(input.extra_inbound_raw ?? ""),
    ]),
  );
  if (inbounds.length > 0) {
    out.inbound = inbounds;
  }
  const parsedPorts = parsePortList(input.port_raw ?? "");
  if (!parsedPorts.error && parsedPorts.ports.length > 0) {
    out.port = parsedPorts.ports;
  }
  return out;
}

export function validateRouteRuleMatchForm(
  input: Partial<RouteRuleMatchFormState>,
): { match?: Record<string, unknown>; error?: string } {
  const parsedPorts = parsePortList(input.port_raw ?? "");
  if (parsedPorts.error) {
    return { error: parsedPorts.error };
  }
  return { match: buildRouteRuleMatchObject(input) };
}

const KNOWN_ROUTE_MATCH_KEYS = new Set([
  "rule_set",
  "domain_suffix",
  "domain",
  "ip_cidr",
  "inbound",
  "port",
]);

export function parseRouteRuleMatchObject(
  rawJson?: string | null,
  knownInboundTags: string[] = [],
): RouteRuleMatchFormState {
  const trimmed = (rawJson ?? "").trim();
  const base: RouteRuleMatchFormState = {
    preset: "custom",
    rule_set: [],
    extra_rule_set_raw: "",
    domain_suffix_raw: "",
    domain_raw: "",
    ip_cidr_raw: "",
    inbound_tags: [],
    extra_inbound_raw: "",
    port_raw: "",
    use_raw_match: false,
    raw_match_json: trimmed || "{}",
    has_extra_keys: false,
  };
  if (!trimmed || trimmed === "{}") {
    return base;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    base.use_raw_match = true;
    base.has_extra_keys = true;
    return base;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    base.use_raw_match = true;
    base.has_extra_keys = true;
    return base;
  }
  const obj = parsed as Record<string, unknown>;
  const knownBuiltinRuleSets = new Set(BUILTIN_RULE_SET_FALLBACK.map((r) => r.tag));
  if (Array.isArray(obj.rule_set)) {
    const allRS = obj.rule_set.filter((v): v is string => typeof v === "string");
    base.rule_set = allRS.filter((t) => knownBuiltinRuleSets.has(t));
    base.extra_rule_set_raw = allRS.filter((t) => !knownBuiltinRuleSets.has(t)).join(", ");
  }
  if (Array.isArray(obj.domain_suffix)) {
    base.domain_suffix_raw = obj.domain_suffix
      .filter((v): v is string => typeof v === "string")
      .join(", ");
  }
  if (Array.isArray(obj.domain)) {
    base.domain_raw = obj.domain
      .filter((v): v is string => typeof v === "string")
      .join(", ");
  }
  if (Array.isArray(obj.ip_cidr)) {
    base.ip_cidr_raw = obj.ip_cidr
      .filter((v): v is string => typeof v === "string")
      .join(", ");
  }
  if (Array.isArray(obj.inbound)) {
    const allInb = obj.inbound.filter((v): v is string => typeof v === "string");
    const knownInbSet = new Set(knownInboundTags);
    if (knownInbSet.size > 0) {
      base.inbound_tags = allInb.filter((t) => knownInbSet.has(t));
      base.extra_inbound_raw = allInb.filter((t) => !knownInbSet.has(t)).join(", ");
    } else {
      base.extra_inbound_raw = allInb.join(", ");
    }
  }
  if (Array.isArray(obj.port)) {
    base.port_raw = obj.port
      .filter((v): v is number => typeof v === "number")
      .join(", ");
  }

  const extras = Object.keys(obj).filter((k) => !KNOWN_ROUTE_MATCH_KEYS.has(k));
  base.has_extra_keys = extras.length > 0;
  if (extras.length > 0) {
    base.use_raw_match = true;
  }
  return base;
}

export function validateRouteRuleMatchJSON(
  rawJson: string,
  isTrueDirectTarget: boolean,
): { parsed?: Record<string, unknown>; error?: string } {
  const trimmed = rawJson.trim() || "{}";
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { error: "match_json 格式无效，必须是合法 JSON 对象" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { error: "match_json 必须是合法 JSON 对象" };
  }
  const obj = parsed as Record<string, unknown>;
  if (!isTrueDirectTarget) {
    if (typeof obj.action === "string" && obj.action.trim().toLowerCase() === "resolve") {
      return {
        error:
          '跨机解析保护：禁止对非直连或带前置/覆盖的出站设置 action: "resolve"，以保证最终 DNS 在落地边缘服务器解析',
      };
    }
    if (obj.domain_strategy !== undefined && obj.domain_strategy !== null) {
      if (typeof obj.domain_strategy !== "string" || obj.domain_strategy.trim() !== "") {
        return {
          error:
            "跨机解析保护：禁止对非直连或带前置/覆盖的出站设置 domain_strategy",
        };
      }
    }
  }
  return { parsed: obj };
}

export function summarizeRouteMatchJSON(raw: string): string {
  try {
    const parsed: unknown = JSON.parse(raw || "{}");
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return raw || "全部流量 (兜底匹配)";
    }
    const obj = parsed as Record<string, unknown>;
    const parts: string[] = [];
    if (Array.isArray(obj.rule_set) && obj.rule_set.length > 0) {
      parts.push(`规则集: ${obj.rule_set.join(", ")}`);
    }
    if (Array.isArray(obj.geosite) && obj.geosite.length > 0) {
      parts.push(`GeoSite(旧): ${obj.geosite.join(", ")}`);
    }
    if (Array.isArray(obj.geoip) && obj.geoip.length > 0) {
      parts.push(`GeoIP(旧): ${obj.geoip.join(", ")}`);
    }
    if (Array.isArray(obj.domain_suffix) && obj.domain_suffix.length > 0) {
      parts.push(`域名后缀: ${obj.domain_suffix.join(", ")}`);
    }
    if (Array.isArray(obj.domain) && obj.domain.length > 0) {
      parts.push(`域名: ${obj.domain.join(", ")}`);
    }
    if (Array.isArray(obj.ip_cidr) && obj.ip_cidr.length > 0) {
      parts.push(`CIDR: ${obj.ip_cidr.join(", ")}`);
    }
    if (Array.isArray(obj.inbound) && obj.inbound.length > 0) {
      parts.push(`入站: ${obj.inbound.join(", ")}`);
    }
    if (Array.isArray(obj.port) && obj.port.length > 0) {
      parts.push(`端口: ${obj.port.join(", ")}`);
    }
    if (Array.isArray(obj.network) && obj.network.length > 0) {
      parts.push(`协议: ${obj.network.join(", ")}`);
    }
    if (parts.length > 0) {
      return parts.join(" · ");
    }
    return Object.keys(obj).length > 0 ? raw : "全部流量 (兜底匹配)";
  } catch {
    return raw || "全部流量 (兜底匹配)";
  }
}

export interface ChainHopDraft {
  id: string;
  mode: "existing" | "inline";
  outbound_id: string;
  tag: string;
  type: OutboundType;
  server: string;
  server_port: string;
  uuid: string;
  flow: string;
  password: string;
  ss_method: string;
  username: string;
  socks_version: string;
  tls_enabled: boolean;
  server_name: string;
  insecure: boolean;
  warp_private_key: string;
  warp_public_key: string;
  warp_endpoint: string;
  warp_addresses_raw: string;
  use_raw_json: boolean;
  raw_settings_json: string;
}

export function createEmptyChainHopDraft(id = "hop-1"): ChainHopDraft {
  return {
    id,
    mode: "inline",
    outbound_id: "",
    tag: "",
    type: "vless",
    server: "",
    server_port: "443",
    uuid: "",
    flow: "",
    password: "",
    ss_method: "2022-blake3-aes-128-gcm",
    username: "",
    socks_version: "5",
    tls_enabled: true,
    server_name: "",
    insecure: false,
    warp_private_key: "",
    warp_public_key: DEFAULT_CLOUDFLARE_WARP_PUBLIC_KEY,
    warp_endpoint: DEFAULT_WARP_ENDPOINT,
    warp_addresses_raw: DEFAULT_WARP_ADDRESSES.join(", "),
    use_raw_json: false,
    raw_settings_json: "{}",
  };
}

export interface RelayChainDraftState {
  mode: ChainMode;
  entry_machine_id: string;
  entry_inbound_id: string;
  landing_machine_id: string;
  landing_inbound_source: "existing" | "create";
  landing_inbound_id: string;
  landing_inbound_tag: string;
  landing_inbound_protocol: "vless" | "trojan" | "hysteria2";
  landing_inbound_port: string;
  landing_inbound_tls_mode: "none" | "reality";
  landing_inbound_transport: "tcp" | "ws";
  landing_inbound_ws_path: string;
  landing_inbound_server_name: string;
  landing_inbound_handshake_server: string;
  landing_inbound_handshake_port: string;
  reverse_tunnel_id: string;
  reverse_tunnel_forward_mode: "auto" | "direct";
  outbound_type: OutboundType | "";
  outbound_tag: string;
  detour_outbound_id: string;
  hops: ChainHopDraft[];
  group_outbound_type: "" | "selector" | "urltest";
  group_outbound_tag: string;
  warp_private_key: string;
  warp_public_key: string;
  warp_endpoint: string;
  warp_addresses_raw: string;
  warp_reserved_raw: string;
  warp_mtu: string;
  socks_type: "socks" | "http";
  socks_server: string;
  socks_port: string;
  socks_username: string;
  socks_password: string;
  socks_version: string;
  route_mode: ChainRouteMode;
  rule_set: string[];
  extra_rule_set_raw: string;
  domain_suffix_raw: string;
  domain_raw: string;
  ip_cidr_raw: string;
  route_priority: string;
  use_raw_route_match: boolean;
  route_match_json: string;
  node_name: string;
  server_addr: string;
  server_port: string;
  rate: string;
  tags_raw: string;
  group_ids: string[];
}

export interface RelayChainContext {
  machines?: Machine[];
  inbounds?: Inbound[];
  outbounds?: Outbound[];
  reverseTunnels?: ReverseTunnel[];
  defaultEntryMachineId?: string;
}

export function createDefaultRelayChainDraft(
  context: RelayChainContext = {},
): RelayChainDraftState {
  const machines = context.machines ?? [];
  const inbounds = context.inbounds ?? [];
  const reverseTunnels = context.reverseTunnels ?? [];

  const entryMachine =
    machines.find((m) => m.id === context.defaultEntryMachineId) ??
    machines.find((m) => m.network_mode === "public") ??
    machines[0];
  const entryMachineId = entryMachine?.id ?? "";
  const entryInbounds = inbounds.filter(
    (i) => i.machine_id === entryMachineId && i.enabled,
  );
  const entryInbound =
    entryInbounds.find((i) => i.listen_port === 443) ?? entryInbounds[0];

  const landingMachine =
    machines.find((m) => m.id !== entryMachineId && m.network_mode === "public") ??
    machines.find((m) => m.id !== entryMachineId);
  const landingMachineId = landingMachine?.id ?? "";
  const landingInbounds = inbounds.filter(
    (i) => i.machine_id === landingMachineId && i.enabled,
  );
  const landingInbound =
    landingInbounds.find((i) => i.listen_port === 443) ?? landingInbounds[0];

  const matchingTunnel = reverseTunnels.find(
    (t) => t.entry_machine_id === entryMachineId && t.enabled,
  );

  return {
    mode: "edgelink_machine",
    entry_machine_id: entryMachineId,
    entry_inbound_id: entryInbound?.id ?? "",
    landing_machine_id: landingMachineId,
    landing_inbound_source: landingInbound ? "existing" : "create",
    landing_inbound_id: landingInbound?.id ?? "",
    landing_inbound_tag: "",
    landing_inbound_protocol: "vless",
    landing_inbound_port: "1443",
    landing_inbound_tls_mode: "reality",
    landing_inbound_transport: "tcp",
    landing_inbound_ws_path: "/ws",
    landing_inbound_server_name: "www.microsoft.com",
    landing_inbound_handshake_server: "www.microsoft.com",
    landing_inbound_handshake_port: "443",
    reverse_tunnel_id: matchingTunnel?.id ?? "",
    reverse_tunnel_forward_mode: "auto",
    outbound_type: "",
    outbound_tag: "",
    detour_outbound_id: "",
    hops: [],
    group_outbound_type: "",
    group_outbound_tag: "",
    warp_private_key: "",
    warp_public_key: DEFAULT_CLOUDFLARE_WARP_PUBLIC_KEY,
    warp_endpoint: DEFAULT_WARP_ENDPOINT,
    warp_addresses_raw: DEFAULT_WARP_ADDRESSES.join(", "),
    warp_reserved_raw: "",
    warp_mtu: String(DEFAULT_WARP_MTU),
    socks_type: "socks",
    socks_server: "",
    socks_port: "1080",
    socks_username: "",
    socks_password: "",
    socks_version: "5",
    route_mode: "ai_split",
    rule_set: ["geosite-openai", "geosite-anthropic"],
    extra_rule_set_raw: "",
    domain_suffix_raw: "",
    domain_raw: "",
    ip_cidr_raw: "",
    route_priority: "10",
    use_raw_route_match: false,
    route_match_json: "{}",
    node_name: "",
    server_addr: entryMachine?.public_ip ?? "",
    server_port: entryInbound ? String(entryInbound.listen_port) : "",
    rate: "1",
    tags_raw: "",
    group_ids: [],
  };
}

function validateInlineHopDraft(
  idx: number,
  hop: ChainHopDraft,
): string | null {
  if (NON_DETOURABLE_OUTBOUND_TYPES.has(hop.type)) {
    return `第 ${idx + 1} 跳类型不能为 ${hop.type}（不支持作为前置跳点）`;
  }
  if (hop.use_raw_json) {
    const raw = hop.raw_settings_json.trim() || "{}";
    try {
      const parsed: unknown = JSON.parse(raw);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        return `第 ${idx + 1} 跳原始 settings_json 必须是合法 JSON 对象`;
      }
      return null;
    } catch {
      return `第 ${idx + 1} 跳原始 settings_json 格式无效`;
    }
  }
  if (hop.type === "direct") {
    return null;
  }
  if (hop.type === "wireguard") {
    const built = buildWARPSettings({
      private_key: hop.warp_private_key,
      public_key: hop.warp_public_key,
      endpoint: hop.warp_endpoint,
      addresses: splitTagList(hop.warp_addresses_raw),
    });
    return built.error ? `第 ${idx + 1} 跳 ${built.error}` : null;
  }
  if (hop.type === "socks" || hop.type === "http") {
    const built = buildResidentialSocksSettings({
      type: hop.type,
      server: hop.server,
      server_port: Number(hop.server_port),
      username: hop.username,
      password: hop.password,
      version: hop.socks_version,
      tls_enabled: hop.type === "http" ? hop.tls_enabled : false,
      server_name: hop.type === "http" && hop.tls_enabled ? hop.server_name : undefined,
      insecure: hop.type === "http" && hop.tls_enabled ? hop.insecure : undefined,
    });
    return built.error ? `第 ${idx + 1} 跳 ${built.error}` : null;
  }
  const port = Number(hop.server_port);
  if (!hop.server.trim()) {
    return `第 ${idx + 1} 跳远端服务器地址不能为空`;
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return `第 ${idx + 1} 跳端口必须是 1-65535 的整数`;
  }
  if (hop.type === "vless" && !hop.uuid.trim()) {
    return `第 ${idx + 1} 跳 VLESS UUID 不能为空`;
  }
  if ((hop.type === "trojan" || hop.type === "hysteria2") && !hop.password) {
    return `第 ${idx + 1} 跳 ${hop.type} 密码不能为空`;
  }
  if (hop.type === "shadowsocks" && (!hop.ss_method.trim() || !hop.password)) {
    return `第 ${idx + 1} 跳 Shadowsocks 必须填写加密方式与密码`;
  }
  return null;
}

export function validateRelayChainDraft(
  draft: RelayChainDraftState,
  context: RelayChainContext = {},
): string[] {
  const errors: string[] = [];
  const inbounds = context.inbounds ?? [];
  const outbounds = context.outbounds ?? [];
  const reverseTunnels = context.reverseTunnels ?? [];

  if (!draft.entry_machine_id.trim()) {
    errors.push("请选择入口边缘服务器");
  }

  // Mode-specific checks
  if (draft.mode === "edgelink_machine") {
    if (!draft.landing_machine_id.trim()) {
      errors.push("请选择落地边缘服务器");
    } else if (draft.landing_machine_id === draft.entry_machine_id) {
      errors.push("入口边缘服务器与落地边缘服务器不能相同（禁止自环）");
    }

    if (draft.landing_inbound_source === "existing") {
      if (!draft.landing_inbound_id.trim()) {
        errors.push("请选择落地边缘服务器已有入站，或切换为「自动新建专用中继入站」");
      } else {
        const selectedLandingInb = inbounds.find(
          (i) => i.id === draft.landing_inbound_id,
        );
        if (selectedLandingInb) {
          if (selectedLandingInb.machine_id !== draft.landing_machine_id) {
            errors.push("所选落地入站不属于当前落地边缘服务器");
          }
          if (!selectedLandingInb.enabled) {
            errors.push("所选落地入站处于停用状态");
          }
          if (
            draft.outbound_type &&
            draft.outbound_type !== selectedLandingInb.protocol
          ) {
            errors.push(
              `中继出站类型 (${draft.outbound_type}) 与落地入站协议 (${selectedLandingInb.protocol}) 不一致`,
            );
          }
        } else if (context.inbounds !== undefined) {
          errors.push("所选落地入站不存在");
        }
      }
    } else {
      const port = Number(draft.landing_inbound_port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        errors.push("自动创建落地入站的监听端口必须是 1-65535 的整数");
      }
      if (
        draft.landing_inbound_protocol === "hysteria2" &&
        draft.landing_inbound_tls_mode === "none"
      ) {
        errors.push(
          "Hysteria2 落地入站必须启用 TLS 证书，不支持自动创建无 TLS (none) 入站；请改用 VLESS / Trojan 或选择已有 Hysteria2 入站",
        );
      }
      if (
        draft.landing_inbound_tls_mode === "reality" &&
        draft.landing_inbound_protocol !== "vless"
      ) {
        errors.push("Reality 伪装 TLS 仅支持 VLESS 协议落地入站");
      }
      if (
        draft.outbound_type &&
        draft.outbound_type !== draft.landing_inbound_protocol
      ) {
        errors.push(
          `中继出站类型 (${draft.outbound_type}) 与自动创建的落地入站协议 (${draft.landing_inbound_protocol}) 不一致`,
        );
      }
    }
  } else if (draft.mode === "reverse_tunnel") {
    if (!draft.reverse_tunnel_id.trim()) {
      errors.push("请选择一条点对点反向隧道");
    } else {
      const tun = reverseTunnels.find((t) => t.id === draft.reverse_tunnel_id);
      if (tun) {
        if (tun.entry_machine_id !== draft.entry_machine_id) {
          errors.push("所选反向隧道不属于当前入口边缘服务器");
        }
        if (!tun.enabled) {
          errors.push("所选反向隧道当前处于停用状态");
        }
        if (draft.reverse_tunnel_forward_mode !== "direct") {
          const targetInb = inbounds.find((i) => i.id === tun.target_inbound_id);
          if (
            targetInb &&
            draft.outbound_type &&
            draft.outbound_type !== "direct" &&
            draft.outbound_type !== targetInb.protocol
          ) {
            errors.push(
              `中继出站类型 (${draft.outbound_type}) 与隧道目标入站协议 (${targetInb.protocol}) 不一致`,
            );
          }
        }
      }
    }
  } else if (draft.mode === "warp") {
    const resParsed = parseByteList(draft.warp_reserved_raw);
    if (resParsed.error) {
      errors.push(resParsed.error);
    } else {
      const mtuNum = draft.warp_mtu.trim() ? Number(draft.warp_mtu) : DEFAULT_WARP_MTU;
      const warpRes = buildWARPSettings({
        private_key: draft.warp_private_key,
        public_key: draft.warp_public_key,
        endpoint: draft.warp_endpoint,
        addresses: splitTagList(draft.warp_addresses_raw),
        reserved: resParsed.bytes,
        mtu: mtuNum,
      });
      if (warpRes.error) {
        errors.push(warpRes.error);
      }
    }
  } else if (draft.mode === "residential_socks") {
    const built = buildResidentialSocksSettings({
      type: draft.socks_type,
      server: draft.socks_server,
      server_port: Number(draft.socks_port),
      username: draft.socks_username,
      password: draft.socks_password,
      version: draft.socks_version,
    });
    if (built.error) {
      errors.push(built.error);
    }
  }

  // Detour + hops + tag collision checks
  const entryOutbounds = outbounds.filter(
    (o) => o.machine_id === draft.entry_machine_id,
  );
  const existingById = new Map(entryOutbounds.map((o) => [o.id, o]));
  const usedTags = new Set<string>(RESERVED_OUTBOUND_TAGS);
  for (const out of entryOutbounds) {
    usedTags.add(out.tag.trim());
  }

  let hasPrevDetour = false;
  if (draft.detour_outbound_id.trim()) {
    const detour = existingById.get(draft.detour_outbound_id);
    if (!detour) {
      if (context.outbounds !== undefined) {
        errors.push("所选前置出站不属于当前入口边缘服务器或不存在");
      }
    } else if (NON_DETOURABLE_OUTBOUND_TYPES.has(detour.type)) {
      errors.push(`前置出站「${detour.tag}」(${detour.type}) 不能作为链式跳点`);
    }
    hasPrevDetour = true;
  }

  for (let i = 0; i < draft.hops.length; i += 1) {
    const hop = draft.hops[i];
    if (hop.mode === "existing") {
      if (!hop.outbound_id.trim()) {
        errors.push(`第 ${i + 1} 跳未选择已有出站`);
        continue;
      }
      if (hasPrevDetour) {
        errors.push(
          `第 ${i + 1} 跳引用了已有出站，但已有出站不能排在前置出站或其他跳点之后`,
        );
      }
      const existing = existingById.get(hop.outbound_id);
      if (!existing) {
        if (context.outbounds !== undefined) {
          errors.push(`第 ${i + 1} 跳所选已有出站不属于当前入口边缘服务器或不存在`);
        }
      } else if (NON_DETOURABLE_OUTBOUND_TYPES.has(existing.type)) {
        errors.push(`第 ${i + 1} 跳出站「${existing.tag}」(${existing.type}) 不能作为前置跳点`);
      }
      hasPrevDetour = true;
      continue;
    }

    const hopTag = hop.tag.trim();
    if (hopTag) {
      if (RESERVED_OUTBOUND_TAGS.has(hopTag.toLowerCase())) {
        errors.push(`第 ${i + 1} 跳 Tag「${hopTag}」为保留名称 (direct/block/reject)`);
      } else if (usedTags.has(hopTag)) {
        errors.push(`第 ${i + 1} 跳 Tag「${hopTag}」与已有出站或前置跳点冲突`);
      } else {
        usedTags.add(hopTag);
      }
    }
    const inlineErr = validateInlineHopDraft(i, hop);
    if (inlineErr) {
      errors.push(inlineErr);
    }
    hasPrevDetour = true;
  }

  const landingTag = draft.outbound_tag.trim();
  if (landingTag) {
    if (RESERVED_OUTBOUND_TAGS.has(landingTag.toLowerCase())) {
      errors.push(`落地出站 Tag「${landingTag}」为保留名称 (direct/block/reject)`);
    } else if (usedTags.has(landingTag)) {
      errors.push(`落地出站 Tag「${landingTag}」与已有出站或跳点冲突`);
    } else {
      usedTags.add(landingTag);
    }
  }

  if (
    draft.group_outbound_type !== "" &&
    draft.group_outbound_type !== "selector" &&
    draft.group_outbound_type !== "urltest"
  ) {
    errors.push("策略组类型仅支持 selector 或 urltest");
  }
  const groupTag = draft.group_outbound_tag.trim();
  if (draft.group_outbound_type && groupTag) {
    if (RESERVED_OUTBOUND_TAGS.has(groupTag.toLowerCase())) {
      errors.push(`策略组 Tag「${groupTag}」为保留名称`);
    } else if (usedTags.has(groupTag)) {
      errors.push(`策略组 Tag「${groupTag}」与已有出站或跳点冲突`);
    }
  }

  // Route checks
  const prio = Number(draft.route_priority);
  if (!Number.isInteger(prio) || prio < 0) {
    errors.push("路由优先级必须是 >= 0 的整数");
  }
  // Chain landing outbounds are never un-overridden direct outbounds
  // (reverse_tunnel direct sets override_address/override_port),
  // so action: "resolve" and domain_strategy must always be rejected.
  if (draft.use_raw_route_match) {
    const res = validateRouteRuleMatchJSON(draft.route_match_json, false);
    if (res.error) {
      errors.push(res.error);
    }
  }

  if (draft.server_port.trim()) {
    const sp = Number(draft.server_port);
    if (!Number.isInteger(sp) || sp < 1 || sp > 65535) {
      errors.push("订阅节点端口必须是 1-65535 的整数");
    }
  }
  if (draft.rate.trim()) {
    const rateVal = Number(draft.rate);
    if (!Number.isFinite(rateVal) || rateVal <= 0) {
      errors.push("流量倍率必须是大于 0 的数字");
    }
  }

  return errors;
}

function buildHopSettingsPayload(hop: ChainHopDraft): Record<string, unknown> {
  if (hop.type === "wireguard") {
    const built = buildWARPSettings({
      private_key: hop.warp_private_key,
      public_key: hop.warp_public_key,
      endpoint: hop.warp_endpoint,
      addresses: splitTagList(hop.warp_addresses_raw),
    });
    return built.settings ?? {};
  }
  if (hop.type === "socks" || hop.type === "http") {
    const built = buildResidentialSocksSettings({
      type: hop.type,
      server: hop.server,
      server_port: Number(hop.server_port),
      username: hop.username,
      password: hop.password,
      version: hop.socks_version,
      tls_enabled: hop.type === "http" ? hop.tls_enabled : false,
      server_name: hop.type === "http" && hop.tls_enabled ? hop.server_name : undefined,
      insecure: hop.type === "http" && hop.tls_enabled ? hop.insecure : undefined,
    });
    return built.settings ?? {};
  }
  const port = Number(hop.server_port);
  const out: Record<string, unknown> = {
    server: hop.server.trim(),
    server_port: Number.isInteger(port) ? port : 443,
  };
  if (hop.type === "vless") {
    out.uuid = hop.uuid.trim();
    if (hop.flow.trim()) out.flow = hop.flow.trim();
  } else if (hop.type === "trojan" || hop.type === "hysteria2") {
    out.password = hop.password;
  } else if (hop.type === "shadowsocks") {
    out.method = hop.ss_method.trim();
    out.password = hop.password;
  }
  if (
    hop.type === "vless" ||
    hop.type === "trojan" ||
    hop.type === "hysteria2"
  ) {
    if (hop.type === "hysteria2" || hop.tls_enabled) {
      const tls: Record<string, unknown> = { enabled: true };
      if (hop.server_name.trim()) tls.server_name = hop.server_name.trim();
      if (hop.insecure) tls.insecure = true;
      if (hop.type === "hysteria2") tls.alpn = ["h3"];
      out.tls = tls;
    }
  }
  return out;
}

export function buildChainRequestPayload(
  draft: RelayChainDraftState,
  options: { hasEntryInbound?: boolean } = {},
): ChainRequest {
  const hasEntryInbound = options.hasEntryInbound ?? true;
  const payload: ChainRequest = {
    mode: draft.mode,
    entry_machine_id: draft.entry_machine_id.trim(),
  };

  if (draft.entry_inbound_id.trim() && hasEntryInbound) {
    payload.entry_inbound_id = draft.entry_inbound_id.trim();
  }

  if (draft.mode === "edgelink_machine") {
    payload.landing_machine_id = draft.landing_machine_id.trim();
    if (draft.landing_inbound_source === "existing" && draft.landing_inbound_id.trim()) {
      payload.landing_inbound_id = draft.landing_inbound_id.trim();
    } else {
      const port = Number(draft.landing_inbound_port) || 1443;
      const landingInbound: ChainRequest["landing_inbound"] = {
        protocol: draft.landing_inbound_protocol,
        listen_port: port,
        tls_mode: draft.landing_inbound_tls_mode,
        transport: draft.landing_inbound_transport,
      };
      if (draft.landing_inbound_tag.trim()) {
        landingInbound.tag = draft.landing_inbound_tag.trim();
      }
      if (draft.landing_inbound_transport === "ws" && draft.landing_inbound_ws_path.trim()) {
        landingInbound.ws_path = draft.landing_inbound_ws_path.trim();
      }
      if (draft.landing_inbound_tls_mode === "reality") {
        if (draft.landing_inbound_server_name.trim()) {
          landingInbound.server_name = draft.landing_inbound_server_name.trim();
        }
        if (draft.landing_inbound_handshake_server.trim()) {
          landingInbound.handshake_server = draft.landing_inbound_handshake_server.trim();
        }
        const hp = Number(draft.landing_inbound_handshake_port);
        if (Number.isInteger(hp) && hp > 0) {
          landingInbound.handshake_port = hp;
        }
      }
      payload.landing_inbound = landingInbound;
    }
    if (draft.outbound_type) {
      payload.outbound_type = draft.outbound_type;
    }
  } else if (draft.mode === "reverse_tunnel") {
    payload.reverse_tunnel_id = draft.reverse_tunnel_id.trim();
    if (draft.reverse_tunnel_forward_mode === "direct") {
      payload.outbound_type = "direct";
    } else if (draft.outbound_type) {
      payload.outbound_type = draft.outbound_type;
    }
  } else if (draft.mode === "warp") {
    const resParsed = parseByteList(draft.warp_reserved_raw);
    const addresses = splitTagList(draft.warp_addresses_raw);
    const mtu = Number(draft.warp_mtu) || DEFAULT_WARP_MTU;
    payload.warp = {
      private_key: draft.warp_private_key.trim(),
      public_key: draft.warp_public_key.trim() || DEFAULT_CLOUDFLARE_WARP_PUBLIC_KEY,
      endpoint: draft.warp_endpoint.trim() || DEFAULT_WARP_ENDPOINT,
      addresses: addresses.length > 0 ? addresses : [...DEFAULT_WARP_ADDRESSES],
      ...(resParsed.bytes.length > 0 ? { reserved: resParsed.bytes } : {}),
      mtu,
    };
  } else if (draft.mode === "residential_socks") {
    payload.socks = {
      type: draft.socks_type,
      server: draft.socks_server.trim(),
      server_port: Number(draft.socks_port),
      ...(draft.socks_username.trim() ? { username: draft.socks_username.trim() } : {}),
      ...(draft.socks_password ? { password: draft.socks_password } : {}),
      ...(draft.socks_type === "socks" && draft.socks_version.trim()
        ? { version: draft.socks_version.trim() }
        : {}),
    };
  }

  if (draft.outbound_tag.trim()) {
    payload.outbound_tag = draft.outbound_tag.trim();
  }
  if (draft.detour_outbound_id.trim()) {
    payload.detour_outbound_id = draft.detour_outbound_id.trim();
  }

  if (draft.hops.length > 0) {
    const hops: ChainHopInput[] = draft.hops.map((hop) => {
      if (hop.mode === "existing") {
        return { outbound_id: hop.outbound_id.trim() };
      }
      const item: ChainHopInput = {
        type: hop.type,
      };
      if (hop.tag.trim()) {
        item.tag = hop.tag.trim();
      }
      if (hop.use_raw_json) {
        item.settings_json = hop.raw_settings_json.trim() || "{}";
      } else {
        item.settings = buildHopSettingsPayload(hop);
      }
      return item;
    });
    payload.hops = hops;
  }

  if (draft.group_outbound_type) {
    payload.group_outbound_type = draft.group_outbound_type;
    if (draft.group_outbound_tag.trim()) {
      payload.group_outbound_tag = draft.group_outbound_tag.trim();
    }
  }

  payload.route_mode = draft.route_mode;
  const prio = Number(draft.route_priority);
  if (Number.isInteger(prio) && prio >= 0) {
    payload.route_priority = prio;
  }

  if (draft.route_mode === "ai_split" || draft.route_mode === "rule_set") {
    const combinedRuleSets = Array.from(
      new Set([...draft.rule_set, ...splitTagList(draft.extra_rule_set_raw)]),
    );
    if (combinedRuleSets.length > 0) {
      payload.rule_set = combinedRuleSets;
    }
  }
  const suffixes = splitTagList(draft.domain_suffix_raw);
  if (suffixes.length > 0) {
    payload.domain_suffix = suffixes;
  }
  const domains = splitTagList(draft.domain_raw);
  if (domains.length > 0) {
    payload.domain = domains;
  }
  const cidrs = splitTagList(draft.ip_cidr_raw);
  if (cidrs.length > 0) {
    payload.ip_cidr = cidrs;
  }
  if (draft.use_raw_route_match && draft.route_match_json.trim()) {
    payload.route_match_json = draft.route_match_json.trim();
  }

  if (hasEntryInbound) {
    if (draft.node_name.trim()) {
      payload.node_name = draft.node_name.trim();
    }
    if (draft.server_addr.trim()) {
      payload.server_addr = draft.server_addr.trim();
    }
    const sp = Number(draft.server_port);
    if (Number.isInteger(sp) && sp > 0) {
      payload.server_port = sp;
    }
    const rateVal = Number(draft.rate);
    if (Number.isFinite(rateVal) && rateVal > 0) {
      payload.rate = rateVal;
    }
    const tags = splitTagList(draft.tags_raw);
    if (tags.length > 0) {
      payload.tags = tags;
    }
    if (draft.group_ids.length > 0) {
      payload.group_ids = [...draft.group_ids];
    }
  }

  return payload;
}

// ---------------------------------------------------------------------------
// Phase 3.2: External Certificate DeployProviders & SSH Credential Helpers
// ---------------------------------------------------------------------------

export const CREDENTIAL_PROVIDER_LABELS: Record<string, string> = {
  cloudflare: "Cloudflare DNS (API Token)",
  alidns: "阿里云 DNS (Aliyun)",
  dnspod: "腾讯云 DNSPod (TC3)",
  webhook: "通用 HTTP Webhook",
  ssh: "通用 SSH 主机 (证书部署)",
};

export const DEPLOY_CATEGORY_LABELS: Record<string, string> = {
  cluster: "集群内部同步",
  cloud: "云服务商",
  host: "远程 / 本机主机",
  webhook: "Webhook 回调",
};

export const BUILTIN_DEPLOY_PROVIDERS_FALLBACK: DeployProviderInfo[] = [
  {
    id: "edge_machine",
    label: "边缘服务器同步",
    description: "通过中心节点 DesiredState 同步证书到指定边缘服务器本地目录，并自动触发重载。",
    category: "cluster",
    requires_credential: false,
    supports_target_paths: true,
    requires_target_paths: false,
    fields: [
      {
        key: "target_machine_id",
        label: "目标边缘服务器",
        type: "machine_select",
        required: true,
        target: "top_level",
        description: "选择接收证书的边缘服务器。",
      },
      {
        key: "target_path_cert",
        label: "证书文件路径",
        type: "text",
        required: false,
        target: "top_level",
        placeholder: "/etc/edgelink/certs/<id>/fullchain.pem",
        description: "留空则使用默认受管路径。",
      },
      {
        key: "target_path_key",
        label: "私钥文件路径",
        type: "text",
        required: false,
        target: "top_level",
        placeholder: "/etc/edgelink/certs/<id>/privkey.pem",
        description: "留空则使用默认受管路径。",
      },
    ],
  },
  {
    id: "cloudflare_ssl",
    label: "Cloudflare SSL (自定义证书)",
    description: "通过 Cloudflare API v4 上传或更新 Zone 的 Custom SSL 证书。",
    category: "cloud",
    credential_provider_type: "cloudflare",
    requires_credential: true,
    supports_target_paths: false,
    requires_target_paths: false,
    fields: [
      {
        key: "zone_id",
        label: "Zone ID",
        type: "text",
        required: false,
        target: "config",
        placeholder: "留空则从凭据或证书域名自动解析",
        description: "可选覆盖 Cloudflare 域名 Zone ID。",
      },
      {
        key: "bundle_method",
        label: "证书链打包策略",
        type: "select",
        required: false,
        target: "config",
        default_value: "ubiquitous",
        options: ["ubiquitous", "optimal", "force"],
        description: "Cloudflare Custom SSL bundle_method。",
      },
      {
        key: "geo_restrictions_label",
        label: "区域限制标签",
        type: "text",
        required: false,
        target: "config",
        placeholder: "us / eu / highest_security (可选)",
        description: "可选 Cloudflare Keyless/Geo 限制区域标签。",
      },
    ],
  },
  {
    id: "aliyun_cdn",
    label: "阿里云 CDN",
    description: "调用阿里云 CDN SetCdnDomainSSLCertificate 推送并启用 HTTPS 证书。",
    category: "cloud",
    credential_provider_type: "alidns",
    requires_credential: true,
    supports_target_paths: false,
    requires_target_paths: false,
    fields: [
      {
        key: "domain",
        label: "加速域名",
        type: "text",
        required: true,
        target: "config",
        placeholder: "cdn.example.com",
        description: "需要更新证书的阿里云 CDN 加速域名。",
      },
      {
        key: "cert_name",
        label: "证书名称",
        type: "text",
        required: false,
        target: "config",
        placeholder: "留空自动生成",
        description: "阿里云侧显示的证书名称。",
      },
    ],
  },
  {
    id: "aliyun_slb",
    label: "阿里云 SLB / CLB",
    description: "上传服务器证书到阿里云 SLB 并绑定到指定 HTTPS 监听端口。",
    category: "cloud",
    credential_provider_type: "alidns",
    requires_credential: true,
    supports_target_paths: false,
    requires_target_paths: false,
    fields: [
      {
        key: "region_id",
        label: "地域 ID (RegionId)",
        type: "text",
        required: true,
        target: "config",
        placeholder: "cn-hangzhou",
      },
      {
        key: "load_balancer_id",
        label: "负载均衡实例 ID",
        type: "text",
        required: true,
        target: "config",
        placeholder: "lb-bp1xxxxxxxx",
      },
      {
        key: "listener_port",
        label: "HTTPS 监听端口",
        type: "number",
        required: true,
        target: "config",
        default_value: 443,
        placeholder: "443",
      },
      {
        key: "cert_name",
        label: "证书名称",
        type: "text",
        required: false,
        target: "config",
        placeholder: "留空自动生成",
      },
    ],
  },
  {
    id: "aliyun_esa",
    label: "阿里云 ESA (边缘安全加速)",
    description: "调用阿里云 ESA SetCertificate 上传并绑定站点边缘证书。",
    category: "cloud",
    credential_provider_type: "alidns",
    requires_credential: true,
    supports_target_paths: false,
    requires_target_paths: false,
    fields: [
      {
        key: "site_id",
        label: "站点 ID (SiteId)",
        type: "text",
        required: true,
        target: "config",
        placeholder: "1234567890",
      },
      {
        key: "cert_id",
        label: "已有证书 ID",
        type: "text",
        required: false,
        target: "config",
        placeholder: "可选，更新已有 ESA 证书时填写",
      },
      {
        key: "cert_name",
        label: "证书名称",
        type: "text",
        required: false,
        target: "config",
        placeholder: "留空自动生成",
      },
      {
        key: "region",
        label: "服务区域",
        type: "text",
        required: false,
        target: "config",
        default_value: "cn-hangzhou",
        placeholder: "cn-hangzhou",
      },
    ],
  },
  {
    id: "tencent_cdn",
    label: "腾讯云 CDN",
    description: "上传证书至腾讯云 SSL 并更新指定 CDN 域名 HTTPS 证书配置。",
    category: "cloud",
    credential_provider_type: "dnspod",
    requires_credential: true,
    supports_target_paths: false,
    requires_target_paths: false,
    fields: [
      {
        key: "domain",
        label: "CDN 域名",
        type: "text",
        required: true,
        target: "config",
        placeholder: "cdn.example.com",
      },
      {
        key: "alias",
        label: "证书备注名",
        type: "text",
        required: false,
        target: "config",
        placeholder: "留空自动生成",
      },
    ],
  },
  {
    id: "tencent_clb",
    label: "腾讯云 CLB",
    description: "上传证书至腾讯云 SSL 并更新 CLB 监听器证书。",
    category: "cloud",
    credential_provider_type: "dnspod",
    requires_credential: true,
    supports_target_paths: false,
    requires_target_paths: false,
    fields: [
      {
        key: "region",
        label: "地域 (Region)",
        type: "text",
        required: true,
        target: "config",
        placeholder: "ap-guangzhou",
      },
      {
        key: "load_balancer_id",
        label: "CLB 实例 ID",
        type: "text",
        required: true,
        target: "config",
        placeholder: "lb-xxxxxxxx",
      },
      {
        key: "listener_id",
        label: "HTTPS 监听器 ID",
        type: "text",
        required: true,
        target: "config",
        placeholder: "lbl-xxxxxxxx",
      },
      {
        key: "alias",
        label: "证书备注名",
        type: "text",
        required: false,
        target: "config",
        placeholder: "留空自动生成",
      },
    ],
  },
  {
    id: "ssh",
    label: "通用 SSH 远程主机",
    description: "通过 SSH 原子写入证书/私钥文件到任意远程 Linux 主机，并可选执行服务重载命令。",
    category: "host",
    credential_provider_type: "ssh",
    requires_credential: true,
    supports_target_paths: true,
    requires_target_paths: true,
    fields: [
      {
        key: "target_path_cert",
        label: "远程证书路径",
        type: "text",
        required: true,
        target: "top_level",
        placeholder: "/etc/nginx/ssl/fullchain.pem",
      },
      {
        key: "target_path_key",
        label: "远程私钥路径",
        type: "text",
        required: true,
        target: "top_level",
        placeholder: "/etc/nginx/ssl/privkey.pem",
      },
      {
        key: "host_key_fingerprint",
        label: "主机公钥指纹 (SHA256)",
        type: "text",
        required: false,
        target: "config",
        placeholder: "SHA256:...",
        description: "强安全校验：若凭据未填写且未开启跳过校验，则必须提供。",
      },
      {
        key: "insecure_skip_host_key",
        label: "跳过主机指纹校验 (不推荐)",
        type: "boolean",
        required: false,
        target: "config",
        default_value: false,
        description: "仅在受控内网测试环境使用，生产环境请配置 SHA256 指纹。",
      },
      {
        key: "post_command",
        label: "部署后执行命令",
        type: "text",
        required: false,
        target: "config",
        placeholder: "nginx -t && systemctl reload nginx",
        description: "证书写入成功后在远程主机执行的命令（超时 30 秒）。",
      },
    ],
  },
  {
    id: "webhook",
    label: "增强 HTTP Webhook",
    description: "将证书与私钥 JSON 推送到自定义 HTTP(S) 端点，支持 HMAC-SHA256 签名与自定义请求头。",
    category: "webhook",
    credential_provider_type: "webhook",
    requires_credential: false,
    supports_target_paths: false,
    requires_target_paths: false,
    fields: [
      {
        key: "url",
        label: "Webhook URL",
        type: "text",
        required: false,
        target: "config",
        placeholder: "https://hooks.example.com/cert",
        description: "若已选择 Webhook 凭据可留空以沿用凭据 URL。",
      },
      {
        key: "hmac_secret",
        label: "HMAC 签名密钥",
        type: "password",
        required: false,
        target: "config",
        placeholder: "用于生成 X-EdgeLink-Signature: sha256=...",
      },
      {
        key: "bearer_token",
        label: "Bearer Token",
        type: "password",
        required: false,
        target: "config",
        placeholder: "可选 Authorization Bearer 令牌",
      },
      {
        key: "headers",
        label: "自定义请求头",
        type: "key_value",
        required: false,
        target: "config",
        description: "附加 HTTP 请求头键值对。",
      },
      {
        key: "timeout_sec",
        label: "请求超时 (秒)",
        type: "number",
        required: false,
        target: "config",
        default_value: 15,
        description: "范围 3–60 秒，默认 15 秒。",
      },
    ],
  },
  {
    id: "local_file",
    label: "中心服务器本地文件",
    description: "将证书和私钥原子写入中心服务器本机文件系统（0644/0600）。",
    category: "host",
    requires_credential: false,
    supports_target_paths: true,
    requires_target_paths: true,
    fields: [
      {
        key: "target_path_cert",
        label: "本地证书路径",
        type: "text",
        required: true,
        target: "top_level",
        placeholder: "/etc/ssl/edgelink/fullchain.pem",
      },
      {
        key: "target_path_key",
        label: "本地私钥路径",
        type: "text",
        required: true,
        target: "top_level",
        placeholder: "/etc/ssl/edgelink/privkey.pem",
      },
    ],
  },
];

export function getCredentialProviderLabel(providerType: string): string {
  return CREDENTIAL_PROVIDER_LABELS[providerType] ?? providerType;
}

export function getDeployProviderInfo(
  providers: readonly DeployProviderInfo[],
  id: string,
): DeployProviderInfo | undefined {
  return providers.find((p) => p.id === id);
}

export function getDeployerLabel(
  id: string,
  providers: readonly DeployProviderInfo[] = BUILTIN_DEPLOY_PROVIDERS_FALLBACK,
): string {
  return getDeployProviderInfo(providers, id)?.label ?? id;
}

export function isDNS01CredentialProvider(providerType: string): boolean {
  return providerType !== "ssh";
}

export function filterCredentialsForDeployProvider(
  provider: Pick<DeployProviderInfo, "credential_provider_type"> | undefined,
  credentials: readonly AccessCredentialView[],
): AccessCredentialView[] {
  const credType = provider?.credential_provider_type?.trim();
  if (!credType) {
    return [];
  }
  return credentials.filter((c) => c.provider_type === credType);
}

function hasWhitespaceOrControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function isValidHTTPUrl(raw: string): boolean {
  if (!raw || hasControlChars(raw)) {
    return false;
  }
  try {
    const parsed = new URL(raw);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      parsed.host.trim() !== ""
    );
  } catch {
    return false;
  }
}

export interface ValidateCredentialDraftInput {
  isEdit: boolean;
  name: string;
  provider_type: DNSProviderType | string;
  secretFields: Record<string, string>;
  acme_email?: string;
}

export function validateCredentialDraft(input: ValidateCredentialDraftInput): {
  secret?: Record<string, string>;
  error?: string;
} {
  if (!input.name.trim()) {
    return { error: "请输入凭证名称" };
  }

  const secret: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.secretFields)) {
    const trimmed = v.trim();
    if (trimmed !== "") {
      secret[k] = trimmed;
    }
  }

  const providerType = input.provider_type.trim();
  if (providerType !== "ssh" && input.acme_email?.trim()) {
    secret.email = input.acme_email.trim();
  }

  if (input.isEdit && Object.keys(secret).length === 0) {
    return { secret: undefined };
  }

  const editHint = input.isEdit
    ? "（修改任意密钥字段时需完整填写必填密钥，或全部留空以保留原密钥）"
    : "";

  if (Object.keys(secret).length === 0) {
    return { error: "请填写凭证密钥字段" };
  }

  switch (providerType) {
    case "cloudflare":
      if (!secret.api_token) {
        return { error: `请填写 Cloudflare API Token${editHint}` };
      }
      break;
    case "alidns":
      if (!secret.access_key_id || !secret.access_key_secret) {
        return { error: `请填写阿里云 AccessKey ID 与 AccessKey Secret${editHint}` };
      }
      break;
    case "dnspod":
      if (!secret.secret_id || !secret.secret_key) {
        return { error: `请填写腾讯云 SecretId 与 SecretKey${editHint}` };
      }
      break;
    case "webhook":
      if (!secret.webhook_url) {
        return { error: `请填写 Webhook URL${editHint}` };
      }
      if (!isValidHTTPUrl(secret.webhook_url)) {
        return { error: "Webhook URL 必须为有效的 http(s) 地址" };
      }
      break;
    case "ssh": {
      if (!secret.host || hasWhitespaceOrControlChars(secret.host)) {
        return {
          error: `请填写有效的 SSH 主机地址（不能包含空格或控制字符）${editHint}`,
        };
      }
      if (!secret.username || hasWhitespaceOrControlChars(secret.username)) {
        return {
          error: `请填写有效的 SSH 用户名（不能包含空格或控制字符）${editHint}`,
        };
      }
      if (!secret.private_key && !secret.password) {
        return {
          error: `SSH 凭证需至少填写 SSH 私钥或 SSH 密码之一${editHint}`,
        };
      }
      if (secret.port !== undefined) {
        if (!/^\d+$/.test(secret.port)) {
          return { error: "SSH 端口必须为 1–65535 的整数" };
        }
        const portNum = Number(secret.port);
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
          return { error: "SSH 端口必须为 1–65535 的整数" };
        }
      }
      break;
    }
    default:
      break;
  }

  return { secret };
}

const SSH_REMOTE_PATH_REGEX = /^\/[a-zA-Z0-9._/@+-]+$/;

export function validatePosixCertPath(
  rawPath: string,
  fieldLabel = "文件路径",
): string | null {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    return `请填写${fieldLabel}`;
  }
  if (trimmed.length > 512) {
    return `${fieldLabel}长度不能超过 512 个字符`;
  }
  if (!trimmed.startsWith("/") || trimmed.endsWith("/")) {
    return `${fieldLabel}必须为以 / 开头的绝对文件路径，且不能以 / 结尾`;
  }
  if (!SSH_REMOTE_PATH_REGEX.test(trimmed)) {
    return `${fieldLabel}仅支持字母、数字及 . _ / @ + - 字符`;
  }
  const segments = trimmed.slice(1).split("/");
  for (const seg of segments) {
    if (seg === "" || seg === "." || seg === "..") {
      return `${fieldLabel}不能包含空段、. 或 .. 路径片段`;
    }
  }
  return null;
}

export function validateSSHPostCommand(cmd: string): string | null {
  if (/[\x00\r\n]/.test(cmd)) {
    return "部署后执行命令不能包含换行符或 NUL 控制字符";
  }
  return null;
}

export function validateWebhookTimeoutSec(raw: string | number | undefined): {
  value?: number;
  error?: string;
} {
  if (raw === undefined) {
    return {};
  }
  if (typeof raw === "number") {
    if (raw === 0) {
      return {};
    }
    if (!Number.isInteger(raw) || raw < 3 || raw > 60) {
      return { error: "Webhook 请求超时必须在 3–60 秒之间" };
    }
    return { value: raw };
  }
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed === "0") {
    return {};
  }
  if (!/^\d+$/.test(trimmed)) {
    return { error: "Webhook 请求超时必须为 3–60 的整数秒" };
  }
  const sec = Number(trimmed);
  if (!Number.isInteger(sec) || sec < 3 || sec > 60) {
    return { error: "Webhook 请求超时必须在 3–60 秒之间" };
  }
  return { value: sec };
}

export function parseWebhookHeadersRows(
  rows: readonly { key: string; value: string }[],
): { headers?: Record<string, string>; error?: string } {
  const headers: Record<string, string> = {};
  for (const row of rows) {
    const trimmedKey = row.key.trim();
    if (trimmedKey === "" && row.value === "") {
      continue;
    }
    if (trimmedKey === "") {
      return { error: "请求头名称不能为空" };
    }
    if (/[\r\n\x00:]/.test(trimmedKey) || /[\r\n\x00]/.test(row.value)) {
      return { error: `请求头「${trimmedKey}」包含非法冒号或控制字符` };
    }
    if (Object.prototype.hasOwnProperty.call(headers, trimmedKey)) {
      return { error: `存在重复的请求头名称: ${trimmedKey}` };
    }
    headers[trimmedKey] = row.value;
  }
  if (Object.keys(headers).length === 0) {
    return {};
  }
  return { headers };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function validateWebhookHeadersObject(obj: unknown): {
  headers?: Record<string, string>;
  error?: string;
} {
  if (obj === undefined || obj === null) {
    return {};
  }
  if (!isPlainObject(obj)) {
    return { error: "Webhook 请求头 (headers) 必须是字符串键值对 JSON 对象" };
  }
  const rows: { key: string; value: string }[] = [];
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v !== "string") {
      return { error: `请求头「${k}」的值必须为字符串` };
    }
    rows.push({ key: k, value: v });
  }
  return parseWebhookHeadersRows(rows);
}

export interface DeploymentHeaderRow {
  id: string;
  key: string;
  value: string;
}

export interface DeploymentFormState {
  certificate_id: string;
  deployer_type: DeployerType | string;
  access_id: string;
  target_machine_id: string;
  target_path_cert: string;
  target_path_key: string;
  config_values: Record<string, string | boolean>;
  header_rows: DeploymentHeaderRow[];
  use_raw_config: boolean;
  raw_config_json: string;
  has_extra_keys: boolean;
}

export interface CertDeploymentPayloadDraft {
  deployer_type: DeployerType | string;
  target_machine_id?: string | null;
  target_path_cert?: string;
  target_path_key?: string;
  access_id?: string | null;
  config_json?: string;
}

let headerRowCounter = 0;

export function createDeploymentHeaderRow(
  key = "",
  value = "",
): DeploymentHeaderRow {
  headerRowCounter += 1;
  return {
    id: `hdr-${headerRowCounter}`,
    key,
    value,
  };
}

export function createDefaultDeploymentFormState(
  provider: DeployProviderInfo,
  options?: {
    certificate_id?: string;
    machines?: readonly Machine[];
    credentials?: readonly AccessCredentialView[];
  },
): DeploymentFormState {
  const configValues: Record<string, string | boolean> = {};
  let hasMachineSelect = false;

  for (const field of provider.fields) {
    if (field.type === "machine_select") {
      hasMachineSelect = true;
    }
    if (field.target !== "config" || field.type === "key_value") {
      continue;
    }
    if (field.type === "boolean") {
      configValues[field.key] = Boolean(field.default_value);
    } else if (field.default_value !== undefined && field.default_value !== null) {
      configValues[field.key] = String(field.default_value);
    } else {
      configValues[field.key] = "";
    }
  }

  const matchingCreds = filterCredentialsForDeployProvider(
    provider,
    options?.credentials ?? [],
  );

  return {
    certificate_id: options?.certificate_id ?? "",
    deployer_type: provider.id,
    access_id: provider.requires_credential ? (matchingCreds[0]?.id ?? "") : "",
    target_machine_id: hasMachineSelect ? (options?.machines?.[0]?.id ?? "") : "",
    target_path_cert: "",
    target_path_key: "",
    config_values: configValues,
    header_rows: [],
    use_raw_config: false,
    raw_config_json: "{}",
    has_extra_keys: false,
  };
}

export function hydrateDeploymentFormState(
  deployment: CertDeployment,
  providers: readonly DeployProviderInfo[] = BUILTIN_DEPLOY_PROVIDERS_FALLBACK,
): DeploymentFormState {
  const provider =
    getDeployProviderInfo(providers, deployment.deployer_type) ??
    getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, deployment.deployer_type);

  if (!provider) {
    return {
      certificate_id: deployment.certificate_id,
      deployer_type: deployment.deployer_type,
      access_id: deployment.access_id ?? "",
      target_machine_id: deployment.target_machine_id ?? "",
      target_path_cert: deployment.target_path_cert ?? "",
      target_path_key: deployment.target_path_key ?? "",
      config_values: {},
      header_rows: [],
      use_raw_config: true,
      raw_config_json: deployment.config_json?.trim() || "{}",
      has_extra_keys: true,
    };
  }

  const base = createDefaultDeploymentFormState(provider, {
    certificate_id: deployment.certificate_id,
  });
  base.access_id = deployment.access_id ?? "";
  base.target_machine_id = deployment.target_machine_id ?? "";
  base.target_path_cert = deployment.target_path_cert ?? "";
  base.target_path_key = deployment.target_path_key ?? "";

  const rawText = deployment.config_json?.trim() ?? "";
  if (rawText === "") {
    return base;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return {
      ...base,
      use_raw_config: true,
      raw_config_json: rawText,
      has_extra_keys: true,
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      ...base,
      use_raw_config: true,
      raw_config_json: rawText,
      has_extra_keys: true,
    };
  }

  const formattedRaw = JSON.stringify(parsed, null, 2);
  const configFieldMap = new Map(
    provider.fields
      .filter((f) => f.target === "config")
      .map((f) => [f.key, f]),
  );

  let hasExtraKeys = false;
  for (const [k, val] of Object.entries(parsed)) {
    const field = configFieldMap.get(k);
    if (!field) {
      hasExtraKeys = true;
      continue;
    }
    if (field.type === "key_value") {
      if (val === null || val === undefined) {
        continue;
      }
      if (!isPlainObject(val)) {
        hasExtraKeys = true;
        continue;
      }
      const rows: DeploymentHeaderRow[] = [];
      for (const [hk, hv] of Object.entries(val)) {
        if (typeof hv !== "string") {
          hasExtraKeys = true;
          break;
        }
        rows.push(createDeploymentHeaderRow(hk, hv));
      }
      base.header_rows = rows;
    } else if (field.type === "boolean") {
      if (typeof val === "boolean") {
        base.config_values[k] = val;
      } else {
        hasExtraKeys = true;
      }
    } else if (field.type === "number") {
      if (typeof val === "number" || typeof val === "string") {
        base.config_values[k] = String(val);
      } else if (val !== null && val !== undefined) {
        hasExtraKeys = true;
      }
    } else if (field.type === "select") {
      if (typeof val === "string") {
        if (field.options && field.options.length > 0 && val !== "" && !field.options.includes(val)) {
          hasExtraKeys = true;
        }
        base.config_values[k] = val;
      } else if (val !== null && val !== undefined) {
        hasExtraKeys = true;
      }
    } else {
      if (typeof val === "string") {
        base.config_values[k] = val;
      } else if (val !== null && val !== undefined) {
        hasExtraKeys = true;
      }
    }
  }

  return {
    ...base,
    use_raw_config: hasExtraKeys,
    raw_config_json: formattedRaw,
    has_extra_keys: hasExtraKeys,
  };
}

export function serializeDeploymentGraphicalConfig(
  state: DeploymentFormState,
  provider: DeployProviderInfo,
): Record<string, unknown> {
  const cfg: Record<string, unknown> = {};
  for (const field of provider.fields) {
    if (field.target !== "config") {
      continue;
    }
    if (field.type === "key_value") {
      const parsedHeaders = parseWebhookHeadersRows(state.header_rows);
      if (parsedHeaders.headers && Object.keys(parsedHeaders.headers).length > 0) {
        cfg[field.key] = parsedHeaders.headers;
      }
      continue;
    }
    const rawVal = state.config_values[field.key];
    if (field.type === "boolean") {
      if (rawVal === true) {
        cfg[field.key] = true;
      }
      continue;
    }
    const strVal = typeof rawVal === "string" ? rawVal.trim() : "";
    if (!strVal) {
      continue;
    }
    if (field.type === "number") {
      const num = Number(strVal);
      cfg[field.key] = Number.isInteger(num) ? num : strVal;
    } else {
      cfg[field.key] = strVal;
    }
  }
  return cfg;
}

export function validateAndBuildDeploymentPayload(
  state: DeploymentFormState,
  provider: DeployProviderInfo,
  options?: { selectedCredential?: AccessCredentialView | null },
): { payload: CertDeploymentPayloadDraft | null; error?: string } {
  if (!state.certificate_id.trim()) {
    return { payload: null, error: "请选择需要分发的证书" };
  }

  if (provider.requires_credential && !state.access_id.trim()) {
    const credLabel = provider.credential_provider_type
      ? getCredentialProviderLabel(provider.credential_provider_type)
      : "关联";
    return { payload: null, error: `请选择可用的 ${credLabel} 凭证` };
  }

  const machineField = provider.fields.find((f) => f.type === "machine_select");
  if (machineField?.required && !state.target_machine_id.trim()) {
    return { payload: null, error: `请选择${machineField.label}` };
  }

  const certPath = state.target_path_cert.trim();
  const keyPath = state.target_path_key.trim();

  if (provider.requires_target_paths) {
    if (!certPath) {
      return { payload: null, error: "请填写证书文件路径" };
    }
    if (!keyPath) {
      return { payload: null, error: "请填写私钥文件路径" };
    }
  }

  if (provider.id === "ssh") {
    const certPathErr = validatePosixCertPath(certPath, "远程证书路径");
    if (certPathErr) {
      return { payload: null, error: certPathErr };
    }
    const keyPathErr = validatePosixCertPath(keyPath, "远程私钥路径");
    if (keyPathErr) {
      return { payload: null, error: keyPathErr };
    }
  }

  let cfgObj: Record<string, unknown> = {};

  if (state.use_raw_config) {
    const rawText = state.raw_config_json.trim() || "{}";
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      return {
        payload: null,
        error: `高级 JSON 配置语法无效: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    if (!isPlainObject(parsed)) {
      return {
        payload: null,
        error: "高级 JSON 配置必须是一个 JSON 对象（例如 {}），不能为 null 或数组",
      };
    }
    cfgObj = parsed;

    if (provider.id === "webhook") {
      if (cfgObj.headers !== undefined) {
        const headerRes = validateWebhookHeadersObject(cfgObj.headers);
        if (headerRes.error) {
          return { payload: null, error: headerRes.error };
        }
      }
      if (cfgObj.timeout_sec !== undefined && cfgObj.timeout_sec !== null) {
        const tVal = cfgObj.timeout_sec;
        if (typeof tVal !== "number" && typeof tVal !== "string") {
          return { payload: null, error: "Webhook 请求超时必须为 3–60 的整数秒" };
        }
        const tRes = validateWebhookTimeoutSec(tVal);
        if (tRes.error) {
          return { payload: null, error: tRes.error };
        }
      }
      const rawUrl =
        typeof cfgObj.url === "string" && cfgObj.url.trim()
          ? cfgObj.url.trim()
          : typeof cfgObj.webhook_url === "string" && cfgObj.webhook_url.trim()
            ? cfgObj.webhook_url.trim()
            : "";
      if (!state.access_id.trim() && !rawUrl) {
        return { payload: null, error: "未关联 Webhook 凭证时，请填写有效的 Webhook URL" };
      }
      if (rawUrl && !isValidHTTPUrl(rawUrl)) {
        return { payload: null, error: "Webhook URL 必须为有效的 http(s) 地址" };
      }
    }
  } else {
    for (const field of provider.fields) {
      if (field.target !== "config") {
        continue;
      }

      if (field.type === "key_value") {
        const headerRes = parseWebhookHeadersRows(state.header_rows);
        if (headerRes.error) {
          return { payload: null, error: headerRes.error };
        }
        if (headerRes.headers) {
          cfgObj[field.key] = headerRes.headers;
        }
        continue;
      }

      const rawVal = state.config_values[field.key];
      if (field.type === "boolean") {
        if (rawVal === true) {
          cfgObj[field.key] = true;
        }
        continue;
      }

      const trimmed = typeof rawVal === "string" ? rawVal.trim() : "";
      if (field.required && trimmed === "") {
        return { payload: null, error: `请填写${field.label}` };
      }
      if (trimmed === "") {
        continue;
      }

      if (field.type === "number") {
        if (provider.id === "webhook" && field.key === "timeout_sec") {
          const tRes = validateWebhookTimeoutSec(trimmed);
          if (tRes.error) {
            return { payload: null, error: tRes.error };
          }
          if (tRes.value !== undefined) {
            cfgObj[field.key] = tRes.value;
          }
          continue;
        }
        if (!/^-?\d+$/.test(trimmed)) {
          return { payload: null, error: `${field.label}必须为整数` };
        }
        const num = Number(trimmed);
        if (provider.id === "aliyun_slb" && field.key === "listener_port") {
          if (!Number.isInteger(num) || num < 1 || num > 65535) {
            return { payload: null, error: "HTTPS 监听端口必须为 1–65535 的整数" };
          }
        }
        cfgObj[field.key] = num;
        continue;
      }

      if (field.type === "select" && field.options && field.options.length > 0) {
        if (!field.options.includes(trimmed)) {
          return { payload: null, error: `${field.label}取值无效: ${trimmed}` };
        }
      }

      cfgObj[field.key] = trimmed;
    }

    if (provider.id === "webhook") {
      const urlVal = typeof cfgObj.url === "string" ? cfgObj.url.trim() : "";
      if (!state.access_id.trim() && !urlVal) {
        return { payload: null, error: "未关联 Webhook 凭证时，请填写 Webhook URL" };
      }
      if (urlVal && !isValidHTTPUrl(urlVal)) {
        return { payload: null, error: "Webhook URL 必须为有效的 http(s) 地址" };
      }
    }
  }

  if (provider.id === "ssh") {
    const hasCredFingerprint = Boolean(
      options?.selectedCredential?.secret_keys?.includes("host_key_fingerprint"),
    );
    const hasCfgFingerprint =
      typeof cfgObj.host_key_fingerprint === "string" &&
      cfgObj.host_key_fingerprint.trim() !== "";
    const skipHostKey = cfgObj.insecure_skip_host_key === true;

    if (!hasCredFingerprint && !hasCfgFingerprint && !skipHostKey) {
      return {
        payload: null,
        error:
          "SSH 部署必须提供主机公钥指纹（可在凭证或此处填写），或显式开启跳过主机指纹校验",
      };
    }

    if (typeof cfgObj.post_command === "string") {
      const cmdErr = validateSSHPostCommand(cfgObj.post_command);
      if (cmdErr) {
        return { payload: null, error: cmdErr };
      }
    }
  }

  const payload: CertDeploymentPayloadDraft = {
    deployer_type: provider.id,
    target_machine_id: machineField ? state.target_machine_id.trim() || null : null,
    access_id: provider.credential_provider_type
      ? state.access_id.trim() || null
      : null,
    config_json: JSON.stringify(cfgObj),
  };

  if (provider.supports_target_paths) {
    if (certPath) {
      payload.target_path_cert = certPath;
    }
    if (keyPath) {
      payload.target_path_key = keyPath;
    }
  }

  return { payload };
}

export function formatDeployStatus(status: string): {
  label: string;
  variant: "default" | "destructive" | "outline" | "secondary";
} {
  switch (status) {
    case "deployed":
      return { label: "已分发", variant: "default" };
    case "error":
      return { label: "分发失败", variant: "destructive" };
    case "pending":
    case "":
      return { label: "待分发", variant: "outline" };
    default:
      return { label: status, variant: "secondary" };
  }
}

export function summarizeDeploymentTarget(
  dep: CertDeployment,
  options?: {
    machineMap?: ReadonlyMap<string, string>;
    credMap?: ReadonlyMap<string, AccessCredentialView>;
  },
): string {
  let cfg: Record<string, unknown> = {};
  if (dep.config_json?.trim()) {
    try {
      const parsed = JSON.parse(dep.config_json);
      if (isPlainObject(parsed)) {
        cfg = parsed;
      }
    } catch {
      // Ignore malformed config_json in display summary.
    }
  }

  const credName = dep.access_id
    ? (options?.credMap?.get(dep.access_id)?.name ?? dep.access_id)
    : "";
  const machName = dep.target_machine_id
    ? (options?.machineMap?.get(dep.target_machine_id) ?? dep.target_machine_id)
    : "";

  const str = (key: string): string =>
    typeof cfg[key] === "string" ? cfg[key].trim() : "";

  switch (dep.deployer_type) {
    case "edge_machine":
      return [machName || "未指定边缘服务器", dep.target_path_cert || "默认受管目录"]
        .filter(Boolean)
        .join(" · ");
    case "local_file":
      return dep.target_path_cert || "中心服务器本地路径";
    case "ssh":
      return [credName ? `凭证: ${credName}` : "", dep.target_path_cert || ""]
        .filter(Boolean)
        .join(" · ") || "SSH 远程主机";
    case "cloudflare_ssl": {
      const zone = str("zone_id");
      const bundle = str("bundle_method");
      return [
        zone ? `Zone: ${zone}` : "自动解析 Zone",
        bundle ? `打包: ${bundle}` : "",
        credName ? `凭证: ${credName}` : "",
      ]
        .filter(Boolean)
        .join(" · ");
    }
    case "aliyun_cdn":
    case "tencent_cdn":
      return [str("domain") || "未指定域名", credName ? `凭证: ${credName}` : ""]
        .filter(Boolean)
        .join(" · ");
    case "aliyun_slb": {
      const parts = [
        str("region_id"),
        str("load_balancer_id"),
        cfg.listener_port !== undefined ? `端口 ${String(cfg.listener_port)}` : "",
      ].filter(Boolean);
      return parts.join(" · ") || credName || "阿里云 SLB";
    }
    case "aliyun_esa":
      return [
        str("site_id") ? `站点 ${str("site_id")}` : "",
        str("region"),
        credName ? `凭证: ${credName}` : "",
      ]
        .filter(Boolean)
        .join(" · ");
    case "tencent_clb": {
      const parts = [
        str("region"),
        str("load_balancer_id"),
        str("listener_id"),
      ].filter(Boolean);
      return parts.join(" · ") || credName || "腾讯云 CLB";
    }
    case "webhook": {
      const url = str("url");
      const parts = [
        url || (credName ? `凭证: ${credName}` : "Webhook"),
        str("hmac_secret") ? "HMAC" : "",
      ].filter(Boolean);
      return parts.join(" · ");
    }
    default:
      return (
        [machName, dep.target_path_cert, credName].filter(Boolean).join(" · ") ||
        "自定义配置"
      );
  }
}

// ============================================================================
// Phase 3.3 Helpers: Alerting, Agent Self-Update, Nginx Security & Logs
// ============================================================================

export const ALERT_CHANNEL_TYPE_LABELS: Record<AlertChannelType, string> = {
  telegram: "Telegram 机器人",
  webhook: "通用 Webhook",
  smtp: "邮件 (SMTP)",
};

export interface AlertEventTypeMeta {
  value: AlertEventType;
  label: string;
  description: string;
}

export const PHASE3_ALERT_EVENT_TYPES: AlertEventTypeMeta[] = [
  {
    value: "node.offline",
    label: "边缘服务器离线",
    description: "边缘服务器断开心跳并在宽限期（15 秒）内未恢复连接时触发。",
  },
  {
    value: "node.online",
    label: "边缘服务器上线",
    description: "边缘服务器重新连入中心服务器控制面时触发。",
  },
  {
    value: "traffic.exceeded",
    label: "用户流量超限",
    description: "用户累计流量达到配额上限并触发自动阻断时触发。",
  },
  {
    value: "traffic.anomaly",
    label: "流量异常突增",
    description: "单次上报窗口流量超过静态阈值或历史基线倍数时触发。",
  },
  {
    value: "cert.renewed",
    label: "证书自动续签成功",
    description: "ACME 证书自动续签完成并更新本地记录时触发。",
  },
  {
    value: "cert.renew_failed",
    label: "证书续签失败",
    description: "ACME 证书自动签发或续签失败时触发。",
  },
  {
    value: "agent.upgraded",
    label: "Agent 升级完成",
    description: "边缘服务器成功完成 Agent 在线升级时触发。",
  },
];

export const ALL_ALERT_EVENT_LABELS: Record<string, string> = {
  "node.offline": "边缘服务器离线",
  "node.online": "边缘服务器上线",
  "traffic.exceeded": "用户流量超限",
  "traffic.anomaly": "流量异常突增",
  "cert.renewed": "证书自动续签成功",
  "cert.renew_failed": "证书续签失败",
  "agent.upgraded": "Agent 升级完成",
  "user.created": "用户创建",
  "user.updated": "用户变更",
  "user.banned": "用户封禁",
  "entitlement.applied": "用户权益下发",
};

export function getAlertEventLabel(eventType: string): string {
  return ALL_ALERT_EVENT_LABELS[eventType] ?? eventType;
}

export function formatAlertDeliveryStatus(status: string): {
  label: string;
  variant: "default" | "destructive" | "outline" | "secondary";
} {
  switch (status) {
    case "sent":
      return { label: "已发送", variant: "default" };
    case "failed":
      return { label: "发送失败", variant: "destructive" };
    case "pending":
      return { label: "待发送", variant: "outline" };
    default:
      return { label: status || "未知", variant: "secondary" };
  }
}

export function formatAlertSeverity(severity: string): {
  label: string;
  variant: "default" | "destructive" | "outline" | "secondary";
} {
  switch (severity) {
    case "critical":
      return { label: "严重", variant: "destructive" };
    case "warning":
      return { label: "警告", variant: "outline" };
    case "info":
      return { label: "通知", variant: "secondary" };
    default:
      return { label: severity || "通知", variant: "secondary" };
  }
}

export function hasAlertChannelSecret(
  channel: AlertChannelView | null | undefined,
  key: string,
): boolean {
  if (!channel) {
    return false;
  }
  if (Array.isArray(channel.secret_keys) && channel.secret_keys.includes(key)) {
    return true;
  }
  const cfg = channel.config;
  if (isPlainObject(cfg) && cfg[`has_${key}`] === true) {
    return true;
  }
  return false;
}

export interface AlertChannelDraft {
  isEdit: boolean;
  existingChannel?: AlertChannelView | null;
  name: string;
  type: AlertChannelType;
  enabled: boolean;
  bot_token: string;
  chat_id: string;
  api_base_url: string;
  url: string;
  hmac_secret: string;
  bearer_token: string;
  timeout_sec: string;
  header_rows: readonly { key: string; value: string }[];
  smtp_host: string;
  smtp_port: string;
  smtp_username: string;
  smtp_password: string;
  smtp_from: string;
  smtp_to: string;
  smtp_tls_mode: string;
}

function hasControlChars(val: string): boolean {
  return /[\r\n\t\x00]/.test(val);
}

function isValidHTTPOrHTTPSUrl(raw: string): boolean {
  if (!raw || hasControlChars(raw)) {
    return false;
  }
  try {
    const u = new URL(raw);
    return (u.protocol === "http:" || u.protocol === "https:") && u.hostname !== "";
  } catch {
    return false;
  }
}

// RFC 7230 token characters for HTTP header names.
const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export function validateAndBuildAlertChannelPayload(
  draft: AlertChannelDraft,
): { payload: AlertChannelInput | null; error?: string } {
  const name = draft.name.trim();
  if (!name) {
    return { payload: null, error: "请填写告警渠道名称" };
  }

  const config: Record<string, unknown> = {};

  if (draft.type === "telegram") {
    const botToken = draft.bot_token.trim();
    const chatId = draft.chat_id.trim();
    const apiBaseUrl = draft.api_base_url.trim();

    if (hasControlChars(botToken) || hasControlChars(chatId)) {
      return {
        payload: null,
        error: "Telegram Bot Token 与 Chat ID 不能包含换行或控制字符",
      };
    }
    const tokenAlreadySaved =
      draft.isEdit && hasAlertChannelSecret(draft.existingChannel, "bot_token");
    const isRedactedMask = botToken === "***";
    if (isRedactedMask && !tokenAlreadySaved) {
      return { payload: null, error: "请填写有效的 Telegram Bot Token" };
    }
    if (!botToken && !tokenAlreadySaved) {
      return { payload: null, error: "请填写 Telegram Bot Token" };
    }
    if (!chatId) {
      return { payload: null, error: "请填写 Telegram Chat ID" };
    }
    if (apiBaseUrl && !isValidHTTPOrHTTPSUrl(apiBaseUrl)) {
      return {
        payload: null,
        error: "Telegram API Base URL 必须为有效的 http:// 或 https:// 地址",
      };
    }

    if (botToken && !isRedactedMask) {
      config.bot_token = botToken;
    }
    config.chat_id = chatId;
    if (apiBaseUrl) {
      config.api_base_url = apiBaseUrl.replace(/\/+$/, "");
    } else if (draft.isEdit) {
      config.api_base_url = "";
    }
  } else if (draft.type === "webhook") {
    const url = draft.url.trim();
    if (!url || !isValidHTTPOrHTTPSUrl(url)) {
      return {
        payload: null,
        error: "Webhook URL 必须为有效的 http:// 或 https:// 地址",
      };
    }
    config.url = url;

    const timeoutRaw = draft.timeout_sec.trim();
    if (timeoutRaw !== "") {
      if (!/^\d+$/.test(timeoutRaw)) {
        return { payload: null, error: "Webhook 超时时间必须为 0–60 的整数秒" };
      }
      const timeoutSec = Number(timeoutRaw);
      if (!Number.isInteger(timeoutSec) || timeoutSec < 0 || timeoutSec > 60) {
        return { payload: null, error: "Webhook 超时时间必须在 0–60 秒之间" };
      }
      if (timeoutSec > 0) {
        config.timeout_sec = timeoutSec;
      } else if (draft.isEdit) {
        config.timeout_sec = 0;
      }
    } else if (draft.isEdit) {
      config.timeout_sec = 0;
    }

    const hmacSecret = draft.hmac_secret.trim();
    if (hmacSecret && hmacSecret !== "***") {
      if (hasControlChars(hmacSecret)) {
        return { payload: null, error: "HMAC 密钥不能包含换行或控制字符" };
      }
      config.hmac_secret = hmacSecret;
    }

    const bearerToken = draft.bearer_token.trim();
    if (bearerToken && bearerToken !== "***") {
      if (hasControlChars(bearerToken)) {
        return { payload: null, error: "Bearer Token 不能包含换行或控制字符" };
      }
      config.bearer_token = bearerToken;
    }

    const headers: Record<string, string> = {};
    for (const row of draft.header_rows) {
      const k = row.key.trim();
      if (k === "" && row.value === "") {
        continue;
      }
      if (!k || !HTTP_HEADER_NAME_RE.test(k)) {
        return { payload: null, error: `Webhook 请求头名称无效: ${k || "(空)"}` };
      }
      if (hasControlChars(row.value)) {
        return { payload: null, error: `Webhook 请求头「${k}」的值包含非法控制字符` };
      }
      if (Object.prototype.hasOwnProperty.call(headers, k)) {
        return { payload: null, error: `存在重复的 Webhook 请求头: ${k}` };
      }
      headers[k] = row.value;
    }
    if (Object.keys(headers).length > 0 || draft.isEdit) {
      config.headers = headers;
    }
  } else if (draft.type === "smtp") {
    const host = draft.smtp_host.trim();
    const portRaw = draft.smtp_port.trim();
    const username = draft.smtp_username.trim();
    const password = draft.smtp_password;
    const from = draft.smtp_from.trim();
    const tlsMode = (draft.smtp_tls_mode.trim() || "starttls").toLowerCase();

    if (!host || hasControlChars(host)) {
      return { payload: null, error: "请填写有效的 SMTP 服务器地址" };
    }
    if (!/^\d+$/.test(portRaw)) {
      return { payload: null, error: "SMTP 端口必须为 1–65535 的整数" };
    }
    const port = Number(portRaw);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { payload: null, error: "SMTP 端口必须在 1–65535 之间" };
    }
    if (!from || hasControlChars(from)) {
      return { payload: null, error: "请填写发件人邮箱地址 (From)" };
    }
    if (hasControlChars(username)) {
      return { payload: null, error: "SMTP 用户名不能包含控制字符" };
    }
    if (!["none", "starttls", "tls", "auto"].includes(tlsMode)) {
      return { payload: null, error: `不支持的 SMTP TLS 模式: ${tlsMode}` };
    }

    const recipients = draft.smtp_to
      .split(/[,，\n]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    if (recipients.length === 0) {
      return { payload: null, error: "请填写至少一个收件人邮箱地址" };
    }
    for (const r of recipients) {
      if (hasControlChars(r)) {
        return { payload: null, error: "收件人邮箱不能包含控制字符" };
      }
    }

    config.host = host;
    config.port = port;
    config.from = from;
    config.to = recipients;
    config.tls_mode = tlsMode;
    if (username) {
      config.username = username;
    } else if (draft.isEdit) {
      config.username = "";
    }
    if (password && password !== "***") {
      config.password = password;
    }
  } else {
    return { payload: null, error: `不支持的告警渠道类型: ${String(draft.type)}` };
  }

  return {
    payload: {
      name,
      type: draft.type,
      config,
      enabled: draft.enabled,
    },
  };
}

export function summarizeAlertChannelTarget(channel: AlertChannelView): string {
  const cfg = isPlainObject(channel.config) ? channel.config : {};
  const str = (k: string) => (typeof cfg[k] === "string" ? cfg[k].trim() : "");

  switch (channel.type) {
    case "telegram": {
      const chatId = str("chat_id");
      const base = str("api_base_url");
      return [chatId ? `Chat ID: ${chatId}` : "Telegram", base ? `API: ${base}` : ""]
        .filter(Boolean)
        .join(" · ");
    }
    case "webhook": {
      const url = str("url");
      return url || "Webhook";
    }
    case "smtp": {
      const host = str("host");
      const port = cfg.port !== undefined ? String(cfg.port) : "";
      const to = Array.isArray(cfg.to)
        ? cfg.to.filter((item): item is string => typeof item === "string").join(", ")
        : str("to");
      return [host ? `${host}${port ? `:${port}` : ""}` : "SMTP", to ? `→ ${to}` : ""]
        .filter(Boolean)
        .join(" ");
    }
    default:
      return channel.type;
  }
}

export interface AlertRuleThresholdDraft {
  cooldown_sec: string;
  window_bytes_threshold: string;
  baseline_multiplier: string;
  min_baseline_samples: string;
  min_anomaly_bytes: string;
}

export function parseAlertRuleThreshold(
  rawJson: string | null | undefined,
): AlertRuleThresholdDraft {
  const fallback: AlertRuleThresholdDraft = {
    cooldown_sec: "300",
    window_bytes_threshold: "",
    baseline_multiplier: "",
    min_baseline_samples: "",
    min_anomaly_bytes: "",
  };
  if (!rawJson || !rawJson.trim()) {
    return fallback;
  }
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!isPlainObject(parsed)) {
      return fallback;
    }
    const obj = parsed as AlertRuleThreshold;
    return {
      cooldown_sec:
        typeof obj.cooldown_sec === "number" && obj.cooldown_sec > 0
          ? String(Math.trunc(obj.cooldown_sec))
          : "300",
      window_bytes_threshold:
        typeof obj.window_bytes_threshold === "number" && obj.window_bytes_threshold > 0
          ? String(Math.trunc(obj.window_bytes_threshold))
          : "",
      baseline_multiplier:
        typeof obj.baseline_multiplier === "number" && obj.baseline_multiplier > 0
          ? String(obj.baseline_multiplier)
          : "",
      min_baseline_samples:
        typeof obj.min_baseline_samples === "number" && obj.min_baseline_samples > 0
          ? String(Math.trunc(obj.min_baseline_samples))
          : "",
      min_anomaly_bytes:
        typeof obj.min_anomaly_bytes === "number" && obj.min_anomaly_bytes > 0
          ? String(Math.trunc(obj.min_anomaly_bytes))
          : "",
    };
  } catch {
    return fallback;
  }
}

export function validateAndBuildAlertRuleThresholdJSON(
  eventType: string,
  draft: AlertRuleThresholdDraft,
): { threshold_json: string | null; error?: string } {
  const out: AlertRuleThreshold = {};
  const cdRaw = draft.cooldown_sec.trim();
  if (cdRaw === "") {
    out.cooldown_sec = 300;
  } else {
    if (!/^\d+$/.test(cdRaw)) {
      return { threshold_json: null, error: "冷却去重时间必须为正整数秒" };
    }
    const cd = Number(cdRaw);
    if (!Number.isInteger(cd) || cd < 1) {
      return { threshold_json: null, error: "冷却去重时间必须大于 0 秒" };
    }
    out.cooldown_sec = cd;
  }

  if (eventType === "traffic.anomaly") {
    const wbRaw = draft.window_bytes_threshold.trim();
    if (wbRaw !== "") {
      if (!/^\d+$/.test(wbRaw)) {
        return { threshold_json: null, error: "单窗口流量上限（字节）必须为非负整数" };
      }
      const wb = Number(wbRaw);
      if (wb > 0) {
        out.window_bytes_threshold = wb;
      }
    }

    const multRaw = draft.baseline_multiplier.trim();
    if (multRaw !== "") {
      const mult = Number(multRaw);
      if (!Number.isFinite(mult) || mult < 0) {
        return { threshold_json: null, error: "基线倍数必须为非负数字" };
      }
      if (mult > 0) {
        out.baseline_multiplier = mult;
      }
    }

    const minSamplesRaw = draft.min_baseline_samples.trim();
    if (minSamplesRaw !== "") {
      if (!/^\d+$/.test(minSamplesRaw)) {
        return { threshold_json: null, error: "最小基线样本数必须为非负整数" };
      }
      const samples = Number(minSamplesRaw);
      if (samples > 0) {
        out.min_baseline_samples = samples;
      }
    }

    const minAnomalyRaw = draft.min_anomaly_bytes.trim();
    if (minAnomalyRaw !== "") {
      if (!/^\d+$/.test(minAnomalyRaw)) {
        return { threshold_json: null, error: "最小异常流量底线（字节）必须为非负整数" };
      }
      const minBytes = Number(minAnomalyRaw);
      if (minBytes > 0) {
        out.min_anomaly_bytes = minBytes;
      }
    }
  }

  return { threshold_json: JSON.stringify(out) };
}

// ============================================================================
// Nginx Security Policy & IP/CIDR Helpers
// ============================================================================

const UNSAFE_NGINX_TOKEN_RE = /[\s;{}\"'\\`#$%]/;

function parseIPv4Octets(raw: string): [number, number, number, number] | null {
  const parts = raw.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) {
      return null;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return null;
    }
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function parseIPv6Hextets(raw: string): number[] | null {
  if (!raw || raw.includes("%") || /\s/.test(raw)) {
    return null;
  }
  const doubleColonCount = raw.split("::").length - 1;
  if (doubleColonCount > 1) {
    return null;
  }

  const [leftRaw, rightRaw] = doubleColonCount === 1 ? raw.split("::") : [raw, ""];
  const parseSide = (side: string, allowIPv4Tail: boolean): number[] | null => {
    if (side === "") {
      return [];
    }
    const tokens = side.split(":");
    const hextets: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) {
        return null;
      }
      if (allowIPv4Tail && i === tokens.length - 1 && tok.includes(".")) {
        const octets = parseIPv4Octets(tok);
        if (!octets) {
          return null;
        }
        hextets.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
        continue;
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) {
        return null;
      }
      hextets.push(Number.parseInt(tok, 16));
    }
    return hextets;
  };

  if (doubleColonCount === 1) {
    const left = parseSide(leftRaw, false);
    const right = parseSide(rightRaw, true);
    if (left === null || right === null) {
      return null;
    }
    const zeroCount = 8 - (left.length + right.length);
    if (zeroCount < 1) {
      return null;
    }
    return [...left, ...new Array<number>(zeroCount).fill(0), ...right];
  }

  const total = parseSide(leftRaw, true);
  if (total === null || total.length !== 8) {
    return null;
  }
  return total;
}

function formatCanonicalIPv6(hextets: readonly number[]): string {
  if (
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  ) {
    const a = (hextets[6] >> 8) & 0xff;
    const b = hextets[6] & 0xff;
    const c = (hextets[7] >> 8) & 0xff;
    const d = hextets[7] & 0xff;
    return `::ffff:${a}.${b}.${c}.${d}`;
  }

  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (hextets[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    bestStart = -1;
    bestLen = 0;
  }

  const parts: string[] = [];
  for (let i = 0; i < 8; i++) {
    if (i === bestStart) {
      parts.push("");
      if (i === 0) {
        parts.push("");
      }
      i += bestLen - 1;
      if (i === 7) {
        parts.push("");
      }
      continue;
    }
    parts.push(hextets[i].toString(16));
  }
  return parts.join(":");
}

export function canonicalizeIPOrCIDR(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || UNSAFE_NGINX_TOKEN_RE.test(trimmed)) {
    return null;
  }
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx === -1) {
    const v4 = parseIPv4Octets(trimmed);
    if (v4) {
      return `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}`;
    }
    const v6 = parseIPv6Hextets(trimmed);
    if (v6) {
      return formatCanonicalIPv6(v6);
    }
    return null;
  }
  const addr = trimmed.slice(0, slashIdx);
  const maskStr = trimmed.slice(slashIdx + 1);
  if (maskStr.includes("/") || !/^(0|[1-9]\d{0,2})$/.test(maskStr)) {
    return null;
  }
  const mask = Number(maskStr);
  const v4 = parseIPv4Octets(addr);
  if (v4) {
    if (mask < 0 || mask > 32) {
      return null;
    }
    const ipInt = ((v4[0] << 24) | (v4[1] << 16) | (v4[2] << 8) | v4[3]) >>> 0;
    const maskInt = mask === 0 ? 0 : (0xffffffff << (32 - mask)) >>> 0;
    const masked = (ipInt & maskInt) >>> 0;
    return `${(masked >>> 24) & 0xff}.${(masked >>> 16) & 0xff}.${(masked >>> 8) & 0xff}.${masked & 0xff}/${mask}`;
  }
  const v6 = parseIPv6Hextets(addr);
  if (v6) {
    if (mask < 0 || mask > 128) {
      return null;
    }
    const masked = v6.map((h, i) => {
      const bits = Math.max(0, Math.min(16, mask - i * 16));
      const hMask = bits === 0 ? 0 : (0xffff << (16 - bits)) & 0xffff;
      return h & hMask;
    });
    return `${formatCanonicalIPv6(masked)}/${mask}`;
  }
  return null;
}

export function isValidIPOrCIDR(raw: string): boolean {
  return canonicalizeIPOrCIDR(raw) !== null;
}

export function parseIPOrCIDRList(raw: string): {
  entries: string[];
  invalid: string[];
} {
  const tokens = raw
    .split(/[\s,，]+/)
    .map((item) => item.trim())
    .filter(Boolean);
  const seen = new Set<string>();
  const entries: string[] = [];
  const invalid: string[] = [];
  for (const tok of tokens) {
    const canonical = canonicalizeIPOrCIDR(tok);
    if (!canonical) {
      invalid.push(tok);
      continue;
    }
    if (!seen.has(canonical)) {
      seen.add(canonical);
      entries.push(tok);
    }
  }
  return { entries, invalid };
}

export function validateHTTPSecurityPolicyDraft(
  policy: HTTPSecurityPolicy,
): string | null {
  const rps = policy.rate_limit_rps ?? 0;
  if (!Number.isInteger(rps) || rps < 0 || rps > 10000) {
    return "每秒请求限速 (RPS) 必须为 0–10000 的整数";
  }
  const burst = policy.rate_limit_burst ?? 0;
  if (!Number.isInteger(burst) || burst < 0 || burst > 50000) {
    return "突发缓冲 (Burst) 必须为 0–50000 的整数";
  }
  const maxConns = policy.max_conns_per_ip ?? 0;
  if (!Number.isInteger(maxConns) || maxConns < 0 || maxConns > 10000) {
    return "单 IP 最大并发连接数必须为 0–10000 的整数";
  }
  for (const ip of policy.ip_blacklist ?? []) {
    if (!isValidIPOrCIDR(ip)) {
      return `IP 黑名单包含无效的 IP 或 CIDR: ${ip}`;
    }
  }
  for (const ip of policy.ip_whitelist ?? []) {
    if (!isValidIPOrCIDR(ip)) {
      return `IP 白名单包含无效的 IP 或 CIDR: ${ip}`;
    }
  }
  return null;
}

export function appendIPToSecurityBlacklist(
  templateVarsJson: string | null | undefined,
  ipOrCidr: string,
): { template_vars_json: string; added: boolean; error?: string } {
  const target = ipOrCidr.trim();
  const targetCanonical = canonicalizeIPOrCIDR(target);
  if (!targetCanonical) {
    return {
      template_vars_json: templateVarsJson ?? "{}",
      added: false,
      error: `无效的 IP 或 CIDR 格式: ${ipOrCidr}`,
    };
  }

  let varsObj: Record<string, unknown> = {};
  if (templateVarsJson && templateVarsJson.trim()) {
    try {
      const parsed: unknown = JSON.parse(templateVarsJson);
      if (parsed === null) {
        varsObj = {};
      } else if (!isPlainObject(parsed)) {
        return {
          template_vars_json: templateVarsJson,
          added: false,
          error: "template_vars_json 必须是 JSON 对象",
        };
      } else {
        varsObj = { ...parsed };
      }
    } catch {
      return {
        template_vars_json: templateVarsJson,
        added: false,
        error: "template_vars_json 不是有效的 JSON",
      };
    }
  }

  const rawSec = varsObj.security;
  const secObj: Record<string, unknown> = isPlainObject(rawSec) ? { ...rawSec } : {};
  const existingList = Array.isArray(secObj.ip_blacklist)
    ? secObj.ip_blacklist
        .filter((item): item is string => typeof item === "string")
        .map((item) => item.trim())
        .filter(Boolean)
    : [];

  if (
    existingList.some(
      (entry) => (canonicalizeIPOrCIDR(entry) ?? entry.toLowerCase()) === targetCanonical,
    )
  ) {
    return {
      template_vars_json:
        templateVarsJson && templateVarsJson.trim()
          ? templateVarsJson
          : JSON.stringify(varsObj),
      added: false,
    };
  }

  secObj.ip_blacklist = [...existingList, targetCanonical];
  varsObj.security = secObj;

  return {
    template_vars_json: JSON.stringify(varsObj),
    added: true,
  };
}

// ============================================================================
// Release & Agent Self-Update Helpers
// ============================================================================

export function normalizeAgentArch(raw?: string | null): string {
  const arch = (raw ?? "").trim().toLowerCase();
  switch (arch) {
    case "x86_64":
    case "x64":
      return "amd64";
    case "aarch64":
      return "arm64";
    case "i386":
    case "i686":
      return "386";
    default:
      return arch;
  }
}

export function normalizeAgentVersion(raw?: string | null): string {
  let ver = (raw ?? "").trim();
  if (!ver) {
    return "";
  }
  ver = ver.replace(/^edgelink-agent\//i, "");
  ver = ver.replace(/^[vV]/, "");
  return ver.trim();
}

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string;
}

function parseSemver(raw?: string | null): ParsedSemver | null {
  const norm = normalizeAgentVersion(raw);
  if (!norm) {
    return null;
  }
  const withoutBuild = norm.split("+")[0] ?? "";
  const dashIdx = withoutBuild.indexOf("-");
  const core = dashIdx === -1 ? withoutBuild : withoutBuild.slice(0, dashIdx);
  const prerelease = dashIdx === -1 ? "" : withoutBuild.slice(dashIdx + 1);
  const m = /^(\d+)\.(\d+)(?:\.(\d+))?$/.exec(core);
  if (!m) {
    return null;
  }
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: m[3] ? Number(m[3]) : 0,
    prerelease,
  };
}

export function compareAgentVersions(
  a?: string | null,
  b?: string | null,
): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) {
    return 0;
  }
  if (pa.major !== pb.major) {
    return pa.major < pb.major ? -1 : 1;
  }
  if (pa.minor !== pb.minor) {
    return pa.minor < pb.minor ? -1 : 1;
  }
  if (pa.patch !== pb.patch) {
    return pa.patch < pb.patch ? -1 : 1;
  }
  if (pa.prerelease === pb.prerelease) {
    return 0;
  }
  if (pa.prerelease === "") {
    return 1;
  }
  if (pb.prerelease === "") {
    return -1;
  }
  return pa.prerelease < pb.prerelease ? -1 : 1;
}

export function isParseableAgentVersion(raw?: string | null): boolean {
  return parseSemver(raw) !== null;
}

export function isNewerReleaseVersion(
  current?: string | null,
  latest?: string | null,
): boolean {
  const pa = parseSemver(current);
  const pb = parseSemver(latest);
  if (!pa || !pb) {
    return false;
  }
  return compareAgentVersions(current, latest) < 0;
}

export function isAgentVersionAtLeast(
  current?: string | null,
  latest?: string | null,
): boolean {
  const pa = parseSemver(current);
  const pb = parseSemver(latest);
  if (!pa || !pb) {
    return false;
  }
  return compareAgentVersions(current, latest) >= 0;
}

export function matchReleaseAsset(
  assets: readonly ReleaseAsset[],
  os?: string | null,
  arch?: string | null,
): ReleaseAsset | undefined {
  const wantOS = (os ?? "").trim().toLowerCase() || "linux";
  const wantArch = normalizeAgentArch(arch);
  if (!wantArch) {
    return undefined;
  }
  return assets.find(
    (asset) =>
      (asset.os.trim().toLowerCase() || "linux") === wantOS &&
      normalizeAgentArch(asset.arch) === wantArch,
  );
}

export function validateManualUpgradeInput(input: {
  target_version?: string;
  download_url: string;
  sha256: string;
  allow_http_loopback?: boolean;
}): string | null {
  const downloadUrl = input.download_url.trim();
  const sha256 = input.sha256.trim();
  const targetVersion = (input.target_version ?? "").trim();

  if (targetVersion && hasControlChars(targetVersion)) {
    return "目标版本号不能包含控制字符";
  }

  if (!downloadUrl) {
    return "请填写手动升级包下载地址 (HTTPS URL)";
  }
  if (hasControlChars(downloadUrl)) {
    return "升级包下载地址不能包含换行或控制字符";
  }
  let parsed: URL;
  try {
    parsed = new URL(downloadUrl);
  } catch {
    return "升级包下载地址不是有效的 URL";
  }
  if (!parsed.hostname) {
    return "升级包下载地址缺少主机名";
  }
  const hostLower = parsed.hostname.toLowerCase();
  const isLoopback =
    hostLower === "localhost" ||
    hostLower === "127.0.0.1" ||
    hostLower === "::1" ||
    hostLower === "[::1]";
  if (parsed.protocol !== "https:") {
    if (!(input.allow_http_loopback && parsed.protocol === "http:" && isLoopback)) {
      return "出于安全校验要求，升级包下载地址必须使用 https://";
    }
  }

  if (!/^[0-9a-fA-F]{64}$/.test(sha256)) {
    return "SHA-256 校验值必须为 64 位十六进制字符串";
  }

  return null;
}
