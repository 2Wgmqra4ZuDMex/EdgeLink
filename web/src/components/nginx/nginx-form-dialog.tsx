import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  AlertTriangleIcon,
  ChevronDownIcon,
  CodeIcon,
  EyeIcon,
  PlusIcon,
  ShieldAlertIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { NginxPreviewDialog } from "@/components/nginx/nginx-preview-dialog";
import {
  api,
  type NginxConfigPayload,
  type NginxConfigPreviewPayload,
} from "@/lib/api-client";
import {
  buildHTTPDecoyVars,
  buildHTTPProxyTransportVars,
  buildStreamSNIRouterVars,
  cleanHTTPSecurityPolicy,
  deriveInboundNginxDefaults,
  hasWildcardDomain,
  isWildcardDomain,
  parseDomainList,
  parseHTTPDecoyVars,
  parseHTTPProxyTransportVars,
  parsePortList,
  parseStreamSNIRouterVars,
  suggestDomainForCert,
  validatePortListInput,
} from "@/lib/nginx-templates";
import {
  parseIPOrCIDRList,
  validateHTTPSecurityPolicyDraft,
} from "@/lib/phase3-helpers";
import type {
  CertificateView,
  HTTPSecurityPolicy,
  HTTPTransportRoute,
  Inbound,
  Machine,
  NginxConfig,
  NginxKind,
  NginxPreviewResponse,
  StreamSNIRoute,
} from "@/types/api";

type GraphicalTemplate =
  | "http_decoy"
  | "http_proxy_transport"
  | "stream_sni_router";

type AdvancedKind = "http_site" | "stream_sni" | "snippet";

interface NginxFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  config: NginxConfig | null;
  machines: Machine[];
  certificates: CertificateView[];
  inbounds: Inbound[];
  defaultMachineId?: string;
  onSaved: () => void;
}

const TRANSPORT_ITEMS = [
  { label: "WebSocket (ws)", value: "ws" },
  { label: "gRPC (grpc)", value: "grpc" },
  { label: "XHTTP (xhttp)", value: "xhttp" },
  { label: "HTTPUpgrade (httpupgrade)", value: "httpupgrade" },
  { label: "SplitHTTP (splithttp)", value: "splithttp" },
  { label: "HTTP/2 流式 (http)", value: "http" },
];

const GRAPHICAL_TEMPLATE_META: Record<
  GraphicalTemplate,
  { label: string; description: string }
> = {
  http_decoy: {
    label: "HTTPS 伪装站",
    description:
      "在边缘服务器上快速搭建带 TLS 证书的 HTTPS 伪装站点（回源或静态目录），可选 HTTP 80 自动跳转。",
  },
  http_proxy_transport: {
    label: "WS / gRPC / XHTTP 代理反代",
    description:
      "在同一 TLS 站点下按路径分发至本机 sing-box 入站或自定义后端，并由伪装站兜底根路径 /。",
  },
  stream_sni_router: {
    label: "443 端口 SNI 分流",
    description:
      "基于 Nginx stream ssl_preread 在 443 端口按 SNI 域名无解密分流至多个入站或本地 HTTPS 伪装端口。",
  },
};

function createEmptyHTTPRoute(): HTTPTransportRoute {
  return {
    inbound_id: "",
    transport: "ws",
    path: "/ws",
    backend: "127.0.0.1:10443",
    host_header: "",
  };
}

function createEmptySNIRoute(): StreamSNIRoute {
  return {
    sni: "",
    inbound_id: "",
    backend: "",
  };
}

export function NginxFormDialog({
  open,
  onOpenChange,
  config,
  machines,
  certificates,
  inbounds,
  defaultMachineId,
  onSaved,
}: NginxFormDialogProps) {
  const isEdit = config !== null;

  const [machineId, setMachineId] = useState("");
  const [name, setName] = useState("");
  const [graphicalTemplate, setGraphicalTemplate] =
    useState<GraphicalTemplate>("http_decoy");

  // Shared HTTP / Stream fields
  const [domainsRaw, setDomainsRaw] = useState("");
  const [portsRaw, setPortsRaw] = useState("443");
  const [certificateId, setCertificateId] = useState("");
  const [listenAddr, setListenAddr] = useState("");
  const [upstreamUrl, setUpstreamUrl] = useState("");
  const [rootDir, setRootDir] = useState("");
  const [redirectHttp, setRedirectHttp] = useState(true);
  const [proxyProtocol, setProxyProtocol] = useState(false);
  const [http2, setHttp2] = useState(true);
  const [enableIPv6, setEnableIPv6] = useState(false);
  const [includeSnippetsRaw, setIncludeSnippetsRaw] = useState("");

  // http_proxy_transport routes
  const [httpRoutes, setHttpRoutes] = useState<HTTPTransportRoute[]>([
    createEmptyHTTPRoute(),
  ]);

  // HTTP security policy (http_decoy & http_proxy_transport)
  const [securityOpen, setSecurityOpen] = useState(false);
  const [accessLogEnabled, setAccessLogEnabled] = useState(false);
  const [blockBadBots, setBlockBadBots] = useState(false);
  const [blockSensitivePaths, setBlockSensitivePaths] = useState(false);
  const [rateLimitRPS, setRateLimitRPS] = useState("");
  const [rateLimitBurst, setRateLimitBurst] = useState("");
  const [maxConnsPerIP, setMaxConnsPerIP] = useState("");
  const [ipBlacklistRaw, setIpBlacklistRaw] = useState("");
  const [ipWhitelistRaw, setIpWhitelistRaw] = useState("");

  // stream_sni_router fields
  const [sniRoutes, setSniRoutes] = useState<StreamSNIRoute[]>([
    createEmptySNIRoute(),
  ]);
  const [defaultInboundId, setDefaultInboundId] = useState("");
  const [defaultBackend, setDefaultBackend] = useState("127.0.0.1:8443");

  // Collapsible Advanced Mode (raw / snippet_raw)
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [useAdvancedMode, setUseAdvancedMode] = useState(false);
  const [advancedKind, setAdvancedKind] = useState<AdvancedKind>("http_site");
  const [rawContent, setRawContent] = useState("");

  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  // Live preview dialog state
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewData, setPreviewData] = useState<NginxPreviewResponse | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);

  const machinesRef = useRef(machines);
  machinesRef.current = machines;

  useEffect(() => {
    if (!open) {
      return;
    }

    setPreviewOpen(false);
    setPreviewData(null);
    setPreviewError(null);

    if (config) {
      setMachineId(config.machine_id);
      setName(config.name);
      setDomainsRaw(config.domains.join(", "));
      setPortsRaw(
        config.listen_ports.length > 0 ? config.listen_ports.join(", ") : "443",
      );
      setCertificateId(config.certificate_id ?? "");
      setEnabled(config.enabled);

      const isRawOrSnippet =
        config.template_id === "raw" ||
        config.template_id === "snippet_raw" ||
        config.kind === "snippet";

      if (isRawOrSnippet) {
        setAdvancedOpen(true);
        setUseAdvancedMode(true);
        setAdvancedKind(
          config.kind === "stream_sni"
            ? "stream_sni"
            : config.kind === "snippet"
              ? "snippet"
              : "http_site",
        );
        setRawContent(config.raw_content ?? "");
        setGraphicalTemplate(
          config.kind === "stream_sni" ? "stream_sni_router" : "http_decoy",
        );
        setListenAddr("");
        setUpstreamUrl("");
        setRootDir("");
        setRedirectHttp(false);
        setProxyProtocol(false);
        setHttp2(true);
        setEnableIPv6(false);
        setIncludeSnippetsRaw("");
        setHttpRoutes([createEmptyHTTPRoute()]);
        setSniRoutes([createEmptySNIRoute()]);
        setDefaultInboundId("");
        setDefaultBackend("127.0.0.1:8443");
        setSecurityOpen(false);
        setAccessLogEnabled(false);
        setBlockBadBots(false);
        setBlockSensitivePaths(false);
        setRateLimitRPS("");
        setRateLimitBurst("");
        setMaxConnsPerIP("");
        setIpBlacklistRaw("");
        setIpWhitelistRaw("");
        return;
      }

      const hydrateSecurity = (sec?: HTTPSecurityPolicy) => {
        if (!sec) {
          setSecurityOpen(false);
          setAccessLogEnabled(false);
          setBlockBadBots(false);
          setBlockSensitivePaths(false);
          setRateLimitRPS("");
          setRateLimitBurst("");
          setMaxConnsPerIP("");
          setIpBlacklistRaw("");
          setIpWhitelistRaw("");
          return;
        }
        setSecurityOpen(true);
        setAccessLogEnabled(Boolean(sec.access_log_enabled));
        setBlockBadBots(Boolean(sec.block_bad_bots));
        setBlockSensitivePaths(Boolean(sec.block_sensitive_paths));
        setRateLimitRPS(sec.rate_limit_rps ? String(sec.rate_limit_rps) : "");
        setRateLimitBurst(sec.rate_limit_burst ? String(sec.rate_limit_burst) : "");
        setMaxConnsPerIP(sec.max_conns_per_ip ? String(sec.max_conns_per_ip) : "");
        setIpBlacklistRaw((sec.ip_blacklist ?? []).join("\n"));
        setIpWhitelistRaw((sec.ip_whitelist ?? []).join("\n"));
      };

      setAdvancedOpen(false);
      setUseAdvancedMode(false);
      setAdvancedKind("http_site");
      setRawContent(config.raw_content ?? "");

      if (config.template_id === "stream_sni_router" || config.kind === "stream_sni") {
        setGraphicalTemplate("stream_sni_router");
        const vars = parseStreamSNIRouterVars(config.template_vars_json);
        setSniRoutes(
          vars.routes.length > 0 ? vars.routes : [createEmptySNIRoute()],
        );
        setDefaultInboundId(vars.default_inbound_id ?? "");
        setDefaultBackend(vars.default_backend ?? "");
        setListenAddr(vars.listen_addr ?? "");
        setEnableIPv6(Boolean(vars.enable_ipv6));
        setProxyProtocol(Boolean(vars.proxy_protocol));
        setUpstreamUrl("");
        setRootDir("");
        setRedirectHttp(false);
        setHttp2(true);
        setIncludeSnippetsRaw("");
        setHttpRoutes([createEmptyHTTPRoute()]);
        hydrateSecurity(undefined);
      } else if (config.template_id === "http_proxy_transport") {
        setGraphicalTemplate("http_proxy_transport");
        const vars = parseHTTPProxyTransportVars(config.template_vars_json);
        setHttpRoutes(
          vars.routes.length > 0 ? vars.routes : [createEmptyHTTPRoute()],
        );
        setUpstreamUrl(vars.upstream_url ?? "");
        setRootDir(vars.root_dir ?? "");
        setListenAddr(vars.listen_addr ?? "");
        setRedirectHttp(Boolean(vars.redirect_http));
        setProxyProtocol(Boolean(vars.proxy_protocol));
        setHttp2(vars.http2 !== false);
        setEnableIPv6(Boolean(vars.enable_ipv6));
        setIncludeSnippetsRaw((vars.include_snippets ?? []).join(", "));
        if ((vars.include_snippets ?? []).length > 0) {
          setAdvancedOpen(true);
        }
        setSniRoutes([createEmptySNIRoute()]);
        setDefaultInboundId("");
        setDefaultBackend("127.0.0.1:8443");
        hydrateSecurity(vars.security);
      } else {
        setGraphicalTemplate("http_decoy");
        const vars = parseHTTPDecoyVars(config.template_vars_json);
        setUpstreamUrl(vars.upstream_url ?? "");
        setRootDir(vars.root_dir ?? "");
        setListenAddr(vars.listen_addr ?? "");
        setRedirectHttp(Boolean(vars.redirect_http));
        setProxyProtocol(Boolean(vars.proxy_protocol));
        setHttp2(vars.http2 !== false);
        setEnableIPv6(Boolean(vars.enable_ipv6));
        setIncludeSnippetsRaw((vars.include_snippets ?? []).join(", "));
        if ((vars.include_snippets ?? []).length > 0) {
          setAdvancedOpen(true);
        }
        setHttpRoutes([createEmptyHTTPRoute()]);
        setSniRoutes([createEmptySNIRoute()]);
        setDefaultInboundId("");
        setDefaultBackend("127.0.0.1:8443");
        hydrateSecurity(vars.security);
      }
      return;
    }

    // Create mode defaults
    const initialMachineId = defaultMachineId || machinesRef.current[0]?.id || "";
    setMachineId(initialMachineId);
    setName("");
    setGraphicalTemplate("http_decoy");
    setDomainsRaw("");
    setPortsRaw("443");
    setCertificateId("");
    setListenAddr("");
    setUpstreamUrl("");
    setRootDir("");
    setRedirectHttp(true);
    setProxyProtocol(false);
    setHttp2(true);
    setEnableIPv6(false);
    setIncludeSnippetsRaw("");
    setHttpRoutes([createEmptyHTTPRoute()]);
    setSniRoutes([createEmptySNIRoute()]);
    setDefaultInboundId("");
    setDefaultBackend("127.0.0.1:8443");
    setSecurityOpen(false);
    setAccessLogEnabled(false);
    setBlockBadBots(false);
    setBlockSensitivePaths(false);
    setRateLimitRPS("");
    setRateLimitBurst("");
    setMaxConnsPerIP("");
    setIpBlacklistRaw("");
    setIpWhitelistRaw("");
    setAdvancedOpen(false);
    setUseAdvancedMode(false);
    setAdvancedKind("http_site");
    setRawContent("");
    setEnabled(true);
  }, [open, config, defaultMachineId]);

  const machineItems = useMemo(
    () =>
      machines.map((m) => ({
        label: `${m.name} (${m.public_ip || "NAT"})`,
        value: m.id,
      })),
    [machines],
  );

  const selectedMachine = useMemo(
    () => machines.find((m) => m.id === machineId),
    [machines, machineId],
  );

  const machineInbounds = useMemo(
    () => inbounds.filter((inb) => inb.machine_id === machineId),
    [inbounds, machineId],
  );

  const inboundSelectItems = useMemo(
    () => [
      { label: "手动输入后端地址 (host:port)", value: "" },
      ...machineInbounds.map((inb) => ({
        label: `${inb.tag} (${inb.protocol.toUpperCase()} :${inb.listen_port})`,
        value: inb.id,
      })),
    ],
    [machineInbounds],
  );

  const defaultInboundItems = useMemo(
    () => [
      { label: "手动输入兜底地址 (host:port)", value: "" },
      ...machineInbounds.map((inb) => ({
        label: `${inb.tag} (${inb.protocol.toUpperCase()} :${inb.listen_port})`,
        value: inb.id,
      })),
    ],
    [machineInbounds],
  );

  const certificateItems = useMemo(
    () => [
      { label: "暂不绑定证书（仅 HTTP 80 或手动路径）", value: "" },
      ...certificates.map((c) => ({
        label: `${c.domains.join(", ") || c.id} (${c.status})`,
        value: c.id,
      })),
    ],
    [certificates],
  );

  const selectedCert = useMemo(
    () => certificates.find((c) => c.id === certificateId),
    [certificates, certificateId],
  );

  const portValidation = useMemo(() => validatePortListInput(portsRaw), [portsRaw]);
  const parsedPorts = useMemo(
    () => (portValidation.ports.length > 0 ? portValidation.ports : [443]),
    [portValidation],
  );
  const portErrorMessage =
    portValidation.invalidTokens.length > 0
      ? `监听端口无效（仅支持 1-65535 的整数）：${portValidation.invalidTokens.join(", ")}`
      : null;

  const effectiveKind: NginxKind = useAdvancedMode
    ? advancedKind
    : graphicalTemplate === "stream_sni_router"
      ? "stream_sni"
      : "http_site";

  const showCertWildcardHint =
    effectiveKind === "http_site" &&
    selectedCert !== undefined &&
    hasWildcardDomain(selectedCert.domains);

  const isLoopbackListenAddr =
    listenAddr.trim() === "127.0.0.1" || listenAddr.trim() === "::1";

  const showSingboxDirect443Warning =
    selectedMachine?.edge_443_mode === "singbox_direct" &&
    effectiveKind !== "snippet" &&
    parsedPorts.includes(443) &&
    !isLoopbackListenAddr;

  const handleSelectCertificate = (nextCertId: string) => {
    setCertificateId(nextCertId);
    if (!nextCertId || useAdvancedMode) {
      return;
    }
    const cert = certificates.find((c) => c.id === nextCertId);
    if (!cert) {
      return;
    }
    if (!domainsRaw.trim()) {
      // RFC 6125: suggestDomainForCert never strips `*.` into a bare apex domain.
      const suggested = suggestDomainForCert(cert.domains);
      if (suggested) {
        setDomainsRaw(suggested);
      }
    }
  };

  const handleMachineChange = (nextMachineId: string) => {
    setMachineId(nextMachineId);
    // Clear inbound bindings that belong to the previous machine.
    const validIds = new Set(
      inbounds.filter((i) => i.machine_id === nextMachineId).map((i) => i.id),
    );
    setHttpRoutes((prev) =>
      prev.map((r) =>
        r.inbound_id && !validIds.has(r.inbound_id)
          ? { ...r, inbound_id: "" }
          : r,
      ),
    );
    setSniRoutes((prev) =>
      prev.map((r) =>
        r.inbound_id && !validIds.has(r.inbound_id)
          ? { ...r, inbound_id: "" }
          : r,
      ),
    );
    if (defaultInboundId && !validIds.has(defaultInboundId)) {
      setDefaultInboundId("");
    }
  };

  const handleHttpRouteInboundChange = (index: number, nextInboundId: string) => {
    const matched = machineInbounds.find((i) => i.id === nextInboundId);
    setHttpRoutes((prev) =>
      prev.map((row, idx) => {
        if (idx !== index) {
          return row;
        }
        if (!matched) {
          return {
            ...row,
            inbound_id: "",
            backend: row.backend?.trim() || "127.0.0.1:10443",
          };
        }
        const derived = deriveInboundNginxDefaults(matched);
        return {
          ...row,
          inbound_id: matched.id,
          transport: derived.transport,
          path: derived.path,
          backend: "",
        };
      }),
    );
  };

  const handleSniRouteInboundChange = (index: number, nextInboundId: string) => {
    const matched = machineInbounds.find((i) => i.id === nextInboundId);
    setSniRoutes((prev) =>
      prev.map((row, idx) => {
        if (idx !== index) {
          return row;
        }
        return {
          ...row,
          inbound_id: matched ? matched.id : "",
          backend: matched ? "" : row.backend,
        };
      }),
    );
  };

  const buildSecurityPolicy = (): {
    security?: HTTPSecurityPolicy;
    error?: string;
  } => {
    const parseNonNegInt = (
      raw: string,
      fieldLabel: string,
    ): { val: number; error?: string } => {
      const trimmed = raw.trim();
      if (!trimmed) {
        return { val: 0 };
      }
      if (!/^\d+$/.test(trimmed)) {
        return { val: 0, error: `${fieldLabel}必须为非负整数` };
      }
      return { val: Number(trimmed) };
    };

    const rpsRes = parseNonNegInt(rateLimitRPS, "每秒请求限速 (RPS)");
    if (rpsRes.error) {
      return { error: rpsRes.error };
    }
    const burstRes = parseNonNegInt(rateLimitBurst, "突发缓冲 (Burst)");
    if (burstRes.error) {
      return { error: burstRes.error };
    }
    const maxConnsRes = parseNonNegInt(maxConnsPerIP, "单 IP 最大并发连接数");
    if (maxConnsRes.error) {
      return { error: maxConnsRes.error };
    }

    const blackRes = parseIPOrCIDRList(ipBlacklistRaw);
    if (blackRes.invalid.length > 0) {
      return {
        error: `IP 黑名单包含无效 IP 或 CIDR：${blackRes.invalid.join(", ")}`,
      };
    }
    const whiteRes = parseIPOrCIDRList(ipWhitelistRaw);
    if (whiteRes.invalid.length > 0) {
      return {
        error: `IP 白名单包含无效 IP 或 CIDR：${whiteRes.invalid.join(", ")}`,
      };
    }

    const candidate: HTTPSecurityPolicy = {
      rate_limit_rps: rpsRes.val,
      rate_limit_burst: burstRes.val,
      max_conns_per_ip: maxConnsRes.val,
      block_bad_bots: blockBadBots,
      block_sensitive_paths: blockSensitivePaths,
      ip_blacklist: blackRes.entries,
      ip_whitelist: whiteRes.entries,
      access_log_enabled: accessLogEnabled,
    };

    const validationErr = validateHTTPSecurityPolicyDraft(candidate);
    if (validationErr) {
      return { error: validationErr };
    }

    return { security: cleanHTTPSecurityPolicy(candidate) };
  };

  const buildPayload = (security?: HTTPSecurityPolicy): NginxConfigPayload => {
    const snippets = parseDomainList(includeSnippetsRaw);
    const domains = parseDomainList(domainsRaw);
    const listenPorts = parsePortList(portsRaw, [443]);

    if (useAdvancedMode) {
      if (advancedKind === "snippet") {
        return {
          machine_id: machineId,
          kind: "snippet",
          name: name.trim(),
          domains: [],
          listen_ports: [],
          certificate_id: null,
          template_id: "snippet_raw",
          template_vars_json: "{}",
          raw_content: rawContent,
          enabled,
        };
      }
      return {
        machine_id: machineId,
        kind: advancedKind,
        name: name.trim(),
        domains: advancedKind === "http_site" ? domains : [],
        listen_ports: listenPorts,
        certificate_id: certificateId || null,
        template_id: "raw",
        template_vars_json: "{}",
        raw_content: rawContent,
        enabled,
      };
    }

    if (graphicalTemplate === "stream_sni_router") {
      const vars = buildStreamSNIRouterVars({
        routes: sniRoutes,
        default_inbound_id: defaultInboundId || undefined,
        default_backend: defaultInboundId ? undefined : defaultBackend,
        listen_addr: listenAddr,
        enable_ipv6: enableIPv6,
        proxy_protocol: proxyProtocol,
      });
      return {
        machine_id: machineId,
        kind: "stream_sni",
        name: name.trim(),
        domains: [],
        listen_ports: listenPorts,
        certificate_id: null,
        template_id: "stream_sni_router",
        template_vars_json: JSON.stringify(vars),
        raw_content: "",
        enabled,
      };
    }

    if (graphicalTemplate === "http_proxy_transport") {
      const vars = buildHTTPProxyTransportVars({
        routes: httpRoutes,
        upstream_url: upstreamUrl,
        root_dir: rootDir,
        listen_addr: listenAddr,
        redirect_http: redirectHttp,
        proxy_protocol: proxyProtocol,
        enable_ipv6: enableIPv6,
        http2,
        include_snippets: snippets,
        security,
      });
      return {
        machine_id: machineId,
        kind: "http_site",
        name: name.trim(),
        domains,
        listen_ports: listenPorts,
        certificate_id: certificateId || null,
        template_id: "http_proxy_transport",
        template_vars_json: JSON.stringify(vars),
        raw_content: "",
        enabled,
      };
    }

    const decoyVars = buildHTTPDecoyVars({
      upstream_url: upstreamUrl,
      root_dir: rootDir,
      listen_addr: listenAddr,
      redirect_http: redirectHttp,
      proxy_protocol: proxyProtocol,
      enable_ipv6: enableIPv6,
      http2,
      include_snippets: snippets,
      security,
    });
    return {
      machine_id: machineId,
      kind: "http_site",
      name: name.trim(),
      domains,
      listen_ports: listenPorts,
      certificate_id: certificateId || null,
      template_id: "http_decoy",
      template_vars_json: JSON.stringify(decoyVars),
      raw_content: "",
      enabled,
    };
  };

  const handlePreview = async () => {
    const usesPorts = !(useAdvancedMode && advancedKind === "snippet");
    if (usesPorts && portErrorMessage) {
      toast.error(portErrorMessage);
      return;
    }
    let security: HTTPSecurityPolicy | undefined;
    if (
      !useAdvancedMode &&
      (graphicalTemplate === "http_decoy" ||
        graphicalTemplate === "http_proxy_transport")
    ) {
      const secRes = buildSecurityPolicy();
      if (secRes.error) {
        toast.error(secRes.error);
        return;
      }
      security = secRes.security;
    }
    const payload = buildPayload(security);
    const previewReq: NginxConfigPreviewPayload = {
      ...payload,
      name: payload.name || "preview",
    };
    setPreviewOpen(true);
    setPreviewLoading(true);
    setPreviewError(null);
    setPreviewData(null);
    try {
      const res = await api.nginxConfigs.preview(previewReq);
      setPreviewData(res);
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : "预览编译失败");
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!machineId) {
      toast.error("请选择所属边缘服务器");
      return;
    }
    if (!name.trim()) {
      toast.error("请输入配置名称");
      return;
    }
    const usesPorts = !(useAdvancedMode && advancedKind === "snippet");
    if (usesPorts && portErrorMessage) {
      toast.error(portErrorMessage);
      return;
    }

    let security: HTTPSecurityPolicy | undefined;
    if (
      !useAdvancedMode &&
      (graphicalTemplate === "http_decoy" ||
        graphicalTemplate === "http_proxy_transport")
    ) {
      const secRes = buildSecurityPolicy();
      if (secRes.error) {
        toast.error(secRes.error);
        return;
      }
      security = secRes.security;
    }

    const payload = buildPayload(security);
    if (useAdvancedMode && !payload.raw_content?.trim()) {
      toast.error("高级模式下配置内容不能为空");
      return;
    }
    if (!useAdvancedMode) {
      if (
        (graphicalTemplate === "http_decoy" ||
          graphicalTemplate === "http_proxy_transport") &&
        (payload.domains?.length ?? 0) === 0
      ) {
        toast.error("请至少填写一个站点域名（例如 dls.example.com）");
        return;
      }
      if (
        graphicalTemplate === "http_proxy_transport" &&
        httpRoutes.every(
          (r) => !r.inbound_id?.trim() && !r.backend?.trim(),
        )
      ) {
        toast.error("请至少配置一条有效的代理转发路径");
        return;
      }
      if (
        graphicalTemplate === "stream_sni_router" &&
        !defaultInboundId.trim() &&
        !defaultBackend.trim()
      ) {
        toast.error("请设置 443 SNI 分流的默认兜底后端");
        return;
      }
    }

    setSaving(true);
    try {
      if (config) {
        await api.nginxConfigs.update(config.id, { ...payload, config_version: config.version });
        toast.success(`Nginx 配置 ${payload.name} 已更新并触发下发`);
      } else {
        await api.nginxConfigs.create(payload);
        toast.success(`Nginx 配置 ${payload.name} 已创建并触发下发`);
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存 Nginx 配置失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>
              {isEdit ? "编辑 Nginx 配置" : "新增 Nginx 配置"}
            </DialogTitle>
            <DialogDescription>
              通过图形化模板快速配置边缘服务器伪装站点、代理反代或 443 SNI 分流；所有托管配置隔离于 /etc/edgelink/nginx。
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleSubmit} className="flex flex-col gap-5">
            <FieldGroup>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="nginx-machine">所属边缘服务器</FieldLabel>
                  <Select
                    items={machineItems}
                    value={machineId}
                    onValueChange={(v) => handleMachineChange(v ?? "")}
                    disabled={isEdit}
                  >
                    <SelectTrigger id="nginx-machine" className="w-full">
                      <SelectValue placeholder="选择边缘服务器" />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {machineItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                <Field>
                  <FieldLabel htmlFor="nginx-name">配置名称</FieldLabel>
                  <Input
                    id="nginx-name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="例如 dls-decoy 或 sni-443"
                  />
                  <FieldDescription>
                    将生成隔离文件 &lt;name&gt;.conf，支持字母、数字、点与连字符。
                  </FieldDescription>
                </Field>
              </div>

              {!useAdvancedMode ? (
                <>
                  <Field>
                    <FieldLabel>配置模板（图形化向导）</FieldLabel>
                    <ToggleGroup
                      variant="outline"
                      spacing={2}
                      value={[graphicalTemplate]}
                      onValueChange={(vals) => {
                        const next = vals[0] as GraphicalTemplate | undefined;
                        if (next) {
                          setGraphicalTemplate(next);
                        }
                      }}
                    >
                      <ToggleGroupItem value="http_decoy">
                        HTTPS 伪装站
                      </ToggleGroupItem>
                      <ToggleGroupItem value="http_proxy_transport">
                        WS / gRPC / XHTTP 代理反代
                      </ToggleGroupItem>
                      <ToggleGroupItem value="stream_sni_router">
                        443 端口 SNI 分流
                      </ToggleGroupItem>
                    </ToggleGroup>
                    <FieldDescription>
                      {GRAPHICAL_TEMPLATE_META[graphicalTemplate].description}
                    </FieldDescription>
                  </Field>

                  {showSingboxDirect443Warning ? (
                    <Alert variant="destructive">
                      <AlertTriangleIcon />
                      <AlertTitle>端口 443 模式提示 (singbox_direct)</AlertTitle>
                      <AlertDescription>
                        当前边缘服务器「{selectedMachine?.name}」的 443 模式为{" "}
                        <code className="font-mono">singbox_direct</code>
                        。若该机器已有启用的 TCP sing-box 入站监听 443，保存或下发非回环 443 Nginx 配置将被拒绝或冲突；建议改用{" "}
                        <code className="font-mono">nginx_stream_sni</code>{" "}
                        模式，或将此站点监听在回环地址{" "}
                        <code className="font-mono">127.0.0.1</code> / 其他端口（如 8443）。
                      </AlertDescription>
                    </Alert>
                  ) : null}

                  {graphicalTemplate === "stream_sni_router" ? (
                    <>
                      <div className="grid gap-4 sm:grid-cols-2">
                        <Field data-invalid={portErrorMessage ? true : undefined}>
                          <FieldLabel htmlFor="sni-ports">监听端口</FieldLabel>
                          <Input
                            id="sni-ports"
                            value={portsRaw}
                            onChange={(e) => setPortsRaw(e.target.value)}
                            placeholder="443"
                            aria-invalid={portErrorMessage ? true : undefined}
                          />
                          <FieldDescription>
                            默认 443，支持逗号分隔多个端口。
                          </FieldDescription>
                          {portErrorMessage ? <FieldError>{portErrorMessage}</FieldError> : null}
                        </Field>

                        <Field>
                          <FieldLabel htmlFor="sni-listen-addr">
                            监听地址（可选）
                          </FieldLabel>
                          <Input
                            id="sni-listen-addr"
                            value={listenAddr}
                            onChange={(e) => setListenAddr(e.target.value)}
                            placeholder="留空默认 0.0.0.0"
                          />
                        </Field>
                      </div>

                      <div className="grid gap-4 sm:grid-cols-2">
                        <Field>
                          <FieldLabel htmlFor="sni-default-inbound">
                            默认兜底后端（未匹配 SNI 时转发）
                          </FieldLabel>
                          <Select
                            items={defaultInboundItems}
                            value={defaultInboundId}
                            onValueChange={(v) => setDefaultInboundId(v ?? "")}
                          >
                            <SelectTrigger id="sni-default-inbound" className="w-full">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent alignItemWithTrigger={false}>
                              <SelectGroup>
                                {defaultInboundItems.map((item) => (
                                  <SelectItem key={item.value} value={item.value}>
                                    {item.label}
                                  </SelectItem>
                                ))}
                              </SelectGroup>
                            </SelectContent>
                          </Select>
                        </Field>

                        {!defaultInboundId ? (
                          <Field>
                            <FieldLabel htmlFor="sni-default-backend">
                              兜底地址 (host:port)
                            </FieldLabel>
                            <Input
                              id="sni-default-backend"
                              value={defaultBackend}
                              onChange={(e) => setDefaultBackend(e.target.value)}
                              placeholder="127.0.0.1:8443"
                            />
                            <FieldDescription>
                              通常指向本机伪装站回环端口，例如 127.0.0.1:8443。
                            </FieldDescription>
                          </Field>
                        ) : null}
                      </div>

                      <div className="flex flex-col gap-3 rounded-lg border p-3">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex flex-col">
                            <span className="text-sm font-medium">
                              SNI 域名分流规则
                            </span>
                            <span className="text-xs text-muted-foreground">
                              支持精确域名（dls.example.com）或泛域名（*.cdn.example.com）
                            </span>
                          </div>
                          <Button
                            type="button"
                            variant="outline"
                            size="xs"
                            onClick={() =>
                              setSniRoutes((prev) => [
                                ...prev,
                                createEmptySNIRoute(),
                              ])
                            }
                          >
                            <PlusIcon data-icon="inline-start" />
                            添加 SNI 规则
                          </Button>
                        </div>

                        {sniRoutes.map((route, idx) => (
                          <div
                            key={idx}
                            className="grid items-end gap-2 rounded-md border bg-muted/20 p-2.5 sm:grid-cols-[1fr_1fr_auto]"
                          >
                            <Field>
                              <FieldLabel htmlFor={`sni-host-${idx}`}>
                                SNI 域名
                              </FieldLabel>
                              <Input
                                id={`sni-host-${idx}`}
                                value={route.sni}
                                onChange={(e) =>
                                  setSniRoutes((prev) =>
                                    prev.map((r, i) =>
                                      i === idx ? { ...r, sni: e.target.value } : r,
                                    ),
                                  )
                                }
                                placeholder="dls.mozheyu.top"
                              />
                            </Field>

                            <Field>
                              <FieldLabel htmlFor={`sni-inb-${idx}`}>
                                目标 sing-box 入站
                              </FieldLabel>
                              <Select
                                items={inboundSelectItems}
                                value={route.inbound_id ?? ""}
                                onValueChange={(v) =>
                                  handleSniRouteInboundChange(idx, v ?? "")
                                }
                              >
                                <SelectTrigger id={`sni-inb-${idx}`} className="w-full">
                                  <SelectValue />
                                </SelectTrigger>
                                <SelectContent alignItemWithTrigger={false}>
                                  <SelectGroup>
                                    {inboundSelectItems.map((item) => (
                                      <SelectItem key={item.value} value={item.value}>
                                        {item.label}
                                      </SelectItem>
                                    ))}
                                  </SelectGroup>
                                </SelectContent>
                              </Select>
                            </Field>

                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-sm"
                              aria-label="移除 SNI 规则"
                              disabled={sniRoutes.length <= 1}
                              onClick={() =>
                                setSniRoutes((prev) =>
                                  prev.filter((_, i) => i !== idx),
                                )
                              }
                            >
                              <Trash2Icon />
                            </Button>

                            {!route.inbound_id ? (
                              <div className="sm:col-span-3">
                                <Field>
                                  <FieldLabel htmlFor={`sni-backend-${idx}`}>
                                    手动目标地址 (host:port)
                                  </FieldLabel>
                                  <Input
                                    id={`sni-backend-${idx}`}
                                    value={route.backend ?? ""}
                                    onChange={(e) =>
                                      setSniRoutes((prev) =>
                                        prev.map((r, i) =>
                                          i === idx
                                            ? { ...r, backend: e.target.value }
                                            : r,
                                        ),
                                      )
                                    }
                                    placeholder="127.0.0.1:9443"
                                  />
                                </Field>
                              </div>
                            ) : null}
                          </div>
                        ))}
                      </div>

                      <div className="grid gap-3 sm:grid-cols-2">
                        <Field orientation="horizontal">
                          <FieldContent>
                            <FieldLabel htmlFor="sni-proxy-protocol">
                              透传 PROXY protocol
                            </FieldLabel>
                            <FieldDescription>
                              向后级 HTTPS/入站发送客户端真实 IP。
                            </FieldDescription>
                          </FieldContent>
                          <Switch
                            id="sni-proxy-protocol"
                            checked={proxyProtocol}
                            onCheckedChange={(c) => setProxyProtocol(Boolean(c))}
                          />
                        </Field>

                        <Field orientation="horizontal">
                          <FieldContent>
                            <FieldLabel htmlFor="sni-enable-ipv6">
                              启用 IPv6 监听 ([::])
                            </FieldLabel>
                            <FieldDescription>
                              仅确认边缘服务器已启用 IPv6 时开启。
                            </FieldDescription>
                          </FieldContent>
                          <Switch
                            id="sni-enable-ipv6"
                            checked={enableIPv6}
                            onCheckedChange={(c) => setEnableIPv6(Boolean(c))}
                          />
                        </Field>
                      </div>
                    </>
                  ) : (
                    <>
                      <Field>
                        <FieldLabel htmlFor="nginx-cert">绑定 SSL 证书</FieldLabel>
                        <Select
                          items={certificateItems}
                          value={certificateId}
                          onValueChange={(v) => handleSelectCertificate(v ?? "")}
                        >
                          <SelectTrigger id="nginx-cert" className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent alignItemWithTrigger={false}>
                            <SelectGroup>
                              {certificateItems.map((item) => (
                                <SelectItem key={item.value} value={item.value}>
                                  {item.label}
                                </SelectItem>
                              ))}
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                        <FieldDescription>
                          启用此配置后，中心服务器会自动将该证书随配置下发至边缘服务器并响应续签自动重载。
                        </FieldDescription>
                      </Field>

                      {showCertWildcardHint && selectedCert ? (
                        <Alert>
                          <AlertTriangleIcon />
                          <AlertTitle>泛域名证书提示（RFC 6125）</AlertTitle>
                          <AlertDescription>
                            当前证书包含泛域名{" "}
                            <code className="font-mono">
                              {selectedCert.domains
                                .filter(isWildcardDomain)
                                .join(", ")}
                            </code>
                            。按 RFC 6125，泛域名仅匹配单级子域名而不覆盖裸域，面板不会自动填入裸域；请在下方手动填写具体子域名（例如{" "}
                            <code className="font-mono">dls.example.com</code>）。
                          </AlertDescription>
                        </Alert>
                      ) : null}

                      <div className="grid gap-4 sm:grid-cols-2">
                        <Field>
                          <FieldLabel htmlFor="nginx-domains">站点域名</FieldLabel>
                          <Input
                            id="nginx-domains"
                            value={domainsRaw}
                            onChange={(e) => setDomainsRaw(e.target.value)}
                            placeholder="例如 dls.mozheyu.top"
                          />
                          <FieldDescription>
                            多个域名可用逗号或空格分隔。
                          </FieldDescription>
                        </Field>

                        <Field data-invalid={portErrorMessage ? true : undefined}>
                          <FieldLabel htmlFor="nginx-ports">监听端口</FieldLabel>
                          <Input
                            id="nginx-ports"
                            value={portsRaw}
                            onChange={(e) => setPortsRaw(e.target.value)}
                            placeholder="443"
                            aria-invalid={portErrorMessage ? true : undefined}
                          />
                          <FieldDescription>
                            默认 443；配合 stream SNI 分流时可填 8443。
                          </FieldDescription>
                          {portErrorMessage ? <FieldError>{portErrorMessage}</FieldError> : null}
                        </Field>
                      </div>

                      {graphicalTemplate === "http_proxy_transport" ? (
                        <div className="flex flex-col gap-3 rounded-lg border p-3">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex flex-col">
                              <span className="text-sm font-medium">
                                代理传输路由 (WS / gRPC / XHTTP)
                              </span>
                              <span className="text-xs text-muted-foreground">
                                可直接关联本机已有 sing-box 入站（自动填充协议与路径），或手动填写本地后端地址。
                              </span>
                            </div>
                            <Button
                              type="button"
                              variant="outline"
                              size="xs"
                              onClick={() =>
                                setHttpRoutes((prev) => [
                                  ...prev,
                                  createEmptyHTTPRoute(),
                                ])
                              }
                            >
                              <PlusIcon data-icon="inline-start" />
                              添加转发路径
                            </Button>
                          </div>

                          {httpRoutes.map((route, idx) => {
                            const linkedInbound = route.inbound_id
                              ? machineInbounds.find(
                                  (i) => i.id === route.inbound_id,
                                )
                              : undefined;
                            const derived = linkedInbound
                              ? deriveInboundNginxDefaults(linkedInbound)
                              : null;

                            return (
                              <div
                                key={idx}
                                className="flex flex-col gap-3 rounded-md border bg-muted/20 p-3"
                              >
                                <div className="flex items-end gap-2">
                                  <Field className="flex-1">
                                    <FieldLabel htmlFor={`route-inb-${idx}`}>
                                      目标后端来源（可选已有 sing-box 入站）
                                    </FieldLabel>
                                    <Select
                                      items={inboundSelectItems}
                                      value={route.inbound_id ?? ""}
                                      onValueChange={(v) =>
                                        handleHttpRouteInboundChange(
                                          idx,
                                          v ?? "",
                                        )
                                      }
                                    >
                                      <SelectTrigger
                                        id={`route-inb-${idx}`}
                                        className="w-full"
                                      >
                                        <SelectValue />
                                      </SelectTrigger>
                                      <SelectContent alignItemWithTrigger={false}>
                                        <SelectGroup>
                                          {inboundSelectItems.map((item) => (
                                            <SelectItem
                                              key={item.value}
                                              value={item.value}
                                            >
                                              {item.label}
                                            </SelectItem>
                                          ))}
                                        </SelectGroup>
                                      </SelectContent>
                                    </Select>
                                  </Field>

                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="icon-sm"
                                    aria-label="删除转发路径"
                                    disabled={httpRoutes.length <= 1}
                                    onClick={() =>
                                      setHttpRoutes((prev) =>
                                        prev.filter((_, i) => i !== idx),
                                      )
                                    }
                                  >
                                    <Trash2Icon />
                                  </Button>
                                </div>

                                <div className="grid gap-3 sm:grid-cols-3">
                                  <Field>
                                    <FieldLabel htmlFor={`route-tr-${idx}`}>
                                      传输协议
                                    </FieldLabel>
                                    <Select
                                      items={TRANSPORT_ITEMS}
                                      value={route.transport || "ws"}
                                      onValueChange={(v) =>
                                        setHttpRoutes((prev) =>
                                          prev.map((r, i) =>
                                            i === idx
                                              ? { ...r, transport: v ?? "ws" }
                                              : r,
                                          ),
                                        )
                                      }
                                    >
                                      <SelectTrigger
                                        id={`route-tr-${idx}`}
                                        className="w-full"
                                      >
                                        <SelectValue />
                                      </SelectTrigger>
                                      <SelectContent alignItemWithTrigger={false}>
                                        <SelectGroup>
                                          {TRANSPORT_ITEMS.map((item) => (
                                            <SelectItem
                                              key={item.value}
                                              value={item.value}
                                            >
                                              {item.label}
                                            </SelectItem>
                                          ))}
                                        </SelectGroup>
                                      </SelectContent>
                                    </Select>
                                  </Field>

                                  <Field>
                                    <FieldLabel htmlFor={`route-path-${idx}`}>
                                      路径 / gRPC 服务名
                                    </FieldLabel>
                                    <Input
                                      id={`route-path-${idx}`}
                                      value={route.path ?? ""}
                                      onChange={(e) =>
                                        setHttpRoutes((prev) =>
                                          prev.map((r, i) =>
                                            i === idx
                                              ? { ...r, path: e.target.value }
                                              : r,
                                          ),
                                        )
                                      }
                                      placeholder="/ws-vless"
                                    />
                                  </Field>

                                  <Field>
                                    <FieldLabel htmlFor={`route-backend-${idx}`}>
                                      后端地址 (host:port)
                                    </FieldLabel>
                                    <Input
                                      id={`route-backend-${idx}`}
                                      value={route.backend ?? ""}
                                      onChange={(e) =>
                                        setHttpRoutes((prev) =>
                                          prev.map((r, i) =>
                                            i === idx
                                              ? { ...r, backend: e.target.value }
                                              : r,
                                          ),
                                        )
                                      }
                                      placeholder={
                                        derived
                                          ? `留空自动解析为 ${derived.backend}`
                                          : "127.0.0.1:10443"
                                      }
                                    />
                                  </Field>
                                </div>

                                <Field>
                                  <FieldLabel htmlFor={`route-host-${idx}`}>
                                    覆盖 Host 请求头（可选）
                                  </FieldLabel>
                                  <Input
                                    id={`route-host-${idx}`}
                                    value={route.host_header ?? ""}
                                    onChange={(e) =>
                                      setHttpRoutes((prev) =>
                                        prev.map((r, i) =>
                                          i === idx
                                            ? {
                                                ...r,
                                                host_header: e.target.value,
                                              }
                                            : r,
                                        ),
                                      )
                                    }
                                    placeholder="留空则透传客户端 $host"
                                  />
                                </Field>
                              </div>
                            );
                          })}
                        </div>
                      ) : null}

                      <div className="grid gap-4 sm:grid-cols-3">
                        <Field>
                          <FieldLabel htmlFor="nginx-upstream">
                            伪装回源地址（可选）
                          </FieldLabel>
                          <Input
                            id="nginx-upstream"
                            value={upstreamUrl}
                            onChange={(e) => setUpstreamUrl(e.target.value)}
                            placeholder="https://example.org"
                          />
                        </Field>

                        <Field>
                          <FieldLabel htmlFor="nginx-root">
                            静态根目录（可选）
                          </FieldLabel>
                          <Input
                            id="nginx-root"
                            value={rootDir}
                            onChange={(e) => setRootDir(e.target.value)}
                            placeholder="/var/www/html"
                          />
                        </Field>

                        <Field>
                          <FieldLabel htmlFor="nginx-listen-addr">
                            监听 IP（可选）
                          </FieldLabel>
                          <Input
                            id="nginx-listen-addr"
                            value={listenAddr}
                            onChange={(e) => setListenAddr(e.target.value)}
                            placeholder="留空监听全部 IPv4"
                          />
                        </Field>
                      </div>
                      <FieldDescription>
                        若伪装回源地址与静态根目录均留空，编译器将自动返回轻量级内置 200 HTML 伪装页。
                      </FieldDescription>

                      <div className="grid gap-3 sm:grid-cols-2">
                        <Field orientation="horizontal">
                          <FieldContent>
                            <FieldLabel htmlFor="nginx-redirect-http">
                              HTTP 80 自动跳转 HTTPS
                            </FieldLabel>
                            <FieldDescription>
                              生成 80 端口 301 重定向（不含 default_server）。
                            </FieldDescription>
                          </FieldContent>
                          <Switch
                            id="nginx-redirect-http"
                            checked={redirectHttp}
                            onCheckedChange={(c) => setRedirectHttp(Boolean(c))}
                          />
                        </Field>

                        <Field orientation="horizontal">
                          <FieldContent>
                            <FieldLabel htmlFor="nginx-http2">
                              启用 HTTP/2
                            </FieldLabel>
                            <FieldDescription>
                              gRPC 与现代浏览器反代建议保持开启。
                            </FieldDescription>
                          </FieldContent>
                          <Switch
                            id="nginx-http2"
                            checked={http2}
                            onCheckedChange={(c) => setHttp2(Boolean(c))}
                          />
                        </Field>

                        <Field orientation="horizontal">
                          <FieldContent>
                            <FieldLabel htmlFor="nginx-proxy-protocol">
                              接收 PROXY protocol
                            </FieldLabel>
                            <FieldDescription>
                              当站点位于 443 Stream SNI 后方时启用。
                            </FieldDescription>
                          </FieldContent>
                          <Switch
                            id="nginx-proxy-protocol"
                            checked={proxyProtocol}
                            onCheckedChange={(c) => setProxyProtocol(Boolean(c))}
                          />
                        </Field>

                        <Field orientation="horizontal">
                          <FieldContent>
                            <FieldLabel htmlFor="nginx-enable-ipv6">
                              启用 IPv6 监听 ([::])
                            </FieldLabel>
                            <FieldDescription>
                              默认关闭，避免禁用 IPv6 的边缘服务器校验失败。
                            </FieldDescription>
                          </FieldContent>
                          <Switch
                            id="nginx-enable-ipv6"
                            checked={enableIPv6}
                            onCheckedChange={(c) => setEnableIPv6(Boolean(c))}
                          />
                        </Field>
                      </div>

                      <Collapsible open={securityOpen} onOpenChange={setSecurityOpen}>
                        <CollapsibleTrigger
                          render={
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              className="w-full justify-between"
                            />
                          }
                        >
                          <span className="flex items-center gap-2">
                            <ShieldAlertIcon />
                            安全防护与访问日志
                          </span>
                          <ChevronDownIcon
                            className={
                              securityOpen
                                ? "rotate-180 transition-transform"
                                : "transition-transform"
                            }
                          />
                        </CollapsibleTrigger>

                        <CollapsibleContent className="mt-3 flex flex-col gap-4 rounded-lg border p-3">
                          <div className="grid gap-3 sm:grid-cols-3">
                            <Field orientation="horizontal">
                              <FieldContent>
                                <FieldLabel htmlFor="sec-access-log">
                                  启用访问日志
                                </FieldLabel>
                                <FieldDescription>
                                  写入独立日志目录供安全分析。
                                </FieldDescription>
                              </FieldContent>
                              <Switch
                                id="sec-access-log"
                                checked={accessLogEnabled}
                                onCheckedChange={(c) =>
                                  setAccessLogEnabled(Boolean(c))
                                }
                              />
                            </Field>

                            <Field orientation="horizontal">
                              <FieldContent>
                                <FieldLabel htmlFor="sec-bad-bots">
                                  拦截恶意爬虫/扫描器
                                </FieldLabel>
                                <FieldDescription>
                                  拦截 sqlmap/nikto/nuclei 等扫描 UA。
                                </FieldDescription>
                              </FieldContent>
                              <Switch
                                id="sec-bad-bots"
                                checked={blockBadBots}
                                onCheckedChange={(c) =>
                                  setBlockBadBots(Boolean(c))
                                }
                              />
                            </Field>

                            <Field orientation="horizontal">
                              <FieldContent>
                                <FieldLabel htmlFor="sec-sensitive-paths">
                                  屏蔽敏感路径
                                </FieldLabel>
                                <FieldDescription>
                                  直接丢弃 /.git /.env /wp-login 等探测。
                                </FieldDescription>
                              </FieldContent>
                              <Switch
                                id="sec-sensitive-paths"
                                checked={blockSensitivePaths}
                                onCheckedChange={(c) =>
                                  setBlockSensitivePaths(Boolean(c))
                                }
                              />
                            </Field>
                          </div>

                          <div className="grid gap-3 sm:grid-cols-3">
                            <Field>
                              <FieldLabel htmlFor="sec-rps">
                                请求限速 (RPS)
                              </FieldLabel>
                              <Input
                                id="sec-rps"
                                type="number"
                                min={0}
                                max={10000}
                                value={rateLimitRPS}
                                onChange={(e) => setRateLimitRPS(e.target.value)}
                                placeholder="0 表示不限速"
                              />
                            </Field>
                            <Field>
                              <FieldLabel htmlFor="sec-burst">
                                突发缓冲 (Burst)
                              </FieldLabel>
                              <Input
                                id="sec-burst"
                                type="number"
                                min={0}
                                max={50000}
                                value={rateLimitBurst}
                                onChange={(e) => setRateLimitBurst(e.target.value)}
                                placeholder="例如 40 (RPS>0 生效)"
                              />
                            </Field>
                            <Field>
                              <FieldLabel htmlFor="sec-max-conns">
                                单 IP 最大连接数
                              </FieldLabel>
                              <Input
                                id="sec-max-conns"
                                type="number"
                                min={0}
                                max={10000}
                                value={maxConnsPerIP}
                                onChange={(e) => setMaxConnsPerIP(e.target.value)}
                                placeholder="0 表示不限制"
                              />
                            </Field>
                          </div>

                          <div className="grid gap-3 sm:grid-cols-2">
                            <Field>
                              <FieldLabel htmlFor="sec-blacklist">
                                IP 黑名单（换行或逗号分隔 IP/CIDR）
                              </FieldLabel>
                              <Textarea
                                id="sec-blacklist"
                                rows={3}
                                className="font-mono text-xs"
                                value={ipBlacklistRaw}
                                onChange={(e) => setIpBlacklistRaw(e.target.value)}
                                placeholder={"198.51.100.12\n203.0.113.0/24"}
                              />
                            </Field>
                            <Field>
                              <FieldLabel htmlFor="sec-whitelist">
                                IP 白名单（可选，配置后仅放行列表）
                              </FieldLabel>
                              <Textarea
                                id="sec-whitelist"
                                rows={3}
                                className="font-mono text-xs"
                                value={ipWhitelistRaw}
                                onChange={(e) => setIpWhitelistRaw(e.target.value)}
                                placeholder={"10.0.0.0/8\n192.0.2.10"}
                              />
                            </Field>
                          </div>
                        </CollapsibleContent>
                      </Collapsible>
                    </>
                  )}
                </>
              ) : null}

              <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
                <CollapsibleTrigger
                  render={
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="w-full justify-between"
                    />
                  }
                >
                  <span className="flex items-center gap-2">
                    <CodeIcon />
                    高级模式（手写 Raw 配置 / 代码片段 Snippet）
                  </span>
                  <ChevronDownIcon
                    className={
                      advancedOpen ? "rotate-180 transition-transform" : "transition-transform"
                    }
                  />
                </CollapsibleTrigger>

                <CollapsibleContent className="mt-3 flex flex-col gap-4 rounded-lg border p-3">
                  {!useAdvancedMode && effectiveKind === "http_site" ? (
                    <Field>
                      <FieldLabel htmlFor="nginx-include-snippets">
                        引用全局代码片段（include_snippets，可选）
                      </FieldLabel>
                      <Input
                        id="nginx-include-snippets"
                        value={includeSnippetsRaw}
                        onChange={(e) => setIncludeSnippetsRaw(e.target.value)}
                        placeholder="例如 security.conf, headers.conf"
                      />
                      <FieldDescription>
                        填入已在「高级片段」中创建的 .conf 文件名，将在 server 块内自动 include。
                      </FieldDescription>
                    </Field>
                  ) : null}

                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldLabel htmlFor="nginx-use-advanced">
                        使用高级模式替代图形化模板
                      </FieldLabel>
                      <FieldDescription>
                        开启后将直接手写 Nginx server / stream 配置或可复用的 Snippet 片段。
                      </FieldDescription>
                    </FieldContent>
                    <Switch
                      id="nginx-use-advanced"
                      checked={useAdvancedMode}
                      onCheckedChange={(c) => setUseAdvancedMode(Boolean(c))}
                    />
                  </Field>

                  {useAdvancedMode ? (
                    <>
                      <Field>
                        <FieldLabel>高级配置类型</FieldLabel>
                        <ToggleGroup
                          variant="outline"
                          spacing={2}
                          value={[advancedKind]}
                          onValueChange={(vals) => {
                            const next = vals[0] as AdvancedKind | undefined;
                            if (next) {
                              setAdvancedKind(next);
                            }
                          }}
                        >
                          <ToggleGroupItem value="http_site">
                            Raw HTTP 站点
                          </ToggleGroupItem>
                          <ToggleGroupItem value="stream_sni">
                            Raw Stream SNI
                          </ToggleGroupItem>
                          <ToggleGroupItem value="snippet">
                            代码片段 (Snippet)
                          </ToggleGroupItem>
                        </ToggleGroup>
                      </Field>

                      {advancedKind !== "snippet" ? (
                        <div className="grid gap-4 sm:grid-cols-2">
                          <Field>
                            <FieldLabel htmlFor="adv-cert">
                              关联证书（用于占位符替换）
                            </FieldLabel>
                            <Select
                              items={certificateItems}
                              value={certificateId}
                              onValueChange={(v) =>
                                setCertificateId(v ?? "")
                              }
                            >
                              <SelectTrigger id="adv-cert" className="w-full">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent alignItemWithTrigger={false}>
                                <SelectGroup>
                                  {certificateItems.map((item) => (
                                    <SelectItem
                                      key={item.value}
                                      value={item.value}
                                    >
                                      {item.label}
                                    </SelectItem>
                                  ))}
                                </SelectGroup>
                              </SelectContent>
                            </Select>
                            <FieldDescription>
                              可在配置中使用{" "}
                              <code className="font-mono">{"{{cert_path}}"}</code>{" "}
                              和{" "}
                              <code className="font-mono">{"{{key_path}}"}</code>。
                            </FieldDescription>
                          </Field>

                          <Field data-invalid={portErrorMessage ? true : undefined}>
                            <FieldLabel htmlFor="adv-ports">
                              声明监听端口
                            </FieldLabel>
                            <Input
                              id="adv-ports"
                              value={portsRaw}
                              onChange={(e) => setPortsRaw(e.target.value)}
                              placeholder="443"
                              aria-invalid={portErrorMessage ? true : undefined}
                            />
                            <FieldDescription>
                              用于 443 端口冲突检测与面板展示。
                            </FieldDescription>
                            {portErrorMessage ? <FieldError>{portErrorMessage}</FieldError> : null}
                          </Field>
                        </div>
                      ) : null}

                      {advancedKind === "http_site" ? (
                        <Field>
                          <FieldLabel htmlFor="adv-domains">
                            关联域名（面板索引，可选）
                          </FieldLabel>
                          <Input
                            id="adv-domains"
                            value={domainsRaw}
                            onChange={(e) => setDomainsRaw(e.target.value)}
                            placeholder="dls.mozheyu.top"
                          />
                        </Field>
                      ) : null}

                      <Field>
                        <FieldLabel htmlFor="nginx-raw-content">
                          Nginx 配置原文 (raw_content)
                        </FieldLabel>
                        <Textarea
                          id="nginx-raw-content"
                          rows={10}
                          className="font-mono text-xs"
                          value={rawContent}
                          onChange={(e) => setRawContent(e.target.value)}
                          placeholder={
                            advancedKind === "snippet"
                              ? "add_header X-Frame-Options SAMEORIGIN;"
                              : "server {\n    listen 443 ssl;\n    server_name dls.example.com;\n    ssl_certificate {{cert_path}};\n    ssl_certificate_key {{key_path}};\n}"
                          }
                        />
                      </Field>
                    </>
                  ) : null}
                </CollapsibleContent>
              </Collapsible>

              <Separator />

              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="nginx-enabled">启用此配置</FieldLabel>
                  <FieldDescription>
                    停用后将从边缘服务器的托管目录中移除对应 .conf 文件，不删除记录。
                  </FieldDescription>
                </FieldContent>
                <Switch
                  id="nginx-enabled"
                  checked={enabled}
                  onCheckedChange={(c) => setEnabled(Boolean(c))}
                />
              </Field>
            </FieldGroup>

            <DialogFooter className="flex-wrap justify-between gap-2 sm:justify-between">
              <Button
                type="button"
                variant="outline"
                onClick={() => void handlePreview()}
              >
                <EyeIcon data-icon="inline-start" />
                预览渲染配置
              </Button>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => onOpenChange(false)}
                >
                  取消
                </Button>
                <Button type="submit" disabled={saving}>
                  {saving ? <Spinner data-icon="inline-start" /> : null}
                  {isEdit ? "保存配置" : "创建配置"}
                </Button>
              </div>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <NginxPreviewDialog
        open={previewOpen}
        onOpenChange={setPreviewOpen}
        preview={previewData}
        loading={previewLoading}
        error={previewError}
      />
    </>
  );
}
