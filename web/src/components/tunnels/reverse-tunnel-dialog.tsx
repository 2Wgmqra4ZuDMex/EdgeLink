import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckIcon,
  ChevronDownIcon,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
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
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api-client";
import { matchesCertDomain } from "@/lib/nginx-templates";
import {
  buildReverseTunnelDefaults,
  extractTunnelPublicUDPPort,
  findTunnelPortHoppingConflict,
  generateTunnelWsPath,
  getTunnelBandwidthDescription,
  isLoopbackTunnelBindAddr,
  keepReverseTunnelBindAddr,
  listEntryNginxHttpsDomains,
  reverseTunnelBindAddrAfterTransportChange,
  reverseTunnelBindUpdate,
  suggestTunnelOutboundTag,
  validateReverseTunnelDraftIssue,
} from "@/lib/phase2-helpers";
import { countTunnelAdvancedSettings, tunnelNativeValidationField, tunnelValidationFocus } from "@/lib/tunnel-form-advanced";
import type {
  CertificateView,
  Inbound,
  InboundProtocol,
  Machine,
  NginxConfig,
  Outbound,
  ReverseTunnel,
  ReverseTunnelCreateResponse,
  ReverseTunnelPayload,
  TunnelCongestionControl,
  TunnelObfsType,
  TunnelProtocolMode,
  TunnelTransport,
} from "@/types/api";

export const TUNNEL_TRANSPORT_CARDS: {
  value: TunnelTransport;
  title: string;
  description: string;
}[] = [
  {
    value: "wss_yamux",
    title: "HTTPS/WSS 伪装隧道",
    description:
      "走 TCP，看起来像普通网站访问，可以藏在已有的 Nginx 网站后面。",
  },
  {
    value: "quic_mux",
    title: "QUIC 高速隧道",
    description:
      "走 UDP，速度最快，可以设固定带宽和混淆。",
  },
  {
    value: "wireguard",
    title: "WireGuard",
    description:
      "走 UDP，特征明显，只建议海外机器之间用。",
  },
];

export const NO_CERT_VALUE = "__none__";

export const TUNNEL_PROTOCOL_ITEMS: { label: string; value: TunnelProtocolMode }[] = [
  { label: "自动按目标入站匹配（推荐）", value: "auto" },
  { label: "仅 TCP", value: "tcp" },
  { label: "仅 UDP", value: "udp" },
  { label: "TCP + UDP 双栈", value: "tcp_udp" },
];

export const TUNNEL_CONGESTION_ITEMS: {
  label: string;
  value: TunnelCongestionControl;
}[] = [
  { label: "BBR 自动控速（默认，免填带宽）", value: "bbr" },
  { label: "Brutal 固定速率发包（抗高丢包，需填带宽）", value: "brutal" },
  { label: "Reno 标准兼容模式", value: "reno" },
];

export type TunnelInnerProtocol = Extract<
  InboundProtocol,
  "vless" | "hysteria2" | "trojan"
>;

export const INNER_PROTOCOL_CARDS: {
  value: TunnelInnerProtocol;
  label: string;
  hint: string;
}[] = [
  {
    value: "vless",
    label: "VLESS",
    hint: "最轻，TCP 和 UDP 都能走。",
  },
  {
    value: "hysteria2",
    label: "Hysteria2",
    hint: "隧道里再跑一层 Hysteria2，证书自动配好。",
  },
  {
    value: "trojan",
    label: "Trojan",
    hint: "和 VLESS 类似。",
  },
];

export function extractEndpointHost(rawEndpoint: string): string {
  const trimmed = rawEndpoint.trim();
  if (!trimmed) {
    return "";
  }
  if (!trimmed.includes("://")) {
    const match = trimmed.match(/^(\[[^\]]+\]|[^:/?#]+)(?::\d+)?$/);
    if (match) {
      return match[1].replace(/^\[|\]$/g, "").toLowerCase();
    }
    return "";
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  } catch {
    return "";
  }
}

export function extractEndpointPath(rawEndpoint: string): string {
  try {
    const parsed = new URL(rawEndpoint.trim());
    return parsed.pathname || "/";
  } catch {
    return "";
  }
}

export function extractEndpointPort(rawEndpoint: string): number | null {
  const raw = rawEndpoint.trim();
  if (!raw) {
    return null;
  }
  let hostPort = raw;
  if (raw.includes("://")) {
    const idx = raw.indexOf("://");
    const rest = raw.slice(idx + 3);
    const slashIdx = rest.search(/[/?#]/);
    hostPort = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
  }
  const match = hostPort.match(/^(?:\[[^\]]+\]|[^:/?#]+):(\d+)$/);
  if (!match) {
    return null;
  }
  const port = Number(match[1]);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

function replaceQuicEndpointPort(
  rawEndpoint: string,
  nextPort: number,
  fallbackHost: string,
): string {
  const rawHost = extractEndpointHost(rawEndpoint) || fallbackHost.trim();
  const cleanHost = rawHost.replace(/^\[|\]$/g, "");
  const formattedHost =
    cleanHost && cleanHost.includes(":") ? `[${cleanHost}]` : cleanHost;
  if (!formattedHost) {
    return `quic://:${nextPort}`;
  }
  return `quic://${formattedHost}:${nextPort}`;
}

export interface ReverseTunnelDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  machines: Machine[];
  inbounds: Inbound[];
  existingTunnels?: ReverseTunnel[];
  outbounds?: Outbound[];
  nginxConfigs?: NginxConfig[];
  certificates?: CertificateView[];
  editing?: ReverseTunnel | null;
  defaultEntryMachineId?: string;
  defaultTargetMachineId?: string;
  onSaved: (created?: ReverseTunnelCreateResponse) => void | Promise<void>;
}

export interface NatTunnelOrchestrationFormProps {
  open: boolean;
  editing?: ReverseTunnel | null;
  machines: Machine[];
  inbounds: Inbound[];
  existingTunnels: ReverseTunnel[];
  outbounds: Outbound[];
  nginxConfigs: NginxConfig[];
  certificates: CertificateView[];
  defaultEntryMachineId?: string;
  defaultTargetMachineId?: string;
  /** When true (used inside OutboundDialog nat_reverse mode), locks auto-create ON. */
  lockAutoCreate?: boolean;
  submitLabel?: string;
  onCancel: () => void;
  onSaved: (created?: ReverseTunnelCreateResponse) => void | Promise<void>;
}

export function NatTunnelOrchestrationForm({
  open,
  editing = null,
  machines,
  inbounds,
  existingTunnels,
  outbounds,
  nginxConfigs,
  certificates,
  defaultEntryMachineId,
  defaultTargetMachineId,
  lockAutoCreate = false,
  submitLabel,
  onCancel,
  onSaved,
}: NatTunnelOrchestrationFormProps) {
  const isEdit = editing !== null;

  const [name, setName] = useState("");
  const [entryMachineId, setEntryMachineId] = useState("");
  const [targetMachineId, setTargetMachineId] = useState("");
  const [transport, setTransport] = useState<TunnelTransport>("wss_yamux");
  const [innerProtocol, setInnerProtocol] = useState<TunnelInnerProtocol>("vless");
  const [autoCreateTargetInbound, setAutoCreateTargetInbound] = useState(true);
  const [autoCreateEntryOutbound, setAutoCreateEntryOutbound] = useState(true);
  const [entryOutboundTag, setEntryOutboundTag] = useState("");
  const [outboundTagDirty, setOutboundTagDirty] = useState(false);

  const [endpoint, setEndpoint] = useState("");
  const [wssPath, setWssPath] = useState("");
  const [entryBindAddr, setEntryBindAddr] = useState("");
  const [entryBindAddrEdited, setEntryBindAddrEdited] = useState(false);
  const [wssPathChanged, setWssPathChanged] = useState(false);
  const [wssBindChanged, setWssBindChanged] = useState(false);
  const automaticWssPath = useRef("");
  const automaticWssBind = useRef("");
  const [behindNginx443, setBehindNginx443] = useState(false);
  const [selectedNginxDomain, setSelectedNginxDomain] = useState("");
  const [localPort, setLocalPort] = useState("0");
  const [targetInboundId, setTargetInboundId] = useState("");
  const [certificateId, setCertificateId] = useState("");
  const [protocols, setProtocols] = useState<TunnelProtocolMode>("auto");
  const [tlsFingerprint, setTlsFingerprint] = useState("chrome");
  const [preservedFingerprint, setPreservedFingerprint] = useState("chrome");
  const [congestionControl, setCongestionControl] =
    useState<TunnelCongestionControl>("bbr");
  const [upMbps, setUpMbps] = useState("");
  const [downMbps, setDownMbps] = useState("");
  const [obfsPassword, setObfsPassword] = useState("");
  const [clearObfsPassword, setClearObfsPassword] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [advancedFocus, setAdvancedFocus] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<{ field: string; value: string } | null>(null);
  const [saving, setSaving] = useState(false);

  const initSessionRef = useRef<string | null>(null);
  const appliedInitialMachinesRef = useRef(false);

  const mainValidationFields: Record<string, string> = {
    name: "tunnel-name",
    entry_machine_id: "tunnel-entry",
    target_machine_id: "tunnel-target",
    entry_outbound_tag: "tunnel-outbound-tag",
    entry_listen_endpoint: "tunnel-endpoint",
  };
  const validationValues: Record<string, string> = {
    name,
    entry_machine_id: entryMachineId,
    target_machine_id: targetMachineId,
    entry_outbound_tag: entryOutboundTag,
    entry_listen_endpoint: endpoint,
    target_inbound_id: targetInboundId,
    entry_local_port: localPort,
    protocols,
    tls_fingerprint: tlsFingerprint,
    congestion_control: congestionControl,
    bandwidth_required: JSON.stringify([congestionControl, upMbps, downMbps]),
    up_mbps: upMbps,
    down_mbps: downMbps,
    obfs_password: obfsPassword,
    wss_path: wssPath,
    entry_bind_addr: entryBindAddr,
  };
  const validationField = validationError?.field;
  const validationValue = validationField ? validationValues[validationField] : undefined;
  useEffect(() => {
    if (validationError && validationError.value !== validationValue) setValidationError(null);
  }, [validationError, validationValue]);
  const validationFieldId = validationField && validationError?.value === validationValue
    ? tunnelValidationFocus(validationField, transport) ?? mainValidationFields[validationField]
    : undefined;
  const isInvalid = (id: string) => validationFieldId === id || undefined;
  const markInvalid = (field: string) => setValidationError({ field, value: validationValues[field] });

  const fillWssPath = (path: string) => {
    setWssPath(path);
    automaticWssPath.current = path;
    setWssPathChanged(false);
  };

  const fillEntryBindAddr = (address: string) => {
    setEntryBindAddr(address);
    automaticWssBind.current = address;
    setWssBindChanged(false);
  };

  const revealValidationField = (field: string) => {
    markInvalid(field);
    const focusId = tunnelValidationFocus(field, transport);
    if (focusId) {
      setAdvancedOpen(true);
      setAdvancedFocus(focusId);
    } else if (mainValidationFields[field]) {
      document.getElementById(mainValidationFields[field])?.focus();
    }
  };

  useEffect(() => {
    if (!open || !advancedOpen || !advancedFocus) return;
    const frame = requestAnimationFrame(() => {
      const field = document.getElementById(advancedFocus);
      field?.focus({ preventScroll: true });
      field?.scrollIntoView({ block: "center" });
      if (field instanceof HTMLInputElement) field.reportValidity();
      setAdvancedFocus(null);
    });
    return () => cancelAnimationFrame(frame);
  }, [open, advancedOpen, advancedFocus]);

  useEffect(() => {
    if (!open) {
      initSessionRef.current = null;
      appliedInitialMachinesRef.current = false;
      setAdvancedFocus(null);
      setValidationError(null);
      return;
    }

    const sessionKey = editing
      ? `edit:${editing.id}`
      : `create:${defaultEntryMachineId ?? ""}:${defaultTargetMachineId ?? ""}`;

    const hydrateCreateDefaults = () => {
      const explicitTarget = defaultTargetMachineId
        ? machines.find((m) => m.id === defaultTargetMachineId)
        : undefined;
      const defaultEntryObj = defaultEntryMachineId
        ? machines.find((m) => m.id === defaultEntryMachineId)
        : undefined;

      const targetCandidate =
        explicitTarget ??
        (defaultEntryObj?.network_mode === "nat_reverse"
          ? defaultEntryObj
          : undefined) ??
        machines.find(
          (m) =>
            m.network_mode === "nat_reverse" &&
            m.id !== defaultEntryMachineId,
        ) ??
        machines.find((m) => m.id !== defaultEntryMachineId) ??
        machines[0];

      const entryCandidate =
        (defaultEntryObj &&
        defaultEntryObj.id !== targetCandidate?.id &&
        defaultEntryObj.network_mode !== "nat_reverse"
          ? defaultEntryObj
          : undefined) ??
        machines.find(
          (m) => m.network_mode === "public" && m.id !== targetCandidate?.id,
        ) ??
        machines.find(
          (m) =>
            m.network_mode !== "nat_reverse" && m.id !== targetCandidate?.id,
        ) ??
        (defaultEntryObj && defaultEntryObj.id !== targetCandidate?.id
          ? defaultEntryObj
          : undefined) ??
        machines.find((m) => m.id !== targetCandidate?.id);

      const draft = buildReverseTunnelDefaults({
        entryMachine: entryCandidate,
        targetMachine: targetCandidate,
        targetInbound: undefined,
        transport: "wss_yamux",
        entryNginxSites: nginxConfigs,
        entryInbounds: inbounds,
        certificates,
        existingTunnels,
      });
      const entryDomains = listEntryNginxHttpsDomains(
        draft.entry_machine_id,
        nginxConfigs,
      );
      const hasLoopback = isLoopbackTunnelBindAddr(draft.entry_bind_addr);

      setName(draft.name);
      setEntryMachineId(draft.entry_machine_id);
      setTargetMachineId(draft.target_machine_id);
      setTransport(draft.transport);
      setInnerProtocol("vless");
      setAutoCreateTargetInbound(true);
      setAutoCreateEntryOutbound(true);
      setEntryOutboundTag(
        suggestTunnelOutboundTag(
          targetCandidate?.name ?? "",
          "vless",
          outbounds,
          draft.entry_machine_id,
        ),
      );
      setOutboundTagDirty(false);
      setEndpoint(draft.entry_listen_endpoint);
      fillWssPath(
        draft.transport === "wss_yamux"
          ? extractEndpointPath(draft.entry_listen_endpoint)
          : "",
      );
      fillEntryBindAddr(draft.entry_bind_addr ?? "");
      setBehindNginx443(hasLoopback);
      setSelectedNginxDomain(entryDomains[0] ?? "");
      setLocalPort("0");
      setTargetInboundId("");
      setCertificateId(draft.certificate_id ?? "");
      setProtocols(draft.protocols ?? "auto");
      const defaultFp = draft.tls_fingerprint ?? "chrome";
      setTlsFingerprint(defaultFp);
      setPreservedFingerprint(defaultFp || "chrome");
      setCongestionControl(draft.congestion_control ?? "bbr");
      setUpMbps(draft.up_mbps && draft.up_mbps > 0 ? String(draft.up_mbps) : "");
      setDownMbps(
        draft.down_mbps && draft.down_mbps > 0 ? String(draft.down_mbps) : "",
      );
      setObfsPassword("");
      setClearObfsPassword(false);
      setEnabled(true);
      setAdvancedOpen(false);
    };

    if (initSessionRef.current !== sessionKey) {
      initSessionRef.current = sessionKey;
      setEntryBindAddrEdited(false);
      if (editing) {
        appliedInitialMachinesRef.current = true;
        const loopbackBehindNginx =
          editing.transport === "wss_yamux" &&
          isLoopbackTunnelBindAddr(editing.entry_bind_addr);
        const entryDomains = listEntryNginxHttpsDomains(
          editing.entry_machine_id,
          nginxConfigs,
        );
        const endpointHost = extractEndpointHost(editing.entry_listen_endpoint);
        const matchedDomain = entryDomains.includes(endpointHost)
          ? endpointHost
          : entryDomains[0] ?? "";

        setName(editing.name);
        setEntryMachineId(editing.entry_machine_id);
        setTargetMachineId(editing.target_machine_id);
        setTransport(editing.transport);
        setInnerProtocol("vless");
        setAutoCreateTargetInbound(false);
        setAutoCreateEntryOutbound(false);
        setEntryOutboundTag("");
        setOutboundTagDirty(false);
        setEndpoint(editing.entry_listen_endpoint);
        fillWssPath(
          editing.transport === "wss_yamux"
            ? extractEndpointPath(editing.entry_listen_endpoint)
            : "",
        );
        fillEntryBindAddr(editing.entry_bind_addr ?? "");
        setBehindNginx443(loopbackBehindNginx);
        setSelectedNginxDomain(matchedDomain);
        setLocalPort(String(editing.entry_local_port));
        setTargetInboundId(editing.target_inbound_id);
        setCertificateId(editing.certificate_id ?? "");
        setProtocols(editing.protocols || "auto");
        const initialFp = (editing.tls_fingerprint ?? "").trim();
        setTlsFingerprint(editing.transport === "wss_yamux" ? initialFp : "");
        setPreservedFingerprint(initialFp || "chrome");
        setCongestionControl(editing.congestion_control || "bbr");
        setUpMbps(
          editing.up_mbps && editing.up_mbps > 0 ? String(editing.up_mbps) : "",
        );
        setDownMbps(
          editing.down_mbps && editing.down_mbps > 0
            ? String(editing.down_mbps)
            : "",
        );
        setObfsPassword("");
        setClearObfsPassword(false);
        setEnabled(editing.enabled);
        setAdvancedOpen(false);
        return;
      }

      appliedInitialMachinesRef.current = machines.length > 0;
      hydrateCreateDefaults();
      return;
    }

    if (!editing && !appliedInitialMachinesRef.current && machines.length > 0) {
      appliedInitialMachinesRef.current = true;
      hydrateCreateDefaults();
    }
  }, [
    open,
    editing,
    machines,
    inbounds,
    existingTunnels,
    outbounds,
    nginxConfigs,
    certificates,
    defaultEntryMachineId,
    defaultTargetMachineId,
  ]);

  const targetMachineItems = useMemo(
    () =>
      machines.map((m) => ({
        label: `${m.name} (${m.network_mode === "nat_reverse" ? "无公网 NAT" : m.public_ip || "公网"})`,
        value: m.id,
      })),
    [machines],
  );

  const entryMachineItems = useMemo(
    () =>
      machines
        .filter((m) => m.id !== targetMachineId)
        .map((m) => ({
          label: `${m.name} (${m.public_ip || (m.network_mode === "nat_reverse" ? "NAT" : "公网")})`,
          value: m.id,
        })),
    [machines, targetMachineId],
  );

  const targetInbounds = useMemo(
    () => inbounds.filter((i) => i.machine_id === targetMachineId),
    [inbounds, targetMachineId],
  );

  const targetInboundItems = useMemo(
    () =>
      targetInbounds.map((i) => ({
        label: `${i.tag} (${i.protocol.toUpperCase()} :${i.listen_port})`,
        value: i.id,
      })),
    [targetInbounds],
  );

  const entryHttpsDomains = useMemo(
    () => listEntryNginxHttpsDomains(entryMachineId, nginxConfigs),
    [entryMachineId, nginxConfigs],
  );

  const entryDomainItems = useMemo(
    () => entryHttpsDomains.map((d) => ({ label: d, value: d })),
    [entryHttpsDomains],
  );

  const certificateItems = useMemo(
    () => [
      { label: "不指定证书（自动自签加密）", value: NO_CERT_VALUE },
      ...certificates.map((c) => {
        const domainText = c.domains.join(", ") || c.id;
        const expiryNote = c.not_after
          ? ` · 剩余 ${c.days_remaining} 天`
          : ` · ${c.status}`;
        return {
          label: `${domainText}${expiryNote}`,
          value: c.id,
        };
      }),
    ],
    [certificates],
  );

  const reusableQuicInfo = useMemo(() => {
    if (transport !== "quic_mux" || !entryMachineId) {
      return null;
    }
    for (const t of existingTunnels) {
      if (
        t.enabled === false ||
        t.transport !== "quic_mux" ||
        t.entry_machine_id !== entryMachineId ||
        (editing && t.id === editing.id)
      ) {
        continue;
      }
      const port = extractTunnelPublicUDPPort(
        "quic_mux",
        t.entry_listen_endpoint,
        t.entry_bind_addr,
      );
      if (port !== null) {
        return { tunnel: t, port };
      }
    }
    return null;
  }, [transport, entryMachineId, existingTunnels, editing]);

  const currentEndpointPort = useMemo(
    () => extractEndpointPort(endpoint),
    [endpoint],
  );

  const currentUdpPort = useMemo(
    () =>
      enabled && (transport === "quic_mux" || transport === "wireguard")
        ? extractTunnelPublicUDPPort(transport, endpoint, entryBindAddr)
        : null,
    [enabled, transport, endpoint, entryBindAddr],
  );

  const portHoppingConflict = useMemo(
    () =>
      currentUdpPort !== null && entryMachineId
        ? findTunnelPortHoppingConflict(currentUdpPort, entryMachineId, inbounds)
        : null,
    [currentUdpPort, entryMachineId, inbounds],
  );

  const applyDefaultsForSelection = (params: {
    nextEntryId: string;
    nextTargetId: string;
    nextTransport: TunnelTransport;
    nextInboundId?: string;
    nextInnerProto?: TunnelInnerProtocol;
    nextAutoTarget?: boolean;
    nextAutoOutbound?: boolean;
    nextSiteDomain?: string;
    useNginxSite?: boolean;
  }) => {
    if (isEdit) {
      return;
    }
    const {
      nextEntryId,
      nextTargetId,
      nextTransport,
      nextInboundId,
      nextInnerProto = innerProtocol,
      nextAutoTarget = autoCreateTargetInbound,
      nextAutoOutbound = autoCreateEntryOutbound,
      nextSiteDomain,
      useNginxSite,
    } = params;

    const entryM = machines.find((m) => m.id === nextEntryId);
    const targetM = machines.find((m) => m.id === nextTargetId);
    const inb = nextAutoTarget
      ? undefined
      : inbounds.find(
          (i) => i.machine_id === nextTargetId && (!nextInboundId || i.id === nextInboundId),
        );
    const shouldUseNginx =
      nextTransport === "wss_yamux" && (useNginxSite ?? true);

    const draft = buildReverseTunnelDefaults({
      entryMachine: entryM,
      targetMachine: targetM,
      targetInbound: inb,
      transport: nextTransport,
      entryNginxSites: nginxConfigs,
      entrySiteDomain: shouldUseNginx ? nextSiteDomain : undefined,
      behindNginx443: shouldUseNginx,
      entryInbounds: inbounds,
      certificates,
      existingTunnels,
    });
    const domainsForEntry = listEntryNginxHttpsDomains(nextEntryId, nginxConfigs);
    const keepBind = keepReverseTunnelBindAddr(
      entryBindAddrEdited,
      transport,
      nextTransport,
      behindNginx443,
      draft.entry_bind_addr,
    );
    const bindAddr = keepBind ? entryBindAddr : (draft.entry_bind_addr ?? "");
    const hasLoopback = keepBind ? behindNginx443 : isLoopbackTunnelBindAddr(bindAddr);

    setName(draft.name);
    setEndpoint(draft.entry_listen_endpoint);
    fillWssPath(
      nextTransport === "wss_yamux"
        ? extractEndpointPath(draft.entry_listen_endpoint)
        : "",
    );
    if (!keepBind) fillEntryBindAddr(bindAddr);
    setEntryBindAddrEdited(keepBind);
    setBehindNginx443(hasLoopback);
    setSelectedNginxDomain(nextSiteDomain ?? domainsForEntry[0] ?? "");
    setLocalPort(nextAutoTarget ? "0" : String(draft.entry_local_port));
    setProtocols(draft.protocols ?? "auto");
    setTlsFingerprint(nextTransport === "wss_yamux" ? "chrome" : "");
    setPreservedFingerprint("chrome");
    if (nextTransport === "wireguard" || (nextTransport === "wss_yamux" && hasLoopback)) {
      setCertificateId("");
    } else {
      setCertificateId(draft.certificate_id ?? "");
    }
    if (!nextAutoTarget && inb && !nextInboundId) {
      setTargetInboundId(inb.id);
    }
    if (nextAutoOutbound && !outboundTagDirty) {
      setEntryOutboundTag(
        suggestTunnelOutboundTag(
          targetM?.name ?? "",
          nextInnerProto,
          outbounds,
          nextEntryId,
        ),
      );
    }
  };

  const handleToggleBehindNginx443 = (nextChecked: boolean) => {
    setEntryBindAddrEdited(false);
    setBehindNginx443(nextChecked);
    const entryM = machines.find((m) => m.id === entryMachineId);
    const targetM = machines.find((m) => m.id === targetMachineId);
    const inb = autoCreateTargetInbound
      ? undefined
      : inbounds.find((i) => i.id === targetInboundId);
    if (nextChecked) {
      const domain = selectedNginxDomain || entryHttpsDomains[0] || "";
      setSelectedNginxDomain(domain);
      setCertificateId("");
      const draft = buildReverseTunnelDefaults({
        entryMachine: entryM,
        targetMachine: targetM,
        targetInbound: inb,
        transport: "wss_yamux",
        entryNginxSites: nginxConfigs,
        entrySiteDomain: domain,
        behindNginx443: true,
        entryInbounds: inbounds,
        certificates,
        existingTunnels,
      });
      if (domain) {
        const nextEp = `wss://${domain}${generateTunnelWsPath()}`;
        setEndpoint(nextEp);
        fillWssPath(extractEndpointPath(nextEp));
      }
      if (!isLoopbackTunnelBindAddr(entryBindAddr)) {
        fillEntryBindAddr(draft.entry_bind_addr || "127.0.0.1:28443");
      }
    } else {
      fillEntryBindAddr("");
      const draft = buildReverseTunnelDefaults({
        entryMachine: entryM,
        targetMachine: targetM,
        targetInbound: inb,
        transport: "wss_yamux",
        entryNginxSites: nginxConfigs,
        behindNginx443: false,
        entryInbounds: inbounds,
        certificates,
        existingTunnels,
      });
      if (!isEdit || isLoopbackTunnelBindAddr(entryBindAddr)) {
        setEndpoint(draft.entry_listen_endpoint);
        fillWssPath(extractEndpointPath(draft.entry_listen_endpoint));
      }
      if (!isEdit || !certificateId) {
        setCertificateId(draft.certificate_id ?? "");
      }
    }
  };

  const handleSelectNginxDomain = (domain: string) => {
    setSelectedNginxDomain(domain);
    if (domain) {
      let existingPath = "";
      try {
        const parsed = new URL(endpoint.trim());
        if (parsed.pathname && parsed.pathname !== "/") {
          existingPath = parsed.pathname;
        }
      } catch {
        // ignore invalid current endpoint
      }
      const nextPath = existingPath || generateTunnelWsPath();
      setEndpoint(`wss://${domain}${nextPath}`);
      if (nextPath !== wssPath) fillWssPath(nextPath);
      if (!isLoopbackTunnelBindAddr(entryBindAddr)) {
        const entryM = machines.find((m) => m.id === entryMachineId);
        const draft = buildReverseTunnelDefaults({
          entryMachine: entryM,
          transport: "wss_yamux",
          entryNginxSites: nginxConfigs,
          entrySiteDomain: domain,
          behindNginx443: true,
          entryInbounds: inbounds,
          certificates,
          existingTunnels,
        });
        fillEntryBindAddr(draft.entry_bind_addr || "127.0.0.1:28443");
      }
    }
  };

  const handleWssPathChange = (rawPath: string) => {
    setWssPath(rawPath);
    setWssPathChanged(rawPath !== automaticWssPath.current);
    const trimmed = rawPath.trim();
    const normalizedPath = trimmed
      ? trimmed.startsWith("/")
        ? trimmed
        : `/${trimmed}`
      : "/";
    const host =
      selectedNginxDomain ||
      extractEndpointHost(endpoint) ||
      machines.find((m) => m.id === entryMachineId)?.public_ip ||
      "";
    if (host) {
      const formattedHost =
        host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
      setEndpoint(`wss://${formattedHost}${normalizedPath}`);
    }
  };

  const handleSelectQuicCert = (nextCertId: string) => {
    const normalizedCertId = nextCertId === NO_CERT_VALUE ? "" : nextCertId;
    setCertificateId(normalizedCertId);
    if (!normalizedCertId || transport !== "quic_mux") {
      return;
    }
    const cert = certificates.find((c) => c.id === normalizedCertId);
    if (!cert) {
      return;
    }
    const patterns = cert.domains
      .map((d) => d.trim().replace(/\.+$/, "").toLowerCase())
      .filter(Boolean);
    const currentHost = extractEndpointHost(endpoint);
    const entryNginxAllDomains = nginxConfigs
      .filter(
        (cfg) =>
          cfg.enabled !== false &&
          (!entryMachineId || cfg.machine_id === entryMachineId) &&
          (cfg.kind === "http_site" || cfg.kind === "stream_sni"),
      )
      .flatMap((cfg) => cfg.domains ?? [])
      .map((d) => d.trim().replace(/\.+$/, "").toLowerCase())
      .filter((d) => Boolean(d) && !d.includes("*"));
    const entryPublicHost = (
      machines.find((m) => m.id === entryMachineId)?.public_ip ?? ""
    )
      .trim()
      .replace(/\.+$/, "")
      .toLowerCase();
    const candidates = Array.from(
      new Set(
        [
          currentHost,
          ...entryHttpsDomains,
          ...entryNginxAllDomains,
          entryPublicHost,
        ].filter(Boolean),
      ),
    );
    const matchedConcrete = candidates.find((host) =>
      patterns.some((pat) => matchesCertDomain(host, pat)),
    );
    const fallbackExact = cert.domains
      .map((d) => d.trim().replace(/\.+$/, ""))
      .find((d) => d && !d.startsWith("*."));
    const nextHost = matchedConcrete || fallbackExact;
    if (nextHost) {
      const port = extractEndpointPort(endpoint) ?? 29443;
      const formattedHost =
        nextHost.includes(":") && !nextHost.startsWith("[")
          ? `[${nextHost}]`
          : nextHost;
      setEndpoint(`quic://${formattedHost}:${port}`);
    }
  };

  const handleInnerProtocolChange = (nextProto: TunnelInnerProtocol) => {
    setInnerProtocol(nextProto);
    if (!isEdit && autoCreateEntryOutbound && !outboundTagDirty) {
      const targetM = machines.find((m) => m.id === targetMachineId);
      setEntryOutboundTag(
        suggestTunnelOutboundTag(
          targetM?.name ?? "",
          nextProto,
          outbounds,
          entryMachineId,
        ),
      );
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const useAutoTarget = !isEdit && autoCreateTargetInbound;
    const useAutoOutbound = !isEdit && autoCreateEntryOutbound;

    const effectiveCertId =
      transport === "wireguard" || (transport === "wss_yamux" && behindNginx443)
        ? null
        : certificateId.trim() || null;
    const effectiveFingerprint =
      transport === "wss_yamux" ? tlsFingerprint : "";

    const parsedLocalPort =
      useAutoTarget && localPort.trim() === "" ? 0 : Number(localPort);

    const parsedUpMbps = upMbps.trim() === "" ? 0 : Number(upMbps);
    const parsedDownMbps = downMbps.trim() === "" ? 0 : Number(downMbps);
    const trimmedObfs = obfsPassword.trim();
    const hasExistingObfs = Boolean(isEdit && editing?.has_obfs_password);
    const isClearingObfs = hasExistingObfs && clearObfsPassword;

    const quicFields: Partial<ReverseTunnelPayload> =
      transport === "quic_mux"
        ? {
            congestion_control: congestionControl,
            up_mbps: parsedUpMbps,
            down_mbps: parsedDownMbps,
            ...(isClearingObfs
              ? {
                  obfs_type: "" as TunnelObfsType,
                  clear_obfs_password: true,
                }
              : trimmedObfs !== ""
                ? {
                    obfs_type: "salamander" as TunnelObfsType,
                    obfs_password: trimmedObfs,
                  }
                : obfsPassword !== ""
                  ? {
                      obfs_type: "salamander" as TunnelObfsType,
                      obfs_password: obfsPassword,
                    }
                  : hasExistingObfs
                    ? {
                        obfs_type: (editing?.obfs_type || "salamander") as TunnelObfsType,
                      }
                    : {
                        obfs_type: "" as TunnelObfsType,
                      }),
          }
        : {};

    if (useAutoOutbound && entryOutboundTag.trim()) {
      const desiredTag = entryOutboundTag.trim();
      const duplicate = outbounds.some(
        (o) => o.machine_id === entryMachineId && o.tag === desiredTag,
      );
      if (duplicate) {
        toast.error(`公网入口已存在同名出站「${desiredTag}」，请换一个名称`);
        revealValidationField("entry_outbound_tag");
        return;
      }
    }

    const basePayload: ReverseTunnelPayload = {
      name: name.trim(),
      entry_machine_id: entryMachineId,
      target_machine_id: targetMachineId,
      transport,
      entry_listen_endpoint: endpoint.trim(),
      ...reverseTunnelBindUpdate(entryBindAddr),
      entry_local_port: parsedLocalPort,
      target_inbound_id: useAutoTarget ? undefined : targetInboundId,
      certificate_id: effectiveCertId,
      protocols: transport === "wireguard" ? "auto" : protocols,
      tls_fingerprint: effectiveFingerprint,
      ...quicFields,
      enabled,
    };

    const submitPayload: ReverseTunnelPayload = isEdit
      ? basePayload
      : {
          ...basePayload,
          ...(useAutoTarget
            ? {
                auto_create_target_inbound: true,
                inner_protocol: innerProtocol,
                target_inbound_id: undefined,
              }
            : {}),
          ...(useAutoOutbound
            ? {
                auto_create_entry_outbound: true,
                entry_outbound_tag: entryOutboundTag.trim() || undefined,
              }
            : {}),
        };

    const validationError = validateReverseTunnelDraftIssue(submitPayload, {
      entryInbounds: inbounds,
      hasExistingObfsPassword: Boolean(
        isEdit && editing?.has_obfs_password && !clearObfsPassword,
      ),
    });
    if (validationError) {
      toast.error(validationError.message);
      revealValidationField(validationError.field);
      return;
    }

    setValidationError(null);
    setSaving(true);
    try {
      if (editing) {
        const updated = await api.reverseTunnels.update(editing.id, basePayload);
        toast.success(`反向隧道 ${basePayload.name} 已更新`);
        await onSaved(updated);
      } else {
        const created = await api.reverseTunnels.create(submitPayload);
        toast.success(
          created.entry_outbound
            ? `隧道 ${created.name} 与出站「${created.entry_outbound.tag}」已就绪`
            : `反向隧道 ${created.name} 已创建`,
        );
        await onSaved(created);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存反向隧道失败");
    } finally {
      setSaving(false);
    }
  };

  const showAutoTargetUI = !isEdit && autoCreateTargetInbound;
  const showAutoOutboundUI = !isEdit && autoCreateEntryOutbound;
  const advancedSettingsCount = countTunnelAdvancedSettings({
    transport, isEdit, lockAutoCreate, congestionControl, upMbps, downMbps, obfsPassword,
    hasExistingObfs: Boolean(editing?.has_obfs_password),
    autoCreateTargetInbound, autoCreateEntryOutbound, localPort, protocols, entryBindAddr,
    wssPathChanged: behindNginx443 && wssPathChanged,
    wssBindChanged: behindNginx443 && wssBindChanged,
    tlsFingerprint, enabled,
  });

  return (
    <form
      onSubmit={(e) => void handleSubmit(e)}
      onInvalidCapture={(e) => {
        const field = tunnelNativeValidationField((e.target as HTMLInputElement).id);
        if (field) {
          markInvalid(field);
          if (!advancedOpen) {
            e.preventDefault();
            revealValidationField(field);
          }
        }
      }}
      className="flex flex-col gap-4 [&_[aria-invalid=true]:focus-visible]:border-destructive [&_[aria-invalid=true]:focus-visible]:ring-destructive/20"
    >
      <FieldGroup className="gap-3">
        <div className="flex flex-col gap-2 rounded-lg border bg-muted/20 p-3">
          <div className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
            <span>连接方向</span>
            <Badge variant="outline" className="text-[11px]">
              无公网主机
            </Badge>
            <ArrowRightIcon className="size-3.5" />
            <Badge variant="secondary" className="text-[11px]">
              公网入口
            </Badge>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field>
              <FieldLabel htmlFor="tunnel-target">无公网主机</FieldLabel>
              <Select
                items={targetMachineItems}
                value={targetMachineId}
                onValueChange={(v) => {
                  const nextTarget = v ?? "";
                  setTargetMachineId(nextTarget);
                  const nextEntry =
                    entryMachineId === nextTarget
                      ? machines.find(
                          (m) => m.id !== nextTarget && m.network_mode === "public",
                        )?.id ??
                        machines.find((m) => m.id !== nextTarget)?.id ??
                        ""
                      : entryMachineId;
                  setEntryMachineId(nextEntry);
                  const firstInb = inbounds.find((i) => i.machine_id === nextTarget);
                  if (!autoCreateTargetInbound) {
                    setTargetInboundId(firstInb?.id ?? "");
                  }
                  applyDefaultsForSelection({
                    nextEntryId: nextEntry,
                    nextTargetId: nextTarget,
                    nextTransport: transport,
                    nextInboundId: firstInb?.id,
                  });
                }}
              >
                <SelectTrigger id="tunnel-target" aria-invalid={isInvalid("tunnel-target")} className="w-full">
                  <SelectValue placeholder="选择无公网主机" />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  <SelectGroup>
                    {targetMachineItems.map((item) => (
                      <SelectItem key={item.value} value={item.value}>
                        {item.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>

            <Field>
              <FieldLabel htmlFor="tunnel-entry">公网入口</FieldLabel>
              <Select
                items={entryMachineItems}
                value={entryMachineId}
                onValueChange={(v) => {
                  const nextEntry = v ?? "";
                  setEntryMachineId(nextEntry);
                  applyDefaultsForSelection({
                    nextEntryId: nextEntry,
                    nextTargetId: targetMachineId,
                    nextTransport: transport,
                  });
                }}
              >
                <SelectTrigger id="tunnel-entry" aria-invalid={isInvalid("tunnel-entry")} className="w-full">
                  <SelectValue placeholder="选择公网入口" />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  <SelectGroup>
                    {entryMachineItems.map((item) => (
                      <SelectItem key={item.value} value={item.value}>
                        {item.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
          </div>
        </div>

        <Field>
          <FieldLabel>隧道传输引擎</FieldLabel>
          <div className="grid gap-2 sm:grid-cols-3">
            {TUNNEL_TRANSPORT_CARDS.map((card) => {
              const selected = transport === card.value;
              return (
                <button
                  key={card.value}
                  type="button"
                  onClick={() => {
                    const nextBindAddr = reverseTunnelBindAddrAfterTransportChange(entryBindAddr, transport, card.value);
                    if (nextBindAddr !== entryBindAddr) fillEntryBindAddr(nextBindAddr);
                    if (selected) return;
                    setValidationError(null);
                    setEntryBindAddrEdited(false);
                    setTransport(card.value);
                    if (card.value !== "wss_yamux") {
                      setBehindNginx443(false);
                    }
                    if (card.value !== "quic_mux") {
                      setClearObfsPassword(false);
                    }
                    applyDefaultsForSelection({
                      nextEntryId: entryMachineId,
                      nextTargetId: targetMachineId,
                      nextTransport: card.value,
                      nextInboundId: targetInboundId,
                    });
                  }}
                  aria-pressed={selected}
                  className={`relative flex flex-col gap-1 rounded-lg border p-2.5 text-left transition-colors ${
                    selected
                      ? "border-primary bg-primary/5"
                      : "border-border hover:bg-muted/40"
                  }`}
                >
                  <span className="text-sm font-medium">{card.title}</span>
                  {selected && <CheckIcon aria-hidden="true" className="absolute top-2.5 right-2.5 size-4 text-primary" />}
                  <span className="text-[11px] leading-snug text-muted-foreground">
                    {card.description}
                  </span>
                </button>
              );
            })}
          </div>
        </Field>

        {showAutoTargetUI ? (
          <Field>
            <FieldLabel>内层协议</FieldLabel>
            <div className="grid gap-2 sm:grid-cols-3">
              {INNER_PROTOCOL_CARDS.map((item) => {
                const active = innerProtocol === item.value;
                return (
                  <button
                    key={item.value}
                    type="button"
                    onClick={() => handleInnerProtocolChange(item.value)}
                    aria-pressed={active}
                    className={`relative flex flex-col gap-1 rounded-lg border p-2.5 text-left transition-colors ${
                      active
                        ? "border-primary bg-primary/5"
                        : "border-border hover:bg-muted/40"
                    }`}
                  >
                    <span className="text-sm font-medium">{item.label}</span>
                    {active && <CheckIcon aria-hidden="true" className="absolute top-2.5 right-2.5 size-4 text-primary" />}
                    <span className="text-[11px] leading-snug text-muted-foreground">
                      {item.hint}
                    </span>
                  </button>
                );
              })}
            </div>
          </Field>
        ) : null}

        <div className="grid gap-4 sm:grid-cols-2">
          <Field className={showAutoOutboundUI ? "" : "sm:col-span-2"}>
            <FieldLabel htmlFor="tunnel-name">隧道名称</FieldLabel>
            <Input
              id="tunnel-name"
              aria-invalid={isInvalid("tunnel-name")}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="例如: dallas-to-cmcc"
            />
          </Field>

          {showAutoOutboundUI ? (
            <Field>
              <FieldLabel htmlFor="tunnel-outbound-tag">公网入口出站名称</FieldLabel>
              <Input
                id="tunnel-outbound-tag"
                aria-invalid={isInvalid("tunnel-outbound-tag")}
                value={entryOutboundTag}
                onChange={(e) => {
                  setOutboundTagDirty(true);
                  setEntryOutboundTag(e.target.value);
                }}
                placeholder="例如: cmcc-vless"
                className="font-mono text-xs"
              />
            </Field>
          ) : null}
        </div>

        {!isEdit &&
        transport === "quic_mux" &&
        autoCreateTargetInbound &&
        innerProtocol === "hysteria2" ? (
          <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-200">
            <AlertTriangleIcon />
            <AlertTitle>建议改用 VLESS 内层落地以避免双重拥塞与加密叠加</AlertTitle>
            <AlertDescription className="text-xs text-amber-800 dark:text-amber-300">
              外层 QUIC 隧道已内置 Hysteria 2 同源 BBR / Brutal 拥塞控制与 TLS 1.3 加密；若内层继续选 Hysteria2，会产生双重加密与两套拥塞控制互相抢占带宽。若无特殊需求，建议上方内层协议改选 VLESS（本提示不阻止创建）。
            </AlertDescription>
          </Alert>
        ) : null}

        {transport === "wss_yamux" ? (
          <Field orientation="horizontal">
            <FieldContent>
              <FieldLabel htmlFor="tunnel-behind-nginx">
                藏在公网入口已有的 Nginx 443 网站后面
              </FieldLabel>
              <FieldDescription>
                开：由 Nginx 接 443 再转给隧道。关：隧道自己监听一个端口。
              </FieldDescription>
            </FieldContent>
            <Switch
              id="tunnel-behind-nginx"
              checked={behindNginx443}
              onCheckedChange={(checked) =>
                handleToggleBehindNginx443(Boolean(checked))
              }
            />
          </Field>
        ) : null}

        {transport === "wss_yamux" && behindNginx443 ? (
          <Field>
            <FieldLabel htmlFor="tunnel-nginx-domain">入口 Nginx 443 域名</FieldLabel>
            {entryDomainItems.length > 0 ? (
              <Select
                items={entryDomainItems}
                value={selectedNginxDomain}
                onValueChange={(v) => handleSelectNginxDomain(v ?? "")}
              >
                <SelectTrigger id="tunnel-nginx-domain" className="w-full">
                  <SelectValue placeholder="选择入口伪装站点域名" />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  <SelectGroup>
                    {entryDomainItems.map((item) => (
                      <SelectItem key={item.value} value={item.value}>
                        {item.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            ) : (
              <div className="rounded-md border border-dashed bg-background px-3 py-2 text-xs text-muted-foreground">
                该公网入口暂无启用的 Nginx 443 站点，可在下方直接填写连接地址或用上方开关关闭 Nginx 443 复用。
              </div>
            )}
          </Field>
        ) : null}

        {transport === "wss_yamux" && !behindNginx443 ? (
          <Field>
            <FieldLabel htmlFor="tunnel-wss-cert">服务端 TLS 证书</FieldLabel>
            <Select
              items={certificateItems}
              value={certificateId || NO_CERT_VALUE}
              onValueChange={(v) =>
                setCertificateId(!v || v === NO_CERT_VALUE ? "" : v)
              }
            >
              <SelectTrigger id="tunnel-wss-cert" className="w-full">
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
          </Field>
        ) : null}

        {transport === "quic_mux" ? (
          <Field>
            <FieldLabel htmlFor="tunnel-quic-cert">绑定服务端 TLS 证书</FieldLabel>
            <Select
              items={certificateItems}
              value={certificateId || NO_CERT_VALUE}
              onValueChange={(v) =>
                handleSelectQuicCert(!v || v === NO_CERT_VALUE ? "" : v)
              }
            >
              <SelectTrigger id="tunnel-quic-cert" className="w-full">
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
              不选则自动自签。选泛域名证书时，连接地址会保留匹配的具体子域名。
            </FieldDescription>
          </Field>
        ) : null}

        <Field>
          <FieldLabel htmlFor="tunnel-endpoint">
            {transport === "wss_yamux"
              ? "WSS 连接地址"
              : transport === "quic_mux"
                ? "QUIC 连接地址"
                : "WireGuard 监听端点"}
          </FieldLabel>
          <Input
            id="tunnel-endpoint"
            value={endpoint}
            aria-invalid={Boolean(portHoppingConflict) || isInvalid("tunnel-endpoint")}
            onChange={(e) => {
              const nextEp = e.target.value;
              setEndpoint(nextEp);
              if (transport === "wss_yamux") {
                const nextPath = extractEndpointPath(nextEp);
                if (nextPath !== wssPath) {
                  setWssPath(nextPath);
                  setWssPathChanged(false);
                }
              }
            }}
            className="font-mono text-xs"
            placeholder={
              transport === "wireguard"
                ? "203.0.113.10:51820"
                : transport === "quic_mux"
                  ? "quic://edge.example.com:29443"
                  : "wss://edge.example.com/el-tun-xxxx"
            }
          />
          {portHoppingConflict ? (
            <p className="text-xs text-destructive">
              端口 :{currentUdpPort} 与公网入口 Hysteria2 入站「{portHoppingConflict.inboundTag}」的监听/跳跃范围（{portHoppingConflict.rangeText}）冲突，请更换端口。
            </p>
          ) : null}
          {transport === "quic_mux" && reusableQuicInfo ? (
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={currentEndpointPort === reusableQuicInfo.port}
                onClick={() => {
                  const fallbackHost =
                    extractEndpointHost(reusableQuicInfo.tunnel.entry_listen_endpoint) ||
                    entryHttpsDomains[0] ||
                    machines.find((m) => m.id === entryMachineId)?.public_ip?.trim() ||
                    "";
                  setEndpoint(
                    replaceQuicEndpointPort(
                      endpoint,
                      reusableQuicInfo.port,
                      fallbackHost,
                    ),
                  );
                }}
              >
                {`复用已有 QUIC 端口 :${reusableQuicInfo.port}（多台无公网主机共用 1 个公网 UDP 端口，免开新防火墙）`}
              </Button>
            </div>
          ) : null}
        </Field>

        <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
          <CollapsibleTrigger render={<Button type="button" variant="outline" size="sm" />}>
            <ChevronDownIcon data-icon="inline-start" />
            {advancedSettingsCount ? `高级参数（已设置 ${advancedSettingsCount} 项）` : "高级参数"}
          </CollapsibleTrigger>

          <CollapsibleContent keepMounted className="mt-3 flex flex-col gap-3 rounded-lg border bg-muted/20 p-3.5 pt-3">
            {transport === "quic_mux" ? (
              <div className="flex flex-col gap-3">
                <h3 className="text-xs font-medium">QUIC 控速与混淆</h3>
                <Field>
                  <FieldLabel htmlFor="tunnel-congestion-control">
                    QUIC 拥塞控制模式
                  </FieldLabel>
                  <Select
                    items={TUNNEL_CONGESTION_ITEMS}
                    value={congestionControl}
                    onValueChange={(v) => {
                      setCongestionControl((v as TunnelCongestionControl) || "bbr");
                    }}
                  >
                    <SelectTrigger id="tunnel-congestion-control" aria-invalid={isInvalid("tunnel-congestion-control")} className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {TUNNEL_CONGESTION_ITEMS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                <div className="flex flex-col gap-2">
                  <FieldGroup className="grid gap-3 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="tunnel-up-mbps">
                        无公网主机上行 Mbps（客户端下载）
                      </FieldLabel>
                      <Input
                        id="tunnel-up-mbps"
                        aria-invalid={isInvalid("tunnel-up-mbps")}
                        aria-describedby="tunnel-bandwidth-description"
                        type="number"
                        min={0}
                        max={10000}
                        step={1}
                        value={upMbps}
                        onChange={(e) => setUpMbps(e.target.value)}
                        placeholder={congestionControl === "brutal" ? "至少填一个方向" : "0 或留空"}
                      />
                    </Field>

                    <Field>
                      <FieldLabel htmlFor="tunnel-down-mbps">
                        公网入口下行 Mbps（客户端上传）
                      </FieldLabel>
                      <Input
                        id="tunnel-down-mbps"
                        aria-invalid={isInvalid("tunnel-down-mbps")}
                        aria-describedby="tunnel-bandwidth-description"
                        type="number"
                        min={0}
                        max={10000}
                        step={1}
                        value={downMbps}
                        onChange={(e) => setDownMbps(e.target.value)}
                        placeholder={congestionControl === "brutal" ? "至少填一个方向" : "0 或留空"}
                      />
                    </Field>
                  </FieldGroup>
                  <FieldDescription id="tunnel-bandwidth-description" aria-live="polite">
                    {getTunnelBandwidthDescription(congestionControl)}
                  </FieldDescription>
                </div>

                <Field>
                  <FieldLabel htmlFor="tunnel-obfs-password">
                    Salamander 混淆密码（可选）
                  </FieldLabel>
                  <Input
                    id="tunnel-obfs-password"
                    aria-invalid={isInvalid("tunnel-obfs-password")}
                    type="password"
                    autoComplete="new-password"
                    value={obfsPassword}
                    disabled={
                      isEdit &&
                      Boolean(editing?.has_obfs_password) &&
                      clearObfsPassword
                    }
                    onChange={(e) => setObfsPassword(e.target.value)}
                    placeholder={
                      isEdit && editing?.has_obfs_password
                        ? "已配置混淆密码（留空保持不变）"
                        : "留空使用标准 HTTP/3 QUIC 握手"
                    }
                  />
                  {reusableQuicInfo &&
                  currentEndpointPort === reusableQuicInfo.port &&
                  (reusableQuicInfo.tunnel.has_obfs_password ||
                    reusableQuicInfo.tunnel.obfs_type === "salamander") ? (
                    <FieldDescription>
                      当前正在复用「{reusableQuicInfo.tunnel.name}」的 QUIC 端口 :{reusableQuicInfo.port}，该端口已启用 Salamander 混淆，请填写完全相同的混淆密码以避免端口共享冲突。
                    </FieldDescription>
                  ) : (
                    <FieldDescription>
                      填写后将使用 Hysteria 2 Salamander 混淆 UDP 载荷特征；多条隧道共用同一入口 UDP 端口时需保持混淆开启状态与密码完全一致。
                    </FieldDescription>
                  )}
                </Field>

                {isEdit && Boolean(editing?.has_obfs_password) ? (
                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldLabel htmlFor="tunnel-clear-obfs">
                        清除混淆密码（恢复标准 HTTP/3）
                      </FieldLabel>
                      <FieldDescription>
                        开启后保存将移除服务端已加密存储的 Salamander 混淆密钥。
                      </FieldDescription>
                    </FieldContent>
                    <Switch
                      id="tunnel-clear-obfs"
                      checked={clearObfsPassword}
                      onCheckedChange={(checked) => {
                        const next = Boolean(checked);
                        setClearObfsPassword(next);
                        if (next) {
                          setObfsPassword("");
                        }
                      }}
                    />
                  </Field>
                ) : null}
              </div>
            ) : null}

            <div className={transport === "quic_mux" ? "flex flex-col gap-3 border-t pt-3" : "flex flex-col gap-3"}>
              <h3 className="text-xs font-medium">隧道专用入站与出站</h3>
              {!isEdit && !lockAutoCreate ? (
                <div className="flex flex-col gap-3">
                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldLabel htmlFor="tunnel-auto-target">
                        自动创建隧道专用入站
                      </FieldLabel>
                      <FieldDescription>
                        自动在无公网主机生成 127.0.0.1 隧道专用入站，避免手动预先建入站。
                      </FieldDescription>
                    </FieldContent>
                    <Switch
                      id="tunnel-auto-target"
                      checked={autoCreateTargetInbound}
                      onCheckedChange={(checked) => {
                        const nextAuto = Boolean(checked);
                        setAutoCreateTargetInbound(nextAuto);
                        if (nextAuto) {
                          setTargetInboundId("");
                          setLocalPort("0");
                        } else {
                          const firstInb = inbounds.find(
                            (i) => i.machine_id === targetMachineId,
                          );
                          setTargetInboundId(firstInb?.id ?? "");
                          if (localPort.trim() === "0" || localPort.trim() === "") {
                            const fallbackDraft = buildReverseTunnelDefaults({
                              entryMachine: machines.find((m) => m.id === entryMachineId),
                              targetMachine: machines.find((m) => m.id === targetMachineId),
                              targetInbound: firstInb,
                              transport,
                              entryInbounds: inbounds,
                              existingTunnels,
                            });
                            setLocalPort(String(fallbackDraft.entry_local_port));
                          }
                        }
                      }}
                    />
                  </Field>

                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldLabel htmlFor="tunnel-auto-outbound">
                        自动在公网入口生成对应出站
                      </FieldLabel>
                    </FieldContent>
                    <Switch
                      id="tunnel-auto-outbound"
                      checked={autoCreateEntryOutbound}
                      onCheckedChange={(checked) => {
                        const nextAuto = Boolean(checked);
                        setAutoCreateEntryOutbound(nextAuto);
                        if (nextAuto && !outboundTagDirty) {
                          const targetM = machines.find(
                            (m) => m.id === targetMachineId,
                          );
                          setEntryOutboundTag(
                            suggestTunnelOutboundTag(
                              targetM?.name ?? "",
                              innerProtocol,
                              outbounds,
                              entryMachineId,
                            ),
                          );
                        }
                      }}
                    />
                  </Field>
                </div>
              ) : null}

              {!showAutoTargetUI ? (
                <Field>
                  <FieldLabel htmlFor="tunnel-inbound">无公网主机的入站配置</FieldLabel>
                  <Select
                    items={targetInboundItems}
                    value={targetInboundId}
                    onValueChange={(v) => {
                      setTargetInboundId(v ?? "");
                    }}
                  >
                    <SelectTrigger id="tunnel-inbound" aria-invalid={isInvalid("tunnel-inbound")} className="w-full">
                      <SelectValue placeholder="选择无公网主机上的代理入站" />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {targetInboundItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
              ) : null}

              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="tunnel-local-port">
                    入口本地转发端口 (127.0.0.1)
                  </FieldLabel>
                  <Input
                    id="tunnel-local-port"
                    aria-invalid={isInvalid("tunnel-local-port")}
                    type="number"
                    min={showAutoTargetUI ? 0 : 1}
                    max={65535}
                    value={localPort}
                    onChange={(e) => setLocalPort(e.target.value)}
                  />
                  {showAutoTargetUI ? (
                    <FieldDescription>
                      填 0 表示由中心节点自动分配空闲端口（18443+）。
                    </FieldDescription>
                  ) : null}
                </Field>

                {transport !== "wireguard" ? (
                  <Field>
                    <FieldLabel htmlFor="tunnel-protocols">转发协议模式</FieldLabel>
                    <Select
                      items={TUNNEL_PROTOCOL_ITEMS}
                      value={protocols}
                      onValueChange={(v) => {
                        setProtocols((v as TunnelProtocolMode) || "auto");
                      }}
                    >
                      <SelectTrigger id="tunnel-protocols" aria-invalid={isInvalid("tunnel-protocols")} className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent alignItemWithTrigger={false}>
                        <SelectGroup>
                          {TUNNEL_PROTOCOL_ITEMS.map((item) => (
                            <SelectItem key={item.value} value={item.value}>
                              {item.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </Field>
                ) : null}
              </div>
            </div>

            {transport !== "wireguard" ? (
              <div className="flex flex-col gap-3 border-t pt-3">
                <h3 className="text-xs font-medium">{transport === "quic_mux" ? "监听" : "监听与伪装"}</h3>
                {transport === "quic_mux" ? (
                  <Field>
                    <FieldLabel htmlFor="tunnel-quic-bind-addr">公网入口监听地址</FieldLabel>
                    <Input
                      id="tunnel-quic-bind-addr"
                      aria-invalid={isInvalid("tunnel-quic-bind-addr")}
                      value={entryBindAddr}
                      onChange={(e) => {
                        setEntryBindAddrEdited(true);
                        setEntryBindAddr(e.target.value);
                      }}
                      placeholder="例如 0.0.0.0:52443"
                      className="font-mono text-xs"
                    />
                    <FieldDescription>留空使用入口监听端点的地址和端口。</FieldDescription>
                  </Field>
                ) : null}

                {transport === "wss_yamux" ? (
                  <div className="flex flex-col gap-3">
                    {behindNginx443 ? (
                      <div className="grid gap-3 sm:grid-cols-2">
                        <Field>
                          <FieldLabel htmlFor="tunnel-wss-path">WSS 隐藏路径</FieldLabel>
                          <Input
                            id="tunnel-wss-path"
                            aria-invalid={isInvalid("tunnel-wss-path")}
                            value={wssPath}
                            onChange={(e) => handleWssPathChange(e.target.value)}
                            placeholder="/el-tun-xxxx"
                            className="font-mono text-xs"
                          />
                        </Field>
                        <Field>
                          <FieldLabel htmlFor="tunnel-bind-addr">
                            入口本机回环监听地址
                          </FieldLabel>
                          <Input
                            id="tunnel-bind-addr"
                            aria-invalid={isInvalid("tunnel-bind-addr")}
                            value={entryBindAddr}
                            onChange={(e) => {
                              setEntryBindAddrEdited(true);
                              setEntryBindAddr(e.target.value);
                              setWssBindChanged(e.target.value !== automaticWssBind.current);
                            }}
                            placeholder="127.0.0.1:28443"
                            className="font-mono text-xs"
                          />
                        </Field>
                      </div>
                    ) : null}

                    <Field orientation="horizontal" id="tunnel-fingerprint-field" tabIndex={-1}>
                      <FieldContent>
                        <FieldLabel htmlFor="tunnel-chrome-fp">
                          启用 Chrome 浏览器 TLS 指纹伪装
                        </FieldLabel>
                        {tlsFingerprint && tlsFingerprint !== "chrome" ? (
                          <FieldDescription>
                            当前保留已配置的 TLS 指纹（{tlsFingerprint}）。
                          </FieldDescription>
                        ) : null}
                      </FieldContent>
                      <Switch
                        id="tunnel-chrome-fp"
                        aria-invalid={isInvalid("tunnel-fingerprint-field")}
                        checked={tlsFingerprint !== ""}
                        onCheckedChange={(checked) => {
                          setTlsFingerprint(
                            checked ? preservedFingerprint || "chrome" : "",
                          );
                        }}
                      />
                    </Field>
                  </div>
                ) : null}
              </div>
            ) : null}

            <Field orientation="horizontal" className="border-t pt-3">
              <FieldContent>
                <FieldLabel htmlFor="tunnel-enabled">立即启用隧道</FieldLabel>
              </FieldContent>
              <Switch
                id="tunnel-enabled"
                checked={enabled}
                onCheckedChange={(checked) => setEnabled(Boolean(checked))}
              />
            </Field>
          </CollapsibleContent>
        </Collapsible>
      </FieldGroup>

      <DialogFooter>
        <Button
          type="button"
          variant="outline"
          disabled={saving}
          onClick={onCancel}
        >
          取消
        </Button>
        <Button type="submit" disabled={saving}>
          {saving ? <Spinner data-icon="inline-start" /> : null}
          {submitLabel ?? (isEdit ? "保存修改" : "创建反向隧道")}
        </Button>
      </DialogFooter>
    </form>
  );
}

export function ReverseTunnelDialog({
  open,
  onOpenChange,
  machines,
  inbounds,
  existingTunnels = [],
  outbounds = [],
  nginxConfigs = [],
  certificates = [],
  editing = null,
  defaultEntryMachineId,
  defaultTargetMachineId,
  onSaved,
}: ReverseTunnelDialogProps) {
  const isEdit = editing !== null;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑反向隧道" : "新建反向隧道"}</DialogTitle>
          <DialogDescription>
            配置无公网主机主动回连公网入口的数据面加密隧道，密钥由中心节点自动生成下发。
          </DialogDescription>
        </DialogHeader>

        <NatTunnelOrchestrationForm
          open={open}
          editing={editing}
          machines={machines}
          inbounds={inbounds}
          existingTunnels={existingTunnels}
          outbounds={outbounds}
          nginxConfigs={nginxConfigs}
          certificates={certificates}
          defaultEntryMachineId={defaultEntryMachineId}
          defaultTargetMachineId={defaultTargetMachineId}
          onCancel={() => onOpenChange(false)}
          onSaved={async (created) => {
            onOpenChange(false);
            await onSaved(created);
          }}
        />
      </DialogContent>
    </Dialog>
  );
}
