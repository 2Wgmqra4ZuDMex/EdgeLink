import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { ChevronDownIcon, KeyRoundIcon, PlusIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";
import { OutboundDialog } from "@/components/tunnels/outbound-dialog";
import { buildMachineOutboundSelectItems } from "@/components/tunnels/route-rule-dialog";
import { mergeInboundFormSettings } from "@/lib/inbound-settings";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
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
  FieldTitle,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from "@/components/ui/input-group";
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
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api-client";
import { safeJsonParse } from "@/lib/format";
import { countInboundAdvancedSettings, inboundValidationSection, isInboundJsonSyntaxValid } from "@/lib/inbound-form-advanced";
import {
  buildStructuredTransport as buildTransportObj,
  supportsStructuredTransport,
} from "@/lib/inbound-transport";
import {
  listNATBoundOutbounds,
  resolveInboundDefaultsForMachine,
  resolveSuggestedNodeName,
  suggestFreeInboundPort,
  type NATBoundOutboundItem,
} from "@/lib/phase2-helpers";
import type {
  CertificateView,
  Inbound,
  InboundPayload,
  InboundProtocol,
  Machine,
  NginxConfig,
  Outbound,
  ReverseTunnel,
  TLSMode,
  TransportType,
  UserGroup,
} from "@/types/api";

const NO_CERT_VALUE = "__none__";

interface InboundFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  inbound: Inbound | null;
  machines: Machine[];
  inbounds?: Inbound[];
  outbounds?: Outbound[];
  reverseTunnels?: ReverseTunnel[];
  nginxConfigs?: NginxConfig[];
  certificates?: CertificateView[];
  groups?: UserGroup[];
  defaultMachineId?: string;
  defaultOutboundTag?: string;
  onRefreshData?: () => Promise<void>;
  onSaved: () => void;
}

function asRecord(val: unknown): Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : {};
}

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

function matchesDomainOrWildcard(host: string, pattern: string): boolean {
  if (!host || !pattern) {
    return false;
  }
  if (host === pattern) {
    return true;
  }
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2);
    if (!suffix || !host.endsWith("." + suffix)) {
      return false;
    }
    const sub = host.slice(0, host.length - suffix.length - 1);
    return sub.length > 0 && !sub.includes(".");
  }
  return false;
}

function resolveCertSNI(domains: string[], candidateHost: string): string {
  const normalizedDomains = domains.map((d) => d.trim().toLowerCase()).filter(Boolean);
  const candidate = candidateHost.trim().toLowerCase();
  if (candidate && !isIPLiteral(candidate)) {
    if (normalizedDomains.some((pat) => matchesDomainOrWildcard(candidate, pat))) {
      return candidate;
    }
  }
  const exact = normalizedDomains.find((d) => !d.startsWith("*."));
  return exact ?? "";
}

function firstNonEmptyString(...vals: unknown[]): string {
  for (const val of vals) {
    if (typeof val === "string" && val.trim() !== "") {
      return val.trim();
    }
  }
  return "";
}

function firstShortId(...vals: unknown[]): string {
  for (const val of vals) {
    if (typeof val === "string" && val.trim() !== "") {
      return val.trim();
    }
    if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === "string" && item.trim() !== "") {
          return item.trim();
        }
      }
    }
  }
  return "";
}

function firstPositivePort(...vals: unknown[]): string {
  for (const val of vals) {
    if (typeof val === "number" && Number.isFinite(val) && val > 0) {
      return String(Math.round(val));
    }
    if (typeof val === "string" && val.trim() !== "") {
      const parsed = Number(val);
      if (Number.isFinite(parsed) && parsed > 0) {
        return String(Math.round(parsed));
      }
    }
  }
  return "443";
}

function pickBestCertificateForMachine(
  machine: Machine | null,
  certs: readonly CertificateView[],
): CertificateView | undefined {
  if (certs.length === 0) {
    return undefined;
  }
  const host = machine?.public_ip?.trim().toLowerCase() ?? "";
  if (host && !isIPLiteral(host)) {
    const hostMatch = certs.find(
      (c) =>
        (c.status === "issued" || c.days_remaining > 0) &&
        c.domains.some((d) =>
          matchesDomainOrWildcard(host, d.trim().toLowerCase()),
        ),
    );
    if (hostMatch) {
      return hostMatch;
    }
  }
  return (
    certs.find((c) => c.status === "issued" || c.days_remaining > 0) ??
    certs[0]
  );
}

function buildAutoInboundTag(
  targetMachineId: string,
  proto: InboundProtocol,
  tls: TLSMode,
  port: number,
  existingInbounds: readonly Inbound[],
  isNatLoopback = false,
): string {
  const protoShort = proto === "hysteria2" ? "hy2" : proto;
  const mid = isNatLoopback
    ? "nat-"
    : proto === "vless" && tls === "reality"
      ? "reality-"
      : "";
  const base = `${protoShort}-${mid}${port}`;
  const used = new Set(
    existingInbounds
      .filter((i) => !targetMachineId || i.machine_id === targetMachineId)
      .map((i) => i.tag.trim()),
  );
  if (!used.has(base)) {
    return base;
  }
  let suffix = 2;
  while (used.has(`${base}-${suffix}`)) {
    suffix += 1;
  }
  return `${base}-${suffix}`;
}

export function InboundFormDialog({
  open,
  onOpenChange,
  inbound,
  machines,
  inbounds = [],
  outbounds = [],
  reverseTunnels = [],
  nginxConfigs = [],
  certificates = [],
  groups = [],
  defaultMachineId,
  defaultOutboundTag,
  onRefreshData,
  onSaved,
}: InboundFormDialogProps) {
  const isEdit = inbound !== null;

  const [machineId, setMachineId] = useState("");
  const [tag, setTag] = useState("");
  const [protocol, setProtocol] = useState<InboundProtocol>("vless");
  const [listen, setListen] = useState("0.0.0.0");
  const [listenPort, setListenPort] = useState("443");
  const [tlsMode, setTlsMode] = useState<TLSMode>("reality");
  const [certificateId, setCertificateId] = useState(NO_CERT_VALUE);
  const [enabled, setEnabled] = useState(true);

  // Reality settings
  const [flow, setFlow] = useState("xtls-rprx-vision");
  const [serverName, setServerName] = useState("");
  const [handshakePort, setHandshakePort] = useState("443");
  const [privateKey, setPrivateKey] = useState("");
  const [privateKeyEnc, setPrivateKeyEnc] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [shortId, setShortId] = useState("");
  const [fingerprint, setFingerprint] = useState("chrome");

  // ACME / TLS cert settings
  const [certPath, setCertPath] = useState("");
  const [keyPath, setKeyPath] = useState("");

  // Hysteria2 settings
  const [upMbps, setUpMbps] = useState("");
  const [downMbps, setDownMbps] = useState("");
  const [ignoreBandwidth, setIgnoreBandwidth] = useState(false);
  const [salamanderPassword, setSalamanderPassword] = useState("");
  const [masqueradeSiteId, setMasqueradeSiteId] = useState("");
  const [portHopping, setPortHopping] = useState("");
  const [hopInterval, setHopInterval] = useState("30");

  // Atomic outbound route (create mode)
  const [routeOutboundTag, setRouteOutboundTag] = useState("direct");
  const [routePriority, setRoutePriority] = useState("100");
  const [outboundDialogOpen, setOutboundDialogOpen] = useState(false);

  // NAT causal guard override
  const [allowAdvancedNatLoopback, setAllowAdvancedNatLoopback] = useState(false);

  // One-click publish direct subscription route (create mode)
  const [autoPublishNode, setAutoPublishNode] = useState(true);
  const [routeName, setRouteName] = useState("");
  const [routeServerAddr, setRouteServerAddr] = useState("");
  const [routeRate, setRouteRate] = useState("1");
  const [selectedGroupIds, setSelectedGroupIds] = useState<string[]>([]);

  // Trojan / VLESS transport settings
  const [transportType, setTransportType] = useState<TransportType>("tcp");
  const [transportPath, setTransportPath] = useState("/ws");
  const [transportHost, setTransportHost] = useState("");
  const [grpcServiceName, setGrpcServiceName] = useState("grpc");

  // Optional advanced params & JSON override
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [rawOpen, setRawOpen] = useState(false);
  const [useRawOverride, setUseRawOverride] = useState(false);
  const [rawSettingsJson, setRawSettingsJson] = useState("{}");
  const [rawTransportJson, setRawTransportJson] = useState("{}");

  const [generatingKey, setGeneratingKey] = useState(false);
  const [keygenFailed, setKeygenFailed] = useState(false);
  const [advancedFocus, setAdvancedFocus] = useState<string | null>(null);
  const [invalidField, setInvalidField] = useState<{ id: string; value: string } | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const initSessionRef = useRef<string | null>(null);
  const appliedInitialMachineRef = useRef(false);
  const appliedInitialGroupsRef = useRef(false);
  const autoKeygenAttemptedRef = useRef(false);
  const keygenSeqRef = useRef(0);
  const portDirtyRef = useRef(false);
  const tagDirtyRef = useRef(false);
  const sniDirtyRef = useRef(false);
  const nodeNameDirtyRef = useRef(false);

  const revealAdvancedField = (field: string) => {
    setAdvancedOpen(true);
    setAdvancedFocus(field);
  };

  const validationValues: Record<string, string> = {
    "inbound-machine": machineId,
    "inbound-tag": tag,
    "inbound-port": listenPort,
    "inbound-route-priority": routePriority,
    "hy2-hop-interval": hopInterval,
    "hy2-up": upMbps,
    "hy2-down": downMbps,
    "pub-route-addr": routeServerAddr,
    "pub-route-rate": routeRate,
    "reality-hs-port": handshakePort,
    "reality-priv": privateKey,
    "reality-sid": shortId,
    "raw-settings-json": rawSettingsJson,
    "raw-transport-json": rawTransportJson,
  };
  const invalidFieldId = invalidField?.id;
  const validationValue = invalidFieldId ? validationValues[invalidFieldId] : undefined;
  useEffect(() => {
    if (invalidField && invalidField.value !== validationValue) setInvalidField(null);
  }, [invalidField, validationValue]);
  const isInvalid = (field: string) => (invalidFieldId === field && invalidField?.value === validationValue) || undefined;
  const markInvalid = (id: string) => setInvalidField({ id, value: validationValues[id] });

  const showFieldError = (field: string, message: string) => {
    markInvalid(field);
    toast.error(message);
    const section = inboundValidationSection(field);
    if (section === "advanced") {
      revealAdvancedField(field);
    } else if (section === "raw") {
      setRawOpen(true);
      setAdvancedFocus(field);
    } else {
      document.getElementById(field)?.focus();
    }
  };

  useEffect(() => {
    if (!open || !advancedFocus) return;
    if (inboundValidationSection(advancedFocus) === "raw" ? !rawOpen : !advancedOpen) return;
    const frame = requestAnimationFrame(() => {
      const field = document.getElementById(advancedFocus);
      field?.focus({ preventScroll: true });
      field?.scrollIntoView({ block: "center" });
      if (field instanceof HTMLInputElement) field.reportValidity();
      setAdvancedFocus(null);
    });
    return () => cancelAnimationFrame(frame);
  }, [open, advancedOpen, rawOpen, advancedFocus]);

  const machineItems = useMemo(
    () => [
      { label: "请选择边缘服务器", value: "" },
      ...machines.map((m) => ({
        label: `${m.name}${m.region ? ` (${m.region})` : ""}`,
        value: m.id,
      })),
    ],
    [machines],
  );

  const certificateItems = useMemo(
    () => [
      { label: "手动路径 / 边缘默认测试证书", value: NO_CERT_VALUE },
      ...certificates.map((c) => {
        const domainText = c.domains.join(", ") || c.id;
        const expiryNote = c.not_after ? ` · 剩余 ${c.days_remaining} 天` : ` · ${c.status}`;
        return {
          label: `${domainText}${expiryNote}`,
          value: c.id,
        };
      }),
    ],
    [certificates],
  );

  const transportItems = useMemo(
    () => [
      { label: "TCP (默认)", value: "tcp" },
      { label: "WebSocket (ws)", value: "ws" },
      { label: "HTTPUpgrade", value: "httpupgrade" },
      { label: "gRPC", value: "grpc" },
      { label: "HTTP/2", value: "http" },
    ],
    [],
  );

  const syncSniForTlsMode = (
    nextTls: TLSMode,
    nextCertId: string,
    nextMach: Machine | null,
    options?: { forceResetDecoy?: boolean; currentSni?: string },
  ) => {
    const current = (options?.currentSni ?? serverName).trim();
    if (nextTls === "none") {
      setServerName("");
      sniDirtyRef.current = false;
      return;
    }
    if (nextTls === "reality") {
      if (!current || !sniDirtyRef.current) {
        setServerName("www.microsoft.com");
        sniDirtyRef.current = false;
      }
      return;
    }
    // acme_cert
    let effectiveCertId = nextCertId;
    if (
      !isEdit &&
      (!effectiveCertId || effectiveCertId === NO_CERT_VALUE) &&
      certificates.length > 0
    ) {
      const picked = pickBestCertificateForMachine(nextMach, certificates);
      if (picked) {
        effectiveCertId = picked.id;
        setCertificateId(picked.id);
      }
    }
    const picked =
      effectiveCertId && effectiveCertId !== NO_CERT_VALUE
        ? certificates.find((c) => c.id === effectiveCertId)
        : undefined;
    const machHost = nextMach?.public_ip?.trim() || "";
    const resolved = picked ? resolveCertSNI(picked.domains, machHost) : "";
    if (
      options?.forceResetDecoy ||
      current.toLowerCase() === "www.microsoft.com" ||
      !sniDirtyRef.current
    ) {
      setServerName(resolved);
      sniDirtyRef.current = false;
    }
  };

  useEffect(() => {
    if (!open) {
      initSessionRef.current = null;
      appliedInitialMachineRef.current = false;
      appliedInitialGroupsRef.current = false;
      autoKeygenAttemptedRef.current = false;
      keygenSeqRef.current += 1;
      return;
    }

    const sessionKey = inbound ? `edit:${inbound.id}` : "create";

    if (initSessionRef.current !== sessionKey) {
      initSessionRef.current = sessionKey;
      portDirtyRef.current = false;
      tagDirtyRef.current = false;
      sniDirtyRef.current = false;
      nodeNameDirtyRef.current = false;
      autoKeygenAttemptedRef.current = false;
      setAllowAdvancedNatLoopback(false);
      setUseRawOverride(false);
      setRawOpen(false);
      setKeygenFailed(false);
      setAdvancedFocus(null);
      setInvalidField(null);

      if (inbound) {
        const s = safeJsonParse<Record<string, unknown>>(inbound.settings_json, {});
        const t = safeJsonParse<Record<string, unknown>>(inbound.transport_json, {});
        const reality = asRecord(s.reality);
        const realityHandshake = asRecord(reality.handshake);
        const topHandshake = asRecord(s.handshake);
        const obfs = asRecord(s.obfs);

        setMachineId(inbound.machine_id);
        setTag(inbound.tag);
        setProtocol((inbound.protocol as InboundProtocol) || "vless");
        setListen(inbound.listen || "0.0.0.0");
        setListenPort(String(inbound.listen_port || 443));
        setTlsMode(inbound.tls_mode || "reality");
        setCertificateId(inbound.certificate_id || NO_CERT_VALUE);
        setEnabled(inbound.enabled);

        setFlow(
          typeof s.flow === "string"
            ? s.flow
            : inbound.tls_mode === "reality"
              ? "xtls-rprx-vision"
              : "",
        );
        const parsedSni = firstNonEmptyString(
          reality.server_name,
          s.server_name,
          reality.handshake_server,
          s.handshake_server,
          realityHandshake.server,
          topHandshake.server,
        );
        setServerName(
          parsedSni || (inbound.tls_mode === "reality" ? "www.microsoft.com" : ""),
        );
        setHandshakePort(
          firstPositivePort(
            realityHandshake.server_port,
            topHandshake.server_port,
            reality.handshake_port,
            s.handshake_port,
          ),
        );
        setPrivateKey("");
        setPrivateKeyEnc(firstNonEmptyString(reality.private_key_enc, s.private_key_enc));
        setPublicKey(firstNonEmptyString(reality.public_key, s.public_key));
        setShortId(
          firstShortId(
            reality.short_id,
            reality.short_ids,
            s.short_id,
            s.short_ids,
          ),
        );
        setFingerprint(firstNonEmptyString(reality.fingerprint, s.fingerprint) || "chrome");

        setCertPath(typeof s.certificate_path === "string" ? s.certificate_path : "");
        setKeyPath(typeof s.key_path === "string" ? s.key_path : "");
        setUpMbps(typeof s.up_mbps === "number" && s.up_mbps > 0 ? String(s.up_mbps) : "");
        setDownMbps(typeof s.down_mbps === "number" && s.down_mbps > 0 ? String(s.down_mbps) : "");
        setIgnoreBandwidth(Boolean(s.ignore_client_bandwidth));
        setSalamanderPassword(
          firstNonEmptyString(obfs.password, s.obfs_password),
        );
        setMasqueradeSiteId(firstNonEmptyString(s.masquerade_site_id));
        setPortHopping(firstNonEmptyString(s.port_hopping, s.ports, s.mport));
        const rawHopInt = s.hop_interval ?? s["hop-interval"];
        setHopInterval(
          typeof rawHopInt === "number" && rawHopInt > 0
            ? String(rawHopInt)
            : typeof rawHopInt === "string"
              ? rawHopInt.replace(/s$/i, "")
              : "",
        );
        setAutoPublishNode(false);

        const tType = typeof t.type === "string" ? (t.type as TransportType) : "tcp";
        setTransportType(tType);
        setTransportPath(typeof t.path === "string" ? t.path : "/ws");
        const headers =
          typeof t.headers === "object" && t.headers !== null
            ? (t.headers as Record<string, unknown>)
            : {};
        setTransportHost(
          typeof t.host === "string"
            ? t.host
            : Array.isArray(t.host) && typeof t.host[0] === "string"
              ? t.host[0]
              : typeof headers.Host === "string"
                ? headers.Host
                : "",
        );
        setGrpcServiceName(typeof t.service_name === "string" ? t.service_name : "grpc");

        setRawSettingsJson(inbound.settings_json || "{}");
        setRawTransportJson(inbound.transport_json || "{}");
        setAdvancedOpen(
          tType !== "tcp" ||
            !["0.0.0.0", "127.0.0.1"].includes(inbound.listen || "0.0.0.0"),
        );
        appliedInitialMachineRef.current = true;
        appliedInitialGroupsRef.current = true;
      } else {
        setAdvancedOpen(false);
        const initMachId = defaultMachineId || machines[0]?.id || "";
        const initMach = machines.find((m) => m.id === initMachId) ?? null;
        appliedInitialMachineRef.current = Boolean(initMach);
        const isInitNAT = initMach?.network_mode === "nat_reverse";
        const natDefaults = resolveInboundDefaultsForMachine(initMach, "vless");
        const freePort = suggestFreeInboundPort(initMachId, "vless", inbounds, {
          machine: initMach,
          loopback: isInitNAT,
          nginxConfigs,
          reverseTunnels,
        });
        const initOutboundTag = defaultOutboundTag?.trim() || "direct";

        setMachineId(initMachId);
        setProtocol("vless");
        setListen(natDefaults.listen);
        setListenPort(String(freePort));
        setTlsMode(natDefaults.tlsMode);
        setTag(
          buildAutoInboundTag(
            initMachId,
            "vless",
            natDefaults.tlsMode,
            freePort,
            inbounds,
            isInitNAT,
          ),
        );
        setCertificateId(NO_CERT_VALUE);
        setEnabled(true);

        setFlow(isInitNAT ? "" : "xtls-rprx-vision");
        setServerName(natDefaults.tlsMode === "reality" ? "www.microsoft.com" : "");
        setHandshakePort("443");
        setPrivateKey("");
        setPrivateKeyEnc("");
        setPublicKey("");
        setShortId("");
        setFingerprint("chrome");

        setCertPath("");
        setKeyPath("");
        setUpMbps("");
        setDownMbps("");
        setIgnoreBandwidth(false);
        setSalamanderPassword("");
        setMasqueradeSiteId("");
        setPortHopping("");
        setHopInterval("30");

        setRouteOutboundTag(initOutboundTag);
        setRoutePriority("100");
        setAutoPublishNode(natDefaults.autoPublishNode);
        setRouteName(
          resolveSuggestedNodeName(
            initMach,
            "vless",
            initOutboundTag,
            reverseTunnels,
            outbounds,
            machines,
          ),
        );
        setRouteServerAddr(natDefaults.routeServerAddr);
        setRouteRate("1");
        setSelectedGroupIds(groups.length > 0 ? [groups[0].id] : []);
        appliedInitialGroupsRef.current = groups.length > 0;

        setTransportType("tcp");
        setTransportPath("/ws");
        setTransportHost("");
        setGrpcServiceName("grpc");

        setRawSettingsJson("{}");
        setRawTransportJson("{}");
      }
      return;
    }

    // Late-arriving machines/groups right after create-mode open (never clobber dirty fields)
    if (!inbound && !appliedInitialMachineRef.current && machines.length > 0) {
      const initMachId = defaultMachineId || machines[0]?.id || "";
      const initMach = machines.find((m) => m.id === initMachId) ?? null;
      if (initMach) {
        appliedInitialMachineRef.current = true;
        const isInitNAT = initMach.network_mode === "nat_reverse";
        const natDefaults = resolveInboundDefaultsForMachine(initMach, protocol);
        setMachineId(initMachId);
        setListen(natDefaults.listen);
        setTlsMode(natDefaults.tlsMode);
        setAutoPublishNode(natDefaults.autoPublishNode);
        setRouteServerAddr(natDefaults.routeServerAddr);
        setFlow(protocol === "vless" && natDefaults.tlsMode === "reality" ? "xtls-rprx-vision" : "");
        if (!portDirtyRef.current) {
          const freePort = suggestFreeInboundPort(initMachId, protocol, inbounds, {
            machine: initMach,
            loopback: isInitNAT,
            nginxConfigs,
            reverseTunnels,
          });
          setListenPort(String(freePort));
          if (!tagDirtyRef.current) {
            setTag(
              buildAutoInboundTag(
                initMachId,
                protocol,
                natDefaults.tlsMode,
                freePort,
                inbounds,
                isInitNAT,
              ),
            );
          }
        }
        if (!sniDirtyRef.current) {
          setServerName(natDefaults.tlsMode === "reality" ? "www.microsoft.com" : "");
        }
        if (!nodeNameDirtyRef.current) {
          setRouteName(
            resolveSuggestedNodeName(
              initMach,
              protocol,
              routeOutboundTag,
              reverseTunnels,
              outbounds,
              machines,
            ),
          );
        }
      }
    }

    if (!inbound && !appliedInitialGroupsRef.current && groups.length > 0) {
      appliedInitialGroupsRef.current = true;
      setSelectedGroupIds((prev) => (prev.length > 0 ? prev : [groups[0].id]));
    }
  }, [
    open,
    inbound,
    machines,
    groups,
    inbounds,
    outbounds,
    reverseTunnels,
    nginxConfigs,
    defaultMachineId,
    defaultOutboundTag,
    protocol,
    routeOutboundTag,
  ]);

  const selectedMachine = useMemo(
    () => machines.find((item) => item.id === machineId) ?? null,
    [machines, machineId],
  );
  const isNATMachine = selectedMachine?.network_mode === "nat_reverse";
  const advancedSettingsCount = countInboundAdvancedSettings({
    protocol, tlsMode, isNATMachine, showRoutePriority: !isEdit && !allowAdvancedNatLoopback && !isNATMachine,
    listen, routePriority, handshakePort, fingerprint, ignoreBandwidth, upMbps, downMbps,
    salamanderPassword, flow, transportType,
  });

  const natBoundItems = useMemo(
    () =>
      !isEdit && isNATMachine
        ? listNATBoundOutbounds(machineId, reverseTunnels, outbounds, machines)
        : [],
    [isEdit, isNATMachine, machineId, reverseTunnels, outbounds, machines],
  );

  const natBlocked =
    !isEdit &&
    isNATMachine &&
    (natBoundItems.length === 0 || !allowAdvancedNatLoopback);

  const outboundSelectItems = useMemo(() => {
    const all = buildMachineOutboundSelectItems({
      machineId,
      outbounds,
      reverseTunnels,
      machines,
      inbounds,
      currentValue: routeOutboundTag,
    });
    return all.filter(
      (item) =>
        (item.value !== "block" && item.value !== "reject") ||
        item.value === routeOutboundTag,
    );
  }, [machineId, outbounds, reverseTunnels, machines, inbounds, routeOutboundTag]);

  // Keep smart node name synchronized with machine/protocol/outbound/tunnel changes
  useEffect(() => {
    if (!open || isEdit || nodeNameDirtyRef.current || !selectedMachine) {
      return;
    }
    setRouteName(
      resolveSuggestedNodeName(
        selectedMachine,
        protocol,
        routeOutboundTag,
        reverseTunnels,
        outbounds,
        machines,
      ),
    );
  }, [
    open,
    isEdit,
    selectedMachine,
    protocol,
    routeOutboundTag,
    reverseTunnels,
    outbounds,
    machines,
  ]);

  // Auto-generate Reality keypair on open / switch to Reality in create mode
  useEffect(() => {
    if (!open || isEdit) {
      return;
    }
    if (tlsMode !== "reality") {
      return;
    }
    if (isNATMachine && !allowAdvancedNatLoopback) {
      return;
    }
    if (
      privateKey.trim() ||
      publicKey.trim() ||
      autoKeygenAttemptedRef.current
    ) {
      return;
    }

    autoKeygenAttemptedRef.current = true;
    const seq = ++keygenSeqRef.current;
    setGeneratingKey(true);
    setKeygenFailed(false);
    void api.inbounds
      .generateRealityKeypair()
      .then((kp) => {
        if (keygenSeqRef.current !== seq) {
          return;
        }
        setPrivateKey(kp.private_key);
        setPublicKey(kp.public_key);
        setShortId(kp.short_id);
      })
      .catch(() => {
        if (keygenSeqRef.current === seq) setKeygenFailed(true);
      })
      .finally(() => {
        if (keygenSeqRef.current === seq) {
          setGeneratingKey(false);
        }
      });
  }, [
    open,
    isEdit,
    tlsMode,
    isNATMachine,
    allowAdvancedNatLoopback,
    privateKey,
    publicKey,
  ]);

  useEffect(() => {
    if (open && tlsMode === "reality" && keygenFailed) setAdvancedOpen(true);
  }, [open, tlsMode, keygenFailed]);

  const handleMachineSelect = (nextMachId: string) => {
    setMachineId(nextMachId);
    if (!isEdit) {
      const m = machines.find((item) => item.id === nextMachId) ?? null;
      const isNextNAT = m?.network_mode === "nat_reverse";
      setAllowAdvancedNatLoopback(false);

      if (
        routeOutboundTag !== "direct" &&
        !outbounds.some(
          (o) => o.machine_id === nextMachId && o.tag === routeOutboundTag,
        )
      ) {
        setRouteOutboundTag("direct");
      }

      const defaults = resolveInboundDefaultsForMachine(m, protocol);
      setListen(defaults.listen);
      setTlsMode(defaults.tlsMode);
      setAutoPublishNode(defaults.autoPublishNode);
      setRouteServerAddr(defaults.routeServerAddr);
      setFlow(
        protocol === "vless" && defaults.tlsMode === "reality"
          ? "xtls-rprx-vision"
          : "",
      );

      const nextPort = (portDirtyRef.current && Number(listenPort)) ||
        suggestFreeInboundPort(nextMachId, protocol, inbounds, {
          machine: m,
          loopback: isNextNAT,
          nginxConfigs,
          reverseTunnels,
        });
      if (!portDirtyRef.current) {
        setListenPort(String(nextPort));
      }
      if (!tagDirtyRef.current) {
        setTag(
          buildAutoInboundTag(
            nextMachId,
            protocol,
            defaults.tlsMode,
            nextPort,
            inbounds,
            isNextNAT,
          ),
        );
      }

      if (defaults.tlsMode === "reality") {
        autoKeygenAttemptedRef.current = false;
      }
      syncSniForTlsMode(defaults.tlsMode, certificateId, m, {
        forceResetDecoy: tlsMode === "reality" && defaults.tlsMode !== "reality",
      });
    }
  };

  const handleProtocolChange = (nextProto: InboundProtocol) => {
    setProtocol(nextProto);
    const m = machines.find((item) => item.id === machineId) ?? null;
    const isNatLoopback = Boolean(m?.network_mode === "nat_reverse");
    const defaults = !isEdit
      ? resolveInboundDefaultsForMachine(m, nextProto)
      : null;

    let nextTls = tlsMode;
    if (nextProto === "hysteria2") {
      nextTls = "acme_cert";
    } else if (defaults) {
      nextTls = defaults.tlsMode;
    } else if (nextProto === "vless" && tlsMode !== "reality") {
      nextTls = "reality";
    } else if (nextProto === "trojan" && tlsMode === "reality") {
      nextTls = "acme_cert";
    }

    const leavingReality = tlsMode === "reality" && nextTls !== "reality";
    setTlsMode(nextTls);

    if (nextProto === "vless" && nextTls === "reality") {
      if (!isEdit || !flow) {
        setFlow(isNatLoopback ? "" : "xtls-rprx-vision");
      }
    } else if (!isEdit) {
      setFlow("");
    }

    if (!isEdit) {
      const nextPort = (portDirtyRef.current && Number(listenPort)) ||
        suggestFreeInboundPort(machineId, nextProto, inbounds, {
          machine: m,
          loopback: isNatLoopback,
          nginxConfigs,
          reverseTunnels,
        });
      if (!portDirtyRef.current) {
        setListenPort(String(nextPort));
      }
      if (!tagDirtyRef.current) {
        setTag(
          buildAutoInboundTag(
            machineId,
            nextProto,
            nextTls,
            nextPort,
            inbounds,
            isNatLoopback,
          ),
        );
      }
      if (nextTls === "reality") {
        autoKeygenAttemptedRef.current = false;
      }
      syncSniForTlsMode(nextTls, certificateId, m, {
        forceResetDecoy: leavingReality,
      });
    } else if (leavingReality) {
      syncSniForTlsMode(nextTls, certificateId, m, {
        forceResetDecoy: true,
      });
    }
  };

  const handleTlsModeChange = (nextTls: TLSMode) => {
    if (protocol === "hysteria2") {
      return;
    }
    const leavingReality = tlsMode === "reality" && nextTls !== "reality";
    setTlsMode(nextTls);
    if (nextTls === "reality") {
      if (!isEdit && protocol === "vless" && !flow) {
        setFlow("xtls-rprx-vision");
      }
      autoKeygenAttemptedRef.current = false;
    } else if (!isEdit) {
      setFlow("");
    }

    const m = machines.find((item) => item.id === machineId) ?? null;
    if (!isEdit && !tagDirtyRef.current) {
      const curPort =
        Number(listenPort) ||
        suggestFreeInboundPort(machineId, protocol, inbounds, {
          machine: m,
          loopback: isNATMachine,
          nginxConfigs,
          reverseTunnels,
        });
      setTag(
        buildAutoInboundTag(
          machineId,
          protocol,
          nextTls,
          curPort,
          inbounds,
          Boolean(isNATMachine),
        ),
      );
    }
    syncSniForTlsMode(nextTls, certificateId, m, {
      forceResetDecoy: leavingReality,
    });
  };

  const switchToBoundEntry = (item: NATBoundOutboundItem) => {
    const entryMach =
      item.entryMachine ??
      machines.find((m) => m.id === item.tunnel.entry_machine_id) ??
      null;
    const nextTls: TLSMode =
      protocol === "hysteria2"
        ? "acme_cert"
        : protocol === "trojan"
          ? "acme_cert"
          : "reality";
    const freePort = suggestFreeInboundPort(
      item.tunnel.entry_machine_id,
      protocol,
      inbounds,
      {
        machine: entryMach,
        nginxConfigs,
        reverseTunnels,
      },
    );

    portDirtyRef.current = false;
    tagDirtyRef.current = false;
    sniDirtyRef.current = false;

    setMachineId(item.tunnel.entry_machine_id);
    setRouteOutboundTag(item.outbound.tag);
    setAllowAdvancedNatLoopback(false);
    setListen("0.0.0.0");
    setListenPort(String(freePort));
    setTlsMode(nextTls);
    setTag(
      buildAutoInboundTag(
        item.tunnel.entry_machine_id,
        protocol,
        nextTls,
        freePort,
        inbounds,
        false,
      ),
    );
    setFlow(
      protocol === "vless" && nextTls === "reality" ? "xtls-rprx-vision" : "",
    );
    setAutoPublishNode(true);
    setRouteServerAddr(entryMach?.public_ip ?? "");

    if (nextTls === "reality") {
      autoKeygenAttemptedRef.current = false;
    }
    syncSniForTlsMode(nextTls, NO_CERT_VALUE, entryMach, {
      forceResetDecoy: true,
      currentSni: "",
    });
    if (!nodeNameDirtyRef.current) {
      setRouteName(
        resolveSuggestedNodeName(
          entryMach,
          protocol,
          item.outbound.tag,
          reverseTunnels,
          outbounds,
          machines,
        ),
      );
    }
  };

  const buildStructuredSettings = (): Record<string, unknown> => {
    const obj: Record<string, unknown> = {};

    if (protocol === "vless") {
      if (flow.trim()) {
        obj.flow = flow.trim();
      }
    }

    if (tlsMode === "reality") {
      const sni = serverName.trim() || "www.microsoft.com";
      const hsPort = Number(handshakePort) || 443;
      obj.server_name = sni;
      obj.handshake = { server: sni, server_port: hsPort };
      if (privateKey.trim()) {
        obj.private_key = privateKey.trim();
      } else if (privateKeyEnc) {
        obj.private_key_enc = privateKeyEnc;
      }
      if (publicKey.trim()) {
        obj.public_key = publicKey.trim();
      }
      if (shortId.trim()) {
        obj.short_id = shortId.trim();
      }
      if (fingerprint.trim()) {
        obj.fingerprint = fingerprint.trim();
      }
    } else if (tlsMode === "acme_cert") {
      const cleanSni = serverName.trim();
      if (cleanSni && cleanSni.toLowerCase() !== "www.microsoft.com") {
        obj.server_name = cleanSni;
      }
      if (!certificateId || certificateId === NO_CERT_VALUE) {
        if (certPath.trim()) {
          obj.certificate_path = certPath.trim();
        }
        if (keyPath.trim()) {
          obj.key_path = keyPath.trim();
        }
      }
    }

    if (protocol === "hysteria2") {
      if (masqueradeSiteId) {
        obj.masquerade_site_id = masqueradeSiteId;
      }
      if (ignoreBandwidth) {
        obj.ignore_client_bandwidth = true;
      } else {
        const up = Number(upMbps);
        const down = Number(downMbps);
        if (Number.isFinite(up) && up > 0) {
          obj.up_mbps = Math.round(up);
        }
        if (Number.isFinite(down) && down > 0) {
          obj.down_mbps = Math.round(down);
        }
      }
      if (salamanderPassword.trim()) {
        obj.obfs = {
          type: "salamander",
          password: salamanderPassword.trim(),
        };
      }
      if (portHopping.trim()) {
        obj.port_hopping = portHopping.trim();
        const hopInt = Number(hopInterval);
        if (Number.isInteger(hopInt) && hopInt >= 5) {
          obj.hop_interval = hopInt;
        }
      }
    }

    const original = asRecord(safeJsonParse(inbound?.settings_json ?? "{}", {}));
    return mergeInboundFormSettings(original, obj);
  };

  const buildStructuredTransport = (): Record<string, unknown> => {
    return buildTransportObj({
      protocol,
      transportType,
      transportPath,
      transportHost,
      grpcServiceName,
    });
  };

  const computedSettingsJson = JSON.stringify(buildStructuredSettings(), null, 2);
  const computedTransportJson = JSON.stringify(buildStructuredTransport(), null, 2);
  const masqueradeSites = [
    { value: "", label: "不选择托管站点" },
    ...nginxConfigs.filter((site) => (
      site.machine_id === machineId && site.enabled && site.kind === "http_site" &&
      (site.template_id === "http_decoy" || site.template_id === "http_proxy_transport")
    )).map((site) => ({ value: site.id, label: `${site.name} (${site.domains.join(", ")})` })),
  ];

  const handleGenerateKeypair = async () => {
    const seq = ++keygenSeqRef.current;
    autoKeygenAttemptedRef.current = true;
    setGeneratingKey(true);
    try {
      const kp = await api.inbounds.generateRealityKeypair();
      if (keygenSeqRef.current !== seq) {
        return;
      }
      setPrivateKey(kp.private_key);
      setPublicKey(kp.public_key);
      setShortId(kp.short_id);
      setKeygenFailed(false);
      toast.success("已生成 X25519 Reality 密钥对与 Short ID");
    } catch (err) {
      if (keygenSeqRef.current === seq) {
        toast.error(err instanceof Error ? err.message : "生成 Reality 密钥对失败");
      }
    } finally {
      if (keygenSeqRef.current === seq) {
        setGeneratingKey(false);
      }
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!machineId) {
      showFieldError("inbound-machine", "请选择所属边缘服务器");
      return;
    }
    if (natBlocked) {
      toast.error("请先为该无公网主机配置经反向隧道的出站，或切换到公网入口创建入站");
      return;
    }
    if (!tag.trim()) {
      showFieldError("inbound-tag", "请输入入站名称");
      return;
    }
    const port = Number(listenPort);
    if (!Number.isInteger(port) || port <= 0 || port > 65535) {
      showFieldError("inbound-port", "监听端口必须为 1~65535 整数");
      return;
    }
    if (protocol === "hysteria2" && tlsMode !== "acme_cert") {
      toast.error("Hysteria2 协议必须使用 TLS 证书模式");
      return;
    }
    if (!useRawOverride && tlsMode === "reality") {
      if (!isEdit && !privateKey.trim()) {
        showFieldError("reality-priv", "新建 Reality 入站必须填写或生成 Private Key");
        return;
      }
      if (!privateKey.trim() && !privateKeyEnc) {
        showFieldError("reality-priv", "缺少 Reality Private Key，请点击生成密钥对");
        return;
      }
      if (!shortId.trim()) {
        showFieldError("reality-sid", "Reality 入站必须包含 Short ID");
        return;
      }
    }

    const shouldAttachRoute = !isEdit && !allowAdvancedNatLoopback && !isNATMachine;
    if (shouldAttachRoute && autoPublishNode && !routeServerAddr.trim()) {
      showFieldError("pub-route-addr", "入口地址不能为空；不想发布线路就关掉上面的开关");
      return;
    }

    if (useRawOverride && !isInboundJsonSyntaxValid(rawSettingsJson)) {
      showFieldError("raw-settings-json", "settings_json 不是合法的 JSON");
      return;
    }
    if (useRawOverride && !isInboundJsonSyntaxValid(rawTransportJson)) {
      showFieldError("raw-transport-json", "transport_json 不是合法的 JSON");
      return;
    }

    const finalSettings = useRawOverride
      ? rawSettingsJson.trim() || "{}"
      : JSON.stringify(buildStructuredSettings());
    const finalTransport = useRawOverride
      ? rawTransportJson.trim() || "{}"
      : JSON.stringify(buildStructuredTransport());

    const effectiveCertId =
      tlsMode === "acme_cert" && certificateId && certificateId !== NO_CERT_VALUE
        ? certificateId
        : null;

    setInvalidField(null);
    setSubmitting(true);
    try {
      const basePayload: InboundPayload = {
        machine_id: machineId,
        tag: tag.trim(),
        protocol,
        listen: listen.trim() || "0.0.0.0",
        listen_port: port,
        tls_mode: tlsMode,
        certificate_id: effectiveCertId,
        transport_json: finalTransport,
        settings_json: finalSettings,
        enabled,
      };

      if (inbound) {
        await api.inbounds.update(inbound.id, basePayload);
        toast.success(`入站 ${basePayload.tag} 已更新`);
      } else {
        const parsedPrio = Number(routePriority.trim() || "100");
        const effectivePrio =
          Number.isInteger(parsedPrio) && parsedPrio >= 0 ? parsedPrio : 100;
        const effectiveOutboundTag = routeOutboundTag.trim() || "direct";

        const createPayload: InboundPayload = shouldAttachRoute
          ? {
              ...basePayload,
              route_outbound_tag: effectiveOutboundTag,
              route_priority: effectivePrio,
            }
          : basePayload;

        const createdInbound = await api.inbounds.create(createPayload);
        if (
          autoPublishNode &&
          shouldAttachRoute &&
          routeServerAddr.trim()
        ) {
          try {
            const parsedRate = Number(routeRate);
            const effectiveRate =
              Number.isFinite(parsedRate) && parsedRate > 0 ? parsedRate : 1;
            const effectiveName = routeName.trim() || `${basePayload.tag}`;
            const cleanSni = serverName.trim();
            const routeSni =
              tlsMode === "none"
                ? ""
                : tlsMode === "acme_cert" &&
                    cleanSni.toLowerCase() === "www.microsoft.com"
                  ? ""
                  : cleanSni;
            const createdNode = await api.nodes.create({
              name: effectiveName,
              inbound_id: createdInbound.id,
              server_addr: routeServerAddr.trim(),
              server_port: port,
              sni: routeSni,
              host_header: transportHost.trim(),
              tls_enabled: tlsMode !== "none",
              rate: effectiveRate,
              sort_order: 0,
              visible: true,
            });
            for (const gid of selectedGroupIds) {
              const existingNodes = await api.groups.getNodes(gid);
              const nextIds = Array.from(
                new Set([...existingNodes.map((n) => n.id), createdNode.id]),
              );
              await api.groups.setNodes(gid, nextIds);
            }
            toast.success(
              `入站 ${basePayload.tag} 已创建，并发布订阅线路「${createdNode.name}」`,
            );
          } catch (pubErr) {
            toast.warning(
              `入站 ${basePayload.tag} 已创建，但自动发布订阅线路失败: ${pubErr instanceof Error ? pubErr.message : "未知错误"}`,
            );
          }
        } else {
          toast.success(
            `入站 ${basePayload.tag} 已创建${shouldAttachRoute ? `（出口：${effectiveOutboundTag}）` : ""}`,
          );
        }
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存入站失败");
    } finally {
      setSubmitting(false);
    }
  };

  const hasRealityKey = Boolean(privateKey.trim() || (isEdit && privateKeyEnc));

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="flex max-h-[calc(100dvh-2rem)] flex-col gap-0 p-0 sm:max-w-2xl">
          <DialogHeader className="shrink-0 px-4 pt-4 pb-3">
            <DialogTitle>{isEdit ? "编辑入站" : "新增入站"}</DialogTitle>
            <DialogDescription>
              配置边缘服务器上的 VLESS、Hysteria2 或 Trojan 代理入站，创建时可同步绑定路由出口与订阅线路。
            </DialogDescription>
          </DialogHeader>

          <form
            onSubmit={(e) => void handleSubmit(e)}
            onInvalidCapture={(e) => {
              const field = e.target as HTMLInputElement;
              markInvalid(field.id);
              if (!advancedOpen && inboundValidationSection(field.id) === "advanced") {
                e.preventDefault();
                revealAdvancedField(field.id);
              }
            }}
            className="flex min-h-0 flex-col [&_[aria-invalid=true]:focus-visible]:border-destructive [&_[aria-invalid=true]:focus-visible]:ring-destructive/20"
          >
            <div className="min-h-0 overflow-y-auto">
              <FieldGroup className="gap-4 px-4 pt-1 pb-4">
              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="inbound-machine">所属边缘服务器</FieldLabel>
                  <Select
                    items={machineItems}
                    value={machineId}
                    onValueChange={(v) => handleMachineSelect(v ?? "")}
                  >
                  <SelectTrigger id="inbound-machine" aria-invalid={isInvalid("inbound-machine")} className="w-full">
                      <SelectValue />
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

                {!natBlocked ? (
                  <Field>
                    <FieldLabel htmlFor="inbound-tag">入站名称</FieldLabel>
                    <Input
                      id="inbound-tag"
                      aria-invalid={isInvalid("inbound-tag")}
                      value={tag}
                      onChange={(e) => {
                        tagDirtyRef.current = true;
                        setTag(e.target.value);
                      }}
                      placeholder="例如: vless-reality-443"
                      required
                    />
                  </Field>
                ) : null}
              </div>

              {!isEdit && isNATMachine ? (
                natBoundItems.length === 0 ? (
                  <Alert variant="destructive">
                    <AlertTitle>该无公网主机尚未绑定反向隧道</AlertTitle>
                    <AlertDescription className="flex flex-col gap-2 text-xs">
                      <span>
                        无公网主机无法直接对客户端监听公网端口。请先在「出站」页为无公网主机配置一条反向隧道，再在对应的公网入口上创建入站。
                      </span>
                      <div>
                        <Button
                          variant="outline"
                          size="sm"
                          nativeButton={false}
                          onClick={() => onOpenChange(false)}
                          render={
                            <Link
                              to={`/outbounds?action=create&target=${encodeURIComponent(machineId)}`}
                            />
                          }
                        >
                          去配置无公网出站 →
                        </Button>
                      </div>
                    </AlertDescription>
                  </Alert>
                ) : (
                  <div className="flex flex-col gap-2">
                    <Alert>
                      <AlertTitle>已检测到该无公网主机已绑定公网入口</AlertTitle>
                      <AlertDescription className="flex flex-col gap-2 text-xs">
                        <span>
                          请在公网入口上创建客户端入站，并选择经反向隧道的出站。
                        </span>
                        <div className="flex flex-wrap gap-2">
                          {natBoundItems.map((item) => (
                            <Button
                              key={item.outbound.id}
                              type="button"
                              size="sm"
                              onClick={() => switchToBoundEntry(item)}
                            >
                              {`切换到入口「${item.entryMachine?.name ?? item.tunnel.entry_machine_id}」并绑定出站「${item.outbound.tag}」`}
                            </Button>
                          ))}
                        </div>
                      </AlertDescription>
                    </Alert>

                    <Collapsible
                      open={allowAdvancedNatLoopback}
                      onOpenChange={(next) => {
                        setAllowAdvancedNatLoopback(next);
                        if (next) {
                          setListen("127.0.0.1");
                          setAutoPublishNode(false);
                          setRouteServerAddr("");
                        }
                      }}
                    >
                      <CollapsibleTrigger
                        render={<Button type="button" variant="outline" size="xs" />}
                      >
                        <ChevronDownIcon data-icon="inline-start" />
                        高级：仍在本机创建隧道专用入站 (127.0.0.1)
                      </CollapsibleTrigger>
                      <CollapsibleContent className="mt-2 rounded-md border bg-muted/20 px-3 py-2 text-xs text-muted-foreground">
                        仅在需要手动绑定或替换隧道专用入站时使用；常规场景请直接点击上方按钮切换到公网入口。
                      </CollapsibleContent>
                    </Collapsible>
                  </div>
                )
              ) : null}

              {!natBlocked ? (
                <>
                  <div className="grid gap-4 sm:grid-cols-2">
                    <Field>
                      <FieldTitle id="inbound-protocol-label">协议类型</FieldTitle>
                      <ToggleGroup
                        aria-labelledby="inbound-protocol-label"
                        variant="outline"
                        spacing={2}
                        value={[protocol]}
                        onValueChange={(vals) => {
                          if (vals[0]) {
                            handleProtocolChange(vals[0] as InboundProtocol);
                          }
                        }}
                      >
                        <ToggleGroupItem value="vless">VLESS</ToggleGroupItem>
                        <ToggleGroupItem value="hysteria2">Hysteria2</ToggleGroupItem>
                        <ToggleGroupItem value="trojan">Trojan</ToggleGroupItem>
                      </ToggleGroup>
                    </Field>

                    <Field>
                      <FieldLabel htmlFor="inbound-port">监听端口</FieldLabel>
                      <Input
                        id="inbound-port"
                        aria-invalid={isInvalid("inbound-port")}
                        type="number"
                        min={1}
                        max={65535}
                        value={listenPort}
                        onChange={(e) => {
                          portDirtyRef.current = true;
                          setListenPort(e.target.value);
                        }}
                        required
                      />
                    </Field>
                  </div>

                  {protocol !== "hysteria2" ? (
                    <Field>
                      <FieldTitle id="inbound-tls-label">传输加密方式</FieldTitle>
                      <ToggleGroup
                        aria-labelledby="inbound-tls-label"
                        variant="outline"
                        spacing={2}
                        value={[tlsMode]}
                        onValueChange={(vals) => {
                          if (vals[0]) {
                            handleTlsModeChange(vals[0] as TLSMode);
                          }
                        }}
                      >
                        <ToggleGroupItem value="reality">
                          Reality 伪装
                        </ToggleGroupItem>
                        <ToggleGroupItem value="acme_cert">TLS 证书</ToggleGroupItem>
                        <ToggleGroupItem value="none">
                          无加密
                        </ToggleGroupItem>
                      </ToggleGroup>
                    </Field>
                  ) : null}

                  {tlsMode === "reality" ? (
                    <div className="flex flex-col gap-2">
                      <Field>
                        <FieldLabel htmlFor="reality-sni">伪装域名 (server_name)</FieldLabel>
                        <Input
                          id="reality-sni"
                          value={serverName}
                          onChange={(e) => {
                            sniDirtyRef.current = true;
                            setServerName(e.target.value);
                          }}
                          placeholder="www.microsoft.com"
                        />
                      </Field>
                        <div className="flex flex-wrap items-center gap-x-2 text-sm text-muted-foreground" aria-live="polite">
                        {generatingKey ? "正在生成密钥…" : hasRealityKey ? (
                          isEdit ? "密钥已设置" : "密钥已自动生成"
                        ) : (
                          <span className="text-destructive">还没有密钥，请在高级参数里生成</span>
                        )}
                        {!generatingKey ? (
                          <Button type="button" variant="link" className="h-auto p-0 text-sm underline underline-offset-4" onClick={() => revealAdvancedField("inbound-reality-key-group")}>
                            查看 / 重新生成
                          </Button>
                        ) : null}
                      </div>
                    </div>
                  ) : null}

                  {tlsMode === "acme_cert" ? (
                    <div className="flex flex-col gap-3">
                      <div className="grid gap-4 sm:grid-cols-2">
                        <Field>
                          <FieldLabel htmlFor="tls-cert-select">绑定已管理证书</FieldLabel>
                          <Select
                            items={certificateItems}
                            value={certificateId}
                            onValueChange={(v) => {
                              const nextVal = v || NO_CERT_VALUE;
                              setCertificateId(nextVal);
                              if (nextVal !== NO_CERT_VALUE) {
                                const picked = certificates.find((c) => c.id === nextVal);
                                const machHost =
                                  routeServerAddr.trim() ||
                                  machines.find((m) => m.id === machineId)?.public_ip?.trim() ||
                                  "";
                                const resolved = resolveCertSNI(picked?.domains ?? [], machHost);
                                const current = serverName.trim().toLowerCase();
                                const currentMatchesPicked =
                                  current !== "" &&
                                  current !== "www.microsoft.com" &&
                                  (picked?.domains ?? []).some((d) =>
                                    matchesDomainOrWildcard(current, d.trim().toLowerCase()),
                                  );
                                if (current === "www.microsoft.com") {
                                  setServerName(resolved);
                                  sniDirtyRef.current = false;
                                } else if (resolved && !currentMatchesPicked) {
                                  setServerName(resolved);
                                  sniDirtyRef.current = false;
                                }
                                if (
                                  resolved &&
                                  (transportType === "ws" || transportType === "grpc") &&
                                  !transportHost.trim()
                                ) {
                                  setTransportHost(resolved);
                                }
                              } else if (serverName.trim().toLowerCase() === "www.microsoft.com") {
                                setServerName("");
                                sniDirtyRef.current = false;
                              }
                            }}
                          >
                            <SelectTrigger id="tls-cert-select" className="w-full">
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

                        <Field>
                          <FieldLabel htmlFor="tls-sni">TLS SNI (可选)</FieldLabel>
                          <Input
                            id="tls-sni"
                            value={serverName}
                            onChange={(e) => {
                              sniDirtyRef.current = true;
                              setServerName(e.target.value);
                            }}
                            placeholder="sg.example.com"
                          />
                        </Field>
                      </div>
                      <div>
                        <FieldDescription>证书由中心自动下发到这台边缘服务器并续签。</FieldDescription>
                        {protocol === "hysteria2" ? (
                          <FieldDescription>Hysteria2 只能用 TLS 证书；不选证书时用边缘服务器自带的自签证书。</FieldDescription>
                        ) : null}
                      </div>

                      {!certificateId || certificateId === NO_CERT_VALUE ? (
                        <div className="grid gap-4 sm:grid-cols-2">
                          <Field>
                            <FieldLabel htmlFor="tls-cert-path">手动证书路径 (可选)</FieldLabel>
                            <Input
                              id="tls-cert-path"
                              value={certPath}
                              onChange={(e) => setCertPath(e.target.value)}
                              placeholder="/etc/panel/certs/default.crt"
                            />
                          </Field>
                          <Field>
                            <FieldLabel htmlFor="tls-key-path">手动私钥路径 (可选)</FieldLabel>
                            <Input
                              id="tls-key-path"
                              value={keyPath}
                              onChange={(e) => setKeyPath(e.target.value)}
                              placeholder="/etc/panel/certs/default.key"
                            />
                          </Field>
                        </div>
                      ) : null}
                    </div>
                  ) : null}

                  {protocol === "hysteria2" ? (
                    <div className="grid gap-4 sm:grid-cols-2">
                      <Field>
                        <FieldLabel htmlFor="hy2-masquerade">伪装站</FieldLabel>
                        <Select
                          items={masqueradeSites}
                          value={masqueradeSiteId}
                          onValueChange={(value) => setMasqueradeSiteId(value ?? "")}
                        >
                          <SelectTrigger id="hy2-masquerade" className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent alignItemWithTrigger={false}>
                            <SelectGroup>
                              {masqueradeSites.map((item) => (
                                <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>
                              ))}
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                        <FieldDescription>只显示同机启用的托管站点。HY2 证书须覆盖站点域名。</FieldDescription>
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="hy2-port-hopping">端口跳跃范围 (Port Hopping，可选)</FieldLabel>
                        <Input
                          id="hy2-port-hopping"
                          value={portHopping}
                          onChange={(e) => setPortHopping(e.target.value)}
                          placeholder="例如 20000-40000"
                        />
                        <FieldDescription>
                          边缘服务器将自动配置 nftables/iptables UDP 转发，并在客户端订阅中自动生效。
                        </FieldDescription>
                      </Field>
                      {portHopping.trim() ? (
                        <Field>
                          <FieldLabel htmlFor="hy2-hop-interval">跳跃间隔 (秒，可选)</FieldLabel>
                          <Input
                            id="hy2-hop-interval"
                            aria-invalid={isInvalid("hy2-hop-interval")}
                            type="number"
                            min={5}
                            value={hopInterval}
                            onChange={(e) => setHopInterval(e.target.value)}
                            placeholder="30"
                          />
                        </Field>
                      ) : null}
                    </div>
                  ) : null}

                  {!isEdit && !allowAdvancedNatLoopback && !isNATMachine ? (
                    <Field>
                      <FieldLabel htmlFor="inbound-route-outbound">出站（自动写入路由列表）</FieldLabel>
                      <div className="flex items-center gap-2">
                        <Select
                          items={outboundSelectItems}
                          value={routeOutboundTag}
                          onValueChange={(v) => setRouteOutboundTag(v || "direct")}
                        >
                          <SelectTrigger id="inbound-route-outbound" className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent alignItemWithTrigger={false}>
                            <SelectGroup>
                              {outboundSelectItems.map((item) => (
                                <SelectItem key={item.value} value={item.value}>
                                  {item.label}
                                </SelectItem>
                              ))}
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="shrink-0"
                          onClick={() => setOutboundDialogOpen(true)}
                        >
                          <PlusIcon data-icon="inline-start" />
                          新建出站
                        </Button>
                      </div>
                      <FieldDescription>
                        创建入站时自动生成「入站 → 出站」路由规则；选择经反向隧道的出站即可从无公网主机出去。
                      </FieldDescription>
                    </Field>
                  ) : null}

                  {!isEdit && !allowAdvancedNatLoopback && !isNATMachine ? (
                    <div className="flex flex-col gap-4 rounded-lg border bg-muted/20 p-4">
                      <Field orientation="horizontal">
                        <FieldContent>
                          <FieldLabel htmlFor="auto-publish-route">一键发布为客户端订阅线路</FieldLabel>
                          <FieldDescription>
                            创建入站后自动生成订阅线路并授权给所选用户组。
                          </FieldDescription>
                        </FieldContent>
                        <Switch
                          id="auto-publish-route"
                          checked={autoPublishNode}
                          onCheckedChange={(c) => {
                            if (invalidFieldId === "pub-route-addr" || invalidFieldId === "pub-route-rate") setInvalidField(null);
                            setAutoPublishNode(Boolean(c));
                          }}
                        />
                      </Field>

                      {autoPublishNode ? (
                        <div className="flex flex-col gap-3">
                          <div className="grid gap-4 sm:grid-cols-3">
                            <Field>
                              <FieldLabel htmlFor="pub-route-name">线路名称</FieldLabel>
                              <Input
                                id="pub-route-name"
                                value={routeName}
                                onChange={(e) => {
                                  nodeNameDirtyRef.current = true;
                                  setRouteName(e.target.value);
                                }}
                                placeholder="例如: edge-sg-VLESS"
                              />
                            </Field>
                            <Field>
                              <FieldLabel htmlFor="pub-route-addr">入口地址 / IP</FieldLabel>
                              <Input
                                id="pub-route-addr"
                                aria-invalid={isInvalid("pub-route-addr")}
                                value={routeServerAddr}
                                onChange={(e) => setRouteServerAddr(e.target.value)}
                                placeholder="公网入口 IP 或域名"
                              />
                            </Field>
                            <Field>
                              <FieldLabel htmlFor="pub-route-rate">流量倍率</FieldLabel>
                              <Input
                                id="pub-route-rate"
                                aria-invalid={isInvalid("pub-route-rate")}
                                type="number"
                                step="0.1"
                                min="0.1"
                                value={routeRate}
                                onChange={(e) => setRouteRate(e.target.value)}
                              />
                            </Field>
                          </div>

                          {groups.length > 0 ? (
                            <Field className="flex-row flex-wrap items-baseline gap-x-3 gap-y-2 [&>*]:w-auto">
                              <FieldLabel id="pub-route-groups-label" className="shrink-0">自动授权给用户组</FieldLabel>
                              <div role="group" aria-labelledby="pub-route-groups-label" className="flex min-w-0 flex-1 flex-wrap gap-3">
                                {groups.map((g) => {
                                  const checked = selectedGroupIds.includes(g.id);
                                  return (
                                    <label key={g.id} className="flex items-center gap-2 text-sm">
                                      <Checkbox
                                        checked={checked}
                                        onCheckedChange={(next) => {
                                          const isChecked = Boolean(next);
                                          setSelectedGroupIds((prev) => {
                                            const s = new Set(prev);
                                            if (isChecked) {
                                              s.add(g.id);
                                            } else {
                                              s.delete(g.id);
                                            }
                                            return Array.from(s);
                                          });
                                        }}
                                      />
                                      <span>{g.name}</span>
                                    </label>
                                  );
                                })}
                              </div>
                            </Field>
                          ) : null}
                        </div>
                      ) : null}
                    </div>
                  ) : null}

                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldLabel htmlFor="inbound-enabled">启用此入站</FieldLabel>
                      <FieldDescription>关闭后将从边缘服务器 sing-box 配置中移除。</FieldDescription>
                    </FieldContent>
                    <Switch
                      id="inbound-enabled"
                      checked={enabled}
                      onCheckedChange={(c) => setEnabled(Boolean(c))}
                    />
                  </Field>

                  <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
                    <CollapsibleTrigger render={<Button type="button" variant="outline" size="sm" />}>
                      <ChevronDownIcon data-icon="inline-start" />
                      {advancedSettingsCount ? `高级参数（已设置 ${advancedSettingsCount} 项）` : "高级参数"}
                    </CollapsibleTrigger>
                    <CollapsibleContent keepMounted className="mt-3 flex flex-col gap-4 rounded-lg border p-3">
                      <div className="flex flex-col gap-3">
                        <h3 className="text-xs font-medium">监听与路由</h3>
                        <div className="grid gap-4 sm:grid-cols-2">
                          <Field>
                            <FieldLabel htmlFor="inbound-listen">监听地址</FieldLabel>
                            <Input
                              id="inbound-listen"
                              value={listen}
                              onChange={(e) => setListen(e.target.value)}
                              placeholder="0.0.0.0"
                            />
                          </Field>
                          {!isEdit && !allowAdvancedNatLoopback && !isNATMachine ? (
                            <Field>
                              <FieldLabel htmlFor="inbound-route-priority">路由规则优先级</FieldLabel>
                              <Input
                                id="inbound-route-priority"
                                aria-invalid={isInvalid("inbound-route-priority")}
                                type="number"
                                min={0}
                                value={routePriority}
                                onChange={(e) => setRoutePriority(e.target.value)}
                                placeholder="100"
                              />
                            </Field>
                          ) : null}
                        </div>
                      </div>
                      {tlsMode === "reality" ? (
                        <div id="inbound-reality-key-group" tabIndex={-1} className="flex flex-col gap-3 border-t pt-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <h3 className="text-xs font-medium">Reality 密钥</h3>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={generatingKey}
                              onClick={() => void handleGenerateKeypair()}
                            >
                              {generatingKey ? (
                                <Spinner data-icon="inline-start" />
                              ) : privateKey ? (
                                <RefreshCwIcon data-icon="inline-start" />
                              ) : (
                                <KeyRoundIcon data-icon="inline-start" />
                              )}
                              {privateKey ? "重新生成" : "生成 Reality 密钥对"}
                            </Button>
                          </div>

                          {isEdit && privateKeyEnc && !privateKey ? (
                            <Alert>
                              <AlertTitle>已保留服务端加密私钥</AlertTitle>
                              <AlertDescription>
                                私钥已加密存储在中心节点中；仅在需要轮换密钥时点击「生成 Reality 密钥对」或输入新私钥。
                              </AlertDescription>
                            </Alert>
                          ) : null}

                          <Field>
                            <FieldLabel htmlFor="reality-hs-port">回源握手端口</FieldLabel>
                            <Input
                              id="reality-hs-port"
                              aria-invalid={isInvalid("reality-hs-port")}
                              type="number"
                              value={handshakePort}
                              onChange={(e) => setHandshakePort(e.target.value)}
                            />
                          </Field>
                          <Field>
                            <FieldLabel htmlFor="reality-priv">
                              Private Key {isEdit && privateKeyEnc ? "(留空保持不变)" : "(必填)"}
                            </FieldLabel>
                            <Input
                              id="reality-priv"
                              aria-invalid={isInvalid("reality-priv")}
                              value={privateKey}
                              onChange={(e) => setPrivateKey(e.target.value)}
                              placeholder={
                                isEdit && privateKeyEnc
                                  ? "已加密保存，无需重复填写"
                                  : "自动生成或粘贴 X25519 私钥"
                              }
                            />
                          </Field>

                          <div className="grid gap-4 sm:grid-cols-3">
                            <Field>
                              <FieldLabel htmlFor="reality-pub">Public Key (供订阅生成)</FieldLabel>
                              <Input
                                id="reality-pub"
                                value={publicKey}
                                onChange={(e) => setPublicKey(e.target.value)}
                                placeholder="X25519 公钥"
                              />
                            </Field>
                            <Field>
                              <FieldLabel htmlFor="reality-sid">Short ID</FieldLabel>
                              <InputGroup>
                                <InputGroupInput
                                  id="reality-sid"
                                  aria-invalid={isInvalid("reality-sid")}
                                  value={shortId}
                                  onChange={(e) => setShortId(e.target.value)}
                                  placeholder="8~16位十六进制"
                                />
                                <InputGroupAddon align="inline-end">
                                  <InputGroupButton
                                    onClick={() => void handleGenerateKeypair()}
                                    disabled={generatingKey}
                                  >
                                    轮换
                                  </InputGroupButton>
                                </InputGroupAddon>
                              </InputGroup>
                            </Field>
                            <Field>
                              <FieldLabel htmlFor="reality-fp">uTLS Fingerprint</FieldLabel>
                              <Input
                                id="reality-fp"
                                value={fingerprint}
                                onChange={(e) => setFingerprint(e.target.value)}
                                placeholder="chrome"
                              />
                            </Field>
                          </div>
                        </div>
                      ) : null}
                      {protocol === "hysteria2" ? (
                        <div className="flex flex-col gap-3 border-t pt-3">
                          <h3 className="text-xs font-medium">Hysteria2 限速与混淆</h3>
                          <Field orientation="horizontal">
                            <FieldContent>
                              <FieldLabel htmlFor="hy2-ignore-bw">忽略客户端带宽声明 (ignore_client_bandwidth)</FieldLabel>
                              <FieldDescription>
                                启用后服务端将以 BBR 自适应速率运行，不可同时设置上下行限速。
                              </FieldDescription>
                            </FieldContent>
                            <Switch
                              id="hy2-ignore-bw"
                              checked={ignoreBandwidth}
                              onCheckedChange={(c) => setIgnoreBandwidth(Boolean(c))}
                            />
                          </Field>

                          <div className="grid gap-4 sm:grid-cols-3">
                            <Field data-disabled={ignoreBandwidth ? true : undefined}>
                              <FieldLabel htmlFor="hy2-up">上行带宽 (Mbps)</FieldLabel>
                              <Input
                                id="hy2-up"
                                aria-invalid={isInvalid("hy2-up")}
                                type="number"
                                min={0}
                                disabled={ignoreBandwidth}
                                value={upMbps}
                                onChange={(e) => setUpMbps(e.target.value)}
                                placeholder="可选"
                              />
                            </Field>
                            <Field data-disabled={ignoreBandwidth ? true : undefined}>
                              <FieldLabel htmlFor="hy2-down">下行带宽 (Mbps)</FieldLabel>
                              <Input
                                id="hy2-down"
                                aria-invalid={isInvalid("hy2-down")}
                                type="number"
                                min={0}
                                disabled={ignoreBandwidth}
                                value={downMbps}
                                onChange={(e) => setDownMbps(e.target.value)}
                                placeholder="可选"
                              />
                            </Field>
                            <Field>
                              <FieldLabel htmlFor="hy2-obfs">Salamander 混淆密码</FieldLabel>
                              <Input
                                id="hy2-obfs"
                                value={salamanderPassword}
                                onChange={(e) => setSalamanderPassword(e.target.value)}
                                placeholder="留空不启用混淆"
                              />
                            </Field>
                          </div>
                          <p className="text-xs text-muted-foreground">
                            留空则回退 BBR；服务端上行 (up_mbps) 对应客户端下载速率，服务端下行 (down_mbps) 对应客户端上传速率。
                          </p>
                        </div>
                      ) : null}
                      {supportsStructuredTransport(protocol) ? (
                        <div className="flex flex-col gap-3 border-t pt-3">
                          <h3 className="text-xs font-medium">传输层</h3>
                          {protocol === "vless" ? (
                            <Field>
                              <FieldLabel htmlFor="vless-flow">VLESS Flow</FieldLabel>
                              <Input
                                id="vless-flow"
                                value={flow}
                                onChange={(e) => setFlow(e.target.value)}
                                placeholder={tlsMode === "reality" ? "xtls-rprx-vision" : "留空"}
                              />
                            </Field>
                          ) : null}
                          <div className="flex flex-col gap-3 rounded-md border p-3">
                              <div className="grid gap-4 sm:grid-cols-3">
                                <Field>
                                  <FieldLabel htmlFor="trojan-transport">传输方式</FieldLabel>
                                  <Select
                                    items={transportItems}
                                    value={transportType}
                                    onValueChange={(v) => setTransportType((v as TransportType) || "tcp")}
                                  >
                                    <SelectTrigger id="trojan-transport" className="w-full">
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent alignItemWithTrigger={false}>
                                      <SelectGroup>
                                        {transportItems.map((item) => (
                                          <SelectItem key={item.value} value={item.value}>
                                            {item.label}
                                          </SelectItem>
                                        ))}
                                      </SelectGroup>
                                    </SelectContent>
                                  </Select>
                                </Field>

                                {transportType === "ws" ||
                                transportType === "httpupgrade" ||
                                transportType === "http" ? (
                                  <>
                                    <Field>
                                      <FieldLabel htmlFor="transport-path">路径 (Path)</FieldLabel>
                                      <Input
                                        id="transport-path"
                                        value={transportPath}
                                        onChange={(e) => setTransportPath(e.target.value)}
                                        placeholder="/ws"
                                      />
                                    </Field>
                                    <Field>
                                      <FieldLabel htmlFor="transport-host">Host (可选)</FieldLabel>
                                      <Input
                                        id="transport-host"
                                        value={transportHost}
                                        onChange={(e) => setTransportHost(e.target.value)}
                                        placeholder="cdn.example.com"
                                      />
                                    </Field>
                                  </>
                                ) : null}

                                {transportType === "grpc" ? (
                                  <Field>
                                    <FieldLabel htmlFor="transport-grpc">gRPC Service Name</FieldLabel>
                                    <Input
                                      id="transport-grpc"
                                      value={grpcServiceName}
                                      onChange={(e) => setGrpcServiceName(e.target.value)}
                                      placeholder="grpc"
                                    />
                                  </Field>
                                ) : null}
                              </div>
                            </div>
                        </div>
                      ) : null}
                    </CollapsibleContent>
                  </Collapsible>
                  <Collapsible open={rawOpen} onOpenChange={setRawOpen}>
                    <CollapsibleTrigger render={<Button type="button" variant="outline" size="sm" />}>
                      <ChevronDownIcon data-icon="inline-start" />
                      {useRawOverride ? "原始 JSON（已手动覆盖）" : "原始 JSON"}
                    </CollapsibleTrigger>
                    <CollapsibleContent className="mt-3 flex flex-col gap-4 rounded-lg border p-3">
                      <Field orientation="horizontal">
                        <FieldContent>
                          <FieldLabel htmlFor="inbound-raw-override">手动覆盖 JSON 字符串</FieldLabel>
                          <FieldDescription>
                            默认根据上方表单自动生成；开启后将直接提交下方 JSON。
                          </FieldDescription>
                        </FieldContent>
                        <Switch
                          id="inbound-raw-override"
                          checked={useRawOverride}
                          onCheckedChange={(checked) => {
                            const next = Boolean(checked);
                            if (invalidFieldId && inboundValidationSection(invalidFieldId) === "raw") {
                              setInvalidField(null);
                            }
                            if (next && !useRawOverride) {
                              setRawSettingsJson(computedSettingsJson);
                              setRawTransportJson(computedTransportJson);
                            }
                            setUseRawOverride(next);
                          }}
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="raw-settings-json">settings_json</FieldLabel>
                        <Textarea
                          id="raw-settings-json"
                          aria-invalid={useRawOverride ? isInvalid("raw-settings-json") : undefined}
                          className="font-mono text-xs"
                          rows={5}
                          readOnly={!useRawOverride}
                          value={useRawOverride ? rawSettingsJson : computedSettingsJson}
                          onChange={(e) => setRawSettingsJson(e.target.value)}
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="raw-transport-json">transport_json</FieldLabel>
                        <Textarea
                          id="raw-transport-json"
                          aria-invalid={useRawOverride ? isInvalid("raw-transport-json") : undefined}
                          className="font-mono text-xs"
                          rows={3}
                          readOnly={!useRawOverride}
                          value={useRawOverride ? rawTransportJson : computedTransportJson}
                          onChange={(e) => setRawTransportJson(e.target.value)}
                        />
                      </Field>
                    </CollapsibleContent>
                  </Collapsible>
                </>
              ) : null}
              </FieldGroup>
            </div>

            <DialogFooter className="mx-0 mb-0 shrink-0 py-3">
              <Button
                type="button"
                variant="outline"
                disabled={submitting}
                onClick={() => onOpenChange(false)}
              >
                取消
              </Button>
              <Button type="submit" disabled={submitting || natBlocked}>
                {submitting ? <Spinner data-icon="inline-start" /> : null}
                {isEdit ? "保存入站" : "创建入站"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <OutboundDialog
        open={outboundDialogOpen}
        onOpenChange={setOutboundDialogOpen}
        machines={machines}
        outbounds={outbounds}
        reverseTunnels={reverseTunnels}
        inbounds={inbounds}
        nginxConfigs={nginxConfigs}
        certificates={certificates}
        defaultMachineId={machineId || undefined}
        onSaved={async (created) => {
          await onRefreshData?.();
          if (created?.tag) {
            setRouteOutboundTag(created.tag);
          }
        }}
      />
    </>
  );
}
