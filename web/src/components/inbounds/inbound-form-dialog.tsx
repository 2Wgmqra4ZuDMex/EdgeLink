import { useEffect, useMemo, useState, type FormEvent } from "react";
import { ChevronDownIcon, KeyRoundIcon } from "lucide-react";
import { toast } from "sonner";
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
import {
  buildStructuredTransport as buildTransportObj,
  supportsStructuredTransport,
} from "@/lib/inbound-transport";
import { resolveInboundDefaultsForMachine } from "@/lib/phase2-helpers";
import type {
  CertificateView,
  Inbound,
  InboundProtocol,
  Machine,
  TLSMode,
  TransportType,
  UserGroup,
} from "@/types/api";

interface InboundFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  inbound: Inbound | null;
  machines: Machine[];
  certificates?: CertificateView[];
  groups?: UserGroup[];
  defaultMachineId?: string;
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

export function InboundFormDialog({
  open,
  onOpenChange,
  inbound,
  machines,
  certificates = [],
  groups = [],
  defaultMachineId,
  onSaved,
}: InboundFormDialogProps) {
  const isEdit = inbound !== null;

  const [machineId, setMachineId] = useState("");
  const [tag, setTag] = useState("");
  const [protocol, setProtocol] = useState<InboundProtocol>("vless");
  const [listen, setListen] = useState("0.0.0.0");
  const [listenPort, setListenPort] = useState("443");
  const [tlsMode, setTlsMode] = useState<TLSMode>("reality");
  const [certificateId, setCertificateId] = useState("");
  const [enabled, setEnabled] = useState(true);

  // Reality settings
  const [flow, setFlow] = useState("xtls-rprx-vision");
  const [serverName, setServerName] = useState("www.microsoft.com");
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
  const [portHopping, setPortHopping] = useState("");
  const [hopInterval, setHopInterval] = useState("30");

  // One-click publish direct subscription route (create mode)
  const [autoPublishNode, setAutoPublishNode] = useState(true);
  const [routeName, setRouteName] = useState("");
  const [routeServerAddr, setRouteServerAddr] = useState("");
  const [routeRate, setRouteRate] = useState("1");
  const [selectedGroupIds, setSelectedGroupIds] = useState<string[]>([]);

  // Trojan transport settings
  const [transportType, setTransportType] = useState<TransportType>("tcp");
  const [transportPath, setTransportPath] = useState("/ws");
  const [transportHost, setTransportHost] = useState("");
  const [grpcServiceName, setGrpcServiceName] = useState("grpc");

  // Optional advanced JSON override
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [useRawOverride, setUseRawOverride] = useState(false);
  const [rawSettingsJson, setRawSettingsJson] = useState("{}");
  const [rawTransportJson, setRawTransportJson] = useState("{}");

  const [generatingKey, setGeneratingKey] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const machineItems = useMemo(
    () => [
      { label: "请选择边缘节点", value: "" },
      ...machines.map((m) => ({
        label: `${m.name}${m.region ? ` (${m.region})` : ""}`,
        value: m.id,
      })),
    ],
    [machines],
  );

  const certificateItems = useMemo(
    () => [
      { label: "手动路径 / 边缘默认测试证书", value: "" },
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

  useEffect(() => {
    if (!open) {
      return;
    }
    setAdvancedOpen(false);
    setUseRawOverride(false);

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
      setCertificateId(inbound.certificate_id ?? "");
      setEnabled(inbound.enabled);

      setFlow(
        typeof s.flow === "string"
          ? s.flow
          : inbound.tls_mode === "reality"
            ? "xtls-rprx-vision"
            : "",
      );
      setServerName(
        firstNonEmptyString(
          reality.server_name,
          s.server_name,
          reality.handshake_server,
          s.handshake_server,
          realityHandshake.server,
          topHandshake.server,
        ) || (inbound.tls_mode === "reality" ? "www.microsoft.com" : ""),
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
        obfs.type === "salamander" && typeof obfs.password === "string" ? obfs.password : "",
      );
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
    } else {
      const initMachId = defaultMachineId || machines[0]?.id || "";
      const initMach = machines.find((m) => m.id === initMachId);
      const natDefaults = resolveInboundDefaultsForMachine(initMach, "vless");
      setMachineId(initMachId);
      setTag(initMach?.network_mode === "nat_reverse" ? "vless-nat-10443" : "vless-reality-443");
      setProtocol("vless");
      setListen(natDefaults.listen);
      setListenPort(initMach?.network_mode === "nat_reverse" ? "10443" : "443");
      setTlsMode(natDefaults.tlsMode);
      setCertificateId("");
      setEnabled(true);

      setFlow(initMach?.network_mode === "nat_reverse" ? "" : "xtls-rprx-vision");
      setServerName("www.microsoft.com");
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
      setPortHopping("");
      setHopInterval("30");

      setAutoPublishNode(natDefaults.autoPublishNode);
      setRouteName(initMach ? `${initMach.name}-vless` : "");
      setRouteServerAddr(natDefaults.routeServerAddr);
      setRouteRate("1");
      setSelectedGroupIds(groups.length > 0 ? [groups[0].id] : []);

      setTransportType("tcp");
      setTransportPath("/ws");
      setTransportHost("");
      setGrpcServiceName("grpc");

      setRawSettingsJson("{}");
      setRawTransportJson("{}");
    }
  }, [open, inbound, machines, groups, defaultMachineId]);

  const selectedMachine = useMemo(
    () => machines.find((item) => item.id === machineId) ?? null,
    [machines, machineId],
  );
  const isNATMachine = selectedMachine?.network_mode === "nat_reverse";

  const handleMachineSelect = (nextMachId: string) => {
    setMachineId(nextMachId);
    if (!isEdit) {
      const m = machines.find((item) => item.id === nextMachId) ?? null;
      const defaults = resolveInboundDefaultsForMachine(m, protocol);
      setListen(defaults.listen);
      setTlsMode(defaults.tlsMode);
      setAutoPublishNode(defaults.autoPublishNode);
      setRouteServerAddr(defaults.routeServerAddr);
      if (m) {
        setRouteName(`${m.name}-${protocol}`);
        if (m.network_mode === "nat_reverse") {
          setFlow("");
          if (protocol === "vless" && (tag === "vless-reality-443" || tag.startsWith("vless-"))) {
            setTag("vless-nat-10443");
            setListenPort("10443");
          }
        } else if (protocol === "vless" && tag === "vless-nat-10443") {
          setTag("vless-reality-443");
          setListenPort("443");
          setFlow("xtls-rprx-vision");
        }
      }
    }
  };

  const handleProtocolChange = (nextProto: InboundProtocol) => {
    setProtocol(nextProto);
    const m = machines.find((item) => item.id === machineId) ?? null;
    if (!isEdit && m) {
      setRouteName(`${m.name}-${nextProto}`);
    }
    const defaults = !isEdit
      ? resolveInboundDefaultsForMachine(m, nextProto)
      : null;

    if (nextProto === "hysteria2") {
      setTlsMode("acme_cert");
      if (!isEdit && (tag.startsWith("vless-") || tag.startsWith("trojan-"))) {
        setTag(m?.network_mode === "nat_reverse" ? "hy2-nat-8443" : "hy2-8443");
        setListenPort("8443");
      }
    } else if (nextProto === "vless") {
      if (defaults) {
        setTlsMode(defaults.tlsMode);
        setFlow(m?.network_mode === "nat_reverse" ? "" : "xtls-rprx-vision");
      } else if (tlsMode !== "reality") {
        setTlsMode("reality");
      }
      if (!isEdit && (tag.startsWith("hy2-") || tag.startsWith("trojan-"))) {
        setTag(m?.network_mode === "nat_reverse" ? "vless-nat-10443" : "vless-reality-443");
        setListenPort(m?.network_mode === "nat_reverse" ? "10443" : "443");
      }
    } else if (nextProto === "trojan") {
      if (defaults) {
        setTlsMode(defaults.tlsMode);
      } else if (tlsMode === "reality") {
        setTlsMode("acme_cert");
      }
      if (!isEdit && (tag.startsWith("vless-") || tag.startsWith("hy2-"))) {
        setTag(m?.network_mode === "nat_reverse" ? "trojan-nat-10443" : "trojan-443");
        setListenPort(m?.network_mode === "nat_reverse" ? "10443" : "443");
      }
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
      if (serverName.trim()) {
        obj.server_name = serverName.trim();
      }
      if (!certificateId) {
        if (certPath.trim()) {
          obj.certificate_path = certPath.trim();
        }
        if (keyPath.trim()) {
          obj.key_path = keyPath.trim();
        }
      }
    }

    if (protocol === "hysteria2") {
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

    return obj;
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

  const handleGenerateKeypair = async () => {
    setGeneratingKey(true);
    try {
      const kp = await api.inbounds.generateRealityKeypair();
      setPrivateKey(kp.private_key);
      setPublicKey(kp.public_key);
      setShortId(kp.short_id);
      toast.success("已生成 X25519 Reality 密钥对与 Short ID");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "生成 Reality 密钥对失败");
    } finally {
      setGeneratingKey(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!machineId) {
      toast.error("请选择所属边缘节点");
      return;
    }
    if (!tag.trim()) {
      toast.error("请输入入站 Tag");
      return;
    }
    const port = Number(listenPort);
    if (!Number.isInteger(port) || port <= 0 || port > 65535) {
      toast.error("监听端口必须为 1~65535 整数");
      return;
    }
    if (protocol === "hysteria2" && tlsMode !== "acme_cert") {
      toast.error("Hysteria2 协议必须使用 acme_cert TLS 模式");
      return;
    }
    if (!useRawOverride && tlsMode === "reality") {
      if (!isEdit && !privateKey.trim()) {
        toast.error("新建 Reality 入站必须填写或生成 Private Key");
        return;
      }
      if (!privateKey.trim() && !privateKeyEnc) {
        toast.error("缺少 Reality Private Key，请点击生成密钥对");
        return;
      }
      if (!shortId.trim()) {
        toast.error("Reality 入站必须包含 Short ID");
        return;
      }
    }

    const finalSettings = useRawOverride
      ? rawSettingsJson.trim() || "{}"
      : JSON.stringify(buildStructuredSettings());
    const finalTransport = useRawOverride
      ? rawTransportJson.trim() || "{}"
      : JSON.stringify(buildStructuredTransport());

    setSubmitting(true);
    try {
      const payload = {
        machine_id: machineId,
        tag: tag.trim(),
        protocol,
        listen: listen.trim() || "0.0.0.0",
        listen_port: port,
        tls_mode: tlsMode,
        certificate_id: tlsMode === "acme_cert" ? certificateId || null : null,
        transport_json: finalTransport,
        settings_json: finalSettings,
        enabled,
      };
      if (inbound) {
        await api.inbounds.update(inbound.id, payload);
        toast.success(`入站 ${payload.tag} 已更新`);
      } else {
        const createdInbound = await api.inbounds.create(payload);
        if (autoPublishNode && routeServerAddr.trim()) {
          try {
            const parsedRate = Number(routeRate);
            const effectiveRate = Number.isFinite(parsedRate) && parsedRate > 0 ? parsedRate : 1;
            const effectiveName = routeName.trim() || `${payload.tag}`;
            const routeSni =
              tlsMode === "none"
                ? ""
                : serverName.trim();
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
              const nextIds = Array.from(new Set([...existingNodes.map((n) => n.id), createdNode.id]));
              await api.groups.setNodes(gid, nextIds);
            }
            toast.success(`入站 ${payload.tag} 已创建并发布直连订阅线路「${createdNode.name}」`);
          } catch (pubErr) {
            toast.warning(
              `入站 ${payload.tag} 已创建，但自动发布订阅线路失败: ${pubErr instanceof Error ? pubErr.message : "未知错误"}`,
            );
          }
        } else {
          toast.success(`入站 ${payload.tag} 已创建`);
        }
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存入站配置失败");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑入站配置" : "新增入站配置"}</DialogTitle>
          <DialogDescription>
            支持 Phase 1 核心三件套 (VLESS-Reality、Hysteria2、Trojan)，保存后将自动推送边缘节点编译重载。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="inbound-machine">所属边缘节点</FieldLabel>
                <Select
                  items={machineItems}
                  value={machineId}
                  onValueChange={(v) => handleMachineSelect(v ?? "")}
                >
                  <SelectTrigger id="inbound-machine" className="w-full">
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

              <Field>
                <FieldLabel htmlFor="inbound-tag">入站标识 (Tag)</FieldLabel>
                <Input
                  id="inbound-tag"
                  value={tag}
                  onChange={(e) => setTag(e.target.value)}
                  placeholder="例如: vless-reality-443"
                  required
                />
              </Field>
            </div>

            {isNATMachine && !isEdit ? (
              <Alert>
                <AlertTitle>已应用 NAT 反向中转推荐默认值</AlertTitle>
                <AlertDescription className="text-xs">
                  当前服务器为「NAT 反向中转」模式，已自动将监听地址设为本机回环 <code className="font-mono">127.0.0.1</code>、关闭直连订阅自动发布，并将 VLESS / Trojan 内层设为「无 TLS（隧道内网推荐）」以减少冗余握手；Hysteria2 会自动使用节点内置自签证书供隧道内部加密对接。
                </AlertDescription>
              </Alert>
            ) : null}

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
              <Field>
                <FieldLabel htmlFor="inbound-port">监听端口</FieldLabel>
                <Input
                  id="inbound-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={listenPort}
                  onChange={(e) => setListenPort(e.target.value)}
                  required
                />
              </Field>
            </div>

            <Field>
              <FieldTitle id="inbound-tls-label">传输加密方式</FieldTitle>
              <ToggleGroup
                aria-labelledby="inbound-tls-label"
                variant="outline"
                spacing={2}
                value={[tlsMode]}
                onValueChange={(vals) => {
                  if (vals[0] && protocol !== "hysteria2") {
                    setTlsMode(vals[0] as TLSMode);
                  }
                }}
              >
                <ToggleGroupItem value="reality" disabled={protocol === "hysteria2"}>
                  Reality 伪装
                </ToggleGroupItem>
                <ToggleGroupItem value="acme_cert">TLS 证书</ToggleGroupItem>
                <ToggleGroupItem value="none" disabled={protocol === "hysteria2"}>
                  无 TLS（隧道内网推荐）
                </ToggleGroupItem>
              </ToggleGroup>
              {protocol === "hysteria2" ? (
                <FieldDescription>
                  Hysteria2 基于 QUIC 协议必须启用 TLS 证书（若留空不选证书，边缘节点将自动使用默认自签证书，中转链路会自动安全适配）。
                </FieldDescription>
              ) : null}
            </Field>

            {tlsMode === "reality" ? (
              <div className="flex flex-col gap-4 rounded-lg border p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-medium">Reality 密钥与伪装参数</span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={generatingKey}
                    onClick={() => void handleGenerateKeypair()}
                  >
                    {generatingKey ? (
                      <Spinner data-icon="inline-start" />
                    ) : (
                      <KeyRoundIcon data-icon="inline-start" />
                    )}
                    生成 Reality 密钥对
                  </Button>
                </div>

                {isEdit && privateKeyEnc && !privateKey ? (
                  <Alert>
                    <AlertTitle>已保留服务端加密私钥</AlertTitle>
                    <AlertDescription>
                      私钥已加密存储在中心节点中；仅在需要轮换密钥时点击“生成 Reality 密钥对”或输入新私钥。
                    </AlertDescription>
                  </Alert>
                ) : null}

                <div className="grid gap-4 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="reality-sni">伪装域名 (server_name)</FieldLabel>
                    <Input
                      id="reality-sni"
                      value={serverName}
                      onChange={(e) => setServerName(e.target.value)}
                      placeholder="www.microsoft.com"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="reality-hs-port">回源握手端口</FieldLabel>
                    <Input
                      id="reality-hs-port"
                      type="number"
                      value={handshakePort}
                      onChange={(e) => setHandshakePort(e.target.value)}
                    />
                  </Field>
                </div>

                <Field>
                  <FieldLabel htmlFor="reality-priv">
                    Private Key {isEdit && privateKeyEnc ? "(留空保持不变)" : "(必填)"}
                  </FieldLabel>
                  <Input
                    id="reality-priv"
                    value={privateKey}
                    onChange={(e) => setPrivateKey(e.target.value)}
                    placeholder={isEdit && privateKeyEnc ? "已加密保存，无需重复填写" : "点击上方生成或粘贴 X25519 私钥"}
                  />
                </Field>

                <div className="grid gap-4 sm:grid-cols-2">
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
                </div>

                <div className="grid gap-4 sm:grid-cols-2">
                  {protocol === "vless" ? (
                    <Field>
                      <FieldLabel htmlFor="vless-flow">Flow</FieldLabel>
                      <Input
                        id="vless-flow"
                        value={flow}
                        onChange={(e) => setFlow(e.target.value)}
                        placeholder="xtls-rprx-vision"
                      />
                    </Field>
                  ) : null}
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

            {tlsMode === "acme_cert" ? (
              <div className="flex flex-col gap-4 rounded-lg border p-4">
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="tls-cert-select">绑定已管理证书</FieldLabel>
                    <Select
                      items={certificateItems}
                      value={certificateId}
                      onValueChange={(v) => {
                        const nextId = v ?? "";
                        setCertificateId(nextId);
                        if (nextId) {
                          const picked = certificates.find((c) => c.id === nextId);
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
                          if (resolved && !currentMatchesPicked) {
                            setServerName(resolved);
                          }
                          if (
                            resolved &&
                            (transportType === "ws" || transportType === "grpc") &&
                            !transportHost.trim()
                          ) {
                            setTransportHost(resolved);
                          }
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
                    <FieldDescription>
                      选择证书后中心节点将自动加密下发到该边缘服务器，到期自动续签同步。
                    </FieldDescription>
                  </Field>

                  <Field>
                    <FieldLabel htmlFor="tls-sni">TLS SNI (可选)</FieldLabel>
                    <Input
                      id="tls-sni"
                      value={serverName}
                      onChange={(e) => setServerName(e.target.value)}
                      placeholder="sg.example.com"
                    />
                  </Field>
                </div>

                {!certificateId ? (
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
              <div className="flex flex-col gap-4 rounded-lg border p-4">
                <span className="text-sm font-medium">Hysteria2 端口跳跃、拥塞控制与混淆</span>
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="hy2-port-hopping">端口跳跃范围 (Port Hopping，可选)</FieldLabel>
                    <Input
                      id="hy2-port-hopping"
                      value={portHopping}
                      onChange={(e) => setPortHopping(e.target.value)}
                      placeholder="例如: 20000-40000 或 20000-30000,40000-50000"
                    />
                    <FieldDescription>
                      边缘节点将自动配置 nftables/iptables UDP 转发，并在 Clash/sing-box/URI 订阅中自动生效。
                    </FieldDescription>
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="hy2-hop-interval">跳跃间隔 (秒，可选)</FieldLabel>
                    <Input
                      id="hy2-hop-interval"
                      type="number"
                      min={5}
                      value={hopInterval}
                      onChange={(e) => setHopInterval(e.target.value)}
                      placeholder="30"
                    />
                  </Field>
                </div>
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
              </div>
            ) : null}

            {supportsStructuredTransport(protocol) ? (
              <div className="flex flex-col gap-4 rounded-lg border p-4">
                <span className="text-sm font-medium">
                  {protocol === "vless" ? "VLESS" : "Trojan"} 传输层 (Transport)
                </span>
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

                  {transportType === "ws" || transportType === "httpupgrade" || transportType === "http" ? (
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
            ) : null}

            {!isEdit ? (
              <div className="flex flex-col gap-4 rounded-lg border bg-muted/20 p-4">
                <Field orientation="horizontal">
                  <FieldContent>
                    <FieldLabel htmlFor="auto-publish-route">一键发布为直连订阅线路</FieldLabel>
                    <FieldDescription>
                      创建入站后自动生成面向客户端的直连线路，并立即授权给所选用户组。
                    </FieldDescription>
                  </FieldContent>
                  <Switch
                    id="auto-publish-route"
                    checked={autoPublishNode}
                    onCheckedChange={(c) => setAutoPublishNode(Boolean(c))}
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
                          onChange={(e) => setRouteName(e.target.value)}
                          placeholder="例如: edge-sg-vless"
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="pub-route-addr">入口地址 / IP</FieldLabel>
                        <Input
                          id="pub-route-addr"
                          value={routeServerAddr}
                          onChange={(e) => setRouteServerAddr(e.target.value)}
                          placeholder="NAT 节点可留空，稍后添加中转线路"
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="pub-route-rate">流量倍率</FieldLabel>
                        <Input
                          id="pub-route-rate"
                          type="number"
                          step="0.1"
                          min="0.1"
                          value={routeRate}
                          onChange={(e) => setRouteRate(e.target.value)}
                        />
                      </Field>
                    </div>

                    {groups.length > 0 ? (
                      <Field>
                        <FieldLabel>自动授权给用户组</FieldLabel>
                        <div className="flex flex-wrap gap-3 pt-1">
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
                <FieldDescription>关闭后将从边缘节点 sing-box 配置中移除。</FieldDescription>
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
                高级 JSON 预览与覆盖
              </CollapsibleTrigger>
              <CollapsibleContent className="mt-3 flex flex-col gap-3 rounded-lg border p-3">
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
                    className="font-mono text-xs"
                    rows={3}
                    readOnly={!useRawOverride}
                    value={useRawOverride ? rawTransportJson : computedTransportJson}
                    onChange={(e) => setRawTransportJson(e.target.value)}
                  />
                </Field>
              </CollapsibleContent>
            </Collapsible>
          </FieldGroup>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={submitting}
              onClick={() => onOpenChange(false)}
            >
              取消
            </Button>
            <Button type="submit" disabled={submitting}>
              {submitting ? <Spinner data-icon="inline-start" /> : null}
              {isEdit ? "保存入站" : "创建入站"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
