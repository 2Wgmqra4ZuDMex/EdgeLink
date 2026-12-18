import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  ArrowRightIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  EyeIcon,
  GitForkIcon,
  GlobeIcon,
  NetworkIcon,
  RadioIcon,
  RefreshCwIcon,
  RocketIcon,
  ServerIcon,
  ShieldCheckIcon,
  TerminalIcon,
  WandSparklesIcon,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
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
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { CopyButton } from "@/components/shared/copy-button";
import { buildInstallAgentCommand } from "@/lib/admin-path";
import { api, ApiError } from "@/lib/api-client";
import {
  buildReverseTunnelDefaults,
  buildWizardRequestPayload,
  createDefaultWizardDraft,
  resolveWizardDraftCertDomains,
  validateWizardDomainAgainstCert,
  validateWizardStep,
  type WizardCertMode,
  type WizardDraftState,
  type WizardMachineMode,
  type WizardStepNumber,
} from "@/lib/phase2-helpers";
import type {
  ACMEProviderType,
  AccessCredentialView,
  CertificateView,
  DNSMode,
  Inbound,
  Machine,
  ReverseTunnel,
  TLSMode,
  TunnelTransport,
  UserGroup,
  WizardEntryForwardMode,
  WizardPreviewResponse,
  WizardProvisionResponse,
  WizardTemplate,
} from "@/types/api";

interface WizardStepMeta {
  step: WizardStepNumber;
  title: string;
  subtitle: string;
}

const WIZARD_STEPS: WizardStepMeta[] = [
  { step: 1, title: "模板选择", subtitle: "选择公网或 NAT 架构" },
  { step: 2, title: "机器与网络", subtitle: "边缘服务器与 DNS / 隧道" },
  { step: 3, title: "域名证书与协议", subtitle: "DNS、证书、入站与用户组" },
  { step: 4, title: "预览确认与一键下发", subtitle: "Dry-Run 编译校验与部署" },
];

interface TemplateOption {
  id: WizardTemplate;
  title: string;
  badge: string;
  description: string;
  highlights: string[];
}

const TEMPLATE_OPTIONS: TemplateOption[] = [
  {
    id: "public_nginx_stream_sni",
    title: "公网 Nginx + SNI 共存",
    badge: "443 共存",
    description:
      "公网边缘服务器由 Nginx 统一监听 443，按 SNI 分流伪装站点、VLESS-WS 与 VLESS-Reality，可选开启 Hysteria2。",
    highlights: [
      "自动生成 http_site 与 stream_sni_router",
      "支持 TLS 证书绑定或 DNS-01 自动签发",
      "适合拥有域名与独立公网 IP 的主力边缘服务器",
    ],
  },
  {
    id: "public_singbox_direct",
    title: "公网 sing-box 直连",
    badge: "纯代理",
    description:
      "不部署 Nginx，由 sing-box 直接接管 443 等公网端口，主推 VLESS-Reality 零证书极速上线，可选 Hysteria2 / VLESS-WS。",
    highlights: [
      "零 Nginx 配置，单进程低开销",
      "VLESS-Reality 无需购买域名或证书",
      "可按需组合 Hysteria2 UDP 加速",
    ],
  },
  {
    id: "nat_reverse_landing",
    title: "无公网主机反向隧道",
    badge: "P2P 反向隧道",
    description:
      "针对家庭宽带或无公网 IP 边缘服务器，通过 WireGuard 或 WSS+Yamux 直连公网入口，流量不经中心节点中转。",
    highlights: [
      "隧道专用入站仅监听 127.0.0.1",
      "支持入口 443 SNI 分流、直转端口或出站路由",
      "自动防端口与隧道端点冲突",
    ],
  },
];

const DNS_RECORD_PROVIDERS = new Set(["cloudflare", "alidns", "dnspod"]);

function isMachineCompatibleWithTemplate(
  machine: Machine,
  template: WizardTemplate,
): boolean {
  if (template === "public_nginx_stream_sni") {
    return (
      machine.network_mode === "public" &&
      machine.edge_443_mode === "nginx_stream_sni"
    );
  }
  if (template === "public_singbox_direct") {
    return (
      machine.network_mode === "public" &&
      machine.edge_443_mode === "singbox_direct"
    );
  }
  return machine.network_mode === "nat_reverse";
}

function getStepBadgeInfo(
  stepNum: WizardStepNumber,
  currentStep: WizardStepNumber,
  draft: WizardDraftState,
  certs: CertificateView[],
  machines: Machine[],
  provisioned: boolean,
): { label: string; variant: "default" | "secondary" | "destructive" | "outline" } {
  if (provisioned) {
    return { label: "已完成", variant: "default" };
  }
  if (stepNum === currentStep) {
    return { label: "当前步骤", variant: "default" };
  }
  if (stepNum < currentStep) {
    const errs = validateWizardStep(stepNum, draft, certs, machines);
    if (errs.length > 0) {
      return { label: "待修正", variant: "destructive" };
    }
    return { label: "已校验", variant: "secondary" };
  }
  return { label: "待配置", variant: "outline" };
}

export function WizardPage() {
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [machines, setMachines] = useState<Machine[]>([]);
  const [certs, setCerts] = useState<CertificateView[]>([]);
  const [credentials, setCredentials] = useState<AccessCredentialView[]>([]);
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [tunnels, setTunnels] = useState<ReverseTunnel[]>([]);
  const [inbounds, setInbounds] = useState<Inbound[]>([]);

  const [step, setStep] = useState<WizardStepNumber>(1);
  const [draft, setDraft] = useState<WizardDraftState>(() =>
    createDefaultWizardDraft("public_nginx_stream_sni"),
  );
  const [dnsAdvancedOpen, setDnsAdvancedOpen] = useState(false);
  const [natAdvancedOpen, setNatAdvancedOpen] = useState(false);

  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewData, setPreviewData] = useState<WizardPreviewResponse | null>(
    null,
  );

  const [provisioning, setProvisioning] = useState(false);
  const [provisionError, setProvisionError] = useState<string | null>(null);
  const [needsDNSCheck,setNeedsDNSCheck]=useState(false);
  const provisionGuard=useRef(false);
  const [provisionResult, setProvisionResult] =
    useState<WizardProvisionResponse | null>(null);

  const loadBootstrap = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [
        machineList,
        certList,
        credList,
        groupList,
        tunnelList,
        inboundList,
      ] = await Promise.all([
        api.machines.list(),
        api.certificates.list(),
        api.credentials.list(),
        api.groups.list(),
        api.reverseTunnels.list(),
        api.inbounds.list(),
      ]);
      setMachines(machineList);
      setCerts(certList);
      setCredentials(credList);
      setGroups(groupList);
      setTunnels(tunnelList);
      setInbounds(inboundList);

      const firstPublicEntry =
        machineList.find((m) => m.network_mode === "public") ?? null;
      const firstCert = certList[0] ?? null;
      setDraft((prev) => {
        const next = { ...prev };
        if (!next.certificate_id && firstCert && prev.template === "public_nginx_stream_sni") {
          next.certificate_id = firstCert.id;
          next.cert_mode = "existing";
        }
        if (!next.entry_machine_id && firstPublicEntry) {
          next.entry_machine_id = firstPublicEntry.id;
        }
        return next;
      });
    } catch (err) {
      setLoadError(
        err instanceof Error ? err.message : "加载集群基础资源失败",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  const publicEntryMachines = useMemo(
    () => machines.filter((m) => m.network_mode === "public"),
    [machines],
  );

  const compatibleExistingMachines = useMemo(
    () =>
      machines.filter((m) => isMachineCompatibleWithTemplate(m, draft.template)),
    [machines, draft.template],
  );

  const dnsCredentials = useMemo(
    () =>
      credentials.filter((c) =>
        DNS_RECORD_PROVIDERS.has(c.provider_type.trim().toLowerCase()),
      ),
    [credentials],
  );

  const selectedEntryMachine = useMemo(
    () => machines.find((m) => m.id === draft.entry_machine_id) ?? null,
    [machines, draft.entry_machine_id],
  );

  const entryInbounds = useMemo(
    () => inbounds.filter((inb) => inb.machine_id === draft.entry_machine_id),
    [inbounds, draft.entry_machine_id],
  );

  const certDomains = useMemo(
    () => resolveWizardDraftCertDomains(draft, certs),
    [draft, certs],
  );

  const domainNeedsCertCheck = useMemo(() => {
    if (draft.cert_mode === "none") {
      return false;
    }
    if (draft.template === "public_nginx_stream_sni") {
      return true;
    }
    if (draft.template === "public_singbox_direct") {
      return (
        draft.hysteria2_enabled ||
        (draft.vless_ws_enabled && draft.vless_ws_tls_mode === "acme_cert")
      );
    }
    return draft.landing_tls_mode === "acme_cert";
  }, [draft]);

  const effectiveCertCheckHost = useMemo(() => {
    if (
      draft.template === "nat_reverse_landing" &&
      draft.landing_server_name.trim()
    ) {
      return draft.landing_server_name.trim();
    }
    return draft.domain.trim();
  }, [draft.template, draft.landing_server_name, draft.domain]);

  const liveDomainCertValidation = useMemo(() => {
    if (!domainNeedsCertCheck) {
      return null;
    }
    if (!effectiveCertCheckHost) {
      return null;
    }
    return validateWizardDomainAgainstCert(effectiveCertCheckHost, certDomains);
  }, [domainNeedsCertCheck, effectiveCertCheckHost, certDomains]);

  const currentStepErrors = useMemo(
    () => validateWizardStep(step, draft, certs, machines),
    [step, draft, certs, machines],
  );

  const handleSelectTemplate = (template: WizardTemplate) => {
    const entryMachine = publicEntryMachines[0] ?? null;
    const defaultCertId = certs[0]?.id;
    const nextDraft = createDefaultWizardDraft(template, {
      entryMachine,
      existingTunnels: tunnels,
      defaultCertId,
    });
    setDraft(nextDraft);
    setPreviewData(null);
    setPreviewError(null);
    setProvisionResult(null);
    setProvisionError(null);
  };

  const applyEntryMachineTunnelDefaults = useCallback(
    (entryId: string, transport: TunnelTransport, prevDraft: WizardDraftState) => {
      const entry = machines.find((m) => m.id === entryId) ?? null;
      const defaults = buildReverseTunnelDefaults({
        entryMachine: entry,
        targetMachine:
          prevDraft.machine_mode === "existing"
            ? machines.find((m) => m.id === prevDraft.existing_machine_id) ?? null
            : { id: "", name: prevDraft.machine_name || "nat-target" },
        targetInbound: null,
        transport,
        existingTunnels: tunnels,
      });
      return {
        entry_machine_id: entryId,
        tunnel_transport: transport,
        entry_local_port: defaults.entry_local_port,
        entry_listen_endpoint: transport === "quic_mux" ? "" : defaults.entry_listen_endpoint,
        entry_forward_mode:
          entry?.edge_443_mode === "nginx_stream_sni"
            ? ("stream_sni" as WizardEntryForwardMode)
            : ("direct_port" as WizardEntryForwardMode),
        entry_forward_public_port:
          entry?.edge_443_mode === "nginx_stream_sni" ? 443 : 20443,
      };
    },
    [machines, tunnels],
  );

  const runPreview = useCallback(
    async (targetDraft: WizardDraftState) => {
      const validationErrors = validateWizardStep(
        4,
        targetDraft,
        certs,
        machines,
      );
      if (validationErrors.length > 0) {
        setPreviewData(null);
        setPreviewError(validationErrors[0]);
        return;
      }
      setPreviewLoading(true);
      setPreviewError(null);
      try {
        const origin =
          typeof window !== "undefined" ? window.location.origin : undefined;
        const payload = buildWizardRequestPayload(targetDraft, origin);
        const res = await api.wizard.preview(payload);
        setPreviewData(res);
      } catch (err) {
        setPreviewData(null);
        setPreviewError(
          err instanceof Error ? err.message : "干跑编译预览失败",
        );
      } finally {
        setPreviewLoading(false);
      }
    },
    [certs, machines],
  );

  const goToStep = (nextStep: WizardStepNumber) => {
    if (needsDNSCheck || provisionGuard.current) return;
    if (nextStep > step) {
      for (let s = step; s < nextStep; s += 1) {
        const errs = validateWizardStep(
          s as WizardStepNumber,
          draft,
          certs,
          machines,
        );
        if (errs.length > 0) {
          toast.error(errs[0]);
          setStep(s as WizardStepNumber);
          return;
        }
      }
    }
    setStep(nextStep);
    if (nextStep === 4) {
      void runPreview(draft);
    }
  };

  const handleProvision = async () => {
    if (needsDNSCheck || provisionGuard.current || !previewData) return;
    const validationErrors = validateWizardStep(4, draft, certs, machines);
    if (validationErrors.length > 0) {
      toast.error(validationErrors[0]);
      return;
    }
    provisionGuard.current=true;
    setProvisioning(true);
    setProvisionError(null);
    try {
      const origin =
        typeof window !== "undefined" ? window.location.origin : undefined;
      const payload = buildWizardRequestPayload(draft, origin);
      const res = await api.wizard.provision(payload);
      setProvisionResult(res);
      toast.success("新边缘服务器与关联资源已下发完成");
      for (const warning of res.warnings ?? []) {
        toast.warning(warning);
      }
      void loadBootstrap();
    } catch (err) {
      const cf = draft.dns_enabled && credentials.some(c => c.id === draft.dns_access_id && ["cf","cloudflare"].includes(c.provider_type));
      const unknown = err instanceof ApiError ? err.dnsOutcome === "unknown" || (cf && err.status>=500 && err.message===`HTTP ${err.status}`) : cf;
      setNeedsDNSCheck(unknown);
      const msg = unknown && !(err instanceof ApiError && err.dnsOutcome === "unknown") ? "DNS 写入结果未确认，请先到 Cloudflare DNS 核对。" : err instanceof Error ? err.message : "一键下发失败";
      setProvisionError(msg);
      toast.error(msg);
    } finally {
      provisionGuard.current=false;
      setProvisioning(false);
    }
  };

  if (loading && machines.length === 0 && certs.length === 0) {
    return (
      <div className="flex flex-col gap-6">
        <Skeleton className="h-16 w-full" />
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-96 w-full" />
      </div>
    );
  }

  const machineSelectItems = [
    { value: "", label: "请选择已有边缘服务器" },
    ...compatibleExistingMachines.map((m) => ({
      value: m.id,
      label: `${m.name} (${m.public_ip || "NAT"} · ${m.edge_443_mode})`,
    })),
  ];

  const entryMachineSelectItems = [
    { value: "", label: "请选择公网入口" },
    ...publicEntryMachines.map((m) => ({
      value: m.id,
      label: `${m.name} (${m.public_ip || "无 IP"} · ${m.edge_443_mode})`,
    })),
  ];

  const dnsCredSelectItems = [
    { value: "", label: "请选择 DNS 服务商凭据" },
    ...dnsCredentials.map((c) => ({
      value: c.id,
      label: `${c.name} (${c.provider_type})`,
    })),
  ];

  const certSelectItems = [
    { value: "", label: "请选择已有 SSL 证书" },
    ...certs.map((c) => ({
      value: c.id,
      label: `${c.domains.join(", ")} [${c.status}]`,
    })),
  ];

  const certCredSelectItems = [
    { value: "", label: "请选择 ACME DNS-01 凭据" },
    ...credentials.map((c) => ({
      value: c.id,
      label: `${c.name} (${c.provider_type})`,
    })),
  ];

  const acmeProviderItems = [
    { value: "letsencrypt", label: "Let's Encrypt (正式)" },
    { value: "letsencrypt_staging", label: "Let's Encrypt Staging (测试)" },
    { value: "zerossl", label: "ZeroSSL" },
    { value: "self_signed", label: "自签名证书 (Self-Signed)" },
    { value: "manual", label: "手动粘贴 PEM 证书" },
  ];

  const entryInboundSelectItems = [
    { value: "", label: "按公网端口匹配 (不指定入站 Tag)" },
    ...entryInbounds.map((inb) => ({
      value: inb.id,
      label: `${inb.tag} (${inb.protocol} · :${inb.listen_port})`,
    })),
  ];

  const generatedInstallCommand =
    provisionResult?.install_command ||
    (provisionResult?.machine_token
      ? buildInstallAgentCommand(provisionResult.machine_token)
      : "");

  return (
    <div className="flex flex-col gap-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-2">
            <WandSparklesIcon className="size-5 text-primary" />
            <h1 className="text-xl font-semibold tracking-tight">
              一键上线新 VPS 向导
            </h1>
          </div>
          <p className="text-sm text-muted-foreground">
            通过图形化 4 步流程由中心节点自动编排边缘服务器、DNS 解析、SSL 证书、Nginx SNI、代理入站、反向隧道与用户组授权。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => void loadBootstrap()}
          >
            <RefreshCwIcon data-icon="inline-start" />
            刷新集群数据
          </Button>
          <Button
            variant="outline"
            size="sm"
            nativeButton={false}
            render={<Link to="/machines" />}
          >
            <ServerIcon data-icon="inline-start" />
            边缘服务器列表
          </Button>
        </div>
      </div>

      {loadError ? (
        <Alert variant="destructive">
          <AlertTriangleIcon />
          <AlertTitle>基础数据加载失败</AlertTitle>
          <AlertDescription>{loadError}</AlertDescription>
        </Alert>
      ) : null}

      {/* 4-Step Stepper */}
      <div className="grid gap-3 md:grid-cols-4">
        {WIZARD_STEPS.map((meta) => {
          const badge = getStepBadgeInfo(
            meta.step,
            step,
            draft,
            certs,
            machines,
            provisionResult !== null,
          );
          const isCurrent = meta.step === step;
          return (
            <button
              key={meta.step}
              type="button"
              disabled={needsDNSCheck || provisioning || (provisionResult !== null && meta.step < 4)}
              onClick={() => goToStep(meta.step)}
              className={`flex flex-col gap-2 rounded-xl border p-3.5 text-left transition-colors ${
                isCurrent
                  ? "border-primary bg-primary/5 ring-1 ring-primary"
                  : "border-border bg-card hover:bg-muted/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs text-muted-foreground">
                  STEP {meta.step} / 4
                </span>
                <Badge variant={badge.variant}>{badge.label}</Badge>
              </div>
              <div className="flex flex-col gap-0.5">
                <span className="text-sm font-semibold">{meta.title}</span>
                <span className="text-xs text-muted-foreground">
                  {meta.subtitle}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Step 1: Template Selection */}
      {step === 1 ? (
        <Card>
          <CardHeader>
            <CardTitle>第 1 步：选择边缘服务器部署模板</CardTitle>
            <CardDescription>
              根据边缘服务器的公网连通性与 443 端口规划选择最合适的编排架构。
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4 lg:grid-cols-3">
            {TEMPLATE_OPTIONS.map((tpl) => {
              const selected = draft.template === tpl.id;
              return (
                <button
                  key={tpl.id}
                  type="button"
                  onClick={() => handleSelectTemplate(tpl.id)}
                  className={`flex flex-col justify-between gap-4 rounded-xl border p-5 text-left transition-all ${
                    selected
                      ? "border-primary bg-primary/5 ring-2 ring-primary"
                      : "border-border bg-card hover:border-primary/40 hover:bg-muted/30"
                  }`}
                >
                  <div className="flex flex-col gap-3">
                    <div className="flex items-center justify-between gap-2">
                      <Badge variant={selected ? "default" : "secondary"}>
                        {tpl.badge}
                      </Badge>
                      {selected ? (
                        <CheckCircle2Icon className="size-5 text-primary" />
                      ) : null}
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <h3 className="text-base font-semibold">{tpl.title}</h3>
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        {tpl.description}
                      </p>
                    </div>
                  </div>
                  <ul className="flex flex-col gap-1.5 border-t pt-3 text-xs text-muted-foreground">
                    {tpl.highlights.map((item) => (
                      <li key={item} className="flex items-center gap-1.5">
                        <span className="size-1.5 rounded-full bg-primary" />
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </button>
              );
            })}
          </CardContent>
          <CardFooter className="flex justify-between">
            <span className="text-xs text-muted-foreground">
              当前模板:{" "}
              <code className="font-mono font-medium">{draft.template}</code>
            </span>
            <Button type="button" onClick={() => goToStep(2)}>
              下一步：机器与网络
              <ArrowRightIcon data-icon="inline-end" />
            </Button>
          </CardFooter>
        </Card>
      ) : null}

      {/* Step 2: Machine & Network */}
      {step === 2 ? (
        <Card>
          <CardHeader>
            <CardTitle>第 2 步：边缘服务器与网络配置</CardTitle>
            <CardDescription>
              创建新边缘服务器（自动生成一次性安装命令），或复用已接入中心节点的兼容边缘服务器。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-6">
            <Field>
              <FieldTitle id="wizard-machine-mode-label">边缘服务器来源</FieldTitle>
              <ToggleGroup
                aria-labelledby="wizard-machine-mode-label"
                variant="outline"
                spacing={2}
                value={[draft.machine_mode]}
                onValueChange={(vals) => {
                  if (vals[0]) {
                    const mode = vals[0] as WizardMachineMode;
                    setDraft((prev) => ({
                      ...prev,
                      machine_mode: mode,
                      existing_machine_id:
                        mode === "existing"
                          ? prev.existing_machine_id ||
                            compatibleExistingMachines[0]?.id ||
                            ""
                          : prev.existing_machine_id,
                    }));
                  }
                }}
              >
                <ToggleGroupItem value="new">新建边缘服务器</ToggleGroupItem>
                <ToggleGroupItem value="existing">
                  选择已有边缘服务器 ({compatibleExistingMachines.length} 台兼容)
                </ToggleGroupItem>
              </ToggleGroup>
            </Field>

            {draft.machine_mode === "existing" ? (
              <FieldGroup>
                <Field>
                  <FieldLabel htmlFor="wizard-existing-machine">
                    选择兼容的已有边缘服务器
                  </FieldLabel>
                  <Select
                    items={machineSelectItems}
                    value={draft.existing_machine_id}
                    onValueChange={(v) =>
                      setDraft((prev) => ({
                        ...prev,
                        existing_machine_id: v ?? "",
                      }))
                    }
                  >
                    <SelectTrigger id="wizard-existing-machine" className="w-full">
                      <SelectValue placeholder="请选择已有边缘服务器" />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {machineSelectItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                  <FieldDescription>
                    仅展示网络模式与 443 模式匹配当前模板的边缘服务器。复用已有服务器不会重新生成 Token。
                  </FieldDescription>
                </Field>
                {compatibleExistingMachines.length === 0 ? (
                  <Alert>
                    <AlertTriangleIcon />
                    <AlertTitle>暂无与当前模板兼容的已有边缘服务器</AlertTitle>
                    <AlertDescription>
                      请切换回「新建边缘服务器」，或先在边缘服务器管理页面调整目标边缘服务器的 network_mode / edge_443_mode。
                    </AlertDescription>
                  </Alert>
                ) : null}
              </FieldGroup>
            ) : (
              <FieldGroup>
                <div className="grid gap-4 sm:grid-cols-3">
                  <Field>
                    <FieldLabel htmlFor="wizard-machine-name">
                      边缘服务器名称 *
                    </FieldLabel>
                    <Input
                      id="wizard-machine-name"
                      value={draft.machine_name}
                      onChange={(e) =>
                        setDraft((prev) => ({
                          ...prev,
                          machine_name: e.target.value,
                        }))
                      }
                      placeholder="例如: dallas-02 / cmcc-nat-01"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="wizard-machine-region">
                      区域标识 (Region)
                    </FieldLabel>
                    <Input
                      id="wizard-machine-region"
                      value={draft.machine_region}
                      onChange={(e) =>
                        setDraft((prev) => ({
                          ...prev,
                          machine_region: e.target.value,
                        }))
                      }
                      placeholder="例如: US / HK / CN-CMCC"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="wizard-machine-ip">
                      {draft.template === "nat_reverse_landing"
                        ? "公网 IP（无公网可留空）"
                        : "公网 IP *"}
                    </FieldLabel>
                    <Input
                      id="wizard-machine-ip"
                      value={draft.machine_public_ip}
                      onChange={(e) =>
                        setDraft((prev) => ({
                          ...prev,
                          machine_public_ip: e.target.value,
                        }))
                      }
                      placeholder={
                        draft.template === "nat_reverse_landing"
                          ? "无公网主机可留空"
                          : "例如: 45.58.52.188"
                      }
                    />
                  </Field>
                </div>

                <Field>
                  <FieldTitle id="wizard-dns-mode-label">
                    出口 DNS 模式 (dns_mode)
                  </FieldTitle>
                  <ToggleGroup
                    aria-labelledby="wizard-dns-mode-label"
                    variant="outline"
                    spacing={2}
                    value={[draft.dns_mode]}
                    onValueChange={(vals) => {
                      if (vals[0]) {
                        setDraft((prev) => ({
                          ...prev,
                          dns_mode: vals[0] as DNSMode,
                        }));
                      }
                    }}
                  >
                    <ToggleGroupItem value="unbound_local">
                      unbound_local (推荐 · 127.0.0.1:53)
                    </ToggleGroupItem>
                    <ToggleGroupItem value="system">
                      system (系统默认)
                    </ToggleGroupItem>
                    <ToggleGroupItem value="knot_local">
                      knot_local
                    </ToggleGroupItem>
                  </ToggleGroup>
                  <FieldDescription>
                    向导默认启用 Unbound 本地递归 DNS（仅监听 127.0.0.1:53），边缘服务器上线时自动按需安装并做本地健康探测。
                  </FieldDescription>
                </Field>

                {draft.dns_mode === "unbound_local" ? (
                  <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3.5">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <Field>
                        <FieldLabel htmlFor="wizard-dns-cache">
                          缓存上限 (MB, 8–256)
                        </FieldLabel>
                        <Input
                          id="wizard-dns-cache"
                          type="number"
                          min={8}
                          max={256}
                          value={draft.dns_settings.cache_limit_mb}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              dns_settings: {
                                ...prev.dns_settings,
                                cache_limit_mb: Number(e.target.value) || 32,
                              },
                            }))
                          }
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="wizard-dns-edns">
                          EDNS 缓冲大小 (512–4096)
                        </FieldLabel>
                        <Input
                          id="wizard-dns-edns"
                          type="number"
                          min={512}
                          max={4096}
                          value={draft.dns_settings.edns_buffer_size}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              dns_settings: {
                                ...prev.dns_settings,
                                edns_buffer_size:
                                  Number(e.target.value) || 1232,
                              },
                            }))
                          }
                        />
                      </Field>
                    </div>

                    <Collapsible
                      open={dnsAdvancedOpen}
                      onOpenChange={setDnsAdvancedOpen}
                    >
                      <CollapsibleTrigger
                        render={
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            className="w-fit px-1.5 text-muted-foreground"
                          />
                        }
                      >
                        <ChevronDownIcon
                          data-icon="inline-start"
                          className={`transition-transform ${dnsAdvancedOpen ? "rotate-180" : ""}`}
                        />
                        高级选项：Unbound 开关与自定义白名单指令 (custom_conf)
                      </CollapsibleTrigger>
                      <CollapsibleContent className="flex flex-col gap-3 pt-2">
                        <div className="grid gap-3 sm:grid-cols-3">
                          <Field orientation="horizontal">
                            <FieldContent>
                              <FieldLabel htmlFor="wizard-dns-ip6">
                                启用 IPv6 (do-ip6)
                              </FieldLabel>
                            </FieldContent>
                            <Switch
                              id="wizard-dns-ip6"
                              checked={draft.dns_settings.do_ip6}
                              onCheckedChange={(checked) =>
                                setDraft((prev) => ({
                                  ...prev,
                                  dns_settings: {
                                    ...prev.dns_settings,
                                    do_ip6: Boolean(checked),
                                  },
                                }))
                              }
                            />
                          </Field>
                          <Field orientation="horizontal">
                            <FieldContent>
                              <FieldLabel htmlFor="wizard-dns-qname">
                                QNAME 最小化
                              </FieldLabel>
                            </FieldContent>
                            <Switch
                              id="wizard-dns-qname"
                              checked={draft.dns_settings.qname_minimisation}
                              onCheckedChange={(checked) =>
                                setDraft((prev) => ({
                                  ...prev,
                                  dns_settings: {
                                    ...prev.dns_settings,
                                    qname_minimisation: Boolean(checked),
                                  },
                                }))
                              }
                            />
                          </Field>
                          <Field orientation="horizontal">
                            <FieldContent>
                              <FieldLabel htmlFor="wizard-dns-prefetch">
                                热点预取 (prefetch)
                              </FieldLabel>
                            </FieldContent>
                            <Switch
                              id="wizard-dns-prefetch"
                              checked={draft.dns_settings.prefetch}
                              onCheckedChange={(checked) =>
                                setDraft((prev) => ({
                                  ...prev,
                                  dns_settings: {
                                    ...prev.dns_settings,
                                    prefetch: Boolean(checked),
                                  },
                                }))
                              }
                            />
                          </Field>
                        </div>
                        <Field>
                          <FieldLabel htmlFor="wizard-dns-custom">
                            自定义安全调优指令 (每行 key: value)
                          </FieldLabel>
                          <Textarea
                            id="wizard-dns-custom"
                            rows={3}
                            className="font-mono text-xs"
                            value={draft.dns_settings.custom_conf}
                            onChange={(e) =>
                              setDraft((prev) => ({
                                ...prev,
                                dns_settings: {
                                  ...prev.dns_settings,
                                  custom_conf: e.target.value,
                                },
                              }))
                            }
                            placeholder={"serve-expired: yes\nnum-threads: 2"}
                          />
                        </Field>
                      </CollapsibleContent>
                    </Collapsible>
                  </div>
                ) : null}

                <Field orientation="horizontal">
                  <FieldContent>
                    <FieldLabel htmlFor="wizard-ops-ssh">
                      允许按需反向运维 SSH (ops_ssh_enabled)
                    </FieldLabel>
                    <FieldDescription>
                      默认关闭；开启后仅允许中心节点在授权会话 TTL 内代理连接边缘服务器本地 127.0.0.1:22，并记录审计日志。
                    </FieldDescription>
                  </FieldContent>
                  <Switch
                    id="wizard-ops-ssh"
                    checked={draft.ops_ssh_enabled}
                    onCheckedChange={(checked) =>
                      setDraft((prev) => ({
                        ...prev,
                        ops_ssh_enabled: Boolean(checked),
                      }))
                    }
                  />
                </Field>
              </FieldGroup>
            )}

            {/* NAT Reverse Landing Entry + Tunnel Section */}
            {draft.template === "nat_reverse_landing" ? (
              <>
                <Separator />
                <div className="flex flex-col gap-4">
                  <div className="flex flex-col gap-1">
                    <h3 className="text-sm font-semibold">
                      公网入口与点对点反向隧道 (Entry ↔ NAT Target)
                    </h3>
                    <p className="text-xs text-muted-foreground">
                      无公网主机主动向外连接下方选择的公网入口，代理数据直连互传，不经中心节点。
                    </p>
                  </div>

                  {publicEntryMachines.length === 0 ? (
                    <Alert variant="destructive">
                      <AlertTriangleIcon />
                      <AlertTitle>尚无公网入口</AlertTitle>
                      <AlertDescription>
                        使用「无公网主机反向隧道」模板前，请至少先上线一台 network_mode=public 的公网入口。
                      </AlertDescription>
                    </Alert>
                  ) : null}

                  <div className="grid gap-4 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="wizard-entry-machine">
                        公网入口 (entry_machine_id) *
                      </FieldLabel>
                      <Select
                        items={entryMachineSelectItems}
                        value={draft.entry_machine_id}
                        onValueChange={(v) => {
                          const entryId = v ?? "";
                          setDraft((prev) => ({
                            ...prev,
                            ...applyEntryMachineTunnelDefaults(
                              entryId,
                              prev.tunnel_transport,
                              prev,
                            ),
                          }));
                        }}
                      >
                        <SelectTrigger id="wizard-entry-machine" className="w-full">
                          <SelectValue placeholder="请选择公网入口" />
                        </SelectTrigger>
                        <SelectContent alignItemWithTrigger={false}>
                          <SelectGroup>
                            {entryMachineSelectItems.map((item) => (
                              <SelectItem key={item.value} value={item.value}>
                                {item.label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </Field>

                    <Field>
                      <FieldLabel htmlFor="wizard-tunnel-name">
                        隧道名称（可选）
                      </FieldLabel>
                      <Input
                        id="wizard-tunnel-name"
                        value={draft.tunnel_name}
                        onChange={(e) =>
                          setDraft((prev) => ({
                            ...prev,
                            tunnel_name: e.target.value,
                          }))
                        }
                        placeholder="留空自动生成 <边缘服务器名称>-rev"
                      />
                    </Field>
                  </div>

                  <Field>
                    <FieldTitle id="wizard-tunnel-transport-label">
                      反向隧道传输协议
                    </FieldTitle>
                    <ToggleGroup
                      aria-labelledby="wizard-tunnel-transport-label"
                      variant="outline"
                      spacing={2}
                      value={[draft.tunnel_transport]}
                      onValueChange={(vals) => {
                        if (vals[0]) {
                          const transport = vals[0] as TunnelTransport;
                          setDraft((prev) => ({
                            ...prev,
                            ...applyEntryMachineTunnelDefaults(
                              prev.entry_machine_id,
                              transport,
                              prev,
                            ),
                          }));
                        }
                      }}
                    >
                      <ToggleGroupItem value="wireguard">
                        WireGuard (UDP 隧道)
                      </ToggleGroupItem>
                      <ToggleGroupItem value="wss_yamux">
                        WSS + Yamux (TCP/TLS 多路复用)
                      </ToggleGroupItem>
                      <ToggleGroupItem value="quic_mux">
                        QUIC 反向隧道（UDP）
                      </ToggleGroupItem>
                    </ToggleGroup>
                  </Field>

                  <div className="grid gap-4 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="wizard-entry-endpoint">
                        入口监听端点{draft.tunnel_transport === "quic_mux" ? "（留空使用入口公网地址）" : " *"}
                      </FieldLabel>
                      <Input
                        id="wizard-entry-endpoint"
                        className="font-mono text-xs"
                        value={draft.entry_listen_endpoint}
                        onChange={(e) =>
                          setDraft((prev) => ({
                            ...prev,
                            entry_listen_endpoint: e.target.value,
                          }))
                        }
                        placeholder={
                          draft.tunnel_transport === "wireguard"
                            ? "例如: 203.0.113.10:51820"
                            : draft.tunnel_transport === "quic_mux"
                              ? "直连域名或 quic://entry.example.com:29443"
                              : "例如: wss://203.0.113.10:8443/tunnel"
                        }
                      />
                      {draft.tunnel_transport === "quic_mux" ? (
                        <FieldDescription>
                          入口没有公网 IP 时，请填写直连域名或完整端点。
                        </FieldDescription>
                      ) : null}
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="wizard-entry-local-port">
                        入口本地转发端口 (entry_local_port) *
                      </FieldLabel>
                      <Input
                        id="wizard-entry-local-port"
                        type="number"
                        min={1}
                        max={65535}
                        value={draft.entry_local_port}
                        onChange={(e) =>
                          setDraft((prev) => ({
                            ...prev,
                            entry_local_port: Number(e.target.value) || 0,
                          }))
                        }
                      />
                      <FieldDescription>
                        公网入口在本机 127.0.0.1:{draft.entry_local_port || "?"} 暴露隧道专用入站，已自动避开现有隧道端口。
                      </FieldDescription>
                    </Field>
                  </div>
                </div>
              </>
            ) : null}

            {currentStepErrors.length > 0 ? (
              <Alert variant="destructive">
                <AlertTriangleIcon />
                <AlertTitle>请检查当前步骤输入</AlertTitle>
                <AlertDescription>
                  <ul className="list-disc pl-4">
                    {currentStepErrors.map((err) => (
                      <li key={err}>{err}</li>
                    ))}
                  </ul>
                </AlertDescription>
              </Alert>
            ) : null}
          </CardContent>
          <CardFooter className="flex justify-between">
            <Button type="button" variant="outline" onClick={() => setStep(1)}>
              <ArrowLeftIcon data-icon="inline-start" />
              上一步
            </Button>
            <Button type="button" onClick={() => goToStep(3)}>
              下一步：域名证书与协议
              <ArrowRightIcon data-icon="inline-end" />
            </Button>
          </CardFooter>
        </Card>
      ) : null}

      {/* Step 3: Domain, DNS Upsert, Certificate, Protocols, Node & Groups */}
      {step === 3 ? (
        <Card>
          <CardHeader>
            <CardTitle>第 3 步：域名、证书、代理协议与订阅分组</CardTitle>
            <CardDescription>
              配置可选的 DNS 自动解析、SSL 证书（强制校验 RFC 6125 通配符覆盖）、代理入站与增量用户组授权。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-6">
            {/* Domain & Optional DNS Upsert */}
            <div className="flex flex-col gap-4">
              <div className="flex items-center gap-2">
                <GlobeIcon className="size-4 text-primary" />
                <h3 className="text-sm font-semibold">域名与可选 DNS 解析</h3>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="wizard-domain">
                    边缘服务器具体域名 / SNI
                    {draft.template === "public_nginx_stream_sni" ? " *" : ""}
                  </FieldLabel>
                  <Input
                    id="wizard-domain"
                    value={draft.domain}
                    onChange={(e) =>
                      setDraft((prev) => ({
                        ...prev,
                        domain: e.target.value,
                      }))
                    }
                    placeholder="例如: node01.example.com（勿填 *.example.com）"
                  />
                  <FieldDescription>
                    必须填写具体子域名；通配符证书 (*.example.com) 仅覆盖单级子域名，不覆盖裸根域名。
                  </FieldDescription>
                </Field>

                <Field orientation="horizontal" className="self-start pt-6">
                  <FieldContent>
                    <FieldLabel htmlFor="wizard-dns-upsert">
                      自动配置 DNS A / AAAA 记录
                    </FieldLabel>
                    <FieldDescription>
                      Cloudflare 仅创建灰云或安全复用唯一且相同的灰云记录；重名冲突请到 Cloudflare DNS 核对。AliDNS / DNSPod 使用原创建或更新流程。
                    </FieldDescription>
                  </FieldContent>
                  <Switch
                    id="wizard-dns-upsert"
                    checked={draft.dns_enabled}
                    onCheckedChange={(checked) =>
                      setDraft((prev) => ({
                        ...prev,
                        dns_enabled: Boolean(checked),
                        dns_access_id:
                          prev.dns_access_id || dnsCredentials[0]?.id || "",
                      }))
                    }
                  />
                </Field>
              </div>

              {draft.dns_enabled ? (
                <div className="grid gap-4 rounded-lg border bg-muted/20 p-4 sm:grid-cols-4">
                  <Field>
                    <FieldLabel htmlFor="wizard-dns-cred">
                      DNS 凭据 *
                    </FieldLabel>
                    <Select
                      items={dnsCredSelectItems}
                      value={draft.dns_access_id}
                      onValueChange={(v) =>
                        setDraft((prev) => ({
                          ...prev,
                          dns_access_id: v ?? "",
                        }))
                      }
                    >
                      <SelectTrigger id="wizard-dns-cred" className="w-full">
                        <SelectValue placeholder="请选择 DNS 服务商凭据" />
                      </SelectTrigger>
                      <SelectContent alignItemWithTrigger={false}>
                        <SelectGroup>
                          {dnsCredSelectItems.map((item) => (
                            <SelectItem key={item.value} value={item.value}>
                              {item.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="wizard-dns-fqdn">
                      解析域名 (FQDN)
                    </FieldLabel>
                    <Input
                      id="wizard-dns-fqdn"
                      value={draft.dns_fqdn}
                      onChange={(e) =>
                        setDraft((prev) => ({
                          ...prev,
                          dns_fqdn: e.target.value,
                        }))
                      }
                      placeholder={draft.domain || "留空同步上方域名"}
                    />
                  </Field>
                  <Field>
                    <FieldTitle id="wizard-dns-type-label">记录类型</FieldTitle>
                    <ToggleGroup
                      aria-labelledby="wizard-dns-type-label"
                      variant="outline"
                      spacing={2}
                      value={[draft.dns_record_type]}
                      onValueChange={(vals) => {
                        if (vals[0]) {
                          setDraft((prev) => ({
                            ...prev,
                            dns_record_type: vals[0] as "A" | "AAAA",
                          }));
                        }
                      }}
                    >
                      <ToggleGroupItem value="A">A (IPv4)</ToggleGroupItem>
                      <ToggleGroupItem value="AAAA">AAAA (IPv6)</ToggleGroupItem>
                    </ToggleGroup>
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="wizard-dns-value">
                      目标 IP 值
                    </FieldLabel>
                    <Input
                      id="wizard-dns-value"
                      value={draft.dns_value}
                      onChange={(e) =>
                        setDraft((prev) => ({
                          ...prev,
                          dns_value: e.target.value,
                        }))
                      }
                      placeholder={
                        draft.machine_public_ip || "留空使用服务器公网 IP"
                      }
                    />
                  </Field>
                </div>
              ) : null}
            </div>

            <Separator />

            {/* Certificate Section */}
            <div className="flex flex-col gap-4">
              <div className="flex items-center gap-2">
                <ShieldCheckIcon className="size-4 text-primary" />
                <h3 className="text-sm font-semibold">SSL 证书配置</h3>
              </div>

              <Field>
                <FieldTitle id="wizard-cert-mode-label">证书来源</FieldTitle>
                <ToggleGroup
                  aria-labelledby="wizard-cert-mode-label"
                  variant="outline"
                  spacing={2}
                  value={[draft.cert_mode]}
                  onValueChange={(vals) => {
                    if (vals[0]) {
                      const mode = vals[0] as WizardCertMode;
                      setDraft((prev) => ({
                        ...prev,
                        cert_mode: mode,
                        certificate_id:
                          mode === "existing"
                            ? prev.certificate_id || certs[0]?.id || ""
                            : prev.certificate_id,
                      }));
                    }
                  }}
                >
                  <ToggleGroupItem value="existing">
                    选择已有证书 ({certs.length})
                  </ToggleGroupItem>
                  <ToggleGroupItem value="issue_new">
                    自动签发 / 新建证书
                  </ToggleGroupItem>
                  <ToggleGroupItem value="none">暂不绑定证书</ToggleGroupItem>
                </ToggleGroup>
              </Field>

              {draft.cert_mode === "existing" ? (
                <Field>
                  <FieldLabel htmlFor="wizard-cert-select">
                    选择已有 SSL 证书 *
                  </FieldLabel>
                  <Select
                    items={certSelectItems}
                    value={draft.certificate_id}
                    onValueChange={(v) =>
                      setDraft((prev) => ({
                        ...prev,
                        certificate_id: v ?? "",
                      }))
                    }
                  >
                    <SelectTrigger id="wizard-cert-select" className="w-full">
                      <SelectValue placeholder="请选择已有 SSL 证书" />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {certSelectItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
              ) : null}

              {draft.cert_mode === "issue_new" ? (
                <div className="flex flex-col gap-4 rounded-lg border bg-muted/20 p-4">
                  <div className="grid gap-4 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="wizard-cert-provider">
                        证书签发方式 (ACME Provider)
                      </FieldLabel>
                      <Select
                        items={acmeProviderItems}
                        value={draft.cert_acme_provider}
                        onValueChange={(v) =>
                          setDraft((prev) => ({
                            ...prev,
                            cert_acme_provider: (v ?? "letsencrypt") as ACMEProviderType,
                          }))
                        }
                      >
                        <SelectTrigger id="wizard-cert-provider" className="w-full">
                          <SelectValue placeholder="选择签发方式" />
                        </SelectTrigger>
                        <SelectContent alignItemWithTrigger={false}>
                          <SelectGroup>
                            {acmeProviderItems.map((item) => (
                              <SelectItem key={item.value} value={item.value}>
                                {item.label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </Field>

                    {draft.cert_acme_provider !== "manual" &&
                    draft.cert_acme_provider !== "self_signed" ? (
                      <Field>
                        <FieldLabel htmlFor="wizard-cert-cred">
                          DNS-01 验证凭据
                        </FieldLabel>
                        <Select
                          items={certCredSelectItems}
                          value={draft.cert_access_id}
                          onValueChange={(v) =>
                            setDraft((prev) => ({
                              ...prev,
                              cert_access_id: v ?? "",
                            }))
                          }
                        >
                          <SelectTrigger id="wizard-cert-cred" className="w-full">
                            <SelectValue placeholder="选择 DNS-01 凭据" />
                          </SelectTrigger>
                          <SelectContent alignItemWithTrigger={false}>
                            <SelectGroup>
                              {certCredSelectItems.map((item) => (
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

                  {draft.cert_acme_provider === "manual" ? (
                    <div className="grid gap-4 sm:grid-cols-2">
                      <Field>
                        <FieldLabel htmlFor="wizard-cert-pem">
                          Cert PEM *
                        </FieldLabel>
                        <Textarea
                          id="wizard-cert-pem"
                          rows={4}
                          className="font-mono text-xs"
                          value={draft.cert_pem}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              cert_pem: e.target.value,
                            }))
                          }
                          placeholder="-----BEGIN CERTIFICATE-----"
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="wizard-key-pem">
                          Private Key PEM *
                        </FieldLabel>
                        <Textarea
                          id="wizard-key-pem"
                          rows={4}
                          className="font-mono text-xs"
                          value={draft.key_pem}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              key_pem: e.target.value,
                            }))
                          }
                          placeholder="-----BEGIN PRIVATE KEY-----"
                        />
                      </Field>
                    </div>
                  ) : (
                    <>
                      <Field>
                        <FieldLabel htmlFor="wizard-cert-domains">
                          证书 SAN 域名列表（逗号或空格分隔）
                        </FieldLabel>
                        <Input
                          id="wizard-cert-domains"
                          value={draft.cert_domains_raw}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              cert_domains_raw: e.target.value,
                            }))
                          }
                          placeholder={
                            draft.domain
                              ? `留空自动使用 ${draft.domain}`
                              : "例如: *.example.com 或 node01.example.com"
                          }
                        />
                      </Field>
                      <div className="grid gap-4 sm:grid-cols-2">
                        <Field orientation="horizontal">
                          <FieldContent>
                            <FieldLabel htmlFor="wizard-cert-issue-now">
                              下发时立即签发证书 (issue_now)
                            </FieldLabel>
                          </FieldContent>
                          <Switch
                            id="wizard-cert-issue-now"
                            checked={draft.cert_issue_now}
                            onCheckedChange={(checked) =>
                              setDraft((prev) => ({
                                ...prev,
                                cert_issue_now: Boolean(checked),
                              }))
                            }
                          />
                        </Field>
                        <Field orientation="horizontal">
                          <FieldContent>
                            <FieldLabel htmlFor="wizard-cert-autorenew">
                              自动续签 (auto_renew)
                            </FieldLabel>
                          </FieldContent>
                          <Switch
                            id="wizard-cert-autorenew"
                            checked={draft.cert_auto_renew}
                            onCheckedChange={(checked) =>
                              setDraft((prev) => ({
                                ...prev,
                                cert_auto_renew: Boolean(checked),
                              }))
                            }
                          />
                        </Field>
                      </div>
                    </>
                  )}
                </div>
              ) : null}

              {/* Live RFC 6125 Wildcard Check Alert */}
              {liveDomainCertValidation && !liveDomainCertValidation.valid ? (
                <Alert variant="destructive">
                  <AlertTriangleIcon />
                  <AlertTitle>RFC 6125 证书域名覆盖校验不通过</AlertTitle>
                  <AlertDescription>
                    {liveDomainCertValidation.reason}（当前证书 SAN:{" "}
                    {certDomains.length > 0 ? certDomains.join(", ") : "无"}）
                  </AlertDescription>
                </Alert>
              ) : null}
            </div>

            <Separator />

            {/* Protocols Section */}
            {draft.template !== "nat_reverse_landing" ? (
              <div className="flex flex-col gap-4">
                <div className="flex items-center gap-2">
                  <RadioIcon className="size-4 text-primary" />
                  <h3 className="text-sm font-semibold">代理协议与回落配置</h3>
                </div>

                {draft.template === "public_nginx_stream_sni" ? (
                  <div className="grid gap-4 rounded-lg border bg-muted/20 p-4 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="wizard-decoy-url">
                        Nginx 伪装回源地址 (decoy_url)
                      </FieldLabel>
                      <Input
                        id="wizard-decoy-url"
                        value={draft.decoy_url}
                        onChange={(e) =>
                          setDraft((prev) => ({
                            ...prev,
                            decoy_url: e.target.value,
                          }))
                        }
                        placeholder="https://www.apple.com"
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="wizard-http-port">
                        Nginx 内部 HTTP 回落端口 (http_port)
                      </FieldLabel>
                      <Input
                        id="wizard-http-port"
                        type="number"
                        min={1}
                        max={65535}
                        value={draft.http_port}
                        onChange={(e) =>
                          setDraft((prev) => ({
                            ...prev,
                            http_port: Number(e.target.value) || 0,
                          }))
                        }
                      />
                    </Field>
                  </div>
                ) : null}

                {/* VLESS-WS */}
                <div className="flex flex-col gap-3 rounded-lg border p-4">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="wizard-proto-ws"
                      className="flex cursor-pointer items-center gap-2 text-sm font-medium"
                    >
                      <Checkbox
                        id="wizard-proto-ws"
                        checked={draft.vless_ws_enabled}
                        onCheckedChange={(checked) =>
                          setDraft((prev) => ({
                            ...prev,
                            vless_ws_enabled: Boolean(checked),
                          }))
                        }
                      />
                      <span>启用 VLESS + WebSocket</span>
                    </label>
                    <Badge variant="outline">
                      {draft.template === "public_nginx_stream_sni"
                        ? "由 Nginx 反代接入 (127.0.0.1)"
                        : "sing-box 直连"}
                    </Badge>
                  </div>
                  {draft.vless_ws_enabled ? (
                    <div className="grid gap-3 sm:grid-cols-3">
                      <Field>
                        <FieldLabel htmlFor="wizard-ws-port">
                          入站监听端口
                        </FieldLabel>
                        <Input
                          id="wizard-ws-port"
                          type="number"
                          min={1}
                          max={65535}
                          value={draft.vless_ws_port}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              vless_ws_port: Number(e.target.value) || 0,
                            }))
                          }
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="wizard-ws-path">
                          WebSocket 路径
                        </FieldLabel>
                        <Input
                          id="wizard-ws-path"
                          value={draft.vless_ws_path}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              vless_ws_path: e.target.value,
                            }))
                          }
                          placeholder="/ws"
                        />
                      </Field>
                      {draft.template === "public_singbox_direct" ? (
                        <Field>
                          <FieldTitle id="wizard-ws-tls-label">
                            TLS 模式
                          </FieldTitle>
                          <ToggleGroup
                            aria-labelledby="wizard-ws-tls-label"
                            variant="outline"
                            spacing={2}
                            value={[draft.vless_ws_tls_mode]}
                            onValueChange={(vals) => {
                              if (vals[0]) {
                                setDraft((prev) => ({
                                  ...prev,
                                  vless_ws_tls_mode: vals[0] as
                                    | "acme_cert"
                                    | "none",
                                }));
                              }
                            }}
                          >
                            <ToggleGroupItem value="acme_cert">
                              acme_cert
                            </ToggleGroupItem>
                            <ToggleGroupItem value="none">none</ToggleGroupItem>
                          </ToggleGroup>
                        </Field>
                      ) : null}
                    </div>
                  ) : null}
                </div>

                {/* VLESS-Reality */}
                <div className="flex flex-col gap-3 rounded-lg border p-4">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="wizard-proto-reality"
                      className="flex cursor-pointer items-center gap-2 text-sm font-medium"
                    >
                      <Checkbox
                        id="wizard-proto-reality"
                        checked={draft.vless_reality_enabled}
                        onCheckedChange={(checked) =>
                          setDraft((prev) => ({
                            ...prev,
                            vless_reality_enabled: Boolean(checked),
                          }))
                        }
                      />
                      <span>启用 VLESS + Reality (XTLS Vision)</span>
                    </label>
                    <Badge variant="secondary">自动生成密钥对与 ShortID</Badge>
                  </div>
                  {draft.vless_reality_enabled ? (
                    <div className="grid gap-3 sm:grid-cols-3">
                      <Field>
                        <FieldLabel htmlFor="wizard-reality-port">
                          入站监听端口
                        </FieldLabel>
                        <Input
                          id="wizard-reality-port"
                          type="number"
                          min={1}
                          max={65535}
                          value={draft.vless_reality_port}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              vless_reality_port: Number(e.target.value) || 0,
                            }))
                          }
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="wizard-reality-sni">
                          伪装目标 SNI (server_name)
                        </FieldLabel>
                        <Input
                          id="wizard-reality-sni"
                          value={draft.vless_reality_server_name}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              vless_reality_server_name: e.target.value,
                              vless_reality_handshake_server: e.target.value,
                            }))
                          }
                          placeholder="www.apple.com"
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="wizard-reality-fp">
                          uTLS 指纹 (fingerprint)
                        </FieldLabel>
                        <Input
                          id="wizard-reality-fp"
                          value={draft.vless_reality_fingerprint}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              vless_reality_fingerprint: e.target.value,
                            }))
                          }
                          placeholder="chrome"
                        />
                      </Field>
                    </div>
                  ) : null}
                </div>

                {/* Hysteria2 */}
                <div className="flex flex-col gap-3 rounded-lg border p-4">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="wizard-proto-hy2"
                      className="flex cursor-pointer items-center gap-2 text-sm font-medium"
                    >
                      <Checkbox
                        id="wizard-proto-hy2"
                        checked={draft.hysteria2_enabled}
                        onCheckedChange={(checked) =>
                          setDraft((prev) => ({
                            ...prev,
                            hysteria2_enabled: Boolean(checked),
                          }))
                        }
                      />
                      <span>启用 Hysteria2 (QUIC UDP)</span>
                    </label>
                    <Badge variant="outline">需绑定 SSL 证书</Badge>
                  </div>
                  {draft.hysteria2_enabled ? (
                    <div className="grid gap-3 sm:grid-cols-3">
                      <Field>
                        <FieldLabel htmlFor="wizard-hy2-port">
                          UDP 监听端口
                        </FieldLabel>
                        <Input
                          id="wizard-hy2-port"
                          type="number"
                          min={1}
                          max={65535}
                          value={draft.hysteria2_port}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              hysteria2_port: Number(e.target.value) || 0,
                            }))
                          }
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="wizard-hy2-hop">
                          端口跳跃范围 (可选)
                        </FieldLabel>
                        <Input
                          id="wizard-hy2-hop"
                          value={draft.hysteria2_port_hopping}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              hysteria2_port_hopping: e.target.value,
                            }))
                          }
                          placeholder="例如: 20000-40000"
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="wizard-hy2-obfs">
                          Salamander 混淆密码 (可选)
                        </FieldLabel>
                        <Input
                          id="wizard-hy2-obfs"
                          value={draft.hysteria2_obfs_password}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              hysteria2_obfs_password: e.target.value,
                            }))
                          }
                          placeholder="留空不开启混淆"
                        />
                      </Field>
                    </div>
                  ) : null}
                </div>
              </div>
            ) : (
              /* nat_reverse_landing Landing Inbound + Entry Forward */
              <div className="flex flex-col gap-4">
                <div className="flex items-center gap-2">
                  <GitForkIcon className="size-4 text-primary" />
                  <h3 className="text-sm font-semibold">
                    隧道专用入站与公网入口转发编排
                  </h3>
                </div>

                <div className="flex flex-col gap-3 rounded-lg border p-4">
                  <span className="text-sm font-medium">
                    1) 无公网主机的隧道专用入站 (127.0.0.1)
                  </span>
                  <div className="grid gap-3 sm:grid-cols-4">
                    <Field>
                      <FieldTitle id="wizard-landing-proto-label">
                        内层协议
                      </FieldTitle>
                      <ToggleGroup
                        aria-labelledby="wizard-landing-proto-label"
                        variant="outline"
                        spacing={2}
                        value={[draft.landing_protocol]}
                        onValueChange={(vals) => {
                          if (vals[0]) {
                            setDraft((prev) => ({
                              ...prev,
                              landing_protocol: vals[0] as "vless" | "trojan",
                            }));
                          }
                        }}
                      >
                        <ToggleGroupItem value="vless">VLESS</ToggleGroupItem>
                        <ToggleGroupItem value="trojan">Trojan</ToggleGroupItem>
                      </ToggleGroup>
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="wizard-landing-port">
                        本地端口
                      </FieldLabel>
                      <Input
                        id="wizard-landing-port"
                        type="number"
                        min={1}
                        max={65535}
                        value={draft.landing_port}
                        onChange={(e) =>
                          setDraft((prev) => ({
                            ...prev,
                            landing_port: Number(e.target.value) || 0,
                          }))
                        }
                      />
                    </Field>
                    <Field>
                      <FieldTitle id="wizard-landing-transport-label">
                        传输层
                      </FieldTitle>
                      <ToggleGroup
                        aria-labelledby="wizard-landing-transport-label"
                        variant="outline"
                        spacing={2}
                        value={[draft.landing_transport]}
                        onValueChange={(vals) => {
                          if (vals[0]) {
                            setDraft((prev) => ({
                              ...prev,
                              landing_transport: vals[0] as "tcp" | "ws",
                            }));
                          }
                        }}
                      >
                        <ToggleGroupItem value="tcp">TCP</ToggleGroupItem>
                        <ToggleGroupItem value="ws">WS</ToggleGroupItem>
                      </ToggleGroup>
                    </Field>
                    <Field>
                      <FieldTitle id="wizard-landing-tls-label">
                        TLS 模式
                      </FieldTitle>
                      <ToggleGroup
                        aria-labelledby="wizard-landing-tls-label"
                        variant="outline"
                        spacing={2}
                        value={[draft.landing_tls_mode]}
                        onValueChange={(vals) => {
                          if (vals[0]) {
                            setDraft((prev) => ({
                              ...prev,
                              landing_tls_mode: vals[0] as TLSMode,
                            }));
                          }
                        }}
                      >
                        <ToggleGroupItem value="none">none</ToggleGroupItem>
                        <ToggleGroupItem value="reality">Reality</ToggleGroupItem>
                        <ToggleGroupItem value="acme_cert">证书</ToggleGroupItem>
                      </ToggleGroup>
                    </Field>
                  </div>

                  {draft.landing_transport === "ws" ||
                  draft.landing_tls_mode !== "none" ? (
                    <div className="grid gap-3 sm:grid-cols-2">
                      {draft.landing_transport === "ws" ? (
                        <Field>
                          <FieldLabel htmlFor="wizard-landing-wspath">
                            WS 路径
                          </FieldLabel>
                          <Input
                            id="wizard-landing-wspath"
                            value={draft.landing_ws_path}
                            onChange={(e) =>
                              setDraft((prev) => ({
                                ...prev,
                                landing_ws_path: e.target.value,
                              }))
                            }
                            placeholder="/ws"
                          />
                        </Field>
                      ) : null}
                      {draft.landing_tls_mode !== "none" ? (
                        <Field>
                          <FieldLabel htmlFor="wizard-landing-sni">
                            {draft.landing_tls_mode === "reality"
                              ? "Reality 伪装 SNI"
                              : "隧道专用入站证书 SNI"}
                          </FieldLabel>
                          <Input
                            id="wizard-landing-sni"
                            value={draft.landing_server_name}
                            onChange={(e) =>
                              setDraft((prev) => ({
                                ...prev,
                                landing_server_name: e.target.value,
                                landing_handshake_server: e.target.value,
                              }))
                            }
                            placeholder={
                              draft.landing_tls_mode === "reality"
                                ? "www.apple.com"
                                : draft.domain || "nat1.example.com"
                            }
                          />
                        </Field>
                      ) : null}
                    </div>
                  ) : null}
                </div>

                <div className="flex flex-col gap-3 rounded-lg border p-4">
                  <span className="text-sm font-medium">
                    2) 公网入口暴露与转发方式 (
                    {selectedEntryMachine?.name || "未选择入口"})
                  </span>
                  <Field>
                    <FieldTitle id="wizard-entry-fwd-mode-label">
                      公网入口转发模式
                    </FieldTitle>
                    <ToggleGroup
                      aria-labelledby="wizard-entry-fwd-mode-label"
                      variant="outline"
                      spacing={2}
                      value={[draft.entry_forward_mode]}
                      onValueChange={(vals) => {
                        if (vals[0]) {
                          const mode = vals[0] as WizardEntryForwardMode;
                          setDraft((prev) => ({
                            ...prev,
                            entry_forward_mode: mode,
                            entry_forward_public_port:
                              mode === "stream_sni" ? 443 : 20443,
                          }));
                        }
                      }}
                    >
                      <ToggleGroupItem value="stream_sni">
                        443 SNI 分流 (stream_sni)
                      </ToggleGroupItem>
                      <ToggleGroupItem value="direct_port">
                        公网端口直转 (direct_port)
                      </ToggleGroupItem>
                      <ToggleGroupItem value="outbound_route">
                        sing-box 出站路由 (outbound_route)
                      </ToggleGroupItem>
                    </ToggleGroup>
                  </Field>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="wizard-fwd-port">
                        公网暴露端口 (public_port)
                      </FieldLabel>
                      <Input
                        id="wizard-fwd-port"
                        type="number"
                        min={1}
                        max={65535}
                        value={draft.entry_forward_public_port}
                        onChange={(e) =>
                          setDraft((prev) => ({
                            ...prev,
                            entry_forward_public_port:
                              Number(e.target.value) || 0,
                          }))
                        }
                      />
                    </Field>
                    {draft.entry_forward_mode === "stream_sni" ? (
                      <Field>
                        <FieldLabel htmlFor="wizard-fwd-sni">
                          公网 SNI 分流域名 *
                        </FieldLabel>
                        <Input
                          id="wizard-fwd-sni"
                          value={draft.entry_forward_sni}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              entry_forward_sni: e.target.value,
                            }))
                          }
                          placeholder={
                            draft.landing_server_name ||
                            draft.domain ||
                            "例如: nat1.example.com"
                          }
                        />
                      </Field>
                    ) : null}
                    {draft.entry_forward_mode === "outbound_route" ? (
                      <Field>
                        <FieldLabel htmlFor="wizard-fwd-inb">
                          入口已有入站匹配（可选）
                        </FieldLabel>
                        <Select
                          items={entryInboundSelectItems}
                          value={draft.entry_forward_inbound_id}
                          onValueChange={(v) =>
                            setDraft((prev) => ({
                              ...prev,
                              entry_forward_inbound_id: v ?? "",
                            }))
                          }
                        >
                          <SelectTrigger id="wizard-fwd-inb" className="w-full">
                            <SelectValue placeholder="按公网端口匹配" />
                          </SelectTrigger>
                          <SelectContent alignItemWithTrigger={false}>
                            <SelectGroup>
                              {entryInboundSelectItems.map((item) => (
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

                  <Collapsible
                    open={natAdvancedOpen}
                    onOpenChange={setNatAdvancedOpen}
                  >
                    <CollapsibleTrigger
                      render={
                        <Button
                          type="button"
                          variant="ghost"
                          size="xs"
                          className="w-fit px-1.5 text-muted-foreground"
                        />
                      }
                    >
                      <ChevronDownIcon
                        data-icon="inline-start"
                        className={`transition-transform ${natAdvancedOpen ? "rotate-180" : ""}`}
                      />
                      高级选项：自定义出站名称与路由匹配 JSON
                    </CollapsibleTrigger>
                    <CollapsibleContent className="grid gap-3 pt-2 sm:grid-cols-2">
                      <Field>
                        <FieldLabel htmlFor="wizard-fwd-outtag">
                          自定义 Outbound Tag
                        </FieldLabel>
                        <Input
                          id="wizard-fwd-outtag"
                          value={draft.entry_forward_outbound_tag}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              entry_forward_outbound_tag: e.target.value,
                            }))
                          }
                          placeholder="留空自动生成 rev-<id>"
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="wizard-fwd-prio">
                          RouteRule 优先级
                        </FieldLabel>
                        <Input
                          id="wizard-fwd-prio"
                          type="number"
                          min={1}
                          value={draft.entry_forward_route_priority}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              entry_forward_route_priority:
                                Number(e.target.value) || 100,
                            }))
                          }
                        />
                      </Field>
                    </CollapsibleContent>
                  </Collapsible>
                </div>
              </div>
            )}

            <Separator />

            {/* Logical Nodes & Additive UserGroups */}
            <div className="flex flex-col gap-4">
              <div className="flex items-center gap-2">
                <NetworkIcon className="size-4 text-primary" />
                <h3 className="text-sm font-semibold">
                  订阅线路与用户组授权
                </h3>
              </div>

              <div className="grid gap-4 sm:grid-cols-3">
                <Field>
                  <FieldLabel htmlFor="wizard-node-prefix">
                    线路名称前缀 (node_prefix)
                  </FieldLabel>
                  <Input
                    id="wizard-node-prefix"
                    value={draft.node_prefix}
                    onChange={(e) =>
                      setDraft((prev) => ({
                        ...prev,
                        node_prefix: e.target.value,
                      }))
                    }
                    placeholder={
                      draft.machine_name || "留空使用边缘服务器名称"
                    }
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="wizard-node-rate">
                    流量倍率
                  </FieldLabel>
                  <Input
                    id="wizard-node-rate"
                    type="number"
                    min={0.1}
                    step={0.1}
                    value={draft.rate}
                    onChange={(e) =>
                      setDraft((prev) => ({
                        ...prev,
                        rate: Number(e.target.value) || 1,
                      }))
                    }
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="wizard-node-tags">
                    线路标签（逗号分隔）
                  </FieldLabel>
                  <Input
                    id="wizard-node-tags"
                    value={draft.tags_raw}
                    onChange={(e) =>
                      setDraft((prev) => ({
                        ...prev,
                        tags_raw: e.target.value,
                      }))
                    }
                    placeholder="例如: US, 低延迟"
                  />
                </Field>
              </div>

              <Field>
                <FieldTitle>分配到用户组（增量追加授权）</FieldTitle>
                <FieldDescription>
                  勾选的用户组将采用增量追加合并（保留该用户组原有已授权线路），不会覆盖现有订阅线路。
                </FieldDescription>
                {groups.length === 0 ? (
                  <div className="rounded-lg border p-3 text-xs text-muted-foreground">
                    暂无用户组，可在创建后前往用户组页面手动绑定。
                  </div>
                ) : (
                  <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                    {groups.map((grp) => {
                      const checked = draft.group_ids.includes(grp.id);
                      return (
                        <label
                          key={grp.id}
                          htmlFor={`wizard-group-${grp.id}`}
                          className={`flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-3 py-2 text-sm transition-colors ${
                            checked
                              ? "border-primary bg-primary/5"
                              : "border-border hover:bg-muted/30"
                          }`}
                        >
                          <div className="flex items-center gap-2">
                            <Checkbox
                              id={`wizard-group-${grp.id}`}
                              checked={checked}
                              onCheckedChange={(val) => {
                                const isOn = Boolean(val);
                                setDraft((prev) => ({
                                  ...prev,
                                  group_ids: isOn
                                    ? [...prev.group_ids, grp.id]
                                    : prev.group_ids.filter(
                                        (id) => id !== grp.id,
                                      ),
                                }));
                              }}
                            />
                            <span className="font-medium">{grp.name}</span>
                          </div>
                          <span className="text-xs text-muted-foreground">
                            {grp.reset_strategy}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                )}
              </Field>
            </div>

            {currentStepErrors.length > 0 ? (
              <Alert variant="destructive">
                <AlertTriangleIcon />
                <AlertTitle>请修正以下配置问题后再继续</AlertTitle>
                <AlertDescription>
                  <ul className="list-disc pl-4">
                    {currentStepErrors.map((err) => (
                      <li key={err}>{err}</li>
                    ))}
                  </ul>
                </AlertDescription>
              </Alert>
            ) : null}
          </CardContent>
          <CardFooter className="flex justify-between">
            <Button type="button" variant="outline" onClick={() => setStep(2)}>
              <ArrowLeftIcon data-icon="inline-start" />
              上一步
            </Button>
            <Button type="button" onClick={() => goToStep(4)}>
              下一步：预览确认与下发
              <ArrowRightIcon data-icon="inline-end" />
            </Button>
          </CardFooter>
        </Card>
      ) : null}

      {/* Step 4: Dry-Run Preview & One-Click Provision */}
      {step === 4 ? (
        <div className="flex flex-col gap-6">
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <CardTitle>第 4 步：中心节点干跑编译预览与一键下发</CardTitle>
                  <CardDescription>
                    下发前先执行全量 Dry-Run 校验（sing-box / Nginx / Unbound / 反向隧道碰撞检测），不产生任何脏数据。
                  </CardDescription>
                </div>
                {!provisionResult ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={previewLoading || provisioning || needsDNSCheck}
                    onClick={() => void runPreview(draft)}
                  >
                    {previewLoading ? (
                      <Spinner data-icon="inline-start" />
                    ) : (
                      <EyeIcon data-icon="inline-start" />
                    )}
                    重新校验预览
                  </Button>
                ) : null}
              </div>
            </CardHeader>

            <CardContent className="flex flex-col gap-5">
              {previewLoading ? (
                <div className="flex items-center gap-3 rounded-lg border p-6 text-sm text-muted-foreground">
                  <Spinner />
                  <span>中心节点正在执行 Dry-Run 配置编译与碰撞检测...</span>
                </div>
              ) : null}

              {previewError ? (
                <Alert variant="destructive">
                  <AlertTriangleIcon />
                  <AlertTitle>Dry-Run 校验未通过</AlertTitle>
                  <AlertDescription>{previewError}</AlertDescription>
                </Alert>
              ) : null}

              {provisionError ? (
                <Alert variant="destructive">
                  <AlertTriangleIcon />
                  <AlertTitle>一键上线失败，请核对以下结果</AlertTitle>
                  <AlertDescription>{provisionError}
                    {needsDNSCheck && <Link className="underline" to="/certificates?tab=cloudflare">核对 Cloudflare DNS</Link>}
                  </AlertDescription>
                </Alert>
              ) : null}

              {previewData && !provisionResult ? (
                <div className="flex flex-col gap-4">
                  <Alert>
                    <CheckCircle2Icon />
                    <AlertTitle>Dry-Run 编译通过</AlertTitle>
                    <AlertDescription>{previewData.summary}</AlertDescription>
                  </Alert>

                  {previewData.warnings.length > 0 ? (
                    <Alert>
                      <AlertTriangleIcon />
                      <AlertTitle>注意事项</AlertTitle>
                      <AlertDescription>
                        <ul className="list-disc pl-4">
                          {previewData.warnings.map((w) => (
                            <li key={w}>{w}</li>
                          ))}
                        </ul>
                      </AlertDescription>
                    </Alert>
                  ) : null}

                  <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                    <div className="flex flex-col gap-1.5 rounded-lg border p-3.5 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold">目标边缘服务器</span>
                        <Badge variant="secondary">
                          {previewData.machine_is_new ? "将新建" : "复用已有"}
                        </Badge>
                      </div>
                      <span>名称: {previewData.machine.name}</span>
                      <span>
                        网络 / 443: {previewData.machine.network_mode} /{" "}
                        {previewData.machine.edge_443_mode}
                      </span>
                      <span>
                        出口 DNS: {previewData.compiled_preview.target_dns_mode}
                      </span>
                      <span className="truncate font-mono text-muted-foreground">
                        sing-box SHA256:{" "}
                        {previewData.compiled_preview.target_singbox_sha256.slice(
                          0,
                          16,
                        )}
                        ...
                      </span>
                    </div>

                    <div className="flex flex-col gap-1.5 rounded-lg border p-3.5 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold">入站与 Nginx</span>
                        <Badge variant="outline">
                          {previewData.inbounds.length} 入站 /{" "}
                          {previewData.nginx_configs.length} Nginx
                        </Badge>
                      </div>
                      {previewData.inbounds.map((inb) => (
                        <span key={inb.id} className="font-mono">
                          • {inb.tag}: {inb.protocol} {inb.listen}:
                          {inb.listen_port}
                        </span>
                      ))}
                      {previewData.compiled_preview.target_nginx_files.map(
                        (f) => (
                          <span
                            key={f}
                            className="font-mono text-muted-foreground"
                          >
                            • Nginx: {f}
                          </span>
                        ),
                      )}
                      {previewData.compiled_preview.entry_nginx_files?.map(
                        (f) => (
                          <span
                            key={f}
                            className="font-mono text-muted-foreground"
                          >
                            • 入口 Nginx: {f}
                          </span>
                        ),
                      )}
                    </div>

                    <div className="flex flex-col gap-1.5 rounded-lg border p-3.5 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold">订阅线路与授权</span>
                        <Badge variant="outline">
                          {previewData.nodes.length} 条线路
                        </Badge>
                      </div>
                      {previewData.nodes.map((node) => (
                        <span key={node.id}>
                          • {node.name} ({node.server_addr}:{node.server_port})
                        </span>
                      ))}
                      {previewData.reverse_tunnel ? (
                        <span className="font-mono text-muted-foreground">
                          • 隧道: {previewData.reverse_tunnel.transport} →{" "}
                          {previewData.reverse_tunnel.entry_listen_endpoint} (本地{" "}
                          {previewData.reverse_tunnel.entry_local_port})
                        </span>
                      ) : null}
                      {previewData.dns_plan ? (
                        <span className="font-mono text-muted-foreground">
                          • DNS {previewData.dns_plan.record_type}:{" "}
                          {previewData.dns_plan.fqdn} →{" "}
                          {previewData.dns_plan.value}
                        </span>
                      ) : null}
                      {previewData.group_bindings.map((gb) => (
                        <span key={gb.group_id}>
                          • 用户组 {gb.group_name}:{" "}
                          {gb.existing_node_ids.length} →{" "}
                          {gb.merged_node_ids.length} 条线路 (增量 +{gb.added_node_ids.length})
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              ) : null}

              {/* Provision Success Result */}
              {provisionResult ? (
                <div className="flex flex-col gap-5">
                  <Alert>
                    <CheckCircle2Icon />
                    <AlertTitle>一键上线编排已完成</AlertTitle>
                    <AlertDescription>
                      边缘服务器「{provisionResult.machine.name}」及{" "}
                      {provisionResult.inbounds.length} 个入站、
                      {provisionResult.nginx_configs.length} 个 Nginx 配置、
                      {provisionResult.nodes.length} 条订阅线路已写入中心节点。
                    </AlertDescription>
                  </Alert>

                  <div className="flex flex-wrap gap-2">
                    <Badge variant="default">
                      边缘服务器:{" "}
                      {provisionResult.machine_is_new ? "已创建" : "已复用"}
                    </Badge>
                    {provisionResult.dns_updated || provisionResult.dns_outcome === "reused" ? (
                      <Badge variant="secondary">
                        DNS 记录{provisionResult.dns_outcome === "reused" ? "已复用" : provisionResult.dns_outcome === "created" ? "已创建" : "已更新"} ({provisionResult.dns_record?.fqdn})
                      </Badge>
                    ) : null}
                    {provisionResult.certificate ? (
                      <Badge variant="secondary">
                        证书状态: {provisionResult.certificate.status}
                      </Badge>
                    ) : null}
                    {provisionResult.reverse_tunnel ? (
                      <Badge variant="secondary">
                        反向隧道: {provisionResult.reverse_tunnel.name}
                      </Badge>
                    ) : null}
                    {provisionResult.group_bindings.map((gb) => (
                      <Badge key={gb.group_id} variant="outline">
                        {gb.group_name}: {gb.merged_node_ids.length} 条线路
                      </Badge>
                    ))}
                  </div>

                  {provisionResult.machine_is_new &&
                  (provisionResult.machine_token || generatedInstallCommand) ? (
                    <div className="flex flex-col gap-4 rounded-xl border bg-muted/20 p-4">
                      <div className="flex items-center gap-2">
                        <TerminalIcon className="size-4 text-primary" />
                        <h3 className="text-sm font-semibold">
                          一次性接入凭证与裸机安装命令
                        </h3>
                      </div>
                      <Alert>
                        <TerminalIcon />
                        <AlertTitle>请立即保存安装命令或 Token</AlertTitle>
                        <AlertDescription>
                          此 machine_token 仅展示一次，中心节点数据库仅保存其哈希值。请在目标 Linux 边缘服务器以 root 权限执行下方命令。
                        </AlertDescription>
                      </Alert>
                      <FieldGroup>
                        {provisionResult.machine_token ? (
                          <Field>
                            <FieldLabel htmlFor="wizard-result-token">
                              一次性 Machine Token
                            </FieldLabel>
                            <InputGroup>
                              <InputGroupInput
                                id="wizard-result-token"
                                value={provisionResult.machine_token}
                                readOnly
                              />
                              <InputGroupAddon align="inline-end">
                                <CopyButton
                                  value={provisionResult.machine_token}
                                  variant="ghost"
                                  size="xs"
                                  successMessage="Machine Token 已复制"
                                />
                              </InputGroupAddon>
                            </InputGroup>
                          </Field>
                        ) : null}

                        {generatedInstallCommand ? (
                          <Field>
                            <FieldLabel htmlFor="wizard-result-install-cmd">
                              裸机安装命令 (scripts/install-agent.sh)
                            </FieldLabel>
                            <Textarea
                              id="wizard-result-install-cmd"
                              value={generatedInstallCommand}
                              readOnly
                              rows={3}
                              className="font-mono text-xs"
                            />
                            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                              <FieldDescription>
                                如需指定二进制下载地址或本地离线包，请追加{" "}
                                <code className="font-mono">
                                  --bin-url &lt;AGENT_BIN_URL&gt;
                                </code>{" "}
                                或{" "}
                                <code className="font-mono">
                                  --local-bin /path/to/edgelink-agent
                                </code>
                                。
                              </FieldDescription>
                              <CopyButton
                                value={generatedInstallCommand}
                                label="复制安装命令"
                                successMessage="安装命令已复制"
                              />
                            </div>
                          </Field>
                        ) : null}
                      </FieldGroup>
                    </div>
                  ) : null}

                  {/* Direct Navigation Links */}
                  <div className="flex flex-wrap items-center gap-2 border-t pt-4">
                    <Button
                      variant="outline"
                      size="sm"
                      nativeButton={false}
                      render={<Link to="/machines" />}
                    >
                      <ServerIcon data-icon="inline-start" />
                      管理边缘服务器
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      nativeButton={false}
                      render={<Link to="/nginx" />}
                    >
                      <GlobeIcon data-icon="inline-start" />
                      查看 Nginx 配置
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      nativeButton={false}
                      render={<Link to="/tunnels" />}
                    >
                      <GitForkIcon data-icon="inline-start" />
                      查看反向隧道
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      nativeButton={false}
                      render={<Link to="/inbounds" />}
                    >
                      <RadioIcon data-icon="inline-start" />
                      查看入站
                    </Button>
                  </div>
                </div>
              ) : null}
            </CardContent>

            <CardFooter className="flex justify-between">
              {!provisionResult ? (
                <>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={provisioning || needsDNSCheck}
                    onClick={() => setStep(3)}
                  >
                    <ArrowLeftIcon data-icon="inline-start" />
                    上一步
                  </Button>
                  <Button
                    type="button"
                    disabled={
                      provisioning || previewLoading || previewData === null || needsDNSCheck
                    }
                    onClick={() => void handleProvision()}
                  >
                    {provisioning ? (
                      <Spinner data-icon="inline-start" />
                    ) : (
                      <RocketIcon data-icon="inline-start" />
                    )}
                    确认并一键下发
                  </Button>
                </>
              ) : (
                <>
                  <span className="text-xs text-muted-foreground">
                    如需继续部署下一台边缘服务器，可重置向导重新开始。
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => {
                      handleSelectTemplate("public_nginx_stream_sni");
                      setStep(1);
                    }}
                  >
                    <WandSparklesIcon data-icon="inline-start" />
                    继续上线新 VPS
                  </Button>
                </>
              )}
            </CardFooter>
          </Card>
        </div>
      ) : null}
    </div>
  );
}
