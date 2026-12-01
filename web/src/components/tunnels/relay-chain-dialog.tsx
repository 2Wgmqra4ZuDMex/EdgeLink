import { useEffect, useMemo, useState } from "react";
import {
  AlertCircleIcon,
  ArrowRightIcon,
  ChevronDownIcon,
  CodeIcon,
  EyeIcon,
  PlusIcon,
  Trash2Icon,
  WaypointsIcon,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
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
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api-client";
import {
  BUILTIN_RULE_SET_FALLBACK,
  createDefaultRelayChainDraft,
  createEmptyChainHopDraft,
  NON_DETOURABLE_OUTBOUND_TYPES,
  SHADOWSOCKS_METHODS,
  validateRelayChainDraft,
  buildChainRequestPayload,
  type ChainHopDraft,
  type RelayChainDraftState,
} from "@/lib/phase3-helpers";
import type {
  ChainMode,
  ChainPresetsResponse,
  ChainPreviewResponse,
  ChainRouteMode,
  Inbound,
  Machine,
  Outbound,
  OutboundType,
  ReverseTunnel,
  UserGroup,
} from "@/types/api";

export interface RelayChainDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  machines: Machine[];
  inbounds: Inbound[];
  outbounds: Outbound[];
  reverseTunnels: ReverseTunnel[];
  groups: UserGroup[];
  presets: ChainPresetsResponse | null;
  defaultEntryMachineId?: string;
  onSaved: () => void;
}

const CHAIN_MODE_OPTIONS: {
  value: ChainMode;
  title: string;
  desc: string;
}[] = [
  {
    value: "edgelink_machine",
    title: "边缘服务器中转落地",
    desc: "入口边缘服务器 → 另一台边缘服务器入站",
  },
  {
    value: "reverse_tunnel",
    title: "NAT 反向隧道落地",
    desc: "通过已建反向隧道穿透至无公网边缘服务器",
  },
  {
    value: "warp",
    title: "Cloudflare WARP 出口",
    desc: "通过 WireGuard WARP 洗白 IP / 降低风控",
  },
  {
    value: "residential_socks",
    title: "住宅 Socks5 / HTTP",
    desc: "通过外部住宅代理或上游 HTTP/Socks5 出站",
  },
];

const INLINE_HOP_TYPE_ITEMS: { label: string; value: OutboundType }[] = [
  { label: "vless (VLESS 中继)", value: "vless" },
  { label: "trojan (Trojan 中继)", value: "trojan" },
  { label: "hysteria2 (Hysteria2 中继)", value: "hysteria2" },
  { label: "shadowsocks (Shadowsocks 中继)", value: "shadowsocks" },
  { label: "socks (SOCKS5/4)", value: "socks" },
  { label: "http (HTTP/HTTPS 代理)", value: "http" },
  { label: "wireguard (WireGuard / WARP)", value: "wireguard" },
];

const GROUP_OUTBOUND_ITEMS: { label: string; value: string }[] = [
  { label: "不封装策略组 (直连落地出站)", value: "" },
  { label: "手动策略组 (selector)", value: "selector" },
  { label: "自动测速策略组 (urltest)", value: "urltest" },
];

const LANDING_PROTOCOL_ITEMS: {
  label: string;
  value: "vless" | "trojan";
}[] = [
  { label: "VLESS", value: "vless" },
  { label: "Trojan", value: "trojan" },
];

const SOCKS_TYPE_ITEMS: { label: string; value: "socks" | "http" }[] = [
  { label: "SOCKS5 / SOCKS4", value: "socks" },
  { label: "HTTP / HTTPS", value: "http" },
];

const SOCKS_VERSION_ITEMS: { label: string; value: string }[] = [
  { label: "SOCKS 5", value: "5" },
  { label: "SOCKS 4a", value: "4a" },
  { label: "SOCKS 4", value: "4" },
];

function selectPrimaryInboundForMachine(
  inbounds: Inbound[],
  machineId: string,
): Inbound | undefined {
  const enabled = inbounds.filter((i) => i.machine_id === machineId && i.enabled);
  return enabled.find((i) => i.listen_port === 443) ?? enabled[0];
}

export function RelayChainDialog({
  open,
  onOpenChange,
  machines,
  inbounds,
  outbounds,
  reverseTunnels,
  groups,
  presets,
  defaultEntryMachineId,
  onSaved,
}: RelayChainDialogProps) {
  const [draft, setDraft] = useState<RelayChainDraftState>(() =>
    createDefaultRelayChainDraft(),
  );
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [previewPending, setPreviewPending] = useState(false);
  const [provisionPending, setProvisionPending] = useState(false);
  const [previewData, setPreviewData] = useState<ChainPreviewResponse | null>(null);
  const [validationErrors, setValidationErrors] = useState<string[]>([]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const initial = createDefaultRelayChainDraft({
      machines,
      inbounds,
      outbounds,
      reverseTunnels,
      defaultEntryMachineId,
    });
    setDraft(initial);
    setAdvancedOpen(false);
    setPreviewData(null);
    setValidationErrors([]);
  }, [
    open,
    machines,
    inbounds,
    outbounds,
    reverseTunnels,
    defaultEntryMachineId,
  ]);

  const updateDraft = (
    updater:
      | Partial<RelayChainDraftState>
      | ((prev: RelayChainDraftState) => RelayChainDraftState),
  ) => {
    setDraft((prev) =>
      typeof updater === "function" ? updater(prev) : { ...prev, ...updater },
    );
    setPreviewData(null);
    setValidationErrors([]);
  };

  const ruleSetCatalog = useMemo(
    () => presets?.rule_sets ?? BUILTIN_RULE_SET_FALLBACK,
    [presets],
  );

  const entryMachine = useMemo(
    () => machines.find((m) => m.id === draft.entry_machine_id),
    [machines, draft.entry_machine_id],
  );

  const landingMachine = useMemo(
    () => machines.find((m) => m.id === draft.landing_machine_id),
    [machines, draft.landing_machine_id],
  );

  const entryInbounds = useMemo(
    () =>
      inbounds.filter(
        (i) => i.machine_id === draft.entry_machine_id && i.enabled,
      ),
    [inbounds, draft.entry_machine_id],
  );

  const landingInbounds = useMemo(
    () =>
      inbounds.filter(
        (i) => i.machine_id === draft.landing_machine_id && i.enabled,
      ),
    [inbounds, draft.landing_machine_id],
  );

  const entryDetourItems = useMemo(
    () => [
      { label: "无前置跳点 (直连下一跳)", value: "" },
      ...outbounds
        .filter(
          (o) =>
            o.machine_id === draft.entry_machine_id &&
            o.enabled &&
            !NON_DETOURABLE_OUTBOUND_TYPES.has(o.type),
        )
        .map((o) => ({
          label: `${o.tag} (${o.type})`,
          value: o.id,
        })),
    ],
    [outbounds, draft.entry_machine_id],
  );

  const availableEntryTunnels = useMemo(
    () =>
      reverseTunnels.filter(
        (t) => t.entry_machine_id === draft.entry_machine_id && t.enabled,
      ),
    [reverseTunnels, draft.entry_machine_id],
  );

  const machineItems = useMemo(
    () =>
      machines.map((m) => ({
        label: `${m.name} (${m.public_ip || m.network_mode})`,
        value: m.id,
      })),
    [machines],
  );

  const landingMachineItems = useMemo(
    () =>
      machines
        .filter((m) => m.id !== draft.entry_machine_id)
        .map((m) => ({
          label: `${m.name} (${m.public_ip || m.network_mode})`,
          value: m.id,
        })),
    [machines, draft.entry_machine_id],
  );

  const entryInboundItems = useMemo(
    () =>
      entryInbounds.map((i) => ({
        label: `${i.tag} (${i.protocol.toUpperCase()} :${i.listen_port})`,
        value: i.id,
      })),
    [entryInbounds],
  );

  const landingInboundItems = useMemo(
    () =>
      landingInbounds.map((i) => ({
        label: `${i.tag} (${i.protocol.toUpperCase()} :${i.listen_port})`,
        value: i.id,
      })),
    [landingInbounds],
  );

  const reverseTunnelItems = useMemo(
    () =>
      availableEntryTunnels.map((t) => {
        const targetMach = machines.find((m) => m.id === t.target_machine_id);
        return {
          label: `${t.name} → ${targetMach?.name || t.target_machine_id} (127.0.0.1:${t.entry_local_port})`,
          value: t.id,
        };
      }),
    [availableEntryTunnels, machines],
  );

  const handleEntryMachineChange = (nextEntryId: string) => {
    const nextEntryMach = machines.find((m) => m.id === nextEntryId);
    const nextEntryInb = selectPrimaryInboundForMachine(inbounds, nextEntryId);
    const nextLandingId =
      draft.landing_machine_id === nextEntryId
        ? machines.find((m) => m.id !== nextEntryId)?.id ?? ""
        : draft.landing_machine_id;
    const nextLandingInb = nextLandingId
      ? selectPrimaryInboundForMachine(inbounds, nextLandingId)
      : undefined;
    const nextTunnel = reverseTunnels.find(
      (t) => t.entry_machine_id === nextEntryId && t.enabled,
    );

    updateDraft((prev) => {
      const landingChanged = prev.landing_machine_id === nextEntryId;
      return {
        ...prev,
        entry_machine_id: nextEntryId,
        entry_inbound_id: nextEntryInb?.id ?? "",
        detour_outbound_id: "",
        landing_machine_id: nextLandingId,
        landing_inbound_id: landingChanged
          ? nextLandingInb?.id ?? ""
          : prev.landing_inbound_id,
        landing_inbound_source: landingChanged
          ? nextLandingInb
            ? "existing"
            : "create"
          : prev.landing_inbound_source,
        outbound_type: landingChanged ? "" : prev.outbound_type,
        reverse_tunnel_id: nextTunnel?.id ?? "",
        server_addr: nextEntryMach?.public_ip ?? prev.server_addr,
        server_port: nextEntryInb ? String(nextEntryInb.listen_port) : "",
      };
    });
  };

  const handleLandingMachineChange = (nextLandingId: string) => {
    const nextLandingInb = selectPrimaryInboundForMachine(inbounds, nextLandingId);
    updateDraft((prev) => ({
      ...prev,
      landing_machine_id: nextLandingId,
      landing_inbound_id: nextLandingInb?.id ?? "",
      landing_inbound_source: nextLandingInb ? "existing" : "create",
      outbound_type: "",
    }));
  };

  const handleAddHop = () => {
    updateDraft((prev) => ({
      ...prev,
      hops: [
        ...prev.hops,
        createEmptyChainHopDraft(`hop-${Date.now()}-${prev.hops.length + 1}`),
      ],
    }));
  };

  const updateHop = (idx: number, patch: Partial<ChainHopDraft>) => {
    updateDraft((prev) => ({
      ...prev,
      hops: prev.hops.map((h, i) => (i === idx ? { ...h, ...patch } : h)),
    }));
  };

  const removeHop = (idx: number) => {
    updateDraft((prev) => ({
      ...prev,
      hops: prev.hops.filter((_, i) => i !== idx),
    }));
  };

  const toggleRuleSet = (tag: string, checked: boolean) => {
    updateDraft((prev) => {
      const next = checked
        ? Array.from(new Set([...prev.rule_set, tag]))
        : prev.rule_set.filter((t) => t !== tag);
      return { ...prev, rule_set: next };
    });
  };

  const toggleGroup = (groupId: string, checked: boolean) => {
    updateDraft((prev) => {
      const next = checked
        ? Array.from(new Set([...prev.group_ids, groupId]))
        : prev.group_ids.filter((id) => id !== groupId);
      return { ...prev, group_ids: next };
    });
  };

  const buildValidatedPayload = () => {
    const errs = validateRelayChainDraft(draft, {
      machines,
      inbounds,
      outbounds,
      reverseTunnels,
    });
    if (errs.length > 0) {
      setValidationErrors(errs);
      toast.error(errs[0]);
      return null;
    }
    return buildChainRequestPayload(draft, {
      hasEntryInbound: entryInbounds.length > 0,
    });
  };

  const handlePreview = async () => {
    const payload = buildValidatedPayload();
    if (!payload) {
      return;
    }
    setPreviewPending(true);
    try {
      const res = await api.chains.preview(payload);
      setPreviewData(res);
      toast.success("链路预演编译校验通过");
    } catch (err) {
      setPreviewData(null);
      toast.error(err instanceof Error ? err.message : "链路预演失败");
    } finally {
      setPreviewPending(false);
    }
  };

  const handleProvision = async () => {
    const payload = buildValidatedPayload();
    if (!payload) {
      return;
    }
    setProvisionPending(true);
    try {
      const res = await api.chains.provision(payload);
      toast.success(
        `中转链路已下发 (${res.outbounds.length} 个出站 · 链路 ID ${res.chain_id.slice(0, 8)})`,
      );
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "下发中转链路失败");
    } finally {
      setProvisionPending(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <WaypointsIcon className="size-4" />
            新建中转与多跳链路
          </DialogTitle>
          <DialogDescription>
            可视化编排入口边缘服务器、可选中转跳点、落地目标与分流策略，先预演编译再安全下发（支持失败自动回滚）。
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-5">
          {validationErrors.length > 0 ? (
            <Alert variant="destructive">
              <AlertCircleIcon />
              <AlertTitle>配置校验未通过</AlertTitle>
              <AlertDescription>
                <ul className="list-disc pl-4">
                  {validationErrors.map((err, i) => (
                    <li key={i}>{err}</li>
                  ))}
                </ul>
              </AlertDescription>
            </Alert>
          ) : null}

          {/* Section 1: Mode selection */}
          <FieldGroup>
            <Field>
              <FieldLabel>1. 选择落地模式</FieldLabel>
              <div className="grid gap-2 sm:grid-cols-2">
                {CHAIN_MODE_OPTIONS.map((opt) => {
                  const active = draft.mode === opt.value;
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      onClick={() => updateDraft({ mode: opt.value })}
                      className={`flex flex-col gap-1 rounded-lg border p-3 text-left transition-colors ${
                        active
                          ? "border-primary bg-primary/5"
                          : "border-border hover:bg-muted/40"
                      }`}
                    >
                      <span className="text-sm font-medium">{opt.title}</span>
                      <span className="text-xs text-muted-foreground">
                        {opt.desc}
                      </span>
                    </button>
                  );
                })}
              </div>
            </Field>
          </FieldGroup>

          {/* Section 2: Entry Machine & Detour Hops */}
          <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-4">
            <div className="text-sm font-medium">2. 入口边缘服务器与中转跳点</div>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="chain-entry-machine">
                  入口边缘服务器
                </FieldLabel>
                <Select
                  items={machineItems}
                  value={draft.entry_machine_id}
                  onValueChange={(v) => {
                    if (v) handleEntryMachineChange(v);
                  }}
                >
                  <SelectTrigger id="chain-entry-machine" className="w-full">
                    <SelectValue placeholder="选择入口边缘服务器" />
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
                <FieldLabel htmlFor="chain-entry-inbound">
                  入口入站 (用于生成订阅线路)
                </FieldLabel>
                <Select
                  items={entryInboundItems}
                  value={draft.entry_inbound_id}
                  onValueChange={(v) => {
                    const nextId = v ?? "";
                    const inb = entryInbounds.find((i) => i.id === nextId);
                    updateDraft({
                      entry_inbound_id: nextId,
                      server_port: inb ? String(inb.listen_port) : draft.server_port,
                    });
                  }}
                >
                  <SelectTrigger
                    id="chain-entry-inbound"
                    className="w-full"
                    disabled={entryInbounds.length === 0}
                  >
                    <SelectValue placeholder="暂无可用入口入站" />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {entryInboundItems.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            {entryInbounds.length === 0 ? (
              <Alert>
                <AlertCircleIcon />
                <AlertTitle>入口边缘服务器暂无已启用的入站</AlertTitle>
                <AlertDescription>
                  中心节点仍会下发出站与路由规则，但将跳过订阅线路创建与用户组绑定（若需对外提供订阅线路，请先在入口节点添加入站）。
                </AlertDescription>
              </Alert>
            ) : null}

            <Field>
              <FieldLabel htmlFor="chain-detour">
                前置已有出站 (Detour，可选)
              </FieldLabel>
              <Select
                items={entryDetourItems}
                value={draft.detour_outbound_id}
                onValueChange={(v) => updateDraft({ detour_outbound_id: v ?? "" })}
              >
                <SelectTrigger id="chain-detour" className="w-full">
                  <SelectValue placeholder="无前置跳点 (直连下一跳)" />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  <SelectGroup>
                    {entryDetourItems.map((item) => (
                      <SelectItem key={item.value} value={item.value}>
                        {item.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
              <FieldDescription>
                已自动排除 block / selector / urltest 等不可串联类型。
              </FieldDescription>
            </Field>

            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-muted-foreground">
                  附加中转跳点 ({draft.hops.length} 跳)
                </span>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={handleAddHop}
                >
                  <PlusIcon data-icon="inline-start" />
                  添加中转跳点
                </Button>
              </div>

              {draft.hops.map((hop, idx) => (
                <div
                  key={hop.id}
                  className="flex flex-col gap-3 rounded-md border bg-background p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Badge variant="outline">第 {idx + 1} 跳</Badge>
                      <ToggleGroup
                        variant="outline"
                        size="sm"
                        value={[hop.mode]}
                        onValueChange={(vals) => {
                          const nextMode = vals[0] as "existing" | "inline" | undefined;
                          if (nextMode) {
                            updateHop(idx, { mode: nextMode });
                          }
                        }}
                      >
                        <ToggleGroupItem value="inline">新建跳点</ToggleGroupItem>
                        <ToggleGroupItem value="existing">
                          引用已有出站
                        </ToggleGroupItem>
                      </ToggleGroup>
                    </div>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-xs"
                      aria-label={`移除第 ${idx + 1} 跳`}
                      onClick={() => removeHop(idx)}
                    >
                      <Trash2Icon />
                    </Button>
                  </div>

                  {hop.mode === "existing" ? (
                    <Field>
                      <FieldLabel>选择已有出站</FieldLabel>
                      <Select
                        items={entryDetourItems.filter((i) => i.value !== "")}
                        value={hop.outbound_id}
                        onValueChange={(v) => updateHop(idx, { outbound_id: v ?? "" })}
                      >
                        <SelectTrigger className="w-full">
                          <SelectValue placeholder="选择入口服务器上的已有出站" />
                        </SelectTrigger>
                        <SelectContent alignItemWithTrigger={false}>
                          <SelectGroup>
                            {entryDetourItems
                              .filter((i) => i.value !== "")
                              .map((item) => (
                                <SelectItem key={item.value} value={item.value}>
                                  {item.label}
                                </SelectItem>
                              ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </Field>
                  ) : (
                    <div className="flex flex-col gap-3">
                      <div className="grid gap-3 sm:grid-cols-2">
                        <Field>
                          <FieldLabel>跳点协议类型</FieldLabel>
                          <Select
                            items={INLINE_HOP_TYPE_ITEMS}
                            value={hop.type}
                            onValueChange={(v) => {
                              if (!v) return;
                              const nextType = v as OutboundType;
                              const defaultPorts = new Set([
                                "",
                                "443",
                                "1080",
                                "8080",
                                "8388",
                              ]);
                              const nextDefaultPort =
                                nextType === "http"
                                  ? "8080"
                                  : nextType === "socks"
                                    ? "1080"
                                    : nextType === "shadowsocks"
                                      ? "8388"
                                      : "443";
                              updateHop(idx, {
                                type: nextType,
                                tls_enabled:
                                  nextType === "vless" ||
                                  nextType === "trojan" ||
                                  nextType === "hysteria2",
                                server_port: defaultPorts.has(
                                  hop.server_port.trim(),
                                )
                                  ? nextDefaultPort
                                  : hop.server_port,
                              });
                            }}
                          >
                            <SelectTrigger className="w-full">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent alignItemWithTrigger={false}>
                              <SelectGroup>
                                {INLINE_HOP_TYPE_ITEMS.map((item) => (
                                  <SelectItem key={item.value} value={item.value}>
                                    {item.label}
                                  </SelectItem>
                                ))}
                              </SelectGroup>
                            </SelectContent>
                          </Select>
                        </Field>
                        <Field>
                          <FieldLabel>跳点 Tag (可选)</FieldLabel>
                          <Input
                            value={hop.tag}
                            onChange={(e) => updateHop(idx, { tag: e.target.value })}
                            placeholder={`默认 chain-hop-${idx + 1}`}
                          />
                        </Field>
                      </div>

                      {!hop.use_raw_json ? (
                        hop.type === "wireguard" ? (
                          <div className="grid gap-3 sm:grid-cols-2">
                            <Field className="sm:col-span-2">
                              <FieldLabel>WireGuard 私钥 (private_key)</FieldLabel>
                              <Input
                                value={hop.warp_private_key}
                                onChange={(e) =>
                                  updateHop(idx, { warp_private_key: e.target.value })
                                }
                                placeholder="Base64 私钥"
                              />
                            </Field>
                            <Field>
                              <FieldLabel>对端公钥 (public_key)</FieldLabel>
                              <Input
                                value={hop.warp_public_key}
                                onChange={(e) =>
                                  updateHop(idx, { warp_public_key: e.target.value })
                                }
                              />
                            </Field>
                            <Field>
                              <FieldLabel>Endpoint (host:port)</FieldLabel>
                              <Input
                                value={hop.warp_endpoint}
                                onChange={(e) =>
                                  updateHop(idx, { warp_endpoint: e.target.value })
                                }
                              />
                            </Field>
                            <Field className="sm:col-span-2">
                              <FieldLabel>本地隧道地址 (CIDR)</FieldLabel>
                              <Input
                                value={hop.warp_addresses_raw}
                                onChange={(e) =>
                                  updateHop(idx, {
                                    warp_addresses_raw: e.target.value,
                                  })
                                }
                              />
                            </Field>
                          </div>
                        ) : (
                          <div className="grid gap-3 sm:grid-cols-2">
                            <Field>
                              <FieldLabel>远端服务器地址</FieldLabel>
                              <Input
                                value={hop.server}
                                onChange={(e) =>
                                  updateHop(idx, { server: e.target.value })
                                }
                                placeholder="relay.example.com"
                              />
                            </Field>
                            <Field>
                              <FieldLabel>端口</FieldLabel>
                              <Input
                                type="number"
                                min={1}
                                max={65535}
                                value={hop.server_port}
                                onChange={(e) =>
                                  updateHop(idx, { server_port: e.target.value })
                                }
                              />
                            </Field>
                            {hop.type === "vless" ? (
                              <Field className="sm:col-span-2">
                                <FieldLabel>UUID</FieldLabel>
                                <Input
                                  value={hop.uuid}
                                  onChange={(e) =>
                                    updateHop(idx, { uuid: e.target.value })
                                  }
                                />
                              </Field>
                            ) : null}
                            {hop.type === "trojan" || hop.type === "hysteria2" ? (
                              <Field className="sm:col-span-2">
                                <FieldLabel>连接密码</FieldLabel>
                                <Input
                                  type="password"
                                  value={hop.password}
                                  onChange={(e) =>
                                    updateHop(idx, { password: e.target.value })
                                  }
                                />
                              </Field>
                            ) : null}
                            {hop.type === "shadowsocks" ? (
                              <>
                                <Field>
                                  <FieldLabel>加密方式</FieldLabel>
                                  <Select
                                    items={SHADOWSOCKS_METHODS.map((m) => ({
                                      label: m,
                                      value: m,
                                    }))}
                                    value={hop.ss_method}
                                    onValueChange={(v) => {
                                      if (v) updateHop(idx, { ss_method: v });
                                    }}
                                  >
                                    <SelectTrigger className="w-full">
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent alignItemWithTrigger={false}>
                                      <SelectGroup>
                                        {SHADOWSOCKS_METHODS.map((m) => (
                                          <SelectItem key={m} value={m}>
                                            {m}
                                          </SelectItem>
                                        ))}
                                      </SelectGroup>
                                    </SelectContent>
                                  </Select>
                                </Field>
                                <Field>
                                  <FieldLabel>密码</FieldLabel>
                                  <Input
                                    type="password"
                                    value={hop.password}
                                    onChange={(e) =>
                                      updateHop(idx, { password: e.target.value })
                                    }
                                  />
                                </Field>
                              </>
                            ) : null}
                            {hop.type === "socks" || hop.type === "http" ? (
                              <>
                                <Field>
                                  <FieldLabel>用户名 (可选)</FieldLabel>
                                  <Input
                                    value={hop.username}
                                    onChange={(e) =>
                                      updateHop(idx, { username: e.target.value })
                                    }
                                  />
                                </Field>
                                <Field>
                                  <FieldLabel>密码 (可选)</FieldLabel>
                                  <Input
                                    type="password"
                                    value={hop.password}
                                    onChange={(e) =>
                                      updateHop(idx, { password: e.target.value })
                                    }
                                  />
                                </Field>
                                {hop.type === "http" ? (
                                  <>
                                    <Field
                                      orientation="horizontal"
                                      className="sm:col-span-2"
                                    >
                                      <FieldContent>
                                        <FieldLabel>启用 HTTPS TLS</FieldLabel>
                                      </FieldContent>
                                      <Switch
                                        checked={hop.tls_enabled}
                                        onCheckedChange={(c) =>
                                          updateHop(idx, {
                                            tls_enabled: Boolean(c),
                                          })
                                        }
                                      />
                                    </Field>
                                    {hop.tls_enabled ? (
                                      <Field className="sm:col-span-2">
                                        <FieldLabel>TLS SNI (可选)</FieldLabel>
                                        <Input
                                          value={hop.server_name}
                                          onChange={(e) =>
                                            updateHop(idx, {
                                              server_name: e.target.value,
                                            })
                                          }
                                          placeholder="relay.example.com"
                                        />
                                      </Field>
                                    ) : null}
                                  </>
                                ) : null}
                              </>
                            ) : null}
                            {hop.type === "vless" ||
                            hop.type === "trojan" ||
                            hop.type === "hysteria2" ? (
                              <Field>
                                <FieldLabel>TLS SNI (可选)</FieldLabel>
                                <Input
                                  value={hop.server_name}
                                  onChange={(e) =>
                                    updateHop(idx, { server_name: e.target.value })
                                  }
                                  placeholder="relay.example.com"
                                />
                              </Field>
                            ) : null}
                          </div>
                        )
                      ) : (
                        <Textarea
                          rows={4}
                          className="font-mono text-xs"
                          value={hop.raw_settings_json}
                          onChange={(e) =>
                            updateHop(idx, { raw_settings_json: e.target.value })
                          }
                        />
                      )}

                      <Field orientation="horizontal">
                        <FieldContent>
                          <FieldLabel className="text-xs text-muted-foreground">
                            使用高级原始 JSON 编辑该跳点参数
                          </FieldLabel>
                        </FieldContent>
                        <Switch
                          checked={hop.use_raw_json}
                          onCheckedChange={(checked) =>
                            updateHop(idx, { use_raw_json: Boolean(checked) })
                          }
                        />
                      </Field>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Section 3: Mode-specific Landing Target */}
          <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-4">
            <div className="text-sm font-medium">3. 落地目标与出口参数</div>

            {draft.mode === "edgelink_machine" ? (
              <div className="flex flex-col gap-3">
                <Field>
                  <FieldLabel htmlFor="chain-landing-machine">
                    落地边缘服务器
                  </FieldLabel>
                  <Select
                    items={landingMachineItems}
                    value={draft.landing_machine_id}
                    onValueChange={(v) => {
                      if (v) handleLandingMachineChange(v);
                    }}
                  >
                    <SelectTrigger id="chain-landing-machine" className="w-full">
                      <SelectValue placeholder="选择落地边缘服务器" />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {landingMachineItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                <Field>
                  <FieldLabel>落地入站来源</FieldLabel>
                  <ToggleGroup
                    variant="outline"
                    spacing={2}
                    value={[draft.landing_inbound_source]}
                    onValueChange={(vals) => {
                      const next = vals[0] as "existing" | "create" | undefined;
                      if (next) {
                        updateDraft({ landing_inbound_source: next });
                      }
                    }}
                  >
                    <ToggleGroupItem
                      value="existing"
                      disabled={landingInbounds.length === 0}
                    >
                      选择落地机已有入站 ({landingInbounds.length})
                    </ToggleGroupItem>
                    <ToggleGroupItem value="create">
                      自动新建专用中继入站
                    </ToggleGroupItem>
                  </ToggleGroup>
                  {landingInbounds.length === 0 ? (
                    <FieldDescription>
                      当前落地边缘服务器暂无已启用的入站，请使用「自动新建专用中继入站」或先在入站管理页面创建入站。
                    </FieldDescription>
                  ) : null}
                </Field>

                {draft.landing_inbound_source === "existing" ? (
                  <Field>
                    <FieldLabel htmlFor="chain-landing-inbound">
                      落地边缘服务器入站
                    </FieldLabel>
                    <Select
                      items={landingInboundItems}
                      value={draft.landing_inbound_id}
                      onValueChange={(v) =>
                        updateDraft({
                          landing_inbound_id: v ?? "",
                          outbound_type: "",
                        })
                      }
                    >
                      <SelectTrigger
                        id="chain-landing-inbound"
                        className="w-full"
                        disabled={landingInbounds.length === 0}
                      >
                        <SelectValue placeholder="该落地机暂无可用入站，请切换为自动新建" />
                      </SelectTrigger>
                      <SelectContent alignItemWithTrigger={false}>
                        <SelectGroup>
                          {landingInboundItems.map((item) => (
                            <SelectItem key={item.value} value={item.value}>
                              {item.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </Field>
                ) : (
                  <div className="grid gap-3 rounded-md border bg-background p-3 sm:grid-cols-3">
                    <Field>
                      <FieldLabel>入站协议</FieldLabel>
                      <Select
                        items={LANDING_PROTOCOL_ITEMS}
                        value={draft.landing_inbound_protocol}
                        onValueChange={(v) => {
                          if (!v) return;
                          const proto = v as "vless" | "trojan";
                          updateDraft({
                            landing_inbound_protocol: proto,
                            landing_inbound_tls_mode:
                              proto === "vless" ? draft.landing_inbound_tls_mode : "none",
                            outbound_type: "",
                          });
                        }}
                      >
                        <SelectTrigger className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent alignItemWithTrigger={false}>
                          <SelectGroup>
                            {LANDING_PROTOCOL_ITEMS.map((item) => (
                              <SelectItem key={item.value} value={item.value}>
                                {item.label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </Field>

                    <Field>
                      <FieldLabel>监听端口</FieldLabel>
                      <Input
                        type="number"
                        min={1}
                        max={65535}
                        value={draft.landing_inbound_port}
                        onChange={(e) =>
                          updateDraft({ landing_inbound_port: e.target.value })
                        }
                      />
                    </Field>

                    <Field>
                      <FieldLabel>TLS 模式</FieldLabel>
                      <Select
                        items={[
                          ...(draft.landing_inbound_protocol === "vless"
                            ? [{ label: "Reality 伪装", value: "reality" }]
                            : []),
                          { label: "无 TLS (明文/仅隧道内网)", value: "none" },
                        ]}
                        value={draft.landing_inbound_tls_mode}
                        onValueChange={(v) => {
                          if (v === "none" || v === "reality") {
                            updateDraft({ landing_inbound_tls_mode: v });
                          }
                        }}
                      >
                        <SelectTrigger className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent alignItemWithTrigger={false}>
                          <SelectGroup>
                            {draft.landing_inbound_protocol === "vless" ? (
                              <SelectItem value="reality">Reality 伪装</SelectItem>
                            ) : null}
                            <SelectItem value="none">无 TLS</SelectItem>
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </Field>

                    {draft.landing_inbound_tls_mode === "reality" ? (
                      <>
                        <Field>
                          <FieldLabel>Reality SNI</FieldLabel>
                          <Input
                            value={draft.landing_inbound_server_name}
                            onChange={(e) =>
                              updateDraft({
                                landing_inbound_server_name: e.target.value,
                              })
                            }
                          />
                        </Field>
                        <Field>
                          <FieldLabel>回落握手目标</FieldLabel>
                          <Input
                            value={draft.landing_inbound_handshake_server}
                            onChange={(e) =>
                              updateDraft({
                                landing_inbound_handshake_server: e.target.value,
                              })
                            }
                          />
                        </Field>
                        <Field>
                          <FieldLabel>握手端口</FieldLabel>
                          <Input
                            type="number"
                            value={draft.landing_inbound_handshake_port}
                            onChange={(e) =>
                              updateDraft({
                                landing_inbound_handshake_port: e.target.value,
                              })
                            }
                          />
                        </Field>
                      </>
                    ) : null}
                    <p className="text-xs text-muted-foreground sm:col-span-3">
                      自动新建中继入站支持 VLESS（Reality / 无 TLS）与 Trojan（无 TLS）；如需 Hysteria2 落地（需绑定 TLS 证书），请先在落地边缘服务器创建 Hysteria2 入站后再选择「选择落地机已有入站」。
                    </p>
                  </div>
                )}

                <p className="text-xs text-muted-foreground">
                  中心节点将自动在落地入站注入专属中继凭证（不计入用户计费统计），并保持在落地边缘服务器本地完成最终 DNS 解析。
                </p>
              </div>
            ) : null}

            {draft.mode === "reverse_tunnel" ? (
              <div className="flex flex-col gap-3">
                <Field>
                  <FieldLabel htmlFor="chain-reverse-tunnel">
                    选择入口边缘服务器的反向隧道
                  </FieldLabel>
                  <Select
                    items={reverseTunnelItems}
                    value={draft.reverse_tunnel_id}
                    onValueChange={(v) =>
                      updateDraft({ reverse_tunnel_id: v ?? "" })
                    }
                  >
                    <SelectTrigger
                      id="chain-reverse-tunnel"
                      className="w-full"
                      disabled={availableEntryTunnels.length === 0}
                    >
                      <SelectValue placeholder="当前入口边缘服务器暂无已启用的反向隧道" />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {reverseTunnelItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                <Field>
                  <FieldLabel>隧道转发方式</FieldLabel>
                  <ToggleGroup
                    variant="outline"
                    spacing={2}
                    value={[draft.reverse_tunnel_forward_mode]}
                    onValueChange={(vals) => {
                      const next = vals[0] as "auto" | "direct" | undefined;
                      if (next) {
                        updateDraft({ reverse_tunnel_forward_mode: next });
                      }
                    }}
                  >
                    <ToggleGroupItem value="auto">
                      自动匹配目标入站协议并注入中继凭证
                    </ToggleGroupItem>
                    <ToggleGroupItem value="direct">
                      direct 本地回环直转 (127.0.0.1:本地端口)
                    </ToggleGroupItem>
                  </ToggleGroup>
                </Field>
              </div>
            ) : null}

            {draft.mode === "warp" ? (
              <div className="grid gap-3 sm:grid-cols-2">
                <Field className="sm:col-span-2">
                  <FieldLabel htmlFor="chain-warp-priv">
                    WARP WireGuard 私钥 (private_key)
                  </FieldLabel>
                  <Input
                    id="chain-warp-priv"
                    value={draft.warp_private_key}
                    onChange={(e) =>
                      updateDraft({ warp_private_key: e.target.value })
                    }
                    placeholder="必填：44 位 Base64 私钥"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="chain-warp-pub">对端公钥</FieldLabel>
                  <Input
                    id="chain-warp-pub"
                    value={draft.warp_public_key}
                    onChange={(e) =>
                      updateDraft({ warp_public_key: e.target.value })
                    }
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="chain-warp-ep">WARP 端点 (host:port)</FieldLabel>
                  <Input
                    id="chain-warp-ep"
                    value={draft.warp_endpoint}
                    onChange={(e) =>
                      updateDraft({ warp_endpoint: e.target.value })
                    }
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="chain-warp-addr">隧道本地 IP (逗号分隔)</FieldLabel>
                  <Input
                    id="chain-warp-addr"
                    value={draft.warp_addresses_raw}
                    onChange={(e) =>
                      updateDraft({ warp_addresses_raw: e.target.value })
                    }
                  />
                </Field>
                <div className="grid grid-cols-2 gap-2">
                  <Field>
                    <FieldLabel htmlFor="chain-warp-res">Reserved (可选)</FieldLabel>
                    <Input
                      id="chain-warp-res"
                      value={draft.warp_reserved_raw}
                      onChange={(e) =>
                        updateDraft({ warp_reserved_raw: e.target.value })
                      }
                      placeholder="例如: 12, 34, 56"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="chain-warp-mtu">MTU</FieldLabel>
                    <Input
                      id="chain-warp-mtu"
                      type="number"
                      value={draft.warp_mtu}
                      onChange={(e) => updateDraft({ warp_mtu: e.target.value })}
                    />
                  </Field>
                </div>
              </div>
            ) : null}

            {draft.mode === "residential_socks" ? (
              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel>代理协议</FieldLabel>
                  <Select
                    items={SOCKS_TYPE_ITEMS}
                    value={draft.socks_type}
                    onValueChange={(v) => {
                      if (v === "socks" || v === "http") {
                        updateDraft({
                          socks_type: v,
                          socks_port: v === "http" ? "8080" : "1080",
                        });
                      }
                    }}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {SOCKS_TYPE_ITEMS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                {draft.socks_type === "socks" ? (
                  <Field>
                    <FieldLabel>SOCKS 版本</FieldLabel>
                    <Select
                      items={SOCKS_VERSION_ITEMS}
                      value={draft.socks_version}
                      onValueChange={(v) =>
                        updateDraft({ socks_version: v ?? "5" })
                      }
                    >
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent alignItemWithTrigger={false}>
                        <SelectGroup>
                          {SOCKS_VERSION_ITEMS.map((item) => (
                            <SelectItem key={item.value} value={item.value}>
                              {item.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </Field>
                ) : (
                  <div />
                )}

                <Field>
                  <FieldLabel htmlFor="chain-socks-server">住宅代理主机</FieldLabel>
                  <Input
                    id="chain-socks-server"
                    value={draft.socks_server}
                    onChange={(e) =>
                      updateDraft({ socks_server: e.target.value })
                    }
                    placeholder="res-ip.example.com"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="chain-socks-port">端口</FieldLabel>
                  <Input
                    id="chain-socks-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={draft.socks_port}
                    onChange={(e) => updateDraft({ socks_port: e.target.value })}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="chain-socks-user">用户名 (可选)</FieldLabel>
                  <Input
                    id="chain-socks-user"
                    value={draft.socks_username}
                    onChange={(e) =>
                      updateDraft({ socks_username: e.target.value })
                    }
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="chain-socks-pass">密码 (可选)</FieldLabel>
                  <Input
                    id="chain-socks-pass"
                    type="password"
                    value={draft.socks_password}
                    onChange={(e) =>
                      updateDraft({ socks_password: e.target.value })
                    }
                  />
                </Field>
              </div>
            ) : null}

            <div className="grid gap-3 border-t pt-3 sm:grid-cols-3">
              <Field>
                <FieldLabel htmlFor="chain-outbound-tag">
                  落地出站 Tag (可选)
                </FieldLabel>
                <Input
                  id="chain-outbound-tag"
                  value={draft.outbound_tag}
                  onChange={(e) => updateDraft({ outbound_tag: e.target.value })}
                  placeholder="自动生成"
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="chain-group-type">策略组封装 (可选)</FieldLabel>
                <Select
                  items={GROUP_OUTBOUND_ITEMS}
                  value={draft.group_outbound_type}
                  onValueChange={(v) =>
                    updateDraft({
                      group_outbound_type: (v ?? "") as "" | "selector" | "urltest",
                    })
                  }
                >
                  <SelectTrigger id="chain-group-type" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {GROUP_OUTBOUND_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
              <Field>
                <FieldLabel htmlFor="chain-group-tag">策略组 Tag (可选)</FieldLabel>
                <Input
                  id="chain-group-tag"
                  value={draft.group_outbound_tag}
                  disabled={!draft.group_outbound_type}
                  onChange={(e) =>
                    updateDraft({ group_outbound_tag: e.target.value })
                  }
                  placeholder="自动拼接 -group"
                />
              </Field>
            </div>
          </div>

          {/* Section 4: Route Split Presets & Logical Node */}
          <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-4">
            <div className="text-sm font-medium">4. 分流策略与订阅线路</div>

            <div className="grid gap-4 sm:grid-cols-3">
              <Field className="sm:col-span-2">
                <FieldLabel>分流模式</FieldLabel>
                <ToggleGroup
                  variant="outline"
                  spacing={2}
                  value={[draft.route_mode]}
                  onValueChange={(vals) => {
                    const next = vals[0] as ChainRouteMode | undefined;
                    if (!next) return;
                    updateDraft((prev) => ({
                      ...prev,
                      route_mode: next,
                      rule_set:
                        next === "ai_split"
                          ? prev.rule_set.length > 0
                            ? prev.rule_set
                            : ["geosite-openai", "geosite-anthropic"]
                          : next === "rule_set"
                            ? prev.rule_set
                            : [],
                      extra_rule_set_raw:
                        next === "inbound" || next === "custom"
                          ? ""
                          : prev.extra_rule_set_raw,
                    }));
                  }}
                >
                  <ToggleGroupItem value="ai_split">AI 高风控分流</ToggleGroupItem>
                  <ToggleGroupItem value="rule_set">按规则集</ToggleGroupItem>
                  <ToggleGroupItem value="inbound">按入站全转</ToggleGroupItem>
                  <ToggleGroupItem value="custom">自定义域名/IP</ToggleGroupItem>
                </ToggleGroup>
              </Field>

              <Field>
                <FieldLabel htmlFor="chain-route-priority">路由优先级</FieldLabel>
                <Input
                  id="chain-route-priority"
                  type="number"
                  min={0}
                  value={draft.route_priority}
                  onChange={(e) =>
                    updateDraft({ route_priority: e.target.value })
                  }
                />
              </Field>
            </div>

            {draft.route_mode === "ai_split" || draft.route_mode === "rule_set" ? (
              <div className="flex flex-col gap-2">
                <span className="text-xs font-medium text-muted-foreground">
                  选择内置 Rule-Set（sing-box 1.14 远程二进制规则集，中心节点自动合成）
                </span>
                <div className="grid gap-2 sm:grid-cols-2">
                  {ruleSetCatalog.map((rs) => {
                    const checked = draft.rule_set.includes(rs.tag);
                    return (
                      <Field
                        key={rs.tag}
                        orientation="horizontal"
                        className="rounded-md border bg-background px-2.5 py-2"
                      >
                        <Checkbox
                          id={`chain-rs-${rs.tag}`}
                          checked={checked}
                          onCheckedChange={(c) => toggleRuleSet(rs.tag, Boolean(c))}
                        />
                        <FieldLabel
                          htmlFor={`chain-rs-${rs.tag}`}
                          className="flex flex-1 cursor-pointer items-center justify-between gap-2 text-xs"
                        >
                          <span>{rs.name}</span>
                          <Badge variant="outline" className="font-mono text-[10px]">
                            {rs.tag}
                          </Badge>
                        </FieldLabel>
                      </Field>
                    );
                  })}
                </div>
                <Field>
                  <FieldLabel htmlFor="chain-extra-rs">
                    附加 Rule-Set Tag (可选，逗号分隔)
                  </FieldLabel>
                  <Input
                    id="chain-extra-rs"
                    value={draft.extra_rule_set_raw}
                    onChange={(e) =>
                      updateDraft({ extra_rule_set_raw: e.target.value })
                    }
                    placeholder="geosite-youtube, geosite-netflix"
                  />
                </Field>
              </div>
            ) : null}

            <div className="grid gap-3 sm:grid-cols-3">
              <Field>
                <FieldLabel htmlFor="chain-domain-suffix">
                  域名后缀 (可选)
                </FieldLabel>
                <Input
                  id="chain-domain-suffix"
                  value={draft.domain_suffix_raw}
                  onChange={(e) =>
                    updateDraft({ domain_suffix_raw: e.target.value })
                  }
                  placeholder="openai.com, claude.ai"
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="chain-domain">精确域名 (可选)</FieldLabel>
                <Input
                  id="chain-domain"
                  value={draft.domain_raw}
                  onChange={(e) => updateDraft({ domain_raw: e.target.value })}
                  placeholder="api.openai.com"
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="chain-ip-cidr">IP CIDR (可选)</FieldLabel>
                <Input
                  id="chain-ip-cidr"
                  value={draft.ip_cidr_raw}
                  onChange={(e) => updateDraft({ ip_cidr_raw: e.target.value })}
                  placeholder="10.0.0.0/8"
                />
              </Field>
            </div>

            <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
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
                <CodeIcon data-icon="inline-start" />
                高级模式：自定义匹配条件 JSON (route_match_json)
                <ChevronDownIcon
                  data-icon="inline-end"
                  className={`transition-transform ${advancedOpen ? "rotate-180" : ""}`}
                />
              </CollapsibleTrigger>
              <CollapsibleContent className="flex flex-col gap-3 pt-2">
                <Field orientation="horizontal">
                  <FieldContent>
                    <FieldLabel htmlFor="chain-use-raw-route">
                      附加/覆盖原始 route_match_json
                    </FieldLabel>
                  </FieldContent>
                  <Switch
                    id="chain-use-raw-route"
                    checked={draft.use_raw_route_match}
                    onCheckedChange={(c) =>
                      updateDraft({ use_raw_route_match: Boolean(c) })
                    }
                  />
                </Field>
                <Textarea
                  rows={4}
                  className="font-mono text-xs"
                  value={draft.route_match_json}
                  onChange={(e) =>
                    updateDraft({ route_match_json: e.target.value })
                  }
                  disabled={!draft.use_raw_route_match}
                />
              </CollapsibleContent>
            </Collapsible>

            {entryInbounds.length > 0 ? (
              <div className="flex flex-col gap-3 border-t pt-3">
                <div className="grid gap-3 sm:grid-cols-4">
                  <Field className="sm:col-span-2">
                    <FieldLabel htmlFor="chain-node-name">
                      订阅线路名称 (可选)
                    </FieldLabel>
                    <Input
                      id="chain-node-name"
                      value={draft.node_name}
                      onChange={(e) => updateDraft({ node_name: e.target.value })}
                      placeholder="例如: HK→US AI 专线"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="chain-server-addr">客户端连接地址</FieldLabel>
                    <Input
                      id="chain-server-addr"
                      value={draft.server_addr}
                      onChange={(e) =>
                        updateDraft({ server_addr: e.target.value })
                      }
                      placeholder={entryMachine?.public_ip || "入口域名/IP"}
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="chain-rate">倍率</FieldLabel>
                    <Input
                      id="chain-rate"
                      type="number"
                      step="0.1"
                      min="0.1"
                      value={draft.rate}
                      onChange={(e) => updateDraft({ rate: e.target.value })}
                    />
                  </Field>
                </div>

                {groups.length > 0 ? (
                  <div className="flex flex-col gap-2">
                    <span className="text-xs font-medium text-muted-foreground">
                      增量授权用户组（仅追加，不覆盖现有授权线路）
                    </span>
                    <div className="flex flex-wrap gap-2">
                      {groups.map((grp) => (
                        <Field
                          key={grp.id}
                          orientation="horizontal"
                          className="w-fit rounded-md border bg-background px-2.5 py-1.5"
                        >
                          <Checkbox
                            id={`chain-grp-${grp.id}`}
                            checked={draft.group_ids.includes(grp.id)}
                            onCheckedChange={(c) =>
                              toggleGroup(grp.id, Boolean(c))
                            }
                          />
                          <FieldLabel
                            htmlFor={`chain-grp-${grp.id}`}
                            className="cursor-pointer text-xs"
                          >
                            {grp.name}
                          </FieldLabel>
                        </Field>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>

          {/* Section 5: Live Dry-Run Preview Panel */}
          {previewData ? (
            <div className="flex flex-col gap-3 rounded-lg border border-primary/30 bg-primary/5 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm font-medium">
                  预演编译结果（未写入数据库）
                </span>
                <div className="flex items-center gap-2">
                  <Badge variant={previewData.valid ? "default" : "destructive"}>
                    {previewData.valid ? "编译校验通过" : "校验未通过"}
                  </Badge>
                  {previewData.singbox_diff_summary.relay_user_injected ? (
                    <Badge variant="secondary">中继免计费凭证已注入</Badge>
                  ) : null}
                </div>
              </div>

              {/* Visual Hop Topology */}
              <div className="flex flex-wrap items-center gap-1.5 rounded-md border bg-background p-2.5 text-xs">
                <Badge variant="outline">
                  入口: {entryMachine?.name || previewData.entry_machine_id}
                </Badge>
                {previewData.hops.map((hop, idx) => (
                  <span key={`${hop.tag}-${idx}`} className="flex items-center gap-1.5">
                    <ArrowRightIcon className="size-3.5 text-muted-foreground" />
                    <Badge
                      variant={hop.role === "landing" ? "default" : "secondary"}
                      className="font-mono"
                    >
                      {hop.tag} ({hop.type})
                    </Badge>
                  </span>
                ))}
                <ArrowRightIcon className="size-3.5 text-muted-foreground" />
                <Badge variant="outline">
                  {landingMachine
                    ? `${landingMachine.name} · 落地本机 DNS`
                    : draft.mode === "warp"
                      ? "Cloudflare WARP · 远端 DNS"
                      : draft.mode === "residential_socks"
                        ? "住宅代理出口"
                        : "落地目标 · 落地本机 DNS"}
                </Badge>
              </div>

              <div className="grid gap-2 text-xs text-muted-foreground sm:grid-cols-2">
                <div>
                  入口 sing-box SHA256:{" "}
                  <span className="font-mono text-foreground">
                    {previewData.singbox_diff_summary.entry_singbox_sha256.slice(0, 16)}
                  </span>{" "}
                  (DNS: {previewData.singbox_diff_summary.entry_dns_mode})
                </div>
                {previewData.singbox_diff_summary.landing_singbox_sha256 ? (
                  <div>
                    落地 sing-box SHA256:{" "}
                    <span className="font-mono text-foreground">
                      {previewData.singbox_diff_summary.landing_singbox_sha256.slice(0, 16)}
                    </span>{" "}
                    (DNS: {previewData.singbox_diff_summary.landing_dns_mode})
                  </div>
                ) : null}
              </div>

              <div className="flex flex-wrap gap-2 text-xs">
                <Badge variant="outline">
                  新增/更新入站: {previewData.planned_resources.inbounds.length}
                </Badge>
                <Badge variant="outline">
                  出站: {previewData.planned_resources.outbounds.length}
                </Badge>
                <Badge variant="outline">
                  路由规则: {previewData.planned_resources.route_rules.length}
                </Badge>
                <Badge variant="outline">
                  订阅线路: {previewData.planned_resources.nodes.length}
                </Badge>
                <Badge variant="outline">
                  增量用户组: {previewData.planned_resources.group_bindings.length}
                </Badge>
                {previewData.singbox_diff_summary.rule_sets.map((rs) => (
                  <Badge key={rs} variant="secondary" className="font-mono">
                    {rs}
                  </Badge>
                ))}
              </div>

              {previewData.warnings.length > 0 ? (
                <Alert>
                  <AlertCircleIcon />
                  <AlertTitle>预演提示</AlertTitle>
                  <AlertDescription>
                    <ul className="list-disc pl-4">
                      {previewData.warnings.map((w, i) => (
                        <li key={i}>{w}</li>
                      ))}
                    </ul>
                  </AlertDescription>
                </Alert>
              ) : null}
            </div>
          ) : null}
        </div>

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            disabled={previewPending || provisionPending}
            onClick={() => onOpenChange(false)}
          >
            取消
          </Button>
          <Button
            type="button"
            variant="secondary"
            disabled={previewPending || provisionPending}
            onClick={() => void handlePreview()}
          >
            {previewPending ? (
              <Spinner data-icon="inline-start" />
            ) : (
              <EyeIcon data-icon="inline-start" />
            )}
            预演链路 (Dry-Run)
          </Button>
          <Button
            type="button"
            disabled={previewPending || provisionPending}
            onClick={() => void handleProvision()}
          >
            {provisionPending ? <Spinner data-icon="inline-start" /> : null}
            确认并下发
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
