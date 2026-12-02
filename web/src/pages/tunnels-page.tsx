import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  ArrowRightIcon,
  ChevronDownIcon,
  CodeIcon,
  GitForkIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  RouteIcon,
  SplitIcon,
  Trash2Icon,
  WaypointsIcon,
} from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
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
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { RelayChainDialog } from "@/components/tunnels/relay-chain-dialog";
import { api } from "@/lib/api-client";
import { safeJsonParse } from "@/lib/format";
import {
  buildReverseTunnelDefaults,
  formatTunnelProtocolsLabel,
  formatTunnelTransportLabel,
  generateTunnelWsPath,
  isLoopbackTunnelBindAddr,
  listEntryNginxHttpsDomains,
  normalizeReverseTunnelSubmitBindAddr,
  validateReverseTunnelDraft,
} from "@/lib/phase2-helpers";
import {
  applyOutboundTemplatePreset,
  BUILTIN_ROUTE_PRESET_FALLBACK,
  BUILTIN_RULE_SET_FALLBACK,
  buildOutboundTemplateSettings,
  buildRouteRuleMatchObject,
  createDefaultOutboundFormState,
  isOutboundTrueDirect,
  NON_DETOURABLE_OUTBOUND_TYPES,
  OUTBOUND_TYPE_ITEMS,
  parseOutboundSettingsToForm,
  parseRouteRuleMatchObject,
  SHADOWSOCKS_METHODS,
  summarizeRouteMatchJSON,
  validateOutboundDraft,
  validateRouteRuleMatchForm,
  validateRouteRuleMatchJSON,
  type OutboundFormState,
  type OutboundTemplateKind,
  type RoutePresetKind,
  type RouteRuleMatchFormState,
} from "@/lib/phase3-helpers";
import type {
  CertificateView,
  ChainListItem,
  ChainPresetsResponse,
  Inbound,
  Machine,
  MachineTelemetry,
  NginxConfig,
  Outbound,
  OutboundType,
  ReverseTunnel,
  ReverseTunnelPayload,
  RouteRule,
  TunnelProtocolMode,
  TunnelTelemetry,
  TunnelTransport,
  UserGroup,
} from "@/types/api";

function ChainStatusBadge({ status }: { status: string }) {
  switch (status) {
    case "active":
      return <Badge variant="default">运行中</Badge>;
    case "offline":
      return <Badge variant="secondary">边缘节点离线</Badge>;
    case "degraded":
      return <Badge variant="destructive">部分资源停用</Badge>;
    default:
      return <Badge variant="outline">{status || "unknown"}</Badge>;
  }
}

function formatChainModeLabel(mode: string): string {
  switch (mode) {
    case "edgelink_machine":
      return "边缘机中转";
    case "reverse_tunnel":
      return "反向隧道";
    case "warp":
      return "Cloudflare WARP";
    case "residential_socks":
      return "住宅代理";
    default:
      return mode;
  }
}

function formatChainRouteModeLabel(routeMode: string): string {
  switch (routeMode) {
    case "ai_split":
      return "AI 分流";
    case "rule_set":
      return "Rule-Set 规则集";
    case "inbound":
      return "按入站全转";
    case "custom":
      return "自定义匹配";
    default:
      return routeMode || "默认";
  }
}

function TunnelStatusBadge({ status }: { status: string }) {
  switch (status) {
    case "connected":
      return <Badge variant="default">已连接</Badge>;
    case "connecting":
    case "reconnecting":
      return <Badge variant="outline">连接中</Badge>;
    case "error":
    case "failed":
      return <Badge variant="destructive">异常</Badge>;
    default:
      return <Badge variant="secondary">{status || "pending"}</Badge>;
  }
}

export function TunnelsPage() {
  const [activeTab, setActiveTab] = useState<
    "chains" | "tunnels" | "outbounds" | "routes"
  >("chains");
  const [machineFilter, setMachineFilter] = useState("all");
  const [loading, setLoading] = useState(true);

  const [machines, setMachines] = useState<Machine[]>([]);
  const [inbounds, setInbounds] = useState<Inbound[]>([]);
  const [tunnels, setTunnels] = useState<ReverseTunnel[]>([]);
  const [outbounds, setOutbounds] = useState<Outbound[]>([]);
  const [routeRules, setRouteRules] = useState<RouteRule[]>([]);
  const [chains, setChains] = useState<ChainListItem[]>([]);
  const [chainPresets, setChainPresets] = useState<ChainPresetsResponse | null>(
    null,
  );
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [nginxConfigs, setNginxConfigs] = useState<NginxConfig[]>([]);
  const [certificates, setCertificates] = useState<CertificateView[]>([]);
  const [chainDialogOpen, setChainDialogOpen] = useState(false);

  // Reverse tunnel dialog state
  const [tunnelDialogOpen, setTunnelDialogOpen] = useState(false);
  const [editingTunnel, setEditingTunnel] = useState<ReverseTunnel | null>(null);
  const [deletingTunnel, setDeletingTunnel] = useState<ReverseTunnel | null>(null);
  const [tunnelDeletePending, setTunnelDeletePending] = useState(false);

  // Outbound dialog state
  const [outboundDialogOpen, setOutboundDialogOpen] = useState(false);
  const [editingOutbound, setEditingOutbound] = useState<Outbound | null>(null);
  const [deletingOutbound, setDeletingOutbound] = useState<Outbound | null>(null);
  const [outboundDeletePending, setOutboundDeletePending] = useState(false);

  // Route rule dialog state
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<RouteRule | null>(null);
  const [deletingRule, setDeletingRule] = useState<RouteRule | null>(null);
  const [ruleDeletePending, setRuleDeletePending] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [
        mList,
        inbList,
        tunList,
        outList,
        ruleList,
        chainList,
        presetRes,
        groupList,
        nginxList,
        certList,
      ] = await Promise.all([
        api.machines.list(),
        api.inbounds.list(),
        api.reverseTunnels.list(),
        api.outbounds.list(),
        api.routeRules.list(),
        api.chains.list().catch(() => [] as ChainListItem[]),
        api.chains.presets().catch(() => null),
        api.groups.list().catch(() => [] as UserGroup[]),
        api.nginxConfigs.list().catch(() => [] as NginxConfig[]),
        api.certificates.list().catch(() => [] as CertificateView[]),
      ]);
      setMachines(mList);
      setInbounds(inbList);
      setTunnels(tunList);
      setOutbounds(outList);
      setRouteRules(ruleList);
      setChains(chainList);
      setChainPresets(presetRes);
      setGroups(groupList);
      setNginxConfigs(nginxList);
      setCertificates(certList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载反向隧道与路由配置失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const filteredChains = useMemo(() => {
    if (machineFilter === "all") {
      return chains;
    }
    return chains.filter(
      (c) =>
        c.entry_machine_id === machineFilter ||
        c.landing_machine_id === machineFilter,
    );
  }, [chains, machineFilter]);

  const filteredTunnels = useMemo(() => {
    if (machineFilter === "all") {
      return tunnels;
    }
    return tunnels.filter(
      (t) =>
        t.entry_machine_id === machineFilter ||
        t.target_machine_id === machineFilter,
    );
  }, [tunnels, machineFilter]);

  const filteredOutbounds = useMemo(() => {
    if (machineFilter === "all") {
      return outbounds;
    }
    return outbounds.filter((o) => o.machine_id === machineFilter);
  }, [outbounds, machineFilter]);

  const filteredRouteRules = useMemo(() => {
    if (machineFilter === "all") {
      return routeRules;
    }
    return routeRules.filter((r) => r.machine_id === machineFilter);
  }, [routeRules, machineFilter]);

  const machineMap = useMemo(
    () => new Map(machines.map((m) => [m.id, m])),
    [machines],
  );
  const inboundMap = useMemo(
    () => new Map(inbounds.map((i) => [i.id, i])),
    [inbounds],
  );
  const outboundMap = useMemo(
    () => new Map(outbounds.map((o) => [o.id, o])),
    [outbounds],
  );

  // Merge live tunnel telemetry reported in machines.telemetry_json when available
  const liveTunnelTelemetryMap = useMemo(() => {
    const map = new Map<string, TunnelTelemetry>();
    for (const m of machines) {
      const tel = safeJsonParse<MachineTelemetry>(m.telemetry_json, {});
      for (const t of tel.tunnels ?? []) {
        if (!map.has(t.id) || t.status === "connected") {
          map.set(t.id, t);
        }
      }
    }
    return map;
  }, [machines]);

  const filterItems = useMemo(
    () => [
      { label: "全部边缘服务器", value: "all" },
      ...machines.map((m) => ({ label: m.name, value: m.id })),
    ],
    [machines],
  );

  const handleToggleTunnel = async (tun: ReverseTunnel, nextEnabled: boolean) => {
    try {
      await api.reverseTunnels.update(tun.id, { enabled: nextEnabled });
      toast.success(`反向隧道 ${tun.name} 已${nextEnabled ? "启用" : "停用"}`);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "更新反向隧道状态失败");
    }
  };

  const handleToggleOutbound = async (out: Outbound, nextEnabled: boolean) => {
    try {
      await api.outbounds.update(out.id, { enabled: nextEnabled });
      toast.success(`出站 ${out.tag} 已${nextEnabled ? "启用" : "停用"}`);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "更新出站状态失败");
    }
  };

  const handleToggleRule = async (rule: RouteRule, nextEnabled: boolean) => {
    try {
      await api.routeRules.update(rule.id, { enabled: nextEnabled });
      toast.success(`路由规则已${nextEnabled ? "启用" : "停用"}`);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "更新路由规则状态失败");
    }
  };

  const handleDeleteTunnel = async () => {
    if (!deletingTunnel) {
      return;
    }
    setTunnelDeletePending(true);
    try {
      await api.reverseTunnels.delete(deletingTunnel.id);
      toast.success(`反向隧道 ${deletingTunnel.name} 已删除`);
      setDeletingTunnel(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除反向隧道失败");
    } finally {
      setTunnelDeletePending(false);
    }
  };

  const handleDeleteOutbound = async () => {
    if (!deletingOutbound) {
      return;
    }
    setOutboundDeletePending(true);
    try {
      await api.outbounds.delete(deletingOutbound.id);
      toast.success(`出站 ${deletingOutbound.tag} 已删除`);
      setDeletingOutbound(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除出站失败");
    } finally {
      setOutboundDeletePending(false);
    }
  };

  const handleDeleteRule = async () => {
    if (!deletingRule) {
      return;
    }
    setRuleDeletePending(true);
    try {
      await api.routeRules.delete(deletingRule.id);
      toast.success("路由规则已删除");
      setDeletingRule(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除路由规则失败");
    } finally {
      setRuleDeletePending(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">反向隧道与路由</h1>
          <p className="text-sm text-muted-foreground">
            编排公网入口与 NAT 边缘服务器之间的抗干扰双引擎隧道（HTTPS/WSS 伪装、QUIC 原生双协议、WireGuard），以及多跳出站与分流策略。
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Select
            items={filterItems}
            value={machineFilter}
            onValueChange={(v) => setMachineFilter(v ?? "all")}
          >
            <SelectTrigger size="sm" className="w-48">
              <SelectValue placeholder="按边缘服务器筛选" />
            </SelectTrigger>
            <SelectContent alignItemWithTrigger={false}>
              <SelectGroup>
                {filterItems.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>

          <Button variant="outline" size="sm" onClick={() => void loadAll()}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
        </div>
      </div>

      <Tabs
        value={activeTab}
        onValueChange={(v) => {
          if (
            v === "chains" ||
            v === "tunnels" ||
            v === "outbounds" ||
            v === "routes"
          ) {
            setActiveTab(v);
          }
        }}
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabsList>
            <TabsTrigger value="chains">
              <WaypointsIcon data-icon="inline-start" />
              中转与多跳链路 ({filteredChains.length})
            </TabsTrigger>
            <TabsTrigger value="tunnels">
              <GitForkIcon data-icon="inline-start" />
              反向隧道 ({filteredTunnels.length})
            </TabsTrigger>
            <TabsTrigger value="outbounds">
              <SplitIcon data-icon="inline-start" />
              出站规则 ({filteredOutbounds.length})
            </TabsTrigger>
            <TabsTrigger value="routes">
              <RouteIcon data-icon="inline-start" />
              路由规则 ({filteredRouteRules.length})
            </TabsTrigger>
          </TabsList>

          {activeTab === "chains" ? (
            <Button
              size="sm"
              onClick={() => setChainDialogOpen(true)}
            >
              <PlusIcon data-icon="inline-start" />
              新建中转 / 多跳链路
            </Button>
          ) : activeTab === "tunnels" ? (
            <Button
              size="sm"
              onClick={() => {
                setEditingTunnel(null);
                setTunnelDialogOpen(true);
              }}
            >
              <PlusIcon data-icon="inline-start" />
              新建反向隧道
            </Button>
          ) : activeTab === "outbounds" ? (
            <Button
              size="sm"
              onClick={() => {
                setEditingOutbound(null);
                setOutboundDialogOpen(true);
              }}
            >
              <PlusIcon data-icon="inline-start" />
              新建出站规则
            </Button>
          ) : (
            <Button
              size="sm"
              onClick={() => {
                setEditingRule(null);
                setRuleDialogOpen(true);
              }}
            >
              <PlusIcon data-icon="inline-start" />
              新建路由规则
            </Button>
          )}
        </div>

        <TabsContent value="chains" className="pt-2">
          <Card>
            <CardHeader>
              <CardTitle>中转与多跳链路 (Relay Chains)</CardTitle>
              <CardDescription>
                可视化串联入口边缘服务器、多跳前置代理、落地边缘服务器 / WARP / 住宅代理与 AI 分流规则，自动注入免计费中继凭证并保持落地本机 DNS 解析。
              </CardDescription>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : filteredChains.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <WaypointsIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无多跳中转链路</EmptyTitle>
                    <EmptyDescription>
                      通过向导一键编排「边缘机中转 / NAT 反向隧道 / Cloudflare WARP / 住宅 Socks5」并自动生成路由分流与订阅线路。
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => setChainDialogOpen(true)}
                    >
                      <PlusIcon data-icon="inline-start" />
                      新建中转 / 多跳链路
                    </Button>
                  </EmptyContent>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>链路 / 订阅线路</TableHead>
                      <TableHead>可视化跳点路径</TableHead>
                      <TableHead>落地模式 / 目标出站</TableHead>
                      <TableHead>分流策略 / Rule-Set</TableHead>
                      <TableHead>状态</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredChains.map((chain) => {
                      const landingLabel = chain.landing_machine_name
                        ? `${chain.landing_machine_name} · 落地本机 DNS`
                        : chain.mode === "warp"
                          ? "Cloudflare WARP"
                          : chain.mode === "residential_socks"
                            ? "住宅 Socks5 / HTTP"
                            : "落地目标";
                      return (
                        <TableRow key={chain.chain_id}>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <div className="flex items-center gap-1.5">
                                <span className="font-medium">
                                  {chain.node_name || chain.chain_id.slice(0, 8)}
                                </span>
                                <Badge variant="outline" className="font-mono text-[10px]">
                                  {chain.rate}x
                                </Badge>
                                {!chain.visible ? (
                                  <Badge variant="secondary" className="text-[10px]">
                                    隐藏
                                  </Badge>
                                ) : null}
                              </div>
                              <span className="font-mono text-xs text-muted-foreground">
                                {chain.chain_id.slice(0, 8)}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-wrap items-center gap-1.5 text-xs">
                              <Badge variant="outline">
                                {chain.entry_machine_name || chain.entry_machine_id}
                              </Badge>
                              {chain.hop_tags.map((tag, idx) => (
                                <span
                                  key={`${chain.chain_id}-hop-${idx}`}
                                  className="flex items-center gap-1.5"
                                >
                                  <ArrowRightIcon className="size-3.5 text-muted-foreground" />
                                  <Badge variant="secondary" className="font-mono">
                                    {tag}
                                  </Badge>
                                </span>
                              ))}
                              <ArrowRightIcon className="size-3.5 text-muted-foreground" />
                              <Badge variant="secondary">{landingLabel}</Badge>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <Badge variant="outline" className="w-fit">
                                {formatChainModeLabel(chain.mode)}
                              </Badge>
                              <Badge variant="secondary" className="w-fit font-mono text-xs">
                                {chain.outbound_tag}
                              </Badge>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-wrap items-center gap-1">
                              <Badge variant="outline">
                                {formatChainRouteModeLabel(chain.route_mode)}
                              </Badge>
                              {chain.rule_sets.map((rs) => (
                                <Badge
                                  key={`${chain.chain_id}-${rs}`}
                                  variant="secondary"
                                  className="font-mono text-[10px]"
                                >
                                  {rs}
                                </Badge>
                              ))}
                            </div>
                          </TableCell>
                          <TableCell>
                            <ChainStatusBadge status={chain.status} />
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="tunnels" className="pt-2">
          <Card>
            <CardHeader>
              <CardTitle>点对点反向隧道 (Reverse Tunnels)</CardTitle>
              <CardDescription>
                NAT 边缘服务器主动向公网入口边缘服务器建立数据面加密隧道，流量不经过中心节点中转。
              </CardDescription>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : filteredTunnels.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <GitForkIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无反向隧道</EmptyTitle>
                    <EmptyDescription>
                      创建一条反向隧道，将 NAT 边缘服务器上的入站无缝映射到公网入口边缘服务器。
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => {
                        setEditingTunnel(null);
                        setTunnelDialogOpen(true);
                      }}
                    >
                      <PlusIcon data-icon="inline-start" />
                      新建反向隧道
                    </Button>
                  </EmptyContent>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>隧道名称</TableHead>
                      <TableHead>拓扑路径 (入口 → NAT 目标)</TableHead>
                      <TableHead>传输协议 / 端点</TableHead>
                      <TableHead>本地端口 / 目标入站</TableHead>
                      <TableHead>连通性与延迟</TableHead>
                      <TableHead>启用</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredTunnels.map((tun) => {
                      const entryMachine = machineMap.get(tun.entry_machine_id);
                      const targetMachine = machineMap.get(tun.target_machine_id);
                      const targetInbound = inboundMap.get(tun.target_inbound_id);
                      const live = liveTunnelTelemetryMap.get(tun.id);
                      const effectiveStatus = live?.status || tun.status;
                      const effectiveLatency =
                        live && live.latency_ms > 0 ? live.latency_ms : tun.latency_ms;

                      return (
                        <TableRow key={tun.id}>
                          <TableCell>
                            <div className="flex flex-col gap-0.5">
                              <span className="font-medium">{tun.name}</span>
                              <span className="font-mono text-xs text-muted-foreground">
                                {tun.id}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1.5 text-xs">
                              <Badge variant="outline">
                                {entryMachine?.name || tun.entry_machine_id}
                              </Badge>
                              <ArrowRightIcon className="size-3.5 text-muted-foreground" />
                              <Badge variant="secondary">
                                {targetMachine?.name || tun.target_machine_id}
                              </Badge>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <div className="flex flex-wrap items-center gap-1">
                                <Badge variant="outline" className="w-fit">
                                  {formatTunnelTransportLabel(tun.transport)}
                                </Badge>
                                <Badge variant="secondary" className="w-fit text-[10px]">
                                  {formatTunnelProtocolsLabel(tun.protocols)}
                                </Badge>
                                {tun.transport === "wss_yamux" &&
                                isLoopbackTunnelBindAddr(tun.entry_bind_addr) ? (
                                  <Badge variant="secondary" className="w-fit text-[10px]">
                                    Nginx 443 隐藏路径
                                  </Badge>
                                ) : null}
                              </div>
                              <span className="font-mono text-xs text-muted-foreground">
                                {tun.entry_listen_endpoint}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-0.5 text-xs">
                              <span className="font-mono">
                                127.0.0.1:{tun.entry_local_port}
                              </span>
                              <span className="text-muted-foreground">
                                →{" "}
                                {targetInbound
                                  ? `${targetInbound.tag} (:${targetInbound.listen_port})`
                                  : tun.target_inbound_id}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-0.5">
                              <div className="flex items-center gap-2">
                                <TunnelStatusBadge status={effectiveStatus} />
                                <span className="font-mono text-xs text-muted-foreground">
                                  {live
                                    ? `${live.latency_ms} ms`
                                    : effectiveLatency > 0
                                      ? `${effectiveLatency} ms`
                                      : "—"}
                                </span>
                              </div>
                              {live?.last_error ? (
                                <span className="max-w-48 truncate text-[11px] text-destructive">
                                  {live.last_error}
                                </span>
                              ) : null}
                            </div>
                          </TableCell>
                          <TableCell>
                            <Switch
                              checked={tun.enabled}
                              onCheckedChange={(checked) =>
                                void handleToggleTunnel(tun, Boolean(checked))
                              }
                            />
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label={`编辑 ${tun.name}`}
                                onClick={() => {
                                  setEditingTunnel(tun);
                                  setTunnelDialogOpen(true);
                                }}
                              >
                                <PencilIcon />
                              </Button>
                              <Button
                                variant="destructive"
                                size="icon-xs"
                                aria-label={`删除 ${tun.name}`}
                                onClick={() => setDeletingTunnel(tun)}
                              >
                                <Trash2Icon />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="outbounds" className="pt-2">
          <Card>
            <CardHeader>
              <CardTitle>出站规则 (Outbounds)</CardTitle>
              <CardDescription>
                配置边缘服务器的 sing-box 出口路径，支持多跳链式前置代理（Detour DAG，自动校验防成环）。
              </CardDescription>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : filteredOutbounds.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <SplitIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无自定义出站</EmptyTitle>
                    <EmptyDescription>
                      默认每台边缘服务器均自带 direct / block 出口；需要落地代理或链式转发时可在此新增。
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => {
                        setEditingOutbound(null);
                        setOutboundDialogOpen(true);
                      }}
                    >
                      <PlusIcon data-icon="inline-start" />
                      新建出站规则
                    </Button>
                  </EmptyContent>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Tag</TableHead>
                      <TableHead>所属边缘服务器</TableHead>
                      <TableHead>类型</TableHead>
                      <TableHead>链式前置 (Detour)</TableHead>
                      <TableHead>启用</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredOutbounds.map((out) => {
                      const machine = machineMap.get(out.machine_id);
                      const detour = out.detour_outbound_id
                        ? outboundMap.get(out.detour_outbound_id)
                        : undefined;
                      return (
                        <TableRow key={out.id}>
                          <TableCell className="font-mono font-medium">
                            {out.tag}
                          </TableCell>
                          <TableCell>
                            {machine?.name || out.machine_id}
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline" className="font-mono">
                              {out.type}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            {detour ? (
                              <Badge variant="secondary" className="font-mono">
                                {detour.tag}
                              </Badge>
                            ) : (
                              <span className="text-xs text-muted-foreground">直出</span>
                            )}
                          </TableCell>
                          <TableCell>
                            <Switch
                              checked={out.enabled}
                              onCheckedChange={(checked) =>
                                void handleToggleOutbound(out, Boolean(checked))
                              }
                            />
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label={`编辑 ${out.tag}`}
                                onClick={() => {
                                  setEditingOutbound(out);
                                  setOutboundDialogOpen(true);
                                }}
                              >
                                <PencilIcon />
                              </Button>
                              <Button
                                variant="destructive"
                                size="icon-xs"
                                aria-label={`删除 ${out.tag}`}
                                onClick={() => setDeletingOutbound(out)}
                              >
                                <Trash2Icon />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="routes" className="pt-2">
          <Card>
            <CardHeader>
              <CardTitle>路由分流规则 (Route Rules)</CardTitle>
              <CardDescription>
                按优先级（数值越小越优先）匹配流量特征并导向指定出站；中心节点自动在首条注入 sniff，并阻止对非 direct 出站设置 resolve。
              </CardDescription>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : filteredRouteRules.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <RouteIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无自定义路由规则</EmptyTitle>
                    <EmptyDescription>
                      按域名、IP CIDR、入站 Tag 或端口将特定流量分流至指定出站或阻断。
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => {
                        setEditingRule(null);
                        setRuleDialogOpen(true);
                      }}
                    >
                      <PlusIcon data-icon="inline-start" />
                      新建路由规则
                    </Button>
                  </EmptyContent>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>优先级</TableHead>
                      <TableHead>所属边缘服务器</TableHead>
                      <TableHead>匹配条件</TableHead>
                      <TableHead>目标出站</TableHead>
                      <TableHead>启用</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredRouteRules.map((rule) => {
                      const machine = machineMap.get(rule.machine_id);
                      return (
                        <TableRow key={rule.id}>
                          <TableCell className="font-mono font-medium">
                            {rule.priority}
                          </TableCell>
                          <TableCell>
                            {machine?.name || rule.machine_id}
                          </TableCell>
                          <TableCell className="max-w-md truncate text-xs text-muted-foreground">
                            {summarizeRouteMatchJSON(rule.match_json)}
                          </TableCell>
                          <TableCell>
                            <Badge variant="secondary" className="font-mono">
                              {rule.outbound_tag}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Switch
                              checked={rule.enabled}
                              onCheckedChange={(checked) =>
                                void handleToggleRule(rule, Boolean(checked))
                              }
                            />
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label="编辑路由规则"
                                onClick={() => {
                                  setEditingRule(rule);
                                  setRuleDialogOpen(true);
                                }}
                              >
                                <PencilIcon />
                              </Button>
                              <Button
                                variant="destructive"
                                size="icon-xs"
                                aria-label="删除路由规则"
                                onClick={() => setDeletingRule(rule)}
                              >
                                <Trash2Icon />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <RelayChainDialog
        open={chainDialogOpen}
        onOpenChange={setChainDialogOpen}
        machines={machines}
        inbounds={inbounds}
        outbounds={outbounds}
        reverseTunnels={tunnels}
        groups={groups}
        presets={chainPresets}
        defaultEntryMachineId={machineFilter === "all" ? undefined : machineFilter}
        onSaved={() => void loadAll()}
      />

      <ReverseTunnelDialog
        open={tunnelDialogOpen}
        onOpenChange={setTunnelDialogOpen}
        tunnel={editingTunnel}
        machines={machines}
        inbounds={inbounds}
        existingTunnels={tunnels}
        nginxConfigs={nginxConfigs}
        certificates={certificates}
        defaultMachineId={machineFilter === "all" ? undefined : machineFilter}
        onSaved={() => void loadAll()}
      />

      <OutboundDialog
        open={outboundDialogOpen}
        onOpenChange={setOutboundDialogOpen}
        outbound={editingOutbound}
        machines={machines}
        allOutbounds={outbounds}
        defaultMachineId={machineFilter === "all" ? undefined : machineFilter}
        onSaved={() => void loadAll()}
      />

      <RouteRuleDialog
        open={ruleDialogOpen}
        onOpenChange={setRuleDialogOpen}
        rule={editingRule}
        machines={machines}
        allOutbounds={outbounds}
        allInbounds={inbounds}
        presets={chainPresets}
        defaultMachineId={machineFilter === "all" ? undefined : machineFilter}
        onSaved={() => void loadAll()}
      />

      <ConfirmDialog
        open={deletingTunnel !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingTunnel(null);
          }
        }}
        title="删除反向隧道"
        description={`确认删除反向隧道「${deletingTunnel?.name ?? ""}」吗？删除后入口与目标边缘服务器都将移除对应转发配置。`}
        confirmLabel="确认删除"
        pending={tunnelDeletePending}
        onConfirm={handleDeleteTunnel}
      />

      <ConfirmDialog
        open={deletingOutbound !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingOutbound(null);
          }
        }}
        title="删除出站规则"
        description={`确认删除出站「${deletingOutbound?.tag ?? ""}」吗？若仍有启用的链式出站或路由规则引用该出站，中心节点将阻止删除。`}
        confirmLabel="确认删除"
        pending={outboundDeletePending}
        onConfirm={handleDeleteOutbound}
      />

      <ConfirmDialog
        open={deletingRule !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingRule(null);
          }
        }}
        title="删除路由规则"
        description="确认删除该条路由规则吗？"
        confirmLabel="确认删除"
        pending={ruleDeletePending}
        onConfirm={handleDeleteRule}
      />
    </div>
  );
}

// ============================================================================
// Reverse Tunnel Form Dialog
// ============================================================================

interface ReverseTunnelDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  tunnel: ReverseTunnel | null;
  machines: Machine[];
  inbounds: Inbound[];
  existingTunnels: ReverseTunnel[];
  nginxConfigs: NginxConfig[];
  certificates: CertificateView[];
  defaultMachineId?: string;
  onSaved: () => void;
}

const TUNNEL_TRANSPORT_CARDS: {
  value: TunnelTransport;
  title: string;
  description: string;
}[] = [
  {
    value: "wss_yamux",
    title: "HTTPS/WSS 伪装隧道（推荐跨境 · TCP + UDP）",
    description:
      "伪装成正常 HTTPS 网页长连接，可藏在入口机已有 Nginx 443 伪装站后，同时承载 TCP 与 UDP 流量。",
  },
  {
    value: "quic_mux",
    title: "QUIC 原生双协议隧道（低延迟跨境 · 原生 TCP + UDP）",
    description:
      "基于 TLS 1.3 QUIC 多路复用与原生 UDP 数据报传输，无队头阻塞，适合高并发与 Hysteria2 场景。",
  },
  {
    value: "wireguard",
    title: "WireGuard（仅限海外互连 · 勿用于跨境）",
    description:
      "传统 UDP 三层隧道，握手特征明显易被跨境干扰，仅建议用于同地区或海外机房之间互连。",
  },
];

const TUNNEL_PROTOCOL_ITEMS: { label: string; value: TunnelProtocolMode }[] = [
  { label: "自动按目标入站匹配（推荐）", value: "auto" },
  { label: "仅 TCP", value: "tcp" },
  { label: "仅 UDP", value: "udp" },
  { label: "TCP + UDP 双栈", value: "tcp_udp" },
];

function extractEndpointHost(rawEndpoint: string): string {
  try {
    const parsed = new URL(rawEndpoint.trim());
    return parsed.hostname.toLowerCase();
  } catch {
    return "";
  }
}

function ReverseTunnelDialog({
  open,
  onOpenChange,
  tunnel,
  machines,
  inbounds,
  existingTunnels,
  nginxConfigs,
  certificates,
  defaultMachineId,
  onSaved,
}: ReverseTunnelDialogProps) {
  const isEdit = tunnel !== null;
  const [name, setName] = useState("");
  const [entryMachineId, setEntryMachineId] = useState("");
  const [targetMachineId, setTargetMachineId] = useState("");
  const [transport, setTransport] = useState<TunnelTransport>("wss_yamux");
  const [endpoint, setEndpoint] = useState("");
  const [entryBindAddr, setEntryBindAddr] = useState("");
  const [behindNginx443, setBehindNginx443] = useState(false);
  const [selectedNginxDomain, setSelectedNginxDomain] = useState("");
  const [localPort, setLocalPort] = useState("18443");
  const [targetInboundId, setTargetInboundId] = useState("");
  const [certificateId, setCertificateId] = useState("");
  const [protocols, setProtocols] = useState<TunnelProtocolMode>("auto");
  const [chromeFingerprint, setChromeFingerprint] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    if (tunnel) {
      const loopbackBehindNginx =
        tunnel.transport === "wss_yamux" &&
        isLoopbackTunnelBindAddr(tunnel.entry_bind_addr);
      const entryDomains = listEntryNginxHttpsDomains(
        tunnel.entry_machine_id,
        nginxConfigs,
      );
      const endpointHost = extractEndpointHost(tunnel.entry_listen_endpoint);
      const matchedDomain = entryDomains.includes(endpointHost)
        ? endpointHost
        : entryDomains[0] ?? "";

      setName(tunnel.name);
      setEntryMachineId(tunnel.entry_machine_id);
      setTargetMachineId(tunnel.target_machine_id);
      setTransport(tunnel.transport);
      setEndpoint(tunnel.entry_listen_endpoint);
      setEntryBindAddr(tunnel.entry_bind_addr ?? "");
      setBehindNginx443(loopbackBehindNginx);
      setSelectedNginxDomain(matchedDomain);
      setLocalPort(String(tunnel.entry_local_port));
      setTargetInboundId(tunnel.target_inbound_id);
      setCertificateId(tunnel.certificate_id ?? "");
      setProtocols(tunnel.protocols || "auto");
      setChromeFingerprint(
        tunnel.transport === "wss_yamux"
          ? (tunnel.tls_fingerprint ?? "") !== ""
          : false,
      );
      setEnabled(tunnel.enabled);
      return;
    }

    const publicCandidate =
      machines.find(
        (m) =>
          (defaultMachineId ? m.id === defaultMachineId : true) &&
          m.network_mode === "public",
      ) ?? machines[0];
    const natCandidate =
      machines.find(
        (m) => m.id !== publicCandidate?.id && m.network_mode === "nat_reverse",
      ) ?? machines.find((m) => m.id !== publicCandidate?.id);
    const firstInbound = natCandidate
      ? inbounds.find((i) => i.machine_id === natCandidate.id)
      : undefined;

    const draft = buildReverseTunnelDefaults({
      entryMachine: publicCandidate,
      targetMachine: natCandidate,
      targetInbound: firstInbound,
      transport: "wss_yamux",
      entryNginxSites: nginxConfigs,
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
    setEndpoint(draft.entry_listen_endpoint);
    setEntryBindAddr(draft.entry_bind_addr ?? "");
    setBehindNginx443(hasLoopback);
    setSelectedNginxDomain(entryDomains[0] ?? "");
    setLocalPort(String(draft.entry_local_port));
    setTargetInboundId(draft.target_inbound_id);
    setCertificateId("");
    setProtocols(draft.protocols ?? "auto");
    setChromeFingerprint((draft.tls_fingerprint ?? "chrome") === "chrome");
    setEnabled(true);
  }, [
    open,
    tunnel,
    machines,
    inbounds,
    existingTunnels,
    nginxConfigs,
    defaultMachineId,
  ]);

  const entryMachineItems = useMemo(
    () =>
      machines.map((m) => ({
        label: `${m.name} (${m.public_ip || "NAT"})`,
        value: m.id,
      })),
    [machines],
  );

  const targetMachineItems = useMemo(
    () =>
      machines
        .filter((m) => m.id !== entryMachineId)
        .map((m) => ({
          label: `${m.name} (${m.network_mode === "nat_reverse" ? "NAT 反向中转" : "公网直连"})`,
          value: m.id,
        })),
    [machines, entryMachineId],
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
      { label: "不指定证书（自动自签加密 / 内部认证）", value: "" },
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

  const applyDefaultsForSelection = (
    nextEntryId: string,
    nextTargetId: string,
    nextTransport: TunnelTransport,
    nextInboundId?: string,
    nextSiteDomain?: string,
    useNginxSite?: boolean,
  ) => {
    if (isEdit) {
      return;
    }
    const entryM = machines.find((m) => m.id === nextEntryId);
    const targetM = machines.find((m) => m.id === nextTargetId);
    const inb = inbounds.find(
      (i) => i.machine_id === nextTargetId && (!nextInboundId || i.id === nextInboundId),
    );
    const shouldUseNginx =
      nextTransport === "wss_yamux" && (useNginxSite ?? true);
    const draft = buildReverseTunnelDefaults({
      entryMachine: entryM,
      targetMachine: targetM,
      targetInbound: inb,
      transport: nextTransport,
      entryNginxSites: shouldUseNginx ? nginxConfigs : undefined,
      entrySiteDomain: shouldUseNginx ? nextSiteDomain : undefined,
      existingTunnels,
    });
    const domainsForEntry = listEntryNginxHttpsDomains(nextEntryId, nginxConfigs);
    const hasLoopback = isLoopbackTunnelBindAddr(draft.entry_bind_addr);

    setName(draft.name);
    setEndpoint(draft.entry_listen_endpoint);
    setEntryBindAddr(draft.entry_bind_addr ?? "");
    setBehindNginx443(hasLoopback);
    setSelectedNginxDomain(nextSiteDomain ?? domainsForEntry[0] ?? "");
    setLocalPort(String(draft.entry_local_port));
    setProtocols(draft.protocols ?? "auto");
    setChromeFingerprint(nextTransport === "wss_yamux");
    if (nextTransport !== "quic_mux" && hasLoopback) {
      setCertificateId("");
    }
    if (inb && !nextInboundId) {
      setTargetInboundId(inb.id);
    }
  };

  const handleToggleBehindNginx443 = (nextChecked: boolean) => {
    setBehindNginx443(nextChecked);
    const entryM = machines.find((m) => m.id === entryMachineId);
    const targetM = machines.find((m) => m.id === targetMachineId);
    const inb = inbounds.find((i) => i.id === targetInboundId);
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
        existingTunnels,
      });
      if (domain) {
        setEndpoint(`wss://${domain}${generateTunnelWsPath()}`);
      }
      if (!isLoopbackTunnelBindAddr(entryBindAddr)) {
        setEntryBindAddr(draft.entry_bind_addr || "127.0.0.1:28443");
      }
    } else {
      setEntryBindAddr("");
      const draft = buildReverseTunnelDefaults({
        entryMachine: entryM,
        targetMachine: targetM,
        targetInbound: inb,
        transport: "wss_yamux",
        existingTunnels,
      });
      if (!isEdit || isLoopbackTunnelBindAddr(entryBindAddr)) {
        setEndpoint(draft.entry_listen_endpoint);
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
      setEndpoint(`wss://${domain}${existingPath || generateTunnelWsPath()}`);
      if (!isLoopbackTunnelBindAddr(entryBindAddr)) {
        const entryM = machines.find((m) => m.id === entryMachineId);
        const draft = buildReverseTunnelDefaults({
          entryMachine: entryM,
          transport: "wss_yamux",
          entryNginxSites: nginxConfigs,
          entrySiteDomain: domain,
          existingTunnels,
        });
        setEntryBindAddr(draft.entry_bind_addr || "127.0.0.1:28443");
      }
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const effectiveBindAddr = normalizeReverseTunnelSubmitBindAddr(
      transport,
      behindNginx443,
      entryBindAddr,
    );
    const effectiveCertId =
      transport === "wireguard" || (transport === "wss_yamux" && behindNginx443)
        ? null
        : certificateId.trim() || null;
    const effectiveFingerprint =
      transport === "wss_yamux" ? (chromeFingerprint ? "chrome" : "") : "";

    const payload: ReverseTunnelPayload = {
      name: name.trim(),
      entry_machine_id: entryMachineId,
      target_machine_id: targetMachineId,
      transport,
      entry_listen_endpoint: endpoint.trim(),
      entry_bind_addr: effectiveBindAddr,
      entry_local_port: Number(localPort),
      target_inbound_id: targetInboundId,
      certificate_id: effectiveCertId,
      protocols: transport === "wireguard" ? "auto" : protocols,
      tls_fingerprint: effectiveFingerprint,
      enabled,
    };

    const validationError = validateReverseTunnelDraft(payload);
    if (validationError) {
      toast.error(validationError);
      return;
    }

    setSaving(true);
    try {
      if (tunnel) {
        await api.reverseTunnels.update(tunnel.id, payload);
        toast.success(`反向隧道 ${payload.name} 已更新`);
      } else {
        await api.reverseTunnels.create(payload);
        toast.success(`反向隧道 ${payload.name} 已创建`);
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存反向隧道失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑反向隧道" : "新建反向隧道"}</DialogTitle>
          <DialogDescription>
            在公网入口服务器与 NAT 目标服务器之间建立点对点加密隧道，所有认证密钥均由中心节点自动生成并加密下发。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="tunnel-name">隧道名称</FieldLabel>
              <Input
                id="tunnel-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如: dallas-to-cmcc"
              />
            </Field>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="tunnel-entry">公网入口服务器</FieldLabel>
                <Select
                  items={entryMachineItems}
                  value={entryMachineId}
                  onValueChange={(v) => {
                    const next = v ?? "";
                    setEntryMachineId(next);
                    const nextTarget =
                      targetMachineId === next
                        ? machines.find((m) => m.id !== next)?.id ?? ""
                        : targetMachineId;
                    setTargetMachineId(nextTarget);
                    applyDefaultsForSelection(next, nextTarget, transport);
                  }}
                >
                  <SelectTrigger id="tunnel-entry" className="w-full">
                    <SelectValue placeholder="选择公网入口服务器" />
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

              <Field>
                <FieldLabel htmlFor="tunnel-target">NAT 目标服务器</FieldLabel>
                <Select
                  items={targetMachineItems}
                  value={targetMachineId}
                  onValueChange={(v) => {
                    const nextTarget = v ?? "";
                    setTargetMachineId(nextTarget);
                    const firstInb = inbounds.find(
                      (i) => i.machine_id === nextTarget,
                    );
                    setTargetInboundId(firstInb?.id ?? "");
                    applyDefaultsForSelection(
                      entryMachineId,
                      nextTarget,
                      transport,
                      firstInb?.id,
                    );
                  }}
                >
                  <SelectTrigger id="tunnel-target" className="w-full">
                    <SelectValue placeholder="选择 NAT 目标服务器" />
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
            </div>

            <Field>
              <FieldLabel>选择隧道传输引擎</FieldLabel>
              <div className="grid gap-2">
                {TUNNEL_TRANSPORT_CARDS.map((card) => {
                  const selected = transport === card.value;
                  return (
                    <button
                      key={card.value}
                      type="button"
                      onClick={() => {
                        setTransport(card.value);
                        if (card.value !== "wss_yamux") {
                          setBehindNginx443(false);
                          setEntryBindAddr("");
                        }
                        applyDefaultsForSelection(
                          entryMachineId,
                          targetMachineId,
                          card.value,
                          targetInboundId,
                        );
                      }}
                      className={`flex flex-col gap-1 rounded-lg border p-3 text-left transition-colors ${
                        selected
                          ? "border-primary bg-primary/5"
                          : "border-border hover:bg-muted/40"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-medium">{card.title}</span>
                        {selected ? (
                          <Badge variant="default" className="text-[10px]">
                            当前选择
                          </Badge>
                        ) : null}
                      </div>
                      <span className="text-xs text-muted-foreground">
                        {card.description}
                      </span>
                    </button>
                  );
                })}
              </div>
            </Field>

            {transport === "wss_yamux" ? (
              <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3.5">
                <Field orientation="horizontal">
                  <FieldContent>
                    <FieldLabel htmlFor="tunnel-behind-nginx">
                      藏在入口机已有 Nginx 443 伪装站后（推荐抗 GFW）
                    </FieldLabel>
                    <FieldDescription>
                      开启后由 Nginx 443 站点接管外网 TLS 握手并隐蔽反代本机回环端口，外网仅可见标准 HTTPS 流量。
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

                {behindNginx443 ? (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="tunnel-nginx-domain">
                        选择入口 Nginx 443 域名
                      </FieldLabel>
                      {entryDomainItems.length > 0 ? (
                        <Select
                          items={entryDomainItems}
                          value={selectedNginxDomain}
                          onValueChange={(v) =>
                            handleSelectNginxDomain(v ?? "")
                          }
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
                          该入口服务器暂无启用的 Nginx 443 伪装站点，请先创建站点或手填下方端点。
                        </div>
                      )}
                    </Field>

                    <Field>
                      <FieldLabel htmlFor="tunnel-bind-addr">
                        入口本机回环监听地址
                      </FieldLabel>
                      <Input
                        id="tunnel-bind-addr"
                        value={entryBindAddr}
                        onChange={(e) => setEntryBindAddr(e.target.value)}
                        placeholder="127.0.0.1:28443"
                        className="font-mono text-xs"
                      />
                    </Field>
                  </div>
                ) : (
                  <Field>
                    <FieldLabel htmlFor="tunnel-wss-cert">
                      服务端 TLS 证书（独立端口模式可选）
                    </FieldLabel>
                    <Select
                      items={certificateItems}
                      value={certificateId}
                      onValueChange={(v) => setCertificateId(v ?? "")}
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
                )}

                <Field orientation="horizontal">
                  <FieldContent>
                    <FieldLabel htmlFor="tunnel-chrome-fp">
                      启用 Chrome 浏览器 TLS 指纹伪装
                    </FieldLabel>
                    <FieldDescription>
                      让 NAT 端主动外连握手与主流 Chrome 浏览器完全一致（默认开启）。
                    </FieldDescription>
                  </FieldContent>
                  <Switch
                    id="tunnel-chrome-fp"
                    checked={chromeFingerprint}
                    onCheckedChange={(checked) =>
                      setChromeFingerprint(Boolean(checked))
                    }
                  />
                </Field>
              </div>
            ) : null}

            {transport === "quic_mux" ? (
              <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3.5">
                <Field>
                  <FieldLabel htmlFor="tunnel-quic-cert">
                    绑定服务端 TLS 证书（可选）
                  </FieldLabel>
                  <Select
                    items={certificateItems}
                    value={certificateId}
                    onValueChange={(v) => setCertificateId(v ?? "")}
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
                    若选用已签发 ACME 证书，中心将自动同步至入口节点；留空则使用隧道双向签名自动自签加密。
                  </FieldDescription>
                </Field>
              </div>
            ) : null}

            <div className="grid gap-4 sm:grid-cols-2">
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
                  onChange={(e) => setEndpoint(e.target.value)}
                  className="font-mono text-xs"
                  placeholder={
                    transport === "wireguard"
                      ? "203.0.113.10:51820"
                      : transport === "quic_mux"
                        ? "quic://edge.example.com:29443"
                        : "wss://edge.example.com/el-tun-xxxx"
                  }
                />
              </Field>

              <Field>
                <FieldLabel htmlFor="tunnel-local-port">
                  入口本地转发端口 (127.0.0.1)
                </FieldLabel>
                <Input
                  id="tunnel-local-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={localPort}
                  onChange={(e) => setLocalPort(e.target.value)}
                />
              </Field>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="tunnel-inbound">目标节点入站配置</FieldLabel>
                <Select
                  items={targetInboundItems}
                  value={targetInboundId}
                  onValueChange={(v) => setTargetInboundId(v ?? "")}
                >
                  <SelectTrigger id="tunnel-inbound" className="w-full">
                    <SelectValue placeholder="选择目标节点上的代理入站" />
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

              {transport !== "wireguard" ? (
                <Field>
                  <FieldLabel htmlFor="tunnel-protocols">转发协议模式</FieldLabel>
                  <Select
                    items={TUNNEL_PROTOCOL_ITEMS}
                    value={protocols}
                    onValueChange={(v) =>
                      setProtocols((v as TunnelProtocolMode) || "auto")
                    }
                  >
                    <SelectTrigger id="tunnel-protocols" className="w-full">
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

            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="tunnel-enabled">立即启用隧道</FieldLabel>
              </FieldContent>
              <Switch
                id="tunnel-enabled"
                checked={enabled}
                onCheckedChange={(checked) => setEnabled(Boolean(checked))}
              />
            </Field>
          </FieldGroup>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={saving}
              onClick={() => onOpenChange(false)}
            >
              取消
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? <Spinner data-icon="inline-start" /> : null}
              {isEdit ? "保存修改" : "创建反向隧道"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ============================================================================
// Outbound Form Dialog
// ============================================================================

const OUTBOUND_TEMPLATE_OPTIONS: {
  label: string;
  value: OutboundTemplateKind;
}[] = [
  { label: "Cloudflare WARP (WireGuard)", value: "warp" },
  { label: "住宅 SOCKS5 代理", value: "residential_socks" },
  { label: "住宅 HTTP / HTTPS 代理", value: "residential_http" },
  { label: "VLESS 中继出站", value: "relay_vless" },
  { label: "Trojan 中继出站", value: "relay_trojan" },
  { label: "Hysteria2 中继出站", value: "relay_hysteria2" },
  { label: "Shadowsocks 中继出站", value: "relay_shadowsocks" },
  { label: "手动策略组 (selector)", value: "selector" },
  { label: "自动测速组 (urltest)", value: "urltest" },
  { label: "direct 直连", value: "direct" },
  { label: "block 阻断", value: "block" },
];

const SOCKS_VERSION_ITEMS = [
  { label: "SOCKS 5", value: "5" },
  { label: "SOCKS 4a", value: "4a" },
  { label: "SOCKS 4", value: "4" },
];

const TRANSPORT_ITEMS = [
  { label: "TCP (默认)", value: "tcp" },
  { label: "WebSocket (WS)", value: "ws" },
  { label: "gRPC", value: "grpc" },
];

interface OutboundDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  outbound: Outbound | null;
  machines: Machine[];
  allOutbounds: Outbound[];
  defaultMachineId?: string;
  onSaved: () => void;
}

function OutboundDialog({
  open,
  onOpenChange,
  outbound,
  machines,
  allOutbounds,
  defaultMachineId,
  onSaved,
}: OutboundDialogProps) {
  const isEdit = outbound !== null;
  const [machineId, setMachineId] = useState("");
  const [tag, setTag] = useState("");
  const [detourId, setDetourId] = useState("");
  const [templateKind, setTemplateKind] = useState<string>("");
  const [form, setForm] = useState<OutboundFormState>(() =>
    createDefaultOutboundFormState("direct"),
  );
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  const availableMachineTags = useMemo(() => {
    const tags = new Set<string>(["direct"]);
    for (const o of allOutbounds) {
      if (o.machine_id === machineId && o.id !== outbound?.id) {
        tags.add(o.tag);
      }
    }
    return Array.from(tags);
  }, [allOutbounds, machineId, outbound]);

  useEffect(() => {
    if (!open) {
      return;
    }
    if (outbound) {
      setMachineId(outbound.machine_id);
      setTag(outbound.tag);
      setDetourId(outbound.detour_outbound_id ?? "");
      setEnabled(outbound.enabled);
      setTemplateKind("");
      const tagsForMachine = [
        "direct",
        ...allOutbounds
          .filter((o) => o.machine_id === outbound.machine_id && o.id !== outbound.id)
          .map((o) => o.tag),
      ];
      const parsedForm = parseOutboundSettingsToForm(
        outbound.type,
        outbound.settings_json,
        tagsForMachine,
      );
      setForm(parsedForm);
      setAdvancedOpen(parsedForm.has_extra_keys);
    } else {
      setMachineId(defaultMachineId || machines[0]?.id || "");
      setTag("");
      setDetourId("");
      setTemplateKind("");
      setForm(createDefaultOutboundFormState("direct"));
      setAdvancedOpen(false);
      setEnabled(true);
    }
  }, [open, outbound, machines, allOutbounds, defaultMachineId]);

  const machineItems = useMemo(
    () =>
      machines.map((m) => ({
        label: m.name,
        value: m.id,
      })),
    [machines],
  );

  const detourItems = useMemo(
    () => [
      { label: "无链式前置 (直出)", value: "" },
      ...allOutbounds
        .filter(
          (o) =>
            o.machine_id === machineId &&
            o.id !== outbound?.id &&
            !NON_DETOURABLE_OUTBOUND_TYPES.has(o.type),
        )
        .map((o) => ({
          label: `${o.tag} (${o.type})`,
          value: o.id,
        })),
    ],
    [allOutbounds, machineId, outbound],
  );

  const updateForm = (patch: Partial<OutboundFormState>) => {
    setForm((prev) => ({ ...prev, ...patch }));
  };

  const handleApplyTemplate = (kind: OutboundTemplateKind) => {
    setTemplateKind(kind);
    const next = applyOutboundTemplatePreset(kind, form);
    setForm(next);
    setAdvancedOpen(false);
    if (!isEdit && !tag.trim()) {
      const suggestedTags: Record<OutboundTemplateKind, string> = {
        direct: "direct-out",
        block: "block-out",
        warp: "warp-out",
        residential_socks: "res-socks",
        residential_http: "res-http",
        relay_vless: "relay-vless",
        relay_trojan: "relay-trojan",
        relay_hysteria2: "relay-hy2",
        relay_shadowsocks: "relay-ss",
        selector: "select-group",
        urltest: "auto-urltest",
      };
      setTag(suggestedTags[kind]);
    }
  };

  const toggleGroupOutboundTag = (candidateTag: string, checked: boolean) => {
    setForm((prev) => {
      const next = checked
        ? Array.from(new Set([...prev.group_outbounds, candidateTag]))
        : prev.group_outbounds.filter((t) => t !== candidateTag);
      return { ...prev, group_outbounds: next };
    });
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const machineOutbounds = allOutbounds.filter((o) => o.machine_id === machineId);
    const check = validateOutboundDraft({
      machine_id: machineId,
      tag,
      type: form.type,
      detour_outbound_id: detourId || null,
      editing_outbound_id: outbound?.id ?? null,
      form,
      machine_outbounds: machineOutbounds,
    });
    if (check.error || !check.settings_json) {
      toast.error(check.error ?? "出站参数无效");
      return;
    }

    setSaving(true);
    try {
      const payload = {
        machine_id: machineId,
        tag: tag.trim(),
        type: form.type,
        detour_outbound_id: detourId || null,
        settings_json: check.settings_json,
        enabled,
      };
      if (outbound) {
        await api.outbounds.update(outbound.id, payload);
        toast.success(`出站 ${payload.tag} 已更新`);
      } else {
        await api.outbounds.create(payload);
        toast.success(`出站 ${payload.tag} 已创建`);
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存出站规则失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑出站规则" : "新建出站规则"}</DialogTitle>
          <DialogDescription>
            支持图形化模板一键生成 sing-box 1.14 出站配置（含 WARP、住宅代理、VLESS/Trojan/Hysteria2/Shadowsocks 及策略组），并校验 Detour 无环。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            {!isEdit ? (
              <Field>
                <FieldLabel htmlFor="outbound-template">
                  图形化模板快速填充 (可选)
                </FieldLabel>
                <Select
                  items={[
                    { label: "手动选择类型与参数", value: "" },
                    ...OUTBOUND_TEMPLATE_OPTIONS,
                  ]}
                  value={templateKind}
                  onValueChange={(v) => {
                    if (v) {
                      handleApplyTemplate(v as OutboundTemplateKind);
                    } else {
                      setTemplateKind("");
                    }
                  }}
                >
                  <SelectTrigger id="outbound-template" className="w-full">
                    <SelectValue placeholder="选择预设模板（WARP / 住宅代理 / 中继 / 策略组）" />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      <SelectItem value="">手动选择类型与参数</SelectItem>
                      {OUTBOUND_TEMPLATE_OPTIONS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
            ) : null}

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="outbound-machine">所属边缘服务器</FieldLabel>
                <Select
                  items={machineItems}
                  value={machineId}
                  onValueChange={(v) => {
                    setMachineId(v ?? "");
                    setDetourId("");
                  }}
                >
                  <SelectTrigger id="outbound-machine" className="w-full">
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
                <FieldLabel htmlFor="outbound-tag">出站 Tag</FieldLabel>
                <Input
                  id="outbound-tag"
                  value={tag}
                  onChange={(e) => setTag(e.target.value)}
                  placeholder="例如: warp-out"
                />
              </Field>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="outbound-type">出站类型</FieldLabel>
                <Select
                  items={OUTBOUND_TYPE_ITEMS}
                  value={form.type}
                  onValueChange={(v) => {
                    if (v) {
                      const nextType = v as OutboundType;
                      const defaults = createDefaultOutboundFormState(nextType);
                      setForm((prev) => ({
                        ...defaults,
                        use_raw_settings: prev.use_raw_settings,
                        raw_settings_json: prev.raw_settings_json,
                      }));
                    }
                  }}
                >
                  <SelectTrigger id="outbound-type" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {OUTBOUND_TYPE_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>

              <Field>
                <FieldLabel htmlFor="outbound-detour">链式前置出站 (Detour)</FieldLabel>
                <Select
                  items={detourItems}
                  value={detourId}
                  onValueChange={(v) => setDetourId(v ?? "")}
                >
                  <SelectTrigger id="outbound-detour" className="w-full">
                    <SelectValue placeholder="无链式前置" />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {detourItems.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            {/* Graphical panels for each outbound type */}
            {!form.use_raw_settings && form.type === "direct" ? (
              <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="out-override-addr">
                    覆盖目标地址 (可选，常用于回环转发)
                  </FieldLabel>
                  <Input
                    id="out-override-addr"
                    value={form.override_address}
                    onChange={(e) =>
                      updateForm({ override_address: e.target.value })
                    }
                    placeholder="例如: 127.0.0.1"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="out-override-port">
                    覆盖目标端口 (可选)
                  </FieldLabel>
                  <Input
                    id="out-override-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={form.override_port}
                    onChange={(e) =>
                      updateForm({ override_port: e.target.value })
                    }
                    placeholder="18443"
                  />
                </Field>
              </div>
            ) : null}

            {!form.use_raw_settings && form.type === "wireguard" ? (
              <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
                <Field className="sm:col-span-2">
                  <FieldLabel htmlFor="out-wg-priv">
                    本地私钥 (private_key)
                  </FieldLabel>
                  <Input
                    id="out-wg-priv"
                    value={form.warp_private_key}
                    onChange={(e) =>
                      updateForm({ warp_private_key: e.target.value })
                    }
                    placeholder="WireGuard / WARP 44 位 Base64 私钥"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="out-wg-pub">对端公钥 (public_key)</FieldLabel>
                  <Input
                    id="out-wg-pub"
                    value={form.warp_public_key}
                    onChange={(e) =>
                      updateForm({ warp_public_key: e.target.value })
                    }
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="out-wg-ep">对端端点 (host:port)</FieldLabel>
                  <Input
                    id="out-wg-ep"
                    value={form.warp_endpoint}
                    onChange={(e) =>
                      updateForm({ warp_endpoint: e.target.value })
                    }
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="out-wg-addr">
                    本地接口地址 (CIDR，逗号分隔)
                  </FieldLabel>
                  <Input
                    id="out-wg-addr"
                    value={form.warp_addresses_raw}
                    onChange={(e) =>
                      updateForm({ warp_addresses_raw: e.target.value })
                    }
                  />
                </Field>
                <div className="grid grid-cols-2 gap-2">
                  <Field>
                    <FieldLabel htmlFor="out-wg-res">Reserved (可选)</FieldLabel>
                    <Input
                      id="out-wg-res"
                      value={form.warp_reserved_raw}
                      onChange={(e) =>
                        updateForm({ warp_reserved_raw: e.target.value })
                      }
                      placeholder="12, 34, 56"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="out-wg-mtu">MTU</FieldLabel>
                    <Input
                      id="out-wg-mtu"
                      type="number"
                      value={form.warp_mtu}
                      onChange={(e) => updateForm({ warp_mtu: e.target.value })}
                    />
                  </Field>
                </div>
              </div>
            ) : null}

            {!form.use_raw_settings &&
            (form.type === "socks" || form.type === "http") ? (
              <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="out-server">远端服务器地址</FieldLabel>
                  <Input
                    id="out-server"
                    value={form.server}
                    onChange={(e) => updateForm({ server: e.target.value })}
                    placeholder="127.0.0.1 或代理主机"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="out-port">端口</FieldLabel>
                  <Input
                    id="out-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={form.server_port}
                    onChange={(e) => updateForm({ server_port: e.target.value })}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="out-user">用户名 (可选)</FieldLabel>
                  <Input
                    id="out-user"
                    value={form.username}
                    onChange={(e) => updateForm({ username: e.target.value })}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="out-pass">密码 (可选)</FieldLabel>
                  <Input
                    id="out-pass"
                    type="password"
                    value={form.password}
                    onChange={(e) => updateForm({ password: e.target.value })}
                  />
                </Field>
                {form.type === "socks" ? (
                  <Field>
                    <FieldLabel>SOCKS 版本</FieldLabel>
                    <Select
                      items={SOCKS_VERSION_ITEMS}
                      value={form.socks_version}
                      onValueChange={(v) =>
                        updateForm({ socks_version: v ?? "5" })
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
                  <>
                    <Field>
                      <FieldLabel htmlFor="out-http-path">请求路径 (可选)</FieldLabel>
                      <Input
                        id="out-http-path"
                        value={form.http_path}
                        onChange={(e) => updateForm({ http_path: e.target.value })}
                        placeholder="/"
                      />
                    </Field>
                    <Field orientation="horizontal" className="sm:col-span-2">
                      <FieldContent>
                        <FieldLabel htmlFor="out-http-tls">启用 HTTPS TLS</FieldLabel>
                      </FieldContent>
                      <Switch
                        id="out-http-tls"
                        checked={form.tls_enabled}
                        onCheckedChange={(c) =>
                          updateForm({ tls_enabled: Boolean(c) })
                        }
                      />
                    </Field>
                    {form.tls_enabled ? (
                      <Field className="sm:col-span-2">
                        <FieldLabel htmlFor="out-http-sni">TLS SNI</FieldLabel>
                        <Input
                          id="out-http-sni"
                          value={form.server_name}
                          onChange={(e) =>
                            updateForm({ server_name: e.target.value })
                          }
                        />
                      </Field>
                    ) : null}
                  </>
                )}
              </div>
            ) : null}

            {!form.use_raw_settings &&
            (form.type === "vless" ||
              form.type === "trojan" ||
              form.type === "hysteria2" ||
              form.type === "shadowsocks") ? (
              <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="out-relay-server">远端服务器地址</FieldLabel>
                  <Input
                    id="out-relay-server"
                    value={form.server}
                    onChange={(e) => updateForm({ server: e.target.value })}
                    placeholder="landing.example.com"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="out-relay-port">端口</FieldLabel>
                  <Input
                    id="out-relay-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={form.server_port}
                    onChange={(e) => updateForm({ server_port: e.target.value })}
                  />
                </Field>

                {form.type === "vless" ? (
                  <>
                    <Field>
                      <FieldLabel htmlFor="out-uuid">VLESS UUID</FieldLabel>
                      <Input
                        id="out-uuid"
                        value={form.uuid}
                        onChange={(e) => updateForm({ uuid: e.target.value })}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="out-flow">Flow (可选)</FieldLabel>
                      <Input
                        id="out-flow"
                        value={form.flow}
                        onChange={(e) => updateForm({ flow: e.target.value })}
                        placeholder="xtls-rprx-vision"
                      />
                    </Field>
                  </>
                ) : null}

                {form.type === "trojan" || form.type === "hysteria2" ? (
                  <Field className="sm:col-span-2">
                    <FieldLabel htmlFor="out-relay-pass">认证密码</FieldLabel>
                    <Input
                      id="out-relay-pass"
                      type="password"
                      value={form.password}
                      onChange={(e) => updateForm({ password: e.target.value })}
                    />
                  </Field>
                ) : null}

                {form.type === "shadowsocks" ? (
                  <>
                    <Field>
                      <FieldLabel>加密方式</FieldLabel>
                      <Select
                        items={SHADOWSOCKS_METHODS.map((m) => ({
                          label: m,
                          value: m,
                        }))}
                        value={form.ss_method}
                        onValueChange={(v) => {
                          if (v) updateForm({ ss_method: v });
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
                      <FieldLabel htmlFor="out-ss-pass">密码</FieldLabel>
                      <Input
                        id="out-ss-pass"
                        type="password"
                        value={form.password}
                        onChange={(e) => updateForm({ password: e.target.value })}
                      />
                    </Field>
                  </>
                ) : null}

                {form.type === "hysteria2" ? (
                  <>
                    <Field>
                      <FieldLabel htmlFor="out-hy2-up">上行 Mbps (可选)</FieldLabel>
                      <Input
                        id="out-hy2-up"
                        type="number"
                        value={form.up_mbps}
                        onChange={(e) => updateForm({ up_mbps: e.target.value })}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="out-hy2-down">下行 Mbps (可选)</FieldLabel>
                      <Input
                        id="out-hy2-down"
                        type="number"
                        value={form.down_mbps}
                        onChange={(e) => updateForm({ down_mbps: e.target.value })}
                      />
                    </Field>
                    <Field className="sm:col-span-2">
                      <FieldLabel htmlFor="out-hy2-obfs">
                        Salamander 混淆密码 (可选)
                      </FieldLabel>
                      <Input
                        id="out-hy2-obfs"
                        value={form.obfs_password}
                        onChange={(e) =>
                          updateForm({ obfs_password: e.target.value })
                        }
                      />
                    </Field>
                  </>
                ) : null}

                {form.type === "vless" ||
                form.type === "trojan" ||
                form.type === "hysteria2" ? (
                  <>
                    {form.type !== "hysteria2" ? (
                      <Field orientation="horizontal" className="sm:col-span-2">
                        <FieldContent>
                          <FieldLabel htmlFor="out-tls-enabled">启用 TLS / Reality</FieldLabel>
                        </FieldContent>
                        <Switch
                          id="out-tls-enabled"
                          checked={form.tls_enabled}
                          onCheckedChange={(c) =>
                            updateForm({ tls_enabled: Boolean(c) })
                          }
                        />
                      </Field>
                    ) : null}

                    {form.type === "hysteria2" || form.tls_enabled ? (
                      <>
                        <Field>
                          <FieldLabel htmlFor="out-sni">TLS SNI</FieldLabel>
                          <Input
                            id="out-sni"
                            value={form.server_name}
                            onChange={(e) =>
                              updateForm({ server_name: e.target.value })
                            }
                          />
                        </Field>
                        <Field>
                          <FieldLabel htmlFor="out-fp">uTLS 指纹 (可选)</FieldLabel>
                          <Input
                            id="out-fp"
                            value={form.utls_fingerprint}
                            onChange={(e) =>
                              updateForm({ utls_fingerprint: e.target.value })
                            }
                            placeholder="chrome"
                          />
                        </Field>
                        <Field orientation="horizontal" className="sm:col-span-2">
                          <FieldContent>
                            <FieldLabel htmlFor="out-insecure">
                              跳过证书校验 (insecure)
                            </FieldLabel>
                          </FieldContent>
                          <Switch
                            id="out-insecure"
                            checked={form.insecure}
                            onCheckedChange={(c) =>
                              updateForm({ insecure: Boolean(c) })
                            }
                          />
                        </Field>
                        {form.type === "vless" ? (
                          <>
                            <Field>
                              <FieldLabel htmlFor="out-r-pub">
                                Reality Public Key (可选)
                              </FieldLabel>
                              <Input
                                id="out-r-pub"
                                value={form.reality_public_key}
                                onChange={(e) =>
                                  updateForm({ reality_public_key: e.target.value })
                                }
                              />
                            </Field>
                            <Field>
                              <FieldLabel htmlFor="out-r-sid">
                                Reality Short ID (可选)
                              </FieldLabel>
                              <Input
                                id="out-r-sid"
                                value={form.reality_short_id}
                                onChange={(e) =>
                                  updateForm({ reality_short_id: e.target.value })
                                }
                              />
                            </Field>
                          </>
                        ) : null}
                      </>
                    ) : null}

                    {form.type === "vless" || form.type === "trojan" ? (
                      <>
                        <Field>
                          <FieldLabel>传输协议</FieldLabel>
                          <Select
                            items={TRANSPORT_ITEMS}
                            value={form.transport_type}
                            onValueChange={(v) => {
                              if (v === "tcp" || v === "ws" || v === "grpc") {
                                updateForm({ transport_type: v });
                              }
                            }}
                          >
                            <SelectTrigger className="w-full">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent alignItemWithTrigger={false}>
                              <SelectGroup>
                                {TRANSPORT_ITEMS.map((item) => (
                                  <SelectItem key={item.value} value={item.value}>
                                    {item.label}
                                  </SelectItem>
                                ))}
                              </SelectGroup>
                            </SelectContent>
                          </Select>
                        </Field>
                        {form.transport_type === "ws" ? (
                          <>
                            <Field>
                              <FieldLabel htmlFor="out-ws-path">WS 路径</FieldLabel>
                              <Input
                                id="out-ws-path"
                                value={form.ws_path}
                                onChange={(e) =>
                                  updateForm({ ws_path: e.target.value })
                                }
                              />
                            </Field>
                            <Field className="sm:col-span-2">
                              <FieldLabel htmlFor="out-ws-host">WS Host (可选)</FieldLabel>
                              <Input
                                id="out-ws-host"
                                value={form.ws_host}
                                onChange={(e) =>
                                  updateForm({ ws_host: e.target.value })
                                }
                                placeholder="cdn.example.com"
                              />
                            </Field>
                          </>
                        ) : form.transport_type === "grpc" ? (
                          <Field>
                            <FieldLabel htmlFor="out-grpc-sn">
                              gRPC Service Name
                            </FieldLabel>
                            <Input
                              id="out-grpc-sn"
                              value={form.grpc_service_name}
                              onChange={(e) =>
                                updateForm({ grpc_service_name: e.target.value })
                              }
                            />
                          </Field>
                        ) : null}
                      </>
                    ) : null}
                  </>
                ) : null}
              </div>
            ) : null}

            {!form.use_raw_settings &&
            (form.type === "selector" || form.type === "urltest") ? (
              <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3">
                <span className="text-xs font-medium text-muted-foreground">
                  勾选候选出站 Tag（支持与手动附加 Tag 合并）
                </span>
                <div className="flex flex-wrap gap-2">
                  {availableMachineTags.map((t) => (
                    <Field
                      key={t}
                      orientation="horizontal"
                      className="w-fit rounded-md border bg-background px-2.5 py-1.5"
                    >
                      <Checkbox
                        id={`out-grp-${t}`}
                        checked={form.group_outbounds.includes(t)}
                        onCheckedChange={(c) =>
                          toggleGroupOutboundTag(t, Boolean(c))
                        }
                      />
                      <FieldLabel
                        htmlFor={`out-grp-${t}`}
                        className="cursor-pointer font-mono text-xs"
                      >
                        {t}
                      </FieldLabel>
                    </Field>
                  ))}
                </div>
                <Field>
                  <FieldLabel htmlFor="out-extra-tags">
                    附加候选 Tag (逗号分隔，可选)
                  </FieldLabel>
                  <Input
                    id="out-extra-tags"
                    value={form.group_extra_tags_raw}
                    onChange={(e) =>
                      updateForm({ group_extra_tags_raw: e.target.value })
                    }
                    placeholder="warp-out, res-socks"
                  />
                </Field>
                {form.type === "selector" ? (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="out-sel-default">默认出站 Tag</FieldLabel>
                      <Input
                        id="out-sel-default"
                        value={form.selector_default}
                        onChange={(e) =>
                          updateForm({ selector_default: e.target.value })
                        }
                      />
                    </Field>
                    <Field orientation="horizontal" className="self-end pb-2">
                      <FieldContent>
                        <FieldLabel htmlFor="out-sel-int">
                          切换时中断已有连接
                        </FieldLabel>
                      </FieldContent>
                      <Switch
                        id="out-sel-int"
                        checked={form.selector_interrupt}
                        onCheckedChange={(c) =>
                          updateForm({ selector_interrupt: Boolean(c) })
                        }
                      />
                    </Field>
                  </div>
                ) : (
                  <div className="grid gap-3 sm:grid-cols-3">
                    <Field className="sm:col-span-2">
                      <FieldLabel htmlFor="out-ut-url">测速 URL</FieldLabel>
                      <Input
                        id="out-ut-url"
                        value={form.urltest_url}
                        onChange={(e) =>
                          updateForm({ urltest_url: e.target.value })
                        }
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="out-ut-int">测速间隔</FieldLabel>
                      <Input
                        id="out-ut-int"
                        value={form.urltest_interval}
                        onChange={(e) =>
                          updateForm({ urltest_interval: e.target.value })
                        }
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="out-ut-tol">容差 (ms)</FieldLabel>
                      <Input
                        id="out-ut-tol"
                        type="number"
                        value={form.urltest_tolerance}
                        onChange={(e) =>
                          updateForm({ urltest_tolerance: e.target.value })
                        }
                      />
                    </Field>
                  </div>
                )}
              </div>
            ) : null}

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
                高级模式：原始 JSON 参数 (settings_json)
                <ChevronDownIcon
                  data-icon="inline-end"
                  className={`transition-transform ${advancedOpen ? "rotate-180" : ""}`}
                />
              </CollapsibleTrigger>
              <CollapsibleContent className="flex flex-col gap-3 pt-2">
                <Field orientation="horizontal">
                  <FieldContent>
                    <FieldLabel htmlFor="out-use-raw">
                      直接提交下方原始 JSON
                    </FieldLabel>
                  </FieldContent>
                  <Switch
                    id="out-use-raw"
                    checked={form.use_raw_settings}
                    onCheckedChange={(checked) => {
                      const next = Boolean(checked);
                      if (next && form.raw_settings_json === "{}") {
                        const built = buildOutboundTemplateSettings({
                          ...form,
                          use_raw_settings: false,
                        });
                        if (built.settings) {
                          updateForm({
                            use_raw_settings: true,
                            raw_settings_json: JSON.stringify(
                              built.settings,
                              null,
                              2,
                            ),
                          });
                          return;
                        }
                      }
                      updateForm({ use_raw_settings: next });
                    }}
                  />
                </Field>
                <Textarea
                  rows={5}
                  className="font-mono text-xs"
                  value={form.raw_settings_json}
                  onChange={(e) =>
                    updateForm({ raw_settings_json: e.target.value })
                  }
                  disabled={!form.use_raw_settings}
                />
              </CollapsibleContent>
            </Collapsible>

            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="outbound-enabled">启用该出站</FieldLabel>
              </FieldContent>
              <Switch
                id="outbound-enabled"
                checked={enabled}
                onCheckedChange={(checked) => setEnabled(Boolean(checked))}
              />
            </Field>
          </FieldGroup>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={saving}
              onClick={() => onOpenChange(false)}
            >
              取消
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? <Spinner data-icon="inline-start" /> : null}
              {isEdit ? "保存修改" : "创建出站"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ============================================================================
// Route Rule Form Dialog
// ============================================================================

interface RouteRuleDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  rule: RouteRule | null;
  machines: Machine[];
  allOutbounds: Outbound[];
  allInbounds: Inbound[];
  presets: ChainPresetsResponse | null;
  defaultMachineId?: string;
  onSaved: () => void;
}

function RouteRuleDialog({
  open,
  onOpenChange,
  rule,
  machines,
  allOutbounds,
  allInbounds,
  presets,
  defaultMachineId,
  onSaved,
}: RouteRuleDialogProps) {
  const isEdit = rule !== null;
  const [machineId, setMachineId] = useState("");
  const [priority, setPriority] = useState("100");
  const [outboundTag, setOutboundTag] = useState("direct");
  const [matchForm, setMatchForm] = useState<RouteRuleMatchFormState>(() =>
    parseRouteRuleMatchObject("{}"),
  );
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  const ruleSetCatalog = useMemo(
    () => presets?.rule_sets ?? BUILTIN_RULE_SET_FALLBACK,
    [presets],
  );

  const routePresetItems = useMemo(
    () => [
      { label: "自定义条件", value: "custom" },
      ...(presets?.route_presets ?? BUILTIN_ROUTE_PRESET_FALLBACK).map((p) => ({
        label: p.name,
        value: p.preset,
      })),
    ],
    [presets],
  );

  useEffect(() => {
    if (!open) {
      return;
    }
    if (rule) {
      setMachineId(rule.machine_id);
      setPriority(String(rule.priority));
      setOutboundTag(rule.outbound_tag);
      setEnabled(rule.enabled);
      const inbTags = allInbounds
        .filter((i) => i.machine_id === rule.machine_id)
        .map((i) => i.tag);
      const parsedForm = parseRouteRuleMatchObject(rule.match_json, inbTags);
      setMatchForm(parsedForm);
      setAdvancedOpen(parsedForm.has_extra_keys);
    } else {
      setMachineId(defaultMachineId || machines[0]?.id || "");
      setPriority("100");
      setOutboundTag("direct");
      setMatchForm(parseRouteRuleMatchObject("{}"));
      setAdvancedOpen(false);
      setEnabled(true);
    }
  }, [open, rule, machines, allInbounds, defaultMachineId]);

  const machineItems = useMemo(
    () =>
      machines.map((m) => ({
        label: m.name,
        value: m.id,
      })),
    [machines],
  );

  const outboundTagItems = useMemo(() => {
    const builtIn = [
      { label: "direct (直连)", value: "direct" },
      { label: "block (阻断)", value: "block" },
      { label: "reject (拒绝)", value: "reject" },
    ];
    const custom = allOutbounds
      .filter((o) => o.machine_id === machineId)
      .map((o) => ({
        label: `${o.tag} (${o.type})`,
        value: o.tag,
      }));
    return [...builtIn, ...custom];
  }, [allOutbounds, machineId]);

  const machineInboundTags = useMemo(
    () =>
      allInbounds
        .filter((i) => i.machine_id === machineId)
        .map((i) => i.tag),
    [allInbounds, machineId],
  );

  const updateMatchForm = (patch: Partial<RouteRuleMatchFormState>) => {
    setMatchForm((prev) => ({ ...prev, ...patch }));
  };

  const handlePresetChange = (preset: RoutePresetKind) => {
    const presetInfo = (
      presets?.route_presets ?? BUILTIN_ROUTE_PRESET_FALLBACK
    ).find((p) => p.preset === preset);
    setMatchForm((prev) => ({
      ...prev,
      preset,
      rule_set: presetInfo?.default_rule_sets
        ? [...presetInfo.default_rule_sets]
        : preset === "inbound_to_outbound"
          ? []
          : prev.rule_set,
      use_raw_match: false,
    }));
    if (!isEdit) {
      if (preset === "china_direct") {
        setOutboundTag("direct");
      } else if (preset === "ad_block") {
        setOutboundTag("block");
      }
    }
  };

  const toggleRuleSetTag = (tag: string, checked: boolean) => {
    setMatchForm((prev) => {
      const next = checked
        ? Array.from(new Set([...prev.rule_set, tag]))
        : prev.rule_set.filter((t) => t !== tag);
      return { ...prev, rule_set: next };
    });
  };

  const toggleInboundTag = (tag: string, checked: boolean) => {
    setMatchForm((prev) => {
      const next = checked
        ? Array.from(new Set([...prev.inbound_tags, tag]))
        : prev.inbound_tags.filter((t) => t !== tag);
      return { ...prev, inbound_tags: next };
    });
  };

  const buildMatchJSON = (): string => {
    if (matchForm.use_raw_match) {
      return matchForm.raw_match_json.trim() || "{}";
    }
    return JSON.stringify(buildRouteRuleMatchObject(matchForm));
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!machineId) {
      toast.error("请选择所属边缘服务器");
      return;
    }
    const prio = Number(priority);
    if (!Number.isInteger(prio) || prio < 0) {
      toast.error("优先级必须是 >= 0 的整数");
      return;
    }
    const targetTag = outboundTag.trim();
    if (!targetTag) {
      toast.error("请选择目标出站 Tag");
      return;
    }

    const matchedOutbound = allOutbounds.find(
      (o) => o.machine_id === machineId && o.tag === targetTag,
    );
    const isTrueDirect = matchedOutbound
      ? isOutboundTrueDirect(matchedOutbound)
      : targetTag === "direct";

    if (!matchForm.use_raw_match) {
      const formCheck = validateRouteRuleMatchForm(matchForm);
      if (formCheck.error) {
        toast.error(formCheck.error);
        return;
      }
    }

    const matchJSON = buildMatchJSON();
    const check = validateRouteRuleMatchJSON(matchJSON, isTrueDirect);
    if (check.error) {
      toast.error(check.error);
      return;
    }

    setSaving(true);
    try {
      const payload = {
        machine_id: machineId,
        priority: prio,
        match_json: matchJSON,
        outbound_tag: targetTag,
        enabled,
      };
      if (rule) {
        await api.routeRules.update(rule.id, payload);
        toast.success("路由规则已更新");
      } else {
        await api.routeRules.create(payload);
        toast.success("路由规则已创建");
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存路由规则失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑路由规则" : "新建路由规则"}</DialogTitle>
          <DialogDescription>
            支持基于预设模板与远程二进制 Rule-Set 的无解析透明分流；对非 direct 出站严禁配置 resolve。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="rule-preset">分流规则预设</FieldLabel>
              <Select
                items={routePresetItems}
                value={matchForm.preset}
                onValueChange={(v) => {
                  if (v) handlePresetChange(v as RoutePresetKind);
                }}
              >
                <SelectTrigger id="rule-preset" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  <SelectGroup>
                    {routePresetItems.map((item) => (
                      <SelectItem key={item.value} value={item.value}>
                        {item.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>

            <div className="grid gap-4 sm:grid-cols-3">
              <Field className="sm:col-span-2">
                <FieldLabel htmlFor="rule-machine">所属边缘服务器</FieldLabel>
                <Select
                  items={machineItems}
                  value={machineId}
                  onValueChange={(v) => {
                    const nextMachineId = v ?? "";
                    setMachineId(nextMachineId);
                    setMatchForm((prev) => ({
                      ...prev,
                      inbound_tags: [],
                    }));
                    if (
                      outboundTag !== "direct" &&
                      outboundTag !== "block" &&
                      outboundTag !== "reject"
                    ) {
                      const existsOnNewMachine = allOutbounds.some(
                        (o) =>
                          o.machine_id === nextMachineId &&
                          o.tag === outboundTag,
                      );
                      if (!existsOnNewMachine) {
                        setOutboundTag("direct");
                      }
                    }
                  }}
                >
                  <SelectTrigger id="rule-machine" className="w-full">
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
                <FieldLabel htmlFor="rule-priority">优先级 (越小越先)</FieldLabel>
                <Input
                  id="rule-priority"
                  type="number"
                  min={0}
                  value={priority}
                  onChange={(e) => setPriority(e.target.value)}
                />
              </Field>
            </div>

            <Field>
              <FieldLabel htmlFor="rule-outbound">目标出站 Tag</FieldLabel>
              <Select
                items={outboundTagItems}
                value={outboundTag}
                onValueChange={(v) => setOutboundTag(v ?? "direct")}
              >
                <SelectTrigger id="rule-outbound" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  <SelectGroup>
                    {outboundTagItems.map((item) => (
                      <SelectItem key={item.value} value={item.value}>
                        {item.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>

            {!matchForm.use_raw_match ? (
              <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3">
                <div className="flex flex-col gap-2">
                  <span className="text-xs font-medium text-muted-foreground">
                    内置 Rule-Set 多选（中心节点自动合成 sing-box 1.14 远程 SRS）
                  </span>
                  <div className="grid gap-2 sm:grid-cols-2">
                    {ruleSetCatalog.map((rs) => (
                      <Field
                        key={rs.tag}
                        orientation="horizontal"
                        className="rounded-md border bg-background px-2.5 py-1.5"
                      >
                        <Checkbox
                          id={`rule-rs-${rs.tag}`}
                          checked={matchForm.rule_set.includes(rs.tag)}
                          onCheckedChange={(c) =>
                            toggleRuleSetTag(rs.tag, Boolean(c))
                          }
                        />
                        <FieldLabel
                          htmlFor={`rule-rs-${rs.tag}`}
                          className="flex flex-1 cursor-pointer items-center justify-between gap-2 text-xs"
                        >
                          <span>{rs.name}</span>
                          <Badge variant="outline" className="font-mono text-[10px]">
                            {rs.tag}
                          </Badge>
                        </FieldLabel>
                      </Field>
                    ))}
                  </div>
                  <Field>
                    <FieldLabel htmlFor="rule-extra-rs">
                      附加 Rule-Set Tag (可选，逗号分隔)
                    </FieldLabel>
                    <Input
                      id="rule-extra-rs"
                      value={matchForm.extra_rule_set_raw}
                      onChange={(e) =>
                        updateMatchForm({ extra_rule_set_raw: e.target.value })
                      }
                      placeholder="custom-geosite"
                    />
                  </Field>
                </div>

                <Field>
                  <FieldLabel htmlFor="rule-domain-suffix">
                    域名后缀匹配 (domain_suffix, 逗号分隔)
                  </FieldLabel>
                  <Input
                    id="rule-domain-suffix"
                    value={matchForm.domain_suffix_raw}
                    onChange={(e) =>
                      updateMatchForm({ domain_suffix_raw: e.target.value })
                    }
                    placeholder="openai.com, anthropic.com"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="rule-domain">
                    精确域名匹配 (domain, 逗号分隔)
                  </FieldLabel>
                  <Input
                    id="rule-domain"
                    value={matchForm.domain_raw}
                    onChange={(e) =>
                      updateMatchForm({ domain_raw: e.target.value })
                    }
                    placeholder="ifconfig.me"
                  />
                </Field>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="rule-cidr">目标 IP CIDR</FieldLabel>
                    <Input
                      id="rule-cidr"
                      value={matchForm.ip_cidr_raw}
                      onChange={(e) =>
                        updateMatchForm({ ip_cidr_raw: e.target.value })
                      }
                      placeholder="10.0.0.0/8"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="rule-port">目标端口</FieldLabel>
                    <Input
                      id="rule-port"
                      value={matchForm.port_raw}
                      onChange={(e) =>
                        updateMatchForm({ port_raw: e.target.value })
                      }
                      placeholder="80, 443"
                    />
                  </Field>
                </div>

                {machineInboundTags.length > 0 ? (
                  <div className="flex flex-col gap-1.5">
                    <span className="text-xs font-medium text-muted-foreground">
                      入口入站 Tag 快捷勾选 (inbound)
                    </span>
                    <div className="flex flex-wrap gap-2">
                      {machineInboundTags.map((t) => (
                        <Field
                          key={t}
                          orientation="horizontal"
                          className="w-fit rounded-md border bg-background px-2.5 py-1.5"
                        >
                          <Checkbox
                            id={`rule-inb-${t}`}
                            checked={matchForm.inbound_tags.includes(t)}
                            onCheckedChange={(c) =>
                              toggleInboundTag(t, Boolean(c))
                            }
                          />
                          <FieldLabel
                            htmlFor={`rule-inb-${t}`}
                            className="cursor-pointer font-mono text-xs"
                          >
                            {t}
                          </FieldLabel>
                        </Field>
                      ))}
                    </div>
                  </div>
                ) : null}

                <Field>
                  <FieldLabel htmlFor="rule-inbound">
                    附加 / 手动入站 Tag (可选，逗号分隔)
                  </FieldLabel>
                  <Input
                    id="rule-inbound"
                    value={matchForm.extra_inbound_raw}
                    onChange={(e) =>
                      updateMatchForm({ extra_inbound_raw: e.target.value })
                    }
                    placeholder="vless-ws"
                  />
                </Field>
              </div>
            ) : null}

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
                高级模式：原始匹配条件 JSON (match_json)
                <ChevronDownIcon
                  data-icon="inline-end"
                  className={`transition-transform ${advancedOpen ? "rotate-180" : ""}`}
                />
              </CollapsibleTrigger>
              <CollapsibleContent className="flex flex-col gap-3 pt-2">
                <Field orientation="horizontal">
                  <FieldContent>
                    <FieldLabel htmlFor="rule-use-raw">
                      直接提交下方原始 JSON
                    </FieldLabel>
                  </FieldContent>
                  <Switch
                    id="rule-use-raw"
                    checked={matchForm.use_raw_match}
                    onCheckedChange={(checked) => {
                      const next = Boolean(checked);
                      if (next && matchForm.raw_match_json === "{}") {
                        updateMatchForm({
                          use_raw_match: true,
                          raw_match_json: JSON.stringify(
                            buildRouteRuleMatchObject(matchForm),
                            null,
                            2,
                          ),
                        });
                        return;
                      }
                      updateMatchForm({ use_raw_match: next });
                    }}
                  />
                </Field>
                <Textarea
                  rows={5}
                  className="font-mono text-xs"
                  value={matchForm.raw_match_json}
                  onChange={(e) =>
                    updateMatchForm({ raw_match_json: e.target.value })
                  }
                  disabled={!matchForm.use_raw_match}
                />
              </CollapsibleContent>
            </Collapsible>

            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="rule-enabled">启用该路由规则</FieldLabel>
              </FieldContent>
              <Switch
                id="rule-enabled"
                checked={enabled}
                onCheckedChange={(checked) => setEnabled(Boolean(checked))}
              />
            </Field>
          </FieldGroup>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={saving}
              onClick={() => onOpenChange(false)}
            >
              取消
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? <Spinner data-icon="inline-start" /> : null}
              {isEdit ? "保存修改" : "创建路由规则"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
