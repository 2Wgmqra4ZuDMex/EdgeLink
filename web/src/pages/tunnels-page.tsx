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
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { api } from "@/lib/api-client";
import { safeJsonParse } from "@/lib/format";
import {
  buildReverseTunnelDefaults,
  validateReverseTunnelDraft,
} from "@/lib/phase2-helpers";
import type {
  Inbound,
  Machine,
  MachineTelemetry,
  Outbound,
  OutboundType,
  ReverseTunnel,
  ReverseTunnelPayload,
  RouteRule,
  TunnelTelemetry,
  TunnelTransport,
} from "@/types/api";

const OUTBOUND_TYPE_ITEMS: { label: string; value: OutboundType }[] = [
  { label: "direct (直连)", value: "direct" },
  { label: "block (阻断)", value: "block" },
  { label: "socks (SOCKS5)", value: "socks" },
  { label: "vless (VLESS 出站)", value: "vless" },
  { label: "wireguard (WireGuard)", value: "wireguard" },
  { label: "selector (策略组)", value: "selector" },
];

function splitCommaList(raw: string): string[] {
  return raw
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function summarizeMatchJSON(raw: string): string {
  const obj = safeJsonParse<Record<string, unknown>>(raw, {});
  const parts: string[] = [];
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
  if (parts.length > 0) {
    return parts.join(" · ");
  }
  const keys = Object.keys(obj);
  return keys.length > 0 ? raw : "全部流量 (兜底匹配)";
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
  const [activeTab, setActiveTab] = useState<"tunnels" | "outbounds" | "routes">(
    "tunnels",
  );
  const [machineFilter, setMachineFilter] = useState("all");
  const [loading, setLoading] = useState(true);

  const [machines, setMachines] = useState<Machine[]>([]);
  const [inbounds, setInbounds] = useState<Inbound[]>([]);
  const [tunnels, setTunnels] = useState<ReverseTunnel[]>([]);
  const [outbounds, setOutbounds] = useState<Outbound[]>([]);
  const [routeRules, setRouteRules] = useState<RouteRule[]>([]);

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
      const filterId = machineFilter === "all" ? undefined : machineFilter;
      const [mList, inbList, tunList, outList, ruleList] = await Promise.all([
        api.machines.list(),
        api.inbounds.list(),
        api.reverseTunnels.list(filterId),
        api.outbounds.list(filterId),
        api.routeRules.list(filterId),
      ]);
      setMachines(mList);
      setInbounds(inbList);
      setTunnels(tunList);
      setOutbounds(outList);
      setRouteRules(ruleList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载反向隧道与路由配置失败");
    } finally {
      setLoading(false);
    }
  }, [machineFilter]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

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
            编排公网入口与 NAT 边缘服务器之间的点对点数据面隧道（WireGuard / WSS+Yamux），以及各边缘服务器的出站链式转发与分流策略。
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
          if (v === "tunnels" || v === "outbounds" || v === "routes") {
            setActiveTab(v);
          }
        }}
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabsList>
            <TabsTrigger value="tunnels">
              <GitForkIcon data-icon="inline-start" />
              反向隧道 ({tunnels.length})
            </TabsTrigger>
            <TabsTrigger value="outbounds">
              <SplitIcon data-icon="inline-start" />
              出站规则 ({outbounds.length})
            </TabsTrigger>
            <TabsTrigger value="routes">
              <RouteIcon data-icon="inline-start" />
              路由规则 ({routeRules.length})
            </TabsTrigger>
          </TabsList>

          {activeTab === "tunnels" ? (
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
              ) : tunnels.length === 0 ? (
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
                    {tunnels.map((tun) => {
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
                            <div className="flex flex-col gap-0.5">
                              <Badge variant="outline" className="w-fit font-mono">
                                {tun.transport}
                              </Badge>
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
                            <div className="flex items-center gap-2">
                              <TunnelStatusBadge status={effectiveStatus} />
                              <span className="font-mono text-xs text-muted-foreground">
                                {effectiveLatency > 0 ? `${effectiveLatency} ms` : "—"}
                              </span>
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
              ) : outbounds.length === 0 ? (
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
                    {outbounds.map((out) => {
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
              ) : routeRules.length === 0 ? (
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
                    {routeRules.map((rule) => {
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
                            {summarizeMatchJSON(rule.match_json)}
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

      <ReverseTunnelDialog
        open={tunnelDialogOpen}
        onOpenChange={setTunnelDialogOpen}
        tunnel={editingTunnel}
        machines={machines}
        inbounds={inbounds}
        existingTunnels={tunnels}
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
  defaultMachineId?: string;
  onSaved: () => void;
}

function ReverseTunnelDialog({
  open,
  onOpenChange,
  tunnel,
  machines,
  inbounds,
  existingTunnels,
  defaultMachineId,
  onSaved,
}: ReverseTunnelDialogProps) {
  const isEdit = tunnel !== null;
  const [name, setName] = useState("");
  const [entryMachineId, setEntryMachineId] = useState("");
  const [targetMachineId, setTargetMachineId] = useState("");
  const [transport, setTransport] = useState<TunnelTransport>("wireguard");
  const [endpoint, setEndpoint] = useState("");
  const [localPort, setLocalPort] = useState("18443");
  const [targetInboundId, setTargetInboundId] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    if (tunnel) {
      setName(tunnel.name);
      setEntryMachineId(tunnel.entry_machine_id);
      setTargetMachineId(tunnel.target_machine_id);
      setTransport(tunnel.transport);
      setEndpoint(tunnel.entry_listen_endpoint);
      setLocalPort(String(tunnel.entry_local_port));
      setTargetInboundId(tunnel.target_inbound_id);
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
      transport: "wireguard",
      existingTunnels,
    });
    setName(draft.name);
    setEntryMachineId(draft.entry_machine_id);
    setTargetMachineId(draft.target_machine_id);
    setTransport(draft.transport);
    setEndpoint(draft.entry_listen_endpoint);
    setLocalPort(String(draft.entry_local_port));
    setTargetInboundId(draft.target_inbound_id);
    setEnabled(true);
  }, [open, tunnel, machines, inbounds, existingTunnels, defaultMachineId]);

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
          label: `${m.name} (${m.network_mode})`,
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

  const applyDefaultsForSelection = (
    nextEntryId: string,
    nextTargetId: string,
    nextTransport: TunnelTransport,
    nextInboundId?: string,
  ) => {
    if (isEdit) {
      return;
    }
    const entryM = machines.find((m) => m.id === nextEntryId);
    const targetM = machines.find((m) => m.id === nextTargetId);
    const inb = inbounds.find(
      (i) => i.machine_id === nextTargetId && (!nextInboundId || i.id === nextInboundId),
    );
    const draft = buildReverseTunnelDefaults({
      entryMachine: entryM,
      targetMachine: targetM,
      targetInbound: inb,
      transport: nextTransport,
      existingTunnels,
    });
    setName(draft.name);
    setEndpoint(draft.entry_listen_endpoint);
    setLocalPort(String(draft.entry_local_port));
    if (inb && !nextInboundId) {
      setTargetInboundId(inb.id);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const payload: ReverseTunnelPayload = {
      name: name.trim(),
      entry_machine_id: entryMachineId,
      target_machine_id: targetMachineId,
      transport,
      entry_listen_endpoint: endpoint.trim(),
      entry_local_port: Number(localPort),
      target_inbound_id: targetInboundId,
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
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑反向隧道" : "新建反向隧道"}</DialogTitle>
          <DialogDescription>
            中心节点将自动生成独立密钥对与虚拟子网并安全加密存储，绝不在浏览器暴露私钥。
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
                placeholder="例如: hk-to-cmcc"
              />
            </Field>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="tunnel-entry">公网入口边缘服务器</FieldLabel>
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
                    <SelectValue placeholder="选择入口服务器" />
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
                <FieldLabel htmlFor="tunnel-target">NAT 目标边缘服务器</FieldLabel>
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
                    <SelectValue placeholder="选择目标服务器" />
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
              <FieldLabel>传输协议 (transport)</FieldLabel>
              <ToggleGroup
                variant="outline"
                spacing={2}
                value={[transport]}
                onValueChange={(vals) => {
                  const next = vals[0] as TunnelTransport | undefined;
                  if (next) {
                    setTransport(next);
                    applyDefaultsForSelection(
                      entryMachineId,
                      targetMachineId,
                      next,
                      targetInboundId,
                    );
                  }
                }}
              >
                <ToggleGroupItem value="wireguard">
                  WireGuard (原生 UDP 直连)
                </ToggleGroupItem>
                <ToggleGroupItem value="wss_yamux">
                  WSS + Yamux (WebSocket 穿透)
                </ToggleGroupItem>
              </ToggleGroup>
              <FieldDescription>
                {transport === "wireguard"
                  ? "高性能原生内核/用户态 WireGuard 点对点隧道，端点格式为 host:port。"
                  : "基于 WebSocket + Yamux 多路复用的纯 TCP 穿透隧道，支持通过 HTTPS/443 反代，端点格式为 ws(s)://host[:port][/path]。"}
              </FieldDescription>
            </Field>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="tunnel-endpoint">入口监听端点</FieldLabel>
                <Input
                  id="tunnel-endpoint"
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                  placeholder={
                    transport === "wireguard"
                      ? "203.0.113.10:51820"
                      : "wss://entry.example.com:8443/tunnel"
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

            <Field>
              <FieldLabel htmlFor="tunnel-inbound">目标节点入站 (Inbound)</FieldLabel>
              <Select
                items={targetInboundItems}
                value={targetInboundId}
                onValueChange={(v) => setTargetInboundId(v ?? "")}
              >
                <SelectTrigger id="tunnel-inbound" className="w-full">
                  <SelectValue placeholder="选择目标节点上的 sing-box 入站" />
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
  const [type, setType] = useState<OutboundType>("direct");
  const [detourId, setDetourId] = useState("");
  const [server, setServer] = useState("");
  const [serverPort, setServerPort] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [vlessUUID, setVlessUUID] = useState("");
  const [selectorTags, setSelectorTags] = useState("");
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [useRawSettings, setUseRawSettings] = useState(false);
  const [rawSettingsJSON, setRawSettingsJSON] = useState("{}");
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    if (outbound) {
      setMachineId(outbound.machine_id);
      setTag(outbound.tag);
      setType(outbound.type);
      setDetourId(outbound.detour_outbound_id ?? "");
      setEnabled(outbound.enabled);
      const parsed = safeJsonParse<Record<string, unknown>>(
        outbound.settings_json,
        {},
      );
      setServer(typeof parsed.server === "string" ? parsed.server : "");
      setServerPort(
        typeof parsed.server_port === "number" ? String(parsed.server_port) : "",
      );
      setUsername(typeof parsed.username === "string" ? parsed.username : "");
      setPassword(typeof parsed.password === "string" ? parsed.password : "");
      setVlessUUID(typeof parsed.uuid === "string" ? parsed.uuid : "");
      setSelectorTags(
        Array.isArray(parsed.outbounds) ? parsed.outbounds.join(", ") : "",
      );
      setRawSettingsJSON(outbound.settings_json || "{}");
      const hasExtraKeys =
        outbound.type === "wireguard" ||
        (outbound.settings_json.trim() !== "" &&
          outbound.settings_json.trim() !== "{}");
      setUseRawSettings(outbound.type === "wireguard");
      setAdvancedOpen(hasExtraKeys);
    } else {
      setMachineId(defaultMachineId || machines[0]?.id || "");
      setTag("");
      setType("direct");
      setDetourId("");
      setServer("");
      setServerPort("");
      setUsername("");
      setPassword("");
      setVlessUUID("");
      setSelectorTags("");
      setRawSettingsJSON("{}");
      setUseRawSettings(false);
      setAdvancedOpen(false);
      setEnabled(true);
    }
  }, [open, outbound, machines, defaultMachineId]);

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
            o.type !== "block",
        )
        .map((o) => ({
          label: `${o.tag} (${o.type})`,
          value: o.id,
        })),
    ],
    [allOutbounds, machineId, outbound],
  );

  const buildSettingsJSON = (): string => {
    if (useRawSettings) {
      return rawSettingsJSON.trim() || "{}";
    }
    const obj: Record<string, unknown> = {};
    if (type === "socks" || type === "vless") {
      if (server.trim()) {
        obj.server = server.trim();
      }
      const p = Number(serverPort);
      if (Number.isInteger(p) && p > 0) {
        obj.server_port = p;
      }
      if (type === "socks") {
        if (username.trim()) {
          obj.username = username.trim();
        }
        if (password) {
          obj.password = password;
        }
      }
      if (type === "vless" && vlessUUID.trim()) {
        obj.uuid = vlessUUID.trim();
      }
    } else if (type === "selector") {
      const tags = splitCommaList(selectorTags);
      if (tags.length > 0) {
        obj.outbounds = tags;
      }
    }
    return JSON.stringify(obj);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!machineId) {
      toast.error("请选择所属边缘服务器");
      return;
    }
    if (!tag.trim()) {
      toast.error("请输入出站 Tag");
      return;
    }

    const settingsJSON = buildSettingsJSON();
    try {
      const parsed: unknown = JSON.parse(settingsJSON);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        toast.error("settings_json 必须是合法 JSON 对象");
        return;
      }
    } catch {
      toast.error("settings_json 格式无效");
      return;
    }

    setSaving(true);
    try {
      const payload = {
        machine_id: machineId,
        tag: tag.trim(),
        type,
        detour_outbound_id: detourId || null,
        settings_json: settingsJSON,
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
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑出站规则" : "新建出站规则"}</DialogTitle>
          <DialogDescription>
            配置边缘服务器 sing-box 出站节点，支持通过 Detour 构建无环多跳链式出站。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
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
                  placeholder="例如: socks-landing"
                />
              </Field>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="outbound-type">出站类型</FieldLabel>
                <Select
                  items={OUTBOUND_TYPE_ITEMS}
                  value={type}
                  onValueChange={(v) => {
                    if (v) {
                      const next = v as OutboundType;
                      setType(next);
                      if (next === "wireguard") {
                        setUseRawSettings(true);
                        setAdvancedOpen(true);
                      }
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

            {!useRawSettings && (type === "socks" || type === "vless") ? (
              <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="out-server">远端服务器地址</FieldLabel>
                  <Input
                    id="out-server"
                    value={server}
                    onChange={(e) => setServer(e.target.value)}
                    placeholder="127.0.0.1 或落地域名"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="out-port">端口</FieldLabel>
                  <Input
                    id="out-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={serverPort}
                    onChange={(e) => setServerPort(e.target.value)}
                    placeholder="1080"
                  />
                </Field>
                {type === "socks" ? (
                  <>
                    <Field>
                      <FieldLabel htmlFor="out-user">用户名 (可选)</FieldLabel>
                      <Input
                        id="out-user"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="out-pass">密码 (可选)</FieldLabel>
                      <Input
                        id="out-pass"
                        type="password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                      />
                    </Field>
                  </>
                ) : (
                  <Field className="sm:col-span-2">
                    <FieldLabel htmlFor="out-uuid">VLESS UUID</FieldLabel>
                    <Input
                      id="out-uuid"
                      value={vlessUUID}
                      onChange={(e) => setVlessUUID(e.target.value)}
                      placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    />
                  </Field>
                )}
              </div>
            ) : null}

            {!useRawSettings && type === "selector" ? (
              <Field>
                <FieldLabel htmlFor="out-selector-tags">
                  候选出站 Tag 列表 (逗号分隔)
                </FieldLabel>
                <Input
                  id="out-selector-tags"
                  value={selectorTags}
                  onChange={(e) => setSelectorTags(e.target.value)}
                  placeholder="direct, socks-landing"
                />
              </Field>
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
                    checked={useRawSettings}
                    onCheckedChange={(checked) => {
                      const next = Boolean(checked);
                      if (next && rawSettingsJSON === "{}") {
                        setRawSettingsJSON(buildSettingsJSON());
                      }
                      setUseRawSettings(next);
                    }}
                  />
                </Field>
                <Textarea
                  rows={5}
                  className="font-mono text-xs"
                  value={rawSettingsJSON}
                  onChange={(e) => setRawSettingsJSON(e.target.value)}
                  disabled={!useRawSettings}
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
  defaultMachineId,
  onSaved,
}: RouteRuleDialogProps) {
  const isEdit = rule !== null;
  const [machineId, setMachineId] = useState("");
  const [priority, setPriority] = useState("100");
  const [outboundTag, setOutboundTag] = useState("direct");
  const [domainSuffixRaw, setDomainSuffixRaw] = useState("");
  const [domainRaw, setDomainRaw] = useState("");
  const [ipCidrRaw, setIpCidrRaw] = useState("");
  const [inboundRaw, setInboundRaw] = useState("");
  const [portRaw, setPortRaw] = useState("");
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [useRawMatch, setUseRawMatch] = useState(false);
  const [rawMatchJSON, setRawMatchJSON] = useState("{}");
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    if (rule) {
      setMachineId(rule.machine_id);
      setPriority(String(rule.priority));
      setOutboundTag(rule.outbound_tag);
      setEnabled(rule.enabled);
      const parsed = safeJsonParse<Record<string, unknown>>(rule.match_json, {});
      setDomainSuffixRaw(
        Array.isArray(parsed.domain_suffix)
          ? parsed.domain_suffix.join(", ")
          : "",
      );
      setDomainRaw(
        Array.isArray(parsed.domain) ? parsed.domain.join(", ") : "",
      );
      setIpCidrRaw(
        Array.isArray(parsed.ip_cidr) ? parsed.ip_cidr.join(", ") : "",
      );
      setInboundRaw(
        Array.isArray(parsed.inbound) ? parsed.inbound.join(", ") : "",
      );
      setPortRaw(Array.isArray(parsed.port) ? parsed.port.join(", ") : "");
      setRawMatchJSON(rule.match_json || "{}");
      setUseRawMatch(false);
      setAdvancedOpen(false);
    } else {
      setMachineId(defaultMachineId || machines[0]?.id || "");
      setPriority("100");
      setOutboundTag("direct");
      setDomainSuffixRaw("");
      setDomainRaw("");
      setIpCidrRaw("");
      setInboundRaw("");
      setPortRaw("");
      setRawMatchJSON("{}");
      setUseRawMatch(false);
      setAdvancedOpen(false);
      setEnabled(true);
    }
  }, [open, rule, machines, defaultMachineId]);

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

  const buildMatchJSON = (): string => {
    if (useRawMatch) {
      return rawMatchJSON.trim() || "{}";
    }
    const obj: Record<string, unknown> = {};
    const suffixes = splitCommaList(domainSuffixRaw);
    if (suffixes.length > 0) {
      obj.domain_suffix = suffixes;
    }
    const domains = splitCommaList(domainRaw);
    if (domains.length > 0) {
      obj.domain = domains;
    }
    const cidrs = splitCommaList(ipCidrRaw);
    if (cidrs.length > 0) {
      obj.ip_cidr = cidrs;
    }
    const inbTags = splitCommaList(inboundRaw);
    if (inbTags.length > 0) {
      obj.inbound = inbTags;
    }
    const ports = splitCommaList(portRaw)
      .map((s) => Number(s))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
    if (ports.length > 0) {
      obj.port = ports;
    }
    return JSON.stringify(obj);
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
    if (!outboundTag.trim()) {
      toast.error("请选择目标出站 Tag");
      return;
    }

    const matchJSON = buildMatchJSON();
    try {
      const parsed: unknown = JSON.parse(matchJSON);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        toast.error("match_json 必须是合法 JSON 对象");
        return;
      }
    } catch {
      toast.error("match_json 格式无效");
      return;
    }

    setSaving(true);
    try {
      const payload = {
        machine_id: machineId,
        priority: prio,
        match_json: matchJSON,
        outbound_tag: outboundTag.trim(),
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
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑路由规则" : "新建路由规则"}</DialogTitle>
          <DialogDescription>
            支持基于 sniff 嗅探域名的无解析透明分流；对非 direct 出站严禁配置 resolve。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <div className="grid gap-4 sm:grid-cols-3">
              <Field className="sm:col-span-2">
                <FieldLabel htmlFor="rule-machine">所属边缘服务器</FieldLabel>
                <Select
                  items={machineItems}
                  value={machineId}
                  onValueChange={(v) => setMachineId(v ?? "")}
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

            {!useRawMatch ? (
              <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3">
                <Field>
                  <FieldLabel htmlFor="rule-domain-suffix">
                    域名后缀匹配 (domain_suffix, 逗号分隔)
                  </FieldLabel>
                  <Input
                    id="rule-domain-suffix"
                    value={domainSuffixRaw}
                    onChange={(e) => setDomainSuffixRaw(e.target.value)}
                    placeholder="openai.com, anthropic.com"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="rule-domain">
                    精确域名匹配 (domain, 逗号分隔)
                  </FieldLabel>
                  <Input
                    id="rule-domain"
                    value={domainRaw}
                    onChange={(e) => setDomainRaw(e.target.value)}
                    placeholder="ifconfig.me"
                  />
                </Field>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="rule-cidr">目标 IP CIDR</FieldLabel>
                    <Input
                      id="rule-cidr"
                      value={ipCidrRaw}
                      onChange={(e) => setIpCidrRaw(e.target.value)}
                      placeholder="10.0.0.0/8"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="rule-port">目标端口</FieldLabel>
                    <Input
                      id="rule-port"
                      value={portRaw}
                      onChange={(e) => setPortRaw(e.target.value)}
                      placeholder="80, 443"
                    />
                  </Field>
                </div>
                <Field>
                  <FieldLabel htmlFor="rule-inbound">入站 Tag 匹配 (inbound)</FieldLabel>
                  <Input
                    id="rule-inbound"
                    value={inboundRaw}
                    onChange={(e) => setInboundRaw(e.target.value)}
                    placeholder={
                      machineInboundTags.length > 0
                        ? `可用入站: ${machineInboundTags.join(", ")}`
                        : "vless-ws"
                    }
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
                    checked={useRawMatch}
                    onCheckedChange={(checked) => {
                      const next = Boolean(checked);
                      if (next && rawMatchJSON === "{}") {
                        setRawMatchJSON(buildMatchJSON());
                      }
                      setUseRawMatch(next);
                    }}
                  />
                </Field>
                <Textarea
                  rows={5}
                  className="font-mono text-xs"
                  value={rawMatchJSON}
                  onChange={(e) => setRawMatchJSON(e.target.value)}
                  disabled={!useRawMatch}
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
