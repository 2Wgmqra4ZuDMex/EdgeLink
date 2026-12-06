import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  ChevronDownIcon,
  NetworkIcon,
  PencilIcon,
  PlusIcon,
  RadioIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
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
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { InboundFormDialog } from "@/components/inbounds/inbound-form-dialog";
import { NodeFormDialog } from "@/components/nodes/node-form-dialog";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { ProtocolBadge } from "@/components/shared/status-badge";
import { api } from "@/lib/api-client";
import { safeJsonParse } from "@/lib/format";
import {
  formatTLSModeLabel,
  resolveInboundRouteSummary,
} from "@/lib/phase2-helpers";
import { resolveSubscriptionLineOutbound } from "@/lib/subscription-line-outbound";
import type {
  CertificateView,
  Inbound,
  Machine,
  NginxConfig,
  Node,
  Outbound,
  ReverseTunnel,
  RouteRule,
  UserGroup,
} from "@/types/api";

function extractPortHopping(settingsJSON: string): string {
  const s = safeJsonParse<Record<string, unknown>>(settingsJSON, {});
  for (const k of ["port_hopping", "ports", "mport"]) {
    if (typeof s[k] === "string" && s[k].trim() !== "") {
      return s[k].trim();
    }
  }
  return "";
}

export function InboundsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [inbounds, setInbounds] = useState<Inbound[]>([]);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [machines, setMachines] = useState<Machine[]>([]);
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [certificates, setCertificates] = useState<CertificateView[]>([]);
  const [outbounds, setOutbounds] = useState<Outbound[]>([]);
  const [routeRules, setRouteRules] = useState<RouteRule[]>([]);
  const [reverseTunnels, setReverseTunnels] = useState<ReverseTunnel[]>([]);
  const [nginxConfigs, setNginxConfigs] = useState<NginxConfig[]>([]);
  const [machineFilter, setMachineFilter] = useState(
    () => searchParams.get("machine") || "all",
  );
  const [loading, setLoading] = useState(true);

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<Inbound | null>(null);
  const [formDefaultMachineId, setFormDefaultMachineId] = useState<
    string | undefined
  >(undefined);
  const [formDefaultOutboundTag, setFormDefaultOutboundTag] = useState<
    string | undefined
  >(undefined);
  const [deleting, setDeleting] = useState<Inbound | null>(null);
  const [deletePending, setDeletePending] = useState(false);

  const [nodeFormOpen, setNodeFormOpen] = useState(false);
  const [editingNode, setEditingNode] = useState<Node | null>(null);
  const [defaultNodeInboundId, setDefaultNodeInboundId] = useState<string | undefined>(undefined);
  const [deletingNode, setDeletingNode] = useState<Node | null>(null);
  const [deleteNodePending, setDeleteNodePending] = useState(false);

  useEffect(() => {
    const paramMachine = searchParams.get("machine") || "all";
    setMachineFilter(paramMachine);
  }, [searchParams]);

  useEffect(() => {
    if (searchParams.get("action") !== "create") {
      return;
    }
    const paramMachine = searchParams.get("machine") || undefined;
    const paramOutbound = searchParams.get("outbound") || undefined;
    if (paramMachine) {
      setMachineFilter(paramMachine);
    }
    setEditing(null);
    setFormDefaultMachineId(paramMachine);
    setFormDefaultOutboundTag(paramOutbound);
    setFormOpen(true);

    const nextParams = new URLSearchParams(searchParams);
    nextParams.delete("action");
    nextParams.delete("outbound");
    setSearchParams(nextParams, { replace: true });
  }, [searchParams, setSearchParams]);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [
        machineList,
        inboundList,
        nodeList,
        groupList,
        certList,
        ruleList,
        outboundList,
        tunnelList,
        nginxList,
      ] = await Promise.all([
        api.machines.list(),
        api.inbounds.list(),
        api.nodes.list(),
        api.groups.list(),
        api.certificates.list(),
        api.routeRules.list(),
        api.outbounds.list(),
        api.reverseTunnels.list(),
        api.nginxConfigs.list().catch(() => [] as NginxConfig[]),
      ]);
      setMachines(machineList);
      setInbounds(inboundList);
      setNodes(nodeList);
      setGroups(groupList);
      setCertificates(certList);
      setRouteRules(ruleList);
      setOutbounds(outboundList);
      setReverseTunnels(tunnelList);
      setNginxConfigs(nginxList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载入站数据失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleMachineFilterChange = (nextVal: string | null) => {
    const next = nextVal || "all";
    setMachineFilter(next);
    const nextParams = new URLSearchParams(searchParams);
    if (next === "all") {
      nextParams.delete("machine");
    } else {
      nextParams.set("machine", next);
    }
    setSearchParams(nextParams, { replace: true });
  };

  const filteredInbounds = useMemo(() => {
    if (machineFilter === "all") {
      return inbounds;
    }
    return inbounds.filter((i) => i.machine_id === machineFilter);
  }, [inbounds, machineFilter]);

  const filterItems = useMemo(
    () => [
      { label: "全部边缘服务器", value: "all" },
      ...machines.map((m) => ({
        label: m.name,
        value: m.id,
      })),
    ],
    [machines],
  );

  const machineMap = useMemo(
    () => new Map(machines.map((m) => [m.id, m])),
    [machines],
  );

  const certMap = useMemo(
    () => new Map(certificates.map((c) => [c.id, c])),
    [certificates],
  );

  const nodesByInbound = useMemo(() => {
    const map = new Map<string, Node[]>();
    for (const n of nodes) {
      const list = map.get(n.inbound_id) ?? [];
      list.push(n);
      map.set(n.inbound_id, list);
    }
    return map;
  }, [nodes]);

  const inboundCards = filteredInbounds.map((inbound) => {
    const routes = nodesByInbound.get(inbound.id) ?? [];
    const routeSummary = resolveInboundRouteSummary(
      inbound, routeRules, outbounds, reverseTunnels, machines,
    );
    const isLoopbackReceiver = routeSummary.isTunnelReceiver ||
      (inbound.listen === "127.0.0.1" &&
        reverseTunnels.some((t) => t.target_inbound_id === inbound.id));
    const tunnelOnly = isLoopbackReceiver && routes.length === 0;
    return { inbound, routes, routeSummary, isLoopbackReceiver, tunnelOnly };
  });
  const tunnelOnlyInbounds = inboundCards.filter((entry) => entry.tunnelOnly);

  const handleDeleteInbound = async () => {
    if (!deleting) {
      return;
    }
    setDeletePending(true);
    try {
      await api.inbounds.delete(deleting.id);
      toast.success(`入站 ${deleting.tag} 已删除`);
      setDeleting(null);
      await loadData();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除入站失败");
    } finally {
      setDeletePending(false);
    }
  };

  const handleDeleteNode = async () => {
    if (!deletingNode) {
      return;
    }
    setDeleteNodePending(true);
    try {
      await api.nodes.delete(deletingNode.id);
      toast.success(`订阅线路 ${deletingNode.name} 已删除`);
      setDeletingNode(null);
      await loadData();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除订阅线路失败");
    } finally {
      setDeleteNodePending(false);
    }
  };

  const renderInbound = ({
    inbound: inb, routes, routeSummary, isLoopbackReceiver, tunnelOnly,
  }: typeof inboundCards[number]) => {
    const mach = machineMap.get(inb.machine_id);
    const cert = inb.certificate_id ? certMap.get(inb.certificate_id) : undefined;
    const hopping = inb.protocol === "hysteria2" ? extractPortHopping(inb.settings_json) : "";
    const hasLineOutbounds = inb.protocol === "hysteria2" &&
      routes.some((line) => line.outbound_tag?.trim());

    return (
      <Card key={inb.id}>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-4">
          <div className="flex flex-col gap-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <ProtocolBadge protocol={inb.protocol} />
              <CardTitle className="text-base">{inb.tag}</CardTitle>
              <Badge variant={inb.enabled ? "default" : "secondary"}>
                {inb.enabled ? "已启用" : "已停用"}
              </Badge>
              {hopping ? (
                <Badge variant="outline">端口跳跃 {hopping}</Badge>
              ) : null}
              {cert ? (
                <Badge variant="outline">
                  <ShieldCheckIcon data-icon="inline-start" />
                  {formatTLSModeLabel(inb.tls_mode)} · {cert.domains[0] ?? cert.id}
                </Badge>
              ) : (
                <Badge variant="outline">
                  {formatTLSModeLabel(inb.tls_mode)}
                </Badge>
              )}
              {isLoopbackReceiver && !hasLineOutbounds ? (
                <Badge
                  variant="secondary"
                  render={
                    <Link
                      to={`/outbounds?tab=tunnels&machine=${encodeURIComponent(inb.machine_id)}`}
                    />
                  }
                >
                  隧道专用入站
                </Badge>
              ) : (
                <Badge
                  variant={
                    !hasLineOutbounds && routeSummary.kind === "nat_tunnel"
                      ? "default"
                      : !hasLineOutbounds && routeSummary.kind === "block"
                        ? "destructive"
                        : "outline"
                  }
                  render={
                    <Link
                      to={`/routes?machine=${encodeURIComponent(inb.machine_id)}`}
                    />
                  }
                >
                  {hasLineOutbounds ? "出口：按线路分别指定" : routeSummary.label}
                </Badge>
              )}
            </div>
            <CardDescription>
              边缘服务器： {mach?.name ?? inb.machine_id}
              {mach?.region ? ` [${mach.region}]` : ""} · 监听{" "}
              <code className="font-mono text-xs">
                {inb.listen}:{inb.listen_port}
              </code>
            </CardDescription>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {!tunnelOnly ? (
              <Button
                variant="outline"
                size="xs"
                onClick={() => {
                  setEditingNode(null);
                  setDefaultNodeInboundId(inb.id);
                  setNodeFormOpen(true);
                }}
              >
                <PlusIcon data-icon="inline-start" />
                发布订阅线路
              </Button>
            ) : null}
            <Button
              variant="ghost"
              size="icon-xs"
              aria-label={`编辑入站 ${inb.tag}`}
              onClick={() => {
                setEditing(inb);
                setFormDefaultMachineId(undefined);
                setFormDefaultOutboundTag(undefined);
                setFormOpen(true);
              }}
            >
              <PencilIcon />
            </Button>
            <Button
              variant="destructive"
              size="icon-xs"
              aria-label={`删除入站 ${inb.tag}`}
              onClick={() => setDeleting(inb)}
            >
              <Trash2Icon />
            </Button>
          </div>
        </CardHeader>

        <CardContent>
          {routes.length === 0 ? (
            isLoopbackReceiver ? (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-dashed bg-muted/20 px-4 py-3 text-xs text-muted-foreground">
                <span className="flex items-center gap-2">
                  <NetworkIcon className="size-4 shrink-0" />
                  隧道专用入站
                  {routeSummary.tunnel
                    ? `：仅供公网入口（${routeSummary.entryMachine?.name ?? routeSummary.tunnel.entry_machine_id}）通过反向隧道「${routeSummary.tunnel.name}」转发，无需单独发布订阅线路。`
                    : "：仅供反向隧道转发，无需单独发布订阅线路。"}
                </span>
                <Button
                  variant="outline"
                  size="xs"
                  nativeButton={false}
                  render={
                    <Link
                      to={`/outbounds?tab=tunnels&machine=${encodeURIComponent(inb.machine_id)}`}
                    />
                  }
                >
                  查看反向隧道
                </Button>
              </div>
            ) : (
              <div className="flex items-center justify-between rounded-md border border-dashed px-4 py-3 text-xs text-muted-foreground">
                <span className="flex items-center gap-2">
                  <NetworkIcon className="size-4" />
                  该入站暂未发布客户端订阅线路。
                </span>
                <Button
                  variant="outline"
                  size="xs"
                  onClick={() => {
                    setEditingNode(null);
                    setDefaultNodeInboundId(inb.id);
                    setNodeFormOpen(true);
                  }}
                >
                  发布订阅线路
                </Button>
              </div>
            )
          ) : (
            <Table className="min-w-[56rem] table-fixed">
              <colgroup>
                <col className="w-[20%]" />
                <col className="w-[36%]" />
                <col className="w-[22%]" />
                <col className="w-[14%]" />
                <col className="w-[8%]" />
              </colgroup>
              <TableHeader>
                <TableRow>
                  <TableHead>订阅线路</TableHead>
                  <TableHead>客户端连接地址</TableHead>
                  <TableHead>出口</TableHead>
                  <TableHead>倍率 / 状态</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {routes.map((route) => {
                  const outbound = resolveSubscriptionLineOutbound(
                    route, inb, outbounds, reverseTunnels, machines, routeRules,
                  );
                  const entryMach = route.entry_machine_id
                    ? machineMap.get(route.entry_machine_id)?.name ?? route.entry_machine_id
                    : null;
                  return (
                    <TableRow key={route.id}>
                      <TableCell className="font-medium wrap-anywhere whitespace-normal">
                        <div className="flex flex-col gap-0.5">
                          <span>{route.name}</span>
                          {entryMach ? (
                            <span className="text-xs text-muted-foreground">
                              公网入口: {entryMach}
                            </span>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs wrap-anywhere whitespace-normal">
                        {route.server_addr}:{route.server_port}
                        {route.sni ? ` (SNI: ${route.sni})` : ""}
                      </TableCell>
                      <TableCell className="wrap-anywhere whitespace-normal">
                        <div className="flex flex-col gap-0.5">
                          <span className={outbound.kind === "unavailable" ? "text-destructive" : undefined}>
                            {outbound.label}
                          </span>
                          {outbound.detail ? (
                            <span className="text-xs text-muted-foreground">{outbound.detail}</span>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="secondary">{route.rate}x</Badge>
                          <Badge variant={route.visible ? "default" : "outline"}>
                            {route.visible ? "订阅可见" : "隐藏"}
                          </Badge>
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`编辑线路 ${route.name}`}
                            onClick={() => {
                              setEditingNode(route);
                              setDefaultNodeInboundId(undefined);
                              setNodeFormOpen(true);
                            }}
                          >
                            <PencilIcon />
                          </Button>
                          <Button
                            variant="destructive"
                            size="icon-xs"
                            aria-label={`删除线路 ${route.name}`}
                            onClick={() => setDeletingNode(route)}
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
    );
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">入站</h1>
          <p className="text-sm text-muted-foreground">
            用户连到边缘服务器的入口。每个入站下面可以发布多条订阅线路。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            items={filterItems}
            value={machineFilter}
            onValueChange={handleMachineFilterChange}
          >
            <SelectTrigger className="w-48">
              <SelectValue />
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

          <Button variant="outline" size="sm" onClick={() => void loadData()}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
          <Button variant="outline" size="sm" nativeButton={false} render={<Link to="/groups" />}>
            用户组授权
          </Button>
          <Button
            size="sm"
            disabled={machines.length === 0}
            onClick={() => {
              setEditing(null);
              setFormDefaultMachineId(
                machineFilter === "all" ? undefined : machineFilter,
              );
              setFormDefaultOutboundTag(undefined);
              setFormOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            新增入站
          </Button>
        </div>
      </div>

      {loading ? (
        <div className="flex flex-col gap-3">
          <Skeleton className="h-32 w-full" />
          <Skeleton className="h-32 w-full" />
        </div>
      ) : filteredInbounds.length === 0 ? (
        <Card>
          <CardContent className="pt-6">
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <RadioIcon />
                </EmptyMedia>
                <EmptyTitle>暂无入站</EmptyTitle>
                <EmptyDescription>
                  {machines.length === 0
                    ? "请先前往「边缘服务器」新增至少一台服务器，再回来创建入站。"
                    : "点击「新增入站」创建 VLESS、Hysteria2 或 Trojan 入站，可同步配置出口与订阅线路。"}
                </EmptyDescription>
              </EmptyHeader>
              {machines.length > 0 ? (
                <EmptyContent>
                  <Button
                    size="sm"
                    onClick={() => {
                      setEditing(null);
                      setFormDefaultMachineId(
                        machineFilter === "all" ? undefined : machineFilter,
                      );
                      setFormDefaultOutboundTag(undefined);
                      setFormOpen(true);
                    }}
                  >
                    <PlusIcon data-icon="inline-start" />
                    新增入站
                  </Button>
                </EmptyContent>
              ) : null}
            </Empty>
          </CardContent>
        </Card>
      ) : (
        <div className="flex flex-col gap-4">
          {inboundCards.filter((entry) => !entry.tunnelOnly).map(renderInbound)}
          {tunnelOnlyInbounds.length > 0 ? (
            <Collapsible>
              <CollapsibleTrigger
                render={<Button variant="outline" className="group h-auto w-full justify-between gap-2 py-2 text-left whitespace-normal" />}
              >
                隧道专用入站（{tunnelOnlyInbounds.length} 个，不对外，不用发布订阅线路）
                <ChevronDownIcon className="shrink-0 group-data-[panel-open]:rotate-180" data-icon="inline-end" />
              </CollapsibleTrigger>
              <CollapsibleContent className="flex flex-col gap-4 pt-4">
                {tunnelOnlyInbounds.map(renderInbound)}
              </CollapsibleContent>
            </Collapsible>
          ) : null}
        </div>
      )}

      <InboundFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        inbound={editing}
        machines={machines}
        inbounds={inbounds}
        outbounds={outbounds}
        reverseTunnels={reverseTunnels}
        nginxConfigs={nginxConfigs}
        certificates={certificates}
        groups={groups}
        defaultMachineId={formDefaultMachineId}
        defaultOutboundTag={formDefaultOutboundTag}
        onRefreshData={loadData}
        onSaved={() => void loadData()}
      />

      <NodeFormDialog
        open={nodeFormOpen}
        onOpenChange={setNodeFormOpen}
        node={editingNode}
        inbounds={inbounds}
        machines={machines}
        outbounds={outbounds}
        reverseTunnels={reverseTunnels}
        defaultInboundId={defaultNodeInboundId}
        onSaved={() => void loadData()}
      />

      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleting(null);
          }
        }}
        title="删除入站"
        description={`确认删除入站「${deleting?.tag ?? ""}」吗？其名下所有订阅线路也将一并删除。`}
        confirmLabel="确认删除"
        pending={deletePending}
        onConfirm={handleDeleteInbound}
      />

      <ConfirmDialog
        open={deletingNode !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingNode(null);
          }
        }}
        title="删除订阅线路"
        description={`确认删除订阅线路「${deletingNode?.name ?? ""}」吗？所属入站与协议监听保持不变。`}
        confirmLabel="确认删除"
        pending={deleteNodePending}
        onConfirm={handleDeleteNode}
      />
    </div>
  );
}
