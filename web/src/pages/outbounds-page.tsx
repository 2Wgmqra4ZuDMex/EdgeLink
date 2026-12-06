import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  ArrowRightIcon,
  GitForkIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  SplitIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { OutboundDialog } from "@/components/tunnels/outbound-dialog";
import { ReverseTunnelDialog } from "@/components/tunnels/reverse-tunnel-dialog";
import { formatShortOutboundProto } from "@/components/tunnels/route-rule-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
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
import { api } from "@/lib/api-client";
import { safeJsonParse } from "@/lib/format";
import {
  filterOutboundsByMachine,
  findReverseTunnelForOutbound,
  formatTunnelProtocolsLabel,
  formatTunnelTransportLabel,
  isLoopbackTunnelBindAddr,
} from "@/lib/phase2-helpers";
import { isOutboundTrueDirect } from "@/lib/phase3-helpers";
import type {
  CertificateView,
  Inbound,
  Machine,
  MachineTelemetry,
  NginxConfig,
  Outbound,
  ReverseTunnel,
  TunnelTelemetry,
} from "@/types/api";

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
      return <Badge variant="secondary">{status || "待连接"}</Badge>;
  }
}

export function OutboundsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [activeTab, setActiveTab] = useState<"outbounds" | "tunnels">(() =>
    searchParams.get("tab") === "tunnels" ? "tunnels" : "outbounds",
  );
  const [machineFilter, setMachineFilter] = useState(
    () => searchParams.get("machine") || "all",
  );
  const [loading, setLoading] = useState(true);

  const [machines, setMachines] = useState<Machine[]>([]);
  const [inbounds, setInbounds] = useState<Inbound[]>([]);
  const [tunnels, setTunnels] = useState<ReverseTunnel[]>([]);
  const [outbounds, setOutbounds] = useState<Outbound[]>([]);
  const [nginxConfigs, setNginxConfigs] = useState<NginxConfig[]>([]);
  const [certificates, setCertificates] = useState<CertificateView[]>([]);

  // Outbound dialog state
  const [outboundDialogOpen, setOutboundDialogOpen] = useState(false);
  const [editingOutbound, setEditingOutbound] = useState<Outbound | null>(null);
  const [outboundDefaultMode, setOutboundDefaultMode] = useState<
    "nat_reverse" | "regular"
  >("regular");
  const [outboundDefaultTarget, setOutboundDefaultTarget] = useState<
    string | undefined
  >(undefined);
  const [deletingOutbound, setDeletingOutbound] = useState<Outbound | null>(
    null,
  );
  const [outboundDeletePending, setOutboundDeletePending] = useState(false);

  // Reverse tunnel dialog state
  const [tunnelDialogOpen, setTunnelDialogOpen] = useState(false);
  const [editingTunnel, setEditingTunnel] = useState<ReverseTunnel | null>(
    null,
  );
  const [deletingTunnel, setDeletingTunnel] = useState<ReverseTunnel | null>(
    null,
  );
  const [tunnelDeletePending, setTunnelDeletePending] = useState(false);

  // Sync tab & machine filter from URL query params
  useEffect(() => {
    const paramTab = searchParams.get("tab");
    setActiveTab(paramTab === "tunnels" ? "tunnels" : "outbounds");
    const paramMachine = searchParams.get("machine") || "all";
    setMachineFilter(paramMachine);
  }, [searchParams]);

  // Consume ?action=create&target=<natMachineId> cleanly
  useEffect(() => {
    if (searchParams.get("action") !== "create") {
      return;
    }
    const targetId = searchParams.get("target") || undefined;
    setEditingOutbound(null);
    setOutboundDefaultMode(targetId ? "nat_reverse" : "regular");
    setOutboundDefaultTarget(targetId);
    setOutboundDialogOpen(true);

    const nextParams = new URLSearchParams(searchParams);
    nextParams.delete("action");
    nextParams.delete("target");
    setSearchParams(nextParams, { replace: true });
  }, [searchParams, setSearchParams]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [mList, inbList, tunList, outList, nginxList, certList] =
        await Promise.all([
          api.machines.list(),
          api.inbounds.list(),
          api.reverseTunnels.list(),
          api.outbounds.list(),
          api.nginxConfigs.list().catch(() => [] as NginxConfig[]),
          api.certificates.list().catch(() => [] as CertificateView[]),
        ]);
      setMachines(mList);
      setInbounds(inbList);
      setTunnels(tunList);
      setOutbounds(outList);
      setNginxConfigs(nginxList);
      setCertificates(certList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载出站配置失败");
    } finally {
      setLoading(false);
    }
  }, []);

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

  const filteredMachine = useMemo(
    () =>
      machineFilter === "all" ? undefined : machineMap.get(machineFilter),
    [machineFilter, machineMap],
  );

  const filteredOutbounds = useMemo(
    () => filterOutboundsByMachine(outbounds, tunnels, machineFilter),
    [outbounds, tunnels, machineFilter],
  );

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

  const handleTabChange = (nextTab: string) => {
    const resolved = nextTab === "tunnels" ? "tunnels" : "outbounds";
    setActiveTab(resolved);
    const nextParams = new URLSearchParams(searchParams);
    if (resolved === "tunnels") {
      nextParams.set("tab", "tunnels");
    } else {
      nextParams.delete("tab");
    }
    setSearchParams(nextParams, { replace: true });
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

  const handleToggleTunnel = async (tun: ReverseTunnel, nextEnabled: boolean) => {
    try {
      await api.reverseTunnels.update(tun.id, { enabled: nextEnabled });
      toast.success(`反向隧道 ${tun.name} 已${nextEnabled ? "启用" : "停用"}`);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "更新反向隧道状态失败");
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

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">出站</h1>
          <p className="text-sm text-muted-foreground">
            统一管理边缘服务器出口路径、无公网主机回连出站与底层加密隧道。
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Select
            items={filterItems}
            value={machineFilter}
            onValueChange={handleMachineFilterChange}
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

      <Tabs value={activeTab} onValueChange={handleTabChange}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabsList>
            <TabsTrigger value="outbounds">
              <SplitIcon data-icon="inline-start" />
              出站列表 ({filteredOutbounds.length})
            </TabsTrigger>
            <TabsTrigger value="tunnels">
              <GitForkIcon data-icon="inline-start" />
              底层回连隧道 ({filteredTunnels.length})
            </TabsTrigger>
          </TabsList>

          {activeTab === "outbounds" ? (
            <Button
              size="sm"
              onClick={() => {
                const isNatFilter =
                  filteredMachine?.network_mode === "nat_reverse";
                setEditingOutbound(null);
                setOutboundDefaultMode(isNatFilter ? "nat_reverse" : "regular");
                setOutboundDefaultTarget(isNatFilter ? machineFilter : undefined);
                setOutboundDialogOpen(true);
              }}
            >
              <PlusIcon data-icon="inline-start" />
              新增出站
            </Button>
          ) : (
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
          )}
        </div>

        <TabsContent value="outbounds" className="pt-2">
          <Card>
            <CardContent className="pt-6">
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>出站 Tag</TableHead>
                      <TableHead>所属边缘服务器</TableHead>
                      <TableHead>类型与方向</TableHead>
                      <TableHead>连接状态与详情</TableHead>
                      <TableHead>启用</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {/* Pinned read-only direct row */}
                    <TableRow className="bg-muted/20">
                      <TableCell>
                        <div className="flex items-center gap-1.5">
                          <span className="font-mono font-medium">direct</span>
                          <Badge variant="secondary">内置</Badge>
                        </div>
                      </TableCell>
                      <TableCell className="text-muted-foreground">
                        {machineFilter === "all"
                          ? "全部边缘服务器"
                          : machineMap.get(machineFilter)?.name || machineFilter}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1.5">
                          <Badge variant="outline" className="font-mono">
                            direct
                          </Badge>
                          <span className="text-xs text-muted-foreground">
                            本机直出
                          </span>
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">默认启用</Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        —
                      </TableCell>
                      <TableCell className="text-right text-xs text-muted-foreground">
                        只读
                      </TableCell>
                    </TableRow>

                    {!loading && filteredOutbounds.length === 0 ? (
                      <TableRow>
                        <TableCell
                          colSpan={6}
                          className="py-6 text-center text-xs text-muted-foreground"
                        >
                          {filteredMachine?.network_mode === "nat_reverse" &&
                          filteredTunnels.length > 0 ? (
                            <span>
                              当前无公网落地机已有 {filteredTunnels.length}{" "}
                              条底层回连隧道，但尚未创建对应的入口出站，请查看{" "}
                              <button
                                type="button"
                                className="font-medium text-foreground underline underline-offset-4 hover:text-primary"
                                onClick={() => handleTabChange("tunnels")}
                              >
                                底层回连隧道
                              </button>
                              。
                            </span>
                          ) : (
                            <span>
                              当前筛选条件下暂无自定义出站，请点击右上角「新增出站」创建。
                            </span>
                          )}
                        </TableCell>
                      </TableRow>
                    ) : null}

                    {filteredOutbounds.map((out) => {
                      const machine = machineMap.get(out.machine_id);
                      const detour = out.detour_outbound_id
                        ? outboundMap.get(out.detour_outbound_id)
                        : undefined;
                      const matchedTunnel = findReverseTunnelForOutbound(
                        out,
                        tunnels,
                      );

                      if (matchedTunnel) {
                        const entryMachine = machineMap.get(
                          matchedTunnel.entry_machine_id,
                        );
                        const targetMachine = machineMap.get(
                          matchedTunnel.target_machine_id,
                        );
                        const targetInbound = inboundMap.get(
                          matchedTunnel.target_inbound_id,
                        );
                        const live = liveTunnelTelemetryMap.get(
                          matchedTunnel.id,
                        );
                        const effectiveStatus = matchedTunnel.status_reason
                          ? matchedTunnel.status
                          : live?.status || matchedTunnel.status;
                        const effectiveLatency =
                          live && live.latency_ms > 0
                            ? live.latency_ms
                            : matchedTunnel.latency_ms;
                        const innerProto =
                          out.type === "direct"
                            ? targetInbound?.protocol ?? "隧道"
                            : out.type;

                        return (
                          <TableRow key={out.id}>
                            <TableCell className="font-mono font-medium">
                              {out.tag}
                            </TableCell>
                            <TableCell>
                              {machine?.name || out.machine_id}
                            </TableCell>
                            <TableCell>
                              <div className="flex flex-col gap-1">
                                <div className="flex flex-wrap items-center gap-1">
                                  <Badge variant="outline">无公网回连</Badge>
                                  <Badge
                                    variant="secondary"
                                    className="text-[11px]"
                                  >
                                    {formatTunnelTransportLabel(
                                      matchedTunnel.transport,
                                    )}
                                  </Badge>
                                  <Badge
                                    variant="outline"
                                    className="font-mono text-[11px]"
                                  >
                                    {formatShortOutboundProto(innerProto)}
                                  </Badge>
                                </div>
                                <div className="flex items-center gap-1 text-xs text-muted-foreground">
                                  <span>
                                    {targetMachine?.name ||
                                      matchedTunnel.target_machine_id}
                                  </span>
                                  <ArrowRightIcon className="size-3" />
                                  <span>
                                    {entryMachine?.name ||
                                      matchedTunnel.entry_machine_id}
                                  </span>
                                  <span className="text-[11px]">
                                    (无公网机 → 公网入口)
                                  </span>
                                </div>
                              </div>
                            </TableCell>
                            <TableCell>
                              <div className="flex flex-col gap-0.5">
                                <div className="flex items-center gap-2">
                                  <TunnelStatusBadge status={effectiveStatus} />
                                  <span className="font-mono text-xs text-muted-foreground">
                                    {effectiveLatency > 0
                                      ? `${effectiveLatency} ms`
                                      : "—"}
                                  </span>
                                </div>
                                {matchedTunnel.status_reason ? (
                                  <span className="max-w-64 whitespace-normal break-words text-xs text-destructive">
                                    {matchedTunnel.status_reason}
                                  </span>
                                ) : live?.last_error ? (
                                  <span className="max-w-48 truncate text-[11px] text-destructive">
                                    {live.last_error}
                                  </span>
                                ) : null}
                              </div>
                            </TableCell>
                            <TableCell>
                              <Switch
                                checked={out.enabled}
                                onCheckedChange={(checked) =>
                                  void handleToggleOutbound(
                                    out,
                                    Boolean(checked),
                                  )
                                }
                              />
                            </TableCell>
                            <TableCell className="text-right">
                              <div className="flex flex-wrap items-center justify-end gap-1.5">
                                <Button
                                  variant="outline"
                                  size="xs"
                                  nativeButton={false}
                                  render={
                                    <Link
                                      to={`/inbounds?action=create&machine=${encodeURIComponent(out.machine_id)}&outbound=${encodeURIComponent(out.tag)}`}
                                    />
                                  }
                                >
                                  去建入站
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  onClick={() => {
                                    setEditingTunnel(matchedTunnel);
                                    setTunnelDialogOpen(true);
                                  }}
                                >
                                  编辑隧道
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  aria-label={`编辑出站 ${out.tag}`}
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
                                  aria-label={`删除出站 ${out.tag}`}
                                  onClick={() => setDeletingOutbound(out)}
                                >
                                  <Trash2Icon />
                                </Button>
                              </div>
                            </TableCell>
                          </TableRow>
                        );
                      }

                      return (
                        <TableRow key={out.id}>
                          <TableCell className="font-mono font-medium">
                            {out.tag}
                          </TableCell>
                          <TableCell>
                            {machine?.name || out.machine_id}
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1.5">
                              <Badge variant="outline" className="font-mono">
                                {out.type}
                              </Badge>
                              <span className="text-xs text-muted-foreground">
                                {isOutboundTrueDirect(out)
                                  ? "本机直出"
                                  : detour
                                    ? "链式前置"
                                    : "独立出站"}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell>
                            {detour ? (
                              <Badge variant="secondary" className="font-mono">
                                {detour.tag}
                              </Badge>
                            ) : (
                              <span className="text-xs text-muted-foreground">
                                —
                              </span>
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
                                aria-label={`编辑出站 ${out.tag}`}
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
                                aria-label={`删除出站 ${out.tag}`}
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

        <TabsContent value="tunnels" className="pt-2">
          <Card>
            <CardContent className="pt-6">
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
                    <EmptyTitle>暂无底层回连隧道</EmptyTitle>
                    <EmptyDescription>
                      创建反向隧道后，无公网落地机将主动向公网入口建立数据面加密连接。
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
                      <TableHead>回连方向</TableHead>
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
                      const effectiveStatus = tun.status_reason ? tun.status : live?.status || tun.status;
                      const effectiveLatency =
                        live && live.latency_ms > 0
                          ? live.latency_ms
                          : tun.latency_ms;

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
                            <div className="flex flex-col gap-0.5">
                              <div className="flex items-center gap-1.5 text-xs">
                                <Badge variant="secondary">
                                  {targetMachine?.name || tun.target_machine_id}
                                </Badge>
                                <ArrowRightIcon className="size-3.5 text-muted-foreground" />
                                <Badge variant="outline">
                                  {entryMachine?.name || tun.entry_machine_id}
                                </Badge>
                              </div>
                              <span className="text-[11px] text-muted-foreground">
                                无公网机 → 公网入口
                              </span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <div className="flex flex-wrap items-center gap-1">
                                <Badge variant="outline" className="w-fit">
                                  {formatTunnelTransportLabel(tun.transport)}
                                </Badge>
                                <Badge
                                  variant="secondary"
                                  className="w-fit text-[10px]"
                                >
                                  {formatTunnelProtocolsLabel(tun.protocols)}
                                </Badge>
                                {tun.transport === "wss_yamux" &&
                                isLoopbackTunnelBindAddr(tun.entry_bind_addr) ? (
                                  <Badge
                                    variant="secondary"
                                    className="w-fit text-[10px]"
                                  >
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
                                  {effectiveLatency > 0
                                    ? `${effectiveLatency} ms`
                                    : "—"}
                                </span>
                              </div>
                              {tun.status_reason ? (
                                <span className="max-w-64 whitespace-normal break-words text-xs text-destructive">
                                  {tun.status_reason}
                                </span>
                              ) : null}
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
      </Tabs>

      <OutboundDialog
        open={outboundDialogOpen}
        onOpenChange={setOutboundDialogOpen}
        machines={machines}
        outbounds={outbounds}
        reverseTunnels={tunnels}
        inbounds={inbounds}
        nginxConfigs={nginxConfigs}
        certificates={certificates}
        editing={editingOutbound}
        defaultMachineId={
          machineFilter === "all" ||
          filteredMachine?.network_mode === "nat_reverse"
            ? undefined
            : machineFilter
        }
        defaultMode={outboundDefaultMode}
        defaultTargetMachineId={
          outboundDefaultTarget ??
          (filteredMachine?.network_mode === "nat_reverse"
            ? machineFilter
            : undefined)
        }
        onSaved={() => void loadAll()}
      />

      <ReverseTunnelDialog
        open={tunnelDialogOpen}
        onOpenChange={setTunnelDialogOpen}
        machines={machines}
        inbounds={inbounds}
        existingTunnels={tunnels}
        outbounds={outbounds}
        nginxConfigs={nginxConfigs}
        certificates={certificates}
        editing={editingTunnel}
        defaultEntryMachineId={
          machineFilter === "all" ||
          filteredMachine?.network_mode === "nat_reverse"
            ? undefined
            : machineFilter
        }
        defaultTargetMachineId={
          filteredMachine?.network_mode === "nat_reverse"
            ? machineFilter
            : undefined
        }
        onSaved={() => void loadAll()}
      />

      <ConfirmDialog
        open={deletingOutbound !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingOutbound(null);
          }
        }}
        title="删除出站"
        description={`确认删除出站「${deletingOutbound?.tag ?? ""}」吗？该操作仅移除出站规则，若仍有启用的路由规则或链式前置引用它，中心节点将阻止删除。`}
        confirmLabel="确认删除"
        pending={outboundDeletePending}
        onConfirm={handleDeleteOutbound}
      />

      <ConfirmDialog
        open={deletingTunnel !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingTunnel(null);
          }
        }}
        title="删除反向隧道"
        description={`确认删除反向隧道「${deletingTunnel?.name ?? ""}」吗？删除后入口与目标边缘服务器都将移除对应隧道配置。`}
        confirmLabel="确认删除"
        pending={tunnelDeletePending}
        onConfirm={handleDeleteTunnel}
      />
    </div>
  );
}
