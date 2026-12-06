import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  ChevronDownIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { OutboundDialog } from "@/components/tunnels/outbound-dialog";
import { ReverseTunnelDialog } from "@/components/tunnels/reverse-tunnel-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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

function TunnelStatus({ tunnel, live }: { tunnel: ReverseTunnel; live?: TunnelTelemetry }) {
  const status = tunnel.status_reason ? tunnel.status : live?.status || tunnel.status;
  const latency = live && live.latency_ms > 0 ? live.latency_ms : tunnel.latency_ms;

  return (
    <div className="flex flex-col gap-0.5">
      <div className="flex items-center gap-2">
        <TunnelStatusBadge status={status} />
        <span className="font-mono text-xs text-muted-foreground">
          {latency > 0 ? `${latency} ms` : "—"}
        </span>
      </div>
      {tunnel.status_reason ? (
        <span className="max-w-64 whitespace-normal break-words text-xs text-destructive">
          {tunnel.status_reason}
        </span>
      ) : live?.last_error ? (
        <span className="max-w-48 truncate text-[11px] text-destructive">
          {live.last_error}
        </span>
      ) : null}
    </div>
  );
}

function TunnelDetails({ tunnel, targetInbound }: { tunnel: ReverseTunnel; targetInbound?: Inbound }) {
  return (
    <dl className="flex flex-wrap gap-x-6 gap-y-3 text-xs">
      <div className="flex flex-col gap-1">
        <dt className="text-muted-foreground">隧道名称</dt>
        <dd>{tunnel.name}</dd>
      </div>
      <div className="flex flex-col gap-1">
        <dt className="text-muted-foreground">连接地址</dt>
        <dd className="font-mono">{tunnel.entry_listen_endpoint}</dd>
      </div>
      <div className="flex flex-col gap-1">
        <dt className="text-muted-foreground">传输方式与协议</dt>
        <dd className="flex flex-wrap gap-1">
          <Badge variant="outline">{formatTunnelTransportLabel(tunnel.transport)}</Badge>
          <Badge variant="secondary">{formatTunnelProtocolsLabel(tunnel.protocols)}</Badge>
          {tunnel.transport === "wss_yamux" && isLoopbackTunnelBindAddr(tunnel.entry_bind_addr) ? (
            <Badge variant="secondary">Nginx 443 隐藏路径</Badge>
          ) : null}
        </dd>
      </div>
      <div className="flex flex-col gap-1">
        <dt className="text-muted-foreground">本地端口 → 隧道专用入站</dt>
        <dd>
          <code>127.0.0.1:{tunnel.entry_local_port}</code> →{" "}
          {targetInbound ? `${targetInbound.tag} (:${targetInbound.listen_port})` : "—"}
        </dd>
      </div>
    </dl>
  );
}

export function OutboundsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const autoExpandTunnels = searchParams.get("tab") === "tunnels";
  const [expandedRows, setExpandedRows] = useState<Record<string, boolean>>({});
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

  // Sync the machine filter from the URL.
  useEffect(() => {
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

  const tunnelByOutbound = useMemo(() => {
    const matches = new Map<string, ReverseTunnel>();
    for (const outbound of outbounds) {
      const tunnel = findReverseTunnelForOutbound(outbound, tunnels);
      if (tunnel) {
        matches.set(outbound.id, tunnel);
      }
    }
    return matches;
  }, [outbounds, tunnels]);

  const tunnelsWithoutOutbound = useMemo(() => {
    const matched = new Set([...tunnelByOutbound.values()].map((tunnel) => tunnel.id));
    return tunnels.filter((tunnel) =>
      !matched.has(tunnel.id) &&
      (machineFilter === "all" || tunnel.entry_machine_id === machineFilter ||
        tunnel.target_machine_id === machineFilter),
    );
  }, [tunnels, tunnelByOutbound, machineFilter]);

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

  const tunnelDirection = (tunnel: ReverseTunnel) => {
    const target = machineMap.get(tunnel.target_machine_id)?.name || tunnel.target_machine_id;
    const entry = machineMap.get(tunnel.entry_machine_id)?.name || tunnel.entry_machine_id;
    return `${target} → ${entry}`;
  };

  const renderTunnelDetailsToggle = (rowKey: string) => {
    const expanded = expandedRows[rowKey] ?? autoExpandTunnels;
    return (
      <Button
        variant="outline"
        size="xs"
        aria-expanded={expanded}
        onClick={() => setExpandedRows((prev) => ({
          ...prev,
          [rowKey]: !(prev[rowKey] ?? autoExpandTunnels),
        }))}
      >
        隧道详情
        <ChevronDownIcon className={expanded ? "rotate-180" : undefined} data-icon="inline-end" />
      </Button>
    );
  };

  const renderTunnelActions = (tunnel: ReverseTunnel) => (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <div className="flex items-center gap-1.5">
        <span className="text-xs text-muted-foreground">隧道启用</span>
        <Switch
          checked={tunnel.enabled}
          aria-label={`启用反向隧道 ${tunnel.name}`}
          onCheckedChange={(checked) => void handleToggleTunnel(tunnel, Boolean(checked))}
        />
      </div>
      <Button
        variant="outline"
        size="xs"
        onClick={() => {
          setEditingTunnel(tunnel);
          setTunnelDialogOpen(true);
        }}
      >
        编辑隧道
      </Button>
      <Button variant="destructive" size="xs" onClick={() => setDeletingTunnel(tunnel)}>
        删除隧道
      </Button>
    </div>
  );

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">出站</h1>
          <p className="text-sm text-muted-foreground">
            流量离开边缘服务器的方式：本机直出、转给别的代理，或经反向隧道从无公网主机出去。
          </p>
        </div>

        <div className="ml-auto flex flex-wrap items-center justify-end gap-2">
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
          <Button
            size="sm"
            onClick={() => {
              const isNatFilter = filteredMachine?.network_mode === "nat_reverse";
              setEditingOutbound(null);
              setOutboundDefaultMode(isNatFilter ? "nat_reverse" : "regular");
              setOutboundDefaultTarget(isNatFilter ? machineFilter : undefined);
              setOutboundDialogOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            新增出站
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setEditingTunnel(null);
              setTunnelDialogOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            新建反向隧道
          </Button>
        </div>
      </div>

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
                  <TableHead>出站名称</TableHead>
                  <TableHead>边缘服务器</TableHead>
                  <TableHead>怎么出去</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>启用</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                <TableRow className="bg-muted/20 text-muted-foreground">
                  <TableCell>
                    <div className="font-medium text-foreground">本机直出</div>
                    <div className="text-xs">系统自带</div>
                  </TableCell>
                  <TableCell>—</TableCell>
                  <TableCell>—</TableCell>
                  <TableCell>—</TableCell>
                  <TableCell>—</TableCell>
                  <TableCell className="text-right">—</TableCell>
                </TableRow>

                {filteredOutbounds.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-6 text-center text-xs text-muted-foreground">
                      当前筛选条件下暂无自定义出站，请点击右上角「新增出站」创建。
                    </TableCell>
                  </TableRow>
                ) : null}

                {filteredOutbounds.map((out) => {
                  const machine = machineMap.get(out.machine_id);
                  const detour = out.detour_outbound_id ? outboundMap.get(out.detour_outbound_id) : undefined;
                  const tunnel = tunnelByOutbound.get(out.id);
                  const rowKey = `outbound:${out.id}`;
                  const expanded = expandedRows[rowKey] ?? autoExpandTunnels;

                  return (
                    <Fragment key={out.id}>
                      <TableRow>
                        <TableCell className="font-medium">{out.tag}</TableCell>
                        <TableCell>{machine?.name || out.machine_id}</TableCell>
                        <TableCell>
                          {tunnel ? (
                            <div className="flex flex-col gap-0.5">
                              <span>经反向隧道</span>
                              <span className="text-xs text-muted-foreground">{tunnelDirection(tunnel)}</span>
                            </div>
                          ) : (
                            <div className="flex items-center gap-1.5">
                              <Badge variant="outline" className="font-mono">{out.type}</Badge>
                              <span className="text-xs text-muted-foreground">
                                {isOutboundTrueDirect(out) ? "本机直出" : detour ? "链式前置" : "独立出站"}
                              </span>
                            </div>
                          )}
                        </TableCell>
                        <TableCell>
                          {tunnel ? (
                            <TunnelStatus tunnel={tunnel} live={liveTunnelTelemetryMap.get(tunnel.id)} />
                          ) : detour ? (
                            <Badge variant="secondary" className="font-mono">{detour.tag}</Badge>
                          ) : (
                            <span className="text-xs text-muted-foreground">—</span>
                          )}
                        </TableCell>
                        <TableCell>
                          <Switch
                            checked={out.enabled}
                            aria-label={`启用出站 ${out.tag}`}
                            onCheckedChange={(checked) => void handleToggleOutbound(out, Boolean(checked))}
                          />
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex flex-wrap items-center justify-end gap-1.5">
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
                            {tunnel ? (
                              <>
                                {renderTunnelDetailsToggle(rowKey)}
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
                                  用它新建入站
                                </Button>
                              </>
                            ) : null}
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
                      {tunnel && expanded ? (
                        <TableRow className="bg-muted/20">
                          <TableCell colSpan={6} className="px-4 py-3 whitespace-normal">
                            <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
                              <TunnelDetails tunnel={tunnel} targetInbound={inboundMap.get(tunnel.target_inbound_id)} />
                              {renderTunnelActions(tunnel)}
                            </div>
                          </TableCell>
                        </TableRow>
                      ) : null}
                    </Fragment>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {!loading && tunnelsWithoutOutbound.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>还没有出站的反向隧道</CardTitle>
          </CardHeader>
          <CardContent className="divide-y">
            {tunnelsWithoutOutbound.map((tunnel) => {
              const rowKey = `tunnel:${tunnel.id}`;
              const expanded = expandedRows[rowKey] ?? autoExpandTunnels;
              return (
                <div key={tunnel.id} className="py-3 first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
                    <div className="flex min-w-40 flex-col gap-0.5">
                      <span className="text-sm font-medium">{tunnel.name}</span>
                      <span className="text-xs text-muted-foreground">{tunnelDirection(tunnel)}</span>
                    </div>
                    <div className="flex-1">
                      <TunnelStatus tunnel={tunnel} live={liveTunnelTelemetryMap.get(tunnel.id)} />
                    </div>
                    {renderTunnelDetailsToggle(rowKey)}
                    {renderTunnelActions(tunnel)}
                  </div>
                  {expanded ? (
                    <div className="mt-3 rounded-md bg-muted/20 px-4 py-3">
                      <TunnelDetails tunnel={tunnel} targetInbound={inboundMap.get(tunnel.target_inbound_id)} />
                    </div>
                  ) : null}
                </div>
              );
            })}
          </CardContent>
        </Card>
      ) : null}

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
