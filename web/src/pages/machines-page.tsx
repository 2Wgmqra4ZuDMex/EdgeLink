import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {CheckDNS, LeaseAlerts, LeaseEditor, useMachineLeases} from "@/components/certificates/machine-leases";
import {
  ActivityIcon,
  ArrowUpCircleIcon,
  EllipsisIcon,
  KeyRoundIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCwIcon,
  ServerIcon,
  SquareTerminalIcon,
  Trash2Icon,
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
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Separator } from "@/components/ui/separator";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AgentUpgradeDialog } from "@/components/machines/agent-upgrade-dialog";
import { MachineFormDialog } from "@/components/machines/machine-form-dialog";
import { MachineInstallDialog } from "@/components/machines/machine-install-dialog";
import { ReverseSSHDialog } from "@/components/ops/reverse-ssh-dialog";
import { WebTerminalDialog } from "@/components/ops/web-terminal-dialog";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import {
  MachineStatusBadge,
  SyncStateBadge,
} from "@/components/shared/status-badge";
import { api } from "@/lib/api-client";
import {
  dnsActionAvailability,
  dnsActionPending,
  type DNSActionPendingState,
  dnsCheckNotes,
  formatDNSCheck,
  formatDNSControlFailure,
  formatDNSResult,
  showDNSCandidateTrials,
  showDNSCheckDetails,
} from "@/lib/dns-check";
import {
  formatBytes,
  formatDateTime,
  formatUptime,
  safeJsonParse,
} from "@/lib/format";
import {
  formatDNSModeLabel,
  formatEdge443ModeLabel,
  formatNetTuneLabel,
  formatNetworkModeLabel,
} from "@/lib/phase2-helpers";
import {
  isNewerReleaseVersion,
  normalizeAgentArch,
} from "@/lib/phase3-helpers";
import type {
  CreateMachineResponse,
  Machine,
  MachineCapabilities,
  MachineTelemetry,
  OpsAuditLog,
  ReleaseInfo,
  ReverseTunnel,
  TunnelTelemetry,
} from "@/types/api";

function MachineDNSCheckSection({
  machine,
  busy,
  pending,
  onAction,
}: {
  machine: Machine;
  busy: boolean;
  /** 已受理、结果未回来：两个按钮保持禁用。 */
  pending: boolean;
  onAction: (action: "check_dns" | "reapply_dns") => void;
}) {
  const view = machine.dns_check;
  const shown = formatDNSCheck(machine);
  const notes = dnsCheckNotes(machine);
  const actions = dnsActionAvailability(machine);
  const hasReport = showDNSCheckDetails(machine);
  const showTrials = showDNSCandidateTrials(machine);
  return (
    <div className="flex flex-col gap-2">
      <h3 className="font-medium">本机 DNS 检测</h3>
      <div className="grid grid-cols-2 gap-2 rounded-lg border p-3 text-xs">
        <span className="text-muted-foreground">所选模式</span>
        <span>{formatDNSModeLabel(machine.dns_mode)}</span>
        <span className="text-muted-foreground">实际方式</span>
        <span>{shown.method}</span>
        <span className="text-muted-foreground">选择原因</span>
        <span>{shown.choice || "—"}</span>
        <span className="text-muted-foreground">本机首问样本</span>
        <span>{shown.label}</span>
        {hasReport ? (
          <>
            <span className="text-muted-foreground">对外 UDP 通路</span>
            <span>{formatDNSResult(view?.udp)}</span>
            <span className="text-muted-foreground">对外 TCP 通路</span>
            <span>{formatDNSResult(view?.tcp)}</span>
            {showTrials ? (
              <>
                <span className="text-muted-foreground">标准递归试查</span>
                <span>{view?.standard ? formatDNSResult(view.standard) : "未试"}</span>
                <span className="text-muted-foreground">仅 TCP 试查</span>
                <span>{view?.tcp_only ? formatDNSResult(view.tcp_only) : "未试"}</span>
              </>
            ) : null}
            <span className="text-muted-foreground">首问耗时</span>
            <span>{view?.local === "ok" || view?.local === "failed" ? `${view?.elapsed_ms ?? 0} ms` : "—"}</span>
            <span className="text-muted-foreground">检测时间</span>
            <span>{formatDateTime(view?.checked_at)}</span>
            <span className="text-muted-foreground">检测对应版本</span>
            <span>v{view?.version ?? "—"}（已应用 v{machine.applied_version}）</span>
          </>
        ) : null}
      </div>
      {notes.length > 0 ? (
        <ul className="flex list-disc flex-col gap-1 pl-5 text-xs text-muted-foreground">
          {notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={!actions.enabled || busy || pending}
          onClick={() => onAction("check_dns")}
        >
          {busy ? <Spinner data-icon="inline-start" /> : <ActivityIcon data-icon="inline-start" />}
          再检测一次
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={!actions.enabled || busy || pending}
          onClick={() => onAction("reapply_dns")}
        >
          {busy ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
          重新应用 DNS
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">
        {!actions.enabled
          ? `暂不可用：${actions.reason}`
          : pending
            ? "已受理，等待结果（最长约 40 秒后自动刷新）"
            : "「再检测一次」只检查，不改配置；「重新应用 DNS」会重新选择方式，可能短暂影响解析。"}
      </p>
    </div>
  );
}

function formatTunnelStateText(
  tun: ReverseTunnel,
  live?: TunnelTelemetry,
): string {
  if (tun.status_reason) return tun.status_reason;
  const effectiveStatus = live?.status || tun.status;
  let statusText: string;
  switch (effectiveStatus) {
    case "connected":
      statusText = "已连接";
      break;
    case "connecting":
    case "reconnecting":
      statusText = "连接中";
      break;
    case "error":
    case "failed":
      statusText = "异常";
      break;
    default:
      statusText = effectiveStatus || "待连接";
      break;
  }
  const effectiveLatency =
    live && live.latency_ms > 0 ? live.latency_ms : tun.latency_ms;
  return effectiveLatency > 0 ? `${statusText} ${effectiveLatency}ms` : statusText;
}

export function MachinesPage() {
  const leases=useMachineLeases();
  const [machines, setMachines] = useState<Machine[]>([]);
  const [reverseTunnels, setReverseTunnels] = useState<ReverseTunnel[]>([]);
  const [loading, setLoading] = useState(true);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [reloadingNginxId, setReloadingNginxId] = useState<string | null>(null);
  const [reloadingDnsId, setReloadingDnsId] = useState<string | null>(null);
  const [dnsActionId, setDnsActionId] = useState<string | null>(null);
  const [dnsPending, setDnsPending] = useState<Record<string, DNSActionPendingState>>({});
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<Machine | null>(null);
  const [createdMachine, setCreatedMachine] = useState<CreateMachineResponse | null>(null);
  const [inspectingId, setInspectingId] = useState<string | null>(null);
  const [sheetTab, setSheetTab] = useState<"telemetry" | "audit">("telemetry");
  const [auditLogs, setAuditLogs] = useState<OpsAuditLog[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [terminalMachine, setTerminalMachine] = useState<Machine | null>(null);
  const [reverseSSHMachine, setReverseSSHMachine] = useState<Machine | null>(null);
  const [upgradeMachine, setUpgradeMachine] = useState<Machine | null>(null);
  const [latestRelease, setLatestRelease] = useState<ReleaseInfo | null>(null);
  const [deleting, setDeleting] = useState<Machine | null>(null);
  const [deletePending, setDeletePending] = useState(false);

  const loadMachines = useCallback(async () => {
    setLoading(true);
    try {
      const [list, release, tunnelList] = await Promise.all([
        api.machines.list(),
        api.releases.latest().catch(() => null),
        api.reverseTunnels.list().catch(() => [] as ReverseTunnel[]),
      ]);
      setMachines(list);
      setReverseTunnels(tunnelList);
      if (release) {
        setLatestRelease(release);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载边缘服务器失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadMachines();
  }, [loadMachines]);

  const loadAuditLogs = useCallback(async (machineId: string) => {
    setAuditLoading(true);
    try {
      const logs = await api.ops.listAudit(machineId, 50);
      setAuditLogs(logs);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载运维审计日志失败");
    } finally {
      setAuditLoading(false);
    }
  }, []);

  useEffect(() => {
    if (inspectingId && sheetTab === "audit") {
      void loadAuditLogs(inspectingId);
    }
  }, [inspectingId, sheetTab, loadAuditLogs]);

  const handleSync = async (machine: Machine) => {
    setSyncingId(machine.id);
    try {
      const res = await api.machines.sync(machine.id);
      toast.success(`已向 ${machine.name} 触发配置同步 (v${res.desired_version})`);
      await loadMachines();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "触发同步失败");
    } finally {
      setSyncingId(null);
    }
  };

  const handleDelete = async () => {
    if (!deleting) {
      return;
    }
    setDeletePending(true);
    try {
      await api.machines.delete(deleting.id);
      toast.success(`边缘服务器 ${deleting.name} 已删除`);
      setDeleting(null);
      void leases.refresh();
      await loadMachines();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除边缘服务器失败");
    } finally {
      setDeletePending(false);
    }
  };

  const handleReloadNginx = async (machine: Machine) => {
    setReloadingNginxId(machine.id);
    try {
      const res = await api.machines.control(machine.id, "reload_nginx");
      if (res.success) {
        toast.success(res.message || `${machine.name} Nginx 重载成功`);
      } else {
        toast.error(res.message || `${machine.name} Nginx 重载失败`);
      }
      await loadMachines();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "发送重载 Nginx 指令失败");
    } finally {
      setReloadingNginxId(null);
    }
  };

  const handleReloadDNS = async (machine: Machine) => {
    setReloadingDnsId(machine.id);
    try {
      const res = await api.machines.control(machine.id, "reload_dns");
      if (res.success) {
        toast.success(`${machine.name} DNS 重载成功`);
      } else {
        toast.error(
          res.message === "dns busy"
            ? formatDNSControlFailure("reload_dns", res.message, "")
            : res.message || `${machine.name} DNS 重载失败`,
        );
      }
      await loadMachines();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "发送重载 DNS 指令失败");
    } finally {
      setReloadingDnsId(null);
    }
  };

  const handleDNSAction = async (
    machine: Machine,
    action: "check_dns" | "reapply_dns",
  ) => {
    setDnsActionId(machine.id);
    try {
      const res = await api.machines.control(machine.id, action);
      if (res.success) {
        // 受理不等于检测完成：结果随下一次心跳上报，届时再刷新。
        toast.success(
          action === "check_dns"
            ? `${machine.name} 已受理再检测，结果将在下一次心跳后刷新`
            : `${machine.name} 已受理重新应用 DNS，结果将在下一次心跳后刷新`,
        );
        // 检测最多约 10 秒（重新应用更久），结果随心跳（约 15 秒一次）上报：
        // 先在约一个心跳后刷新，再在两个半心跳后补刷一次。
        setDnsPending((prev) => ({
          ...prev,
          [machine.id]: { seq: machine.dns_check?.seq, until: Date.now() + 40000 },
        }));
        window.setTimeout(() => void loadMachines(), 16000);
        window.setTimeout(() => {
          void loadMachines().finally(() =>
            setDnsPending((prev) => {
              const next = { ...prev };
              delete next[machine.id];
              return next;
            }),
          );
        }, 40000);
      } else {
        toast.error(formatDNSControlFailure(action, res.message, `${machine.name} 未受理该指令`));
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "发送 DNS 指令失败");
    } finally {
      setDnsActionId(null);
    }
  };

  const machineMap = useMemo(
    () => new Map(machines.map((m) => [m.id, m])),
    [machines],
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

  const tunnelsByTarget = useMemo(() => {
    const map = new Map<string, ReverseTunnel[]>();
    for (const tun of reverseTunnels) {
      const list = map.get(tun.target_machine_id) ?? [];
      list.push(tun);
      map.set(tun.target_machine_id, list);
    }
    for (const list of map.values()) {
      list.sort((a, b) => Number(b.enabled) - Number(a.enabled));
    }
    return map;
  }, [reverseTunnels]);

  const inspecting = inspectingId
    ? machines.find((m) => m.id === inspectingId) ?? null
    : null;

  const caps = inspecting
    ? safeJsonParse<MachineCapabilities>(inspecting.capabilities_json, {})
    : {};
  const telemetry = inspecting
    ? safeJsonParse<MachineTelemetry>(inspecting.telemetry_json, {})
    : {};

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">边缘服务器</h1>
          <p className="text-sm text-muted-foreground">
            接入中心的边缘服务器：在线状态、配置同步、升级和远程维护。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => {void leases.refresh();void loadMachines()}}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
          <Button
            variant="outline"
            size="sm"
            nativeButton={false}
            render={<Link to="/wizard" />}
          >
            <WandSparklesIcon data-icon="inline-start" />
            一键上线向导
          </Button>
          <Button
            size="sm"
            onClick={() => {
              setEditing(null);
              setFormOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            新增边缘服务器
          </Button>
        </div>
      </div>

      <LeaseAlerts leases={leases}/>
      <Card>
        <CardHeader>
          <CardTitle>边缘服务器</CardTitle>
          <CardDescription>共 {machines.length} 台边缘服务器</CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex flex-col gap-3">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : machines.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <ServerIcon />
                </EmptyMedia>
                <EmptyTitle>暂无边缘服务器</EmptyTitle>
                <EmptyDescription>
                  新增边缘服务器以获取安装命令与一次性接入密钥。
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent className="flex flex-wrap justify-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  nativeButton={false}
                  render={<Link to="/wizard" />}
                >
                  <WandSparklesIcon data-icon="inline-start" />
                  一键上线向导
                </Button>
                <Button
                  size="sm"
                  onClick={() => {
                    setEditing(null);
                    setFormOpen(true);
                  }}
                >
                  <PlusIcon data-icon="inline-start" />
                  新增边缘服务器
                </Button>
              </EmptyContent>
            </Empty>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>名称</TableHead>
                  <TableHead>区域 / IP</TableHead>
                  <TableHead>拓扑与模式</TableHead>
                  <TableHead>在线状态</TableHead>
                  <TableHead>配置版本</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {machines.map((m) => {
                  const lease=leases.items.find(l=>l.machine_id===m.id);
                  const offline = m.status !== "online";
                  const opsUnavailable = offline ? "离线" : !m.ops_ssh_enabled ? "未开启远程运维" : "";
                  const syncing = syncingId === m.id;
                  const rowCaps = safeJsonParse<MachineCapabilities>(
                    m.capabilities_json,
                    {},
                  );
                  const rowArch =
                    normalizeAgentArch(rowCaps.arch) || rowCaps.arch || "";
                  const hasAgentUpdate = isNewerReleaseVersion(
                    rowCaps.agent_version,
                    latestRelease?.tag_name,
                  );
                  const tunnelsForTarget =
                    m.network_mode === "nat_reverse"
                      ? tunnelsByTarget.get(m.id) ?? []
                      : [];
                  return (
                    <TableRow key={m.id}>
                      <TableCell>
                        <div className="flex flex-col gap-0.5">
                          <span className="font-medium">{m.name}</span>
                          <span className="font-mono text-xs text-muted-foreground">
                            {m.id}
                          </span>
                          {lease&&<LeaseEditor key={lease.lease_date} lease={lease} refresh={leases.refresh}/>}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col gap-0.5">
                          <span>{m.region || "—"}</span>
                          <span className="font-mono text-xs text-muted-foreground">
                            {m.public_ip || "无公网 IP"}
                          </span>
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col gap-1.5">
                          <div className="flex flex-wrap gap-1">
                            <Badge variant="outline">
                              {formatNetworkModeLabel(m.network_mode)}
                            </Badge>
                            <Badge variant="outline">
                              {formatEdge443ModeLabel(m.edge_443_mode)}
                            </Badge>
                            <Badge variant="secondary">
                              {formatDNSModeLabel(m.dns_mode)}
                            </Badge>
                            {m.dns_mode === "unbound_local" ? (
                              <Badge variant="outline">
                                DNS {formatDNSCheck(m).label}
                              </Badge>
                            ) : null}
                            {m.net_tune_profile && m.net_tune_profile !== "off" ? (
                              <Badge variant="secondary">
                                {formatNetTuneLabel(m.net_tune_profile)}
                              </Badge>
                            ) : null}
                            {m.ops_ssh_enabled ? (
                              <Badge variant="secondary">远程运维</Badge>
                            ) : null}
                          </div>
                          {m.network_mode === "nat_reverse" ? (
                            tunnelsForTarget.length === 0 ? (
                              <div className="flex flex-wrap items-center gap-1.5">
                                <Badge
                                  variant="outline"
                                  className="border-amber-500/50 text-amber-600 dark:text-amber-400"
                                >
                                  还没有反向隧道
                                </Badge>
                                <Button
                                  variant="outline"
                                  size="xs"
                                  nativeButton={false}
                                  render={
                                    <Link
                                      to={`/outbounds?action=create&target=${encodeURIComponent(m.id)}`}
                                    />
                                  }
                                >
                                  绑定公网入口
                                </Button>
                              </div>
                            ) : (
                              <div className="flex flex-wrap items-center gap-1.5">
                                {tunnelsForTarget.map((tun) => {
                                  const entryName =
                                    machineMap.get(tun.entry_machine_id)?.name ||
                                    tun.entry_machine_id;
                                  const live = liveTunnelTelemetryMap.get(tun.id);
                                  const stateText = tun.enabled
                                    ? formatTunnelStateText(tun, live)
                                    : "已停用";
                                  const prefix = tun.enabled
                                    ? "反向隧道"
                                    : "隧道已停用";
                                  const isConnected =
                                    tun.enabled &&
                                    !tun.status_reason && (live?.status || tun.status) === "connected";
                                  return (
                                    <Badge
                                      key={tun.id}
                                      variant={isConnected ? "default" : "secondary"}
                                      className={tun.status_reason ? "h-auto max-w-64 whitespace-normal break-words" : undefined}
                                      render={
                                        <Link
                                          to={`/outbounds?machine=${encodeURIComponent(m.id)}`}
                                        />
                                      }
                                    >
                                      {`${prefix} → ${entryName} · ${stateText}`}
                                    </Badge>
                                  );
                                })}
                              </div>
                            )
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col gap-1">
                          <MachineStatusBadge status={m.status} />
                          <span className="text-xs text-muted-foreground">
                            {formatDateTime(m.last_seen_at)}
                          </span>
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col gap-1">
                          <SyncStateBadge
                            desired={m.desired_version}
                            applied={m.applied_version}
                            lastError={m.last_error}
                          />
                          <div className="flex flex-wrap items-center gap-1 text-xs">
                            <span className="font-mono text-muted-foreground">
                              Agent: {rowCaps.agent_version || "—"}
                              {rowArch ? ` (${rowArch})` : ""}
                            </span>
                            {hasAgentUpdate && latestRelease ? (
                              <Badge variant="default" className="text-[10px]">
                                可升 {latestRelease.tag_name}
                              </Badge>
                            ) : null}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => {
                              setSheetTab("telemetry");
                              setInspectingId(m.id);
                            }}
                          >
                            <ActivityIcon data-icon="inline-start" />
                            状态
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`编辑 ${m.name}`}
                            onClick={() => {
                              setEditing(m);
                              setFormOpen(true);
                            }}
                          >
                            <PencilIcon />
                          </Button>
                          <DropdownMenu>
                            <DropdownMenuTrigger
                              render={<Button variant="ghost" size="icon-xs" aria-label={`更多操作 ${m.name}`} />}
                            >
                              <EllipsisIcon />
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" className="w-56">
                              <DropdownMenuItem disabled={syncing} onClick={() => void handleSync(m)}>
                                {syncing ? <Spinner /> : <RefreshCwIcon />}
                                同步配置
                                {syncing && <span className="ml-auto text-xs text-muted-foreground">同步中…</span>}
                              </DropdownMenuItem>
                              <DropdownMenuItem disabled={offline} onClick={() => setUpgradeMachine(m)}>
                                <ArrowUpCircleIcon />
                                升级边缘程序
                                {offline && <span className="ml-auto text-xs text-muted-foreground">离线</span>}
                              </DropdownMenuItem>
                              <DropdownMenuItem disabled={Boolean(opsUnavailable)} onClick={() => setTerminalMachine(m)}>
                                <SquareTerminalIcon />
                                网页终端
                                {opsUnavailable && <span className="ml-auto text-xs text-muted-foreground">{opsUnavailable}</span>}
                              </DropdownMenuItem>
                              <DropdownMenuItem disabled={Boolean(opsUnavailable)} onClick={() => setReverseSSHMachine(m)}>
                                <KeyRoundIcon />
                                临时 SSH
                                {opsUnavailable && <span className="ml-auto text-xs text-muted-foreground">{opsUnavailable}</span>}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem variant="destructive" onClick={() => {setDeleting(m);void leases.refresh()}}>
                                <Trash2Icon />
                                删除边缘服务器
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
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

      <MachineFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        machine={editing}
        onCreated={(created) => {
          setCreatedMachine(created);
          void leases.refresh();
          void loadMachines();
        }}
        onUpdated={() => {
          void leases.refresh();
          void loadMachines();
        }}
      />

      <MachineInstallDialog
        created={createdMachine}
        onClose={() => setCreatedMachine(null)}
      />

      <WebTerminalDialog
        open={terminalMachine !== null}
        onOpenChange={(open) => {
          if (!open) {
            setTerminalMachine(null);
          }
        }}
        machine={terminalMachine}
      />

      <ReverseSSHDialog
        open={reverseSSHMachine !== null}
        onOpenChange={(open) => {
          if (!open) {
            setReverseSSHMachine(null);
          }
        }}
        machine={reverseSSHMachine}
      />

      <AgentUpgradeDialog
        open={upgradeMachine !== null}
        onOpenChange={(open) => {
          if (!open) {
            setUpgradeMachine(null);
          }
        }}
        machine={upgradeMachine}
        initialRelease={latestRelease}
        onUpgraded={() => void loadMachines()}
      />

      <Sheet
        open={inspecting !== null}
        onOpenChange={(open) => {
          if (!open) {
            setInspectingId(null);
          }
        }}
      >
        <SheetContent className="sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>边缘服务器运行状态与维护 ({inspecting?.name ?? ""})</SheetTitle>
            <SheetDescription>
              由 edgelink-agent 上报的运行状态、本地 DNS / 隧道状态与运维审计日志。
            </SheetDescription>
          </SheetHeader>
          {inspecting ? (
            <div className="flex flex-1 flex-col gap-4 overflow-y-auto px-4 pb-6 text-sm">
              <Tabs
                value={sheetTab}
                onValueChange={(v) => {
                  if (v === "telemetry" || v === "audit") {
                    setSheetTab(v);
                  }
                }}
              >
                <TabsList className="w-full">
                  <TabsTrigger value="telemetry">运行状态与控制</TabsTrigger>
                  <TabsTrigger value="audit">运维审计日志</TabsTrigger>
                </TabsList>

                <TabsContent value="telemetry" className="flex flex-col gap-4 pt-3">
                  {inspecting.last_error ? (
                    <Alert variant="destructive">
                      <AlertTitle>最近同步错误</AlertTitle>
                      <AlertDescription>{inspecting.last_error}</AlertDescription>
                    </Alert>
                  ) : null}

                  <div className="flex flex-col gap-2">
                    <h3 className="font-medium">实时状态</h3>
                    <div className="grid grid-cols-2 gap-2 rounded-lg border p-3 text-xs">
                      <span className="text-muted-foreground">sing-box 存活</span>
                      <span>{telemetry.singbox_alive ? "运行中" : "未运行 / 未知"}</span>
                      <span className="text-muted-foreground">Nginx 存活</span>
                      <span>{telemetry.nginx_alive ? "运行中" : "未运行 / 未知"}</span>
                      <span className="text-muted-foreground">本地 DNS 存活</span>
                      <span>
                        {telemetry.dns_alive
                          ? "运行中 (127.0.0.1:53)"
                          : inspecting.dns_mode === "system"
                            ? "系统默认 (未启用)"
                            : "未运行 / 未知"}
                      </span>
                      <span className="text-muted-foreground">已应用版本</span>
                      <span>v{telemetry.applied_version ?? inspecting.applied_version}</span>
                      <span className="text-muted-foreground">运行时长</span>
                      <span>{formatUptime(telemetry.uptime_sec)}</span>
                      <span className="text-muted-foreground">活跃连接</span>
                      <span>{telemetry.active_conns ?? 0}</span>
                      <span className="text-muted-foreground">内存占用</span>
                      <span>
                        {telemetry.mem_used_bytes
                          ? `${formatBytes(telemetry.mem_used_bytes)} / ${formatBytes(telemetry.mem_total_bytes ?? 0)}`
                          : "—"}
                      </span>
                    </div>
                  </div>

                  <Separator />

                  <MachineDNSCheckSection
                    machine={inspecting}
                    busy={dnsActionId === inspecting.id}
                    pending={dnsActionPending(inspecting, dnsPending[inspecting.id], Date.now())}
                    onAction={(action) => void handleDNSAction(inspecting, action)}
                  />

                  <Separator />

                  <div className="flex flex-col gap-2">
                    <h3 className="font-medium">网络调优状态</h3>
                    <div className="grid grid-cols-2 gap-2 rounded-lg border p-3 text-xs">
                      <span className="text-muted-foreground">调优方案</span>
                      <span>
                        {formatNetTuneLabel(
                          telemetry.net_tune_profile || inspecting.net_tune_profile,
                        )}
                      </span>
                      <span className="text-muted-foreground">拥塞控制算法</span>
                      <span className="font-mono">{telemetry.net_tune_cc || "—"}</span>
                      <span className="text-muted-foreground">排队队列</span>
                      <span className="font-mono">{telemetry.net_tune_qdisc || "—"}</span>
                      <span className="text-muted-foreground">缓冲区上限</span>
                      <span>
                        {telemetry.net_tune_rmem_max
                          ? formatBytes(telemetry.net_tune_rmem_max)
                          : "—"}
                      </span>
                    </div>
                    {telemetry.net_tune_note ? (
                      <Alert>
                        <AlertTitle>降级或运行提示</AlertTitle>
                        <AlertDescription className="text-xs">
                          {telemetry.net_tune_note}
                        </AlertDescription>
                      </Alert>
                    ) : null}
                  </div>

                  {telemetry.tunnels && telemetry.tunnels.length > 0 ? (
                    <>
                      <Separator />
                      <div className="flex flex-col gap-2">
                        <h3 className="font-medium">隧道运行状态</h3>
                        <div className="flex flex-col gap-2">
                          {telemetry.tunnels.map((t) => (
                            <div
                              key={t.id}
                              className="flex items-center justify-between rounded-lg border px-3 py-2 text-xs"
                            >
                              <span className="font-mono truncate">{t.id}</span>
                              <div className="flex items-center gap-2">
                                <Badge
                                  variant={
                                    t.status === "connected" ? "default" : "secondary"
                                  }
                                >
                                  {t.status}
                                </Badge>
                                <span className="font-mono text-muted-foreground">
                                  {t.latency_ms} ms
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    </>
                  ) : null}

                  <Separator />

                  <div className="flex flex-col gap-2">
                    <h3 className="font-medium">边缘服务器能力信息</h3>
                    <div className="grid grid-cols-2 gap-2 rounded-lg border p-3 text-xs">
                      <span className="text-muted-foreground">主机名</span>
                      <span className="truncate">{caps.hostname || "—"}</span>
                      <span className="text-muted-foreground">系统 / 架构</span>
                      <span>
                        {caps.os || "—"} / {caps.arch || "—"}
                      </span>
                      <span className="text-muted-foreground">Agent 版本</span>
                      <span>{caps.agent_version || "—"}</span>
                      <span className="text-muted-foreground">sing-box 版本</span>
                      <span>{caps.singbox_version || "—"}</span>
                      <span className="text-muted-foreground">Nginx 版本</span>
                      <span>{caps.nginx_version || "未安装 / —"}</span>
                      <span className="text-muted-foreground">Unbound 版本</span>
                      <span>{caps.unbound_version || "握手时未上报"}</span>
                      <span className="text-muted-foreground">最近心跳</span>
                      <span>{formatDateTime(inspecting.last_seen_at)}</span>
                    </div>
                  </div>

                  <Separator />

                  <div className="flex flex-col gap-2">
                    <h3 className="font-medium">远程服务控制</h3>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={
                          reloadingNginxId === inspecting.id ||
                          inspecting.status !== "online"
                        }
                        onClick={() => void handleReloadNginx(inspecting)}
                      >
                        {reloadingNginxId === inspecting.id ? (
                          <Spinner data-icon="inline-start" />
                        ) : (
                          <RotateCwIcon data-icon="inline-start" />
                        )}
                        重载 Nginx
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={
                          reloadingDnsId === inspecting.id ||
                          inspecting.status !== "online"
                        }
                        onClick={() => void handleReloadDNS(inspecting)}
                      >
                        {reloadingDnsId === inspecting.id ? (
                          <Spinner data-icon="inline-start" />
                        ) : (
                          <RotateCwIcon data-icon="inline-start" />
                        )}
                        重载 DNS
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={inspecting.status !== "online"}
                        onClick={() => setUpgradeMachine(inspecting)}
                      >
                        <ArrowUpCircleIcon data-icon="inline-start" />
                        一键升级 Agent
                      </Button>
                    </div>
                  </div>

                  <Separator />

                  <div className="flex flex-col gap-2">
                    <h3 className="font-medium">按需远程运维通道</h3>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={
                          inspecting.status !== "online" ||
                          !inspecting.ops_ssh_enabled
                        }
                        onClick={() => setTerminalMachine(inspecting)}
                      >
                        <SquareTerminalIcon data-icon="inline-start" />
                        网页终端 (Web PTY)
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={
                          inspecting.status !== "online" ||
                          !inspecting.ops_ssh_enabled
                        }
                        onClick={() => setReverseSSHMachine(inspecting)}
                      >
                        <KeyRoundIcon data-icon="inline-start" />
                        临时 SSH
                      </Button>
                    </div>
                    {!inspecting.ops_ssh_enabled ? (
                      <p className="text-xs text-muted-foreground">
                        当前边缘服务器未开启「允许按需反向运维 SSH」，请在编辑边缘服务器中开启后再发起会话。
                      </p>
                    ) : null}
                  </div>
                </TabsContent>

                <TabsContent value="audit" className="flex flex-col gap-3 pt-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-muted-foreground">
                      最近 50 条 Ops 运维会话记录
                    </span>
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={auditLoading}
                      onClick={() => void loadAuditLogs(inspecting.id)}
                    >
                      <RefreshCwIcon data-icon="inline-start" />
                      刷新日志
                    </Button>
                  </div>

                  {auditLoading ? (
                    <div className="flex flex-col gap-2">
                      <Skeleton className="h-12 w-full" />
                      <Skeleton className="h-12 w-full" />
                    </div>
                  ) : auditLogs.length === 0 ? (
                    <div className="rounded-lg border p-6 text-center text-xs text-muted-foreground">
                      该边缘服务器暂无运维会话审计记录。
                    </div>
                  ) : (
                    <ScrollArea className="max-h-[60vh]">
                      <div className="flex flex-col gap-2">
                        {auditLogs.map((log) => (
                          <div
                            key={log.id}
                            className="flex flex-col gap-1.5 rounded-lg border p-3 text-xs"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-1.5">
                                <Badge variant="outline">
                                  {log.mode === "web_pty"
                                    ? "Web PTY"
                                    : "Reverse SSH"}
                                </Badge>
                                <Badge
                                  variant={
                                    log.status === "active"
                                      ? "default"
                                      : log.status === "failed"
                                        ? "destructive"
                                        : "secondary"
                                  }
                                >
                                  {log.status}
                                </Badge>
                              </div>
                              <span className="font-mono text-muted-foreground">
                                TTL {log.ttl_sec}s
                              </span>
                            </div>
                            <div className="flex flex-wrap items-center justify-between gap-2 text-muted-foreground">
                              <span>
                                操作员: {log.operator_id || "admin"} · 目标:{" "}
                                {log.target_addr}
                              </span>
                              <span>
                                流量: ↑{formatBytes(log.bytes_tx)} / ↓
                                {formatBytes(log.bytes_rx)}
                              </span>
                            </div>
                            <div className="flex flex-wrap items-center justify-between gap-2 text-muted-foreground">
                              <span>开启: {formatDateTime(log.opened_at)}</span>
                              {log.close_reason ? (
                                <span>原因: {log.close_reason}</span>
                              ) : null}
                            </div>
                          </div>
                        ))}
                      </div>
                    </ScrollArea>
                  )}
                </TabsContent>
              </Tabs>
            </div>
          ) : null}
        </SheetContent>
      </Sheet>

      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleting(null);
          }
        }}
        title="删除边缘服务器"
        description={<>
          确认删除边缘服务器「{deleting?.name}」吗？该边缘服务器关联的入站、订阅线路与 WebSocket 会话将被断开或级联清理。
          Cloudflare 关联：{leases.loading ? "查询中…" : leases.failed ? "数量未知" : `${leases.items.find(l=>l.machine_id===deleting?.id)?.links??"待确认"} 条`}，删机不会删除解析。
          {deleting && <CheckDNS id={deleting.id}/>}
        </>}
        confirmLabel="确认删除"
        pending={deletePending}
        onConfirm={handleDelete}
      />
    </div>
  );
}
