import { useCallback, useEffect, useMemo, useState } from "react";
import { ActivityIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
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
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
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
import { formatBytes, formatDateTime } from "@/lib/format";
import type {
  Machine,
  Node,
  TrafficLog,
  TrafficRange,
  TrafficSummary,
  UserResponse,
} from "@/types/api";

const RANGE_ITEMS = [
  { label: "最近 24 小时", value: "24h" },
  { label: "最近 7 天", value: "7d" },
  { label: "最近 30 天", value: "30d" },
  { label: "全部历史", value: "all" },
];

const LIMIT_ITEMS = [
  { label: "最近 50 条", value: "50" },
  { label: "最近 100 条", value: "100" },
  { label: "最近 200 条", value: "200" },
];

const TINY_RECORD_THRESHOLD_BYTES = 10 * 1024;

function formatBucketLabel(iso: string, range: TrafficRange): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) {
    return iso;
  }
  const month = String(dt.getMonth() + 1).padStart(2, "0");
  const day = String(dt.getDate()).padStart(2, "0");
  if (range === "24h") {
    const hour = String(dt.getHours()).padStart(2, "0");
    return `${month}/${day} ${hour}:00`;
  }
  return `${dt.getFullYear()}/${month}/${day}`;
}

export function TrafficLogsPage() {
  const [summary, setSummary] = useState<TrafficSummary | null>(null);
  const [logs, setLogs] = useState<TrafficLog[]>([]);
  const [users, setUsers] = useState<UserResponse[]>([]);
  const [machines, setMachines] = useState<Machine[]>([]);
  const [nodes, setNodes] = useState<Node[]>([]);

  const [range, setRange] = useState<TrafficRange>("24h");
  const [selectedUserId, setSelectedUserId] = useState("all");
  const [selectedMachineId, setSelectedMachineId] = useState("all");
  const [activeTab, setActiveTab] = useState("summary");
  const [limit, setLimit] = useState("100");
  const [hideTiny, setHideTiny] = useState(true);
  const [logsLoadedOnce, setLogsLoadedOnce] = useState(false);

  const [loadingSummary, setLoadingSummary] = useState(true);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [pruneOpen, setPruneOpen] = useState(false);
  const [pruning, setPruning] = useState(false);

  const loadSummaryAndRefs = useCallback(async () => {
    setLoadingSummary(true);
    try {
      const [sumData, userList, machineList, nodeList] = await Promise.all([
        api.traffic.summary({
          range,
          user_id: selectedUserId === "all" ? undefined : selectedUserId,
          machine_id: selectedMachineId === "all" ? undefined : selectedMachineId,
          bucket: range === "24h" ? "hour" : "day",
        }),
        api.users.list(),
        api.machines.list(),
        api.nodes.list(),
      ]);
      setSummary(sumData);
      setUsers(userList);
      setMachines(machineList);
      setNodes(nodeList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载流量汇总失败");
    } finally {
      setLoadingSummary(false);
    }
  }, [range, selectedUserId, selectedMachineId]);

  const loadRawLogs = useCallback(async () => {
    setLoadingLogs(true);
    try {
      const logList = await api.traffic.logs({
        user_id: selectedUserId === "all" ? undefined : selectedUserId,
        limit: Number(limit) || 100,
      });
      setLogs(logList);
      setLogsLoadedOnce(true);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载流量流水失败");
    } finally {
      setLoadingLogs(false);
    }
  }, [selectedUserId, limit]);

  useEffect(() => {
    void loadSummaryAndRefs();
  }, [loadSummaryAndRefs]);

  useEffect(() => {
    if (activeTab === "logs") {
      void loadRawLogs();
    }
  }, [activeTab, loadRawLogs]);

  const handleRefresh = () => {
    void loadSummaryAndRefs();
    if (activeTab === "logs" || logsLoadedOnce) {
      void loadRawLogs();
    }
  };

  const handlePrune = async () => {
    setPruning(true);
    try {
      const res = await api.traffic.prune(30);
      toast.success(`已清理 ${res.deleted} 条 30 天前的历史采集流水`);
      setPruneOpen(false);
      await loadSummaryAndRefs();
      await loadRawLogs();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "清理历史流水失败");
    } finally {
      setPruning(false);
    }
  };

  const userItems = useMemo(
    () => [
      { label: "全部用户", value: "all" },
      ...users.map((u) => ({ label: u.username, value: u.id })),
    ],
    [users],
  );

  const machineItems = useMemo(
    () => [
      { label: "全部边缘服务器", value: "all" },
      ...machines.map((m) => ({ label: m.name, value: m.id })),
    ],
    [machines],
  );

  const userMap = useMemo(() => new Map(users.map((u) => [u.id, u.username])), [users]);
  const machineMap = useMemo(
    () => new Map(machines.map((m) => [m.id, m.name])),
    [machines],
  );
  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n.name])), [nodes]);

  const byNode = summary?.by_node ?? [];
  const byBucket = summary?.by_bucket ?? [];
  const maxBucketBytes = Math.max(1, ...byBucket.map((b) => b.total_bytes));
  const totalSummaryBytes = Math.max(1, summary?.total_bytes ?? 0);

  const visibleLogs = useMemo(() => {
    const machineFiltered =
      selectedMachineId === "all"
        ? logs
        : logs.filter((l) => l.machine_id === selectedMachineId);
    if (!hideTiny) {
      return machineFiltered;
    }
    return machineFiltered.filter(
      (l) => l.upload_bytes + l.download_bytes >= TINY_RECORD_THRESHOLD_BYTES,
    );
  }, [logs, selectedMachineId, hideTiny]);

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">流量审计 (Traffic Audit)</h1>
          <p className="text-sm text-muted-foreground">
            默认按时段与「用户 / 边缘服务器 / 代理线路」聚合展示，避免每 30 秒上报刷屏。
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Select
            items={RANGE_ITEMS}
            value={range}
            onValueChange={(v) => setRange((v as TrafficRange) || "24h")}
          >
            <SelectTrigger className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent alignItemWithTrigger={false}>
              <SelectGroup>
                {RANGE_ITEMS.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>

          <Select
            items={userItems}
            value={selectedUserId}
            onValueChange={(v) => setSelectedUserId(v ?? "all")}
          >
            <SelectTrigger className="w-40">
              <SelectValue />
            </SelectTrigger>
            <SelectContent alignItemWithTrigger={false}>
              <SelectGroup>
                {userItems.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>

          <Select
            items={machineItems}
            value={selectedMachineId}
            onValueChange={(v) => setSelectedMachineId(v ?? "all")}
          >
            <SelectTrigger className="w-44">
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

          <Button variant="outline" size="sm" onClick={handleRefresh}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
        </div>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>总计费流量</CardDescription>
            <CardTitle className="text-2xl">
              {loadingSummary && !summary ? "—" : formatBytes(summary?.total_bytes ?? 0)}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>下行流量</CardDescription>
            <CardTitle className="text-2xl">
              {loadingSummary && !summary ? "—" : formatBytes(summary?.download_bytes ?? 0)}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>上行流量</CardDescription>
            <CardTitle className="text-2xl">
              {loadingSummary && !summary ? "—" : formatBytes(summary?.upload_bytes ?? 0)}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>统计维度</CardDescription>
            <CardTitle className="text-2xl">{byNode.length} 条线路</CardTitle>
          </CardHeader>
          <CardContent className="pt-0 text-xs text-muted-foreground">
            累计合并 {summary?.reports_count ?? 0} 次采样上报
          </CardContent>
        </Card>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="summary">聚合汇总</TabsTrigger>
          <TabsTrigger value="logs">原始采集流水</TabsTrigger>
        </TabsList>

        <TabsContent value="summary" className="mt-4 flex flex-col gap-6">
          <Card>
            <CardHeader>
              <CardTitle>时段流量趋势</CardTitle>
              <CardDescription>
                {range === "24h" ? "按小时分桶统计" : "按自然日分桶统计"}（已按节点倍率折算）
              </CardDescription>
            </CardHeader>
            <CardContent>
              {loadingSummary && !summary ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-8 w-full" />
                  <Skeleton className="h-8 w-full" />
                </div>
              ) : byBucket.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <ActivityIcon />
                    </EmptyMedia>
                    <EmptyTitle>当前时间范围暂无流量</EmptyTitle>
                    <EmptyDescription>产生代理流量后将在此展示分时段趋势。</EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <div className="flex flex-col gap-3">
                  {byBucket.map((b) => {
                    const widthPct = Math.max(
                      2,
                      Math.round((b.total_bytes / maxBucketBytes) * 100),
                    );
                    return (
                      <div key={b.bucket_start} className="flex items-center gap-3 text-xs">
                        <span className="w-28 shrink-0 font-mono text-muted-foreground">
                          {formatBucketLabel(b.bucket_start, range)}
                        </span>
                        <div className="h-2.5 flex-1 overflow-hidden rounded-full bg-muted">
                          <div
                            className="h-full rounded-full bg-primary transition-all"
                            style={{ width: `${widthPct}%` }}
                          />
                        </div>
                        <span className="w-24 shrink-0 text-right font-medium">
                          {formatBytes(b.total_bytes)}
                        </span>
                        <span className="hidden w-40 shrink-0 text-right text-muted-foreground md:inline">
                          ↑{formatBytes(b.upload_bytes)} / ↓{formatBytes(b.download_bytes)}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>按用户与线路汇总</CardTitle>
              <CardDescription>
                同一用户在同一边缘服务器与订阅线路上的流量自动合并展示，按总流量从高到低排序。
              </CardDescription>
            </CardHeader>
            <CardContent>
              {loadingSummary && !summary ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : byNode.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <ActivityIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无聚合流量记录</EmptyTitle>
                    <EmptyDescription>
                      调整上方时间范围或筛选条件，或等待边缘节点上报流量。
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>用户</TableHead>
                      <TableHead>边缘服务器</TableHead>
                      <TableHead>代理线路</TableHead>
                      <TableHead>上行流量</TableHead>
                      <TableHead>下行流量</TableHead>
                      <TableHead className="min-w-40">合计 / 占比</TableHead>
                      <TableHead>倍率</TableHead>
                      <TableHead>采集次数</TableHead>
                      <TableHead>最近活跃</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {byNode.map((row) => {
                      const sharePct = Math.round((row.total_bytes / totalSummaryBytes) * 100);
                      return (
                        <TableRow
                          key={`${row.user_id}:${row.machine_id}:${row.node_id ?? ""}:${row.rate_applied}`}
                        >
                          <TableCell className="font-medium">
                            {userMap.get(row.user_id) ?? row.user_id}
                          </TableCell>
                          <TableCell>
                            {machineMap.get(row.machine_id) ?? row.machine_id}
                          </TableCell>
                          <TableCell>
                            {row.node_id ? nodeMap.get(row.node_id) ?? row.node_id : "—"}
                          </TableCell>
                          <TableCell>{formatBytes(row.upload_bytes)}</TableCell>
                          <TableCell>{formatBytes(row.download_bytes)}</TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <div className="flex justify-between text-xs">
                                <span className="font-medium">{formatBytes(row.total_bytes)}</span>
                                <span className="text-muted-foreground">{sharePct}%</span>
                              </div>
                              <Progress value={sharePct} />
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge variant="secondary">{row.rate_applied}x</Badge>
                          </TableCell>
                          <TableCell className="text-muted-foreground">
                            {row.reports_count}
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            {formatDateTime(row.last_recorded_at)}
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

        <TabsContent value="logs" className="mt-4">
          <Card>
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-4">
              <div>
                <CardTitle>原始采集流水（调试与排障）</CardTitle>
                <CardDescription>
                  边缘节点每次增量上报落库的明细记录（当前展示 {visibleLogs.length} / {logs.length} 条）
                </CardDescription>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <div className="flex items-center gap-2">
                  <Switch
                    id="hide-tiny-logs"
                    checked={hideTiny}
                    onCheckedChange={(v) => setHideTiny(Boolean(v))}
                  />
                  <Label htmlFor="hide-tiny-logs" className="cursor-pointer text-xs">
                    隐藏 &lt; 10 KB 微量记录
                  </Label>
                </div>

                <Select
                  items={LIMIT_ITEMS}
                  value={limit}
                  onValueChange={(v) => setLimit(v ?? "100")}
                >
                  <SelectTrigger className="w-32">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {LIMIT_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>

                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setPruneOpen(true)}
                >
                  <Trash2Icon data-icon="inline-start" />
                  清理 30 天前流水
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {loadingLogs ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : visibleLogs.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <ActivityIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无匹配的采集流水</EmptyTitle>
                    <EmptyDescription>
                      {hideTiny
                        ? "已开启「隐藏 < 10 KB 微量记录」，可关闭开关查看所有心跳级采样。"
                        : "当边缘节点上报 traffic.report 后，原始明细将展示于此。"}
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>ID</TableHead>
                      <TableHead>入账时间</TableHead>
                      <TableHead>用户</TableHead>
                      <TableHead>边缘服务器</TableHead>
                      <TableHead>代理线路</TableHead>
                      <TableHead>上行流量</TableHead>
                      <TableHead>下行流量</TableHead>
                      <TableHead>应用倍率</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visibleLogs.map((log) => (
                      <TableRow key={log.id}>
                        <TableCell
                          className="font-mono text-xs text-muted-foreground"
                          title={log.id}
                        >
                          {log.id.slice(0, 8)}
                        </TableCell>
                        <TableCell className="text-xs">
                          {formatDateTime(log.recorded_at)}
                        </TableCell>
                        <TableCell className="font-medium">
                          {userMap.get(log.user_id) ?? log.user_id}
                        </TableCell>
                        <TableCell>
                          {machineMap.get(log.machine_id) ?? log.machine_id}
                        </TableCell>
                        <TableCell>
                          {log.node_id ? nodeMap.get(log.node_id) ?? log.node_id : "—"}
                        </TableCell>
                        <TableCell>{formatBytes(log.upload_bytes)}</TableCell>
                        <TableCell>{formatBytes(log.download_bytes)}</TableCell>
                        <TableCell>
                          <Badge variant="secondary">{log.rate_applied}x</Badge>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <ConfirmDialog
        open={pruneOpen}
        onOpenChange={setPruneOpen}
        title="清理 30 天前采集流水"
        description="将永久删除 30 天前的明细流水记录以保持数据库精简。用户账户的累计已用流量与配额统计不会受到任何影响。"
        confirmLabel="确认清理"
        pending={pruning}
        onConfirm={handlePrune}
      />
    </div>
  );
}
