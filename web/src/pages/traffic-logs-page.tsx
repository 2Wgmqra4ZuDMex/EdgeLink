import { useCallback, useEffect, useMemo, useState } from "react";
import { ActivityIcon, RefreshCwIcon } from "lucide-react";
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
  Empty,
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
import { api } from "@/lib/api-client";
import { formatBytes, formatDateTime } from "@/lib/format";
import type { Machine, Node, TrafficLog, UserResponse } from "@/types/api";

export function TrafficLogsPage() {
  const [logs, setLogs] = useState<TrafficLog[]>([]);
  const [users, setUsers] = useState<UserResponse[]>([]);
  const [machines, setMachines] = useState<Machine[]>([]);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [selectedUserId, setSelectedUserId] = useState("all");
  const [limit, setLimit] = useState("100");
  const [loading, setLoading] = useState(true);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const [logList, userList, machineList, nodeList] = await Promise.all([
        api.traffic.logs({
          user_id: selectedUserId === "all" ? undefined : selectedUserId,
          limit: Number(limit) || 100,
        }),
        api.users.list(),
        api.machines.list(),
        api.nodes.list(),
      ]);
      setLogs(logList);
      setUsers(userList);
      setMachines(machineList);
      setNodes(nodeList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载流量审计日志失败");
    } finally {
      setLoading(false);
    }
  }, [selectedUserId, limit]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const userItems = useMemo(
    () => [
      { label: "全部用户", value: "all" },
      ...users.map((u) => ({
        label: u.username,
        value: u.id,
      })),
    ],
    [users],
  );

  const limitItems = useMemo(
    () => [
      { label: "最近 50 条", value: "50" },
      { label: "最近 100 条", value: "100" },
      { label: "最近 200 条", value: "200" },
      { label: "最近 500 条", value: "500" },
    ],
    [],
  );

  const userMap = useMemo(
    () => new Map(users.map((u) => [u.id, u.username])),
    [users],
  );
  const machineMap = useMemo(
    () => new Map(machines.map((m) => [m.id, m.name])),
    [machines],
  );
  const nodeMap = useMemo(
    () => new Map(nodes.map((n) => [n.id, n.name])),
    [nodes],
  );

  const totalUp = logs.reduce((acc, l) => acc + l.upload_bytes, 0);
  const totalDown = logs.reduce((acc, l) => acc + l.download_bytes, 0);

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">流量审计 (Traffic Logs)</h1>
          <p className="text-sm text-muted-foreground">
            展示按 report_id 幂等去重且经 nodes.rate 倍率折算后的入账流量账本。
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Select
            items={userItems}
            value={selectedUserId}
            onValueChange={(v) => setSelectedUserId(v ?? "all")}
          >
            <SelectTrigger className="w-44">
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
            items={limitItems}
            value={limit}
            onValueChange={(v) => setLimit(v ?? "100")}
          >
            <SelectTrigger className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent alignItemWithTrigger={false}>
              <SelectGroup>
                {limitItems.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>

          <Button variant="outline" size="sm" onClick={() => void loadLogs()}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>流量账本明细</CardTitle>
          <CardDescription>
            当前视图共 {logs.length} 条记录（上行合计 {formatBytes(totalUp)}，下行合计{" "}
            {formatBytes(totalDown)}）
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex flex-col gap-3">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : logs.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <ActivityIcon />
                </EmptyMedia>
                <EmptyTitle>暂无流量账本记录</EmptyTitle>
                <EmptyDescription>
                  当边缘节点通过 WebSocket 上报 traffic.report 后，折算记录将展示于此。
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
                  <TableHead>边缘节点</TableHead>
                  <TableHead>代理节点</TableHead>
                  <TableHead>上行流量</TableHead>
                  <TableHead>下行流量</TableHead>
                  <TableHead>应用倍率</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {logs.map((log) => (
                  <TableRow key={log.id}>
                    <TableCell className="font-mono text-xs text-muted-foreground" title={log.id}>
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
    </div>
  );
}
