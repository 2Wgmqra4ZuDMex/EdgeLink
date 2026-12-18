import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {LeaseAlerts,useMachineLeases} from "@/components/certificates/machine-leases";
import {
  ActivityIcon,
  AlertTriangleIcon,
  RefreshCwIcon,
  ServerIcon,
  ShieldCheckIcon,
  UsersIcon,
  WandSparklesIcon,
  WorkflowIcon,
} from "lucide-react";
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
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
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
import {
  MachineStatusBadge,
  ProtocolBadge,
  SyncStateBadge,
} from "@/components/shared/status-badge";
import { api } from "@/lib/api-client";
import { formatBytes, formatDateTime, getUserStatus } from "@/lib/format";
import type {
  CertificateView,
  Inbound,
  Machine,
  Node,
  TrafficSummary,
  UserGroup,
  UserResponse,
} from "@/types/api";

interface OverviewData {
  machines: Machine[];
  certificates: CertificateView[];
  inbounds: Inbound[];
  nodes: Node[];
  groups: UserGroup[];
  users: UserResponse[];
  summary: TrafficSummary;
}

export function OverviewPage() {
  const leases=useMachineLeases();
  const [data, setData] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async (isRefresh = false) => {
    if (isRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);
    try {
      const [machines, certificates, inbounds, nodes, groups, users, summary] = await Promise.all([
        api.machines.list(),
        api.certificates.list(),
        api.inbounds.list(),
        api.nodes.list(),
        api.groups.list(),
        api.users.list(),
        api.traffic.summary({ range: "24h" }),
      ]);
      setData({ machines, certificates, inbounds, nodes, groups, users, summary });
    } catch (err) {
      setError(err instanceof Error ? err.message : "加载概览数据失败");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview(false);
  }, [loadOverview]);

  if (loading && !data) {
    return (
      <div className="flex flex-col gap-6">
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          {[1, 2, 3, 4].map((idx) => (
            <Card key={idx}>
              <CardHeader>
                <Skeleton className="h-4 w-24" />
                <Skeleton className="h-7 w-16" />
              </CardHeader>
            </Card>
          ))}
        </div>
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  const machines = data?.machines ?? [];
  const certificates = data?.certificates ?? [];
  const inbounds = data?.inbounds ?? [];
  const nodes = data?.nodes ?? [];
  const groups = data?.groups ?? [];
  const users = data?.users ?? [];
  const summary = data?.summary;
  const nodeSummaries = summary?.by_node ?? [];

  const validCerts = certificates.filter((c) => c.status === "valid").length;
  const expiringOrErrCerts = certificates.filter(
    (c) => c.status === "error" || (c.not_after && c.days_remaining <= 30),
  ).length;

  const onlineMachines = machines.filter((m) => m.status === "online").length;
  const driftMachines = machines.filter(
    (m) => m.desired_version > m.applied_version || Boolean(m.last_error),
  );
  const activeUsers = users.filter((u) => getUserStatus(u) === "active").length;
  const totalUsedTraffic = users.reduce(
    (acc, u) => acc + u.traffic_used_up + u.traffic_used_down,
    0,
  );

  const protocolCounts = inbounds.reduce<Record<string, number>>((acc, inb) => {
    acc[inb.protocol] = (acc[inb.protocol] ?? 0) + 1;
    return acc;
  }, {});

  const userNameMap = new Map(users.map((u) => [u.id, u.username]));
  const machineNameMap = new Map(machines.map((m) => [m.id, m.name]));
  const nodeNameMap = new Map(nodes.map((n) => [n.id, n.name]));

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">概览</h1>
          <p className="text-sm text-muted-foreground">
            边缘服务器是否在线、配置是否同步，以及入站、证书、用户和流量的总体情况。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" nativeButton={false} render={<Link to="/wizard" />}>
            <WandSparklesIcon data-icon="inline-start" />
            一键上线新 VPS
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={refreshing}
            onClick={() => {void leases.refresh();void loadOverview(true)}}
          >
            {refreshing ? (
              <Spinner data-icon="inline-start" />
            ) : (
              <RefreshCwIcon data-icon="inline-start" />
            )}
            刷新
          </Button>
        </div>
      </div>

      {error ? (
        <Alert variant="destructive">
          <AlertTriangleIcon />
          <AlertTitle>数据加载失败</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      <LeaseAlerts leases={leases}/>
      {driftMachines.length > 0 ? (
        <Alert>
          <AlertTriangleIcon />
          <AlertTitle>{driftMachines.length} 台边缘服务器配置还没同步到位</AlertTitle>
          <AlertDescription>
            {driftMachines.map((m) => m.name).join("、")}，请前往边缘服务器页面查看。
          </AlertDescription>
        </Alert>
      ) : null}

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-5">
        <Card>
          <CardHeader>
            <CardDescription>边缘服务器在线</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl">
              <span>
                {onlineMachines} / {machines.length}
              </span>
              <ServerIcon className="text-muted-foreground" />
            </CardTitle>
          </CardHeader>
          <CardFooter className="text-xs text-muted-foreground">
            {driftMachines.length > 0
              ? `${driftMachines.length} 台待同步或异常`
              : "全部服务器版本已对齐"}
          </CardFooter>
        </Card>

        <Card>
          <CardHeader>
            <CardDescription>入站与订阅线路</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl">
              <span>
                {inbounds.length} / {nodes.length}
              </span>
              <WorkflowIcon className="text-muted-foreground" />
            </CardTitle>
          </CardHeader>
          <CardFooter className="flex flex-wrap gap-1.5">
            {Object.keys(protocolCounts).length > 0 ? (
              Object.entries(protocolCounts).map(([proto, count]) => (
                <Badge key={proto} variant="secondary">
                  {proto}: {count}
                </Badge>
              ))
            ) : (
              <span className="text-xs text-muted-foreground">暂无入站配置</span>
            )}
          </CardFooter>
        </Card>

        <Card>
          <CardHeader>
            <CardDescription>SSL 证书与域名</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl">
              <span>
                {validCerts} / {certificates.length}
              </span>
              <ShieldCheckIcon className="text-muted-foreground" />
            </CardTitle>
          </CardHeader>
          <CardFooter className="flex items-center justify-between text-xs text-muted-foreground">
            <span>
              {expiringOrErrCerts > 0
                ? `${expiringOrErrCerts} 张临期或异常`
                : certificates.length > 0
                  ? "证书状态健康"
                  : "尚未配置证书"}
            </span>
            <Link to="/certificates" className="text-primary underline-offset-4 hover:underline">
              管理
            </Link>
          </CardFooter>
        </Card>

        <Card>
          <CardHeader>
            <CardDescription>活跃用户 / 用户组</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl">
              <span>
                {activeUsers} / {users.length}
              </span>
              <UsersIcon className="text-muted-foreground" />
            </CardTitle>
          </CardHeader>
          <CardFooter className="text-xs text-muted-foreground">
            共 {groups.length} 个用户组
          </CardFooter>
        </Card>

        <Card>
          <CardHeader>
            <CardDescription>累计计费流量</CardDescription>
            <CardTitle className="flex items-center justify-between text-2xl">
              <span>{formatBytes(totalUsedTraffic)}</span>
              <ActivityIcon className="text-muted-foreground" />
            </CardTitle>
          </CardHeader>
          <CardFooter className="text-xs text-muted-foreground">
            近 24 小时: {formatBytes(summary?.total_bytes ?? 0)} ({summary?.reports_count ?? 0} 次采集)
          </CardFooter>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>边缘服务器状态</CardTitle>
            <CardDescription>在线状态，配置是否已同步</CardDescription>
          </CardHeader>
          <CardContent>
            {machines.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <ServerIcon />
                  </EmptyMedia>
                  <EmptyTitle>暂无边缘服务器</EmptyTitle>
                  <EmptyDescription>添加一台边缘服务器并运行安装脚本以接入集群。</EmptyDescription>
                </EmptyHeader>
                <EmptyContent>
                  <Button size="sm" nativeButton={false} render={<Link to="/wizard" />}>
                    <WandSparklesIcon data-icon="inline-start" />
                    一键上线新 VPS
                  </Button>
                </EmptyContent>
              </Empty>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>边缘服务器</TableHead>
                    <TableHead>区域 / IP</TableHead>
                    <TableHead>在线状态</TableHead>
                    <TableHead>同步状态</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {machines.map((m) => (
                    <TableRow key={m.id}>
                      <TableCell className="font-medium">{m.name}</TableCell>
                      <TableCell className="text-muted-foreground">
                        {m.region || "—"} {m.public_ip ? `(${m.public_ip})` : ""}
                      </TableCell>
                      <TableCell>
                        <MachineStatusBadge status={m.status} />
                      </TableCell>
                      <TableCell>
                        <SyncStateBadge
                          desired={m.desired_version}
                          applied={m.applied_version}
                          lastError={m.last_error}
                        />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
          <CardFooter>
            <Button variant="outline" size="sm" nativeButton={false} render={<Link to="/machines" />}>
              管理边缘服务器
            </Button>
          </CardFooter>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>入站</CardTitle>
            <CardDescription>各边缘服务器上的入站</CardDescription>
          </CardHeader>
          <CardContent>
            {inbounds.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <WorkflowIcon />
                  </EmptyMedia>
                  <EmptyTitle>暂无入站配置</EmptyTitle>
                  <EmptyDescription>创建 VLESS-Reality、Hysteria2 或 Trojan 入站。</EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>入站名称</TableHead>
                    <TableHead>边缘服务器</TableHead>
                    <TableHead>协议</TableHead>
                    <TableHead>监听</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {inbounds.slice(0, 6).map((inb) => (
                    <TableRow key={inb.id}>
                      <TableCell className="font-medium">{inb.tag}</TableCell>
                      <TableCell className="text-muted-foreground">
                        {machineNameMap.get(inb.machine_id) ?? inb.machine_id}
                      </TableCell>
                      <TableCell>
                        <ProtocolBadge protocol={inb.protocol} />
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {inb.listen}:{inb.listen_port}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
          <CardFooter>
            <Button variant="outline" size="sm" nativeButton={false} render={<Link to="/inbounds" />}>
              管理入站配置
            </Button>
          </CardFooter>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>24 小时线路流量汇总</CardTitle>
          <CardDescription>按用户与订阅线路聚合统计（已按倍率折算）</CardDescription>
        </CardHeader>
        <CardContent>
          {nodeSummaries.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <ActivityIcon />
                </EmptyMedia>
                <EmptyTitle>暂无流量记录</EmptyTitle>
                <EmptyDescription>边缘服务器上报流量后将在此展示。</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>用户</TableHead>
                  <TableHead>边缘服务器</TableHead>
                  <TableHead>订阅线路</TableHead>
                  <TableHead>上行</TableHead>
                  <TableHead>下行</TableHead>
                  <TableHead>合计</TableHead>
                  <TableHead>最近活跃</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {nodeSummaries.slice(0, 8).map((row) => (
                  <TableRow
                    key={`${row.user_id}:${row.machine_id}:${row.node_id ?? ""}:${row.rate_applied}`}
                  >
                    <TableCell className="font-medium">
                      {userNameMap.get(row.user_id) ?? row.user_id}
                    </TableCell>
                    <TableCell>{machineNameMap.get(row.machine_id) ?? row.machine_id}</TableCell>
                    <TableCell>
                      {row.node_id ? nodeNameMap.get(row.node_id) ?? row.node_id : "—"}
                    </TableCell>
                    <TableCell>{formatBytes(row.upload_bytes)}</TableCell>
                    <TableCell>{formatBytes(row.download_bytes)}</TableCell>
                    <TableCell className="font-medium">{formatBytes(row.total_bytes)}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {formatDateTime(row.last_recorded_at)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
        <CardFooter>
          <Button variant="outline" size="sm" nativeButton={false} render={<Link to="/traffic" />}>
            前往流量审计
          </Button>
        </CardFooter>
      </Card>
    </div>
  );
}
