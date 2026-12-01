import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActivityIcon,
  AlertTriangleIcon,
  BanIcon,
  EyeIcon,
  FileTextIcon,
  GlobeIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  Trash2Icon,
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
import { NginxFormDialog } from "@/components/nginx/nginx-form-dialog";
import { NginxPreviewDialog } from "@/components/nginx/nginx-preview-dialog";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import {
  MachineStatusBadge,
  SyncStateBadge,
} from "@/components/shared/status-badge";
import { api } from "@/lib/api-client";
import { formatDateTime, safeJsonParse } from "@/lib/format";
import { parseHTTPDecoyVars } from "@/lib/nginx-templates";
import {
  appendIPToSecurityBlacklist,
  canonicalizeIPOrCIDR,
} from "@/lib/phase3-helpers";
import type {
  AccessLogSummary,
  CertificateView,
  Inbound,
  Machine,
  MachineCapabilities,
  MachineTelemetry,
  NginxConfig,
  NginxKind,
  NginxPreviewResponse,
} from "@/types/api";

function formatTemplateBadge(cfg: NginxConfig): string {
  switch (cfg.template_id) {
    case "http_decoy":
      return "HTTPS 伪装站";
    case "http_proxy_transport":
      return "代理反代";
    case "stream_sni_router":
      return "443 SNI 分流";
    case "snippet_raw":
      return "Snippet 片段";
    case "raw":
      return cfg.kind === "stream_sni" ? "Raw Stream" : "Raw HTTP";
    default:
      return cfg.template_id || cfg.kind;
  }
}

function formatSuspiciousReason(reason: string): {
  label: string;
  variant: "default" | "destructive" | "outline" | "secondary";
} {
  switch (reason) {
    case "blocked_444":
      return { label: "已丢弃 (444)", variant: "destructive" };
    case "rate_limited_429":
      return { label: "触发限速 (429)", variant: "destructive" };
    case "scanner_ua":
      return { label: "恶意扫描 UA", variant: "destructive" };
    case "sensitive_path":
      return { label: "敏感路径探测", variant: "destructive" };
    case "forbidden_403":
      return { label: "禁止访问 (403)", variant: "outline" };
    case "unauthorized_401":
      return { label: "未授权 (401)", variant: "outline" };
    case "not_found_404":
      return { label: "资源不存在 (404)", variant: "secondary" };
    case "bad_request_400":
      return { label: "异常请求 (400)", variant: "secondary" };
    default:
      return { label: reason || "可疑行为", variant: "outline" };
  }
}

const LOG_WINDOW_ITEMS = [
  { label: "最近 15 分钟", value: "15" },
  { label: "最近 1 小时", value: "60" },
  { label: "最近 6 小时", value: "360" },
  { label: "最近 24 小时", value: "1440" },
  { label: "最近 7 天", value: "10080" },
];

export function NginxPage() {
  const [pageTab, setPageTab] = useState<"configs" | "analytics">("configs");
  const [allConfigs, setAllConfigs] = useState<NginxConfig[]>([]);
  const [machines, setMachines] = useState<Machine[]>([]);
  const [certificates, setCertificates] = useState<CertificateView[]>([]);
  const [inbounds, setInbounds] = useState<Inbound[]>([]);
  const [machineFilter, setMachineFilter] = useState("all");
  const [kindFilter, setKindFilter] = useState<"all" | NginxKind>("all");
  const [loading, setLoading] = useState(true);

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<NginxConfig | null>(null);
  const [deleting, setDeleting] = useState<NginxConfig | null>(null);
  const [deletePending, setDeletePending] = useState(false);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [syncingMachineId, setSyncingMachineId] = useState<string | null>(null);
  const [reloadingMachineId, setReloadingMachineId] = useState<string | null>(null);

  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewData, setPreviewData] = useState<NginxPreviewResponse | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);

  // Access log analytics state
  const [analyticsMachineId, setAnalyticsMachineId] = useState("");
  const [windowMinutes, setWindowMinutes] = useState("60");
  const [targetBlacklistSiteId, setTargetBlacklistSiteId] = useState("");
  const [logSummary, setLogSummary] = useState<AccessLogSummary | null>(null);
  const [logLoading, setLogLoading] = useState(false);
  const [logError, setLogError] = useState<string | null>(null);
  const [blacklistingIP, setBlacklistingIP] = useState<string | null>(null);
  const logRequestSeqRef = useRef(0);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [machineList, configList, certList, inboundList] = await Promise.all([
        api.machines.list(),
        api.nginxConfigs.list(),
        api.certificates.list(),
        api.inbounds.list(),
      ]);
      setMachines(machineList);
      setAllConfigs(configList);
      setCertificates(certList);
      setInbounds(inboundList);
      setAnalyticsMachineId((prev) => {
        if (prev && machineList.some((m) => m.id === prev)) {
          return prev;
        }
        const preferred =
          machineList.find((m) => m.status === "online") ?? machineList[0];
        return preferred?.id ?? "";
      });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载 Nginx 配置失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const configs = useMemo(
    () =>
      allConfigs.filter((cfg) => {
        if (machineFilter !== "all" && cfg.machine_id !== machineFilter) {
          return false;
        }
        if (kindFilter !== "all" && cfg.kind !== kindFilter) {
          return false;
        }
        return true;
      }),
    [allConfigs, machineFilter, kindFilter],
  );

  const machineItems = useMemo(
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
  const machineMapRef = useRef(machineMap);
  useEffect(() => {
    machineMapRef.current = machineMap;
  }, [machineMap]);

  const certMap = useMemo(
    () => new Map(certificates.map((c) => [c.id, c])),
    [certificates],
  );

  const selectedMachine = useMemo(
    () => (machineFilter === "all" ? null : machineMap.get(machineFilter) ?? null),
    [machineFilter, machineMap],
  );

  const machinesWithErrors = useMemo(
    () => machines.filter((m) => Boolean(m.last_error?.trim())),
    [machines],
  );

  const selectedCaps = selectedMachine
    ? safeJsonParse<MachineCapabilities>(selectedMachine.capabilities_json, {})
    : {};
  const selectedTelemetry = selectedMachine
    ? safeJsonParse<MachineTelemetry>(selectedMachine.telemetry_json, {})
    : {};

  const handleToggleEnabled = async (cfg: NginxConfig, nextEnabled: boolean) => {
    setTogglingId(cfg.id);
    try {
      await api.nginxConfigs.update(cfg.id, { enabled: nextEnabled });
      toast.success(
        nextEnabled ? `已启用 ${cfg.name}` : `已停用 ${cfg.name}`,
      );
      await loadData();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "切换状态失败");
    } finally {
      setTogglingId(null);
    }
  };

  const handlePreview = async (cfg: NginxConfig) => {
    setPreviewOpen(true);
    setPreviewLoading(true);
    setPreviewData(null);
    setPreviewError(null);
    try {
      const res = await api.nginxConfigs.preview({
        machine_id: cfg.machine_id,
        kind: cfg.kind,
        name: cfg.name,
        domains: cfg.domains,
        listen_ports: cfg.listen_ports,
        certificate_id: cfg.certificate_id ?? null,
        template_id: cfg.template_id,
        template_vars_json: cfg.template_vars_json,
        raw_content: cfg.raw_content,
        enabled: cfg.enabled,
      });
      setPreviewData(res);
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : "预览编译失败");
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleDelete = async () => {
    if (!deleting) {
      return;
    }
    setDeletePending(true);
    try {
      await api.nginxConfigs.delete(deleting.id);
      toast.success(`Nginx 配置 ${deleting.name} 已删除`);
      setDeleting(null);
      await loadData();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除 Nginx 配置失败");
    } finally {
      setDeletePending(false);
    }
  };

  const handleSyncMachine = async (machine: Machine) => {
    setSyncingMachineId(machine.id);
    try {
      const res = await api.machines.sync(machine.id);
      toast.success(`已触发 ${machine.name} 强制同步 (v${res.desired_version})`);
      await loadData();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "强制同步失败");
    } finally {
      setSyncingMachineId(null);
    }
  };

  const handleReloadNginx = async (machine: Machine) => {
    setReloadingMachineId(machine.id);
    try {
      const res = await api.machines.control(machine.id, "reload_nginx");
      if (res.success) {
        toast.success(res.message || `${machine.name} Nginx 已重载`);
      } else {
        toast.error(res.message || `${machine.name} Nginx 重载失败`);
      }
      await loadData();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "发送重载指令失败");
    } finally {
      setReloadingMachineId(null);
    }
  };

  const analyticsMachineItems = useMemo(
    () =>
      machines.map((m) => ({
        label: `${m.name} (${m.status === "online" ? "在线" : "离线"})`,
        value: m.id,
      })),
    [machines],
  );

  const analyticsMachine = useMemo(
    () => machineMap.get(analyticsMachineId) ?? null,
    [machineMap, analyticsMachineId],
  );

  const eligibleBlacklistSites = useMemo(
    () =>
      allConfigs.filter(
        (cfg) =>
          cfg.machine_id === analyticsMachineId &&
          cfg.enabled &&
          cfg.kind === "http_site" &&
          (cfg.template_id === "http_decoy" ||
            cfg.template_id === "http_proxy_transport"),
      ),
    [allConfigs, analyticsMachineId],
  );

  useEffect(() => {
    if (eligibleBlacklistSites.length === 0) {
      setTargetBlacklistSiteId("");
      return;
    }
    if (!eligibleBlacklistSites.some((cfg) => cfg.id === targetBlacklistSiteId)) {
      setTargetBlacklistSiteId(eligibleBlacklistSites[0].id);
    }
  }, [eligibleBlacklistSites, targetBlacklistSiteId]);

  const targetBlacklistSite = useMemo(
    () =>
      eligibleBlacklistSites.find((cfg) => cfg.id === targetBlacklistSiteId) ??
      eligibleBlacklistSites[0] ??
      null,
    [eligibleBlacklistSites, targetBlacklistSiteId],
  );

  const targetBlacklistSet = useMemo(() => {
    if (!targetBlacklistSite) {
      return new Set<string>();
    }
    const parsed = parseHTTPDecoyVars(targetBlacklistSite.template_vars_json);
    return new Set(
      (parsed.security?.ip_blacklist ?? []).map(
        (ip) => canonicalizeIPOrCIDR(ip) ?? ip.trim().toLowerCase(),
      ),
    );
  }, [targetBlacklistSite]);

  const blacklistSiteItems = useMemo(
    () =>
      eligibleBlacklistSites.map((cfg) => ({
        label: `${cfg.name} (${cfg.domains[0] || formatTemplateBadge(cfg)})`,
        value: cfg.id,
      })),
    [eligibleBlacklistSites],
  );

  const loadLogSummary = useCallback(async () => {
    const reqSeq = ++logRequestSeqRef.current;
    if (!analyticsMachineId) {
      setLogSummary(null);
      setLogError(null);
      setLogLoading(false);
      return;
    }
    const targetMachine = machineMapRef.current.get(analyticsMachineId);
    if (targetMachine && targetMachine.status !== "online") {
      setLogSummary(null);
      setLogError("当前边缘服务器离线，无法远程读取 Nginx 访问日志");
      setLogLoading(false);
      return;
    }
    setLogLoading(true);
    setLogError(null);
    try {
      const summary = await api.machines.nginxLogSummary(analyticsMachineId, {
        window_minutes: Number(windowMinutes) || 60,
        max_lines: 5000,
      });
      if (reqSeq !== logRequestSeqRef.current) {
        return;
      }
      setLogSummary(summary);
    } catch (err) {
      if (reqSeq !== logRequestSeqRef.current) {
        return;
      }
      const msg = err instanceof Error ? err.message : "获取 Nginx 访问日志摘要失败";
      setLogSummary(null);
      setLogError(msg);
      toast.error(msg);
    } finally {
      if (reqSeq === logRequestSeqRef.current) {
        setLogLoading(false);
      }
    }
  }, [analyticsMachineId, windowMinutes]);

  useEffect(() => {
    if (pageTab === "analytics") {
      void loadLogSummary();
    } else {
      logRequestSeqRef.current += 1;
      setLogLoading(false);
    }
  }, [pageTab, loadLogSummary]);

  useEffect(
    () => () => {
      logRequestSeqRef.current += 1;
    },
    [],
  );

  const handleBlacklistIP = async (clientIP: string) => {
    const ip = clientIP.trim();
    if (!ip) {
      return;
    }
    if (!targetBlacklistSite) {
      toast.error(
        "当前边缘服务器暂无已启用的图形化 HTTP 站点（HTTPS 伪装站或代理反代），请先创建或启用后再拉黑 IP",
      );
      return;
    }

    const res = appendIPToSecurityBlacklist(
      targetBlacklistSite.template_vars_json,
      ip,
    );
    if (res.error) {
      toast.error(res.error);
      return;
    }
    if (!res.added) {
      toast.info(`${ip} 已存在于「${targetBlacklistSite.name}」的 IP 黑名单中`);
      return;
    }

    setBlacklistingIP(ip);
    try {
      await api.nginxConfigs.update(targetBlacklistSite.id, {
        template_vars_json: res.template_vars_json,
      });
      toast.success(
        `已将 ${ip} 加入「${targetBlacklistSite.name}」IP 黑名单并下发至边缘服务器`,
      );
      await loadData();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "一键拉黑 IP 失败");
    } finally {
      setBlacklistingIP(null);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">Nginx 反代与 SNI</h1>
          <p className="text-sm text-muted-foreground">
            管理边缘服务器上的 HTTPS 伪装站、WS / gRPC / XHTTP 代理反代与 443 Stream SNI 分流配置（隔离托管于 /etc/edgelink/nginx）。
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {pageTab === "configs" ? (
            <Select
              items={machineItems}
              value={machineFilter}
              onValueChange={(v) => {
                const next = v ?? "all";
                setMachineFilter(next);
                if (next !== "all" && next !== analyticsMachineId) {
                  logRequestSeqRef.current += 1;
                  setAnalyticsMachineId(next);
                  setLogLoading(false);
                  setLogSummary(null);
                  setLogError(null);
                }
              }}
            >
              <SelectTrigger className="w-48">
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
          ) : null}

          <Button variant="outline" size="sm" onClick={() => void loadData()}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>

          <Button
            size="sm"
            disabled={machines.length === 0}
            onClick={() => {
              setEditing(null);
              setFormOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            新增 Nginx 配置
          </Button>
        </div>
      </div>

      <Tabs
        value={pageTab}
        onValueChange={(v) => {
          if (v === "configs" || v === "analytics") {
            setPageTab(v);
          }
        }}
      >
        <TabsList>
          <TabsTrigger value="configs">托管配置列表</TabsTrigger>
          <TabsTrigger value="analytics">访问日志与安全分析</TabsTrigger>
        </TabsList>

        <TabsContent value="configs" className="flex flex-col gap-6 pt-4">

      {selectedMachine ? (
        <div className="flex flex-col gap-3">
          <Card>
            <CardContent className="flex flex-wrap items-center justify-between gap-4 py-4">
              <div className="flex flex-wrap items-center gap-2.5 text-sm">
                <span className="font-semibold">{selectedMachine.name}</span>
                <MachineStatusBadge status={selectedMachine.status} />
                <Badge variant="outline">
                  443 模式: {selectedMachine.edge_443_mode}
                </Badge>
                <Badge variant="secondary">
                  Nginx 版本: {selectedCaps.nginx_version || "未安装 / 未上报"}
                </Badge>
                <Badge
                  variant={selectedTelemetry.nginx_alive ? "default" : "secondary"}
                >
                  Nginx 状态:{" "}
                  {selectedTelemetry.nginx_alive ? "运行中" : "未运行 / 未知"}
                </Badge>
                <SyncStateBadge
                  desired={selectedMachine.desired_version}
                  applied={selectedMachine.applied_version}
                  lastError={selectedMachine.last_error}
                />
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  disabled={
                    reloadingMachineId === selectedMachine.id ||
                    selectedMachine.status !== "online"
                  }
                  onClick={() => void handleReloadNginx(selectedMachine)}
                >
                  {reloadingMachineId === selectedMachine.id ? (
                    <Spinner data-icon="inline-start" />
                  ) : (
                    <RotateCwIcon data-icon="inline-start" />
                  )}
                  重载 Nginx
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={syncingMachineId === selectedMachine.id}
                  onClick={() => void handleSyncMachine(selectedMachine)}
                >
                  {syncingMachineId === selectedMachine.id ? (
                    <Spinner data-icon="inline-start" />
                  ) : (
                    <RefreshCwIcon data-icon="inline-start" />
                  )}
                  强制同步
                </Button>
              </div>
            </CardContent>
          </Card>

          {selectedMachine.last_error ? (
            <Alert variant="destructive">
              <AlertTriangleIcon />
              <AlertTitle>
                边缘服务器「{selectedMachine.name}」配置下发 / nginx -t 异常（已回滚保护）
              </AlertTitle>
              <AlertDescription className="font-mono text-xs break-all whitespace-pre-wrap">
                {selectedMachine.last_error}
              </AlertDescription>
            </Alert>
          ) : null}
        </div>
      ) : machinesWithErrors.length > 0 ? (
        <Alert variant="destructive">
          <AlertTriangleIcon />
          <AlertTitle>
            {machinesWithErrors.length} 台边缘服务器存在配置同步 / 回滚错误
          </AlertTitle>
          <AlertDescription className="flex flex-col gap-1 text-xs">
            {machinesWithErrors.map((m) => (
              <div key={m.id} className="break-all">
                <span className="font-semibold">{m.name}: </span>
                <span className="font-mono">{m.last_error}</span>
              </div>
            ))}
          </AlertDescription>
        </Alert>
      ) : null}

      <Tabs
        value={kindFilter}
        onValueChange={(v) => setKindFilter(String(v) as "all" | NginxKind)}
      >
        <TabsList>
          <TabsTrigger value="all">全部</TabsTrigger>
          <TabsTrigger value="http_site">HTTP 站点</TabsTrigger>
          <TabsTrigger value="stream_sni">443 Stream SNI</TabsTrigger>
          <TabsTrigger value="snippet">高级片段</TabsTrigger>
        </TabsList>
      </Tabs>

      <Card>
        <CardHeader>
          <CardTitle>托管配置列表</CardTitle>
          <CardDescription>
            共 {configs.length} 条配置；中心服务器在保存时自动执行注入防护与 443 冲突校验。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex flex-col gap-3">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : configs.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <GlobeIcon />
                </EmptyMedia>
                <EmptyTitle>暂无 Nginx 配置</EmptyTitle>
                <EmptyDescription>
                  {machines.length === 0
                    ? "请先在「边缘服务器」中添加至少一台节点后再创建 Nginx 配置。"
                    : "无 Nginx 配置的纯代理边缘服务器不会安装 Nginx。点击「新增 Nginx 配置」即可通过图形化模板部署伪装站、反代或 443 SNI 分流。"}
                </EmptyDescription>
              </EmptyHeader>
              {machines.length > 0 ? (
                <EmptyContent>
                  <Button
                    size="sm"
                    onClick={() => {
                      setEditing(null);
                      setFormOpen(true);
                    }}
                  >
                    <PlusIcon data-icon="inline-start" />
                    新增 Nginx 配置
                  </Button>
                </EmptyContent>
              ) : null}
            </Empty>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>名称 / 模板</TableHead>
                  <TableHead>所属边缘服务器</TableHead>
                  <TableHead>域名 / 监听端口</TableHead>
                  <TableHead>关联证书</TableHead>
                  <TableHead>启用 / 版本</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {configs.map((cfg) => {
                  const mach = machineMap.get(cfg.machine_id);
                  const cert = cfg.certificate_id
                    ? certMap.get(cfg.certificate_id)
                    : undefined;
                  return (
                    <TableRow key={cfg.id}>
                      <TableCell>
                        <div className="flex flex-col gap-1">
                          <span className="font-medium">{cfg.name}</span>
                          <div className="flex flex-wrap items-center gap-1">
                            <Badge variant="outline">
                              {formatTemplateBadge(cfg)}
                            </Badge>
                          </div>
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col gap-0.5">
                          <span>{mach?.name ?? cfg.machine_id}</span>
                          {mach ? (
                            <span className="font-mono text-xs text-muted-foreground">
                              {mach.public_ip || "NAT"}
                            </span>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col gap-1">
                          {cfg.domains.length > 0 ? (
                            <div className="flex flex-wrap gap-1">
                              {cfg.domains.map((d) => (
                                <Badge key={d} variant="secondary">
                                  {d}
                                </Badge>
                              ))}
                            </div>
                          ) : (
                            <span className="text-xs text-muted-foreground">
                              {cfg.kind === "stream_sni"
                                ? "Stream SNI 路由"
                                : "全局片段"}
                            </span>
                          )}
                          {cfg.listen_ports.length > 0 ? (
                            <span className="font-mono text-xs text-muted-foreground">
                              端口: {cfg.listen_ports.join(", ")}
                            </span>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell>
                        {cert ? (
                          <Badge variant="outline">
                            <ShieldCheckIcon data-icon="inline-start" />
                            {cert.domains[0] ?? cert.id}
                          </Badge>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Switch
                            checked={cfg.enabled}
                            disabled={togglingId === cfg.id}
                            aria-label={`启用或停用 ${cfg.name}`}
                            onCheckedChange={(c) =>
                              void handleToggleEnabled(cfg, Boolean(c))
                            }
                          />
                          <Badge variant="secondary">v{cfg.version}</Badge>
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => void handlePreview(cfg)}
                          >
                            <EyeIcon data-icon="inline-start" />
                            预览
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`编辑 ${cfg.name}`}
                            onClick={() => {
                              setEditing(cfg);
                              setFormOpen(true);
                            }}
                          >
                            <PencilIcon />
                          </Button>
                          <Button
                            variant="destructive"
                            size="icon-xs"
                            aria-label={`删除 ${cfg.name}`}
                            onClick={() => setDeleting(cfg)}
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

        <TabsContent value="analytics" className="flex flex-col gap-6 pt-4">
          <Card>
            <CardContent className="flex flex-wrap items-center justify-between gap-4 py-4">
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  items={analyticsMachineItems}
                  value={analyticsMachineId}
                  onValueChange={(v) => {
                    const next = v ?? "";
                    if (next !== analyticsMachineId) {
                      logRequestSeqRef.current += 1;
                      setLogLoading(false);
                      setLogSummary(null);
                      setLogError(null);
                    }
                    setAnalyticsMachineId(next);
                  }}
                >
                  <SelectTrigger className="w-56">
                    <SelectValue placeholder="选择边缘服务器" />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {analyticsMachineItems.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>

                <Select
                  items={LOG_WINDOW_ITEMS}
                  value={windowMinutes}
                  onValueChange={(v) => setWindowMinutes(v ?? "60")}
                >
                  <SelectTrigger className="w-40">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {LOG_WINDOW_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>

                {eligibleBlacklistSites.length > 0 ? (
                  <Select
                    items={blacklistSiteItems}
                    value={targetBlacklistSite?.id ?? ""}
                    onValueChange={(v) => setTargetBlacklistSiteId(v ?? "")}
                  >
                    <SelectTrigger className="w-60">
                      <SelectValue placeholder="选择拉黑写入站点" />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {blacklistSiteItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                ) : null}
              </div>

              <Button
                variant="outline"
                size="sm"
                disabled={logLoading || !analyticsMachineId}
                onClick={() => void loadLogSummary()}
              >
                {logLoading ? (
                  <Spinner data-icon="inline-start" />
                ) : (
                  <RefreshCwIcon data-icon="inline-start" />
                )}
                分析最新日志
              </Button>
            </CardContent>
          </Card>

          {analyticsMachine && eligibleBlacklistSites.length === 0 ? (
            <Alert>
              <ShieldAlertIcon />
              <AlertTitle>提示：当前边缘服务器尚未启用图形化 HTTP 站点</AlertTitle>
              <AlertDescription className="text-xs">
                若要开启日志采集与「一键拉黑 IP」防护，请先在「托管配置列表」中创建或启用至少一个「HTTPS 伪装站」或「代理反代」站点，并在「安全防护与访问日志」中打开访问日志。
              </AlertDescription>
            </Alert>
          ) : null}

          {logError ? (
            <Alert variant="destructive">
              <AlertTriangleIcon />
              <AlertTitle>读取访问日志失败</AlertTitle>
              <AlertDescription className="text-xs break-all">
                {logError}
              </AlertDescription>
            </Alert>
          ) : null}

          {logLoading ? (
            <div className="grid gap-4 md:grid-cols-4">
              <Skeleton className="h-24 w-full" />
              <Skeleton className="h-24 w-full" />
              <Skeleton className="h-24 w-full" />
              <Skeleton className="h-24 w-full" />
            </div>
          ) : !logSummary ? (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <ActivityIcon />
                </EmptyMedia>
                <EmptyTitle>暂无日志分析数据</EmptyTitle>
                <EmptyDescription>
                  {machines.length === 0
                    ? "请先添加并上线边缘服务器。"
                    : "选择一台在线的边缘服务器并点击「分析最新日志」，中心服务器将安全读取最近访问日志并聚合统计。"}
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <>
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <Card>
                  <CardHeader className="pb-2">
                    <CardDescription>窗口总请求数</CardDescription>
                    <CardTitle className="text-2xl">
                      {logSummary.total_requests.toLocaleString()}
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="text-xs text-muted-foreground">
                    统计窗口：最近 {logSummary.window_minutes} 分钟
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="pb-2">
                    <CardDescription>已拦截 / 异常请求</CardDescription>
                    <CardTitle className="text-2xl text-destructive">
                      {logSummary.blocked_count.toLocaleString()}
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="text-xs text-muted-foreground">
                    含 444 丢弃、429 限速、403 拒绝及扫描特征命中
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="pb-2">
                    <CardDescription>HTTP 状态码分布</CardDescription>
                    <CardTitle className="text-base font-mono">
                      2xx: {logSummary.status_counts["2xx"] ?? 0} · 4xx:{" "}
                      {logSummary.status_counts["4xx"] ?? 0}
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="font-mono text-xs text-muted-foreground">
                    3xx: {logSummary.status_counts["3xx"] ?? 0} · 5xx:{" "}
                    {logSummary.status_counts["5xx"] ?? 0} · 其他:{" "}
                    {logSummary.status_counts["other"] ?? 0}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="pb-2">
                    <CardDescription>扫描日志文件</CardDescription>
                    <CardTitle className="flex items-center gap-2 text-2xl">
                      <FileTextIcon className="size-5 text-muted-foreground" />
                      {logSummary.files_scanned.length}
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="truncate font-mono text-xs text-muted-foreground">
                    {logSummary.files_scanned.length > 0
                      ? logSummary.files_scanned.join(", ")
                      : "未发现 *.access.log"}
                  </CardContent>
                </Card>
              </div>

              <div className="grid gap-6 lg:grid-cols-2">
                <Card>
                  <CardHeader>
                    <CardTitle>Top 来源 IP</CardTitle>
                    <CardDescription>
                      按请求频次排序（最多 20 条）；支持直接拉黑写入当前目标 HTTP 站点黑名单。
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    {logSummary.top_ips.length === 0 ? (
                      <p className="text-xs text-muted-foreground">暂无来源 IP 记录。</p>
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>来源 IP</TableHead>
                            <TableHead>请求数</TableHead>
                            <TableHead>拦截数</TableHead>
                            <TableHead className="text-right">操作</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {logSummary.top_ips.map((entry) => {
                            const alreadyBlocked = targetBlacklistSet.has(
                              canonicalizeIPOrCIDR(entry.value) ??
                                entry.value.trim().toLowerCase(),
                            );
                            return (
                              <TableRow key={entry.value}>
                                <TableCell className="font-mono text-xs">
                                  {entry.value}
                                </TableCell>
                                <TableCell>{entry.count}</TableCell>
                                <TableCell>
                                  {entry.blocked_count ? (
                                    <Badge variant="destructive">
                                      {entry.blocked_count}
                                    </Badge>
                                  ) : (
                                    <span className="text-xs text-muted-foreground">0</span>
                                  )}
                                </TableCell>
                                <TableCell className="text-right">
                                  {alreadyBlocked ? (
                                    <Badge variant="secondary">已在黑名单</Badge>
                                  ) : (
                                    <Button
                                      variant="outline"
                                      size="xs"
                                      disabled={blacklistingIP === entry.value}
                                      onClick={() => void handleBlacklistIP(entry.value)}
                                    >
                                      {blacklistingIP === entry.value ? (
                                        <Spinner data-icon="inline-start" />
                                      ) : (
                                        <BanIcon data-icon="inline-start" />
                                      )}
                                      一键拉黑 IP
                                    </Button>
                                  )}
                                </TableCell>
                              </TableRow>
                            );
                          })}
                        </TableBody>
                      </Table>
                    )}
                  </CardContent>
                </Card>

                <div className="flex flex-col gap-6">
                  <Card>
                    <CardHeader>
                      <CardTitle>Top 访问路径</CardTitle>
                    </CardHeader>
                    <CardContent>
                      {logSummary.top_paths.length === 0 ? (
                        <p className="text-xs text-muted-foreground">暂无路径记录。</p>
                      ) : (
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead>请求路径</TableHead>
                              <TableHead className="text-right">次数</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {logSummary.top_paths.slice(0, 10).map((entry) => (
                              <TableRow key={entry.value}>
                                <TableCell className="max-w-xs truncate font-mono text-xs">
                                  {entry.value}
                                </TableCell>
                                <TableCell className="text-right">
                                  {entry.count}
                                </TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      )}
                    </CardContent>
                  </Card>

                  <Card>
                    <CardHeader>
                      <CardTitle>Top User-Agent</CardTitle>
                    </CardHeader>
                    <CardContent>
                      {logSummary.top_user_agents.length === 0 ? (
                        <p className="text-xs text-muted-foreground">
                          暂无 User-Agent 记录。
                        </p>
                      ) : (
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead>User-Agent</TableHead>
                              <TableHead className="text-right">次数</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {logSummary.top_user_agents.slice(0, 10).map((entry) => (
                              <TableRow key={entry.value}>
                                <TableCell className="max-w-xs truncate font-mono text-xs">
                                  {entry.value || "—"}
                                </TableCell>
                                <TableCell className="text-right">
                                  {entry.count}
                                </TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      )}
                    </CardContent>
                  </Card>
                </div>
              </div>

              <Card>
                <CardHeader>
                  <CardTitle>近期可疑请求明细</CardTitle>
                  <CardDescription>
                    展示最近被拦截、触发限速、命中敏感路径或扫描器特征的请求（最多 100 条）。
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  {logSummary.recent_suspicious.length === 0 ? (
                    <p className="text-xs text-muted-foreground">
                      统计窗口内未检测到可疑请求。
                    </p>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>时间</TableHead>
                          <TableHead>来源 IP</TableHead>
                          <TableHead>请求</TableHead>
                          <TableHead>状态 / 原因</TableHead>
                          <TableHead>User-Agent</TableHead>
                          <TableHead className="text-right">操作</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {logSummary.recent_suspicious.map((item, idx) => {
                          const reasonMeta = formatSuspiciousReason(item.reason);
                          const alreadyBlocked = targetBlacklistSet.has(
                            canonicalizeIPOrCIDR(item.client_ip) ??
                              item.client_ip.trim().toLowerCase(),
                          );
                          return (
                            <TableRow key={`${item.timestamp}-${item.client_ip}-${idx}`}>
                              <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                                {formatDateTime(item.timestamp)}
                              </TableCell>
                              <TableCell className="font-mono text-xs">
                                {item.client_ip}
                              </TableCell>
                              <TableCell className="max-w-xs truncate font-mono text-xs">
                                {item.method} {item.path}
                              </TableCell>
                              <TableCell>
                                <div className="flex items-center gap-1.5">
                                  <Badge variant="outline">{item.status}</Badge>
                                  <Badge variant={reasonMeta.variant}>
                                    {reasonMeta.label}
                                  </Badge>
                                </div>
                              </TableCell>
                              <TableCell className="max-w-xs truncate font-mono text-xs text-muted-foreground">
                                {item.user_agent || "—"}
                              </TableCell>
                              <TableCell className="text-right">
                                {alreadyBlocked ? (
                                  <Badge variant="secondary">已在黑名单</Badge>
                                ) : (
                                  <Button
                                    variant="outline"
                                    size="xs"
                                    disabled={blacklistingIP === item.client_ip}
                                    onClick={() =>
                                      void handleBlacklistIP(item.client_ip)
                                    }
                                  >
                                    {blacklistingIP === item.client_ip ? (
                                      <Spinner data-icon="inline-start" />
                                    ) : (
                                      <BanIcon data-icon="inline-start" />
                                    )}
                                    一键拉黑 IP
                                  </Button>
                                )}
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            </>
          )}
        </TabsContent>
      </Tabs>

      <NginxFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        config={editing}
        machines={machines}
        certificates={certificates}
        inbounds={inbounds}
        defaultMachineId={machineFilter === "all" ? undefined : machineFilter}
        onSaved={() => void loadData()}
      />

      <NginxPreviewDialog
        open={previewOpen}
        onOpenChange={setPreviewOpen}
        preview={previewData}
        loading={previewLoading}
        error={previewError}
      />

      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleting(null);
          }
        }}
        title="删除 Nginx 配置"
        description={`确认删除配置「${deleting?.name ?? ""}」吗？边缘服务器下次同步时将移除对应托管文件并重载 Nginx。`}
        confirmLabel="确认删除"
        pending={deletePending}
        onConfirm={handleDelete}
      />
    </div>
  );
}
