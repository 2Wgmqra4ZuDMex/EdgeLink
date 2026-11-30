import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangleIcon,
  EyeIcon,
  GlobeIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCwIcon,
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
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { NginxFormDialog } from "@/components/nginx/nginx-form-dialog";
import { NginxPreviewDialog } from "@/components/nginx/nginx-preview-dialog";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import {
  MachineStatusBadge,
  SyncStateBadge,
} from "@/components/shared/status-badge";
import { api } from "@/lib/api-client";
import { safeJsonParse } from "@/lib/format";
import type {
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

export function NginxPage() {
  const [configs, setConfigs] = useState<NginxConfig[]>([]);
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

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [machineList, configList, certList, inboundList] = await Promise.all([
        api.machines.list(),
        api.nginxConfigs.list({
          machine_id: machineFilter === "all" ? undefined : machineFilter,
          kind: kindFilter === "all" ? undefined : kindFilter,
        }),
        api.certificates.list(),
        api.inbounds.list(),
      ]);
      setMachines(machineList);
      setConfigs(configList);
      setCertificates(certList);
      setInbounds(inboundList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载 Nginx 配置失败");
    } finally {
      setLoading(false);
    }
  }, [machineFilter, kindFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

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
          <Select
            items={machineItems}
            value={machineFilter}
            onValueChange={(v) => setMachineFilter(v ?? "all")}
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
