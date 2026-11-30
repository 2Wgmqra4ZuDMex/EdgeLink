import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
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
import type { CertificateView, Inbound, Machine, Node, UserGroup } from "@/types/api";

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
  const [inbounds, setInbounds] = useState<Inbound[]>([]);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [machines, setMachines] = useState<Machine[]>([]);
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [certificates, setCertificates] = useState<CertificateView[]>([]);
  const [machineFilter, setMachineFilter] = useState("all");
  const [loading, setLoading] = useState(true);

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<Inbound | null>(null);
  const [deleting, setDeleting] = useState<Inbound | null>(null);
  const [deletePending, setDeletePending] = useState(false);

  const [nodeFormOpen, setNodeFormOpen] = useState(false);
  const [editingNode, setEditingNode] = useState<Node | null>(null);
  const [defaultNodeInboundId, setDefaultNodeInboundId] = useState<string | undefined>(undefined);
  const [deletingNode, setDeletingNode] = useState<Node | null>(null);
  const [deleteNodePending, setDeleteNodePending] = useState(false);

  const loadData = useCallback(
    async (filterId?: string) => {
      setLoading(true);
      try {
        const effectiveFilter = filterId ?? machineFilter;
        const [machineList, inboundList, nodeList, groupList, certList] = await Promise.all([
          api.machines.list(),
          api.inbounds.list(effectiveFilter === "all" ? undefined : effectiveFilter),
          api.nodes.list(),
          api.groups.list(),
          api.certificates.list(),
        ]);
        setMachines(machineList);
        setInbounds(inboundList);
        setNodes(nodeList);
        setGroups(groupList);
        setCertificates(certList);
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "加载协议与线路数据失败");
      } finally {
        setLoading(false);
      }
    },
    [machineFilter],
  );

  useEffect(() => {
    void loadData();
  }, [loadData]);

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

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">协议与线路</h1>
          <p className="text-sm text-muted-foreground">
            管理边缘服务器上的代理协议入站及对外发布的订阅线路（支持一键发布直连线路或追加中转/CDN 衍生线路）。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            items={filterItems}
            value={machineFilter}
            onValueChange={(v) => setMachineFilter(v ?? "all")}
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
              setFormOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            新增协议入站
          </Button>
        </div>
      </div>

      {loading ? (
        <div className="flex flex-col gap-3">
          <Skeleton className="h-32 w-full" />
          <Skeleton className="h-32 w-full" />
        </div>
      ) : inbounds.length === 0 ? (
        <Card>
          <CardContent className="pt-6">
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <RadioIcon />
                </EmptyMedia>
                <EmptyTitle>暂无协议入站</EmptyTitle>
                <EmptyDescription>
                  {machines.length === 0
                    ? "请先前往「边缘服务器」新增至少一台服务器，再回来创建协议与订阅线路。"
                    : "点击「新增协议入站」创建 VLESS-Reality、Hysteria2 或 Trojan，默认将自动发布为直连订阅线路。"}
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
                    新增协议入站
                  </Button>
                </EmptyContent>
              ) : null}
            </Empty>
          </CardContent>
        </Card>
      ) : (
        <div className="flex flex-col gap-4">
          {inbounds.map((inb) => {
            const mach = machineMap.get(inb.machine_id);
            const cert = inb.certificate_id ? certMap.get(inb.certificate_id) : undefined;
            const hopping = inb.protocol === "hysteria2" ? extractPortHopping(inb.settings_json) : "";
            const routes = nodesByInbound.get(inb.id) ?? [];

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
                          {cert.domains[0] ?? cert.id}
                        </Badge>
                      ) : (
                        <Badge variant="outline">{inb.tls_mode}</Badge>
                      )}
                    </div>
                    <CardDescription>
                      所属服务器: {mach?.name ?? inb.machine_id}
                      {mach?.region ? ` [${mach.region}]` : ""} · 监听{" "}
                      <code className="font-mono text-xs">
                        {inb.listen}:{inb.listen_port}
                      </code>
                    </CardDescription>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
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
                      添加衍生/中转线路
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon-xs"
                      aria-label={`编辑入站 ${inb.tag}`}
                      onClick={() => {
                        setEditing(inb);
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
                    <div className="flex items-center justify-between rounded-md border border-dashed px-4 py-3 text-xs text-muted-foreground">
                      <span className="flex items-center gap-2">
                        <NetworkIcon className="size-4" />
                        该入站暂未发布客户端订阅线路（如为 NAT 节点可点击右上角添加经公网中转后的入口线路）。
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
                        发布线路
                      </Button>
                    </div>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>订阅线路名称</TableHead>
                          <TableHead>客户端连接端点</TableHead>
                          <TableHead>倍率 / 状态</TableHead>
                          <TableHead className="text-right">操作</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {routes.map((route) => {
                          const entryMach = route.entry_machine_id
                            ? machineMap.get(route.entry_machine_id)?.name ?? route.entry_machine_id
                            : null;
                          return (
                            <TableRow key={route.id}>
                              <TableCell className="font-medium">
                                <div className="flex flex-col gap-0.5">
                                  <span>{route.name}</span>
                                  {entryMach ? (
                                    <span className="text-xs text-muted-foreground">
                                      中转入口: {entryMach}
                                    </span>
                                  ) : null}
                                </div>
                              </TableCell>
                              <TableCell className="font-mono text-xs">
                                {route.server_addr}:{route.server_port}
                                {route.sni ? ` (SNI: ${route.sni})` : ""}
                              </TableCell>
                              <TableCell>
                                <div className="flex items-center gap-1.5">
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
          })}
        </div>
      )}

      <InboundFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        inbound={editing}
        machines={machines}
        certificates={certificates}
        groups={groups}
        defaultMachineId={machineFilter === "all" ? undefined : machineFilter}
        onSaved={() => void loadData()}
      />

      <NodeFormDialog
        open={nodeFormOpen}
        onOpenChange={setNodeFormOpen}
        node={editingNode}
        inbounds={inbounds}
        machines={machines}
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
        title="删除入站配置"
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
