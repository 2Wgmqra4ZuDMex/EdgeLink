import { useCallback, useEffect, useMemo, useState } from "react";
import {
  GridIcon,
  NetworkIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
  UsersIcon,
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
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { GroupFormDialog } from "@/components/groups/group-form-dialog";
import { GroupNodesMatrixDialog } from "@/components/groups/group-nodes-matrix-dialog";
import { NodeFormDialog } from "@/components/nodes/node-form-dialog";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { ProtocolBadge } from "@/components/shared/status-badge";
import { api } from "@/lib/api-client";
import { formatBytes } from "@/lib/format";
import type { Inbound, Machine, Node, Outbound, ReverseTunnel, UserGroup } from "@/types/api";

export function NodesGroupsPage() {
  const [nodes, setNodes] = useState<Node[]>([]);
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [inbounds, setInbounds] = useState<Inbound[]>([]);
  const [machines, setMachines] = useState<Machine[]>([]);
  const [outbounds, setOutbounds] = useState<Outbound[]>([]);
  const [reverseTunnels, setReverseTunnels] = useState<ReverseTunnel[]>([]);
  const [loading, setLoading] = useState(true);

  const [nodeFormOpen, setNodeFormOpen] = useState(false);
  const [editingNode, setEditingNode] = useState<Node | null>(null);
  const [deletingNode, setDeletingNode] = useState<Node | null>(null);
  const [deleteNodePending, setDeleteNodePending] = useState(false);

  const [groupFormOpen, setGroupFormOpen] = useState(false);
  const [editingGroup, setEditingGroup] = useState<UserGroup | null>(null);
  const [deletingGroup, setDeletingGroup] = useState<UserGroup | null>(null);
  const [deleteGroupPending, setDeleteGroupPending] = useState(false);
  const [matrixGroup, setMatrixGroup] = useState<UserGroup | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [nodeList, groupList, inboundList, machineList, outboundList, tunnelList] = await Promise.all([
        api.nodes.list(),
        api.groups.list(),
        api.inbounds.list(),
        api.machines.list(),
        api.outbounds.list(),
        api.reverseTunnels.list(),
      ]);
      setNodes(nodeList);
      setGroups(groupList);
      setInbounds(inboundList);
      setMachines(machineList);
      setOutbounds(outboundList);
      setReverseTunnels(tunnelList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载订阅线路与用户组数据失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const inboundMap = useMemo(
    () => new Map(inbounds.map((i) => [i.id, i])),
    [inbounds],
  );
  const machineMap = useMemo(
    () => new Map(machines.map((m) => [m.id, m.name])),
    [machines],
  );

  const handleDeleteNode = async () => {
    if (!deletingNode) {
      return;
    }
    setDeleteNodePending(true);
    try {
      await api.nodes.delete(deletingNode.id);
      toast.success(`订阅线路 ${deletingNode.name} 已删除`);
      setDeletingNode(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除订阅线路失败");
    } finally {
      setDeleteNodePending(false);
    }
  };

  const handleDeleteGroup = async () => {
    if (!deletingGroup) {
      return;
    }
    setDeleteGroupPending(true);
    try {
      await api.groups.delete(deletingGroup.id);
      toast.success(`用户组 ${deletingGroup.name} 已删除`);
      setDeletingGroup(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除用户组失败（请检查是否仍有成员）");
    } finally {
      setDeleteGroupPending(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">订阅线路与用户组</h1>
          <p className="text-sm text-muted-foreground">
            配置订阅对外发布的订阅线路，并通过授权矩阵控制用户组可见的订阅线路。
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()}>
          <RefreshCwIcon data-icon="inline-start" />
          刷新
        </Button>
      </div>

      <Tabs defaultValue="nodes">
        <TabsList>
          <TabsTrigger value="nodes">订阅线路 ({nodes.length})</TabsTrigger>
          <TabsTrigger value="groups">用户组与授权矩阵 ({groups.length})</TabsTrigger>
        </TabsList>

        <TabsContent value="nodes">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-4">
              <div className="flex flex-col gap-1">
                <CardTitle>订阅线路列表</CardTitle>
                <CardDescription>发布到客户端订阅的线路</CardDescription>
              </div>
              <Button
                size="sm"
                disabled={inbounds.length === 0}
                onClick={() => {
                  setEditingNode(null);
                  setNodeFormOpen(true);
                }}
              >
                <PlusIcon data-icon="inline-start" />
                新增订阅线路
              </Button>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : nodes.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <NetworkIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无订阅线路</EmptyTitle>
                    <EmptyDescription>
                      {inbounds.length === 0
                        ? "请先创建入站配置，再绑定订阅线路。"
                        : "创建一个订阅线路以纳入订阅输出与用户组授权。"}
                    </EmptyDescription>
                  </EmptyHeader>
                  {inbounds.length > 0 ? (
                    <EmptyContent>
                      <Button
                        size="sm"
                        onClick={() => {
                          setEditingNode(null);
                          setNodeFormOpen(true);
                        }}
                      >
                        <PlusIcon data-icon="inline-start" />
                        新增订阅线路
                      </Button>
                    </EmptyContent>
                  ) : null}
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>名称</TableHead>
                      <TableHead>绑定入站</TableHead>
                      <TableHead>连接端点</TableHead>
                      <TableHead>倍率 / 状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {nodes.map((node) => {
                      const inb = inboundMap.get(node.inbound_id);
                      const entryName = node.entry_machine_id
                        ? machineMap.get(node.entry_machine_id) ?? node.entry_machine_id
                        : null;
                      return (
                        <TableRow key={node.id}>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <span className="font-medium">{node.name}</span>
                              {node.tags?.length ? (
                                <div className="flex flex-wrap gap-1">
                                  {node.tags.map((tag) => (
                                    <Badge key={tag} variant="outline">
                                      {tag}
                                    </Badge>
                                  ))}
                                </div>
                              ) : null}
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1.5">
                              {inb ? <ProtocolBadge protocol={inb.protocol} /> : null}
                              <span className="text-sm">{inb?.tag ?? node.inbound_id}</span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-0.5">
                              <span className="font-mono text-xs">
                                {node.server_addr}:{node.server_port}
                              </span>
                              {entryName ? (
                                <span className="text-xs text-muted-foreground">
                                  公网入口: {entryName}
                                </span>
                              ) : null}
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1.5">
                              <Badge variant="secondary">{node.rate}x</Badge>
                              <Badge variant={node.visible ? "default" : "outline"}>
                                {node.visible ? "可见" : "隐藏"}
                              </Badge>
                            </div>
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label={`编辑 ${node.name}`}
                                onClick={() => {
                                  setEditingNode(node);
                                  setNodeFormOpen(true);
                                }}
                              >
                                <PencilIcon />
                              </Button>
                              <Button
                                variant="destructive"
                                size="icon-xs"
                                aria-label={`删除 ${node.name}`}
                                onClick={() => setDeletingNode(node)}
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

        <TabsContent value="groups">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-4">
              <div className="flex flex-col gap-1">
                <CardTitle>用户组管理</CardTitle>
                <CardDescription>配置用户组默认配额并为每组分配可访问的订阅线路</CardDescription>
              </div>
              <Button
                size="sm"
                onClick={() => {
                  setEditingGroup(null);
                  setGroupFormOpen(true);
                }}
              >
                <PlusIcon data-icon="inline-start" />
                新增用户组
              </Button>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : groups.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <UsersIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无用户组</EmptyTitle>
                    <EmptyDescription>创建用户组以设定默认流量额度并关联授权线路。</EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => {
                        setEditingGroup(null);
                        setGroupFormOpen(true);
                      }}
                    >
                      <PlusIcon data-icon="inline-start" />
                      新增用户组
                    </Button>
                  </EmptyContent>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>组名</TableHead>
                      <TableHead>默认流量配额</TableHead>
                      <TableHead>重置策略</TableHead>
                      <TableHead>限速 / 设备</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {groups.map((group) => (
                      <TableRow key={group.id}>
                        <TableCell>
                          <div className="flex flex-col gap-0.5">
                            <span className="font-medium">{group.name}</span>
                            {group.remark ? (
                              <span className="text-xs text-muted-foreground">
                                {group.remark}
                              </span>
                            ) : null}
                          </div>
                        </TableCell>
                        <TableCell>
                          {group.default_traffic_limit_bytes > 0
                            ? formatBytes(group.default_traffic_limit_bytes)
                            : "不限制"}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">{group.reset_strategy}</Badge>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {group.speed_limit_mbps > 0 ? `${group.speed_limit_mbps} Mbps` : "不限速"} /{" "}
                          {group.device_limit > 0 ? `${group.device_limit} 台` : "不限设备"}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => setMatrixGroup(group)}
                            >
                              <GridIcon data-icon="inline-start" />
                              授权线路
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`编辑 ${group.name}`}
                              onClick={() => {
                                setEditingGroup(group);
                                setGroupFormOpen(true);
                              }}
                            >
                              <PencilIcon />
                            </Button>
                            <Button
                              variant="destructive"
                              size="icon-xs"
                              aria-label={`删除 ${group.name}`}
                              onClick={() => setDeletingGroup(group)}
                            >
                              <Trash2Icon />
                            </Button>
                          </div>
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

      <NodeFormDialog
        open={nodeFormOpen}
        onOpenChange={setNodeFormOpen}
        node={editingNode}
        inbounds={inbounds}
        machines={machines}
        outbounds={outbounds}
        reverseTunnels={reverseTunnels}
        onSaved={() => void loadAll()}
      />

      <GroupFormDialog
        open={groupFormOpen}
        onOpenChange={setGroupFormOpen}
        group={editingGroup}
        onSaved={() => void loadAll()}
      />

      <GroupNodesMatrixDialog
        group={matrixGroup}
        nodes={nodes}
        onClose={() => setMatrixGroup(null)}
        onSaved={() => void loadAll()}
      />

      <ConfirmDialog
        open={deletingNode !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingNode(null);
          }
        }}
        title="删除订阅线路"
        description={`确认删除订阅线路「${deletingNode?.name ?? ""}」吗？`}
        confirmLabel="确认删除"
        pending={deleteNodePending}
        onConfirm={handleDeleteNode}
      />

      <ConfirmDialog
        open={deletingGroup !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingGroup(null);
          }
        }}
        title="删除用户组"
        description={`确认删除用户组「${deletingGroup?.name ?? ""}」吗？若组内仍有成员将返回冲突错误。`}
        confirmLabel="确认删除"
        pending={deleteGroupPending}
        onConfirm={handleDeleteGroup}
      />
    </div>
  );
}
