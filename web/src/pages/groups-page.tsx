import { useCallback, useEffect, useState } from "react";
import { GridIcon, PencilIcon, PlusIcon, RefreshCwIcon, Trash2Icon, UsersIcon } from "lucide-react";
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
import { GroupFormDialog } from "@/components/groups/group-form-dialog";
import { GroupNodesMatrixDialog } from "@/components/groups/group-nodes-matrix-dialog";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { api } from "@/lib/api-client";
import { formatBytes } from "@/lib/format";
import { PENDING_PLAN_GROUP_ID } from "@/lib/portal-helpers";
import type { Node, UserGroup } from "@/types/api";

export function GroupsPage() {
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [loading, setLoading] = useState(true);

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<UserGroup | null>(null);
  const [deleting, setDeleting] = useState<UserGroup | null>(null);
  const [deletePending, setDeletePending] = useState(false);
  const [matrixGroup, setMatrixGroup] = useState<UserGroup | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [groupList, nodeList] = await Promise.all([api.groups.list(), api.nodes.list()]);
      setGroups(groupList);
      setNodes(nodeList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载用户组数据失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleDelete = async () => {
    if (!deleting) {
      return;
    }
    setDeletePending(true);
    try {
      await api.groups.delete(deleting.id);
      toast.success(`用户组 ${deleting.name} 已删除`);
      setDeleting(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除用户组失败（请检查是否仍有成员）");
    } finally {
      setDeletePending(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">用户组与线路授权</h1>
          <p className="text-sm text-muted-foreground">
            管理用户组默认流量配额与限速策略，并通过授权矩阵控制每组可见的订阅线路集合。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void loadAll()}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
          <Button
            size="sm"
            onClick={() => {
              setEditing(null);
              setFormOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            新增用户组
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>用户组列表</CardTitle>
          <CardDescription>
            共 {groups.length} 个用户组 · 当前共 {nodes.length} 条订阅线路可授权
          </CardDescription>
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
                    setEditing(null);
                    setFormOpen(true);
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
                {groups.map((group) => {
                  const isPendingGroup = group.id === PENDING_PLAN_GROUP_ID;
                  const protectedReason = "系统隔离组受保护，不可绑定线路、修改或删除";
                  return (
                    <TableRow key={group.id}>
                      <TableCell>
                        <div className="flex flex-col gap-0.5">
                          <div className="flex items-center gap-1.5">
                            <span className="font-medium">{group.name}</span>
                            {isPendingGroup ? (
                              <Badge variant="secondary">系统隔离组</Badge>
                            ) : null}
                          </div>
                          {group.remark ? (
                            <span className="text-xs text-muted-foreground">{group.remark}</span>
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
                            disabled={isPendingGroup}
                            title={isPendingGroup ? protectedReason : undefined}
                            onClick={() => setMatrixGroup(group)}
                          >
                            <GridIcon data-icon="inline-start" />
                            授权线路
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`编辑 ${group.name}`}
                            disabled={isPendingGroup}
                            title={isPendingGroup ? protectedReason : undefined}
                            onClick={() => {
                              setEditing(group);
                              setFormOpen(true);
                            }}
                          >
                            <PencilIcon />
                          </Button>
                          <Button
                            variant="destructive"
                            size="icon-xs"
                            aria-label={`删除 ${group.name}`}
                            disabled={isPendingGroup}
                            title={isPendingGroup ? protectedReason : undefined}
                            onClick={() => setDeleting(group)}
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

      <GroupFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        group={editing}
        onSaved={() => void loadAll()}
      />

      <GroupNodesMatrixDialog
        group={matrixGroup}
        nodes={nodes}
        onClose={() => setMatrixGroup(null)}
        onSaved={() => void loadAll()}
      />

      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleting(null);
          }
        }}
        title="删除用户组"
        description={`确认删除用户组「${deleting?.name ?? ""}」吗？若组内仍有成员将返回冲突错误。`}
        confirmLabel="确认删除"
        pending={deletePending}
        onConfirm={handleDelete}
      />
    </div>
  );
}
