import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Link2Icon,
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
import { Progress } from "@/components/ui/progress";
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
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { UserStatusBadge } from "@/components/shared/status-badge";
import { UserFormDialog } from "@/components/users/user-form-dialog";
import { UserSubDialog } from "@/components/users/user-sub-dialog";
import { api } from "@/lib/api-client";
import {
  formatBytes,
  formatUnixSeconds,
  getUserStatus,
} from "@/lib/format";
import type { UserGroup, UserResponse } from "@/types/api";

export function UsersPage() {
  const [users, setUsers] = useState<UserResponse[]>([]);
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<UserResponse | null>(null);
  const [subUser, setSubUser] = useState<UserResponse | null>(null);
  const [deleting, setDeleting] = useState<UserResponse | null>(null);
  const [deletePending, setDeletePending] = useState(false);
  const [togglingBanId, setTogglingBanId] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [userList, groupList] = await Promise.all([
        api.users.list(),
        api.groups.list(),
      ]);
      setUsers(userList);
      setGroups(groupList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载用户列表失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const groupMap = useMemo(
    () => new Map(groups.map((g) => [g.id, g.name])),
    [groups],
  );

  const handleToggleBan = async (user: UserResponse, nextBanned: boolean) => {
    setTogglingBanId(user.id);
    try {
      const updated = await api.users.update(user.id, { banned: nextBanned });
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      toast.success(
        nextBanned
          ? `用户 ${updated.username} 已封禁并下发踢出`
          : `用户 ${updated.username} 已解封`,
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "更新封禁状态失败");
    } finally {
      setTogglingBanId(null);
    }
  };

  const handleDelete = async () => {
    if (!deleting) {
      return;
    }
    setDeletePending(true);
    try {
      await api.users.delete(deleting.id);
      toast.success(`用户 ${deleting.username} 已删除`);
      setDeleting(null);
      await loadData();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除用户失败");
    } finally {
      setDeletePending(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">用户管理 (Users)</h1>
          <p className="text-sm text-muted-foreground">
            管理代理用户配额、到期时间、封禁状态及 Clash / sing-box / Base64 纯节点订阅链接。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void loadData()}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
          <Button
            size="sm"
            disabled={groups.length === 0}
            onClick={() => {
              setEditing(null);
              setFormOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            新增用户
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>用户列表</CardTitle>
          <CardDescription>共 {users.length} 名用户</CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex flex-col gap-3">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : users.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <UsersIcon />
                </EmptyMedia>
                <EmptyTitle>暂无用户</EmptyTitle>
                <EmptyDescription>
                  {groups.length === 0
                    ? "请先在“节点与用户组”页面创建至少一个用户组。"
                    : "点击新增用户创建订阅凭证并下发边缘节点鉴权。"}
                </EmptyDescription>
              </EmptyHeader>
              {groups.length > 0 ? (
                <EmptyContent>
                  <Button
                    size="sm"
                    onClick={() => {
                      setEditing(null);
                      setFormOpen(true);
                    }}
                  >
                    <PlusIcon data-icon="inline-start" />
                    新增用户
                  </Button>
                </EmptyContent>
              ) : null}
            </Empty>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>用户名</TableHead>
                  <TableHead>用户组</TableHead>
                  <TableHead>流量用量</TableHead>
                  <TableHead>到期时间</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>封禁</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((user) => {
                  const used = user.traffic_used_up + user.traffic_used_down;
                  const pct =
                    user.traffic_limit_bytes > 0
                      ? Math.min(100, Math.round((used / user.traffic_limit_bytes) * 100))
                      : 0;
                  const derivedStatus = getUserStatus(user);
                  return (
                    <TableRow key={user.id}>
                      <TableCell>
                        <div className="flex flex-col gap-0.5">
                          <div className="flex items-center gap-1.5">
                            <span className="font-medium">{user.username}</span>
                            {user.role === "admin" ? (
                              <Badge variant="secondary">admin</Badge>
                            ) : null}
                          </div>
                          {user.email ? (
                            <span className="text-xs text-muted-foreground">
                              {user.email}
                            </span>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline">
                          {groupMap.get(user.group_id) ?? user.group_id}
                        </Badge>
                      </TableCell>
                      <TableCell className="min-w-44">
                        <div className="flex flex-col gap-1">
                          <div className="flex justify-between text-xs">
                            <span>{formatBytes(used)}</span>
                            <span className="text-muted-foreground">
                              {user.traffic_limit_bytes > 0
                                ? formatBytes(user.traffic_limit_bytes)
                                : "无限"}
                            </span>
                          </div>
                          {user.traffic_limit_bytes > 0 ? (
                            <Progress value={pct} />
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs">
                        {formatUnixSeconds(user.expired_at)}
                      </TableCell>
                      <TableCell>
                        <UserStatusBadge status={derivedStatus} />
                      </TableCell>
                      <TableCell>
                        <Switch
                          aria-label={`封禁 ${user.username}`}
                          checked={user.banned}
                          disabled={togglingBanId === user.id}
                          onCheckedChange={(c) => void handleToggleBan(user, Boolean(c))}
                        />
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => setSubUser(user)}
                          >
                            <Link2Icon data-icon="inline-start" />
                            订阅
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`编辑 ${user.username}`}
                            onClick={() => {
                              setEditing(user);
                              setFormOpen(true);
                            }}
                          >
                            <PencilIcon />
                          </Button>
                          <Button
                            variant="destructive"
                            size="icon-xs"
                            aria-label={`删除 ${user.username}`}
                            onClick={() => setDeleting(user)}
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

      <UserFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        user={editing}
        groups={groups}
        onSaved={() => void loadData()}
      />

      <UserSubDialog
        user={subUser}
        onClose={() => setSubUser(null)}
        onUserUpdated={(updated) => {
          setSubUser(updated);
          setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
        }}
      />

      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleting(null);
          }
        }}
        title="删除用户"
        description={`确认删除用户「${deleting?.username ?? ""}」吗？该用户的订阅与边缘节点权限将被立即移除。`}
        confirmLabel="确认删除"
        pending={deletePending}
        onConfirm={handleDelete}
      />
    </div>
  );
}
