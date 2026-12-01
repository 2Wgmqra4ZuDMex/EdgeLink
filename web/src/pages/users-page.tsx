import { useCallback, useEffect, useMemo, useState } from "react";
import {
  HistoryIcon,
  Link2Icon,
  PackagePlusIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCcwIcon,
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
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
import { AssignPlanDialog } from "@/components/users/assign-plan-dialog";
import { UserFormDialog } from "@/components/users/user-form-dialog";
import { UserSubDialog } from "@/components/users/user-sub-dialog";
import { api } from "@/lib/api-client";
import {
  formatBytes,
  formatDateTime,
  formatUnixSeconds,
  getUserStatus,
} from "@/lib/format";
import {
  PENDING_PLAN_GROUP_ID,
  formatResetRule,
  getUsagePercent,
} from "@/lib/portal-helpers";
import type {
  PlanWithStats,
  TrafficResetLog,
  UserGroup,
  UserResponse,
} from "@/types/api";

function formatResetReason(reason: string): string {
  switch (reason) {
    case "scheduled":
      return "定时重置";
    case "manual":
      return "手动清零";
    case "assign_plan":
      return "分配套餐";
    default:
      return reason || "重置";
  }
}

export function UsersPage() {
  const [users, setUsers] = useState<UserResponse[]>([]);
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [plans, setPlans] = useState<PlanWithStats[]>([]);
  const [loading, setLoading] = useState(true);
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<UserResponse | null>(null);
  const [assigningUser, setAssigningUser] = useState<UserResponse | null>(null);
  const [resettingUser, setResettingUser] = useState<UserResponse | null>(null);
  const [resetPending, setResetPending] = useState(false);
  const [logsUser, setLogsUser] = useState<UserResponse | null>(null);
  const [resetLogs, setResetLogs] = useState<TrafficResetLog[]>([]);
  const [logsLoading, setLogsLoading] = useState(false);
  const [subUser, setSubUser] = useState<UserResponse | null>(null);
  const [deleting, setDeleting] = useState<UserResponse | null>(null);
  const [deletePending, setDeletePending] = useState(false);
  const [togglingBanId, setTogglingBanId] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [userList, groupList, planList] = await Promise.all([
        api.users.list(),
        api.groups.list(),
        api.plans.list(),
      ]);
      setUsers(userList);
      setGroups(groupList);
      setPlans(planList);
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
  const planMap = useMemo(
    () => new Map(plans.map((p) => [p.id, p])),
    [plans],
  );
  const assignableGroups = useMemo(
    () => groups.filter((g) => g.id !== PENDING_PLAN_GROUP_ID),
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

  const handleResetTraffic = async () => {
    if (!resettingUser) {
      return;
    }
    setResetPending(true);
    try {
      const updated = await api.users.resetTraffic(resettingUser.id, "manual");
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      toast.success(`已清零用户「${updated.username}」的当期流量并同步边缘节点`);
      setResettingUser(null);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "清零流量失败");
    } finally {
      setResetPending(false);
    }
  };

  const handleOpenLogs = async (user: UserResponse) => {
    setLogsUser(user);
    setResetLogs([]);
    setLogsLoading(true);
    try {
      const logs = await api.users.resetLogs(user.id, 50);
      setResetLogs(logs);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载流量重置日志失败");
    } finally {
      setLogsLoading(false);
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
            管理代理用户套餐分配、月度重置周期、手动清零、到期时间及纯节点订阅链接。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void loadData()}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
          <Button
            size="sm"
            disabled={assignableGroups.length === 0}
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
                  {assignableGroups.length === 0
                    ? "请先在“用户组”页面创建至少一个普通用户组。"
                    : "点击新增用户创建订阅凭证并下发边缘节点鉴权。"}
                </EmptyDescription>
              </EmptyHeader>
              {assignableGroups.length > 0 ? (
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
                  <TableHead>用户组 / 套餐</TableHead>
                  <TableHead>流量用量与重置周期</TableHead>
                  <TableHead>到期时间</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>封禁</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((user) => {
                  const used = user.traffic_used_up + user.traffic_used_down;
                  const pct = getUsagePercent(used, user.traffic_limit_bytes);
                  const derivedStatus = getUserStatus(user);
                  const assignedPlan = user.plan_id ? planMap.get(user.plan_id) : null;
                  const isPending =
                    user.pending_plan || user.group_id === PENDING_PLAN_GROUP_ID;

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
                        <div className="flex flex-col items-start gap-1">
                          <Badge variant="outline">
                            {groupMap.get(user.group_id) ?? user.group_id}
                          </Badge>
                          {isPending ? (
                            <Badge variant="secondary">待分配套餐</Badge>
                          ) : assignedPlan ? (
                            <Badge variant="secondary">{assignedPlan.name}</Badge>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="min-w-48">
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
                          <div className="flex flex-col text-xs text-muted-foreground">
                            <span>{formatResetRule(user.reset_strategy, user.reset_day)}</span>
                            {user.next_traffic_reset_at ? (
                              <span>
                                下次重置: {formatDateTime(user.next_traffic_reset_at)}
                              </span>
                            ) : null}
                          </div>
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
                        <div className="flex flex-wrap items-center justify-end gap-1.5">
                          <Button
                            variant={isPending ? "default" : "outline"}
                            size="xs"
                            disabled={plans.length === 0}
                            title={
                              plans.length === 0
                                ? "请先在“套餐与前台”创建套餐模板"
                                : undefined
                            }
                            onClick={() => setAssigningUser(user)}
                          >
                            <PackagePlusIcon data-icon="inline-start" />
                            {isPending || !user.plan_id ? "分配套餐" : "续期/换套餐"}
                          </Button>
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => setResettingUser(user)}
                          >
                            <RotateCcwIcon data-icon="inline-start" />
                            重置流量
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`重置记录 ${user.username}`}
                            title="查看流量重置记录"
                            onClick={() => void handleOpenLogs(user)}
                          >
                            <HistoryIcon />
                          </Button>
                          <Button
                            variant="outline"
                            size="xs"
                            disabled={isPending}
                            title={
                              isPending
                                ? "待分配套餐用户暂不可拉取订阅"
                                : undefined
                            }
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

      <AssignPlanDialog
        open={assigningUser !== null}
        onOpenChange={(open) => {
          if (!open) {
            setAssigningUser(null);
          }
        }}
        user={assigningUser}
        plans={plans}
        groups={groups}
        onAssigned={() => void loadData()}
      />

      <UserSubDialog
        user={subUser}
        onClose={() => setSubUser(null)}
        onUserUpdated={(updated) => {
          setSubUser(updated);
          setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
        }}
      />

      <Dialog
        open={logsUser !== null}
        onOpenChange={(open) => {
          if (!open) {
            setLogsUser(null);
          }
        }}
      >
        <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>流量重置记录 — {logsUser?.username ?? ""}</DialogTitle>
            <DialogDescription>
              展示最近 50 条定时重置、手动清零与分配套餐清零审计记录。
            </DialogDescription>
          </DialogHeader>

          {logsLoading ? (
            <div className="flex flex-col gap-2 py-4">
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
            </div>
          ) : resetLogs.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <HistoryIcon />
                </EmptyMedia>
                <EmptyTitle>暂无重置记录</EmptyTitle>
                <EmptyDescription>该用户尚未发生过流量清零事件。</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>重置时间</TableHead>
                  <TableHead>触发方式</TableHead>
                  <TableHead>重置策略</TableHead>
                  <TableHead>清零前上行</TableHead>
                  <TableHead>清零前下行</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {resetLogs.map((log) => (
                  <TableRow key={log.id}>
                    <TableCell className="text-xs">
                      {formatDateTime(log.reset_at)}
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline">{formatResetReason(log.reason)}</Badge>
                    </TableCell>
                    <TableCell className="text-xs">
                      {log.reset_strategy === "fixed_day"
                        ? "每月固定日 00:00 重置"
                        : formatResetRule(log.reset_strategy)}
                    </TableCell>
                    <TableCell className="text-xs">
                      {formatBytes(log.prev_traffic_up)}
                    </TableCell>
                    <TableCell className="text-xs">
                      {formatBytes(log.prev_traffic_down)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}

          <DialogFooter>
            <Button type="button" onClick={() => setLogsUser(null)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={resettingUser !== null}
        onOpenChange={(open) => {
          if (!open) {
            setResettingUser(null);
          }
        }}
        title="手动清零用户流量"
        description={`确认立即清零「${resettingUser?.username ?? ""}」的当期上行/下行流量计数器吗？将同步写入重置日志并通知关联边缘服务器恢复或刷新权限。`}
        confirmLabel="确认清零"
        destructive={false}
        pending={resetPending}
        onConfirm={handleResetTraffic}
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
