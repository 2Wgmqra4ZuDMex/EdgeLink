import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  ActivityIcon,
  AlertTriangleIcon,
  CalendarClockIcon,
  ClockIcon,
  GaugeIcon,
  KeyRoundIcon,
  Link2Icon,
  LockIcon,
  LogOutIcon,
  MegaphoneIcon,
  RefreshCwIcon,
  ServerIcon,
  ShieldIcon,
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  InputGroup,
  InputGroupAddon,
  InputGroupInput,
} from "@/components/ui/input-group";
import { Progress } from "@/components/ui/progress";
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
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { CopyButton } from "@/components/shared/copy-button";
import { ProtocolBadge, UserStatusBadge } from "@/components/shared/status-badge";
import {
  formatBytes,
  formatDateTime,
  formatUnixSeconds,
} from "@/lib/format";
import {
  formatPriceCents,
  formatResetRule,
  getExpirySummary,
  getUsagePercent,
} from "@/lib/portal-helpers";
import { portalApi } from "@/portal/portal-api-client";
import { usePortalAuth } from "@/portal/portal-auth-context";
import type { PortalNodeStatus } from "@/types/api";

export function PortalDashboardPage() {
  const { state, actions } = usePortalAuth();
  const me = state.me;

  const [nodes, setNodes] = useState<PortalNodeStatus[]>([]);
  const [nodesLoading, setNodesLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const [resetSubOpen, setResetSubOpen] = useState(false);
  const [resettingSub, setResettingSub] = useState(false);

  const [pwdDialogOpen, setPwdDialogOpen] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwdPending, setPwdPending] = useState(false);

  const loadNodes = useCallback(async () => {
    setNodesLoading(true);
    try {
      const list = await portalApi.nodes();
      setNodes(list);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载节点状态失败");
    } finally {
      setNodesLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadNodes();
  }, [loadNodes]);

  const handleRefreshAll = async () => {
    setRefreshing(true);
    try {
      await Promise.all([actions.refreshMe(), loadNodes()]);
      toast.success("账户与节点状态已刷新");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "刷新失败");
    } finally {
      setRefreshing(false);
    }
  };

  const handleResetSubToken = async () => {
    setResettingSub(true);
    try {
      const res = await portalApi.resetSubToken();
      actions.updateMe(res.user);
      setResetSubOpen(false);
      toast.success("订阅链接已重置，旧链接已立即失效");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "重置订阅链接失败");
    } finally {
      setResettingSub(false);
    }
  };

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    if (!currentPassword || !newPassword) {
      toast.error("请填写当前密码与新密码");
      return;
    }
    if (newPassword.length < 6 || newPassword.length > 72) {
      toast.error("新密码长度需在 6 到 72 个字符之间");
      return;
    }
    if (newPassword !== confirmPassword) {
      toast.error("两次输入的新密码不一致");
      return;
    }

    setPwdPending(true);
    try {
      await actions.changePassword(currentPassword, newPassword);
      toast.success("密码已修改，旧登录凭证已失效");
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPwdDialogOpen(false);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "修改密码失败");
    } finally {
      setPwdPending(false);
    }
  };

  const onlineCount = useMemo(
    () => nodes.filter((n) => n.online).length,
    [nodes],
  );

  if (!me) {
    return (
      <div className="flex min-h-screen items-center justify-center gap-2 text-sm text-muted-foreground">
        <Spinner />
        <span>正在加载用户信息...</span>
      </div>
    );
  }

  const usedBytes = me.traffic_used_up + me.traffic_used_down;
  const usagePercent = getUsagePercent(usedBytes, me.traffic_limit_bytes);
  const expirySummary = getExpirySummary(me.expired_at);
  const canAccessSubscription = Boolean(me.sub_token) && !me.pending_plan && !me.banned;

  const clashUrl = canAccessSubscription && me.sub_token
    ? `${window.location.origin}/sub/${encodeURIComponent(me.sub_token)}?format=clash`
    : "";
  const singboxUrl = canAccessSubscription && me.sub_token
    ? `${window.location.origin}/sub/${encodeURIComponent(me.sub_token)}?format=sing-box`
    : "";
  const uriUrl = canAccessSubscription && me.sub_token
    ? `${window.location.origin}/sub/${encodeURIComponent(me.sub_token)}?format=uri`
    : "";

  return (
    <div className="min-h-screen bg-muted/20">
      <header className="border-b bg-background">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex size-9 items-center justify-center rounded-lg bg-primary text-primary-foreground">
              <ShieldIcon />
            </div>
            <div className="flex flex-col">
              <div className="flex items-center gap-2">
                <span className="font-semibold">{me.site_title || "EdgeLink"}</span>
                <UserStatusBadge status={me.status} />
              </div>
              <span className="text-xs text-muted-foreground">
                当前登录：{me.username}
                {me.email ? ` (${me.email})` : ""}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => setPwdDialogOpen(true)}
            >
              <KeyRoundIcon data-icon="inline-start" />
              修改密码
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={refreshing}
              onClick={() => void handleRefreshAll()}
            >
              {refreshing ? (
                <Spinner data-icon="inline-start" />
              ) : (
                <RefreshCwIcon data-icon="inline-start" />
              )}
              刷新
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void actions.logout()}
            >
              <LogOutIcon data-icon="inline-start" />
              退出登录
            </Button>
          </div>
        </div>
      </header>

      <main className="mx-auto flex max-w-6xl flex-col gap-6 px-4 py-6 sm:px-6">
        {me.announcement?.trim() ? (
          <Alert>
            <MegaphoneIcon />
            <AlertTitle>站点公告</AlertTitle>
            <AlertDescription className="whitespace-pre-line">
              {me.announcement}
            </AlertDescription>
          </Alert>
        ) : null}

        {me.status === "banned" ? (
          <Alert variant="destructive">
            <AlertTriangleIcon />
            <AlertTitle>账号已被封禁</AlertTitle>
            <AlertDescription>
              您的账号当前处于封禁状态，订阅拉取与节点连接已暂停，请联系管理员处理。
            </AlertDescription>
          </Alert>
        ) : null}

        {me.status === "pending_plan" ? (
          <Alert>
            <LockIcon />
            <AlertTitle>账号待分配套餐</AlertTitle>
            <AlertDescription>
              您已成功注册并登录，目前处于隔离等待状态。请联系管理员为您分配套餐后，即可解锁订阅链接与可用节点列表。
            </AlertDescription>
          </Alert>
        ) : null}

        {me.status === "expired" ? (
          <Alert variant="destructive">
            <AlertTriangleIcon />
            <AlertTitle>套餐已过期</AlertTitle>
            <AlertDescription>
              您的订阅已于 {formatUnixSeconds(me.expired_at)} 到期，节点鉴权已暂停，请联系管理员续期。
            </AlertDescription>
          </Alert>
        ) : null}

        {me.status === "quota_exceeded" ? (
          <Alert variant="destructive">
            <AlertTriangleIcon />
            <AlertTitle>当期流量已耗尽</AlertTitle>
            <AlertDescription>
              您在本周期内已达到流量上限（{formatBytes(me.traffic_limit_bytes)}），请等待下次自动重置或联系管理员扩容。
            </AlertDescription>
          </Alert>
        ) : null}

        {me.status === "active" && expirySummary.state === "expiring_soon" ? (
          <Alert>
            <ClockIcon />
            <AlertTitle>套餐即将到期</AlertTitle>
            <AlertDescription>
              {expirySummary.label}（到期时间：{formatUnixSeconds(me.expired_at)}），请及时联系管理员续期以免影响使用。
            </AlertDescription>
          </Alert>
        ) : null}

        <div className="grid gap-4 md:grid-cols-3">
          <Card>
            <CardHeader>
              <CardDescription className="flex items-center gap-1.5">
                <CalendarClockIcon className="size-4" />
                当前套餐与到期时间
              </CardDescription>
              <CardTitle className="text-lg">
                {me.plan?.name ?? (me.pending_plan ? "待分配套餐" : "自定义授权")}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-1.5 text-sm">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">到期时间</span>
                <span className="font-medium">{formatUnixSeconds(me.expired_at)}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">状态倒计时</span>
                <Badge
                  variant={
                    expirySummary.state === "expired"
                      ? "destructive"
                      : expirySummary.state === "expiring_soon"
                        ? "secondary"
                        : "outline"
                  }
                >
                  {expirySummary.label}
                </Badge>
              </div>
              {me.group ? (
                <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                  <span>所属分组：{me.group.name}</span>
                  <span>
                    {me.group.device_limit > 0 ? `${me.group.device_limit} 台设备` : "不限设备"}
                  </span>
                </div>
              ) : null}
              {me.plan && me.plan.price_cents > 0 ? (
                <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                  <span>参考价格</span>
                  <span>{formatPriceCents(me.plan.price_cents, me.plan.currency)}</span>
                </div>
              ) : null}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardDescription className="flex items-center gap-1.5">
                <GaugeIcon className="size-4" />
                当期流量用量
              </CardDescription>
              <CardTitle className="text-lg">
                {formatBytes(usedBytes)} /{" "}
                {me.traffic_limit_bytes > 0 ? formatBytes(me.traffic_limit_bytes) : "无限"}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-2 text-sm">
              {me.traffic_limit_bytes > 0 ? (
                <div className="flex flex-col gap-1">
                  <Progress value={usagePercent} />
                  <div className="flex justify-between text-xs text-muted-foreground">
                    <span>已使用 {usagePercent}%</span>
                    <span>
                      剩余 {formatBytes(Math.max(0, me.traffic_limit_bytes - usedBytes))}
                    </span>
                  </div>
                </div>
              ) : (
                <span className="text-xs text-muted-foreground">当前套餐不限制总流量</span>
              )}
              <div className="flex justify-between text-xs text-muted-foreground">
                <span>上行：{formatBytes(me.traffic_used_up)}</span>
                <span>下行：{formatBytes(me.traffic_used_down)}</span>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardDescription className="flex items-center gap-1.5">
                <ActivityIcon className="size-4" />
                月度重置周期
              </CardDescription>
              <CardTitle className="text-lg">
                {formatResetRule(me.reset_strategy, me.reset_day)}
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-1.5 text-sm">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">下次重置</span>
                <span className="text-xs font-medium">
                  {me.next_traffic_reset_at
                    ? formatDateTime(me.next_traffic_reset_at)
                    : "不自动重置"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">上次重置</span>
                <span className="text-xs">
                  {me.last_traffic_reset_at ? formatDateTime(me.last_traffic_reset_at) : "—"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                <span>计费时区</span>
                <span>{me.timezone || "Asia/Shanghai"}</span>
              </div>
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
            <div className="flex flex-col gap-1">
              <CardTitle className="flex items-center gap-2">
                <Link2Icon className="size-4" />
                一键订阅链接
              </CardTitle>
              <CardDescription>
                支持 Clash / Mihomo、sing-box 与通用 Base64 URI 订阅；请勿泄露个人订阅地址。
              </CardDescription>
            </div>
            {canAccessSubscription ? (
              <Button
                variant="destructive"
                size="sm"
                onClick={() => setResetSubOpen(true)}
              >
                <RefreshCwIcon data-icon="inline-start" />
                重置订阅链接
              </Button>
            ) : null}
          </CardHeader>
          <CardContent>
            {!canAccessSubscription ? (
              <Empty>
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <LockIcon />
                  </EmptyMedia>
                  <EmptyTitle>暂不可获取订阅链接</EmptyTitle>
                  <EmptyDescription>
                    {me.banned
                      ? "账号已被封禁，订阅访问已停用。"
                      : "管理员为您分配套餐后，此处将自动开放 Clash / sing-box / Base64 订阅地址。"}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <FieldGroup>
                <Field>
                  <FieldLabel htmlFor="portal-sub-clash">Clash / Mihomo YAML</FieldLabel>
                  <InputGroup>
                    <InputGroupInput id="portal-sub-clash" value={clashUrl} readOnly />
                    <InputGroupAddon align="inline-end">
                      <CopyButton
                        value={clashUrl}
                        label="复制"
                        variant="ghost"
                        size="xs"
                        successMessage="Clash 订阅链接已复制"
                      />
                    </InputGroupAddon>
                  </InputGroup>
                </Field>

                <Field>
                  <FieldLabel htmlFor="portal-sub-singbox">sing-box JSON (outbounds)</FieldLabel>
                  <InputGroup>
                    <InputGroupInput id="portal-sub-singbox" value={singboxUrl} readOnly />
                    <InputGroupAddon align="inline-end">
                      <CopyButton
                        value={singboxUrl}
                        label="复制"
                        variant="ghost"
                        size="xs"
                        successMessage="sing-box 订阅链接已复制"
                      />
                    </InputGroupAddon>
                  </InputGroup>
                </Field>

                <Field>
                  <FieldLabel htmlFor="portal-sub-uri">Base64 URI 列表</FieldLabel>
                  <InputGroup>
                    <InputGroupInput id="portal-sub-uri" value={uriUrl} readOnly />
                    <InputGroupAddon align="inline-end">
                      <CopyButton
                        value={uriUrl}
                        label="复制"
                        variant="ghost"
                        size="xs"
                        successMessage="Base64 URI 订阅链接已复制"
                      />
                    </InputGroupAddon>
                  </InputGroup>
                </Field>
              </FieldGroup>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
            <div className="flex flex-col gap-1">
              <CardTitle className="flex items-center gap-2">
                <ServerIcon className="size-4" />
                可用节点状态
              </CardTitle>
              <CardDescription>
                实时展示当前套餐已授权线路的在线健康状态（已脱敏，不显示底层服务器地址）。
              </CardDescription>
            </div>
            <Badge variant={onlineCount > 0 ? "default" : "secondary"}>
              在线 {onlineCount} / {nodes.length}
            </Badge>
          </CardHeader>
          <CardContent>
            {nodesLoading ? (
              <div className="flex flex-col gap-2">
                <Skeleton className="h-10 w-full" />
                <Skeleton className="h-10 w-full" />
              </div>
            ) : nodes.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <ServerIcon />
                  </EmptyMedia>
                  <EmptyTitle>暂无可见节点</EmptyTitle>
                  <EmptyDescription>
                    {me.pending_plan
                      ? "账号分配套餐后将显示授权线路在线状态。"
                      : "当前分组暂未绑定可见节点，请稍后刷新或联系管理员。"}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>节点名称</TableHead>
                    <TableHead>地区</TableHead>
                    <TableHead>协议</TableHead>
                    <TableHead>计费倍率</TableHead>
                    <TableHead>标签</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead>最近心跳</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {nodes.map((node) => (
                    <TableRow key={node.id}>
                      <TableCell className="font-medium">{node.name}</TableCell>
                      <TableCell>
                        <Badge variant="outline">{node.region || "—"}</Badge>
                      </TableCell>
                      <TableCell>
                        <ProtocolBadge protocol={node.protocol} />
                      </TableCell>
                      <TableCell className="text-xs">x{node.rate}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {node.tags.length > 0 ? (
                            node.tags.map((tag) => (
                              <Badge key={tag} variant="outline">
                                {tag}
                              </Badge>
                            ))
                          ) : (
                            <span className="text-xs text-muted-foreground">—</span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={node.online ? "default" : "secondary"}>
                          {node.online ? "在线" : "离线"}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {formatDateTime(node.last_seen_at ?? undefined)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      </main>

      <ConfirmDialog
        open={resetSubOpen}
        onOpenChange={setResetSubOpen}
        title="重置个人订阅链接"
        description="重置后，您当前的所有旧订阅链接将立即失效，需要在客户端中更新为新链接。确认继续吗？"
        confirmLabel="确认重置"
        pending={resettingSub}
        onConfirm={handleResetSubToken}
      />

      <Dialog open={pwdDialogOpen} onOpenChange={setPwdDialogOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>修改登录密码</DialogTitle>
            <DialogDescription>
              修改密码后，其他设备上的旧登录凭证将立即失效，当前会话将自动刷新。
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={(e) => void handleChangePassword(e)} className="flex flex-col gap-4">
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="portal-cur-pwd">当前密码</FieldLabel>
                <Input
                  id="portal-cur-pwd"
                  type="password"
                  autoComplete="current-password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="portal-new-pwd">新密码 (6–72 位)</FieldLabel>
                <Input
                  id="portal-new-pwd"
                  type="password"
                  autoComplete="new-password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="portal-confirm-pwd">确认新密码</FieldLabel>
                <Input
                  id="portal-confirm-pwd"
                  type="password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                />
              </Field>
            </FieldGroup>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={pwdPending}
                onClick={() => setPwdDialogOpen(false)}
              >
                取消
              </Button>
              <Button type="submit" disabled={pwdPending}>
                {pwdPending ? <Spinner data-icon="inline-start" /> : null}
                确认修改
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
