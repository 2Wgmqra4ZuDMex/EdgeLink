import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  DicesIcon,
  EraserIcon,
  ExternalLinkIcon,
  PackageIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  SaveIcon,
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
  Field,
  FieldContent,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  InputGroup,
  InputGroupAddon,
  InputGroupInput,
} from "@/components/ui/input-group";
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
import { Textarea } from "@/components/ui/textarea";
import { PlanFormDialog } from "@/components/plans/plan-form-dialog";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { CopyButton } from "@/components/shared/copy-button";
import { buildPortalUrl, normalizePortalPath } from "@/lib/admin-path";
import { api } from "@/lib/api-client";
import { formatBytes } from "@/lib/format";
import {
  PENDING_PLAN_GROUP_ID,
  formatPriceCents,
  formatResetRule,
} from "@/lib/portal-helpers";
import type { PlanWithStats, PortalSettingsView, UserGroup } from "@/types/api";

const PRESET_TIMEZONES = [
  { label: "Asia/Shanghai (北京时间 UTC+8)", value: "Asia/Shanghai" },
  { label: "Asia/Hong_Kong (香港时间 UTC+8)", value: "Asia/Hong_Kong" },
  { label: "Asia/Tokyo (东京时间 UTC+9)", value: "Asia/Tokyo" },
  { label: "Asia/Singapore (新加坡时间 UTC+8)", value: "Asia/Singapore" },
  { label: "UTC (协调世界时)", value: "UTC" },
  { label: "America/Los_Angeles (美西时间)", value: "America/Los_Angeles" },
  { label: "Europe/London (伦敦时间)", value: "Europe/London" },
  { label: "自定义 IANA 时区...", value: "__custom__" },
];

function generateInviteCode(length = 10): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = new Uint8Array(length);
  window.crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

export function PlansPage() {
  const [tab, setTab] = useState("plans");
  const [plans, setPlans] = useState<PlanWithStats[]>([]);
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [settings, setSettings] = useState<PortalSettingsView | null>(null);
  const [loading, setLoading] = useState(true);

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<PlanWithStats | null>(null);
  const [deleting, setDeleting] = useState<PlanWithStats | null>(null);
  const [deletePending, setDeletePending] = useState(false);

  const [portalEnabled, setPortalEnabled] = useState(false);
  const [portalPath, setPortalPath] = useState("/portal");
  const [siteTitle, setSiteTitle] = useState("EdgeLink");
  const [announcement, setAnnouncement] = useState("");
  const [registrationEnabled, setRegistrationEnabled] = useState(false);
  const [inviteCodeInput, setInviteCodeInput] = useState("");
  const [timezoneSelect, setTimezoneSelect] = useState("Asia/Shanghai");
  const [customTimezone, setCustomTimezone] = useState("");
  const [savingSettings, setSavingSettings] = useState(false);
  const [clearInviteOpen, setClearInviteOpen] = useState(false);
  const [clearingInvite, setClearingInvite] = useState(false);

  const applySettingsForm = useCallback((cfg: PortalSettingsView) => {
    setSettings(cfg);
    setPortalEnabled(cfg.enabled);
    setPortalPath(normalizePortalPath(cfg.portal_path));
    setSiteTitle(cfg.site_title || "EdgeLink");
    setAnnouncement(cfg.announcement || "");
    setRegistrationEnabled(cfg.registration_enabled);
    setInviteCodeInput("");
    const tz = cfg.timezone || "Asia/Shanghai";
    const isPreset = PRESET_TIMEZONES.some(
      (item) => item.value !== "__custom__" && item.value === tz,
    );
    if (isPreset) {
      setTimezoneSelect(tz);
      setCustomTimezone("");
    } else {
      setTimezoneSelect("__custom__");
      setCustomTimezone(tz);
    }
  }, []);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [planList, groupList, portalCfg] = await Promise.all([
        api.plans.list(),
        api.groups.list(),
        api.portal.getSettings(),
      ]);
      setPlans(planList);
      setGroups(groupList);
      applySettingsForm(portalCfg);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载套餐与前台设置失败");
    } finally {
      setLoading(false);
    }
  }, [applySettingsForm]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const groupMap = useMemo(
    () => new Map(groups.map((g) => [g.id, g.name])),
    [groups],
  );
  const eligibleGroups = useMemo(
    () => groups.filter((g) => g.id !== PENDING_PLAN_GROUP_ID),
    [groups],
  );

  const effectivePortalUrl = buildPortalUrl(portalPath);

  const handleDeletePlan = async () => {
    if (!deleting) {
      return;
    }
    setDeletePending(true);
    try {
      await api.plans.delete(deleting.id);
      toast.success(`套餐「${deleting.name}」已删除`);
      setDeleting(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除套餐失败");
    } finally {
      setDeletePending(false);
    }
  };

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    const trimmedPath = portalPath.trim();
    if (!trimmedPath || trimmedPath === "/") {
      toast.error("前台路径不能为空，且不可设为根路径 /");
      return;
    }
    if (
      trimmedPath.includes("//") ||
      trimmedPath.includes("?") ||
      trimmedPath.includes("#") ||
      trimmedPath.includes("\\") ||
      /[\s\p{Cc}]/u.test(trimmedPath) ||
      trimmedPath.split("/").some((seg) => seg === "." || seg === "..")
    ) {
      toast.error("前台路径格式无效，不能包含 //、?、#、\\、空白或点号路径段");
      return;
    }
    const effectiveTimezone =
      timezoneSelect === "__custom__" ? customTimezone.trim() : timezoneSelect;
    if (!effectiveTimezone) {
      toast.error("请选择或填写有效的 IANA 时区名称");
      return;
    }

    setSavingSettings(true);
    try {
      const updated = await api.portal.updateSettings({
        enabled: portalEnabled,
        portal_path: normalizePortalPath(trimmedPath),
        site_title: siteTitle.trim() || "EdgeLink",
        announcement,
        registration_enabled: registrationEnabled,
        invite_code: inviteCodeInput.trim() ? inviteCodeInput.trim() : undefined,
        timezone: effectiveTimezone,
      });
      applySettingsForm(updated);
      toast.success("用户自助前台设置已保存");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存前台设置失败");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleClearInviteCode = async () => {
    setClearingInvite(true);
    try {
      const updated = await api.portal.updateSettings({ clear_invite_code: true });
      applySettingsForm(updated);
      setClearInviteOpen(false);
      toast.success("熟人注册口令已清除");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "清除注册口令失败");
    } finally {
      setClearingInvite(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">套餐与前台 (Plans & Portal)</h1>
          <p className="text-sm text-muted-foreground">
            管理可复用套餐模板与月度流量重置规则，并配置独立路径的用户自助前台及熟人注册口令。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void loadAll()}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
          {tab === "plans" ? (
            <Button
              size="sm"
              disabled={eligibleGroups.length === 0}
              onClick={() => {
                setEditing(null);
                setFormOpen(true);
              }}
            >
              <PlusIcon data-icon="inline-start" />
              新增套餐
            </Button>
          ) : null}
        </div>
      </div>

      <Tabs value={tab} onValueChange={(v) => setTab(String(v))}>
        <TabsList>
          <TabsTrigger value="plans">套餐管理 ({plans.length})</TabsTrigger>
          <TabsTrigger value="portal">
            用户自助前台设置 ({portalEnabled ? "已开启" : "已关闭"})
          </TabsTrigger>
        </TabsList>

        <TabsContent value="plans" className="pt-2">
          <Card>
            <CardHeader>
              <CardTitle>可复用套餐列表</CardTitle>
              <CardDescription>
                共 {plans.length} 个套餐 · 分配套餐时将同步用户的用户组、月度流量限额、到期时间与重置周期。
              </CardDescription>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : plans.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <PackageIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无套餐</EmptyTitle>
                    <EmptyDescription>
                      {eligibleGroups.length === 0
                        ? "请先在“用户组”页面创建普通用户组，再来创建可复用套餐。"
                        : "创建一个套餐模板，方便快速为熟人账号分配或续期流量与有效期。"}
                    </EmptyDescription>
                  </EmptyHeader>
                  {eligibleGroups.length > 0 ? (
                    <EmptyContent>
                      <Button
                        size="sm"
                        onClick={() => {
                          setEditing(null);
                          setFormOpen(true);
                        }}
                      >
                        <PlusIcon data-icon="inline-start" />
                        新增套餐
                      </Button>
                    </EmptyContent>
                  ) : null}
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>套餐名称</TableHead>
                      <TableHead>目标用户组</TableHead>
                      <TableHead>月度流量</TableHead>
                      <TableHead>重置规则</TableHead>
                      <TableHead>默认有效期</TableHead>
                      <TableHead>参考价格</TableHead>
                      <TableHead>使用人数</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {plans.map((plan) => (
                      <TableRow key={plan.id}>
                        <TableCell>
                          <div className="flex flex-col gap-0.5">
                            <div className="flex items-center gap-1.5">
                              <span className="font-medium">{plan.name}</span>
                              {!plan.visible ? (
                                <Badge variant="outline">已隐藏</Badge>
                              ) : null}
                            </div>
                            {plan.description ? (
                              <span className="text-xs text-muted-foreground">
                                {plan.description}
                              </span>
                            ) : null}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">
                            {groupMap.get(plan.group_id) ?? plan.group_id}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-sm">
                          {plan.traffic_limit_bytes > 0
                            ? formatBytes(plan.traffic_limit_bytes)
                            : "无限"}
                        </TableCell>
                        <TableCell className="text-xs">
                          {formatResetRule(plan.reset_strategy, plan.reset_day)}
                        </TableCell>
                        <TableCell className="text-xs">
                          {plan.duration_days > 0 ? `${plan.duration_days} 天` : "永不过期"}
                        </TableCell>
                        <TableCell className="text-xs">
                          {formatPriceCents(plan.price_cents, plan.currency)}
                        </TableCell>
                        <TableCell>
                          <Badge variant="secondary">{plan.user_count} 人</Badge>
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`编辑套餐 ${plan.name}`}
                              onClick={() => {
                                setEditing(plan);
                                setFormOpen(true);
                              }}
                            >
                              <PencilIcon />
                            </Button>
                            <Button
                              variant="destructive"
                              size="icon-xs"
                              aria-label={`删除套餐 ${plan.name}`}
                              onClick={() => setDeleting(plan)}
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

        <TabsContent value="portal" className="pt-2">
          <Card>
            <CardHeader>
              <CardTitle>用户自助前台配置</CardTitle>
              <CardDescription>
                配置独立路径前台、自助注册开关、AES-256-GCM 加密的熟人注册口令与月度重置计费时区。
              </CardDescription>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-12 w-full" />
                  <Skeleton className="h-12 w-full" />
                  <Skeleton className="h-24 w-full" />
                </div>
              ) : (
                <form
                  onSubmit={(e) => void handleSaveSettings(e)}
                  className="flex flex-col gap-6"
                >
                  <Alert>
                    <AlertTitle>隐身安全隔离说明</AlertTitle>
                    <AlertDescription>
                      无论前台是否开启，中心服务器根路径 <code>/</code> 始终保持隐身 404；前台与管理员后台采用完全隔离的签发凭证，且前台页面与公开接口绝不会暴露后台管理路径或注册口令明文。
                    </AlertDescription>
                  </Alert>

                  <FieldGroup>
                    <Field orientation="horizontal">
                      <FieldContent>
                        <FieldLabel htmlFor="portal-enabled">开启用户自助前台</FieldLabel>
                        <FieldDescription>
                          关闭时访问该前台路径将直接返回隐身 404（不影响管理员后台与订阅链接）。
                        </FieldDescription>
                      </FieldContent>
                      <Switch
                        id="portal-enabled"
                        checked={portalEnabled}
                        onCheckedChange={(c) => setPortalEnabled(Boolean(c))}
                      />
                    </Field>

                    <div className="grid gap-4 sm:grid-cols-2">
                      <Field>
                        <FieldLabel htmlFor="portal-path">前台访问路径</FieldLabel>
                        <Input
                          id="portal-path"
                          value={portalPath}
                          onChange={(e) => setPortalPath(e.target.value)}
                          placeholder="/portal"
                        />
                        <FieldDescription>
                          默认 <code>/portal</code>；禁止设为 <code>/</code> 或与管理路径/系统前缀（/api、/sub、/agent、/healthz）重叠。
                        </FieldDescription>
                      </Field>

                      <Field>
                        <FieldLabel>前台访问地址预览</FieldLabel>
                        <InputGroup>
                          <InputGroupInput value={effectivePortalUrl} readOnly />
                          <InputGroupAddon align="inline-end">
                            <CopyButton
                              value={effectivePortalUrl}
                              variant="ghost"
                              size="xs"
                              successMessage="前台地址已复制"
                            />
                          </InputGroupAddon>
                        </InputGroup>
                        <div className="flex items-center justify-between gap-2 pt-1">
                          <span className="text-xs text-muted-foreground">
                            {portalEnabled ? "保存后可通过此地址访问" : "当前未开启，访问将返回 404"}
                          </span>
                          {settings?.enabled ? (
                            <Button
                              variant="outline"
                              size="xs"
                              nativeButton={false}
                              render={
                                <a
                                  href={buildPortalUrl(settings.portal_path)}
                                  target="_blank"
                                  rel="noreferrer"
                                />
                              }
                            >
                              <ExternalLinkIcon data-icon="inline-start" />
                              打开前台
                            </Button>
                          ) : null}
                        </div>
                      </Field>
                    </div>

                    <div className="grid gap-4 sm:grid-cols-2">
                      <Field>
                        <FieldLabel htmlFor="portal-site-title">前台站点标题</FieldLabel>
                        <Input
                          id="portal-site-title"
                          value={siteTitle}
                          onChange={(e) => setSiteTitle(e.target.value)}
                          placeholder="EdgeLink"
                        />
                      </Field>

                      <Field>
                        <FieldLabel htmlFor="portal-timezone">月度重置计费时区</FieldLabel>
                        <Select
                          items={PRESET_TIMEZONES}
                          value={timezoneSelect}
                          onValueChange={(v) => setTimezoneSelect(v ?? "Asia/Shanghai")}
                        >
                          <SelectTrigger id="portal-timezone" className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent alignItemWithTrigger={false}>
                            <SelectGroup>
                              {PRESET_TIMEZONES.map((item) => (
                                <SelectItem key={item.value} value={item.value}>
                                  {item.label}
                                </SelectItem>
                              ))}
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                        {timezoneSelect === "__custom__" ? (
                          <Input
                            className="mt-2"
                            value={customTimezone}
                            onChange={(e) => setCustomTimezone(e.target.value)}
                            placeholder="输入 IANA 时区名称，例如 Asia/Tokyo"
                          />
                        ) : null}
                      </Field>
                    </div>

                    <Field>
                      <FieldLabel htmlFor="portal-announcement">前台公告</FieldLabel>
                      <Textarea
                        id="portal-announcement"
                        rows={3}
                        value={announcement}
                        onChange={(e) => setAnnouncement(e.target.value)}
                        placeholder="展示在登录页及用户仪表盘顶部的通知公告（支持纯文本换行）"
                      />
                    </Field>

                    <Field orientation="horizontal">
                      <FieldContent>
                        <FieldLabel htmlFor="portal-reg-enabled">允许自助注册</FieldLabel>
                        <FieldDescription>
                          新注册账号将默认放入「待分配套餐 (系统默认)」隔离组，在管理员分配套餐前无法拉取订阅或查看节点。
                        </FieldDescription>
                      </FieldContent>
                      <Switch
                        id="portal-reg-enabled"
                        checked={registrationEnabled}
                        onCheckedChange={(c) => setRegistrationEnabled(Boolean(c))}
                      />
                    </Field>

                    <Field>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <FieldLabel htmlFor="portal-invite-code">熟人注册口令 (可选)</FieldLabel>
                        <Badge variant={settings?.invite_code_set ? "default" : "outline"}>
                          {settings?.invite_code_set
                            ? "已设置口令 (加密存储)"
                            : "未设置口令 (免口令注册)"}
                        </Badge>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <div className="min-w-64 flex-1">
                          <InputGroup>
                            <InputGroupInput
                              id="portal-invite-code"
                              value={inviteCodeInput}
                              onChange={(e) => setInviteCodeInput(e.target.value)}
                              placeholder={
                                settings?.invite_code_set
                                  ? "输入新口令以覆盖；留空保持原口令不变"
                                  : "输入注册口令，或点击右侧随机生成"
                              }
                            />
                            {inviteCodeInput.trim() ? (
                              <InputGroupAddon align="inline-end">
                                <CopyButton
                                  value={inviteCodeInput.trim()}
                                  variant="ghost"
                                  size="xs"
                                  successMessage="新口令已复制，请保存设置使其生效"
                                />
                              </InputGroupAddon>
                            ) : null}
                          </InputGroup>
                        </div>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => setInviteCodeInput(generateInviteCode())}
                        >
                          <DicesIcon data-icon="inline-start" />
                          随机生成
                        </Button>
                        {settings?.invite_code_set ? (
                          <Button
                            type="button"
                            variant="destructive"
                            size="sm"
                            onClick={() => setClearInviteOpen(true)}
                          >
                            <EraserIcon data-icon="inline-start" />
                            清除口令
                          </Button>
                        ) : null}
                      </div>
                      <FieldDescription>
                        口令采用 AES-256-GCM 加密保存，服务端不会再回显明文；新生成的口令可在保存前直接复制分享给熟人。
                      </FieldDescription>
                    </Field>
                  </FieldGroup>

                  <div className="flex justify-end">
                    <Button type="submit" disabled={savingSettings}>
                      {savingSettings ? (
                        <Spinner data-icon="inline-start" />
                      ) : (
                        <SaveIcon data-icon="inline-start" />
                      )}
                      保存前台设置
                    </Button>
                  </div>
                </form>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <PlanFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        plan={editing}
        groups={groups}
        onSaved={() => void loadAll()}
      />

      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleting(null);
          }
        }}
        title="删除套餐"
        description={
          deleting && deleting.user_count > 0
            ? `套餐「${deleting.name}」当前仍有 ${deleting.user_count} 位关联用户。删除后将清空这些用户的套餐关联标记（plan_id），但保留其当前所属用户组、流量配额与到期时间。确认继续删除吗？`
            : `确认删除套餐「${deleting?.name ?? ""}」吗？该操作不可撤销。`
        }
        confirmLabel="确认删除"
        pending={deletePending}
        onConfirm={handleDeletePlan}
      />

      <ConfirmDialog
        open={clearInviteOpen}
        onOpenChange={setClearInviteOpen}
        title="清除熟人注册口令"
        description="清除后，若仍开启自助注册，任何知道前台路径的访客均无需口令即可提交注册（新账号仍处于待分配套餐隔离组）。确认立即清除口令吗？"
        confirmLabel="确认清除"
        pending={clearingInvite}
        onConfirm={handleClearInviteCode}
      />
    </div>
  );
}
