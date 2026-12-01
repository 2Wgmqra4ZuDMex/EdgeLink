import { useEffect, useMemo, useState, type FormEvent } from "react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldGroup,
  FieldLabel,
  FieldTitle,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api-client";
import {
  dateInputToUnixSeconds,
  formatBytes,
  formatUnixSeconds,
  unixSecondsToDateInput,
} from "@/lib/format";
import {
  estimateAssignedExpiryUnix,
  formatResetRule,
  getExpirySummary,
} from "@/lib/portal-helpers";
import type {
  AssignPlanPayload,
  PlanAssignMode,
  PlanWithStats,
  ResetStrategy,
  UserGroup,
  UserResponse,
} from "@/types/api";

interface AssignPlanDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  user: UserResponse | null;
  plans: PlanWithStats[];
  groups: UserGroup[];
  onAssigned: (updated: UserResponse) => void;
}

type ExpiryInputMode = "days" | "never" | "custom";

export function AssignPlanDialog({
  open,
  onOpenChange,
  user,
  plans,
  groups,
  onAssigned,
}: AssignPlanDialogProps) {
  const [mode, setMode] = useState<PlanAssignMode>("replace");
  const [planId, setPlanId] = useState("");
  const [expiryMode, setExpiryMode] = useState<ExpiryInputMode>("days");
  const [durationDays, setDurationDays] = useState("30");
  const [customExpiredInput, setCustomExpiredInput] = useState("");
  const [resetTraffic, setResetTraffic] = useState(true);
  const [overrideReset, setOverrideReset] = useState(false);
  const [customStrategy, setCustomStrategy] = useState<ResetStrategy>("monthly");
  const [customResetDay, setCustomResetDay] = useState("1");
  const [submitting, setSubmitting] = useState(false);

  const groupMap = useMemo(
    () => new Map(groups.map((g) => [g.id, g.name])),
    [groups],
  );

  const planItems = useMemo(
    () => [
      { label: "请选择套餐模板", value: "" },
      ...plans.map((p) => {
        const quota =
          p.traffic_limit_bytes > 0 ? formatBytes(p.traffic_limit_bytes) : "无限流量";
        const dur = p.duration_days > 0 ? `${p.duration_days}天` : "永不过期";
        const grp = groupMap.get(p.group_id) ?? p.group_id;
        return {
          label: `${p.name} · ${quota} / ${dur} (${grp})`,
          value: p.id,
        };
      }),
    ],
    [plans, groupMap],
  );

  const selectedPlan = useMemo(
    () => plans.find((p) => p.id === planId) ?? null,
    [plans, planId],
  );

  useEffect(() => {
    if (!open || !user) {
      return;
    }
    const defaultMode: PlanAssignMode =
      user.pending_plan || !user.plan_id ? "replace" : "renew";
    const initialPlan =
      plans.find((p) => p.id === user.plan_id) ?? plans[0] ?? null;

    setMode(defaultMode);
    setPlanId(initialPlan?.id ?? "");
    setResetTraffic(defaultMode === "replace");
    setOverrideReset(false);

    if (initialPlan) {
      if (initialPlan.duration_days > 0) {
        setExpiryMode("days");
        setDurationDays(String(initialPlan.duration_days));
      } else {
        setExpiryMode("never");
        setDurationDays("30");
      }
      setCustomStrategy(initialPlan.reset_strategy || "none");
      setCustomResetDay(
        initialPlan.reset_strategy === "fixed_day"
          ? String(initialPlan.reset_day >= 1 && initialPlan.reset_day <= 31 ? initialPlan.reset_day : 1)
          : "0",
      );
    } else {
      setExpiryMode("days");
      setDurationDays("30");
      setCustomStrategy("monthly");
      setCustomResetDay("0");
    }

    const baseUnix =
      user.expired_at > Math.floor(Date.now() / 1000)
        ? user.expired_at + 30 * 86400
        : Math.floor(Date.now() / 1000) + 30 * 86400;
    setCustomExpiredInput(unixSecondsToDateInput(baseUnix));
  }, [open, user, plans]);

  const handlePlanChange = (nextPlanId: string) => {
    setPlanId(nextPlanId);
    const nextPlan = plans.find((p) => p.id === nextPlanId);
    if (!nextPlan) {
      return;
    }
    if (nextPlan.duration_days > 0) {
      setExpiryMode("days");
      setDurationDays(String(nextPlan.duration_days));
    } else {
      setExpiryMode("never");
      setDurationDays("30");
    }
    setCustomStrategy(nextPlan.reset_strategy || "none");
    setCustomResetDay(
      nextPlan.reset_strategy === "fixed_day"
        ? String(nextPlan.reset_day >= 1 && nextPlan.reset_day <= 31 ? nextPlan.reset_day : 1)
        : "0",
    );
  };

  const handleModeChange = (nextMode: PlanAssignMode) => {
    setMode(nextMode);
    setResetTraffic(nextMode === "replace");
  };

  const customExpiredUnix = dateInputToUnixSeconds(customExpiredInput);
  const parsedDurationDays = Math.max(0, Math.floor(Number(durationDays) || 0));

  const previewExpiredUnix = useMemo(
    () =>
      estimateAssignedExpiryUnix({
        mode,
        currentExpiredAtUnix: user?.expired_at ?? 0,
        expiryMode,
        durationDays: parsedDurationDays,
        customExpiredAtUnix: customExpiredUnix,
      }),
    [mode, user?.expired_at, expiryMode, parsedDurationDays, customExpiredUnix],
  );

  const previewExpirySummary = useMemo(
    () => getExpirySummary(previewExpiredUnix),
    [previewExpiredUnix],
  );

  const effectiveStrategy: ResetStrategy = overrideReset
    ? customStrategy
    : (selectedPlan?.reset_strategy ?? "none");
  const effectiveResetDay =
    effectiveStrategy === "fixed_day"
      ? overrideReset
        ? Math.floor(Number(customResetDay) || 0)
        : (selectedPlan?.reset_day ?? 1)
      : 0;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!user) {
      return;
    }
    if (!selectedPlan) {
      toast.error("请先选择一个套餐模板");
      return;
    }

    const payload: AssignPlanPayload = {
      plan_id: selectedPlan.id,
      mode,
      reset_traffic: resetTraffic,
    };

    if (expiryMode === "never") {
      payload.never_expire = true;
    } else if (expiryMode === "custom") {
      if (customExpiredUnix <= 0) {
        toast.error("请选择有效的自定义到期时间");
        return;
      }
      payload.expired_at = customExpiredUnix;
    } else {
      if (!Number.isInteger(parsedDurationDays) || parsedDurationDays <= 0) {
        toast.error("有效天数需为正整数；如需永不过期请切换为“永不过期”");
        return;
      }
      payload.never_expire = false;
      payload.duration_days = parsedDurationDays;
    }

    if (overrideReset) {
      payload.reset_strategy = customStrategy;
      if (customStrategy === "fixed_day") {
        const day = Math.floor(Number(customResetDay));
        if (!Number.isInteger(day) || day < 1 || day > 31) {
          toast.error("每月固定重置日必须为 1 到 31 之间的整数");
          return;
        }
        payload.reset_day = day;
      } else {
        payload.reset_day = 0;
      }
    }

    setSubmitting(true);
    try {
      const updated = await api.users.assignPlan(user.id, payload);
      toast.success(
        mode === "renew"
          ? `已为用户「${updated.username}」续期套餐「${selectedPlan.name}」`
          : `已为用户「${updated.username}」分配套餐「${selectedPlan.name}」`,
      );
      onOpenChange(false);
      onAssigned(updated);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "分配套餐失败");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>
            {user?.pending_plan ? "分配套餐" : "分配 / 续期套餐"} — {user?.username ?? ""}
          </DialogTitle>
          <DialogDescription>
            分配后将原子同步目标用户组、月度流量额度、有效期与自动重置计划，并立即下发至边缘服务器。
          </DialogDescription>
        </DialogHeader>

        {plans.length === 0 ? (
          <Alert>
            <AlertTitle>暂无可用套餐模板</AlertTitle>
            <AlertDescription>
              请先前往“套餐与前台”页面创建至少一个套餐模板。
            </AlertDescription>
          </Alert>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
            <FieldGroup>
              <Field>
                <FieldTitle id="assign-mode-label">操作模式</FieldTitle>
                <ToggleGroup
                  aria-labelledby="assign-mode-label"
                  variant="outline"
                  spacing={2}
                  value={[mode]}
                  onValueChange={(vals) => {
                    if (vals[0]) {
                      handleModeChange(vals[0] as PlanAssignMode);
                    }
                  }}
                >
                  <ToggleGroupItem value="replace">新分配 / 更换套餐</ToggleGroupItem>
                  <ToggleGroupItem value="renew">续期当前套餐</ToggleGroupItem>
                </ToggleGroup>
                <FieldDescription>
                  {mode === "replace"
                    ? "从当前时间重新计算有效期，默认清零已有流量。"
                    : "若原到期时间仍在未来，将在原到期时间基础上叠加天数，默认保留当期已用流量。"}
                </FieldDescription>
              </Field>

              <Field>
                <FieldLabel htmlFor="assign-plan-select">选择套餐</FieldLabel>
                <Select
                  items={planItems}
                  value={planId}
                  onValueChange={(v) => handlePlanChange(v ?? "")}
                >
                  <SelectTrigger id="assign-plan-select" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {planItems.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>

              <Field>
                <FieldTitle id="assign-expiry-mode-label">有效期设定</FieldTitle>
                <ToggleGroup
                  aria-labelledby="assign-expiry-mode-label"
                  variant="outline"
                  spacing={2}
                  value={[expiryMode]}
                  onValueChange={(vals) => {
                    if (vals[0]) {
                      setExpiryMode(vals[0] as ExpiryInputMode);
                    }
                  }}
                >
                  <ToggleGroupItem value="days">按天数计算</ToggleGroupItem>
                  <ToggleGroupItem value="never">永不过期</ToggleGroupItem>
                  <ToggleGroupItem value="custom">自定义日期</ToggleGroupItem>
                </ToggleGroup>

                {expiryMode === "days" ? (
                  <div className="flex flex-col gap-2 pt-2">
                    <div className="flex flex-wrap gap-1.5">
                      {[
                        { label: "30 天", val: "30" },
                        { label: "90 天", val: "90" },
                        { label: "180 天", val: "180" },
                        { label: "365 天", val: "365" },
                      ].map((preset) => (
                        <Button
                          key={preset.label}
                          type="button"
                          variant="outline"
                          size="xs"
                          onClick={() => setDurationDays(preset.val)}
                        >
                          {preset.label}
                        </Button>
                      ))}
                    </div>
                    <Input
                      id="assign-duration-days"
                      type="number"
                      min={1}
                      value={durationDays}
                      onChange={(e) => setDurationDays(e.target.value)}
                      placeholder="输入有效天数"
                    />
                  </div>
                ) : null}

                {expiryMode === "custom" ? (
                  <Input
                    className="mt-2"
                    type="datetime-local"
                    value={customExpiredInput}
                    onChange={(e) => setCustomExpiredInput(e.target.value)}
                  />
                ) : null}
              </Field>

              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="assign-reset-traffic">同时清零当前已用流量</FieldLabel>
                  <FieldDescription>
                    开启后将把上行/下行用量归零，并记录一条分配套餐重置日志。
                  </FieldDescription>
                </FieldContent>
                <Switch
                  id="assign-reset-traffic"
                  checked={resetTraffic}
                  onCheckedChange={(c) => setResetTraffic(Boolean(c))}
                />
              </Field>

              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="assign-override-reset">自定义覆盖重置策略</FieldLabel>
                  <FieldDescription>
                    默认遵循所选套餐的重置规则；开启后可为该用户单独指定重置模式。
                  </FieldDescription>
                </FieldContent>
                <Switch
                  id="assign-override-reset"
                  checked={overrideReset}
                  onCheckedChange={(c) => setOverrideReset(Boolean(c))}
                />
              </Field>

              {overrideReset ? (
                <div className="flex flex-col gap-3 rounded-lg border p-3">
                  <Field>
                    <FieldTitle id="assign-custom-strategy-label">覆盖重置策略</FieldTitle>
                    <ToggleGroup
                      aria-labelledby="assign-custom-strategy-label"
                      variant="outline"
                      spacing={2}
                      value={[customStrategy]}
                      onValueChange={(vals) => {
                        if (vals[0]) {
                          const next = vals[0] as ResetStrategy;
                          setCustomStrategy(next);
                          if (next === "fixed_day") {
                            const parsed = Number(customResetDay);
                            if (!Number.isInteger(parsed) || parsed < 1 || parsed > 31) {
                              setCustomResetDay("1");
                            }
                          } else {
                            setCustomResetDay("0");
                          }
                        }
                      }}
                    >
                      <ToggleGroupItem value="none">不重置</ToggleGroupItem>
                      <ToggleGroupItem value="monthly">按开通日每月循环</ToggleGroupItem>
                      <ToggleGroupItem value="fixed_day">每月固定日</ToggleGroupItem>
                    </ToggleGroup>
                  </Field>

                  {customStrategy === "fixed_day" ? (
                    <Field>
                      <FieldLabel htmlFor="assign-custom-reset-day">固定重置日 (1–31)</FieldLabel>
                      <Input
                        id="assign-custom-reset-day"
                        type="number"
                        min={1}
                        max={31}
                        value={customResetDay}
                        onChange={(e) => setCustomResetDay(e.target.value)}
                      />
                    </Field>
                  ) : null}
                </div>
              ) : null}
            </FieldGroup>

            {selectedPlan ? (
              <Alert>
                <AlertTitle>生效结果预览</AlertTitle>
                <AlertDescription>
                  <div className="flex flex-col gap-1 pt-1 text-xs">
                    <span>
                      目标用户组：{groupMap.get(selectedPlan.group_id) ?? selectedPlan.group_id}
                    </span>
                    <span>
                      流量上限：
                      {selectedPlan.traffic_limit_bytes > 0
                        ? formatBytes(selectedPlan.traffic_limit_bytes)
                        : "无限"}
                      （当前已用流量：{resetTraffic ? "将立即清零" : "保持累计"}）
                    </span>
                    <span>
                      预计到期：{formatUnixSeconds(previewExpiredUnix)}（{previewExpirySummary.label}）
                    </span>
                    <span>
                      重置规则：{formatResetRule(effectiveStrategy, effectiveResetDay)}
                    </span>
                  </div>
                </AlertDescription>
              </Alert>
            ) : null}

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={submitting}
                onClick={() => onOpenChange(false)}
              >
                取消
              </Button>
              <Button type="submit" disabled={submitting || !selectedPlan}>
                {submitting ? <Spinner data-icon="inline-start" /> : null}
                {mode === "renew" ? "确认续期" : "确认分配"}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
