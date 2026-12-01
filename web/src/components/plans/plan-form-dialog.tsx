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
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api-client";
import { bytesToGB, formatBytes, gbToBytes } from "@/lib/format";
import { PENDING_PLAN_GROUP_ID } from "@/lib/portal-helpers";
import type { PlanWithStats, ResetStrategy, UserGroup } from "@/types/api";

interface PlanFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  plan: PlanWithStats | null;
  groups: UserGroup[];
  onSaved: () => void;
}

const CURRENCY_ITEMS = [
  { label: "人民币 (CNY)", value: "CNY" },
  { label: "美元 (USD)", value: "USD" },
];

export function PlanFormDialog({
  open,
  onOpenChange,
  plan,
  groups,
  onSaved,
}: PlanFormDialogProps) {
  const isEdit = plan !== null;
  const eligibleGroups = useMemo(
    () => groups.filter((g) => g.id !== PENDING_PLAN_GROUP_ID),
    [groups],
  );

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [groupId, setGroupId] = useState("");
  const [limitGB, setLimitGB] = useState("100");
  const [limitTouched, setLimitTouched] = useState(false);
  const [durationDays, setDurationDays] = useState("30");
  const [resetStrategy, setResetStrategy] = useState<ResetStrategy>("monthly");
  const [resetDay, setResetDay] = useState("1");
  const [priceYuan, setPriceYuan] = useState("0");
  const [currency, setCurrency] = useState("CNY");
  const [sortOrder, setSortOrder] = useState("0");
  const [visible, setVisible] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const groupItems = useMemo(
    () => [
      { label: "请选择目标用户组", value: "" },
      ...eligibleGroups.map((g) => ({
        label: g.name,
        value: g.id,
      })),
    ],
    [eligibleGroups],
  );

  useEffect(() => {
    if (!open) {
      return;
    }
    if (plan) {
      setName(plan.name);
      setDescription(plan.description ?? "");
      setGroupId(plan.group_id);
      setLimitGB(bytesToGB(plan.traffic_limit_bytes));
      setLimitTouched(false);
      setDurationDays(String(plan.duration_days));
      setResetStrategy(plan.reset_strategy || "none");
      setResetDay(
        plan.reset_strategy === "fixed_day"
          ? String(plan.reset_day >= 1 && plan.reset_day <= 31 ? plan.reset_day : 1)
          : "0",
      );
      setPriceYuan(plan.price_cents > 0 ? (plan.price_cents / 100).toFixed(2) : "0");
      setCurrency((plan.currency || "CNY").toUpperCase());
      setSortOrder(String(plan.sort_order ?? 0));
      setVisible(plan.visible);
    } else {
      const firstGroup = eligibleGroups[0];
      setName("");
      setDescription("");
      setGroupId(firstGroup?.id ?? "");
      setLimitGB(
        firstGroup && firstGroup.default_traffic_limit_bytes > 0
          ? bytesToGB(firstGroup.default_traffic_limit_bytes)
          : "100",
      );
      setLimitTouched(false);
      setDurationDays("30");
      setResetStrategy("monthly");
      setResetDay("0");
      setPriceYuan("0");
      setCurrency("CNY");
      setSortOrder("0");
      setVisible(true);
    }
  }, [open, plan, eligibleGroups]);

  const limitBytesPreview =
    plan && !limitTouched ? plan.traffic_limit_bytes : gbToBytes(limitGB);

  const handleStrategyChange = (next: ResetStrategy) => {
    setResetStrategy(next);
    if (next === "fixed_day") {
      const parsed = Number(resetDay);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 31) {
        setResetDay("1");
      }
    } else {
      setResetDay("0");
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      toast.error("请输入套餐名称");
      return;
    }
    if (!groupId || groupId === PENDING_PLAN_GROUP_ID) {
      toast.error("请选择有效的目标用户组");
      return;
    }

    const parsedDuration = Math.floor(Number(durationDays));
    if (!Number.isFinite(parsedDuration) || parsedDuration < 0) {
      toast.error("默认有效天数必须为非负整数（0 表示永不过期）");
      return;
    }

    let parsedResetDay = 0;
    if (resetStrategy === "fixed_day") {
      parsedResetDay = Math.floor(Number(resetDay));
      if (!Number.isInteger(parsedResetDay) || parsedResetDay < 1 || parsedResetDay > 31) {
        toast.error("每月固定重置日必须为 1 到 31 之间的整数");
        return;
      }
    }

    const parsedYuan = Number(priceYuan);
    if (!Number.isFinite(parsedYuan) || parsedYuan < 0) {
      toast.error("参考价格不能为负数");
      return;
    }

    const payload = {
      name: name.trim(),
      description: description.trim(),
      group_id: groupId,
      traffic_limit_bytes: limitBytesPreview,
      reset_strategy: resetStrategy,
      reset_day: parsedResetDay,
      duration_days: parsedDuration,
      price_cents: Math.round(parsedYuan * 100),
      currency: currency || "CNY",
      sort_order: Math.floor(Number(sortOrder) || 0),
      visible,
    };

    setSubmitting(true);
    try {
      if (plan) {
        await api.plans.update(plan.id, payload);
        toast.success(`套餐「${payload.name}」已更新`);
      } else {
        await api.plans.create(payload);
        toast.success(`套餐「${payload.name}」已创建`);
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存套餐失败");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑套餐" : "新增套餐"}</DialogTitle>
          <DialogDescription>
            配置可复用的套餐模板，分配给用户时自动绑定目标用户组、流量上限与月度重置规则。
          </DialogDescription>
        </DialogHeader>

        {eligibleGroups.length === 0 ? (
          <Alert>
            <AlertTitle>暂无可用用户组</AlertTitle>
            <AlertDescription>
              套餐不能绑定到系统待分配隔离组，请先在“用户组”页面创建至少一个普通用户组。
            </AlertDescription>
          </Alert>
        ) : null}

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="plan-name">套餐名称</FieldLabel>
                <Input
                  id="plan-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="例如: 熟人月付 100G"
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="plan-group">目标用户组</FieldLabel>
                <Select
                  items={groupItems}
                  value={groupId}
                  onValueChange={(v) => setGroupId(v ?? "")}
                >
                  <SelectTrigger id="plan-group" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {groupItems.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            <Field>
              <FieldLabel htmlFor="plan-desc">套餐说明 (可选)</FieldLabel>
              <Textarea
                id="plan-desc"
                rows={2}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="例如: 含香港/日本/美国优化线路，按月自动清零"
              />
            </Field>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="plan-limit-gb">月度流量上限 (GB, 0=不限)</FieldLabel>
                <Input
                  id="plan-limit-gb"
                  type="number"
                  step="any"
                  min="0"
                  value={limitGB}
                  onChange={(e) => {
                    setLimitTouched(true);
                    setLimitGB(e.target.value);
                  }}
                />
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {[
                    { label: "10 GB", val: "10" },
                    { label: "50 GB", val: "50" },
                    { label: "100 GB", val: "100" },
                    { label: "500 GB", val: "500" },
                    { label: "不限", val: "0" },
                  ].map((preset) => (
                    <Button
                      key={preset.label}
                      type="button"
                      variant="outline"
                      size="xs"
                      onClick={() => {
                        setLimitTouched(true);
                        setLimitGB(preset.val);
                      }}
                    >
                      {preset.label}
                    </Button>
                  ))}
                </div>
                <FieldDescription>
                  {limitBytesPreview > 0
                    ? `折合 ${formatBytes(limitBytesPreview)}`
                    : "不限制当期流量"}
                </FieldDescription>
              </Field>

              <Field>
                <FieldLabel htmlFor="plan-duration">默认有效天数 (0=永不过期)</FieldLabel>
                <Input
                  id="plan-duration"
                  type="number"
                  min={0}
                  value={durationDays}
                  onChange={(e) => setDurationDays(e.target.value)}
                />
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {[
                    { label: "30 天", val: "30" },
                    { label: "90 天", val: "90" },
                    { label: "180 天", val: "180" },
                    { label: "365 天", val: "365" },
                    { label: "永不过期", val: "0" },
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
                <FieldDescription>
                  {Number(durationDays) > 0
                    ? `默认授权 ${durationDays} 天`
                    : "分配后默认永不过期"}
                </FieldDescription>
              </Field>
            </div>

            <Field>
              <FieldTitle id="plan-reset-strategy-label">月度流量重置规则</FieldTitle>
              <ToggleGroup
                aria-labelledby="plan-reset-strategy-label"
                variant="outline"
                spacing={2}
                value={[resetStrategy]}
                onValueChange={(vals) => {
                  if (vals[0]) {
                    handleStrategyChange(vals[0] as ResetStrategy);
                  }
                }}
              >
                <ToggleGroupItem value="none">不重置</ToggleGroupItem>
                <ToggleGroupItem value="monthly">按开通日每月循环</ToggleGroupItem>
                <ToggleGroupItem value="fixed_day">每月固定日</ToggleGroupItem>
              </ToggleGroup>
              <FieldDescription>
                {resetStrategy === "none"
                  ? "周期内流量不会自动清零，仅手动清零或重新分配时重置。"
                  : resetStrategy === "monthly"
                    ? "以用户开通/分配日期为锚点每月循环重置（月末 29–31 号跨 2 月自动对齐月末并次月恢复）。"
                    : "按后台配置的计费时区，在每月指定日期的 00:00 自动清零流量。"}
              </FieldDescription>
            </Field>

            {resetStrategy === "fixed_day" ? (
              <Field>
                <FieldLabel htmlFor="plan-reset-day">每月固定重置日 (1–31)</FieldLabel>
                <Input
                  id="plan-reset-day"
                  type="number"
                  min={1}
                  max={31}
                  value={resetDay}
                  onChange={(e) => setResetDay(e.target.value)}
                />
                <FieldDescription>
                  若某月天数少于设置值（如 31 号遇到 2 月），自动对齐该月最后一天 00:00。
                </FieldDescription>
              </Field>
            ) : null}

            <div className="grid gap-4 sm:grid-cols-3">
              <Field>
                <FieldLabel htmlFor="plan-price">参考价格</FieldLabel>
                <Input
                  id="plan-price"
                  type="number"
                  step="0.01"
                  min="0"
                  value={priceYuan}
                  onChange={(e) => setPriceYuan(e.target.value)}
                />
                <FieldDescription>仅作参考展示，0 表示免费</FieldDescription>
              </Field>

              <Field>
                <FieldLabel htmlFor="plan-currency">币种</FieldLabel>
                <Select
                  items={CURRENCY_ITEMS}
                  value={currency}
                  onValueChange={(v) => setCurrency(v ?? "CNY")}
                >
                  <SelectTrigger id="plan-currency" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {CURRENCY_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>

              <Field>
                <FieldLabel htmlFor="plan-sort">排序权重</FieldLabel>
                <Input
                  id="plan-sort"
                  type="number"
                  value={sortOrder}
                  onChange={(e) => setSortOrder(e.target.value)}
                />
                <FieldDescription>数值越小越靠前</FieldDescription>
              </Field>
            </div>

            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="plan-visible">启用此套餐模板</FieldLabel>
                <FieldDescription>
                  关闭后该套餐仍保留在列表中，但不可作为常规前台展示项。
                </FieldDescription>
              </FieldContent>
              <Switch
                id="plan-visible"
                checked={visible}
                onCheckedChange={(c) => setVisible(Boolean(c))}
              />
            </Field>
          </FieldGroup>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={submitting}
              onClick={() => onOpenChange(false)}
            >
              取消
            </Button>
            <Button type="submit" disabled={submitting || eligibleGroups.length === 0}>
              {submitting ? <Spinner data-icon="inline-start" /> : null}
              {isEdit ? "保存套餐" : "创建套餐"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
