import { useEffect, useState, type FormEvent } from "react";
import { toast } from "sonner";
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
  FieldDescription,
  FieldGroup,
  FieldLabel,
  FieldTitle,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api-client";
import { bytesToGB, formatBytes, gbToBytes } from "@/lib/format";
import type { ResetStrategy, UserGroup } from "@/types/api";

interface GroupFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  group: UserGroup | null;
  onSaved: () => void;
}

export function GroupFormDialog({
  open,
  onOpenChange,
  group,
  onSaved,
}: GroupFormDialogProps) {
  const isEdit = group !== null;
  const [name, setName] = useState("");
  const [limitGB, setLimitGB] = useState("100");
  const [resetStrategy, setResetStrategy] = useState<ResetStrategy>("monthly");
  const [speedLimitMbps, setSpeedLimitMbps] = useState("0");
  const [deviceLimit, setDeviceLimit] = useState("0");
  const [limitTouched, setLimitTouched] = useState(false);
  const [remark, setRemark] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    if (group) {
      setName(group.name);
      setLimitGB(bytesToGB(group.default_traffic_limit_bytes));
      setLimitTouched(false);
      setResetStrategy(group.reset_strategy || "none");
      setSpeedLimitMbps(String(group.speed_limit_mbps));
      setDeviceLimit(String(group.device_limit));
      setRemark(group.remark);
    } else {
      setName("");
      setLimitGB("100");
      setLimitTouched(false);
      setResetStrategy("monthly");
      setSpeedLimitMbps("0");
      setDeviceLimit("0");
      setRemark("");
    }
  }, [open, group]);

  const limitBytesPreview = group && !limitTouched ? group.default_traffic_limit_bytes : gbToBytes(limitGB);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      toast.error("请输入用户组名称");
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        name: name.trim(),
        default_traffic_limit_bytes: limitBytesPreview,
        reset_strategy: resetStrategy,
        speed_limit_mbps: Math.max(0, Number(speedLimitMbps) || 0),
        device_limit: Math.max(0, Number(deviceLimit) || 0),
        remark: remark.trim(),
      };
      if (group) {
        await api.groups.update(group.id, payload);
        toast.success(`用户组 ${payload.name} 已更新`);
      } else {
        await api.groups.create(payload);
        toast.success(`用户组 ${payload.name} 已创建`);
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存用户组失败");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑用户组" : "新增用户组"}</DialogTitle>
          <DialogDescription>
            定义用户组默认流量配额、重置周期以及可授权访问的订阅线路集合。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="group-name">用户组名称</FieldLabel>
              <Input
                id="group-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如: VIP-Global"
                required
              />
            </Field>

            <Field>
              <FieldLabel htmlFor="group-limit-gb">默认流量配额 (GB)</FieldLabel>
              <Input
                id="group-limit-gb"
                type="number"
                step="any"
                min="0"
                value={limitGB}
                onChange={(e) => {
                  setLimitTouched(true);
                  setLimitGB(e.target.value);
                }}
              />
              <FieldDescription>
                {limitBytesPreview > 0
                  ? `折合 ${formatBytes(limitBytesPreview)} (${limitBytesPreview} 字节)`
                  : "0 表示不限制流量"}
              </FieldDescription>
            </Field>

            <Field>
              <FieldTitle id="reset-strategy-label">流量重置策略</FieldTitle>
              <ToggleGroup
                aria-labelledby="reset-strategy-label"
                variant="outline"
                spacing={2}
                value={[resetStrategy]}
                onValueChange={(vals) => {
                  if (vals[0]) {
                    setResetStrategy(vals[0] as ResetStrategy);
                  }
                }}
              >
                <ToggleGroupItem value="none">不重置</ToggleGroupItem>
                <ToggleGroupItem value="monthly">按月重置</ToggleGroupItem>
                <ToggleGroupItem value="fixed_day">固定日重置</ToggleGroupItem>
              </ToggleGroup>
            </Field>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="group-speed">速率限制 (Mbps, 0=不限)</FieldLabel>
                <Input
                  id="group-speed"
                  type="number"
                  min={0}
                  value={speedLimitMbps}
                  onChange={(e) => setSpeedLimitMbps(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="group-device">设备数上限 (0=不限)</FieldLabel>
                <Input
                  id="group-device"
                  type="number"
                  min={0}
                  value={deviceLimit}
                  onChange={(e) => setDeviceLimit(e.target.value)}
                />
              </Field>
            </div>

            <Field>
              <FieldLabel htmlFor="group-remark">备注</FieldLabel>
              <Textarea
                id="group-remark"
                rows={2}
                value={remark}
                onChange={(e) => setRemark(e.target.value)}
                placeholder="可选备注"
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
            <Button type="submit" disabled={submitting}>
              {submitting ? <Spinner data-icon="inline-start" /> : null}
              {isEdit ? "保存用户组" : "创建用户组"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
