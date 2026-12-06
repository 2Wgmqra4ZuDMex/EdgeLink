import { useEffect, useMemo, useState, type FormEvent } from "react";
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
  bytesToGB,
  dateInputToUnixSeconds,
  formatBytes,
  formatUnixSeconds,
  gbToBytes,
  unixSecondsToDateInput,
} from "@/lib/format";
import type { UserGroup, UserResponse, UserRole } from "@/types/api";

interface UserFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  user: UserResponse | null;
  groups: UserGroup[];
  onSaved: () => void;
}

function formatDefaultLimitGB(bytes: number): string {
  return bytesToGB(bytes);
}

export function UserFormDialog({
  open,
  onOpenChange,
  user,
  groups,
  onSaved,
}: UserFormDialogProps) {
  const isEdit = user !== null;
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<UserRole>("member");
  const [groupId, setGroupId] = useState("");
  const [limitGB, setLimitGB] = useState("");
  const [limitEdited, setLimitEdited] = useState(false);
  const [limitTouched, setLimitTouched] = useState(false);
  const [expiredAtInput, setExpiredAtInput] = useState("");
  const [banned, setBanned] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const groupItems = useMemo(
    () => [
      { label: "请选择用户组", value: "" },
      ...groups.map((g) => ({
        label: g.name,
        value: g.id,
      })),
    ],
    [groups],
  );

  useEffect(() => {
    if (!open) {
      return;
    }
    if (user) {
      setUsername(user.username);
      setEmail(user.email);
      setPassword("");
      setRole(user.role);
      setGroupId(user.group_id);
      setLimitGB(bytesToGB(user.traffic_limit_bytes));
      setLimitEdited(true);
      setLimitTouched(false);
      setExpiredAtInput(unixSecondsToDateInput(user.expired_at));
      setBanned(user.banned);
    } else {
      const firstGroup = groups[0];
      setUsername("");
      setEmail("");
      setPassword("");
      setRole("member");
      setGroupId(firstGroup?.id ?? "");
      setLimitGB(
        firstGroup && firstGroup.default_traffic_limit_bytes >= 0
          ? formatDefaultLimitGB(firstGroup.default_traffic_limit_bytes)
          : "0",
      );
      setLimitEdited(false);
      setLimitTouched(false);
      setExpiredAtInput("");
      setBanned(false);
    }
  }, [open, user, groups]);

  const addDaysToExpiry = (days: number) => {
    const baseSec = dateInputToUnixSeconds(expiredAtInput) || Math.floor(Date.now() / 1000);
    const nextSec = baseSec + days * 86400;
    setExpiredAtInput(unixSecondsToDateInput(nextSec));
  };

  const expiredAtUnix = dateInputToUnixSeconds(expiredAtInput);
  const limitBytes = user && !limitTouched ? user.traffic_limit_bytes : gbToBytes(limitGB);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!username.trim()) {
      toast.error("请输入用户名");
      return;
    }
    if (!groupId) {
      toast.error("请选择所属用户组");
      return;
    }

    setSubmitting(true);
    try {
      if (user) {
        await api.users.update(user.id, {
          username: username.trim(),
          email: email.trim(),
          password: password || undefined,
          role,
          group_id: groupId,
          traffic_limit_bytes: limitBytes,
          expired_at: expiredAtUnix,
          banned,
        });
        toast.success(`用户 ${username.trim()} 已更新`);
      } else {
        await api.users.create({
          username: username.trim(),
          email: email.trim(),
          password: password || undefined,
          role,
          group_id: groupId,
          traffic_limit_bytes: limitBytes,
          expired_at: expiredAtUnix,
          banned,
        });
        toast.success(`用户 ${username.trim()} 已创建`);
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存用户失败");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑用户" : "新增用户"}</DialogTitle>
          <DialogDescription>
            管理用户所属组、流量配额、Unix 秒级到期时间及封禁状态。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="user-username">用户名</FieldLabel>
                <Input
                  id="user-username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="user-email">邮箱 (可选)</FieldLabel>
                <Input
                  id="user-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="user@example.com"
                />
              </Field>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="user-group">所属用户组</FieldLabel>
                <Select
                  items={groupItems}
                  value={groupId}
                  onValueChange={(v) => {
                    const nextGroupId = v ?? "";
                    setGroupId(nextGroupId);
                    if (!isEdit && !limitEdited) {
                      const selectedGroup = groups.find((g) => g.id === nextGroupId);
                      if (selectedGroup && selectedGroup.default_traffic_limit_bytes >= 0) {
                        setLimitGB(formatDefaultLimitGB(selectedGroup.default_traffic_limit_bytes));
                      }
                    }
                  }}
                >
                  <SelectTrigger id="user-group" className="w-full">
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

              <Field>
                <FieldTitle id="user-role-label">角色</FieldTitle>
                <ToggleGroup
                  aria-labelledby="user-role-label"
                  variant="outline"
                  spacing={2}
                  value={[role]}
                  onValueChange={(vals) => {
                    if (vals[0]) {
                      setRole(vals[0] as UserRole);
                    }
                  }}
                >
                  <ToggleGroupItem value="member">member</ToggleGroupItem>
                  <ToggleGroupItem value="admin">admin</ToggleGroupItem>
                </ToggleGroup>
              </Field>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="user-password">
                  密码 {isEdit ? "(留空不修改)" : "(可选)"}
                </FieldLabel>
                <Input
                  id="user-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={isEdit ? "留空保持原密码" : "可选登录密码"}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="user-limit-gb">流量限额 (GB, 0=不限)</FieldLabel>
                <Input
                  id="user-limit-gb"
                  type="number"
                  step="any"
                  min="0"
                  value={limitGB}
                  onChange={(e) => {
                    setLimitEdited(true);
                    setLimitTouched(true);
                    setLimitGB(e.target.value);
                  }}
                />
                <FieldDescription>
                  {limitBytes > 0 ? formatBytes(limitBytes) : "不限制总流量"}
                </FieldDescription>
              </Field>
            </div>

            <Field>
              <FieldLabel htmlFor="user-expired-at">到期时间 (expired_at: Unix 秒)</FieldLabel>
              <Input
                id="user-expired-at"
                type="datetime-local"
                value={expiredAtInput}
                onChange={(e) => setExpiredAtInput(e.target.value)}
              />
              <div className="flex flex-wrap gap-2 pt-1">
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => addDaysToExpiry(30)}
                >
                  +30 天
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => addDaysToExpiry(365)}
                >
                  +365 天
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => setExpiredAtInput("")}
                >
                  设为永不过期 (0)
                </Button>
              </div>
              <FieldDescription>
                当前提交值: {expiredAtUnix} ({formatUnixSeconds(expiredAtUnix)})
              </FieldDescription>
            </Field>

            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="user-banned">封禁账号</FieldLabel>
                <FieldDescription>
                  封禁后将从边缘服务器踢出并立即返回订阅 403 Forbidden。
                </FieldDescription>
              </FieldContent>
              <Switch
                id="user-banned"
                checked={banned}
                onCheckedChange={(c) => setBanned(Boolean(c))}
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
              {isEdit ? "保存修改" : "创建用户"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
