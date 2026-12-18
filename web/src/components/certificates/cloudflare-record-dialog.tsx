import { useRef, useState } from "react";
import { toast } from "sonner";
import { Alert, AlertDescription } from "@/components/ui/alert";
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
import { Switch } from "@/components/ui/switch";
import { api, ApiError } from "@/lib/api-client";
import {
  addressGroupEffects,
  canConfirm,
  fqdn,
  proxyWarning,
} from "@/lib/cloudflare";
import type {
  CFChange,
  CFLink,
  CFPreview,
  CFRecord,
  CFRecovery,
  CFValues,
  CFZone,
  Machine,
} from "@/types/api";

export function DNSPicker({
  label,
  value,
  items,
  onChange,
  disabled,
}: {
  label: string;
  value: string;
  items: { label: string; value: string }[];
  onChange: (value: string) => void;
  disabled?: boolean;
}) {
  return (
    <Field className="min-w-0">
      <FieldLabel>{label}</FieldLabel>
      <Select
        items={items}
        value={value || null}
        disabled={disabled || !items.length}
        onValueChange={(v) => {
          // Base UI resets its collection while a new page is loading.
          if (v !== null && v !== value) onChange(v);
        }}
      >
        <SelectTrigger className="w-full min-w-0" aria-label={label}>
          <SelectValue className="truncate" placeholder={`请选择${label}`} />
        </SelectTrigger>
        <SelectContent alignItemWithTrigger={false}>
          <SelectGroup>
            {items.map((item) => (
              <SelectItem key={item.value} value={item.value}>
                {item.label}
              </SelectItem>
            ))}
          </SelectGroup>
        </SelectContent>
      </Select>
    </Field>
  );
}

export function describeRecord(r: CFValues) {
  return `${r.name} · ${r.type} → ${r.content} · ${r.proxied ? "橙云" : "本条灰云"} · TTL ${r.ttl === 1 ? "自动" : `${r.ttl} 秒`}`;
}
export function describeOwner(link: CFLink) {
  const original = `关联时 ${link.machine_name} · ${link.machine_ip || "无公网 IP"}`;
  if (!link.machine_id) return `${original}；原服务器已删除`;
  return `${original}；当前 ${link.current_name || link.machine_name} · ${link.current_ip || "无公网 IP"}${link.current_ip !== link.machine_ip ? "（IP 已变化）" : ""}`;
}
export interface RecordTask {
  access: string;
  alias: string;
  zone: Pick<CFZone, "id" | "name"> & Partial<CFZone>;
  action: CFChange["action"];
  record?: CFRecord;
  link?: CFLink;
}
const labels = {
  create: "新增解析",
  update: "编辑解析",
  delete: "删除解析",
  link: "关联服务器",
};
export function CloudflareRecordDialog({
  task,
  machines,
  onClose,
  onPartial,
}: {
  task: RecordTask;
  machines: Machine[];
  onClose: (refresh: boolean, success?: boolean) => void;
  onPartial: (info: CFRecovery) => void;
}) {
  const { access, alias, zone, action, record, link } = task;
  const [draft, setDraft] = useState<CFValues>({
    type: record?.type ?? "A",
    name: record?.name ?? "",
    content: record?.content ?? "",
    ttl: record?.ttl ?? 1,
    proxied: record?.proxied ?? false,
  });
  const [machineID, setMachineID] = useState("");
  const [associate, setAssociate] = useState(action === "link");
  const [unlink, setUnlink] = useState(false);
  const [preview, setPreview] = useState<CFPreview>();
  const [busy, setBusy] = useState(false);
  const guard = useRef(false);
  const [error, setError] = useState("");
  const [blocked, setBlocked] = useState(false);
  const machine = machines.find((m) => m.id === machineID);
  const editing = action === "create" || action === "update";
  const fullName = fqdn(draft.name, zone.name);
  const change: CFChange = {
    action,
    record_id: record?.id,
    snapshot: record?.snapshot,
    link_version: link?.version,
    unlink,
    draft: editing ? { ...draft, name: fullName } : undefined,
    machine_id: associate ? machine?.id : undefined,
    machine_ip: associate ? machine?.public_ip : undefined,
  };
  const peers = preview?.related ?? [];
  const after = preview?.after ?? draft;
  const address = (type: string) => type === "A" || type === "AAAA";
  const group =
    address(after.type) &&
    peers.some(
      (p) =>
        p.name === fullName && address(p.type) && (p.proxied || after.proxied),
    );
  const submit = async () => {
    if (guard.current || blocked) return;
    const commit = !!preview || action === "link";
    guard.current = true;
    setBusy(true);
    setError("");
    try {
      if (!commit) {
        setPreview(await api.cloudflare.preview(access, zone.id, change));
        return;
      }
      if (
        preview &&
        !canConfirm(
          preview.before?.snapshot ?? "",
          record?.snapshot ?? "",
          preview.expected,
        )
      ) {
        setBlocked(true);
        setError("快照过期，请刷新核对");
        return;
      }
      const result = await api.cloudflare.apply(access, zone.id, {
        ...change,
        expected: preview?.expected,
      });
      if (
        !(action === "link"
          ? result?.linked
          : action === "delete"
            ? result?.deleted
            : result?.record?.id)
      )
        throw new Error();
      toast.success(`${labels[action]}成功`);
      onClose(true, true);
    } catch (e) {
      if (
        e instanceof ApiError &&
        e.recovery &&
        e.recovery.zone_id === zone.id &&
        e.recovery.access_id === access
      ) {
        onPartial(e.recovery);
        return;
      }
      setError(
        e instanceof ApiError
          ? e.message
          : commit
            ? "结果未确认，请刷新核对"
            : "预览失败，请刷新核对",
      );
      setBlocked(commit || !(e instanceof ApiError) || e.status !== 400);
    } finally {
      guard.current = false;
      setBusy(false);
    }
  };
  const scope = preview?.zone ?? zone;
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !busy) onClose(blocked);
      }}
    >
      <DialogContent
        showCloseButton={!busy && !blocked}
        className="max-h-[90dvh] overflow-y-auto sm:max-w-xl [overflow-wrap:anywhere]"
      >
        <DialogHeader>
          <DialogTitle>
            {labels[action]}
            {preview ? " · 确认变更" : ""}
          </DialogTitle>
          <DialogDescription>
            {alias} · {scope.account?.name} {scope.account?.id} · {scope.name} (
            {scope.id}){record && ` · 记录 ${record.id}`}
          </DialogDescription>
        </DialogHeader>
        {link && <p>{describeOwner(preview?.link ?? link)}</p>}
        {preview ? (
          <div className="flex flex-col gap-3">
            <p>
              变更前：
              {preview.before ? describeRecord(preview.before) : "无此记录"}
            </p>
            <p>
              变更后：
              {preview.after ? describeRecord(preview.after) : "删除此记录"}
            </p>
            {preview.machine_name && (
              <p>
                确认关联：{preview.machine_name} · {machine?.public_ip}
              </p>
            )}
            {addressGroupEffects(preview.before, preview.after, peers).map(
              (effect) => (
                <p key={effect}>{effect}</p>
              ),
            )}
            {(unlink || (action === "delete" && link)) && (
              <p>成功后解除原关联</p>
            )}
            {peers.length > 0 && (
              <div>
                新旧名称的其他记录（{peers.length}）
                {peers.map((p) => (
                  <p className="text-muted-foreground" key={p.id}>
                    {describeRecord(p)}
                  </p>
                ))}
              </div>
            )}
          </div>
        ) : (
          <fieldset className="min-w-0" disabled={busy || blocked}>
            <FieldGroup className="gap-4">
              {editing ? (
                <>
                  <DNSPicker
                    label="记录类型"
                    items={["A", "AAAA", "CNAME"].map((value) => ({
                      label: value,
                      value,
                    }))}
                    value={draft.type}
                    onChange={(type) => setDraft({ ...draft, type })}
                  />
                  <Field>
                    <FieldLabel htmlFor="cf-name">名称</FieldLabel>
                    <Input
                      id="cf-name"
                      placeholder="@、单个标签或完整域名"
                      value={draft.name}
                      onChange={(e) =>
                        setDraft({ ...draft, name: e.target.value })
                      }
                    />
                    <FieldDescription>
                      {fullName || `@ 表示 ${zone.name}`}
                    </FieldDescription>
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="cf-target">目标</FieldLabel>
                    <Input
                      id="cf-target"
                      value={draft.content}
                      placeholder={
                        draft.type === "CNAME" ? "目标完整域名" : "IP 地址"
                      }
                      onChange={(e) =>
                        setDraft({ ...draft, content: e.target.value })
                      }
                    />
                  </Field>
                  <Field orientation="horizontal">
                    <Switch
                      id="cf-proxy"
                      checked={draft.proxied}
                      disabled={record?.proxiable === false && !draft.proxied}
                      onCheckedChange={(proxied) =>
                        setDraft({
                          ...draft,
                          proxied,
                          ttl: proxied ? 1 : draft.ttl,
                        })
                      }
                    />
                    <FieldLabel htmlFor="cf-proxy">橙云代理</FieldLabel>
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="cf-ttl">
                      TTL（1 为自动，或 60–86400 秒）
                    </FieldLabel>
                    <Input
                      id="cf-ttl"
                      disabled={draft.proxied}
                      type="number"
                      value={draft.ttl || ""}
                      onChange={(e) =>
                        setDraft({ ...draft, ttl: Number(e.target.value) })
                      }
                    />
                  </Field>
                </>
              ) : (
                record && <p>{describeRecord(record)}</p>
              )}
              {action !== "delete" && (
                <>
                  <DNSPicker
                    label="边缘服务器"
                    value={machineID}
                    items={machines.map((m) => ({
                      label: `${m.name} · ${m.public_ip || "无公网 IP"}${m.public_ip && m.public_ip === draft.content ? "（同 IP 候选）" : ""}`,
                      value: m.id,
                    }))}
                    onChange={(v) => {
                      setMachineID(v);
                      if (editing) setAssociate(false);
                    }}
                  />
                  {editing && machine?.public_ip && address(draft.type) && (
                    <Button
                      variant="outline"
                      onClick={() =>
                        setDraft({
                          ...draft,
                          content: machine.public_ip,
                          type: machine.public_ip.includes(":") ? "AAAA" : "A",
                        })
                      }
                    >
                      带入公网 IP
                    </Button>
                  )}
                  {editing && (
                    <Field orientation="horizontal">
                      <Switch
                        id="cf-associate"
                        disabled={!machine}
                        checked={associate}
                        onCheckedChange={(v) => {
                          setAssociate(v);
                          if (v) setUnlink(false);
                        }}
                      />
                      <FieldLabel htmlFor="cf-associate">
                        确认关联所选服务器
                      </FieldLabel>
                    </Field>
                  )}
                  {editing && link && (
                    <Field orientation="horizontal">
                      <Switch
                        id="cf-unlink"
                        checked={unlink}
                        onCheckedChange={(v) => {
                          setUnlink(v);
                          if (v) setAssociate(false);
                        }}
                      />
                      <FieldLabel htmlFor="cf-unlink">
                        变更后解除原关联
                      </FieldLabel>
                    </Field>
                  )}
                  <FieldDescription>
                    相同 IP
                    仅为候选。关联只用于退租核对，不部署证书或更改服务器。
                  </FieldDescription>
                </>
              )}
            </FieldGroup>
          </fieldset>
        )}
        {editing && (
          <Alert>
            <AlertDescription>
              {!preview && address(after.type) && !after.proxied
                ? "本条灰云，同名 A / AAAA 的实际代理状态将在预览中核对。整组灰云时源 IP 可见。"
                : proxyWarning(after.proxied, group)}
            </AlertDescription>
          </Alert>
        )}
        {action === "delete" && (
          <Alert variant="destructive">
            <AlertDescription>
              删除后使用该记录的连接可能中断。
              {peers.some((p) => p.proxied) || record?.proxied
                ? "同名地址的整组代理状态可能变化。"
                : ""}
            </AlertDescription>
          </Alert>
        )}
        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        <DialogFooter>
          {blocked ? (
            <Button onClick={() => onClose(true)}>刷新核对</Button>
          ) : (
            <>
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => onClose(false)}
              >
                取消
              </Button>
              {preview && (
                <Button
                  variant="outline"
                  disabled={busy}
                  onClick={() => setPreview(undefined)}
                >
                  返回修改
                </Button>
              )}
              <Button
                variant={
                  preview && action === "delete" ? "destructive" : "default"
                }
                disabled={
                  busy ||
                  (associate && !machine) ||
                  (editing &&
                    (!fullName ||
                      !draft.content.trim() ||
                      (!!link && !unlink && !associate)))
                }
                onClick={() => void submit()}
              >
                {busy
                  ? "处理中…"
                  : preview || action === "link"
                    ? `确认${labels[action]}`
                    : "预览变更"}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
