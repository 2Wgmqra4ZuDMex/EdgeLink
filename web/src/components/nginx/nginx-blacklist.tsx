import { useEffect, useState, type FormEvent } from "react";
import { toast } from "sonner";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api-client";
import { formatDateTime } from "@/lib/format";
import { canonicalizeIPOrCIDR } from "@/lib/phase3-helpers";
import type { NginxBlacklistEntry, NginxBlacklistView, NginxConfig } from "@/types/api";

type Option = { label: string; value: string };

export function NginxOptionField({ id, label, value, options, onChange, placeholder }: {
  id: string;
  label: string;
  value: string;
  options: Option[];
  onChange: (value: string) => void;
  placeholder?: string;
}) {
  return (
    <Field className="min-w-0">
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Select items={options} value={value || null} onValueChange={(next) => onChange(next ?? "")}>
        <SelectTrigger id={id} className="w-full min-w-0 max-w-full *:data-[slot=select-value]:min-w-0 *:data-[slot=select-value]:truncate">
          <SelectValue placeholder={placeholder} />
        </SelectTrigger>
        <SelectContent alignItemWithTrigger={false}>
          <SelectGroup>
            {options.map((item) => <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>)}
          </SelectGroup>
        </SelectContent>
      </Select>
    </Field>
  );
}

function siteOptions(sites: NginxConfig[]): Option[] {
  return sites.map((site) => ({
    label: `${site.name}${site.domains[0] ? `（${site.domains[0]}）` : ""}${site.enabled ? "" : " · 已停用"}`,
    value: site.id,
  }));
}

export type BlacklistTarget = {
  address: string;
  siteId?: string;
  evidence?: string;
  remove?: { entry: NginxBlacklistEntry; siteVersion: number };
};

export function NginxBlacklistDialog({ target, machineId, machineName, sites, onClose, onSaved }: {
  target: BlacklistTarget;
  machineName: string;
  machineId: string;
  sites: NginxConfig[];
  onClose: () => void;
  onSaved: (siteId: string) => void;
}) {
  const [siteId, setSiteId] = useState(target.siteId ?? (sites.length === 1 ? sites[0].id : ""));
  const [confirmedMachineId] = useState(machineId);
  const [address, setAddress] = useState(target.address);
  const [note, setNote] = useState(target.evidence ?? "");
  const [duration, setDuration] = useState("permanent");
  const [expiry, setExpiry] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const site = sites.find((item) => item.id === siteId);
  const removal = target.remove?.entry;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!site || saving) return;
    const validAddress = canonicalizeIPOrCIDR(address);
    if (!validAddress) {
      setError("请输入有效的 IP 地址或网段。");
      return;
    }
    const expiresAt = duration === "timed" ? new Date(expiry) : null;
    if (expiresAt && (!Number.isFinite(expiresAt.getTime()) || expiresAt.getTime() <= Date.now())) {
      setError("请选择未来的到期时间。");
      return;
    }
    setSaving(true);
    setError("");
    try {
      if (target.remove) {
        await api.nginxConfigs.removeBlacklistEntry(site.id, {
          address: target.remove.entry.address,
          machine_id: confirmedMachineId,
          site_version: target.remove.siteVersion,
        });
      } else {
        await api.nginxConfigs.addBlacklistEntry(site.id, {
          address: address.trim(),
          machine_id: confirmedMachineId,
          note,
          expires_at: expiresAt?.toISOString(),
        });
      }
      toast.success("已保存，应用结果可在黑名单中查看。");
      onSaved(site.id);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "保存失败，请重试。");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => { if (!open && !saving) onClose(); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{removal ? "解除拉黑" : "加入站点黑名单"}</DialogTitle>
          <DialogDescription>{machineName} · {site?.name ?? "请选择目标站点"}</DialogDescription>
        </DialogHeader>
        <form className="flex min-w-0 flex-col gap-4" onSubmit={submit}>
          <FieldGroup>
            {!target.siteId && (
              <NginxOptionField id="blacklist-target-site" label="目标站点" value={siteId} onChange={setSiteId}
                options={siteOptions(sites)} placeholder="请选择要修改的站点" />
            )}
            <Field>
              <FieldLabel htmlFor="blacklist-address">IP 或网段</FieldLabel>
              <Input id="blacklist-address" value={address} onChange={(event) => setAddress(event.target.value)}
                readOnly={Boolean(target.address)} required autoComplete="off" spellCheck={false} />
            </Field>
            {!removal && (
              <>
                <Field>
                  <FieldLabel htmlFor="blacklist-note">依据或备注</FieldLabel>
                  <Textarea id="blacklist-note" value={note} onChange={(event) => setNote(event.target.value)} maxLength={500} />
                </Field>
                <NginxOptionField id="blacklist-duration" label="保留期限" value={duration} onChange={setDuration} options={[
                  { value: "permanent", label: "长期保留" }, { value: "timed", label: "设置到期时间" },
                ]} />
                {duration === "timed" && (
                  <Field>
                    <FieldLabel htmlFor="blacklist-expiry">到期时间（浏览器本地时间）</FieldLabel>
                    <Input id="blacklist-expiry" type="datetime-local" required value={expiry} onChange={(event) => setExpiry(event.target.value)} />
                  </Field>
                )}
              </>
            )}
          </FieldGroup>
          {(removal?.other_denies?.length || removal?.outside_allowlist) ? (
            <Alert>
              <AlertDescription className="break-words">
                {removal.other_denies?.length ? <p>解除后仍可能命中其他黑名单条目，例如 {removal.other_denies.join("、")}。</p> : null}
                {removal.outside_allowlist && <p>此站点仅允许白名单地址，解除后部分或全部地址仍可能无法访问。</p>}
              </AlertDescription>
            </Alert>
          ) : null}
          {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={saving}>取消</Button>
            <Button type="submit" variant={removal ? "outline" : "destructive"} disabled={!site || saving}>
              {saving && <Spinner data-icon="inline-start" />}
              {removal ? "确认解除" : "确认加入黑名单"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function entryState(entry: NginxBlacklistEntry): string {
  switch (entry.state) {
    case "applied": return entry.removed_at ? "解除已应用" : "已应用";
    case "pending": return "等待边缘确认";
    case "failed": return "应用失败";
    case "rolled_back": return "应用失败，Nginx 已回滚";
    case "compile_failed": return "中心编译失败";
    case "delivery_failed": return "中心下发失败";
    case "site_disabled": return "站点已停用";
    case "unknown": return "等待边缘确认";
  }
}

export function NginxBlacklistPanel({ machineId, machines, sites, siteId, refreshVersion, onMachineChange, onSiteChange, onAction, onInspectConfig }: {
  machineId: string;
  machines: Option[];
  sites: NginxConfig[];
  siteId: string;
  refreshVersion: number;
  onMachineChange: (id: string) => void;
  onSiteChange: (id: string) => void;
  onAction: (target: BlacklistTarget) => void;
  onInspectConfig: (id: string) => void;
}) {
  const selected = sites.some((site) => site.id === siteId) ? siteId : (sites[0]?.id ?? "");
  const [result, setResult] = useState<{ id: string; view?: NginxBlacklistView; error?: string }>();
  const [refresh, setRefresh] = useState(0);
  const view = result?.id === selected && result.view?.machine_id === machineId ? result.view : undefined;
  const error = result?.id === selected
    ? result.error ?? (result.view && result.view.machine_id !== machineId ? "站点已迁移，请刷新配置并重新选择服务器。" : undefined)
    : undefined;
  const failure = view?.sync_failure;

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    let loading = false;
    async function update() {
      if (loading) return;
      loading = true;
      try {
        const next = await api.nginxConfigs.blacklist(selected, controller.signal);
        if (!controller.signal.aborted) setResult({ id: selected, view: next });
      } catch (err) {
        if (!controller.signal.aborted) setResult({ id: selected, error: err instanceof Error ? err.message : "读取黑名单失败" });
      } finally {
        loading = false;
      }
    }
    void update();
    const timer = window.setInterval(() => { void update(); }, 5000);
    return () => { controller.abort(); window.clearInterval(timer); };
  }, [selected, refresh, refreshVersion]);

  return (
    <Card>
      <CardHeader>
        <CardTitle>站点黑名单</CardTitle>
        <CardDescription>到期由中心服务器处理。边缘服务器离线时，解除会延迟到重新连接并应用配置后。</CardDescription>
      </CardHeader>
      <CardContent className="flex min-w-0 flex-col gap-4">
        <div className="grid min-w-0 items-end gap-3 sm:grid-cols-[minmax(0,14rem)_minmax(0,17rem)_auto] sm:justify-start">
          <NginxOptionField id="blacklist-machine" label="边缘服务器" value={machineId} options={machines} onChange={onMachineChange} />
          <NginxOptionField id="blacklist-site" label="站点" value={selected} options={siteOptions(sites)} onChange={onSiteChange} placeholder="没有支持的托管站点" />
          <Button size="sm" disabled={!selected} onClick={() => onAction({ address: "", siteId: selected })}>加入黑名单…</Button>
        </div>
        {error && <Alert variant="destructive"><AlertDescription>{error} <Button variant="link" onClick={() => setRefresh((value) => value + 1)}>重试</Button></AlertDescription></Alert>}
        {view && !view.machine_online && <Alert><AlertDescription>边缘服务器离线，等待边缘确认。</AlertDescription></Alert>}
        {view?.partial_apply && <Alert><AlertDescription>代理程序更新失败，Nginx 部分可能已生效。</AlertDescription></Alert>}
        {failure && (
          <Alert variant="destructive">
            <AlertDescription>
              {failure.state === "compile_failed" ? "中心编译失败。" : "中心下发失败。"}
              {failure.message}
              {failure.config_id && (
                <Button type="button" size="sm" variant="link" onClick={() => onInspectConfig(failure.config_id ?? "")}>检查出错的 Nginx 配置</Button>
              )}
            </AlertDescription>
          </Alert>
        )}
        {view && view.expiration_pending > 0 && <Alert><AlertDescription>有 {view.expiration_pending} 条已到期，等待中心服务器处理。</AlertDescription></Alert>}
        {view?.allow_only && <p className="text-sm text-muted-foreground">该站点仅允许白名单地址访问。</p>}
        {!view?.entries.length ? (
          <p role="status" className="text-sm text-muted-foreground">
            {error ? "无法显示黑名单。" : !selected ? "请选择有托管 HTTP 站点的边缘服务器。" : !view ? "正在读取黑名单…" : "暂无黑名单条目。"}
          </p>
        ) : (
          <Table>
            <TableHeader><TableRow>
              <TableHead>IP 或网段</TableHead><TableHead>来源／操作者</TableHead><TableHead>加入时间</TableHead>
              <TableHead>依据</TableHead><TableHead>到期时间</TableHead><TableHead>应用状态</TableHead><TableHead>操作</TableHead>
            </TableRow></TableHeader>
            <TableBody>
              {view.entries.map((entry) => (
                <TableRow key={entry.address}>
                  <TableCell className="font-mono">{entry.address}</TableCell>
                  <TableCell>{entry.source === "historical" ? "历史配置" : "手动"}{entry.actor && <div className="text-muted-foreground">{entry.actor}</div>}</TableCell>
                  <TableCell>{entry.added_at ? formatDateTime(entry.added_at) : "—"}</TableCell>
                  <TableCell className="min-w-24 max-w-56 whitespace-normal break-words">{entry.note || "—"}</TableCell>
                  <TableCell>{entry.expires_at ? formatDateTime(entry.expires_at) : entry.source === "manual" ? "长期保留" : "—"}</TableCell>
                  <TableCell><Badge variant={entry.state.endsWith("failed") || entry.state === "rolled_back" ? "destructive" : "secondary"}>{entryState(entry)}</Badge>
                    {(entry.state === "pending" || entry.state === "unknown") && <div className="text-xs text-muted-foreground">规则可能已经生效，中心暂时无法确认。</div>}
                    {entry.removed_at && entry.state !== "applied" && <div className="text-xs text-muted-foreground">解除申请</div>}
                  </TableCell>
                  <TableCell>{!entry.removed_at && <Button variant="outline" size="xs" onClick={() => onAction({
                    address: entry.address, siteId: selected, remove: { entry, siteVersion: view.site_version },
                  })}>解除拉黑</Button>}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}
