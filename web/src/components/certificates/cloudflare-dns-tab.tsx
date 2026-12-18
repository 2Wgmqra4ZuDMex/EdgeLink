import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  CardDescription,
} from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { api } from "@/lib/api-client";
import {
  coveringCertificates,
  currentPage,
  proxyLabel,
} from "@/lib/cloudflare";
import type {
  AccessCredentialView,
  CertificateView,
  CFLink,
  CFRecord,
  CFRecovery,
} from "@/types/api";
import {
  CloudflareRecordDialog,
  describeRecord,
  describeOwner,
  DNSPicker,
  type RecordTask,
} from "./cloudflare-record-dialog";

type Props = {
  credentials: AccessCredentialView[];
  certificates: CertificateView[];
  machineFilter: string;
  onCredential: (c: AccessCredentialView | null) => void;
  onIssue: (name: string, access: string, zone: string) => void;
  onRenew: (cert: CertificateView) => Promise<void>;
  renewing: boolean;
};

function usePage<T>(key: string, load: (signal: AbortSignal) => Promise<T>) {
  const [result, setResult] = useState<{ key: string; data: T }>();
  const [failure, setFailure] = useState<{ key: string; data: string }>();
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setResult(undefined);
    setFailure(undefined);
    if (key)
      void load(signal)
        .then((data) => {
          if (!signal.aborted) setResult({ key, data });
        })
        .catch((e: unknown) => {
          if (!signal.aborted)
            setFailure({
              key,
              data: e instanceof Error ? e.message : "读取失败",
            });
        });
    return () => controller.abort();
  }, [key, load]);
  return { data: currentPage(result, key), error: currentPage(failure, key) };
}

function Pager({
  label,
  page,
  total,
  go,
}: {
  label: string;
  page: number;
  total?: number;
  go: (page: number) => void;
}) {
  if (page === 1 && (!total || total <= 1)) return null;
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <Button
        variant="outline"
        size="sm"
        disabled={page <= 1}
        onClick={() => go(page - 1)}
      >
        上一页
      </Button>
      {label} {page} / {total ?? "—"}
      <Button
        variant="outline"
        size="sm"
        disabled={!total || page >= total}
        onClick={() => go(page + 1)}
      >
        下一页
      </Button>
    </div>
  );
}
function Failure({ message }: { message: string }) {
  return (
    <Alert variant="destructive">
      <AlertDescription>{message}</AlertDescription>
    </Alert>
  );
}

export function CloudflareDNSTab({
  credentials,
  certificates,
  machineFilter,
  onCredential,
  onIssue,
  onRenew,
  renewing,
}: Props) {
  const creds = credentials.filter((c) =>
    ["cf", "cloudflare"].includes(c.provider_type),
  );
  const [params, setParams] = useSearchParams();
  const recoveryAccess = params.get("cf_access") ?? "",
    recoveryZone = params.get("cf_zone") ?? "",
    recoveryId = params.get("cf_record") ?? "";
  const action = params.get("cf_recover");
  const recovering =
    (action === "link" || action === "unlink") &&
    [recoveryAccess, recoveryZone, recoveryId].every((v) =>
      /^[a-z0-9_-]{1,64}$/i.test(v),
    );
  function setRecovery(info?: CFRecovery) {
    setParams(
      (prev) => {
        for (const name of ["cf_access", "cf_zone", "cf_record", "cf_recover"])
          prev.delete(name);
        if (info) {
          prev.set("cf_access", info.access_id);
          prev.set("cf_zone", info.zone_id);
          prev.set("cf_record", info.record_id);
          prev.set("cf_recover", info.local_action);
        }
        return prev;
      },
      { replace: true },
    );
  }
  const [access, setAccess] = useState("");
  const [zoneID, setZoneID] = useState("");
  const [zonesPage, setZonesPage] = useState(1);
  const [recordsPage, setRecordsPage] = useState(1);
  const [revision, setRevision] = useState(0);
  const refresh = () => setRevision((n) => n + 1);
  const [task, setTask] = useState<RecordTask>();
  const [renew, setRenew] = useState<CertificateView>();
  const [unlink, setUnlink] = useState<CFLink>();
  const [pending, setPending] = useState(false);
  const [checking, setChecking] = useState("");
  const credential = creds.find((c) => c.id === access);
  const zones = usePage(
    credential ? `${access}/${zonesPage}/${revision}` : "",
    useCallback(
      (signal) => api.cloudflare.zones(access, zonesPage, signal),
      [access, zonesPage],
    ),
  );
  const zone = zones.data?.items.find((z) => z.id === zoneID);
  const records = usePage(
    zone ? `${access}/${zoneID}/${recordsPage}/${revision}` : "",
    useCallback(
      (signal) => api.cloudflare.records(access, zoneID, recordsPage, signal),
      [access, zoneID, recordsPage],
    ),
  );
  const links = usePage(String(revision), api.cloudflare.links);
  const machineList = usePage(String(revision), api.machines.list);
  const machines = machineList.data ?? [];
  const recoveryLink = links.data?.find(
    (l) => l.zone_id === recoveryZone && l.record_id === recoveryId,
  );
  const recoveryRow = usePage(
    recovering && action === "link"
      ? `${revision}/${recoveryAccess}/${recoveryZone}/${recoveryId}`
      : "",
    useCallback(
      (signal) =>
        api.cloudflare.record(recoveryAccess, recoveryZone, recoveryId, signal),
      [recoveryAccess, recoveryZone, recoveryId],
    ),
  );
  const [filter, setFilter] = useState(machineFilter);
  const selected = links.data?.filter(
    (l) => !filter || l.original_id === filter,
  );
  function changeZone(id: string) {
    setZoneID(id);
    setRecordsPage(1);
    setTask(undefined);
  }
  function changePage(page: number) {
    setZonesPage(page);
    changeZone("");
  }
  async function removeLink() {
    if (!unlink || pending) return;
    setPending(true);
    try {
      await api.cloudflare.unlink(unlink);
      if (
        recovering &&
        action === "unlink" &&
        unlink.zone_id === recoveryZone &&
        unlink.record_id === recoveryId
      )
        setRecovery();
      toast.success("仅解除本地关联，云端记录未修改");
    } catch (e) {
      toast.error(
        e instanceof Error ? e.message : "解除结果未确认，请刷新核对",
      );
    } finally {
      setPending(false);
      setUnlink(undefined);
      refresh();
    }
  }
  return (
    <div className="flex min-w-0 flex-col gap-4 pt-2 [overflow-wrap:anywhere]">
      {recovering && (
        <Card>
          <CardHeader>
            <CardTitle>云端已成功，本地关联更新失败</CardTitle>
            <CardDescription>
              授权{" "}
              {creds.find((c) => c.id === recoveryAccess)?.name ??
                recoveryAccess}{" "}
              · Zone {recoveryZone} · 记录 ID {recoveryId}。请仅重试本地操作。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {recoveryRow.error && <Failure message={recoveryRow.error} />}
            {recoveryRow.data && (
              <p>按 ID 回读：{describeRecord(recoveryRow.data)}</p>
            )}
            {recoveryLink && <p>{describeOwner(recoveryLink)}</p>}
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" onClick={refresh}>
                按 ID 刷新核对
              </Button>
              {action === "link" ? (
                <Button
                  disabled={
                    !recoveryRow.data ||
                    !!recoveryRow.data.read_only ||
                    !links.data ||
                    !machineList.data
                  }
                  onClick={() =>
                    setTask({
                      action: "link",
                      access: recoveryAccess,
                      alias:
                        creds.find((c) => c.id === recoveryAccess)?.name ??
                        "原授权",
                      zone: {
                        id: recoveryZone,
                        name: recoveryLink?.zone_name ?? "Zone",
                      },
                      record: recoveryRow.data,
                      link: recoveryLink,
                    })
                  }
                >
                  仅重试本地关联
                </Button>
              ) : (
                <Button
                  disabled={!recoveryLink}
                  onClick={() => setUnlink(recoveryLink)}
                >
                  仅重试解除关联
                </Button>
              )}
              <Button variant="ghost" onClick={() => setRecovery()}>
                已核对，关闭提示
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
      <Card>
        <CardHeader>
          <CardTitle>Cloudflare DNS</CardTitle>
          <CardDescription>
            按授权查询云端解析。查看需要 Zone Read 和 DNS Read 或
            Write；写入需要 DNS Write。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex min-w-0 flex-col gap-4">
          <div className="grid min-w-0 gap-4 md:grid-cols-2">
            <DNSPicker
              label="授权"
              value={credential?.id ?? ""}
              items={creds.map((c) => ({ label: c.name, value: c.id }))}
              onChange={(id) => {
                setAccess(id);
                changePage(1);
              }}
            />
            <DNSPicker
              label="域名"
              value={zone?.id ?? ""}
              items={
                zones.data?.items.map((z) => ({
                  label: `${z.name} · ${z.account?.name || "账号"} ${z.account?.id || z.id} · ${z.status}`,
                  value: z.id,
                })) ?? []
              }
              onChange={changeZone}
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => onCredential(null)}
            >
              新增授权
            </Button>
            {credential && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => onCredential(credential)}
              >
                编辑 / 轮换授权
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={refresh}>
              刷新核对
            </Button>
            <Pager
              label="域名"
              page={zonesPage}
              total={zones.data?.total_pages}
              go={changePage}
            />
          </div>
          {credential && !zones.data && !zones.error && <Spinner />}
          {zones.error && <Failure message={zones.error} />}
          {zones.data?.items.length === 0 && <p>当前授权没有可见域名。</p>}
          {links.error && (
            <Failure
              message={`无法读取本地关联，请刷新后再操作：${links.error}`}
            />
          )}
          {machineList.error && (
            <Failure message={`服务器信息无法确认：${machineList.error}`} />
          )}
        </CardContent>
      </Card>
      {zone && credential && (
        <Card>
          <CardHeader>
            <CardTitle>{zone.name}</CardTitle>
            <CardDescription>
              {zone.account?.name} · {zone.account?.id} · Zone {zone.id}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex min-w-0 flex-col gap-3">
            <div className="flex flex-wrap justify-between gap-2">
              <Button
                disabled={recovering || !records.data || !links.data}
                onClick={() =>
                  setTask({
                    access,
                    alias: credential.name,
                    zone,
                    action: "create",
                  })
                }
              >
                新增解析
              </Button>
              <Pager
                label="解析"
                page={recordsPage}
                total={records.data?.total_pages}
                go={setRecordsPage}
              />
            </div>
            {records.error ? (
              <Failure message={records.error} />
            ) : !records.data ? (
              <Spinner />
            ) : records.data.items.length === 0 ? (
              <p>暂无解析记录</p>
            ) : (
              records.data.items.map((record) => {
                const link = links.data?.find(
                  (l) => l.zone_id === zone.id && l.record_id === record.id,
                );
                const start = (action: RecordTask["action"]) =>
                  setTask({
                    access,
                    alias: credential.name,
                    zone,
                    record,
                    link,
                    action,
                  });
                const covering = record.read_only
                  ? []
                  : coveringCertificates(record.name, certificates);
                const group = records.data?.items.some(
                  (r) =>
                    r.id !== record.id &&
                    r.name === record.name &&
                    ["A", "AAAA"].includes(r.type) &&
                    r.proxied,
                );
                return (
                  <div
                    className="flex min-w-0 flex-col gap-2 border-t pt-3 text-sm"
                    key={record.id}
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline">{record.type}</Badge>
                      <strong>{record.name}</strong>
                      <Badge variant={record.proxied ? "default" : "secondary"}>
                        {proxyLabel(
                          record,
                          records.data?.total_pages ?? 2,
                          !!group,
                        )}
                      </Badge>{" "}
                      TTL {record.ttl === 1 ? "自动" : `${record.ttl} 秒`}
                    </div>
                    <p className="font-mono">{record.content}</p>
                    <p className="text-xs text-muted-foreground">
                      ID {record.id} · {record.modified_on}
                      {link && ` · 关联快照：${link.machine_name}`}
                    </p>
                    {group && ["A", "AAAA"].includes(record.type) && (
                      <p>同名地址有橙云，整组实际受代理影响。</p>
                    )}
                    {record.read_only ? (
                      <p>只读 · {record.read_only}</p>
                    ) : (
                      <div className="flex flex-wrap gap-2">
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={!links.data}
                          onClick={() => start("update")}
                        >
                          编辑
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={!links.data}
                          onClick={() => start("link")}
                        >
                          {link ? "重新确认关联" : "关联服务器"}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={covering.some(
                            (c) =>
                              c.status === "error" &&
                              c.access_id === access &&
                              c.domains.includes(record.name),
                          )}
                          onClick={() => onIssue(record.name, access, zone.id)}
                        >
                          申请证书
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={!links.data}
                          onClick={() => start("delete")}
                        >
                          删除解析
                        </Button>
                      </div>
                    )}
                    {covering.map((c) => (
                      <div
                        key={c.id}
                        className="flex flex-wrap items-center gap-2 text-xs"
                      >
                        <span>
                          证书覆盖：{c.domains.join("、")} · {c.status} ·{" "}
                          {c.not_after?.slice(0, 10) ?? "未签发"} · 自动续签
                          {c.auto_renew ? "开" : "关"} · 原凭证{" "}
                          {credentials.find((v) => v.id === c.access_id)
                            ?.name ?? "无"}
                        </span>
                        {c.acme_provider !== "manual" && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={renewing}
                            onClick={() => setRenew(c)}
                          >
                            签发 / 续签
                          </Button>
                        )}
                      </div>
                    ))}
                  </div>
                );
              })
            )}
          </CardContent>
        </Card>
      )}
      <Card>
        <CardHeader>
          <CardTitle>关联核对 · {selected?.length ?? "—"}</CardTitle>
          <CardDescription>
            仅显示明确确认过的归属。删机、到期或 IP 变化都不会自动修改解析。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex min-w-0 flex-col gap-3">
          {filter && (
            <Button size="sm" variant="outline" onClick={() => setFilter("")}>
              查看全部关联
            </Button>
          )}
          {selected?.map((link) => (
            <LinkCheck
              key={`${revision}/${link.zone_id}/${link.record_id}/${link.version}`}
              link={link}
              check={checking === `${link.zone_id}/${link.record_id}`}
              onRefresh={() => {
                setChecking(`${link.zone_id}/${link.record_id}`);
                refresh();
              }}
              alias={
                creds.find((c) => c.id === link.access_id)?.name ?? "原授权"
              }
              onTask={setTask}
              onUnlink={() => setUnlink(link)}
            />
          ))}
          {selected?.length === 0 && (
            <p className="text-sm text-muted-foreground">暂无关联记录</p>
          )}
        </CardContent>
      </Card>
      {task && (
        <CloudflareRecordDialog
          task={task}
          machines={machines}
          onPartial={(info) => {
            setTask(undefined);
            setRecovery(info);
            refresh();
            window.scrollTo({ top: 0 });
          }}
          onClose={(reload, success) => {
            if (
              success &&
              recovering &&
              task.action === "link" &&
              task.zone.id === recoveryZone &&
              task.record?.id === recoveryId
            )
              setRecovery();
            setTask(undefined);
            if (reload) refresh();
          }}
        />
      )}
      <ConfirmDialog
        open={!!unlink}
        onOpenChange={(o) => {
          if (!o && !pending) setUnlink(undefined);
        }}
        title="仅解除本地关联"
        description={`${unlink ? describeOwner(unlink) : ""} · ${unlink?.name} → ${unlink?.content}（${unlink?.record_id}）。不会删除或修改云端解析。`}
        confirmLabel="确认解除"
        pending={pending}
        onConfirm={removeLink}
      />
      <ConfirmDialog
        open={!!renew}
        onOpenChange={(o) => {
          if (!o) setRenew(undefined);
        }}
        title="使用原证书配置签发 / 续签"
        description={`${renew?.domains.join("、")}。沿用原凭证，可能分发给已绑定的使用方。自动续签每 12 小时检查未签发或剩余不超过 30 天的证书。`}
        confirmLabel="确认续签"
        destructive={false}
        pending={renewing}
        onConfirm={async () => {
          if (renew) await onRenew(renew);
          setRenew(undefined);
        }}
      />
    </div>
  );
}

function LinkCheck({
  link,
  onRefresh,
  check,
  alias,
  onTask,
  onUnlink,
}: {
  link: CFLink;
  onRefresh: () => void;
  check: boolean;
  alias: string;
  onTask: (task: RecordTask) => void;
  onUnlink: () => void;
}) {
  const { data, error } = usePage<CFRecord>(
    check ? String(check) : "",
    useCallback(
      (signal) =>
        api.cloudflare.record(
          link.access_id,
          link.zone_id,
          link.record_id,
          signal,
        ),
      [link],
    ),
  );
  const start = (action: "update" | "delete") =>
    onTask({
      action,
      access: link.access_id,
      alias,
      zone: { id: link.zone_id, name: link.zone_name },
      record: data,
      link,
    });
  return (
    <div className="flex min-w-0 flex-col gap-2 border-t pt-3 text-sm">
      <strong>
        {link.machine_name} · {link.machine_ip || "未填 IP"} · {alias}
      </strong>
      <p>{describeOwner(link)}</p>
      <p>
        关联时：{describeRecord(link)} · {link.record_id}
      </p>
      {data && (
        <p>
          云端：{describeRecord(data)} ·{" "}
          {data.modified_on !== link.modified_on ||
          describeRecord(data) !== describeRecord(link)
            ? "已变化，请核对"
            : "与快照一致"}{" "}
          {data.read_only}
        </p>
      )}
      {error && <Failure message={`无法确认云端记录：${error}`} />}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" onClick={onRefresh}>
          {check && !data && !error ? "核对中…" : "核对解析"}
        </Button>
        {data && !data.read_only && (
          <>
            <Button size="sm" variant="outline" onClick={() => start("update")}>
              改指向
            </Button>
            <Button size="sm" variant="outline" onClick={() => start("delete")}>
              删除解析
            </Button>
          </>
        )}
        <Button size="sm" variant="ghost" onClick={onUnlink}>
          仅解除关联
        </Button>
      </div>
    </div>
  );
}
