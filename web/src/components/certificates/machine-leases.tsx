import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Field, FieldLabel } from "@/components/ui/field";
import { api } from "@/lib/api-client";
import { leaseReminder, untilShanghaiMidnight } from "@/lib/cloudflare";
import type { CFLease } from "@/types/api";

export function useMachineLeases() {
  const [items, setItems] = useState<CFLease[]>([]);
  const [failed, setFailed] = useState(false);
  const [loading, setLoading] = useState(true);
  const request = useRef<AbortController | null>(null);
  const refresh = useCallback(async () => {
    request.current?.abort();
    setLoading(true);
    const controller = new AbortController();
    request.current = controller;
    try {
      const view = await api.cloudflare.leases(controller.signal);
      if (!controller.signal.aborted) {
        setItems(view.items);
        setFailed(false);
      }
    } catch {
      if (!controller.signal.aborted) setFailed(true);
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, []);
  useEffect(() => {
    let timer: number;
    function schedule() {
      window.clearTimeout(timer);
      void refresh();
      timer = window.setTimeout(
        schedule,
        untilShanghaiMidnight(Date.now()) + 500,
      );
    }
    schedule();
    window.addEventListener("focus", schedule);
    return () => {
      request.current?.abort();
      window.clearTimeout(timer);
      window.removeEventListener("focus", schedule);
    };
  }, [refresh]);
  return { items, failed, loading, refresh };
}
export function CheckDNS({ id }: { id: string }) {
  return (
    <Link
      className="underline underline-offset-4"
      to={`/certificates?tab=cloudflare&machine_id=${encodeURIComponent(id)}`}
    >
      核对解析
    </Link>
  );
}
export function LeaseAlerts({
  leases,
}: {
  leases: ReturnType<typeof useMachineLeases>;
}) {
  const due = leases.items.filter((l) => leaseReminder(l.status, l.days));
  if (leases.failed)
    return (
      <Alert>
        <AlertDescription>
          退租提醒读取失败，
          <button
            type="button"
            className="underline"
            onClick={() => void leases.refresh()}
          >
            重新查询
          </button>
        </AlertDescription>
      </Alert>
    );
  if (!due.length) return null;
  return (
    <Alert>
      <AlertTitle>退租提醒 · 上海日期</AlertTitle>
      <AlertDescription>
        {due.map((l) => (
          <p key={l.machine_id}>
            {l.name} · {l.lease_date} · {leaseReminder(l.status, l.days)} · 关联{" "}
            {l.links} 条 <CheckDNS id={l.machine_id} />
          </p>
        ))}
      </AlertDescription>
    </Alert>
  );
}
export function LeaseEditor({
  lease,
  refresh,
}: {
  lease: CFLease;
  refresh: () => Promise<void>;
}) {
  const [date, setDate] = useState(lease.lease_date);
  const [busy, setBusy] = useState(false);
  async function save(value: string) {
    if (busy) return;
    setBusy(true);
    try {
      await api.cloudflare.saveLease(lease.machine_id, value, lease.lease_date);
      toast.success(value ? "退租日已保存" : "退租日已清空");
      setDate(value);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "保存失败，请刷新核对");
    } finally {
      await refresh();
      setBusy(false);
    }
  }
  return (
    <Field className="mt-2 gap-1">
      <FieldLabel htmlFor={`lease-${lease.machine_id}`}>
        退租日（上海）
      </FieldLabel>
      <div className="flex flex-wrap gap-1">
        <Input
          className="w-36"
          id={`lease-${lease.machine_id}`}
          type="date"
          value={date}
          onChange={(e) => setDate(e.target.value)}
          disabled={busy}
        />
        <Button
          size="sm"
          variant="outline"
          disabled={busy || !date || date === lease.lease_date}
          onClick={() => void save(date)}
        >
          保存日期
        </Button>
        {lease.lease_date && (
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            onClick={() => void save("")}
          >
            清空
          </Button>
        )}
      </div>
    </Field>
  );
}
