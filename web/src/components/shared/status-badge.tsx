import { Badge } from "@/components/ui/badge";
import type { DerivedUserStatus } from "@/lib/format";
import type { MachineStatus } from "@/types/api";

export function MachineStatusBadge({ status }: { status: MachineStatus }) {
  if (status === "online") {
    return <Badge variant="default">在线</Badge>;
  }
  return <Badge variant="secondary">离线</Badge>;
}

export function SyncStateBadge({
  desired,
  applied,
  lastError,
}: {
  desired: number;
  applied: number;
  lastError?: string;
}) {
  if (lastError) {
    return <Badge variant="destructive">异常 (v{applied}/v{desired})</Badge>;
  }
  if (desired > applied) {
    return <Badge variant="outline">待同步 (v{applied}/v{desired})</Badge>;
  }
  return <Badge variant="secondary">已同步 v{applied}</Badge>;
}

export function UserStatusBadge({ status }: { status: DerivedUserStatus }) {
  switch (status) {
    case "active":
      return <Badge variant="default">正常</Badge>;
    case "pending_plan":
      return <Badge variant="secondary">待分配套餐</Badge>;
    case "banned":
      return <Badge variant="destructive">已封禁</Badge>;
    case "expired":
      return <Badge variant="outline">已过期</Badge>;
    case "quota_exceeded":
      return <Badge variant="destructive">流量耗尽</Badge>;
  }
}

export function ProtocolBadge({ protocol }: { protocol: string }) {
  switch (protocol) {
    case "vless":
      return <Badge variant="default">VLESS</Badge>;
    case "hysteria2":
      return <Badge variant="secondary">Hysteria2</Badge>;
    case "trojan":
      return <Badge variant="outline">Trojan</Badge>;
    default:
      return <Badge variant="outline">{protocol}</Badge>;
  }
}
