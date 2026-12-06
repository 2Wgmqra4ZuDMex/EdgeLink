import type { Inbound, Machine, Node, Outbound, ReverseTunnel, RouteRule } from "../types/api.ts";
import { findReverseTunnelForOutbound, resolveInboundRouteSummary } from "./phase2-helpers.ts";

export const HY2_BUILTIN_DIRECT = "@builtin/direct";

type SubscriptionLineOutbound = {
  kind: "route" | "direct" | "outbound" | "unavailable";
  label: string;
  detail?: string;
};

export function resolveSubscriptionLineOutbound(
  line: Pick<Node, "outbound_tag">,
  inbound: Pick<Inbound, "id" | "machine_id" | "tag" | "protocol">,
  outbounds: readonly Pick<Outbound, "machine_id" | "tag" | "type" | "settings_json" | "enabled" | "detour_outbound_id">[],
  tunnels: readonly Pick<ReverseTunnel, "entry_machine_id" | "target_machine_id" | "entry_local_port" | "target_inbound_id" | "enabled">[],
  machines: readonly Pick<Machine, "id" | "name">[],
  routeRules: readonly Pick<RouteRule, "machine_id" | "match_json" | "outbound_tag" | "priority" | "id" | "enabled" | "created_at">[],
): SubscriptionLineOutbound {
  const tag = line.outbound_tag?.trim();
  if (inbound.protocol !== "hysteria2" || !tag) {
    const summary = resolveInboundRouteSummary(inbound, routeRules, outbounds, tunnels, machines);
    return { kind: "route", label: "按路由列表", detail: summary.label.replace(/^出口：/, "") };
  }
  if (tag === HY2_BUILTIN_DIRECT) {
    return { kind: "direct", label: "本机直出" };
  }

  const outbound = outbounds.find((out) =>
    out.machine_id === inbound.machine_id && out.tag === tag && out.enabled,
  );
  if (!outbound) {
    return { kind: "unavailable", label: "出站已停用，线路不通" };
  }
  // The center puts block outbounds in rejectTags rather than routableTags.
  if (outbound.type === "block") {
    return { kind: "unavailable", label: "出站会拦截流量，线路不通" };
  }

  const tunnel = findReverseTunnelForOutbound(outbound, tunnels);
  const target = tunnel && machines.find((machine) => machine.id === tunnel.target_machine_id);
  return {
    kind: "outbound",
    label: outbound.tag,
    detail: tunnel ? `经 ${target?.name || tunnel.target_machine_id}` : undefined,
  };
}
