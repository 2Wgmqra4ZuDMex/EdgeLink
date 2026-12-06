import assert from "node:assert/strict";
import test from "node:test";
import { HY2_BUILTIN_DIRECT, resolveSubscriptionLineOutbound } from "../subscription-line-outbound.ts";

const inbound = { id: "inbound", machine_id: "entry", tag: "hy2-443", protocol: "hysteria2" as const };
const outbound = {
  machine_id: "entry",
  tag: "中国移动-hy2",
  type: "hysteria2" as const,
  settings_json: '{"server":"127.0.0.1","server_port":18443}',
  enabled: true,
  detour_outbound_id: "",
};
const tunnel = {
  entry_machine_id: "entry", target_machine_id: "nat", entry_local_port: 18443,
  target_inbound_id: "receiver", enabled: true,
};
const machines = [{ id: "entry", name: "达拉斯" }, { id: "nat", name: "小主机" }];
const rule = {
  id: "rule", machine_id: inbound.machine_id, match_json: '{"inbound":["hy2-443"]}',
  outbound_tag: outbound.tag, priority: 1, enabled: true, created_at: "2026-12-01T00:00:00Z",
};

test("uses the existing route summary for a blank HY2 exit or a non-HY2 inbound", () => {
  assert.deepEqual(resolveSubscriptionLineOutbound({}, inbound, [], [], machines, []), {
    kind: "route", label: "按路由列表", detail: "本机直出",
  });
  assert.deepEqual(resolveSubscriptionLineOutbound(
    { outbound_tag: HY2_BUILTIN_DIRECT }, { ...inbound, protocol: "vless" },
    [outbound], [tunnel], machines, [rule],
  ), { kind: "route", label: "按路由列表", detail: "中国移动-hy2（经 小主机 · HY2）" });
});

test("shows the built-in direct exit without a stored outbound", () => {
  assert.deepEqual(resolveSubscriptionLineOutbound(
    { outbound_tag: HY2_BUILTIN_DIRECT }, inbound, [], [], machines, [rule],
  ), { kind: "direct", label: "本机直出" });
});

test("shows the enabled outbound name, with a detail only when it uses a tunnel", () => {
  const line = { outbound_tag: outbound.tag };
  assert.deepEqual(resolveSubscriptionLineOutbound(line, inbound, [outbound], [tunnel], machines, []), {
    kind: "outbound", label: outbound.tag, detail: "经 小主机",
  });
  assert.deepEqual(resolveSubscriptionLineOutbound(line, inbound, [outbound], [], machines, []), {
    kind: "outbound", label: outbound.tag, detail: undefined,
  });
});

test("marks missing and disabled outbounds unavailable even if another machine has the name", () => {
  const line = { outbound_tag: outbound.tag };
  const elsewhere = { ...outbound, machine_id: "nat" };
  for (const outbounds of [[elsewhere], [elsewhere, { ...outbound, enabled: false }]]) {
    assert.deepEqual(resolveSubscriptionLineOutbound(line, inbound, outbounds, [tunnel], machines, [rule]), {
      kind: "unavailable", label: "出站已停用，线路不通",
    });
  }
});

test("rejects an enabled block outbound without treating policy groups or WireGuard as blocked", () => {
  const line = { outbound_tag: outbound.tag };
  assert.deepEqual(resolveSubscriptionLineOutbound(
    line, inbound, [{ ...outbound, type: "block" }], [], machines, [],
  ), { kind: "unavailable", label: "出站会拦截流量，线路不通" });
  for (const type of ["selector", "urltest", "wireguard"] as const) {
    assert.equal(resolveSubscriptionLineOutbound(
      line, inbound, [{ ...outbound, type }], [], machines, [],
    ).kind, "outbound");
  }
});

test("an earlier catch-all reject also wins in the line's route-list detail", () => {
  const specific = { ...rule, priority: 100, outbound_tag: "direct" };
  const catchAll = { ...rule, id: "catch-all", match_json: "{}", outbound_tag: "block" };
  assert.deepEqual(resolveSubscriptionLineOutbound(
    {}, inbound, [], [], machines, [specific, catchAll],
  ), { kind: "route", label: "按路由列表", detail: "阻断" });
});
