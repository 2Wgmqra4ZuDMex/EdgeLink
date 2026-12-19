import assert from "node:assert/strict";
import test from "node:test";
import {
  dnsActionAvailability,
  dnsActionPending,
  formatDNSCheck,
  formatDNSControlFailure,
  formatDNSResult,
  showDNSCandidateTrials,
  showDNSCheckDetails,
} from "../dns-check.ts";
import type { DNSCheckView, Machine } from "../../types/api.ts";

const TCP_HINT = "部分域名第一次解析可能较慢或超时";
const DISCARD_HINT =
  "此机 Unbound 不支持延长迟到回复的保留时间，迟到的回复可能被丢弃，首次查询可能超时";

function machine(view?: Partial<DNSCheckView> | null, extra: Partial<Machine> = {}): Machine {
  const base: Machine = {
    id: "m1",
    name: "edge",
    region: "",
    public_ip: "",
    network_mode: "public",
    edge_443_mode: "singbox_direct",
    dns_mode: "unbound_local",
    ops_ssh_enabled: false,
    status: "online",
    capabilities_json: "{}",
    desired_version: 3,
    applied_version: 3,
    last_error: "",
    telemetry_json: '{"dns_alive":true}',
    created_at: "",
    updated_at: "",
    ...extra,
  };
  if (view !== null) {
    base.dns_check = {
      version: 3,
      seq: 1,
      kind: "check",
      method: "standard",
      choice_reason: "udp_ok",
      udp: "ok",
      tcp: "ok",
      local: "ok",
      passed: 2,
      total: 2,
      elapsed_ms: 120,
      auto_supported: true,
      state: "available",
      checked_at: "2026-12-18T12:00:00Z",
      ...view,
    };
  }
  return base;
}

test("DNS check presentation: sample labels", () => {
  assert.equal(formatDNSCheck(machine({})).label, "样本通过（2/2）");
  assert.equal(formatDNSCheck(machine({ passed: 1, detail: "servfail" })).label, "部分样本通过（1/2）");
  assert.equal(
    formatDNSCheck(machine({ local: "failed", passed: 0, reason: "local_failed", state: "unavailable" })).label,
    "样本未通过（0/2）",
  );
  assert.equal(formatDNSCheck(machine({ local: "unchecked", passed: 0, total: 0, state: "unchecked" })).label, "未检测");
  const p = formatDNSCheck(machine({}));
  assert.equal(p.method, "标准递归");
  assert.match(p.choice, /标准递归/);
  assert.match(p.detail, /只代表本次样本，可能命中缓存/);
});

test("DNS check presentation: precheck and install failures show their stage, never 0/2", () => {
  const pre = formatDNSCheck(
    machine({ kind: "apply", reason: "paths_failed", local: "unchecked", passed: 0, total: 2, state: "unavailable", method: "none", udp: "timeout", tcp: "timeout" }),
  );
  assert.doesNotMatch(pre.label, /0\/2/);
  assert.match(pre.label, /预检/);
  const inst = formatDNSCheck(
    machine({ kind: "apply", reason: "install_failed", local: "unchecked", passed: 0, total: 2, state: "unavailable", method: "none" }),
  );
  assert.doesNotMatch(inst.label, /0\/2/);
  assert.match(inst.label, /安装/);
  assert.match(inst.detail, /本次未启用/);
});

test("DNS check presentation: TCP-only hints", () => {
  const ok = formatDNSCheck(machine({ method: "tcp_only", choice_reason: "udp_failed", udp: "timeout", applied_options: ["discard-timeout"] }));
  assert.equal(ok.method, "仅 TCP 递归");
  assert.ok(ok.detail.includes(TCP_HINT));
  assert.ok(!ok.detail.includes(DISCARD_HINT));
  const failing = formatDNSCheck(machine({ method: "tcp_only", local: "failed", passed: 0, reason: "local_failed", state: "unavailable" }));
  assert.ok(failing.detail.includes(TCP_HINT), "the fixed hint shows whatever the result");
  const omitted = formatDNSCheck(machine({ method: "tcp_only", choice_reason: "udp_failed", omitted_options: ["discard-timeout"] }));
  assert.ok(omitted.detail.includes(DISCARD_HINT));
  const fallback = formatDNSCheck(machine({ method: "tcp_only", choice_reason: "standard_failed", kind: "apply", tcp_only: "ok", standard: "local_failed" }));
  assert.match(fallback.choice, /标准递归试解析失败/);
});

test("DNS check presentation: slow, AAAA timeout and TCP-limited standard", () => {
  const p = formatDNSCheck(machine({ detail: "aaaa_timeout,slow", tcp: "timeout" }));
  assert.match(p.detail, /AAAA/);
  assert.match(p.detail, /5 秒/);
  assert.match(p.detail, /大应答可能失败/);
});

test("DNS check presentation: kept method, unknown method and running failures", () => {
  const kept = formatDNSCheck(machine({ kind: "apply", version: 4, reason: "local_failed", local: "failed", passed: 0, state: "unavailable" }));
  assert.match(kept.detail, /本次未启用，保留标准递归/);
  const unknown = formatDNSCheck(machine({ kind: "apply", method: "unknown", reason: "rollback_failed", state: "unavailable" }));
  assert.equal(unknown.method, "当前方式未知");
  assert.match(unknown.detail, /恢复失败，当前方式未知/);
  const running = formatDNSCheck(machine({ kind: "check", method: "tcp_only", local: "failed", passed: 0, reason: "local_failed", state: "unavailable" }));
  assert.match(running.detail, /仍使用仅 TCP 递归/);
  assert.match(running.detail, /不会自动更换/);
});

test("DNS check presentation: unavailable, offline, stale and missing data", () => {
  const legacy = formatDNSCheck(machine({ auto_supported: false, state: "unchecked", status_reason: "unsupported", method: undefined, local: undefined, passed: 0, total: 0 }));
  assert.equal(legacy.label, "未检测");
  assert.match(legacy.detail, /自动选择不可用/);
  const offline = formatDNSCheck(machine({ auto_supported: false, state: "unchecked", status_reason: "offline", passed: 0, total: 0, local: undefined, method: undefined }, { status: "offline" }));
  assert.equal(offline.label, "未检测");
  assert.match(offline.detail, /离线/);
  const stale = formatDNSCheck(machine({ state: "unchecked", status_reason: "stale" }));
  assert.equal(stale.label, "未检测");
  assert.match(stale.detail, /超过 10 分钟/);
  const missing = formatDNSCheck(machine(null));
  assert.equal(missing.label, "未检测");
  // dns_alive alone is never a pass.
  const aliveOnly = formatDNSCheck(machine({ state: "unchecked", status_reason: "pending", local: undefined, passed: 0, total: 0, method: undefined }));
  assert.equal(aliveOnly.label, "未检测");
});

test("DNS check presentation: system mode with a running process", () => {
  const p = formatDNSCheck(machine({ state: "unchecked", status_reason: "pending" }, { dns_mode: "system", telemetry_json: '{"dns_alive":true}' }));
  assert.equal(p.label, "未检测");
  assert.match(p.method, /系统/);
  assert.doesNotMatch(p.label, /通过/);
});

test("DNS check presentation: unknown codes are never echoed", () => {
  const p = formatDNSCheck(machine({ reason: "weird<script>", detail: "evil.example,slow", choice_reason: "magic", state: "unavailable", local: "failed", passed: 0 }));
  for (const text of [p.label, p.method, p.choice, p.detail]) {
    assert.doesNotMatch(text, /weird|script|evil|magic/);
  }
});

test("DNS check presentation: restored or unpersisted results never read as a pass", () => {
  const restored = formatDNSCheck(
    machine({ kind: "apply", version: 4, reason: "apply_failed", standard: "ok", local: "ok", passed: 2, state: "unavailable" }),
  );
  assert.doesNotMatch(restored.label, /通过/);
  assert.equal(restored.label, "整机切换失败，已恢复原 DNS");
  const unsaved = formatDNSCheck(
    machine({ kind: "reapply", reason: "state_write_failed", local: "ok", passed: 2, state: "unavailable" }),
  );
  assert.doesNotMatch(unsaved.label, /通过/);
  assert.equal(unsaved.label, "本机记录未保存，未启用");
  // Any future non-available state with passing samples is still not shown as a pass.
  const odd = formatDNSCheck(machine({ reason: "local_failed", local: "ok", passed: 2, state: "unavailable" }));
  assert.doesNotMatch(odd.label, /通过/);
});

test("DNS result codes are mapped, unknown codes are not echoed", () => {
  assert.equal(formatDNSResult("timeout"), "超时");
  assert.equal(formatDNSResult("paths_failed"), "对外预检未通过");
  assert.equal(formatDNSResult(undefined), "未检测");
  assert.equal(formatDNSResult("evil<code>"), "未知原因");
});

test("DNS check presentation: an edge without automatic selection shows no sample details", () => {
  const p = formatDNSCheck(
    machine({ auto_supported: false, state: "unchecked", status_reason: "unsupported", method: "tcp_only", local: "ok", passed: 2, detail: "slow" }),
  );
  assert.match(p.detail, /自动选择不可用/);
  assert.doesNotMatch(p.detail, /TCP|样本|5 秒/);
  assert.equal(p.method, "—");
});

test("DNS check details: system mode hides old Unbound results and explains a running process", () => {
  const sys = machine(
    { kind: "check", version: 1, udp: "network_error", tcp: "timeout", standard: "paths_failed", state: "unchecked", status_reason: "version_mismatch" },
    { dns_mode: "system", applied_version: 2, desired_version: 2, telemetry_json: '{"dns_alive":true}' },
  );
  assert.equal(showDNSCheckDetails(sys), false);
  const p = formatDNSCheck(sys);
  assert.equal(p.label, "未检测");
  assert.doesNotMatch(p.detail, /超时|网络错误|预检/);
  assert.match(p.detail, /本机 53 端口上仍有解析服务在运行，系统 DNS 模式下线路不直接使用它/);
  assert.doesNotMatch(p.detail, /Unbound/);
  const quiet = formatDNSCheck(machine(null, { dns_mode: "system", telemetry_json: "{}" }));
  assert.doesNotMatch(quiet.detail, /进程/);
  assert.equal(showDNSCheckDetails(machine({})), true);
  assert.equal(showDNSCheckDetails(machine({ auto_supported: false, state: "unchecked", status_reason: "unsupported" })), false);
});

test("DNS check details: candidate trials stay visible after a later read-only check", () => {
  const m = machine({ kind: "check", method: "tcp_only", choice_reason: "standard_failed", standard: "local_failed", tcp_only: "ok" });
  assert.equal(showDNSCandidateTrials(m), true);
  assert.match(formatDNSCheck(m).choice, /标准递归试解析失败/);
  assert.equal(showDNSCandidateTrials(machine({ kind: "check" })), false);
});

test("DNS check presentation: a first enable that failed keeps the machine's original resolver", () => {
  const p = formatDNSCheck(
    machine({ kind: "apply", reason: "local_failed", local: "failed", passed: 0, state: "unavailable", method: "none" }),
  );
  assert.match(p.detail, /本次未启用，这台机器仍使用原来的解析方式/);
  assert.doesNotMatch(p.detail, /保留原配置/);
  assert.match(p.detail, /DNS 这一步失败会中止这次整机下发，之后的隧道、端口跳跃、网络调优和 sing-box 配置都没有切换，已应用版本不变/);
  // Only a whole-machine apply aborts other steps; a reapply or a later-step failure does not say so.
  const reapply = formatDNSCheck(machine({ kind: "reapply", reason: "local_failed", local: "failed", passed: 0, state: "unavailable" }));
  assert.doesNotMatch(reapply.detail, /中止/);
  const later = formatDNSCheck(machine({ kind: "apply", reason: "apply_failed", state: "unavailable" }));
  assert.doesNotMatch(later.detail, /中止/);
});

test("DNS check presentation: an unsaved record reads differently on the two paths", () => {
  const whole = formatDNSCheck(
    machine({ kind: "apply", reason: "state_write_failed", standard: "ok", local: "ok", passed: 2, state: "unavailable" }),
  );
  assert.equal(whole.label, "新配置已生效，本机记录未保存");
  assert.doesNotMatch(whole.label, /未启用|通过/);
  assert.match(whole.detail, /这一版的 DNS（标准递归）和其他配置已在运行，但本机记录写入失败/);
  assert.match(
    whole.detail,
    /边缘节点重启后，sing-box、隧道和端口跳跃先按上次保存的记录启动，本机 Unbound 仍用这一版的 DNS 配置；连上中心后会重新应用这一版/,
  );
  assert.doesNotMatch(whole.detail, /按上次保存的记录启动，连上/);
  const reapply = formatDNSCheck(
    machine({ kind: "reapply", reason: "state_write_failed", local: "ok", passed: 2, state: "unavailable" }),
  );
  assert.equal(reapply.label, "本机记录未保存，未启用");
  assert.match(reapply.detail, /重新应用的结果没能写入本机记录，已恢复并继续使用标准递归/);
  assert.doesNotMatch(reapply.detail, /已在运行/);
});

test("DNS check presentation: a reapply pre-empted by a whole-machine apply", () => {
  const p = formatDNSCheck(
    machine({ kind: "reapply", reason: "reapply_preempted", method: "tcp_only", udp: undefined, tcp: undefined, local: undefined, passed: 0, total: 0, state: "unavailable" }),
  );
  assert.equal(p.label, "重新应用已取消");
  assert.equal(p.method, "仅 TCP 递归");
  assert.match(p.detail, /重新应用被整机下发打断，已取消，仍使用仅 TCP 递归/);
  const lost = formatDNSCheck(machine({ kind: "reapply", reason: "rollback_failed", method: "unknown", state: "unavailable" }));
  assert.match(lost.detail, /恢复失败，当前方式未知/);
});

test("DNS check presentation: a target that has not been applied yet reads neutrally", () => {
  // Applied v3, target v4: either still being applied (the seconds after a
  // push) or failed after a skipped DNS step. The panel cannot tell which, so
  // it must not read as a failure, nor as waiting for a check.
  const p = formatDNSCheck(
    machine({ version: 3, state: "unchecked", status_reason: "version_mismatch" }, { applied_version: 3, desired_version: 4 }),
  );
  assert.equal(p.label, "新配置 v4 尚未应用，结果对应 v3");
  assert.match(p.detail, /目标配置 v4 还没有在这台机器上应用（可能正在应用，也可能应用失败），检测结果对应已应用的 v3/);
  assert.doesNotMatch(p.label, /失败|成功/);
  assert.doesNotMatch(`${p.label}${p.detail}`, /等待确认|未检测|通过/);
  // An old error message does not change it: last_error is not tied to a version.
  const withOldError = formatDNSCheck(
    machine({ version: 3, state: "unchecked", status_reason: "version_mismatch" }, { applied_version: 3, desired_version: 4, last_error: "sing-box check failed" }),
  );
  assert.equal(withOldError.label, p.label);
  // Applied version caught up, result still from the previous one: waiting.
  const waiting = formatDNSCheck(
    machine({ version: 3, state: "unchecked", status_reason: "version_mismatch" }, { applied_version: 4, desired_version: 4 }),
  );
  assert.equal(waiting.label, "等待确认新配置");
  assert.match(waiting.detail, /正在等边缘服务器确认新配置/);
});

test("DNS check presentation: a result of the previous target waits for the edge to confirm", () => {
  const p = formatDNSCheck(machine({ version: 2, state: "unchecked", status_reason: "version_mismatch" }));
  assert.equal(p.label, "等待确认新配置");
  assert.doesNotMatch(p.label, /未检测|通过/);
  assert.match(p.detail, /配置刚更新，正在等边缘服务器确认新配置，确认后显示检测结果/);
  assert.doesNotMatch(p.detail, /其他配置版本/);
  // Never checked stays "未检测".
  assert.equal(formatDNSCheck(machine(null)).label, "未检测");
  assert.equal(
    formatDNSCheck(machine({ state: "unchecked", status_reason: "pending", local: undefined, passed: 0, total: 0, method: undefined })).label,
    "未检测",
  );
});

test("DNS actions stay disabled after acceptance until a new result or the last refresh", () => {
  const accepted = { seq: 5, until: 1000 };
  assert.equal(dnsActionPending(machine({ seq: 5 }), accepted, 500), true);
  assert.equal(dnsActionPending(machine({ seq: 5 }), accepted, 1000), false);
  assert.equal(dnsActionPending(machine({ seq: 6 }), accepted, 500), false);
  assert.equal(dnsActionPending(machine(null), { until: 1000 }, 500), true);
  assert.equal(dnsActionPending(machine({ seq: 5 }), undefined, 500), false);
});

test("DNS check presentation: TCP-only after a failed standard trial suggests reapplying when UDP now works", () => {
  const HINT = /选择方式时标准递归试解析没有通过，所以现在使用仅 TCP 递归；如果那时只是网络临时故障，可以点「重新应用 DNS」重新选择一次/;
  const base = { method: "tcp_only" as const, choice_reason: "standard_failed", udp: "ok", tcp: "ok", standard: "local_failed", tcp_only: "ok" };
  const shown = formatDNSCheck(machine(base));
  assert.match(shown.detail, HINT);
  assert.doesNotMatch(shown.detail, /故障导致|错误|一定/);
  assert.equal(shown.label, "样本通过（2/2）");
  // Not shown otherwise.
  for (const [name, m] of [
    ["udp failed", machine({ ...base, udp: "timeout" })],
    ["udp unchecked", machine({ ...base, udp: "unchecked" })],
    ["udp missing", machine({ ...base, udp: undefined })],
    ["udp_failed reason", machine({ ...base, choice_reason: "udp_failed", standard: undefined })],
    ["standard in use", machine({ ...base, method: "standard", choice_reason: "udp_ok" })],
    ["unknown method", machine({ ...base, method: "unknown", reason: "rollback_failed", state: "unavailable" })],
    ["not enabled", machine({ ...base, method: "none", reason: "local_failed", state: "unavailable" })],
    ["system mode", machine(base, { dns_mode: "system" })],
    ["no automatic selection", machine({ ...base, auto_supported: false, state: "unchecked", status_reason: "unsupported" })],
  ] as const) {
    assert.doesNotMatch(formatDNSCheck(m).detail, HINT, name);
  }
});

test("DNS check presentation: failures whose cause is logged point to the Edge Node log", () => {
  const LOG = /具体原因已记录在这台边缘服务器的边缘节点日志里/;
  for (const [kind, reason, method] of [
    ["apply", "install_failed", "none"],
    ["apply", "checkconf_failed", "standard"],
    ["apply", "reload_failed", "standard"],
    ["apply", "rollback_failed", "unknown"],
    ["apply", "state_write_failed", "standard"],
    ["reapply", "config_write_failed", "tcp_only"],
    ["reapply", "config_conflict", "standard"],
  ] as const) {
    const p = formatDNSCheck(machine({ kind, reason, method, local: "unchecked", passed: 0, state: "unavailable" }));
    assert.match(p.detail, LOG, `${kind}/${reason}`);
    assert.doesNotMatch(p.detail, /journalctl|docker logs/, "no fixed command");
  }
  // No pointer where nothing was logged, the log adds nothing to the panel
  // (paths and samples are shown above), or the failure is not about DNS itself.
  for (const [kind, reason] of [
    ["apply", "paths_failed"],
    ["apply", "local_failed"],
    ["reapply", "local_failed"],
    ["apply", "apply_failed"],
    ["reapply", "reapply_preempted"],
    ["apply", "canceled"],
    ["check", "local_failed"],
    ["check", "config_conflict"],
    ["apply", ""],
  ] as const) {
    const p = formatDNSCheck(machine({ kind, reason, local: "failed", passed: 0, state: "unavailable" }));
    assert.doesNotMatch(p.detail, LOG, `${kind}/${reason}`);
  }
  assert.doesNotMatch(formatDNSCheck(machine({ kind: "apply", reason: "install_failed" }, { dns_mode: "system" })).detail, LOG);
});

test("DNS control refusals are shown in Chinese", () => {
  assert.equal(formatDNSControlFailure("reload_dns", "dns busy", "x"), "边缘节点正在重新应用 DNS，请稍后再试");
  assert.equal(formatDNSControlFailure("check_dns", "dns busy", "x"), "边缘节点正在检测或重新应用 DNS，请稍后再试");
  assert.equal(formatDNSControlFailure("reapply_dns", "applied version changed", "x"), "配置版本已变化，请刷新后再试");
  assert.equal(formatDNSControlFailure("check_dns", "weird <b>", "未受理"), "未受理");
  assert.equal(formatDNSControlFailure("check_dns", undefined, "未受理"), "未受理");
});

test("DNS actions are disabled unless verifiable on this connection", () => {
  assert.equal(dnsActionAvailability(machine({})).enabled, true);
  assert.equal(dnsActionAvailability(machine({}, { dns_mode: "system" })).enabled, false);
  assert.equal(dnsActionAvailability(machine({}, { status: "offline" })).enabled, false);
  assert.equal(dnsActionAvailability(machine({ auto_supported: false, status_reason: "unsupported" })).enabled, false);
  assert.equal(dnsActionAvailability(machine({ status_reason: "pending", state: "unchecked", method: undefined })).enabled, false);
  assert.equal(dnsActionAvailability(machine({ method: "unknown", state: "unavailable", reason: "rollback_failed" })).enabled, false);
  assert.equal(dnsActionAvailability(machine({}, { applied_version: 2 })).enabled, false);
  assert.equal(dnsActionAvailability(machine(null)).enabled, false);
});
