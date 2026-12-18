import assert from "node:assert/strict";
import test from "node:test";
import {
  dnsActionAvailability,
  formatDNSCheck,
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
  assert.equal(restored.label, "整机未切换，已恢复原 DNS");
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
  assert.match(p.detail, /Unbound 进程仍在运行/);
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
