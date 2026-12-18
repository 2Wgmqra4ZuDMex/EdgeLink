import type { DNSCheckView, Machine } from "../types/api.ts";

export interface DNSCheckPresentation {
  /** 本机首问样本结果，或失败所在阶段。 */
  label: string;
  /** 实际在用的方式。 */
  method: string;
  /** 选择理由。 */
  choice: string;
  /** 提示，按「；」连接；见 dnsCheckNotes。 */
  detail: string;
}

export const TCP_ONLY_HINT = "部分域名第一次解析可能较慢或超时";
export const DISCARD_TIMEOUT_MISSING_HINT =
  "此机 Unbound 不支持延长迟到回复的保留时间，迟到的回复可能被丢弃，首次查询可能超时";
const SAMPLE_NOTE = "只代表本次样本，可能命中缓存";

const METHOD_LABELS: Record<string, string> = {
  standard: "标准递归",
  tcp_only: "仅 TCP 递归",
  system: "系统 DNS",
  none: "尚未启用",
  unknown: "当前方式未知",
};

const CHOICE_LABELS: Record<string, string> = {
  udp_ok: "能用 UDP 直接问根和顶级域服务器，使用标准递归",
  udp_failed: "UDP 问不到根和顶级域服务器、TCP 可以，直接使用仅 TCP 递归",
  standard_failed: "标准递归试解析失败且 TCP 可达，改用仅 TCP 递归",
  legacy: "沿用此前的标准递归",
};

const STAGE_LABELS: Record<string, string> = {
  paths_failed: "对外预检未通过",
  install_failed: "按需安装失败",
  config_write_failed: "配置写入失败",
  config_conflict: "配置冲突",
  checkconf_failed: "配置校验未通过",
  reload_failed: "重载失败",
  rollback_failed: "恢复失败",
  canceled: "已取消",
  apply_failed: "整机未切换，已恢复原 DNS",
  state_write_failed: "本机记录未保存，未启用",
};

/** 非可用状态下仍像「通过」的标签一律改成这个。 */
const NOT_ENABLED_LABEL = "未启用";

const RESULT_LABELS: Record<string, string> = {
  ok: "正常",
  timeout: "超时",
  network_error: "网络错误",
  servfail: "服务器失败",
  refused: "被拒绝",
  nxdomain: "域名不存在",
  no_answer: "没有可用的公网地址",
  invalid_reply: "应答无效",
  truncated: "应答被截断",
  nodata: "没有 A 记录",
  unchecked: "未检测",
};

const STATUS_REASON_NOTES: Record<string, string> = {
  offline: "边缘服务器离线，未检测",
  pending: "尚未收到本次连接的检测结果",
  version_mismatch: "检测结果属于其他配置版本，等待新版本的检测",
  stale: "检测结果已超过 10 分钟未更新",
  unsupported: "自动选择不可用：边缘节点版本较旧，沿用标准方式",
};

export function formatDNSMethod(method?: string): string {
  if (!method) return "—";
  return METHOD_LABELS[method] ?? "当前方式未知";
}

/** 对外通路、候选试查的单项结果。未知代码不输出原文。 */
export function formatDNSResult(code?: string): string {
  if (!code) return "未检测";
  return RESULT_LABELS[code] ?? STAGE_LABELS[code] ?? (code === "local_failed" ? "试解析失败" : "未知原因");
}

function sampleLabel(view: DNSCheckView): string {
  const total = view.total ?? 0;
  const passed = view.passed ?? 0;
  if (view.local === "ok" && total > 0) {
    return passed >= total ? `样本通过（${passed}/${total}）` : `部分样本通过（${passed}/${total}）`;
  }
  if (view.local === "failed" && total > 0) {
    return `样本未通过（0/${total}）`;
  }
  return "未检测";
}

function detailNotes(detail?: string): string[] {
  if (!detail) return [];
  const notes: string[] = [];
  const failed: string[] = [];
  for (const tok of detail.split(",")) {
    if (tok === "slow") notes.push("首问总等待超过 5 秒");
    else if (tok === "aaaa_timeout") notes.push("部分 AAAA 查询超时（A 已成功）");
    else if (tok === "canceled") notes.push("检测被取消");
    else failed.push(RESULT_LABELS[tok] ?? "未知原因");
  }
  if (failed.length > 0) notes.unshift(`未通过样本原因：${[...new Set(failed)].join("、")}`);
  return notes;
}

function dnsProcessAlive(machine: Machine): boolean {
  try {
    const tel = JSON.parse(machine.telemetry_json || "{}") as { dns_alive?: boolean };
    return tel.dns_alive === true;
  } catch {
    return false;
  }
}

/** 是否显示本机递归的检测明细（通路、样本、时间、版本）。系统 DNS 模式下一律不显示。 */
export function showDNSCheckDetails(machine: Machine): boolean {
  const view = machine.dns_check;
  return machine.dns_mode === "unbound_local" && Boolean(view?.auto_supported && view.kind);
}

/** 是否显示最近一次应用 / 重新应用的候选试查结果（只读复检会沿用它们）。 */
export function showDNSCandidateTrials(machine: Machine): boolean {
  const view = machine.dns_check;
  return showDNSCheckDetails(machine) && Boolean(view?.standard || view?.tcp_only);
}

export function dnsCheckNotes(machine: Machine): string[] {
  if (machine.dns_mode !== "unbound_local") {
    const notes = ["使用系统 DNS，不安装、不检测本机递归"];
    if (dnsProcessAlive(machine)) {
      notes.push("本机 Unbound 进程仍在运行，但未用于解析，不作为检测结果");
    }
    return notes;
  }
  const view = machine.dns_check;
  if (!view) return ["中心节点没有提供检测结果"];
  const notes: string[] = [];
  if (view.status_reason && STATUS_REASON_NOTES[view.status_reason]) {
    notes.push(STATUS_REASON_NOTES[view.status_reason]);
  }
  if (!view.auto_supported) return notes;

  const method = view.method;
  const methodText = formatDNSMethod(method);
  const reason = view.reason ?? "";
  if (method === "unknown" || reason === "rollback_failed") {
    notes.push("恢复失败，当前方式未知");
  } else if (reason === "state_write_failed") {
    notes.push("本机记录写入失败，结果不作为已启用");
  } else if (reason && view.kind === "check") {
    notes.push(`运行中检测未通过，仍使用${methodText}，不会自动更换方式`);
  } else if (reason) {
    if (reason === "apply_failed") notes.push("整机后续步骤失败，已恢复原 DNS");
    if (method === "standard" || method === "tcp_only") {
      notes.push(`本次未启用，保留${methodText}`);
    } else {
      notes.push("本次未启用，这台机器仍使用原来的解析方式");
    }
  }

  if (method === "tcp_only") {
    notes.push(TCP_ONLY_HINT);
    if (view.omitted_options?.includes("discard-timeout")) {
      notes.push(DISCARD_TIMEOUT_MISSING_HINT);
    }
  }
  if (method === "standard" && view.tcp && view.tcp !== "ok" && view.tcp !== "unchecked") {
    notes.push("对外 TCP 受限，大应答可能失败");
  }
  notes.push(...detailNotes(view.detail));
  if (view.local === "ok" || view.local === "failed") {
    notes.push(SAMPLE_NOTE);
  }
  return notes;
}

export function formatDNSCheck(machine: Machine): DNSCheckPresentation {
  if (machine.dns_mode !== "unbound_local") {
    return { label: "未检测", method: "系统 DNS", choice: "", detail: dnsCheckNotes(machine).join("；") };
  }
  const view = machine.dns_check;
  const detail = dnsCheckNotes(machine).join("；");
  if (!view || !view.auto_supported) {
    return { label: "未检测", method: "—", choice: "", detail };
  }
  const method = formatDNSMethod(view.method);
  const choice =
    view.method === "standard" || view.method === "tcp_only"
      ? CHOICE_LABELS[view.choice_reason ?? ""] ?? ""
      : "";
  let label = "未检测";
  if (view.state !== "unchecked") {
    label = STAGE_LABELS[view.reason ?? ""] ?? sampleLabel(view);
    // 只有「可用」才能显示为通过；其他状态绝不读起来像成功。
    if (view.state !== "available" && label.includes("通过") && !label.includes("未通过")) {
      label = NOT_ENABLED_LABEL;
    }
  }
  return { label, method, choice, detail };
}

export interface DNSActionAvailability {
  enabled: boolean;
  reason: string;
}

/** 「再检测一次」「重新应用 DNS」只在本次连接能核对时可用。 */
export function dnsActionAvailability(machine: Machine): DNSActionAvailability {
  if (machine.dns_mode !== "unbound_local") return { enabled: false, reason: "使用系统 DNS" };
  if (machine.status !== "online") return { enabled: false, reason: "边缘服务器离线" };
  const view = machine.dns_check;
  if (!view || !view.auto_supported) return { enabled: false, reason: "自动选择不可用" };
  if (machine.applied_version !== machine.desired_version) {
    return { enabled: false, reason: "当前配置尚未确认应用" };
  }
  if (view.method !== "standard" && view.method !== "tcp_only") {
    return { enabled: false, reason: "当前没有可核对的本机 DNS 方式" };
  }
  return { enabled: true, reason: "" };
}
