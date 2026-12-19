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
/**
 * 应用 / 重新应用失败时，边缘节点把具体原因（命令输出、回滚错误等）只写进本机日志，
 * 中心节点只收到原因码。这些原因码对应的本机日志里有面板上看不到的内容。
 * paths_failed、local_failed 不在其中：各条通路和样本的结果面板上已经有了。
 */
const LOCALLY_LOGGED_REASONS = new Set([
  "install_failed",
  "config_write_failed",
  "config_conflict",
  "checkconf_failed",
  "reload_failed",
  "rollback_failed",
  "state_write_failed",
]);
const EDGE_LOG_NOTE = "具体原因已记录在这台边缘服务器的边缘节点日志里";

/** 仅 TCP 是因为标准递归试解析没通过，而最近一次结果里对外 UDP 是通的。 */
const STANDARD_RETRY_HINT =
  "选择方式时标准递归试解析没有通过，所以现在使用仅 TCP 递归；如果那时只是网络临时故障，可以点「重新应用 DNS」重新选择一次";
/** 整机下发里 DNS 这一步失败时的后果（DNS 之前的证书、Nginx 步骤不在此列）。 */
const DNS_ABORT_NOTE = "DNS 这一步失败会中止这次整机下发，之后的隧道、端口跳跃、网络调优和 sing-box 配置都没有切换，已应用版本不变";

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
  apply_failed: "整机切换失败，已恢复原 DNS",
  // 「重新应用」写不进本机记录时会恢复原方式；整机下发那条路径见 stageLabel。
  state_write_failed: "本机记录未保存，未启用",
  reapply_preempted: "重新应用已取消",
};

/** 整机下发时 DNS 和这一版配置都已在运行，只是 state.json 没写进去。 */
const APPLY_STATE_WRITE_FAILED_LABEL = "新配置已生效，本机记录未保存";

function stageLabel(view: DNSCheckView): string | undefined {
  if (view.reason === "state_write_failed" && view.kind === "apply") {
    return APPLY_STATE_WRITE_FAILED_LABEL;
  }
  return STAGE_LABELS[view.reason ?? ""];
}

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
  version_mismatch: "配置刚更新，正在等边缘服务器确认新配置，确认后显示检测结果",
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

/**
 * 结果属于已应用版本、而目标版本还没应用：可能是下发后边缘节点还在应用，也可能是
 * 应用失败（例如 DNS 没变、后面某步失败）。前端没有按版本区分两者的可靠信号
 * （last_error 不带版本、升版时也不清空），所以措辞对两种情况都要属实。
 */
function targetNotApplied(machine: Machine): boolean {
  const view = machine.dns_check;
  return (
    view?.status_reason === "version_mismatch" &&
    view.version === machine.applied_version &&
    machine.applied_version !== machine.desired_version
  );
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
      notes.push("本机 53 端口上仍有解析服务在运行，系统 DNS 模式下线路不直接使用它，也不作为检测结果");
    }
    return notes;
  }
  const view = machine.dns_check;
  if (!view) return ["中心节点没有提供检测结果"];
  const notes: string[] = [];
  if (targetNotApplied(machine)) {
    notes.push(
      `目标配置 v${machine.desired_version} 还没有在这台机器上应用（可能正在应用，也可能应用失败），检测结果对应已应用的 v${machine.applied_version}`,
    );
  } else if (view.status_reason && STATUS_REASON_NOTES[view.status_reason]) {
    notes.push(STATUS_REASON_NOTES[view.status_reason]);
  }
  if (!view.auto_supported) return notes;

  const method = view.method;
  const methodText = formatDNSMethod(method);
  const reason = view.reason ?? "";
  if (method === "unknown" || reason === "rollback_failed") {
    notes.push("恢复失败，当前方式未知");
  } else if (reason === "state_write_failed" && view.kind === "apply") {
    notes.push(
      `这一版的 DNS（${methodText}）和其他配置已在运行，但本机记录写入失败。边缘节点重启后，sing-box、隧道和端口跳跃先按上次保存的记录启动，本机 Unbound 仍用这一版的 DNS 配置；连上中心后会重新应用这一版`,
    );
  } else if (reason === "state_write_failed") {
    notes.push(`重新应用的结果没能写入本机记录，已恢复并继续使用${methodText}`);
  } else if (reason === "reapply_preempted") {
    notes.push(`重新应用被整机下发打断，已取消，仍使用${methodText}`);
  } else if (reason && view.kind === "check") {
    notes.push(`运行中检测未通过，仍使用${methodText}，不会自动更换方式`);
  } else if (reason) {
    if (reason === "apply_failed") notes.push("整机后续步骤失败，已恢复原 DNS");
    if (method === "standard" || method === "tcp_only") {
      notes.push(`本次未启用，保留${methodText}`);
    } else {
      notes.push("本次未启用，这台机器仍使用原来的解析方式");
    }
    if (view.kind === "apply" && reason !== "apply_failed") {
      notes.push(DNS_ABORT_NOTE);
    }
  }

  if ((view.kind === "apply" || view.kind === "reapply") && LOCALLY_LOGGED_REASONS.has(reason)) {
    notes.push(EDGE_LOG_NOTE);
  }
  if (method === "tcp_only" && view.choice_reason === "standard_failed" && view.udp === "ok") {
    // 选择时标准递归没通过，但现在对外 UDP 是通的：可能当时只是临时故障。
    // 运行中不会自动换方式，只提示可以手动重选；不保证一定换回标准递归。
    notes.push(STANDARD_RETRY_HINT);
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
  if (targetNotApplied(machine)) {
    label = `新配置 v${machine.desired_version} 尚未应用，结果对应 v${machine.applied_version}`;
  } else if (view.status_reason === "version_mismatch") {
    // 有过结果，但属于上一个配置版本：在等边缘服务器确认新配置，不是没检测过。
    label = "等待确认新配置";
  } else if (view.state !== "unchecked") {
    label = stageLabel(view) ?? sampleLabel(view);
    // 只有「可用」才能显示为通过；其他状态绝不读起来像成功。
    if (view.state !== "available" && label.includes("通过") && !label.includes("未通过")) {
      label = NOT_ENABLED_LABEL;
    }
  }
  return { label, method, choice, detail };
}

const DNS_CONTROL_MESSAGES: Record<string, string> = {
  "applied version changed": "配置版本已变化，请刷新后再试",
  "local dns not managed": "这台机器当前没有可核对的本机 DNS 方式",
  "dns auto selection unavailable": "自动选择不可用",
};

/** 边缘节点拒绝 DNS 指令的原因，换成中文；未知原文不原样显示。 */
export function formatDNSControlFailure(
  action: "reload_dns" | "check_dns" | "reapply_dns",
  message: string | undefined,
  fallback: string,
): string {
  if (message === "dns busy") {
    // 重载只会被「重新应用」挡住（只读检测会让位）；检测和重新应用互相排队。
    return action === "reload_dns"
      ? "边缘节点正在重新应用 DNS，请稍后再试"
      : "边缘节点正在检测或重新应用 DNS，请稍后再试";
  }
  return (message && DNS_CONTROL_MESSAGES[message]) || fallback;
}

export interface DNSActionAvailability {
  enabled: boolean;
  reason: string;
}

/** 「再检测一次」「重新应用 DNS」受理后的等待：受理时的结果序号和最晚补刷时间。 */
export interface DNSActionPendingState {
  seq?: number;
  until: number;
}

/** 受理后、新结果回来（序号变化）或最后一次补刷之前，两个按钮保持禁用。 */
export function dnsActionPending(
  machine: Machine,
  pending: DNSActionPendingState | undefined,
  now: number,
): boolean {
  if (!pending || now >= pending.until) return false;
  return machine.dns_check?.seq === pending.seq;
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
