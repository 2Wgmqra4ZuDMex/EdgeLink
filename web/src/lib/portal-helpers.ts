import type { PlanAssignMode, ResetStrategy } from "../types/api.ts";

export const PENDING_PLAN_GROUP_ID = "system-pending-plan";

export interface ExpirySummary {
  state: "never" | "normal" | "expiring_soon" | "expired";
  daysRemaining: number | null;
  label: string;
}

export function formatResetRule(strategy: ResetStrategy | string, resetDay = 0): string {
  switch (strategy) {
    case "monthly":
      return resetDay > 0
        ? `按开通日每月 ${resetDay} 号重置`
        : "按开通日每月循环重置";
    case "fixed_day": {
      const day = resetDay >= 1 && resetDay <= 31 ? resetDay : 1;
      return `每月 ${day} 号 00:00 重置`;
    }
    case "none":
    default:
      return "不重置";
  }
}

export function getExpirySummary(expiredAtUnix: number, nowMs = Date.now()): ExpirySummary {
  if (!expiredAtUnix || expiredAtUnix <= 0) {
    return {
      state: "never",
      daysRemaining: null,
      label: "永不过期",
    };
  }

  const diffMs = expiredAtUnix * 1000 - nowMs;
  if (diffMs <= 0) {
    return {
      state: "expired",
      daysRemaining: 0,
      label: "已过期",
    };
  }

  const daysRemaining = Math.ceil(diffMs / 86400000);
  if (daysRemaining <= 7) {
    return {
      state: "expiring_soon",
      daysRemaining,
      label: `即将到期（剩余 ${daysRemaining} 天）`,
    };
  }

  return {
    state: "normal",
    daysRemaining,
    label: `剩余 ${daysRemaining} 天`,
  };
}

export function getUsagePercent(usedBytes: number, limitBytes: number): number {
  if (!Number.isFinite(limitBytes) || limitBytes <= 0) {
    return 0;
  }
  const safeUsed = Number.isFinite(usedBytes) && usedBytes > 0 ? usedBytes : 0;
  return Math.min(100, Math.max(0, Math.round((safeUsed / limitBytes) * 100)));
}

export function formatPriceCents(priceCents: number, currency = "CNY"): string {
  if (!Number.isFinite(priceCents) || priceCents <= 0) {
    return "免费";
  }
  const amount = (priceCents / 100).toFixed(2);
  const code = ((currency ?? "").trim() || "CNY").toUpperCase();
  if (code === "CNY" || code === "RMB") {
    return `¥${amount}`;
  }
  if (code === "USD") {
    return `$${amount}`;
  }
  return `${code} ${amount}`;
}

export interface AssignExpiryPreviewInput {
  mode: PlanAssignMode;
  currentExpiredAtUnix?: number;
  expiryMode: "days" | "never" | "custom";
  durationDays?: number;
  customExpiredAtUnix?: number;
  nowUnix?: number;
}

export function estimateAssignedExpiryUnix(input: AssignExpiryPreviewInput): number {
  if (input.expiryMode === "never") {
    return 0;
  }
  if (input.expiryMode === "custom") {
    const custom = input.customExpiredAtUnix ?? 0;
    return custom > 0 ? Math.floor(custom) : 0;
  }

  const days = Math.max(0, Math.floor(input.durationDays ?? 0));
  if (days === 0) {
    return 0;
  }

  const nowUnix = Math.floor(input.nowUnix ?? Date.now() / 1000);
  const currentExp = Math.floor(input.currentExpiredAtUnix ?? 0);
  const baseUnix =
    input.mode === "renew" && currentExp > nowUnix ? currentExp : nowUnix;
  return baseUnix + days * 86400;
}
