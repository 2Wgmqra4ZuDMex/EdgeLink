import test from "node:test";
import assert from "node:assert/strict";
import {
  PENDING_PLAN_GROUP_ID,
  estimateAssignedExpiryUnix,
  formatPriceCents,
  formatResetRule,
  getExpirySummary,
  getUsagePercent,
} from "../portal-helpers.ts";

test("PENDING_PLAN_GROUP_ID matches backend constant", () => {
  assert.equal(PENDING_PLAN_GROUP_ID, "system-pending-plan");
});

test("formatResetRule formats none, monthly, and fixed_day strategies", () => {
  assert.equal(formatResetRule("none"), "不重置");
  assert.equal(formatResetRule("monthly", 0), "按开通日每月循环重置");
  assert.equal(formatResetRule("monthly", 31), "按开通日每月 31 号重置");
  assert.equal(formatResetRule("fixed_day", 1), "每月 1 号 00:00 重置");
  assert.equal(formatResetRule("fixed_day", 15), "每月 15 号 00:00 重置");
  assert.equal(formatResetRule("fixed_day", 0), "每月 1 号 00:00 重置");
});

test("getExpirySummary classifies never, normal, expiring_soon, and expired", () => {
  const nowMs = Date.UTC(2026, 5, 1, 0, 0, 0);
  const nowUnix = Math.floor(nowMs / 1000);

  assert.deepEqual(getExpirySummary(0, nowMs), {
    state: "never",
    daysRemaining: null,
    label: "永不过期",
  });

  assert.deepEqual(getExpirySummary(nowUnix - 1, nowMs), {
    state: "expired",
    daysRemaining: 0,
    label: "已过期",
  });

  assert.deepEqual(getExpirySummary(nowUnix + 3 * 86400, nowMs), {
    state: "expiring_soon",
    daysRemaining: 3,
    label: "即将到期（剩余 3 天）",
  });

  assert.deepEqual(getExpirySummary(nowUnix + 7 * 86400, nowMs), {
    state: "expiring_soon",
    daysRemaining: 7,
    label: "即将到期（剩余 7 天）",
  });

  assert.deepEqual(getExpirySummary(nowUnix + 15 * 86400, nowMs), {
    state: "normal",
    daysRemaining: 15,
    label: "剩余 15 天",
  });
});

test("getUsagePercent handles unlimited, normal, and over-quota bounds", () => {
  assert.equal(getUsagePercent(500, 0), 0);
  assert.equal(getUsagePercent(-10, 1000), 0);
  assert.equal(getUsagePercent(250, 1000), 25);
  assert.equal(getUsagePercent(1500, 1000), 100);
});

test("formatPriceCents handles free, CNY, USD, and fallback currencies", () => {
  assert.equal(formatPriceCents(0), "免费");
  assert.equal(formatPriceCents(-100, "CNY"), "免费");
  assert.equal(formatPriceCents(2000, "CNY"), "¥20.00");
  assert.equal(formatPriceCents(1599, "USD"), "$15.99");
  assert.equal(formatPriceCents(500, "EUR"), "EUR 5.00");
  assert.equal(formatPriceCents(500, "   "), "¥5.00");
});

test("estimateAssignedExpiryUnix mirrors replace vs renew and never/custom precedence", () => {
  const nowUnix = 1_800_000_000;
  const futureExp = nowUnix + 10 * 86400;
  const pastExp = nowUnix - 5 * 86400;

  assert.equal(
    estimateAssignedExpiryUnix({
      mode: "replace",
      currentExpiredAtUnix: futureExp,
      expiryMode: "days",
      durationDays: 30,
      nowUnix,
    }),
    nowUnix + 30 * 86400,
  );

  assert.equal(
    estimateAssignedExpiryUnix({
      mode: "renew",
      currentExpiredAtUnix: futureExp,
      expiryMode: "days",
      durationDays: 30,
      nowUnix,
    }),
    futureExp + 30 * 86400,
  );

  assert.equal(
    estimateAssignedExpiryUnix({
      mode: "renew",
      currentExpiredAtUnix: pastExp,
      expiryMode: "days",
      durationDays: 30,
      nowUnix,
    }),
    nowUnix + 30 * 86400,
  );

  assert.equal(
    estimateAssignedExpiryUnix({
      mode: "renew",
      currentExpiredAtUnix: futureExp,
      expiryMode: "never",
      durationDays: 30,
      nowUnix,
    }),
    0,
  );

  assert.equal(
    estimateAssignedExpiryUnix({
      mode: "replace",
      expiryMode: "custom",
      customExpiredAtUnix: nowUnix + 45 * 86400,
      nowUnix,
    }),
    nowUnix + 45 * 86400,
  );
});
