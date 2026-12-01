import type { UserResponse } from "@/types/api";

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${value >= 100 || idx === 0 ? value.toFixed(0) : value.toFixed(2)} ${units[idx]}`;
}

const BYTES_PER_GB = 1024 * 1024 * 1024;

export function bytesToGB(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0";
  }
  const gb = bytes / BYTES_PER_GB;
  if (Number.isInteger(gb)) {
    return String(gb);
  }
  const fixed = gb.toFixed(12).replace(/\.?0+$/, "");
  return fixed === "0" ? gb.toExponential(6) : fixed;
}

export function gbToBytes(gbRaw: string): number {
  const num = Number(gbRaw);
  if (!Number.isFinite(num) || num <= 0) {
    return 0;
  }
  return Math.max(1, Math.round(num * BYTES_PER_GB));
}

export function formatUnixSeconds(unixSec: number): string {
  if (!unixSec || unixSec <= 0) {
    return "永不过期";
  }
  return new Date(unixSec * 1000).toLocaleString();
}

export function unixSecondsToDateInput(unixSec: number): string {
  if (!unixSec || unixSec <= 0) {
    return "";
  }
  const d = new Date(unixSec * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function dateInputToUnixSeconds(value: string): number {
  if (!value.trim()) {
    return 0;
  }
  const ms = Date.parse(value);
  if (Number.isNaN(ms) || ms <= 0) {
    return 0;
  }
  return Math.floor(ms / 1000);
}

export function formatDateTime(iso?: string): string {
  if (!iso) {
    return "—";
  }
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) {
    return iso;
  }
  return new Date(ms).toLocaleString();
}

export function formatUptime(sec?: number): string {
  if (!sec || sec <= 0) {
    return "0m";
  }
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) {
    return `${d}d ${h}h ${m}m`;
  }
  if (h > 0) {
    return `${h}h ${m}m`;
  }
  return `${m}m`;
}

export function safeJsonParse<T>(raw: string | undefined | null, fallback: T): T {
  if (!raw || !raw.trim()) {
    return fallback;
  }
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export type DerivedUserStatus =
  | "active"
  | "pending_plan"
  | "banned"
  | "expired"
  | "quota_exceeded";

export function getUserStatus(user: UserResponse, nowMs = Date.now()): DerivedUserStatus {
  if (user.banned) {
    return "banned";
  }
  if (user.pending_plan || user.group_id === "system-pending-plan") {
    return "pending_plan";
  }
  if (user.expired_at > 0 && user.expired_at * 1000 <= nowMs) {
    return "expired";
  }
  const used = user.traffic_used_up + user.traffic_used_down;
  if (user.traffic_limit_bytes > 0 && used >= user.traffic_limit_bytes) {
    return "quota_exceeded";
  }
  return "active";
}
