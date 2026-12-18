import { matchesCertDomain } from "./nginx-templates.ts";
import type { CFValues } from "../types/api.ts";

type Address = Pick<CFValues, "type" | "name" | "proxied">;
const address = (v: Address) => v.type === "A" || v.type === "AAAA";

export function proxyLabel(r: Address, pages: number, orangePeer: boolean) {
  if (r.proxied) return "橙云";
  if (address(r) && orangePeer) return "本条灰云 · 整组橙云";
  if (address(r) && pages > 1) return "本条灰云 · 整组待核对";
  return address(r) || r.type === "CNAME" ? "灰云" : "仅 DNS";
}

// Preview's related records contain all pages of both names (excluding the target).
export function addressGroupEffects(
  before: Address | undefined,
  after: Address | undefined,
  related: Address[],
) {
  const names = new Set(
    [before, after]
      .filter((r): r is Address => !!r && address(r))
      .map((r) => r.name),
  );
  return [...names].map((name) => {
    const peers = related.filter((r) => address(r) && r.name === name);
    const state = (item?: Address) => {
      const rows =
        item && address(item) && item.name === name ? [...peers, item] : peers;
      return !rows.length
        ? "无地址"
        : rows.some((r) => r.proxied)
          ? "橙云"
          : "灰云";
    };
    const from = state(before),
      to = state(after);
    const impact =
      to === "灰云"
        ? "源 IP 可见。"
        : to === "橙云"
          ? "普通橙云代理 HTTP/HTTPS，Hysteria2、原生 QUIC 等可能无法连接。"
          : "";
    return `${name} · 整组地址实际状态：${from} → ${to}。${impact}`;
  });
}

export function untilShanghaiMidnight(now: number) {
  const day = 86400000;
  return day - ((now + 8 * 3600000) % day);
}
export function leaseReminder(status: string, days: number) {
  if (status === "today") return "今天退租";
  if (status === "soon") return `距退租 ${days} 天`;
  if (status === "overdue") return `退租已逾期 ${-days} 天`;
  return "";
}

export function currentPage<T>(
  result: { key: string; data: T } | undefined,
  key: string,
) {
  return result?.key === key ? result.data : undefined;
}

export function fqdn(input: string, zone: string) {
  const value = input.trim().toLowerCase().replace(/\.$/, "");
  if (value === "@") return zone;
  return value && !value.includes(".") ? `${value}.${zone}` : value;
}

export function proxyWarning(proxied: boolean, group: boolean) {
  return [
    group ? "同名 A / AAAA 中有橙云，整组地址实际都受代理影响。" : "",
    proxied || group
      ? "普通橙云代理 HTTP/HTTPS，Hysteria2、原生 QUIC 等可能无法连接。"
      : "灰云只提供 DNS 解析，源 IP 可见。",
  ].join("");
}

export function canConfirm(
  snapshot: string,
  current: string,
  expected: string,
) {
  return Boolean(expected) && snapshot === current;
}

export function coveringCertificates<T extends { domains: string[] }>(
  name: string,
  certs: T[],
) {
  return certs.filter((c) =>
    c.domains.some((pattern) => matchesCertDomain(name, pattern)),
  );
}
