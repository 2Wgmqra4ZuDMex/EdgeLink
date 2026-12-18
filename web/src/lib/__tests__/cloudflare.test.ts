import assert from "node:assert/strict";
import test from "node:test";
import {
  currentPage,
  leaseReminder,
  untilShanghaiMidnight,
  fqdn,
  proxyWarning,
  addressGroupEffects,
  proxyLabel,
  canConfirm,
  coveringCertificates,
} from "../cloudflare.ts";
import { validateCredentialDraft } from "../phase3-helpers.ts";

test("lease display and Shanghai midnight", () => {
  assert.equal(untilShanghaiMidnight(Date.parse("2026-12-31T15:59:59Z")), 1000);
  assert.equal(
    untilShanghaiMidnight(Date.parse("2026-12-31T16:00:00Z")),
    86400000,
  );
  assert.equal(leaseReminder("active", 8), "");
  assert.equal(leaseReminder("", 0), "");
  assert.match(leaseReminder("soon", 7), /7 天/);
  assert.match(leaseReminder("overdue", -2), /逾期 2 天/);
  assert.match(leaseReminder("today", 0), /今天/);
});

test("delayed responses for another credential, Zone or page never supply records", () => {
  const old = { key: "a/z/1", data: ["r"] };
  assert.equal(currentPage(old, "b/z/1"), undefined);
  assert.equal(currentPage(old, "a/z/2"), undefined);
  assert.equal(currentPage(old, "a/x/1"), undefined);
  assert.deepEqual(currentPage(old, "a/z/1"), ["r"]);
  assert.equal(canConfirm("r1", "r2", "expected"), false);
  assert.equal(canConfirm("r1", "r1", ""), false);
  assert.equal(canConfirm("r1", "r1", "expected"), true);
});
test("root, relative label, absolute subdomain and proxy group effects", () => {
  assert.equal(fqdn("@", "site.test"), "site.test");
  assert.equal(fqdn("Edge", "site.test"), "edge.site.test");
  assert.equal(fqdn("Edge.Site.Test.", "site.test"), "edge.site.test");
  assert.equal(fqdn("wrongsite.test", "site.test"), "wrongsite.test");
  assert.match(proxyWarning(false, true), /整组/);
  assert.match(proxyWarning(true, false), /Hysteria2/);
  assert.match(proxyWarning(false, false), /源 IP/);
});
test("certificate coverage preserves original credential; rotation can omit token", () => {
  const certs = [
    { domains: ["*.site.test"], access_id: "original" },
    { domains: ["site.test"], access_id: "other" },
  ];
  assert.deepEqual(coveringCertificates("site.test", certs), [certs[1]]);
  assert.deepEqual(coveringCertificates("a.site.test", certs), [certs[0]]);
  assert.deepEqual(coveringCertificates("a.b.site.test", certs), []);
  assert.deepEqual(
    validateCredentialDraft({
      isEdit: true,
      name: "fixed",
      provider_type: "cloudflare",
      secretFields: { zone_id: "a".repeat(32) },
    }).secret,
    { zone_id: "a".repeat(32) },
  );
  assert.match(
    validateCredentialDraft({
      isEdit: true,
      name: "invalid",
      provider_type: "cloudflare",
      secretFields: { zone_id: "bad" },
    }).error ?? "",
    /32/,
  );
});

test("cross-page addresses are unresolved until checked and moves account for both names", () => {
  const before = { name: "old.test", type: "A", proxied: true },
    after = { ...before, name: "new.test" };
  const peer = { ...before, type: "AAAA", proxied: false };
  assert.match(proxyLabel(peer, 2, false), /待核对/);
  assert.match(proxyLabel(peer, 1, true), /橙云/);
  const effects = addressGroupEffects(before, after, [
    peer,
    { ...peer, name: after.name },
  ]);
  assert.match(effects[0], /old.test.*橙云.*灰云.*源 IP/);
  assert.match(effects[1], /new.test.*灰云.*橙云.*Hysteria2/);
  assert.match(addressGroupEffects(before, undefined, [peer])[0], /源 IP/);
});
