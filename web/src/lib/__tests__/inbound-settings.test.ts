import assert from "node:assert/strict";
import test from "node:test";
import { mergeInboundFormSettings } from "../inbound-settings.ts";

test("graphical inbound form preserves manual masquerade and unknown settings", () => {
  const masquerade = { type: "proxy", url: "https://example.com", rewrite_host: true };
  assert.deepEqual(mergeInboundFormSettings({
    masquerade,
    alpn: ["h3"],
    relay_users: [{ name: "relay", password: "test" }],
    obfs_password: "remove this",
    mport: "20000-20010",
    handshake: { server: "old.example.com", custom: true },
    reality: { handshake: { server: "old.example.com", custom: true } },
    masquerade_site_id: "remove this",
  }, {
    port_hopping: "30000-30010",
    handshake: { server: "new.example.com", server_port: 443 },
  }), {
    masquerade,
    alpn: ["h3"],
    relay_users: [{ name: "relay", password: "test" }],
    port_hopping: "30000-30010",
    handshake: { server: "new.example.com", server_port: 443, custom: true },
    reality: { handshake: { custom: true } },
  });
});
