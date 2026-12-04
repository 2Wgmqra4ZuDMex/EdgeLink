import assert from "node:assert/strict";
import test from "node:test";
import { parseHTTPDecoyVars, parseHTTPProxyTransportVars } from "../nginx-templates.ts";

test("Nginx site editors preserve case-insensitive legacy security settings", () => {
  const vars = JSON.stringify({
    SECURITY: { IP_BLACKLIST: ["192.0.2.4"], ACCESS_LOG_ENABLED: true },
    security: { IP_WHITELIST: ["198.51.100.0/24"], access_log_enabled: null },
  });
  for (const parse of [parseHTTPDecoyVars, parseHTTPProxyTransportVars]) {
    assert.deepEqual(parse(vars).security, {
      ip_blacklist: ["192.0.2.4"], ip_whitelist: ["198.51.100.0/24"], access_log_enabled: true,
    });
    assert.equal(parse('{"SECURITY":{"IP_BLACKLIST":["192.0.2.4"]},"security":null}').security, undefined);
  }
});
