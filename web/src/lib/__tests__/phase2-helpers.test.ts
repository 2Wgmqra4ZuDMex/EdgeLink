import test from "node:test";
import assert from "node:assert/strict";
import {
  buildDNSSettingsJSON,
  buildOpsWebSocketUrl,
  buildReverseSSHProxyCommand,
  buildReverseTunnelDefaults,
  parseDNSSettings,
  validateReverseTunnelDraft,
  validateWildcardSNI,
} from "../phase2-helpers.ts";

test("parseDNSSettings and buildDNSSettingsJSON apply Go compiler defaults and clamping", () => {
  assert.deepEqual(parseDNSSettings(""), {
    cache_limit_mb: 32,
    do_ip6: false,
    qname_minimisation: true,
    prefetch: true,
    edns_buffer_size: 1232,
    custom_conf: "",
  });

  assert.deepEqual(parseDNSSettings("invalid-json"), {
    cache_limit_mb: 32,
    do_ip6: false,
    qname_minimisation: true,
    prefetch: true,
    edns_buffer_size: 1232,
    custom_conf: "",
  });

  const clamped = parseDNSSettings(
    JSON.stringify({
      cache_limit_mb: 2,
      do_ip6: true,
      qname_minimisation: false,
      prefetch: false,
      edns_buffer_size: 9000,
      custom_conf: "serve-expired: yes",
    }),
  );
  assert.deepEqual(clamped, {
    cache_limit_mb: 8,
    do_ip6: true,
    qname_minimisation: false,
    prefetch: false,
    edns_buffer_size: 4096,
    custom_conf: "serve-expired: yes",
  });

  const builtJSON = buildDNSSettingsJSON({
    cache_limit_mb: 999,
    do_ip6: true,
    qname_minimisation: false,
    prefetch: true,
    edns_buffer_size: 200,
    custom_conf: "  verbosity: 1  ",
  });
  assert.deepEqual(JSON.parse(builtJSON), {
    cache_limit_mb: 256,
    do_ip6: true,
    qname_minimisation: false,
    prefetch: true,
    edns_buffer_size: 512,
    custom_conf: "verbosity: 1",
  });

  const builtDefaultJSON = buildDNSSettingsJSON({});
  assert.deepEqual(JSON.parse(builtDefaultJSON), {
    cache_limit_mb: 32,
    do_ip6: false,
    qname_minimisation: true,
    prefetch: true,
    edns_buffer_size: 1232,
  });
});

test("buildOpsWebSocketUrl converts HTTP/HTTPS origin to WS/WSS without embedding admin JWT", () => {
  assert.equal(
    buildOpsWebSocketUrl(
      "/el-admin/api/ops/sessions/sess-1/ws",
      "ticket-abc",
      "https://panel.example.com:8443",
    ),
    "wss://panel.example.com:8443/el-admin/api/ops/sessions/sess-1/ws?ticket=ticket-abc",
  );

  assert.equal(
    buildOpsWebSocketUrl(
      "/admin/api/ops/sessions/sess-2/ws",
      undefined,
      "http://127.0.0.1:5173",
    ),
    "ws://127.0.0.1:5173/admin/api/ops/sessions/sess-2/ws",
  );

  const built = buildOpsWebSocketUrl(
    "/admin/api/ops/sessions/sess-3/ws?token=should_strip",
    "one-time-ticket",
    "https://edgelink.example.com",
  );
  assert.equal(built.includes("should_strip"), false);
  assert.equal(
    built,
    "wss://edgelink.example.com/admin/api/ops/sessions/sess-3/ws?ticket=one-time-ticket",
  );
});

test("buildReverseSSHProxyCommand builds ready-to-paste ssh ProxyCommand", () => {
  const cmd = buildReverseSSHProxyCommand(
    "/el-ops/api/ops/sessions/sess-42/tcp-ws",
    "tkt-secret-99",
    "https://edgelink.mozheyu.fun",
  );
  assert.equal(
    cmd,
    'ssh -o ProxyCommand="edgelink-agent ssh-proxy --url wss://edgelink.mozheyu.fun/el-ops/api/ops/sessions/sess-42/tcp-ws --token tkt-secret-99" root@127.0.0.1',
  );
});

test("buildReverseTunnelDefaults and validateReverseTunnelDraft enforce endpoints, ports, and distinct machines", () => {
  const wgDraft = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "hk-entry", public_ip: "203.0.113.10" },
    targetMachine: { id: "m-nat", name: "cmcc-nat" },
    targetInbound: { id: "inb-1", listen_port: 10443, tag: "vless-ws" },
    transport: "wireguard",
    existingTunnels: [{ entry_machine_id: "m-entry", entry_local_port: 18443 }],
  });
  assert.equal(wgDraft.entry_machine_id, "m-entry");
  assert.equal(wgDraft.target_machine_id, "m-nat");
  assert.equal(wgDraft.target_inbound_id, "inb-1");
  assert.equal(wgDraft.transport, "wireguard");
  assert.equal(wgDraft.entry_local_port, 18444);
  assert.equal(wgDraft.entry_listen_endpoint, "203.0.113.10:51820");
  assert.equal(validateReverseTunnelDraft(wgDraft), null);

  const wssDraft = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "hk-entry", public_ip: "203.0.113.10" },
    targetMachine: { id: "m-nat", name: "cmcc-nat" },
    targetInbound: { id: "inb-1", listen_port: 10443, tag: "vless-ws" },
    transport: "wss_yamux",
  });
  assert.equal(wssDraft.transport, "wss_yamux");
  assert.equal(wssDraft.entry_listen_endpoint, "wss://203.0.113.10:8443/tunnel");
  assert.equal(validateReverseTunnelDraft(wssDraft), null);

  assert.notEqual(
    validateReverseTunnelDraft({
      ...wgDraft,
      target_machine_id: "m-entry",
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...wgDraft,
      entry_local_port: 70000,
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...wgDraft,
      entry_listen_endpoint: "https://not-wg.example.com",
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...wssDraft,
      entry_listen_endpoint: "203.0.113.10:8443",
    }),
    null,
  );
});

test("validateWildcardSNI enforces RFC 6125 single-label wildcard matching", () => {
  assert.deepEqual(validateWildcardSNI("node.example.com", ["*.example.com"]), {
    valid: true,
  });
  const apex = validateWildcardSNI("example.com", ["*.example.com"]);
  assert.equal(apex.valid, false);
  assert.ok(apex.reason);

  const multi = validateWildcardSNI("a.b.example.com", ["*.example.com"]);
  assert.equal(multi.valid, false);

  const wildInput = validateWildcardSNI("*.example.com", ["*.example.com"]);
  assert.equal(wildInput.valid, false);
});
