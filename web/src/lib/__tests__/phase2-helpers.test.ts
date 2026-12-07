import test from "node:test";
import assert from "node:assert/strict";
import {
  buildDNSSettingsJSON,
  buildOpsWebSocketUrl,
  buildReverseSSHProxyCommand,
  buildReverseTunnelDefaults,
  buildWizardRequestPayload,
  createDefaultWizardDraft,
  filterOutboundsByMachine,
  findReverseTunnelForOutbound,
  findTunnelPortHoppingConflict,
  formatTLSModeLabel,
  formatTunnelCongestionLabel,
  getTunnelBandwidthDescription,
  keepReverseTunnelBindAddr,
  listEntryNginxHttpsDomains,
  listMachineHysteria2UDPRanges,
  listNATBoundOutbounds,
  reverseTunnelBindAddrAfterTransportChange,
  reverseTunnelBindUpdate,
  parseDNSSettings,
  parsePortHoppingRanges,
  pickMatchingCertificateForTunnelEntry,
  resolveInboundDefaultsForMachine,
  resolveInboundRouteSummary,
  resolveMachineCreateDefaults,
  resolveSuggestedNodeName,
  suggestFreeInboundPort,
  suggestTunnelOutboundTag,
  validateReverseTunnelDraft,
  validateWildcardSNI,
  validateWizardDomainAgainstCert,
  validateWizardStep,
} from "../phase2-helpers.ts";
import type {
  CertificateView,
  NginxConfig,
  TunnelCongestionControl,
  TunnelObfsType,
} from "../../types/api.ts";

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

function makeTestCert(id: string, domains: string[]): CertificateView {
  return {
    id,
    domains,
    sans_hash: "hash-" + id,
    acme_provider: "letsencrypt",
    challenge_type: "dns-01",
    access_id: "cred-cf",
    cert_pem: "",
    issuer: "",
    auto_renew: true,
    last_renew_error: "",
    status: "valid",
    inbounds_count: 0,
    deployments_count: 0,
    nginx_configs_count: 0,
    days_remaining: 80,
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
  };
}

test("validateWizardDomainAgainstCert and validateWizardStep(3) block bare apex and multi-level subdomains on wildcard certs", () => {
  const wildcardCert = makeTestCert("cert-wild", ["*.example.com"]);

  const bareApex = validateWizardDomainAgainstCert("example.com", wildcardCert.domains);
  assert.equal(bareApex.valid, false);
  assert.match(bareApex.reason ?? "", /RFC 6125/);

  const multiLevel = validateWizardDomainAgainstCert("a.b.example.com", wildcardCert.domains);
  assert.equal(multiLevel.valid, false);

  const singleSub = validateWizardDomainAgainstCert("hk01.example.com", wildcardCert.domains);
  assert.equal(singleSub.valid, true);

  const draft = createDefaultWizardDraft("public_nginx_stream_sni");
  draft.machine_name = "hk-edge-1";
  draft.machine_public_ip = "198.51.100.10";
  draft.cert_mode = "existing";
  draft.certificate_id = wildcardCert.id;
  draft.domain = "example.com";

  const step3ApexErrors = validateWizardStep(3, draft, [wildcardCert]);
  assert.ok(step3ApexErrors.some((e) => e.includes("RFC 6125")));

  draft.domain = "hk01.example.com";
  const step3ValidErrors = validateWizardStep(3, draft, [wildcardCert]);
  assert.deepEqual(step3ValidErrors, []);
});

test("validateWizardStep(2) validates machine fields and nat_reverse_landing entry constraints", () => {
  const pubDraft = createDefaultWizardDraft("public_singbox_direct");
  assert.ok(validateWizardStep(2, pubDraft, []).length > 0);
  pubDraft.machine_name = "us-direct-1";
  pubDraft.machine_public_ip = "203.0.113.20";
  assert.deepEqual(validateWizardStep(2, pubDraft, []), []);

  const natDraft = createDefaultWizardDraft("nat_reverse_landing", {
    entryMachine: {
      id: "m-entry",
      name: "dallas-entry",
      public_ip: "45.58.52.188",
      edge_443_mode: "nginx_stream_sni",
    },
    existingTunnels: [{ entry_machine_id: "m-entry", entry_local_port: 18443 }],
  });
  natDraft.machine_name = "cmcc-nat-1";
  assert.equal(natDraft.entry_local_port, 18444);
  assert.deepEqual(validateWizardStep(2, natDraft, []), []);

  natDraft.machine_mode = "existing";
  natDraft.existing_machine_id = "m-entry";
  const selfConflictErrors = validateWizardStep(2, natDraft, []);
  assert.ok(selfConflictErrors.length > 0);
});

test("buildWizardRequestPayload generates exact wizard.go contracts for all 3 templates", () => {
  // 1. public_nginx_stream_sni
  const nginxDraft = createDefaultWizardDraft("public_nginx_stream_sni");
  nginxDraft.machine_name = "dallas-01";
  nginxDraft.machine_public_ip = "45.58.52.188";
  nginxDraft.domain = "dls.example.com";
  nginxDraft.cert_mode = "existing";
  nginxDraft.certificate_id = "cert-1";
  nginxDraft.vless_ws_enabled = true;
  nginxDraft.vless_reality_enabled = true;
  nginxDraft.vless_reality_server_name = "www.apple.com";
  nginxDraft.group_ids = ["grp-vip"];
  nginxDraft.tags_raw = "US, Dallas";

  const nginxPayload = buildWizardRequestPayload(nginxDraft, "https://panel.example.com");
  assert.equal(nginxPayload.template, "public_nginx_stream_sni");
  assert.equal(nginxPayload.machine?.name, "dallas-01");
  assert.equal(nginxPayload.machine?.dns_mode, "unbound_local");
  assert.equal(nginxPayload.certificate_id, "cert-1");
  assert.equal(nginxPayload.protocols?.http_port, 7443);
  assert.equal(nginxPayload.protocols?.vless_ws?.enabled, true);
  assert.equal(nginxPayload.protocols?.vless_reality?.enabled, true);
  assert.equal(nginxPayload.tunnel, undefined);
  assert.deepEqual(nginxPayload.group_ids, ["grp-vip"]);
  assert.deepEqual(nginxPayload.tags, ["US", "Dallas"]);
  assert.equal(nginxPayload.server_origin, "https://panel.example.com");

  // 2. public_singbox_direct (must omit decoy_url / http_port / tunnel)
  const directDraft = createDefaultWizardDraft("public_singbox_direct");
  directDraft.machine_name = "tokyo-01";
  directDraft.machine_public_ip = "198.51.100.33";
  const directPayload = buildWizardRequestPayload(directDraft);
  assert.equal(directPayload.template, "public_singbox_direct");
  assert.equal(directPayload.protocols?.vless_reality?.enabled, true);
  assert.equal(directPayload.protocols?.vless_reality?.listen_port, 443);
  assert.equal(directPayload.protocols?.decoy_url, undefined);
  assert.equal(directPayload.protocols?.http_port, undefined);
  assert.equal(directPayload.tunnel, undefined);

  // 3. nat_reverse_landing
  const natDraft = createDefaultWizardDraft("nat_reverse_landing", {
    entryMachine: {
      id: "m-entry",
      name: "dallas-entry",
      public_ip: "45.58.52.188",
      edge_443_mode: "nginx_stream_sni",
    },
  });
  natDraft.machine_name = "cmcc-nat";
  natDraft.domain = "nat1.example.com";
  natDraft.entry_forward_sni = "nat1.example.com";
  natDraft.tunnel_transport = "wss_yamux";
  natDraft.entry_listen_endpoint = "wss://45.58.52.188:9443/tun-cmcc";
  const natPayload = buildWizardRequestPayload(natDraft);
  assert.equal(natPayload.template, "nat_reverse_landing");
  assert.equal(natPayload.entry_machine_id, "m-entry");
  assert.equal(natPayload.tunnel?.transport, "wss_yamux");
  assert.equal(natPayload.tunnel?.entry_local_port, 18443);
  assert.equal(natPayload.entry_forward?.mode, "stream_sni");
  assert.equal(natPayload.entry_forward?.sni, "nat1.example.com");
  assert.equal(natPayload.protocols, undefined);
});

test("buildReverseTunnelDefaults auto-increments WireGuard UDP port past occupied entry ports", () => {
  const wgDraft = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "hk-entry", public_ip: "203.0.113.10" },
    targetMachine: { id: "m-nat", name: "cmcc-nat" },
    targetInbound: { id: "inb-2", listen_port: 20443, tag: "nat-landing" },
    transport: "wireguard",
    existingTunnels: [
      {
        entry_machine_id: "m-entry",
        entry_local_port: 18443,
        transport: "wireguard",
        entry_listen_endpoint: "203.0.113.10:51820",
      },
      {
        entry_machine_id: "m-entry",
        entry_local_port: 18444,
        transport: "wireguard",
        entry_listen_endpoint: "wg://203.0.113.10:51821",
      },
      // Different entry machine port 51822 must not block m-entry.
      {
        entry_machine_id: "m-other",
        entry_local_port: 18445,
        transport: "wireguard",
        entry_listen_endpoint: "198.51.100.1:51822",
      },
      // wss_yamux tunnel on 51822 must not consume a WireGuard UDP port.
      {
        entry_machine_id: "m-entry",
        entry_local_port: 18446,
        transport: "wss_yamux",
        entry_listen_endpoint: "wss://203.0.113.10:51822/tun",
      },
    ],
  });

  assert.equal(wgDraft.entry_local_port, 18445);
  assert.equal(wgDraft.entry_listen_endpoint, "203.0.113.10:51822");
  assert.equal(validateReverseTunnelDraft(wgDraft), null);
});

test("validateWizardStep(3) catches pairwise protocol port collisions and invalid route_match_json", () => {
  const cert = makeTestCert("cert-wild", ["*.example.com"]);

  // 1. public_nginx_stream_sni: vless_ws_port === vless_reality_port
  const nginxDraft = createDefaultWizardDraft("public_nginx_stream_sni");
  nginxDraft.machine_name = "edge-dup-ports";
  nginxDraft.machine_public_ip = "198.51.100.20";
  nginxDraft.cert_mode = "existing";
  nginxDraft.certificate_id = cert.id;
  nginxDraft.domain = "edge1.example.com";
  nginxDraft.vless_ws_enabled = true;
  nginxDraft.vless_ws_port = 10080;
  nginxDraft.vless_reality_enabled = true;
  nginxDraft.vless_reality_port = 10080;

  const wsRealityErrors = validateWizardStep(3, nginxDraft, [cert]);
  assert.ok(
    wsRealityErrors.some((e) => e.includes("VLESS-WS") && e.includes("VLESS-Reality")),
    `expected VLESS-WS vs VLESS-Reality collision error, got: ${JSON.stringify(wsRealityErrors)}`,
  );

  // Also hysteria2_port === http_port
  nginxDraft.vless_reality_port = 10443;
  nginxDraft.hysteria2_enabled = true;
  nginxDraft.hysteria2_port = nginxDraft.http_port;
  const hy2HttpErrors = validateWizardStep(3, nginxDraft, [cert]);
  assert.ok(
    hy2HttpErrors.some((e) => e.includes("Hysteria2") && e.includes("HTTP")),
    `expected Hysteria2 vs HTTP collision error, got: ${JSON.stringify(hy2HttpErrors)}`,
  );

  // 2. public_singbox_direct: vless_ws_port === hysteria2_port
  const directDraft = createDefaultWizardDraft("public_singbox_direct");
  directDraft.machine_name = "direct-dup";
  directDraft.machine_public_ip = "198.51.100.21";
  directDraft.cert_mode = "existing";
  directDraft.certificate_id = cert.id;
  directDraft.domain = "direct1.example.com";
  directDraft.vless_ws_enabled = true;
  directDraft.vless_ws_port = 8443;
  directDraft.hysteria2_enabled = true;
  directDraft.hysteria2_port = 8443;

  const directDupErrors = validateWizardStep(3, directDraft, [cert]);
  assert.ok(
    directDupErrors.some((e) => e.includes("VLESS-WS") && e.includes("Hysteria2")),
    `expected VLESS-WS vs Hysteria2 collision error, got: ${JSON.stringify(directDupErrors)}`,
  );

  // 3. nat_reverse_landing outbound_route invalid route_match_json
  const natDraft = createDefaultWizardDraft("nat_reverse_landing", {
    entryMachine: {
      id: "m-entry",
      name: "entry",
      public_ip: "203.0.113.10",
      edge_443_mode: "singbox_direct",
    },
  });
  natDraft.machine_name = "nat-json";
  natDraft.entry_forward_mode = "outbound_route";
  natDraft.entry_forward_route_match_json = "{not-valid-json";
  const badJsonErrors = validateWizardStep(3, natDraft, []);
  assert.ok(
    badJsonErrors.some((e) => e.includes("route_match_json")),
    `expected route_match_json syntax error, got: ${JSON.stringify(badJsonErrors)}`,
  );

  natDraft.entry_forward_route_match_json = '["array-not-object"]';
  const nonObjErrors = validateWizardStep(3, natDraft, []);
  assert.ok(
    nonObjErrors.some((e) => e.includes("route_match_json")),
    `expected route_match_json object error, got: ${JSON.stringify(nonObjErrors)}`,
  );

  natDraft.entry_forward_route_match_json = '{"port":[20443]}';
  assert.deepEqual(validateWizardStep(3, natDraft, []), []);
});

test("validateWizardDomainAgainstCert accepts trailing-dot wildcard cert SANs", () => {
  const res = validateWizardDomainAgainstCert("edge1.example.com", [
    "*.example.com.",
  ]);
  assert.deepEqual(res, { valid: true });

  const apexRes = validateWizardDomainAgainstCert("example.com", [
    "*.example.com.",
  ]);
  assert.equal(apexRes.valid, false);
});

test("buildReverseTunnelDefaults defaults to QUIC on UDP 29443 with BBR and no bandwidth limits or obfuscation", () => {
  const draft = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "entry", public_ip: "203.0.113.10" },
    targetMachine: { id: "m-nat", name: "target" },
  });

  assert.equal(draft.transport, "quic_mux");
  assert.equal(draft.entry_listen_endpoint, "quic://203.0.113.10:29443");
  assert.equal(draft.congestion_control, "bbr");
  assert.equal(draft.up_mbps, 0);
  assert.equal(draft.down_mbps, 0);
  assert.equal(draft.obfs_type, "");
});

test("buildReverseTunnelDefaults skips overlapping enabled loopback UDP forwards for QUIC", () => {
  const existing = {
    entry_machine_id: "m-entry",
    entry_local_port: 29443,
    target_inbound_id: "target-hy2",
    transport: "wss_yamux",
    protocols: "udp",
    enabled: true,
  } as const;
  const params = {
    entryMachine: { id: "m-entry", name: "entry", public_ip: "203.0.113.10" },
    targetMachine: { id: "m-nat", name: "target" },
    entryInbounds: [
      { id: "target-hy2", machine_id: "m-nat", protocol: "hysteria2", listen_port: 10443 },
      { id: "target-vless", machine_id: "m-nat", protocol: "vless", listen_port: 10444 },
      { id: "target-ss", machine_id: "m-nat", protocol: "shadowsocks", listen_port: 10445 },
    ],
    entryNginxSites: [{
      id: "site-1", machine_id: "m-entry", kind: "http_site" as const, domains: ["entry.example.test"],
      listen_ports: [443], enabled: true,
    }],
    certificates: [{ id: "cert-1", domains: ["entry.example.test"], status: "valid" }],
  };

  for (const [tunnel, port, description] of [
    [existing, 29444, "WSS UDP"],
    [{ ...existing, transport: "quic_mux", protocols: "tcp_udp" }, 29444, "QUIC TCP and UDP"],
    [{ ...existing, protocols: "auto" }, 29444, "automatic Hysteria2 UDP"],
    [{ ...existing, protocols: undefined, target_inbound_id: "target-ss" }, 29444, "legacy automatic Shadowsocks UDP"],
    [{ ...existing, protocols: "tcp" }, 29443, "TCP only"],
    [{ ...existing, protocols: "auto", target_inbound_id: "target-vless" }, 29443, "automatic VLESS TCP"],
    [{ ...existing, enabled: false }, 29443, "disabled tunnel"],
    [{ ...existing, entry_machine_id: "m-other" }, 29443, "different entry machine"],
    [{ ...existing, transport: "wireguard" }, 29443, "WireGuard local port"],
  ] as const) {
    const draft = buildReverseTunnelDefaults({ ...params, existingTunnels: [tunnel] });
    assert.equal(draft.transport, "quic_mux");
    assert.equal(draft.certificate_id, "cert-1");
    assert.equal(draft.entry_listen_endpoint, `quic://entry.example.test:${port}`, description);
  }

  for (const [host, endpoint] of [
    ["203.0.113.10", "quic://203.0.113.10:29443"],
    ["2001:db8::1", "quic://[2001:db8::1]:29443"],
    ["localhost.", "quic://localhost.:29444"],
    ["0.0.0.0", "quic://0.0.0.0:29444"],
    ["0:0:0:0:0:0:0:0", "quic://[0:0:0:0:0:0:0:0]:29444"],
    ["::ffff:127.0.0.1", "quic://[::ffff:127.0.0.1]:29444"],
    ["::ffff:0:0", "quic://[::ffff:0:0]:29444"],
  ]) {
    const draft = buildReverseTunnelDefaults({
      ...params,
      entryMachine: { ...params.entryMachine, public_ip: host },
      certificates: [],
      existingTunnels: [existing],
    });
    assert.equal(draft.entry_listen_endpoint, endpoint, host);
  }
});

test("buildReverseTunnelDefaults uses the Nginx 443 hidden path for explicit WSS and skips occupied QUIC ports", () => {
  const nginxSites: Pick<
    NginxConfig,
    "id" | "machine_id" | "kind" | "domains" | "listen_ports" | "enabled"
  >[] = [
    {
      id: "ngx-1",
      machine_id: "m-entry",
      kind: "http_site",
      domains: ["*.example.com", "dls.mozheyu.top"],
      listen_ports: [443, 80],
      enabled: true,
    },
    {
      id: "ngx-disabled",
      machine_id: "m-entry",
      kind: "http_site",
      domains: ["disabled.mozheyu.top"],
      listen_ports: [443],
      enabled: false,
    },
    {
      id: "ngx-stream",
      machine_id: "m-entry",
      kind: "stream_sni",
      domains: ["stream.mozheyu.top"],
      listen_ports: [443],
      enabled: true,
    },
  ];

  assert.deepEqual(listEntryNginxHttpsDomains("m-entry", nginxSites), [
    "dls.mozheyu.top",
  ]);

  const wssDraft = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "dallas", public_ip: "45.58.52.188" },
    targetMachine: { id: "m-nat", name: "cmcc" },
    targetInbound: { id: "inb-hy2", listen_port: 18443, tag: "hy2-local" },
    transport: "wss_yamux",
    entryNginxSites: nginxSites,
    existingTunnels: [
      {
        entry_machine_id: "m-entry",
        entry_local_port: 18443,
        transport: "wss_yamux",
        entry_bind_addr: "127.0.0.1:28443",
      },
    ],
  });
  assert.equal(wssDraft.transport, "wss_yamux");
  assert.match(
    wssDraft.entry_listen_endpoint,
    /^wss:\/\/dls\.mozheyu\.top\/el-tun-[0-9a-f]{16}$/,
  );
  assert.equal(wssDraft.entry_bind_addr, "127.0.0.1:28444");
  assert.equal(wssDraft.tls_fingerprint, "chrome");
  assert.equal(wssDraft.protocols, "auto");
  assert.equal(wssDraft.entry_local_port, 18444);
  assert.equal(validateReverseTunnelDraft(wssDraft), null);

  const quicDraft = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "dallas", public_ip: "45.58.52.188" },
    targetMachine: { id: "m-nat", name: "cmcc" },
    targetInbound: { id: "inb-hy2", listen_port: 18443, tag: "hy2-local" },
    transport: "quic_mux",
    existingTunnels: [
      {
        entry_machine_id: "m-entry",
        entry_local_port: 18443,
        transport: "quic_mux",
        entry_listen_endpoint: "quic://45.58.52.188:29443",
      },
    ],
  });
  assert.equal(quicDraft.transport, "quic_mux");
  assert.equal(quicDraft.entry_listen_endpoint, "quic://45.58.52.188:29444");
  assert.equal(quicDraft.entry_bind_addr, "");
  assert.equal(quicDraft.protocols, "auto");
  assert.equal(validateReverseTunnelDraft(quicDraft), null);
});

test("validateReverseTunnelDraft validates quic_mux, entry_bind_addr, protocols, tls_fingerprint, and loopback wss path", () => {
  const base = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "dallas", public_ip: "45.58.52.188" },
    targetMachine: { id: "m-nat", name: "cmcc" },
    targetInbound: { id: "inb-1", listen_port: 10443, tag: "vless" },
    transport: "quic_mux",
  });

  assert.equal(
    validateReverseTunnelDraft({
      ...base,
      entry_listen_endpoint: "45.58.52.188:29443",
      protocols: "tcp_udp",
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...base,
      entry_listen_endpoint: "wss://dls.example.com:29443",
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...base,
      entry_listen_endpoint: "quic://dls.example.com:29443/bad",
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...base,
      entry_bind_addr: "127.0.0.1:28443;bad",
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...base,
      entry_bind_addr: "http://127.0.0.1:28443",
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...base,
      protocols: "icmp" as never,
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...base,
      tls_fingerprint: "invalid_fp",
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...base,
      transport: "wss_yamux",
      entry_listen_endpoint: "wss://dls.example.com/",
      entry_bind_addr: "127.0.0.1:28443",
    }),
    null,
  );
});

test("resolveMachineCreateDefaults and resolveInboundDefaultsForMachine provide NAT-safe defaults", () => {
  assert.deepEqual(resolveMachineCreateDefaults("nat_reverse"), {
    network_mode: "nat_reverse",
    edge_443_mode: "singbox_direct",
    dns_mode: "system",
    net_tune_profile: "off",
  });
  assert.deepEqual(resolveMachineCreateDefaults("public"), {
    network_mode: "public",
    edge_443_mode: "nginx_stream_sni",
    dns_mode: "system",
    net_tune_profile: "off",
  });

  assert.deepEqual(
    resolveInboundDefaultsForMachine(
      { name: "cmcc-nat", network_mode: "nat_reverse", public_ip: "" },
      "vless",
    ),
    {
      listen: "127.0.0.1",
      tlsMode: "none",
      autoPublishNode: false,
      routeServerAddr: "",
    },
  );
  assert.deepEqual(
    resolveInboundDefaultsForMachine(
      { name: "cmcc-nat", network_mode: "nat_reverse", public_ip: "" },
      "hysteria2",
    ),
    {
      listen: "127.0.0.1",
      tlsMode: "acme_cert",
      autoPublishNode: false,
      routeServerAddr: "",
    },
  );
  assert.deepEqual(
    resolveInboundDefaultsForMachine(
      { name: "dallas-pub", network_mode: "public", public_ip: "45.58.52.188" },
      "vless",
    ),
    {
      listen: "0.0.0.0",
      tlsMode: "reality",
      autoPublishNode: true,
      routeServerAddr: "45.58.52.188",
    },
  );
});

test("QUIC wizard allows the center to allocate the public UDP port", () => {
  const draft = createDefaultWizardDraft("nat_reverse_landing");
  draft.machine_name = "landing";
  draft.entry_machine_id = "entry";
  draft.tunnel_transport = "quic_mux";
  draft.entry_listen_endpoint = "";
  assert.deepEqual(validateWizardStep(2, draft, []), []);
  assert.equal(buildWizardRequestPayload(draft).tunnel?.entry_listen_endpoint, "");
  draft.entry_listen_endpoint = "entry.example.com";
  assert.deepEqual(validateWizardStep(2, draft, []), []);
  assert.equal(buildWizardRequestPayload(draft).tunnel?.entry_listen_endpoint, "entry.example.com");
  draft.entry_listen_endpoint = "quic://entry.example.com:29443";
  assert.equal(buildWizardRequestPayload(draft).tunnel?.entry_listen_endpoint, draft.entry_listen_endpoint);
});

test("QUIC advanced binding saves an edited address and explicitly clears a blank address", () => {
  assert.deepEqual(reverseTunnelBindUpdate(" 127.0.0.1:52443 "), { entry_bind_addr: "127.0.0.1:52443" });
  assert.deepEqual(reverseTunnelBindUpdate(""), { entry_bind_addr: "" });
});

test("reverse tunnel transport selection keeps explicit binds until the transport changes", () => {
  assert.equal(
    reverseTunnelBindAddrAfterTransportChange("127.0.0.1:28443", "wss_yamux", "wss_yamux"),
    "127.0.0.1:28443",
  );
  assert.equal(
    reverseTunnelBindAddrAfterTransportChange("203.0.113.12:52443", "quic_mux", "quic_mux"),
    "203.0.113.12:52443",
  );
  assert.equal(
    reverseTunnelBindAddrAfterTransportChange("203.0.113.12:52443", "quic_mux", "wss_yamux"),
    "",
  );
  assert.equal(
    reverseTunnelBindAddrAfterTransportChange("0.0.0.0:51820", "wireguard", "wireguard"),
    "0.0.0.0:51820",
  );
});

test("explicit WSS loopback bind survives compatible changes and is reset without a usable Nginx site", () => {
  assert.equal(keepReverseTunnelBindAddr(true, "wss_yamux", "wss_yamux", true, "127.0.0.1:28443"), true);
  assert.equal(keepReverseTunnelBindAddr(true, "wss_yamux", "wss_yamux", true, ""), false);
  assert.equal(keepReverseTunnelBindAddr(true, "quic_mux", "quic_mux", false, ""), true);
  assert.equal(keepReverseTunnelBindAddr(true, "wss_yamux", "quic_mux", true, ""), false);
});

test("validateReverseTunnelDraft supports auto-create mode while preserving strict manual validation", () => {
  const baseAuto = {
    name: "dallas-to-cmcc",
    entry_machine_id: "m-entry",
    target_machine_id: "m-nat",
    transport: "wss_yamux" as const,
    entry_listen_endpoint: "wss://edge.example.com/el-tun-abc",
    entry_bind_addr: "127.0.0.1:28443",
    entry_local_port: 0,
    target_inbound_id: "",
    auto_create_target_inbound: true,
    inner_protocol: "hysteria2" as const,
    auto_create_entry_outbound: true,
    entry_outbound_tag: "cmcc-hy2",
  };

  assert.equal(validateReverseTunnelDraft(baseAuto), null);
  assert.equal(
    validateReverseTunnelDraft({
      ...baseAuto,
      entry_local_port: undefined,
      target_inbound_id: undefined,
      inner_protocol: "vless",
    }),
    null,
  );
  assert.equal(
    validateReverseTunnelDraft({
      ...baseAuto,
      entry_local_port: 18443,
      inner_protocol: "trojan",
    }),
    null,
  );

  // Invalid ports in auto-create mode
  assert.notEqual(
    validateReverseTunnelDraft({ ...baseAuto, entry_local_port: -1 }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({ ...baseAuto, entry_local_port: 65536 }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({ ...baseAuto, entry_local_port: 18443.5 }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...baseAuto,
      entry_local_port: "18443" as never,
    }),
    null,
  );

  // Invalid inner_protocol in auto-create mode
  assert.notEqual(
    validateReverseTunnelDraft({
      ...baseAuto,
      inner_protocol: "" as never,
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...baseAuto,
      inner_protocol: "vmess" as never,
    }),
    null,
  );

  // Reserved entry_outbound_tag when auto_create_entry_outbound is true
  assert.notEqual(
    validateReverseTunnelDraft({ ...baseAuto, entry_outbound_tag: "direct" }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({ ...baseAuto, entry_outbound_tag: "BLOCK" }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({ ...baseAuto, entry_outbound_tag: " Reject " }),
    null,
  );

  // Manual mode preserves strict checks
  assert.notEqual(
    validateReverseTunnelDraft({
      ...baseAuto,
      auto_create_target_inbound: false,
      target_inbound_id: "",
      entry_local_port: 18443,
    }),
    null,
  );
  assert.notEqual(
    validateReverseTunnelDraft({
      ...baseAuto,
      auto_create_target_inbound: false,
      target_inbound_id: "inb-1",
      entry_local_port: 0,
    }),
    null,
  );
});

test("formatTLSModeLabel maps known TLS modes and falls back cleanly", () => {
  assert.equal(formatTLSModeLabel("reality"), "Reality 伪装");
  assert.equal(formatTLSModeLabel("acme_cert"), "TLS 证书");
  assert.equal(formatTLSModeLabel("none"), "无加密");
  assert.equal(formatTLSModeLabel("custom_tls"), "custom_tls");
  assert.equal(formatTLSModeLabel(""), "—");
  assert.equal(formatTLSModeLabel(undefined), "—");
});

test("suggestFreeInboundPort skips HY2 hopping ranges and both endpoints for all aliases", () => {
  for (const [key, range, expected] of [
    ["port_hopping", "8441-8445", 8446],
    ["ports", "8443-8445", 8446],
    ["mport", "8441:8443", 8444],
  ] as const) {
    const inbound = {
      machine_id: "m1",
      protocol: "hysteria2",
      listen_port: 9443,
      enabled: true,
      settings_json: JSON.stringify({ [key]: range }),
    };
    assert.equal(suggestFreeInboundPort("m1", "hysteria2", [inbound]), expected, key);
  }
});

test("suggestFreeInboundPort skips same-machine HY2 ranges for loopback and ignores disabled or other-machine ranges", () => {
  const inbound = {
    machine_id: "m1",
    protocol: "hysteria2",
    listen: "203.0.113.10",
    listen_port: 9443,
    enabled: true,
    settings_json: JSON.stringify({ port_hopping: "10442-10444" }),
  };
  const options = { loopback: true };
  assert.equal(suggestFreeInboundPort("m1", "hysteria2", [inbound], options), 10445);
  assert.equal(suggestFreeInboundPort("m1", "hysteria2", [
    { ...inbound, enabled: false },
    { ...inbound, machine_id: "m2" },
  ], options), 10443);
});

test("suggestFreeInboundPort leaves VLESS and Trojan suggestions inside HY2 hopping ranges unchanged", () => {
  const inbound = {
    machine_id: "m1",
    protocol: "hysteria2",
    listen_port: 9443,
    enabled: true,
    settings_json: JSON.stringify({ port_hopping: "8441-8445,10442-10444" }),
  };
  for (const protocol of ["vless", "trojan"]) {
    assert.equal(suggestFreeInboundPort("m1", protocol, [inbound], {
      machine: { edge_443_mode: "nginx_stream_sni" },
    }), 8443);
    assert.equal(suggestFreeInboundPort("m1", protocol, [inbound], { loopback: true }), 10443);
  }
});

test("suggestFreeInboundPort avoids occupied ports, v2ray_api 10085, and selects 443 vs 8443+", () => {
  assert.equal(suggestFreeInboundPort("m1", "vless", []), 443);
  assert.equal(suggestFreeInboundPort("m1", "trojan", []), 443);
  assert.equal(suggestFreeInboundPort("m1", "hysteria2", []), 8443);

  // Ignores other machines
  assert.equal(
    suggestFreeInboundPort("m1", "vless", [
      { machine_id: "m2", listen_port: 443 },
      { machine_id: "m2", listen_port: 8443 },
    ]),
    443,
  );

  // Occupied 443 falls back to 8443+, including disabled inbounds
  assert.equal(
    suggestFreeInboundPort("m1", "vless", [
      { machine_id: "m1", listen_port: 443 },
      { machine_id: "m1", listen_port: 8443 },
    ]),
    8444,
  );
  assert.equal(
    suggestFreeInboundPort("m1", "hysteria2", [
      { machine_id: "m1", listen_port: 8443 },
      { machine_id: "m1", listen_port: 8444 },
    ]),
    8445,
  );

  // Skips reserved 10085 even if scan reaches it
  const portsThrough10085 = Array.from({ length: 10085 - 8443 }, (_, idx) => ({
    machine_id: "m1",
    listen_port: 8443 + idx,
  }));
  assert.equal(
    suggestFreeInboundPort("m1", "hysteria2", portsThrough10085),
    10086,
  );
});

test("suggestTunnelOutboundTag formats names, preserves UTF-8/CJK, and deduplicates per entry machine", () => {
  assert.equal(
    suggestTunnelOutboundTag("中国移动", "hysteria2", [], "m-entry"),
    "中国移动-hy2",
  );
  assert.equal(
    suggestTunnelOutboundTag("  hk  nat - ", "vless", [], "m-entry"),
    "hk-nat-vless",
  );
  assert.equal(
    suggestTunnelOutboundTag("  ---  ", "trojan", [], "m-entry"),
    "nat-trojan",
  );

  const existing = [
    { machine_id: "m-entry", tag: "中国移动-hy2" },
    { machine_id: "m-entry", tag: "中国移动-hy2-2" },
    { machine_id: "m-other", tag: "中国移动-hy2-3" },
  ];
  assert.equal(
    suggestTunnelOutboundTag("中国移动", "hysteria2", existing, "m-entry"),
    "中国移动-hy2-3",
  );
});

test("findReverseTunnelForOutbound matches 127.0.0.1 loopback ports for relay and direct outbounds", () => {
  const tunnels = [
    {
      id: "tun-disabled",
      entry_machine_id: "m-entry",
      entry_local_port: 18443,
      enabled: false,
    },
    {
      id: "tun-enabled",
      entry_machine_id: "m-entry",
      entry_local_port: 18443,
      enabled: true,
    },
    {
      id: "tun-disabled-only",
      entry_machine_id: "m-entry",
      entry_local_port: 18444,
      enabled: false,
    },
  ];

  // Prefers enabled tunnel when multiple share a port
  const relayOut = {
    machine_id: "m-entry",
    type: "hysteria2" as const,
    settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18443 }),
  };
  assert.equal(findReverseTunnelForOutbound(relayOut, tunnels)?.id, "tun-enabled");

  // Still matches disabled tunnel if only disabled exists
  const directOut = {
    machine_id: "m-entry",
    type: "direct" as const,
    settings_json: JSON.stringify({
      override_address: "127.0.0.1",
      override_port: 18444,
    }),
  };
  assert.equal(
    findReverseTunnelForOutbound(directOut, tunnels)?.id,
    "tun-disabled-only",
  );

  // Rejects mismatched machine, non-loopback server, invalid JSON, block/null
  assert.equal(
    findReverseTunnelForOutbound(
      { ...relayOut, machine_id: "m-other" },
      tunnels,
    ),
    null,
  );
  assert.equal(
    findReverseTunnelForOutbound(
      {
        machine_id: "m-entry",
        type: "vless",
        settings_json: JSON.stringify({ server: "198.51.100.1", server_port: 18443 }),
      },
      tunnels,
    ),
    null,
  );
  assert.equal(
    findReverseTunnelForOutbound(
      { machine_id: "m-entry", type: "vless", settings_json: "{bad-json" },
      tunnels,
    ),
    null,
  );
  assert.equal(
    findReverseTunnelForOutbound(
      {
        machine_id: "m-entry",
        type: "block",
        settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18443 }),
      },
      tunnels,
    ),
    null,
  );
  assert.equal(findReverseTunnelForOutbound(null, tunnels), null);
});

test("listNATBoundOutbounds returns active outbounds paired with enabled tunnels for target NAT machine", () => {
  const machines = [
    { id: "m-dallas", name: "达拉斯" },
    { id: "m-tokyo", name: "东京" },
    { id: "m-cmcc", name: "中国移动" },
  ];
  const tunnels = [
    {
      id: "tun-active",
      entry_machine_id: "m-dallas",
      target_machine_id: "m-cmcc",
      entry_local_port: 18443,
      enabled: true,
    },
    {
      id: "tun-disabled",
      entry_machine_id: "m-tokyo",
      target_machine_id: "m-cmcc",
      entry_local_port: 18444,
      enabled: false,
    },
    {
      id: "tun-other-nat",
      entry_machine_id: "m-dallas",
      target_machine_id: "m-cu",
      entry_local_port: 18445,
      enabled: true,
    },
  ];
  const outbounds = [
    {
      id: "out-active",
      machine_id: "m-dallas",
      type: "hysteria2" as const,
      settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18443 }),
      enabled: true,
    },
    {
      id: "out-disabled",
      machine_id: "m-dallas",
      type: "vless" as const,
      settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18443 }),
      enabled: false,
    },
    {
      id: "out-for-disabled-tun",
      machine_id: "m-tokyo",
      type: "trojan" as const,
      settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18444 }),
      enabled: true,
    },
    {
      id: "out-other-nat",
      machine_id: "m-dallas",
      type: "vless" as const,
      settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18445 }),
      enabled: true,
    },
  ];

  const items = listNATBoundOutbounds("m-cmcc", tunnels, outbounds, machines);
  assert.equal(items.length, 1);
  assert.equal(items[0].outbound.id, "out-active");
  assert.equal(items[0].tunnel.id, "tun-active");
  assert.equal(items[0].entryMachine?.name, "达拉斯");

  assert.deepEqual(
    listNATBoundOutbounds("m-unbound", tunnels, outbounds, machines),
    [],
  );
  assert.deepEqual(listNATBoundOutbounds("", tunnels, outbounds, machines), []);
});

test("resolveInboundRouteSummary handles tunnel receivers, rule order, and exit kinds", () => {
  const machines = [
    { id: "m-entry", name: "达拉斯" },
    { id: "m-nat", name: "中国移动" },
  ];
  const tunnels = [
    {
      id: "tun-hy2",
      entry_machine_id: "m-entry",
      target_machine_id: "m-nat",
      entry_local_port: 18443,
      target_inbound_id: "inb-nat-rx",
      enabled: true,
    },
  ];
  const outbounds = [
    {
      id: "out-hy2",
      machine_id: "m-entry",
      tag: "中国移动-hy2",
      type: "hysteria2" as const,
      settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18443 }),
      enabled: true,
    },
    {
      id: "out-warp",
      machine_id: "m-entry",
      tag: "warp-out",
      type: "wireguard" as const,
      settings_json: JSON.stringify({ server: "162.159.192.1", server_port: 2408 }),
      enabled: true,
    },
    {
      id: "out-custom-direct",
      machine_id: "m-entry",
      tag: "pure-direct",
      type: "direct" as const,
      settings_json: "{}",
      enabled: true,
    },
    {
      id: "out-block-obj",
      machine_id: "m-entry",
      tag: "sinkhole",
      type: "block" as const,
      settings_json: "{}",
      enabled: true,
    },
  ];

  // 1. Tunnel receiver inbound vs Nginx 127.0.0.1 public inbound
  const rxSummary = resolveInboundRouteSummary(
    { id: "inb-nat-rx", machine_id: "m-nat", tag: "tun-rx-hy2-12345678" },
    [],
    outbounds,
    tunnels,
    machines,
  );
  assert.equal(rxSummary.kind, "tunnel_receiver");
  assert.equal(rxSummary.label, "隧道专用入站");
  assert.equal(rxSummary.isTunnelReceiver, true);
  assert.equal(rxSummary.entryMachine?.id, "m-entry");

  const nginxLoopbackPublic = resolveInboundRouteSummary(
    { id: "inb-ws", machine_id: "m-entry", tag: "vless-ws" },
    [],
    outbounds,
    tunnels,
    machines,
  );
  assert.equal(nginxLoopbackPublic.kind, "direct");
  assert.equal(nginxLoopbackPublic.label, "出口：本机直出");
  assert.equal(nginxLoopbackPublic.isDefaultDirect, true);

  // 2. The inbound rule handles remaining traffic after earlier partial rules.
  const rules = [
    {
      id: "r-disabled",
      machine_id: "m-entry",
      priority: 1,
      match_json: JSON.stringify({ inbound: ["vless-reality"] }),
      outbound_tag: "block",
      enabled: false,
      created_at: "2026-12-01T00:00:00Z",
    },
    {
      id: "r-domain-only",
      machine_id: "m-entry",
      priority: 10,
      match_json: JSON.stringify({ domain_suffix: ["ads.example.com"] }),
      outbound_tag: "block",
      enabled: true,
      created_at: "2026-12-01T00:00:00Z",
    },
    {
      id: "r-partial-ai",
      machine_id: "m-entry",
      priority: 50,
      match_json: JSON.stringify({
        inbound: ["vless-reality"],
        rule_set: ["geosite-openai"],
      }),
      outbound_tag: "warp-out",
      enabled: true,
      created_at: "2026-12-01T00:00:00Z",
    },
    {
      id: "r-pure-nat",
      machine_id: "m-entry",
      priority: 100,
      match_json: JSON.stringify({ inbound: ["vless-reality"] }),
      outbound_tag: "中国移动-hy2",
      enabled: true,
      created_at: "2026-12-01T00:00:00Z",
    },
    {
      id: "r-catchall",
      machine_id: "m-entry",
      priority: 200,
      match_json: "{}",
      outbound_tag: "warp-out",
      enabled: true,
      created_at: "2026-12-01T00:00:00Z",
    },
  ];
  const natSummary = resolveInboundRouteSummary(
    { id: "inb-rel", machine_id: "m-entry", tag: "vless-reality" },
    rules,
    outbounds,
    tunnels,
    machines,
  );
  assert.equal(natSummary.kind, "nat_tunnel");
  assert.equal(natSummary.label, "出口：中国移动-hy2（经 中国移动 · HY2）（部分流量另走）");
  assert.equal(natSummary.targetMachine?.id, "m-nat");

  // 3. The catch-all handles remaining traffic after the domain-only rule.
  const catchAllSummary = resolveInboundRouteSummary(
    { id: "inb-other", machine_id: "m-entry", tag: "hy2-main" },
    rules,
    outbounds,
    tunnels,
    machines,
  );
  assert.equal(catchAllSummary.kind, "outbound");
  assert.equal(catchAllSummary.label, "出口：warp-out（部分流量另走）");

  // 4. Block / reject / direct outbound resolution
  const blockSummary = resolveInboundRouteSummary(
    { id: "inb-blk", machine_id: "m-entry", tag: "blk-in" },
    [
      {
        id: "r-blk",
        machine_id: "m-entry",
        priority: 100,
        match_json: JSON.stringify({ inbound: ["blk-in"] }),
        outbound_tag: "sinkhole",
        enabled: true,
      },
    ],
    outbounds,
    tunnels,
    machines,
  );
  assert.equal(blockSummary.kind, "block");
  assert.equal(blockSummary.label, "出口：阻断");

  const trueDirectOutSummary = resolveInboundRouteSummary(
    { id: "inb-dir", machine_id: "m-entry", tag: "dir-in" },
    [
      {
        id: "r-dir",
        machine_id: "m-entry",
        priority: 100,
        match_json: JSON.stringify({ inbound: ["dir-in"] }),
        outbound_tag: "pure-direct",
        enabled: true,
      },
    ],
    outbounds,
    tunnels,
    machines,
  );
  assert.equal(trueDirectOutSummary.kind, "direct");
  assert.equal(trueDirectOutSummary.label, "出口：本机直出");
  assert.equal(trueDirectOutSummary.isDefaultDirect, false);
});

test("resolveInboundRouteSummary follows priority, creation time and ID for full matches", () => {
  const inbound = { id: "in", machine_id: "m", tag: "hy2" };
  const catchAll = {
    id: "a-block", priority: 1, machine_id: "m", match_json: "{}",
    outbound_tag: "block", enabled: true, created_at: "2026-12-01T00:00:00Z",
  };
  const direct = {
    ...catchAll, id: "z-direct", priority: 100,
    match_json: '{"inbound":["hy2"]}', outbound_tag: "direct",
  };
  const resolve = (rules: (typeof catchAll)[]) =>
    resolveInboundRouteSummary(inbound, rules, [], [], []);

  assert.equal(resolve([direct, catchAll]).rule?.id, catchAll.id);
  assert.equal(resolve([direct, { ...catchAll, enabled: false }]).rule?.id, direct.id);
  assert.equal(resolve([direct, { ...catchAll, machine_id: "other" }]).rule?.id, direct.id);
  assert.equal(resolve([{ ...direct, priority: 1 }, catchAll]).rule?.id, catchAll.id);
  assert.equal(resolve([
    { ...direct, id: "0-direct", priority: 1, created_at: "2026-12-01T00:00:00.000001Z" },
    catchAll,
  ]).rule?.id, catchAll.id);
});

test("resolveInboundRouteSummary notes conditional rules only ahead of the first full match", () => {
  const inbound = { id: "in", machine_id: "m", tag: "hy2" };
  const conditional = {
    id: "conditional", priority: 1, machine_id: "m", match_json: '{"domain_suffix":["example.com"]}',
    outbound_tag: "block", enabled: true,
  };
  const full = {
    ...conditional, id: "full", priority: 100, match_json: '{"inbound":"hy2"}', outbound_tag: "direct",
  };
  const resolve = (rules: (typeof conditional)[]) =>
    resolveInboundRouteSummary(inbound, rules, [], [], []);

  assert.equal(resolve([full, conditional]).label, "出口：本机直出（部分流量另走）");
  assert.equal(resolve([full, conditional]).rule?.id, full.id);
  assert.equal(resolve([full, { ...conditional, priority: 200 }]).label, "出口：本机直出");
  assert.equal(resolve([
    full, { ...conditional, match_json: '{"inbound":["other"],"ip_cidr":["192.0.2.0/24"]}' },
  ]).label, "出口：本机直出");
  assert.equal(resolve([{ ...conditional, match_json: '{"inbound":["hy2"],"ip_cidr":["192.0.2.0/24"]}' }]).isDefaultDirect, true);
  assert.equal(resolve([conditional]).label, "出口：本机直出（部分流量另走）");
});

const matchNormalizationInbound = { id: "in", machine_id: "m", tag: "hy2" };
const matchNormalizationRule = {
  machine_id: "m", priority: 1, enabled: true, outbound_tag: "block",
};

for (const [name, match, outboundTag, expectedLabel] of [
  ["empty rule_set array", { rule_set: [] }, "block", "阻断"],
  ["null rule_set", { rule_set: null }, "block", "阻断"],
  ["empty geosite array", { geosite: [] }, "block", "阻断"],
  ["null geosite", { geosite: null }, "block", "阻断"],
  ["empty geoip array", { geoip: [] }, "block", "阻断"],
  ["null geoip", { geoip: null }, "block", "阻断"],
  ["empty rule_set_urls object", { rule_set_urls: {} }, "block", "阻断"],
  ["null rule_set_urls", { rule_set_urls: null }, "block", "阻断"],
  ["unused rule_set_urls entries", { rule_set_urls: { custom: "https://example.com/custom.srs" } }, "block", "阻断"],
  ["action overwritten by reject", { action: "route" }, "block", "阻断"],
  ["action overwritten by route", { action: "reject" }, "direct", "本机直出"],
  ["outbound deleted by reject", { outbound: "direct" }, "block", "阻断"],
  ["outbound overwritten by route", { outbound: "block" }, "direct", "本机直出"],
] as const) {
  test(`resolveInboundRouteSummary treats ${name} like the center`, () => {
    const rule = {
      ...matchNormalizationRule, outbound_tag: outboundTag,
      match_json: JSON.stringify({ inbound: ["hy2"], ...match }),
    };
    const summary = resolveInboundRouteSummary(matchNormalizationInbound, [rule], [], [], []);
    assert.equal(summary.rule, rule);
    assert.equal(summary.label, `出口：${expectedLabel}`);
  });
}

for (const [name, matchJson] of [["blank", "  "], ["JSON null", " null "]] as const) {
  test(`resolveInboundRouteSummary treats a ${name} match as a catch-all`, () => {
    const rule = { ...matchNormalizationRule, match_json: matchJson };
    const summary = resolveInboundRouteSummary(matchNormalizationInbound, [rule], [], [], []);
    assert.equal(summary.label, "出口：阻断");
  });
}

test("resolveInboundRouteSummary only removes valid, compiler-discarded match fields", () => {
  for (const match of [
    { rule_set: ["geosite-openai"], rule_set_urls: {} },
    { geosite: "openai" },
    { geoip: "private" },
    { geoip: ["cn"] },
    { domain_suffix: [] },
    { domain: null },
    { strategy: "" },
    { rule_set: "" },
    { geosite: [" "] },
    { geoip: {} },
    { rule_set_urls: { custom: " " } },
  ]) {
    const rule = { ...matchNormalizationRule, match_json: JSON.stringify({ inbound: ["hy2"], ...match }) };
    const summary = resolveInboundRouteSummary(matchNormalizationInbound, [rule], [], [], []);
    assert.equal(summary.label, "出口：本机直出（部分流量另走）", JSON.stringify(match));
  }
});

test("resolveInboundRouteSummary adds the split notice only for an earlier different outbound", () => {
  const conditional = {
    ...matchNormalizationRule, match_json: '{"domain_suffix":["example.com"]}', outbound_tag: " direct ",
  };
  const full = {
    ...matchNormalizationRule, match_json: '{"inbound":["hy2"]}', outbound_tag: "direct", priority: 100,
  };
  const different = { ...conditional, match_json: '{"ip_cidr":["192.0.2.0/24"]}', outbound_tag: "block", priority: 2 };
  const resolve = (rules: (typeof conditional)[]) =>
    resolveInboundRouteSummary(matchNormalizationInbound, rules, [], [], []).label;

  assert.equal(resolve([conditional, full]), "出口：本机直出");
  assert.equal(resolve([conditional]), "出口：本机直出");
  assert.equal(resolve([conditional, { ...different, enabled: false }, full]), "出口：本机直出");
  assert.equal(resolve([conditional, different, full]), "出口：本机直出（部分流量另走）");
});

test("resolveSuggestedNodeName picks target machine for NAT tunnel outbounds and entry machine otherwise", () => {
  const machines = [
    { id: "m-entry", name: "达拉斯" },
    { id: "m-nat", name: "中国移动" },
  ];
  const tunnels = [
    {
      entry_machine_id: "m-entry",
      target_machine_id: "m-nat",
      entry_local_port: 18443,
      enabled: true,
    },
  ];
  const outbounds = [
    {
      machine_id: "m-entry",
      tag: "中国移动-hy2",
      type: "hysteria2" as const,
      settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18443 }),
      enabled: true,
    },
    {
      machine_id: "m-entry",
      tag: "warp-out",
      type: "wireguard" as const,
      settings_json: JSON.stringify({ server: "162.159.192.1", server_port: 2408 }),
      enabled: true,
    },
  ];

  assert.equal(
    resolveSuggestedNodeName(
      machines[0],
      "hysteria2",
      "中国移动-hy2",
      tunnels,
      outbounds,
      machines,
    ),
    "中国移动-HY2",
  );
  assert.equal(
    resolveSuggestedNodeName(
      machines[0],
      "hysteria2",
      "direct",
      tunnels,
      outbounds,
      machines,
    ),
    "达拉斯-HY2",
  );
  assert.equal(
    resolveSuggestedNodeName(
      machines[0],
      "vless",
      "warp-out",
      tunnels,
      outbounds,
      machines,
    ),
    "达拉斯-VLESS",
  );
  assert.equal(
    resolveSuggestedNodeName(
      machines[0],
      "trojan",
      undefined,
      tunnels,
      outbounds,
      machines,
    ),
    "达拉斯-Trojan",
  );
  assert.equal(
    resolveSuggestedNodeName(null, "hysteria2", "direct", tunnels, outbounds, machines),
    "HY2",
  );
});

test("filterOutboundsByMachine matches owned outbounds and NAT reverse-tunnel outbounds by target_machine_id", () => {
  const tunnels = [
    {
      id: "tun-vless",
      entry_machine_id: "m-entry",
      target_machine_id: "m-nat-1",
      entry_local_port: 18443,
      enabled: true,
    },
    {
      id: "tun-hy2-disabled",
      entry_machine_id: "m-entry",
      target_machine_id: "m-nat-1",
      entry_local_port: 18444,
      enabled: false,
    },
    {
      id: "tun-trojan",
      entry_machine_id: "m-entry-2",
      target_machine_id: "m-nat-1",
      entry_local_port: 18445,
      enabled: true,
    },
    {
      id: "tun-direct-loopback",
      entry_machine_id: "m-entry",
      target_machine_id: "m-nat-1",
      entry_local_port: 18446,
      enabled: true,
    },
    {
      id: "tun-other-nat",
      entry_machine_id: "m-entry",
      target_machine_id: "m-nat-2",
      entry_local_port: 18447,
      enabled: true,
    },
  ];

  const outbounds = [
    {
      id: "out-vless",
      machine_id: "m-entry",
      type: "vless" as const,
      settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18443 }),
      enabled: true,
    },
    {
      id: "out-hy2-disabled",
      machine_id: "m-entry",
      type: "hysteria2" as const,
      settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18444 }),
      enabled: false,
    },
    {
      id: "out-trojan",
      machine_id: "m-entry-2",
      type: "trojan" as const,
      settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18445 }),
      enabled: true,
    },
    {
      id: "out-direct-loopback",
      machine_id: "m-entry",
      type: "direct" as const,
      settings_json: JSON.stringify({
        override_address: "127.0.0.1",
        override_port: 18446,
      }),
      enabled: true,
    },
    {
      id: "out-other-nat",
      machine_id: "m-entry",
      type: "vless" as const,
      settings_json: JSON.stringify({ server: "127.0.0.1", server_port: 18447 }),
      enabled: true,
    },
    {
      id: "out-regular-entry",
      machine_id: "m-entry",
      type: "socks" as const,
      settings_json: JSON.stringify({ server: "198.51.100.10", server_port: 1080 }),
      enabled: true,
    },
    {
      id: "out-regular-entry-2",
      machine_id: "m-entry-2",
      type: "wireguard" as const,
      settings_json: JSON.stringify({ server: "162.159.192.1", server_port: 2408 }),
      enabled: true,
    },
  ];

  // "all" / "" returns all outbounds
  assert.deepEqual(
    filterOutboundsByMachine(outbounds, tunnels, "all").map((o) => o.id),
    outbounds.map((o) => o.id),
  );
  assert.deepEqual(
    filterOutboundsByMachine(outbounds, tunnels, "").map((o) => o.id),
    outbounds.map((o) => o.id),
  );
  assert.deepEqual(
    filterOutboundsByMachine(outbounds, tunnels, "   ").map((o) => o.id),
    outbounds.map((o) => o.id),
  );

  // Filtering by entry_machine_id includes both NAT tunnel outbounds and regular outbounds on that Entry
  assert.deepEqual(
    filterOutboundsByMachine(outbounds, tunnels, "m-entry").map((o) => o.id),
    [
      "out-vless",
      "out-hy2-disabled",
      "out-direct-loopback",
      "out-other-nat",
      "out-regular-entry",
    ],
  );

  // Filtering by target_machine_id includes all NAT tunnel outbounds targeting nat-1 (including disabled + direct loopback)
  assert.deepEqual(
    filterOutboundsByMachine(outbounds, tunnels, "m-nat-1").map((o) => o.id),
    ["out-vless", "out-hy2-disabled", "out-trojan", "out-direct-loopback"],
  );

  // Filtering by an unbound NAT machine returns []
  assert.deepEqual(
    filterOutboundsByMachine(outbounds, tunnels, "m-nat-unbound"),
    [],
  );
});

test("parsePortHoppingRanges accepts Go decimal ports with signs, leading zeros, whitespace, and either range separator", () => {
  assert.deepEqual(parsePortHoppingRanges("\t+00001 , +8443\u0085-\u0085+8445, 29443 : +29444, +65535\n"), [
    { start: 1, end: 1 },
    { start: 8443, end: 8445 },
    { start: 29443, end: 29444 },
    { start: 65535, end: 65535 },
  ]);
  assert.deepEqual(parsePortHoppingRanges("+0,+65536,+1e4,0x20,-8443,++22,+5:+4,4:-5"), []);
});

test("HY2 inbound, QUIC, and WireGuard defaults skip plus-prefixed hopping ports", () => {
  const entryInbounds = [{
    machine_id: "m-entry",
    protocol: "hysteria2",
    listen_port: 9443,
    enabled: true,
    settings_json: JSON.stringify({ port_hopping: "+8443,+29443-+29445,+51820:+51821" }),
  }];
  const params = {
    entryMachine: { id: "m-entry", name: "entry", public_ip: "203.0.113.10" },
    entryInbounds,
  };
  assert.equal(suggestFreeInboundPort("m-entry", "hysteria2", entryInbounds), 8444);
  assert.equal(buildReverseTunnelDefaults(params).entry_listen_endpoint, "quic://203.0.113.10:29446");
  assert.equal(buildReverseTunnelDefaults({ ...params, transport: "wireguard" }).entry_listen_endpoint, "203.0.113.10:51822");
});

test("parsePortHoppingRanges and buildReverseTunnelDefaults avoid HY2 port_hopping ranges for QUIC and WireGuard", () => {
  assert.deepEqual(parsePortHoppingRanges("20000-40000, 40001:41000; 8443"), [
    { start: 20000, end: 40000 },
    { start: 40001, end: 41000 },
    { start: 8443, end: 8443 },
  ]);
  assert.deepEqual(parsePortHoppingRanges("1-65535；8080，9090"), [
    { start: 1, end: 65535 },
    { start: 8080, end: 8080 },
    { start: 9090, end: 9090 },
  ]);
  assert.deepEqual(parsePortHoppingRanges("50000-40000, 0-100, 70000, abc"), []);

  const entryInbounds = [
    {
      machine_id: "m-entry",
      tag: "hy2-main",
      protocol: "hysteria2",
      listen_port: 8443,
      settings_json: JSON.stringify({ port_hopping: "20000-40000,40001-41000" }),
      enabled: true,
    },
    {
      machine_id: "m-entry",
      tag: "hy2-disabled",
      protocol: "hysteria2",
      listen_port: 51820,
      settings_json: JSON.stringify({ port_hopping: "51820-51825" }),
      enabled: false,
    },
    {
      machine_id: "m-entry",
      tag: "vless-in",
      protocol: "vless",
      listen_port: 18443,
      settings_json: "{}",
      enabled: true,
    },
  ];

  const ranges = listMachineHysteria2UDPRanges("m-entry", entryInbounds);
  assert.equal(ranges.length, 3);
  assert.equal(findTunnelPortHoppingConflict(29443, "m-entry", entryInbounds)?.inboundTag, "hy2-main");
  assert.equal(findTunnelPortHoppingConflict(51820, "m-entry", entryInbounds), null);

  const quicDefaults = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "dallas", public_ip: "45.58.52.188" },
    targetMachine: { id: "m-nat", name: "cmcc" },
    targetInbound: { id: "inb-1", listen_port: 10443, tag: "vless-local" },
    transport: "quic_mux",
    entryInbounds,
  });
  assert.equal(quicDefaults.entry_listen_endpoint, "quic://45.58.52.188:41001");
  assert.equal(quicDefaults.entry_local_port, 18444);
  assert.equal(validateReverseTunnelDraft(quicDefaults, { entryInbounds }), null);

  const conflictErr = validateReverseTunnelDraft(
    {
      ...quicDefaults,
      entry_listen_endpoint: "quic://45.58.52.188:29443",
    },
    { entryInbounds },
  );
  assert.ok(conflictErr?.includes("hy2-main"));
  assert.ok(conflictErr?.includes("29443"));

  // WireGuard also avoids HY2 port_hopping ranges and rejects collisions
  const wgInbounds = [
    {
      machine_id: "m-entry",
      tag: "hy2-wg-block",
      protocol: "hysteria2",
      listen_port: 8443,
      settings_json: JSON.stringify({ mport: "51820-51830" }),
      enabled: true,
    },
  ];
  const wgDefaults = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "dallas", public_ip: "45.58.52.188" },
    targetMachine: { id: "m-nat", name: "cmcc" },
    targetInbound: { id: "inb-1", listen_port: 10443, tag: "vless-local" },
    transport: "wireguard",
    entryInbounds: wgInbounds,
  });
  assert.equal(wgDefaults.entry_listen_endpoint, "45.58.52.188:51831");
  assert.equal(validateReverseTunnelDraft(wgDefaults, { entryInbounds: wgInbounds }), null);
  assert.ok(
    validateReverseTunnelDraft(
      { ...wgDefaults, entry_listen_endpoint: "45.58.52.188:51825" },
      { entryInbounds: wgInbounds },
    )?.includes("hy2-wg-block"),
  );
});

test("pickMatchingCertificateForTunnelEntry matches exact first, then RFC 6125 single-level wildcard preserving concrete subdomain", () => {
  const wildcardCert = makeTestCert("cert-wild", ["*.mozheyu.top"]);
  const exactCert = makeTestCert("cert-exact", ["dls.mozheyu.top"]);
  const expiredCert: CertificateView = {
    ...makeTestCert("cert-expired", ["dls.mozheyu.top"]),
    status: "expired",
    days_remaining: 0,
    not_after: "2026-01-01T00:00:00Z",
  };
  const nginxSites: Pick<
    NginxConfig,
    "id" | "machine_id" | "kind" | "domains" | "listen_ports" | "enabled"
  >[] = [
    {
      id: "ngx-1",
      machine_id: "m-entry",
      kind: "http_site",
      domains: ["dls.mozheyu.top"],
      listen_ports: [443],
      enabled: true,
    },
  ];

  // 1. Exact cert beats wildcard cert even when wildcard appears first
  assert.deepEqual(
    pickMatchingCertificateForTunnelEntry({
      entryMachine: { id: "m-entry", public_ip: "45.58.52.188" },
      entryNginxSites: nginxSites,
      certificates: [expiredCert, wildcardCert, exactCert],
    }),
    { certificateId: "cert-exact", matchedDomain: "dls.mozheyu.top" },
  );

  // 2. Wildcard cert auto-binds for concrete subdomain without stripping *.mozheyu.top to apex
  const quicWithWildcard = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "dallas", public_ip: "45.58.52.188" },
    targetMachine: { id: "m-nat", name: "cmcc" },
    transport: "quic_mux",
    entryNginxSites: nginxSites,
    certificates: [wildcardCert],
  });
  assert.equal(quicWithWildcard.certificate_id, "cert-wild");
  assert.equal(quicWithWildcard.entry_listen_endpoint, "quic://dls.mozheyu.top:29443");

  // 3. Wildcard *.mozheyu.top rejects bare apex mozheyu.top and multi-level a.b.mozheyu.top
  assert.equal(
    pickMatchingCertificateForTunnelEntry({
      entryMachine: { id: "m-entry", public_ip: "45.58.52.188" },
      certificates: [wildcardCert],
      endpointHost: "mozheyu.top",
    }),
    null,
  );
  assert.equal(
    pickMatchingCertificateForTunnelEntry({
      entryMachine: { id: "m-entry", public_ip: "45.58.52.188" },
      certificates: [wildcardCert],
      endpointHost: "a.b.mozheyu.top",
    }),
    null,
  );

  // 4. Bare IP without Nginx domain returns null (falls back to self-signed)
  assert.equal(
    pickMatchingCertificateForTunnelEntry({
      entryMachine: { id: "m-entry", public_ip: "45.58.52.188" },
      certificates: [wildcardCert, exactCert],
    }),
    null,
  );

  // 5. Rejects certs with days_remaining <= 0 even without not_after, and past not_after even without days_remaining
  const zeroDaysNoNotAfter: CertificateView = {
    ...makeTestCert("cert-zero-days", ["dls.mozheyu.top"]),
    status: "valid",
    days_remaining: 0,
    not_after: undefined,
  };
  const pastNotAfterNoDays: CertificateView = {
    ...makeTestCert("cert-past-date", ["dls.mozheyu.top"]),
    status: "valid",
    days_remaining: undefined as unknown as number,
    not_after: "2020-01-01T00:00:00Z",
  };
  assert.equal(
    pickMatchingCertificateForTunnelEntry({
      entryMachine: { id: "m-entry", public_ip: "45.58.52.188" },
      certificates: [zeroDaysNoNotAfter, pastNotAfterNoDays],
      endpointHost: "dls.mozheyu.top",
    }),
    null,
  );
});

test("suggestFreeInboundPort skips 443 when Nginx stream_sni or :443 http_site is active and avoids Entry tunnel ports", () => {
  // Backwards-compatible 3-arg call still returns 443
  assert.equal(suggestFreeInboundPort("m-entry", "vless", []), 443);

  // edge_443_mode === "nginx_stream_sni" skips 443
  assert.equal(
    suggestFreeInboundPort("m-entry", "vless", [], {
      machine: { edge_443_mode: "nginx_stream_sni" },
    }),
    8443,
  );

  // Enabled :443 http_site skips 443 even if edge_443_mode is singbox_direct; avoids Entry tunnel ports
  assert.equal(
    suggestFreeInboundPort("m-entry", "trojan", [], {
      machine: { edge_443_mode: "singbox_direct" },
      nginxConfigs: [
        {
          machine_id: "m-entry",
          kind: "http_site",
          listen_ports: [80, 443],
          enabled: true,
        },
      ],
      reverseTunnels: [
        {
          entry_machine_id: "m-entry",
          transport: "wss_yamux",
          entry_listen_endpoint: "wss://45.58.52.188:8443/tunnel",
          entry_local_port: 8444,
          enabled: true,
        },
      ],
    }),
    8445,
  );

  // Disabled Nginx :443 site does not block 443
  assert.equal(
    suggestFreeInboundPort("m-entry", "vless", [], {
      machine: { edge_443_mode: "singbox_direct" },
      nginxConfigs: [
        {
          machine_id: "m-entry",
          kind: "http_site",
          listen_ports: [443],
          enabled: false,
        },
      ],
    }),
    443,
  );

  // Standalone wss_yamux without explicit :443 in endpoint or entry_bind_addr implicitly occupies :443
  assert.equal(
    suggestFreeInboundPort("m-entry", "vless", [], {
      machine: { edge_443_mode: "singbox_direct" },
      reverseTunnels: [
        {
          entry_machine_id: "m-entry",
          transport: "wss_yamux",
          entry_listen_endpoint: "wss://edge.example.com/tunnel",
          entry_bind_addr: "",
          entry_local_port: 18443,
          enabled: true,
        },
      ],
    }),
    8443,
  );
});

test("buildReverseTunnelDefaults and validateReverseTunnelDraft enforce HY2-grade quic_mux congestion, bandwidth, and Salamander rules", () => {
  const quicDefaults = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "dallas", public_ip: "45.58.52.188" },
    targetMachine: { id: "m-nat", name: "cmcc" },
    targetInbound: { id: "inb-1", listen_port: 10443, tag: "vless-local" },
    transport: "quic_mux",
  });
  assert.equal(quicDefaults.congestion_control, "bbr");
  assert.equal(quicDefaults.up_mbps, 0);
  assert.equal(quicDefaults.down_mbps, 0);
  assert.equal(quicDefaults.obfs_type, "");
  assert.equal(validateReverseTunnelDraft(quicDefaults), null);

  // Brutal requires at least one positive direction
  assert.ok(
    validateReverseTunnelDraft({
      ...quicDefaults,
      congestion_control: "brutal",
      up_mbps: 0,
      down_mbps: 0,
    })?.includes("Brutal"),
  );
  assert.ok(
    validateReverseTunnelDraft({
      ...quicDefaults,
      congestion_control: "brutal",
      up_mbps: undefined,
      down_mbps: undefined,
    })?.includes("Brutal"),
  );

  // Asymmetric and symmetric Brutal accepted
  assert.equal(
    validateReverseTunnelDraft({
      ...quicDefaults,
      congestion_control: "brutal",
      up_mbps: 50,
      down_mbps: 0,
    }),
    null,
  );
  assert.equal(
    validateReverseTunnelDraft({
      ...quicDefaults,
      congestion_control: "brutal",
      up_mbps: 0,
      down_mbps: 100,
    }),
    null,
  );
  assert.equal(
    validateReverseTunnelDraft({
      ...quicDefaults,
      congestion_control: "brutal",
      up_mbps: 10000,
      down_mbps: 10000,
    }),
    null,
  );

  // Bandwidth boundaries and integer checks
  for (const invalidMbps of [-1, 10001, 50.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.ok(
      validateReverseTunnelDraft({
        ...quicDefaults,
        up_mbps: invalidMbps,
      })?.includes("up_mbps"),
    );
    assert.ok(
      validateReverseTunnelDraft({
        ...quicDefaults,
        down_mbps: invalidMbps,
      })?.includes("down_mbps"),
    );
  }

  // Invalid congestion_control and obfs_type
  assert.ok(
    validateReverseTunnelDraft({
      ...quicDefaults,
      congestion_control: "cubic" as TunnelCongestionControl,
    }),
  );
  assert.ok(
    validateReverseTunnelDraft({
      ...quicDefaults,
      obfs_type: "xor" as TunnelObfsType,
    }),
  );

  // BBR + optional directional limit + Salamander + Reno
  assert.equal(
    validateReverseTunnelDraft({
      ...quicDefaults,
      congestion_control: "bbr",
      up_mbps: 50,
      obfs_type: "salamander",
      obfs_password: "s3cr3t-password",
    }),
    null,
  );
  assert.equal(
    validateReverseTunnelDraft({
      ...quicDefaults,
      congestion_control: "reno",
    }),
    null,
  );

  // Salamander password rules on create vs edit preservation vs clear
  assert.ok(
    validateReverseTunnelDraft({
      ...quicDefaults,
      obfs_type: "salamander",
      obfs_password: "",
    }),
  );
  assert.ok(
    validateReverseTunnelDraft({
      ...quicDefaults,
      obfs_type: "salamander",
      obfs_password: "   ",
    }),
  );
  assert.equal(
    validateReverseTunnelDraft(
      {
        ...quicDefaults,
        obfs_type: "salamander",
      },
      { hasExistingObfsPassword: true },
    ),
    null,
  );
  assert.ok(
    validateReverseTunnelDraft(
      {
        ...quicDefaults,
        obfs_type: "salamander",
        clear_obfs_password: true,
      },
      { hasExistingObfsPassword: true },
    ),
  );
  assert.equal(
    validateReverseTunnelDraft(
      {
        ...quicDefaults,
        obfs_type: "",
        clear_obfs_password: true,
      },
      { hasExistingObfsPassword: false },
    ),
    null,
  );

  // Non-QUIC transports reject QUIC-only congestion/bandwidth/obfs fields
  const wssDefaults = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "dallas", public_ip: "45.58.52.188" },
    targetMachine: { id: "m-nat", name: "cmcc" },
    targetInbound: { id: "inb-1", listen_port: 10443, tag: "vless-local" },
    transport: "wss_yamux",
  });
  const wgDefaults = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "dallas", public_ip: "45.58.52.188" },
    targetMachine: { id: "m-nat", name: "cmcc" },
    targetInbound: { id: "inb-1", listen_port: 10443, tag: "vless-local" },
    transport: "wireguard",
  });
  for (const nonQuicBase of [wssDefaults, wgDefaults]) {
    assert.ok(
      validateReverseTunnelDraft({
        ...nonQuicBase,
        congestion_control: "brutal",
        up_mbps: 100,
      }),
    );
    assert.ok(
      validateReverseTunnelDraft({
        ...nonQuicBase,
        up_mbps: 10,
      }),
    );
    assert.ok(
      validateReverseTunnelDraft({
        ...nonQuicBase,
        down_mbps: 10,
      }),
    );
    assert.ok(
      validateReverseTunnelDraft({
        ...nonQuicBase,
        obfs_type: "salamander",
        obfs_password: "secret",
      }),
    );
    assert.ok(
      validateReverseTunnelDraft({
        ...nonQuicBase,
        obfs_password: "secret",
      }),
    );
  }
});

test("formatTunnelCongestionLabel formats BBR, Brutal, Reno, and fallback labels", () => {
  assert.equal(formatTunnelCongestionLabel(), "BBR 自动控速");
  assert.equal(formatTunnelCongestionLabel("bbr"), "BBR 自动控速");
  assert.equal(formatTunnelCongestionLabel("bbr", 50, 0), "BBR + Brutal (50/0 Mbps)");
  assert.equal(formatTunnelCongestionLabel("brutal", 50, 100), "Brutal (50/100 Mbps)");
  assert.equal(formatTunnelCongestionLabel("brutal", 0, 0), "Brutal 固定速率");
  assert.equal(formatTunnelCongestionLabel("reno"), "Reno 兼容");
  assert.equal(formatTunnelCongestionLabel("custom-cc"), "custom-cc");
  assert.equal(formatTunnelCongestionLabel("   "), "BBR 自动控速");
});

test("QUIC bandwidth guidance explains both inactive directions in Reno mode", () => {
  assert.match(getTunnelBandwidthDescription("reno"), /上传和下载的带宽设置均不生效/);
  assert.match(getTunnelBandwidthDescription("bbr"), /留空或填 0/);
  assert.equal(getTunnelBandwidthDescription("brutal"), "Brutal 至少要填一个方向的带宽；没填的方向用 BBR。");
});
