import test from "node:test";
import assert from "node:assert/strict";
import {
  buildDNSSettingsJSON,
  buildOpsWebSocketUrl,
  buildReverseSSHProxyCommand,
  buildReverseTunnelDefaults,
  buildWizardRequestPayload,
  createDefaultWizardDraft,
  listEntryNginxHttpsDomains,
  normalizeReverseTunnelSubmitBindAddr,
  parseDNSSettings,
  resolveInboundDefaultsForMachine,
  resolveMachineCreateDefaults,
  validateReverseTunnelDraft,
  validateWildcardSNI,
  validateWizardDomainAgainstCert,
  validateWizardStep,
} from "../phase2-helpers.ts";
import type { CertificateView, NginxConfig } from "../../types/api.ts";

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

test("buildReverseTunnelDefaults defaults to wss_yamux, supports Nginx 443 hidden path, and supports quic_mux", () => {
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

  const defaultWss = buildReverseTunnelDefaults({
    entryMachine: { id: "m-entry", name: "dallas", public_ip: "45.58.52.188" },
    targetMachine: { id: "m-nat", name: "cmcc" },
    targetInbound: { id: "inb-hy2", listen_port: 18443, tag: "hy2-local" },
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
  assert.equal(defaultWss.transport, "wss_yamux");
  assert.match(
    defaultWss.entry_listen_endpoint,
    /^wss:\/\/dls\.mozheyu\.top\/el-tun-[0-9a-f]{16}$/,
  );
  assert.equal(defaultWss.entry_bind_addr, "127.0.0.1:28444");
  assert.equal(defaultWss.tls_fingerprint, "chrome");
  assert.equal(defaultWss.protocols, "auto");
  assert.equal(defaultWss.entry_local_port, 18444);
  assert.equal(validateReverseTunnelDraft(defaultWss), null);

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

test("normalizeReverseTunnelSubmitBindAddr clears bind addr unless wss_yamux with behindNginx443", () => {
  assert.equal(
    normalizeReverseTunnelSubmitBindAddr("wss_yamux", true, " 127.0.0.1:28443 "),
    "127.0.0.1:28443",
  );
  assert.equal(
    normalizeReverseTunnelSubmitBindAddr("wss_yamux", false, "127.0.0.1:28443"),
    "",
  );
  assert.equal(
    normalizeReverseTunnelSubmitBindAddr("quic_mux", true, "127.0.0.1:28443"),
    "",
  );
  assert.equal(
    normalizeReverseTunnelSubmitBindAddr("wireguard", true, "127.0.0.1:28443"),
    "",
  );
});
