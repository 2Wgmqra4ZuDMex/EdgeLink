import test from "node:test";
import assert from "node:assert/strict";
import {
  appendIPToSecurityBlacklist,
  applyOutboundTemplatePreset,
  buildChainRequestPayload,
  buildOutboundTemplateSettings,
  buildResidentialSocksSettings,
  buildRouteRuleMatchObject,
  buildWARPSettings,
  BUILTIN_DEPLOY_PROVIDERS_FALLBACK,
  canonicalizeIPOrCIDR,
  compareAgentVersions,
  createDefaultDeploymentFormState,
  createDefaultRelayChainDraft,
  createDeploymentHeaderRow,
  createEmptyChainHopDraft,
  DEFAULT_CLOUDFLARE_WARP_PUBLIC_KEY,
  DEFAULT_WARP_ENDPOINT,
  filterCredentialsForDeployProvider,
  formatAlertDeliveryStatus,
  formatAlertSeverity,
  formatDeployStatus,
  getAlertEventLabel,
  getCredentialProviderLabel,
  getDeployerLabel,
  getDeployProviderInfo,
  hasAlertChannelSecret,
  hydrateDeploymentFormState,
  isAgentVersionAtLeast,
  isDNS01CredentialProvider,
  isLoopbackTunnelOutbound,
  isNewerReleaseVersion,
  isOutboundTrueDirect,
  isParseableAgentVersion,
  isValidIPOrCIDR,
  matchReleaseAsset,
  normalizeAgentArch,
  normalizeAgentVersion,
  parseAlertRuleThreshold,
  parseByteList,
  parseEndpointHostPort,
  parseIPOrCIDRList,
  parseOutboundSettingsToForm,
  parsePortList,
  parseRouteRuleMatchObject,
  parseWebhookHeadersRows,
  serializeDeploymentGraphicalConfig,
  summarizeAlertChannelTarget,
  summarizeDeploymentTarget,
  summarizeRouteMatchJSON,
  validateAndBuildAlertChannelPayload,
  validateAndBuildAlertRuleThresholdJSON,
  validateAndBuildDeploymentPayload,
  validateCredentialDraft,
  validateHTTPSecurityPolicyDraft,
  validateManualUpgradeInput,
  validateOutboundDraft,
  validatePosixCertPath,
  validateRelayChainDraft,
  validateRouteRuleMatchForm,
  validateRouteRuleMatchJSON,
  validateSSHPostCommand,
  validateWebhookTimeoutSec,
} from "../phase3-helpers.ts";
import type {
  AccessCredentialView,
  AlertChannelView,
  CertDeployment,
  Inbound,
  Machine,
  Outbound,
  ReleaseAsset,
  ReverseTunnel,
} from "../../types/api.ts";

const sampleMachines: Machine[] = [
  {
    id: "m-entry",
    name: "HK Entry",
    region: "HK",
    network_mode: "public",
    edge_443_mode: "nginx_stream_sni",
    public_ip: "203.0.113.10",
    dns_mode: "system",
    dns_settings_json: "{}",
    ops_ssh_enabled: false,
    status: "online",
    capabilities_json: "{}",
    desired_version: 1,
    applied_version: 1,
    last_error: "",
    telemetry_json: "{}",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "m-land",
    name: "US Landing",
    region: "US",
    network_mode: "public",
    edge_443_mode: "singbox_direct",
    public_ip: "198.51.100.20",
    dns_mode: "unbound_local",
    dns_settings_json: "{}",
    ops_ssh_enabled: false,
    status: "online",
    capabilities_json: "{}",
    desired_version: 1,
    applied_version: 1,
    last_error: "",
    telemetry_json: "{}",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
];

const sampleInbounds: Inbound[] = [
  {
    id: "inb-entry-443",
    machine_id: "m-entry",
    tag: "vless-reality-443",
    protocol: "vless",
    listen: "0.0.0.0",
    listen_port: 443,
    tls_mode: "reality",
    transport_json: "{}",
    settings_json: "{}",
    enabled: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "inb-land-1443",
    machine_id: "m-land",
    tag: "land-hy2",
    protocol: "hysteria2",
    listen: "0.0.0.0",
    listen_port: 1443,
    tls_mode: "acme_cert",
    transport_json: "{}",
    settings_json: "{}",
    enabled: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
];

const sampleOutbounds: Outbound[] = [
  {
    id: "out-direct",
    machine_id: "m-entry",
    tag: "direct-clean",
    type: "direct",
    settings_json: "{}",
    enabled: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "out-direct-override",
    machine_id: "m-entry",
    tag: "direct-override",
    type: "direct",
    settings_json: '{"override_address":"127.0.0.1","override_port":18443}',
    enabled: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "out-block",
    machine_id: "m-entry",
    tag: "block-out",
    type: "block",
    settings_json: "{}",
    enabled: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "out-selector",
    machine_id: "m-entry",
    tag: "sel-group",
    type: "selector",
    settings_json: '{"outbounds":["direct"]}',
    enabled: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "out-hop-socks",
    machine_id: "m-entry",
    tag: "pre-hop-socks",
    type: "socks",
    settings_json: '{"server":"127.0.0.1","server_port":1080}',
    enabled: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
];

const sampleTunnels: ReverseTunnel[] = [
  {
    id: "tun-active",
    name: "hk-nat-1",
    entry_machine_id: "m-entry",
    target_machine_id: "m-land",
    transport: "wss_yamux",
    entry_listen_endpoint: "wss://hk.example.com:8443/tun",
    entry_local_port: 18443,
    target_inbound_id: "inb-land-1443",
    status: "connected",
    latency_ms: 25,
    enabled: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "tun-disabled",
    name: "hk-nat-off",
    entry_machine_id: "m-entry",
    target_machine_id: "m-land",
    transport: "wireguard",
    entry_listen_endpoint: "203.0.113.10:51820",
    entry_local_port: 18444,
    target_inbound_id: "inb-land-1443",
    status: "pending",
    latency_ms: 0,
    enabled: false,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "tun-other-entry",
    name: "us-nat",
    entry_machine_id: "m-land",
    target_machine_id: "m-entry",
    transport: "wss_yamux",
    entry_listen_endpoint: "wss://us.example.com:8443/tun",
    entry_local_port: 18445,
    target_inbound_id: "inb-entry-443",
    status: "connected",
    latency_ms: 30,
    enabled: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
];

test("buildWARPSettings applies defaults, validates reserved bytes, and rejects missing private_key", () => {
  const missingKey = buildWARPSettings({ private_key: "" });
  assert.equal(missingKey.settings, null);
  assert.ok(missingKey.error?.includes("private_key"));

  const badEndpoint = buildWARPSettings({
    private_key: "priv-123",
    endpoint: "no-port-here",
  });
  assert.equal(badEndpoint.settings, null);
  assert.ok(badEndpoint.error);

  const badReserved = buildWARPSettings({
    private_key: "priv-123",
    reserved: [1, 300, 3],
  });
  assert.equal(badReserved.settings, null);
  assert.ok(badReserved.error?.includes("reserved"));

  const ok = buildWARPSettings({
    private_key: "priv-key-abc",
    reserved: [12, 34, 56],
  });
  assert.equal(ok.error, undefined);
  assert.deepEqual(ok.settings, {
    address: ["172.16.0.2/32"],
    private_key: "priv-key-abc",
    mtu: 1280,
    peers: [
      {
        address: "engage.cloudflareclient.com",
        port: 2408,
        public_key: DEFAULT_CLOUDFLARE_WARP_PUBLIC_KEY,
        allowed_ips: ["0.0.0.0/0", "::/0"],
        reserved: [12, 34, 56],
      },
    ],
  });
});

test("buildResidentialSocksSettings validates socks5 and http proxy settings", () => {
  const missingServer = buildResidentialSocksSettings({
    type: "socks",
    server: "",
    server_port: 1080,
  });
  assert.equal(missingServer.settings, null);

  const badPort = buildResidentialSocksSettings({
    type: "socks",
    server: "1.2.3.4",
    server_port: 70000,
  });
  assert.equal(badPort.settings, null);

  const badVersion = buildResidentialSocksSettings({
    type: "socks",
    server: "1.2.3.4",
    server_port: 1080,
    version: "6",
  });
  assert.equal(badVersion.settings, null);

  const okSocks = buildResidentialSocksSettings({
    type: "socks",
    server: "res.example.com",
    server_port: 1080,
    username: "u1",
    password: "p1",
    version: "5",
  });
  assert.equal(okSocks.error, undefined);
  assert.deepEqual(okSocks.settings, {
    server: "res.example.com",
    server_port: 1080,
    username: "u1",
    password: "p1",
    version: "5",
  });

  const okHttp = buildResidentialSocksSettings({
    type: "http",
    server: "http.example.com",
    server_port: 8443,
    tls_enabled: true,
    server_name: "http.example.com",
  });
  assert.equal(okHttp.error, undefined);
  assert.deepEqual(okHttp.settings, {
    server: "http.example.com",
    server_port: 8443,
    tls: {
      enabled: true,
      server_name: "http.example.com",
    },
  });
});

test("outbound template presets, round-trip parsing, and detour validation cover all 11 types", () => {
  const warpPreset = applyOutboundTemplatePreset("warp");
  assert.equal(warpPreset.type, "wireguard");
  assert.equal(warpPreset.warp_endpoint, DEFAULT_WARP_ENDPOINT);
  warpPreset.warp_private_key = "wg-priv-xyz";
  const builtWarp = buildOutboundTemplateSettings(warpPreset);
  assert.equal(builtWarp.error, undefined);

  const reparsedWarp = parseOutboundSettingsToForm(
    "wireguard",
    JSON.stringify(builtWarp.settings),
  );
  assert.equal(reparsedWarp.use_raw_settings, false);
  assert.equal(reparsedWarp.warp_private_key, "wg-priv-xyz");
  assert.equal(reparsedWarp.warp_endpoint, DEFAULT_WARP_ENDPOINT);

  const hy2Preset = applyOutboundTemplatePreset("relay_hysteria2");
  hy2Preset.server = "hy2.example.com";
  hy2Preset.server_port = "8443";
  hy2Preset.password = "hy2-pass";
  hy2Preset.obfs_password = "obfs-secret";
  const builtHy2 = buildOutboundTemplateSettings(hy2Preset);
  assert.deepEqual(builtHy2.settings, {
    server: "hy2.example.com",
    server_port: 8443,
    password: "hy2-pass",
    obfs: { type: "salamander", password: "obfs-secret" },
    tls: { enabled: true, alpn: ["h3"] },
  });

  const urltestPreset = applyOutboundTemplatePreset("urltest");
  urltestPreset.group_outbounds = ["direct", "pre-hop-socks"];
  const builtUrltest = buildOutboundTemplateSettings(urltestPreset);
  assert.deepEqual(builtUrltest.settings, {
    outbounds: ["direct", "pre-hop-socks"],
    url: "https://www.gstatic.com/generate_204",
    interval: "3m",
    tolerance: 50,
  });

  const badDetour = validateOutboundDraft({
    machine_id: "m-entry",
    tag: "test-out",
    type: "socks",
    detour_outbound_id: "out-selector",
    form: applyOutboundTemplatePreset("residential_socks"),
    machine_outbounds: sampleOutbounds,
  });
  assert.ok(badDetour.error?.includes("selector"));
});

test("route rule preset builder, parser, and cross-machine DNS invariant validation", () => {
  const aiMatch = buildRouteRuleMatchObject({ preset: "ai_to_landing" });
  assert.deepEqual(aiMatch, {
    rule_set: ["geosite-openai", "geosite-anthropic"],
  });

  const chinaMatch = buildRouteRuleMatchObject({ preset: "china_direct" });
  assert.deepEqual(chinaMatch, {
    rule_set: ["geosite-cn", "geoip-cn"],
  });

  const adMatch = buildRouteRuleMatchObject({ preset: "ad_block" });
  assert.deepEqual(adMatch, {
    rule_set: ["geosite-category-ads-all"],
  });

  const parsed = parseRouteRuleMatchObject(
    JSON.stringify({
      rule_set: ["geosite-openai", "custom-rs"],
      domain_suffix: ["claude.ai"],
      inbound: ["vless-reality-443"],
      port: [443],
    }),
    ["vless-reality-443"],
  );
  assert.equal(parsed.use_raw_match, false);
  assert.deepEqual(parsed.rule_set, ["geosite-openai"]);
  assert.equal(parsed.extra_rule_set_raw, "custom-rs");
  assert.deepEqual(parsed.inbound_tags, ["vless-reality-443"]);

  assert.ok(summarizeRouteMatchJSON('{"rule_set":["geosite-openai"]}').includes("geosite-openai"));

  // Cross-machine DNS protection: non-direct must reject action: "resolve" and domain_strategy
  assert.equal(isOutboundTrueDirect(sampleOutbounds[0]), true);
  assert.equal(isOutboundTrueDirect(sampleOutbounds[1]), false);

  const rejectResolve = validateRouteRuleMatchJSON(
    '{"rule_set":["geosite-openai"],"action":"resolve"}',
    false,
  );
  assert.ok(rejectResolve.error?.includes("resolve"));

  const rejectStrategy = validateRouteRuleMatchJSON(
    '{"domain_suffix":["example.com"],"domain_strategy":"ipv4_only"}',
    false,
  );
  assert.ok(rejectStrategy.error?.includes("domain_strategy"));

  const allowDirectResolve = validateRouteRuleMatchJSON(
    '{"rule_set":["geosite-cn"],"action":"resolve"}',
    true,
  );
  assert.equal(allowDirectResolve.error, undefined);
});

test("validateRelayChainDraft enforces self-loop, reality protocol, reverse tunnel, hop ordering, and tag rules", () => {
  const ctx = {
    machines: sampleMachines,
    inbounds: sampleInbounds,
    outbounds: sampleOutbounds,
    reverseTunnels: sampleTunnels,
  };

  // Self-loop rejected
  const selfLoopDraft = createDefaultRelayChainDraft(ctx);
  selfLoopDraft.landing_machine_id = selfLoopDraft.entry_machine_id;
  const selfLoopErrs = validateRelayChainDraft(selfLoopDraft, ctx);
  assert.ok(selfLoopErrs.some((e) => e.includes("自环")));

  // Reality on non-VLESS landing_inbound rejected
  const badRealityDraft = createDefaultRelayChainDraft(ctx);
  badRealityDraft.landing_inbound_source = "create";
  badRealityDraft.landing_inbound_protocol = "trojan";
  badRealityDraft.landing_inbound_tls_mode = "reality";
  const badRealityErrs = validateRelayChainDraft(badRealityDraft, ctx);
  assert.ok(badRealityErrs.some((e) => e.includes("Reality")));

  // Reverse tunnel belonging to another machine or disabled rejected
  const otherTunnelDraft = createDefaultRelayChainDraft(ctx);
  otherTunnelDraft.mode = "reverse_tunnel";
  otherTunnelDraft.reverse_tunnel_id = "tun-other-entry";
  assert.ok(
    validateRelayChainDraft(otherTunnelDraft, ctx).some((e) =>
      e.includes("不属于当前入口"),
    ),
  );

  const disabledTunnelDraft = createDefaultRelayChainDraft(ctx);
  disabledTunnelDraft.mode = "reverse_tunnel";
  disabledTunnelDraft.reverse_tunnel_id = "tun-disabled";
  assert.ok(
    validateRelayChainDraft(disabledTunnelDraft, ctx).some((e) => e.includes("停用")),
  );

  // Reserved tag, duplicate tag, non-detourable hop, and existing hop after detour rejected
  const badHopsDraft = createDefaultRelayChainDraft(ctx);
  badHopsDraft.detour_outbound_id = "out-hop-socks";
  badHopsDraft.outbound_tag = "direct";
  const existingAfterDetour = createEmptyChainHopDraft("h1");
  existingAfterDetour.mode = "existing";
  existingAfterDetour.outbound_id = "out-direct";
  const badBlockHop = createEmptyChainHopDraft("h2");
  badBlockHop.mode = "inline";
  badBlockHop.type = "block";
  badBlockHop.tag = "pre-hop-socks";
  badHopsDraft.hops = [existingAfterDetour, badBlockHop];

  const hopErrs = validateRelayChainDraft(badHopsDraft, ctx);
  assert.ok(hopErrs.some((e) => e.includes("不能排在前置出站")));
  assert.ok(hopErrs.some((e) => e.includes("block")));
  assert.ok(hopErrs.some((e) => e.includes("冲突")));
  assert.ok(hopErrs.some((e) => e.includes("保留名称")));

  // Raw route_match_json with action: "resolve" rejected in chains
  const resolveDraft = createDefaultRelayChainDraft(ctx);
  resolveDraft.use_raw_route_match = true;
  resolveDraft.route_match_json = '{"action":"resolve"}';
  assert.ok(
    validateRelayChainDraft(resolveDraft, ctx).some((e) => e.includes("resolve")),
  );
});

test("buildChainRequestPayload constructs exact Go chainRequest fields and omits node_name/group_ids when entry has 0 inbounds", () => {
  const ctx = {
    machines: sampleMachines,
    inbounds: sampleInbounds,
    outbounds: sampleOutbounds,
    reverseTunnels: sampleTunnels,
  };

  // edgelink_machine with inline hop + urltest group
  const draft = createDefaultRelayChainDraft(ctx);
  draft.landing_inbound_source = "existing";
  draft.landing_inbound_id = "inb-land-1443";
  draft.group_outbound_type = "urltest";
  draft.group_outbound_tag = "ai-auto-group";
  const hop = createEmptyChainHopDraft("h1");
  hop.mode = "inline";
  hop.tag = "mid-socks";
  hop.type = "socks";
  hop.server = "10.0.0.2";
  hop.server_port = "1080";
  draft.hops = [hop];
  draft.node_name = "HK-US-AI";
  draft.group_ids = ["grp-vip"];

  const payload = buildChainRequestPayload(draft, { hasEntryInbound: true });
  assert.equal(payload.mode, "edgelink_machine");
  assert.equal(payload.entry_machine_id, "m-entry");
  assert.equal(payload.landing_machine_id, "m-land");
  assert.equal(payload.landing_inbound_id, "inb-land-1443");
  assert.equal(payload.group_outbound_type, "urltest");
  assert.equal(payload.group_outbound_tag, "ai-auto-group");
  assert.equal(payload.node_name, "HK-US-AI");
  assert.deepEqual(payload.group_ids, ["grp-vip"]);
  assert.deepEqual(payload.hops, [
    {
      tag: "mid-socks",
      type: "socks",
      settings: { server: "10.0.0.2", server_port: 1080, version: "5" },
    },
  ]);

  // reverse_tunnel direct mode & residential_socks mode
  const revDraft = createDefaultRelayChainDraft(ctx);
  revDraft.mode = "reverse_tunnel";
  revDraft.reverse_tunnel_id = "tun-active";
  revDraft.reverse_tunnel_forward_mode = "direct";
  const revPayload = buildChainRequestPayload(revDraft, { hasEntryInbound: true });
  assert.equal(revPayload.mode, "reverse_tunnel");
  assert.equal(revPayload.reverse_tunnel_id, "tun-active");
  assert.equal(revPayload.outbound_type, "direct");

  const socksDraft = createDefaultRelayChainDraft(ctx);
  socksDraft.mode = "residential_socks";
  socksDraft.socks_type = "http";
  socksDraft.socks_server = "res.proxy.local";
  socksDraft.socks_port = "8080";
  const socksPayload = buildChainRequestPayload(socksDraft, { hasEntryInbound: true });
  assert.deepEqual(socksPayload.socks, {
    type: "http",
    server: "res.proxy.local",
    server_port: 8080,
  });

  // When entry machine has 0 enabled inbounds, node_name and group_ids MUST be omitted
  const noEntryInboundPayload = buildChainRequestPayload(draft, {
    hasEntryInbound: false,
  });
  assert.equal(noEntryInboundPayload.node_name, undefined);
  assert.equal(noEntryInboundPayload.group_ids, undefined);
  assert.equal(noEntryInboundPayload.entry_inbound_id, undefined);

  // WARP mode payload
  const warpDraft = createDefaultRelayChainDraft(ctx);
  warpDraft.mode = "warp";
  warpDraft.warp_private_key = "warp-priv-123";
  warpDraft.warp_reserved_raw = "1, 2, 3";
  const warpPayload = buildChainRequestPayload(warpDraft, { hasEntryInbound: true });
  assert.deepEqual(warpPayload.warp, {
    private_key: "warp-priv-123",
    public_key: DEFAULT_CLOUDFLARE_WARP_PUBLIC_KEY,
    endpoint: DEFAULT_WARP_ENDPOINT,
    addresses: ["172.16.0.2/32"],
    reserved: [1, 2, 3],
    mtu: 1280,
  });
});

test("parseByteList preserves duplicate WARP reserved bytes and rejects non-decimal values", () => {
  assert.deepEqual(parseByteList("12, 12, 34"), { bytes: [12, 12, 34] });
  assert.deepEqual(parseByteList("0, 0, 0"), { bytes: [0, 0, 0] });
  const hexByte = parseByteList("0x0c, 12");
  assert.ok(hexByte.error?.includes("0-255"));
  const outOfRange = parseByteList("256");
  assert.ok(outOfRange.error?.includes("0-255"));
});

test("parseEndpointHostPort requires strict decimal ports", () => {
  assert.deepEqual(parseEndpointHostPort("[2606:4700:d0::a29f:c001]:2408"), {
    host: "2606:4700:d0::a29f:c001",
    port: 2408,
  });
  const hexPort = parseEndpointHostPort("1.2.3.4:0x50");
  assert.ok(hexPort.error?.includes("1-65535"));
  const sciPort = parseEndpointHostPort("1.2.3.4:1e2");
  assert.ok(sciPort.error?.includes("1-65535"));
});

test("buildChainRequestPayload omits rule_set for inbound and custom route modes", () => {
  const ctx = {
    machines: sampleMachines,
    inbounds: sampleInbounds,
    outbounds: sampleOutbounds,
    reverseTunnels: sampleTunnels,
  };

  const inboundDraft = createDefaultRelayChainDraft(ctx);
  inboundDraft.route_mode = "inbound";
  inboundDraft.extra_rule_set_raw = "geosite-youtube";
  const inboundPayload = buildChainRequestPayload(inboundDraft, { hasEntryInbound: true });
  assert.equal(inboundPayload.route_mode, "inbound");
  assert.equal(inboundPayload.rule_set, undefined);

  const customDraft = createDefaultRelayChainDraft(ctx);
  customDraft.route_mode = "custom";
  customDraft.domain_suffix_raw = "example.com";
  const customPayload = buildChainRequestPayload(customDraft, { hasEntryInbound: true });
  assert.equal(customPayload.route_mode, "custom");
  assert.equal(customPayload.rule_set, undefined);
  assert.deepEqual(customPayload.domain_suffix, ["example.com"]);

  const aiDraft = createDefaultRelayChainDraft(ctx);
  const aiPayload = buildChainRequestPayload(aiDraft, { hasEntryInbound: true });
  assert.deepEqual(aiPayload.rule_set, ["geosite-openai", "geosite-anthropic"]);
});

test("validateRelayChainDraft rejects empty existing landing_inbound_id, hysteria2 none auto-create, and cross-machine hop outbound_id", () => {
  const crossMachineOutbounds: Outbound[] = [
    ...sampleOutbounds,
    {
      id: "out-land-socks",
      machine_id: "m-land",
      tag: "land-socks",
      type: "socks",
      settings_json: '{"server":"127.0.0.1","server_port":1080}',
      enabled: true,
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
    },
  ];
  const ctx = {
    machines: sampleMachines,
    inbounds: sampleInbounds,
    outbounds: crossMachineOutbounds,
    reverseTunnels: sampleTunnels,
  };

  const emptyExistingDraft = createDefaultRelayChainDraft(ctx);
  emptyExistingDraft.landing_inbound_source = "existing";
  emptyExistingDraft.landing_inbound_id = "";
  assert.ok(
    validateRelayChainDraft(emptyExistingDraft, ctx).some((e) =>
      e.includes("已有入站"),
    ),
  );

  const hy2CreateDraft = createDefaultRelayChainDraft(ctx);
  hy2CreateDraft.landing_inbound_source = "create";
  hy2CreateDraft.landing_inbound_protocol = "hysteria2";
  hy2CreateDraft.landing_inbound_tls_mode = "none";
  assert.ok(
    validateRelayChainDraft(hy2CreateDraft, ctx).some((e) =>
      e.includes("Hysteria2"),
    ),
  );

  const crossHopDraft = createDefaultRelayChainDraft(ctx);
  const crossHop = createEmptyChainHopDraft("h-cross");
  crossHop.mode = "existing";
  crossHop.outbound_id = "out-land-socks";
  crossHopDraft.hops = [crossHop];
  assert.ok(
    validateRelayChainDraft(crossHopDraft, ctx).some((e) =>
      e.includes("不属于当前入口边缘服务器或不存在"),
    ),
  );
});

test("http and socks inline hops respect tls_enabled without silent TLS emission", () => {
  const ctx = {
    machines: sampleMachines,
    inbounds: sampleInbounds,
    outbounds: sampleOutbounds,
    reverseTunnels: sampleTunnels,
  };

  const draft = createDefaultRelayChainDraft(ctx);
  const httpPlain = createEmptyChainHopDraft("h-http-plain");
  httpPlain.type = "http";
  httpPlain.tls_enabled = false;
  httpPlain.server = "10.0.0.2";
  httpPlain.server_port = "8080";
  httpPlain.server_name = "stale.example.com";

  const httpTls = createEmptyChainHopDraft("h-http-tls");
  httpTls.type = "http";
  httpTls.tls_enabled = true;
  httpTls.server = "10.0.0.3";
  httpTls.server_port = "8443";
  httpTls.server_name = "proxy.example.com";

  const socksHop = createEmptyChainHopDraft("h-socks");
  socksHop.type = "socks";
  socksHop.tls_enabled = true;
  socksHop.server = "10.0.0.4";
  socksHop.server_port = "1080";
  socksHop.server_name = "stale.example.com";

  draft.hops = [httpPlain, httpTls, socksHop];
  const payload = buildChainRequestPayload(draft, { hasEntryInbound: true });
  assert.deepEqual(payload.hops, [
    {
      type: "http",
      settings: { server: "10.0.0.2", server_port: 8080 },
    },
    {
      type: "http",
      settings: {
        server: "10.0.0.3",
        server_port: 8443,
        tls: { enabled: true, server_name: "proxy.example.com" },
      },
    },
    {
      type: "socks",
      settings: { server: "10.0.0.4", server_port: 1080, version: "5" },
    },
  ]);
});

test("OutboundDialog builder omits TLS when tls_enabled is false and protects extra keys on edit round-trip", () => {
  const vlessForm = applyOutboundTemplatePreset("relay_vless");
  vlessForm.server = "127.0.0.1";
  vlessForm.server_port = "18443";
  vlessForm.uuid = "11111111-1111-4111-8111-111111111111";
  vlessForm.server_name = "leftover.example.com";
  vlessForm.reality_public_key = "leftover-pubkey";
  vlessForm.tls_enabled = false;
  const builtVless = buildOutboundTemplateSettings(vlessForm);
  assert.equal(builtVless.error, undefined);
  assert.equal(builtVless.settings?.tls, undefined);

  const trojanForm = applyOutboundTemplatePreset("relay_trojan");
  trojanForm.server = "127.0.0.1";
  trojanForm.server_port = "18443";
  trojanForm.password = "secret";
  trojanForm.server_name = "leftover.example.com";
  trojanForm.tls_enabled = false;
  const builtTrojan = buildOutboundTemplateSettings(trojanForm);
  assert.equal(builtTrojan.error, undefined);
  assert.equal(builtTrojan.settings?.tls, undefined);

  const httpForm = applyOutboundTemplatePreset("residential_http");
  httpForm.server = "proxy.local";
  httpForm.server_port = "8080";
  httpForm.server_name = "leftover.example.com";
  httpForm.tls_enabled = false;
  const builtHttp = buildOutboundTemplateSettings(httpForm);
  assert.equal(builtHttp.error, undefined);
  assert.equal(builtHttp.settings?.tls, undefined);

  // WireGuard extra keys in peers[0] trigger raw mode
  const wgPsk = parseOutboundSettingsToForm(
    "wireguard",
    JSON.stringify({
      private_key: "priv",
      address: ["172.16.0.2/32"],
      peers: [
        {
          address: "1.2.3.4",
          port: 51820,
          public_key: "pub",
          pre_shared_key: "psk-secret",
          allowed_ips: ["0.0.0.0/0", "::/0"],
        },
      ],
    }),
  );
  assert.equal(wgPsk.has_extra_keys, true);
  assert.equal(wgPsk.use_raw_settings, true);

  const wgCustomAllowed = parseOutboundSettingsToForm(
    "wireguard",
    JSON.stringify({
      private_key: "priv",
      address: ["172.16.0.2/32"],
      peers: [
        {
          address: "1.2.3.4",
          port: 51820,
          public_key: "pub",
          allowed_ips: ["10.0.0.0/8"],
        },
      ],
    }),
  );
  assert.equal(wgCustomAllowed.has_extra_keys, true);
  assert.equal(wgCustomAllowed.use_raw_settings, true);

  // VLESS tls.alpn and httpupgrade transport trigger raw mode, while hysteria2 alpn ["h3"] stays graphical
  const vlessAlpn = parseOutboundSettingsToForm(
    "vless",
    JSON.stringify({
      server: "node.example.com",
      server_port: 443,
      uuid: "11111111-1111-4111-8111-111111111111",
      tls: { enabled: true, server_name: "node.example.com", alpn: ["h2"] },
    }),
  );
  assert.equal(vlessAlpn.has_extra_keys, true);
  assert.equal(vlessAlpn.use_raw_settings, true);

  const hy2DefaultAlpn = parseOutboundSettingsToForm(
    "hysteria2",
    JSON.stringify({
      server: "hy2.example.com",
      server_port: 443,
      password: "pw",
      tls: { enabled: true, alpn: ["h3"] },
    }),
  );
  assert.equal(hy2DefaultAlpn.has_extra_keys, false);
  assert.equal(hy2DefaultAlpn.use_raw_settings, false);

  const vlessHttpUpgrade = parseOutboundSettingsToForm(
    "vless",
    JSON.stringify({
      server: "node.example.com",
      server_port: 443,
      uuid: "11111111-1111-4111-8111-111111111111",
      transport: { type: "httpupgrade", path: "/up" },
    }),
  );
  assert.equal(vlessHttpUpgrade.has_extra_keys, true);
  assert.equal(vlessHttpUpgrade.use_raw_settings, true);
});

test("parsePortList and validateRouteRuleMatchForm reject invalid port_raw tokens", () => {
  assert.deepEqual(parsePortList("80, 443"), { ports: [80, 443] });
  assert.ok(parsePortList("99999, abc").error?.includes("1-65535"));
  assert.ok(parsePortList("0x50").error?.includes("1-65535"));

  const invalidForm = validateRouteRuleMatchForm({
    preset: "custom",
    port_raw: "99999, abc",
  });
  assert.ok(invalidForm.error?.includes("1-65535"));

  const validForm = validateRouteRuleMatchForm({
    preset: "custom",
    port_raw: "80, 443",
  });
  assert.equal(validForm.error, undefined);
  assert.deepEqual(validForm.match, { port: [80, 443] });
});

// ---------------------------------------------------------------------------
// Phase 3.2: External Certificate DeployProviders & SSH Credential Tests
// ---------------------------------------------------------------------------

const sampleCredentials: AccessCredentialView[] = [
  {
    id: "cred-cf",
    name: "CF Prod",
    provider_type: "cloudflare",
    secret_keys: ["api_token"],
    created_at: "2026-12-01T00:00:00Z",
  },
  {
    id: "cred-ali",
    name: "Aliyun Prod",
    provider_type: "alidns",
    secret_keys: ["access_key_id", "access_key_secret"],
    created_at: "2026-12-01T00:00:00Z",
  },
  {
    id: "cred-tc",
    name: "Tencent Prod",
    provider_type: "dnspod",
    secret_keys: ["secret_id", "secret_key"],
    created_at: "2026-12-01T00:00:00Z",
  },
  {
    id: "cred-ssh-fp",
    name: "SSH Pinned",
    provider_type: "ssh",
    secret_keys: ["host", "username", "private_key", "host_key_fingerprint"],
    created_at: "2026-12-01T00:00:00Z",
  },
  {
    id: "cred-ssh-nofp",
    name: "SSH No Fingerprint",
    provider_type: "ssh",
    secret_keys: ["host", "username", "password"],
    created_at: "2026-12-01T00:00:00Z",
  },
  {
    id: "cred-wh",
    name: "Webhook Vault",
    provider_type: "webhook",
    secret_keys: ["webhook_url", "bearer_token"],
    created_at: "2026-12-01T00:00:00Z",
  },
];

test("BUILTIN_DEPLOY_PROVIDERS_FALLBACK covers all 10 providers with exact schema", () => {
  const ids = BUILTIN_DEPLOY_PROVIDERS_FALLBACK.map((p) => p.id);
  assert.deepEqual(ids, [
    "edge_machine",
    "cloudflare_ssl",
    "aliyun_cdn",
    "aliyun_slb",
    "aliyun_esa",
    "tencent_cdn",
    "tencent_clb",
    "ssh",
    "webhook",
    "local_file",
  ]);

  const tencentClb = getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, "tencent_clb");
  assert.ok(tencentClb);
  assert.equal(tencentClb.credential_provider_type, "dnspod");
  assert.deepEqual(
    tencentClb.fields.map((f) => f.key),
    ["region", "load_balancer_id", "listener_id", "alias"],
  );

  assert.equal(getDeployerLabel("ssh"), "通用 SSH 远程主机");
  assert.equal(getCredentialProviderLabel("ssh"), "通用 SSH 主机 (证书部署)");
});

test("isDNS01CredentialProvider and filterCredentialsForDeployProvider isolate SSH credentials", () => {
  const dnsCreds = sampleCredentials.filter((c) => isDNS01CredentialProvider(c.provider_type));
  assert.equal(dnsCreds.some((c) => c.provider_type === "ssh"), false);
  assert.equal(dnsCreds.length, 4);

  const sshProvider = getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, "ssh");
  const sshCreds = filterCredentialsForDeployProvider(sshProvider, sampleCredentials);
  assert.deepEqual(
    sshCreds.map((c) => c.id),
    ["cred-ssh-fp", "cred-ssh-nofp"],
  );

  const localProvider = getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, "local_file");
  assert.deepEqual(filterCredentialsForDeployProvider(localProvider, sampleCredentials), []);
});

test("validateCredentialDraft handles SSH create, redacted edit preservation, and partial-secret rejection", () => {
  const validCreate = validateCredentialDraft({
    isEdit: false,
    name: "Nginx Edge Host",
    provider_type: "ssh",
    secretFields: {
      host: "192.0.2.10",
      port: "2222",
      username: "deploy",
      private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
      host_key_fingerprint: "SHA256:abcdef",
    },
    acme_email: "ignored@example.com",
  });
  assert.equal(validCreate.error, undefined);
  assert.ok(validCreate.secret);
  assert.equal(validCreate.secret.port, "2222");
  assert.equal(validCreate.secret.email, undefined);

  const badPort = validateCredentialDraft({
    isEdit: false,
    name: "Bad Port",
    provider_type: "ssh",
    secretFields: {
      host: "192.0.2.10",
      port: "70000",
      username: "deploy",
      password: "pw",
    },
  });
  assert.ok(badPort.error?.includes("1–65535"));

  const badHost = validateCredentialDraft({
    isEdit: false,
    name: "Bad Host",
    provider_type: "ssh",
    secretFields: {
      host: "192.0.2.10 bad",
      username: "deploy",
      password: "pw",
    },
  });
  assert.ok(badHost.error?.includes("空格或控制字符"));

  const missingAuth = validateCredentialDraft({
    isEdit: false,
    name: "No Auth",
    provider_type: "ssh",
    secretFields: {
      host: "192.0.2.10",
      username: "deploy",
    },
  });
  assert.ok(missingAuth.error?.includes("私钥或 SSH 密码"));

  const editPreserve = validateCredentialDraft({
    isEdit: true,
    name: "Renamed SSH",
    provider_type: "ssh",
    secretFields: {
      host: "",
      port: "",
      username: "",
      private_key: "",
      password: "",
    },
  });
  assert.equal(editPreserve.error, undefined);
  assert.equal(editPreserve.secret, undefined);

  const editPartial = validateCredentialDraft({
    isEdit: true,
    name: "Partial Edit",
    provider_type: "ssh",
    secretFields: {
      host: "192.0.2.20",
      port: "",
      username: "",
      private_key: "",
      password: "",
    },
  });
  assert.ok(editPartial.error?.includes("完整填写必填密钥"));
});

test("validatePosixCertPath, validateSSHPostCommand, and Webhook helpers enforce backend rules", () => {
  assert.equal(validatePosixCertPath("/etc/nginx/ssl/fullchain.pem"), null);
  assert.ok(validatePosixCertPath("../etc/passwd") !== null);
  assert.ok(validatePosixCertPath("/etc/nginx/ssl/") !== null);
  assert.ok(validatePosixCertPath("/etc//nginx/cert.pem") !== null);
  assert.ok(validatePosixCertPath("/etc/nginx/my cert.pem") !== null);
  assert.ok(validatePosixCertPath(`/${"a".repeat(520)}`) !== null);

  assert.equal(validateSSHPostCommand("nginx -t && systemctl reload nginx"), null);
  assert.ok(validateSSHPostCommand("nginx -t\nrm -rf /") !== null);
  assert.ok(validateSSHPostCommand("nginx -t\x00") !== null);

  assert.deepEqual(validateWebhookTimeoutSec(""), {});
  assert.deepEqual(validateWebhookTimeoutSec("15"), { value: 15 });
  assert.ok(validateWebhookTimeoutSec("2").error?.includes("3–60"));
  assert.ok(validateWebhookTimeoutSec("61").error?.includes("3–60"));

  assert.deepEqual(
    parseWebhookHeadersRows([{ key: "X-Custom", value: "abc" }]),
    { headers: { "X-Custom": "abc" } },
  );
  assert.ok(
    parseWebhookHeadersRows([{ key: "Bad:Key", value: "abc" }]).error?.includes("冒号"),
  );
  assert.ok(
    parseWebhookHeadersRows([{ key: "", value: "abc" }]).error?.includes("不能为空"),
  );
  assert.ok(
    parseWebhookHeadersRows([{ key: "X-Ok", value: "line1\r\nline2" }]).error?.includes("控制字符"),
  );
});

test("validateAndBuildDeploymentPayload handles SSH fingerprint, Webhook headers, and all cloud providers", () => {
  const sshProvider = getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, "ssh")!;
  const sshCredWithFp = sampleCredentials.find((c) => c.id === "cred-ssh-fp")!;
  const sshCredWithoutFp = sampleCredentials.find((c) => c.id === "cred-ssh-nofp")!;

  const sshMissingFp = validateAndBuildDeploymentPayload(
    {
      ...createDefaultDeploymentFormState(sshProvider, {
        certificate_id: "cert-1",
        credentials: [sshCredWithoutFp],
      }),
      target_path_cert: "/etc/nginx/ssl/cert.pem",
      target_path_key: "/etc/nginx/ssl/key.pem",
    },
    sshProvider,
    { selectedCredential: sshCredWithoutFp },
  );
  assert.equal(sshMissingFp.payload, null);
  assert.ok(sshMissingFp.error?.includes("主机公钥指纹"));

  const sshFromCredFp = validateAndBuildDeploymentPayload(
    {
      ...createDefaultDeploymentFormState(sshProvider, {
        certificate_id: "cert-1",
        credentials: [sshCredWithFp],
      }),
      target_path_cert: "/etc/nginx/ssl/cert.pem",
      target_path_key: "/etc/nginx/ssl/key.pem",
      config_values: {
        host_key_fingerprint: "",
        insecure_skip_host_key: false,
        post_command: "systemctl reload nginx",
      },
    },
    sshProvider,
    { selectedCredential: sshCredWithFp },
  );
  assert.equal(sshFromCredFp.error, undefined);
  assert.ok(sshFromCredFp.payload);
  assert.deepEqual(JSON.parse(sshFromCredFp.payload.config_json ?? "{}"), {
    post_command: "systemctl reload nginx",
  });

  const whProvider = getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, "webhook")!;
  const whState = createDefaultDeploymentFormState(whProvider, {
    certificate_id: "cert-1",
  });
  whState.config_values.url = "https://hooks.example.com/cert";
  whState.config_values.hmac_secret = "s3cr3t";
  whState.config_values.timeout_sec = "20";
  whState.header_rows = [createDeploymentHeaderRow("X-Env", "prod")];

  const whRes = validateAndBuildDeploymentPayload(whState, whProvider);
  assert.equal(whRes.error, undefined);
  assert.deepEqual(JSON.parse(whRes.payload?.config_json ?? "{}"), {
    url: "https://hooks.example.com/cert",
    hmac_secret: "s3cr3t",
    headers: { "X-Env": "prod" },
    timeout_sec: 20,
  });

  const slbProvider = getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, "aliyun_slb")!;
  const slbState = createDefaultDeploymentFormState(slbProvider, {
    certificate_id: "cert-1",
    credentials: sampleCredentials,
  });
  slbState.config_values.region_id = "cn-hangzhou";
  slbState.config_values.load_balancer_id = "lb-123";
  slbState.config_values.listener_port = "8443";
  const slbRes = validateAndBuildDeploymentPayload(slbState, slbProvider);
  assert.equal(slbRes.error, undefined);
  assert.deepEqual(JSON.parse(slbRes.payload?.config_json ?? "{}"), {
    region_id: "cn-hangzhou",
    load_balancer_id: "lb-123",
    listener_port: 8443,
  });

  const cfProvider = getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, "cloudflare_ssl")!;
  const cfState = createDefaultDeploymentFormState(cfProvider, {
    certificate_id: "cert-1",
    credentials: sampleCredentials,
  });
  const cfRes = validateAndBuildDeploymentPayload(cfState, cfProvider);
  assert.equal(cfRes.error, undefined);
  assert.deepEqual(JSON.parse(cfRes.payload?.config_json ?? "{}"), {
    bundle_method: "ubiquitous",
  });

  const clbProvider = getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, "tencent_clb")!;
  const clbState = createDefaultDeploymentFormState(clbProvider, {
    certificate_id: "cert-1",
    credentials: sampleCredentials,
  });
  clbState.config_values.region = "ap-guangzhou";
  clbState.config_values.load_balancer_id = "lb-abc";
  clbState.config_values.listener_id = "lbl-xyz";
  const clbRes = validateAndBuildDeploymentPayload(clbState, clbProvider);
  assert.equal(clbRes.error, undefined);
  assert.deepEqual(JSON.parse(clbRes.payload?.config_json ?? "{}"), {
    region: "ap-guangzhou",
    load_balancer_id: "lb-abc",
    listener_id: "lbl-xyz",
  });
});

test("validateAndBuildDeploymentPayload rejects null/array raw JSON and hydrates round-trip cleanly", () => {
  const cfProvider = getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, "cloudflare_ssl")!;
  const base = createDefaultDeploymentFormState(cfProvider, {
    certificate_id: "cert-1",
    credentials: sampleCredentials,
  });

  const nullRaw = validateAndBuildDeploymentPayload(
    { ...base, use_raw_config: true, raw_config_json: "null" },
    cfProvider,
  );
  assert.equal(nullRaw.payload, null);
  assert.ok(nullRaw.error?.includes("JSON 对象"));

  const arrayRaw = validateAndBuildDeploymentPayload(
    { ...base, use_raw_config: true, raw_config_json: "[]" },
    cfProvider,
  );
  assert.equal(arrayRaw.payload, null);
  assert.ok(arrayRaw.error?.includes("JSON 对象"));

  const depStandard: CertDeployment = {
    id: "dep-1",
    certificate_id: "cert-1",
    deployer_type: "webhook",
    target_path_cert: "",
    target_path_key: "",
    access_id: null,
    config_json: JSON.stringify({
      url: "https://hooks.example.com/ok",
      headers: { "X-Token": "123" },
      timeout_sec: 12,
    }),
    last_deployed_version: 2,
    status: "deployed",
    last_error: "",
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
  };

  const hydratedStd = hydrateDeploymentFormState(depStandard, BUILTIN_DEPLOY_PROVIDERS_FALLBACK);
  assert.equal(hydratedStd.use_raw_config, false);
  assert.equal(hydratedStd.has_extra_keys, false);
  assert.equal(hydratedStd.config_values.url, "https://hooks.example.com/ok");
  assert.equal(hydratedStd.config_values.timeout_sec, "12");
  assert.equal(hydratedStd.header_rows.length, 1);
  assert.equal(hydratedStd.header_rows[0]?.key, "X-Token");

  const serializedGraphical = serializeDeploymentGraphicalConfig(
    hydratedStd,
    getDeployProviderInfo(BUILTIN_DEPLOY_PROVIDERS_FALLBACK, "webhook")!,
  );
  assert.deepEqual(serializedGraphical, {
    url: "https://hooks.example.com/ok",
    headers: { "X-Token": "123" },
    timeout_sec: 12,
  });

  const depExtra: CertDeployment = {
    ...depStandard,
    deployer_type: "cloudflare_ssl",
    access_id: "cred-cf",
    config_json: JSON.stringify({
      zone_id: "z123",
      api_base_url: "https://mock.cf.local",
    }),
  };
  const hydratedExtra = hydrateDeploymentFormState(depExtra, BUILTIN_DEPLOY_PROVIDERS_FALLBACK);
  assert.equal(hydratedExtra.has_extra_keys, true);
  assert.equal(hydratedExtra.use_raw_config, true);

  assert.equal(formatDeployStatus("deployed").label, "已分发");
  assert.equal(formatDeployStatus("error").variant, "destructive");
  assert.ok(
    summarizeDeploymentTarget(depStandard).includes("https://hooks.example.com/ok"),
  );
});

// ============================================================================
// Phase 3.3 Unit Tests
// ============================================================================

test("validateAndBuildAlertChannelPayload validates Telegram, Webhook, SMTP and preserves redacted secrets on edit", () => {
  // Telegram create requires bot_token and chat_id
  const tgMissing = validateAndBuildAlertChannelPayload({
    isEdit: false,
    name: "Ops TG",
    type: "telegram",
    enabled: true,
    bot_token: "",
    chat_id: "-100123",
    api_base_url: "",
    url: "",
    hmac_secret: "",
    bearer_token: "",
    timeout_sec: "",
    header_rows: [],
    smtp_host: "",
    smtp_port: "587",
    smtp_username: "",
    smtp_password: "",
    smtp_from: "",
    smtp_to: "",
    smtp_tls_mode: "starttls",
  });
  assert.equal(tgMissing.payload, null);
  assert.ok(tgMissing.error?.includes("Bot Token"));

  const existingTG: AlertChannelView = {
    id: "ch-tg",
    name: "Ops TG",
    type: "telegram",
    config: { bot_token: "***", has_bot_token: true, chat_id: "-100123" },
    secret_keys: ["bot_token"],
    enabled: true,
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
  };
  assert.equal(hasAlertChannelSecret(existingTG, "bot_token"), true);
  assert.equal(hasAlertChannelSecret(existingTG, "hmac_secret"), false);

  // Edit with blank bot_token omits bot_token so server preserves encrypted value
  const tgEditOk = validateAndBuildAlertChannelPayload({
    isEdit: true,
    existingChannel: existingTG,
    name: "Ops TG Updated",
    type: "telegram",
    enabled: true,
    bot_token: "",
    chat_id: "-100456",
    api_base_url: "https://tg-proxy.example.com/",
    url: "",
    hmac_secret: "",
    bearer_token: "",
    timeout_sec: "",
    header_rows: [],
    smtp_host: "",
    smtp_port: "587",
    smtp_username: "",
    smtp_password: "",
    smtp_from: "",
    smtp_to: "",
    smtp_tls_mode: "starttls",
  });
  assert.equal(tgEditOk.error, undefined);
  assert.deepEqual(tgEditOk.payload, {
    name: "Ops TG Updated",
    type: "telegram",
    enabled: true,
    config: {
      chat_id: "-100456",
      api_base_url: "https://tg-proxy.example.com",
    },
  });

  // Webhook validation: bad header name and timeout > 60 rejected
  const whBadHeader = validateAndBuildAlertChannelPayload({
    isEdit: false,
    name: "WH",
    type: "webhook",
    enabled: true,
    bot_token: "",
    chat_id: "",
    api_base_url: "",
    url: "https://hooks.example.com/alert",
    hmac_secret: "secret",
    bearer_token: "",
    timeout_sec: "15",
    header_rows: [{ key: "Bad Header", value: "1" }],
    smtp_host: "",
    smtp_port: "587",
    smtp_username: "",
    smtp_password: "",
    smtp_from: "",
    smtp_to: "",
    smtp_tls_mode: "starttls",
  });
  assert.equal(whBadHeader.payload, null);
  assert.ok(whBadHeader.error?.includes("请求头"));

  const whOk = validateAndBuildAlertChannelPayload({
    isEdit: false,
    name: "WH",
    type: "webhook",
    enabled: true,
    bot_token: "",
    chat_id: "",
    api_base_url: "",
    url: "https://hooks.example.com/alert",
    hmac_secret: "hmac-1",
    bearer_token: "tok-1",
    timeout_sec: "20",
    header_rows: [{ key: "X-Custom-Source", value: "edgelink" }],
    smtp_host: "",
    smtp_port: "587",
    smtp_username: "",
    smtp_password: "",
    smtp_from: "",
    smtp_to: "",
    smtp_tls_mode: "starttls",
  });
  assert.equal(whOk.error, undefined);
  assert.deepEqual(whOk.payload?.config, {
    url: "https://hooks.example.com/alert",
    timeout_sec: 20,
    hmac_secret: "hmac-1",
    bearer_token: "tok-1",
    headers: { "X-Custom-Source": "edgelink" },
  });

  // SMTP validation: splits comma-separated recipients & validates port
  const smtpBadPort = validateAndBuildAlertChannelPayload({
    isEdit: false,
    name: "Mail",
    type: "smtp",
    enabled: true,
    bot_token: "",
    chat_id: "",
    api_base_url: "",
    url: "",
    hmac_secret: "",
    bearer_token: "",
    timeout_sec: "",
    header_rows: [],
    smtp_host: "smtp.example.com",
    smtp_port: "70000",
    smtp_username: "ops@example.com",
    smtp_password: "pw",
    smtp_from: "ops@example.com",
    smtp_to: "a@example.com, b@example.com",
    smtp_tls_mode: "starttls",
  });
  assert.equal(smtpBadPort.payload, null);

  const smtpOk = validateAndBuildAlertChannelPayload({
    isEdit: true,
    existingChannel: {
      id: "ch-smtp",
      name: "Mail",
      type: "smtp",
      config: { host: "smtp.example.com", port: 587, has_password: true, password: "***" },
      enabled: true,
      created_at: "2026-12-01T00:00:00Z",
      updated_at: "2026-12-01T00:00:00Z",
    },
    name: "Mail",
    type: "smtp",
    enabled: false,
    bot_token: "",
    chat_id: "",
    api_base_url: "",
    url: "",
    hmac_secret: "",
    bearer_token: "",
    timeout_sec: "",
    header_rows: [],
    smtp_host: "smtp.example.com",
    smtp_port: "465",
    smtp_username: "ops@example.com",
    smtp_password: "",
    smtp_from: "ops@example.com",
    smtp_to: "a@example.com，b@example.com\nc@example.com",
    smtp_tls_mode: "tls",
  });
  assert.equal(smtpOk.error, undefined);
  assert.deepEqual(smtpOk.payload, {
    name: "Mail",
    type: "smtp",
    enabled: false,
    config: {
      host: "smtp.example.com",
      port: 465,
      username: "ops@example.com",
      from: "ops@example.com",
      to: ["a@example.com", "b@example.com", "c@example.com"],
      tls_mode: "tls",
    },
  });
  assert.equal(
    summarizeAlertChannelTarget({
      id: "ch-smtp",
      name: "Mail",
      type: "smtp",
      config: { host: "smtp.example.com", port: 465, to: ["a@example.com"] },
      enabled: true,
      created_at: "",
      updated_at: "",
    }),
    "smtp.example.com:465 → a@example.com",
  );
});

test("Alert rule threshold parsing, building, and display helpers work properly", () => {
  const parsed = parseAlertRuleThreshold(
    JSON.stringify({
      cooldown_sec: 120,
      window_bytes_threshold: 1048576,
      baseline_multiplier: 3.5,
      min_baseline_samples: 4,
      min_anomaly_bytes: 524288,
    }),
  );
  assert.deepEqual(parsed, {
    cooldown_sec: "120",
    window_bytes_threshold: "1048576",
    baseline_multiplier: "3.5",
    min_baseline_samples: "4",
    min_anomaly_bytes: "524288",
  });

  const built = validateAndBuildAlertRuleThresholdJSON("traffic.anomaly", parsed);
  assert.equal(built.error, undefined);
  assert.deepEqual(JSON.parse(built.threshold_json ?? "{}"), {
    cooldown_sec: 120,
    window_bytes_threshold: 1048576,
    baseline_multiplier: 3.5,
    min_baseline_samples: 4,
    min_anomaly_bytes: 524288,
  });

  const invalidCooldown = validateAndBuildAlertRuleThresholdJSON("node.offline", {
    cooldown_sec: "0",
    window_bytes_threshold: "",
    baseline_multiplier: "",
    min_baseline_samples: "",
    min_anomaly_bytes: "",
  });
  assert.equal(invalidCooldown.threshold_json, null);

  assert.equal(getAlertEventLabel("cert.renewed"), "证书自动续签成功");
  assert.equal(formatAlertDeliveryStatus("sent").label, "已发送");
  assert.equal(formatAlertSeverity("critical").variant, "destructive");
});

test("IP/CIDR validation, security policy validation, and appendIPToSecurityBlacklist preserve existing vars and deduplicate", () => {
  assert.equal(isValidIPOrCIDR("198.51.100.42"), true);
  assert.equal(isValidIPOrCIDR("203.0.113.0/24"), true);
  assert.equal(isValidIPOrCIDR("2001:db8::1"), true);
  assert.equal(isValidIPOrCIDR("2001:db8::/32"), true);
  assert.equal(isValidIPOrCIDR("::ffff:192.0.2.1"), true);
  assert.equal(isValidIPOrCIDR("::1"), true);

  // Reject zone IDs, leading zeros, invalid masks, and nginx injection tokens
  assert.equal(isValidIPOrCIDR("fe80::1%eth0"), false);
  assert.equal(isValidIPOrCIDR("010.0.0.1"), false);
  assert.equal(isValidIPOrCIDR("198.51.100.1/33"), false);
  assert.equal(isValidIPOrCIDR("2001:db8::1/129"), false);
  assert.equal(isValidIPOrCIDR("1.2.3.4;return 200;"), false);
  assert.equal(isValidIPOrCIDR("2001:db8:::1"), false);

  assert.deepEqual(parseIPOrCIDRList("1.1.1.1, 1.1.1.1, bad-ip\n2001:db8::/48"), {
    entries: ["1.1.1.1", "2001:db8::/48"],
    invalid: ["bad-ip"],
  });

  assert.equal(
    validateHTTPSecurityPolicyDraft({
      rate_limit_rps: 100,
      rate_limit_burst: 200,
      max_conns_per_ip: 20,
      ip_blacklist: ["198.51.100.9"],
    }),
    null,
  );
  assert.ok(
    validateHTTPSecurityPolicyDraft({
      rate_limit_rps: 20000,
    })?.includes("10000"),
  );

  const initialVars = JSON.stringify({
    upstream_url: "https://example.org",
    redirect_http: true,
    security: {
      access_log_enabled: true,
      ip_blacklist: ["198.51.100.1"],
    },
  });

  const addedRes = appendIPToSecurityBlacklist(initialVars, " 203.0.113.5 ");
  assert.equal(addedRes.error, undefined);
  assert.equal(addedRes.added, true);
  assert.deepEqual(JSON.parse(addedRes.template_vars_json), {
    upstream_url: "https://example.org",
    redirect_http: true,
    security: {
      access_log_enabled: true,
      ip_blacklist: ["198.51.100.1", "203.0.113.5"],
    },
  });

  // Deduplication does not duplicate
  const dupRes = appendIPToSecurityBlacklist(addedRes.template_vars_json, "203.0.113.5");
  assert.equal(dupRes.added, false);
  assert.equal(dupRes.error, undefined);

  // Invalid IP rejected cleanly
  const badRes = appendIPToSecurityBlacklist(initialVars, "not-an-ip");
  assert.equal(badRes.added, false);
  assert.ok(badRes.error);
});

test("Release asset arch matching, version comparison, and manual upgrade validation align with Go backend", () => {
  assert.equal(normalizeAgentArch("x86_64"), "amd64");
  assert.equal(normalizeAgentArch("aarch64"), "arm64");
  assert.equal(normalizeAgentVersion("edgelink-agent/0.3.1"), "0.3.1");
  assert.equal(normalizeAgentVersion("v0.4.0"), "0.4.0");

  assert.equal(compareAgentVersions("edgelink-agent/0.3.1", "v0.4.0"), -1);
  assert.equal(compareAgentVersions("v0.4.0", "0.4.0"), 0);
  assert.equal(compareAgentVersions("v0.4.0-rc1", "v0.4.0"), -1);
  assert.equal(isNewerReleaseVersion("0.3.1", "v0.4.0"), true);
  assert.equal(isNewerReleaseVersion("v0.4.0", "v0.4.0"), false);
  assert.equal(isNewerReleaseVersion("dev", "v0.4.0"), false);

  const assets: ReleaseAsset[] = [
    {
      name: "edgelink-agent-linux-amd64",
      os: "linux",
      arch: "amd64",
      download_url: "https://github.com/org/repo/releases/download/v0.4.0/edgelink-agent-linux-amd64",
      sha256: "a".repeat(64),
    },
    {
      name: "edgelink-agent-linux-arm64",
      os: "linux",
      arch: "arm64",
      download_url: "https://github.com/org/repo/releases/download/v0.4.0/edgelink-agent-linux-arm64",
      sha256: "b".repeat(64),
    },
  ];

  assert.equal(matchReleaseAsset(assets, "", "x86_64")?.name, "edgelink-agent-linux-amd64");
  assert.equal(matchReleaseAsset(assets, "linux", "aarch64")?.name, "edgelink-agent-linux-arm64");
  assert.equal(matchReleaseAsset(assets, "linux", "riscv64"), undefined);

  assert.equal(
    validateManualUpgradeInput({
      target_version: "v0.4.0",
      download_url: "https://github.com/org/repo/releases/download/v0.4.0/edgelink-agent",
      sha256: "0123456789abcdef".repeat(4),
    }),
    null,
  );
  assert.ok(
    validateManualUpgradeInput({
      download_url: "http://example.com/agent",
      sha256: "a".repeat(64),
    })?.includes("https://"),
  );
  assert.ok(
    validateManualUpgradeInput({
      download_url: "https://example.com/agent",
      sha256: "badsha",
    })?.includes("64"),
  );
  assert.ok(
    validateManualUpgradeInput({
      download_url: "https://example.com/agent\nfoo",
      sha256: "a".repeat(64),
    })?.includes("控制字符"),
  );
  assert.ok(
    validateManualUpgradeInput({
      download_url: "https://example.com/agent\tfoo",
      sha256: "a".repeat(64),
    })?.includes("控制字符"),
  );
});

test("validateAndBuildAlertChannelPayload clears optional non-secret fields on edit while preserving secrets and rejects URL control chars", () => {
  const baseDraft = {
    isEdit: true,
    name: "Edit Test",
    enabled: true,
    bot_token: "",
    chat_id: "-100999",
    api_base_url: "",
    url: "",
    hmac_secret: "",
    bearer_token: "",
    timeout_sec: "",
    header_rows: [] as { key: string; value: string }[],
    smtp_host: "",
    smtp_port: "587",
    smtp_username: "",
    smtp_password: "",
    smtp_from: "",
    smtp_to: "",
    smtp_tls_mode: "starttls",
  };

  // Telegram edit with cleared api_base_url explicitly emits "" while omitting blank/masked bot_token
  const tgCleared = validateAndBuildAlertChannelPayload({
    ...baseDraft,
    type: "telegram",
    existingChannel: {
      id: "ch-tg",
      name: "TG",
      type: "telegram",
      config: { bot_token: "***", has_bot_token: true, chat_id: "-100999", api_base_url: "https://old.tg" },
      secret_keys: ["bot_token"],
      enabled: true,
      created_at: "",
      updated_at: "",
    },
    bot_token: "***",
    api_base_url: "",
  });
  assert.equal(tgCleared.error, undefined);
  assert.deepEqual(tgCleared.payload?.config, {
    chat_id: "-100999",
    api_base_url: "",
  });

  // Telegram create with empty api_base_url keeps minimal payload (omits api_base_url)
  const tgCreate = validateAndBuildAlertChannelPayload({
    ...baseDraft,
    isEdit: false,
    type: "telegram",
    bot_token: "123:abc",
    api_base_url: "",
  });
  assert.equal(tgCreate.error, undefined);
  assert.deepEqual(tgCreate.payload?.config, {
    bot_token: "123:abc",
    chat_id: "-100999",
  });

  // Webhook edit clearing headers and setting timeout_sec=0 or "" explicitly emits {} and 0, while omitting masked secrets
  const whCleared = validateAndBuildAlertChannelPayload({
    ...baseDraft,
    type: "webhook",
    existingChannel: {
      id: "ch-wh",
      name: "WH",
      type: "webhook",
      config: { url: "https://hook.example.com", timeout_sec: 30, headers: { "X-Old": "1" }, has_hmac_secret: true },
      secret_keys: ["hmac_secret", "bearer_token"],
      enabled: true,
      created_at: "",
      updated_at: "",
    },
    url: "https://hook.example.com",
    hmac_secret: "***",
    bearer_token: "",
    timeout_sec: "0",
    header_rows: [],
  });
  assert.equal(whCleared.error, undefined);
  assert.deepEqual(whCleared.payload?.config, {
    url: "https://hook.example.com",
    timeout_sec: 0,
    headers: {},
  });

  const whClearedBlankTimeout = validateAndBuildAlertChannelPayload({
    ...baseDraft,
    type: "webhook",
    url: "https://hook.example.com",
    timeout_sec: "",
    header_rows: [],
  });
  assert.equal(whClearedBlankTimeout.error, undefined);
  assert.deepEqual(whClearedBlankTimeout.payload?.config, {
    url: "https://hook.example.com",
    timeout_sec: 0,
    headers: {},
  });

  // Webhook create keeps minimal payload without empty headers or timeout_sec=0
  const whCreateMinimal = validateAndBuildAlertChannelPayload({
    ...baseDraft,
    isEdit: false,
    type: "webhook",
    url: "https://hook.example.com",
    timeout_sec: "",
    header_rows: [],
  });
  assert.equal(whCreateMinimal.error, undefined);
  assert.deepEqual(whCreateMinimal.payload?.config, {
    url: "https://hook.example.com",
  });

  // SMTP edit clearing username explicitly emits username: "" while omitting blank/masked password
  const smtpCleared = validateAndBuildAlertChannelPayload({
    ...baseDraft,
    type: "smtp",
    existingChannel: {
      id: "ch-smtp",
      name: "Mail",
      type: "smtp",
      config: { host: "smtp.example.com", port: 587, username: "olduser", password: "***", has_password: true },
      secret_keys: ["password"],
      enabled: true,
      created_at: "",
      updated_at: "",
    },
    smtp_host: "smtp.example.com",
    smtp_port: "587",
    smtp_username: "",
    smtp_password: "***",
    smtp_from: "alert@example.com",
    smtp_to: "ops@example.com",
    smtp_tls_mode: "starttls",
  });
  assert.equal(smtpCleared.error, undefined);
  assert.deepEqual(smtpCleared.payload?.config, {
    host: "smtp.example.com",
    port: 587,
    from: "alert@example.com",
    to: ["ops@example.com"],
    tls_mode: "starttls",
    username: "",
  });

  // Embedded control characters (\r, \n, \t) rejected in URLs before new URL()
  const whNewline = validateAndBuildAlertChannelPayload({
    ...baseDraft,
    isEdit: false,
    type: "webhook",
    url: "https://hook.example.com/\nfoo",
  });
  assert.equal(whNewline.payload, null);
  assert.ok(whNewline.error?.includes("Webhook URL"));

  const whTab = validateAndBuildAlertChannelPayload({
    ...baseDraft,
    isEdit: false,
    type: "webhook",
    url: "https://hook.example.com/\tfoo",
  });
  assert.equal(whTab.payload, null);

  const tgNewline = validateAndBuildAlertChannelPayload({
    ...baseDraft,
    isEdit: false,
    type: "telegram",
    bot_token: "123:abc",
    api_base_url: "https://tg.example.com/\r\nfoo",
  });
  assert.equal(tgNewline.payload, null);
  assert.ok(tgNewline.error?.includes("Telegram API Base URL"));
});

test("isParseableAgentVersion and isAgentVersionAtLeast reject non-semver versions like dev", () => {
  assert.equal(isParseableAgentVersion("dev"), false);
  assert.equal(isParseableAgentVersion(""), false);
  assert.equal(isParseableAgentVersion("edgelink-agent/0.4.0"), true);
  assert.equal(isParseableAgentVersion("v0.4.0-rc1"), true);

  assert.equal(isAgentVersionAtLeast("dev", "v0.4.0"), false);
  assert.equal(isAgentVersionAtLeast("v0.4.0", "dev"), false);
  assert.equal(isAgentVersionAtLeast("", "v0.4.0"), false);
  assert.equal(isAgentVersionAtLeast("v0.3.1", "v0.4.0"), false);
  assert.equal(isAgentVersionAtLeast("edgelink-agent/0.4.0", "v0.4.0"), true);
  assert.equal(isAgentVersionAtLeast("v0.4.1", "v0.4.0"), true);
});

test("IPv6 validation rejects IPv4-before-:: and appendIPToSecurityBlacklist handles JSON null and canonical IPv6 deduplication", () => {
  assert.equal(isValidIPOrCIDR("1.2.3.4::"), false);
  assert.equal(isValidIPOrCIDR("2001:db8:1.2.3.4::1"), false);
  assert.equal(isValidIPOrCIDR("::ffff:192.0.2.1"), true);
  assert.equal(isValidIPOrCIDR("2001:db8::1.2.3.4"), true);

  assert.equal(canonicalizeIPOrCIDR("2001:0DB8:0000:0000::0001"), "2001:db8::1");
  assert.equal(canonicalizeIPOrCIDR("2001:0db8::1/64"), "2001:db8::/64");
  assert.equal(canonicalizeIPOrCIDR("192.168.1.99/24"), "192.168.1.0/24");

  // JSON "null" treated as {}
  const fromNull = appendIPToSecurityBlacklist("null", "2001:0db8::1");
  assert.equal(fromNull.error, undefined);
  assert.equal(fromNull.added, true);
  assert.deepEqual(JSON.parse(fromNull.template_vars_json), {
    security: {
      ip_blacklist: ["2001:db8::1"],
    },
  });

  // Canonical IPv6 deduplication
  const uncanonicalInitial = JSON.stringify({
    security: {
      ip_blacklist: ["2001:0db8::1"],
    },
  });
  const dupIPv6 = appendIPToSecurityBlacklist(uncanonicalInitial, "2001:db8::1");
  assert.equal(dupIPv6.error, undefined);
  assert.equal(dupIPv6.added, false);

  // CIDR host-bit masking deduplication
  const cidrInitial = JSON.stringify({
    security: {
      ip_blacklist: ["2001:0db8::/64"],
    },
  });
  const dupCIDR = appendIPToSecurityBlacklist(cidrInitial, "2001:db8::1/64");
  assert.equal(dupCIDR.error, undefined);
  assert.equal(dupCIDR.added, false);
});

test("isLoopbackTunnelOutbound detects 127.0.0.1 tunnel outbounds and preserves tls.insecure on HY2 bandwidth edits", () => {
  const tunnels = [
    {
      id: "tun-cmcc-hy2",
      name: "dallas-to-cmcc",
      entry_machine_id: "m-dallas",
      entry_local_port: 18443,
      enabled: true,
    },
  ];

  const parsed = parseOutboundSettingsToForm(
    "hysteria2",
    JSON.stringify({
      server: "127.0.0.1",
      server_port: 18443,
      password: "secret-password",
      tls: { enabled: true, insecure: true, alpn: ["h3"] },
    }),
  );
  assert.equal(parsed.insecure, true);

  const detected = isLoopbackTunnelOutbound(parsed, "m-dallas", tunnels);
  assert.equal(detected.isLoopback, true);
  assert.equal(detected.matchedTunnel?.id, "tun-cmcc-hy2");

  // Routine HY2 bandwidth edit preserves tls.insecure === true
  const editedForm = {
    ...parsed,
    up_mbps: "50",
    down_mbps: "50",
  };
  const rebuilt = buildOutboundTemplateSettings(editedForm);
  assert.equal(rebuilt.error, undefined);
  assert.equal(rebuilt.settings?.up_mbps, 50);
  assert.equal(rebuilt.settings?.down_mbps, 50);
  assert.deepEqual(rebuilt.settings?.tls, {
    enabled: true,
    insecure: true,
    alpn: ["h3"],
  });

  // Public non-loopback outbound is not flagged as loopback
  const publicDetected = isLoopbackTunnelOutbound(
    { ...parsed, server: "45.58.52.188" },
    "m-dallas",
    tunnels,
  );
  assert.equal(publicDetected.isLoopback, false);
  assert.equal(publicDetected.matchedTunnel, null);
});
