import assert from "node:assert/strict";
import test from "node:test";
import type { TunnelTransport } from "../../types/api.ts";
import { validateReverseTunnelDraftIssue } from "../phase2-helpers.ts";
import { countTunnelAdvancedSettings, getNginxWssPath, tunnelNativeValidationField, tunnelValidationFocus } from "../tunnel-form-advanced.ts";

const defaults = {
  transport: "quic_mux" as TunnelTransport,
  isEdit: false, lockAutoCreate: false, congestionControl: "bbr", upMbps: "", downMbps: "",
  obfsPassword: "", hasExistingObfs: false, autoCreateTargetInbound: true, autoCreateEntryOutbound: true,
  localPort: "0", protocols: "auto", entryBindAddr: "", wssPathChanged: false, wssBindChanged: false,
  tlsFingerprint: "", enabled: true,
};

test("tunnel advanced count ignores values outside the active mode", () => {
  assert.equal(countTunnelAdvancedSettings(defaults), 0);
  assert.equal(countTunnelAdvancedSettings({
    ...defaults, transport: "wss_yamux", tlsFingerprint: "chrome", entryBindAddr: "127.0.0.1:28443", upMbps: "40",
  }), 0);
  assert.equal(countTunnelAdvancedSettings({
    ...defaults, transport: "wireguard", protocols: "tcp", lockAutoCreate: true,
    autoCreateEntryOutbound: false, autoCreateTargetInbound: false,
  }), 0);
});

test("editing a tunnel counts configured QUIC settings but not its existing port or automatic creation switches", () => {
  assert.equal(countTunnelAdvancedSettings({
    ...defaults, isEdit: true, localPort: "18443", autoCreateTargetInbound: false, autoCreateEntryOutbound: false,
    upMbps: "40",
  }), 1);
  assert.equal(countTunnelAdvancedSettings({
    ...defaults, isEdit: true, localPort: "18443", hasExistingObfs: true,
    congestionControl: "brutal", upMbps: "40", downMbps: "20", enabled: false,
  }), 5);
});

test("validation can direct focus to collapsed tunnel fields", () => {
  const draft = { name: "Tunnel", entry_machine_id: "a", target_machine_id: "b", transport: "quic_mux" as const,
    congestion_control: "brutal" as const, entry_listen_endpoint: "quic://edge.example.com:29443", auto_create_target_inbound: true };
  const issue = validateReverseTunnelDraftIssue(draft);
  assert.equal(issue?.field, "bandwidth_required");
  assert.equal(tunnelValidationFocus(issue!.field, "quic_mux"), "tunnel-up-mbps");
  assert.equal(tunnelValidationFocus("entry_bind_addr", "wss_yamux"), "tunnel-bind-addr");
  assert.equal(tunnelValidationFocus("wss_path", "wss_yamux"), "tunnel-wss-path");
  assert.equal(tunnelValidationFocus("entry_listen_endpoint", "quic_mux"), null);
  assert.equal(tunnelNativeValidationField("tunnel-local-port"), "entry_local_port");
});

test("new WSS tunnels count hand-edited advanced values only", () => {
  const wss = { ...defaults, transport: "wss_yamux" as const, tlsFingerprint: "chrome",
    wssPathChanged: true, wssBindChanged: true };
  assert.equal(countTunnelAdvancedSettings(wss), 2);
  assert.equal(countTunnelAdvancedSettings({ ...wss, isEdit: true }), 0);
});

test("switching Nginx domains preserves a usable path and its manual edit marker", () => {
  const result = getNginxWssPath(" wss://dls.example.com/manual-path?x=1 ", () => {
    assert.fail("the current path should be reused");
  });
  assert.deepEqual(result, { path: "/manual-path", generated: false });
});

test("switching Nginx domains replaces an unavailable path with an automatic one", () => {
  for (const endpoint of ["wss://dls.example.com/", "wss://dls.example.com", "missing endpoint"]) {
    assert.deepEqual(getNginxWssPath(endpoint, () => "/el-tun-test"), {
      path: "/el-tun-test", generated: true,
    });
  }
});
