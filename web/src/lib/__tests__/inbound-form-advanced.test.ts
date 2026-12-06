import assert from "node:assert/strict";
import test from "node:test";
import type { InboundProtocol, TLSMode, TransportType } from "../../types/api.ts";
import { countInboundAdvancedSettings, inboundValidationSection, isInboundJsonSyntaxValid } from "../inbound-form-advanced.ts";

const defaults = {
  protocol: "vless" as InboundProtocol,
  tlsMode: "reality" as TLSMode,
  isNATMachine: false,
  showRoutePriority: true,
  listen: "0.0.0.0",
  routePriority: "100",
  handshakePort: "443",
  fingerprint: "chrome",
  ignoreBandwidth: false,
  upMbps: "",
  downMbps: "",
  salamanderPassword: "",
  flow: "xtls-rprx-vision",
  transportType: "tcp" as TransportType,
};

test("inbound advanced count follows the protocol and machine defaults", () => {
  assert.equal(countInboundAdvancedSettings(defaults), 0);
  assert.equal(countInboundAdvancedSettings({
    ...defaults, isNATMachine: true, listen: "127.0.0.1", showRoutePriority: false,
    routePriority: "0", tlsMode: "none", flow: "", handshakePort: "8443",
  }), 0);
  assert.equal(countInboundAdvancedSettings({
    ...defaults, handshakePort: "8443", fingerprint: "firefox", flow: "", transportType: "ws",
    routePriority: "0", listen: "::", upMbps: "40",
  }), 6);
});

test("Hysteria2 counts each configured bandwidth and ignores other protocols' settings", () => {
  const hy2 = { ...defaults, protocol: "hysteria2" as const, tlsMode: "acme_cert" as const };
  assert.equal(countInboundAdvancedSettings({ ...hy2, upMbps: "40", downMbps: "100" }), 2);
  assert.equal(countInboundAdvancedSettings({
    ...hy2, ignoreBandwidth: true, salamanderPassword: "demo", fingerprint: "firefox", transportType: "grpc",
  }), 2);
});

test("validation maps collapsed inbound controls independently of the error text", () => {
  for (const field of ["reality-sid", "reality-priv", "reality-hs-port", "hy2-up", "hy2-down", "inbound-route-priority"]) {
    assert.equal(inboundValidationSection(field), "advanced");
  }
  for (const field of ["inbound-tag", "inbound-port", "pub-route-addr", "hy2-hop-interval"]) {
    assert.equal(inboundValidationSection(field), null);
  }
});

test("disabled Hysteria2 bandwidth is excluded from the advanced count", () => {
  assert.equal(countInboundAdvancedSettings({
    ...defaults, protocol: "hysteria2", tlsMode: "acme_cert", ignoreBandwidth: true, upMbps: "40", downMbps: "100",
  }), 1);
});

test("raw JSON syntax validation accepts U+0085, blank inputs and non-object JSON", () => {
  for (const value of ["\u0085{}\u0085", " \u0085 ", "[]", "null", "1e400"]) {
    assert.equal(isInboundJsonSyntaxValid(value), true);
  }
  assert.equal(isInboundJsonSyntaxValid("{invalid}"), false);
  assert.equal(inboundValidationSection("raw-settings-json"), "raw");
  assert.equal(inboundValidationSection("raw-transport-json"), "raw");
});
