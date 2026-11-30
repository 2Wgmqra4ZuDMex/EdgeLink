import test from "node:test";
import assert from "node:assert/strict";
import { bytesToGB, gbToBytes } from "../format.ts";
import {
  buildStructuredTransport,
  supportsStructuredTransport,
} from "../inbound-transport.ts";

test("small positive quotas preserve precision and never round-trip to 0 unlimited", () => {
  assert.equal(bytesToGB(0), "0");
  assert.equal(gbToBytes("0"), 0);

  for (const smallBytes of [1, 1000, 1024 * 1024, 5 * 1024 * 1024]) {
    const gbStr = bytesToGB(smallBytes);
    assert.notEqual(gbStr, "0");
    assert.notEqual(gbStr, "0.00");
    const roundTripped = gbToBytes(gbStr);
    assert.ok(roundTripped > 0, `expected > 0 for ${smallBytes}, got ${roundTripped}`);
    if (smallBytes >= 1000) {
      assert.equal(roundTripped, smallBytes);
    }
  }
});

test("buildStructuredTransport preserves VLESS ws/grpc/httpupgrade/http transports", () => {
  assert.equal(supportsStructuredTransport("vless"), true);
  assert.equal(supportsStructuredTransport("trojan"), true);
  assert.equal(supportsStructuredTransport("hysteria2"), false);

  assert.deepEqual(
    buildStructuredTransport({
      protocol: "vless",
      transportType: "ws",
      transportPath: "/ws-vless",
      transportHost: "cdn.example.com",
      grpcServiceName: "",
    }),
    {
      type: "ws",
      path: "/ws-vless",
      headers: { Host: "cdn.example.com" },
    },
  );

  assert.deepEqual(
    buildStructuredTransport({
      protocol: "vless",
      transportType: "grpc",
      transportPath: "",
      transportHost: "",
      grpcServiceName: "vless-grpc",
    }),
    {
      type: "grpc",
      service_name: "vless-grpc",
    },
  );

  assert.deepEqual(
    buildStructuredTransport({
      protocol: "vless",
      transportType: "httpupgrade",
      transportPath: "/up",
      transportHost: "up.example.com",
      grpcServiceName: "",
    }),
    {
      type: "httpupgrade",
      path: "/up",
      host: "up.example.com",
    },
  );

  assert.deepEqual(
    buildStructuredTransport({
      protocol: "vless",
      transportType: "http",
      transportPath: "/h2",
      transportHost: "h2.example.com",
      grpcServiceName: "",
    }),
    {
      type: "http",
      path: "/h2",
      host: ["h2.example.com"],
    },
  );

  assert.deepEqual(
    buildStructuredTransport({
      protocol: "hysteria2",
      transportType: "ws",
      transportPath: "/ignored",
      transportHost: "ignored",
      grpcServiceName: "",
    }),
    { type: "tcp" },
  );
});
