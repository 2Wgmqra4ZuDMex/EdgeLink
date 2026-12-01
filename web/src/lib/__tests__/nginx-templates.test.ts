import test from "node:test";
import assert from "node:assert/strict";
import {
  buildHTTPDecoyVars,
  buildHTTPProxyTransportVars,
  buildStreamSNIRouterVars,
  deriveInboundNginxDefaults,
  hasWildcardDomain,
  isWildcardDomain,
  matchesCertDomain,
  parseDomainList,
  parseHTTPDecoyVars,
  parseHTTPProxyTransportVars,
  parsePortList,
  parseStreamSNIRouterVars,
  parseTemplateVars,
  suggestDomainForCert,
  validatePortListInput,
} from "../nginx-templates.ts";

test("suggestDomainForCert enforces RFC 6125 wildcard single-label safety", () => {
  assert.equal(suggestDomainForCert(["*.mozheyu.top"]), "");
  assert.equal(suggestDomainForCert(["*.mozheyu.top", "*.cdn.mozheyu.top"]), "");
  assert.equal(
    suggestDomainForCert(["*.mozheyu.top", "dls.mozheyu.top"]),
    "dls.mozheyu.top",
  );
  assert.equal(suggestDomainForCert(["edge.example.com"]), "edge.example.com");

  // Single-label matching with preferredHost
  assert.equal(
    suggestDomainForCert(["*.mozheyu.top"], "dls.mozheyu.top"),
    "dls.mozheyu.top",
  );
  // Bare apex must be rejected
  assert.equal(suggestDomainForCert(["*.mozheyu.top"], "mozheyu.top"), "");
  // Multi-level subdomain must be rejected
  assert.equal(suggestDomainForCert(["*.mozheyu.top"], "a.b.mozheyu.top"), "");
  // IP literals must be rejected (both preferredHost and fallback SAN loop)
  assert.equal(suggestDomainForCert(["*.mozheyu.top"], "1.2.3.4"), "");
  assert.equal(suggestDomainForCert(["1.2.3.4", "::1", "[::1]", "2001:db8::1"]), "");
  assert.equal(
    suggestDomainForCert(["*.mozheyu.top", "1.2.3.4", "2001:db8::1", "dls.mozheyu.top"]),
    "dls.mozheyu.top",
  );
  assert.equal(suggestDomainForCert(["*.mozheyu.top", "1.2.3.4"]), "");

  assert.equal(isWildcardDomain("*.mozheyu.top"), true);
  assert.equal(isWildcardDomain("foo*.mozheyu.top"), true);
  assert.equal(isWildcardDomain("*"), true);
  assert.equal(isWildcardDomain("dls.mozheyu.top"), false);
  assert.equal(hasWildcardDomain(["dls.mozheyu.top", "*.mozheyu.top"]), true);
  assert.equal(hasWildcardDomain(["foo*.mozheyu.top"]), true);
  assert.equal(hasWildcardDomain(["dls.mozheyu.top"]), false);
  assert.equal(matchesCertDomain("dls.mozheyu.top", "*.mozheyu.top"), true);
  assert.equal(matchesCertDomain("mozheyu.top", "*.mozheyu.top"), false);
  assert.equal(matchesCertDomain("a.b.mozheyu.top", "*.mozheyu.top"), false);
  // Single-label suffix wildcard like *.com must never match
  assert.equal(matchesCertDomain("foo.com", "*.com"), false);
  assert.equal(matchesCertDomain("example.com", "*.com"), false);
  assert.equal(matchesCertDomain("foo.com", "*.com."), false);
  assert.equal(matchesCertDomain("foo.com", "*..com"), false);
});

test("parseTemplateVars returns empty object for invalid or non-object inputs", () => {
  assert.deepEqual(parseTemplateVars(""), {});
  assert.deepEqual(parseTemplateVars("null"), {});
  assert.deepEqual(parseTemplateVars("[]"), {});
  assert.deepEqual(parseTemplateVars("{broken"), {});
  assert.deepEqual(parseTemplateVars('{"upstream_url":"https://example.com"}'), {
    upstream_url: "https://example.com",
  });
});

test("buildHTTPDecoyVars and parseHTTPDecoyVars omit empty fields and round-trip cleanly", () => {
  const minimal = buildHTTPDecoyVars({
    upstream_url: "  ",
    root_dir: "",
    listen_addr: " ",
    redirect_http: false,
    proxy_protocol: false,
    enable_ipv6: false,
    http2: true,
    include_snippets: [],
  });
  assert.deepEqual(minimal, {
    redirect_http: false,
    proxy_protocol: false,
    enable_ipv6: false,
  });
  assert.equal("http2" in minimal, false);

  const custom = buildHTTPDecoyVars({
    upstream_url: " https://example.org ",
    listen_addr: " 0.0.0.0 ",
    redirect_http: true,
    proxy_protocol: true,
    enable_ipv6: false,
    http2: false,
    include_snippets: [" sec.conf ", "", "headers.conf"],
  });
  assert.deepEqual(custom, {
    upstream_url: "https://example.org",
    listen_addr: "0.0.0.0",
    redirect_http: true,
    proxy_protocol: true,
    enable_ipv6: false,
    http2: false,
    include_snippets: ["sec.conf", "headers.conf"],
  });

  const parsed = parseHTTPDecoyVars(JSON.stringify(custom));
  assert.deepEqual(parsed, {
    upstream_url: "https://example.org",
    root_dir: "",
    listen_addr: "0.0.0.0",
    redirect_http: true,
    proxy_protocol: true,
    enable_ipv6: false,
    http2: false,
    include_snippets: ["sec.conf", "headers.conf"],
  });

  const defaultParsed = parseHTTPDecoyVars("{}");
  assert.equal(defaultParsed.http2, true);
  assert.equal(defaultParsed.enable_ipv6, false);
});

test("buildHTTPProxyTransportVars and parseHTTPProxyTransportVars handle inbound and explicit routes", () => {
  const built = buildHTTPProxyTransportVars({
    routes: [
      { inbound_id: " inb-1 ", path: "", backend: "", transport: "" },
      {
        transport: "grpc",
        path: " /vless.GunService ",
        backend: " 127.0.0.1:10444 ",
        host_header: "",
      },
      {
        transport: "xhttp",
        path: "/xhttp",
        backend: "127.0.0.1:10445",
        host_header: " dls.mozheyu.top ",
      },
    ],
    upstream_url: "https://example.org",
    redirect_http: true,
  });

  assert.deepEqual(built, {
    routes: [
      { inbound_id: "inb-1" },
      {
        transport: "grpc",
        path: "/vless.GunService",
        backend: "127.0.0.1:10444",
      },
      {
        transport: "xhttp",
        path: "/xhttp",
        backend: "127.0.0.1:10445",
        host_header: "dls.mozheyu.top",
      },
    ],
    upstream_url: "https://example.org",
    redirect_http: true,
    proxy_protocol: false,
    enable_ipv6: false,
  });

  const parsed = parseHTTPProxyTransportVars(JSON.stringify(built));
  assert.equal(parsed.routes.length, 3);
  assert.equal(parsed.routes[0].inbound_id, "inb-1");
  assert.equal(parsed.routes[1].transport, "grpc");
  assert.equal(parsed.routes[2].host_header, "dls.mozheyu.top");
  assert.equal(parsed.enable_ipv6, false);
  assert.equal(parsed.http2, true);
});

test("buildStreamSNIRouterVars and parseStreamSNIRouterVars preserve inbound_id, backend, and default backend", () => {
  const built = buildStreamSNIRouterVars({
    routes: [
      { sni: " dls.mozheyu.top ", inbound_id: " inb-vless ", backend: "" },
      { sni: " *.cdn.mozheyu.top ", backend: " 127.0.0.1:9443 " },
    ],
    default_backend: " 127.0.0.1:8443 ",
    default_inbound_id: "",
    listen_addr: "",
    enable_ipv6: false,
    proxy_protocol: true,
  });

  assert.deepEqual(built, {
    routes: [
      { sni: "dls.mozheyu.top", inbound_id: "inb-vless" },
      { sni: "*.cdn.mozheyu.top", backend: "127.0.0.1:9443" },
    ],
    default_backend: "127.0.0.1:8443",
    enable_ipv6: false,
    proxy_protocol: true,
  });

  const parsed = parseStreamSNIRouterVars(JSON.stringify(built));
  assert.equal(parsed.routes.length, 2);
  assert.equal(parsed.routes[0].sni, "dls.mozheyu.top");
  assert.equal(parsed.routes[0].inbound_id, "inb-vless");
  assert.equal(parsed.routes[1].backend, "127.0.0.1:9443");
  assert.equal(parsed.default_backend, "127.0.0.1:8443");
  assert.equal(parsed.proxy_protocol, true);
  assert.equal(parsed.enable_ipv6, false);
});

test("deriveInboundNginxDefaults, parseDomainList, and parsePortList normalize inputs", () => {
  assert.deepEqual(
    deriveInboundNginxDefaults({
      listen: "0.0.0.0",
      listen_port: 10443,
      transport_json: JSON.stringify({ type: "ws", path: "/ws-vless" }),
    }),
    {
      backend: "127.0.0.1:10443",
      transport: "ws",
      path: "/ws-vless",
    },
  );

  assert.deepEqual(
    deriveInboundNginxDefaults({
      listen: "::",
      listen_port: 10446,
      transport_json: JSON.stringify({ type: "grpc", service_name: "trgrpc" }),
    }),
    {
      backend: "127.0.0.1:10446",
      transport: "grpc",
      path: "/trgrpc",
    },
  );

  assert.deepEqual(
    parseDomainList("dls.mozheyu.top, *.cdn.mozheyu.top\ndls.mozheyu.top，edge.example.com"),
    ["dls.mozheyu.top", "*.cdn.mozheyu.top", "edge.example.com"],
  );

  assert.deepEqual(parsePortList(""), [443]);
  assert.deepEqual(parsePortList("443, 80, 443, 8443, invalid, 70000"), [80, 443, 8443]);

  assert.deepEqual(validatePortListInput(""), { ports: [], invalidTokens: [] });
  assert.deepEqual(validatePortListInput("443, 80, 443, 8443"), {
    ports: [80, 443, 8443],
    invalidTokens: [],
  });
  assert.deepEqual(validatePortListInput("70000"), {
    ports: [],
    invalidTokens: ["70000"],
  });
  assert.deepEqual(validatePortListInput("abc"), {
    ports: [],
    invalidTokens: ["abc"],
  });
  assert.deepEqual(validatePortListInput("0, 65536, 443, foo, -1"), {
    ports: [443],
    invalidTokens: ["0", "65536", "foo", "-1"],
  });
});

test("buildHTTPDecoyVars and buildHTTPProxyTransportVars omit inactive security and round-trip active security", () => {
  const inactive = buildHTTPDecoyVars({
    redirect_http: false,
    proxy_protocol: false,
    enable_ipv6: false,
    security: {
      rate_limit_rps: 0,
      rate_limit_burst: 0,
      max_conns_per_ip: 0,
      block_bad_bots: false,
      block_sensitive_paths: false,
      ip_blacklist: [],
      ip_whitelist: [],
      access_log_enabled: false,
    },
  });
  assert.equal("security" in inactive, false);
  assert.equal("security" in parseHTTPDecoyVars(JSON.stringify(inactive)), false);

  const activeDecoy = buildHTTPDecoyVars({
    upstream_url: "https://example.org",
    redirect_http: true,
    security: {
      rate_limit_rps: 20,
      rate_limit_burst: 40,
      max_conns_per_ip: 10,
      block_bad_bots: true,
      block_sensitive_paths: true,
      ip_blacklist: [" 198.51.100.2 ", "198.51.100.2", "203.0.113.0/24"],
      ip_whitelist: [" 10.0.0.0/8 "],
      access_log_enabled: true,
    },
  });
  assert.deepEqual(activeDecoy.security, {
    rate_limit_rps: 20,
    rate_limit_burst: 40,
    max_conns_per_ip: 10,
    block_bad_bots: true,
    block_sensitive_paths: true,
    ip_blacklist: ["198.51.100.2", "203.0.113.0/24"],
    ip_whitelist: ["10.0.0.0/8"],
    access_log_enabled: true,
  });

  const parsedDecoy = parseHTTPDecoyVars(JSON.stringify(activeDecoy));
  assert.deepEqual(parsedDecoy.security, activeDecoy.security);

  const activeProxy = buildHTTPProxyTransportVars({
    routes: [{ inbound_id: "inb-1" }],
    security: {
      access_log_enabled: true,
      ip_blacklist: ["192.0.2.5"],
    },
  });
  assert.deepEqual(activeProxy.security, {
    ip_blacklist: ["192.0.2.5"],
    access_log_enabled: true,
  });
  const parsedProxy = parseHTTPProxyTransportVars(JSON.stringify(activeProxy));
  assert.deepEqual(parsedProxy.security, {
    ip_blacklist: ["192.0.2.5"],
    access_log_enabled: true,
  });
});
