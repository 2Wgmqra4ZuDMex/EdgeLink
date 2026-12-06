import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const routes = readFileSync(new URL("../../pages/routes-page.tsx", import.meta.url), "utf8");
const outbounds = readFileSync(new URL("../../pages/outbounds-page.tsx", import.meta.url), "utf8");

test("loading subscription lines cannot reject the request batch for editable routing rules", () => {
  const coreRequests = routes.match(/await Promise\.all\(\[([\s\S]*?)\]\)/)?.[1] ?? "";
  assert.match(coreRequests, /api\.routeRules\.list\(\)/);
  assert.doesNotMatch(coreRequests, /api\.nodes\.list\(\)/);
  assert.match(routes, /api\.nodes\.list\(\)\.catch\(/);
  assert.match(routes, /订阅线路读取失败，由线路决定的出口暂时没有显示。/);
});

test("outbound and standalone tunnel rows share their expandable connection details", () => {
  assert.match(outbounds, /<dt[^>]*>隧道名称<\/dt>[\s\S]*?<dd[^>]*>\{tunnel\.name\}<\/dd>/);
  assert.match(outbounds, /entry_listen_endpoint[\s\S]*?传输方式与协议[\s\S]*?本地端口 → 隧道专用入站/);
  const standaloneRows = outbounds.split("tunnelsWithoutOutbound.map(")[1] ?? "";
  assert.match(standaloneRows, /\?\? autoExpandTunnels/);
  assert.match(standaloneRows, /renderTunnelDetailsToggle\(/);
  assert.match(standaloneRows, /<TunnelDetails\b/);
  assert.doesNotMatch(standaloneRows, />\s*\{tunnel\.id\}\s*</);
});

test("disabled inbounds are excluded from the read-only line routing cards", () => {
  const lineRoutes = routes.split("const lineRoutes = useMemo(")[1]?.split("const handleMachineFilterChange")[0] ?? "";
  assert.match(lineRoutes, /!inbound\?\.enabled/);
  assert.match(lineRoutes, /inbound\??\.protocol !== "hysteria2"/);
});
