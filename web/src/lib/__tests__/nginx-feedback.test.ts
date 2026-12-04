import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const blacklist = readFileSync(new URL("../../components/nginx/nginx-blacklist.tsx", import.meta.url), "utf8");
const configurations = readFileSync(new URL("../../pages/nginx-page.tsx", import.meta.url), "utf8");

test("Nginx failure notices only claim rollback from explicit evidence", () => {
  assert.doesNotMatch(configurations, /已回滚保护/);
  assert.match(blacklist, /case "rollback_failed": return "边缘服务器报告应用失败，回滚也失败"/);
  assert.match(blacklist, /case "rolled_back": return "边缘服务器报告应用失败，Nginx 已回滚"/);
});

test("blacklist mutation toast describes queue submission", () => {
  assert.match(blacklist, /saved\.dispatched \? "已保存，已提交下发，状态见上方"/);
  assert.doesNotMatch(blacklist, /已保存并下发/);
});

test("Nginx site toggle toast confirms the configuration save", () => {
  assert.match(configurations, /已启用 \$\{cfg\.name\}，配置已保存/);
  assert.match(configurations, /已停用 \$\{cfg\.name\}，配置已保存/);
});
