import test from "node:test";
import assert from "node:assert/strict";
import {
  buildManualInstallCommand,
  resolveAgentInstallView,
} from "../agent-install.ts";

const TOKEN = "0123456789abcdef0123456789abcdef";
const ORIGIN = "https://panel.example.com";
// Same literal as TestBuildAgentInstallCommandStableRelease on the Center Node.
const ONE_LINER =
  "curl -fsSL -o install-agent.sh https://github.com/2Wgmqra4ZuDMex/EdgeLink/releases/download/v0.6.11/install-agent.sh" +
  " || wget -O install-agent.sh https://github.com/2Wgmqra4ZuDMex/EdgeLink/releases/download/v0.6.11/install-agent.sh" +
  ` && sh install-agent.sh --server ${ORIGIN} --token ${TOKEN}` +
  " --github-repo 2Wgmqra4ZuDMex/EdgeLink --version v0.6.11 --install-singbox";

test("release Center Node: shows and copies the server one-liner as is", () => {
  const view = resolveAgentInstallView({
    installCommand: ONE_LINER,
    agentInstall: {
      github_repo: "2Wgmqra4ZuDMex/EdgeLink",
      release_version: "v0.6.11",
      center_version: "v0.6.11",
    },
    token: TOKEN,
    origin: ORIGIN,
  });
  assert.equal(view.mode, "release");
  assert.equal(view.command, ONE_LINER);
  assert.equal(view.releaseVersion, "v0.6.11");
  assert.equal(view.githubRepo, "2Wgmqra4ZuDMex/EdgeLink");
  assert.equal(
    view.releasePageUrl,
    "https://github.com/2Wgmqra4ZuDMex/EdgeLink/releases/tag/v0.6.11",
  );
});

test("dev Center Node: manual command, no release link, reports the real version", () => {
  const manual = `sh install-agent.sh --server ${ORIGIN} --token ${TOKEN}`;
  const view = resolveAgentInstallView({
    installCommand: manual,
    agentInstall: {
      github_repo: "2Wgmqra4ZuDMex/EdgeLink",
      center_version: "dev",
    },
    token: TOKEN,
    origin: ORIGIN,
  });
  assert.equal(view.mode, "manual");
  assert.equal(view.command, manual);
  assert.equal(view.releaseVersion, "");
  assert.equal(view.releasePageUrl, "");
  assert.equal(view.centerVersion, "dev");
});

test("missing server command never makes up a release download", () => {
  const view = resolveAgentInstallView({
    agentInstall: {
      github_repo: "2Wgmqra4ZuDMex/EdgeLink",
      release_version: "v0.6.11",
      center_version: "v0.6.11",
    },
    token: TOKEN,
    origin: ORIGIN,
  });
  assert.equal(view.mode, "manual");
  assert.equal(view.command, `sh install-agent.sh --server ${ORIGIN} --token ${TOKEN}`);
  assert.doesNotMatch(view.command, /github\.com|--version|sudo/);
});

test("unknown version when the server sends no install info", () => {
  const view = resolveAgentInstallView({ token: TOKEN, origin: ORIGIN });
  assert.equal(view.mode, "manual");
  assert.equal(view.centerVersion, "");
});

test("no token means no command", () => {
  const view = resolveAgentInstallView({ installCommand: "", token: "", origin: ORIGIN });
  assert.equal(view.command, "");
});

test("buildManualInstallCommand drops sudo and uses a placeholder origin", () => {
  assert.equal(
    buildManualInstallCommand(ORIGIN, TOKEN),
    `sh install-agent.sh --server ${ORIGIN} --token ${TOKEN}`,
  );
  assert.equal(
    buildManualInstallCommand("", TOKEN),
    `sh install-agent.sh --server https://your-center-server --token ${TOKEN}`,
  );
});
