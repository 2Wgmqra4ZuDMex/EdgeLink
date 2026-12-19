import test from "node:test";
import assert from "node:assert/strict";
import {
  buildManualInstallCommand,
  manualInstallNotice,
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
  assert.equal(view.manualReason, "command_missing");
  assert.equal(manualInstallNotice(view)?.title, "中心节点没有返回一键安装命令");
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

const MANUAL = `sh install-agent.sh --server ${ORIGIN} --token ${TOKEN}`;
const noticeText = (view: ReturnType<typeof resolveAgentInstallView>) => {
  const notice = manualInstallNotice(view);
  assert.ok(notice, "manual view must carry a notice");
  return { title: notice.title, body: notice.body.map((part) => part.text).join("") };
};

test("server manual_reason invalid_release_repo: release version is real, the repo setting is wrong", () => {
  const view = resolveAgentInstallView({
    installCommand: MANUAL,
    agentInstall: {
      github_repo: "",
      center_version: "v0.6.11",
      manual_reason: "invalid_release_repo",
    },
    token: TOKEN,
    origin: ORIGIN,
  });
  assert.equal(view.mode, "manual");
  assert.equal(view.manualReason, "invalid_release_repo");
  assert.equal(view.command, MANUAL);
  const { title, body } = noticeText(view);
  assert.equal(title, "发布仓库配置无效");
  assert.doesNotMatch(title + body, /不是正式发布版本|版本未知/);
  assert.match(body, /v0\.6\.11 是正式发布版本/);
  assert.match(body, /RELEASE_REPO/);
  assert.match(body, /--version v0\.6\.11 --install-singbox/);
});

test("release version without a repo is never shown as a release, even without manual_reason", () => {
  const view = resolveAgentInstallView({
    installCommand: MANUAL,
    agentInstall: { github_repo: "", release_version: "v0.6.11", center_version: "v0.6.11" },
    token: TOKEN,
    origin: ORIGIN,
  });
  assert.equal(view.mode, "manual");
  assert.equal(view.manualReason, "invalid_release_repo");
  assert.equal(view.releasePageUrl, "");
  assert.equal(noticeText(view).title, "发布仓库配置无效");
});

test("stable version without a repo and an old server (no manual_reason) is a repo problem", () => {
  const view = resolveAgentInstallView({
    installCommand: MANUAL,
    agentInstall: { github_repo: "", center_version: "v0.6.11" },
    token: TOKEN,
    origin: ORIGIN,
  });
  assert.equal(view.manualReason, "invalid_release_repo");
});

test("version_not_release notice names the version and keeps the repo hint", () => {
  const view = resolveAgentInstallView({
    installCommand: MANUAL,
    agentInstall: {
      github_repo: "2Wgmqra4ZuDMex/EdgeLink",
      center_version: "dev",
      manual_reason: "version_not_release",
    },
    token: TOKEN,
    origin: ORIGIN,
  });
  assert.equal(view.manualReason, "version_not_release");
  const { title, body } = noticeText(view);
  assert.equal(title, "中心节点版本 dev 不是正式发布版本");
  assert.match(body, /--github-repo 2Wgmqra4ZuDMex\/EdgeLink --version <vX\.Y\.Z> --install-singbox/);
  assert.doesNotMatch(body, /RELEASE_REPO/);
});

test("version_unknown notice does not claim a version", () => {
  for (const agentInstall of [
    { github_repo: "2Wgmqra4ZuDMex/EdgeLink", center_version: "", manual_reason: "version_unknown" as const },
    { github_repo: "2Wgmqra4ZuDMex/EdgeLink", center_version: "" },
    undefined,
  ]) {
    const view = resolveAgentInstallView({ installCommand: MANUAL, agentInstall, token: TOKEN, origin: ORIGIN });
    assert.equal(view.manualReason, "version_unknown");
    const { title, body } = noticeText(view);
    assert.equal(title, "中心节点版本未知");
    assert.doesNotMatch(body, /RELEASE_REPO|是正式发布版本/);
  }
});

test("dev version without manual_reason (old server) is version_not_release", () => {
  const view = resolveAgentInstallView({
    installCommand: MANUAL,
    agentInstall: { github_repo: "", center_version: "dev" },
    token: TOKEN,
    origin: ORIGIN,
  });
  assert.equal(view.manualReason, "version_not_release");
  assert.match(noticeText(view).body, /--github-repo <OWNER>\/<REPO>/);
});

test("server manual_reason wins over the UI's own guess", () => {
  // Only the Center Node validates repository names in full; the UI must not
  // second-guess its reason (here it would otherwise say command_missing).
  const view = resolveAgentInstallView({
    installCommand: MANUAL,
    agentInstall: {
      github_repo: "acme/EdgeLink",
      center_version: "v0.6.11",
      manual_reason: "invalid_release_repo",
    },
    token: TOKEN,
    origin: ORIGIN,
  });
  assert.equal(view.manualReason, "invalid_release_repo");
  assert.equal(noticeText(view).title, "发布仓库配置无效");
});

test("release view has no manual notice", () => {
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
  assert.equal(view.manualReason, "");
  assert.equal(manualInstallNotice(view), null);
});
