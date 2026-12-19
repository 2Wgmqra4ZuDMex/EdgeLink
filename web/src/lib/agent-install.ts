import type { AgentInstallInfo } from "@/types/api";

export const PLACEHOLDER_INSTALL_ORIGIN = "https://your-center-server";

export type AgentInstallMode = "release" | "manual";

/**
 * Why the command is the manual form. The first three mirror the Center
 * Node's manual_reason; command_missing covers a response without a command.
 */
export type ManualInstallReason =
  | ""
  | "version_unknown"
  | "version_not_release"
  | "invalid_release_repo"
  | "command_missing";

export interface AgentInstallView {
  /** Exactly what the dialog shows and what 「复制安装命令」 copies. */
  command: string;
  mode: AgentInstallMode;
  githubRepo: string;
  releaseVersion: string;
  releasePageUrl: string;
  /** Center Node build version as reported by the server; "" when unknown. */
  centerVersion: string;
  /** "" in release mode. */
  manualReason: ManualInstallReason;
}

export interface AgentInstallInput {
  installCommand?: string | null;
  agentInstall?: AgentInstallInfo | null;
  token: string;
  origin: string;
}

/** Manual form: expects install-agent.sh in the current directory, run as root. */
export function buildManualInstallCommand(origin: string, token: string): string {
  const server = origin.trim() || PLACEHOLDER_INSTALL_ORIGIN;
  return `sh install-agent.sh --server ${server} --token ${token}`;
}

/**
 * The Center Node builds the command because only it knows its own release
 * version. The UI never assembles a GitHub download itself; without a server
 * command it falls back to the manual form.
 */
export function resolveAgentInstallView(input: AgentInstallInput): AgentInstallView {
  const info = input.agentInstall ?? null;
  const serverCommand = (input.installCommand ?? "").trim();
  const githubRepo = info?.github_repo?.trim() ?? "";
  const releaseVersion = info?.release_version?.trim() ?? "";
  const centerVersion = info?.center_version?.trim() ?? "";
  const token = input.token.trim();
  const manualReason = resolveManualReason({
    serverReason: info?.manual_reason ?? "",
    serverCommand,
    githubRepo,
    releaseVersion,
    centerVersion,
  });

  if (manualReason === "") {
    return {
      command: serverCommand,
      mode: "release",
      githubRepo,
      releaseVersion,
      releasePageUrl: `https://github.com/${githubRepo}/releases/tag/${releaseVersion}`,
      centerVersion,
      manualReason,
    };
  }

  return {
    command: serverCommand || (token ? buildManualInstallCommand(input.origin, token) : ""),
    mode: "manual",
    githubRepo,
    releaseVersion: "",
    releasePageUrl: "",
    centerVersion,
    manualReason,
  };
}

const STABLE_RELEASE_TAG = /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const SERVER_MANUAL_REASONS: readonly string[] = [
  "version_unknown",
  "version_not_release",
  "invalid_release_repo",
];

function resolveManualReason(input: {
  serverReason: string;
  serverCommand: string;
  githubRepo: string;
  releaseVersion: string;
  centerVersion: string;
}): ManualInstallReason {
  if (SERVER_MANUAL_REASONS.includes(input.serverReason)) {
    return input.serverReason as ManualInstallReason;
  }
  // Same order as the Center Node, for responses without manual_reason.
  if (!input.centerVersion) {
    return "version_unknown";
  }
  if (!STABLE_RELEASE_TAG.test(input.centerVersion)) {
    return "version_not_release";
  }
  if (!input.githubRepo) {
    return "invalid_release_repo";
  }
  if (!input.serverCommand || !input.releaseVersion) {
    return "command_missing";
  }
  return "";
}

export interface ManualInstallNoticePart {
  text: string;
  code?: boolean;
}

export interface ManualInstallNotice {
  title: string;
  body: ManualInstallNoticePart[];
}

/** Notice shown above a manual command; null in release mode. */
export function manualInstallNotice(view: AgentInstallView): ManualInstallNotice | null {
  const repoArg = view.githubRepo || "<OWNER>/<REPO>";
  const placeScript: ManualInstallNoticePart = {
    text: "请先把 install-agent.sh 放到服务器的当前目录，再执行下方命令；可追加 ",
  };
  const fromRelease: ManualInstallNoticePart = {
    text: " 从指定的发布页安装边缘节点程序和 sing-box。",
  };
  const anyVersionArgs: ManualInstallNoticePart = {
    text: `--github-repo ${repoArg} --version <vX.Y.Z> --install-singbox`,
    code: true,
  };

  switch (view.manualReason) {
    case "":
      return null;
    case "invalid_release_repo":
      return {
        title: "发布仓库配置无效",
        body: [
          {
            text: `中心节点版本 ${view.centerVersion} 是正式发布版本，但中心节点的发布仓库配置不是 owner/repo 形式，因此没有生成一键下载命令。请把环境变量 `,
          },
          { text: "RELEASE_REPO", code: true },
          { text: "（或 " },
          { text: "EDGELINK_RELEASE_REPO", code: true },
          {
            text: "）改成 owner/repo 形式（不带 https://github.com/ 前缀），重启中心节点后重新创建；或者先把 install-agent.sh 放到服务器的当前目录，再执行下方命令，并追加 ",
          },
          {
            text: `--github-repo <OWNER>/<REPO> --version ${view.centerVersion} --install-singbox`,
            code: true,
          },
          { text: "。" },
        ],
      };
    case "version_not_release":
      return {
        title: `中心节点版本 ${view.centerVersion} 不是正式发布版本`,
        body: [
          { text: "无法确定对应的 GitHub 发布页，因此没有生成一键下载命令。" },
          placeScript,
          anyVersionArgs,
          fromRelease,
        ],
      };
    case "version_unknown":
      return {
        title: "中心节点版本未知",
        body: [
          { text: "中心节点没有报告自己的版本，无法确定对应的 GitHub 发布页，因此没有生成一键下载命令。" },
          placeScript,
          anyVersionArgs,
          fromRelease,
        ],
      };
    case "command_missing":
      return {
        title: "中心节点没有返回一键安装命令",
        body: [placeScript, anyVersionArgs, fromRelease],
      };
  }
}
