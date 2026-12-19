import type { AgentInstallInfo } from "@/types/api";

export const PLACEHOLDER_INSTALL_ORIGIN = "https://your-center-server";

export type AgentInstallMode = "release" | "manual";

export interface AgentInstallView {
  /** Exactly what the dialog shows and what 「复制安装命令」 copies. */
  command: string;
  mode: AgentInstallMode;
  githubRepo: string;
  releaseVersion: string;
  releasePageUrl: string;
  /** Center Node build version as reported by the server; "" when unknown. */
  centerVersion: string;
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

  if (serverCommand && githubRepo && releaseVersion) {
    return {
      command: serverCommand,
      mode: "release",
      githubRepo,
      releaseVersion,
      releasePageUrl: `https://github.com/${githubRepo}/releases/tag/${releaseVersion}`,
      centerVersion,
    };
  }

  return {
    command: serverCommand || (token ? buildManualInstallCommand(input.origin, token) : ""),
    mode: "manual",
    githubRepo,
    releaseVersion: "",
    releasePageUrl: "",
    centerVersion,
  };
}
