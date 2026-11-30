declare global {
  interface Window {
    __EDGELINK_ADMIN_PATH__?: string;
  }
}

export function normalizeAdminPath(raw?: string | null): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed || trimmed === "/") {
    return "/admin";
  }
  const withSlash = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  return withSlash.replace(/\/+$/, "") || "/admin";
}

export function getAdminBasePath(): string {
  if (typeof window !== "undefined") {
    if (typeof window.__EDGELINK_ADMIN_PATH__ === "string" && window.__EDGELINK_ADMIN_PATH__.trim() !== "") {
      return normalizeAdminPath(window.__EDGELINK_ADMIN_PATH__);
    }
    const meta = document.querySelector('meta[name="edgelink-admin-path"]')?.getAttribute("content");
    if (meta && meta.trim() !== "") {
      return normalizeAdminPath(meta);
    }
    const envPath = import.meta.env.VITE_ADMIN_PATH as string | undefined;
    if (envPath && envPath.trim() !== "") {
      return normalizeAdminPath(envPath);
    }
    const path = window.location.pathname.replace(/\/index\.html$/, "").replace(/\/+$/, "");
    if (path && path !== "/") {
      return normalizeAdminPath(path);
    }
  }
  return "/admin";
}

export function buildApiUrl(endpoint: string): string {
  const base = getAdminBasePath();
  const clean = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
  return `${base}/api${clean}`;
}

export function buildSubUrl(subToken: string, format: "clash" | "sing-box" | "uri"): string {
  const origin = typeof window !== "undefined" ? window.location.origin : "";
  return `${origin}/sub/${encodeURIComponent(subToken)}?format=${format}`;
}

export function buildInstallAgentCommand(machineToken: string): string {
  const origin = typeof window !== "undefined" ? window.location.origin : "https://your-center-server";
  return `sudo sh install-agent.sh --server ${origin} --token ${machineToken}`;
}
