import type {
  PortalAuthResponse,
  PortalChangePasswordResponse,
  PortalMeResponse,
  PortalNodeStatus,
  PortalPublicStatus,
  PortalResetSubTokenResponse,
} from "@/types/api";

function normalizePortalBasePath(raw?: string | null): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed || trimmed === "/") {
    return "/portal";
  }
  const withSlash = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  return withSlash.replace(/\/+$/, "") || "/portal";
}

function getPortalBasePath(): string {
  if (typeof window !== "undefined") {
    const win = window as Window & { __EDGELINK_PORTAL_PATH__?: string };
    if (
      typeof win.__EDGELINK_PORTAL_PATH__ === "string" &&
      win.__EDGELINK_PORTAL_PATH__.trim() !== ""
    ) {
      return normalizePortalBasePath(win.__EDGELINK_PORTAL_PATH__);
    }
    const meta = document
      .querySelector('meta[name="edgelink-portal-path"]')
      ?.getAttribute("content");
    if (meta && meta.trim() !== "") {
      return normalizePortalBasePath(meta);
    }
    const envPath = import.meta.env?.VITE_PORTAL_PATH as string | undefined;
    if (envPath && envPath.trim() !== "") {
      return normalizePortalBasePath(envPath);
    }
    const path = window.location.pathname
      .replace(/\/index\.html$/, "")
      .replace(/\/+$/, "");
    if (path && path !== "/") {
      return normalizePortalBasePath(path);
    }
  }
  return "/portal";
}

function buildPortalApiUrl(endpoint: string): string {
  const base = getPortalBasePath();
  const clean = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
  return `${base}/api${clean}`;
}

const PORTAL_TOKEN_STORAGE_KEY = "edgelink_portal_token";

let memoryPortalToken: string | null = null;
let portalUnauthorizedHandler: (() => void) | null = null;

export class PortalApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "PortalApiError";
    this.status = status;
  }
}

export function setPortalUnauthorizedHandler(handler: (() => void) | null): void {
  portalUnauthorizedHandler = handler;
}

export function getPortalAuthToken(): string | null {
  if (memoryPortalToken) {
    return memoryPortalToken;
  }
  try {
    const stored = window.sessionStorage.getItem(PORTAL_TOKEN_STORAGE_KEY);
    if (stored) {
      memoryPortalToken = stored;
      return stored;
    }
  } catch {
    // Ignore storage access errors.
  }
  return null;
}

export function setPortalAuthToken(token: string): void {
  memoryPortalToken = token;
  try {
    window.sessionStorage.setItem(PORTAL_TOKEN_STORAGE_KEY, token);
  } catch {
    // Ignore storage access errors.
  }
}

export function clearPortalAuthToken(): void {
  memoryPortalToken = null;
  try {
    window.sessionStorage.removeItem(PORTAL_TOKEN_STORAGE_KEY);
  } catch {
    // Ignore storage access errors.
  }
}

interface PortalRequestOptions extends RequestInit {
  skipAuthRedirect?: boolean;
}

async function portalRequest<T>(
  endpoint: string,
  options: PortalRequestOptions = {},
): Promise<T> {
  const { skipAuthRedirect, headers: extraHeaders, ...init } = options;
  const headers = new Headers(extraHeaders);

  if (init.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const token = getPortalAuthToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(buildPortalApiUrl(endpoint), {
    ...init,
    headers,
    credentials: "same-origin",
  });

  const text = await response.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }

  if (!response.ok) {
    if (response.status === 401) {
      clearPortalAuthToken();
      if (!skipAuthRedirect && portalUnauthorizedHandler) {
        portalUnauthorizedHandler();
      }
    }
    const errMsg =
      typeof parsed === "object" &&
      parsed !== null &&
      "error" in parsed &&
      typeof (parsed as { error: unknown }).error === "string"
        ? (parsed as { error: string }).error
        : `HTTP ${response.status}`;
    throw new PortalApiError(response.status, errMsg);
  }

  return parsed as T;
}

export const portalApi = {
  status: () =>
    portalRequest<PortalPublicStatus>("/status", { skipAuthRedirect: true }),
  register: (payload: {
    username: string;
    password: string;
    email?: string;
    invite_code?: string;
  }) =>
    portalRequest<PortalAuthResponse>("/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
      skipAuthRedirect: true,
    }),
  login: (payload: { username: string; password: string }) =>
    portalRequest<PortalAuthResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
      skipAuthRedirect: true,
    }),
  logout: () =>
    portalRequest<{ ok: boolean }>("/auth/logout", {
      method: "POST",
      skipAuthRedirect: true,
    }),
  me: (opts?: { skipAuthRedirect?: boolean }) =>
    portalRequest<PortalMeResponse>("/me", opts),
  nodes: () => portalRequest<PortalNodeStatus[]>("/nodes"),
  resetSubToken: () =>
    portalRequest<PortalResetSubTokenResponse>("/me/reset-sub-token", {
      method: "POST",
    }),
  changePassword: (payload: { current_password: string; new_password: string }) =>
    portalRequest<PortalChangePasswordResponse>("/me/change-password", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};
