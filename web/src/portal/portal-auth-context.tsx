import {
  createContext,
  use,
  useCallback,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import {
  clearPortalAuthToken,
  portalApi,
  setPortalAuthToken,
  setPortalUnauthorizedHandler,
} from "@/portal/portal-api-client";
import type { PortalMeResponse, PortalPublicStatus } from "@/types/api";

export type PortalAuthStatus = "loading" | "unauthenticated" | "authenticated";

interface PortalAuthState {
  status: PortalAuthStatus;
  publicStatus: PortalPublicStatus | null;
  me: PortalMeResponse | null;
}

interface PortalAuthActions {
  refreshStatus: () => Promise<void>;
  refreshMe: () => Promise<PortalMeResponse | null>;
  login: (username: string, password: string) => Promise<void>;
  register: (payload: {
    username: string;
    password: string;
    email?: string;
    invite_code?: string;
  }) => Promise<void>;
  logout: () => Promise<void>;
  updateMe: (nextMe: PortalMeResponse) => void;
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
}

interface PortalAuthContextValue {
  state: PortalAuthState;
  actions: PortalAuthActions;
}

const PortalAuthContext = createContext<PortalAuthContextValue | null>(null);

export function PortalAuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<PortalAuthStatus>("loading");
  const [publicStatus, setPublicStatus] = useState<PortalPublicStatus | null>(null);
  const [me, setMe] = useState<PortalMeResponse | null>(null);

  const refreshStatus = useCallback(async () => {
    try {
      const pub = await portalApi.status();
      setPublicStatus(pub);
      try {
        const profile = await portalApi.me({ skipAuthRedirect: true });
        setMe(profile);
        setStatus("authenticated");
      } catch {
        clearPortalAuthToken();
        setMe(null);
        setStatus("unauthenticated");
      }
    } catch {
      clearPortalAuthToken();
      setMe(null);
      setStatus("unauthenticated");
    }
  }, []);

  useEffect(() => {
    setPortalUnauthorizedHandler(() => {
      setMe(null);
      setStatus("unauthenticated");
    });
    void refreshStatus();
    return () => {
      setPortalUnauthorizedHandler(null);
    };
  }, [refreshStatus]);

  const refreshMe = useCallback(async (): Promise<PortalMeResponse | null> => {
    const profile = await portalApi.me();
    setMe(profile);
    return profile;
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    const res = await portalApi.login({ username, password });
    if (res.token) {
      setPortalAuthToken(res.token);
    }
    setMe(res.user);
    setStatus("authenticated");
  }, []);

  const register = useCallback(
    async (payload: {
      username: string;
      password: string;
      email?: string;
      invite_code?: string;
    }) => {
      const res = await portalApi.register(payload);
      if (res.token) {
        setPortalAuthToken(res.token);
      }
      setMe(res.user);
      setStatus("authenticated");
    },
    [],
  );

  const logout = useCallback(async () => {
    try {
      await portalApi.logout();
    } catch {
      // Clear local session even if server session already expired.
    } finally {
      clearPortalAuthToken();
      setMe(null);
      setStatus("unauthenticated");
    }
  }, []);

  const updateMe = useCallback((nextMe: PortalMeResponse) => {
    setMe(nextMe);
  }, []);

  const changePassword = useCallback(
    async (currentPassword: string, newPassword: string) => {
      const res = await portalApi.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      if (res.token) {
        setPortalAuthToken(res.token);
      }
    },
    [],
  );

  return (
    <PortalAuthContext.Provider
      value={{
        state: { status, publicStatus, me },
        actions: {
          refreshStatus,
          refreshMe,
          login,
          register,
          logout,
          updateMe,
          changePassword,
        },
      }}
    >
      {children}
    </PortalAuthContext.Provider>
  );
}

export function usePortalAuth(): PortalAuthContextValue {
  const ctx = use(PortalAuthContext);
  if (!ctx) {
    throw new Error("usePortalAuth must be used within PortalAuthProvider");
  }
  return ctx;
}
