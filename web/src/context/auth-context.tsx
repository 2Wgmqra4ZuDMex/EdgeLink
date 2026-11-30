import { createContext, use, useCallback, useEffect, useState, type ReactNode } from "react";
import {
  api,
  clearAuthToken,
  setAuthToken,
  setUnauthorizedHandler,
} from "@/lib/api-client";

export type AuthStatus = "loading" | "setup" | "unauthenticated" | "authenticated";

interface AuthState {
  status: AuthStatus;
  username: string | null;
  prefillUsername: string;
}

interface AuthActions {
  refreshStatus: () => Promise<void>;
  markSetupComplete: (username: string) => void;
  login: (username: string, password: string, totpCode: string) => Promise<void>;
  logout: () => Promise<void>;
}

interface AuthContextValue {
  state: AuthState;
  actions: AuthActions;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [username, setUsername] = useState<string | null>(null);
  const [prefillUsername, setPrefillUsername] = useState("");

  const refreshStatus = useCallback(async () => {
    try {
      const authStatus = await api.auth.status();
      if (!authStatus.initialized) {
        clearAuthToken();
        setUsername(null);
        setStatus("setup");
        return;
      }
      try {
        await api.machines.list();
        setStatus("authenticated");
      } catch {
        clearAuthToken();
        setUsername(null);
        setStatus("unauthenticated");
      }
    } catch {
      setStatus("unauthenticated");
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUsername(null);
      setStatus("unauthenticated");
    });
    void refreshStatus();
    return () => {
      setUnauthorizedHandler(null);
    };
  }, [refreshStatus]);

  const markSetupComplete = useCallback((user: string) => {
    setPrefillUsername(user);
    setStatus("unauthenticated");
  }, []);

  const login = useCallback(async (user: string, password: string, totpCode: string) => {
    const res = await api.auth.login({
      username: user,
      password,
      totp_code: totpCode,
    });
    if (res.token) {
      setAuthToken(res.token);
    }
    setUsername(res.username || user);
    setStatus("authenticated");
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.auth.logout();
    } catch {
      // Clear local session state even if server already expired the token.
    } finally {
      clearAuthToken();
      setUsername(null);
      setStatus("unauthenticated");
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{
        state: { status, username, prefillUsername },
        actions: { refreshStatus, markSetupComplete, login, logout },
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = use(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return ctx;
}
