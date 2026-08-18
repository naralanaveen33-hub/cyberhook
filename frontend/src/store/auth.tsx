import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { api, tokens } from "@/api/client";
import type { User, UserRole } from "@/types";

interface AuthValue {
  user: User | null;
  loading: boolean;
  signIn(email: string, password: string): Promise<void>;
  signUp(email: string, username: string, password: string): Promise<void>;
  signOut(): Promise<void>;
  atLeast(role: UserRole): boolean;
}

const RANK: Record<UserRole, number> = { viewer: 0, analyst: 1, admin: 2 };
const AuthCtx = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!tokens.access) {
      setLoading(false);
      return;
    }
    api
      .get<User>("/auth/me")
      .then(setUser)
      .catch(() => tokens.clear())
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    const onSignedOut = () => setUser(null);
    window.addEventListener("cs:signed-out", onSignedOut);
    return () => window.removeEventListener("cs:signed-out", onSignedOut);
  }, []);

  const signIn = useCallback(async (email: string, password: string) => {
    const res = await api.post<{ access_token: string; refresh_token: string; user: User }>(
      "/auth/login",
      { email, password },
    );
    tokens.set(res.access_token, res.refresh_token);
    setUser(res.user);
  }, []);

  const signUp = useCallback(async (email: string, username: string, password: string) => {
    const res = await api.post<{ access_token: string; refresh_token: string; user: User }>(
      "/auth/register",
      { email, username, password },
    );
    tokens.set(res.access_token, res.refresh_token);
    setUser(res.user);
  }, []);

  const signOut = useCallback(async () => {
    try {
      if (tokens.refresh) await api.post("/auth/logout", { refresh_token: tokens.refresh });
    } catch {
      /* signing out locally matters more than the server round-trip */
    }
    tokens.clear();
    setUser(null);
  }, []);

  const value = useMemo<AuthValue>(
    () => ({
      user,
      loading,
      signIn,
      signUp,
      signOut,
      atLeast: (role) => (user ? RANK[user.role] >= RANK[role] : false),
    }),
    [user, loading, signIn, signUp, signOut],
  );

  return <AuthCtx.Provider value={value}>{children}</AuthCtx.Provider>;
}

export function useAuth(): AuthValue {
  const ctx = useContext(AuthCtx);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
