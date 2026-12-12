import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api, onUnauthorized, setCsrfToken } from "./api";
import { useI18n } from "./i18n";
import type { SessionView, Theme } from "./types";

interface SessionCtx {
  session: SessionView | null;
  refresh: () => Promise<SessionView | null>;
  apply: (s: SessionView) => void;
  clear: () => void;
}

const Ctx = createContext<SessionCtx | null>(null);

export function applyTheme(theme: Theme | undefined): void {
  const t = theme ?? "dark";
  const resolved = t === "system" ? (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : t;
  document.documentElement.dataset.theme = resolved;
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<SessionView | null>(null);
  const { setLang } = useI18n();

  const apply = useCallback(
    (s: SessionView) => {
      setCsrfToken(s.csrf_token);
      setSession(s);
      applyTheme(s.user?.theme);
      const lang = s.user?.language || s.default_language;
      if (lang === "de" || lang === "en") setLang(lang);
    },
    [setLang],
  );

  const refresh = useCallback(async () => {
    const s = await api.get<SessionView>("/api/v1/auth/session");
    apply(s);
    return s;
  }, [apply]);

  const clear = useCallback(() => {
    setCsrfToken("");
    setSession((prev) => (prev ? { ...prev, authenticated: false, user: undefined, csrf_token: undefined } : prev));
  }, []);

  useEffect(() => {
    refresh().catch(() => setSession({ authenticated: false, initialized: true, application_name: "Cloud Backup Manager", default_language: "de", passkeys_available: false }));
    onUnauthorized(() => clear());
    return () => onUnauthorized(null);
  }, [refresh, clear]);

  return <Ctx.Provider value={{ session, refresh, apply, clear }}>{children}</Ctx.Provider>;
}

export function useSession(): SessionCtx {
  const v = useContext(Ctx);
  if (!v) throw new Error("SessionProvider missing");
  return v;
}

export function useUser() {
  const { session } = useSession();
  const user = session?.user;
  return {
    user,
    isAdmin: user?.role === "administrator",
    isOperator: user?.role === "administrator" || user?.role === "operator",
  };
}
