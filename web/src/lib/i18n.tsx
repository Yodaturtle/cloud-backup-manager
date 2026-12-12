import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { de, type MessageKey } from "../locales/de";
import { en } from "../locales/en";
import type { Language } from "./types";

const catalogs: Record<Language, Record<MessageKey, string>> = { de, en };

export type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;

interface I18n {
  lang: Language;
  setLang: (l: Language) => void;
  t: Translate;
  /** Translates a dynamic key (e.g. an error code) or returns undefined. */
  tryT: (key: string, vars?: Record<string, string | number>) => string | undefined;
}

const Ctx = createContext<I18n | null>(null);

function interpolate(s: string, vars?: Record<string, string | number>): string {
  if (!vars) return s;
  return s.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
}

export function I18nProvider({ children, initial }: { children: ReactNode; initial: Language }) {
  const [lang, setLangState] = useState<Language>(initial);
  const setLang = useCallback((l: Language) => {
    setLangState(l);
    document.documentElement.lang = l;
  }, []);
  const value = useMemo<I18n>(() => {
    const cat = catalogs[lang];
    const tryT = (key: string, vars?: Record<string, string | number>) => {
      const s = (cat as Record<string, string>)[key];
      return s === undefined ? undefined : interpolate(s, vars);
    };
    return { lang, setLang, t: (key, vars) => interpolate(cat[key], vars), tryT };
  }, [lang, setLang]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useI18n(): I18n {
  const v = useContext(Ctx);
  if (!v) throw new Error("I18nProvider missing");
  return v;
}

/** Picks the initial language: user setting, then browser, then English. */
export function detectLanguage(): Language {
  const nav = typeof navigator !== "undefined" ? navigator.language.toLowerCase() : "en";
  return nav.startsWith("de") ? "de" : "en";
}
