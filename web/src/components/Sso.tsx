import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useI18n } from "../lib/i18n";
import type { SsoEntry, SsoRule, SsoRuleType } from "../lib/types";

/** Shortens long group paths at the front: "…/Finance/Management". */
export function shortPath(v: string, max = 46): string {
  if (v.length <= max) return v;
  const parts = v.split("/");
  let out = parts[parts.length - 1] ?? v;
  for (let i = parts.length - 2; i >= 1; i--) {
    const p = parts[i] ?? "";
    if (out.length + p.length + 2 > max) break;
    out = p + "/" + out;
  }
  return "…/" + out;
}

const typeOrder: SsoRuleType[] = ["group", "realm_role", "role", "app_role"];

/**
 * One search field for groups and roles of the identity provider. The list
 * is grouped by type, each entry carries its type label; a typed value that
 * is not in the list can be taken over as group or role.
 */
export function SsoPicker({ value, entries, onChange, invalid, types = typeOrder, typeLabel, typeHead, groupPaths = true }: {
  value: SsoRule; entries: SsoEntry[]; onChange: (r: SsoRule) => void; invalid?: boolean; types?: SsoRuleType[];
  typeLabel?: (ty: SsoRuleType) => string;
  /** Heading of a type in the list (plural). */
  typeHead?: (ty: SsoRuleType) => string;
  /** Groups are paths ("/" prefix for typed names); false for group IDs. */
  groupPaths?: boolean;
}) {
  const { t } = useI18n();
  const id = useId();
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const close = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, []);
  const q = query.trim().toLowerCase();
  const list = useMemo(() => {
    const hits = entries.filter((e) => !q || e.value.toLowerCase().includes(q) || (e.label ?? "").toLowerCase().includes(q)).slice(0, 200);
    return typeOrder.flatMap((ty) => hits.filter((e) => e.type === ty));
  }, [entries, q]);
  const exact = entries.some((e) => e.value.toLowerCase() === q);
  const free: SsoEntry[] = query.trim() && !exact
    ? typeOrder.filter((ty) => types.includes(ty)).map((ty) => ({ type: ty, value: ty === "group" && groupPaths && !query.trim().startsWith("/") ? "/" + query.trim() : query.trim(), source: "manual" }))
    : [];
  const options = [...list, ...free];
  const pick = (e: SsoEntry) => {
    onChange({ ...value, type: e.type, value: e.value, id: e.id || undefined, label: e.label || undefined,
      subgroups: e.type === "group" ? value.subgroups : undefined });
    setQuery("");
    setOpen(false);
  };
  const label = typeLabel ?? ((ty: SsoRuleType) => t(`sso.type.${ty}`));
  return (
    <div className="sso-picker" ref={box}>
      <div className={"sso-picker-input" + (invalid ? " invalid" : "")}>
        {value.value && !open && <span className="tag tag-accent">{label(value.type)}</span>}
        <input id={id} role="combobox" aria-expanded={open} aria-controls={id + "-list"} aria-label={t("sso.rule_source")}
          value={open ? query : value.label || (value.value ? shortPath(value.value) : "")} title={value.value}
          placeholder={value.value ? "" : t("sso.search")}
          onFocus={() => { setOpen(true); setActive(0); }}
          onChange={(e) => { setQuery(e.target.value); setOpen(true); setActive(0); }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(a + 1, options.length - 1)); }
            if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
            if (e.key === "Enter" && open && options[active]) { e.preventDefault(); pick(options[active]); }
            if (e.key === "Escape") setOpen(false);
          }} />
      </div>
      {open && (
        <ul className="sso-picker-list" id={id + "-list"} role="listbox">
          {options.length === 0 && <li className="muted small sso-picker-empty">{t("sso.no_entries")}</li>}
          {options.map((e, i) => {
            const prev = options[i - 1];
            const head = !prev || prev.type !== e.type || (e.source === "manual" && prev.source !== "manual");
            return (
              <li key={e.type + e.value + e.source} role="option" aria-selected={i === active}>
                {head && <div className="sso-picker-head">{e.source === "manual" ? t("sso.take_over") : typeHead ? typeHead(e.type) : t(`sso.types.${e.type}`)}</div>}
                <button type="button" className={"sso-picker-option" + (i === active ? " active" : "")} title={e.value}
                  onMouseEnter={() => setActive(i)} onMouseDown={(ev) => ev.preventDefault()} onClick={() => pick(e)}>
                  <span className="tag">{label(e.type)}</span>
                  <span className="sso-picker-value">{e.label ? <>{e.label} <span className="muted small">{e.value}</span></> : shortPath(e.value, 60)}</span>
                  {e.source === "seen" && <span className="muted small">{t("sso.seen")}</span>}
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/**
 * Re-authentication at the identity provider in a popup window. The popup
 * reports the result through a BroadcastChannel (the opener reference is
 * lost when the popup navigates to the provider).
 */
export function ssoStepUp(cancel: { current: (() => void) | null }): Promise<{ ok: boolean; code?: string; blocked?: boolean }> {
  return new Promise((resolve) => {
    const ch = new BroadcastChannel("cbm-auth");
    let done = false;
    const finish = (r: { ok: boolean; code?: string; blocked?: boolean }) => {
      if (done) return;
      done = true;
      ch.close();
      resolve(r);
    };
    cancel.current = () => finish({ ok: false, code: "SSO_CANCELLED" });
    ch.onmessage = (e: MessageEvent<{ type: string; ok: boolean; code?: string }>) => {
      if (e.data?.type === "stepup") finish({ ok: e.data.ok, code: e.data.code });
    };
    // No polling of w.closed: after the cross-origin navigation the opener
    // sees the window as closed (Cross-Origin-Opener-Policy).
    const w = window.open("/auth/oidc/login?purpose=stepup", "cbm-stepup", "popup,width=520,height=720");
    if (!w) finish({ ok: false, blocked: true });
  });
}
