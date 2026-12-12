import { useEffect, useId, useMemo, useRef, useState } from "react";
import { api, ApiError } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import type { Role, SsoEntry, SsoRule, SsoRuleType, SsoSettings } from "../lib/types";
import { useToast } from "./Toast";
import { Alert, Button } from "./ui";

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

const typeOrder: SsoRuleType[] = ["group", "role", "realm_role"];

/**
 * One search field for groups and roles of the identity provider. The list
 * is grouped by type, each entry carries its type label; a typed value that
 * is not in the list can be taken over as group or role.
 */
export function SsoPicker({ value, entries, onChange, invalid }: {
  value: SsoRule; entries: SsoEntry[]; onChange: (r: SsoRule) => void; invalid?: boolean;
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
    const hits = entries.filter((e) => !q || e.value.toLowerCase().includes(q)).slice(0, 200);
    return typeOrder.flatMap((ty) => hits.filter((e) => e.type === ty));
  }, [entries, q]);
  const exact = entries.some((e) => e.value.toLowerCase() === q);
  const free: SsoEntry[] = query.trim() && !exact
    ? typeOrder.map((ty) => ({ type: ty, value: ty === "group" && !query.trim().startsWith("/") ? "/" + query.trim() : query.trim(), source: "manual" }))
    : [];
  const options = [...list, ...free];
  const pick = (e: SsoEntry) => {
    onChange({ ...value, type: e.type, value: e.value, id: e.id || undefined, subgroups: e.type === "group" ? value.subgroups : undefined });
    setQuery("");
    setOpen(false);
  };
  const label = (ty: SsoRuleType) => t(`sso.type.${ty}`);
  return (
    <div className="sso-picker" ref={box}>
      <div className={"sso-picker-input" + (invalid ? " invalid" : "")}>
        {value.value && !open && <span className="tag tag-accent">{label(value.type)}</span>}
        <input id={id} role="combobox" aria-expanded={open} aria-controls={id + "-list"} aria-label={t("sso.rule_source")}
          value={open ? query : value.value ? shortPath(value.value) : ""} title={value.value}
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
                {head && <div className="sso-picker-head">{e.source === "manual" ? t("sso.take_over") : t(`sso.types.${e.type}`)}</div>}
                <button type="button" className={"sso-picker-option" + (i === active ? " active" : "")} title={e.value}
                  onMouseEnter={() => setActive(i)} onMouseDown={(ev) => ev.preventDefault()} onClick={() => pick(e)}>
                  <span className="tag">{label(e.type)}</span>
                  <span className="sso-picker-value">{shortPath(e.value, 60)}</span>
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

/** Rule rows "group/role → application role" with a plus button. */
export function SsoRules({ form, rules, onChange, errors }: {
  /** The entered (unsaved) settings: the list is read with them. */
  form: SsoSettings; rules: SsoRule[]; onChange: (r: SsoRule[]) => void; errors: Record<string, string>;
}) {
  const { t, tryT } = useI18n();
  const [entries, setEntries] = useState<SsoEntry[]>([]);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const latest = useRef({ form, rules, onChange });
  latest.current = { form, rules, onChange };
  const load = async (refresh = false) => {
    setBusy(true);
    try {
      const r = await api.post<{ entries: SsoEntry[]; warnings: string[]; rules: SsoRule[] }>(
        "/api/v1/sso/directory" + (refresh ? "?refresh=1" : ""), latest.current.form);
      setEntries(r.entries);
      setWarnings(r.warnings);
      // Groups renamed at the provider keep their rule (matched by ID).
      const names = new Map(r.rules.filter((x) => x.id).map((x) => [x.type + "\x00" + x.id, x.value]));
      const cur = latest.current.rules;
      const next = cur.map((x) => (x.id && names.get(x.type + "\x00" + x.id) && names.get(x.type + "\x00" + x.id) !== x.value
        ? { ...x, value: names.get(x.type + "\x00" + x.id)! } : x));
      if (next.some((x, i) => x !== cur[i])) latest.current.onChange(next);
    } catch {
      setEntries([]);
    } finally {
      setBusy(false);
    }
  };
  // Reads again when the connection data change (after a short pause).
  useEffect(() => {
    const timer = window.setTimeout(() => { void load(); }, 600);
    return () => window.clearTimeout(timer);
  }, [form.issuer, form.client_id, form.client_secret, form.directory]);
  // Known groups/roles whose ID points to a deleted entry are marked.
  const known = new Set(entries.filter((e) => e.source === "directory").map((e) => e.type + "\x00" + e.id));
  const hasDirectory = entries.some((e) => e.source === "directory");
  const set = (i: number, r: SsoRule) => onChange(rules.map((x, j) => (j === i ? r : x)));
  const roles: Role[] = ["administrator", "operator", "viewer"];
  return (
    <div className="sso-rules">
      <div className="sso-rules-head">
        <div>
          <strong>{t("sso.rules")}</strong>
          <p className="field-hint">{t("sso.rules_hint")}</p>
        </div>
        <Button type="button" className="btn-small" variant="ghost" onClick={() => load(true)} busy={busy}>{t("sso.reload")}</Button>
      </div>
      {!form.directory && <p className="field-hint sso-seen-hint">{t("sso.seen_only")}</p>}
      {warnings.filter((w) => w !== "NOT_KEYCLOAK" && !realmOnly(w)).length > 0 && (
        <Alert kind="warning" title={t("sso.directory_warning")}>
          <DirectoryWarnings warnings={warnings.filter((w) => !realmOnly(w))} />
        </Alert>
      )}
      {warnings.some(realmOnly) && <p className="field-hint sso-seen-hint">{t("sso.realm_roles_unreadable")}</p>}
      {errors.rules && <p className="field-error">{tryT("fieldmsg." + errors.rules) ?? errors.rules}</p>}
      <div className="sso-rule-list">
        {rules.map((r, i) => (
          <div className="sso-rule" key={i}>
            <SsoPicker value={r} entries={entries} onChange={(x) => set(i, x)} invalid={!!errors["rules." + i]} />
            <label className={"sso-sub" + (r.type === "group" ? "" : " hidden")}>
              <input type="checkbox" checked={!!r.subgroups} disabled={r.type !== "group"} onChange={(e) => set(i, { ...r, subgroups: e.target.checked })} />
              {t("sso.subgroups")}
            </label>
            <span className="sso-arrow" aria-hidden="true">→</span>
            <select aria-label={t("users.role")} value={r.role} onChange={(e) => set(i, { ...r, role: e.target.value as Role })}>
              {roles.map((x) => <option key={x} value={x}>{t(`role.${x}`)}</option>)}
            </select>
            <button type="button" className="icon-btn" aria-label={t("sso.remove_rule")} title={t("sso.remove_rule")}
              onClick={() => onChange(rules.filter((_, j) => j !== i))}>
              <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" /></svg>
            </button>
            {r.id && hasDirectory && !known.has(r.type + "\x00" + r.id) && <p className="field-error sso-rule-note">{t("sso.deleted")}</p>}
            {errors["rules." + i] && <p className="field-error sso-rule-note">{tryT("fieldmsg." + errors["rules." + i]) ?? errors["rules." + i]}</p>}
          </div>
        ))}
      </div>
      <Button type="button" className="btn-small" onClick={() => onChange([...rules, { type: "group", value: "", role: "viewer" }])}>
        + {t("sso.add_rule")}
      </Button>
    </div>
  );
}

/** Checks discovery of the entered (unsaved) settings. */
export function SsoTest({ value }: { value: Record<string, unknown> }) {
  const { t, tryT } = useI18n();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [dir, setDir] = useState<{ groups: number; roles: number; warnings: string[] } | null>(null);
  const run = async () => {
    setBusy(true);
    setError("");
    setDir(null);
    try {
      const r = await api.post<{ directory?: { groups: number; roles: number; warnings: string[] } }>("/api/v1/sso/test", value);
      if (r.directory) setDir(r.directory);
      else toast(t("sso.test_ok"));
    } catch (e) {
      setError(e instanceof ApiError && e.code === "SSO_TEST_FAILED"
        ? (e.detail?.reason === "SSO_TARGET_BLOCKED" ? t("error.SSO_TARGET_BLOCKED") : `${t("error.SSO_TEST_FAILED")} ${e.message}`)
        : errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="field-actions">
      <Button type="button" onClick={run} busy={busy}>{t("sso.test")}</Button>
      {error && <Alert kind="error">{error}</Alert>}
      {dir && (
        <Alert kind={dir.warnings.some((w) => !realmOnly(w)) ? "warning" : "success"} title={t("sso.test_ok")}>
          <p>{t("sso.test_directory", { groups: dir.groups, roles: dir.roles })}</p>
          {dir.warnings.some((w) => !realmOnly(w)) && <DirectoryWarnings warnings={dir.warnings.filter((w) => !realmOnly(w))} />}
          {dir.warnings.some(realmOnly) && <p className="small muted">{t("sso.realm_roles_unreadable")}</p>}
        </Alert>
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
    const w = window.open("/api/v1/auth/oidc/start?purpose=stepup", "cbm-stepup", "popup,width=520,height=720");
    if (!w) finish({ ok: false, blocked: true });
  });
}

/** Realm roles need view-realm; without it only client roles and groups are listed. */
const realmOnly = (w: string) => w.startsWith("REALM_ROLES:") && w.includes("HTTP 403");

/** Explains what could not be read from the provider. */
function DirectoryWarnings({ warnings }: { warnings: string[] }) {
  const { t, tryT } = useI18n();
  return (
    <>
      <ul className="plain small">{warnings.filter((w) => w !== "NOT_KEYCLOAK").map((w) => {
        const [part, ...rest] = w.split(":");
        return <li key={w}>{tryT("sso.part." + part) ?? part}: {rest.join(":")}</li>;
      })}</ul>
      {warnings.some((w) => w.includes("HTTP 401")) && <p className="small">{t("sso.directory_401")}</p>}
      {["GROUPS", "CLIENT_ROLES", "REALM_ROLES"].filter((p) => warnings.some((w) => w.startsWith(p + ":") && w.includes("HTTP 403")))
        .map((p) => <p key={p} className="small">{t(`sso.directory_403_${p}` as "sso.directory_403_GROUPS")}</p>)}
    </>
  );
}
