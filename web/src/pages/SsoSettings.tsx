import { useEffect, useMemo, useRef, useState } from "react";
import { ActionBar } from "../components/Overflow";
import { SsoPicker, shortPath } from "../components/Sso";
import { useToast } from "../components/Toast";
import { Alert, Button, Checkbox, Dialog, Facts, Field, Select } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { Role, Settings, SsoCheck, SsoEntry, SsoProvider, SsoRule, SsoRuleType, SsoSettings, SsoSyncResult, SsoTestResult } from "../lib/types";
import { OrphansDialog, PrecreateDialog } from "./SsoAccounts";
import { CopyRow, SecretField } from "./MailSettings";
import { SectionForm } from "./Settings";

type Form = SsoSettings & Record<string, unknown>;

/** Rule types offered per provider profile, in this order. */
export function ruleTypes(p: SsoProvider): SsoRuleType[] {
  if (p === "entra") return ["group", "app_role"];
  if (p === "generic") return ["group", "role"];
  return ["group", "realm_role", "role"];
}

function SsoStatus({ s }: { s: SsoSettings }) {
  const { t, lang } = useI18n();
  const cls = s.status === "active" ? "tag tag-ok" : s.status === "active_error" ? "tag tag-bad" : s.status === "inactive" ? "tag tag-warn" : "tag";
  const title = [s.checked_at ? t("idp.checked_at", { at: formatDateTime(s.checked_at, lang) }) : "", s.check_error].filter(Boolean).join(" – ");
  return <span className={cls} title={title || undefined}>{t(`idp.status.${s.status}`)}</span>;
}

const num = (v: string) => (v === "" ? 0 : Number(v));

export function SsoSection({ initial, onSaved }: { initial: SsoSettings; onSaved: (s: Settings) => void }) {
  const { t, tryT } = useI18n();
  const toast = useToast();
  const [check, setCheck] = useState<SsoCheck | null>(null);
  const [notice, setNotice] = useState<{ kind: "warning" | "error"; text: string } | null>(null);
  const [keepDialog, setKeepDialog] = useState(false);
  const [busy, setBusy] = useState("");
  const [test, setTest] = useState<SsoTestResult | null>(null);
  const [error, setError] = useState("");
  const [dirReload, setDirReload] = useState(0);
  const [dialog, setDialog] = useState<"" | "precreate" | "orphans">("");
  const active = initial.enabled && initial.status !== "not_configured";
  const directoryActive = active && initial.directory && initial.provider !== "generic";
  const sync = async () => {
    setBusy("sync");
    setError("");
    try {
      const r = await api.post<{ result: SsoSyncResult }>("/api/v1/sso/sync", {});
      toast(t("idp.synced", { checked: r.result.checked, orphaned: r.result.orphaned, restored: r.result.restored }));
      onSaved(await api.get<Settings>("/api/v1/settings"));
      setDirReload((n) => n + 1);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy("");
    }
  };
  const poll = useRef<number | null>(null);
  useEffect(() => () => { if (poll.current) window.clearInterval(poll.current); }, []);

  const saved = (s: Settings) => {
    onSaved(s);
    const act = (s as unknown as { sso_activation?: { result: string; reason?: string; check?: SsoCheck } }).sso_activation;
    setNotice(null);
    if (act?.check) setCheck(act.check);
    if (act?.result === "not_activated") {
      setNotice({ kind: "error", text: t(act.reason === "login_test_required" ? "idp.activation.login_test" : "idp.activation.check_failed") });
    } else if (act?.result === "check_failed") {
      setKeepDialog(true);
    } else if (act?.result === "active") {
      toast(t("idp.activated"));
    }
  };
  const runCheck = async () => {
    setBusy("check");
    setError("");
    try {
      const r = await api.post<{ check: SsoCheck; sso: SsoSettings }>("/api/v1/sso/check", {});
      setCheck(r.check);
      const all = await api.get<Settings>("/api/v1/settings");
      onSaved(all);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy("");
    }
  };
  const runTest = async () => {
    setError("");
    const before = await api.get<{ result: SsoTestResult | null }>("/api/v1/sso/test").catch(() => ({ result: null }));
    const r = await api.post<{ url: string }>("/api/v1/sso/test", {});
    window.open(r.url, "_blank", "noopener,width=720,height=760");
    setBusy("test");
    if (poll.current) window.clearInterval(poll.current);
    const started = Date.now();
    poll.current = window.setInterval(async () => {
      if (Date.now() - started > 5 * 60_000) {
        if (poll.current) window.clearInterval(poll.current);
        setBusy("");
        return;
      }
      const x = await api.get<{ result: SsoTestResult | null }>("/api/v1/sso/test").catch(() => ({ result: null }));
      if (x.result && x.result.at !== before.result?.at) {
        if (poll.current) window.clearInterval(poll.current);
        setBusy("");
        setTest(x.result);
        onSaved(await api.get<Settings>("/api/v1/settings"));
      }
    }, 2000);
  };
  const deactivate = async () => {
    setKeepDialog(false);
    try {
      onSaved(await api.patch<Settings>("/api/v1/settings/sso", { enabled: false }));
      toast(t("idp.deactivated"));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    }
  };

  return (
    <>
      {notice && <Alert kind={notice.kind}>{notice.text}</Alert>}
      {error && <Alert kind="error">{error}</Alert>}
      {check && <CheckResult check={check} onClose={() => setCheck(null)} />}
      <SectionForm key="sso" section="sso" initial={initial as Form} onSaved={saved} status={<SsoStatus s={initial} />}
        extra={(dirty) => (
          <ActionBar label={t("settings.tab.sso")} actions={[
            { key: "check", label: t("idp.check"), onClick: runCheck, busy: busy === "check", disabled: dirty || !initial.issuer,
              title: dirty ? t("mail.save_first") : undefined, priority: 2 },
            { key: "test", label: t("idp.test"), onClick: () => void runTest(), busy: busy === "test", disabled: dirty || !initial.issuer || !initial.paths,
              title: dirty ? t("mail.save_first") : undefined },
            directoryActive && { key: "precreate", label: t("idp.precreate"), onClick: () => setDialog("precreate"), disabled: dirty, priority: 0,
              title: dirty ? t("mail.save_first") : undefined },
            active && { key: "orphans", label: t("idp.orphans"), onClick: () => setDialog("orphans"), disabled: dirty, priority: 0,
              title: dirty ? t("mail.save_first") : undefined },
          ]} />
        )}>
        {(v, set, f) => (
          <>
            <Checkbox label={t("idp.enabled")} checked={v.enabled} onChange={(x) => set("enabled", x)}
              hint={!initial.activation_ready ? t("idp.enabled_hint") : undefined} />
            {f.enabled && <p className="field-error">{tryT("fieldmsg." + f.enabled) ?? f.enabled}</p>}
            <Select label={t("idp.provider")} value={v.provider} onChange={(x) => set("provider", x as SsoProvider)}
              options={(["keycloak", "entra", "generic"] as const).map((x) => ({ value: x, label: t(`idp.provider.${x}`) }))} />
            <Field label={t("idp.display_name")} value={v.display_name} error={f.display_name} placeholder={t(`idp.provider_name.${v.provider}`)}
              onChange={(e) => set("display_name", e.target.value)} />
            {v.provider === "keycloak" && (
              <>
                <Field label={t("idp.keycloak_server")} value={v.keycloak_server} error={f.keycloak_server} placeholder="https://id.example.org"
                  onChange={(e) => set("keycloak_server", e.target.value)} />
                <Field label={t("idp.keycloak_realm")} value={v.keycloak_realm} error={f.keycloak_realm} onChange={(e) => set("keycloak_realm", e.target.value)} />
              </>
            )}
            {v.provider === "entra" && (
              <Field label={t("idp.entra_tenant")} value={v.entra_tenant} error={f.entra_tenant} placeholder="00000000-0000-0000-0000-000000000000"
                onChange={(e) => set("entra_tenant", e.target.value)} />
            )}
            {v.provider === "generic" ? (
              <Field label={t("idp.issuer")} value={v.issuer} error={f.issuer} placeholder="https://id.example.org" onChange={(e) => set("issuer", e.target.value)} />
            ) : initial.provider === v.provider && initial.issuer && (
              <div className="field"><label>{t("idp.issuer_derived")}</label><code className="copy-value">{initial.issuer}</code></div>
            )}
            <Field label={t("mail.client_id")} value={v.client_id} error={f.client_id} autoComplete="off" onChange={(e) => set("client_id", e.target.value)} />
            <SecretField label={t("mail.client_secret")} has={v.has_client_secret} env={v.client_secret_env} value={v.client_secret}
              onChange={(x) => set("client_secret", x)} expires={v.client_secret_expires} onExpires={(x) => set("client_secret_expires", x)} error={f.client_secret} />
            <Select label={t("idp.behaviour")} value={v.auto_redirect ? "redirect" : "button"} onChange={(x) => set("auto_redirect", x === "redirect")}
              options={[{ value: "redirect", label: t("idp.behaviour.redirect") }, { value: "button", label: t("idp.behaviour.button") }]} />
            <Checkbox label={t("idp.provider_logout")} checked={v.provider_logout} onChange={(x) => set("provider_logout", x)} />
            <fieldset className="checklist">
              <legend>{t("idp.accounts")}</legend>
              <Checkbox label={t("idp.auto_create")} checked={v.auto_create} onChange={(x) => set("auto_create", x)} />
              <Checkbox label={t("idp.link_by_email")} checked={v.link_by_email} onChange={(x) => set("link_by_email", x)} />
              <Checkbox label={t("idp.orphan_auto_delete")} checked={v.orphan_auto_delete} onChange={(x) => set("orphan_auto_delete", x)} />
              {v.orphan_auto_delete && (
                <Field label={t("idp.orphan_delete_days")} type="number" min={1} max={3650} value={String(v.orphan_delete_days)}
                  error={f.orphan_delete_days} onChange={(e) => set("orphan_delete_days", num(e.target.value))} />
              )}
            </fieldset>
            {v.provider !== "generic" && (
              <fieldset className="checklist">
                <legend>{t("idp.directory_title")}</legend>
                <Checkbox label={t("idp.directory")} checked={v.directory} onChange={(x) => set("directory", x)} />
                {v.directory && <Checkbox label={t("idp.directory_sync")} checked={v.directory_sync} onChange={(x) => set("directory_sync", x)} />}
                {v.directory && v.directory_sync && (
                  <Field label={t("idp.directory_sync_minutes")} type="number" min={5} max={1440} value={String(v.directory_sync_minutes)}
                    error={f.directory_sync_minutes} onChange={(e) => set("directory_sync_minutes", num(e.target.value))} />
                )}
              </fieldset>
            )}
            <details className="advanced">
              <summary>{t("idp.advanced")}</summary>
              <Field label={t("idp.scopes")} value={v.scopes} error={f.scopes} onChange={(e) => set("scopes", e.target.value)} />
              <Field label={t("idp.claim_groups")} value={v.claim_groups} error={f.claim_groups} onChange={(e) => set("claim_groups", e.target.value)} />
              <Field label={t("idp.claim_username")} value={v.claim_username} error={f.claim_username} onChange={(e) => set("claim_username", e.target.value)} />
              <Field label={t("idp.claim_name")} value={v.claim_name} error={f.claim_name} onChange={(e) => set("claim_name", e.target.value)} />
              <Field label={t("idp.claim_email")} value={v.claim_email} error={f.claim_email} onChange={(e) => set("claim_email", e.target.value)} />
              <Field label={t("idp.clock_skew")} type="number" min={0} max={120} value={String(v.clock_skew_seconds)} error={f.clock_skew_seconds}
                onChange={(e) => set("clock_skew_seconds", num(e.target.value))} />
              <Field label={t("idp.max_session")} type="number" min={1} max={720} value={String(v.max_session_hours)} error={f.max_session_hours}
                onChange={(e) => set("max_session_hours", num(e.target.value))} />
            </details>
            <ProviderPanel s={initial} provider={v.provider} onSwitched={onSaved} />
            <Permissions form={v} rules={v.rules} onChange={(r) => set("rules", r)} errors={f} reload={dirReload}
              onSync={directoryActive && v.directory && v.provider === initial.provider ? () => void sync() : undefined} syncBusy={busy === "sync"} />
            {initial.paths && (
              <div className="field">
                <label>{t("idp.local_login")}</label>
                <CopyRow value={initial.paths.LocalLogin} />
              </div>
            )}
          </>
        )}
      </SectionForm>
      <Dialog open={keepDialog} title={t("idp.keep_title")} onClose={() => setKeepDialog(false)}
        footer={<>
          <Button onClick={() => setKeepDialog(false)}>{t("idp.keep_active")}</Button>
          <Button variant="danger" onClick={() => void deactivate()}>{t("idp.deactivate")}</Button>
        </>}>
        <p>{t("idp.keep_text")}</p>
      </Dialog>
      {test && <TestResultDialog result={test} provider={initial.provider} onClose={() => setTest(null)} />}
      {dialog === "precreate" && <PrecreateDialog s={initial} onClose={() => setDialog("")} />}
      {dialog === "orphans" && <OrphansDialog s={initial} onClose={() => setDialog("")} />}
    </>
  );
}

function CheckResult({ check, onClose }: { check: SsoCheck; onClose: () => void }) {
  const { t } = useI18n();
  return (
    <Alert kind={check.ok ? (check.client_auth ? "success" : "info") : "error"} title={t(check.ok ? "idp.check_ok" : "idp.check_failed")}>
      <ul className="plain small check-items">
        {check.items.map((it) => (
          <li key={it.key}>
            <span className={it.ok ? "tag tag-ok" : "tag tag-bad"}>{it.ok ? "✓" : "✗"}</span> {t(`idp.check.${it.key}`, { n: it.count ?? 0 })}
            {it.detail && <span className="muted"> – {it.detail}</span>}
          </li>
        ))}
      </ul>
      {check.ok && !check.client_auth && <p className="small">{t("idp.check_needs_test")}</p>}
      <Button type="button" className="btn-small" variant="ghost" onClick={onClose}>{t("common.close")}</Button>
    </Alert>
  );
}

function ProviderPanel({ s, provider, onSwitched }: { s: SsoSettings; provider: SsoProvider; onSwitched: (x: Settings) => void }) {
  const { t, tryT } = useI18n();
  const toast = useToast();
  const [err, setErr] = useState("");
  const p = s.paths;
  if (!p) return <Alert kind="warning">{t("idp.no_external_url")}</Alert>;
  const row = (label: string, value: string) => <li key={label}><span>{label}</span><CopyRow value={value} /></li>;
  const switchPaths = async () => {
    try {
      await api.post("/api/v1/sso/switch-paths", {});
      onSwitched(await api.get<Settings>("/api/v1/settings"));
      toast(t("idp.switched"));
    } catch (e) {
      setErr(errorMessage(e, t, tryT));
    }
  };
  return (
    <details className="provider-panel" open={!s.enabled}>
      <summary><strong>{t("idp.setup_title")}</strong></summary>
      {s.legacy && (
        <Alert kind="warning" title={t("idp.legacy_title")}>
          <p>{t("idp.legacy_text")}</p>
          <ul className="plain small"><li><code>{s.legacy.Callback}</code></li><li><code>{s.legacy.Backchannel}</code></li></ul>
          {err && <p className="field-error">{err}</p>}
          <Button type="button" className="btn-small" onClick={() => void switchPaths()}>{t("idp.switch_paths")}</Button>
        </Alert>
      )}
      {provider === "keycloak" && (
        <>
          <ul className="copy-list">
            {row(t("idp.kc.root_url"), p.Base)}
            {row(t("idp.kc.home_url"), p.Base + "/")}
            {row(t("idp.kc.redirect_uris"), p.Callback)}
            {row(t("idp.kc.post_logout_uris"), p.LoggedOut)}
            {row(t("idp.kc.web_origins"), p.Base)}
            {row(t("idp.kc.backchannel_url"), p.Backchannel)}
          </ul>
          <ul className="checklist-items small">
            <li>{t("idp.kc.admin_url")}</li>
            <li>{t("idp.kc.backchannel_session")}</li>
            <li>{t("idp.kc.frontchannel_off")}</li>
            <li>{t("idp.kc.client")}</li>
            <li>{t("idp.kc.service_account")}</li>
            <li>{t("idp.kc.pkce")}</li>
            <li>{t("idp.kc.mapper")}</li>
          </ul>
        </>
      )}
      {provider === "entra" && (
        <>
          <ul className="copy-list">
            {row(t("idp.entra.redirect"), p.Callback)}
            {row(t("idp.entra.frontchannel"), p.Frontchannel)}
          </ul>
          <ul className="checklist-items small">
            <li>{t("idp.entra.registration")}</li>
            <li>{t("idp.entra.secret")}</li>
            <li>{t("idp.entra.token")}</li>
            <li>{t("idp.entra.assignment")}</li>
            <li>{t("idp.entra.permissions")}</li>
            <li>{t("idp.entra.directory")}</li>
            <li>{t("idp.entra.no_backchannel")}</li>
          </ul>
        </>
      )}
      {provider === "generic" && (
        <ul className="copy-list">
          {row(t("idp.gen.redirect"), p.Callback)}
          {row(t("idp.gen.post_logout"), p.LoggedOut)}
          {row(t("idp.gen.backchannel"), p.Backchannel)}
          {row(t("idp.gen.frontchannel"), p.Frontchannel)}
        </ul>
      )}
    </details>
  );
}

/** Mapping table (type, name/path, role, status) with an add/edit dialog. */
function Permissions({ form, rules, onChange, errors, reload, onSync, syncBusy }: {
  form: SsoSettings; rules: SsoRule[]; onChange: (r: SsoRule[]) => void; errors: Record<string, string>; reload: number; onSync?: () => void;
  syncBusy?: boolean;
}) {
  const { t, tryT } = useI18n();
  const [entries, setEntries] = useState<SsoEntry[]>([]);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [edit, setEdit] = useState<{ index: number; rule: SsoRule } | null>(null);
  const [q, setQ] = useState("");
  const latest = useRef({ form, rules, onChange });
  latest.current = { form, rules, onChange };
  const load = async (refresh: boolean) => {
    try {
      const r = await api.post<{ entries: SsoEntry[]; warnings: string[]; rules: SsoRule[] }>(
        "/api/v1/sso/directory" + (refresh ? "?refresh=1" : ""), latest.current.form);
      setEntries(r.entries);
      setWarnings(r.warnings);
      const names = new Map(r.rules.filter((x) => x.id).map((x) => [x.type + "\x00" + x.id, x.value]));
      const cur = latest.current.rules;
      const next = cur.map((x) => (x.id && names.get(x.type + "\x00" + x.id) && names.get(x.type + "\x00" + x.id) !== x.value
        ? { ...x, value: names.get(x.type + "\x00" + x.id)! } : x));
      if (next.some((x, i) => x !== cur[i])) latest.current.onChange(next);
    } catch {
      setEntries([]);
    }
  };
  useEffect(() => {
    const timer = window.setTimeout(() => { void load(false); }, 600);
    return () => window.clearTimeout(timer);
  }, [form.provider, form.issuer, form.keycloak_server, form.keycloak_realm, form.client_id, form.client_secret, form.directory]);
  useEffect(() => { if (reload) void load(true); }, [reload]);
  const dir = entries.filter((e) => e.source === "directory");
  const byId = new Set(dir.filter((e) => e.id).map((e) => e.type + "\x00" + e.id));
  const byName = new Set(dir.map((e) => e.type + "\x00" + e.value.toLowerCase()));
  const dirTypes = new Set(dir.map((e) => e.type));
  // Linked: found in the directory (groups by ID, roles by name); without a
  // directory only the name is known.
  const status = (r: SsoRule) => {
    if (r.orphaned) return "orphaned";
    if (!dirTypes.has(r.type)) return r.id ? "linked" : "name";
    const found = r.id ? byId.has(r.type + "\x00" + r.id) : byName.has(r.type + "\x00" + r.value.toLowerCase());
    return found ? "linked" : "orphaned";
  };
  const types = ruleTypes(form.provider);
  const shown = useMemo(() => rules.map((r, i) => ({ r, i })).filter(({ r }) => !q || (r.value + " " + (r.label ?? "")).toLowerCase().includes(q.toLowerCase())),
    [rules, q]);
  const save = (r: SsoRule) => {
    if (!edit) return;
    onChange(edit.index < 0 ? [...rules, r] : rules.map((x, j) => (j === edit.index ? r : x)));
    setEdit(null);
  };
  return (
    <div className="sso-rules">
      <div className="sso-rules-head">
        <div className="grow"><strong>{t("idp.permissions")}</strong></div>
        {onSync && <Button type="button" className="btn-small" variant="ghost" onClick={onSync} busy={syncBusy}>{t("idp.sync")}</Button>}
        <Button type="button" className="btn-small" onClick={() => setEdit({ index: -1, rule: { type: types[0]!, value: "", role: "viewer", subgroups: true } })}>
          + {t("idp.add_mapping")}
        </Button>
      </div>
      {warnings.filter((w) => w !== "NOT_KEYCLOAK" && !w.startsWith("REALM_ROLES:")).length > 0 && (
        <Alert kind="warning" title={t("sso.directory_warning")}>
          <ul className="plain small">{warnings.filter((w) => w !== "NOT_KEYCLOAK" && !w.startsWith("REALM_ROLES:")).map((w) => <li key={w}>{directoryWarning(w, tryT, form.provider)}</li>)}</ul>
        </Alert>
      )}
      {warnings.some((w) => w.startsWith("REALM_ROLES:")) && <p className="muted small">{t("sso.realm_roles_unreadable")}</p>}
      {errors.rules && <p className="field-error">{tryT("fieldmsg." + errors.rules) ?? errors.rules}</p>}
      {rules.length > 5 && <Field label={t("common.search")} value={q} onChange={(e) => setQ(e.target.value)} />}
      {rules.length === 0 ? <p className="muted small">{t("idp.no_mappings")}</p> : (
        <div className="table-wrap"><table className="table">
          <thead><tr><th>{t("idp.col.type")}</th><th>{t("idp.col.name")}</th><th>{t("idp.col.permission")}</th><th>{t("idp.col.status")}</th><th /></tr></thead>
          <tbody>
            {shown.map(({ r, i }) => (
              <tr key={i} className="row-link" onClick={() => setEdit({ index: i, rule: r })}>
                <td><span className="tag">{t(`idp.type.${form.provider}.${r.type}`)}</span></td>
                <td className="truncate" title={r.value}>{r.label ? <>{r.label} <span className="muted small">{shortPath(r.value, 30)}</span></> : shortPath(r.value)}
                  {r.type === "group" && r.subgroups && <span className="muted small"> · {t("idp.with_subgroups")}</span>}
                  {errors["rules." + i] && <p className="field-error">{tryT("fieldmsg." + errors["rules." + i]) ?? errors["rules." + i]}</p>}
                </td>
                <td>{t(`role.${r.role}`)}</td>
                <td><span className={status(r) === "linked" ? "tag tag-ok" : status(r) === "orphaned" ? "tag tag-bad" : "tag"}>{t(`idp.rule_status.${status(r)}`)}</span></td>
                <td className="actions" onClick={(e) => e.stopPropagation()}>
                  <button type="button" className="link-button danger" onClick={() => onChange(rules.filter((_, j) => j !== i))}>{t("common.delete")}</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table></div>
      )}
      {edit && <MappingDialog rule={edit.rule} isNew={edit.index < 0} provider={form.provider} entries={entries} onSave={save} onClose={() => setEdit(null)} />}
    </div>
  );
}

function MappingDialog({ rule, isNew, provider, entries, onSave, onClose }: {
  rule: SsoRule; isNew: boolean; provider: SsoProvider; entries: SsoEntry[]; onSave: (r: SsoRule) => void; onClose: () => void;
}) {
  const { t } = useI18n();
  const [r, setR] = useState<SsoRule>(rule);
  const [manual, setManual] = useState(!!rule.value && !rule.id);
  const types = ruleTypes(provider);
  const allowed = entries.filter((e) => types.includes(e.type));
  const roles: Role[] = ["administrator", "operator", "viewer"];
  return (
    <Dialog open title={t(isNew ? "idp.add_mapping" : "idp.edit_mapping")} onClose={onClose} wide
      footer={<>
        <Button onClick={onClose}>{t("common.cancel")}</Button>
        <Button variant="primary" disabled={!r.value.trim()} onClick={() => onSave({ ...r, value: r.value.trim(), subgroups: r.type === "group" ? r.subgroups : undefined })}>
          {t("common.save")}
        </Button>
      </>}>
      <div className="form-rows">
        <Checkbox label={t("idp.manual")} checked={manual} onChange={(x) => { setManual(x); if (x) setR({ ...r, id: undefined }); }} />
        {manual ? (
          <>
            <Select label={t("idp.col.type")} value={r.type} onChange={(x) => setR({ ...r, type: x as SsoRuleType })}
              options={types.map((x) => ({ value: x, label: t(`idp.type.${provider}.${x}`) }))} />
            <Field label={t(provider === "entra" && r.type === "group" ? "idp.object_id" : "idp.value")} value={r.value}
              onChange={(e) => setR({ ...r, value: e.target.value })} />
            {provider === "entra" && r.type === "group" && (
              <Field label={t("idp.label")} value={r.label ?? ""} onChange={(e) => setR({ ...r, label: e.target.value })} />
            )}
          </>
        ) : (
          <div className="field">
            <label>{t("idp.search_entry")}</label>
            <SsoPicker value={r} entries={allowed} types={types} typeLabel={(ty) => t(`idp.type.${provider}.${ty}`)}
              typeHead={(ty) => t(`idp.types.${provider}.${ty}`)} groupPaths={provider !== "entra"} onChange={(x) => setR({ ...r, ...x, subgroups: r.subgroups })} />
          </div>
        )}
        {r.type === "group" && provider !== "entra" && (
          <Checkbox label={t("idp.subgroups")} checked={!!r.subgroups} onChange={(x) => setR({ ...r, subgroups: x })} />
        )}
        <Select label={t("idp.col.permission")} value={r.role} onChange={(x) => setR({ ...r, role: x as Role })}
          options={roles.map((x) => ({ value: x, label: t(`role.${x}`) }))} />
      </div>
    </Dialog>
  );
}

function TestResultDialog({ result, provider, onClose }: { result: SsoTestResult; provider: SsoProvider; onClose: () => void }) {
  const { t, tryT } = useI18n();
  const list = (x: string[]) => (x.length ? x.join(", ") : "–");
  return (
    <Dialog open title={t("idp.test_title")} onClose={onClose} wide footer={<Button onClick={onClose}>{t("common.close")}</Button>}>
      {!result.ok ? <Alert kind="error">{tryT("error." + result.error) ?? result.error}</Alert> : (
        <>
          <Facts items={[
            [t("idp.test.subject"), <code>{result.subject}</code>],
            [t("idp.test.groups"), list(result.groups)],
            [provider === "keycloak" ? t("idp.test.client_roles") : t("idp.test.roles"), list(result.roles)],
            ...(provider === "keycloak" ? [[t("idp.test.realm_roles"), list(result.realm_roles)] as [string, string]] : []),
            [t("idp.test.matched"), result.matched.length ? result.matched.map((r) => `${r.label || r.value} → ${tryT(`role.${r.role}`) ?? r.role}`).join(" · ") : "–"],
            [t("idp.test.role"), result.role ? tryT(`role.${result.role}`) ?? result.role : t("idp.test.no_access")],
            [t("idp.test.account"), result.account ? t(`idp.test.account.${result.account.action}`, { user: result.account.username ?? "" }) : "–"],
          ]} />
          <details>
            <summary>{t("idp.test.claims")}</summary>
            <pre className="code-block small wrap">{JSON.stringify(result.claims ?? {}, null, 2)}</pre>
          </details>
        </>
      )}
    </Dialog>
  );
}

/** Turns a directory warning ("PART:detail") into a readable line. */
function directoryWarning(w: string, tryT: (k: string) => string | undefined, provider: SsoProvider): string {
  const i = w.indexOf(":");
  const part = i < 0 ? w : w.slice(0, i);
  const detail = i < 0 ? "" : w.slice(i + 1);
  if (provider === "entra" && /\b40[13]\b/.test(detail)) return tryT("idp.entra.directory_403") ?? detail;
  if (/\b403\b/.test(detail)) { const m = tryT("sso.directory_403_" + part); if (m) return m; }
  if (/\b401\b/.test(detail)) return tryT("sso.directory_401") ?? detail;
  return `${tryT("sso.part." + part) ?? part}: ${detail}`;
}
