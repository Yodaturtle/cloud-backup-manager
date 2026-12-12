import { useCallback, useEffect, useId, useState, type ReactNode } from "react";
import { Link, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { useToast } from "../components/Toast";
import { Alert, Button, Checkbox, Dialog, Facts, Field, PageHeader, SaveToolbar, Select, Skeleton, Spinner } from "../components/ui";
import { api, download } from "../lib/api";
import { errorMessage, fieldErrors } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";
import type { Check, NotificationEntry, NotificationSettings, RepositoryInfo, RetentionRun, RetentionSettings, Settings, SsoSettings } from "../lib/types";
import { SsoRules, SsoTest } from "../components/Sso";
import { ChecksList } from "../components/ServerParts";
import { UsersSection } from "./Users";
import { TabBar } from "../components/Overflow";
import { useMedia } from "../lib/media";
import type { MessageKey } from "../locales/de";
import { PrivacyReportView } from "../components/PrivacyReport";
import { MailSection } from "./MailSettings";

export type Section = "general" | "authentication" | "security" | "storage" | "retention" | "notifications" | "mail" | "sso";

/**
 * Generic editor for one settings section. Fields are laid out as rows
 * (label and hint left, control right); save and reset stay at the top.
 */
export function SectionForm<T extends Record<string, unknown>>({ section, initial, children, onSaved, intro, status, extra }: {
  section: Section; initial: T; onSaved: (s: Settings) => void; intro?: ReactNode; status?: ReactNode;
  extra?: (dirty: boolean, value: T) => ReactNode;
  children: (v: T, set: <K extends keyof T>(k: K, val: T[K]) => void, fields: Record<string, string>, dirty: boolean) => ReactNode;
}) {
  const { t, tryT } = useI18n();
  const toast = useToast();
  const [value, setValue] = useState<T>(initial);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  // Each section has its own form instance (key = section), so switching
  // sections never renders one section's fields with another's values.
  useEffect(() => setValue(initial), [initial]);
  const dirty = JSON.stringify(value) !== JSON.stringify(initial);
  const set = <K extends keyof T>(k: K, val: T[K]) => setValue((v) => ({ ...v, [k]: val }));
  const save = async () => {
    setBusy(true);
    setError("");
    setFields({});
    try {
      onSaved(await api.patch<Settings>(`/api/v1/settings/${section}`, value));
      toast(t("common.saved"));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
    } finally {
      setBusy(false);
    }
  };
  const formId = "settings-" + section;
  return (
    <>
      <form id={formId} className="panel form-rows" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <SaveToolbar dirty={dirty} busy={busy} formId={formId} onReset={() => { setValue(initial); setFields({}); setError(""); }}
          status={status} extra={extra?.(dirty, value)} />
        {intro}
        {error && <Alert kind="error">{error}</Alert>}
        {children(value, set, fields, dirty)}
      </form>
    </>
  );
}

const num = (s: string) => (s === "" ? 0 : Number(s));

/**
 * Retention period: number with unit, or "permanent" (stored as 0). An
 * empty input is sent as -1 so the server reports it instead of silently
 * switching to permanent.
 */
function PeriodField({ label, hint, value, onChange, unit, fallback, error, max }: {
  label: string; hint?: string; value: number; onChange: (v: number) => void; unit: string; fallback: number; error?: string; max: number;
}) {
  const { t, tryT } = useI18n();
  const id = useId();
  const [last, setLast] = useState(value > 0 ? value : fallback);
  const permanent = value === 0;
  const errorText = error ? tryT("fieldmsg." + error) ?? error : undefined;
  return (
    <div className={"field period-field" + (error ? " field-invalid" : "")}>
      <label htmlFor={id}>{label}</label>
      <div className="period-control">
        <input id={id} type="number" min={1} max={max} value={permanent || value < 0 ? "" : value} disabled={permanent} aria-invalid={!!error}
          onChange={(e) => { const n = e.target.value === "" ? -1 : Number(e.target.value); if (n > 0) setLast(n); onChange(n); }} />
        <span className="period-unit">{unit}</span>
        <span className="check period-permanent">
          <input id={id + "-p"} type="checkbox" checked={permanent} onChange={(e) => onChange(e.target.checked ? 0 : last)} />
          <label htmlFor={id + "-p"}>{t("retention.permanent")}</label>
        </span>
      </div>
      {hint && <p className="field-hint">{hint}</p>}
      {errorText && <p className="field-error">{errorText}</p>}
    </div>
  );
}

/** Last cleanup and manual run. */
function RetentionStatus() {
  const { t, lang } = useI18n();
  const toast = useToast();
  const [last, setLast] = useState<RetentionRun | null | undefined>(undefined);
  const [next, setNext] = useState<string | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const { tryT } = useI18n();
  useEffect(() => {
    api.get<{ last: RetentionRun | null; next: string | null }>("/api/v1/retention")
      .then((x) => { setLast(x.last); setNext(x.next); }).catch(() => setLast(null));
  }, []);
  const run = async () => {
    setBusy(true);
    setError("");
    try {
      const x = await api.post<{ last: RetentionRun }>("/api/v1/retention/run", {});
      setLast(x.last);
      setConfirm(false);
      toast(t("retention.done"));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };
  const removed = last ? Object.values(last.removed).reduce((a, b) => a + b, 0) : 0;
  return (
    <section className="panel retention-status">
      <div>
        <span className="muted small block">{t("retention.last")}</span>
        {last === undefined ? <Spinner /> : last === null ? <span>{t("retention.never")}</span> : (
          <span>{formatDateTime(last.at, lang)} · {t("retention.removed", { n: String(removed) })}
            {last.errors.length > 0 && <span className="text-bad"> · {t("retention.errors", { n: String(last.errors.length) })}</span>}</span>
        )}
        {next && <span className="muted small block">{t("retention.next", { at: formatDateTime(next, lang) })}</span>}
      </div>
      <Button onClick={() => { setError(""); setConfirm(true); }}>{t("retention.run_now")}</Button>
      <Dialog open={confirm} title={t("retention.run_confirm_title")} onClose={() => setConfirm(false)}
        footer={<>
          <Button variant="ghost" onClick={() => setConfirm(false)}>{t("common.cancel")}</Button>
          <Button variant="danger" busy={busy} onClick={() => void run()}>{t("retention.run_now")}</Button>
        </>}>
        {error && <Alert kind="error">{error}</Alert>}
        <p>{t("retention.run_confirm_text")}</p>
      </Dialog>
    </section>
  );
}

/** Section navigation: vertical beside the form, a tab bar on narrow screens. */
function SettingsTabs({ tabs }: { tabs: string[] }) {
  const { t } = useI18n();
  const { pathname } = useLocation();
  const wide = useMedia("(min-width: 1101px)");
  const active = tabs.find((x) => pathname.startsWith(`/settings/${x}`)) ?? tabs[0]!;
  return <TabBar vertical={wide} label={t("nav.settings")} active={active}
    tabs={tabs.map((x) => ({ key: x, label: t(`settings.tab.${x}` as MessageKey), to: `/settings/${x}` }))} />;
}

export function SettingsPage() {
  const { t, tryT, lang } = useI18n();
  const { refresh } = useSession();
  const [settings, setSettings] = useState<Settings | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api.get<Settings>("/api/v1/settings").then(setSettings).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [t, tryT]);

  const onSaved = useCallback((s: Settings) => { setSettings(s); void refresh(); }, [refresh]);

  if (error) return <Alert kind="error">{error}</Alert>;
  if (!settings) return <Skeleton />;
  const locked = new Set(settings.locked ?? []);
  const tabs = ["general", "authentication", "sso", "users", "security", "storage", "retention", "mail", "notifications", "privacy", "system"] as const;

  return (
    <>
      <PageHeader title={t("nav.settings")} />
      <div className="settings-layout">
      <SettingsTabs tabs={[...tabs]} />
      <div className="settings-main">
      <Routes>
        <Route index element={<Navigate to="general" replace />} />
        <Route path="general" element={
          <SectionForm key="general" section="general" initial={settings.general} onSaved={onSaved}>
            {(v, set, f) => (
              <>
                <Field label={t("settings.app_name")} value={v.application_name} onChange={(e) => set("application_name", e.target.value)} error={f.application_name} />
                <Field label={t("settings.external_url")} value={v.external_url} disabled={locked.has("general.external_url")}
                  onChange={(e) => set("external_url", e.target.value)} error={f.external_url}
                  hint={locked.has("general.external_url") ? t("settings.locked_env") : t("settings.external_url_hint")} />
                <Field label={t("settings.timezone")} value={v.default_timezone} onChange={(e) => set("default_timezone", e.target.value)} error={f.default_timezone} />
                <Select label={t("settings.default_language")} value={v.default_language} onChange={(x) => set("default_language", x as "de" | "en")}
                  options={[{ value: "de", label: "Deutsch" }, { value: "en", label: "English" }]} />
                <Field label={t("settings.retention")} type="number" min={1} value={v.default_retention}
                  onChange={(e) => set("default_retention", num(e.target.value))} error={f.default_retention} hint={t("settings.retention_hint")} />
                <Select label={t("settings.compression")} value={v.default_compression} onChange={(x) => set("default_compression", x)}
                  options={["fast", "balanced", "maximum"].map((x) => ({ value: x, label: t(`settings.compression.${x as "fast"}`) }))} />
                <Select label={t("settings.hashing")} value={v.default_hashing} onChange={(x) => set("default_hashing", x)}
                  options={["balanced", "strict"].map((x) => ({ value: x, label: t(`settings.hashing.${x as "strict"}`) }))} />
                <Field label={t("settings.bandwidth")} type="number" min={0} value={v.default_bandwidth_mbps}
                  onChange={(e) => set("default_bandwidth_mbps", num(e.target.value))} error={f.default_bandwidth_mbps} hint={t("settings.bandwidth_hint")} />
                <Field label={t("settings.max_jobs_per_server")} type="number" min={1} max={4} value={v.max_jobs_per_server}
                  onChange={(e) => set("max_jobs_per_server", num(e.target.value))} error={f.max_jobs_per_server} />
                <Field label={t("settings.max_jobs_global")} type="number" min={1} max={16} value={v.max_jobs_global}
                  onChange={(e) => set("max_jobs_global", num(e.target.value))} error={f.max_jobs_global} />
                <Field label={t("settings.docker_root")} value={v.docker_profile_root} placeholder="/srv/stacks"
                  onChange={(e) => set("docker_profile_root", e.target.value)} error={f.docker_profile_root} hint={t("settings.docker_root_hint")} />
              </>
            )}
          </SectionForm>} />
        <Route path="authentication" element={settings.authentication && (
          <SectionForm key="authentication" section="authentication" initial={settings.authentication} onSaved={onSaved}
            intro={<p className="form-intro">{t("settings.stepup_note")}</p>}>
            {(v, set, f) => (
              <>
                <Field label={t("settings.password_min")} type="number" value={v.password_min_length} onChange={(e) => set("password_min_length", num(e.target.value))} error={f.password_min_length} />
                <Field label={t("settings.session_idle")} type="number" value={v.session_idle_hours} onChange={(e) => set("session_idle_hours", num(e.target.value))} error={f.session_idle_hours} />
                <Field label={t("settings.session_absolute")} type="number" value={v.session_absolute_days} onChange={(e) => set("session_absolute_days", num(e.target.value))} error={f.session_absolute_days} />
                <Field label={t("settings.stepup_minutes")} type="number" value={v.step_up_minutes} onChange={(e) => set("step_up_minutes", num(e.target.value))} error={f.step_up_minutes} />
                <Checkbox label={t("settings.stepup_restore")} checked={v.step_up_for_restore} onChange={(x) => set("step_up_for_restore", x)} />
                <Field label={t("settings.login_failures")} type="number" value={v.login_max_failures} onChange={(e) => set("login_max_failures", num(e.target.value))} error={f.login_max_failures} />
                <Field label={t("settings.login_window")} type="number" value={v.login_window_minutes} onChange={(e) => set("login_window_minutes", num(e.target.value))} error={f.login_window_minutes} />
              </>
            )}
          </SectionForm>)} />
        <Route path="users" element={<UsersSection />} />
        <Route path="security" element={settings.security && (
          <SectionForm key="security" section="security" initial={settings.security} onSaved={onSaved}
            intro={<p className="form-intro">{t("settings.stepup_note")}</p>}>
            {(v, set, f) => (
              <>
                <Field label={t("settings.trusted_proxies")} multiline rows={4} value={v.trusted_proxies.join("\n")} disabled={locked.has("security.trusted_proxies")}
                  onChange={(e) => set("trusted_proxies", (e.target as unknown as HTMLTextAreaElement).value.split(/[\s,]+/).filter(Boolean))}
                  error={f.trusted_proxies} hint={locked.has("security.trusted_proxies") ? t("settings.locked_env") : t("settings.trusted_proxies_hint")} />
                <Field label={t("settings.outbound_allow")} multiline rows={3} value={v.outbound_allow.join("\n")} disabled={locked.has("security.outbound_allow")}
                  onChange={(e) => set("outbound_allow", (e.target as unknown as HTMLTextAreaElement).value.split(/[\s,]+/).filter(Boolean))}
                  error={f.outbound_allow} hint={locked.has("security.outbound_allow") ? t("settings.locked_env") : t("settings.outbound_allow_hint")} />
                <Field label={t("settings.priv_idle")} type="number" value={v.privileged_idle_minutes} onChange={(e) => set("privileged_idle_minutes", num(e.target.value))} error={f.privileged_idle_minutes} />
                <Field label={t("settings.priv_absolute")} type="number" value={v.privileged_absolute_minutes} onChange={(e) => set("privileged_absolute_minutes", num(e.target.value))} error={f.privileged_absolute_minutes} />
              </>
            )}
          </SectionForm>)} />
        <Route path="storage" element={settings.storage && (
          <>
            <RepositoryPanel />
            <SectionForm key="storage" section="storage" initial={settings.storage} onSaved={onSaved}>
              {(v, set, f) => (
                <>
                  <Field label={t("settings.warn_free")} type="number" value={v.warning_free_percent} onChange={(e) => set("warning_free_percent", num(e.target.value))} error={f.warning_free_percent} />
                  <Field label={t("settings.critical_free")} type="number" value={v.critical_free_percent} onChange={(e) => set("critical_free_percent", num(e.target.value))} error={f.critical_free_percent} />
                  <Checkbox label={t("settings.repo_encryption_default")} checked={v.repository_encryption_default} onChange={(x) => set("repository_encryption_default", x)} />
                  <Field label={t("settings.verify_interval")} type="number" min={0} value={v.verify_interval_days}
                    onChange={(e) => set("verify_interval_days", num(e.target.value))} error={f.verify_interval_days} hint={t("settings.verify_interval_hint")} />
                  <Checkbox label={t("settings.verify_all")} checked={v.verify_all_periodic} onChange={(x) => set("verify_all_periodic", x)} hint={t("settings.verify_all_hint")} />
                  <Field label={t("settings.restore_test_days")} type="number" min={0} value={v.restore_test_days}
                    onChange={(e) => set("restore_test_days", num(e.target.value))} error={f.restore_test_days} hint={t("settings.restore_test_days_hint")} />
                </>
              )}
            </SectionForm>
          </>)} />
        <Route path="retention" element={settings.retention && (
          <>
            <RetentionStatus />
            <SectionForm key="retention" section="retention" initial={settings.retention as unknown as Record<string, unknown> & RetentionSettings} onSaved={onSaved}>
              {(v, set, f) => {
                const days = (k: keyof RetentionSettings, label: string, fallback: number, hint?: string) => (
                  <PeriodField key={k} label={label} hint={hint} value={v[k]} onChange={(x) => set(k, x)} unit={t("retention.days")}
                    fallback={fallback} error={f[k]} max={3650} />
                );
                return (
                  <>
                    <h3 className="form-group-title">{t("retention.group.logs")}</h3>
                    {days("audit_days", t("retention.audit"), 365)}
                    {days("application_log_days", t("retention.application_log"), 90)}
                    {days("mail_log_days", t("retention.mail_log"), 90)}
                    <h3 className="form-group-title">{t("retention.group.history")}</h3>
                    {days("run_history_days", t("retention.run_history"), 90, t("retention.run_history_hint"))}
                    {days("restore_history_days", t("retention.restore_history"), 90)}
                    {days("notification_days", t("retention.notification"), 90)}
                    {days("deleted_point_days", t("retention.deleted_points"), 90, t("retention.deleted_points_hint"))}
                    <h3 className="form-group-title">{t("retention.group.temporary")}</h3>
                    <PeriodField label={t("retention.exports")} value={v.export_hours} onChange={(x) => set("export_hours", x)}
                      unit={t("retention.hours")} fallback={24} error={f.export_hours} max={8760} />
                    {days("directory_cache_days", t("retention.directory_cache"), 90)}
                  </>
                );
              }}
            </SectionForm>
          </>)} />
        <Route path="privacy" element={<PrivacyReportView />} />
        <Route path="mail" element={settings.mail && <MailSection initial={settings.mail} onSaved={onSaved} />} />
        <Route path="notifications" element={settings.notifications && (
          <>
            <SectionForm key="notifications" section="notifications" initial={settings.notifications as unknown as Record<string, unknown> & NotificationSettings} onSaved={onSaved}
              intro={<p className="form-intro">{t("notify.intro")} <Link to="/settings/mail">{t("notify.delivery")}</Link></p>}>
              {(v, set, f) => (
                <>
                  <Checkbox label={t("notify.enabled")} checked={v.enabled} onChange={(x) => set("enabled", x)} />
                  <Field label={t("notify.recipients")} multiline rows={3} value={v.recipients.join("\n")} error={f.recipients} hint={t("notify.recipients_hint")}
                    onChange={(e) => set("recipients", (e.target as unknown as HTMLTextAreaElement).value.split("\n").map((x) => x.trim()).filter(Boolean))} />
                  <fieldset className="checklist">
                    <legend>{t("notify.events")}</legend>
                    {v.available_events.map((ev) => (
                      <label key={ev}><input type="checkbox" checked={v.events[ev] !== false} onChange={(e) => set("events", { ...v.events, [ev]: e.target.checked })} />
                        {tryT("notify.event." + ev) ?? ev}</label>
                    ))}
                  </fieldset>
                  <Checkbox label={t("notify.send_recovery")} checked={v.send_recovery} onChange={(x) => set("send_recovery", x)} hint={t("notify.send_recovery_hint")} />
                </>
              )}
            </SectionForm>
            <NotificationHistory />
          </>)} />
        <Route path="sso" element={settings.sso && (
          <SectionForm key="sso" section="sso" initial={settings.sso as unknown as Record<string, unknown> & SsoSettings} onSaved={onSaved}
            intro={<p className="form-intro">{t("sso.intro")}</p>}>
            {(v, set, f) => (
              <>
                <Checkbox label={t("sso.enabled")} checked={v.enabled} onChange={(x) => set("enabled", x)} />
                {f.enabled && <p className="field-error">{tryT("fieldmsg." + f.enabled) ?? f.enabled}</p>}
                <Field label={t("sso.issuer")} value={v.issuer} onChange={(e) => set("issuer", e.target.value)} error={f.issuer}
                  placeholder="https://id.example.org/realms/main" hint={t("sso.issuer_hint")} />
                <Field label={t("sso.client_id")} value={v.client_id} onChange={(e) => set("client_id", e.target.value)} error={f.client_id} autoComplete="off" />
                <Field label={t("sso.client_secret")} type="password" value={v.client_secret ?? ""} autoComplete="new-password" error={f.client_secret}
                  placeholder={v.has_client_secret ? t("mail.secret_stored") : ""} onChange={(e) => set("client_secret", e.target.value)}
                  hint={v.has_client_secret ? t("common.secret_keep") : undefined} />
                <Field label={t("sso.button_label")} value={v.button_label} onChange={(e) => set("button_label", e.target.value)} error={f.button_label}
                  placeholder={t("login.sso_default")} />
                <Checkbox label={t("sso.auto_redirect")} checked={v.auto_redirect} onChange={(x) => set("auto_redirect", x)} hint={t("sso.auto_redirect_hint")} />
                <Checkbox label={t("sso.link_by_username")} checked={v.link_by_username} onChange={(x) => set("link_by_username", x)} hint={t("sso.link_by_username_hint")} />
                <Checkbox label={t("sso.directory")} checked={v.directory} onChange={(x) => set("directory", x)} hint={t("sso.directory_hint")} />
                <SsoRules form={v} rules={v.rules} onChange={(r) => set("rules", r)} errors={f} />
                {v.redirect_uri ? (
                  <div className="sso-urls">
                    <strong>{t("sso.provider_settings")}</strong>
                    <Facts items={[
                      [t("sso.redirect_uri"), <code>{v.redirect_uri}</code>],
                      [t("sso.post_logout_uri"), <code>{v.post_logout_uri}</code>],
                      [t("sso.backchannel_uri"), <code>{v.backchannel_logout_uri}</code>],
                      [t("sso.web_origin"), <code>{v.web_origin}</code>],
                    ]} />
                  </div>
                ) : <Alert kind="warning">{t("sso.external_url_missing")}</Alert>}
                <SsoTest value={v} />
              </>
            )}
          </SectionForm>)} />
        <Route path="system" element={<SystemSection lang={lang} />} />
      </Routes>
      </div>
      </div>
    </>
  );
}

function RepositoryPanel() {
  const { t, tryT, lang } = useI18n();
  const [repo, setRepo] = useState<RepositoryInfo | null>(null);
  useEffect(() => { api.get<RepositoryInfo>("/api/v1/repository").then(setRepo).catch(() => undefined); }, []);
  if (!repo) return null;
  return (
    <section className="panel">
      <h2>{t("repo.title")}</h2>
      {repo.level !== "ok" && <Alert kind={repo.level === "warning" ? "warning" : "error"}>{tryT("repo.level." + repo.level)}</Alert>}
      <Facts items={[
        [t("repo.path"), <code>{repo.path}</code>],
        [t("repo.filesystem"), `${repo.filesystem || "–"} (${repo.mount_point || "–"})${repo.network_storage ? " – " + t("repo.network_short") : ""}`],
        [t("repo.free"), `${formatBytes(repo.free_bytes, lang)} / ${formatBytes(repo.total_bytes, lang)} (${repo.free_percent} %)`],
        [t("repo.format"), String(repo.format_version)],
      ]} />
    </section>
  );
}

function SystemSection({ lang }: { lang: string }) {
  const { t, tryT } = useI18n();
  const [info, setInfo] = useState<Record<string, unknown> | null>(null);
  const [checks, setChecks] = useState<{ status: string; checks: Check[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => { api.get<Record<string, unknown>>("/api/v1/system/info").then(setInfo).catch((e) => setError(errorMessage(e, t, tryT))); }, [t, tryT]);
  const selfCheck = async () => {
    setBusy(true);
    try {
      setChecks(await api.post("/api/v1/system/self-check"));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };
  if (!info) return error ? <Alert kind="error">{error}</Alert> : <Spinner />;
  const s = (k: string) => String(info[k] ?? "–");
  const enc = info.repository_encryption as { jobs_total: number; jobs_encrypted: number } | undefined;
  // The bundle needs step-up; a probe request triggers the dialog first.
  const downloadBundle = () => download("/api/v1/system/recovery-bundle").catch((e) => setError(errorMessage(e, t, tryT)));
  return (
    <section className="panel">
      {error && <Alert kind="error">{error}</Alert>}
      <Facts items={[
        [t("system.version"), s("version")],
        [t("system.schema"), s("schema_version")],
        [t("system.repo_format"), s("repository_format")],
        [t("system.remote_protocol"), s("remote_protocol")],
        [t("system.started"), formatDateTime(String(info.started_at), lang)],
        [t("system.data_dir"), <code>{s("data_dir")}</code>],
        [t("system.master_key"), <><code>{s("master_key_file")}</code> ({t("system.key_id")} {s("master_key_id")})</>],
        [t("system.recovery"), info.recovery_confirmed ? formatDateTime(String(info.recovery_confirmed_at), lang) : t("common.no")],
        [t("system.repo_encryption"), enc ? t("system.repo_encryption_value", { enc: enc.jobs_encrypted, total: enc.jobs_total }) : "–"],
      ]} />
      {enc && enc.jobs_encrypted < enc.jobs_total && <Alert kind="warning">{t("system.repo_encryption_partial")}</Alert>}
      <Alert kind="info" title={t("system.recovery_material")}>{t("system.recovery_material_text")}</Alert>
      <details className="details">
        <summary>{t("system.rotation_title")}</summary>
        <p className="muted small">{t("system.rotation_text")}</p>
        <pre className="code-block">{`docker compose stop cloud-backup-manager
head -c 32 /dev/urandom | base64 > app_master_key_new   # neuer Schlüssel
docker compose run --rm -v "$PWD/app_master_key_new:/run/secrets/app_master_key_new:ro" \
  cloud-backup-manager rotate-master-key --new-key-file /run/secrets/app_master_key_new
# Secret-Datei durch den neuen Schlüssel ersetzen, dann:
docker compose up -d`}</pre>
      </details>
      <div className="form-actions form-actions-left">
        <Button onClick={selfCheck} busy={busy}>{t("system.self_check")}</Button>
        <Button onClick={downloadBundle}>{t("system.recovery_bundle")}</Button>
      </div>
      {checks && (
        <>
          <Alert kind={checks.status === "ok" ? "success" : checks.status === "warning" ? "warning" : "error"}>{t(`system.result.${checks.status as "ok"}`)}</Alert>
          <ChecksList checks={checks.checks} />
        </>
      )}
    </section>
  );
}

/** Sends a test mail with the form's (unsaved) values after a confirmation. */
function NotificationHistory() {
  const { t, tryT, lang } = useI18n();
  const [items, setItems] = useState<NotificationEntry[] | null>(null);
  useEffect(() => { api.get<{ items: NotificationEntry[] }>("/api/v1/notifications").then((r) => setItems(r.items)).catch(() => setItems([])); }, []);
  if (!items) return <Skeleton rows={1} />;
  return (
    <section className="panel panel-flush">
      <h2 className="panel-pad">{t("notify.history")}</h2>
      {items.length === 0 ? <p className="muted panel-pad">{t("notify.history_empty")}</p> : (
        <div className="table-wrap"><table className="table">
          <thead><tr><th>{t("notify.opened")}</th><th>{t("notify.event")}</th><th>{t("servers.status")}</th><th>{t("notify.sent")}</th></tr></thead>
          <tbody>{items.map((n) => (
            <tr key={n.id}>
              <td className="muted">{formatDateTime(n.opened_at, lang)}</td>
              <td>{n.title.replace("[Cloud Backup Manager] ", "")}<div className="muted small">{tryT("notify.event." + n.event) ?? n.event}</div></td>
              <td>{n.state === "open" ? <span className="tag tag-database">{t("notify.state.open")}</span> : <span className="muted small">{t("notify.state.resolved")} {formatDateTime(n.resolved_at, lang)}</span>}</td>
              <td className="muted small">{n.send_error ? <span className="field-hint warn">{n.send_error}</span> : n.last_sent_at ? formatDateTime(n.last_sent_at, lang) : "–"}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
    </section>
  );
}
