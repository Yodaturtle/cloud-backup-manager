import { useEffect, useState } from "react";
import { Alert, Button, Checkbox, Facts, Field, Select, Spinner, AuthVersion } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage, fieldErrors } from "../lib/errors";
import { formatBytes } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";
import type { Language, SessionView, SetupStatus } from "../lib/types";
import { RecoveryCodes } from "./RecoveryCodes";

const steps = ["language", "admin", "access", "storage", "encryption", "summary"] as const;
type Step = (typeof steps)[number];

function timezones(): string[] {
  const intl = Intl as unknown as { supportedValuesOf?: (k: string) => string[] };
  return intl.supportedValuesOf ? intl.supportedValuesOf("timeZone") : ["UTC", "Europe/Berlin"];
}

export function SetupPage() {
  const { t, tryT, lang, setLang } = useI18n();
  const { apply } = useSession();
  const [status, setStatus] = useState<SetupStatus | null>(null);
  const [step, setStep] = useState<Step>("language");
  const [form, setForm] = useState({ username: "", display_name: "", password: "", repeat: "", external_url: "",
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC", repository_encryption: true });
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ session: SessionView; recovery_codes: string[] } | null>(null);

  useEffect(() => {
    api.get<SetupStatus>("/api/v1/setup/status").then((s) => {
      setStatus(s);
      setForm((f) => ({ ...f, external_url: s.external_url || s.suggested_external_url || "" }));
    }).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [t, tryT]);

  if (result) {
    return (
      <div className="auth-screen">
        <div className="auth-card auth-card-wide">
          <h1>{t("setup.codes_title")}</h1>
          <RecoveryCodes codes={result.recovery_codes} onDone={() => apply(result.session)} doneLabel={t("setup.finish")} />
        </div>
      </div>
    );
  }
  if (!status) return <div className="center-screen">{error ? <Alert kind="error">{error}</Alert> : <Spinner />}</div>;

  const set = <K extends keyof typeof form>(k: K, v: (typeof form)[K]) => setForm((f) => ({ ...f, [k]: v }));
  const idx = steps.indexOf(step);
  const minLen = status.password_min_length ?? 12;

  const validateStep = (): boolean => {
    const f: Record<string, string> = {};
    if (step === "admin") {
      if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$/.test(form.username)) f.username = t("setup.username_rule");
      if (!form.display_name.trim()) f.display_name = t("common.required");
      if ([...form.password].length < minLen) f.password = t("account.password_rule", { min: minLen });
      if (form.password !== form.repeat) f.repeat = t("account.password_mismatch");
    }
    if (step === "access" && !status.external_url_locked && !/^https?:\/\/[^/\s]+$/.test(form.external_url.replace(/\/$/, ""))) {
      f.external_url = t("setup.url_rule");
    }
    setFields(f);
    return Object.keys(f).length === 0;
  };

  const next = () => { if (validateStep()) setStep(steps[idx + 1]!); };

  const submit = async () => {
    setBusy(true);
    setError("");
    try {
      const r = await api.post<{ session: SessionView; recovery_codes: string[] }>("/api/v1/setup", {
        username: form.username.trim(), display_name: form.display_name.trim(), password: form.password,
        external_url: form.external_url.replace(/\/$/, ""), timezone: form.timezone, language: lang,
        repository_encryption: form.repository_encryption,
      });
      setForm((f) => ({ ...f, password: "", repeat: "" }));
      setResult(r);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      const fe = fieldErrors(e);
      setFields(fe);
      if (fe.username || fe.password || fe.display_name) setStep("admin");
      else if (fe.external_url || fe.timezone) setStep("access");
    } finally {
      setBusy(false);
    }
  };

  const repo = status.repository;
  return (
    <div className="auth-screen">
      <div className="auth-card auth-card-wide">
        <div className="auth-brand"><img src="/favicon.svg" alt="" width={36} height={36} /><h1>{t("setup.title")}</h1></div>
        <ol className="stepper" aria-label={t("setup.progress")}>
          {steps.map((s, i) => (
            <li key={s} className={i < idx ? "done" : i === idx ? "current" : ""} aria-current={i === idx ? "step" : undefined}>
              {t(`setup.step.${s}`)}
            </li>
          ))}
        </ol>
        {error && <Alert kind="error">{error}</Alert>}
        <form onSubmit={(e) => { e.preventDefault(); if (step === "summary") void submit(); else next(); }}>
          {step === "language" && (
            <>
              <p>{t("setup.welcome")}</p>
              <Select label={t("account.language")} value={lang} onChange={(v) => setLang(v as Language)}
                options={[{ value: "de", label: "Deutsch" }, { value: "en", label: "English" }]} />
            </>
          )}
          {step === "admin" && (
            <>
              <p>{t("setup.admin_text")}</p>
              <Field label={t("login.username")} value={form.username} onChange={(e) => set("username", e.target.value)}
                autoComplete="username" error={fields.username} required autoFocus />
              <Field label={t("users.display_name")} value={form.display_name} onChange={(e) => set("display_name", e.target.value)}
                error={fields.display_name} required />
              <Field label={t("login.password")} type="password" autoComplete="new-password" value={form.password}
                onChange={(e) => set("password", e.target.value)} error={fields.password} hint={t("account.password_rule", { min: minLen })} required />
              <Field label={t("account.repeat_password")} type="password" autoComplete="new-password" value={form.repeat}
                onChange={(e) => set("repeat", e.target.value)} error={fields.repeat} required />
            </>
          )}
          {step === "access" && (
            <>
              <Field label={t("settings.external_url")} value={form.external_url} disabled={status.external_url_locked}
                onChange={(e) => set("external_url", e.target.value)} error={fields.external_url}
                hint={status.external_url_locked ? t("settings.locked_env") : t("setup.url_hint")} />
              <Select label={t("settings.timezone")} value={form.timezone} onChange={(v) => set("timezone", v)}
                options={timezones().map((z) => ({ value: z, label: z }))} />
            </>
          )}
          {step === "storage" && repo && (
            <>
              <p>{t("setup.storage_text")}</p>
              {repo.level !== "ok" && <Alert kind={repo.level === "warning" ? "warning" : "error"}>{tryT("repo.level." + repo.level)}</Alert>}
              {repo.network_storage && <Alert kind="info">{t("repo.network")}</Alert>}
              <Facts items={[
                [t("repo.path"), <code>{repo.path}</code>],
                [t("repo.filesystem"), `${repo.filesystem || "–"} (${repo.mount_point || "–"})`],
                [t("repo.free"), `${formatBytes(repo.free_bytes, lang)} / ${formatBytes(repo.total_bytes, lang)} (${repo.free_percent} %)`],
                [t("repo.writable"), repo.writable ? t("common.yes") : t("common.no")],
              ]} />
            </>
          )}
          {step === "encryption" && (
            <>
              <Alert kind={status.encryption?.master_key_loaded ? "success" : "error"} title={t("setup.master_key")}>
                {t("setup.master_key_text", { id: status.encryption?.master_key_id ?? "–" })}
              </Alert>
              <Checkbox label={t("settings.repo_encryption_default")} checked={form.repository_encryption}
                onChange={(v) => set("repository_encryption", v)} hint={t("setup.repo_encryption_hint")} />
            </>
          )}
          {step === "summary" && (
            <>
              <p>{t("setup.summary_text")}</p>
              <Facts items={[
                [t("login.username"), form.username],
                [t("users.display_name"), form.display_name],
                [t("settings.external_url"), form.external_url],
                [t("settings.timezone"), form.timezone],
                [t("account.language"), lang === "de" ? "Deutsch" : "English"],
                [t("settings.repo_encryption_default"), form.repository_encryption ? t("common.yes") : t("common.no")],
              ]} />
            </>
          )}
          <div className="form-actions">
            {idx > 0 && <Button type="button" onClick={() => setStep(steps[idx - 1]!)} disabled={busy}>{t("common.back")}</Button>}
            <Button type="submit" variant="primary" busy={busy}>{step === "summary" ? t("setup.create") : t("common.next")}</Button>
          </div>
        </form>
      </div>
      <AuthVersion />
    </div>
  );
}
