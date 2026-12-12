import { useCallback, useEffect, useState } from "react";
import { Alert, Button, Dialog, Field, PageHeader, Select, Skeleton } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage, fieldErrors } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { applyTheme, useSession } from "../lib/session";
import type { Passkey, Theme, User } from "../lib/types";
import type { MessageKey } from "../locales/de";
import { createCredential, passkeysSupported } from "../lib/webauthn";
import { RecoveryCodes } from "./RecoveryCodes";
import { useToast } from "../components/Toast";

interface AccountData { user: User; recovery_codes_remaining: number; passkeys: Passkey[] }

export function AccountPage() {
  const { t, tryT, lang } = useI18n();
  const { session, refresh } = useSession();
  const toast = useToast();
  const [data, setData] = useState<AccountData | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    api.get<AccountData>("/api/v1/account").then(setData).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [t, tryT]);
  useEffect(load, [load]);

  if (!data) return error ? <Alert kind="error">{error}</Alert> : <Skeleton />;
  const done = (key: MessageKey, vars?: Record<string, number>) => { setError(""); toast(t(key, vars)); load(); void refresh(); };
  const fail = (e: unknown) => setError(errorMessage(e, t, tryT));

  return (
    <>
      <PageHeader title={t("account.title")} subtitle={`${data.user.username} – ${tryT("role." + data.user.role) ?? ""}`} />
      {error && <Alert kind="error">{error}</Alert>}
      {data.user.sso ? (
        <div className="grid-2">
          <ProfilePanel user={data.user} onSaved={() => done("common.saved")} onError={fail} />
          <section className="panel">
            <h2>{t("account.sso_title")}</h2>
            <p>{t("account.sso_text")}</p>
          </section>
        </div>
      ) : (
        <>
          <div className="grid-2">
            <ProfilePanel user={data.user} onSaved={() => done("common.saved")} onError={fail} />
            <PasswordPanel onSaved={(n) => done("account.password_changed", { n })} />
          </div>
          <PasskeyPanel passkeys={data.passkeys} available={!!session?.passkeys_available} lang={lang} onChanged={done} onError={fail} />
          <RecoveryPanel remaining={data.recovery_codes_remaining} onChanged={() => load()} onError={fail} />
        </>
      )}
    </>
  );
}

function ProfilePanel({ user, onSaved, onError }: { user: User; onSaved: () => void; onError: (e: unknown) => void }) {
  const { t, setLang } = useI18n();
  const [f, setF] = useState({ display_name: user.display_name, theme: user.theme, language: user.language });
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true);
    try {
      await api.patch("/api/v1/account", f);
      applyTheme(f.theme);
      if (f.language) setLang(f.language);
      onSaved();
    } catch (e) {
      onError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="panel" onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <h2>{t("account.profile")}</h2>
      <Field label={t("users.display_name")} value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} required
        disabled={user.sso} hint={user.sso ? t("users.sso_hint") : undefined} />
      <Select label={t("account.theme")} value={f.theme} onChange={(v) => { setF({ ...f, theme: v as Theme }); applyTheme(v as Theme); }}
        options={(["dark", "light", "system"] as const).map((x) => ({ value: x, label: t(`account.theme.${x}`) }))} />
      <Select label={t("account.language")} value={f.language} onChange={(v) => setF({ ...f, language: v as User["language"] })}
        options={[{ value: "", label: t("account.language_default") }, { value: "de", label: "Deutsch" }, { value: "en", label: "English" }]} />
      <div className="form-actions"><Button type="submit" variant="primary" busy={busy}>{t("common.save")}</Button></div>
    </form>
  );
}

function PasswordPanel({ onSaved }: { onSaved: (revoked: number) => void }) {
  const { t, tryT } = useI18n();
  const [f, setF] = useState({ current: "", next: "", repeat: "" });
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setFields({});
    setError("");
    if (f.next !== f.repeat) { setFields({ repeat: t("account.password_mismatch") }); return; }
    setBusy(true);
    try {
      const r = await api.post<{ other_sessions_revoked: number }>("/api/v1/account/password", { current_password: f.current, new_password: f.next });
      setF({ current: "", next: "", repeat: "" });
      onSaved(r.other_sessions_revoked);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="panel" onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <h2>{t("account.change_password")}</h2>
      {error && <Alert kind="error">{error}</Alert>}
      <Field label={t("account.current_password")} type="password" autoComplete="current-password" value={f.current} onChange={(e) => setF({ ...f, current: e.target.value })} error={fields.current_password} required />
      <Field label={t("account.new_password")} type="password" autoComplete="new-password" value={f.next} onChange={(e) => setF({ ...f, next: e.target.value })} error={fields.new_password} required />
      <Field label={t("account.repeat_password")} type="password" autoComplete="new-password" value={f.repeat} onChange={(e) => setF({ ...f, repeat: e.target.value })} error={fields.repeat} required />
      <p className="muted small">{t("account.password_sessions_note")}</p>
      <div className="form-actions"><Button type="submit" variant="primary" busy={busy}>{t("account.change_password")}</Button></div>
    </form>
  );
}

function PasskeyPanel({ passkeys, available, lang, onChanged, onError }: {
  passkeys: Passkey[]; available: boolean; lang: string; onChanged: (key: MessageKey) => void; onError: (e: unknown) => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState("");
  const [renaming, setRenaming] = useState<Passkey | null>(null);
  const supported = passkeysSupported();

  const add = async () => {
    setBusy("add");
    try {
      const begin = await api.post<{ ceremony_id: string; options: Record<string, unknown> }>("/api/v1/account/passkeys/register/begin");
      const credential = await createCredential(begin.options);
      await api.post("/api/v1/account/passkeys/register/finish", { ceremony_id: begin.ceremony_id, name: name.trim(), credential });
      setName("");
      onChanged("passkeys.added");
    } catch (e) {
      onError(e);
    } finally {
      setBusy("");
    }
  };
  const remove = async (p: Passkey) => {
    if (!window.confirm(t("passkeys.delete_confirm", { name: p.name }))) return;
    setBusy(p.id);
    try {
      await api.del(`/api/v1/account/passkeys/${p.id}`);
      onChanged("passkeys.deleted");
    } catch (e) {
      onError(e);
    } finally {
      setBusy("");
    }
  };

  return (
    <section className="panel">
      <h2>{t("passkeys.title")}</h2>
      <p>{t("passkeys.text")}</p>
      {!available && <Alert kind="warning">{t("passkeys.no_external_url")}</Alert>}
      {available && !supported && <Alert kind="warning">{t("passkeys.unsupported")}</Alert>}
      {passkeys.length === 0 ? <p className="muted">{t("passkeys.none")}</p> : (
        <ul className="passkeys">
          {passkeys.map((p) => (
            <li key={p.id}>
              <span className="passkey-name">{p.name}</span>
              <span className="muted small">{t("passkeys.created", { when: formatDateTime(p.created_at, lang) })}
                {" – "}{p.last_used_at ? t("passkeys.last_used", { when: formatDateTime(p.last_used_at, lang) }) : t("passkeys.never_used")}</span>
              <span className="row-actions">
                <Button variant="ghost" onClick={() => setRenaming(p)}>{t("passkeys.rename")}</Button>
                <Button variant="ghost" onClick={() => remove(p)} busy={busy === p.id}>{t("common.delete")}</Button>
              </span>
            </li>
          ))}
        </ul>
      )}
      {available && supported && (
        <form className="inline-form" onSubmit={(e) => { e.preventDefault(); void add(); }}>
          <Field label={t("passkeys.name")} value={name} placeholder={t("passkeys.name_placeholder")} onChange={(e) => setName(e.target.value)} maxLength={80} />
          <Button type="submit" variant="primary" busy={busy === "add"}>{t("passkeys.add")}</Button>
        </form>
      )}
      {renaming && <RenameDialog passkey={renaming} onClose={() => setRenaming(null)} onDone={() => { setRenaming(null); onChanged("common.saved"); }} onError={onError} />}
    </section>
  );
}

function RenameDialog({ passkey, onClose, onDone, onError }: { passkey: Passkey; onClose: () => void; onDone: () => void; onError: (e: unknown) => void }) {
  const { t } = useI18n();
  const [name, setName] = useState(passkey.name);
  const save = async () => {
    try {
      await api.patch(`/api/v1/account/passkeys/${passkey.id}`, { name });
      onDone();
    } catch (e) {
      onError(e);
      onClose();
    }
  };
  return (
    <Dialog open title={t("passkeys.rename")} onClose={onClose}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" type="submit" form="rename-form">{t("common.save")}</Button></>}>
      <form id="rename-form" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <Field label={t("passkeys.name")} value={name} onChange={(e) => setName(e.target.value)} maxLength={80} required autoFocus />
      </form>
    </Dialog>
  );
}

function RecoveryPanel({ remaining, onChanged, onError }: { remaining: number; onChanged: () => void; onError: (e: unknown) => void }) {
  const { t } = useI18n();
  const [codes, setCodes] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const regenerate = async () => {
    if (!window.confirm(t("recovery.regenerate_confirm"))) return;
    setBusy(true);
    try {
      const r = await api.post<{ recovery_codes: string[] }>("/api/v1/account/recovery-codes");
      setCodes(r.recovery_codes);
    } catch (e) {
      onError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="panel">
      <h2>{t("recovery.title")}</h2>
      {codes ? <RecoveryCodes codes={codes} doneLabel={t("common.done")} onDone={() => { setCodes(null); onChanged(); }} /> : (
        <>
          <p>{t("recovery.remaining", { n: remaining })}</p>
          {remaining <= 3 && <Alert kind="warning">{t("recovery.low")}</Alert>}
          <Button onClick={regenerate} busy={busy}>{t("recovery.regenerate")}</Button>
        </>
      )}
    </section>
  );
}
