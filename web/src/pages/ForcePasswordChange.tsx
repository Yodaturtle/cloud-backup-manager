import { useState } from "react";
import { Alert, Button, Field, AuthVersion } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage, fieldErrors } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";

/** Shown after a recovery-code login or with an administrator-set password. */
export function ForcePasswordChange() {
  const { t, tryT } = useI18n();
  const { refresh, clear } = useSession();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [fields, setFields] = useState<Record<string, string>>({});

  const submit = async () => {
    setError("");
    setFields({});
    if (next !== repeat) {
      setFields({ repeat: t("account.password_mismatch") });
      return;
    }
    setBusy(true);
    try {
      await api.post("/api/v1/account/password", { current_password: current, new_password: next });
      await refresh();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-screen">
      <form className="auth-card" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <h1>{t("force.title")}</h1>
        <p>{t("force.text")}</p>
        {error && <Alert kind="error">{error}</Alert>}
        <Field label={t("account.current_password")} type="password" autoComplete="current-password" value={current}
          onChange={(e) => setCurrent(e.target.value)} error={fields.current_password} hint={t("force.current_hint")} />
        <Field label={t("account.new_password")} type="password" autoComplete="new-password" value={next}
          onChange={(e) => setNext(e.target.value)} error={fields.new_password} required />
        <Field label={t("account.repeat_password")} type="password" autoComplete="new-password" value={repeat}
          onChange={(e) => setRepeat(e.target.value)} error={fields.repeat} required />
        <Button type="submit" variant="primary" className="btn-block" busy={busy}>{t("account.change_password")}</Button>
        <button type="button" className="link-button" onClick={() => api.post("/api/v1/auth/logout").finally(clear)}>{t("nav.logout")}</button>
      </form>
      <AuthVersion />
    </div>
  );
}
