import { useEffect, useRef, useState } from "react";
import { api, onStepUpRequired } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";
import { getCredential, passkeysSupported } from "../lib/webauthn";
import { ssoStepUp } from "./Sso";
import { Alert, Button, Dialog, Field } from "./ui";

/**
 * Global dialog shown when the server answers STEP_UP_REQUIRED. The
 * pending request is repeated automatically after a successful
 * confirmation (see lib/api.ts).
 */
export function StepUpDialog() {
  const { t, tryT } = useI18n();
  const { session } = useSession();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const resolver = useRef<((ok: boolean) => void) | null>(null);
  const cancelSso = useRef<(() => void) | null>(null);
  const sso = !!session?.user?.sso;

  useEffect(() => {
    onStepUpRequired(() => new Promise<boolean>((resolve) => {
      resolver.current = resolve;
      setPassword("");
      setError("");
      setOpen(true);
    }));
    return () => onStepUpRequired(null);
  }, []);

  const finish = (ok: boolean) => {
    cancelSso.current?.();
    cancelSso.current = null;
    setOpen(false);
    setPassword("");
    resolver.current?.(ok);
    resolver.current = null;
  };

  const withPassword = async () => {
    setBusy(true);
    setError("");
    try {
      await api.post("/api/v1/auth/step-up/password", { password });
      finish(true);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };

  const withPasskey = async () => {
    setBusy(true);
    setError("");
    try {
      const begin = await api.post<{ ceremony_id: string; options: Record<string, unknown> }>("/api/v1/auth/step-up/passkey/begin");
      const credential = await getCredential(begin.options);
      await api.post("/api/v1/auth/step-up/passkey/finish", { ceremony_id: begin.ceremony_id, credential });
      finish(true);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };

  // Accounts of the identity provider confirm there (popup window).
  const withProvider = async () => {
    setBusy(true);
    setError("");
    const r = await ssoStepUp(cancelSso);
    cancelSso.current = null;
    setBusy(false);
    if (r.ok) finish(true);
    else if (r.blocked) setError(t("stepup.popup_blocked"));
    else if (r.code && r.code !== "SSO_CANCELLED") setError(tryT("error." + r.code) ?? t("error.SSO_FAILED"));
  };

  const hasPasskey = (session?.user?.passkey_count ?? 0) > 0 && session?.passkeys_available && passkeysSupported();

  if (sso) {
    return (
      <Dialog open={open} title={t("stepup.title")} onClose={() => finish(false)}
        footer={<>
          <Button onClick={() => finish(false)}>{t("common.cancel")}</Button>
          <Button variant="primary" onClick={withProvider} busy={busy}>{t("stepup.sso")}</Button>
        </>}>
        <p>{t("stepup.sso_explain")}</p>
        {busy && <p className="muted small">{t("stepup.sso_waiting")}</p>}
        {error && <Alert kind="error">{error}</Alert>}
      </Dialog>
    );
  }

  return (
    <Dialog open={open} title={t("stepup.title")} onClose={() => finish(false)}
      footer={<>
        <Button onClick={() => finish(false)} disabled={busy}>{t("common.cancel")}</Button>
        <Button variant="primary" form="stepup-form" type="submit" busy={busy} disabled={!password}>{t("stepup.confirm")}</Button>
      </>}>
      <p>{t("stepup.explain")}</p>
      {error && <Alert kind="error">{error}</Alert>}
      {hasPasskey && (
        <>
          <Button variant="primary" className="btn-block" onClick={withPasskey} busy={busy}>{t("stepup.passkey")}</Button>
          <p className="divider-text">{t("login.or")}</p>
        </>
      )}
      <form id="stepup-form" onSubmit={(e) => { e.preventDefault(); void withPassword(); }}>
        <Field label={t("login.password")} type="password" autoComplete="current-password" value={password}
          onChange={(e) => setPassword(e.target.value)} autoFocus={!hasPasskey} />
      </form>
    </Dialog>
  );
}
