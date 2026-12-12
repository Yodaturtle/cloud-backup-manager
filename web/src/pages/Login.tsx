import { useEffect, useState } from "react";
import { useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { Alert, Button, Field, AuthVersion } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";
import type { SessionView } from "../lib/types";
import { getCredential, passkeysSupported } from "../lib/webauthn";

type Mode = "password" | "recovery";

export function LoginPage() {
  const { t, tryT } = useI18n();
  const { session, apply } = useSession();
  const navigate = useNavigate();
  const location = useLocation();
  const [mode, setMode] = useState<Mode>("password");
  const [username, setUsername] = useState("");
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState<"" | "password" | "passkey">("");
  const [params] = useSearchParams();
  const ssoError = params.get("sso_error");
  const [error, setError] = useState(ssoError ? tryT("error." + ssoError) ?? t("error.SSO_FAILED") : "");
  const sso = session?.sso;
  const from = (location.state as { from?: string } | null)?.from;
  const ssoURL = "/auth/oidc/login?return=" + encodeURIComponent(from && from !== "/login" ? from : "/");
  // Provider unreachable or a transient failure: offer a retry.
  const retry = ssoError === "SSO_PROVIDER" || ssoError === "SSO_TARGET_BLOCKED" || ssoError === "SSO_FAILED" || ssoError === "SSO_STATE";
  // The local sign-in stays reachable with ?local=1 (e.g. when the identity
  // provider is down); after a logout or an error the page waits.
  const local = params.get("local") === "1";
  const auto = !!sso?.auto_redirect && !local && !ssoError && params.get("logged_out") !== "1";
  useEffect(() => { if (auto) window.location.replace(ssoURL); }, [auto, ssoURL]);

  const done = (s: SessionView) => {
    apply(s);
    const from = (location.state as { from?: string } | null)?.from;
    navigate(from && from !== "/login" ? from : "/", { replace: true });
  };

  const fail = (e: unknown) => {
    if (e instanceof ApiError && e.code === "RATE_LIMITED") {
      const secs = Number(e.detail.retry_after_seconds ?? 60);
      setError(t("login.rate_limited", { minutes: Math.max(1, Math.ceil(secs / 60)) }));
    } else {
      setError(errorMessage(e, t, tryT));
    }
  };

  const submit = async () => {
    setBusy("password");
    setError("");
    try {
      const s = mode === "password"
        ? await api.post<SessionView>("/api/v1/auth/login", { username, password: secret })
        : await api.post<SessionView>("/api/v1/auth/login/recovery", { username, code: secret });
      done(s);
    } catch (e) {
      fail(e);
      setSecret("");
    } finally {
      setBusy("");
    }
  };

  const passkey = async () => {
    setBusy("passkey");
    setError("");
    try {
      const begin = await api.post<{ ceremony_id: string; options: Record<string, unknown> }>("/api/v1/auth/passkey/login/begin");
      const credential = await getCredential(begin.options);
      done(await api.post<SessionView>("/api/v1/auth/passkey/login/finish", { ceremony_id: begin.ceremony_id, credential }));
    } catch (e) {
      fail(e);
    } finally {
      setBusy("");
    }
  };

  const canPasskey = session?.passkeys_available && passkeysSupported();
  const showLocal = !sso || local || !sso.auto_redirect;
  if (auto) return <div className="center-screen" />;

  return (
    <div className="auth-screen">
      <div className="auth-card">
        <div className="auth-brand">
          <img src="/favicon.svg" alt="" width={40} height={40} />
          <h1>{session?.application_name}</h1>
        </div>
        {params.get("logged_out") === "1" && !error && <Alert kind="success">{t("login.logged_out")}</Alert>}
        {error && <Alert kind="error">{error}</Alert>}
        {sso && (
          <>
            <a className="btn btn-primary btn-block btn-large" href={ssoURL}>
              {retry ? t("login.sso_retry") : t("login.sso_with", { name: sso.label || t("login.sso_default") })}</a>
            {showLocal && <p className="divider-text">{t("login.or")}</p>}
          </>
        )}
        {showLocal && canPasskey && mode === "password" && (
          <>
            <Button variant={sso ? "secondary" : "primary"} className="btn-block btn-large" onClick={passkey} busy={busy === "passkey"} disabled={!!busy}>
              {t("login.passkey")}
            </Button>
            <p className="divider-text">{t("login.or")}</p>
          </>
        )}
        {showLocal && <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
          <Field label={t("login.username")} autoComplete="username webauthn" value={username}
            onChange={(e) => setUsername(e.target.value)} required autoFocus={!canPasskey} />
          {mode === "password" ? (
            <Field label={t("login.password")} type="password" autoComplete="current-password" value={secret}
              onChange={(e) => setSecret(e.target.value)} required />
          ) : (
            <Field label={t("login.recovery_code")} autoComplete="one-time-code" value={secret} placeholder="XXXX-XXXX-XXXX-XXXX"
              onChange={(e) => setSecret(e.target.value)} required hint={t("login.recovery_hint")} />
          )}
          <Button type="submit" variant={(canPasskey && mode === "password") || sso ? "secondary" : "primary"} className="btn-block"
            busy={busy === "password"} disabled={!!busy}>
            {mode === "password" ? t("login.submit_password") : t("login.submit_recovery")}
          </Button>
        </form>}
        {showLocal ? (
          <button className="link-button" onClick={() => { setMode(mode === "password" ? "recovery" : "password"); setSecret(""); setError(""); }}>
            {mode === "password" ? t("login.use_recovery") : t("login.back_to_password")}
          </button>
        ) : (
          <a className="link-button" href="/login?local=1">{t("login.local")}</a>
        )}
      </div>
      <AuthVersion />
    </div>
  );
}
