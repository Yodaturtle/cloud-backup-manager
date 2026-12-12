import { AuthVersion } from "../components/ui";
import { useEffect } from "react";
import { useSearchParams } from "react-router-dom";
import { useI18n } from "../lib/i18n";

/**
 * End of a re-authentication in the popup window: reports the result to
 * the application window and closes itself.
 */
export function AuthDonePage() {
  const { t, tryT } = useI18n();
  const [params] = useSearchParams();
  const test = params.get("result") === "test";
  const ok = params.get("result") === "ok";
  const code = params.get("code") ?? "";
  useEffect(() => {
    const ch = new BroadcastChannel("cbm-auth");
    ch.postMessage({ type: test ? "ssotest" : "stepup", ok, code });
    ch.close();
    const timer = window.setTimeout(() => window.close(), ok || test ? 300 : 4000);
    return () => window.clearTimeout(timer);
  }, [ok, code, test]);
  if (test) {
    return (
      <div className="auth-screen">
        <div className="auth-card"><p>{t("idp.test_done")}</p><p className="muted small">{t("stepup.close_window")}</p></div>
        <AuthVersion />
      </div>
    );
  }
  return (
    <div className="auth-screen">
      <div className="auth-card">
        <p>{ok ? t("stepup.done") : tryT("error." + code) ?? t("error.SSO_FAILED")}</p>
        <p className="muted small">{t("stepup.close_window")}</p>
      </div>
      <AuthVersion />
    </div>
  );
}
