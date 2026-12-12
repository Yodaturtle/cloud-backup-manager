import { Link } from "react-router-dom";
import { AuthVersion } from "../components/ui";
import { useI18n } from "../lib/i18n";
import { useSession } from "../lib/session";

/** Shown after signing out at the identity provider. */
export function LoggedOutPage() {
  const { t } = useI18n();
  const { session } = useSession();
  return (
    <div className="auth-screen">
      <div className="auth-card">
        <div className="auth-brand">
          <img src="/favicon.svg" alt="" width={40} height={40} />
          <h1>{session?.application_name}</h1>
        </div>
        <p>{t("login.logged_out")}</p>
        <Link className="btn btn-primary btn-block" to="/login">{t("idp.sign_in_again")}</Link>
      </div>
      <AuthVersion />
    </div>
  );
}
