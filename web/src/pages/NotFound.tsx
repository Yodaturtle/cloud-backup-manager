import { Link } from "react-router-dom";
import { EmptyState } from "../components/ui";
import { useI18n } from "../lib/i18n";

export function NotFoundPage() {
  const { t } = useI18n();
  return <EmptyState title={t("notfound.title")} action={<Link className="btn btn-secondary" to="/">{t("nav.dashboard")}</Link>}>{t("notfound.text")}</EmptyState>;
}
