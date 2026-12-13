import { useLocation } from "react-router-dom";
import { useI18n } from "../lib/i18n";
import { TabBar } from "./Overflow";

/**
 * Sections of the "Backup" area: jobs are the entry
 * point; all restore points and the restore activity stay reachable here.
 */
export function BackupTabs() {
  const { t } = useI18n();
  const { pathname } = useLocation();
  const tabs = [
    { key: "/jobs", label: t("backup.tab.jobs"), to: "/jobs" },
    { key: "/restore-points", label: t("backup.tab.points"), to: "/restore-points" },
    { key: "/restores", label: t("backup.tab.restores"), to: "/restores" },
    { key: "/reports", label: t("backup.tab.reports"), to: "/reports" },
  ];
  const active = tabs.find((x) => pathname.startsWith(x.key))?.key ?? "/jobs";
  return <div className="area-tabs"><TabBar tabs={tabs} active={active} label={t("nav.backup")} /></div>;
}
