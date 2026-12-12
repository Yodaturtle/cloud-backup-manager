import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Alert, Button, Facts, PageHeader, Skeleton, RelTime } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useUser } from "../lib/session";
import { useToast } from "../components/Toast";
import type { RepositorySummary } from "../lib/types";
import { StorageBar } from "../components/StorageBar";

export function RepositoryPage() {
  const { t, tryT, lang } = useI18n();
  const [data, setData] = useState<RepositorySummary | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const { isAdmin } = useUser();
  const toast = useToast();
  const [cleaning, setCleaning] = useState("");
  const clean = async (id: string) => {
    setCleaning(id);
    try {
      const r = await api.post<{ removed_objects: number; removed_bytes: number }>(`/api/v1/jobs/${id}/gc`, {});
      toast(t("repo.gc_done", { n: r.removed_objects, size: formatBytes(r.removed_bytes, lang) }));
      load(true);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setCleaning("");
    }
  };
  const load = useCallback((refresh = false) => {
    setBusy(true);
    api.get<RepositorySummary>("/api/v1/repository/summary" + (refresh ? "?refresh=true" : "")).then(setData)
      .catch((e) => setError(errorMessage(e, t, tryT))).finally(() => setBusy(false));
  }, [t, tryT]);
  useEffect(() => load(), [load]);
  // The disk measurement runs in the background; poll until it is done.
  const measuring = !!data && (data.measuring || !data.usage);
  useEffect(() => {
    if (!measuring) return;
    const h = window.setInterval(() => {
      api.get<RepositorySummary>("/api/v1/repository/summary").then(setData).catch(() => undefined);
    }, 3000);
    return () => window.clearInterval(h);
  }, [measuring]);
  if (error && !data) return <Alert kind="error">{error}</Alert>;
  if (!data) return <Skeleton />;
  const r = data.repository;
  return (
    <>
      <PageHeader title={t("repo.title")} subtitle={<code>{r.path}</code>}
        actions={<Button busy={busy || measuring} onClick={() => load(true)}>{measuring ? t("storage.pending") : t("browser.refresh")}</Button>} />
      {r.level !== "ok" && <Alert kind={r.level === "warning" ? "warning" : "error"}>{tryT("repo.level." + r.level) ?? r.message}</Alert>}
      <div className="summary">
        {([
          [formatBytes(r.total_bytes, lang), t("repo.total")],
          [formatBytes(r.used_bytes, lang), t("repo.used")],
          [formatBytes(r.free_bytes, lang), `${t("repo.free")} (${r.free_percent} %)`],
          [formatBytes(data.logical_bytes, lang), t("repo.logical")],
          [formatBytes(data.physical_bytes, lang), t("repo.physical")],
          [data.saved_percent.toLocaleString(lang, { maximumFractionDigits: 1 }) + " %", t("repo.saved")],
          [data.restore_points.toLocaleString(lang), t("nav.points")],
        ] as [string, string][]).map(([v, l]) => (
          <div className="summary-item" key={l}><span className="summary-value">{v}</span><span className="summary-label">{l}</span></div>
        ))}
      </div>
      <section className="panel">
        <h2>{t("storage.title")}</h2>
        <StorageBar repo={r} usage={data.usage} />
        <p className="muted small">{t("storage.explain")}</p>
        {data.usage && (
          <details className="details">
            <summary>{t("storage.own_other")}</summary>
            <Facts items={[
              [t("storage.detail_backup"), formatBytes(data.usage.backup_bytes, lang)],
              [t("storage.detail_exports"), formatBytes(data.usage.exports_bytes, lang)],
              [t("storage.detail_temp"), formatBytes(data.usage.temp_bytes, lang)],
              [t("storage.detail_orphaned"), formatBytes(data.usage.orphaned_bytes, lang)],
              ...(data.usage.same_fs_app_data ? [[t("storage.detail_app"), formatBytes(data.usage.app_bytes, lang)] as [string, string]] : []),
            ]} />
          </details>
        )}
      </section>
      <section className="panel panel-flush">
        <div className="table-wrap"><table className="table">
          <thead><tr><th>{t("points.job")}</th><th>{t("jobs.server")}</th><th>{t("nav.points")}</th><th>{t("repo.logical")}</th>
            <th>{t("repo.physical")}</th><th>{t("jobs.last_restore_point")}</th>{isAdmin && <th />}</tr></thead>
          <tbody>{data.jobs.map((j) => (
            <tr key={j.job_id}>
              <td><Link to={`/jobs/${j.job_id}`}>{j.job_name}</Link></td>
              <td className="muted">{j.server_name}</td>
              <td className="muted">{j.restore_points}</td>
              <td className="muted">{formatBytes(j.logical_bytes, lang)}</td>
              <td className="muted">{formatBytes(j.physical_bytes, lang)}</td>
              <td className="muted">{j.newest ? <RelTime at={j.newest} /> : "–"}</td>
              {isAdmin && <td className="row-actions"><Button variant="ghost" className="btn-small" busy={cleaning === j.job_id}
                onClick={() => clean(j.job_id)} title={t("repo.gc_hint")}>{t("repo.gc")}</Button></td>}
            </tr>
          ))}</tbody>
        </table></div>
      </section>
      {error && <Alert kind="error">{error}</Alert>}
      <p className="muted small">{t("repo.measured", { at: formatDateTime(data.measured_at, lang) })}</p>
    </>
  );
}
