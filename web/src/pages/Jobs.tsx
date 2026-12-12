import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { BackupTabs } from "../components/BackupTabs";
import { PointTable } from "../components/PointTable";
import { LastRunCell, RunProgress } from "../components/RunParts";
import { Alert, EmptyState, PageHeader, Skeleton, RelTime } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { sameOr, usePolling } from "../lib/live";
import { useUser } from "../lib/session";
import type { Job, RestorePointInfo } from "../lib/types";
import { scheduleText } from "./JobWizard";

/** Restore points of one job inside the accordion row. */
function JobPoints({ job }: { job: Job }) {
  const { t, tryT } = useI18n();
  const [points, setPoints] = useState<RestorePointInfo[] | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(() => {
    api.get<{ items: RestorePointInfo[] }>(`/api/v1/jobs/${job.id}/restore-points`).then((r) => setPoints(r.items))
      .catch((e) => setError(errorMessage(e, t, tryT)));
  }, [job.id, t, tryT]);
  useEffect(load, [load, job.restore_point_count, job.last_run?.id]);
  if (error) return <Alert kind="error">{error}</Alert>;
  if (!points) return <Skeleton rows={1} />;
  return (
    <div className="accordion-body">
      <PointTable points={points} onChanged={load} compact />
      <div className="accordion-foot"><Link to={`/jobs/${job.id}`}>{t("jobs.open_detail")}</Link></div>
    </div>
  );
}

/**
 * Backup overview: name, server, schedule, last run (time,
 * result, duration), number of restore points, next run. A row opens the
 * job; the arrow expands its restore points in place.
 */
export function JobsPage() {
  const { t, tryT, lang } = useI18n();
  const { isAdmin } = useUser();
  const navigate = useNavigate();
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const [error, setError] = useState("");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const anyActive = !!jobs?.some((j) => j.active_run_id);
  const load = useCallback(() => {
    api.get<{ items: Job[] }>("/api/v1/jobs").then((r) => setJobs((prev) => sameOr(prev, r.items))).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [t, tryT]);
  useEffect(load, [load]);
  usePolling(load, anyActive ? 3000 : 15000);
  const shown = useMemo(() => (jobs ?? []).filter((j) => (j.name + " " + j.server_name).toLowerCase().includes(q.toLowerCase())), [jobs, q]);
  const toggle = (id: string) => setOpen((o) => { const n = new Set(o); if (n.has(id)) n.delete(id); else n.add(id); return n; });

  return (
    <>
      <PageHeader title={t("nav.backup")} actions={isAdmin && <Link className="btn btn-primary" to="/jobs/new">{t("jobs.new")}</Link>} />
      <BackupTabs />
      {error && <Alert kind="error">{error}</Alert>}
      {!jobs ? <Skeleton /> : jobs.length === 0 ? (
        <EmptyState title={t("jobs.empty_title")} action={isAdmin && <Link className="btn btn-primary" to="/jobs/new">{t("jobs.new")}</Link>}>
          {t("jobs.empty_text")}
        </EmptyState>
      ) : (
        <section className="panel panel-flush">
          <div className="toolbar"><input type="search" className="search" placeholder={t("jobs.search")} aria-label={t("jobs.search")} value={q} onChange={(e) => setQ(e.target.value)} /></div>
          <div className="table-wrap">
            <table className="table jobs-table">
              <thead><tr>
                <th className="col-expand"><span className="sr-only">{t("jobs.points_toggle")}</span></th>
                <th>{t("jobs.name")}</th><th>{t("jobs.server")}</th><th>{t("jobs.schedule")}</th><th>{t("jobs.last_run")}</th>
                <th className="num">{t("jobs.points_col")}</th><th>{t("jobs.next_run")}</th>
              </tr></thead>
              <tbody>
                {shown.map((j) => {
                  const expanded = open.has(j.id);
                  return (
                    <Fragment key={j.id}>
                      <tr className={"row-link" + (j.enabled ? "" : " row-disabled") + (expanded ? " row-open" : "")} onClick={() => navigate(`/jobs/${j.id}`)}>
                        <td className="col-expand" onClick={(e) => e.stopPropagation()}>
                          <button type="button" className="tree-toggle" aria-expanded={expanded} aria-controls={`points-${j.id}`}
                            aria-label={t(expanded ? "jobs.points_hide" : "jobs.points_show", { name: j.name })} onClick={() => toggle(j.id)}>
                            <span className="chevron" aria-hidden="true" />
                          </button>
                        </td>
                        <td><Link to={`/jobs/${j.id}`} onClick={(e) => e.stopPropagation()}>{j.name}</Link>{!j.enabled && <span className="tag">{t("jobs.disabled")}</span>}
                          {(j.health === "warning" || j.health === "error") && j.health_reason && j.health_reason !== "last_run_failed" &&
                            <div className={"small " + (j.health === "error" ? "text-bad" : "text-warn")}>{tryT("health." + j.health_reason) ?? j.health_reason}</div>}</td>
                        <td><Link to={`/servers/${j.server_id}`} onClick={(e) => e.stopPropagation()}>{j.server_name}</Link></td>
                        <td className="muted">{scheduleText(j.schedule, t)}</td>
                        <td>
                          <LastRunCell run={j.last_run} />
                          {j.active_progress && <RunProgress progress={j.active_progress} compact />}
                        </td>
                        <td className="num">{j.restore_point_count}</td>
                        <td className="muted">{j.next_run_at ? <>{formatDateTime(j.next_run_at, lang)}<span className="small block"><RelTime at={j.next_run_at} /></span></> : t("jobs.no_next_run")}</td>
                      </tr>
                      {expanded && (
                        <tr className="accordion-row" id={`points-${j.id}`}>
                          <td colSpan={7}><JobPoints job={j} /></td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}
