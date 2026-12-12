import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Alert, Button, EmptyState, PageHeader, Skeleton, StatusBadge, RelTime, WithRelTime } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { usePolling } from "../lib/live";
import { useUser } from "../lib/session";
import type { Job, RepositoryInfo, RestoreInfo, Run, ServerStatus, StorageUsage } from "../lib/types";
import { StorageBar } from "../components/StorageBar";
import { duration, RunProgress, RunResult } from "../components/RunParts";
import { useToast } from "../components/Toast";

interface AttentionItem {
  kind: "server" | "job" | "repository";
  id?: string;
  name?: string;
  status: "warning" | "error";
  status_code: string;
  status_message?: string;
  server_name?: string;
  last_success?: string | null;
  free_percent?: number;
}

interface Dashboard {
  servers: { total: number; by_status: Partial<Record<ServerStatus, number>> };
  jobs: { total: number; enabled: number; by_health: Partial<Record<string, number>> };
  stats: { runs_finished: number; runs_completed: number; runs_failed: number; runs_with_warnings: number; runs_active: number; restore_points: number; pinned: number };
  attention: AttentionItem[];
  repository: RepositoryInfo;
  usage?: StorageUsage | null;
  recovery_confirmed: boolean;
  version: string;
}

/** One line of the activity list: a backup run or a restore. */
interface Activity {
  id: string;
  link: string;
  kind: "backup" | "restore" | "test";
  job_id: string;
  job_name: string;
  server: string;
  trigger: string;
  started: string | null;
  finished: string | null;
  status: string;
  warnings: number;
  run?: Run;
}

/**
 * Dashboard: what is managed and whether it works,
 * concrete warnings and notes, upcoming backups, the repository disk and
 * the latest activity with job context. Zero values do not get tiles.
 */
export function DashboardPage() {
  const { t, tryT, lang } = useI18n();
  const { isAdmin } = useUser();
  const navigate = useNavigate();
  const [data, setData] = useState<Dashboard | null>(null);
  const [runs, setRuns] = useState<Run[]>([]);
  const [restores, setRestores] = useState<RestoreInfo[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [error, setError] = useState("");
  const [confirming, setConfirming] = useState(false);
  const toast = useToast();

  const load = useCallback(() => {
    api.get<Dashboard>("/api/v1/dashboard").then(setData).catch((e) => setError(errorMessage(e, t, tryT)));
    api.get<{ items: Run[] }>("/api/v1/runs?limit=10").then((r) => setRuns(r.items)).catch(() => undefined);
    api.get<{ items: RestoreInfo[] }>("/api/v1/restores").then((r) => setRestores(r.items.slice(0, 10))).catch(() => undefined);
    api.get<{ items: Job[] }>("/api/v1/jobs").then((r) => setJobs(r.items)).catch(() => undefined);
  }, [t, tryT]);
  const anyActive = runs.some((r) => !!r.progress) || !data?.usage;
  useEffect(load, [load]);
  usePolling(load, anyActive ? 3000 : 30000);

  if (error) return <Alert kind="error">{error}</Alert>;
  if (!data) return <Skeleton />;

  const repo = data.repository;
  const upcoming = jobs.filter((j) => j.enabled && j.next_run_at).sort((a, b) => a.next_run_at!.localeCompare(b.next_run_at!)).slice(0, 6);
  const jobErrors = data.jobs.by_health.error ?? 0;
  const jobWarnings = data.jobs.by_health.warning ?? 0;
  const s = data.stats;
  const activity: Activity[] = [
    ...runs.map((r): Activity => ({ id: r.id, link: `/runs/${r.id}`, kind: "backup", job_id: r.job_id, job_name: r.job_name, server: r.server_name,
      trigger: r.trigger, started: r.started_at ?? r.created_at, finished: r.finished_at, status: r.status, warnings: r.warning_count, run: r })),
    ...restores.map((x): Activity => ({ id: x.id, link: `/restores/${x.id}`, kind: x.kind === "test" ? "test" : "restore", job_id: x.job_id, job_name: x.job_name,
      server: x.target_name, trigger: "manual", started: x.started_at ?? x.created_at, finished: x.finished_at, status: x.status, warnings: 0 })),
  ].sort((a, b) => (b.started ?? "").localeCompare(a.started ?? "")).slice(0, 10);

  const confirmRecovery = async () => {
    setConfirming(true);
    try {
      await api.post("/api/v1/system/recovery-confirmation", { confirmed: true });
      toast(t("dashboard.recovery_done"));
      load();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setConfirming(false);
    }
  };

  const attentionText = (a: AttentionItem) => {
    if (a.kind === "server") return tryT("code." + a.status_code) ?? a.status_message ?? "";
    if (a.kind === "repository") return t(a.status === "error" ? "dashboard.repo_critical" : "dashboard.repo_low", { pct: a.free_percent ?? 0 });
    const reason = tryT("health." + a.status_code) ?? a.status_code;
    return a.last_success ? <>{reason} <WithRelTime at={a.last_success}>{(at) => t("dashboard.last_success", { at })}</WithRelTime></> : reason;
  };
  const attentionLink = (a: AttentionItem) => (a.kind === "server" ? `/servers/${a.id}` : a.kind === "job" ? `/jobs/${a.id}` : "/repository");

  return (
    <>
      <PageHeader title={t("nav.dashboard")} />
      {isAdmin && !data.recovery_confirmed && (
        <div className="banner banner-warning">
          <div>
            <strong>{t("dashboard.recovery_title")}</strong>
            <p>{t("dashboard.recovery_text")}</p>
          </div>
          <Button onClick={confirmRecovery} busy={confirming}>{t("dashboard.recovery_confirm")}</Button>
        </div>
      )}
      {data.servers.total === 0 ? (
        <section className="panel">
          <EmptyState title={t("servers.empty_title")} action={isAdmin ? <Link className="btn btn-primary" to="/servers/new">{t("servers.add")}</Link> : undefined}>
            {t("servers.empty_text")}
          </EmptyState>
        </section>
      ) : (
        <nav className="summary summary-2" aria-label={t("dashboard.summary")}>
          <Link to="/jobs" className="summary-item">
            <span className="summary-value">{data.jobs.enabled}</span>
            <span className="summary-label">{t("dashboard.tile_jobs")}</span>
            <span className={"summary-sub" + (jobErrors ? " text-bad" : jobWarnings ? " text-warn" : data.jobs.enabled ? " text-ok" : "")}>
              {[jobErrors ? t("dashboard.jobs_errors", { n: jobErrors }) : "", jobWarnings ? t("dashboard.jobs_warnings", { n: jobWarnings }) : "",
                !jobErrors && !jobWarnings && data.jobs.enabled ? t("dashboard.jobs_ok") : "",
                s.runs_active ? t("dashboard.jobs_running", { n: s.runs_active }) : ""].filter(Boolean).join(" · ") || t("dashboard.jobs_none")}</span>
          </Link>
          <Link to="/restore-points" className="summary-item">
            <span className="summary-value">{s.restore_points}</span>
            <span className="summary-label">{t("dashboard.tile_points")}</span>
            {s.pinned > 0 && <span className="summary-sub">{t("dashboard.points_pinned", { n: s.pinned })}</span>}
          </Link>
        </nav>
      )}
      <div className="cards cards-3">
        <section className="panel">
          <h2>{t("dashboard.attention")}</h2>
          {data.attention.length === 0 ? (
            <p className="muted">{data.servers.total === 0 ? t("dashboard.nothing_yet") : t("dashboard.no_warnings")}</p>
          ) : (
            <ul className="notices">
              {data.attention.map((a, i) => (
                <li key={i}>
                  <span className={"notice-kind notice-" + a.status}>{t(a.status === "error" ? "dashboard.kind_error" : "dashboard.kind_warning")}</span>
                  <div>
                    <Link to={attentionLink(a)}>{a.kind === "repository" ? t("repo.title") : a.name}</Link>
                    {a.kind === "job" && a.server_name && <span className="muted small"> · {a.server_name}</span>}
                    {a.kind === "server" && <span className="muted small"> · {t("dashboard.kind_server")}</span>}
                    <p className="muted small">{attentionText(a)}</p>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="panel">
          <h2>{t("dashboard.upcoming")}</h2>
          {upcoming.length === 0 ? <p className="muted">{t("dashboard.no_upcoming")}</p> : (
            <ul className="list-rows">
              {upcoming.map((j) => (
                <li key={j.id}>
                  <Link to={`/jobs/${j.id}`}>{j.name}</Link>
                  <span className="muted small">{j.server_name}</span>
                  <span className="upcoming-time">{formatDateTime(j.next_run_at, lang)}<span className="muted small block"><RelTime at={j.next_run_at} /></span></span>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="panel">
          <div className="panel-head"><h2>{t("repo.title")}</h2><Link to="/repository" className="link-quiet">{t("dashboard.repo_details")}</Link></div>
          <dl className="repo-figures repo-figures-3">
            <div><dt>{t("repo.fig_total")}</dt><dd>{formatBytes(repo.total_bytes, lang)}</dd></div>
            <div><dt>{t("repo.fig_used")}</dt><dd>{formatBytes(repo.used_bytes, lang)}</dd></div>
            <div><dt>{t("repo.fig_free")}</dt><dd className={repo.level !== "ok" ? "text-warn" : ""}>{formatBytes(repo.free_bytes, lang)}</dd></div>
          </dl>
          <StorageBar repo={repo} usage={data.usage} simple />
        </section>
      </div>
      <section className="panel panel-flush">
        <div className="panel-head panel-pad">
          <h2>{t("dashboard.recent")}</h2>
          <Link to="/activity" className="link-quiet">{t("dashboard.audit_log")}</Link>
        </div>
        {activity.length === 0 ? <p className="muted panel-pad">{t("dashboard.no_runs")}</p> : (
          <div className="table-wrap"><table className="table">
            <thead><tr><th>{t("runs.started")}</th><th>{t("points.job")}</th><th>{t("dashboard.col_kind")}</th><th>{t("runs.result")}</th>
              <th>{t("runs.duration")}</th><th>{t("runs.trigger")}</th></tr></thead>
            <tbody>{activity.map((a) => (
              <tr key={a.kind + a.id} className="row-link" onClick={() => navigate(a.link)}>
                <td><Link to={a.link} onClick={(e) => e.stopPropagation()}>{formatDateTime(a.started, lang)}</Link></td>
                <td><Link to={`/jobs/${a.job_id}`} onClick={(e) => e.stopPropagation()}>{a.job_name}</Link><span className="muted small block">{a.server}</span></td>
                <td className="muted">{t(`dashboard.kind.${a.kind}`)}</td>
                <td>{a.kind === "backup" ? <RunResult status={a.status} warnings={a.warnings} /> : <StatusBadge status={a.status === "completed" ? "healthy" : a.status === "failed" ? "error" : a.status === "canceled" ? "warning" : "unknown"}
                  label={tryT("restore.status." + a.status) ?? a.status} />}
                  {a.run?.progress && <RunProgress progress={a.run.progress} compact />}</td>
                <td className="muted">{a.started ? duration(a.started, a.finished) : "–"}</td>
                <td className="muted">{tryT(`runs.trigger.${a.trigger}`) ?? a.trigger}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </section>
      <p className="footnote">{t("dashboard.version", { version: data.version })}</p>
    </>
  );
}
