import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { BarChart } from "../components/PointParts";
import { duration, LastRunCell, RunProgress, RunResult } from "../components/RunParts";
import { PointTable } from "../components/PointTable";
import { groupSources, SourceGroups } from "../components/Sources";
import { expectedStackParts, useDocker } from "../components/Docker";
import { useToast } from "../components/Toast";
import { Alert, Button, Checkbox, Dialog, Facts, Field, PageHeader, Skeleton, Select, Term, RelTime } from "../components/ui";
import { api, download } from "../lib/api";
import { consistencySummary, hasHook } from "../components/Consistency";
import { CommandsList, scopeLabel } from "../components/Commands";
import { errorMessage } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { usePolling } from "../lib/live";
import { useUser } from "../lib/session";
import type { Job, RestorePointInfo, Run, Server } from "../lib/types";
import { ActionBar, TabBar } from "../components/Overflow";
import { scheduleText } from "./JobWizard";

type Tab = "points" | "history" | "sources";
type Fact = [ReactNode, ReactNode];
const idleProgress = { phase: "queued", done: 0, total: 0, percent: -1, estimated: false, rate_bps: 0, eta_seconds: -1, phase_started_at: "" };

export function JobDetailPage() {
  const { id } = useParams();
  const { t, tryT, lang } = useI18n();
  const { isAdmin, isOperator } = useUser();
  const navigate = useNavigate();
  const toast = useToast();
  const [job, setJob] = useState<Job | null>(null);
  const [runs, setRuns] = useState<Run[]>([]);
  const [points, setPoints] = useState<RestorePointInfo[]>([]);
  const [tab, setTab] = useState<Tab>("points");
  const docker = useDocker(job ? ({ id: job.server_id } as Server) : undefined);
  const expected = expectedStackParts(docker.state?.scan, docker.state?.hints);
  const [error, setError] = useState("");
  const [dialog, setDialog] = useState<"" | "run" | "delete">("");
  const [note, setNote] = useState("");
  const [pin, setPin] = useState(false);
  const [baseline, setBaseline] = useState("");
  const [delRemote, setDelRemote] = useState(true);
  const [delData, setDelData] = useState(false);
  const [delConfirm, setDelConfirm] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api.get<Job>(`/api/v1/jobs/${id}`).then(setJob).catch((e) => setError(errorMessage(e, t, tryT)));
    api.get<{ items: Run[] }>(`/api/v1/jobs/${id}/runs?limit=50`).then((r) => setRuns(r.items)).catch(() => undefined);
    api.get<{ items: RestorePointInfo[] }>(`/api/v1/jobs/${id}/restore-points`).then((r) => setPoints(r.items)).catch(() => undefined);
  }, [id, t, tryT]);
  const running = !!job?.active_run_id;
  useEffect(load, [load]);
  usePolling(load, running ? 2000 : 5000);

  if (error && !job) return <Alert kind="error">{error}</Alert>;
  if (!job) return <Skeleton />;

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    setError("");
    try {
      await fn();
      toast(ok);
      load();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };
  const runNow = () => act(async () => {
    const r = await api.post<Run>(`/api/v1/jobs/${job.id}/run`, { note, pin, full_baseline: baseline });
    setDialog("");
    setNote("");
    setPin(false);
    navigate(`/runs/${r.id}`);
  }, t("jobs.run_started"));
  const del = () => act(async () => {
    await api.del(`/api/v1/jobs/${job.id}?remote=${delRemote}&data=${delData}`);
    navigate("/jobs");
  }, t("jobs.deleted"));

  const lastOk = runs.find((r) => r.status === "completed");
  const chartRuns = runs.filter((r) => r.status === "completed").slice(0, 20).reverse();
  const pinned = points.filter((p) => p.pinned).length;
  const hasDocker = job.sources.some((s) => s.origin);
  // Parts added to followed stacks are backed up anyway: no warning.
  const driftWarnings = (job.docker_drift ?? []).filter((d) => !d.info);
  const driftInfo = (job.docker_drift ?? []).filter((d) => d.info);
  const groupCount = groupSources(job.sources, job.source_entries).length;
  const grace = job.effective_sla_hours ?? 0;
  const graceText = job.schedule.type === "manual"
    ? (job.sla_hours ? t("jobs.grace_manual_value", { h: job.sla_hours }) : t("jobs.grace_off"))
    : t(job.sla_hours ? "jobs.grace_value" : "jobs.grace_value_auto", { h: grace });
  const notice = job.health_reason && job.health_reason !== "last_run_failed" && (job.health === "warning" || job.health === "error")
    ? (job.missed_at && (job.health_reason === "run_missed" || job.health_reason === "sla_exceeded")
      ? t("jobs.missed_since", { at: formatDateTime(job.missed_at, lang) }) : tryT("health." + job.health_reason) ?? job.health_reason)
    : "";
  return (
    <>
      <PageHeader title={job.name}
        subtitle={<><Link to={`/servers/${job.server_id}`}>{job.server_name}</Link> · {job.enabled ? t("jobs.enabled_state") : t("jobs.disabled")}</>}
        actions={<ActionBar label={job.name} actions={[
          isOperator && { key: "run", label: t("jobs.run_now"), variant: "primary", disabled: !job.enabled || !!job.active_run_id, onClick: () => setDialog("run") },
          !!job.active_run_id && { key: "active", label: t("jobs.show_active"), to: `/runs/${job.active_run_id}`, priority: 2 },
          { key: "reports", label: t("reports.of_job"), to: `/reports?job=${job.id}`, priority: 0 },
          isAdmin && job.restore_point_count > 0 && { key: "test", label: t("restore.test_action"), busy, title: t("restore.test_help"),
            onClick: () => act(async () => {
              const r = await api.post<{ id: string }>(`/api/v1/jobs/${job.id}/test-restore`, {});
              navigate(`/restores/${r.id}`);
            }, t("restore.test_started")) },
          isAdmin && { key: "edit", label: t("jobs.edit"), to: `/jobs/${job.id}/edit`, priority: 2 },
          { key: "guide", label: t("jobs.recovery_guide"), onClick: () => download(`/api/v1/jobs/${job.id}/recovery-guide`).catch((e) => setError(errorMessage(e, t, tryT))) },
          isAdmin && { key: "toggle", label: job.enabled ? t("jobs.disable") : t("jobs.enable"), busy,
            onClick: () => act(() => api.post(`/api/v1/jobs/${job.id}/${job.enabled ? "disable" : "enable"}`, {}), job.enabled ? t("jobs.disabled_ok") : t("jobs.enabled_ok")) },
          isAdmin && { key: "delete", label: t("common.delete"), variant: "danger", onClick: () => setDialog("delete") },
        ]} />} />
      {error && <Alert kind="error">{error}</Alert>}
      {driftWarnings.length > 0 && (
        <Alert kind="warning" title={t("drift.title")}>
          <p>{t("drift.text")}</p>
          <ul className="plain small">{driftWarnings.map((d, i) => (
            <li key={i}>{t(`drift.${d.code}` as "drift.title", { detail: d.detail })}{d.path && <> – <code>{d.path}</code></>}</li>
          ))}</ul>
        </Alert>
      )}
      {driftInfo.length > 0 && (
        <Alert kind="info" title={t("drift.info_title")}>
          <p>{t("drift.info_text")}</p>
          <ul className="plain small">{driftInfo.map((d, i) => (
            <li key={i}>{t(`drift.${d.code}` as "drift.title", { detail: d.detail })}{d.path && <> – <code>{d.path}</code></>}</li>
          ))}</ul>
        </Alert>
      )}
      {(job.missing_sources ?? []).length > 0 && (
        <Alert kind="info" title={t("jobs.missing_title")}>
          <p>{t("jobs.missing_text")}</p>
          <ul className="plain small">{(job.missing_sources ?? []).map((p) => <li key={p}><code>{p}</code></li>)}</ul>
        </Alert>
      )}
      <div className="grid-2 job-head">
        <section className="panel">
          <h2>{t("jobs.status_title")}</h2>
          <Facts items={[
            [t("jobs.last_run"), <LastRunCell run={job.last_run} />],
            ...(job.active_run_id ? [[t("jobs.current_run"), <><RunProgress progress={job.active_progress ?? idleProgress} />
              <Link to={`/runs/${job.active_run_id}`} className="small">{t("points.show_run")}</Link></>] as Fact] : []),
            [t("jobs.next_run"), job.next_run_at ? <>{formatDateTime(job.next_run_at, lang)} <span className="muted small">(<RelTime at={job.next_run_at} />)</span></> : t("jobs.no_next_run")],
            ...(notice ? [[t("jobs.notice"), <span className={job.health === "error" ? "text-bad" : "text-warn"}>{notice}</span>] as Fact] : []),
            [<Term help={t("jobs.points_count_help")}>{t("jobs.points_col")}</Term>, <>{points.length}{pinned > 0 && <span className="muted small"> · {t("jobs.points_pinned_n", { n: pinned })}</span>}</>],
            [<Term help={t("jobs.size_latest_help")}>{t("jobs.size_latest")}</Term>, job.latest_logical_bytes ? formatBytes(job.latest_logical_bytes, lang) : "–"],
            [<Term help={t("jobs.size_new_help")}>{t("jobs.size_new")}</Term>, lastOk ? formatBytes(lastOk.new_object_bytes, lang) : "–"],
            [<Term help={t("jobs.size_virtual_help")}>{t("jobs.size_virtual")}</Term>, job.virtual_bytes ? formatBytes(job.virtual_bytes, lang) : "–"],
            [<Term help={t("jobs.size_repo_help")}>{t("jobs.size_repo")}</Term>, formatBytes(job.stored_bytes || job.repository_bytes || 0, lang)],
            [<Term help={t("restore.test_help")}>{t("restore.last_test")}</Term>, job.last_test_restore_at ? formatDateTime(job.last_test_restore_at, lang) : t("restore.never_tested")],
            [<Term help={t("jobs.change_rate_help")}>{t("jobs.change_rate")}</Term>, job.change_rate != null ? job.change_rate.toLocaleString(lang, { maximumFractionDigits: 2 }) + " %" : "–"],
          ]} />
        </section>
        <section className="panel">
          <h2>{t("jobs.settings_title")}</h2>
          <Facts items={[
            [t("jobs.schedule"), scheduleText(job.schedule, t) + (job.schedule.type !== "manual" ? ` (${job.timezone})` : "")],
            [<Term help={t("jobs.retention_hint")}>{t("jobs.retention")}</Term>, String(job.retention)],
            [t("jobs.compression"), t(`settings.compression.${job.compression}`)],
            [<Term help={t("jobs.hashing_hint")}>{t("jobs.hashing")}</Term>, t(`settings.hashing.${job.hashing}`)],
            [t("settings.bandwidth"), job.bandwidth_bps ? `${job.bandwidth_bps / 1_000_000} MB/s` : t("jobs.unlimited")],
            [<Term help={t("jobs.priority_hint")}>{t("jobs.priority")}</Term>, t(`jobs.priority.${job.priority ?? "normal"}`)],
            [<Term help={job.schedule.type === "manual" ? t("jobs.grace_manual_hint") : t("jobs.grace_hint")}>{job.schedule.type === "manual" ? t("jobs.grace_manual") : t("jobs.grace")}</Term>, graceText],
            ...(hasDocker ? [[<Term help={t("consistency.help")}>{t("consistency.title")}</Term>, consistencySummary(job.consistency, t)] as Fact] : []),
            ...(job.artifacts?.length || hasHook(job.consistency) ? [[<Term help={t("commands.help")}>{t("consistency.hooks_title")}</Term>,
              [...new Set([...(hasHook(job.consistency) ? [t("commands.scope_job")] : []), ...job.artifacts.map((a) => scopeLabel(a.scope, t))])].join(" · ")] as Fact] : []),
            [t("jobs.encryption"), job.encryption?.converting ? t("jobs.encryption_converting") : job.encryption?.enabled ? t("jobs.encryption_on")
              : <>{t("jobs.encryption_off")} {isAdmin && <Button className="btn-small" onClick={() => act(() => api.post(`/api/v1/jobs/${job.id}/encrypt`, {}), t("jobs.encryption_started"))}>{t("jobs.encrypt")}</Button>}</>],
            [t("jobs.plan_revision"), `${job.plan_revision} · ${job.remote_plan_hash.slice(0, 12)}`],
          ]} />
        </section>
      </div>
      <TabBar label={job.name} active={tab} onSelect={(k) => setTab(k as Tab)}
        tabs={(["points", "history", "sources"] as Tab[]).map((x) => ({ key: x, label: t(`jobs.tab.${x}`),
          suffix: x === "points" ? ` (${points.length})` : x === "sources" ? ` (${groupCount})` : "" }))} />
      {tab === "points" && (
        <section className="panel panel-flush">
          <PointTable points={points} onChanged={load} />
        </section>
      )}
      {tab === "history" && (
        <>
          <section className="panel panel-flush">
            {runs.length === 0 ? <p className="muted panel-pad">{t("runs.empty")}</p> : (
              <div className="table-wrap"><table className="table">
                <thead><tr><th>{t("runs.started")}</th><th>{t("runs.duration")}</th><th>{t("runs.result")}</th><th>{t("runs.trigger")}</th>
                  <th className="num">{t("runs.files")}</th><th className="num"><Term help={t("runs.changed_help")}>{t("runs.changed")}</Term></th>
                  <th className="num"><Term help={t("runs.transferred_help")}>{t("runs.transferred")}</Term></th><th>{t("runs.message")}</th></tr></thead>
                <tbody>{runs.map((r) => (
                  <tr key={r.id} className="row-link" onClick={() => navigate(`/runs/${r.id}`)}>
                    <td><Link to={`/runs/${r.id}`} onClick={(e) => e.stopPropagation()}>{formatDateTime(r.started_at ?? r.created_at, lang)}</Link></td>
                    <td className="muted">{r.started_at ? duration(r.started_at, r.finished_at) : "–"}</td>
                    <td><RunResult status={r.status} warnings={r.warning_count} /></td>
                    <td className="muted">{t(`runs.trigger.${r.trigger}`)}</td>
                    <td className="num">{r.file_count.toLocaleString(lang)}</td>
                    <td className="num">{r.changed_file_count.toLocaleString(lang)}</td>
                    <td className="num muted">{formatBytes(r.transferred_bytes, lang)}</td>
                    <td className="muted small">{r.error_code ? tryT("error." + r.error_code) ?? r.message : r.note}</td>
                  </tr>
                ))}</tbody>
              </table></div>
            )}
          </section>
          {chartRuns.length > 1 && (
            <details className="panel charts-panel">
              <summary><strong>{t("jobs.charts")}</strong> <span className="muted small">{t("jobs.charts_hint", { n: chartRuns.length })}</span></summary>
              <div className="charts">
                <BarChart title={t("jobs.chart_transferred")} values={chartRuns.map((r) => r.transferred_bytes)}
                  labels={chartRuns.map((r) => formatDateTime(r.started_at, lang))} format={(v) => formatBytes(v, lang)} />
                <BarChart title={t("jobs.chart_duration")} values={chartRuns.map((r) => r.started_at && r.finished_at ? (new Date(r.finished_at).getTime() - new Date(r.started_at).getTime()) / 1000 : 0)}
                  labels={chartRuns.map((r) => formatDateTime(r.started_at, lang))} format={(v) => `${Math.round(v)} s`} />
              </div>
            </details>
          )}
        </>
      )}
      {tab === "sources" && (
        <section className="panel">
          <SourceGroups sources={job.sources} entries={job.source_entries} expected={expected} follow={job.follow_stacks} />
          {job.artifacts?.length > 0 && (
            <div className="src-artifacts">
              <h4 className="src-section">{t("consistency.hooks_title")}</h4>
              <CommandsList commands={job.artifacts} />
            </div>
          )}
        </section>
      )}
      <Dialog open={dialog === "run"} title={t("jobs.run_now")} onClose={() => setDialog("")}
        footer={<><Button onClick={() => setDialog("")}>{t("common.cancel")}</Button><Button variant="primary" busy={busy} onClick={runNow}>{t("jobs.start")}</Button></>}>
        <Field label={t("points.note")} value={note} onChange={(e) => setNote(e.target.value)} placeholder={t("jobs.note_placeholder")} />
        {isAdmin && <Checkbox label={t("jobs.pin_result")} checked={pin} onChange={setPin} hint={t("jobs.pin_hint")} />}
        {isAdmin && <Select label={t("jobs.run_kind")} value={baseline} onChange={setBaseline} hint={baseline ? t("jobs.baseline_hint") : undefined}
          options={[{ value: "", label: t("jobs.run_kind.normal") }, { value: "rehash", label: t("jobs.run_kind.rehash") }, { value: "all", label: t("jobs.run_kind.all") }]} />}
      </Dialog>
      <Dialog open={dialog === "delete"} title={t("jobs.delete_title")} onClose={() => setDialog("")}
        footer={<><Button onClick={() => setDialog("")}>{t("common.cancel")}</Button>
          <Button variant="danger" busy={busy} disabled={delData && delConfirm !== job.name} onClick={del}>{t("common.delete")}</Button></>}>
        <Checkbox label={t("jobs.delete_remote")} checked={delRemote} onChange={setDelRemote} hint={t("jobs.delete_remote_hint")} />
        <Checkbox label={t("jobs.delete_data")} checked={delData} onChange={setDelData} hint={t("jobs.delete_data_hint", { n: points.length })} />
        {delData && <Field label={t("jobs.delete_confirm", { name: job.name })} value={delConfirm} onChange={(e) => setDelConfirm(e.target.value)} />}
      </Dialog>
    </>
  );
}
