import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { duration, RunProgress, RunResult } from "../components/RunParts";
import { useToast } from "../components/Toast";
import { Alert, Button, Facts, PageHeader, Skeleton, Term } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useUser } from "../lib/session";
import { terminalRunStatus, type Run, type RunEvent } from "../lib/types";

const phases = ["queued", "connecting", "starting_remote_job", "scanning", "ready_for_download", "downloading", "verifying", "ingesting", "committing", "retention", "completed"];

export function RunDetailPage() {
  const { id } = useParams();
  const { t, tryT, lang } = useI18n();
  const { isOperator } = useUser();
  const toast = useToast();
  const [run, setRun] = useState<Run | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(() => {
    api.get<Run>(`/api/v1/runs/${id}`).then(setRun).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [id, t, tryT]);
  const active = run ? !terminalRunStatus.includes(run.status) : true;
  useEffect(() => {
    load();
    if (!active) return;
    const h = window.setInterval(load, 1500);
    return () => window.clearInterval(h);
  }, [load, active]);

  if (error && !run) return <Alert kind="error">{error}</Alert>;
  if (!run) return <Skeleton />;
  const cancel = async () => {
    try {
      await api.post(`/api/v1/runs/${run.id}/cancel`, {});
      toast(t("runs.cancel_requested"));
      load();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    }
  };
  const current = phases.indexOf(run.phase);
  // Timeline entries are stored with a code and parameters; byte values are
  // formatted locally, unknown codes fall back to the English message.
  const eventText = (e: RunEvent): string => {
    const params: Record<string, string | number> = {};
    for (const [k, v] of Object.entries(e.params ?? {})) {
      params[k] = k === "bytes" ? formatBytes(Number(v), lang) : k === "seconds" ? Number(v).toFixed(1)
        : k === "trigger" ? tryT("runs.trigger." + v) ?? String(v) : k === "at" ? formatDateTime(String(v), lang)
        : k === "code" ? tryT("error." + v) ?? String(v) : typeof v === "number" ? v.toLocaleString(lang) : v;
    }
    const text = tryT("runevent." + e.code);
    return text ? text.replace(/\{(\w+)\}/g, (_, k: string) => String(params[k] ?? "")) : e.message;
  };
  return (
    <>
      <PageHeader title={t("runs.title", { job: run.job_name })}
        subtitle={<><Link to={`/jobs/${run.job_id}`}>{run.job_name}</Link> · <Link to={`/servers/${run.server_id}`}>{run.server_name}</Link></>}
        actions={isOperator && active && <Button variant="danger" onClick={cancel}>{t("runs.cancel")}</Button>} />
      {error && <Alert kind="error">{error}</Alert>}
      {run.error_code && run.status !== "completed" && (
        <Alert kind={run.status === "canceled" ? "warning" : "error"} title={tryT("error." + run.error_code) ?? run.error_code}>{run.message}</Alert>
      )}
      {active && run.progress && <section className="panel"><RunProgress progress={run.progress} /></section>}
      <ol className="phases" aria-label={t("runs.phases")}>
        {phases.slice(0, -1).map((p, i) => (
          <li key={p} className={run.status === "completed" || i < current ? "done" : i === current ? (active ? "current" : "stopped") : ""}>{tryT("run.status." + p) ?? p}</li>
        ))}
      </ol>
      <div className="grid-2">
        <section className="panel">
          <h2>{t("runs.summary")}</h2>
          <Facts items={[
            [t("runs.result"), <RunResult status={run.status} warnings={run.warning_count} />],
            [t("runs.trigger"), t(`runs.trigger.${run.trigger}`) + (run.attempt > 1 ? ` · ${t("runs.attempt", { n: run.attempt })}` : "")],
            [t("runs.started"), formatDateTime(run.started_at, lang)],
            [t("runs.duration"), duration(run.started_at, run.finished_at)],
            [t("points.run_kind"), (run.transfer_type ? tryT(`points.type.${run.transfer_type}`) ?? run.transfer_type : "–") +
              (run.full_baseline ? ` · ${t(`jobs.run_kind.${run.full_baseline as "rehash"}`)}` : "")],
            [t("points.note"), run.note || "–"],
          ]} />
        </section>
        <section className="panel">
          <h2>{t("runs.data")}</h2>
          <Facts items={[
            [t("runs.files"), run.file_count.toLocaleString(lang)],
            [<Term help={t("runs.changed_help")}>{t("runs.changed")}</Term>, `${run.changed_file_count.toLocaleString(lang)} (${formatBytes(run.changed_bytes, lang)})`],
            [t("runs.deleted"), run.deleted_file_count.toLocaleString(lang)],
            [<Term help={t("points.logical_help")}>{t("points.logical")}</Term>, formatBytes(run.logical_bytes, lang)],
            [<Term help={t("runs.transferred_help")}>{t("runs.transferred")}</Term>, formatBytes(run.transferred_bytes, lang)],
            [<Term help={t("points.new_data_help")}>{t("points.new_data")}</Term>, formatBytes(run.new_object_bytes, lang)],
            ...(run.restore_point_id ? [[t("runs.restore_point"), <Link to={`/restore-points/${run.restore_point_id}`}>{t("runs.open_point")}</Link>] as [string, ReactNode]] : []),
          ]} />
        </section>
      </div>
      <section className="panel">
        <h2>{t("runs.timeline")}</h2>
        <ul className="timeline">
          {(run.events ?? []).map((e, i) => (
            <li key={i} className={"tl-" + e.level}>
              <time>{new Date(e.at).toLocaleTimeString(lang)}</time>
              <span>{eventText(e)}</span>
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}
