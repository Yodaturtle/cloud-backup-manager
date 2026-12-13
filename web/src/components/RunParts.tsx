import { useI18n } from "../lib/i18n";
import { Link } from "react-router-dom";
import { formatBytes, formatDateTime } from "../lib/format";
import { terminalRunStatus, type RunEvent, type RunProgressInfo } from "../lib/types";
import { StatusBadge } from "./ui";

/** Badge for a run status; active states show the current phase. */
export function RunStatus({ status }: { status: string }) {
  const { t, tryT } = useI18n();
  const label = tryT("run.status." + status) ?? status;
  if (status === "completed") return <StatusBadge status="healthy" label={label} />;
  if (status === "failed" || status === "interrupted") return <StatusBadge status="error" label={label} />;
  if (status === "canceled" || status === "waiting_for_retry") return <StatusBadge status="warning" label={label} />;
  return <span className="status status-active"><span className="status-dot" aria-hidden="true" />{terminalRunStatus.includes(status) ? label : label || t("run.status.queued")}</span>;
}

/**
 * Result of a run: successful, successful with warnings,
 * failed, canceled, or the current phase while it runs.
 */
export function RunResult({ status, warnings = 0 }: { status: string; warnings?: number }) {
  const { t } = useI18n();
  if (status === "completed" && warnings > 0) return <StatusBadge status="warning" label={t("run.result.warnings")} />;
  return <RunStatus status={status} />;
}

/**
 * Compact "last run" cell: date and time, result and duration in one place
 * so no separate status column is needed.
 */
export function LastRunCell({ run, link = true }: { run: { id: string; status: string; started_at: string | null; finished_at: string | null; warning_count?: number } | null; link?: boolean }) {
  const { t, lang } = useI18n();
  if (!run) return <span className="muted">{t("jobs.never_run")}</span>;
  const active = !terminalRunStatus.includes(run.status);
  const when = formatDateTime(run.started_at, lang);
  return (
    <div className="last-run">
      <RunResult status={run.status} warnings={run.warning_count} />
      <span className="last-run-meta">
        {link ? <Link to={`/runs/${run.id}`} onClick={(e) => e.stopPropagation()}>{when}</Link> : when}
        {run.started_at && <span className="muted"> · {active ? t("runs.running_for", { d: duration(run.started_at, null) }) : duration(run.started_at, run.finished_at)}</span>}
      </span>
    </div>
  );
}

export function duration(from: string | null, to: string | null): string {
  if (!from) return "–";
  const ms = (to ? new Date(to).getTime() : Date.now()) - new Date(from).getTime();
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${s % 60} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

/** Keeps the end of long paths visible. */
export function shortPath(p: string, max = 70): string {
  return p.length <= max ? p : "…" + p.slice(p.length - max + 1);
}

function eta(sec: number, lang: string): string {
  if (sec < 60) return lang === "en" ? "< 1 min" : "< 1 Min.";
  const m = Math.round(sec / 60);
  if (m < 60) return lang === "en" ? `${m} min` : `${m} Min.`;
  return lang === "en" ? `${Math.floor(m / 60)} h ${m % 60} min` : `${Math.floor(m / 60)} Std. ${m % 60} Min.`;
}

/**
 * Progress of a running backup. Bytes phases show amount,
 * percentage, speed and remaining time; while scanning, the size of the
 * previous run is used as an estimate. Without a total the bar is
 * indeterminate.
 */
export function RunProgress({ progress, compact }: { progress: RunProgressInfo; compact?: boolean }) {
  const { t, tryT, lang } = useI18n();
  const known = progress.percent >= 0 && (progress.total > 0 || (progress.items_total ?? 0) > 0);
  const pct = known ? Math.round(progress.percent) : 0;
  const step = progress.step ? tryT("progress.step." + progress.step) : undefined;
  const phase = (tryT("run.status." + progress.phase) ?? progress.phase) + (step ? " – " + step : "");
  const itemsDone = (progress.items_done ?? 0).toLocaleString(lang);
  const itemsKey = progress.step && progress.step !== "objects" ? "progress.items." + progress.step : "progress.items";
  const items = progress.items_total
    ? tryT(itemsKey, { done: itemsDone, total: progress.items_total.toLocaleString(lang) })
    : progress.items_done ? tryT(itemsKey + "_open", { done: itemsDone }) : undefined;
  let detail = "";
  if (progress.total > 0) {
    detail = t(progress.estimated ? "progress.of_estimated" : "progress.of", { done: formatBytes(progress.done, lang), total: formatBytes(progress.total, lang) });
  } else if (progress.done > 0) {
    detail = t("progress.done_only", { done: formatBytes(progress.done, lang) });
  }
  const extra = [
    progress.rate_bps > 0 ? `${formatBytes(progress.rate_bps, lang)}/s` : "",
    progress.eta_seconds >= 0 && known ? t("progress.eta", { eta: eta(progress.eta_seconds, lang) }) : "",
  ].filter(Boolean).join(" · ");
  return (
    <div className={"run-progress" + (compact ? " run-progress-compact" : "")}>
      <div className="run-progress-label">
        <strong>{phase}</strong>
        {known && <span className="run-progress-pct">{progress.estimated ? "≈ " : ""}{pct} %</span>}
      </div>
      <div className={"progress" + (known ? "" : " progress-indeterminate")} role="progressbar" aria-label={phase}
        aria-valuemin={0} aria-valuemax={100} aria-valuenow={known ? pct : undefined}>
        <span className="progress-fill" style={known ? { width: pct + "%" } : undefined} />
      </div>
      {(detail || extra) && <div className="run-progress-detail muted small">{detail}{detail && extra ? " · " : ""}{extra}</div>}
      {items && <div className="run-progress-detail muted small">{items}</div>}
      {progress.location && (
        <div className="run-progress-where small" title={progress.location.path}>
          <span className="muted">{t("progress.where")}</span>{" "}
          <strong>{progress.location.kind === "manual" ? progress.location.name : t(`progress.loc.${progress.location.kind}`, { name: progress.location.name })}</strong>
          {progress.location.path !== progress.location.name && <code className="run-progress-path">{shortPath(progress.location.path)}</code>}
        </div>
      )}
    </div>
  );
}

/**
 * Text of a timeline entry: entries are stored with a code and parameters;
 * byte values are formatted locally, unknown codes fall back to the English
 * message.
 */
export function useEventText(): (e: RunEvent) => string {
  const { tryT, lang } = useI18n();
  return (e: RunEvent): string => {
    const params: Record<string, string | number> = {};
    for (const [k, v] of Object.entries(e.params ?? {})) {
      params[k] = k === "bytes" ? formatBytes(Number(v), lang) : k === "seconds" ? Number(v).toFixed(1)
        : k === "trigger" ? tryT("runs.trigger." + v) ?? String(v) : k === "at" ? formatDateTime(String(v), lang)
        : k === "code" ? tryT("error." + v) ?? String(v) : typeof v === "number" ? v.toLocaleString(lang) : v as string;
    }
    const text = tryT("runevent." + e.code);
    return text ? text.replace(/\{(\w+)\}/g, (_, k: string) => String(params[k] ?? "")) : e.message;
  };
}
