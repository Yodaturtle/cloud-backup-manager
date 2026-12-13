import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { BackupTabs } from "../components/BackupTabs";
import { ActionBar } from "../components/Overflow";
import { RunResult, useEventText } from "../components/RunParts";
import { Alert, Button, Dialog, EmptyState, Facts, Field, PageHeader, Select, Skeleton } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { BackupReport, RunEvent } from "../lib/types";

type Result = "completed" | "warning" | "failed" | "canceled";

/** Result class of a report. */
export function reportResult(r: { status: string; warning_count: number }): Result {
  if (r.status === "completed") return r.warning_count > 0 ? "warning" : "completed";
  if (r.status === "canceled") return "canceled";
  return "failed";
}

export function formatSeconds(sec: number): string {
  const s = Math.max(0, Math.round(sec));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${s % 60} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

const reportStyle = `body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1d2125;margin:32px;max-width:1100px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:24px 0 8px;border-bottom:1px solid #d6dadd;padding-bottom:4px}
.sub{color:#5d666e;margin-bottom:16px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e4e7e9;vertical-align:top}
th{color:#5d666e;font-weight:600;width:30%}.list th{width:auto}.r-completed{color:#1e7b46}.r-warning{color:#9a6700}.r-failed{color:#b42318}.r-canceled{color:#5d666e}
.tl-warning td{color:#9a6700}.tl-error td{color:#b42318}code{font-family:ui-monospace,monospace;font-size:12px}.foot{margin-top:24px;color:#8a939a;font-size:12px}
@media print{body{margin:0}}`;

function download(name: string, html: string) {
  const url = URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const fileDate = (iso: string) => iso.slice(0, 10);
const safeName = (s: string) => s.replace(/[^\w.-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "job";

export function ReportsPage() {
  const { t, tryT, lang } = useI18n();
  const [params, setParams] = useSearchParams();
  const [items, setItems] = useState<BackupReport[] | null>(null);
  const [retention, setRetention] = useState(0);
  const [error, setError] = useState("");
  const [period, setPeriod] = useState("30");
  const [result, setResult] = useState("");
  const [q, setQ] = useState("");
  const [open, setOpenState] = useState<string | null>(params.get("report"));
  const job = params.get("job") ?? "";
  const setJob = (v: string) => setParams(v ? { job: v } : {}, { replace: true });
  // A report linked from a mail opens directly (?report=<id>).
  const setOpen = (id: string | null) => {
    setOpenState(id);
    if (!id && params.get("report")) setParams(job ? { job } : {}, { replace: true });
  };
  type Key = "finished_at" | "job_name" | "server_name" | "result" | "duration_seconds" | "transferred_bytes" | "warning_count";
  const [sort, setSort] = useState<{ key: Key; desc: boolean }>({ key: "finished_at", desc: true });

  const load = useCallback(() => {
    const p = new URLSearchParams({ limit: "5000" });
    if (period !== "all") p.set("since", new Date(Date.now() - Number(period) * 864e5).toISOString().replace(/\.\d+Z$/, "Z"));
    api.get<{ items: BackupReport[]; retention_days: number }>("/api/v1/reports?" + p.toString())
      .then((r) => { setItems(r.items); setRetention(r.retention_days); setError(""); })
      .catch((e) => setError(errorMessage(e, t, tryT)));
  }, [period, t, tryT]);
  useEffect(load, [load]);

  const jobs = useMemo(() => {
    const m = new Map<string, string>();
    for (const r of items ?? []) if (!m.has(r.job_id)) m.set(r.job_id, r.job_name);
    return [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  }, [items]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const list = (items ?? []).filter((r) => (!job || r.job_id === job) && (!result || reportResult(r) === result) &&
      (!needle || [r.job_name, r.server_name, r.message, r.error_code].join(" ").toLowerCase().includes(needle)));
    const val = (r: BackupReport): string | number => (sort.key === "result" ? reportResult(r) : r[sort.key]);
    return list.sort((a, b) => {
      const x = val(a), y = val(b);
      return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y))) * (sort.desc ? -1 : 1);
    });
  }, [items, job, result, q, sort]);
  const th = (key: Key, label: string, num = false) => (
    <th className={"sortable" + (num ? " num" : "")} aria-sort={sort.key === key ? (sort.desc ? "descending" : "ascending") : "none"}
      onClick={() => setSort((s) => ({ key, desc: s.key === key ? !s.desc : key === "finished_at" }))}>{label}{sort.key === key ? (sort.desc ? " ↓" : " ↑") : ""}</th>
  );

  const counts = useMemo(() => {
    const c: Record<Result, number> = { completed: 0, warning: 0, failed: 0, canceled: 0 };
    for (const r of rows) c[reportResult(r)]++;
    return c;
  }, [rows]);

  const exportSummary = () => {
    const title = t("reports.summary_title");
    const scope = [job ? jobs.find((j) => j[0] === job)?.[1] ?? "" : t("reports.all_jobs"),
      period === "all" ? t("reports.period_all") : t("reports.period_days", { n: period })].join(" · ");
    const head = [t("reports.col.finished"), t("reports.col.job"), t("reports.col.server"), t("reports.col.result"), t("reports.col.duration"),
      t("reports.col.transferred"), t("reports.col.warnings"), t("reports.col.message")];
    const body = rows.map((r) => {
      const res = reportResult(r);
      return `<tr><td>${esc(formatDateTime(r.finished_at, lang))}</td><td>${esc(r.job_name)}</td><td>${esc(r.server_name)}</td>` +
        `<td class="r-${res}">${esc(t(`reports.result.${res}`))}</td><td>${esc(formatSeconds(r.duration_seconds))}</td>` +
        `<td>${esc(formatBytes(r.transferred_bytes, lang))}</td><td>${r.warning_count}</td>` +
        `<td>${esc(r.error_code ? (tryT("error." + r.error_code) ?? r.error_code) : "")}</td></tr>`;
    }).join("");
    const html = `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><title>${esc(title)}</title><style>${reportStyle}</style></head><body>` +
      `<h1>${esc(title)}</h1><div class="sub">${esc(scope)}</div>` +
      `<table><tbody>${(["completed", "warning", "failed", "canceled"] as Result[]).map((k) => `<tr><th>${esc(t(`reports.result.${k}`))}</th><td class="r-${k}">${counts[k]}</td></tr>`).join("")}</tbody></table>` +
      `<h2>${esc(t("reports.runs"))}</h2><table class="list"><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${body}</tbody></table>` +
      `<div class="foot">${esc(t("reports.generated", { at: formatDateTime(new Date().toISOString(), lang) }))}</div></body></html>`;
    download(`backup-report-summary-${fileDate(new Date().toISOString())}.html`, html);
  };

  return (
    <>
      <PageHeader title={t("nav.backup")} actions={<ActionBar label={t("backup.tab.reports")} actions={[
        { key: "export", label: t("reports.export_summary"), onClick: exportSummary, disabled: !rows.length },
      ]} />} />
      <BackupTabs />
      <div className="filters">
        <Select label={t("reports.col.job")} value={job} onChange={setJob}
          options={[{ value: "", label: t("common.all") }, ...jobs.map(([id, name]) => ({ value: id, label: name }))]} />
        <Select label={t("reports.col.result")} value={result} onChange={setResult}
          options={[{ value: "", label: t("common.all") }, ...(["completed", "warning", "failed", "canceled"] as const).map((x) => ({ value: x, label: t(`reports.result.${x}`) }))]} />
        <Select label={t("reports.period")} value={period} onChange={setPeriod}
          options={[...["7", "30", "90", "365"].map((d) => ({ value: d, label: t("reports.period_days", { n: d }) })), { value: "all", label: t("reports.period_all") }]} />
        <Field label={t("common.search")} value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      {error && <Alert kind="error">{error}</Alert>}
      {!items ? <Skeleton /> : rows.length === 0 ? (
        items.length === 0 ? <EmptyState title={t("reports.empty_title")}>{t("reports.empty_text")}</EmptyState> : <p className="muted">{t("reports.no_match")}</p>
      ) : (
        <>
          <p className="muted small">
            {(["completed", "warning", "failed", "canceled"] as Result[]).filter((k) => counts[k] > 0).map((k) => `${t(`reports.result.${k}`)}: ${counts[k]}`).join(" · ")}
            {" · "}{retention > 0 ? t("reports.kept", { days: retention }) : t("reports.kept_forever")}
          </p>
          <div className="table-wrap"><table className="table">
            <thead><tr>
              {th("finished_at", t("reports.col.finished"))}{th("job_name", t("reports.col.job"))}{th("server_name", t("reports.col.server"))}
              {th("result", t("reports.col.result"))}{th("duration_seconds", t("reports.col.duration"), true)}
              {th("transferred_bytes", t("reports.col.transferred"), true)}{th("warning_count", t("reports.col.warnings"), true)}
            </tr></thead>
            <tbody>{rows.map((r) => (
              <tr key={r.id} className="row-link" onClick={() => setOpen(r.id)}>
                <td>{formatDateTime(r.finished_at, lang)}</td>
                <td className="truncate" title={r.job_name}>{r.job_name}</td>
                <td className="truncate" title={r.server_name}>{r.server_name}</td>
                <td><RunResult status={r.status} warnings={r.warning_count} /></td>
                <td className="num">{formatSeconds(r.duration_seconds)}</td>
                <td className="num">{formatBytes(r.transferred_bytes, lang)}</td>
                <td className="num">{r.warning_count || "–"}</td>
              </tr>
            ))}</tbody>
          </table></div>
        </>
      )}
      {open && <ReportDialog id={open} onClose={() => setOpen(null)} />}
    </>
  );
}

/** One report: summary, data, sources and timeline; downloadable as HTML. */
export function ReportDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const { t, tryT, lang } = useI18n();
  const eventText = useEventText();
  const [data, setData] = useState<{ report: BackupReport; links: Record<string, boolean> } | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api.get<{ report: BackupReport; links: Record<string, boolean> }>(`/api/v1/reports/${id}`).then(setData).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [id, t, tryT]);
  const r = data?.report;
  const run = r?.data?.run;
  const res = r ? reportResult(r) : "completed";
  const summary: [string, string][] = r ? [
    [t("reports.col.result"), t(`reports.result.${res}`)],
    [t("reports.col.server"), r.server_name],
    [t("runs.trigger"), (tryT(`runs.trigger.${r.trigger}`) ?? r.trigger) + (r.requested_by ? ` · ${r.requested_by}` : "")],
    [t("runs.started"), formatDateTime(r.started_at, lang)],
    [t("reports.col.finished"), formatDateTime(r.finished_at, lang)],
    [t("reports.col.duration"), formatSeconds(r.duration_seconds)],
    [t("points.run_kind"), r.transfer_type ? tryT(`points.type.${r.transfer_type}`) ?? r.transfer_type : "–"],
    ...(r.error_code ? [[t("reports.col.message"), `${tryT("error." + r.error_code) ?? r.error_code}${r.message ? ": " + r.message : ""}`] as [string, string]] : []),
  ] : [];
  const amounts: [string, string][] = r ? [
    [t("runs.files"), r.file_count.toLocaleString(lang)],
    [t("runs.changed"), r.changed_file_count.toLocaleString(lang) + (run ? ` (${formatBytes(run.changed_bytes, lang)})` : "")],
    ...(run ? [[t("runs.deleted"), run.deleted_file_count.toLocaleString(lang)] as [string, string]] : []),
    [t("points.logical"), formatBytes(r.logical_bytes, lang)],
    [t("runs.transferred"), formatBytes(r.transferred_bytes, lang)],
    [t("points.new_data"), formatBytes(r.new_object_bytes, lang)],
    [t("reports.col.warnings"), String(r.warning_count)],
  ] : [];
  const sources = r?.data?.sources ?? [];
  const stacks = r?.data?.stacks ?? [];
  const events: RunEvent[] = run?.events ?? [];

  const exportHtml = () => {
    if (!r) return;
    const facts = (rows: [string, string][]) => `<table><tbody>${rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join("")}</tbody></table>`;
    const html = `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><title>${esc(t("reports.title_job", { job: r.job_name }))}</title><style>${reportStyle}</style></head><body>` +
      `<h1>${esc(t("reports.title_job", { job: r.job_name }))}</h1><div class="sub r-${res}">${esc(t(`reports.result.${res}`))} · ${esc(formatDateTime(r.finished_at, lang))}</div>` +
      `<h2>${esc(t("runs.summary"))}</h2>${facts(summary)}<h2>${esc(t("runs.data"))}</h2>${facts(amounts)}` +
      (sources.length || stacks.length ? `<h2>${esc(t("reports.sources"))}</h2><table class="list"><tbody>` +
        stacks.map((s) => `<tr><td>${esc(t("reports.stack"))}</td><td><code>${esc(s)}</code></td></tr>`).join("") +
        sources.map((s) => `<tr><td>${esc(t(s.origin ? "reports.source.docker" : "reports.source.path"))}</td><td><code>${esc(s.path)}</code>${s.origin ? ` · ${esc(s.origin)}` : ""}</td></tr>`).join("") + `</tbody></table>` : "") +
      `<h2>${esc(t("runs.timeline"))}</h2><table class="list"><tbody>${events.map((e) =>
        `<tr class="tl-${e.level}"><td>${esc(formatDateTime(e.at, lang))}</td><td>${esc(eventText(e))}</td></tr>`).join("")}</tbody></table>` +
      `<div class="foot">${esc(t("reports.generated", { at: formatDateTime(new Date().toISOString(), lang) }))} · ${esc(r.run_id)}</div></body></html>`;
    download(`backup-report-${safeName(r.job_name)}-${fileDate(r.finished_at)}.html`, html);
  };

  const links: ReactNode[] = [];
  if (r && data?.links.run) links.push(<Link key="run" to={`/runs/${r.run_id}`}>{t("reports.open_run")}</Link>);
  if (r && data?.links.restore_point) links.push(<Link key="rp" to={`/restore-points/${r.restore_point_id}`}>{t("reports.open_point")}</Link>);
  if (r && data?.links.job) links.push(<Link key="job" to={`/jobs/${r.job_id}`}>{t("reports.open_job")}</Link>);
  return (
    <Dialog open title={r ? t("reports.title_job", { job: r.job_name }) : t("backup.tab.reports")} onClose={onClose} xl
      footer={<><Button onClick={onClose}>{t("common.close")}</Button><Button variant="primary" disabled={!r} onClick={exportHtml}>{t("reports.download")}</Button></>}>
      {error && <Alert kind="error">{error}</Alert>}
      {!r ? <Skeleton /> : (
        <>
          <div className="report-head"><RunResult status={r.status} warnings={r.warning_count} />{links.length > 0 && <span className="report-links">{links}</span>}</div>
          <div className="grid-2">
            <section><h3>{t("runs.summary")}</h3><Facts items={summary} /></section>
            <section><h3>{t("runs.data")}</h3><Facts items={amounts} /></section>
          </div>
          {(sources.length > 0 || stacks.length > 0) && (
            <section>
              <h3>{t("reports.sources")}</h3>
              <ul className="plain small report-sources">
                {stacks.map((s) => <li key={"s" + s}><span className="tag">{t("reports.stack")}</span> <code>{s}</code></li>)}
                {sources.map((s, i) => <li key={i}><span className="tag">{t(s.origin ? "reports.source.docker" : "reports.source.path")}</span> <code>{s.path}</code>
                  {s.origin && <span className="muted"> · {s.origin}</span>}</li>)}
              </ul>
            </section>
          )}
          <section>
            <h3>{t("runs.timeline")}</h3>
            <ul className="timeline">
              {events.map((e, i) => (
                <li key={i} className={"tl-" + e.level}><time>{new Date(e.at).toLocaleTimeString(lang)}</time><span>{eventText(e)}</span></li>
              ))}
            </ul>
          </section>
        </>
      )}
    </Dialog>
  );
}
