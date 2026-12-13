import { BackupTabs } from "../components/BackupTabs";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { duration } from "../components/RunParts";
import { useToast } from "../components/Toast";
import { Alert, Button, Dialog, EmptyState, Facts, PageHeader, Skeleton, StatusBadge } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useUser } from "../lib/session";
import { TabBar } from "../components/Overflow";
import type { ExportInfo, RestoreInfo, RunEvent } from "../lib/types";

export function RestoreStatus({ status }: { status: RestoreInfo["status"] }) {
  const { t } = useI18n();
  const label = t(`restore.status.${status}`);
  if (status === "completed") return <StatusBadge status="healthy" label={label} />;
  if (status === "failed") return <StatusBadge status="error" label={label} />;
  if (status === "canceled") return <StatusBadge status="warning" label={label} />;
  return <span className="status status-active"><span className="status-dot" aria-hidden="true" />{label}</span>;
}

function useEventText() {
  const { tryT, lang } = useI18n();
  return (e: RunEvent) => {
    const params: Record<string, string> = {};
    for (const [k, v] of Object.entries(e.params ?? {})) {
      params[k] = k === "bytes" ? formatBytes(Number(v), lang) : k === "code" ? tryT("error." + v) ?? String(v) : String(v);
    }
    const text = tryT("restoreevent." + e.code);
    return text ? text.replace(/\{(\w+)\}/g, (_, k: string) => params[k] ?? "") : e.message;
  };
}

export function RestoreDetailPage() {
  const { id } = useParams();
  const { t, tryT, lang } = useI18n();
  const { isAdmin } = useUser();
  const toast = useToast();
  const eventText = useEventText();
  const [r, setR] = useState<RestoreInfo | null>(null);
  const [error, setError] = useState("");
  const [confirm, setConfirm] = useState(false);
  const load = useCallback(() => {
    api.get<RestoreInfo>(`/api/v1/restores/${id}`).then(setR).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [id, t, tryT]);
  const active = !r || r.status === "queued" || r.status === "running";
  useEffect(() => {
    load();
    if (!active) return;
    const h = window.setInterval(load, 1500);
    return () => window.clearInterval(h);
  }, [load, active]);
  if (error && !r) return <Alert kind="error">{error}</Alert>;
  if (!r) return <Skeleton />;
  const res = r.result ?? {};
  const cancel = async () => {
    setConfirm(false);
    try {
      await api.post(`/api/v1/restores/${r.id}/cancel`, {});
      toast(t("restore.cancel_requested"));
      load();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    }
  };
  const o = r.options?.options;
  return (
    <>
      <PageHeader title={r.kind === "test" ? t("restore.test_title") : t("restore.detail_title")}
        subtitle={<><Link to={`/jobs/${r.job_id}`}>{r.job_name}</Link> · <Link to={`/restore-points/${r.restore_point_id}`}>{t("restore.point_link")}</Link> · {r.target_name}</>}
        actions={isAdmin && active && <Button variant="danger" onClick={() => setConfirm(true)}>{t("restore.cancel")}</Button>} />
      {r.error_code && <Alert kind={r.status === "canceled" ? "warning" : "error"} title={tryT("error." + r.error_code) ?? r.error_code}>{r.message}</Alert>}
      <div className="grid-2">
        <section className="panel">
          <h2>{t("runs.summary")}</h2>
          <Facts items={[
            [t("servers.status"), <RestoreStatus status={r.status} />],
            [t("restore.phase"), tryT("restore.phase." + r.phase) ?? (r.phase || "–")],
            [t("restore.target"), r.target_name],
            [t("restore.path_mode"), o?.alternate_root ? <code>{o.alternate_root}</code> : t("restore.original_paths")],
            [t("restore.conflict"), o ? t(`restore.conflict.${o.conflict as "skip"}`) : "–"],
            [t("runs.started"), formatDateTime(r.started_at ?? r.created_at, lang)],
            [t("runs.duration"), duration(r.started_at, r.finished_at)],
            ...(r.safety_run_id ? [[t("restore.safety_backup"), <Link to={`/runs/${r.safety_run_id}`}>{t("points.show_run")}</Link>] as [string, ReactNode]] : []),
          ]} />
        </section>
        <section className="panel">
          <h2>{t("restore.result")}</h2>
          <Facts items={[
            [t("restore.res.written"), (res.written ?? 0).toLocaleString(lang)],
            [t("restore.res.skipped"), ((res.skipped ?? 0) + (res.renamed ?? 0)).toLocaleString(lang)],
            [t("restore.res.hardlinks"), (res.hardlinks ?? 0).toLocaleString(lang)],
            [t("restore.res.deleted"), (res.deleted ?? 0).toLocaleString(lang)],
            [t("restore.res.failed"), (res.failed ?? 0).toLocaleString(lang)],
            [t("restore.res.verified"), `${(res.verified_files ?? 0).toLocaleString(lang)}${res.verify_failures ? ` / ${t("restore.res.mismatch", { n: res.verify_failures })}` : ""}`],
            ...(r.kind === "test" ? [[t("restore.res.cleaned"), res.cleaned ? t("common.yes") : t("common.no")] as [string, string]] : []),
            ...((res.compose_started?.length ?? 0) > 0 ? [[t("restore.res.compose"), res.compose_started!.join(", ")] as [string, string]] : []),
          ]} />
          {(res.errors?.length ?? 0) > 0 && <ul className="problems">{res.errors!.map((e, i) => <li key={i}><code>{e}</code></li>)}</ul>}
        </section>
      </div>
      <section className="panel">
        <h2>{t("runs.timeline")}</h2>
        <ul className="timeline">{(r.events ?? []).map((e, i) => (
          <li key={i} className={"tl-" + e.level}><time>{new Date(e.at).toLocaleTimeString(lang)}</time><span>{eventText(e)}</span></li>
        ))}</ul>
      </section>
      <Dialog open={confirm} title={t("restore.cancel")} onClose={() => setConfirm(false)}
        footer={<><Button onClick={() => setConfirm(false)}>{t("common.back")}</Button><Button variant="danger" onClick={cancel}>{t("restore.cancel")}</Button></>}>
        <p>{t("restore.cancel_warning")}</p>
      </Dialog>
    </>
  );
}

export function RestoresPage() {
  const { t, tryT, lang } = useI18n();
  const { isAdmin } = useUser();
  const toast = useToast();
  const [params] = useSearchParams();
  const [tab, setTab] = useState<"restores" | "exports">(params.get("tab") === "exports" ? "exports" : "restores");
  const [restores, setRestores] = useState<RestoreInfo[] | null>(null);
  const [exports, setExports] = useState<ExportInfo[]>([]);
  const [error, setError] = useState("");
  const load = useCallback(() => {
    api.get<{ items: RestoreInfo[] }>("/api/v1/restores").then((r) => setRestores(r.items)).catch((e) => setError(errorMessage(e, t, tryT)));
    if (isAdmin) api.get<{ items: ExportInfo[] }>("/api/v1/exports").then((r) => setExports(r.items)).catch(() => undefined);
  }, [isAdmin, t, tryT]);
  useEffect(() => {
    load();
    const h = window.setInterval(load, 5000);
    return () => window.clearInterval(h);
  }, [load]);
  return (
    <>
      <PageHeader title={t("nav.backup")} />
      <BackupTabs />
      {error && <Alert kind="error">{error}</Alert>}
      <p className="muted">{t("restore.intro")}</p>
      <TabBar small label={t("backup.tab.restores")} active={tab} onSelect={(k) => setTab(k as typeof tab)}
        tabs={[{ key: "restores", label: t("restore.tab.restores") },
          ...(isAdmin ? [{ key: "exports", label: t("restore.tab.exports"), suffix: ` (${exports.length})` }] : [])]} />
      {tab === "restores" && (!restores ? <Skeleton /> : restores.length === 0 ? <EmptyState title={t("restore.empty")}>{t("restore.empty_text")}</EmptyState> : (
        <section className="panel panel-flush"><div className="table-wrap"><table className="table">
          <thead><tr><th>{t("runs.started")}</th><th>{t("restore.kind")}</th><th>{t("points.job")}</th><th>{t("restore.target")}</th><th>{t("servers.status")}</th><th>{t("restore.res.written")}</th></tr></thead>
          <tbody>{restores.map((r) => (
            <tr key={r.id}>
              <td><Link to={`/restores/${r.id}`}>{formatDateTime(r.created_at, lang)}</Link></td>
              <td className="muted">{t(`restore.kind.${r.kind}`)}</td>
              <td><Link to={`/jobs/${r.job_id}`}>{r.job_name}</Link></td>
              <td className="muted">{r.target_name}</td>
              <td><RestoreStatus status={r.status} /></td>
              <td className="muted">{(r.result?.written ?? 0).toLocaleString(lang)}</td>
            </tr>
          ))}</tbody>
        </table></div></section>
      ))}
      {tab === "exports" && (exports.length === 0 ? <EmptyState title={t("export.empty")}>{t("export.empty_text")}</EmptyState> : (
        <section className="panel panel-flush"><div className="table-wrap"><table className="table">
          <thead><tr><th>{t("points.job")}</th><th>{t("points.created")}</th><th>{t("export.content")}</th><th>{t("export.format")}</th><th>{t("points.size")}</th><th>{t("export.expires")}</th><th /></tr></thead>
          <tbody>{exports.map((x) => (
            <tr key={x.id}>
              <td><Link to={`/restore-points/${x.restore_point_id}`}>{x.job_name}</Link></td>
              <td className="muted">{formatDateTime(x.restore_point_created_at, lang)}</td>
              <td className="muted" title={(x.paths ?? []).join("\n")}>{(x.paths ?? []).length ? t("export.content_paths", { n: x.paths.length }) : t("export.content_all")}
                {x.status === "ready" && ` · ${t("export.files", { n: x.files.toLocaleString(lang) })}`}</td>
              <td className="muted">{x.format}</td>
              <td className="muted">{x.status === "ready" ? formatBytes(x.size_bytes, lang) : t(`export.status.${x.status}`)}</td>
              <td className="muted">{x.expires_at ? formatDateTime(x.expires_at, lang) : t("retention.permanent")}</td>
              <td className="row-actions">
                {x.status === "ready" && <a className="btn btn-small btn-primary" href={`/api/v1/exports/${x.id}/download`} download>{t("export.download")}</a>}
                <Button variant="ghost" className="btn-small" onClick={async () => { await api.del(`/api/v1/exports/${x.id}`); toast(t("export.deleted")); load(); }}>{t("common.delete")}</Button>
              </td>
            </tr>
          ))}</tbody>
        </table></div></section>
      ))}
    </>
  );
}
