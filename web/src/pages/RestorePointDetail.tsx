import { BackupType, StoredSize } from "../components/PointTable";
import { FilesTab, StoredTab } from "../components/PointFiles";
import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { PointStatus, VerifyBadge } from "../components/PointParts";
import { duration } from "../components/RunParts";
import { useToast } from "../components/Toast";
import { Alert, Button, Dialog, Facts, Field, PageHeader, Select, Skeleton, Term } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useUser } from "../lib/session";
import { ActionBar, TabBar } from "../components/Overflow";
import type { Comparison, RestorePointInfo } from "../lib/types";

type Tab = "overview" | "files" | "stored" | "compare";


function CompareTab({ rp }: { rp: RestorePointInfo }) {
  const { t, tryT, lang } = useI18n();
  const [others, setOthers] = useState<RestorePointInfo[]>([]);
  const [other, setOther] = useState("");
  const [result, setResult] = useState<Comparison | null>(null);
  const [filter, setFilter] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    api.get<{ items: RestorePointInfo[] }>(`/api/v1/restore-points?job_id=${rp.job_id}`).then((r) => {
      const list = r.items.filter((x) => x.id !== rp.id);
      setOthers(list);
      const older = list.find((x) => x.created_at < rp.created_at);
      setOther((older ?? list[0])?.id ?? "");
    }).catch(() => undefined);
  }, [rp.id, rp.job_id, rp.created_at]);
  useEffect(() => {
    if (!other) return;
    setResult(null);
    api.get<Comparison>(`/api/v1/restore-points/${rp.id}/compare?with=${other}`).then(setResult).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [other, rp.id, t, tryT]);

  if (others.length === 0) return <section className="panel"><p className="muted">{t("compare.none")}</p></section>;
  const shown = (result?.changes ?? []).filter((c) => !filter || c.change === filter);
  return (
    <section className="panel">
      <Select label={t("compare.with")} value={other} onChange={setOther}
        options={others.map((o) => ({ value: o.id, label: formatDateTime(o.created_at, lang) + (o.note ? ` – ${o.note}` : "") }))} />
      {error && <Alert kind="error">{error}</Alert>}
      {!result ? <Skeleton rows={2} /> : (
        <>
          <p className="muted small">{t("compare.direction", { from: formatDateTime(result.from.created_at, lang), to: formatDateTime(result.to.created_at, lang) })}</p>
          <div className="chips" role="group" aria-label={t("compare.filter")}>
            <button type="button" className={filter === "" ? "on" : ""} onClick={() => setFilter("")}>{t("common.all")}</button>
            {(["added", "changed", "deleted", "metadata"] as const).map((c) => (
              <button type="button" key={c} className={filter === c ? "on" : ""} onClick={() => setFilter(c)}>
                {t(`compare.${c}`)} <strong>{result.counts[c].toLocaleString(lang)}</strong>
              </button>
            ))}
          </div>
          {shown.length === 0 ? <p className="muted">{t("compare.no_changes")}</p> : (
            <div className="table-wrap browser-table"><table className="table table-compact">
              <thead><tr><th>{t("jobs.path")}</th><th>{t("compare.change")}</th><th>{t("compare.old_size")}</th><th>{t("compare.new_size")}</th>
                <th>{t("compare.old_hash")}</th><th>{t("compare.new_hash")}</th></tr></thead>
              <tbody>{shown.map((c) => (
                <tr key={c.path + c.change}>
                  <td><code>{c.path}</code></td>
                  <td><span className={"change change-" + c.change}>{t(`compare.${c.change}`)}</span></td>
                  <td className="muted">{c.change === "added" || c.type !== "file" ? "–" : formatBytes(c.old_size, lang)}</td>
                  <td className="muted">{c.change === "deleted" || c.type !== "file" ? "–" : formatBytes(c.new_size, lang)}</td>
                  <td className="muted"><code>{c.old_hash?.slice(0, 12) ?? "–"}</code></td>
                  <td className="muted"><code>{c.new_hash?.slice(0, 12) ?? "–"}</code></td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
          {result.truncated && <p className="muted small">{t("compare.truncated")}</p>}
        </>
      )}
    </section>
  );
}

export function RestorePointDetailPage() {
  const { id } = useParams();
  const { t, tryT, lang } = useI18n();
  const { isAdmin, isOperator } = useUser();
  const toast = useToast();
  const navigate = useNavigate();
  const [rp, setRp] = useState<RestorePointInfo | null>(null);
  const [stats, setStats] = useState<Record<string, unknown> | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [error, setError] = useState("");
  const [dialog, setDialog] = useState<"" | "note" | "delete" | "export">("");
  const [format, setFormat] = useState("tar.zst");
  const [note, setNote] = useState("");

  const load = useCallback(() => {
    api.get<{ restore_point: RestorePointInfo; statistics: Record<string, unknown> | null }>(`/api/v1/restore-points/${id}`)
      .then((r) => { setRp(r.restore_point); setStats(r.statistics); })
      .catch((e) => setError(errorMessage(e, t, tryT)));
  }, [id, t, tryT]);
  useEffect(load, [load]);
  const verifying = rp?.verification_status === "queued" || rp?.verification_status === "running";
  useEffect(() => {
    if (!verifying) return;
    const h = window.setInterval(load, 2000);
    return () => window.clearInterval(h);
  }, [verifying, load]);

  if (error && !rp) return <Alert kind="error">{error}</Alert>;
  if (!rp) return <Skeleton />;
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setError("");
    try {
      await fn();
      toast(ok);
      load();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    }
  };
  const remote = (stats?.remote ?? {}) as Record<string, number>;
  const changed = remote.changed_bytes ?? 0;
  const ratio = changed > 0 && rp.transferred_bytes > 0 ? rp.transferred_bytes / changed : null;
  const saving = rp.logical_bytes > 0 ? 100 - (rp.physical_new_bytes / rp.logical_bytes) * 100 : null;
  const pct = (v: number) => v.toLocaleString(lang, { maximumFractionDigits: 1 }) + " %";

  return (
    <>
      <PageHeader title={`${rp.job_name} · ${formatDateTime(rp.completed_at || rp.created_at, lang)}`}
        subtitle={<><Link to={`/jobs/${rp.job_id}`}>{rp.job_name}</Link> · <Link to={`/servers/${rp.server_id}`}>{rp.server_name}</Link> · <PointStatus rp={rp} /> · <VerifyBadge rp={rp} /></>}
        actions={<ActionBar label={rp.job_name} actions={[
          isAdmin && rp.status === "available" && { key: "restore", label: t("restore.action"), to: `/restore/new?point=${rp.id}`, variant: "primary" },
          isAdmin && rp.status === "available" && { key: "export", label: t("export.action"), onClick: () => setDialog("export"), priority: 2 },
          isOperator && { key: "verify", label: t("verify.action"), disabled: verifying,
            onClick: () => act(() => api.post(`/api/v1/restore-points/${rp.id}/verify`, {}), t("verify.queued", { n: 1 })) },
          isAdmin && rp.status === "available" && { key: "pin", label: rp.pinned ? t("points.unpin") : t("points.pin"),
            onClick: () => act(() => api.patch(`/api/v1/restore-points/${rp.id}`, { pinned: !rp.pinned, note: rp.note }), rp.pinned ? t("points.unpinned") : t("points.pinned")) },
          isAdmin && rp.status === "available" && { key: "note", label: t("points.edit_note"), onClick: () => { setNote(rp.note); setDialog("note"); } },
          isAdmin && { key: "delete", label: t("common.delete"), variant: "danger", disabled: rp.pinned, onClick: () => setDialog("delete") },
        ]} />} />
      {error && <Alert kind="error">{error}</Alert>}
      {rp.status === "corrupt" && <Alert kind="error" title={t("points.corrupt_title")}>{t("points.corrupt_text")}</Alert>}
      <div className="summary">
        <div className="summary-item"><span className="summary-value"><BackupType rp={rp} /></span><span className="summary-label"><Term help={t("points.btype_help")}>{t("points.btype")}</Term></span></div>
        <div className="summary-item"><span className="summary-value"><StoredSize rp={rp} /></span><span className="summary-label"><Term help={t("points.stored_help")}>{t("points.stored")}</Term></span></div>
        <div className="summary-item"><span className="summary-value">{formatBytes(rp.logical_bytes, lang)}</span><span className="summary-label"><Term help={t("points.logical_help")}>{t("points.logical")}</Term></span></div>
        <div className="summary-item"><span className="summary-value">{rp.file_count.toLocaleString(lang)}</span><span className="summary-label">{t("points.files")}</span></div>
        <div className="summary-item"><span className="summary-value">{duration(rp.run_started_at, rp.run_finished_at)}</span><span className="summary-label">{t("runs.duration")}</span></div>
        <div className="summary-item"><span className="summary-value">{ratio !== null ? pct(ratio * 100) : "–"}</span><span className="summary-label">{t("points.compression")}</span></div>
        <div className="summary-item"><span className="summary-value">{saving !== null ? pct(saving) : "–"}</span><span className="summary-label">{t("points.saving")}</span></div>
      </div>
      <TabBar label={rp.job_name} active={tab} onSelect={(k) => setTab(k as Tab)}
        tabs={(["overview", "files", "stored", "compare"] as Tab[]).map((x) => ({ key: x, label: t(`points.tab.${x}`) }))} />
      {tab === "overview" && (
        <div className="grid-2">
          <section className="panel">
            <h2>{t("points.details")}</h2>
            <Facts items={[
              [<Term help={t("points.created_help")}>{t("points.created")}</Term>, formatDateTime(rp.completed_at || rp.created_at, lang)],
              [<Term help={t("points.data_state_help")}>{t("points.data_state")}</Term>, formatDateTime(rp.created_at, lang)],
              [t("points.run_kind"), tryT(`points.type.${rp.transfer_type}`) ?? rp.transfer_type],
              [<Term help={t("points.new_data_help")}>{t("points.new_data")}</Term>, formatBytes(rp.physical_new_bytes, lang)],
              [<Term help={t("runs.transferred_help")}>{t("runs.transferred")}</Term>, formatBytes(rp.transferred_bytes, lang)],
              [t("points.run"), <Link to={`/runs/${rp.run_id}`}>{t("points.show_run")}</Link>],
              [t("points.note"), rp.note || "–"],
              [<Term help={t("points.permanent_help")}>{t("points.permanent")}</Term>, rp.pinned ? t("common.yes") : t("common.no")],
            ]} />
          </section>
          <section className="panel">
            <h2>{t("points.verification")}</h2>
            <Facts items={[
              [t("servers.status"), <VerifyBadge rp={rp} />],
              [t("verify.last"), formatDateTime(rp.verified_at, lang)],
              [t("verify.objects"), rp.verification_detail ? rp.verification_detail.objects.toLocaleString(lang) : "–"],
              [t("verify.bytes"), rp.verification_detail ? formatBytes(rp.verification_detail.bytes, lang) : "–"],
            ]} />
            {rp.verification_status === "ingest_checked" && <p className="muted small">{t("verify.ingest_hint")}</p>}
            {rp.verification_detail && rp.verification_detail.problems.length > 0 && (
              <ul className="problems">{rp.verification_detail.problems.map((p, i) => <li key={i}><code>{p}</code></li>)}</ul>
            )}
          </section>
        </div>
      )}
      {tab === "files" && <FilesTab rp={rp} />}
      {tab === "stored" && <StoredTab rp={rp} />}
      {tab === "compare" && <CompareTab rp={rp} />}
      <Dialog open={dialog === "note"} title={t("points.edit_note")} onClose={() => setDialog("")}
        footer={<><Button onClick={() => setDialog("")}>{t("common.cancel")}</Button>
          <Button variant="primary" onClick={() => act(async () => { await api.patch(`/api/v1/restore-points/${rp.id}`, { pinned: rp.pinned, note }); setDialog(""); }, t("points.note_saved"))}>{t("common.save")}</Button></>}>
        <Field label={t("points.note")} value={note} onChange={(e) => setNote(e.target.value)} />
      </Dialog>
      <Dialog open={dialog === "export"} title={t("export.action")} onClose={() => setDialog("")}
        footer={<><Button onClick={() => setDialog("")}>{t("common.cancel")}</Button>
          <Button variant="primary" onClick={() => act(async () => { await api.post(`/api/v1/restore-points/${rp.id}/exports`, { format }); setDialog(""); navigate("/restores?tab=exports"); }, t("export.started"))}>{t("export.create")}</Button></>}>
        <Select label={t("export.format")} value={format} onChange={setFormat}
          options={[{ value: "tar.zst", label: "tar.zst" }, { value: "tar.gz", label: "tar.gz" }, { value: "zip", label: "zip" }]} hint={t("export.format_hint")} />
        <p className="muted small">{t("export.text")}</p>
      </Dialog>
      <Dialog open={dialog === "delete"} title={t("points.delete_title")} onClose={() => setDialog("")}
        footer={<><Button onClick={() => setDialog("")}>{t("common.cancel")}</Button>
          <Button variant="danger" onClick={() => act(async () => { await api.del(`/api/v1/restore-points/${rp.id}`); navigate(`/jobs/${rp.job_id}`); }, t("points.deleted"))}>{t("common.delete")}</Button></>}>
        <p>{t("points.delete_text")}</p>
      </Dialog>
    </>
  );
}
