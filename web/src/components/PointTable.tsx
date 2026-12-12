import { useState, type KeyboardEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { useUser } from "../lib/session";
import type { RestorePointInfo } from "../lib/types";
import { useToast } from "./Toast";
import { Alert, Button, Dialog, Term } from "./ui";

/** "Voll-Backup" or "Inkrementell" – the point's current role in the chain. */
export function BackupType({ rp }: { rp: Pick<RestorePointInfo, "backup_type"> }) {
  const { t } = useI18n();
  return <span className={"btype btype-" + rp.backup_type}>{t(`points.btype.${rp.backup_type}`)}</span>;
}

/** Physically stored size, or a hint while it is being measured. */
export function StoredSize({ rp }: { rp: Pick<RestorePointInfo, "stored_bytes"> }) {
  const { t, lang } = useI18n();
  return rp.stored_bytes == null ? <span className="muted small">{t("points.measuring")}</span> : <>{formatBytes(rp.stored_bytes, lang)}</>;
}

function NoteCell({ rp, editable, onSaved }: { rp: RestorePointInfo; editable: boolean; onSaved: () => void }) {
  const { t, tryT } = useI18n();
  const toast = useToast();
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(rp.note);
  const [error, setError] = useState("");
  const save = async () => {
    try {
      await api.patch(`/api/v1/restore-points/${rp.id}`, { pinned: rp.pinned, note: value.trim() });
      setEditing(false);
      toast(t("points.note_saved"));
      onSaved();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    }
  };
  const keys = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") void save();
    if (e.key === "Escape") { setEditing(false); setValue(rp.note); }
  };
  if (editing) {
    return (
      <div className="note-edit" onClick={(e) => e.stopPropagation()}>
        <input autoFocus value={value} maxLength={500} aria-label={t("points.note")} onChange={(e) => setValue(e.target.value)} onKeyDown={keys}
          onBlur={() => void save()} placeholder={t("points.note_placeholder")} />
        {error && <span className="field-error">{error}</span>}
      </div>
    );
  }
  return (
    <span className="note-cell">
      {rp.note ? <span>{rp.note}</span> : !editable && <span className="muted">–</span>}
      {editable && <button type="button" className="link-button small" onClick={(e) => { e.stopPropagation(); setValue(rp.note); setEditing(true); }}
        aria-label={t("points.edit_note")}>{rp.note ? t("common.edit") : t("points.add_note")}</button>}
    </span>
  );
}

/**
 * Restore points of one job: finished time, backup type,
 * files, stored size, note and "keep permanently". A row opens the detail
 * page; the verification state lives there, not in every row.
 */
export function PointTable({ points, onChanged, compact, showJob }: {
  points: RestorePointInfo[]; onChanged: () => void; compact?: boolean; showJob?: boolean;
}) {
  const { t, tryT, lang } = useI18n();
  const { isAdmin } = useUser();
  const navigate = useNavigate();
  const toast = useToast();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [deleting, setDeleting] = useState<RestorePointInfo | null>(null);
  const remove = async () => {
    if (!deleting) return;
    setBusy(deleting.id);
    setError("");
    try {
      await api.del(`/api/v1/restore-points/${deleting.id}`);
      toast(t("points.deleted"));
      setDeleting(null);
      onChanged();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setDeleting(null);
    } finally {
      setBusy("");
    }
  };

  const togglePermanent = async (rp: RestorePointInfo) => {
    setBusy(rp.id);
    setError("");
    try {
      await api.patch(`/api/v1/restore-points/${rp.id}`, { pinned: !rp.pinned, note: rp.note });
      toast(rp.pinned ? t("points.unpinned") : t("points.pinned"));
      onChanged();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy("");
    }
  };

  if (points.length === 0) return <p className="muted panel-pad">{t("points.empty")}</p>;
  return (
    <>
      {error && <Alert kind="error">{error}</Alert>}
      <div className="table-wrap">
        <table className={"table" + (compact ? " table-compact" : "")}>
          <thead>
            <tr>
              <th><Term help={t("points.created_help")}>{t("points.created")}</Term></th>
              {showJob && <th>{t("points.job")}</th>}
              {showJob && <th>{t("jobs.server")}</th>}
              <th><Term help={t("points.btype_help")}>{t("points.btype")}</Term></th>
              <th className="num">{t("points.files")}</th>
              <th className="num"><Term help={t("points.stored_help")}>{t("points.stored")}</Term></th>
              <th>{t("points.note")}</th>
              <th><Term help={t("points.permanent_help")}>{t("points.permanent")}</Term></th>
              {isAdmin && <th><span className="sr-only">{t("common.actions")}</span></th>}
            </tr>
          </thead>
          <tbody>
            {points.map((p) => (
              <tr key={p.id} className="row-link" onClick={() => navigate(`/restore-points/${p.id}`)}>
                <td>
                  <Link to={`/restore-points/${p.id}`} onClick={(e) => e.stopPropagation()}>{formatDateTime(p.completed_at || p.created_at, lang)}</Link>
                  {p.status === "corrupt" && <span className="tag tag-bad">{t("points.status.corrupt")}</span>}
                </td>
                {showJob && <td><Link to={`/jobs/${p.job_id}`} onClick={(e) => e.stopPropagation()}>{p.job_name}</Link></td>}
                {showJob && <td className="muted">{p.server_name}</td>}
                <td><BackupType rp={p} /></td>
                <td className="num">{p.file_count.toLocaleString(lang)}</td>
                <td className="num"><StoredSize rp={p} /></td>
                <td><NoteCell rp={p} editable={isAdmin && p.status === "available"} onSaved={onChanged} /></td>
                <td onClick={(e) => e.stopPropagation()}>
                  {isAdmin && p.status === "available" ? (
                    <label className="switch">
                      <input type="checkbox" role="switch" checked={p.pinned} disabled={busy === p.id} onChange={() => void togglePermanent(p)}
                        aria-label={t("points.permanent_for", { at: formatDateTime(p.completed_at || p.created_at, lang) })} />
                      <span className="switch-track" aria-hidden="true" />
                      <span className="switch-label">{p.pinned ? t("common.yes") : t("common.no")}</span>
                    </label>
                  ) : <span className={p.pinned ? "" : "muted"}>{p.pinned ? t("common.yes") : t("common.no")}</span>}
                </td>
                {isAdmin && (
                  <td className="row-actions" onClick={(e) => e.stopPropagation()}>
                    {p.status === "available" && <Link className="btn btn-small btn-ghost" to={`/restore/new?point=${p.id}`}>{t("restore.action")}</Link>}
                    <Button variant="ghost" className="btn-small btn-danger-text" disabled={p.pinned || busy === p.id}
                      title={p.pinned ? t("points.delete_pinned") : undefined} onClick={() => setDeleting(p)}>{t("common.delete")}</Button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Dialog open={!!deleting} title={t("points.delete_title")} onClose={() => setDeleting(null)}
        footer={<><Button onClick={() => setDeleting(null)}>{t("common.cancel")}</Button>
          <Button variant="danger" busy={!!busy} onClick={() => void remove()}>{t("common.delete")}</Button></>}>
        {deleting && <p><strong>{formatDateTime(deleting.completed_at || deleting.created_at, lang)}</strong> · {t(`points.btype.${deleting.backup_type}`)}</p>}
        <p>{t("points.delete_chain")}</p>
      </Dialog>
    </>
  );
}
