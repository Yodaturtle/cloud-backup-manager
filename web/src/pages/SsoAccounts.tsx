import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useToast } from "../components/Toast";
import { Alert, Button, Checkbox, Dialog, Field, RelTime, Select } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { SsoCandidate, SsoOrphan, SsoSettings } from "../lib/types";

type Sort<K extends string> = { key: K; desc: boolean };

/** Sortable, searchable rows of a table. */
function useRows<T, K extends string>(items: T[], initial: K, value: (x: T, k: K) => string, text: (x: T) => string) {
  const [sort, setSort] = useState<Sort<K>>({ key: initial, desc: false });
  const [q, setQ] = useState("");
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const list = items.filter((x) => !needle || text(x).toLowerCase().includes(needle));
    return list.sort((a, b) => value(a, sort.key).localeCompare(value(b, sort.key)) * (sort.desc ? -1 : 1));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [items, q, sort]);
  const th = (key: K, label: string) => (
    <th className="sortable" aria-sort={sort.key === key ? (sort.desc ? "descending" : "ascending") : "none"}
      onClick={() => setSort((s) => ({ key, desc: s.key === key ? !s.desc : false }))}>{label}{sort.key === key ? (sort.desc ? " ↓" : " ↑") : ""}</th>
  );
  return { rows, q, setQ, th };
}

/** Checkbox column with "select all" in the header. */
function SelectAll({ ids, selected, onChange, label }: { ids: string[]; selected: Set<string>; onChange: (s: Set<string>) => void; label: string }) {
  const all = ids.length > 0 && ids.every((id) => selected.has(id));
  return (
    <input type="checkbox" aria-label={label} checked={all} disabled={ids.length === 0}
      onChange={(e) => onChange(e.target.checked ? new Set([...selected, ...ids]) : new Set([...selected].filter((x) => !ids.includes(x))))} />
  );
}

function Confirm({ open, title, text, action, danger, busy, onConfirm, onClose }: {
  open: boolean; title: string; text: ReactNode; action: string; danger?: boolean; busy?: boolean; onConfirm: () => void; onClose: () => void;
}) {
  const { t } = useI18n();
  return (
    <Dialog open={open} title={title} onClose={onClose}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant={danger ? "danger" : "primary"} busy={busy} onClick={onConfirm}>{action}</Button></>}>
      <p>{text}</p>
    </Dialog>
  );
}

type CandKey = "name" | "username" | "email" | "role" | "status";

/** "Pre-create accounts": people of mapped groups and roles get their account before the first sign-in. */
export function PrecreateDialog({ s, onClose }: { s: SsoSettings; onClose: () => void }) {
  const { t, tryT } = useI18n();
  const toast = useToast();
  const [source, setSource] = useState<"all" | "selected">("all");
  const [picked, setPicked] = useState<Set<number>>(new Set());
  const [items, setItems] = useState<SsoCandidate[] | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [confirm, setConfirm] = useState(false);
  const rules = source === "all" ? [] : [...picked].sort((a, b) => a - b);
  const load = async () => {
    setBusy("preview");
    setError("");
    try {
      const r = await api.post<{ items: SsoCandidate[] }>("/api/v1/sso/precreate/preview", { rules });
      setItems(r.items);
      setSelected(new Set(r.items.filter((x) => x.status !== "exists").map((x) => x.subject)));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setItems(null);
    } finally {
      setBusy("");
    }
  };
  const run = async () => {
    setBusy("run");
    try {
      const r = await api.post<{ created: number; linked: number; skipped: number }>("/api/v1/sso/precreate", { rules, subjects: [...selected] });
      setConfirm(false);
      toast(t("idp.precreate.done", { created: r.created, linked: r.linked }));
      await load();
    } catch (e) {
      setConfirm(false);
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy("");
    }
  };
  const { rows, q, setQ, th } = useRows<SsoCandidate, CandKey>(items ?? [], "name", (x, k) => String(x[k] ?? ""),
    (x) => [x.name, x.username, x.email].join(" "));
  const selectable = rows.filter((x) => x.status !== "exists").map((x) => x.subject);
  const count = [...selected].filter((id) => (items ?? []).some((x) => x.subject === id && x.status !== "exists")).length;
  return (
    <Dialog open title={t("idp.precreate.title")} onClose={onClose} xl footer={<Button onClick={onClose}>{t("common.close")}</Button>}>
      {error && <Alert kind="error">{error}</Alert>}
      <div className="form-rows">
        <Select label={t("idp.precreate.source")} value={source} onChange={(x) => { setSource(x as "all" | "selected"); setItems(null); }}
          options={[{ value: "all", label: t("idp.precreate.source_all") }, { value: "selected", label: t("idp.precreate.source_selected") }]} />
        {source === "selected" && (
          <fieldset className="checklist">
            {s.rules.map((r, i) => (
              <Checkbox key={i} label={`${t(`idp.type.${s.provider}.${r.type}`)}: ${r.label || r.value} → ${tryT("role." + r.role) ?? r.role}`}
                checked={picked.has(i)} onChange={(x) => { const n = new Set(picked); if (x) n.add(i); else n.delete(i); setPicked(n); setItems(null); }} />
            ))}
          </fieldset>
        )}
      </div>
      <div className="table-toolbar">
        <Button onClick={() => void load()} busy={busy === "preview"} disabled={source === "selected" && picked.size === 0}>{t("idp.precreate.preview")}</Button>
        {items && <Field label={t("common.search")} value={q} onChange={(e) => setQ(e.target.value)} />}
        <span className="grow" />
        <Button variant="primary" disabled={!items || count === 0} onClick={() => setConfirm(true)}>{t("idp.precreate.run", { n: count })}</Button>
      </div>
      {items && (items.length === 0 ? <p className="muted">{t("idp.precreate.empty")}</p> : (
        <div className="table-wrap"><table className="table">
          <thead><tr>
            <th className="col-check"><SelectAll ids={selectable} selected={selected} onChange={setSelected} label={t("common.select_all")} /></th>
            {th("name", t("users.display_name"))}{th("username", t("login.username"))}{th("email", t("users.email"))}
            {th("role", t("users.role"))}{th("status", t("idp.col.status"))}
          </tr></thead>
          <tbody>{rows.map((x) => {
            const can = x.status !== "exists";
            const toggle = () => { if (!can) return; const n = new Set(selected); if (n.has(x.subject)) n.delete(x.subject); else n.add(x.subject); setSelected(n); };
            return (
              <tr key={x.subject} className={can ? "row-link" : undefined} onClick={toggle}>
                <td className="col-check" onClick={(e) => e.stopPropagation()}>
                  <input type="checkbox" aria-label={x.name} disabled={!can} checked={can && selected.has(x.subject)} onChange={toggle} />
                </td>
                <td className="truncate" title={x.name}>{x.name}</td>
                <td className="truncate" title={x.username}>{x.username}</td>
                <td className="truncate" title={x.email}>{x.email || "–"}</td>
                <td>{tryT("role." + x.role) ?? x.role}</td>
                <td><span className={x.status === "new" ? "tag tag-accent" : x.status === "link" ? "tag tag-warn" : "tag"}>{t(`idp.precreate.status.${x.status}`)}</span></td>
              </tr>
            );
          })}</tbody>
        </table></div>
      ))}
      <Confirm open={confirm} title={t("idp.precreate.confirm_title")} text={t("idp.precreate.confirm", { n: count })} action={t("idp.precreate.run", { n: count })}
        busy={busy === "run"} onConfirm={() => void run()} onClose={() => setConfirm(false)} />
    </Dialog>
  );
}

type OrphanKey = "display_name" | "email" | "reason" | "orphaned_since" | "last_login_at";

/** "Check orphaned accounts": accounts deleted at the provider or without a matching rule. */
export function OrphansDialog({ s, onClose }: { s: SsoSettings; onClose: () => void }) {
  const { t, tryT, lang } = useI18n();
  const toast = useToast();
  const [data, setData] = useState<{ items: SsoOrphan[]; sync_error?: string; directory: boolean } | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirm, setConfirm] = useState(false);
  const load = async () => {
    setData(null);
    try {
      const r = await api.get<{ items: SsoOrphan[]; sync_error?: string; directory: boolean }>("/api/v1/sso/orphans?refresh=1");
      setData(r);
      setSelected(new Set([...selected].filter((id) => r.items.some((x) => x.id === id))));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setData({ items: [], directory: false });
    }
  };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { void load(); }, []);
  const remove = async () => {
    setBusy(true);
    try {
      const r = await api.post<{ deleted: number }>("/api/v1/sso/orphans/delete", { ids: [...selected] });
      setConfirm(false);
      toast(t("idp.orphans.deleted", { n: r.deleted }));
      setSelected(new Set());
      await load();
    } catch (e) {
      setConfirm(false);
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };
  const { rows, q, setQ, th } = useRows<SsoOrphan, OrphanKey>(data?.items ?? [], "orphaned_since", (x, k) => String(x[k] ?? ""),
    (x) => [x.display_name, x.username, x.email].join(" "));
  return (
    <Dialog open title={t("idp.orphans.title")} onClose={onClose} xl footer={<Button onClick={onClose}>{t("common.close")}</Button>}>
      {error && <Alert kind="error">{error}</Alert>}
      {data?.sync_error && <Alert kind="warning">{t("idp.orphans.sync_failed")}</Alert>}
      <p className="muted small">
        {s.orphan_auto_delete ? t("idp.orphans.auto_on", { days: s.orphan_delete_days }) : t("idp.orphans.auto_off")}
        {!data?.directory && data ? " · " + t("idp.orphans.no_directory") : ""}
      </p>
      <div className="table-toolbar">
        <Field label={t("common.search")} value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="grow" />
        <Button variant="danger" disabled={selected.size === 0} onClick={() => setConfirm(true)}>{t("idp.orphans.delete", { n: selected.size })}</Button>
      </div>
      {data === null ? <p className="muted">…</p> : data.items.length === 0 ? <p className="muted">{t("idp.orphans.empty")}</p> : (
        <div className="table-wrap"><table className="table">
          <thead><tr>
            <th className="col-check"><SelectAll ids={rows.map((x) => x.id)} selected={selected} onChange={setSelected} label={t("common.select_all")} /></th>
            {th("display_name", t("users.display_name"))}{th("email", t("users.email"))}{th("reason", t("idp.orphans.reason"))}
            {th("orphaned_since", t("idp.orphans.since"))}{th("last_login_at", t("users.last_login"))}
          </tr></thead>
          <tbody>{rows.map((x) => {
            const toggle = () => { const n = new Set(selected); if (n.has(x.id)) n.delete(x.id); else n.add(x.id); setSelected(n); };
            return (
              <tr key={x.id} className="row-link" onClick={toggle}>
                <td className="col-check" onClick={(e) => e.stopPropagation()}>
                  <input type="checkbox" aria-label={x.display_name} checked={selected.has(x.id)} onChange={toggle} />
                </td>
                <td><span className="cell-title">{x.display_name}</span><span className="cell-sub">{x.username}</span></td>
                <td className="truncate" title={x.email}>{x.email || "–"}</td>
                <td>{t(`idp.orphans.reason.${x.reason}`)}</td>
                <td className="muted" title={formatDateTime(x.orphaned_since, lang)}><RelTime at={x.orphaned_since} /></td>
                <td className="muted"><RelTime at={x.last_login_at} /></td>
              </tr>
            );
          })}</tbody>
        </table></div>
      )}
      <Confirm open={confirm} title={t("idp.orphans.confirm_title")} danger text={t("idp.orphans.confirm", { n: selected.size })}
        action={t("idp.orphans.delete", { n: selected.size })} busy={busy} onConfirm={() => void remove()} onClose={() => setConfirm(false)} />
    </Dialog>
  );
}
