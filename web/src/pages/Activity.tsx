import { useCallback, useEffect, useState } from "react";
import { Alert, Button, PageHeader, Select, Skeleton } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { classNames, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { usePolling } from "../lib/live";
import { useUser } from "../lib/session";
import type { AuditEntry } from "../lib/types";

export function AuditLine({ entry, compact }: { entry: AuditEntry; compact?: boolean }) {
  const { tryT, lang, t } = useI18n();
  const [open, setOpen] = useState(false);
  const label = tryT("audit." + entry.action) ?? entry.action;
  const meta = Object.entries(entry.metadata);
  return (
    <li className={classNames("audit-item", entry.result === "failure" && "audit-failed")}>
      <div className="audit-main">
        <span className={"audit-result audit-" + entry.result} aria-label={t(entry.result === "success" ? "activity.success" : "activity.failure")} />
        <span className="audit-action">{label}</span>
        <span className="muted">{entry.username || t("activity.system")}</span>
        <time className="muted" dateTime={entry.created_at}>{formatDateTime(entry.created_at, lang)}</time>
        {!compact && meta.length > 0 && (
          <button className="link-button" aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? t("common.less") : t("common.details")}
          </button>
        )}
      </div>
      {open && (
        <dl className="audit-meta">
          {entry.source_ip && <div><dt>{t("activity.source_ip")}</dt><dd>{entry.source_ip}</dd></div>}
          {meta.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd></div>)}
        </dl>
      )}
    </li>
  );
}

export function ActivityPage() {
  const { t, tryT } = useI18n();
  const { isAdmin } = useUser();
  const [items, setItems] = useState<AuditEntry[] | null>(null);
  const [cursor, setCursor] = useState("");
  const [filter, setFilter] = useState({ category: "", result: "", q: "" });
  const [error, setError] = useState("");
  const [loadingMore, setLoadingMore] = useState(false);

  const query = useCallback((before: string) => {
    const p = new URLSearchParams({ limit: "50" });
    if (filter.category) p.set("category", filter.category);
    if (filter.result) p.set("result", filter.result);
    if (filter.q.trim()) p.set("q", filter.q.trim());
    if (before) p.set("before", before);
    return api.get<{ items: AuditEntry[]; next_cursor: string }>("/api/v1/audit?" + p.toString());
  }, [filter]);

  useEffect(() => {
    setItems(null);
    const id = window.setTimeout(() => {
      query("").then((r) => { setItems(r.items); setCursor(r.next_cursor); }).catch((e) => setError(errorMessage(e, t, tryT)));
    }, 250);
    return () => window.clearTimeout(id);
  }, [query, t, tryT]);

  // New entries appear at the top; pages already loaded below stay.
  const refresh = useCallback(() => {
    query("").then((r) => setItems((prev) => {
      if (!prev) return prev;
      const known = new Set(prev.map((e) => e.id));
      const fresh = r.items.filter((e) => !known.has(e.id));
      return fresh.length ? [...fresh, ...prev] : prev;
    })).catch(() => undefined);
  }, [query]);
  usePolling(refresh, 15000);

  const more = async () => {
    setLoadingMore(true);
    try {
      const r = await query(cursor);
      setItems((prev) => [...(prev ?? []), ...r.items]);
      setCursor(r.next_cursor);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setLoadingMore(false);
    }
  };

  const categories = ["", ...(isAdmin ? ["security"] : []), "configuration", "backup", "restore", "system"];
  return (
    <>
      <PageHeader title={t("nav.activity")} />
      <div className="filters">
        <Select label={t("activity.category")} value={filter.category} onChange={(v) => setFilter({ ...filter, category: v })}
          options={categories.map((c) => ({ value: c, label: c ? tryT("category." + c) ?? c : t("common.all") }))} />
        <Select label={t("activity.result")} value={filter.result} onChange={(v) => setFilter({ ...filter, result: v })}
          options={[{ value: "", label: t("common.all") }, { value: "success", label: t("activity.success") }, { value: "failure", label: t("activity.failure") }]} />
        <div className="field">
          <label htmlFor="audit-search">{t("common.search")}</label>
          <input id="audit-search" type="search" value={filter.q} onChange={(e) => setFilter({ ...filter, q: e.target.value })} />
        </div>
      </div>
      {error && <Alert kind="error">{error}</Alert>}
      {!items ? <Skeleton /> : items.length === 0 ? <p className="muted">{t("activity.empty")}</p> : (
        <section className="panel">
          <ul className="audit-list">{items.map((e) => <AuditLine key={e.id} entry={e} />)}</ul>
          {cursor && <Button onClick={more} busy={loadingMore}>{t("activity.more")}</Button>}
        </section>
      )}
    </>
  );
}
