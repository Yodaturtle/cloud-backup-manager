import { Fragment, useCallback, useEffect, useState } from "react";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { ManifestEntry, ManifestListing, RestorePointInfo } from "../lib/types";
import { Alert, Button, Skeleton, Term } from "./ui";

const mode = (m: number) => "0" + (m & 0o7777).toString(8).padStart(3, "0");
const when = (ns: number, lang: string) => (ns ? formatDateTime(new Date(ns / 1e6).toISOString(), lang) : "–");

type SortDir = { key: string; desc: boolean };

/** Clickable column header for server-side sorting. */
function SortTh({ label, k, sort, onSort, num, help }: { label: string; k: string; sort: SortDir; onSort: (s: SortDir) => void; num?: boolean; help?: string }) {
  const active = sort.key === k;
  return (
    <th className={num ? "num" : ""} aria-sort={active ? (sort.desc ? "descending" : "ascending") : "none"}>
      <button type="button" className="sort-btn" onClick={() => onSort({ key: k, desc: active ? !sort.desc : k !== "path" })}>
        {help ? <Term help={help}>{label}</Term> : label}
        <span className="sort-ind" aria-hidden="true">{active ? (sort.desc ? "▼" : "▲") : ""}</span>
      </button>
    </th>
  );
}

/** One expandable level of the directory tree. */
function TreeLevel({ rp, dir, depth }: { rp: RestorePointInfo; dir: string; depth: number }) {
  const { t, tryT, lang } = useI18n();
  const [listing, setListing] = useState<ManifestListing | null>(null);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [error, setError] = useState("");
  useEffect(() => {
    api.get<ManifestListing>(`/api/v1/restore-points/${rp.id}/entries?view=tree&path=${encodeURIComponent(dir)}`)
      .then(setListing).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [rp.id, dir, t, tryT]);
  if (error) return <tr><td colSpan={5}><Alert kind="error">{error}</Alert></td></tr>;
  if (!listing) return <tr><td colSpan={5} style={{ paddingLeft: `${depth * 1.2 + 0.6}rem` }} className="muted small">{t("files.loading")}</td></tr>;
  if (listing.entries.length === 0) return <tr><td colSpan={5} style={{ paddingLeft: `${depth * 1.2 + 0.6}rem` }} className="muted small">{t("files.empty")}</td></tr>;
  const toggle = (p: string) => setOpen((o) => { const n = new Set(o); if (n.has(p)) n.delete(p); else n.add(p); return n; });
  return (
    <>
      {listing.entries.map((e) => {
        const isDir = e.type === "dir";
        const expanded = open.has(e.path);
        return (
          <Fragment key={e.path}>
            <tr className={e.virtual ? "tree-virtual" : ""}>
              <td style={{ paddingLeft: `${depth * 1.2 + 0.4}rem` }}>
                {isDir ? (
                  <button type="button" className="tree-toggle" aria-expanded={expanded} aria-label={e.name} onClick={() => toggle(e.path)}>
                    <span className="chevron" aria-hidden="true" />
                  </button>
                ) : <span className="tree-toggle-spacer" />}
                <span className={"ftype ftype-" + e.type} aria-hidden="true" />
                {isDir ? <button type="button" className="link-button" onClick={() => toggle(e.path)}>{e.name}</button> : <span>{e.name}</span>}
                {e.link && <span className="muted small"> → {e.link}</span>}
                {e.virtual && <span className="tag" title={t("files.virtual_help")}>{t("files.virtual")}</span>}
              </td>
              <td className="num">{isDir ? formatBytes(e.total_size ?? 0, lang) : e.type === "file" ? formatBytes(e.size, lang) : "–"}</td>
              <td className="muted">{e.virtual ? "–" : when(e.mtime_ns, lang)}</td>
              <td className="muted">{e.virtual ? "–" : `${e.user || e.uid}:${e.group || e.gid}`}</td>
              <td className="muted">{e.virtual ? "–" : <code>{mode(e.mode)}</code>}</td>
            </tr>
            {isDir && expanded && <TreeLevel rp={rp} dir={e.path} depth={depth + 1} />}
          </Fragment>
        );
      })}
      {listing.truncated && <tr><td colSpan={5} className="muted small">{t("files.truncated")}</td></tr>}
    </>
  );
}

/** Flat list of every file, searchable and sortable. */
function FlatList({ rp }: { rp: RestorePointInfo }) {
  const { t, tryT, lang } = useI18n();
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<SortDir>({ key: "path", desc: false });
  const [items, setItems] = useState<ManifestEntry[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState("");
  const load = useCallback((offset: number) => {
    const p = new URLSearchParams({ sort: sort.key, order: sort.desc ? "desc" : "asc", limit: "200", offset: String(offset) });
    if (query) p.set("q", query);
    api.get<{ entries: ManifestEntry[]; total: number }>(`/api/v1/restore-points/${rp.id}/files?${p}`)
      .then((r) => { setTotal(r.total); setItems((cur) => (offset === 0 ? r.entries : [...(cur ?? []), ...r.entries])); })
      .catch((e) => setError(errorMessage(e, t, tryT)));
  }, [rp.id, sort, query, t, tryT]);
  useEffect(() => load(0), [load]);
  return (
    <>
      <form className="browser-path files-search" onSubmit={(e) => { e.preventDefault(); setQuery(q.trim()); }}>
        <input type="search" aria-label={t("files.search")} placeholder={t("files.search")} value={q} onChange={(e) => setQ(e.target.value)} />
        <Button type="submit" className="btn-small">{t("files.search_button")}</Button>
      </form>
      {error && <Alert kind="error">{error}</Alert>}
      {!items ? <Skeleton rows={2} /> : (
        <>
          <p className="muted small">{t("files.count", { n: total.toLocaleString(lang) })}</p>
          <div className="table-wrap browser-table">
            <table className="table table-dense">
              <thead><tr>
                <SortTh label={t("files.path")} k="path" sort={sort} onSort={setSort} />
                <SortTh label={t("browser.size")} k="size" sort={sort} onSort={setSort} num />
                <SortTh label={t("browser.modified")} k="mtime" sort={sort} onSort={setSort} />
                <th>{t("browser.owner")}</th>
              </tr></thead>
              <tbody>{items.map((e) => (
                <tr key={e.path}>
                  <td><span className={"ftype ftype-" + e.type} aria-hidden="true" /><code className="file-path">{e.path}</code>{e.link && <span className="muted small"> → {e.link}</span>}</td>
                  <td className="num">{e.type === "file" ? formatBytes(e.size, lang) : "–"}</td>
                  <td className="muted">{when(e.mtime_ns, lang)}</td>
                  <td className="muted">{e.user || e.uid}:{e.group || e.gid}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
          {items.length < total && <Button className="btn-small load-more" onClick={() => load(items.length)}>{t("files.more", { n: (total - items.length).toLocaleString(lang) })}</Button>}
        </>
      )}
    </>
  );
}

/**
 * "Files" tab: the restore point as a directory tree from "/" (with folder
 * sizes; parent folders that were not backed up themselves are marked) or
 * as a flat list of all files.
 */
export function FilesTab({ rp }: { rp: RestorePointInfo }) {
  const { t } = useI18n();
  const [view, setView] = useState<"tree" | "list">("tree");
  return (
    <section className="panel">
      <div className="files-head">
        <div className="segmented" role="radiogroup" aria-label={t("files.view")}>
          {(["tree", "list"] as const).map((v) => (
            <label key={v} className={view === v ? "on" : ""}>
              <input type="radio" name="files-view" checked={view === v} onChange={() => setView(v)} />{t(`files.view_${v}`)}
            </label>
          ))}
        </div>
        {view === "tree" && <p className="muted small">{t("files.tree_hint")}</p>}
      </div>
      {view === "tree" ? (
        <div className="table-wrap browser-table">
          <table className="table table-dense files-tree">
            <thead><tr><th>{t("browser.name")}</th><th className="num"><Term help={t("files.size_help")}>{t("browser.size")}</Term></th>
              <th>{t("browser.modified")}</th><th>{t("browser.owner")}</th><th>{t("browser.mode")}</th></tr></thead>
            <tbody><TreeLevel rp={rp} dir="/" depth={0} /></tbody>
          </table>
        </div>
      ) : <FlatList rp={rp} />}
    </section>
  );
}

interface StoredFile { path: string; size: number; stored_bytes: number; mtime_ns: number; duplicate_of?: string }
interface StoredResponse { predecessor_id: string; list: { entries: StoredFile[]; total: number; files: number; stored_bytes: number; size: number } }

/**
 * "Newly stored" tab: the files whose content this restore point added to
 * the repository compared with its predecessor – what really lies on the
 * disk for this point. Searchable and sortable, e.g. by stored size.
 */
export function StoredTab({ rp }: { rp: RestorePointInfo }) {
  const { t, tryT, lang } = useI18n();
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<SortDir>({ key: "stored", desc: true });
  const [data, setData] = useState<StoredResponse | null>(null);
  const [items, setItems] = useState<StoredFile[]>([]);
  const [error, setError] = useState("");
  const load = useCallback((offset: number) => {
    const p = new URLSearchParams({ sort: sort.key, order: sort.desc ? "desc" : "asc", limit: "200", offset: String(offset) });
    if (query) p.set("q", query);
    api.get<StoredResponse>(`/api/v1/restore-points/${rp.id}/stored-files?${p}`)
      .then((r) => { setData(r); setItems((cur) => (offset === 0 ? r.list.entries : [...cur, ...r.list.entries])); })
      .catch((e) => setError(errorMessage(e, t, tryT)));
  }, [rp.id, sort, query, t, tryT]);
  useEffect(() => load(0), [load]);
  return (
    <section className="panel">
      <p className="muted small">{rp.backup_type === "full" ? t("stored.intro_full") : t("stored.intro_incr")}</p>
      {error && <Alert kind="error">{error}</Alert>}
      {!data ? <Skeleton rows={2} /> : (
        <>
          <dl className="repo-figures repo-figures-3 stored-figures">
            <div><dt>{t("stored.files")}</dt><dd>{data.list.files.toLocaleString(lang)}</dd></div>
            <div><dt><Term help={t("stored.size_help")}>{t("stored.size")}</Term></dt><dd>{formatBytes(data.list.size, lang)}</dd></div>
            <div><dt><Term help={t("stored.disk_help")}>{t("stored.disk")}</Term></dt><dd>{formatBytes(data.list.stored_bytes, lang)}</dd></div>
          </dl>
          {rp.stored_bytes != null && rp.stored_bytes > data.list.stored_bytes && (
            <p className="muted small">{t("stored.manifest_note", { stored: formatBytes(rp.stored_bytes, lang), meta: formatBytes(rp.stored_bytes - data.list.stored_bytes, lang) })}</p>
          )}
          <form className="browser-path files-search" onSubmit={(e) => { e.preventDefault(); setQuery(q.trim()); }}>
            <input type="search" aria-label={t("files.search")} placeholder={t("files.search")} value={q} onChange={(e) => setQ(e.target.value)} />
            <Button type="submit" className="btn-small">{t("files.search_button")}</Button>
          </form>
          {data.list.total === 0 ? <p className="muted">{data.list.files === 0 ? t("stored.none") : t("files.empty")}</p> : (
            <div className="table-wrap browser-table">
              <table className="table table-dense">
                <thead><tr>
                  <SortTh label={t("files.path")} k="path" sort={sort} onSort={setSort} />
                  <SortTh label={t("stored.col_disk")} k="stored" sort={sort} onSort={setSort} num help={t("stored.disk_help")} />
                  <SortTh label={t("stored.col_size")} k="size" sort={sort} onSort={setSort} num />
                  <SortTh label={t("browser.modified")} k="mtime" sort={sort} onSort={setSort} />
                </tr></thead>
                <tbody>{items.map((f) => (
                  <tr key={f.path}>
                    <td><code className="file-path">{f.path}</code>
                      {f.duplicate_of && <span className="muted small block" title={f.duplicate_of}>{t("stored.duplicate")}</span>}</td>
                    <td className="num">{f.duplicate_of ? "–" : formatBytes(f.stored_bytes, lang)}</td>
                    <td className="num muted">{formatBytes(f.size, lang)}</td>
                    <td className="muted">{when(f.mtime_ns, lang)}</td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          )}
          {items.length < data.list.total && <Button className="btn-small load-more" onClick={() => load(items.length)}>{t("files.more", { n: (data.list.total - items.length).toLocaleString(lang) })}</Button>}
        </>
      )}
    </section>
  );
}
