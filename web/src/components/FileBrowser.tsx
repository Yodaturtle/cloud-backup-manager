import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { DirListing, JobSource } from "../lib/types";
import { Alert, Button, Skeleton } from "./ui";

function modeString(mode: number): string {
  return "0" + (mode & 0o7777).toString(8).padStart(3, "0");
}

export const newSource = (path: string, dir: boolean): JobSource => ({
  path, recursive: dir, critical: true, follow_symlinks: false, one_filesystem: false, missing_policy: "fail", excludes: [], entry: dir ? "dir" : "file",
});

const parentOf = (p: string) => p.split("/").slice(0, -1).join("/") || "/";
const isBelow = (p: string, dir: string) => (dir === "/" ? p !== "/" : p.startsWith(dir + "/"));

/** Selection state of a path in the job's sources. */
export function pathState(sources: JobSource[], path: string): { state: "all" | "some" | "none"; coveredBy?: string } {
  if (sources.some((s) => s.path === path)) return { state: "all" };
  const cover = sources.find((s) => s.recursive && isBelow(path, s.path));
  if (cover) return { state: "all", coveredBy: cover.path };
  if (sources.some((s) => isBelow(s.path, path))) return { state: "some" };
  return { state: "none" };
}

/** Adds a path; manual sources that it now contains become redundant. */
export function addPath(sources: JobSource[], path: string, dir: boolean): JobSource[] {
  const keep = dir ? sources.filter((s) => s.origin || !isBelow(s.path, path)) : sources;
  return [...keep, newSource(path, dir)];
}

/**
 * Live file browser of the server. Checkboxes are
 * bound to the job's sources: a checked folder is saved completely, a
 * partly filled box shows that something below it is selected, and paths
 * inside a selected folder appear as included. Back, up and breadcrumb
 * navigation; compact rows.
 */
export function FileBrowser({ serverId, sources, onChange }: {
  serverId: string; sources: JobSource[]; onChange: (next: JobSource[]) => void;
}) {
  const { t, tryT, lang } = useI18n();
  const [path, setPath] = useState("/");
  const [input, setInput] = useState("/");
  const [history, setHistory] = useState<string[]>([]);
  const [listing, setListing] = useState<DirListing | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback((p: string, push = true) => {
    setLoading(true);
    setError("");
    api.get<DirListing>(`/api/v1/servers/${serverId}/filesystem?path=${encodeURIComponent(p)}`)
      .then((l) => {
        setListing((prev) => {
          if (push && prev && prev.path !== l.path) setHistory((h) => [...h.slice(-49), prev.path]);
          return l;
        });
        setPath(l.path);
        setInput(l.path);
      })
      .catch((e) => setError(errorMessage(e, t, tryT)))
      .finally(() => setLoading(false));
  }, [serverId, t, tryT]);
  useEffect(() => load("/", false), [load]);

  const back = () => {
    const prev = history[history.length - 1];
    if (prev === undefined) return;
    setHistory((h) => h.slice(0, -1));
    load(prev, false);
  };
  const crumbs = path === "/" ? [] : path.split("/").filter(Boolean);
  const toggle = (p: string, dir: boolean) => {
    const st = pathState(sources, p);
    if (st.coveredBy) return;
    if (st.state === "all") onChange(sources.filter((s) => s.path !== p));
    else onChange(addPath(sources, p, dir));
  };
  const here = pathState(sources, path);

  return (
    <div className="browser">
      <div className="browser-bar">
        <div className="browser-nav">
          <Button type="button" className="btn-small" onClick={back} disabled={history.length === 0}>← {t("browser.back")}</Button>
          <Button type="button" className="btn-small" onClick={() => load(parentOf(path))} disabled={path === "/"}>↑ {t("browser.up")}</Button>
          <nav className="crumbs" aria-label={t("browser.location")}>
            <button type="button" onClick={() => load("/")}>/</button>
            {crumbs.map((c, i) => {
              const p = "/" + crumbs.slice(0, i + 1).join("/");
              const st = pathState(sources, p).state;
              return <button type="button" key={i} className={st !== "none" ? "crumb-sel" : ""} onClick={() => load(p)}>{c}</button>;
            })}
          </nav>
        </div>
        <form className="browser-path" onSubmit={(e) => { e.preventDefault(); load(input.trim() || "/"); }}>
          <input aria-label={t("browser.path")} value={input} onChange={(e) => setInput(e.target.value)} spellCheck={false} />
          <Button type="submit" className="btn-small">{t("browser.open")}</Button>
          <Button type="button" variant="ghost" className="btn-small" onClick={() => load(path, false)} busy={loading}>{t("browser.refresh")}</Button>
        </form>
      </div>
      {error && <Alert kind="error">{error}</Alert>}
      {path !== "/" && (
        <label className={"browser-here" + (here.state !== "none" ? " is-selected" : "")}>
          <input type="checkbox" checked={here.state === "all"} disabled={!!here.coveredBy}
            ref={(el) => { if (el) el.indeterminate = here.state === "some"; }} onChange={() => toggle(path, true)} />
          <span>{here.coveredBy ? t("browser.here_covered", { path: here.coveredBy }) : t("browser.here", { path })}</span>
        </label>
      )}
      {!listing ? <Skeleton rows={2} /> : (
        <div className="table-wrap browser-table">
          <table className="table table-dense">
            <thead>
              <tr>
                <th className="col-check"><span className="sr-only">{t("browser.select")}</span></th>
                <th>{t("browser.name")}</th><th className="num">{t("browser.size")}</th><th>{t("browser.owner")}</th>
                <th>{t("browser.mode")}</th><th>{t("browser.modified")}</th>
              </tr>
            </thead>
            <tbody>
              {listing.entries.length === 0 && <tr><td /><td colSpan={5} className="muted">{t("browser.empty")}</td></tr>}
              {listing.entries.map((e) => {
                const isDir = e.type === "dir" || e.type === "symlink_dir";
                const st = pathState(sources, e.path);
                const disabled = e.system || e.type === "other" || !!st.coveredBy;
                return (
                  <tr key={e.path} className={(e.system || e.type === "other" ? "row-disabled " : "") + (st.state !== "none" ? "is-selected" : "")}>
                    <td className="col-check">
                      <input type="checkbox" aria-label={e.name} disabled={disabled} checked={st.state === "all"}
                        ref={(el) => { if (el) el.indeterminate = st.state === "some"; }} onChange={() => toggle(e.path, isDir)} />
                    </td>
                    <td>
                      <span className={"ftype ftype-" + (isDir ? "dir" : e.type)} aria-hidden="true" />
                      {isDir && !e.system ? <button type="button" className="link-button" onClick={() => load(e.path)}>{e.name}</button> : <span>{e.name}</span>}
                      {e.link && <span className="muted small"> → {e.link}</span>}
                      {e.system && <span className="tag">{t("browser.system")}</span>}
                      {st.coveredBy && <span className="tag" title={t("browser.covered", { path: st.coveredBy })}>{t("browser.included")}</span>}
                      {st.state === "some" && <span className="tag tag-accent">{t("browser.partly")}</span>}
                    </td>
                    <td className="muted num">{isDir ? t("sources.entry.dir") : formatBytes(e.size, lang)}</td>
                    <td className="muted">{e.user}:{e.group}</td>
                    <td className="muted"><code>{modeString(e.mode)}</code></td>
                    <td className="muted">{formatDateTime(new Date(e.mtime_ns / 1e6).toISOString(), lang)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {listing.truncated && <p className="muted small browser-note">{t("browser.truncated", { shown: listing.entries.length, total: listing.total })}</p>}
        </div>
      )}
    </div>
  );
}
