import { useState, type ReactNode } from "react";
import { useI18n } from "../lib/i18n";
import type { FollowStack, JobSource } from "../lib/types";
import { Button, Checkbox, Field, Select } from "./ui";

/**
 * Logical source model. The job stores plain
 * filesystem sources; Docker-derived ones remember their origin. From that
 * the UI rebuilds what the user actually picked:
 *
 *   Compose stack "queue"         (level A: object)
 *     Stack files / containers    (level B: parts)
 *       Compose file, volume …    (concrete paths with their type)
 *   Directory /etc/example        (manual sources stay separate)
 *
 * Technical options (level C) are reachable per group and per path.
 */

export type GroupKind = "stack" | "container" | "volume" | "manual";
export type PartKind = "compose_file" | "env_file" | "secret" | "config" | "profile" | "volume" | "bind" | "build" | "dockerfile" | "file" | "dir" | "path";

export interface SourceItem {
  index: number;
  source: JobSource;
  part: PartKind;
  /** Container (service) the part belongs to, "" for stack files. */
  container: string;
}

export interface SourceGroup {
  key: string;
  kind: GroupKind;
  name: string;
  items: SourceItem[];
}

/** Expected sources of complete stacks (from the Docker scan), by project. */
export type ExpectedParts = Record<string, string[]>;

export function entryOf(s: JobSource, entries?: Record<string, string>): "file" | "dir" | "path" {
  if (s.entry) return s.entry;
  const e = entries?.[s.path];
  if (e === "dir") return "dir";
  if (e === "file" || e === "symlink") return "file";
  return s.recursive ? "dir" : "path";
}

/** Builds the logical groups; order: stacks, containers, volumes, manual. */
export function groupSources(sources: JobSource[], entries?: Record<string, string>): SourceGroup[] {
  const groups = new Map<string, SourceGroup>();
  const add = (key: string, kind: GroupKind, name: string, item: SourceItem) => {
    const g = groups.get(key) ?? { key, kind, name, items: [] };
    g.items.push(item);
    groups.set(key, g);
  };
  sources.forEach((s, index) => {
    const o = s.origin;
    if (!o) {
      add("manual:" + s.path, "manual", s.path, { index, source: s, part: entryOf(s, entries), container: "" });
      return;
    }
    const part = o.role as PartKind;
    if (o.project) add("stack:" + o.project, "stack", o.project, { index, source: s, part, container: o.service ?? "" });
    else if (o.container) add("container:" + o.container, "container", o.container, { index, source: s, part, container: o.container });
    else add("volume:" + (o.volume ?? s.path), "volume", o.volume ?? s.path, { index, source: s, part, container: "" });
  });
  const order: Record<GroupKind, number> = { stack: 0, container: 1, volume: 2, manual: 3 };
  return [...groups.values()].sort((a, b) => order[a.kind] - order[b.kind] || a.name.localeCompare(b.name));
}

/** Completeness of a stack group against the scan: all expected parts present. */
export function completeness(g: SourceGroup, expected?: ExpectedParts, all?: JobSource[]): { have: number; total: number } | null {
  if (g.kind !== "stack" || !expected?.[g.name]) return null;
  // A part counts as present when the job backs up its path – as part of
  // this stack, of another group (shared mounts) or inside a selected
  // parent directory.
  const sources = all ?? g.items.map((i) => i.source);
  const paths = new Set(sources.map((s) => s.path));
  const covered = (p: string) => paths.has(p) || sources.some((s) => s.recursive && (s.path === "/" || p.startsWith(s.path + "/")));
  const want = expected[g.name]!;
  return { have: want.filter(covered).length, total: want.length };
}

/** Options that differ from the defaults, as short labels for summaries. */
function optionFlags(items: SourceItem[], t: ReturnType<typeof useI18n>["t"]): string[] {
  const out: string[] = [];
  if (items.some((i) => !i.source.critical)) out.push(t("sources.flag_not_critical"));
  if (items.some((i) => i.source.missing_policy === "warn")) out.push(t("sources.flag_missing_warn"));
  if (items.some((i) => i.source.follow_symlinks)) out.push(t("sources.flag_symlinks"));
  if (items.some((i) => i.source.one_filesystem)) out.push(t("sources.flag_one_fs"));
  const ex = items.reduce((n, i) => n + i.source.excludes.filter(Boolean).length, 0);
  if (ex) out.push(t("jobs.excludes_n", { n: ex }));
  return out;
}

function PartTag({ part }: { part: PartKind }) {
  const { t } = useI18n();
  return <span className={"ptype ptype-" + part}>{t(`sources.part.${part}`)}</span>;
}

/** One concrete path with its kind, flags and (optionally) editable options. */
function ItemRow({ item, entries, editable, onChange, onRemove }: {
  item: SourceItem; entries?: Record<string, string>; editable: boolean;
  onChange?: (patch: Partial<JobSource>) => void; onRemove?: () => void;
}) {
  const { t } = useI18n();
  const s = item.source;
  const kind = entryOf(s, entries);
  const flags = optionFlags([item], t);
  return (
    <li className="src-item">
      <div className="src-item-head">
        <PartTag part={item.part} />
        <div className="src-item-main">
          <code className="src-path" title={s.path}>{s.path}</code>
          <span className="src-item-meta">
            <span className="muted small">{t(`sources.entry.${kind}`)}{kind === "dir" && !s.recursive ? ` · ${t("jobs.single")}` : ""}</span>
            {s.origin?.target && <span className="muted small">→ {s.origin.target}</span>}
            {s.sensitive && <span className="tag tag-sensitive" title={t("docker.sensitive_help")}>{t("docker.sensitive")}</span>}
            {flags.map((f) => <span key={f} className="tag">{f}</span>)}
          </span>
        </div>
        {editable && onRemove && <button type="button" className="icon-remove" onClick={onRemove} aria-label={t("sources.remove_path", { path: s.path })} title={t("sources.remove_part")}>×</button>}
      </div>
      {editable && onChange && (
        <details className="details src-adv">
          <summary>{t("sources.path_options")}</summary>
          <div className="source-options">
            {kind !== "file" && <Checkbox label={t("jobs.recursive_label")} checked={s.recursive} onChange={(v) => onChange({ recursive: v })} />}
            <Checkbox label={t("jobs.critical")} checked={s.critical} onChange={(v) => onChange({ critical: v })} hint={t("jobs.critical_hint")} />
            <Checkbox label={t("jobs.follow_symlinks")} checked={s.follow_symlinks} onChange={(v) => onChange({ follow_symlinks: v })} />
            <Checkbox label={t("jobs.one_filesystem")} checked={s.one_filesystem} onChange={(v) => onChange({ one_filesystem: v })} />
            <Select label={t("jobs.missing_policy")} value={s.missing_policy} onChange={(v) => onChange({ missing_policy: v as JobSource["missing_policy"] })}
              options={[{ value: "fail", label: t("jobs.missing_fail") }, { value: "warn", label: t("jobs.missing_warn") }]} />
            {kind !== "file" && (
              <Field label={t("jobs.excludes")} multiline rows={3} value={s.excludes.join("\n")} placeholder={"*.tmp\ncache/**"}
                onChange={(e) => onChange({ excludes: (e.target as unknown as HTMLTextAreaElement).value.split("\n") })} hint={t("jobs.excludes_hint")} />
            )}
          </div>
        </details>
      )}
    </li>
  );
}

/** Group-wide options: a checkbox is "mixed" when the parts differ. */
function GroupOptions({ items, onPatchAll }: { items: SourceItem[]; onPatchAll: (patch: Partial<JobSource>) => void }) {
  const { t } = useI18n();
  const tri = (get: (s: JobSource) => boolean) => {
    const n = items.filter((i) => get(i.source)).length;
    return n === 0 ? "none" : n === items.length ? "all" : "some";
  };
  const row = (label: string, hint: string, state: string, patch: (v: boolean) => Partial<JobSource>) => (
    <label className="check-inline" title={hint}>
      <input type="checkbox" checked={state === "all"} ref={(el) => { if (el) el.indeterminate = state === "some"; }}
        onChange={() => onPatchAll(patch(state !== "all"))} />
      <span>{label}</span>
    </label>
  );
  return (
    <div className="group-options">
      <p className="muted small">{t("sources.group_options_hint", { n: items.length })}</p>
      {row(t("jobs.critical"), t("jobs.critical_hint"), tri((s) => s.critical), (v) => ({ critical: v }))}
      {row(t("sources.missing_fails"), t("jobs.missing_policy"), tri((s) => s.missing_policy === "fail"), (v) => ({ missing_policy: v ? "fail" : "warn" }))}
      {row(t("jobs.follow_symlinks"), "", tri((s) => s.follow_symlinks), (v) => ({ follow_symlinks: v }))}
      {row(t("jobs.one_filesystem"), "", tri((s) => s.one_filesystem), (v) => ({ one_filesystem: v }))}
    </div>
  );
}

function groupTitle(g: SourceGroup, entries: Record<string, string> | undefined, t: ReturnType<typeof useI18n>["t"]): ReactNode {
  switch (g.kind) {
    case "stack": return <>{t("sources.kind.stack")} <strong>{g.name}</strong></>;
    case "container": return <>{t("sources.kind.container")} <strong>{g.name}</strong></>;
    case "volume": return <>{t("sources.kind.volume")} <strong>{g.name}</strong></>;
    default: {
      const kind = entryOf(g.items[0]!.source, entries);
      return <>{t(`sources.manual.${kind}`)} <code>{g.name}</code></>;
    }
  }
}

/**
 * Grouped source list. Read-only on the job page; editable in the editor,
 * where a group is removed as a unit and group-wide options apply to all
 * of its parts. Groups start collapsed.
 */
export function SourceGroups({ sources, entries, expected, editable, onChange, emptyText, follow, onFollowChange }: {
  sources: JobSource[]; entries?: Record<string, string>; expected?: ExpectedParts; editable?: boolean;
  onChange?: (next: JobSource[]) => void; emptyText?: string;
  /** Stacks that follow their changes; editable with onFollowChange. */
  follow?: FollowStack[]; onFollowChange?: (next: FollowStack[]) => void;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState<Set<string>>(new Set());
  const groups = groupSources(sources, entries);
  if (groups.length === 0) return <p className="muted">{emptyText ?? t("jobs.no_sources")}</p>;
  const toggle = (k: string) => setOpen((o) => { const n = new Set(o); if (n.has(k)) n.delete(k); else n.add(k); return n; });
  const patchIdx = (idx: number[], patch: Partial<JobSource>) => onChange?.(sources.map((s, i) => (idx.includes(i) ? { ...s, ...patch } : s)));
  const removeIdx = (idx: number[]) => onChange?.(sources.filter((_, i) => !idx.includes(i)));
  const manual = groups.filter((g) => g.kind === "manual");
  const docker = groups.filter((g) => g.kind !== "manual");

  const renderGroup = (g: SourceGroup) => {
    const expanded = open.has(g.key);
    const followed = g.kind === "stack" && !!follow?.some((f) => f.project === g.name);
    // A followed stack is complete: new parts are backed up automatically.
    const c0 = completeness(g, expected, sources);
    const c = c0 && followed ? { have: c0.total, total: c0.total } : c0;
    // Only a complete stack can follow (without a scan: when it already does).
    const canFollow = g.kind === "stack" && !!onFollowChange && (followed || (!!c && c.have >= c.total));
    const containers = [...new Set(g.items.map((i) => i.container).filter(Boolean))];
    const flags = optionFlags(g.items, t);
    const single = g.kind === "manual";
    const idx = g.items.map((i) => i.index);
    // Parts of a stack: stack files first, then one block per container.
    const blocks: { title: string; items: SourceItem[] }[] = g.kind === "stack"
      ? [{ title: t("sources.stack_files"), items: g.items.filter((i) => !i.container) },
        ...containers.map((c2) => ({ title: t("sources.container_named", { name: c2 }), items: g.items.filter((i) => i.container === c2) }))].filter((b) => b.items.length)
      : [{ title: "", items: g.items }];
    return (
      <li key={g.key} className={"src-group src-group-" + g.kind + (expanded ? " open" : "")}>
        <div className="src-group-head">
          <button type="button" className="src-toggle" aria-expanded={expanded} onClick={() => toggle(g.key)}>
            <span className="chevron" aria-hidden="true" />
            <span className={"src-icon src-icon-" + (single ? entryOf(g.items[0]!.source, entries) : g.kind)} aria-hidden="true" />
            <span className="src-title">{groupTitle(g, entries, t)}</span>
          </button>
          <span className="src-meta muted small">
            {followed && !onFollowChange && <span className="tag tag-ok" title={t("sources.followed_hint")}>{t("sources.followed")}</span>}
            {canFollow && (
              <label className="src-follow" title={t("sources.followed_hint")}>
                <input type="checkbox" checked={followed}
                  onChange={(e) => onFollowChange!(e.target.checked ? [...(follow ?? []), { project: g.name, skip_caches: true }] : (follow ?? []).filter((f) => f.project !== g.name))} />
                {t("docker.follow")}
              </label>
            )}
            {c && (c.have >= c.total ? <span className="tag tag-ok">{t("sources.complete")}</span>
              : <span className="tag tag-warn">{t("sources.partial", { have: c.have, total: c.total })}</span>)}
            {g.kind === "stack" && containers.length > 0 && <span>{t("sources.containers_n", { n: containers.length })}</span>}
            {!single && <span>{t("sources.parts_n", { n: g.items.length })}</span>}
            {single && g.items[0]!.source.recursive && entryOf(g.items[0]!.source, entries) === "dir" && <span>{t("jobs.recursive")}</span>}
            {flags.map((f) => <span key={f} className="tag">{f}</span>)}
          </span>
          {editable && <Button variant="ghost" className="btn-small" onClick={() => removeIdx(idx)}>{t("sources.remove_group")}</Button>}
        </div>
        {expanded && (
          <div className="src-group-body">
            {editable && !single && <GroupOptions items={g.items} onPatchAll={(p) => patchIdx(idx, p)} />}
            {blocks.map((b, bi) => (
              <div key={bi} className="src-block">
                {b.title && <div className="src-block-title">{b.title}</div>}
                <ul className="src-items">
                  {b.items.map((it) => (
                    <ItemRow key={it.index} item={it} entries={entries} editable={!!editable}
                      onChange={(p) => patchIdx([it.index], p)} onRemove={single ? undefined : () => removeIdx([it.index])} />
                  ))}
                </ul>
              </div>
            ))}
            {editable && !single && <p className="muted small">{t("sources.remove_part_hint")}</p>}
          </div>
        )}
      </li>
    );
  };

  return (
    <div className="src-groups">
      {docker.length > 0 && (
        <section>
          <h4 className="src-section">{t("sources.section_docker")}</h4>
          <ul className="src-list">{docker.map(renderGroup)}</ul>
        </section>
      )}
      {manual.length > 0 && (
        <section>
          <h4 className="src-section">{t("sources.section_manual")}</h4>
          <ul className="src-list">{manual.map(renderGroup)}</ul>
        </section>
      )}
    </div>
  );
}
