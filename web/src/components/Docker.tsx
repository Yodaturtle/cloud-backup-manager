import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { ComposeInfo, DockerContainer, DockerState, FollowStack, JobSource, Server, SourceOrigin } from "../lib/types";
import { Alert, Button, Skeleton } from "./ui";

/** Paths that are never useful as sources (sockets, virtual file systems). */
export function unusablePath(p: string): boolean {
  return !p.startsWith("/") || /^\/(proc|sys|dev|run|var\/run)(\/|$)/.test(p) || p.startsWith("/var/lib/cloud-backup-manager");
}

const src = (path: string, dir: boolean, origin: SourceOrigin, sensitive = false): JobSource => ({
  path, recursive: dir, critical: true, follow_symlinks: false, one_filesystem: false, missing_policy: "fail", excludes: [],
  origin, sensitive,
});

/** A scan younger than this is not repeated automatically. */
const AUTO_SCAN_AGE_MS = 60_000;

/**
 * Loads the cached Docker scan of a server and offers a rescan. With
 * autoScan (privileged session active) a new scan starts on its own once
 * per server, unless the cached one is only a few seconds old: views that
 * pick sources always show the current state.
 */
export function useDocker(server: Server | undefined, autoScan = false) {
  const { t, tryT } = useI18n();
  const [state, setState] = useState<DockerState | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const autoDone = useRef("");
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  useEffect(() => {
    if (!server) return;
    api.get<DockerState>(`/api/v1/servers/${server.id}/docker`).then(setState).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [server?.id, t, tryT]);
  const rescan = useCallback(async () => {
    if (!server) return;
    setBusy(true);
    setError("");
    try {
      const next = await api.post<DockerState>(`/api/v1/servers/${server.id}/docker/scan`, {});
      if (alive.current) setState(next);
    } catch (e) {
      if (alive.current) setError(errorMessage(e, t, tryT));
    } finally {
      if (alive.current) setBusy(false);
    }
  }, [server, t, tryT]);
  useEffect(() => {
    if (!server || !autoScan || !state || autoDone.current === server.id) return;
    autoDone.current = server.id;
    const age = state.scanned_at ? Date.now() - Date.parse(state.scanned_at) : Infinity;
    if (!state.scan || !(age < AUTO_SCAN_AGE_MS)) void rescan();
  }, [server, autoScan, state, rescan]);
  return { state, busy, error, rescan };
}

export type DockerData = ReturnType<typeof useDocker>;

function Hints({ name, hints }: { name: string; hints?: Record<string, string[]> }) {
  const { t } = useI18n();
  return <>{(hints?.[name] ?? []).map((h) => <span key={h} className={"tag tag-" + h}>{t(`docker.hint.${h as "cache"}`)}</span>)}</>;
}

function StateTag({ c }: { c: DockerContainer }) {
  const { tryT } = useI18n();
  return <span className={"muted small" + (c.state === "running" ? "" : " state-stopped")}>{tryT("docker.state." + c.state) ?? c.state}</span>;
}

function ScanHeader({ state, busy, canScan, onScan }: { state: DockerState | null; busy: boolean; canScan: boolean; onScan: () => void }) {
  const { t, lang } = useI18n();
  return (
    <div className="docker-head">
      <span className="muted small">
        {busy ? <span className="docker-scanning" role="status"><span className="spinner" aria-hidden="true" />{t("docker.scanning")}</span>
          : state?.scan ? t("docker.scanned", { at: formatDateTime(state.scanned_at, lang), version: state.scan.version || "–" }) : t("docker.never")}
        {!busy && state?.stale && <span className="tag">{t("docker.stale")}</span>}
      </span>
      {canScan && <Button className="btn-small" busy={busy} onClick={onScan}>{state?.scan ? t("docker.rescan") : t("docker.scan")}</Button>}
    </div>
  );
}

type Tri = "all" | "some" | "none";

/** Tri-state checkbox (checked, partly, unchecked). */
function TriCheck({ state, onChange, label, disabled }: { state: Tri; onChange: () => void; label: string; disabled?: boolean }) {
  return (
    <input type="checkbox" aria-label={label} checked={state === "all"} disabled={disabled} onChange={onChange}
      aria-checked={state === "some" ? "mixed" : state === "all"} ref={(el) => { if (el) el.indeterminate = state === "some"; }} />
  );
}

/** A node of the Docker tree: its leaves are concrete filesystem sources. */
interface TreeNode {
  key: string;
  label: ReactNode;
  meta?: ReactNode;
  leaves: JobSource[];
  /** Leaves that whole-object selection leaves out (cache containers). */
  optional?: boolean;
  children?: TreeNode[];
  leaf?: JobSource;
}

const projectOrigin = (project: string, role: SourceOrigin["role"]): SourceOrigin => ({ kind: "docker", role, project });

/** Builds the sources of one container: volumes, bind mounts and the
 * Dockerfile of a build (never the build context: it holds sources and
 * build output, the image is rebuilt from the Dockerfile). */
function containerLeaves(scan: Scan, c: DockerContainer) {
  const volumeInfo = new Map(scan.volumes.map((v) => [v.name, v]));
  const base: SourceOrigin = c.project ? { kind: "docker", role: "volume", project: c.project, service: c.service } : { kind: "docker", role: "volume", container: c.name };
  const volumes: JobSource[] = [];
  const binds: JobSource[] = [];
  const build: JobSource[] = [];
  for (const m of c.mounts) {
    if (m.type === "volume") {
      const v = volumeInfo.get(m.name ?? "");
      if (v && v.driver !== "local") continue;
      const path = v?.mountpoint ?? m.source;
      if (!unusablePath(path)) volumes.push(src(path, true, { ...base, role: "volume", volume: m.name, target: m.destination }));
    }
    if (m.type === "bind" && !unusablePath(m.source)) binds.push(src(m.source, true, { ...base, role: "bind", target: m.destination }));
  }
  if (c.project) {
    scan.projects.find((p) => p.project === c.project)?.build_contexts.filter((b) => b.service === c.service)
      .forEach((b) => { if (b.dockerfile && !unusablePath(b.dockerfile)) build.push(src(b.dockerfile, false, { ...base, role: "dockerfile" })); });
  }
  return { volumes, binds, build };
}

type Scan = NonNullable<DockerState["scan"]>;

/** Paths of a complete stack (without cache containers), for completeness checks. */
export function expectedStackParts(scan: Scan | null | undefined, hints?: Record<string, string[]>): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  if (!scan?.available) return out;
  for (const info of scan.projects) {
    const build = buildProfilePaths(info);
    const paths = stackFileLeaves(info).filter((s) => !build.has(s.path)).map((s) => s.path);
    for (const c of scan.containers.filter((x) => x.project === info.project)) {
      if (hints?.[c.name]?.includes("cache")) continue;
      const l = containerLeaves(scan, c);
      paths.push(...[...l.volumes, ...l.binds, ...l.build].map((s) => s.path));
    }
    out[info.project] = [...new Set(paths)];
  }
  return out;
}

/** Whether p is backed up by the sources (exactly or inside a recursive one). */
function coveredPath(sources: JobSource[], p: string): boolean {
  return sources.some((s) => s.path === p || (s.recursive && (s.path === "/" || p.startsWith(s.path + "/"))));
}

/**
 * Ends following for stacks the user took a part away from: the stack is a
 * hand-picked selection again. Parts the stack gained since the job was
 * saved do not matter – they are backed up automatically. A stack without
 * any part in the job does not follow either.
 */
export function pruneFollow(follow: FollowStack[], prev: JobSource[], next: JobSource[], expected: Record<string, string[]>): FollowStack[] {
  const kept = new Set(next.map((s) => s.path));
  const removed = prev.filter((s) => !kept.has(s.path));
  return follow.filter((f) => next.some((s) => s.origin?.project === f.project)
    && !removed.some((s) => s.origin?.project === f.project || (expected[f.project] ?? []).includes(s.path)));
}

/** Saved build contexts (before 0.18.0) that can be replaced by their Dockerfile. */
export function legacyBuildContexts(sources: JobSource[], scan: Scan | null | undefined): { source: JobSource; dockerfile?: string }[] {
  return sources.filter((s) => s.origin?.role === "build").map((s) => ({
    source: s,
    dockerfile: scan?.projects.find((p) => p.project === s.origin?.project)?.build_contexts
      .find((b) => b.context === s.path && (!s.origin?.service || b.service === s.origin.service))?.dockerfile,
  }));
}

/** Replaces saved build contexts by their Dockerfile (or drops them when the scan knows none). */
export function replaceBuildContexts(sources: JobSource[], scan: Scan | null | undefined): JobSource[] {
  const repl = new Map(legacyBuildContexts(sources, scan).map((x) => [x.source.path, x.dockerfile]));
  const out: JobSource[] = [];
  for (const s of sources) {
    if (!repl.has(s.path) || s.origin?.role !== "build") { out.push(s); continue; }
    const f = repl.get(s.path);
    if (f && !sources.some((x) => x.path === f) && !out.some((x) => x.path === f)) out.push(src(f, false, { ...s.origin!, role: "dockerfile" }));
  }
  return out;
}

/** Build folders of the server layout: like build contexts not part of a
 * complete stack (sources and build output), selectable on their own. */
function buildProfilePaths(info: ComposeInfo): Set<string> {
  return new Set(info.profile_paths.filter((x) => x.role === "build").map((x) => x.path));
}

function stackFileLeaves(info: ComposeInfo): JobSource[] {
  const o = (r: SourceOrigin["role"]) => projectOrigin(info.project, r);
  return [
    ...info.config_files.map((f) => src(f, false, o("compose_file"))),
    ...info.env_files.map((f) => src(f, false, o("env_file"), true)),
    ...info.secrets.map((f) => src(f, false, o("secret"), true)),
    ...info.configs.map((f) => src(f, false, o("config"))),
    ...info.profile_paths.map((x) => src(x.path, true, o("profile"), x.role === "secrets")),
  ].filter((s) => !unusablePath(s.path));
}

/**
 * Docker selection as a checkbox tree that is bound directly to the job's
 * sources: stack → parts and containers → volumes and
 * bind mounts. Checking a node adds its paths at once, unchecking removes
 * them; a partly selected node shows the mixed state, also after reopening
 * the editor. Caches (e.g. Redis) are left out of whole-stack selections.
 * A stack selected as a whole follows its changes: parts added later
 * (volumes, bind mounts, compose files, Dockerfiles) are backed up
 * automatically; removing a part ends that.
 */
export function DockerTree({ server, canScan, sources, follow = [], onChange, docker }: {
  server: Server; canScan: boolean; sources: JobSource[]; follow?: FollowStack[];
  /** follow is passed when the followed stacks change with the selection. */
  onChange: (next: JobSource[], follow?: FollowStack[]) => void;
  /** Scan state shared with the page (selected sources, completeness). */
  docker?: DockerData;
}) {
  const { t } = useI18n();
  const own = useDocker(docker ? undefined : server, canScan);
  const { state, busy, error, rescan } = docker ?? own;
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState("");
  const scan = state?.scan;

  const present = useMemo(() => new Set(sources.map((s) => s.path)), [sources]);
  // A path is also "in the job" when a recursive source above contains it.
  const coveredBy = useCallback((p: string) => sources.find((s) => s.path !== p && s.recursive && (s.path === "/" || p.startsWith(s.path + "/")))?.path, [sources]);

  if (!state) return <Skeleton rows={2} />;
  // No selection on an outdated tree while the current one is being read.
  if (busy) {
    return (
      <div className="docker">
        <ScanHeader state={state} busy={busy} canScan={canScan} onScan={rescan} />
        <Skeleton rows={4} />
      </div>
    );
  }
  if (!scan || !scan.available) {
    return (
      <div className="docker">
        <ScanHeader state={state} busy={busy} canScan={canScan} onScan={rescan} />
        {error && <Alert kind="error">{error}</Alert>}
        {!scan ? <p className="muted">{t("docker.scan_first")}</p> : <Alert kind="info">{t("docker.unavailable")}</Alert>}
      </div>
    );
  }
  const isCache = (c: DockerContainer) => !!state.hints?.[c.name]?.includes("cache");
  const expected = expectedStackParts(scan, state.hints);
  const q = filter.trim().toLowerCase();
  const matches = (...names: (string | undefined)[]) => !q || names.some((n) => n?.toLowerCase().includes(q));

  const leafNode = (s: JobSource, label: ReactNode, meta?: ReactNode): TreeNode => ({ key: "leaf:" + s.path, label, meta, leaves: [s], leaf: s });
  const containerNode = (c: DockerContainer): TreeNode => {
    const l = containerLeaves(scan, c);
    const children: TreeNode[] = [];
    if (l.volumes.length) children.push({ key: `vols:${c.name}`, label: t("docker.node_volumes", { n: l.volumes.length }), leaves: l.volumes,
      children: l.volumes.map((s) => leafNode(s, <><strong>{s.origin?.volume?.slice(0, 40)}</strong></>, <>→ <code>{s.origin?.target}</code></>)) });
    if (l.binds.length) children.push({ key: `binds:${c.name}`, label: t("docker.node_binds", { n: l.binds.length }), leaves: l.binds,
      children: l.binds.map((s) => leafNode(s, <code>{s.path}</code>, <>→ <code>{s.origin?.target}</code></>)) });
    if (l.build.length) children.push(...l.build.map((s) => leafNode(s, t("sources.part.dockerfile"), <code>{s.path}</code>)));
    return {
      key: `ctr:${c.name}`, optional: isCache(c),
      label: <><span className="src-icon src-icon-container" aria-hidden="true" /><strong>{c.service ?? c.name}</strong></>,
      meta: <><span className="muted small">{c.image}</span><StateTag c={c} /><Hints name={c.name} hints={state.hints} />
        {children.length === 0 && <span className="muted small">{t("docker.no_data")}</span>}</>,
      leaves: [...l.volumes, ...l.binds, ...l.build], children,
    };
  };
  const stackNode = (info: ComposeInfo): TreeNode => {
    const files = stackFileLeaves(info);
    const fileNodes: TreeNode[] = [];
    const group = (roles: SourceOrigin["role"][], key: string, label: string) => {
      const ls = files.filter((s) => roles.includes(s.origin!.role));
      if (ls.length) fileNodes.push({ key: `${key}:${info.project}`, label, leaves: ls,
        children: ls.map((s) => leafNode(s, <code>{s.path}</code>, <>{t(`sources.part.${s.origin!.role}`)}{s.sensitive && <span className="tag tag-sensitive">{t("docker.sensitive")}</span>}</>)) });
    };
    group(["compose_file", "env_file"], "files", t("docker.node_compose_files", { n: files.filter((s) => ["compose_file", "env_file"].includes(s.origin!.role)).length }));
    group(["secret", "config"], "secrets", t("docker.node_secrets", { n: files.filter((s) => ["secret", "config"].includes(s.origin!.role)).length }));
    const buildDirs = buildProfilePaths(info);
    const profile = files.filter((s) => s.origin!.role === "profile");
    const kept = profile.filter((s) => !buildDirs.has(s.path));
    if (kept.length) fileNodes.push({ key: `profile:${info.project}`, label: t("docker.node_profile"), leaves: kept,
      children: kept.map((s) => leafNode(s, <code>{s.path}</code>, <>{t("sources.part.profile")}{s.sensitive && <span className="tag tag-sensitive">{t("docker.sensitive")}</span>}</>)) });
    // Build folders stay out of a whole-stack selection (optional node).
    profile.filter((s) => buildDirs.has(s.path)).forEach((s) => fileNodes.push({ ...leafNode(s, <code>{s.path}</code>, <>{t("docker.build_dir")}</>), optional: true }));
    const containers = scan.containers.filter((c) => c.project === info.project && matches(info.project, c.name, c.service, c.image)).map(containerNode);
    const all = [...fileNodes, ...containers];
    return {
      key: `stack:${info.project}`,
      label: <><span className="src-icon src-icon-stack" aria-hidden="true" />{t("sources.kind.stack")} <strong>{info.project}</strong></>,
      meta: <span className="muted small">{t("docker.stack_meta", { services: scan.containers.filter((c) => c.project === info.project).length,
        volumes: new Set(scan.containers.filter((c) => c.project === info.project).flatMap((c) => c.mounts.filter((m) => m.type === "volume").map((m) => m.name))).size })}
        {info.error && <span className="tag tag-warn">{t("docker.compose_error")}</span>}</span>,
      leaves: all.flatMap((n) => (n.optional ? [] : n.leaves)), children: all,
    };
  };

  // Node state from the job's sources.
  // Parts of followed stacks are backed up even when they are not saved
  // sources (added to the stack after the job was saved).
  const autoPaths = new Set(follow.flatMap((f) => expected[f.project] ?? []));
  const inJob = (s: JobSource) => present.has(s.path) || !!coveredBy(s.path) || autoPaths.has(s.path);
  const nodeState = (n: TreeNode): Tri => {
    const all = n.children ? collectAll(n) : n.leaves;
    const have = all.filter(inJob).length;
    const need = n.leaves.length ? n.leaves : all;
    if (have === 0) return "none";
    return need.every(inJob) ? "all" : "some";
  };
  const collectAll = (n: TreeNode): JobSource[] => (n.children ? n.children.flatMap(collectAll) : n.leaves);
  const followed = new Set(follow.map((f) => f.project));
  const withFollow = (projects: string[]) => [...follow, ...projects.filter((p) => !followed.has(p)).map((project) => ({ project, skip_caches: true }))];
  const toggleNode = (n: TreeNode) => {
    const st = nodeState(n);
    const project = n.key.startsWith("stack:") ? n.key.slice(6) : "";
    if (st === "all") {
      const all = collectAll(n);
      const remove = new Set(all.map((s) => s.path));
      // Taking a part away ends following, also for parts that are only
      // backed up automatically.
      const ended = new Set([project, ...all.map((s) => s.origin?.project ?? "")].filter((p) => followed.has(p)));
      onChange(sources.filter((s) => !remove.has(s.path)), ended.size ? follow.filter((f) => !ended.has(f.project)) : undefined);
    } else {
      // A path can belong to several containers (shared bind mounts): add it once.
      const add = (n.leaves.length ? n.leaves : collectAll(n)).filter((s) => !inJob(s));
      onChange([...sources, ...add.filter((s, i) => add.findIndex((x) => x.path === s.path) === i)], project ? withFollow([project]) : undefined);
    }
  };
  const setFollow = (project: string, on: boolean) =>
    onChange(sources, on ? withFollow([project]) : follow.filter((f) => f.project !== project));
  const toggleOpen = (key: string) => setOpen((o) => { const x = new Set(o); if (x.has(key)) x.delete(key); else x.add(key); return x; });

  const renderNode = (n: TreeNode, depth: number): ReactNode => {
    const st = nodeState(n);
    const cov = n.leaf ? coveredBy(n.leaf.path) : undefined;
    const expandable = !!n.children?.length;
    const expanded = expandable && (open.has(n.key) || !!q);
    const label = typeof n.label === "string" ? n.label : n.key;
    return (
      <li key={n.key} className={"tree-node depth-" + depth + (st !== "none" ? " is-selected" : "")}>
        <div className="tree-row">
          {expandable ? (
            <button type="button" className="tree-toggle" aria-expanded={expanded} aria-label={t(expanded ? "docker.collapse" : "docker.expand")} onClick={() => toggleOpen(n.key)}>
              <span className="chevron" aria-hidden="true" />
            </button>
          ) : <span className="tree-toggle-spacer" />}
          <label className="tree-label">
            <TriCheck state={cov ? "all" : st} disabled={!!cov} onChange={() => toggleNode(n)}
              label={n.key.startsWith("stack:") ? t("docker.select_stack", { name: n.key.slice(6) }) : n.key.startsWith("ctr:") ? t("docker.select_container", { name: n.key.slice(4) }) : label} />
            <span className="tree-text">{n.label}</span>
          </label>
          <span className="tree-meta">{n.meta}
            {n.key.startsWith("stack:") && st === "all" && (
              <label className="tree-follow" title={t("docker.follow_hint")}>
                <input type="checkbox" checked={followed.has(n.key.slice(6))} onChange={(e) => setFollow(n.key.slice(6), e.target.checked)} />
                {t("docker.follow")}
              </label>
            )}
            {cov && <span className="tag" title={t("browser.covered", { path: cov })}>{t("browser.included")}</span>}
            {n.optional && n.key.startsWith("ctr:") && st === "none" && <span className="muted small">{t("docker.cache_hint_short")}</span>}</span>
        </div>
        {expanded && <ul className="tree">{n.children!.map((c) => renderNode(c, depth + 1))}</ul>}
      </li>
    );
  };

  const stacks = scan.projects.filter((p) => matches(p.project) || scan.containers.some((c) => c.project === p.project && matches(c.name, c.service, c.image))).map(stackNode);
  const standalone = scan.containers.filter((c) => !c.project && matches(c.name, c.image)).map(containerNode);
  const unattached = scan.volumes.filter((v) => v.used_by.length === 0 && v.driver === "local" && !unusablePath(v.mountpoint) && matches(v.name))
    .map((v) => leafNode(src(v.mountpoint, true, { kind: "docker", role: "volume", volume: v.name }), <><span className="src-icon src-icon-volume" aria-hidden="true" /><strong>{v.anonymous ? v.name.slice(0, 12) + "…" : v.name}</strong></>, <code className="small">{v.mountpoint}</code>));
  const roots: TreeNode[] = [...stacks];
  if (standalone.length) roots.push({ key: "standalone", label: <strong>{t("docker.standalone")}</strong>, leaves: standalone.flatMap((n) => (n.optional ? [] : n.leaves)), children: standalone });
  if (unattached.length) roots.push({ key: "unattached", label: <strong>{t("docker.unattached")}</strong>, leaves: [], children: unattached });
  const everything = roots.filter((r) => r.key !== "unattached");
  const anySelected = roots.some((r) => nodeState(r) !== "none");
  // Complete stacks of jobs saved before 0.18.0 do not follow yet.
  const unfollowed = scan.projects.map((p) => p.project)
    .filter((p) => !followed.has(p) && (expected[p]?.length ?? 0) > 0 && expected[p]!.every((x) => coveredPath(sources, x)));

  return (
    <div className="docker">
      <ScanHeader state={state} busy={busy} canScan={canScan} onScan={rescan} />
      {error && <Alert kind="error">{error}</Alert>}
      <p className="muted small">{t("docker.tree_hint")}</p>
      {unfollowed.length > 0 && (
        <Alert kind="info" title={t("docker.unfollowed_title")}>
          {t("docker.unfollowed", { stacks: unfollowed.join(", ") })}{" "}
          <Button className="btn-small" onClick={() => onChange(sources, withFollow(unfollowed))}>{t("docker.follow_all")}</Button>
        </Alert>
      )}
      <div className="picker-toolbar">
        <input type="search" className="search" placeholder={t("docker.filter")} aria-label={t("docker.filter")} value={filter} onChange={(e) => setFilter(e.target.value)} />
        <Button className="btn-small" onClick={() => {
          const add = everything.flatMap((r) => r.leaves).filter((s) => !inJob(s));
          onChange([...sources, ...add.filter((s, i) => add.findIndex((x) => x.path === s.path) === i)],
            withFollow(stacks.map((n) => n.key.slice(6))));
        }}>{t("docker.select_all")}</Button>
        <Button className="btn-small" variant="ghost" disabled={!anySelected} onClick={() => {
          const remove = new Set(roots.flatMap(collectAll).map((s) => s.path));
          onChange(sources.filter((s) => !remove.has(s.path)), []);
        }}>{t("docker.select_none")}</Button>
        <Button className="btn-small" variant="ghost" onClick={() => setOpen(open.size ? new Set() : new Set(roots.map((r) => r.key)))}>
          {open.size ? t("docker.collapse_all") : t("docker.expand_all")}</Button>
      </div>
      {roots.length === 0 ? <p className="muted">{q ? t("docker.no_match") : t("docker.nothing")}</p>
        : <ul className="tree tree-root">{roots.map((r) => renderNode(r, 0))}</ul>}
    </div>
  );
}

/** Read-only Docker view on the server page: one card per stack with its
 * containers; files and data paths are listed when expanded. */
export function DockerOverview({ server, canScan }: { server: Server; canScan: boolean }) {
  const { t, tryT } = useI18n();
  const { state, busy, error, rescan } = useDocker(server, canScan);
  const [file, setFile] = useState("");
  const [analysis, setAnalysis] = useState<ComposeInfo | null>(null);
  const [aError, setAError] = useState("");
  if (!state) return <Skeleton rows={2} />;
  const scan = state.scan;
  const analyze = async () => {
    setAError("");
    try {
      setAnalysis(await api.post<ComposeInfo>(`/api/v1/servers/${server.id}/docker/compose-analyze`, { file }));
    } catch (e) {
      setAError(errorMessage(e, t, tryT));
    }
  };
  const fileList = (label: string, list: string[]) => list.length > 0 && (
    <div className="dk-files"><span className="dk-files-label">{label}</span><ul className="plain">{list.map((f) => <li key={f}><code>{f}</code></li>)}</ul></div>
  );
  const containerCard = (c: DockerContainer) => {
    const vols = c.mounts.filter((m) => m.type === "volume");
    const binds = c.mounts.filter((m) => m.type === "bind");
    return (
      <div key={c.id} className="dk-container">
        <div className="dk-container-head">
          <span className={"dk-state " + (c.state === "running" ? "dk-running" : "dk-stopped")} aria-hidden="true" />
          <strong>{c.service ?? c.name}</strong>
          <StateTag c={c} />
          <Hints name={c.name} hints={state.hints} />
        </div>
        <div className="muted small dk-image">{c.image}</div>
        <div className="small dk-counts">{t("docker.data_summary", { volumes: vols.length, binds: binds.length })}</div>
        {c.mounts.length > 0 && (
          <details className="details dk-details">
            <summary>{t("docker.show_data")}</summary>
            <ul className="plain small dk-mounts">
              {c.mounts.map((m, i) => (
                <li key={i}><span className="ptype">{tryT("sources.part." + m.type) ?? m.type}</span>
                  <code>{m.type === "volume" ? m.name : m.source}</code><span className="muted"> → {m.destination}</span></li>
              ))}
            </ul>
          </details>
        )}
      </div>
    );
  };
  return (
    <div className="docker">
      <ScanHeader state={state} busy={busy} canScan={canScan} onScan={rescan} />
      {error && <Alert kind="error">{error}</Alert>}
      {busy ? <Skeleton rows={4} /> : !scan ? <p className="muted">{t("docker.never_hint")}</p> : !scan.available ? <Alert kind="info">{t("docker.unavailable")}</Alert> : (
        <>
          {scan.warnings.map((w, i) => <Alert key={i} kind="warning">{w}</Alert>)}
          {scan.projects.map((p) => {
            const cs = scan.containers.filter((c) => c.project === p.project);
            const running = cs.filter((c) => c.state === "running").length;
            const files = p.config_files.length + p.env_files.length + p.secrets.length + p.configs.length + p.build_contexts.length;
            return (
              <section key={p.project} className="dk-stack">
                <header className="dk-stack-head">
                  <span className="src-icon src-icon-stack" aria-hidden="true" />
                  <h4>{t("sources.kind.stack")} <strong>{p.project}</strong></h4>
                  <span className="muted small">{t("docker.running_of", { running, total: cs.length })}</span>
                  {p.error && <span className="tag tag-warn">{t("docker.compose_error")}</span>}
                </header>
                <div className="dk-grid">{cs.map(containerCard)}</div>
                {files > 0 && (
                  <details className="details dk-details">
                    <summary>{t("docker.stack_files_n", { n: files })}</summary>
                    {fileList(t("docker.config_files"), p.config_files)}
                    {fileList(t("docker.env_files"), p.env_files)}
                    {fileList(t("docker.secrets"), p.secrets)}
                    {fileList(t("docker.configs"), p.configs)}
                    {fileList(t("docker.build_contexts"), p.build_contexts.map((b) => `${b.dockerfile ?? b.context} (${b.service})`))}
                  </details>
                )}
              </section>
            );
          })}
          {scan.containers.some((c) => !c.project) && (
            <section className="dk-stack">
              <header className="dk-stack-head"><h4>{t("docker.standalone")}</h4></header>
              <div className="dk-grid">{scan.containers.filter((c) => !c.project).map(containerCard)}</div>
            </section>
          )}
          {scan.volumes.some((v) => v.used_by.length === 0) && (
            <details className="details dk-stack dk-volumes">
              <summary>{t("docker.unused_volumes_n", { n: scan.volumes.filter((v) => v.used_by.length === 0).length })}</summary>
              <ul className="plain small">{scan.volumes.filter((v) => v.used_by.length === 0).map((v) => (
                <li key={v.name}><code>{v.anonymous ? v.name.slice(0, 12) + "…" : v.name}</code> <span className="muted">{v.mountpoint}</span>
                  {v.driver !== "local" && <span className="tag">{t("docker.driver", { driver: v.driver })}</span>}</li>
              ))}</ul>
            </details>
          )}
        </>
      )}
      {canScan && (
        <details className="details dk-analyze">
          <summary>{t("docker.analyze")}</summary>
          <form className="browser-path" onSubmit={(e) => { e.preventDefault(); void analyze(); }}>
            <input aria-label={t("docker.analyze_file")} placeholder="/opt/app/compose.yml" value={file} onChange={(e) => setFile(e.target.value)} />
            <Button type="submit" className="btn-small" disabled={!file}>{t("docker.analyze_button")}</Button>
          </form>
          {aError && <Alert kind="error">{aError}</Alert>}
          {analysis && (
            <>
              {analysis.error && <Alert kind="warning">{t("docker.compose_error")}</Alert>}
              {fileList(t("docker.config_files"), analysis.config_files)}
              {fileList(t("docker.env_files"), analysis.env_files)}
              {fileList(t("docker.secrets"), analysis.secrets)}
              {fileList(t("docker.configs"), analysis.configs)}
              {fileList(t("docker.build_contexts"), analysis.build_contexts.map((b) => `${b.dockerfile ?? b.context} (${b.service})`))}
            </>
          )}
        </details>
      )}
    </div>
  );
}
