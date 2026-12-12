import { useState } from "react";
import { useI18n, type Translate } from "../lib/i18n";
import type { Consistency, DockerContainer, DockerState, JobSource, StackRule } from "../lib/types";
import { Alert, Checkbox, Field } from "./ui";

type Scan = NonNullable<DockerState["scan"]> | null;

/** Converts any stored consistency (also the older single-stack modes) into rules. */
export function rulesOf(c: Consistency, scan?: Scan | null): StackRule[] {
  switch (c.mode) {
    case "stacks":
      return c.stacks ?? [];
    case "stop_compose":
      return c.project ? [{ project: c.project, mode: "stop_compose" }] : [];
    case "stop_containers": {
      // Assign the containers to their stacks if the scan knows them.
      const by = new Map<string, string[]>();
      for (const name of c.containers ?? []) {
        const p = scan?.containers.find((x) => x.name === name)?.project ?? "";
        by.set(p, [...(by.get(p) ?? []), name]);
      }
      return [...by].map(([project, containers]) => ({ project, mode: "stop_containers", containers }));
    }
  }
  return [];
}

export function hasHook(c: Consistency): boolean {
  return !!(c.pre_command?.trim() || c.post_command?.trim()) || c.mode === "hook";
}

/** Short text for overviews, e.g. "webapp: stop stack · queue: live". */
export function consistencySummary(c: Consistency, t: Translate): string {
  const parts = rulesOf(c).filter((r) => r.mode !== "live").map((r) =>
    `${r.project || t("docker.standalone")}: ${r.mode === "stop_compose" ? t("consistency.rule.stop_compose") : t("consistency.rule.stop_n", { n: r.containers?.length ?? 0 })}`);
  return parts.length ? parts.join(" · ") : t("consistency.live");
}

/**
 * Per-stack consistency editor: every Docker stack in the job's sources
 * gets its own behavior; commands before/after apply to the whole run.
 */
export function ConsistencyEditor({ value, onChange, sources, scan, hints, error, section = "all" }: {
  value: Consistency; onChange: (c: Consistency) => void; sources: JobSource[]; scan?: Scan;
  hints?: Record<string, string[]>; error?: string;
  /** "stacks": only the per-stack behavior, "hooks": only the commands. */
  section?: "all" | "stacks" | "hooks";
}) {
  const { t, tryT } = useI18n();
  const rules = rulesOf(value, scan);
  const [hook, setHook] = useState(hasHook(value));
  // Stacks and standalone containers the job actually backs up (plus any
  // that already have a rule, so nothing disappears silently).
  const projects = [...new Set([...sources.map((s) => s.origin?.project).filter((p): p is string => !!p),
    ...rules.map((r) => r.project).filter((p) => p)])].sort();
  const standaloneNames = [...new Set([...sources.map((s) => s.origin?.container).filter((c): c is string => !!c),
    ...(rules.find((r) => r.project === "")?.containers ?? [])])].sort();
  const containersOf = (project: string): DockerContainer[] => (scan?.containers ?? []).filter((c) => c.project === project);
  const isDb = (name: string) => !!hints?.[name]?.includes("database");

  const emit = (nextRules: StackRule[], hookPatch: Partial<Consistency> = {}) => {
    const base: Consistency = { mode: "stacks", stacks: nextRules.filter((r) => r.mode !== "live"),
      pre_command: value.pre_command, post_command: value.post_command, hook_timeout_sec: value.hook_timeout_sec, sensitive: value.sensitive, ...hookPatch };
    onChange(base);
  };
  const setRule = (project: string, r: StackRule | null) => {
    const next = rules.filter((x) => x.project !== project);
    if (r) next.push(r);
    emit(next);
  };
  const ruleFor = (project: string): StackRule => rules.find((r) => r.project === project) ?? { project, mode: "live" };

  const stackRow = (project: string) => {
    const r = ruleFor(project);
    const containers = containersOf(project);
    const dbLive = r.mode === "live" && containers.some((c) => isDb(c.name));
    return (
      <div key={project} className="rule">
        <div className="rule-head">
          <strong>{project}</strong>
          <span className="muted small">{containers.length ? containers.map((c) => c.service ?? c.name).join(", ") : t("consistency.not_scanned")}</span>
        </div>
        <div className="segmented" role="radiogroup" aria-label={t("consistency.for_stack", { name: project })}>
          {(["live", "stop_compose", "stop_containers"] as const).map((m) => (
            <label key={m} className={r.mode === m ? "on" : ""}>
              <input type="radio" name={"rule-" + project} checked={r.mode === m} onChange={() => setRule(project, m === "live" ? null
                : m === "stop_compose" ? { project, mode: m } : { project, mode: m, containers: containers.filter((c) => isDb(c.name)).map((c) => c.name) })} />
              {t(`consistency.rule.${m}`)}
            </label>
          ))}
        </div>
        {r.mode === "stop_containers" && (
          containers.length ? (
            <div className="docker-opts">
              {containers.map((c) => (
                <label key={c.name}>
                  <input type="checkbox" checked={!!r.containers?.includes(c.name)} onChange={(e) => {
                    const cur = new Set(r.containers ?? []);
                    if (e.target.checked) cur.add(c.name); else cur.delete(c.name);
                    setRule(project, { ...r, containers: [...cur].sort() });
                  }} />
                  {c.service ?? c.name}{isDb(c.name) && <span className="tag tag-database">{t("docker.hint.database")}</span>}
                </label>
              ))}
            </div>
          ) : <p className="field-hint">{t("consistency.scan_needed")}</p>
        )}
        {r.mode === "stop_containers" && !r.containers?.length && containers.length > 0 && <p className="field-error">{t("consistency.pick_container")}</p>}
        {dbLive && <p className="field-hint warn">{t("consistency.database_warning_short")}</p>}
      </div>
    );
  };

  const standaloneRule = ruleFor("");
  const showStacks = section !== "hooks";
  const showHooks = section !== "stacks";
  return (
    <div className="consistency">
      {showStacks && <p className="muted small">{t("consistency.intro")}</p>}
      {error && <p className="field-error">{tryT("fieldmsg." + error) ?? error}</p>}
      {showStacks && projects.length === 0 && standaloneNames.length === 0 && <p className="muted">{t("consistency.no_docker")}</p>}
      {showStacks && projects.map(stackRow)}
      {showStacks && standaloneNames.length > 0 && (
        <div className="rule">
          <div className="rule-head"><strong>{t("docker.standalone")}</strong></div>
          <div className="docker-opts">
            {standaloneNames.map((name) => (
              <label key={name}>
                <input type="checkbox" checked={!!standaloneRule.containers?.includes(name)} onChange={(e) => {
                  const cur = new Set(standaloneRule.containers ?? []);
                  if (e.target.checked) cur.add(name); else cur.delete(name);
                  setRule("", cur.size ? { project: "", mode: "stop_containers", containers: [...cur].sort() } : null);
                }} />
                {t("consistency.stop_named", { name })}
              </label>
            ))}
          </div>
        </div>
      )}
      {showHooks && <Checkbox label={t("consistency.hook_enable")} checked={hook} hint={t("consistency.hook_hint")} onChange={(on) => {
        setHook(on);
        emit(rules, on ? { hook_timeout_sec: value.hook_timeout_sec || 1800 } : { pre_command: "", post_command: "", sensitive: false });
      }} />}
      {showHooks && hook && (
        <div className="rule">
          <Field label={t("consistency.pre")} multiline rows={3} value={value.pre_command ?? ""}
            onChange={(e) => emit(rules, { pre_command: (e.target as unknown as HTMLTextAreaElement).value })} placeholder="docker exec db sh -c 'mariadb-dump --all-databases > /backup/db.sql'" />
          <Field label={t("consistency.post")} multiline rows={2} value={value.post_command ?? ""}
            onChange={(e) => emit(rules, { post_command: (e.target as unknown as HTMLTextAreaElement).value })} placeholder="rm -f /backup/db.sql" />
          <Field label={t("consistency.timeout")} type="number" min={1} value={Math.round((value.hook_timeout_sec ?? 1800) / 60)}
            onChange={(e) => emit(rules, { hook_timeout_sec: Number(e.target.value) * 60 })} />
          <Checkbox label={t("consistency.sensitive")} checked={!!value.sensitive} onChange={(v) => emit(rules, { sensitive: v })} hint={t("consistency.sensitive_hint")} />
          <Alert kind="info">{t("consistency.hook_security")}</Alert>
        </div>
      )}
    </div>
  );
}
