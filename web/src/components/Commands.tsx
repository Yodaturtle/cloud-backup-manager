import { useState } from "react";
import { useI18n } from "../lib/i18n";
import type { Artifact, JobSource } from "../lib/types";
import { Button, Checkbox, Field, Help, Select } from "./ui";

/** Targets a command can belong to: the whole job or a stack/container of it. */
export function commandScopes(sources: JobSource[], t: ReturnType<typeof useI18n>["t"]): { value: string; label: string }[] {
  const stacks = [...new Set(sources.map((s) => s.origin?.project).filter((p): p is string => !!p))].sort();
  const containers = [...new Set(sources.map((s) => s.origin?.container).filter((c): c is string => !!c))].sort();
  return [
    { value: "", label: t("commands.scope_job") },
    ...stacks.map((p) => ({ value: "stack:" + p, label: t("sources.kind.stack") + " " + p })),
    ...containers.map((c) => ({ value: "container:" + c, label: t("sources.kind.container") + " " + c })),
  ];
}

export function scopeLabel(scope: string | undefined, t: ReturnType<typeof useI18n>["t"]): string {
  if (!scope) return t("commands.scope_job");
  const [kind, name] = [scope.slice(0, scope.indexOf(":")), scope.slice(scope.indexOf(":") + 1)];
  return (kind === "stack" ? t("sources.kind.stack") : t("sources.kind.container")) + " " + name;
}

const empty = (scope = ""): Artifact => ({
  artifact_id: "", name: "", scope, command: "", output_path: "", cleanup_command: "", critical: true, timeout_sec: 1800, sensitive: false,
});

/**
 * Commands before and after the backup : a short list
 * with one form for adding or changing an entry, so the options page stays
 * easy to use. A command can prepare or freeze a service, write a dump
 * that is backed up as well, and clean up afterwards.
 */
export function CommandsEditor({ commands, onChange, sources, fields }: {
  commands: Artifact[]; onChange: (a: Artifact[]) => void; sources: JobSource[]; fields: Record<string, string>;
}) {
  const { t, tryT } = useI18n();
  const [edit, setEdit] = useState<{ index: number; draft: Artifact; withOutput: boolean } | null>(null);
  const scopes = commandScopes(sources, t);
  const start = (index: number) => {
    const draft = index < 0 ? empty() : { ...commands[index]! };
    setEdit({ index, draft, withOutput: !!draft.output_path });
  };
  const apply = () => {
    if (!edit) return;
    const d = { ...edit.draft, output_path: edit.withOutput ? edit.draft.output_path.trim() : "" };
    if (!d.name.trim()) d.name = scopeLabel(d.scope, t);
    onChange(edit.index < 0 ? [...commands, d] : commands.map((c, i) => (i === edit.index ? d : c)));
    setEdit(null);
  };
  const set = (patch: Partial<Artifact>) => edit && setEdit({ ...edit, draft: { ...edit.draft, ...patch } });

  return (
    <div className="commands">
      {commands.length === 0 && !edit && <p className="muted small">{t("commands.none")}</p>}
      {commands.length > 0 && (
        <ul className="command-list">
          {commands.map((c, i) => (
            <li key={c.artifact_id || i} className={fields[`artifacts.${i}`] ? "has-error" : ""}>
              <div className="command-head">
                <span className="tag tag-accent">{scopeLabel(c.scope, t)}</span>
                <strong>{c.name}</strong>
                <span className="command-actions">
                  <Button variant="ghost" className="btn-small" onClick={() => start(i)}>{t("common.edit")}</Button>
                  <Button variant="ghost" className="btn-small" onClick={() => onChange(commands.filter((_, j) => j !== i))}>{t("sources.remove_group")}</Button>
                </span>
              </div>
              <dl className="command-facts">
                <div><dt>{t("commands.before_short")}</dt><dd><code>{c.command}</code></dd></div>
                {c.cleanup_command && <div><dt>{t("commands.after_short")}</dt><dd><code>{c.cleanup_command}</code></dd></div>}
                {c.output_path && <div><dt>{t("commands.output_short")}</dt><dd><code>{c.output_path}</code></dd></div>}
              </dl>
              {fields[`artifacts.${i}`] && <p className="field-error">{tryT("fieldmsg." + fields[`artifacts.${i}`]) ?? fields[`artifacts.${i}`]}</p>}
            </li>
          ))}
        </ul>
      )}
      {edit ? (
        <div className="command-form panel-inset">
          <div className="command-form-grid">
            <Field label={t("commands.name")} value={edit.draft.name} onChange={(e) => set({ name: e.target.value })} placeholder={t("commands.name_placeholder")} />
            <Select label={t("commands.scope")} value={edit.draft.scope ?? ""} onChange={(v) => set({ scope: v })} options={scopes} hint={t("commands.scope_hint")} />
          </div>
          <Field label={t("commands.before")} multiline rows={2} value={edit.draft.command} spellCheck={false}
            onChange={(e) => set({ command: (e.target as unknown as HTMLTextAreaElement).value })} placeholder={t("commands.before_placeholder")} />
          <Field label={t("commands.after")} multiline rows={2} value={edit.draft.cleanup_command ?? ""} spellCheck={false}
            onChange={(e) => set({ cleanup_command: (e.target as unknown as HTMLTextAreaElement).value })} hint={t("commands.after_hint")} />
          <Checkbox label={t("commands.with_output")} checked={edit.withOutput} onChange={(v) => setEdit({ ...edit, withOutput: v })} hint={t("commands.with_output_hint")} />
          {edit.withOutput && <Field label={t("commands.output")} value={edit.draft.output_path} spellCheck={false} placeholder="/var/backups/app/db.sql"
            onChange={(e) => set({ output_path: e.target.value })} />}
          <details className="details">
            <summary>{t("commands.advanced")}</summary>
            <Field label={t("commands.timeout")} type="number" min={1} value={Math.round(edit.draft.timeout_sec / 60)} onChange={(e) => set({ timeout_sec: Math.max(1, Number(e.target.value)) * 60 })} />
            <Checkbox label={t("commands.critical")} checked={edit.draft.critical} onChange={(v) => set({ critical: v })} hint={t("commands.critical_hint")} />
            <Checkbox label={t("commands.sensitive")} checked={!!edit.draft.sensitive} onChange={(v) => set({ sensitive: v })} hint={t("consistency.sensitive_hint")} />
          </details>
          <div className="form-actions form-actions-left">
            <Button variant="primary" onClick={apply} disabled={!edit.draft.command.trim() || (edit.withOutput && !edit.draft.output_path.trim())}>{t("commands.apply")}</Button>
            <Button onClick={() => setEdit(null)}>{t("common.cancel")}</Button>
          </div>
        </div>
      ) : (
        <Button onClick={() => start(-1)}>{t("commands.add")}</Button>
      )}
    </div>
  );
}

/** Read-only list for the job page. */
export function CommandsList({ commands }: { commands: Artifact[] }) {
  const { t } = useI18n();
  return (
    <ul className="command-list">
      {commands.map((c, i) => (
        <li key={c.artifact_id || i}>
          <div className="command-head"><span className="tag tag-accent">{scopeLabel(c.scope, t)}</span><strong>{c.name}</strong></div>
          <dl className="command-facts">
            <div><dt>{t("commands.before_short")}</dt><dd><code>{c.command}</code></dd></div>
            {c.cleanup_command && <div><dt>{t("commands.after_short")}</dt><dd><code>{c.cleanup_command}</code></dd></div>}
            {c.output_path && <div><dt>{t("commands.output_short")}</dt><dd><code>{c.output_path}</code></dd></div>}
          </dl>
        </li>
      ))}
    </ul>
  );
}

export function CommandsHelp() {
  const { t } = useI18n();
  return <Help text={t("commands.help")} />;
}
