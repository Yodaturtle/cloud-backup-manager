import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { DockerTree, expectedStackParts, legacyBuildContexts, pruneFollow, replaceBuildContexts, useDocker } from "../components/Docker";
import { FileBrowser } from "../components/FileBrowser";
import { PrivilegedForm } from "../components/ServerParts";
import { SourceGroups } from "../components/Sources";
import { useToast } from "../components/Toast";
import { Alert, Button, Checkbox, Facts, Field, FormToolbar, PageHeader, Select, Skeleton, Term } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage, fieldErrors } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { Artifact, Consistency, FollowStack, Job, JobSchedule, JobSource, JobWarning, PreviewScanResult, Server, Settings } from "../lib/types";
import { CommandsEditor, CommandsList } from "../components/Commands";
import { TabBar } from "../components/Overflow";
import { ConsistencyEditor, consistencySummary, hasHook, rulesOf } from "../components/Consistency";

const steps = ["general", "sources", "schedule", "options", "review"] as const;
type Step = (typeof steps)[number];

interface Form {
  server_id: string;
  name: string;
  description: string;
  enabled: boolean;
  schedule: JobSchedule;
  timezone: string;
  retention: number;
  hashing: "balanced" | "strict";
  compression: "fast" | "balanced" | "maximum";
  bandwidth_bps: number;
  sla_hours: number;
  consistency: Consistency;
  artifacts: Artifact[];
  priority: "normal" | "low";
  sources: JobSource[];
  follow_stacks: FollowStack[];
}

/** The step a validation field belongs to (for the error overview). */
export function stepOfField(field: string): Step {
  if (field.startsWith("sources")) return "sources";
  if (field.startsWith("schedule") || field === "timezone") return "schedule";
  if (["server_id", "name", "description", "enabled"].includes(field)) return "general";
  return "options";
}

export function JobWizardPage() {
  const { id } = useParams();
  const [params] = useSearchParams();
  const { t, tryT, lang } = useI18n();
  const navigate = useNavigate();
  const toast = useToast();
  const [servers, setServers] = useState<Server[] | null>(null);
  const [form, setForm] = useState<Form | null>(null);
  const [step, setStep] = useState<Step>("general");
  const [visited, setVisited] = useState<Set<Step>>(new Set(["general"]));
  const [fields, setFields] = useState<Record<string, string>>({});
  const [warnings, setWarnings] = useState<JobWarning[]>([]);
  const [validated, setValidated] = useState(false);
  const [preview, setPreview] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [sourceTab, setSourceTab] = useState<"files" | "docker">("files");
  const [scanResult, setScanResult] = useState<PreviewScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const editing = !!id;

  useEffect(() => {
    api.get<{ items: Server[] }>("/api/v1/servers").then((r) => setServers(r.items)).catch((e) => setError(errorMessage(e, t, tryT)));
    if (id) {
      api.get<Job>(`/api/v1/jobs/${id}`).then((j) => {
        // Remember file/dir for sources picked before 0.12.0.
        const sources = j.sources.map((s) => (s.entry || !j.source_entries?.[s.path] ? s
          : { ...s, entry: j.source_entries[s.path] === "dir" ? "dir" as const : "file" as const }));
        // Job-wide commands of older versions become an entry of the
        // command list (same order: before stopping, after starting).
        const c = j.consistency;
        const artifacts = [...(j.artifacts ?? [])];
        let consistency = c;
        if (c.pre_command?.trim() || c.post_command?.trim()) {
          artifacts.unshift({ artifact_id: "", name: t("commands.legacy_name"), scope: "", command: c.pre_command?.trim() || "true",
            output_path: "", cleanup_command: c.post_command?.trim() ?? "", critical: true, timeout_sec: c.hook_timeout_sec || 1800, sensitive: !!c.sensitive });
          consistency = { ...c, pre_command: "", post_command: "", sensitive: false, mode: c.mode === "hook" ? "live" : c.mode };
        }
        setForm({
          server_id: j.server_id, name: j.name, description: j.description, enabled: j.enabled, schedule: j.schedule,
          timezone: j.timezone, retention: j.retention, hashing: j.hashing, compression: j.compression, bandwidth_bps: j.bandwidth_bps,
          sla_hours: j.sla_hours, consistency, artifacts, priority: j.priority ?? "normal", sources, follow_stacks: j.follow_stacks ?? [],
        });
        // An existing job is a set of sections, not a linear assistant.
        setVisited(new Set(steps));
      }).catch((e) => setError(errorMessage(e, t, tryT)));
    } else {
      // New jobs start with the defaults from the general settings.
      const fresh = (g?: Settings["general"]) => setForm({ server_id: params.get("server") ?? "", name: "", description: "", enabled: true,
        schedule: { type: "daily", time: "03:00" }, timezone: g?.default_timezone || Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
        retention: g?.default_retention ?? 3, hashing: (g?.default_hashing as Form["hashing"]) ?? "balanced",
        compression: (g?.default_compression as Form["compression"]) ?? "balanced", bandwidth_bps: (g?.default_bandwidth_mbps ?? 0) * 1_000_000,
        sla_hours: 0, consistency: { mode: "live" }, artifacts: [], priority: "low", sources: [], follow_stacks: [] });
      api.get<Settings>("/api/v1/settings").then((x) => fresh(x.general)).catch(() => fresh());
    }
  }, [id, params, t, tryT]);

  const server = useMemo(() => servers?.find((s) => s.id === form?.server_id), [servers, form?.server_id]);
  // With an active privileged session the Docker state is read anew when
  // the editor opens (or the session starts), not only on "Rescan".
  const docker = useDocker(server, !!server?.privileged_session);

  useEffect(() => {
    if (!form || form.schedule.type === "manual") { setPreview([]); return; }
    const h = window.setTimeout(() => {
      api.post<{ next: string[] }>("/api/v1/jobs/schedule-preview", { schedule: form.schedule, timezone: form.timezone })
        .then((r) => setPreview(r.next)).catch(() => setPreview([]));
    }, 300);
    return () => window.clearTimeout(h);
  }, [form?.schedule, form?.timezone]); // eslint-disable-line

  if (error && !form) return <Alert kind="error">{error}</Alert>;
  if (!form || !servers) return <Skeleton />;
  const set = <K extends keyof Form>(k: K, v: Form[K]) => { setForm({ ...form, [k]: v }); setValidated(false); };
  const readyServers = servers.filter((s) => s.setup_state === "ready");
  const idx = steps.indexOf(step);
  const priv = !!server?.privileged_session;
  const refreshServer = () => api.get<{ items: Server[] }>("/api/v1/servers").then((r) => setServers(r.items));

  const scan = docker.state?.scan;
  const expected = expectedStackParts(scan, docker.state?.hints);
  // Sources and followed stacks change together: a stack follows only while
  // it is completely selected.
  const setSources = (sources: JobSource[], follow: FollowStack[] = form.follow_stacks, prune = true) => {
    setForm({ ...form, sources, follow_stacks: prune ? pruneFollow(follow, form.sources, sources, expected) : follow });
    setValidated(false);
  };
  const legacyBuild = legacyBuildContexts(form.sources, scan);
  const dockerSources = form.sources.some((s) => s.origin);
  const dockerOrigins = form.sources.map((s) => s.origin).filter((o): o is NonNullable<JobSource["origin"]> => !!o);
  const relatedContainers = (scan?.containers ?? []).filter((c) => dockerOrigins.some((o) =>
    (o.project && o.service && o.project === c.project && o.service === c.service) || (o.container && o.container === c.name)));
  const rules = rulesOf(form.consistency, scan);
  const databaseSelected = form.artifacts.length === 0 && !hasHook(form.consistency) && relatedContainers.some((c) =>
    docker.state?.hints?.[c.name]?.includes("database") && !rules.some((r) =>
      (r.mode === "stop_compose" && r.project === c.project) || (r.mode === "stop_containers" && r.containers?.includes(c.name))));

  // Local checks that do not need the server.
  const localFields = (): Record<string, string> => {
    const f: Record<string, string> = {};
    if (!form.server_id) f.server_id = t("common.required");
    if (!form.name.trim()) f.name = t("common.required");
    if (form.sources.length === 0) f.sources = t("jobs.no_sources");
    return f;
  };
  // Full validation; never blocks silently: the result is shown
  // on the review step with links to the affected sections.
  const validate = async (): Promise<boolean> => {
    setError("");
    const local = localFields();
    try {
      const r = await api.post<{ valid: boolean; fields: Record<string, string>; warnings: JobWarning[] }>("/api/v1/jobs/validate", form);
      const all = { ...r.fields, ...local };
      setFields(all);
      setWarnings(r.warnings);
      setValidated(true);
      return Object.keys(all).length === 0;
    } catch (e) {
      setFields(local);
      setError(errorMessage(e, t, tryT));
      return false;
    }
  };
  const goto = (s: Step) => {
    setStep(s);
    setVisited((v) => new Set([...v, s]));
    if (s === "review") void validate();
    window.scrollTo({ top: 0 });
  };

  const save = async () => {
    setBusy(true);
    setError("");
    if (!(await validate())) { setBusy(false); return; }
    try {
      const r = editing ? await api.put<{ job: Job }>(`/api/v1/jobs/${id}`, form) : await api.post<{ job: Job }>("/api/v1/jobs", form);
      toast(t(editing ? "jobs.saved" : "jobs.created"));
      navigate(`/jobs/${r.job.id}`);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
    } finally {
      setBusy(false);
    }
  };

  const fieldError = (k: string) => (fields[k] ? tryT("fieldmsg." + fields[k]) ?? fields[k] : undefined);
  const problems = Object.entries(fields);
  const stepProblems = (s: Step) => problems.filter(([k]) => stepOfField(k) === s).length;
  const weekdays = [1, 2, 3, 4, 5, 6, 0];
  const privGate = server && !priv && (
    <div className="panel-inset">
      <Alert kind="info" title={t("jobs.priv_required_title")}>{t("jobs.priv_required")}</Alert>
      <PrivilegedForm server={server} onStarted={() => { void refreshServer(); }} />
    </div>
  );
  const wide = step === "sources";
  const graceMode = form.sla_hours > 0 ? "custom" : "auto";

  return (
    <>
      <PageHeader title={editing ? t("jobs.edit_title") : t("jobs.new_title")} subtitle={editing ? form.name : undefined} />
      {priv && server && <p className="priv-note">{t("jobs.priv_note", { until: formatDateTime(server.privileged_session?.expires_at, lang) })}</p>}
      <div className={"wizard-layout" + (wide ? " wizard-wide" : "")}>
        <nav aria-label={t("jobs.sections")}>
          <ol className="stepper stepper-nav">
            {steps.map((s, i) => {
              const n = stepProblems(s);
              return (
                <li key={s} className={(s === step ? "current" : visited.has(s) && i < idx ? "done" : "") + (n ? " has-error" : "")}>
                  <button type="button" aria-current={s === step ? "step" : undefined} onClick={() => goto(s)}>
                    {t(`jobs.step.${s}`)}{n > 0 && <span className="step-errors" aria-label={t("jobs.step_errors", { n })}>{n}</span>}
                  </button>
                </li>
              );
            })}
          </ol>
        </nav>
        <div className="wizard-main">
          <section className={"panel" + (wide ? "" : step === "options" || step === "review" ? " panel-medium" : " panel-narrow")}>
            <FormToolbar status={<span className="muted">{t(`jobs.step.${step}`)}</span>}>
              {idx === 0 ? <Link className="btn btn-secondary" to={editing ? `/jobs/${id}` : "/jobs"}>{t("common.cancel")}</Link>
                : <Button onClick={() => goto(steps[idx - 1]!)} disabled={busy}>{t("common.back")}</Button>}
              {editing && step !== "review" && <Button onClick={() => goto("review")}>{t("jobs.to_review")}</Button>}
              {step === "review"
                ? <Button variant="primary" onClick={save} busy={busy} disabled={!priv || (validated && problems.length > 0)}>{editing ? t("jobs.save") : t("jobs.create")}</Button>
                : <Button variant="primary" onClick={() => goto(steps[idx + 1]!)}>{t("common.next")}</Button>}
            </FormToolbar>
            {error && <Alert kind="error">{error}</Alert>}
            {step === "general" && (
              <>
                {readyServers.length === 0 && <Alert kind="warning">{t("jobs.no_ready_server")}</Alert>}
                <Select label={t("jobs.server")} value={form.server_id} disabled={editing} onChange={(v) => set("server_id", v)}
                  options={[{ value: "", label: t("jobs.choose_server") }, ...readyServers.map((s) => ({ value: s.id, label: `${s.name} (${s.host})` }))]} />
                {fieldError("server_id") && <p className="field-error">{fieldError("server_id")}</p>}
                <Field label={t("jobs.name")} value={form.name} onChange={(e) => set("name", e.target.value)} error={fieldError("name")} required autoFocus />
                <Field label={t("servers.description")} value={form.description} onChange={(e) => set("description", e.target.value)} error={fieldError("description")} />
                <Checkbox label={t("jobs.enabled")} checked={form.enabled} onChange={(v) => set("enabled", v)} hint={t("jobs.enabled_hint")} />
              </>
            )}
            {step === "sources" && (
              <div className="sources-layout">
                <div className="sources-pick">
                  {!server ? <Alert kind="info">{t("jobs.choose_server_first")}</Alert> : !priv ? privGate : (
                    <>
                      <TabBar small label={t("jobs.sources")} active={sourceTab} onSelect={(k) => setSourceTab(k as typeof sourceTab)}
                        tabs={[{ key: "files", label: t("jobs.tab_files") }, { key: "docker", label: t("jobs.tab_docker") }]} />
                      {sourceTab === "files" && <FileBrowser serverId={server.id} sources={form.sources} onChange={(s) => setSources(s)} />}
                      {sourceTab === "docker" && <DockerTree server={server} canScan={priv} sources={form.sources} follow={form.follow_stacks} onChange={setSources} docker={docker} />}
                    </>
                  )}
                </div>
                <aside className="sources-selected panel-inset" aria-label={t("jobs.selected_sources_label")}>
                  <div className="panel-head">
                    <h3>{t("jobs.selected_title")}</h3>
                    {form.sources.length > 0 && <Button variant="ghost" className="btn-small" onClick={() => setSources([], [])}>{t("jobs.remove_all")}</Button>}
                  </div>
                  {docker.busy && <p className="muted small docker-scanning" role="status"><span className="spinner" aria-hidden="true" />{t("docker.updating")}</p>}
                  {!docker.busy && docker.error && sourceTab === "files" && <p className="small text-warn">{t("docker.update_failed")}</p>}
                  {fieldError("sources") && <p className="field-error">{fieldError("sources")}</p>}
                  {Object.entries(fields).filter(([k]) => k.startsWith("sources.")).map(([k, v]) => (
                    <p key={k} className="field-error">{form.sources[Number(k.split(".")[1])]?.path}: {tryT("fieldmsg." + v) ?? v}</p>
                  ))}
                  {form.follow_stacks.length > 0 && server && server.helper_status !== "current" && (
                    <Alert kind="warning">{t("jobs.follow_helper")} <Link to={`/servers/${server.id}`}>{t("helper.action.update")}</Link></Alert>
                  )}
                  {legacyBuild.length > 0 && (
                    <Alert kind="info" title={t("jobs.legacy_build_title")}>
                      {t("jobs.legacy_build", { n: legacyBuild.length })}{" "}
                      {scan && <Button className="btn-small" onClick={() => setSources(replaceBuildContexts(form.sources, scan), form.follow_stacks, false)}>{t("jobs.legacy_build_replace")}</Button>}
                    </Alert>
                  )}
                  <SourceGroups sources={form.sources} expected={expected} editable onChange={(s) => setSources(s)} emptyText={t("jobs.no_sources_hint")}
                    follow={form.follow_stacks} onFollowChange={(f) => setSources(form.sources, f)} />
                  {form.artifacts.some((a) => a.output_path) && (
                    <section className="src-artifacts">
                      <h4 className="src-section">{t("commands.outputs_title")}</h4>
                      <ul className="plain small">{form.artifacts.filter((a) => a.output_path).map((a) => <li key={a.output_path}><strong>{a.name}</strong> → <code>{a.output_path}</code></li>)}</ul>
                      <p className="muted small">{t("commands.outputs_hint")}</p>
                    </section>
                  )}
                </aside>
              </div>
            )}
            {step === "schedule" && (
              <>
                <Select label={t("jobs.schedule")} value={form.schedule.type}
                  onChange={(v) => set("schedule", v === "manual" ? { type: "manual" } : { ...form.schedule, type: v as JobSchedule["type"], time: form.schedule.time ?? "03:00",
                    weekdays: form.schedule.weekdays?.length ? form.schedule.weekdays : [1], day_of_month: form.schedule.day_of_month ?? 1 })}
                  options={(["manual", "daily", "weekly", "monthly", "custom"] as const).map((x) => ({ value: x, label: t(`jobs.schedule.${x}`) }))} />
                {form.schedule.type === "custom" && (
                  <Field label={t("jobs.cron")} value={form.schedule.cron ?? ""} onChange={(e) => set("schedule", { type: "custom", cron: e.target.value })}
                    error={fieldError("schedule")} placeholder="30 2 * * 1-5" hint={t("jobs.cron_hint")} spellCheck={false} />
                )}
                {form.schedule.type !== "manual" && form.schedule.type !== "custom" && (
                  <>
                    <Field label={t("jobs.time")} type="time" value={form.schedule.time ?? ""} onChange={(e) => set("schedule", { ...form.schedule, time: e.target.value })} error={fieldError("schedule")} />
                    {form.schedule.type === "weekly" && (
                      <fieldset className="weekdays">
                        <legend>{t("jobs.weekdays")}</legend>
                        {weekdays.map((d) => (
                          <label key={d} className={form.schedule.weekdays?.includes(d) ? "on" : ""}>
                            <input type="checkbox" checked={!!form.schedule.weekdays?.includes(d)} onChange={(e) => {
                              const cur = new Set(form.schedule.weekdays ?? []);
                              if (e.target.checked) cur.add(d); else cur.delete(d);
                              set("schedule", { ...form.schedule, weekdays: [...cur].sort() });
                            }} />
                            {t(`weekday.${d as 0}`)}
                          </label>
                        ))}
                      </fieldset>
                    )}
                    {form.schedule.type === "monthly" && (
                      <Field label={t("jobs.day_of_month")} type="number" min={1} max={31} value={form.schedule.day_of_month ?? 1}
                        onChange={(e) => set("schedule", { ...form.schedule, day_of_month: Number(e.target.value) })} hint={t("jobs.day_of_month_hint")} />
                    )}
                  </>
                )}
                {form.schedule.type !== "manual" && (
                  <>
                    <Field label={t("settings.timezone")} value={form.timezone} onChange={(e) => set("timezone", e.target.value)} error={fieldError("timezone")} />
                    {preview.length > 0 && (
                      <div className="preview">
                        <span className="muted small">{t("jobs.next_runs")}</span>
                        <ul>{preview.map((p) => <li key={p}>{formatDateTime(p, lang)}</li>)}</ul>
                      </div>
                    )}
                  </>
                )}
              </>
            )}
            {step === "options" && (
              <>
                <div className="options-grid">
                  <fieldset className="options-group">
                    <legend>{t("jobs.opt_storage")}</legend>
                    <Field label={t("jobs.retention")} type="number" min={1} value={form.retention} onChange={(e) => set("retention", Number(e.target.value))}
                      error={fieldError("retention")} hint={t("jobs.retention_hint")} />
                    {form.retention === 1 && <Alert kind="warning">{t("jobs.retention_one")}</Alert>}
                    <Select label={t("jobs.compression")} value={form.compression} onChange={(v) => set("compression", v as Form["compression"])}
                      options={(["fast", "balanced", "maximum"] as const).map((x) => ({ value: x, label: t(`settings.compression.${x}`) }))} />
                    <Select label={t("jobs.hashing")} value={form.hashing} onChange={(v) => set("hashing", v as Form["hashing"])}
                      options={(["balanced", "strict"] as const).map((x) => ({ value: x, label: t(`settings.hashing.${x}`) }))} hint={t("jobs.hashing_hint")} />
                  </fieldset>
                  <fieldset className="options-group">
                    <legend>{t("jobs.opt_run")}</legend>
                    <Field label={t("settings.bandwidth")} type="number" min={0} value={form.bandwidth_bps / 1_000_000}
                      onChange={(e) => set("bandwidth_bps", Math.round(Number(e.target.value) * 1_000_000))} hint={t("settings.bandwidth_hint")} error={fieldError("bandwidth_bps")} />
                    <Select label={t("jobs.priority")} value={form.priority} onChange={(v) => set("priority", v as Form["priority"])}
                      options={[{ value: "low", label: t("jobs.priority.low") }, { value: "normal", label: t("jobs.priority.normal") }]} hint={t("jobs.priority_hint")} />
                    <Select label={form.schedule.type === "manual" ? t("jobs.grace_manual") : t("jobs.grace")} value={graceMode}
                      onChange={(v) => set("sla_hours", v === "auto" ? 0 : Math.max(form.sla_hours, form.schedule.type === "manual" ? 168 : 6))}
                      options={[{ value: "auto", label: form.schedule.type === "manual" ? t("jobs.grace_off") : t("jobs.grace_auto") },
                        { value: "custom", label: t("jobs.grace_custom") }]}
                      hint={form.schedule.type === "manual" ? t("jobs.grace_manual_hint") : t("jobs.grace_hint")} />
                    {graceMode === "custom" && (
                      <Field label={form.schedule.type === "manual" ? t("jobs.grace_manual_hours") : t("jobs.grace_hours")} type="number" min={1}
                        value={form.sla_hours} onChange={(e) => set("sla_hours", Math.max(1, Number(e.target.value)))} error={fieldError("sla_hours")} />
                    )}
                  </fieldset>
                </div>
                {dockerSources && (
                  <section className="options-section">
                    <h3><Term help={t("consistency.help")}>{t("consistency.title")}</Term></h3>
                    <ConsistencyEditor value={form.consistency} onChange={(c) => set("consistency", c)} sources={form.sources} scan={scan}
                      hints={docker.state?.hints} error={fieldError("consistency")} section="stacks" />
                  </section>
                )}
                <section className="options-section">
                  <h3><Term help={t("commands.help")}>{t("consistency.hooks_title")}</Term></h3>
                  <CommandsEditor commands={form.artifacts} onChange={(a) => set("artifacts", a)} sources={form.sources} fields={fields} />
                </section>
              </>
            )}
            {step === "review" && (
              <>
                {validated && problems.length > 0 && (
                  <Alert kind="error" title={t("jobs.review_problems")}>
                    <ul className="plain">
                      {problems.map(([k, v]) => (
                        <li key={k}>
                          <button type="button" className="link-button" onClick={() => goto(stepOfField(k))}>{t(`jobs.step.${stepOfField(k)}`)}</button>
                          {": "}{fieldLabel(k, form, t)} – {tryT("fieldmsg." + v) ?? v}
                        </li>
                      ))}
                    </ul>
                  </Alert>
                )}
                {databaseSelected && <Alert kind="warning">{t("consistency.database_warning")}</Alert>}
                {warnings.filter((w) => w.code !== "SOURCE_COVERED").map((w, i) => (
                  <Alert key={i} kind="warning">{tryT("jobwarn." + w.code) ?? w.message}</Alert>
                ))}
                {/* Overlapping paths are backed up once; this is only a note. */}
                {warnings.some((w) => w.code === "SOURCE_COVERED") && (
                  <p className="muted small">{t("jobs.covered_note", { n: new Set(warnings.filter((w) => w.code === "SOURCE_COVERED").map((w) => w.path)).size })}</p>
                )}
                <Facts items={[
                  [t("jobs.server"), server ? server.name : "–"],
                  [t("jobs.name"), form.name || "–"],
                  [t("jobs.schedule"), scheduleText(form.schedule, t) + (form.schedule.type !== "manual" ? ` (${form.timezone})` : "")],
                  [t("jobs.retention"), String(form.retention)],
                  ...(dockerSources || hasHook(form.consistency) ? [[t("consistency.title"), consistencySummary(form.consistency, t)] as [string, ReactNode]] : []),
                  [t("jobs.compression"), t(`settings.compression.${form.compression}`)],
                  [t("jobs.hashing"), t(`settings.hashing.${form.hashing}`)],
                  [t("jobs.priority"), t(`jobs.priority.${form.priority}`)],
                ]} />
                <h3>{t("jobs.sources")}</h3>
                <SourceGroups sources={form.sources} expected={expected} follow={form.follow_stacks} />
                {form.artifacts.length > 0 && (
                  <>
                    <h3>{t("consistency.hooks_title")}</h3>
                    <CommandsList commands={form.artifacts} />
                  </>
                )}
                {!priv && privGate}
                {priv && (
                  <div className="preview-scan">
                    <Button busy={scanning} onClick={async () => {
                      setScanning(true);
                      setError("");
                      try { setScanResult(await api.post<PreviewScanResult>("/api/v1/jobs/preview-scan", form)); }
                      catch (e) { setError(errorMessage(e, t, tryT)); }
                      finally { setScanning(false); }
                    }}>{t("jobs.preview_scan")}</Button>
                    {scanResult && (
                      <div className="panel-inset">
                        <p>{t("jobs.preview_result", { files: scanResult.files.toLocaleString(lang), dirs: scanResult.dirs.toLocaleString(lang), size: formatBytes(scanResult.bytes, lang) })}
                          {scanResult.truncated && ` ${t("jobs.preview_truncated")}`}</p>
                        {scanResult.sources.filter((s) => s.missing).map((s) => <Alert key={s.path} kind="warning">{t("jobs.preview_missing", { path: s.path })}</Alert>)}
                        {scanResult.mountpoints.length > 0 && <p className="muted small">{t("jobs.preview_mounts")}: <code>{scanResult.mountpoints.join(", ")}</code></p>}
                        {scanResult.unreadable.length > 0 && <Alert kind="warning">{t("jobs.preview_unreadable")}: {scanResult.unreadable.join(", ")}</Alert>}
                        {scanResult.symlinks > 0 && <p className="muted small">{t("jobs.preview_symlinks", { n: scanResult.symlinks })}</p>}
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </section>
        </div>
      </div>
    </>
  );
}

/** Human-readable name of a validation field. */
function fieldLabel(k: string, form: Form, t: ReturnType<typeof useI18n>["t"]): string {
  const m = /^sources\.(\d+)/.exec(k);
  if (m) return form.sources[Number(m[1])]?.path ?? k;
  const a = /^artifacts\.(\d+)/.exec(k);
  if (a) return form.artifacts[Number(a[1])]?.name ?? k;
  const map: Record<string, string> = { server_id: t("jobs.server"), name: t("jobs.name"), sources: t("jobs.sources"), schedule: t("jobs.schedule"),
    timezone: t("settings.timezone"), retention: t("jobs.retention"), sla_hours: t("jobs.grace"), bandwidth_bps: t("settings.bandwidth"),
    consistency: t("consistency.title"), priority: t("jobs.priority") };
  return map[k.split(".")[0]!] ?? k;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function scheduleText(s: JobSchedule, t: (k: any, v?: Record<string, string | number>) => string): string {
  switch (s.type) {
    case "manual": return t("jobs.schedule.manual");
    case "daily": return t("jobs.schedule_daily", { time: s.time ?? "" });
    case "weekly": return t("jobs.schedule_weekly", { days: (s.weekdays ?? []).map((d) => t(`weekday.${d}`)).join(", "), time: s.time ?? "" });
    case "monthly": return t("jobs.schedule_monthly", { day: s.day_of_month ?? 1, time: s.time ?? "" });
    case "custom": return t("jobs.schedule_custom", { cron: s.cron ?? "" });
  }
}

