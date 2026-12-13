import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { VerifyBadge } from "../components/PointParts";
import { PrivilegedForm } from "../components/ServerParts";
import { Alert, Button, Checkbox, Facts, Field, PageHeader, Select, Skeleton } from "../components/ui";
import { api } from "../lib/api";
import { rulesOf } from "../components/Consistency";
import { errorMessage, fieldErrors } from "../lib/errors";
import { formatBytes, formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { PointStack, Job, ManifestEntry, ManifestListing, RestoreInfo, RestorePointInfo, RestorePreview, RestoreRequest, Server } from "../lib/types";

const steps = ["point", "scope", "target", "preview"] as const;
type Step = (typeof steps)[number];

/** Restore point browser with checkboxes. */
function EntryPicker({ rp, selected, onChange }: { rp: RestorePointInfo; selected: string[]; onChange: (p: string[]) => void }) {
  const { t, tryT, lang } = useI18n();
  const [path, setPath] = useState("");
  const [listing, setListing] = useState<ManifestListing | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const q = path ? `?path=${encodeURIComponent(path)}` : "";
    api.get<ManifestListing>(`/api/v1/restore-points/${rp.id}/entries${q}`).then(setListing).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [rp.id, path, t, tryT]);
  const covered = (p: string) => selected.some((s) => p === s || p.startsWith(s + "/"));
  const toggle = (e: ManifestEntry) => {
    if (selected.includes(e.path)) onChange(selected.filter((s) => s !== e.path));
    else onChange([...selected.filter((s) => !s.startsWith(e.path + "/")), e.path]);
  };
  const crumbs = path ? path.split("/").filter(Boolean) : [];
  return (
    <div className="browser">
      <nav className="crumbs" aria-label={t("browser.location")}>
        <button type="button" onClick={() => setPath("")}>{t("files.sources")}</button>
        {crumbs.map((c, i) => <button type="button" key={i} onClick={() => setPath("/" + crumbs.slice(0, i + 1).join("/"))}>{c}</button>)}
      </nav>
      {error && <Alert kind="error">{error}</Alert>}
      {!listing ? <Skeleton rows={2} /> : (
        <div className="table-wrap browser-table">
          <table className="table table-compact">
            <thead><tr><th><span className="sr-only">{t("browser.select")}</span></th><th>{t("browser.name")}</th><th>{t("browser.size")}</th><th>{t("browser.modified")}</th></tr></thead>
            <tbody>{listing.entries.map((e) => {
              const parentSel = covered(e.path) && !selected.includes(e.path);
              return (
                <tr key={e.path}>
                  <td><input type="checkbox" aria-label={e.name} checked={covered(e.path)} disabled={parentSel} onChange={() => toggle(e)} /></td>
                  <td>
                    <span className={"ftype ftype-" + e.type} aria-hidden="true" />
                    {e.type === "dir" ? <button type="button" className="link-button" onClick={() => setPath(e.path)}>{path ? e.name : e.path}</button>
                      : <span>{path ? e.name : e.path}</span>}
                  </td>
                  <td className="muted">{e.type === "file" ? formatBytes(e.size, lang) : "–"}</td>
                  <td className="muted">{formatDateTime(new Date(e.mtime_ns / 1e6).toISOString(), lang)}</td>
                </tr>
              );
            })}</tbody>
          </table>
        </div>
      )}
      <p className="muted small">{t("restore.selected_n", { n: selected.length })}</p>
    </div>
  );
}

export function RestoreWizardPage() {
  const [params] = useSearchParams();
  const { t, tryT, lang } = useI18n();
  const navigate = useNavigate();
  const [rp, setRp] = useState<RestorePointInfo | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [servers, setServers] = useState<Server[]>([]);
  const [step, setStep] = useState<Step>("point");
  const [req, setReq] = useState<RestoreRequest>({
    restore_point_id: params.get("point") ?? "", scope: "job", paths: [], stacks: [], target_server_id: "", path_mode: "original",
    alternate_root: "/var/tmp/cbm-restore", conflict: "overwrite", mirror: false, verify: "auto", verify_before: true,
    safety_backup: true, stop_containers: true, start_compose: true, confirm: false,
  });
  const [preview, setPreview] = useState<RestorePreview | null>(null);
  const [stacks, setStacks] = useState<PointStack[]>([]);
  // Destination: restore to a server or provide a download archive.
  const [dest, setDest] = useState<"server" | "download">(params.get("download") === "1" ? "download" : "server");
  const [format, setFormat] = useState("zip");
  const [confirmMirror, setConfirmMirror] = useState(false);
  const [error, setError] = useState("");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const loadServers = useCallback(() => api.get<{ items: Server[] }>("/api/v1/servers").then((r) => setServers(r.items)), []);
  useEffect(() => {
    api.get<{ restore_point: RestorePointInfo }>(`/api/v1/restore-points/${req.restore_point_id}`).then((r) => {
      setRp(r.restore_point);
      setReq((q) => ({ ...q, target_server_id: q.target_server_id || r.restore_point.server_id, verify_before: r.restore_point.verification_status !== "verified" }));
      api.get<{ items: PointStack[] }>(`/api/v1/restore-points/${r.restore_point.id}/stacks`).then((x) => setStacks(x.items)).catch(() => setStacks([]));
      return api.get<Job>(`/api/v1/jobs/${r.restore_point.job_id}`).then(setJob);
    }).catch((e) => setError(errorMessage(e, t, tryT)));
    loadServers().catch(() => undefined);
  }, [req.restore_point_id, t, tryT, loadServers]);

  const target = useMemo(() => servers.find((s) => s.id === req.target_server_id), [servers, req.target_server_id]);
  if (error && !rp) return <Alert kind="error">{error}</Alert>;
  if (!rp || !job) return <Skeleton />;
  const set = <K extends keyof RestoreRequest>(k: K, v: RestoreRequest[K]) => { setReq({ ...req, [k]: v }); setPreview(null); };
  const idx = steps.indexOf(step);
  const sameServer = req.target_server_id === job.server_id;
  const original = req.path_mode === "original";
  const stackScope = req.scope === "stacks";
  const chosenStacks = stacks.filter((x) => req.stacks.includes(x.project));
  const canStop = sameServer && original && (stackScope ? chosenStacks.length > 0 : rulesOf(job.consistency).some((r) => r.mode !== "live"));
  const hasCompose = stackScope ? chosenStacks.some((x) => x.compose_files.length > 0) : job.sources.some((s) => s.origin?.role === "compose_file");
  // Paths of the selection (empty: the whole restore point).
  const selection = req.scope === "job" ? [] : stackScope ? [...new Set(chosenStacks.flatMap((x) => x.parts.map((p) => p.path)))] : req.paths;
  const body = { ...req, safety_backup: req.safety_backup && sameServer && original, stop_containers: req.stop_containers && canStop,
    start_compose: req.start_compose && original && hasCompose };

  const next = () => {
    if (step === "scope" && (stackScope ? req.stacks.length === 0 : req.scope !== "job" && req.paths.length === 0)) {
      setFields({ paths: t("restore.select_something") });
      return;
    }
    setFields({});
    setStep(steps[idx + 1]!);
  };
  const runPreview = async () => {
    setBusy(true);
    setError("");
    try {
      setPreview(await api.post<RestorePreview>("/api/v1/restores/preview", body));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
    } finally {
      setBusy(false);
    }
  };
  const createDownload = async () => {
    setBusy(true);
    setError("");
    try {
      await api.post(`/api/v1/restore-points/${rp.id}/exports`, { format, paths: selection });
      navigate("/restores?tab=exports");
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
    } finally {
      setBusy(false);
    }
  };
  const start = async () => {
    setBusy(true);
    setError("");
    try {
      const r = await api.post<RestoreInfo>("/api/v1/restores", { ...body, confirm: true });
      navigate(`/restores/${r.id}`);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
    } finally {
      setBusy(false);
    }
  };
  const lowSpace = preview && preview.target_free_bytes > 0 && preview.target_free_bytes < preview.total_bytes;
  const lowStaging = preview && preview.staging_free_bytes > 0 && preview.staging_free_bytes < preview.total_bytes * 2.2;
  const needsConfirm = original && req.conflict !== "skip";
  const ready = !!preview && (!needsConfirm || req.confirm) && (!req.mirror || confirmMirror);

  return (
    <>
      <PageHeader title={t("restore.title")} subtitle={<><Link to={`/jobs/${job.id}`}>{job.name}</Link> · {formatDateTime(rp.created_at, lang)}</>} />
      <div className="wizard-layout">
      <ol className="stepper" aria-label={t("setup.progress")}>
        {steps.map((s, i) => (
          <li key={s} className={i < idx ? "done" : i === idx ? "current" : ""} aria-current={i === idx ? "step" : undefined}>{t(`restore.step.${s}`)}</li>
        ))}
      </ol>
      <div className="wizard-main">
      <section className={"panel" + (step === "scope" && req.scope === "paths" ? "" : " panel-narrow")}>
        {error && <Alert kind="error">{error}</Alert>}
        {step === "point" && (
          <>
            <Facts items={[
              [t("points.job"), job.name],
              [t("jobs.server"), rp.server_name],
              [t("points.created"), formatDateTime(rp.created_at, lang)],
              [t("points.verification"), <VerifyBadge rp={rp} />],
              [t("points.size"), formatBytes(rp.logical_bytes, lang)],
              [t("jobs.sources"), <ul className="plain">{job.sources.map((s) => <li key={s.path}><code>{s.path}</code></li>)}</ul>],
            ]} />
            {rp.verification_status !== "verified" && (
              <Checkbox label={t("restore.verify_before")} checked={req.verify_before} onChange={(v) => set("verify_before", v)} hint={t("restore.verify_before_hint")} />
            )}
          </>
        )}
        {step === "scope" && (
          <>
            <fieldset className="radio-list">
              <legend>{t("restore.scope")}</legend>
              {(["job", "sources", "paths", ...(stacks.length > 0 ? ["stacks"] as const : [])] as const).map((s) => (
                <label key={s}><input type="radio" name="scope" checked={req.scope === s} onChange={() => setReq({ ...req, scope: s, paths: [], stacks: [] })} />
                  {t(`restore.scope.${s}`)}</label>
              ))}
            </fieldset>
            {req.scope === "sources" && (
              <fieldset className="checklist">
                {job.sources.map((s) => (
                  <label key={s.path}><input type="checkbox" checked={req.paths.includes(s.path)} onChange={(e) =>
                    set("paths", e.target.checked ? [...req.paths, s.path] : req.paths.filter((p) => p !== s.path))} /><code>{s.path}</code></label>
                ))}
              </fieldset>
            )}
            {req.scope === "paths" && <EntryPicker rp={rp} selected={req.paths} onChange={(p) => set("paths", p)} />}
            {stackScope && (
              <fieldset className="checklist stack-list">
                {stacks.map((x) => (
                  <div key={x.project} className="stack-item">
                    <label><input type="checkbox" checked={req.stacks.includes(x.project)} onChange={(e) =>
                      set("stacks", e.target.checked ? [...req.stacks, x.project] : req.stacks.filter((p) => p !== x.project))} />
                      <strong>{x.project}</strong>{x.followed && <span className="tag">{t("restore.stack_followed")}</span>}
                      <span className="muted small"> · {t("restore.stack_parts", { n: x.parts.length })}</span></label>
                    <details className="stack-parts">
                      <summary className="small">{t("restore.stack_show_parts")}</summary>
                      <ul className="plain small">
                        {x.parts.map((p) => <li key={p.path}><span className="tag">{tryT("restore.stack_role." + p.role) ?? p.role}</span> <code>{p.path}</code></li>)}
                      </ul>
                    </details>
                  </div>
                ))}
              </fieldset>
            )}
            {fields.paths && <p className="field-error">{fields.paths}</p>}
          </>
        )}
        {step === "target" && (
          <>
            <fieldset className="radio-list">
              <legend>{t("restore.destination")}</legend>
              <label><input type="radio" name="dest" checked={dest === "server"} onChange={() => setDest("server")} />{t("restore.dest.server")}</label>
              <label><input type="radio" name="dest" checked={dest === "download"} onChange={() => setDest("download")} />{t("restore.dest.download")}</label>
            </fieldset>
            {dest === "download" ? (
              <Select label={t("export.format")} value={format} onChange={setFormat}
                options={["zip", "tar.gz", "tar.zst"].map((f) => ({ value: f, label: f.toUpperCase() }))} hint={t("restore.download_hint")} />
            ) : (<>
            <Select label={t("restore.target")} value={req.target_server_id} onChange={(v) => set("target_server_id", v)}
              options={servers.filter((s) => s.setup_state === "ready").map((s) => ({ value: s.id, label: s.name + (s.id === job.server_id ? ` (${t("restore.original_server")})` : "") }))} />
            {!sameServer && <Alert kind="warning">{t("restore.other_server")}</Alert>}
            <fieldset className="radio-list">
              <legend>{t("restore.path_mode")}</legend>
              <label><input type="radio" name="mode" checked={original} onChange={() => set("path_mode", "original")} />{t("restore.original_paths")}</label>
              <label><input type="radio" name="mode" checked={!original} onChange={() => set("path_mode", "alternate")} />{t("restore.alternate_root")}</label>
            </fieldset>
            {!original && <Field label={t("restore.alternate_path")} value={req.alternate_root} onChange={(e) => set("alternate_root", e.target.value)}
              error={fields.alternate_root} hint={t("restore.alternate_hint", { example: req.alternate_root + (job.sources[0]?.path ?? "/etc") })} />}
            <Select label={t("restore.conflict")} value={req.conflict} onChange={(v) => set("conflict", v as RestoreRequest["conflict"])}
              options={(["overwrite", "skip", "rename"] as const).map((c) => ({ value: c, label: t(`restore.conflict.${c}`) }))} />
            <Checkbox label={t("restore.mirror")} checked={req.mirror} onChange={(v) => set("mirror", v)} hint={t("restore.mirror_hint")} />
            {sameServer && original && <Checkbox label={t("restore.safety_backup")} checked={req.safety_backup} onChange={(v) => set("safety_backup", v)} hint={t("restore.safety_hint")} />}
            {canStop && <Checkbox label={t("restore.stop_containers")} checked={req.stop_containers} onChange={(v) => set("stop_containers", v)} />}
            {original && hasCompose && <Checkbox label={t("restore.start_compose")} checked={req.start_compose} onChange={(v) => set("start_compose", v)} hint={t("restore.start_compose_hint")} />}
            <Select label={t("restore.verify")} value={req.verify} onChange={(v) => set("verify", v as RestoreRequest["verify"])}
              options={(["auto", "full", "sample", "none"] as const).map((c) => ({ value: c, label: t(`restore.verify.${c}`) }))} />
            </>)}
          </>
        )}
        {step === "preview" && dest === "download" && (
          <Facts items={[
            [t("restore.destination"), t("restore.dest.download")],
            [t("export.format"), format.toUpperCase()],
            [t("restore.scope"), stackScope ? chosenStacks.map((x) => x.project).join(", ") : t(`restore.scope.${req.scope}`)],
            ...(selection.length > 0 ? [[t("restore.download_paths"), String(selection.length)] as [string, string]] : []),
          ]} />
        )}
        {step === "preview" && dest === "server" && (
          <>
            {target && !target.privileged_session && (
              <div className="panel-inset">
                <Alert kind="info" title={t("jobs.priv_required_title")}>{t("restore.priv_required")}</Alert>
                <PrivilegedForm server={target} onStarted={() => { void loadServers(); }} />
              </div>
            )}
            {target?.privileged_session && !preview && <Button variant="primary" busy={busy} onClick={runPreview}>{t("restore.compute_preview")}</Button>}
            {preview && (
              <>
                <div className="summary">
                  {([
                    [preview.files_create, t("restore.pv.create")], [preview.files_overwrite, t("restore.pv.overwrite")],
                    [preview.files_skip + preview.files_rename, t("restore.pv.skip_rename")], [preview.dirs_create, t("restore.pv.dirs")],
                  ] as [number, string][]).map(([v, l]) => (
                    <div className="summary-item" key={l}><span className="summary-value">{v.toLocaleString(lang)}</span><span className="summary-label">{l}</span></div>
                  ))}
                  <div className="summary-item"><span className="summary-value">{formatBytes(preview.total_bytes, lang)}</span><span className="summary-label">{t("restore.pv.bytes")}</span></div>
                </div>
                {req.mirror && <Alert kind="warning">{t("restore.pv.mirror", { n: preview.mirror_deletes })}</Alert>}
                {(preview.unknown_uids.length > 0 || preview.unknown_gids.length > 0) && (
                  <Alert kind="warning">{t("restore.pv.unknown_ids", { uids: preview.unknown_uids.join(", ") || "–", gids: preview.unknown_gids.join(", ") || "–" })}</Alert>
                )}
                {lowSpace && <Alert kind="error">{t("restore.pv.low_space", { free: formatBytes(preview.target_free_bytes, lang) })}</Alert>}
                {lowStaging && <Alert kind="warning">{t("restore.pv.low_staging", { free: formatBytes(preview.staging_free_bytes, lang) })}</Alert>}
                {preview.containers.length > 0 && <Alert kind="info">{t("restore.pv.containers", { list: preview.containers.join(", ") })}</Alert>}
                {preview.warnings.map((w, i) => <Alert key={i} kind="warning">{w}</Alert>)}
                {needsConfirm && <Checkbox label={t("restore.confirm_original")} checked={req.confirm} onChange={(v) => setReq({ ...req, confirm: v })} />}
                {req.mirror && <Checkbox label={t("restore.confirm_mirror")} checked={confirmMirror} onChange={setConfirmMirror} />}
              </>
            )}
          </>
        )}
        <div className="form-actions">
          {idx === 0 ? <Link className="btn btn-secondary" to={`/restore-points/${rp.id}`}>{t("common.cancel")}</Link>
            : <Button onClick={() => { setStep(steps[idx - 1]!); setPreview(null); }} disabled={busy}>{t("common.back")}</Button>}
          {step === "preview" && dest === "download"
            ? <Button variant="primary" busy={busy} onClick={() => void createDownload()}>{t("restore.create_download")}</Button>
            : step === "preview"
            ? <Button variant={original ? "danger" : "primary"} busy={busy} disabled={!ready} onClick={start}>{t("restore.start")}</Button>
            : <Button variant="primary" onClick={next}>{t("common.next")}</Button>}
        </div>
      </section>
      </div>
      </div>
    </>
  );
}
