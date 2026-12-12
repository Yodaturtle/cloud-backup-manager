import { BackupTabs } from "../components/BackupTabs";
import { PointTable } from "../components/PointTable";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useToast } from "../components/Toast";
import { Alert, EmptyState, PageHeader, Select, Skeleton } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import { useUser } from "../lib/session";
import { ActionBar } from "../components/Overflow";
import type { Job, RestorePointInfo, Server } from "../lib/types";

export function RestorePointsPage() {
  const { t, tryT } = useI18n();
  const { isOperator } = useUser();
  const toast = useToast();
  const [items, setItems] = useState<RestorePointInfo[] | null>(null);
  const [servers, setServers] = useState<Server[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [f, setF] = useState({ server_id: "", job_id: "", status: "", verification: "", pinned: "" });
  const [error, setError] = useState("");

  const load = useCallback(() => {
    const q = new URLSearchParams(Object.entries(f).filter(([, v]) => v !== ""));
    api.get<{ items: RestorePointInfo[] }>("/api/v1/restore-points?" + q.toString()).then((r) => setItems(r.items))
      .catch((e) => setError(errorMessage(e, t, tryT)));
  }, [f, t, tryT]);
  useEffect(() => {
    load();
    const h = window.setInterval(load, 10000);
    return () => window.clearInterval(h);
  }, [load]);
  useEffect(() => {
    api.get<{ items: Server[] }>("/api/v1/servers").then((r) => setServers(r.items)).catch(() => undefined);
    api.get<{ items: Job[] }>("/api/v1/jobs").then((r) => setJobs(r.items)).catch(() => undefined);
  }, []);
  const jobOptions = useMemo(() => jobs.filter((j) => !f.server_id || j.server_id === f.server_id), [jobs, f.server_id]);

  const verify = async (scope: "latest" | "all") => {
    try {
      const r = await api.post<{ queued: number }>("/api/v1/restore-points/verify", { scope });
      toast(t("verify.queued", { n: r.queued }));
      load();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    }
  };

  return (
    <>
      <PageHeader title={t("nav.backup")} actions={isOperator && <ActionBar label={t("backup.tab.points")} actions={[
        { key: "latest", label: t("verify.latest"), onClick: () => verify("latest"), priority: 2 },
        { key: "all", label: t("verify.all"), onClick: () => verify("all") },
      ]} />} />
      <BackupTabs />
      {error && <Alert kind="error">{error}</Alert>}
      <p className="muted small">{t("points.global_hint")}</p>
      <div className="filters">
        <Select label={t("jobs.server")} value={f.server_id} onChange={(v) => setF({ ...f, server_id: v, job_id: "" })}
          options={[{ value: "", label: t("common.all") }, ...servers.map((s) => ({ value: s.id, label: s.name }))]} />
        <Select label={t("points.job")} value={f.job_id} onChange={(v) => setF({ ...f, job_id: v })}
          options={[{ value: "", label: t("common.all") }, ...jobOptions.map((j) => ({ value: j.id, label: j.name }))]} />
        <Select label={t("servers.status")} value={f.status} onChange={(v) => setF({ ...f, status: v })}
          options={[{ value: "", label: t("common.all") }, { value: "available", label: t("points.status.available") }, { value: "corrupt", label: t("points.status.corrupt") }]} />
        <Select label={t("points.verification")} value={f.verification} onChange={(v) => setF({ ...f, verification: v })}
          options={[{ value: "", label: t("common.all") }, ...(["verified", "failed", "ingest_checked"] as const).map((x) => ({ value: x, label: t(`verify.state.${x}`) }))]} />
        <Select label={t("points.pinned_filter")} value={f.pinned} onChange={(v) => setF({ ...f, pinned: v })}
          options={[{ value: "", label: t("common.all") }, { value: "true", label: t("common.yes") }, { value: "false", label: t("common.no") }]} />
      </div>
      {!items ? <Skeleton /> : items.length === 0 ? (
        <EmptyState title={t("points.empty_title")}>{t("points.empty_text")}</EmptyState>
      ) : (
        <section className="panel panel-flush">
          <PointTable points={items} onChanged={load} showJob />
        </section>
      )}
    </>
  );
}
