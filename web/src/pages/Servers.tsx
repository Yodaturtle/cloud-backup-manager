import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { Alert, EmptyState, OperationBadge, PageHeader, Select, StatusBadge, Skeleton, RelTime } from "../components/ui";
import { useToast } from "../components/Toast";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import { sameOr, usePolling } from "../lib/live";
import { useUser } from "../lib/session";
import { ActionBar } from "../components/Overflow";
import type { Server } from "../lib/types";
import { HelperBulkDialog, helperTargets } from "../components/HelperBulk";

export function ServersPage() {
  const { t, tryT } = useI18n();
  const { isAdmin, isOperator } = useUser();
  const toast = useToast();
  const [checking, setChecking] = useState(false);
  const [bulk, setBulk] = useState<Server[] | null>(null);
  const navigate = useNavigate();
  const [items, setItems] = useState<Server[] | null>(null);
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "";
  const setStatus = (v: string) => setParams(v ? { status: v } : {}, { replace: true });
  const [q, setQ] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(() => {
    const p = new URLSearchParams();
    if (status) p.set("status", status);
    if (q.trim()) p.set("q", q.trim());
    api.get<{ items: Server[] }>("/api/v1/servers?" + p.toString()).then((r) => { setItems((prev) => sameOr(prev, r.items)); setError(""); })
      .catch((e) => setError(errorMessage(e, t, tryT)));
  }, [status, q, t, tryT]);
  useEffect(() => {
    const id = window.setTimeout(load, 200);
    return () => window.clearTimeout(id);
  }, [load]);
  // Status, helper actions and "last seen" stay current without reloading.
  usePolling(load, items?.some((s) => s.operation) ? 3000 : 15000);

  // Checks all servers in the background; the list shows the progress.
  const checkAll = async () => {
    setChecking(true);
    try {
      const r = await api.post<{ started: number }>("/api/v1/servers/health-check");
      toast(r.started > 0 ? t("servers.check_started", { n: r.started }) : t("servers.check_none"));
      load();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setChecking(false);
    }
  };
  const filtered = status !== "" || q.trim() !== "";
  return (
    <>
      <PageHeader title={t("nav.servers")}
        actions={<ActionBar label={t("nav.servers")} actions={[
          isOperator && !!items?.length && { key: "check", label: t("servers.check_all"), onClick: checkAll, busy: checking,
            disabled: items.some((s) => s.operation?.kind === "check") },
          isAdmin && !!items && helperTargets(items).length > 0 && { key: "helpers", label: t("helper.bulk.action_all", { n: helperTargets(items).length }),
            onClick: () => setBulk(helperTargets(items)), disabled: items.some((s) => s.operation) },
          isAdmin && { key: "add", label: t("servers.add"), to: "/servers/new", variant: "primary" },
        ]} />} />
      <div className="filters">
        <Select label={t("servers.status")} value={status} onChange={setStatus}
          options={[{ value: "", label: t("common.all") }, ...(["healthy", "warning", "error", "unknown"] as const).map((s) => ({ value: s, label: t(`status.${s}`) }))]} />
        <div className="field">
          <label htmlFor="server-search">{t("common.search")}</label>
          <input id="server-search" type="search" value={q} placeholder={t("servers.search_placeholder")} onChange={(e) => setQ(e.target.value)} />
        </div>
      </div>
      {error && <Alert kind="error">{error}</Alert>}
      {!items ? <Skeleton /> : items.length === 0 ? (
        filtered ? <p className="muted">{t("servers.no_match")}</p> : (
          <EmptyState title={t("servers.empty_title")} action={isAdmin ? <Link className="btn btn-primary" to="/servers/new">{t("servers.add")}</Link> : undefined}>
            {t("servers.empty_text")}
          </EmptyState>
        )
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>{t("servers.name")}</th><th>{t("servers.address")}</th><th>{t("servers.status")}</th>
                <th>{t("servers.system")}</th><th>{t("servers.last_seen")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((s) => (
                <tr key={s.id} className="row-link" onClick={() => navigate(`/servers/${s.id}`)}>
                  <td><Link to={`/servers/${s.id}`} onClick={(e) => e.stopPropagation()}>{s.name}</Link>
                    {s.privileged_session && <span className="tag tag-priv">{t("priv.active_short")}</span>}</td>
                  <td><code>{s.username}@{s.host}{s.ssh_port !== 22 ? ":" + s.ssh_port : ""}</code></td>
                  <td>
                    {s.operation ? <OperationBadge op={s.operation} /> : <>
                      <StatusBadge status={s.status} />
                      {s.status_code && <span className="muted small block">{tryT("code." + s.status_code) ?? s.status_code}</span>}
                    </>}
                  </td>
                  <td>{s.os_name ? `${s.os_name} ${s.os_version}` : "–"}<span className="muted small block">{s.architecture}</span></td>
                  <td><RelTime at={s.last_seen_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {bulk && <HelperBulkDialog servers={bulk} onClose={() => { setBulk(null); load(); }} onChanged={load} />}
    </>
  );
}
