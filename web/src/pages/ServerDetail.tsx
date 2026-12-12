import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Fingerprint } from "../components/Fingerprint";
import { DockerOverview } from "../components/Docker";
import { HelperPanel } from "../components/HelperPanel";
import { HostKeyTrust, PrivilegedForm } from "../components/ServerParts";
import { Alert, Button, Dialog, Facts, Field, KeyInput, PageHeader, Select, Spinner, StatusBadge, Skeleton, RelTime, WithRelTime, OperationBadge } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { errorMessage, fieldErrors } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { sameOr, usePolling } from "../lib/live";
import { useUser } from "../lib/session";
import type { ConnectionResult, Server } from "../lib/types";
import { AuditLine } from "./Activity";
import { useToast } from "../components/Toast";
import { ActionBar, TabBar } from "../components/Overflow";
import type { AuditEntry } from "../lib/types";

type Tab = "overview" | "connection" | "helper" | "docker" | "activity";

export function ServerDetailPage() {
  const { id = "" } = useParams();
  const { t, tryT, lang } = useI18n();
  const { isAdmin, isOperator } = useUser();
  const navigate = useNavigate();
  const [server, setServer] = useState<Server | null>(null);
  const [tab, setTab] = useState<Tab>("overview");
  const [error, setError] = useState("");
  const toast = useToast();
  const [busy, setBusy] = useState("");
  const [conn, setConn] = useState<ConnectionResult | null>(null);
  const [dialog, setDialog] = useState<"" | "edit" | "credentials" | "delete" | "privileged">("");
  const [notFound, setNotFound] = useState(false);

  const load = useCallback(() => {
    api.get<Server>(`/api/v1/servers/${id}`).then((s) => setServer((prev) => sameOr(prev, s))).catch((e) => {
      if (e instanceof ApiError && e.status === 404) setNotFound(true);
      else setError(errorMessage(e, t, tryT));
    });
  }, [id, t, tryT]);
  useEffect(load, [load]);
  // Status, running helper actions and the privileged session stay current.
  usePolling(load, server?.operation ? 3000 : 15000);

  if (notFound) return <Alert kind="error" title={t("servers.not_found")}><Link to="/servers">{t("nav.servers")}</Link></Alert>;
  if (!server) return error ? <Alert kind="error">{error}</Alert> : <Skeleton />;

  const run = async (name: string, fn: () => Promise<void>) => {
    setBusy(name);
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy("");
    }
  };

  const healthCheck = () => run("health", async () => {
    setServer(await api.post<Server>(`/api/v1/servers/${id}/health-check`));
    toast(t("detail.health_done"));
  });
  const testConnection = () => run("test", async () => {
    const r = await api.post<ConnectionResult>(`/api/v1/servers/${id}/test-connection`);
    setConn(r);
    setServer(r.server);
    if (r.result === "CONNECTED") toast(t("wizard.connected"));
    else if (r.result.startsWith("SSH_HOST_KEY")) setTab("connection");
  });
  const endPrivileged = () => run("end", async () => {
    await api.del(`/api/v1/servers/${id}/privileged-session`);
    window.dispatchEvent(new Event("cbm:privileged-changed"));
    load();
  });

  const needsTrust = !server.host_key_fingerprint;
  const priv = server.privileged_session;
  return (
    <>
      <PageHeader title={server.name}
        subtitle={<><code>{server.username}@{server.host}:{server.ssh_port}</code>{server.description && <> – {server.description}</>}</>}
        actions={<ActionBar label={server.name} actions={[
          isOperator && { key: "check", label: t("detail.health_check"), onClick: healthCheck, busy: busy === "health" || server.operation?.kind === "check",
            disabled: needsTrust || !!server.operation, priority: 2 },
          isAdmin && { key: "test", label: t("detail.test_connection"), onClick: testConnection, busy: busy === "test" },
          isAdmin && server.setup_state === "ready" && { key: "job", label: t("detail.create_job"), to: `/jobs/new?server=${server.id}`, variant: "primary" },
          isAdmin && !priv && !needsTrust && { key: "priv", label: t("priv.start"), onClick: () => setDialog("privileged") },
        ]} />} />
      <div className="status-strip">
        {server.operation ? <OperationBadge op={server.operation} /> : <>
          <StatusBadge status={server.status} />
          <span>{tryT("code." + server.status_code) ?? server.status_message}</span>
        </>}
        <span className="muted">{t("servers.last_seen")}: <RelTime at={server.last_seen_at} /></span>
      </div>
      {error && <Alert kind="error">{error}</Alert>}
      {isAdmin && priv && (
        <div className="priv-inline">
          <span className="priv-lock" aria-hidden="true" />
          <span><WithRelTime at={priv.expires_at}>{(when) => t("priv.active_detail", { method: t(`priv.method_${priv.method}`), user: priv.username, when })}</WithRelTime></span>
          <Button variant="ghost" onClick={endPrivileged} busy={busy === "end"}>{t("priv.end")}</Button>
        </div>
      )}
      <TabBar label={server.name} active={tab} onSelect={(k) => setTab(k as Tab)}
        tabs={(["overview", "connection", "helper", "docker", "activity"] as Tab[]).map((x) => ({ key: x, label: t(`detail.tab.${x}`) }))} />
      {tab === "overview" && (
        <section className="panel">
          <Facts items={[
            [t("servers.system"), `${server.os_name} ${server.os_version}`.trim() || "–"],
            [t("servers.kernel"), server.kernel || "–"],
            [t("servers.architecture"), server.architecture || "–"],
            [t("servers.docker"), server.docker_detected == null ? "–" : server.docker_detected ? server.docker_version || t("common.yes") : t("common.no")],
            [t("servers.systemd"), server.systemd_detected == null ? "–" : server.systemd_detected ? t("common.yes") : t("common.no")],
            [t("servers.sudo"), server.sudo_detected == null ? "–" : server.sudo_detected ? t("common.yes") : t("common.no")],
            [t("servers.clock_drift"), server.clock_drift_seconds == null ? "–" : t("servers.seconds", { n: server.clock_drift_seconds })],
            [t("servers.last_health"), formatDateTime(server.last_health_check_at, lang)],
            [t("servers.created"), formatDateTime(server.created_at, lang)],
          ]} />
          {isAdmin && (
            <div className="form-actions form-actions-left">
              <Button onClick={() => setDialog("edit")}>{t("detail.edit")}</Button>
              <Button variant="danger" onClick={() => setDialog("delete")}>{t("detail.delete")}</Button>
            </div>
          )}
        </section>
      )}
      {tab === "connection" && (
        <section className="panel">
          {conn?.result === "SSH_HOST_KEY_UNKNOWN" && conn.host_key && isAdmin && (
            <HostKeyTrust server={server} presented={conn.host_key} onTrusted={(s) => { setConn(null); setServer(s); void testConnection(); }} />
          )}
          {conn?.result === "SSH_HOST_KEY_CHANGED" && conn.host_key && isAdmin && (
            <HostKeyTrust server={server} presented={conn.host_key} known={conn.known_host_key}
              onTrusted={(s) => { setConn(null); setServer(s); void testConnection(); }} />
          )}
          {needsTrust && !conn && <Alert kind="warning">{t("detail.no_host_key")}</Alert>}
          <Facts items={[
            [t("servers.host"), server.host],
            [t("servers.port"), String(server.ssh_port)],
            [t("servers.ssh_user"), server.username],
            [t("servers.auth_type"), server.auth_type === "password" ? t("servers.auth_password") : t("servers.auth_key") + (server.has_key_passphrase ? " + " + t("servers.key_passphrase") : "")],
            [t("hostkey.fingerprint"), server.host_key_fingerprint ? <Fingerprint value={server.host_key_fingerprint} /> : "–"],
            [t("hostkey.type"), server.host_key_type || "–"],
            [t("hostkey.trusted_at"), server.host_key_trusted_at ? `${formatDateTime(server.host_key_trusted_at, lang)} (${server.host_key_trusted_by})` : "–"],
          ]} />
          {isAdmin && (
            <div className="form-actions form-actions-left">
              <Button onClick={() => setDialog("credentials")} disabled={needsTrust}>{t("detail.replace_credentials")}</Button>
            </div>
          )}
        </section>
      )}
      {tab === "helper" && (
        <section className="panel">
          {!isAdmin ? <p className="muted">{t("helper.admin_only")}</p> : needsTrust ? <Alert kind="warning">{t("detail.no_host_key")}</Alert> :
            <HelperPanel server={server} onChanged={setServer} />}
        </section>
      )}
      {tab === "docker" && (
        <section className="panel">
          {server.setup_state !== "ready" ? <p className="muted">{t("docker.helper_needed")}</p> : <DockerOverview server={server} canScan={isAdmin && !!priv} />}
          {server.setup_state === "ready" && isAdmin && !priv && <p className="muted small">{t("docker.priv_needed")}</p>}
        </section>
      )}
      {tab === "activity" && <ServerActivity id={server.id} />}

      {dialog === "edit" && <EditDialog server={server} onClose={() => setDialog("")} onSaved={(s) => { setServer(s); setDialog(""); }} />}
      {dialog === "credentials" && <CredentialsDialog server={server} onClose={() => setDialog("")}
        onSaved={(r) => { setServer(r.server); setDialog(""); toast(t("detail.credentials_replaced")); }} />}
      {dialog === "delete" && (
        <DeleteDialog server={server} onClose={() => setDialog("")} onDeleted={() => navigate("/servers")} />
      )}
      <Dialog open={dialog === "privileged"} title={t("priv.start")} onClose={() => setDialog("")}>
        <PrivilegedForm server={server} onStarted={() => { setDialog(""); toast(t("priv.started")); load(); }} />
      </Dialog>
    </>
  );
}

function ServerActivity({ id }: { id: string }) {
  const { t } = useI18n();
  const [items, setItems] = useState<AuditEntry[] | null>(null);
  useEffect(() => {
    api.get<{ items: AuditEntry[] }>(`/api/v1/audit?entity_type=server&entity_id=${encodeURIComponent(id)}&limit=50`)
      .then((r) => setItems(r.items)).catch(() => setItems([]));
  }, [id]);
  if (!items) return <Spinner />;
  return (
    <section className="panel">
      {items.length === 0 ? <p className="muted">{t("activity.empty")}</p> : <ul className="audit-list">{items.map((e) => <AuditLine key={e.id} entry={e} />)}</ul>}
    </section>
  );
}

function EditDialog({ server, onClose, onSaved }: { server: Server; onClose: () => void; onSaved: (s: Server) => void }) {
  const { t, tryT } = useI18n();
  const [f, setF] = useState({ name: server.name, description: server.description, host: server.host, ssh_port: String(server.ssh_port) });
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const endpointChanged = f.host.trim().toLowerCase() !== server.host.toLowerCase() || Number(f.ssh_port) !== server.ssh_port;
  const save = async () => {
    setBusy(true);
    setError("");
    try {
      onSaved(await api.patch<Server>(`/api/v1/servers/${server.id}`, { ...f, host: f.host.trim(), ssh_port: Number(f.ssh_port) }));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open title={t("detail.edit")} onClose={onClose}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" form="edit-server" type="submit" busy={busy}>{t("common.save")}</Button></>}>
      <form id="edit-server" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        {error && <Alert kind="error">{error}</Alert>}
        <Field label={t("servers.name")} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} error={fields.name} required />
        <Field label={t("servers.description")} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} error={fields.description} />
        <div className="field-row">
          <Field label={t("servers.host")} value={f.host} onChange={(e) => setF({ ...f, host: e.target.value })} error={fields.host} className="grow" required />
          <Field label={t("servers.port")} value={f.ssh_port} inputMode="numeric" onChange={(e) => setF({ ...f, ssh_port: e.target.value })} error={fields.ssh_port} />
        </div>
        {endpointChanged && <Alert kind="warning">{t("detail.endpoint_warning")}</Alert>}
      </form>
    </Dialog>
  );
}

function CredentialsDialog({ server, onClose, onSaved }: { server: Server; onClose: () => void; onSaved: (r: ConnectionResult) => void }) {
  const { t, tryT } = useI18n();
  const [f, setF] = useState({ username: server.username, auth_type: server.auth_type as string, password: "", private_key: "", key_passphrase: "" });
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true);
    setError("");
    setFields({});
    try {
      const r = await api.put<ConnectionResult>(`/api/v1/servers/${server.id}/credentials`, f);
      if (r.result !== "CONNECTED") setError(tryT("error." + r.result) ?? r.message);
      else onSaved(r);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
    } finally {
      setBusy(false);
      setF((x) => ({ ...x, password: "", key_passphrase: "" }));
    }
  };
  return (
    <Dialog open title={t("detail.replace_credentials")} onClose={onClose}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" form="cred-form" type="submit" busy={busy}>{t("detail.test_and_save")}</Button></>}>
      <form id="cred-form" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <p>{t("detail.credentials_text")}</p>
        {error && <Alert kind="error">{error}</Alert>}
        <Field label={t("servers.ssh_user")} value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} error={fields.username} required />
        <Select label={t("servers.auth_type")} value={f.auth_type} onChange={(v) => setF({ ...f, auth_type: v })}
          options={[{ value: "password", label: t("servers.auth_password") }, { value: "ssh_key", label: t("servers.auth_key") }]} />
        {f.auth_type === "password" ? (
          <Field label={t("login.password")} type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} error={fields.password} autoComplete="off" required />
        ) : (
          <>
            <KeyInput label={t("servers.private_key")} value={f.private_key} onChange={(v) => setF({ ...f, private_key: v })} error={fields.private_key} required />
            <Field label={t("servers.key_passphrase")} type="password" value={f.key_passphrase} onChange={(e) => setF({ ...f, key_passphrase: e.target.value })} error={fields.key_passphrase} autoComplete="off" />
          </>
        )}
      </form>
    </Dialog>
  );
}

function DeleteDialog({ server, onClose, onDeleted }: { server: Server; onClose: () => void; onDeleted: () => void }) {
  const { t, tryT } = useI18n();
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const del = async () => {
    setBusy(true);
    try {
      await api.del(`/api/v1/servers/${server.id}`);
      onDeleted();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open title={t("detail.delete")} onClose={onClose}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="danger" disabled={confirm !== server.name} busy={busy} onClick={del}>{t("detail.delete_confirm_button")}</Button></>}>
      <p>{t("detail.delete_text")}</p>
      {error && <Alert kind="error">{error}</Alert>}
      <Field label={t("detail.delete_type_name", { name: server.name })} value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off" />
    </Dialog>
  );
}
