import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { HelperPanel } from "../components/HelperPanel";
import { ChecksList, HostKeyTrust, PrivilegedForm } from "../components/ServerParts";
import { Alert, Button, Facts, Field, KeyInput, PageHeader, Select } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage, fieldErrors } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import type { Check, ConnectionResult, Server } from "../lib/types";

const steps = ["basics", "credentials", "connection", "privileged"] as const;
type Step = (typeof steps)[number];

export function ServerWizardPage() {
  const { t, tryT } = useI18n();
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>("basics");
  const [form, setForm] = useState({ name: "", description: "", host: "", ssh_port: "22", username: "",
    auth_type: "password" as "password" | "ssh_key", password: "", private_key: "", key_passphrase: "" });
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [server, setServer] = useState<Server | null>(null);
  const [conn, setConn] = useState<ConnectionResult | null>(null);
  const [checks, setChecks] = useState<Check[] | null>(null);

  const set = (k: keyof typeof form, v: string) => setForm((f) => ({ ...f, [k]: v }));
  const idx = steps.indexOf(step);

  const validateBasics = () => {
    const f: Record<string, string> = {};
    if (!form.name.trim()) f.name = t("common.required");
    if (!form.host.trim() || /\s/.test(form.host.trim())) f.host = t("servers.host_rule");
    const port = Number(form.ssh_port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) f.ssh_port = t("servers.port_rule");
    setFields(f);
    return Object.keys(f).length === 0;
  };

  const create = async () => {
    setBusy(true);
    setError("");
    setFields({});
    try {
      const body = { name: form.name, description: form.description, host: form.host.trim(), ssh_port: Number(form.ssh_port),
        username: form.username.trim(), auth_type: form.auth_type, password: form.auth_type === "password" ? form.password : "",
        private_key: form.auth_type === "ssh_key" ? form.private_key : "", key_passphrase: form.auth_type === "ssh_key" ? form.key_passphrase : "" };
      const { name: _n, description: _d, host: _h, ssh_port: _p, ...credentials } = body;
      const s = server
        ? (await api.put<ConnectionResult>(`/api/v1/servers/${server.id}/credentials`, credentials)).server
        : await api.post<Server>("/api/v1/servers", body);
      setForm((f) => ({ ...f, password: "", private_key: "", key_passphrase: "" }));
      setServer(s);
      setStep("connection");
      await test(s);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      const fe = fieldErrors(e);
      setFields(fe);
      if (fe.name || fe.host || fe.ssh_port) setStep("basics");
    } finally {
      setBusy(false);
    }
  };

  const test = async (s: Server) => {
    setBusy(true);
    setError("");
    try {
      const r = await api.post<ConnectionResult>(`/api/v1/servers/${s.id}/test-connection`);
      setConn(r);
      setServer(r.server);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };

  const connected = conn?.result === "CONNECTED";
  return (
    <>
      <PageHeader title={t("wizard.title")} />
      <div className="wizard-layout">
      <ol className="stepper" aria-label={t("setup.progress")}>
        {steps.map((s, i) => (
          <li key={s} className={i < idx ? "done" : i === idx ? "current" : ""} aria-current={i === idx ? "step" : undefined}>{t(`wizard.step.${s}`)}</li>
        ))}
      </ol>
      <div className="wizard-main">
      <section className="panel panel-narrow">
        {error && <Alert kind="error">{error}</Alert>}
        {step === "basics" && (
          <form onSubmit={(e) => { e.preventDefault(); if (validateBasics()) setStep("credentials"); }}>
            <Field label={t("servers.name")} value={form.name} onChange={(e) => set("name", e.target.value)} error={fields.name} required autoFocus />
            <Field label={t("servers.description")} value={form.description} onChange={(e) => set("description", e.target.value)} error={fields.description} />
            <div className="field-row">
              <Field label={t("servers.host")} value={form.host} onChange={(e) => set("host", e.target.value)} error={fields.host}
                placeholder="backup01.example.net" required className="grow" />
              <Field label={t("servers.port")} value={form.ssh_port} inputMode="numeric" onChange={(e) => set("ssh_port", e.target.value)} error={fields.ssh_port} />
            </div>
            <div className="form-actions">
              <Link className="btn btn-secondary" to="/servers">{t("common.cancel")}</Link>
              <Button type="submit" variant="primary">{t("common.next")}</Button>
            </div>
          </form>
        )}
        {step === "credentials" && (
          <form onSubmit={(e) => { e.preventDefault(); void create(); }}>
            <p>{t("wizard.credentials_text")}</p>
            <Field label={t("servers.ssh_user")} value={form.username} onChange={(e) => set("username", e.target.value)} error={fields.username}
              autoComplete="off" required autoFocus />
            <Select label={t("servers.auth_type")} value={form.auth_type} onChange={(v) => set("auth_type", v)}
              options={[{ value: "password", label: t("servers.auth_password") }, { value: "ssh_key", label: t("servers.auth_key") }]} />
            {form.auth_type === "password" ? (
              <Field label={t("login.password")} type="password" value={form.password} onChange={(e) => set("password", e.target.value)}
                error={fields.password} autoComplete="off" required />
            ) : (
              <>
                <KeyInput label={t("servers.private_key")} value={form.private_key} onChange={(v) => set("private_key", v)}
                  error={fields.private_key} required />
                <Field label={t("servers.key_passphrase")} type="password" value={form.key_passphrase}
                  onChange={(e) => set("key_passphrase", e.target.value)} error={fields.key_passphrase} autoComplete="off" hint={t("servers.key_passphrase_hint")} />
              </>
            )}
            <Alert kind="info">{t("wizard.encrypted_note")}</Alert>
            <div className="form-actions">
              <Button type="button" onClick={() => setStep("basics")} disabled={busy || !!server}>{t("common.back")}</Button>
              <Button type="submit" variant="primary" busy={busy}>{t("wizard.save_and_test")}</Button>
            </div>
          </form>
        )}
        {step === "connection" && server && (
          <div>
            {busy && !conn && <p>{t("wizard.testing")}</p>}
            {conn && conn.result === "SSH_HOST_KEY_UNKNOWN" && conn.host_key && (
              <HostKeyTrust server={server} presented={conn.host_key} onTrusted={(s) => { setServer(s); void test(s); }} />
            )}
            {conn && conn.result === "SSH_HOST_KEY_CHANGED" && conn.host_key && (
              <HostKeyTrust server={server} presented={conn.host_key} known={conn.known_host_key} onTrusted={(s) => { setServer(s); void test(s); }} />
            )}
            {conn && connected && (
              <>
                <Alert kind="success" title={t("wizard.connected")}>{t("wizard.connected_text")}</Alert>
                <Facts items={[
                  [t("servers.system"), `${server.os_name} ${server.os_version}`.trim() || "–"],
                  [t("servers.kernel"), server.kernel || "–"],
                  [t("servers.architecture"), server.architecture || "–"],
                  [t("servers.docker"), server.docker_detected ? t("common.yes") : t("common.no")],
                  [t("servers.sudo"), server.sudo_detected ? t("common.yes") : t("common.no")],
                ]} />
              </>
            )}
            {conn && !connected && !conn.result.startsWith("SSH_HOST_KEY") && (
              <Alert kind="error" title={tryT("error." + conn.result) ?? conn.result}>{t("wizard.fix_hint")}</Alert>
            )}
            <div className="form-actions">
              {conn && !connected && !conn.result.startsWith("SSH_HOST_KEY") && (
                <>
                  <Button onClick={() => { setConn(null); setStep("credentials"); }}>{t("wizard.change_credentials")}</Button>
                  <Button onClick={() => test(server)} busy={busy}>{t("wizard.retry")}</Button>
                </>
              )}
              {connected && <Button variant="primary" onClick={() => setStep("privileged")}>{t("common.next")}</Button>}
            </div>
          </div>
        )}
        {step === "privileged" && server && (
          <div>
            {!server.privileged_session ? (
              <>
                {checks && <ChecksList checks={checks} />}
                <PrivilegedForm server={server} onStarted={(r) => {
                  setChecks(r.checks);
                  api.get<Server>(`/api/v1/servers/${server.id}`).then(setServer).catch(() => undefined);
                }} />
              </>
            ) : (
              <>
                <p>{t("wizard.helper_text")}</p>
                {checks && <details className="details"><summary>{t("wizard.preflight")}</summary><ChecksList checks={checks} /></details>}
                <HelperPanel server={server} onChanged={setServer} compact />
              </>
            )}
            <div className="form-actions">
              <Button variant={server.setup_state === "ready" ? "primary" : "secondary"} onClick={() => navigate(`/servers/${server.id}`)}>
                {server.setup_state === "ready" ? t("wizard.finish") : t("wizard.skip")}
              </Button>
            </div>
          </div>
        )}
      </section>
      </div>
      </div>
    </>
  );
}
