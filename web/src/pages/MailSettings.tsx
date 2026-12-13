import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Alert, Button, Checkbox, Dialog, Facts, Field, Select } from "../components/ui";
import { useToast } from "../components/Toast";
import { api, ApiError } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { MailLogEntry, MailSettings, Settings } from "../lib/types";
import { SectionForm } from "./Settings";
import { ActionBar } from "../components/Overflow";

type Form = MailSettings & Record<string, unknown>;

/** Copies a value to the clipboard. */
export function CopyButton({ value }: { value: string }) {
  const { t } = useI18n();
  const [done, setDone] = useState(false);
  return (
    <Button type="button" className="btn-small" onClick={() => navigator.clipboard.writeText(value).then(() => { setDone(true); setTimeout(() => setDone(false), 1500); })}>
      {done ? t("mail.copied") : t("mail.copy")}
    </Button>
  );
}

export function CopyRow({ value, block }: { value: string; block?: boolean }) {
  return (
    <div className="copy-row">
      {block ? <pre className="code-block small">{value}</pre> : <code className="copy-value">{value}</code>}
      <CopyButton value={value} />
    </div>
  );
}

/**
 * Secret field: a stored secret is never shown; "Replace" opens the input.
 * Optional expiry date behind a checkbox.
 */
export function SecretField({ label, has, env, value, onChange, expires, onExpires, error }: {
  label: string; has: boolean; env: boolean; value: string | undefined; onChange: (v: string | undefined) => void;
  expires: string; onExpires: (v: string) => void; error?: string;
}) {
  const { t } = useI18n();
  const replacing = value !== undefined;
  return (
    <>
      {env ? (
        <div className="field"><label>{label}</label><div className="secret-row"><span className="secret-stored">{t("mail.secret_env")}</span></div></div>
      ) : has && !replacing ? (
        <div className="field">
          <label>{label}</label>
          <div className="secret-row">
            <span className="secret-stored">{t("mail.secret_stored")}</span>
            <Button type="button" className="btn-small" onClick={() => onChange("")}>{t("mail.secret_replace")}</Button>
          </div>
        </div>
      ) : (
        <Field label={label} type="password" autoComplete="new-password" value={value ?? ""} error={error}
          onChange={(e) => onChange(e.target.value)} />
      )}
      <Checkbox label={t("mail.secret_expiry")} checked={expires !== ""} onChange={(x) => onExpires(x ? new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10) : "")} />
      {expires !== "" && <Field label={t("mail.secret_expiry_date")} type="date" value={expires} onChange={(e) => onExpires(e.target.value)} />}
    </>
  );
}

function modeLabel(t: ReturnType<typeof useI18n>["t"], m: MailSettings) {
  return t(`mail.mode.${m.mode}`);
}

/** Status line of the saved settings. */
function MailStatus({ m }: { m: MailSettings }) {
  const { t, lang } = useI18n();
  const tag = m.mode === "live" ? "tag tag-ok" : m.mode === "simulation" ? "tag tag-warn" : "tag";
  let state = m.verified ? t("mail.state.verified", { at: formatDateTime(m.checked_at, lang) }) : t("mail.state.unverified");
  if (m.transport === "ms_account" && m.account_expired) state = t("mail.state.expired");
  return <span className="mail-status"><span className={tag} style={{ marginLeft: 0 }}>{modeLabel(t, m)}</span><span className="muted small" title={state}>{state}</span></span>;
}

/** Settings section "E-mail" of the central mail module. */
export function MailSection({ initial, onSaved }: { initial: MailSettings; onSaved: (s: Settings) => void }) {
  const { t, tryT } = useI18n();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<{ title: string; hint?: string; detail?: string } | null>(null);
  const [testOpen, setTestOpen] = useState(false);
  const [logOpen, setLogOpen] = useState(false);
  const [disconnect, setDisconnect] = useState(false);

  useEffect(() => {
    if (params.get("connected")) toast(t("mail.connected_ok"));
    const e = params.get("mail_error");
    if (e) setError({ title: tryT("mail.reason." + e) ?? t("mail.reason.MAIL_FAILED") });
    if (params.get("connected") || e) setParams({}, { replace: true });
  }, [params, setParams, t, tryT, toast]);

  const reload = async () => onSaved(await api.get<Settings>("/api/v1/settings"));
  const fail = (e: unknown) => {
    if (e instanceof ApiError && e.code === "MAIL_FAILED") {
      const reason = String(e.detail.reason ?? "MAIL_FAILED");
      setError({ title: tryT("mail.reason." + reason) ?? t("mail.reason.MAIL_FAILED"), hint: tryT("mail.hint." + reason), detail: e.message });
    } else {
      setError({ title: errorMessage(e, t, tryT) });
    }
  };
  const run = async (key: string, fn: () => Promise<unknown>, ok?: string) => {
    setBusy(key);
    setError(null);
    try {
      await fn();
      if (ok) toast(ok);
    } catch (e) {
      fail(e);
    } finally {
      setBusy("");
    }
  };
  const check = () => run("check", async () => { await api.post("/api/v1/mail/check", {}); await reload(); }, t("mail.check_ok"));
  const connect = () => run("connect", async () => {
    const r = await api.post<{ url: string }>("/api/v1/mail/connect", {});
    window.location.assign(r.url);
  });

  return (
    <>
      {error && (
        <Alert kind="error" title={error.title}>
          {error.hint && <p>{error.hint}</p>}
          {error.detail && <pre className="code-block small wrap">{error.detail}</pre>}
        </Alert>
      )}
      <SectionForm key="mail" section="mail" initial={initial as Form} onSaved={onSaved} status={<MailStatus m={initial} />}
        extra={(dirty) => (
          <ActionBar label={t("settings.tab.mail")} actions={[
            { key: "check", label: t("mail.check"), onClick: check, busy: busy === "check", disabled: dirty, title: dirty ? t("mail.save_first") : undefined, priority: 2 },
            { key: "test", label: t("mail.test"), onClick: () => setTestOpen(true), disabled: dirty, title: dirty ? t("mail.save_first") : undefined },
            { key: "log", label: t("mail.log_open"), onClick: () => setLogOpen(true) },
          ]} />
        )}>
        {(v, set, f, dirty) => (
          <>
            <Select label={t("mail.mode")} value={v.mode} onChange={(x) => set("mode", x as MailSettings["mode"])}
              options={(["off", "simulation", "live"] as const).map((x) => ({ value: x, label: t(`mail.mode.${x}`) }))}
              hint={!initial.verified ? t("mail.mode_live_hint") : undefined} />
            {f.mode && <p className="field-error">{tryT("fieldmsg." + f.mode) ?? f.mode}</p>}
            <Field label={t("mail.from_address")} value={v.from_address} error={f.from_address} placeholder="backup@example.org"
              disabled={v.transport === "ms_account" && v.account_connected} onChange={(e) => set("from_address", e.target.value)} />
            <Field label={t("mail.from_name")} value={v.from_name} error={f.from_name} onChange={(e) => set("from_name", e.target.value)} />
            <Checkbox label={t("mail.reply_to_enabled")} checked={v.reply_to_enabled} onChange={(x) => set("reply_to_enabled", x)} />
            {v.reply_to_enabled && <Field label={t("mail.reply_to")} value={v.reply_to} error={f.reply_to} onChange={(e) => set("reply_to", e.target.value)} />}
            <Select label={t("mail.transport")} value={v.transport} onChange={(x) => set("transport", x as MailSettings["transport"])}
              options={(["smtp", "m365_app", "ms_account"] as const).map((x) => ({ value: x, label: t(`mail.transport.${x}`) }))} />
            {v.transport === "smtp" && (
              <>
                <Field label={t("mail.smtp_host")} value={v.smtp_host} error={f.smtp_host} placeholder="smtp.example.org" onChange={(e) => set("smtp_host", e.target.value)} />
                <Field label={t("mail.smtp_port")} type="number" value={v.smtp_port} error={f.smtp_port} onChange={(e) => set("smtp_port", Number(e.target.value))} />
                <Select label={t("mail.smtp_encryption")} value={v.smtp_encryption} onChange={(x) => set("smtp_encryption", x as MailSettings["smtp_encryption"])}
                  options={(["starttls", "tls", "none"] as const).map((x) => ({ value: x, label: t(`mail.enc.${x}`) }))} />
                {v.smtp_encryption === "none" && <Alert kind="warning">{t("mail.enc_none_warning")}</Alert>}
                {f.smtp_encryption && <p className="field-error">{tryT("fieldmsg." + f.smtp_encryption) ?? f.smtp_encryption}</p>}
                <Checkbox label={t("mail.smtp_auth")} checked={v.smtp_auth} onChange={(x) => set("smtp_auth", x)} />
                {v.smtp_auth && (
                  <>
                    <Field label={t("mail.smtp_username")} value={v.smtp_username} error={f.smtp_username} autoComplete="off" onChange={(e) => set("smtp_username", e.target.value)} />
                    <SecretField label={t("mail.smtp_password")} has={v.has_smtp_password} env={v.smtp_password_env} value={v.smtp_password}
                      onChange={(x) => set("smtp_password", x)} expires={v.smtp_password_expires} onExpires={(x) => set("smtp_password_expires", x)} error={f.smtp_password_expires} />
                  </>
                )}
              </>
            )}
            {v.transport === "m365_app" && (
              <>
                <Field label={t("mail.app_tenant")} value={v.app_tenant} error={f.app_tenant} placeholder="00000000-0000-0000-0000-000000000000" onChange={(e) => set("app_tenant", e.target.value)} />
                <Field label={t("mail.client_id")} value={v.app_client_id} error={f.app_client_id} autoComplete="off" onChange={(e) => set("app_client_id", e.target.value)} />
                <SecretField label={t("mail.client_secret")} has={v.has_app_secret} env={v.app_secret_env} value={v.app_secret}
                  onChange={(x) => set("app_secret", x)} expires={v.app_secret_expires} onExpires={(x) => set("app_secret_expires", x)} error={f.app_secret_expires} />
                <Field label={t("mail.app_object_id")} value={v.app_object_id} error={f.app_object_id} autoComplete="off" onChange={(e) => set("app_object_id", e.target.value)} />
              </>
            )}
            {v.transport === "ms_account" && (
              <>
                <Select label={t("mail.account_type")} value={v.account_type} onChange={(x) => set("account_type", x as MailSettings["account_type"])}
                  options={(["organizations", "consumers", "common"] as const).map((x) => ({ value: x, label: t(`mail.account_type.${x}`) }))} />
                <Field label={t("mail.client_id")} value={v.account_client_id} error={f.account_client_id} autoComplete="off" onChange={(e) => set("account_client_id", e.target.value)} />
                <SecretField label={t("mail.client_secret")} has={v.has_account_secret} env={v.account_secret_env} value={v.account_secret}
                  onChange={(x) => set("account_secret", x)} expires={v.account_secret_expires} onExpires={(x) => set("account_secret_expires", x)} error={f.account_secret_expires} />
                <Select label={t("mail.account_route")} value={v.account_route}
                  onChange={(x) => {
                    set("account_route", x as MailSettings["account_route"]);
                    if (x === "smtp") set("account_smtp_host", v.account_type === "consumers" ? "smtp-mail.outlook.com" : "smtp.office365.com");
                  }}
                  options={(["graph", "smtp"] as const).map((x) => ({ value: x, label: t(`mail.route.${x}`) }))} />
                {v.account_route === "smtp" && <Field label={t("mail.smtp_host")} value={v.account_smtp_host} error={f.account_smtp_host} onChange={(e) => set("account_smtp_host", e.target.value)} />}
                {v.account_connected && v.account_route_linked && v.account_route_linked !== v.account_route && <Alert kind="warning">{t("mail.route_changed")}</Alert>}
                <div className="field">
                  <label>{t("mail.account")}</label>
                  <div className="secret-row">
                    {v.account_connected
                      ? <span className={v.account_expired ? "text-bad" : "secret-stored"}>{v.account_expired ? t("mail.state.expired") : t("mail.connected_as", { address: v.account_address })}</span>
                      : <span className="secret-stored">{t("mail.not_connected")}</span>}
                    <Button type="button" className="btn-small" busy={busy === "connect"} disabled={dirty} title={dirty ? t("mail.save_first") : undefined} onClick={connect}>
                      {v.account_connected ? t("mail.reconnect") : t("mail.connect")}
                    </Button>
                    {v.account_connected && <Button type="button" className="btn-small" variant="danger" onClick={() => setDisconnect(true)}>{t("mail.disconnect")}</Button>}
                  </div>
                </div>
              </>
            )}
            <div className="field">
              <label>{t("mail.log_retention")}</label>
              <div className="secret-row">
                <span className="secret-stored">{v.log_retention_days > 0 ? t("mail.log_retention_days", { n: v.log_retention_days }) : t("retention.permanent")}</span>
                <Link to="/settings/retention">{t("settings.tab.retention")}</Link>
              </div>
            </div>
          </>
        )}
      </SectionForm>
      {initial.transport !== "smtp" && <ProviderPanel m={initial} />}
      <TestMailDialog open={testOpen} onClose={() => setTestOpen(false)} mode={initial.mode} />
      <MailLogDialog open={logOpen} onClose={() => setLogOpen(false)} />
      <Dialog open={disconnect} title={t("mail.disconnect")} onClose={() => setDisconnect(false)}
        footer={<><Button onClick={() => setDisconnect(false)}>{t("common.cancel")}</Button>
          <Button variant="danger" busy={busy === "disconnect"} onClick={() => run("disconnect", async () => { await api.post("/api/v1/mail/disconnect", {}); setDisconnect(false); await reload(); })}>{t("mail.disconnect")}</Button></>}>
        <p>{t("mail.disconnect_confirm")}</p>
      </Dialog>
    </>
  );
}

/** "Set up at the provider": checklist with generated values. */
function ProviderPanel({ m }: { m: MailSettings }) {
  const { t } = useI18n();
  const name = "Cloud Backup Manager";
  const client = m.app_client_id || "<Client-ID>";
  const object = m.app_object_id || "<Object-ID>";
  const sender = m.from_address || "<sender@example.org>";
  const items: ReactNode[] = m.transport === "m365_app" ? [
    t("mail.setup.app_registration"),
    t("mail.setup.no_entra_permission"),
    <>{t("mail.setup.exchange")}<CopyRow block value={[
      "Connect-ExchangeOnline",
      `New-ServicePrincipal -AppId ${client} -ObjectId ${object} -DisplayName "${name}"`,
      `New-ManagementScope -Name "${name} Sender" -RecipientRestrictionFilter "PrimarySmtpAddress -eq '${sender}'"`,
      `New-ManagementRoleAssignment -App ${object} -Role "Application Mail.Send" -CustomResourceScope "${name} Sender"`,
      `Test-ServicePrincipalAuthorization -Identity "${name}" -Resource ${sender}`,
    ].join("\n")} /></>,
    t("mail.setup.object_id_note"),
  ] : [
    t(`mail.setup.account_registration.${m.account_type}`),
    <>{t("mail.setup.redirect")}{m.redirect_uri ? <CopyRow value={m.redirect_uri} /> : <span className="text-bad"> {t("mail.setup.no_external_url")}</span>}</>,
    t("mail.setup.client_secret"),
    <>{t(`mail.setup.permissions.${m.account_route}`)}<CopyRow value={m.account_route === "smtp" ? "SMTP.Send offline_access openid email" : "Mail.Send offline_access User.Read"} /></>,
    ...(m.account_route === "smtp" ? [t("mail.setup.smtp_auth")] : []),
    t("mail.setup.admin_consent"),
  ];
  return (
    <section className="panel provider-panel">
      <h2>{t("mail.setup.title")}</h2>
      <ol>{items.map((x, i) => <li key={i}>{x}</li>)}</ol>
    </section>
  );
}

function TestMailDialog({ open, onClose, mode }: { open: boolean; onClose: () => void; mode: MailSettings["mode"] }) {
  const { t, tryT } = useI18n();
  const toast = useToast();
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ title: string; hint?: string; detail?: string } | null>(null);
  useEffect(() => { if (open) setError(null); }, [open]);
  const send = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.post("/api/v1/mail/test", { to });
      toast(t("mail.test_sent"));
      onClose();
    } catch (e) {
      if (e instanceof ApiError && e.code === "MAIL_FAILED") {
        const reason = String(e.detail.reason ?? "MAIL_FAILED");
        setError({ title: tryT("mail.reason." + reason) ?? t("mail.reason.MAIL_FAILED"), hint: tryT("mail.hint." + reason), detail: e.message });
      } else {
        setError({ title: errorMessage(e, t, tryT) });
      }
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open={open} title={t("mail.test")} onClose={onClose}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" busy={busy} disabled={!to.includes("@")} onClick={send}>{t("mail.test_send")}</Button></>}>
      {error && <Alert kind="error" title={error.title}>{error.hint && <p>{error.hint}</p>}{error.detail && <pre className="code-block small wrap">{error.detail}</pre>}</Alert>}
      {mode !== "live" && <Alert kind="info">{t("mail.test_always_real")}</Alert>}
      <Field label={t("mail.test_to")} type="email" value={to} onChange={(e) => setTo(e.target.value)} autoFocus />
    </Dialog>
  );
}

type SortKey = "created_at" | "trigger" | "to" | "subject" | "status";

/** Mail log: sortable, searchable, filter by status and period. */
function MailLogDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t, tryT, lang } = useI18n();
  const triggerLabel = (e: MailLogEntry) => {
    if (e.trigger === "mail.check" || e.trigger === "mail.test") return t(`mail.kind.${e.kind}`);
    const event = e.trigger.startsWith("notification.") ? e.trigger.slice("notification.".length) : "";
    if (event) return `${t("mail.trigger.notification")}: ${tryT("notify.event." + event) ?? event}`;
    return tryT("mail.trigger." + e.trigger) ?? (e.trigger || t(`mail.kind.${e.kind}`));
  };
  const transportLabel = (x: string) => {
    const [base, route] = x.split("/");
    const label = tryT("mail.transport." + base) ?? base;
    return route ? `${label} · ${tryT("mail.route." + route) ?? route}` : label;
  };
  const [items, setItems] = useState<MailLogEntry[] | null>(null);
  const [status, setStatus] = useState("");
  const [period, setPeriod] = useState("7");
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: "created_at", desc: true });
  const [detail, setDetail] = useState<MailLogEntry | null>(null);
  useEffect(() => {
    if (!open) return;
    setItems(null);
    api.get<{ items: MailLogEntry[] }>("/api/v1/mail/log").then((r) => setItems(r.items)).catch(() => setItems([]));
  }, [open]);
  const rows = useMemo(() => {
    const since = period === "all" ? 0 : Date.now() - Number(period) * 864e5;
    const needle = q.trim().toLowerCase();
    const list = (items ?? []).filter((e) => (!status || e.status === status) && new Date(e.created_at).getTime() >= since &&
      (!needle || [triggerLabel(e), e.subject, (e.to ?? []).join(" "), e.username, e.response].join(" ").toLowerCase().includes(needle)));
    const val = (e: MailLogEntry) => (sort.key === "to" ? (e.to ?? []).join(", ") : String(e[sort.key]));
    return list.sort((a, b) => (val(a) < val(b) ? -1 : val(a) > val(b) ? 1 : 0) * (sort.desc ? -1 : 1));
  }, [items, status, period, q, sort]);
  const th = (key: SortKey, label: string) => (
    <th className="sortable" aria-sort={sort.key === key ? (sort.desc ? "descending" : "ascending") : "none"}
      onClick={() => setSort((s) => ({ key, desc: s.key === key ? !s.desc : false }))}>{label}{sort.key === key ? (sort.desc ? " ↓" : " ↑") : ""}</th>
  );
  return (
    <>
      <Dialog open={open} title={t("mail.log")} onClose={onClose} xl footer={<Button onClick={onClose}>{t("common.close")}</Button>}>
        <div className="mail-log-filters">
          <Select label={t("mail.log.status")} value={status} onChange={setStatus}
            options={[{ value: "", label: t("common.all") }, ...(["sent", "simulated", "not_sent", "queued", "failed"] as const).map((x) => ({ value: x, label: t(`mail.status.${x}`) }))]} />
          <Select label={t("mail.log.period")} value={period} onChange={setPeriod}
            options={[{ value: "1", label: t("mail.log.period_1") }, { value: "7", label: t("mail.log.period_7") }, { value: "30", label: t("mail.log.period_30") }, { value: "all", label: t("common.all") }]} />
          <Field label={t("common.search")} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        {items === null ? <p className="muted">…</p> : rows.length === 0 ? <p className="muted">{items.length === 0 ? t("mail.log.empty") : t("mail.log.no_match")}</p> : (
          <div className="table-wrap"><table className="table">
            <thead><tr>{th("created_at", t("mail.log.time"))}{th("trigger", t("mail.log.trigger"))}{th("to", t("mail.log.to"))}{th("subject", t("mail.log.subject"))}{th("status", t("mail.log.status"))}</tr></thead>
            <tbody>{rows.map((e) => (
              <tr key={e.id} className="row-link" onClick={() => setDetail(e)}>
                <td className="muted">{formatDateTime(e.created_at, lang)}</td>
                <td className="truncate" title={e.trigger}>{triggerLabel(e)}</td>
                <td className="truncate" title={(e.to ?? []).join(", ")}>{(e.to ?? []).join(", ") || "–"}</td>
                <td className="truncate" title={e.subject}>{e.subject || "–"}</td>
                <td><span className={e.status === "sent" ? "tag tag-ok" : e.status === "failed" ? "tag tag-bad" : e.status === "queued" || e.status === "simulated" ? "tag tag-warn" : "tag"} style={{ marginLeft: 0 }}>{t(`mail.status.${e.status}`)}</span></td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </Dialog>
      <Dialog open={!!detail} title={t("mail.log.details")} onClose={() => setDetail(null)} wide footer={<Button onClick={() => setDetail(null)}>{t("common.close")}</Button>}>
        {detail && <Facts items={[
          [t("mail.log.time"), formatDateTime(detail.created_at, lang)],
          [t("mail.log.kind"), t(`mail.kind.${detail.kind}`)],
          [t("mail.log.trigger"), triggerLabel(detail)],
          [t("mail.log.user"), detail.username || t("mail.log.system")],
          [t("mail.log.from"), detail.from_name ? `${detail.from_name} <${detail.from_address}>` : detail.from_address || "–"],
          [t("mail.log.to"), detail.to.join(", ") || "–"],
          [t("mail.log.cc"), detail.cc.join(", ") || "–"],
          [t("mail.log.bcc"), detail.bcc.join(", ") || "–"],
          [t("mail.reply_to"), detail.reply_to || "–"],
          [t("mail.log.subject"), detail.subject || "–"],
          [t("mail.log.message_id"), detail.message_id ? <code>{detail.message_id}</code> : "–"],
          [t("mail.transport"), transportLabel(detail.transport)],
          [t("mail.mode"), detail.mode ? t(`mail.mode.${detail.mode as "off"}`) : "–"],
          [t("mail.log.status"), t(`mail.status.${detail.status}`)],
          [t("mail.log.attempts"), String(detail.attempts)],
          [t("mail.log.response"), detail.response ? <pre className="code-block small wrap">{detail.response}</pre> : "–"],
          [t("mail.log.attachments"), detail.attachments.length ? `${detail.attachments.length}: ${detail.attachments.join(", ")}` : "0"],
        ]} />}
      </Dialog>
    </>
  );
}
