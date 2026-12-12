import { useState } from "react";
import { api } from "../lib/api";
import { errorMessage, fieldErrors } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import type { Check, HostKey, PrivilegedInfo, Server } from "../lib/types";
import { Fingerprint } from "./Fingerprint";
import { Alert, Button, Checkbox, Field, Select } from "./ui";

function keyFile(type: string): string {
  if (type.includes("ed25519")) return "ed25519";
  if (type.includes("ecdsa")) return "ecdsa";
  return "rsa";
}

/**
 * Lets an administrator compare and trust a presented host key. For a
 * changed key both fingerprints are shown and the warning is explicit.
 */
export function HostKeyTrust({ server, presented, known, onTrusted }: {
  server: Server; presented: HostKey; known?: HostKey; onTrusted: (s: Server) => void;
}) {
  const { t, tryT } = useI18n();
  const [compared, setCompared] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const changed = !!known;

  const trust = async () => {
    setBusy(true);
    setError("");
    try {
      onTrusted(await api.post<Server>(`/api/v1/servers/${server.id}/host-key/trust`, { fingerprint: presented.fingerprint }));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={"hostkey" + (changed ? " hostkey-changed" : "")}>
      <Alert kind={changed ? "error" : "info"} title={changed ? t("hostkey.changed_title") : t("hostkey.unknown_title")}>
        {changed ? t("hostkey.changed_text") : t("hostkey.unknown_text", { host: server.host })}
      </Alert>
      {changed && (
        <div className="hostkey-row">
          <span className="muted">{t("hostkey.trusted")}</span>
          <Fingerprint value={known.fingerprint} tone="old" />
          <span className="muted small">{known.type}</span>
        </div>
      )}
      <div className="hostkey-row">
        <span className="muted">{changed ? t("hostkey.presented") : t("hostkey.fingerprint")}</span>
        <Fingerprint value={presented.fingerprint} tone="new" />
        <span className="muted small">{presented.type}</span>
      </div>
      <p className="small">{t("hostkey.compare_hint")}</p>
      <pre className="command">ssh-keygen -lf /etc/ssh/ssh_host_{keyFile(presented.type)}_key.pub</pre>
      {error && <Alert kind="error">{error}</Alert>}
      <Checkbox label={changed ? t("hostkey.confirm_changed") : t("hostkey.confirm")} checked={compared} onChange={setCompared} />
      <Button variant={changed ? "danger" : "primary"} disabled={!compared} busy={busy} onClick={trust}>
        {changed ? t("hostkey.retrust") : t("hostkey.trust")}
      </Button>
    </div>
  );
}

export function ChecksList({ checks }: { checks: Check[] }) {
  const { t, tryT } = useI18n();
  return (
    <ul className="checks">
      {checks.map((c) => (
        <li key={c.id} className={"check-" + c.status}>
          <span className="check-mark" aria-label={t(`check.status.${c.status}`)} />
          <span>{tryT("check." + c.id) ?? c.id}</span>
          {c.detail && <span className="muted small">{c.detail}</span>}
        </li>
      ))}
    </ul>
  );
}

/** Starts a privileged session (sudo, su or direct root login). */
export function PrivilegedForm({ server, onStarted }: {
  server: Server; onStarted: (r: { session: PrivilegedInfo; checks: Check[] }) => void;
}) {
  const { t, tryT } = useI18n();
  const [method, setMethod] = useState<"sudo" | "su" | "root">("sudo");
  const [sameUser, setSameUser] = useState(true);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [fields, setFields] = useState<Record<string, string>>({});

  const start = async () => {
    setBusy(true);
    setError("");
    setFields({});
    try {
      const r = await api.post<{ session: PrivilegedInfo; checks: Check[] }>(`/api/v1/servers/${server.id}/privileged-session`,
        { method, use_same_user: method === "sudo" && sameUser, username: method === "sudo" && !sameUser ? username : "", password });
      setPassword("");
      window.dispatchEvent(new Event("cbm:privileged-changed"));
      onStarted(r);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
      setPassword("");
    } finally {
      setBusy(false);
    }
  };

  const passwordLabel = method === "sudo" ? (sameUser ? t("priv.sudo_password_same", { user: server.username }) : t("priv.sudo_password_other"))
    : t("priv.root_password");

  return (
    <form className="priv-form" onSubmit={(e) => { e.preventDefault(); void start(); }}>
      <p>{t("priv.explain")}</p>
      <Select label={t("priv.method")} value={method} onChange={(v) => setMethod(v as typeof method)}
        options={[{ value: "sudo", label: t("priv.method_sudo") }, { value: "su", label: t("priv.method_su") }, { value: "root", label: t("priv.method_root") }]} />
      {method === "sudo" && (
        <Checkbox label={t("priv.same_user", { user: server.username })} checked={sameUser} onChange={setSameUser}
          hint={sameUser ? t("priv.same_user_hint") : t("priv.other_user_hint")} />
      )}
      {method === "sudo" && !sameUser && (
        <Field label={t("priv.admin_user")} value={username} onChange={(e) => setUsername(e.target.value)} error={fields.username} autoComplete="off" required />
      )}
      <Field label={passwordLabel} type="password" value={password} onChange={(e) => setPassword(e.target.value)}
        autoComplete="off" error={fields.password} hint={method === "sudo" && sameUser ? t("priv.nopasswd_hint") : undefined}
        required={!(method === "sudo" && sameUser)} />
      <Alert kind="info">{t("priv.memory_only")}</Alert>
      {error && <Alert kind="error">{error}</Alert>}
      <Button type="submit" variant="primary" busy={busy}>{t("priv.start")}</Button>
    </form>
  );
}
