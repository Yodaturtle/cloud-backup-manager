import { useCallback, useEffect, useState } from "react";
import { Menu } from "../components/Menu";
import { useToast } from "../components/Toast";
import { Alert, Button, Dialog, Field, Select, Skeleton, RelTime } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage, fieldErrors } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import { useUser } from "../lib/session";
import type { Role, User } from "../lib/types";

const roles: Role[] = ["administrator", "operator", "viewer"];

export function UsersSection() {
  const { t, tryT } = useI18n();
  const { user: me } = useUser();
  const [items, setItems] = useState<User[] | null>(null);
  const [error, setError] = useState("");
  const toast = useToast();
  const [editing, setEditing] = useState<User | "new" | null>(null);
  const [resetting, setResetting] = useState<User | null>(null);

  const load = useCallback(() => {
    api.get<{ items: User[] }>("/api/v1/users").then((r) => setItems(r.items)).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [t, tryT]);
  useEffect(load, [load]);

  const act = async (fn: () => Promise<unknown>, msg: string) => {
    setError("");
    try {
      await fn();
      toast(msg);
      load();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    }
  };

  if (!items) return <Skeleton />;
  return (
    <section className="panel panel-flush">
      <div className="panel-head">
        <h2>{t("settings.tab.users")}</h2>
        <Button variant="primary" onClick={() => setEditing("new")}>{t("users.add")}</Button>
      </div>
      {error && <div className="panel-pad"><Alert kind="error">{error}</Alert></div>}
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>{t("users.display_name")}</th><th>{t("users.role")}</th><th>{t("users.state")}</th><th>{t("users.last_login")}</th><th>{t("users.passkeys")}</th><th><span className="sr-only">{t("common.actions")}</span></th></tr></thead>
          <tbody>
            {items.map((u) => (
              <tr key={u.id} className="row-link" onClick={() => setEditing(u)}>
                <td>
                  <span className="cell-title">{u.display_name}{u.sso && <span className="tag tag-accent" title={t("users.sso_hint")}>{t("users.sso")}</span>}
                    {u.emergency && <span className="tag tag-warn" title={t("users.emergency_hint")}>{t("users.emergency")}</span>}
                    {u.orphaned_since && <span className="tag tag-bad" title={u.orphan_reason ? t(`users.orphan.${u.orphan_reason}`) : undefined}>{t("users.no_access")}</span>}</span>
                  <span className="cell-sub">{u.username}{u.id === me?.id ? " · " + t("users.you") : ""}</span>
                </td>
                <td>{tryT("role." + u.role)}</td>
                <td>
                  {u.enabled ? <span className="pill pill-ok">{t("users.enabled")}</span> : <span className="pill">{t("users.disabled")}</span>}
                  {u.must_change_password && <span className="cell-sub">{t("users.must_change")}</span>}
                </td>
                <td className="muted"><RelTime at={u.last_login_at} /></td>
                <td className="muted">{u.passkey_count}</td>
                <td className="row-actions" onClick={(e) => e.stopPropagation()}>
                  <Button variant="ghost" className="btn-small" onClick={() => setEditing(u)}>{t("common.edit")}</Button>
                  <Menu label={t("common.actions")} items={[
                    { label: t("users.reset_password"), onSelect: () => setResetting(u), hidden: u.id === me?.id || u.sso },
                    { label: t("users.make_emergency"), hidden: u.emergency || u.sso || u.role !== "administrator" || !u.enabled,
                      onSelect: () => { if (window.confirm(t("users.make_emergency_confirm", { name: u.username }))) void act(() => api.patch(`/api/v1/users/${u.id}`, { emergency: true }), t("common.saved")); } },
                    { label: t("users.revoke"), onSelect: () => act(() => api.post(`/api/v1/users/${u.id}/revoke-sessions`), t("users.sessions_revoked")), hidden: u.id === me?.id },
                    { label: t("common.delete"), danger: true, hidden: u.id === me?.id, onSelect: () => {
                      if (window.confirm(t("users.delete_confirm", { name: u.username }))) void act(() => api.del(`/api/v1/users/${u.id}`), t("users.deleted"));
                    } },
                  ]} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {editing && <UserDialog user={editing === "new" ? null : editing} self={editing !== "new" && editing.id === me?.id}
        onClose={() => setEditing(null)} onSaved={() => { setEditing(null); toast(t("common.saved")); load(); }} />}
      {resetting && <ResetDialog user={resetting} onClose={() => setResetting(null)}
        onDone={() => { setResetting(null); toast(t("users.password_reset_done")); load(); }} />}
    </section>
  );
}

function UserDialog({ user, self, onClose, onSaved }: { user: User | null; self: boolean; onClose: () => void; onSaved: () => void }) {
  const { t, tryT } = useI18n();
  const [f, setF] = useState({ username: user?.username ?? "", display_name: user?.display_name ?? "", role: user?.role ?? "viewer",
    enabled: user?.enabled ?? true, password: "", email: user?.email ?? "" });
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true);
    setError("");
    try {
      if (user) await api.patch(`/api/v1/users/${user.id}`, user.sso ? { enabled: f.enabled }
        : { display_name: f.display_name, role: f.role, enabled: f.enabled, email: f.email });
      else await api.post("/api/v1/users", { username: f.username, display_name: f.display_name, role: f.role, password: f.password, email: f.email });
      onSaved();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      setFields(fieldErrors(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open title={user ? t("users.edit") : t("users.add")} onClose={onClose}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" type="submit" form="user-form" busy={busy}>{t("common.save")}</Button></>}>
      <form id="user-form" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        {error && <Alert kind="error">{error}</Alert>}
        <Field label={t("login.username")} value={f.username} disabled={!!user} onChange={(e) => setF({ ...f, username: e.target.value })} error={fields.username} required />
        <Field label={t("users.display_name")} value={f.display_name} disabled={!!user?.sso} onChange={(e) => setF({ ...f, display_name: e.target.value })} error={fields.display_name} required />
        <Field label={t("users.email")} type="email" value={f.email} disabled={!!user?.sso} onChange={(e) => setF({ ...f, email: e.target.value })}
          error={fields.email} hint={user?.sso ? t("users.sso_hint") : undefined} />
        <Select label={t("users.role")} value={f.role} disabled={self || !!user?.sso || !!user?.emergency} onChange={(v) => setF({ ...f, role: v as Role })}
          options={roles.map((r) => ({ value: r, label: tryT("role." + r) ?? r }))} hint={user?.sso ? t("users.sso_hint") : tryT("role_hint." + f.role)} />
        {user && !self && (
          <Select label={t("users.state")} value={f.enabled ? "1" : "0"} onChange={(v) => setF({ ...f, enabled: v === "1" })}
            options={[{ value: "1", label: t("users.enabled") }, { value: "0", label: t("users.disabled") }]} />
        )}
        {!user && (
          <Field label={t("users.initial_password")} type="password" autoComplete="new-password" value={f.password}
            onChange={(e) => setF({ ...f, password: e.target.value })} error={fields.password} hint={t("users.initial_password_hint")} required />
        )}
      </form>
    </Dialog>
  );
}

function ResetDialog({ user, onClose, onDone }: { user: User; onClose: () => void; onDone: () => void }) {
  const { t, tryT } = useI18n();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const reset = async () => {
    setBusy(true);
    setError("");
    try {
      await api.post(`/api/v1/users/${user.id}/reset-password`, { password });
      onDone();
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open title={t("users.reset_password")} onClose={onClose}
      footer={<><Button onClick={onClose}>{t("common.cancel")}</Button><Button variant="primary" type="submit" form="reset-form" busy={busy}>{t("users.reset_password")}</Button></>}>
      <form id="reset-form" onSubmit={(e) => { e.preventDefault(); void reset(); }}>
        <p>{t("users.reset_text", { name: user.display_name })}</p>
        {error && <Alert kind="error">{error}</Alert>}
        <Field label={t("users.initial_password")} type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
      </form>
    </Dialog>
  );
}
