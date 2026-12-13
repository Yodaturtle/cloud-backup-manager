import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { formatDateTime } from "../lib/format";
import { errorMessage } from "../lib/errors";
import { Alert, Button, Dialog, RelTime, WithRelTime } from "./ui";
import { useI18n } from "../lib/i18n";
import { useSession, useUser } from "../lib/session";
import type { PrivilegedInfo, Server } from "../lib/types";

function NavIcon({ d }: { d: string }) {
  return <svg className="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path d={d} /></svg>;
}

const icons = {
  dashboard: "M4 13h7V4H4zm9 7h7v-9h-7zM4 20h7v-5H4zm9-16v5h7V4z",
  servers: "M4 5h16v5H4zm0 9h16v5H4zm3-6.5h2m-2 9h2",
  jobs: "M12 3a9 9 0 1 0 9 9M12 7v5l3 2M17 3h4v4",
  points: "M5 4h14v4H5zm0 6h14v4H5zm0 6h14v4H5z",
  restore: "M4 12a8 8 0 1 0 2.3-5.7M4 4v4h4M12 8v4l3 2",
  repository: "M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zm0 0v10c0 1.7 3.6 3 8 3s8-1.3 8-3V7m-16 5c0 1.7 3.6 3 8 3s8-1.3 8-3",
  activity: "M3 12h4l3 7 4-14 3 7h4",
  settings: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zm8 3-2.1-.7-.6-1.5 1-2-1.6-1.6-2 1-1.5-.6L12.5 4h-1l-.7 2.1-1.5.6-2-1-1.6 1.6 1 2-.6 1.5L4 11.5v1l2.1.7.6 1.5-1 2 1.6 1.6 2-1 1.5.6.7 2.1h1l.7-2.1 1.5-.6 2 1 1.6-1.6-1-2 .6-1.5L20 12.5z",
};

/**
 * Admin-wide notice about active privileged sessions of this user. "Show"
 * opens an overview of all of them (server, method, end) where each can be
 * opened or ended – not just the first server.
 */
function PrivilegedBanner() {
  const { t, tryT, lang } = useI18n();
  const location = useLocation();
  const [items, setItems] = useState<PrivilegedInfo[]>([]);
  const [names, setNames] = useState<Record<string, string>>({});
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");
  const load = () => api.get<{ items: PrivilegedInfo[] }>("/api/v1/privileged-sessions").then((r) => setItems(r.items)).catch(() => undefined);
  useEffect(() => {
    load();
    const id = window.setInterval(load, 30000);
    const onChange = () => load();
    window.addEventListener("cbm:privileged-changed", onChange);
    return () => { window.clearInterval(id); window.removeEventListener("cbm:privileged-changed", onChange); };
  }, []);
  useEffect(() => {
    if (!open) return;
    api.get<{ items: Server[] }>("/api/v1/servers").then((r) => setNames(Object.fromEntries(r.items.map((x) => [x.id, x.name])))).catch(() => undefined);
  }, [open]);
  if (items.length === 0) return null;
  const first = items[0]!;
  // The server page shows its own notice; avoid saying the same thing twice.
  if (items.length === 1 && location.pathname === `/servers/${first.server_id}`) return null;
  const end = async (ids: string[]) => {
    setError("");
    try {
      for (const id of ids) await api.del(`/api/v1/servers/${id}/privileged-session`);
      window.dispatchEvent(new Event("cbm:privileged-changed"));
      await load();
      if (ids.length === items.length) setOpen(false);
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    }
  };
  const soonest = items.reduce((a, b) => (a.expires_at < b.expires_at ? a : b));
  return (
    <>
      <div className="priv-banner" role="status">
        <span className="priv-lock" aria-hidden="true" />
        <span>
          {t("priv.banner", { count: items.length })}{" "}
          <span className="muted"><WithRelTime at={soonest.expires_at}>{(when) => t("priv.expires", { when })}</WithRelTime></span>
        </span>
        <button type="button" className="link-button" onClick={() => setOpen(true)}>{t("priv.manage")}</button>
      </div>
      <Dialog open={open} title={t("priv.overview_title")} onClose={() => setOpen(false)} wide
        footer={<>{items.length > 1 && <Button variant="danger" onClick={() => void end(items.map((i) => i.server_id))}>{t("priv.end_all")}</Button>}
          <Button onClick={() => setOpen(false)}>{t("common.close")}</Button></>}>
        {error && <Alert kind="error">{error}</Alert>}
        <p className="muted small">{t("priv.overview_text")}</p>
        <div className="table-wrap"><table className="table table-compact">
          <thead><tr><th>{t("nav.servers")}</th><th>{t("priv.col_method")}</th><th>{t("priv.col_ends")}</th><th><span className="sr-only">{t("common.actions")}</span></th></tr></thead>
          <tbody>{items.map((i) => (
            <tr key={i.server_id}>
              <td><Link to={`/servers/${i.server_id}`} onClick={() => setOpen(false)}>{names[i.server_id] ?? i.server_id.slice(0, 8)}</Link></td>
              <td>{i.method}{i.username ? ` (${i.username})` : ""}</td>
              <td><RelTime at={i.expires_at} /><span className="muted small block">{t("priv.latest", { at: formatDateTime(i.absolute_expires_at, lang) })}</span></td>
              <td className="row-actions"><Button variant="ghost" className="btn-small btn-danger-text" onClick={() => void end([i.server_id])}>{t("priv.end")}</Button></td>
            </tr>
          ))}</tbody>
        </table></div>
      </Dialog>
    </>
  );
}

export function Layout() {
  const { t, tryT } = useI18n();
  const { session, clear } = useSession();
  const { user, isAdmin } = useUser();
  const navigate = useNavigate();
  const location = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);

  const logout = async () => {
    let redirect = "";
    try {
      // Single sign-on sessions also end at the identity provider.
      redirect = (await api.post<{ redirect?: string }>("/api/v1/auth/logout")).redirect ?? "";
    } finally {
      clear();
      if (redirect) window.location.assign(redirect);
      else navigate("/login");
    }
  };

  const roleLabel = user ? tryT("role." + user.role) ?? user.role : "";
  const backupArea = /^\/(jobs|runs|restore-points|restores|restore|reports)(\/|$)/.test(location.pathname);

  return (
    <div className="shell">
      <aside className={"sidebar" + (menuOpen ? " sidebar-open" : "")}>
        <div className="brand">
          <img src="/favicon.svg" alt="" width={28} height={28} />
          <span>{session?.application_name}</span>
        </div>
        <nav aria-label={t("nav.main")} onClick={() => setMenuOpen(false)}>
          <NavLink to="/" end><NavIcon d={icons.dashboard} />{t("nav.dashboard")}</NavLink>
          {/* One "Backup" area for jobs, restore points and restores. */}
          <NavLink to="/jobs" className={() => (backupArea ? "active" : "")}><NavIcon d={icons.jobs} />{t("nav.backup")}</NavLink>
          <NavLink to="/repository"><NavIcon d={icons.repository} />{t("nav.repository")}</NavLink>
          <NavLink to="/servers"><NavIcon d={icons.servers} />{t("nav.servers")}</NavLink>
          <NavLink to="/activity"><NavIcon d={icons.activity} />{t("nav.activity")}</NavLink>
          {isAdmin && <NavLink to="/settings"><NavIcon d={icons.settings} />{t("nav.settings")}</NavLink>}
        </nav>
        <div className="sidebar-foot">
          <NavLink to="/account" className="account-link" onClick={() => setMenuOpen(false)}>
            <span className="avatar" aria-hidden="true">{user?.display_name.slice(0, 1).toUpperCase()}</span>
            <span className="account-text">
              <span className="account-name">{user?.display_name}</span>
              <span className="account-role">{roleLabel}</span>
            </span>
          </NavLink>
          <button className="icon-btn" onClick={logout} aria-label={t("nav.logout")} title={t("nav.logout")}>
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 16l4-4-4-4M14 12H4" /></svg>
          </button>
        </div>
        {session?.version && <div className="sidebar-version">{t("nav.version", { v: session.version })}</div>}
      </aside>
      {menuOpen && <div className="scrim" onClick={() => setMenuOpen(false)} aria-hidden="true" />}
      <div className="main-col">
        <div className="topbar">
          <button className="icon-btn" aria-expanded={menuOpen} aria-label={t("nav.menu")} onClick={() => setMenuOpen((v) => !v)}>
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" /></svg>
          </button>
          <span className="topbar-title">{session?.application_name}</span>
        </div>
        {isAdmin && <PrivilegedBanner />}
        {isAdmin && session?.mail_alerts?.map((a) => (
          <div key={a} className="alert alert-warning alert-banner" role="status">
            {tryT("mail.alert." + a) ?? a} <Link to="/settings/mail">{t("mail.alert.open")}</Link>
          </div>
        ))}
        <main id="main" className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
