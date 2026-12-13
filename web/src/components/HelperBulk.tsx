import { useState } from "react";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { useI18n } from "../lib/i18n";
import type { Server } from "../lib/types";
import { PrivilegedForm } from "./ServerParts";
import { Alert, Button, Dialog } from "./ui";

type State = "pending" | "needs_priv" | "running" | "done" | "failed" | "skipped";

/** Servers whose helper can be updated or repaired at once. */
export function helperTargets(list: Server[]): Server[] {
  return list.filter((s) => s.setup_state !== "new" && ["update_available", "unsupported", "broken"].includes(s.helper_status));
}

const modeOf = (s: Server) => (s.helper_status === "broken" ? "repair" : "update");

/**
 * Updates the remote helpers of several servers one after another. A server
 * without admin rights asks for them with the usual form; it can be
 * skipped.
 */
export function HelperBulkDialog({ servers, onClose, onChanged }: { servers: Server[]; onClose: () => void; onChanged: () => void }) {
  const { t, tryT } = useI18n();
  const [states, setStates] = useState<Record<string, { state: State; detail?: string }>>(
    Object.fromEntries(servers.map((s) => [s.id, { state: "pending" as State }])));
  const [current, setCurrent] = useState<Server | null>(null);
  const [running, setRunning] = useState(false);
  const [finished, setFinished] = useState(false);
  // Resolves the wait for admin rights: true = granted, false = skipped.
  const [privWait, setPrivWait] = useState<((ok: boolean) => void) | null>(null);

  const set = (id: string, state: State, detail?: string) => setStates((x) => ({ ...x, [id]: { state, detail } }));

  const runAll = async () => {
    setRunning(true);
    for (const s of servers) {
      let srv = s;
      try {
        srv = await api.get<Server>(`/api/v1/servers/${s.id}`);
      } catch { /* the list entry is used */ }
      if (!srv.privileged_session) {
        set(s.id, "needs_priv");
        setCurrent(srv);
        const ok = await new Promise<boolean>((resolve) => setPrivWait(() => resolve));
        setPrivWait(null);
        setCurrent(null);
        if (!ok) {
          set(s.id, "skipped");
          continue;
        }
      }
      set(s.id, "running");
      try {
        await api.post(`/api/v1/servers/${s.id}/helper/install`, { mode: modeOf(srv) });
        set(s.id, "done");
      } catch (e) {
        set(s.id, "failed", errorMessage(e, t, tryT));
      }
      onChanged();
    }
    setRunning(false);
    setFinished(true);
  };

  const count = (k: State) => Object.values(states).filter((x) => x.state === k).length;
  const cls: Record<State, string> = { pending: "tag", needs_priv: "tag tag-warn", running: "tag tag-accent", done: "tag tag-ok", failed: "tag tag-bad", skipped: "tag" };
  return (
    <Dialog open title={t("helper.bulk.title")} onClose={() => { if (!running) onClose(); }} wide
      footer={<>
        <Button onClick={onClose} disabled={running}>{t("common.close")}</Button>
        {!finished && <Button variant="primary" busy={running} disabled={running || servers.length === 0} onClick={() => void runAll()}>{t("helper.bulk.start", { n: servers.length })}</Button>}
      </>}>
      {finished && (
        <Alert kind={count("failed") > 0 ? "warning" : "success"}>
          {t("helper.bulk.summary", { done: count("done"), failed: count("failed"), skipped: count("skipped") })}
        </Alert>
      )}
      <div className="table-wrap"><table className="table">
        <thead><tr><th>{t("nav.servers")}</th><th>{t("helper.status")}</th><th>{t("helper.bulk.action")}</th><th>{t("helper.bulk.state")}</th></tr></thead>
        <tbody>{servers.map((s) => {
          const st = states[s.id] ?? { state: "pending" as State };
          return (
            <tr key={s.id}>
              <td><span className="cell-title">{s.name}</span><span className="cell-sub">{s.host}</span></td>
              <td>{t(`helper.state.${s.helper_status}`)}</td>
              <td>{t(`helper.action.${modeOf(s)}`)}</td>
              <td><span className={cls[st.state]}>{t(`helper.bulk.s.${st.state}`)}</span>
                {st.detail && <span className="cell-sub" title={st.detail}>{st.detail}</span>}</td>
            </tr>
          );
        })}</tbody>
      </table></div>
      {current && privWait && (
        <section className="panel bulk-priv">
          <h3>{t("helper.bulk.priv_for", { name: current.name })}</h3>
          <PrivilegedForm server={current} onStarted={() => privWait(true)} />
          <div className="form-actions form-actions-left">
            <Button onClick={() => privWait(false)}>{t("helper.bulk.skip")}</Button>
          </div>
        </section>
      )}
    </Dialog>
  );
}
