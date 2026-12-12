import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { Check, HelperInfo, HelperResult, Server } from "../lib/types";
import { PrivilegedForm } from "./ServerParts";
import { useToast } from "./Toast";
import { Alert, Button, Dialog, Facts, Skeleton, StatusBadge } from "./ui";

/** Ordered result of an installation, one line per step. */
export function HelperSteps({ steps }: { steps: Check[] }) {
  const { t, tryT } = useI18n();
  return (
    <ul className="checks">
      {steps.map((c) => (
        <li key={c.id} className={"check-" + c.status}>
          <span className="check-mark" aria-label={t(`check.status.${c.status}`)} />
          <span>{tryT("helperstep." + c.id) ?? c.id}</span>
          {c.detail && <span className="muted small">{c.detail}</span>}
        </li>
      ))}
    </ul>
  );
}

const badge: Record<string, "healthy" | "warning" | "error" | "unknown"> = {
  current: "healthy", update_available: "warning", unsupported: "error", broken: "error", not_installed: "unknown",
};

/**
 * Remote helper status and actions. All actions need a privileged session;
 * without one the panel offers to start it first.
 */
export function HelperPanel({ server, onChanged, compact }: { server: Server; onChanged: (s: Server) => void; compact?: boolean }) {
  const { t, tryT, lang } = useI18n();
  const toast = useToast();
  const [info, setInfo] = useState<HelperInfo | null>(null);
  const [busy, setBusy] = useState<"" | "install" | "update" | "repair" | "remove">("");
  const [steps, setSteps] = useState<Check[] | null>(null);
  const [error, setError] = useState("");
  const [privOpen, setPrivOpen] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);

  const load = useCallback(() => {
    api.get<HelperInfo>(`/api/v1/servers/${server.id}/helper`).then(setInfo).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [server.id, t, tryT]);
  // Reload when the server's data changes, e.g. after the first health
  // check detected the architecture.
  useEffect(load, [load, server.helper_status, server.helper_version, server.architecture, server.setup_state, server.operation?.kind]);

  if (!info) return <Skeleton rows={1} />;
  const priv = !!server.privileged_session;
  const status = info.status;

  const run = async (mode: "install" | "update" | "repair") => {
    setBusy(mode);
    setError("");
    setSteps(null);
    try {
      const r = await api.post<HelperResult>(`/api/v1/servers/${server.id}/helper/install`, { mode });
      setSteps(r.steps);
      onChanged(r.server);
      toast(t(mode === "install" ? "helper.installed" : "helper.updated"));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
      if (e instanceof ApiError && Array.isArray(e.detail.steps)) setSteps(e.detail.steps as Check[]);
    } finally {
      setBusy("");
    }
  };

  const remove = async () => {
    setConfirmRemove(false);
    setBusy("remove");
    setError("");
    setSteps(null);
    try {
      const r = await api.del<HelperResult>(`/api/v1/servers/${server.id}/helper`);
      onChanged(r.server);
      toast(t("helper.removed"));
    } catch (e) {
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy("");
    }
  };

  // An action started earlier (e.g. before leaving the page) still runs.
  const opKind = server.operation?.kind;
  const running = busy || (opKind && ["install", "update", "repair", "remove"].includes(opKind) ? opKind : "");
  const primary = status === "not_installed" ? "install" : status === "current" ? null : status === "broken" ? "repair" : "update";
  return (
    <div className="helper-panel">
      {!compact && (
        <Facts items={[
          [t("helper.status"), <StatusBadge status={badge[status] ?? "unknown"} label={t(`helper.state.${status}`)} />],
          [t("helper.installed_version"), info.installed_version || "–"],
          [t("helper.expected_version"), info.expected_version],
          [t("helper.install_path"), <code>{info.install_path}</code>],
          [t("helper.sudoers"), <code>{info.sudoers_path}</code>],
          [t("servers.last_health"), formatDateTime(info.last_health_check, lang)],
        ]} />
      )}
      {!info.binary_available && <Alert kind="warning">{t("helper.no_binary", { arch: info.architecture || server.architecture || "?" })}</Alert>}
      {error && <Alert kind="error">{error}</Alert>}
      {running && running !== "remove" && <Alert kind="info">{t("helper.working")}</Alert>}
      {steps && <HelperSteps steps={steps} />}
      <div className="form-actions form-actions-left">
        {!priv ? (
          <Button variant="primary" onClick={() => setPrivOpen(true)}>{t("helper.need_priv")}</Button>
        ) : (
          <>
            {primary && (
              <Button variant="primary" busy={running === primary} disabled={!!running || !info.binary_available} onClick={() => run(primary)}>
                {t(`helper.action.${primary}`)}
              </Button>
            )}
            {status === "current" && (
              <Button busy={running === "repair"} disabled={!!running} onClick={() => run("repair")}>{t("helper.action.repair")}</Button>
            )}
            {status !== "not_installed" && (
              <Button variant="danger" busy={running === "remove"} disabled={!!running} onClick={() => setConfirmRemove(true)}>{t("helper.action.remove")}</Button>
            )}
          </>
        )}
      </div>
      <Dialog open={privOpen} title={t("priv.start")} onClose={() => setPrivOpen(false)}>
        <PrivilegedForm server={server} onStarted={() => {
          setPrivOpen(false);
          api.get<Server>(`/api/v1/servers/${server.id}`).then(onChanged).catch(() => undefined);
        }} />
      </Dialog>
      <Dialog open={confirmRemove} title={t("helper.action.remove")} onClose={() => setConfirmRemove(false)}
        footer={<><Button onClick={() => setConfirmRemove(false)}>{t("common.cancel")}</Button>
          <Button variant="danger" onClick={remove}>{t("helper.remove_confirm")}</Button></>}>
        <p>{t("helper.remove_text")}</p>
      </Dialog>
    </div>
  );
}
