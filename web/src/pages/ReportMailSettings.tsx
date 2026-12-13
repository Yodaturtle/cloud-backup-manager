import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ActionBar } from "../components/Overflow";
import { useToast } from "../components/Toast";
import { Alert, Button, Checkbox, Dialog, Field, Select } from "../components/ui";
import { api } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { Job, ReportMailSettings, Settings } from "../lib/types";
import { SectionForm } from "./Settings";

type Form = ReportMailSettings & Record<string, unknown>;

/**
 * E-mail addresses, one per line. The text is kept as typed; the list is
 * passed on without empty lines.
 */
export function RecipientsField({ label, value, onChange, error, hint }: {
  label: string; value: string[]; onChange: (v: string[]) => void; error?: string; hint?: string;
}) {
  const [text, setText] = useState(value.join("\n"));
  useEffect(() => {
    const parsed = text.split("\n").map((x) => x.trim()).filter(Boolean);
    if (parsed.join("\n") !== value.join("\n")) setText(value.join("\n"));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value.join("\n")]);
  return (
    <Field label={label} multiline rows={3} value={text} error={error} hint={hint}
      onChange={(e) => {
        const v = (e.target as unknown as HTMLTextAreaElement).value;
        setText(v);
        onChange(v.split("\n").map((x) => x.trim()).filter(Boolean));
      }} />
  );
}

/** Settings of the backup reports by e-mail. */
export function ReportMailSection({ initial, onSaved }: { initial: ReportMailSettings; onSaved: (s: Settings) => void }) {
  const { t, tryT, lang } = useI18n();
  const toast = useToast();
  const [jobs, setJobs] = useState<Job[]>([]);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => { api.get<{ items: Job[] }>("/api/v1/jobs").then((r) => setJobs(r.items)).catch(() => setJobs([])); }, []);
  const send = async () => {
    setBusy(true);
    setError("");
    try {
      const r = await api.post<{ from: string; to: string }>("/api/v1/reports/mail-test", {});
      setConfirm(false);
      toast(t("reportmail.test_sent", { from: formatDateTime(r.from, lang), to: formatDateTime(r.to, lang) }));
    } catch (e) {
      setConfirm(false);
      setError(errorMessage(e, t, tryT));
    } finally {
      setBusy(false);
    }
  };
  const days = [1, 2, 3, 4, 5, 6, 7];
  return (
    <>
      {error && <Alert kind="error">{error}</Alert>}
      <SectionForm key="report_mail" section="report_mail" initial={initial as Form} onSaved={onSaved}
        intro={<p className="form-intro">{t("reportmail.intro")} <Link to="/settings/mail">{t("notify.delivery")}</Link></p>}
        extra={(dirty) => (
          <ActionBar label={t("settings.tab.report_mail")} actions={[
            { key: "test", label: t("reportmail.test"), onClick: () => setConfirm(true), disabled: dirty || initial.recipients.length === 0,
              title: dirty ? t("mail.save_first") : undefined },
          ]} />
        )}>
        {(v, set, f) => (
          <>
            <RecipientsField label={t("notify.recipients")} value={v.recipients} onChange={(x) => set("recipients", x)} error={f.recipients}
              hint={t("notify.recipients_hint")} />
            <Select label={t("reportmail.per_run")} value={v.per_run} onChange={(x) => set("per_run", x as Form["per_run"])}
              options={(["off", "problems", "all"] as const).map((x) => ({ value: x, label: t(`reportmail.per_run.${x}`) }))} />
            <Select label={t("reportmail.summary")} value={v.summary} onChange={(x) => set("summary", x as Form["summary"])}
              options={(["off", "daily", "weekly"] as const).map((x) => ({ value: x, label: t(`reportmail.summary.${x}`) }))} />
            {v.summary === "weekly" && (
              <Select label={t("reportmail.weekday")} value={String(v.weekday)} onChange={(x) => set("weekday", Number(x))}
                options={days.map((d) => ({ value: String(d), label: t(`reportmail.day.${d}` as "reportmail.day.1") }))} />
            )}
            {v.summary !== "off" && (
              <Select label={t("reportmail.hour")} value={String(v.hour)} onChange={(x) => set("hour", Number(x))}
                options={Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: `${String(h).padStart(2, "0")}:00` }))} />
            )}
            <Checkbox label={t("reportmail.only_jobs")} checked={v.jobs.length > 0}
              onChange={(x) => set("jobs", x ? jobs.slice(0, 1).map((j) => j.id) : [])} />
            {v.jobs.length > 0 && (
              <fieldset className="checklist">
                {jobs.map((j) => (
                  <Checkbox key={j.id} label={`${j.name} · ${j.server_name}`} checked={v.jobs.includes(j.id)}
                    onChange={(x) => {
                      const next = x ? [...v.jobs, j.id] : v.jobs.filter((id) => id !== j.id);
                      if (next.length > 0) set("jobs", next);
                    }} />
                ))}
              </fieldset>
            )}
            {f.jobs && <p className="field-error">{tryT("fieldmsg." + f.jobs) ?? f.jobs}</p>}
          </>
        )}
      </SectionForm>
      <Dialog open={confirm} title={t("reportmail.test")} onClose={() => setConfirm(false)}
        footer={<><Button onClick={() => setConfirm(false)}>{t("common.cancel")}</Button>
          <Button variant="primary" busy={busy} onClick={() => void send()}>{t("reportmail.test_send")}</Button></>}>
        <p>{t("reportmail.test_text", { to: initial.recipients.join(", ") })}</p>
      </Dialog>
    </>
  );
}
