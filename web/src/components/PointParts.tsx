import { useI18n } from "../lib/i18n";
import type { RestorePointInfo } from "../lib/types";
import { StatusBadge } from "./ui";

/** Verification state of a restore point. */
export function VerifyBadge({ rp }: { rp: RestorePointInfo }) {
  const { t } = useI18n();
  const s = rp.verification_status;
  if (s === "verified") return <StatusBadge status="healthy" label={t("verify.state.verified")} />;
  if (s === "failed") return <StatusBadge status="error" label={t("verify.state.failed")} />;
  if (s === "queued" || s === "running") return <span className="status status-active"><span className="status-dot" aria-hidden="true" />{t(`verify.state.${s}`)}</span>;
  return <span className="muted small">{t("verify.state.ingest_checked")}</span>;
}

export function PointStatus({ rp }: { rp: RestorePointInfo }) {
  const { t } = useI18n();
  if (rp.status === "corrupt") return <StatusBadge status="error" label={t("points.status.corrupt")} />;
  return <StatusBadge status="healthy" label={t("points.status.available")} />;
}

/** Simple accessible bar chart (no chart library needed). */
export function BarChart({ values, labels, format, title }: {
  values: number[]; labels: string[]; format: (v: number) => string; title: string;
}) {
  const max = Math.max(1, ...values);
  return (
    <figure className="bars">
      <figcaption>{title}</figcaption>
      <div className="bars-plot" role="img" aria-label={title}>
        {values.map((v, i) => (
          <div key={i} className="bar" style={{ height: `${Math.max(2, (v / max) * 100)}%` }} title={`${labels[i]}: ${format(v)}`} />
        ))}
      </div>
      <div className="bars-axis"><span>{labels[0]}</span><span>{format(max)}</span><span>{labels[labels.length - 1]}</span></div>
    </figure>
  );
}
