import { useEffect, useState } from "react";
import { Alert, Button, Facts, Skeleton } from "./ui";
import { api, download } from "../lib/api";
import { errorMessage } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useI18n } from "../lib/i18n";

/** Structure privacy-report/1 as delivered by the server. */
interface Term { term: string; text: string }
interface Transfer { recipient: string; kind: string; data: string; purpose: string; location: string; country: string; state: string }
interface Category {
  id: string; title: string; type: string; state: string; persons: string[];
  fields: { name: string; flags: string[] }[]; purpose: string; origin: Term[]; storage: Term[];
  retention: { kind: string; text: string }; deletion: Term; access: string[]; transfer: Transfer[]; flags: string[]; note: string;
}
interface Report {
  schema: string; application: string; kind: string; version: string; installation: string; created: string; scope: string;
  categories: Category[]; notices: Record<string, string[]>;
}

const noticeOrder = ["forever", "environment", "third_party", "third_country", "disabled", "special", "minors", "unclassified"];
const warnFlags = new Set(noticeOrder);

/**
 * Privacy report (read only). Texts and term labels come from the server,
 * so the view, the Markdown export and the JSON are the same content.
 */
export function PrivacyReportView() {
  const { t, tryT, lang } = useI18n();
  const [data, setData] = useState<{ report: Report; labels: Record<string, string> } | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    setData(null);
    api.get<{ report: Report; labels: Record<string, string> }>(`/api/v1/privacy-report?lang=${lang}`)
      .then(setData).catch((e) => setError(errorMessage(e, t, tryT)));
  }, [lang, t, tryT]);
  if (error) return <Alert kind="error">{error}</Alert>;
  if (!data) return <Skeleton rows={6} />;
  const { report: r, labels: l } = data;
  const none = l.none;
  const terms = (prefix: string, list: Term[]) => list.map((x) => l[prefix + x.term] + (x.text ? " – " + x.text : "")).join(", ") || none;
  const transfers = (list: Transfer[]) => list.map((x) => {
    const where = x.location === "third_country" && x.country ? `${l["location.third_country"]}: ${x.country}` : l["location." + x.location];
    return `${x.recipient} (${l["transfer." + x.kind]}, ${where}): ${x.data} – ${x.purpose}${x.state === "disabled" ? ` (${l["state.disabled"]})` : ""}`;
  }).join("; ") || none;
  const titles = Object.fromEntries(r.categories.map((c) => [c.id, c.title]));
  const notices = noticeOrder.filter((k) => (r.notices[k] ?? []).length > 0);
  let lastType = "";
  return (
    <div className="privacy-report">
      <section className="panel">
        <div className="panel-head">
          <h2>{l.report_title}</h2>
          <Button onClick={() => download(`/api/v1/privacy-report/markdown?lang=${lang}`).catch((e) => setError(errorMessage(e, t, tryT)))}>
            {t("privacy.export_md")}
          </Button>
        </div>
        <Facts items={[
          [l.application, r.application], [l.kind, l["kind." + r.kind]], [l.version, r.version],
          [l.installation, r.installation || none], [l.created, formatDateTime(r.created, lang)], [l.schema, r.schema],
        ]} />
      </section>
      <section className="panel">
        <h2>{l.notices}</h2>
        {notices.length === 0 ? <p className="muted">{none}</p> : (
          <dl className="facts privacy-notices">
            {notices.map((k) => (
              <div key={k}><dt>{l["flag." + k]}</dt><dd>{r.notices[k]!.map((id) => titles[id] ?? id).join(", ")}</dd></div>
            ))}
          </dl>
        )}
      </section>
      <section className="panel">
        <h2>{l.scope}</h2>
        <p className="privacy-scope">{r.scope}</p>
      </section>
      {r.categories.map((c) => {
        const heading = c.type !== lastType ? <h3 className="privacy-type">{l["type." + c.type]}</h3> : null;
        lastType = c.type;
        return (
          <div key={c.id}>
            {heading}
            <section className="panel privacy-category" id={`privacy-${c.id}`}>
              <div className="privacy-cat-head">
                <h2>{c.title}</h2>
                <span className="muted small">{c.id}</span>
              </div>
              {c.flags.length > 0 && (
                <div className="privacy-flags">
                  {c.flags.map((f) => <span key={f} className={"tag" + (warnFlags.has(f) ? " tag-warn" : "")}>{l["flag." + f]}</span>)}
                </div>
              )}
              <Facts items={[
                [l.persons, c.persons.join(", ") || none],
                [l.fields, c.fields.map((f) => f.name + (f.flags.length ? ` (${f.flags.map((x) => l["flag." + x]).join(", ")})` : "")).join("; ") || none],
                [l.purpose, c.purpose],
                [l.origin, terms("origin.", c.origin)],
                [l.storage, terms("storage.", c.storage)],
                [l.retention, c.retention.text],
                [l.deletion, terms("deletion.", [c.deletion])],
                [l.access, c.access.join(", ") || none],
                [l.transfer, transfers(c.transfer)],
                ...(c.note ? [[l.note, c.note] as [string, string]] : []),
              ]} />
            </section>
          </div>
        );
      })}
    </div>
  );
}
