import { useState } from "react";
import { Alert, Button, Checkbox } from "../components/ui";
import { useI18n } from "../lib/i18n";

/** Shows freshly generated recovery codes exactly once. */
export function RecoveryCodes({ codes, onDone, doneLabel }: { codes: string[]; onDone: () => void; doneLabel: string }) {
  const { t } = useI18n();
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState(false);
  const text = codes.join("\n");

  const download = () => {
    const blob = new Blob([t("codes.file_header") + "\n\n" + text + "\n"], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "cloud-backup-manager-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      <Alert kind="warning" title={t("codes.once_title")}>{t("codes.once_text")}</Alert>
      <ol className="codes">{codes.map((c) => <li key={c}><code>{c}</code></li>)}</ol>
      <div className="form-actions form-actions-left">
        <Button onClick={() => navigator.clipboard.writeText(text).then(() => setCopied(true))}>
          {copied ? t("common.copied") : t("common.copy")}
        </Button>
        <Button onClick={download}>{t("codes.download")}</Button>
      </div>
      <Checkbox label={t("codes.confirm")} checked={saved} onChange={setSaved} />
      <div className="form-actions">
        <Button variant="primary" disabled={!saved} onClick={onDone}>{doneLabel}</Button>
      </div>
    </div>
  );
}
