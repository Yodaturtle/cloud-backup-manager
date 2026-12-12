import { formatBytes } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { RepositoryInfo, StorageUsage } from "../lib/types";

/**
 * The repository disk as one bar: data of this
 * application (backups highlighted), data of other programs on the same
 * disk, space reserved by the file system, and free space. The values come
 * from separate sources: file system capacity and usage, and the
 * application's own measured data.
 */
export function StorageBar({ repo, usage, legend = true, simple }: { repo: RepositoryInfo; usage?: StorageUsage | null; legend?: boolean;
  /** Dashboard: only "Cloud Backup Manager" and "Others". */
  simple?: boolean }) {
  const { t, lang } = useI18n();
  const size = Math.max(repo.total_bytes, repo.used_bytes + repo.free_bytes);
  if (!size) return null;
  const pct = (n: number) => Math.max(0, Math.min(100, (n / size) * 100));
  const reserved = Math.max(0, size - repo.used_bytes - repo.free_bytes);
  const showReserved = reserved / size > 0.005;
  if (!usage) {
    return (
      <div className="storage-bar" role="img" aria-label={t("repo.usage", { free: formatBytes(repo.free_bytes, lang), total: formatBytes(size, lang), pct: repo.free_percent })}>
        <span className="storage-foreign" style={{ width: pct(repo.used_bytes) + "%" }} />
        {showReserved && <span className="storage-reserved" style={{ width: pct(reserved) + "%" }} />}
      </div>
    );
  }
  const ownOther = Math.max(0, usage.own_bytes - usage.backup_bytes);
  if (simple) {
    const others = usage.other_bytes + reserved;
    const two = [{ key: "backup", value: usage.own_bytes, label: t("storage.cbm") }, { key: "foreign", value: others, label: t("storage.others") }];
    return (
      <div className="storage">
        <div className="storage-bar" role="img" aria-label={two.map((p) => `${p.label}: ${formatBytes(p.value, lang)}`).join(", ")}>
          {two.map((p) => p.value > 0 && <span key={p.key} className={"storage-" + p.key} style={{ width: pct(p.value) + "%", minWidth: p.key === "backup" ? "3px" : undefined }} />)}
        </div>
        <ul className="storage-legend storage-legend-compact">
          {two.map((p) => <li key={p.key}><span className={"storage-dot storage-" + p.key} aria-hidden="true" />{p.label}<strong>{formatBytes(p.value, lang)}</strong></li>)}
        </ul>
      </div>
    );
  }
  const parts = [
    { key: "backup", value: usage.backup_bytes, label: t("storage.backup") },
    { key: "own", value: ownOther, label: t("storage.own_other") },
    { key: "foreign", value: usage.other_bytes, label: t("storage.foreign") },
    ...(showReserved ? [{ key: "reserved", value: reserved, label: t("storage.reserved") }] : []),
  ];
  return (
    <div className="storage">
      <div className="storage-bar" role="img" aria-label={[...parts, { key: "free", value: repo.free_bytes, label: t("repo.free") }].map((p) => `${p.label}: ${formatBytes(p.value, lang)}`).join(", ")}>
        {parts.map((p) => p.value > 0 && <span key={p.key} className={"storage-" + p.key}
          style={{ width: pct(p.value) + "%", minWidth: p.key === "backup" ? "3px" : undefined }} title={`${p.label}: ${formatBytes(p.value, lang)}`} />)}
      </div>
      <ul className={"storage-legend" + (legend ? "" : " storage-legend-compact")}>
        {parts.map((p) => (
          <li key={p.key}><span className={"storage-dot storage-" + p.key} aria-hidden="true" />{p.label}<strong>{formatBytes(p.value, lang)}</strong></li>
        ))}
        <li><span className="storage-dot storage-free" aria-hidden="true" />{t("repo.free")}<strong>{formatBytes(repo.free_bytes, lang)}</strong></li>
      </ul>
    </div>
  );
}
