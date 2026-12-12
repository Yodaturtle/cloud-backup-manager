// Formatting helpers shared by the pages.

export function formatBytes(n: number, lang: string): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  const v = n / 1024 ** i;
  return `${v.toLocaleString(lang, { maximumFractionDigits: v < 10 && i > 0 ? 1 : 0 })} ${units[i]}`;
}

export function formatDateTime(iso: string | null | undefined, lang: string): string {
  if (!iso) return "–";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "–";
  return d.toLocaleString(lang, { dateStyle: "medium", timeStyle: "short" });
}

const rtfCache = new Map<string, Intl.RelativeTimeFormat>();

/** Relative time such as "vor 5 Minuten" / "in 3 minutes". */
export function formatRelative(iso: string | null | undefined, lang: string, now: number = Date.now()): string {
  if (!iso) return "–";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "–";
  const diff = Math.round((t - now) / 1000);
  const abs = Math.abs(diff);
  let rtf = rtfCache.get(lang);
  if (!rtf) {
    rtf = new Intl.RelativeTimeFormat(lang, { numeric: "auto" });
    rtfCache.set(lang, rtf);
  }
  if (abs < 60) return rtf.format(diff, "second");
  if (abs < 3600) return rtf.format(Math.round(diff / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(diff / 3600), "hour");
  return rtf.format(Math.round(diff / 86400), "day");
}

/** Groups a fingerprint so that it can be compared visually in chunks. */
export function chunkFingerprint(fp: string): string[] {
  const [prefix, body] = fp.includes(":") ? [fp.slice(0, fp.indexOf(":") + 1), fp.slice(fp.indexOf(":") + 1)] : ["", fp];
  const chunks = body.match(/.{1,4}/g) ?? [];
  return prefix ? [prefix, ...chunks] : chunks;
}

export function classNames(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}
