import { chunkFingerprint } from "../lib/format";

/** Displays a host key fingerprint in groups for visual comparison. */
export function Fingerprint({ value, tone }: { value: string; tone?: "new" | "old" }) {
  return (
    <code className={"fingerprint" + (tone ? " fingerprint-" + tone : "")} aria-label={value}>
      {chunkFingerprint(value).map((c, i) => <span key={i}>{c}</span>)}
    </code>
  );
}
