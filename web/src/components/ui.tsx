import { useEffect, useId, useLayoutEffect, useRef, useState, type ButtonHTMLAttributes, type CSSProperties, type InputHTMLAttributes, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useRelative } from "../lib/live";
import { useSession } from "../lib/session";
import { classNames } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { Server, ServerStatus } from "../lib/types";

type Variant = "primary" | "secondary" | "danger" | "ghost";

export function Button({ variant = "secondary", busy, children, className, disabled, ...rest }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; busy?: boolean }) {
  return (
    <button {...rest} disabled={disabled || busy} aria-busy={busy || undefined}
      className={classNames("btn", `btn-${variant}`, className)}>
      {busy && <span className="spinner" aria-hidden="true" />}
      {children}
    </button>
  );
}

interface FieldProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string;
  hint?: ReactNode;
  error?: string;
  multiline?: boolean;
  rows?: number;
}

export function Field({ label, hint, error, multiline, rows, className, ...rest }: FieldProps) {
  const id = useId();
  const { tryT } = useI18n();
  // Server-side field messages are English; known ones are translated.
  const errorText = error ? tryT("fieldmsg." + error) ?? error : undefined;
  const describedBy = [hint ? id + "-hint" : "", error ? id + "-err" : ""].filter(Boolean).join(" ") || undefined;
  return (
    <div className={classNames("field", error && "field-invalid", className)}>
      <label htmlFor={id}>{label}</label>
      {multiline ? (
        <textarea id={id} rows={rows ?? 6} aria-invalid={!!error} aria-describedby={describedBy}
          value={rest.value as string} onChange={rest.onChange as never} placeholder={rest.placeholder}
          required={rest.required} disabled={rest.disabled} spellCheck={false} autoComplete="off" />
      ) : (
        <input id={id} aria-invalid={!!error} aria-describedby={describedBy} {...rest} />
      )}
      {hint && <p className="field-hint" id={id + "-hint"}>{hint}</p>}
      {errorText && <p className="field-error" id={id + "-err"}>{errorText}</p>}
    </div>
  );
}

export function Select({ label, value, onChange, options, hint, disabled }: {
  label: string; value: string; onChange: (v: string) => void; options: { value: string; label: string }[];
  hint?: ReactNode; disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
      </select>
      {hint && <p className="field-hint">{hint}</p>}
    </div>
  );
}

export function Checkbox({ label, checked, onChange, hint, disabled }: {
  label: string; checked: boolean; onChange: (v: boolean) => void; hint?: ReactNode; disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="check">
      <input id={id} type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <div>
        <label htmlFor={id}>{label}</label>
        {hint && <p className="field-hint">{hint}</p>}
      </div>
    </div>
  );
}

export function Alert({ kind = "info", title, children }: { kind?: "info" | "success" | "warning" | "error"; title?: string; children?: ReactNode }) {
  return (
    <div className={classNames("alert", `alert-${kind}`)} role={kind === "error" ? "alert" : "status"}>
      {title && <strong className="alert-title">{title}</strong>}
      {children && <div className="alert-body">{children}</div>}
    </div>
  );
}

export function StatusBadge({ status, label }: { status: ServerStatus | "ok" | "critical"; label?: string }) {
  const { t } = useI18n();
  const map: Record<string, string> = { healthy: "ok", ok: "ok", warning: "warn", critical: "bad", error: "bad", unknown: "idle" };
  const text = label ?? (status === "healthy" || status === "warning" || status === "error" || status === "unknown" ? t(`status.${status}`) : status);
  return <span className={classNames("badge", `badge-${map[status] ?? "idle"}`)}><span className="dot" aria-hidden="true" />{text}</span>;
}

/** Shown instead of the status while a helper action or restore runs. */
export function OperationBadge({ op }: { op: NonNullable<Server["operation"]> }) {
  const { t } = useI18n();
  return <span className="badge badge-busy" role="status"><span className="spinner" aria-hidden="true" />{t(`servers.op.${op.kind}`)}</span>;
}

/** Version line below the sign-in and setup cards. */
export function AuthVersion() {
  const { t } = useI18n();
  const { session } = useSession();
  return session?.version ? <p className="auth-version">{t("nav.version", { v: session.version })}</p> : null;
}

/** Relative time ("in 13 Stunden") that updates while the page is open. */
export function RelTime({ at }: { at: string | null | undefined }) {
  const { lang } = useI18n();
  return <>{useRelative(at, lang)}</>;
}

/** Text built around a relative time, updated like RelTime. */
export function WithRelTime({ at, children }: { at: string | null | undefined; children: (rel: string) => ReactNode }) {
  const { lang } = useI18n();
  return <>{children(useRelative(at, lang))}</>;
}

export function Spinner({ label }: { label?: string }) {
  return <div className="loading"><span className="spinner" aria-hidden="true" />{label && <span>{label}</span>}</div>;
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="page-header">
      <div>
        <h1>{title}</h1>
        {subtitle && <p className="page-subtitle">{subtitle}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function Dialog({ open, title, onClose, children, footer, wide, xl }: {
  open: boolean; title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean; xl?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog ref={ref} className={classNames("dialog", wide && "dialog-wide", xl && "dialog-xl")} onCancel={(e) => { e.preventDefault(); onClose(); }}
      aria-label={title}>
      {open && (
        <>
          <h2 className="dialog-title">{title}</h2>
          <div className="dialog-body">{children}</div>
          {footer && <div className="dialog-footer">{footer}</div>}
        </>
      )}
    </dialog>
  );
}

/** Definition list for key/value details. */
export function Facts({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="facts">
      {items.map(([k, v], i) => (
        <div key={typeof k === "string" ? k : i}><dt>{k}</dt><dd>{v}</dd></div>
      ))}
    </dl>
  );
}

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <h2>{title}</h2>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

/**
 * Private key input: paste the key or load it from a file. OpenSSH, PEM and
 * PuTTY (.ppk) keys are accepted; PuTTY keys are converted by the server.
 */
export function KeyInput({ label, value, onChange, error, required }: {
  label: string; value: string; onChange: (v: string) => void; error?: string; required?: boolean;
}) {
  const { t } = useI18n();
  const fileRef = useRef<HTMLInputElement>(null);
  const [fileError, setFileError] = useState("");
  const isPutty = value.trimStart().startsWith("PuTTY-User-Key-File-");
  const load = (file: File | undefined) => {
    setFileError("");
    if (!file) return;
    if (file.size > 64 * 1024) {
      setFileError(t("key.file_too_large"));
      return;
    }
    file.text().then(onChange).catch(() => setFileError(t("key.file_unreadable")));
  };
  return (
    <div className="key-input">
      <Field label={label} multiline rows={7} value={value} onChange={(e) => onChange((e.target as unknown as HTMLTextAreaElement).value)}
        error={error || fileError || undefined} required={required}
        placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" hint={isPutty ? t("key.putty_detected") : t("key.formats")} />
      <input ref={fileRef} type="file" hidden accept=".ppk,.pem,.key,text/plain,application/octet-stream"
        onChange={(e) => { load(e.target.files?.[0]); e.target.value = ""; }} />
      <Button type="button" variant="ghost" className="btn-small" onClick={() => fileRef.current?.click()}>{t("key.load_file")}</Button>
    </div>
  );
}

/** Placeholder while a page loads; avoids layout jumps and spinner flicker. */
export function Skeleton({ rows = 3 }: { rows?: number }) {
  const { t } = useI18n();
  return (
    <div className="skeleton" aria-busy="true" aria-label={t("common.loading")}>
      <div className="sk sk-title" />
      {Array.from({ length: rows }, (_, i) => <div key={i} className="sk sk-block" />)}
    </div>
  );
}

/**
 * Toolbar at the top of a form or editor. It stays visible
 * while the page scrolls; the status shows unsaved changes.
 */
export function FormToolbar({ status, children }: { status?: ReactNode; children: ReactNode }) {
  return (
    <div className="form-toolbar">
      <span className="form-toolbar-status" aria-live="polite">{status}</span>
      <div className="form-toolbar-actions">{children}</div>
    </div>
  );
}

/** Save and reset for a form with the id formId; extra actions before them. */
export function SaveToolbar({ dirty, busy, onReset, formId, status, extra }: {
  dirty: boolean; busy: boolean; onReset: () => void; formId: string; status?: ReactNode; extra?: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <FormToolbar status={dirty ? <span className="unsaved-dot">{t("common.unsaved")}</span> : status}>
      {extra && <div className="form-toolbar-extra">{extra}</div>}
      <Button type="button" variant="ghost" onClick={onReset} disabled={!dirty || busy}>{t("common.discard")}</Button>
      <Button type="submit" form={formId} variant="primary" busy={busy} disabled={!dirty}>{t("common.save")}</Button>
    </FormToolbar>
  );
}

/**
 * Small "?" help with a short explanation. Opens on hover and keyboard
 * focus; the text is also available to screen readers. The bubble is
 * rendered at the end of the page with a fixed position, so scrolling
 * containers (tables) do not cut it off; it opens below the button when
 * there is no room above and stays inside the window.
 */
export function Help({ text, label }: { text: ReactNode; label?: string }) {
  const id = useId();
  const btn = useRef<HTMLButtonElement>(null);
  const tip = useRef<HTMLSpanElement>(null);
  const [open, setOpen] = useState(false);
  // Inside a modal dialog the bubble must stay in its top layer.
  const [host, setHost] = useState<Element | null>(null);
  const [style, setStyle] = useState<CSSProperties>({ visibility: "hidden" });
  useLayoutEffect(() => {
    if (!open || !btn.current || !tip.current) return;
    const r = btn.current.getBoundingClientRect();
    const w = tip.current.offsetWidth;
    const h = tip.current.offsetHeight;
    const gap = 8;
    const above = r.top - h - gap >= gap;
    const top = above ? r.top - h - gap : Math.min(r.bottom + gap, window.innerHeight - h - gap);
    const left = Math.max(gap, Math.min(r.left + r.width / 2 - w / 2, window.innerWidth - w - gap));
    setStyle({ top, left });
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const close = () => setOpen(false);
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") close(); };
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    window.addEventListener("keydown", key);
    return () => {
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
      window.removeEventListener("keydown", key);
    };
  }, [open]);
  const show = () => { setHost(btn.current?.closest("dialog") ?? document.body); setStyle({ visibility: "hidden" }); setOpen(true); };
  return (
    <span className="help" onMouseEnter={show} onMouseLeave={() => setOpen(false)}>
      <button ref={btn} type="button" className="help-btn" aria-describedby={id} aria-label={label ?? "?"}
        onFocus={show} onBlur={() => setOpen(false)} onClick={(e) => e.stopPropagation()}>?</button>
      <span id={id} className="sr-only">{text}</span>
      {open && host && createPortal(<span ref={tip} className="help-tip" aria-hidden="true" style={style}>{text}</span>, host)}
    </span>
  );
}

/** Label with an optional help tooltip, for fact lists and table headers. */
export function Term({ children, help }: { children: ReactNode; help?: ReactNode }) {
  return <span className="term">{children}{help && <Help text={help} />}</span>;
}
