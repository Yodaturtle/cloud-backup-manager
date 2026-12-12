import { useEffect, useId, useRef, useState, type ReactNode } from "react";

export interface MenuItem {
  label: string;
  onSelect: () => void;
  danger?: boolean;
  hidden?: boolean;
  disabled?: boolean;
  /** Marks the current entry (active tab). */
  active?: boolean;
  /** Draws a separator above the entry. */
  separated?: boolean;
}

/**
 * Overflow menu ("…") for secondary actions and hidden tabs. Opens with
 * click, Enter, Space or arrow down; arrows move, Enter selects, Escape
 * closes and returns the focus to the trigger.
 */
export function Menu({ label, items, trigger, triggerClassName, triggerText }: {
  label: string; items: MenuItem[]; trigger?: ReactNode; triggerClassName?: string; triggerText?: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  // The list is positioned fixed so that scroll containers (tables) do not
  // clip it; it opens upwards when there is no room below.
  const [pos, setPos] = useState<{ top?: number; bottom?: number; right: number }>({ right: 0 });
  const ref = useRef<HTMLDivElement>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const toggle = () => {
    const r = btn.current?.getBoundingClientRect();
    if (r) {
      const right = window.innerWidth - r.right;
      setPos(window.innerHeight - r.bottom < 220 ? { bottom: window.innerHeight - r.top + 4, right } : { top: r.bottom + 4, right });
    }
    setOpen((o) => !o);
  };
  const id = useId();
  const visible = items.filter((i) => !i.hidden);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") { setOpen(false); btn.current?.focus(); } };
    const close = () => setOpen(false);
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    window.addEventListener("resize", close);
    window.addEventListener("scroll", close, true);
    (ref.current?.querySelector<HTMLButtonElement>("[role=menuitem][aria-current=true]:not(:disabled)")
      ?? ref.current?.querySelector<HTMLButtonElement>("[role=menuitem]:not(:disabled)"))?.focus();
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("resize", close);
      window.removeEventListener("scroll", close, true);
    };
  }, [open]);

  if (visible.length === 0) return null;
  const move = (e: React.KeyboardEvent) => {
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
    e.preventDefault();
    const buttons = [...(ref.current?.querySelectorAll<HTMLButtonElement>("[role=menuitem]:not(:disabled)") ?? [])];
    const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
    const next = e.key === "Home" ? 0 : e.key === "End" ? buttons.length - 1 : (i + (e.key === "ArrowDown" ? 1 : buttons.length - 1)) % buttons.length;
    buttons[next]?.focus();
  };
  return (
    <div className="menu" ref={ref}>
      <button ref={btn} type="button" className={triggerClassName ?? "icon-btn"} aria-label={triggerText ? undefined : label} title={triggerText ? undefined : label}
        aria-haspopup="menu" aria-expanded={open} aria-controls={id} onClick={toggle}
        onKeyDown={(e) => { if (e.key === "ArrowDown" && !open) { e.preventDefault(); toggle(); } }}>
        {triggerText ?? trigger ?? <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="5" cy="12" r="1.6" /><circle cx="12" cy="12" r="1.6" /><circle cx="19" cy="12" r="1.6" /></svg>}
      </button>
      {open && (
        <div className="menu-list" role="menu" id={id} onKeyDown={move} style={pos}>
          {visible.map((i) => (
            <button key={i.label} type="button" role="menuitem" disabled={i.disabled} aria-current={i.active || undefined}
              className={[i.danger && "menu-danger", i.active && "menu-active", i.separated && "menu-separated"].filter(Boolean).join(" ")}
              onClick={() => { setOpen(false); btn.current?.focus(); i.onSelect(); }}>
              {i.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
