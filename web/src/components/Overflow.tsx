import { type CSSProperties, useCallback, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { classNames } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { Menu } from "./Menu";

/**
 * Measures how many items of a bar fit into its width. All items and the
 * overflow trigger are rendered once in an invisible row; the bar itself
 * shows only what fits. Reacts live to size changes of the bar.
 */
function useFit(count: number, deps: unknown[]) {
  const bar = useRef<HTMLDivElement>(null);
  const measure = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [sizes, setSizes] = useState<{ items: number[]; more: number; compact: number; gap: number } | null>(null);

  const read = useCallback(() => {
    const m = measure.current;
    if (!m) return;
    const els = [...m.children] as HTMLElement[];
    const gap = parseFloat(getComputedStyle(m).columnGap) || 0;
    setSizes({ items: els.slice(0, count).map((e) => e.offsetWidth), more: els[count]?.offsetWidth ?? 0, compact: els[count + 1]?.offsetWidth ?? 0, gap });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [count, ...deps]);

  useLayoutEffect(() => {
    read();
    const el = bar.current;
    if (!el) return;
    setWidth(el.clientWidth);
    const ro = new ResizeObserver(() => { setWidth(el.clientWidth); read(); });
    ro.observe(el);
    return () => ro.disconnect();
  }, [read]);
  return { bar, measure, width, sizes };
}

/** Sum of widths plus gaps. */
const span = (ws: number[], gap: number) => ws.reduce((a, b) => a + b, 0) + gap * Math.max(ws.length - 1, 0);

export interface TabDef {
  key: string;
  label: string;
  /** Count or other suffix shown after the label. */
  suffix?: ReactNode;
  /** Route of the tab; without it onSelect is called. */
  to?: string;
}

/**
 * Tab bar: all tabs when they fit; otherwise as many as fit
 * plus "More" with the rest; with very little room one control with the
 * active tab and "…". Never scrolls, never wraps, keeps its height.
 */
export function TabBar({ tabs, active, onSelect, label, small, vertical }: {
  tabs: TabDef[]; active: string; onSelect?: (key: string) => void; label: string; small?: boolean; vertical?: boolean;
}) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { bar, measure, width, sizes } = useFit(tabs.length, [tabs.map((x) => x.label + String(x.suffix ?? "")).join("|")]);
  const select = (x: TabDef) => (x.to ? navigate(x.to) : onSelect?.(x.key));
  const fullText = (x: TabDef) => <>{x.label}{x.suffix}</>;

  let visible = tabs.length;
  let compact = false;
  if (!vertical && sizes && width > 0 && span(sizes.items, sizes.gap) > width) {
    visible = 0;
    while (visible < tabs.length && span([...sizes.items.slice(0, visible + 1), sizes.more], sizes.gap) <= width) visible++;
    compact = visible <= 2;
  }
  const hidden = tabs.slice(visible);
  const activeHidden = hidden.some((x) => x.key === active);
  const current = tabs.find((x) => x.key === active);

  const tab = (x: TabDef, measuring = false) => {
    const cls = classNames("tab", x.key === active && !measuring && "active");
    const props = { role: "tab", "aria-selected": x.key === active, tabIndex: measuring ? -1 : undefined };
    if (x.to) {
      return measuring ? <a key={x.key} className={cls}>{fullText(x)}</a>
        : <Link key={x.key} to={x.to} className={cls} {...props}>{fullText(x)}</Link>;
    }
    return <button key={x.key} type="button" className={cls} {...props} onClick={measuring ? undefined : () => select(x)}>{fullText(x)}</button>;
  };
  const menuItems = (list: TabDef[]) => list.map((x) => ({ label: x.label, active: x.key === active, onSelect: () => select(x) }));

  return (
    <div className={classNames("tabs", small && "tabs-small", vertical && "tabs-vertical")} role="tablist" aria-label={label} ref={bar}>
      {!vertical && (
        <div className="tabs-measure" ref={measure} aria-hidden="true">
          {tabs.map((x) => tab(x, true))}
          <button type="button" className="tab tab-more" tabIndex={-1}>{t("common.more")} <Chevron /></button>
          <button type="button" className="tab tab-compact" tabIndex={-1}><span>{current?.label}</span> …</button>
        </div>
      )}
      {compact ? (
        <div className="tabs-compact">
          <span className="tab active">{current ? fullText(current) : ""}</span>
          <Menu label={t("common.all_tabs")} items={menuItems(tabs)} triggerClassName="tab tab-more" triggerText="…" />
        </div>
      ) : (
        <>
          {tabs.slice(0, visible).map((x) => tab(x))}
          {hidden.length > 0 && (
            <Menu label={t("common.more")} items={menuItems(hidden)} triggerClassName={classNames("tab tab-more", activeHidden && "active")}
              triggerText={<>{t("common.more")} <Chevron /></>} />
          )}
        </>
      )}
    </div>
  );
}

function Chevron() {
  return <svg className="chevron" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" /></svg>;
}

export interface ActionDef {
  key: string;
  label: string;
  onClick?: () => void;
  /** Route for link actions. */
  to?: string;
  variant?: "primary" | "secondary" | "danger";
  disabled?: boolean;
  busy?: boolean;
  title?: string;
  /** Higher stays visible longer; default: primary 3, others 1, danger 0. */
  priority?: number;
  hidden?: boolean;
}

/**
 * Button bar: buttons that do not fit move into "…",
 * lowest priority first, keeping their order. Destructive actions appear
 * at the end of the menu, separated.
 */
export function ActionBar({ actions, label }: { actions: (ActionDef | false | null | undefined)[]; label?: string }) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const list = actions.filter((a): a is ActionDef => !!a && !a.hidden);
  const { bar, measure, width, sizes } = useFit(list.length, [list.map((a) => a.label + a.busy).join("|")]);

  const prio = (a: ActionDef) => a.priority ?? (a.variant === "primary" ? 3 : a.variant === "danger" ? 0 : 1);
  const shown = new Set(list.map((a) => a.key));
  if (sizes && width > 0 && span(sizes.items, sizes.gap) > width) {
    // Drop the lowest priority (rightmost first) until the rest fits next to "…".
    const order = list.map((a, i) => ({ a, i })).sort((x, y) => prio(x.a) - prio(y.a) || y.i - x.i);
    for (const { a } of order) {
      const widths = list.filter((x) => shown.has(x.key)).map((x) => sizes.items[list.indexOf(x)]!);
      if (span([...widths, sizes.more], sizes.gap) <= width) break;
      shown.delete(a.key);
    }
  }
  const overflow = list.filter((a) => !shown.has(a.key));
  const run = (a: ActionDef) => (a.to ? navigate(a.to) : a.onClick?.());
  const button = (a: ActionDef, measuring = false) => {
    const cls = classNames("btn", `btn-${a.variant ?? "secondary"}`);
    if (a.to && !measuring) return <Link key={a.key} className={classNames(cls, a.disabled && "disabled")} to={a.to} title={a.title} aria-disabled={a.disabled || undefined}>{a.label}</Link>;
    return (
      <button key={a.key} type="button" className={cls} title={a.title} tabIndex={measuring ? -1 : undefined}
        disabled={!measuring && (a.disabled || a.busy)} aria-busy={a.busy || undefined} onClick={measuring ? undefined : () => run(a)}>
        {a.busy && <span className="spinner" aria-hidden="true" />}{a.label}
      </button>
    );
  };
  const normal = overflow.filter((a) => a.variant !== "danger");
  const danger = overflow.filter((a) => a.variant === "danger");
  return (
    <div className="action-bar" ref={bar} role="toolbar" aria-label={label}
      style={sizes ? ({ "--action-full": span(sizes.items, sizes.gap) + "px" } as CSSProperties) : undefined}>
      <div className="action-measure" ref={measure} aria-hidden="true">
        {list.map((a) => button(a, true))}
        <button type="button" className="btn btn-secondary action-more" tabIndex={-1}>…</button>
      </div>
      {list.filter((a) => shown.has(a.key)).map((a) => button(a))}
      {overflow.length > 0 && (
        <Menu label={t("common.more_actions")} triggerClassName="btn btn-secondary action-more" triggerText="…"
          items={[...normal, ...danger].map((a, i) => ({ label: a.label, disabled: a.disabled || a.busy, danger: a.variant === "danger",
            separated: a.variant === "danger" && i === normal.length && normal.length > 0, onSelect: () => run(a) }))} />
      )}
    </div>
  );
}
