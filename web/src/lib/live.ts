import { useEffect, useRef, useSyncExternalStore } from "react";
import { formatRelative } from "./format";

// One shared clock for all relative times ("in 13 hours", "5 minutes
// ago"). Components re-render only when their text changes.
const listeners = new Set<() => void>();
let clock: number | undefined;

function subscribe(fn: () => void) {
  listeners.add(fn);
  if (clock === undefined) clock = window.setInterval(() => listeners.forEach((l) => l()), 1000);
  return () => {
    listeners.delete(fn);
    if (listeners.size === 0 && clock !== undefined) {
      window.clearInterval(clock);
      clock = undefined;
    }
  };
}

/** Relative time that stays current while the page is open. */
export function useRelative(iso: string | null | undefined, lang: string): string {
  return useSyncExternalStore(subscribe, () => formatRelative(iso, lang));
}

/**
 * Calls load every ms milliseconds while the page is visible, and at once
 * when it becomes visible again. The latest load is always used.
 */
export function usePolling(load: () => void, ms: number) {
  const fn = useRef(load);
  fn.current = load;
  useEffect(() => {
    let id: number | undefined;
    const start = () => {
      if (id === undefined) id = window.setInterval(() => fn.current(), ms);
    };
    const stop = () => {
      if (id !== undefined) window.clearInterval(id);
      id = undefined;
    };
    const onVisible = () => {
      if (document.hidden) stop();
      else {
        fn.current();
        start();
      }
    };
    if (!document.hidden) start();
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [ms]);
}

/** Keeps the previous value when the new one has the same content. */
export function sameOr<T>(prev: T, next: T): T {
  return JSON.stringify(prev) === JSON.stringify(next) ? prev : next;
}
