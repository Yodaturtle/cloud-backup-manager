import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from "react";

type Kind = "success" | "error" | "info";
interface Toast { id: number; kind: Kind; text: string; leaving?: boolean }

const Ctx = createContext<((text: string, kind?: Kind) => void) | null>(null);

/**
 * Short confirmations ("Gespeichert.") appear as toasts instead of inline
 * alerts, so the layout does not jump. Errors that need attention stay
 * inline next to the form that caused them.
 */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const next = useRef(1);
  const remove = useCallback((id: number) => {
    setToasts((ts) => ts.map((t) => (t.id === id ? { ...t, leaving: true } : t)));
    window.setTimeout(() => setToasts((ts) => ts.filter((t) => t.id !== id)), 180);
  }, []);
  const show = useCallback((text: string, kind: Kind = "success") => {
    const id = next.current++;
    setToasts((ts) => [...ts.slice(-3), { id, kind, text }]);
    window.setTimeout(() => remove(id), kind === "error" ? 7000 : 3500);
  }, [remove]);
  return (
    <Ctx.Provider value={show}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast-${t.kind}${t.leaving ? " toast-leaving" : ""}`}>
            <span className="toast-icon" aria-hidden="true" />
            <span>{t.text}</span>
            <button className="toast-close" aria-label="×" onClick={() => remove(t.id)}>×</button>
          </div>
        ))}
      </div>
    </Ctx.Provider>
  );
}

export function useToast() {
  const v = useContext(Ctx);
  if (!v) throw new Error("ToastProvider missing");
  return v;
}
