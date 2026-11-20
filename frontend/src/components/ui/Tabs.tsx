import { useId, useRef, useState, type ReactNode } from "react";
import { cn } from "@/lib/cn";

export interface TabItem {
  value: string;
  label: string;
  /** Optional trailing count/badge text. */
  hint?: string;
}

interface TabsProps {
  tabs: TabItem[];
  value: string;
  onChange: (value: string) => void;
  /** Right-aligned content in the tab bar (e.g. a live indicator). */
  action?: ReactNode;
}

/**
 * Accessible tab bar (ARIA tablist) with roving arrow-key navigation.
 * Render the active panel yourself, wired to the returned `value`.
 */
export function Tabs({ tabs, value, onChange, action }: TabsProps) {
  const baseId = useId();
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const [focusIndex, setFocusIndex] = useState(() =>
    Math.max(0, tabs.findIndex((t) => t.value === value)),
  );

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    e.preventDefault();
    const dir = e.key === "ArrowRight" ? 1 : -1;
    const next = (focusIndex + dir + tabs.length) % tabs.length;
    setFocusIndex(next);
    refs.current[next]?.focus();
    onChange(tabs[next].value);
  };

  return (
    <div
      role="tablist"
      aria-label="Campaign views"
      onKeyDown={onKeyDown}
      className="flex items-center gap-1 border-b border-border"
    >
      {tabs.map((t, i) => {
        const active = t.value === value;
        return (
          <button
            key={t.value}
            ref={(el) => (refs.current[i] = el)}
            role="tab"
            id={`${baseId}-tab-${t.value}`}
            aria-selected={active}
            aria-controls={`${baseId}-panel-${t.value}`}
            tabIndex={active ? 0 : -1}
            onClick={() => {
              setFocusIndex(i);
              onChange(t.value);
            }}
            className={cn(
              "-mb-px flex items-center gap-2 border-b-2 px-4 py-2.5 font-display text-xs uppercase tracking-widest transition-colors",
              active
                ? "border-cyan text-cyan"
                : "border-transparent text-text-muted hover:text-text-primary",
            )}
          >
            {t.label}
            {t.hint && (
              <span className="font-mono text-[0.625rem] text-text-muted">
                {t.hint}
              </span>
            )}
          </button>
        );
      })}
      {action && <span className="ml-auto pr-2">{action}</span>}
    </div>
  );
}
