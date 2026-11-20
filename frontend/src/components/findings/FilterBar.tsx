import { cn } from "@/lib/cn";

interface FilterOption<T extends string> {
  value: T;
  label: string;
  color?: string;
}

interface FilterGroupProps<T extends string> {
  label: string;
  options: FilterOption<T>[];
  /** Currently selected values (multi-select). */
  selected: Set<T>;
  onToggle: (value: T) => void;
}

/**
 * A labelled group of multi-select pill filters.
 * Conveys selection by background + border + check, never color alone.
 */
export function FilterGroup<T extends string>({
  label,
  options,
  selected,
  onToggle,
}: FilterGroupProps<T>) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap items-center gap-2">
      <span className="hud-label mr-1">{label}</span>
      {options.map((opt) => {
        const active = selected.has(opt.value);
        return (
          <button
            key={opt.value}
            type="button"
            aria-pressed={active}
            onClick={() => onToggle(opt.value)}
            className={cn(
              "border px-2.5 py-1 font-mono text-[0.625rem] uppercase tracking-widest transition-colors",
              active
                ? "text-bg"
                : "border-border bg-transparent text-text-sec hover:border-text-muted hover:text-text-primary",
            )}
            style={
              active
                ? {
                    backgroundColor: opt.color ?? "var(--cyan)",
                    borderColor: opt.color ?? "var(--cyan)",
                  }
                : undefined
            }
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

interface FilterBarProps {
  children: React.ReactNode;
  onClear?: () => void;
  hasActive?: boolean;
}

/** Container row for one or more FilterGroups with a Clear action. */
export function FilterBar({ children, onClear, hasActive }: FilterBarProps) {
  return (
    <div className="mb-4 flex flex-wrap items-center gap-x-6 gap-y-3 rounded-hud border border-border bg-surface px-4 py-3">
      {children}
      {hasActive && onClear && (
        <button
          type="button"
          onClick={onClear}
          className="ml-auto font-mono text-[0.625rem] uppercase tracking-widest text-text-muted underline-offset-2 hover:text-amber hover:underline"
        >
          Clear all
        </button>
      )}
    </div>
  );
}
