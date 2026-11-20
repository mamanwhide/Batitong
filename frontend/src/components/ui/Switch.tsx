import { cn } from "@/lib/cn";

interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  description?: string;
  id?: string;
}

/** Accessible on/off toggle (role=switch, keyboard + screen-reader friendly). */
export function Switch({ checked, onChange, label, description, id }: SwitchProps) {
  return (
    <div className="flex items-center justify-between gap-4">
      <div className="min-w-0">
        <label
          htmlFor={id}
          className="block font-display text-sm uppercase tracking-wide text-text-primary"
        >
          {label}
        </label>
        {description && (
          <p className="mt-0.5 text-xs text-text-muted">{description}</p>
        )}
      </div>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={cn(
          "relative h-6 w-11 shrink-0 border transition-colors",
          checked ? "border-green bg-green/20" : "border-border bg-surface-alt",
        )}
      >
        <span
          className={cn(
            "absolute top-0.5 h-4 w-4 transition-all",
            checked ? "left-[1.5rem] bg-green" : "left-0.5 bg-text-muted",
          )}
        />
      </button>
    </div>
  );
}
