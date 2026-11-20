import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

interface StatProps {
  label: string;
  value: ReactNode;
  hint?: string;
  accent?: string;
  className?: string;
}

/** Compact metric tile used on the dashboard. */
export function Stat({ label, value, hint, accent, className }: StatProps) {
  return (
    <div className={cn("hud-panel px-4 py-3", className)}>
      <p className="hud-label">{label}</p>
      <p
        className="mt-1 font-display text-3xl font-bold leading-none"
        style={accent ? { color: accent } : undefined}
      >
        {value}
      </p>
      {hint && <p className="mt-1 text-xs text-text-muted">{hint}</p>}
    </div>
  );
}
