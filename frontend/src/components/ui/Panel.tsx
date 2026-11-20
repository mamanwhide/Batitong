import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

interface PanelProps {
  children: ReactNode;
  className?: string;
  /** Section label rendered in the panel header. */
  label?: string;
  /** Optional right-aligned header content (actions, badges). */
  action?: ReactNode;
  /** Disable the chamfered clip-path (e.g. for scroll containers). */
  flat?: boolean;
}

/** The signature chamfered HUD surface. */
export function Panel({ children, className, label, action, flat }: PanelProps) {
  return (
    <section
      className={cn(
        flat ? "rounded-hud border border-border bg-surface" : "hud-panel",
        "relative",
        className,
      )}
    >
      {(label || action) && (
        <header className="flex items-center justify-between border-b border-border px-4 py-2.5">
          {label && <span className="hud-label">{label}</span>}
          {action}
        </header>
      )}
      {children}
    </section>
  );
}
