import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

interface InfoRowProps {
  /** Left-aligned HUD label. */
  label: string;
  /** Right-aligned value. */
  value: ReactNode;
  /** Render the value in the monospace face (ids, hosts, IPs). */
  mono?: boolean;
}

/**
 * A single key/value line inside a definition list (`<dl>`).
 * Shared by the campaign metadata and settings health panels so the
 * label/value rhythm stays identical across views.
 */
export function InfoRow({ label, value, mono }: InfoRowProps) {
  return (
    <div className="flex items-center justify-between gap-4">
      <dt className="hud-label">{label}</dt>
      <dd
        className={cn(
          mono
            ? "truncate font-mono text-xs text-text-primary"
            : "text-text-primary",
        )}
      >
        {value}
      </dd>
    </div>
  );
}
