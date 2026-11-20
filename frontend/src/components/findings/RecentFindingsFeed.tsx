import type { Vulnerability } from "@/types";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { EmptyState } from "@/components/ui/States";
import { normalizeSeverity } from "@/lib/severity";
import { formatRelative, truncate } from "@/lib/format";
import { ShieldAlert } from "lucide-react";

interface RecentFindingsFeedProps {
  findings: Vulnerability[];
  onSelect?: (finding: Vulnerability) => void;
  emptyHint?: string;
  /** ARIA live region — set true for live-updating feeds. */
  live?: boolean;
}

/**
 * Newest-first findings feed. Used on the dashboard and live campaign view.
 * Rows are buttons so the whole feed is keyboard-navigable.
 */
export function RecentFindingsFeed({
  findings,
  onSelect,
  emptyHint,
  live,
}: RecentFindingsFeedProps) {
  if (findings.length === 0) {
    return (
      <EmptyState
        icon={<ShieldAlert className="h-8 w-8" />}
        title="NO FINDINGS"
        message={emptyHint}
      />
    );
  }

  return (
    <ul
      className="divide-y divide-border"
      aria-live={live ? "polite" : undefined}
      aria-label="Recent findings"
    >
      {findings.map((v) => (
        <li key={v.id}>
          <button
            type="button"
            onClick={() => onSelect?.(v)}
            disabled={!onSelect}
            className="flex w-full items-start gap-3 px-4 py-3 text-left transition-colors hover:bg-surface-alt focus-visible:bg-surface-alt disabled:cursor-default"
          >
            <span className="w-20 shrink-0 pt-0.5">
              <SeverityBadge severity={normalizeSeverity(v.severity)} />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate font-display text-sm uppercase tracking-wide text-text-primary">
                {v.title}
              </span>
              <span className="block truncate font-mono text-xs text-text-muted">
                {v.endpoint || truncate(v.description ?? "", 60) || "—"}
              </span>
            </span>
            <span className="shrink-0 font-mono text-[0.625rem] text-text-muted">
              {formatRelative(v.discovered_at)}
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}
