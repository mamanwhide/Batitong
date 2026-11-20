import type { CampaignStatus } from "@/types";
import { useElapsed } from "@/hooks/useElapsed";
import { formatClock, formatDuration } from "@/lib/format";
import { campaignStatusMeta } from "@/lib/status";

interface LiveBadgeProps {
  status: CampaignStatus;
  /** Campaign start timestamp (ISO). Drives the live elapsed timer. */
  startIso?: string;
  /** Final duration in seconds, used once the campaign is no longer live. */
  durationSeconds?: number;
}

/**
 * Status pill + timer for a campaign.
 * - live: pulsing green dot + ticking HH:MM:SS elapsed clock (ARIA timer)
 * - completed/failed: static dot + frozen total duration
 *
 * Status is conveyed by color AND label AND (for live) motion — never color alone.
 */
export function LiveBadge({ status, startIso, durationSeconds }: LiveBadgeProps) {
  const isLive = status === "live";
  const elapsed = useElapsed(startIso, isLive);
  const meta = campaignStatusMeta(status);

  const timeText = isLive
    ? formatClock(elapsed)
    : formatDuration(durationSeconds ?? 0);

  return (
    <div className="flex items-center gap-3 rounded-lg border border-border bg-surface px-3 py-1.5">
      <span className="flex items-center gap-2">
        <span
          className={isLive ? "live-dot animate-pulse-live" : "live-dot"}
          style={{ backgroundColor: meta.color, boxShadow: "none" }}
          aria-hidden
        />
        <span
          className="font-display text-xs font-semibold uppercase tracking-widest"
          style={{ color: meta.color }}
        >
          {meta.label}
        </span>
      </span>

      <span className="h-4 w-px bg-border" aria-hidden />

      <span
        className="font-mono text-sm tabular-nums text-text-primary"
        role="timer"
        aria-live="off"
        aria-label={isLive ? "Elapsed time" : "Total duration"}
        title={isLive ? "Elapsed" : "Duration"}
      >
        {timeText}
      </span>
    </div>
  );
}
