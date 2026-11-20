import { useEffect, useMemo, useRef, useState } from "react";
import type { Vulnerability } from "@/types";
import { useCampaignStream } from "@/hooks/useCampaignStream";
import type { StreamConnection } from "@/hooks/useCampaignStream";
import { RecentFindingsFeed } from "@/components/findings/RecentFindingsFeed";
import { severityWeight } from "@/lib/severity";

interface LiveFindingsFeedProps {
  campaignId: string;
  /** Findings already loaded for the campaign (seed for the live list). */
  seed: Vulnerability[];
  /** Whether the campaign is still live (controls SSE subscription). */
  live: boolean;
  onSelect?: (finding: Vulnerability) => void;
}

const CONNECTION_META: Record<
  StreamConnection,
  { color: string; label: string; pulse: boolean }
> = {
  connecting: { color: "var(--amber)", label: "CONNECTING", pulse: true },
  open: { color: "var(--green)", label: "STREAMING", pulse: true },
  error: { color: "var(--red)", label: "DISCONNECTED", pulse: false },
  closed: { color: "var(--text-muted)", label: "IDLE", pulse: false },
};

/**
 * SSE-driven findings feed for a live campaign.
 *
 * Seeds from the findings already fetched by the page, then prepends any new
 * `finding` events streamed over SSE (deduped by id). Newest, highest-severity
 * findings surface first. Reuses RecentFindingsFeed for presentation.
 */
export function LiveFindingsFeed({
  campaignId,
  seed,
  live,
  onSelect,
}: LiveFindingsFeedProps) {
  const [streamed, setStreamed] = useState<Vulnerability[]>([]);
  const seenRef = useRef<Set<string>>(new Set());

  // Reset accumulated stream state when the campaign changes.
  useEffect(() => {
    setStreamed([]);
    seenRef.current = new Set();
  }, [campaignId]);

  const connection = useCampaignStream(
    campaignId,
    (event) => {
      if (event.type === "finding") {
        const f = event.finding;
        if (!f?.id || seenRef.current.has(f.id)) return;
        seenRef.current.add(f.id);
        setStreamed((prev) => [f, ...prev]);
      }
    },
    live,
  );

  const merged = useMemo(() => {
    const byId = new Map<string, Vulnerability>();
    for (const v of seed) if (v?.id) byId.set(v.id, v);
    for (const v of streamed) if (v?.id) byId.set(v.id, v);
    return Array.from(byId.values()).sort((a, b) => {
      const ta = a.discovered_at ?? "";
      const tb = b.discovered_at ?? "";
      if (ta !== tb) return tb.localeCompare(ta);
      return severityWeight(a.severity) - severityWeight(b.severity);
    });
  }, [seed, streamed]);

  const meta = live
    ? CONNECTION_META[connection]
    : { color: "var(--text-muted)", label: "ENDED", pulse: false };

  return (
    <div className="flex h-full flex-col">
      <header className="flex items-center justify-between border-b border-border px-4 py-2.5">
        <span className="hud-label">LIVE FINDINGS</span>
        <span className="flex items-center gap-2">
          <span
            className={meta.pulse ? "live-dot animate-pulse-live" : "live-dot"}
            style={{ backgroundColor: meta.color, boxShadow: "none" }}
            aria-hidden
          />
          <span
            className="font-mono text-[0.625rem] uppercase tracking-widest"
            style={{ color: meta.color }}
          >
            {meta.label}
          </span>
        </span>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <RecentFindingsFeed
          findings={merged}
          onSelect={onSelect}
          live={live}
          emptyHint={
            live
              ? "Findings appear here in real time as the AI agents discover them."
              : "No findings were recorded for this campaign."
          }
        />
      </div>
    </div>
  );
}
