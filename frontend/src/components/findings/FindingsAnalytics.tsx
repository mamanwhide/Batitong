import { Suspense, lazy, type ReactNode } from "react";
import { Activity, Bot, Boxes, Crosshair, Gauge, Server } from "lucide-react";
import type { FindingsSummary } from "@/types";

// Recharts is heavy (~500KB) — load the modern charts only when the band mounts.
const FindingsChartsRow = lazy(() =>
  import("@/components/findings/FindingsCharts").then((m) => ({
    default: m.FindingsChartsRow,
  })),
);

/**
 * Findings "intel band" — an analytics header driven by the server-side summary
 * (aggregate over ALL findings). KPIs + modern charts (severity polar, category
 * radar, exploitation pyramid) give the overview; severity/status filtering
 * lives in the FilterBar, while category/agent filtering uses the clickable
 * chips below (those facets are not in the FilterBar).
 */

interface FindingsAnalyticsProps {
  summary?: FindingsSummary;
  loading?: boolean;
  activeCategory: string | null;
  activeAgent: string | null;
  onToggleCategory: (c: string) => void;
  onToggleAgent: (a: string) => void;
}

function labelOf(cat: string): string {
  return cat.replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function FindingsAnalytics({
  summary,
  loading = false,
  activeCategory,
  activeAgent,
  onToggleCategory,
  onToggleAgent,
}: FindingsAnalyticsProps) {
  return (
    <div className="mb-4 flex flex-col gap-3">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Kpi icon={<Crosshair className="h-4 w-4" />} label="Critical"
          value={summary?.severity?.critical ?? 0} accent="var(--sev-critical)" />
        <Kpi icon={<Activity className="h-4 w-4" />} label="Exploited"
          value={summary?.exploited ?? 0} accent="var(--red)" />
        <Kpi icon={<Gauge className="h-4 w-4" />} label="Avg CVSS"
          value={summary?.avg_cvss ? summary.avg_cvss.toFixed(1) : "—"} />
        <Kpi icon={<Server className="h-4 w-4" />} label="Hosts"
          value={summary?.hosts ?? 0} />
      </div>

      <Suspense
        fallback={
          <div className="h-[218px] animate-pulse rounded-sm border border-border bg-surface" />
        }
      >
        <FindingsChartsRow summary={summary} />
      </Suspense>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <ChipList
          icon={<Boxes className="h-3.5 w-3.5" />}
          title="Top Categories"
          rows={summary?.categories ?? []}
          active={activeCategory}
          onToggle={onToggleCategory}
          label={labelOf}
        />
        <ChipList
          icon={<Bot className="h-3.5 w-3.5" />}
          title="By Agent"
          rows={summary?.agents ?? []}
          active={activeAgent}
          onToggle={onToggleAgent}
          label={labelOf}
        />
      </div>

      {loading && (
        <div className="h-0.5 animate-pulse bg-cyan/40" />
      )}
    </div>
  );
}

function Kpi({
  icon, label, value, accent,
}: {
  icon: ReactNode;
  label: string;
  value: ReactNode;
  accent?: string;
}) {
  return (
    <div
      className="flex flex-col justify-between rounded-hud border border-border bg-surface p-3"
      style={accent ? { borderLeft: `2px solid ${accent}` } : undefined}
    >
      <div className="flex items-center gap-1.5 text-text-muted">
        {icon}
        <span className="hud-label">{label}</span>
      </div>
      <span className="mt-1 font-mono text-2xl leading-none text-text-primary">
        {value}
      </span>
    </div>
  );
}

function SectionLabel({ icon, text }: { icon: ReactNode; text: string }) {
  return (
    <div className="flex items-center gap-1.5 text-text-muted">
      {icon}
      <span className="hud-label">{text}</span>
    </div>
  );
}

function ChipList({
  icon, title, rows, active, onToggle, label,
}: {
  icon: ReactNode;
  title: string;
  rows: { key: string; count: number }[];
  active: string | null;
  onToggle: (key: string) => void;
  label: (k: string) => string;
}) {
  return (
    <div className="rounded-hud border border-border bg-surface p-3">
      <SectionLabel icon={icon} text={title} />
      {rows.length === 0 ? (
        <p className="mt-2 font-mono text-[0.7rem] text-text-muted">No data yet.</p>
      ) : (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {rows.map(({ key, count }) => {
            const on = active === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => onToggle(key)}
                title={`${label(key)} — ${count}`}
                className={`inline-flex items-center gap-1.5 border px-2 py-1 font-mono text-[0.625rem] uppercase tracking-wide transition-colors ${
                  on
                    ? "border-cyan/60 bg-cyan/15 text-cyan"
                    : "border-border text-text-sec hover:border-cyan/40 hover:text-cyan"
                }`}
              >
                <span className="max-w-[10rem] truncate">{label(key)}</span>
                <span className="text-text-muted">{count}</span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
