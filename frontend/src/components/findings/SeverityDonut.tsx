import { useMemo } from "react";
import { Cell, Pie, PieChart, ResponsiveContainer } from "recharts";
import type { CampaignStats } from "@/types";
import { SEVERITY_COLOR, SEVERITY_LABEL } from "@/lib/severity";
import type { Severity } from "@/types";

interface SeverityDonutProps {
  /** Aggregated severity counts. */
  counts: Pick<CampaignStats, "critical" | "high" | "medium" | "low" | "info">;
}

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

/**
 * Severity distribution donut.
 * - empty: shows a muted ring + "NO DATA"
 * - populated: proportional ring with center total + legend
 * Honors prefers-reduced-motion (Recharts isAnimationActive disabled).
 */
export function SeverityDonut({ counts }: SeverityDonutProps) {
  const reducedMotion =
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

  const data = useMemo(
    () =>
      ORDER.map((sev) => ({
        name: SEVERITY_LABEL[sev],
        severity: sev,
        value: counts[sev] ?? 0,
      })).filter((d) => d.value > 0),
    [counts],
  );

  const total = useMemo(
    () => ORDER.reduce((sum, sev) => sum + (counts[sev] ?? 0), 0),
    [counts],
  );

  return (
    <div className="flex flex-col items-center gap-4 p-4 sm:flex-row sm:items-center">
      <div className="relative h-40 w-40 shrink-0">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={total === 0 ? [{ name: "empty", value: 1 }] : data}
              dataKey="value"
              nameKey="name"
              innerRadius={52}
              outerRadius={72}
              startAngle={90}
              endAngle={-270}
              stroke="var(--bg)"
              strokeWidth={2}
              isAnimationActive={!reducedMotion}
            >
              {total === 0 ? (
                <Cell fill="var(--surface-alt)" />
              ) : (
                data.map((d) => (
                  <Cell key={d.severity} fill={SEVERITY_COLOR[d.severity]} />
                ))
              )}
            </Pie>
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-display text-3xl font-bold leading-none text-text-primary">
            {total}
          </span>
          <span className="hud-label mt-1">{total === 0 ? "NO DATA" : "TOTAL"}</span>
        </div>
      </div>

      {/* Legend */}
      <ul className="flex w-full flex-col gap-1.5" role="list">
        {ORDER.map((sev) => (
          <li key={sev} className="flex items-center gap-2.5 text-sm">
            <span
              className="h-2.5 w-2.5 shrink-0"
              style={{ backgroundColor: SEVERITY_COLOR[sev] }}
              aria-hidden
            />
            <span className="flex-1 font-mono text-xs uppercase tracking-wider text-text-sec">
              {SEVERITY_LABEL[sev]}
            </span>
            <span className="font-mono text-sm text-text-primary">
              {counts[sev] ?? 0}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
