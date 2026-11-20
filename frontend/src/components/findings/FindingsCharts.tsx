import { useMemo, type ReactNode } from "react";
import {
  Bar, BarChart, PolarAngleAxis, PolarGrid, Radar, RadarChart, RadialBar,
  RadialBarChart, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import type { FindingsSummary, Severity } from "@/types";
import { SEVERITY_LABEL, SEVERITY_ORDER } from "@/lib/severity";

/**
 * Modern findings visualisations (recharts). Imported lazily by the analytics
 * band so the ~500KB chart lib never lands in the initial bundle. Colours are
 * resolved from the live CSS theme variables (recharts sets fill as an SVG
 * attribute, which does not evaluate var()), so the charts track the HUD theme.
 */

function cssVar(name: string, fallback = "#8899a6"): string {
  if (typeof document === "undefined") return fallback;
  const v = getComputedStyle(document.documentElement)
    .getPropertyValue(name)
    .trim();
  return v || fallback;
}

const SEV_VAR: Record<Severity, string> = {
  critical: "--sev-critical",
  high: "--sev-high",
  medium: "--sev-medium",
  low: "--sev-low",
  info: "--sev-info",
};

function labelOf(k: string): string {
  return k.replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function useTheme() {
  return useMemo(
    () => ({
      cyan: cssVar("--cyan", "#de1a34"),
      red: cssVar("--red", "#de1a34"),
      border: cssVar("--border", "#22333b"),
      muted: cssVar("--text-muted", "#4a6470"),
      surface: cssVar("--surface", "#0d141a"),
      term: cssVar("--term-bg", "#060a0d"),
      text: cssVar("--text-primary", "#c8d6de"),
    }),
    [],
  );
}

function tooltipProps(t: ReturnType<typeof useTheme>) {
  return {
    contentStyle: {
      background: t.surface,
      border: `1px solid ${t.border}`,
      borderRadius: 0,
      fontFamily: "monospace",
      fontSize: 11,
      color: t.text,
    },
    itemStyle: { color: t.text },
    labelStyle: { color: t.muted },
    cursor: { fill: "rgba(255,255,255,0.04)" },
  };
}

function ChartFrame({
  title, children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <div className="flex flex-col rounded-hud border border-border bg-surface p-3">
      <span className="hud-label mb-1 text-text-muted">{title}</span>
      {children}
    </div>
  );
}

function Empty({ h = 170, message = "No data yet" }: { h?: number; message?: string }) {
  return (
    <div
      style={{ height: h }}
      className="flex items-center justify-center font-mono text-[0.7rem] text-text-muted"
    >
      {message}
    </div>
  );
}

/** Severity distribution as a polar / radial-bar chart. */
function SeverityPolar({ severity }: { severity: Record<Severity, number> }) {
  const data = useMemo(
    () =>
      SEVERITY_ORDER.map((s) => ({
        name: SEVERITY_LABEL[s],
        value: severity?.[s] ?? 0,
        fill: cssVar(SEV_VAR[s]),
      })).filter((d) => d.value > 0),
    [severity],
  );
  const t = useTheme();
  if (!data.length) return <Empty />;
  return (
    <ResponsiveContainer width="100%" height={170}>
      <RadialBarChart
        innerRadius="24%"
        outerRadius="100%"
        data={data}
        startAngle={90}
        endAngle={-270}
      >
        <RadialBar
          background={{ fill: t.term }}
          dataKey="value"
          cornerRadius={2}
        />
        <Tooltip {...tooltipProps(t)} />
      </RadialBarChart>
    </ResponsiveContainer>
  );
}

/** Top vulnerability categories as a radar (finding "shape"). */
function CategoryRadar({
  categories,
}: {
  categories: { key: string; count: number }[];
}) {
  const t = useTheme();
  const data = useMemo(
    () =>
      categories
        .slice(0, 6)
        .map((c) => ({ label: labelOf(c.key).slice(0, 16), count: c.count })),
    [categories],
  );
  if (data.length < 3) return <Empty message="Need ≥3 categories" />;
  return (
    <ResponsiveContainer width="100%" height={190}>
      <RadarChart data={data} outerRadius="66%">
        <PolarGrid stroke={t.border} />
        <PolarAngleAxis
          dataKey="label"
          tick={{ fill: t.muted, fontSize: 9 }}
        />
        <Radar dataKey="count" stroke={t.cyan} fill={t.cyan} fillOpacity={0.3} />
        <Tooltip {...tooltipProps(t)} />
      </RadarChart>
    </ResponsiveContainer>
  );
}

/** Exploitation posture as a population pyramid: open (left) vs exploited
 *  (right) per severity, using a diverging stacked bar. */
function ExploitationPyramid({
  posture,
}: {
  posture: Record<Severity, { open: number; exploited: number }>;
}) {
  const t = useTheme();
  const data = useMemo(
    () =>
      SEVERITY_ORDER.map((s) => ({
        sev: SEVERITY_LABEL[s].slice(0, 4),
        open: -(posture?.[s]?.open ?? 0),
        exploited: posture?.[s]?.exploited ?? 0,
      })),
    [posture],
  );
  const has = data.some((d) => d.open !== 0 || d.exploited !== 0);
  if (!has) return <Empty message="No exploitation data" />;
  return (
    <ResponsiveContainer width="100%" height={190}>
      <BarChart
        data={data}
        layout="vertical"
        stackOffset="sign"
        margin={{ top: 4, right: 8, bottom: 0, left: 0 }}
      >
        <XAxis
          type="number"
          tickFormatter={(v) => String(Math.abs(Number(v)))}
          tick={{ fill: t.muted, fontSize: 9 }}
          axisLine={false}
          tickLine={false}
        />
        <YAxis
          type="category"
          dataKey="sev"
          tick={{ fill: t.muted, fontSize: 9 }}
          axisLine={false}
          tickLine={false}
          width={30}
        />
        <ReferenceLine x={0} stroke={t.border} />
        <Tooltip
          {...tooltipProps(t)}
          formatter={(v: number, n) => [Math.abs(Number(v)), n]}
        />
        <Bar dataKey="open" name="Open" stackId="s" fill={t.muted} />
        <Bar dataKey="exploited" name="Exploited" stackId="s" fill={t.red} />
      </BarChart>
    </ResponsiveContainer>
  );
}

/** The three modern charts composed into a responsive row. */
export function FindingsChartsRow({ summary }: { summary?: FindingsSummary }) {
  return (
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
      <ChartFrame title="Severity (polar)">
        <SeverityPolar severity={summary?.severity ?? {
          critical: 0, high: 0, medium: 0, low: 0, info: 0,
        }} />
      </ChartFrame>
      <ChartFrame title="Category profile (radar)">
        <CategoryRadar categories={summary?.categories ?? []} />
      </ChartFrame>
      <ChartFrame title="Exploitation pyramid (open ↔ exploited)">
        <ExploitationPyramid posture={summary?.posture ?? {
          critical: { open: 0, exploited: 0 },
          high: { open: 0, exploited: 0 },
          medium: { open: 0, exploited: 0 },
          low: { open: 0, exploited: 0 },
          info: { open: 0, exploited: 0 },
        }} />
      </ChartFrame>
    </div>
  );
}

/** Standalone severity polar (reused on the Campaigns portfolio view). */
export function SeverityPolarCard({
  severity,
}: {
  severity: Record<Severity, number>;
}) {
  return <SeverityPolar severity={severity} />;
}
