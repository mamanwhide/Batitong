import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { FileText, Server } from "lucide-react";
import { reportsApi } from "@/api/reports";
import { campaignsApi } from "@/api/campaigns";
import { PageHeader } from "@/components/layout/PageHeader";
import { Panel } from "@/components/ui/Panel";
import { LoadingState, ErrorState, EmptyState } from "@/components/ui/States";
import { formatBytes, formatRelative } from "@/lib/format";
import { SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_ORDER, normalizeSeverity }
  from "@/lib/severity";
import type { Campaign, CampaignStats, ReportSummary, Severity } from "@/types";

interface ReportRow {
  report: ReportSummary;
  host: string;
  dateLabel: string;
  campaign?: Campaign;
}

const MODE_COLOR: Record<string, string> = {
  pentest: "var(--cyan)",
  redteam: "var(--red)",
  bugbounty: "var(--amber)",
};

/** `pentest_report_<host>_<YYYYMMDD>-<HHMM>.md` -> { host, human date }. */
function parseReport(filename: string): { host: string; dateLabel: string } {
  const m = filename.match(/report_(.+?)_(\d{8})-(\d{3,4})\.md$/i);
  if (!m) return { host: "other", dateLabel: "" };
  const d = m[2];
  const t = m[3].padStart(4, "0");
  return {
    host: m[1],
    dateLabel: `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)} ${t.slice(0, 2)}:${t.slice(2, 4)}`,
  };
}

export function ReportsPage() {
  const reportsQuery = useQuery({
    queryKey: ["reports"],
    queryFn: reportsApi.list,
  });
  const campaignsQuery = useQuery({
    queryKey: ["campaigns"],
    queryFn: campaignsApi.list,
  });

  const groups = useMemo(() => {
    const reports = reportsQuery.data ?? [];
    const campaigns = campaignsQuery.data ?? [];
    const byFile = new Map<string, Campaign>();
    for (const c of campaigns) {
      const rp = (c.report_path || "").split("/").pop();
      if (rp) byFile.set(rp, c);
    }
    const byHost = new Map<string, ReportRow[]>();
    for (const report of reports) {
      const { host, dateLabel } = parseReport(report.filename);
      const rows = byHost.get(host) ?? byHost.set(host, []).get(host)!;
      rows.push({ report, host, dateLabel, campaign: byFile.get(report.filename) });
    }
    // Newest report first within a host; hosts ordered by their newest report.
    const out = [...byHost.entries()].map(([host, rows]) => ({
      host,
      rows: rows.sort((a, b) =>
        (b.report.created_at || "").localeCompare(a.report.created_at || "")),
    }));
    out.sort((a, b) =>
      (b.rows[0]?.report.created_at || "").localeCompare(
        a.rows[0]?.report.created_at || ""));
    return out;
  }, [reportsQuery.data, campaignsQuery.data]);

  if (reportsQuery.isLoading) return <LoadingState label="LOADING REPORTS" />;
  if (reportsQuery.isError) return <ErrorState />;

  const total = reportsQuery.data?.length ?? 0;

  return (
    <div>
      <PageHeader
        title="Reports"
        subtitle={`${total} generated report${total === 1 ? "" : "s"} across ${groups.length} target${groups.length === 1 ? "" : "s"}`}
      />

      {total === 0 ? (
        <Panel flat>
          <EmptyState
            icon={<FileText className="h-8 w-8" />}
            title="NO REPORTS"
            message="Completed campaigns produce markdown reports that appear here."
          />
        </Panel>
      ) : (
        <div className="space-y-5">
          {groups.map((g) => (
            <section key={g.host}>
              <div className="mb-2 flex items-center gap-2">
                <Server className="h-4 w-4 text-cyan" />
                <h2 className="font-mono text-sm text-text-primary">{g.host}</h2>
                <span className="font-mono text-[0.625rem] text-text-muted">
                  ({g.rows.length})
                </span>
                <TrendSparkline rows={g.rows} />
              </div>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                {g.rows.map((row) => (
                  <ReportCard key={row.report.filename} row={row} />
                ))}
              </div>
            </section>
          ))}
        </div>
      )}
    </div>
  );
}

function ReportCard({ row }: { row: ReportRow }) {
  const { report, dateLabel, campaign } = row;
  const risk = campaign?.overall_risk;
  const mode = String(campaign?.engagement_mode ?? "").toLowerCase();

  return (
    <Link
      to={`/reports/${encodeURIComponent(report.filename)}`}
      className="group flex flex-col gap-2 rounded-hud border border-border bg-surface p-3 transition-colors hover:border-cyan"
    >
      <div className="flex items-start gap-2">
        <FileText className="mt-0.5 h-5 w-5 shrink-0 text-cyan" />
        <div className="min-w-0 flex-1">
          <p className="truncate font-mono text-xs text-text-primary group-hover:text-cyan">
            {report.filename}
          </p>
          <p className="font-mono text-[0.625rem] text-text-muted">
            {dateLabel || formatRelative(report.created_at)} · {formatBytes(report.size_bytes)}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        {risk && (
          <Badge
            color={SEVERITY_COLOR[normalizeSeverity(risk)]}
            label={`${risk} risk`}
          />
        )}
        {mode && (
          <Badge color={MODE_COLOR[mode] ?? "var(--text-muted)"} label={mode} />
        )}
        {campaign && (
          <span className="font-mono text-[0.625rem] text-text-muted">
            {campaign.stats.total_findings} finding
            {campaign.stats.total_findings === 1 ? "" : "s"}
          </span>
        )}
      </div>

      {campaign && <SeverityMiniBar stats={campaign.stats} />}
    </Link>
  );
}

/** Critical+High per report over time (oldest → newest) for one target. */
function TrendSparkline({ rows }: { rows: ReportRow[] }) {
  const series = rows
    .filter((r) => r.campaign)
    .map((r) => (r.campaign!.stats.critical ?? 0) + (r.campaign!.stats.high ?? 0))
    .reverse();
  if (series.length < 2) return null;
  const w = 84;
  const h = 20;
  const max = Math.max(1, ...series);
  const pts = series
    .map((v, i) => {
      const x = (i / (series.length - 1)) * (w - 2) + 1;
      const y = h - 1 - (v / max) * (h - 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return (
    <span
      className="ml-auto flex items-center gap-1.5"
      title="Critical + High findings per report over time"
    >
      <span className="font-mono text-[0.5625rem] uppercase tracking-widest text-text-muted">
        C+H trend
      </span>
      <svg width={w} height={h} aria-hidden="true">
        <polyline
          points={pts}
          fill="none"
          stroke="var(--sev-high)"
          strokeWidth="1.5"
          strokeLinejoin="round"
          strokeLinecap="round"
        />
      </svg>
    </span>
  );
}

function Badge({ color, label }: { color: string; label: string }) {
  return (
    <span
      className="border px-1.5 py-0.5 font-mono text-[0.5625rem] uppercase tracking-widest"
      style={{ color, borderColor: color }}
    >
      {label}
    </span>
  );
}

function SeverityMiniBar({ stats }: { stats: CampaignStats }) {
  const total = SEVERITY_ORDER.reduce((n, s) => n + (stats[s] ?? 0), 0);
  if (!total) return null;
  return (
    <div className="flex h-1.5 w-full overflow-hidden rounded-sm bg-term-bg">
      {SEVERITY_ORDER.map((s: Severity) => {
        const n = stats[s] ?? 0;
        if (!n) return null;
        return (
          <span
            key={s}
            title={`${SEVERITY_LABEL[s]} — ${n}`}
            style={{
              width: `${(n / total) * 100}%`,
              backgroundColor: SEVERITY_COLOR[s],
            }}
          />
        );
      })}
    </div>
  );
}
