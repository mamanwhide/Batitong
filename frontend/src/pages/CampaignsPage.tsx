import { Suspense, lazy, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Activity, Bug, Crosshair, Radio, Square, Trash2 } from "lucide-react";
import { campaignsApi } from "@/api/campaigns";
import { useNotifications } from "@/store/notifications";
import { PageHeader } from "@/components/layout/PageHeader";
import { Panel } from "@/components/ui/Panel";
import { StatusBadge } from "@/components/ui/StatusBadge";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { LoadingState, ErrorState, EmptyState } from "@/components/ui/States";
import { FilterBar, FilterGroup } from "@/components/findings/FilterBar";
import { CAMPAIGN_STATUSES, campaignStatusMeta } from "@/lib/status";
import { formatDuration, formatRelative } from "@/lib/format";
import { SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_ORDER, normalizeSeverity }
  from "@/lib/severity";
import type {
  Campaign, CampaignStats, CampaignStatus, Severity,
} from "@/types";

import type { ReactNode } from "react";

// Recharts loaded lazily so the ~500KB chart lib stays out of the initial bundle.
const SeverityPolarCard = lazy(() =>
  import("@/components/findings/FindingsCharts").then((m) => ({
    default: m.SeverityPolarCard,
  })),
);

type PendingAction = { id: string; label: string; action: "stop" | "delete" };

export function CampaignsPage() {
  const queryClient = useQueryClient();
  const pushNote = useNotifications((s) => s.push);
  const { data, isLoading, isError } = useQuery({
    queryKey: ["campaigns"],
    queryFn: campaignsApi.list,
    refetchInterval: 10_000,
  });

  const [statuses, setStatuses] = useState<Set<CampaignStatus>>(new Set());
  const [pending, setPending] = useState<PendingAction | null>(null);

  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ["campaigns"] });

  const stopMutation = useMutation({
    mutationFn: (id: string) => campaignsApi.stop(id),
    onSuccess: () => {
      setPending(null);
      invalidate();
      pushNote({
        kind: "success",
        title: "Campaign stopped",
        message: "The worker was signalled to terminate. Collected findings are kept.",
      });
    },
    onError: (e) => {
      setPending(null);
      pushNote({
        kind: "error",
        title: "Stop failed",
        message: e instanceof Error ? e.message : "Could not stop the campaign.",
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => campaignsApi.remove(id),
    onSuccess: () => {
      setPending(null);
      invalidate();
      pushNote({
        kind: "success",
        title: "Campaign deleted",
        message: "The campaign and its data were removed. Any report is kept on the Reports page.",
      });
    },
    onError: (e) => {
      setPending(null);
      pushNote({
        kind: "error",
        title: "Delete failed",
        message: e instanceof Error ? e.message : "Could not delete the campaign.",
      });
    },
  });

  const busy = stopMutation.isPending || deleteMutation.isPending;

  const runPending = () => {
    if (!pending) return;
    if (pending.action === "stop") stopMutation.mutate(pending.id);
    else deleteMutation.mutate(pending.id);
  };

  const all = useMemo(() => data ?? [], [data]);
  const campaigns = useMemo(
    () =>
      statuses.size === 0
        ? all
        : all.filter((c) => statuses.has(c.status)),
    [all, statuses],
  );

  const kpis = useMemo(() => {
    let findings = 0, critical = 0, live = 0;
    const severity: Record<Severity, number> = {
      critical: 0, high: 0, medium: 0, low: 0, info: 0,
    };
    for (const c of all) {
      findings += c.stats?.total_findings ?? 0;
      critical += c.stats?.critical ?? 0;
      severity.critical += c.stats?.critical ?? 0;
      severity.high += c.stats?.high ?? 0;
      severity.medium += c.stats?.medium ?? 0;
      severity.low += c.stats?.low ?? 0;
      severity.info += c.stats?.info ?? 0;
      if (c.status === "live") live += 1;
    }
    return { total: all.length, live, findings, critical, severity };
  }, [all]);

  if (isLoading) return <LoadingState label="LOADING CAMPAIGNS" />;
  if (isError) return <ErrorState />;

  const toggle = (s: CampaignStatus) =>
    setStatuses((prev) => {
      const next = new Set(prev);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });

  return (
    <div>
      <PageHeader
        title="Campaigns"
        subtitle={`${campaigns.length} of ${all.length} assessment${all.length === 1 ? "" : "s"}`}
      />

      <div className="mb-4 grid grid-cols-1 gap-3 lg:grid-cols-3">
        <div className="grid grid-cols-2 gap-3 lg:col-span-2">
          <Kpi icon={<Crosshair className="h-4 w-4" />} label="Campaigns" value={kpis.total} />
          <Kpi icon={<Radio className="h-4 w-4" />} label="Live" value={kpis.live} accent="var(--green)" />
          <Kpi icon={<Bug className="h-4 w-4" />} label="Findings" value={kpis.findings} />
          <Kpi icon={<Activity className="h-4 w-4" />} label="Critical" value={kpis.critical} accent="var(--sev-critical)" />
        </div>
        <div className="flex flex-col rounded-hud border border-border bg-surface p-3">
          <span className="hud-label mb-1 text-text-muted">Portfolio severity</span>
          <Suspense
            fallback={<div className="h-[170px] animate-pulse rounded-sm bg-term-bg" />}
          >
            <SeverityPolarCard severity={kpis.severity} />
          </Suspense>
        </div>
      </div>

      <FilterBar hasActive={statuses.size > 0} onClear={() => setStatuses(new Set())}>
        <FilterGroup
          label="Status"
          options={CAMPAIGN_STATUSES.map((s) => ({
            value: s,
            label: campaignStatusMeta(s).label,
            color: campaignStatusMeta(s).color,
          }))}
          selected={statuses}
          onToggle={toggle}
        />
      </FilterBar>

      {campaigns.length === 0 ? (
        <Panel flat>
          <EmptyState
            icon={<Crosshair className="h-8 w-8" />}
            title="NO CAMPAIGNS"
            message={
              all.length === 0
                ? "Launched assessments will appear here."
                : "No campaigns match the current filter."
            }
          />
        </Panel>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {campaigns.map((c) => (
            <CampaignCard
              key={c.id}
              c={c}
              onStop={() =>
                setPending({
                  id: c.id,
                  label: c.target_host || c.target_ip || c.id,
                  action: "stop",
                })
              }
              onDelete={() =>
                setPending({
                  id: c.id,
                  label: c.target_host || c.target_ip || c.id,
                  action: "delete",
                })
              }
            />
          ))}
        </div>
      )}

      <ConfirmDialog
        open={pending?.action === "stop"}
        title="Stop this campaign?"
        message={
          <>
            The running worker for <strong>{pending?.label}</strong> will be
            terminated and the campaign marked as aborted.
          </>
        }
        confirmLabel="Stop campaign"
        busy={busy}
        onConfirm={runPending}
        onCancel={() => setPending(null)}
      />

      <ConfirmDialog
        open={pending?.action === "delete"}
        title="Delete this campaign?"
        message={
          <>
            Permanently remove <strong>{pending?.label}</strong> and its findings
            &amp; infrastructure data. The report (if any) is preserved on the
            Reports page. This cannot be undone.
          </>
        }
        confirmLabel="Delete campaign"
        busy={busy}
        onConfirm={runPending}
        onCancel={() => setPending(null)}
      />
    </div>
  );
}

const MODE_COLOR: Record<string, string> = {
  pentest: "var(--cyan)",
  redteam: "var(--red)",
  bugbounty: "var(--amber)",
};

function CampaignCard({
  c, onStop, onDelete,
}: {
  c: Campaign;
  onStop: () => void;
  onDelete: () => void;
}) {
  const mode = String(c.engagement_mode ?? "").toLowerCase();
  const exploited =
    (c.stats?.exploited ?? 0) +
    (c.stats?.post_exploited ?? 0) +
    (c.stats?.cleaned_up ?? 0);

  return (
    <div className="flex flex-col gap-2 rounded-hud border border-border bg-surface p-3 transition-colors hover:border-cyan/50">
      <div className="flex items-start gap-2">
        <Link
          to={`/campaigns/${c.id}`}
          className="flex min-w-0 flex-1 items-center gap-2 font-display uppercase tracking-wide text-text-primary hover:text-cyan"
        >
          {c.status === "live" && <span className="live-dot animate-pulse-live" />}
          <span className="truncate">{c.target_host || c.target_ip || c.id}</span>
        </Link>
        <button
          type="button"
          aria-label={c.status === "live" ? "Stop campaign" : "Delete campaign"}
          title={c.status === "live" ? "Stop campaign" : "Delete campaign"}
          onClick={c.status === "live" ? onStop : onDelete}
          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-border text-text-muted transition-colors hover:border-red/60 hover:text-red"
        >
          {c.status === "live" ? (
            <Square className="h-3 w-3" />
          ) : (
            <Trash2 className="h-3 w-3" />
          )}
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <StatusBadge status={c.status} kind="campaign" />
        {mode && <Badge color={MODE_COLOR[mode] ?? "var(--text-muted)"} label={mode} />}
        {c.overall_risk && c.overall_risk !== "none" && (
          <Badge
            color={SEVERITY_COLOR[normalizeSeverity(c.overall_risk)]}
            label={`${c.overall_risk} risk`}
          />
        )}
      </div>

      <SeverityMiniBar stats={c.stats} />

      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[0.625rem] text-text-muted">
        <span><span className="text-text-sec">{c.stats?.total_findings ?? 0}</span> findings</span>
        <span><span className="text-amber">{c.open_vulns}</span> open</span>
        <span><span className="text-red">{exploited}</span> exploited</span>
      </div>

      <div className="mt-auto flex items-center justify-between border-t border-border/40 pt-2 font-mono text-[0.625rem] text-text-muted">
        <span>{formatRelative(c.created_at)}</span>
        <span>{formatDuration(c.duration_seconds)}</span>
      </div>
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
  const total = SEVERITY_ORDER.reduce((n, s) => n + (stats?.[s] ?? 0), 0);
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
